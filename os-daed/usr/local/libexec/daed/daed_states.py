#!/usr/bin/env python3
"""Targeted, non-disruptive PF stale-state inspection and surgical sweep.

Only targets two strictly-proven IPv4 stale state classes on the active WAN interface:
1. Un-NATted outbound RFC1918 states leaked on the WAN interface (e.g. bootup race
   before NAT rules load), killed surgically by exact PF state `id/creatorid`.
2. Leftover states anchored to a retired previous WAN IPv4 after PPPoE/DHCP redial
   (`newwanip`), killed selectively by the retired IP only (never global `pfctl -F states`).
"""

import ipaddress
import json
import os
from pathlib import Path
import re
import time

WAN_IP_STATE = Path("/var/run/daed/wan-ip.state")
SWEEP_REPORT = Path("/var/run/daed/state-sweep.json")
MAX_SURGICAL_KILLS = 64

_HEAD_RE = re.compile(
    r"^(?P<iface>\S+)\s+(?P<proto>tcp|udp|icmp)\s+"
    r"(?P<left>[0-9a-fA-F.:]+(?:\[\d+\]|:\d+)?)\s+"
    r"(?:\((?P<nat>[0-9a-fA-F.:]+(?:\[\d+\]|:\d+)?)\)\s+)?"
    r"(?P<dir>->|<-)\s+"
    r"(?P<right>[0-9a-fA-F.:]+(?:\[\d+\]|:\d+)?)\s+"
    r"(?P<state>\S+)"
)
_ID_RE = re.compile(r"\bid:\s*([0-9a-fA-F]+)\s+creatorid:\s*([0-9a-fA-F]+)")
_ORIGIF_RE = re.compile(r"\borigif:\s*([A-Za-z0-9_.:-]+)")
_AGE_RE = re.compile(r"\bage\s+(\d+:\d+:\d+)")
_IPV4_HOST_RE = re.compile(r"^(\d{1,3}(?:\.\d{1,3}){3})(?::(\d+))?$")


def _parse_ipv4_endpoint(token):
    m = _IPV4_HOST_RE.match(token or "")
    if not m:
        return None, None
    try:
        addr = ipaddress.IPv4Address(m.group(1))
    except ValueError:
        return None, None
    port = int(m.group(2)) if m.group(2) else None
    return addr, port


def _is_rfc1918(addr):
    return (
        addr in ipaddress.IPv4Network("10.0.0.0/8")
        or addr in ipaddress.IPv4Network("172.16.0.0/12")
        or addr in ipaddress.IPv4Network("192.168.0.0/16")
    )


def _is_public_ipv4(addr):
    if addr.is_private or addr.is_loopback or addr.is_link_local or addr.is_multicast or addr.is_reserved or addr.is_unspecified:
        return False
    if addr in ipaddress.IPv4Network("100.64.0.0/10"):
        return False
    return True


def parse_pf_states(text):
    """Parse FreeBSD `pfctl -vvss` output into structured IPv4 state entries."""
    states = []
    cur = None
    for raw in (text or "").splitlines():
        if not raw.strip():
            continue
        if not raw[0].isspace():
            if cur is not None:
                states.append(cur)
                cur = None
            m = _HEAD_RE.match(raw.strip())
            if not m:
                continue
            left_ip, left_port = _parse_ipv4_endpoint(m.group("left"))
            right_ip, right_port = _parse_ipv4_endpoint(m.group("right"))
            if left_ip is None or right_ip is None:
                continue
            nat_ip, nat_port = _parse_ipv4_endpoint(m.group("nat")) if m.group("nat") else (None, None)
            cur = {
                "iface": m.group("iface"),
                "proto": m.group("proto"),
                "direction": m.group("dir"),
                "left_ip": str(left_ip),
                "left_port": left_port,
                "nat_ip": str(nat_ip) if nat_ip else None,
                "nat_port": nat_port,
                "right_ip": str(right_ip),
                "right_port": right_port,
                "state": m.group("state"),
                "id": "",
                "creatorid": "",
                "origif": "",
                "age": "",
            }
        elif cur is not None:
            s = raw.strip()
            mid = _ID_RE.search(s)
            if mid:
                cur["id"] = mid.group(1)
                cur["creatorid"] = mid.group(2)
            mo = _ORIGIF_RE.search(s)
            if mo:
                cur["origif"] = mo.group(1)
            ma = _AGE_RE.search(s)
            if ma:
                cur["age"] = ma.group(1)
    if cur is not None:
        states.append(cur)
    return states


def parse_default_wan_iface(route_output):
    for line in (route_output or "").splitlines():
        m = re.match(r"^\s*interface:\s*([A-Za-z0-9_.:-]+)\s*$", line)
        if m:
            return m.group(1)
    return ""


def parse_iface_ipv4s(ifconfig_output):
    ips = []
    for line in (ifconfig_output or "").splitlines():
        m = re.match(r"^\s*inet\s+(\d{1,3}(?:\.\d{1,3}){3})\b", line)
        if m:
            try:
                ip = str(ipaddress.IPv4Address(m.group(1)))
                if ip != "127.0.0.1" and ip not in ips:
                    ips.append(ip)
            except ValueError:
                pass
    return ips


def find_un_natted_wan_states(states, wan_iface, wan_ips=()):
    """Identify outbound RFC1918 states on `wan_iface` missing NAT translation."""
    if not wan_iface:
        return []
    wan_set = {str(ip) for ip in wan_ips if ip}
    bad = []
    for st in states:
        if st.get("direction") != "->":
            continue
        if st.get("proto") not in ("tcp", "udp"):
            continue
        if st.get("nat_ip"):
            continue
        eff_if = st.get("origif") or ("" if st.get("iface") == "all" else st.get("iface"))
        if eff_if != wan_iface:
            continue
        try:
            src = ipaddress.IPv4Address(st["left_ip"])
            dst = ipaddress.IPv4Address(st["right_ip"])
        except (ValueError, KeyError):
            continue
        # Never touch states sourced from the WAN interface's own IP (handles double-NAT WANs)
        if str(src) in wan_set:
            continue
        if _is_rfc1918(src) and _is_public_ipv4(dst):
            bad.append(st)
    return bad


def _read_prev_wan_state(path):
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
        if isinstance(data, dict):
            return data
    except (OSError, ValueError):
        pass
    return {}


def _write_json_atomic(path, payload):
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    tmp = p.with_name(p.name + ".tmp")
    tmp.write_text(json.dumps(payload, ensure_ascii=False), encoding="utf-8")
    os.replace(tmp, p)


def sweep_stale_states(
    run_cmd,
    *,
    dry_run=False,
    wan_state_path=WAN_IP_STATE,
    report_path=SWEEP_REPORT,
    record_wan_ip=True,
):
    """Inspect and (unless dry_run) surgically sweep stale WAN PF states."""
    rc_rt, rt_out, _ = run_cmd(["/sbin/route", "-n", "get", "default"], timeout=5)
    wan_iface = parse_default_wan_iface(rt_out) if rc_rt == 0 else ""
    if not wan_iface:
        return {
            "status": "idle",
            "dry_run": bool(dry_run),
            "wan_iface": "",
            "wan_ip": "",
            "un_natted_found": 0,
            "un_natted_killed": 0,
            "old_wan_ip": "",
            "old_wan_killed": False,
            "checked_at": int(time.time()),
        }

    rc_if, if_out, _ = run_cmd(["/sbin/ifconfig", wan_iface], timeout=5)
    wan_ips = parse_iface_ipv4s(if_out) if rc_if == 0 else []
    wan_ip = wan_ips[0] if wan_ips else ""

    rc_all, all_if_out, _ = run_cmd(["/sbin/ifconfig"], timeout=5)
    all_local_ips = set(parse_iface_ipv4s(all_if_out)) if rc_all == 0 else set(wan_ips)

    rc_ss, ss_out, _ = run_cmd(["/sbin/pfctl", "-vvss"], timeout=10)
    states = parse_pf_states(ss_out) if rc_ss == 0 else []
    un_natted = find_un_natted_wan_states(states, wan_iface, wan_ips=wan_ips)

    killed_ids = []
    failed_kills = 0
    if not dry_run and un_natted:
        for st in un_natted[:MAX_SURGICAL_KILLS]:
            sid, cid = st.get("id"), st.get("creatorid")
            if sid and cid and re.fullmatch(r"[0-9a-fA-F]+", sid) and re.fullmatch(r"[0-9a-fA-F]+", cid):
                rc_k, _, _ = run_cmd(["/sbin/pfctl", "-k", "id", "-k", f"{sid}/{cid}"], timeout=5)
                if rc_k == 0:
                    killed_ids.append(f"{sid}/{cid}")
                else:
                    failed_kills += 1

    prev = _read_prev_wan_state(wan_state_path)
    prev_ip = str(prev.get("wan_ip") or "") if prev.get("wan_iface") == wan_iface else ""
    old_wan_ip = ""
    old_wan_killed = False
    if prev_ip and wan_ip and prev_ip != wan_ip and prev_ip not in all_local_ips:
        try:
            ipaddress.IPv4Address(prev_ip)
            old_wan_ip = prev_ip
        except ValueError:
            old_wan_ip = ""
        if old_wan_ip and not dry_run:
            rc_wk, _, _ = run_cmd(["/sbin/pfctl", "-k", old_wan_ip], timeout=5)
            old_wan_killed = (rc_wk == 0)

    if record_wan_ip and wan_ip and not dry_run:
        try:
            _write_json_atomic(wan_state_path, {
                "wan_iface": wan_iface,
                "wan_ip": wan_ip,
                "updated_at": int(time.time()),
            })
        except OSError:
            pass

    samples = [
        {
            "proto": st["proto"],
            "src": f"{st['left_ip']}:{st['left_port']}" if st.get("left_port") else st["left_ip"],
            "dst": f"{st['right_ip']}:{st['right_port']}" if st.get("right_port") else st["right_ip"],
            "state": st.get("state", ""),
            "age": st.get("age", ""),
        }
        for st in un_natted[:8]
    ]
    result = {
        "status": "ok",
        "dry_run": bool(dry_run),
        "wan_iface": wan_iface,
        "wan_ip": wan_ip,
        "un_natted_found": len(un_natted),
        "un_natted_killed": len(killed_ids),
        "failed_kills": failed_kills,
        "old_wan_ip": old_wan_ip,
        "old_wan_killed": old_wan_killed,
        "samples": samples,
        "checked_at": int(time.time()),
    }
    try:
        _write_json_atomic(report_path, result)
    except OSError:
        pass
    return result


def read_last_sweep(report_path=SWEEP_REPORT):
    try:
        data = json.loads(Path(report_path).read_text(encoding="utf-8"))
        if isinstance(data, dict):
            return data
    except (OSError, ValueError):
        pass
    return {}
