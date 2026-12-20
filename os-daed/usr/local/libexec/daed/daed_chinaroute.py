"""IPv4-only, read-only import of the system ChinaRoute PF alias.

All ranges are half open. No resolver, network client or user-supplied PF name
is used here. The effective PF table belongs only to the daed anchor.
"""
import contextlib
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import socket
import sqlite3
import time
import xml.etree.ElementTree as ET

from daed_policy import linked, networks
from daed_equivalence import compare

TABLE = "daed_route4"
ALIAS = "ChinaRoute"
CACHE = Path("/usr/local/etc/daed/route-cache/ChinaRoute.json")
STATUS = Path("/var/run/daed/route-status.json")
CORE_FILE = Path("/var/run/daed/chinaroute4.cidr")
CORE_SOCKET = Path("/var/run/daed/chinaroute4.sock")
CORE_PID = Path("/var/run/daed/daed.pid")
STAMP = Path("/var/db/aliastables/ChinaRoute.txt")
GEO = Path("/usr/local/share/dae/geoip.dat")
MAX_ROWS = 300000
MAX_PREFIXES = 48000
AUDIT_SECONDS = 600
SENTINELS = ("8.8.8.8", "1.1.1.1", "9.9.9.9", "8.8.4.4")
REQUIRED = ("223.5.5.5", "119.29.29.29")


class Unsafe(ValueError):
    """An operator-safe message without host addresses or configuration data."""


def merge(ranges):
    result = []
    for lo, hi in sorted(ranges):
        if not result or lo > result[-1][1]:
            result.append((lo, hi))
        elif hi > result[-1][1]:
            result[-1] = (result[-1][0], hi)
    return result


def difference(first, second):
    """Subtract a sorted union in linear time, including partial overlaps."""
    out = []
    pos = 0
    for lo, hi in first:
        while pos < len(second) and second[pos][1] <= lo:
            pos += 1
        index = pos
        while index < len(second) and second[index][0] < hi:
            left, right = second[index]
            if left > lo:
                out.append((lo, left))
            lo = max(lo, right)
            if lo >= hi:
                break
            index += 1
        if lo < hi:
            out.append((lo, hi))
    return out


def size(ranges):
    return sum(hi - lo for lo, hi in ranges)


def compact(ranges):
    result = []
    for lo, hi in ranges:
        while lo < hi:
            # Maximal aligned block that fits in the remainder of this range.
            bits = min((lo & -lo).bit_length() - 1 if lo else 32, (hi - lo).bit_length() - 1)
            result.append(socket.inet_ntoa(lo.to_bytes(4, "big")) + "/" + str(32 - bits))
            lo += 1 << bits
    if len(result) > MAX_PREFIXES:
        raise Unsafe("归并结果超过安全上限")
    return result


def ipv4(entries):
    """Parse kernel-format IPv4 prefixes strictly, normalizing host entries."""
    out = []
    for item in entries:
        if ":" in item:
            continue
        addr, slash, width = item.partition("/")
        try:
            value = int.from_bytes(socket.inet_pton(socket.AF_INET, addr), "big")
            bits = int(width) if slash and width.isdecimal() else (33 if slash else 32)
            block = 1 << (32 - bits)
            if bits == 0 or value % block:
                raise ValueError
        except (ValueError, OSError, OverflowError) as exc:
            raise Unsafe("发现无效或过宽的 IPv4 网段") from exc
        out.append((value, value + block))
    return merge(out)


def digest(values):
    return hashlib.sha256(("\n".join(values) + "\n").encode("ascii")).hexdigest()


def unified(env):
    return env.get("DAED_BYPASS_MODE") == "alias_cn"


def core_request(data):
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as stream:
        stream.settimeout(2)
        stream.connect(str(CORE_SOCKET))
        stream.sendall(data)
        with stream.makefile("rb") as response:
            return response.readline(128)


def verify_core(snapshot, update=False):
    """Require the running daemon to acknowledge the same normalized IPv4 set."""
    if not snapshot:
        raise Unsafe("缺少已验证的 ChinaRoute 快照")
    try:
        expected = snapshot["id"]
        if CORE_FILE.stat().st_size > 1_000_000 or hashlib.sha256(CORE_FILE.read_bytes()).hexdigest() != expected:
            raise Unsafe("核心地址文件与已验证的快照不一致")
        pid = int(CORE_PID.read_text().strip())
        reply = core_request(b"!" + expected.encode("ascii") if update else b"?")
        if reply != f"{pid} {expected} {len(snapshot['nets'])}\n".encode("ascii"):
            raise Unsafe("核心未确认 ChinaRoute 版本")
    except (OSError, ValueError) as exc:
        if isinstance(exc, Unsafe):
            raise
        raise Unsafe("无法核对 DAED 核心的 ChinaRoute 版本") from exc


def write_core(write, snapshot):
    if not snapshot or digest(snapshot["nets"]) != snapshot["id"]:
        raise Unsafe("缺少有效的 ChinaRoute 数据，已停止切换")
    write(CORE_FILE, "\n".join(snapshot["nets"]) + "\n")


def set_core(write, snapshot):
    write_core(write, snapshot)
    verify_core(snapshot, update=True)


def bootstrap(write, config, run):
    """Prepare a verified startup input before binding the TUN. Never fall back to GeoIP CN."""
    state = cached()
    if not state["current"]:
        sig = _stamp()
        source = read_source(config, run)
        if _stamp() != sig:
            raise Unsafe("防火墙正在更新，请稍后重试")
        state.update(current=source, previous=None, hold=False)
        save_cache(write, state)
        remember_status(write, {"stamp": sig, "checked": int(time.time()), "automatic": False})
    write_core(write, state["current"])
    return state["current"]


def validate(ranges):
    # Includes the group's local/special networks. Reject truncated, globally
    # expanded, or obviously misclassified tables, even on first activation.
    if not 220_000_000 <= size(ranges) <= 1_150_000_000:
        raise Unsafe("IPv4 覆盖范围异常")
    if difference(ipv4(REQUIRED), ranges) or size(difference(ipv4(SENTINELS), ranges)) != len(SENTINELS):
        raise Unsafe("国内与海外样本校验失败")


def _prove(label, source, actual, **policy):
    try:
        proof = compare(source, actual, **policy)
    except (TypeError, ValueError, OverflowError) as exc:
        raise Unsafe(f"{label}的 IPv4 范围无法验证，已停止更新") from exc
    if not proof["equal"]:
        raise Unsafe(f"{label}未通过全地址核验，缺少 {proof['missing']} 个地址，多出 {proof['extra']} 个地址")
    return proof


def parse_alias(text, proofs=None):
    if not text or len(text) > 32 * 1024 * 1024:
        raise Unsafe("ChinaRoute 为空或过大")
    lines = text.splitlines()
    if len(lines) > MAX_ROWS:
        raise Unsafe("ChinaRoute 条目超过安全上限")
    rows, v6 = [], 0
    for line in lines:
        entry = line.strip()
        if not entry:
            continue
        if entry.startswith("!") or len(entry) > 52 or any(c.isspace() for c in entry):
            raise Unsafe("别名含排除符号或异常格式")
        if ":" in entry:
            # Ignore v6 for routing, but never treat a malformed row as valid.
            address, slash, width = entry.partition("/")
            try:
                socket.inet_pton(socket.AF_INET6, address)
                if slash and (not width.isdecimal() or not 1 <= int(width) <= 128):
                    raise ValueError
            except (OSError, ValueError) as exc:
                raise Unsafe("别名含无效 IPv6 行") from exc
            v6 += 1
        else:
            rows.append(entry)
    if len(rows) < 1000:
        raise Unsafe("ChinaRoute 的 IPv4 数据不完整")
    ranges = ipv4(rows)
    validate(ranges)
    nets = compact(ranges)
    if len(nets) < 1000:
        raise Unsafe("ChinaRoute 缺少有效网段")
    proof = _prove("ChinaRoute 归并", rows, nets)
    if proofs is not None:
        proofs["source"] = proof
    return {"ipv4": len(rows), "ipv6": v6, "nets": nets, "id": digest(nets),
            "time": int(time.time())}


def read_source(config, run, proofs=None):
    try:
        root = ET.parse(config)
        entries = {item.findtext("name"): item for item in root.findall(".//alias")
                   if item.findtext("enabled") == "1"}
        group = entries.get(ALIAS)
        if group is None or group.findtext("type") != "networkgroup":
            raise Unsafe("请先启用 ChinaRoute 网络组")
        members = set(re.split(r"[\s,]+", group.findtext("content") or ""))
        if not {"ChinaIP", "ChinaIP_404"} <= members or not members <= (entries.keys() | {
                "__lan_network", "__lo0_network", "__opt1_network", "_private_network"}):
            raise Unsafe("ChinaRoute 的成员缺失或未启用")
        if ("ChinaIP" not in entries or "ChinaIP_404" not in entries or
                entries["ChinaIP"].findtext("type") != "geoip" or
                (entries["ChinaIP"].findtext("content") or "").strip() != "CN" or
                entries["ChinaIP_404"].findtext("type") != "urltable"):
            raise Unsafe("请检查中国 GeoIP 和补充地址表")
    except (ET.ParseError, OSError) as exc:
        raise Unsafe("无法核实防火墙别名配置") from exc
    code, text, _ = run(["/sbin/pfctl", "-t", ALIAS, "-T", "show"], timeout=8)
    if code:
        raise Unsafe("读取防火墙 ChinaRoute 失败")
    return parse_alias(text, proofs)


def check_change(previous, incoming):
    if not previous or previous["id"] == incoming["id"]:
        return
    old, new = ipv4(previous["nets"]), ipv4(incoming["nets"])
    churn = size(difference(old, new)) + size(difference(new, old))
    if churn > 7_000_000 or not 0.70 <= len(incoming["nets"]) / len(previous["nets"]) <= 1.30:
        raise Unsafe("地址库变化过大，已保留原表，请核对来源")


def _varint(raw, offset):
    result = 0
    for shift in range(0, 64, 7):
        if offset >= len(raw):
            break
        byte = raw[offset]
        offset += 1
        result |= (byte & 127) << shift
        if byte < 128:
            return result, offset
    raise Unsafe("GeoIP 数据不完整")


def _messages(raw):
    offset = 0
    while offset < len(raw):
        key, offset = _varint(raw, offset)
        wire = key & 7
        if wire == 0:
            value, offset = _varint(raw, offset)
        elif wire in (1, 2, 5):
            if wire == 2:
                length, offset = _varint(raw, offset)
            else:
                length = 8 if wire == 1 else 4
            value = raw[offset:offset + length]
            offset += length
        else:
            raise Unsafe("不支持的 GeoIP 格式")
        if offset > len(raw):
            raise Unsafe("GeoIP 数据不完整")
        yield key >> 3, value


def protected_geo(codes):
    """Keep positive proxy/block dip(geoip:...) rules ahead of *new* bypasses."""
    if not codes:
        return []
    if GEO.stat().st_size > 128 * 1024 * 1024:
        raise Unsafe("GeoIP 文件过大")
    out = []
    for key, msg in _messages(memoryview(GEO.read_bytes())):
        if key != 1 or not isinstance(msg, memoryview):
            continue
        code = next((bytes(v).decode("ascii").lower() for k, v in _messages(msg)
                     if k == 1 and isinstance(v, memoryview)), "")
        if code not in codes:
            continue
        for field, item in _messages(msg):
            if field != 2:
                continue
            record = dict(_messages(item))
            addr, width = record.get(1), record.get(2)
            if isinstance(addr, memoryview) and len(addr) == 4 and isinstance(width, int) and 0 < width <= 32:
                out.append((socket.inet_ntoa(addr) + "/" + str(width)))
    return out


def protected_ips(db_path, use_alias=False):
    # No DNS lookups, node links, credentials, or message logs. Only transient
    # destinations from the selected rules and literal node addresses.
    keep, codes = [], set()
    try:
        with contextlib.closing(sqlite3.connect(db_path.as_uri() + "?mode=ro", uri=True, timeout=1)) as db:
            for (address,) in db.execute("SELECT address FROM nodes"):
                try:
                    keep.append(str(ipaddress.IPv4Address((address or "").strip())))
                except ipaddress.AddressValueError:
                    pass
            for (body,) in db.execute("SELECT routing FROM routings WHERE selected=1"):
                for line in (body or "").splitlines():
                    expr, arrow, target = line.partition("#")[0].partition("->")
                    if not arrow or re.match(r"^\s*(must_direct|direct)\b", target):
                        continue
                    for term in re.finditer(r"\bdip\s*\(([^)]*)\)", expr):
                        if expr[:term.start()].rstrip().endswith("!"):
                            continue
                        for token in term[1].split(","):
                            token = token.strip(" \t'\"")
                            if token.lower().startswith("geoip:"):
                                codes.add(token[6:].lower())
                            elif re.fullmatch(r"[0-9.]+(?:/\d+)?", token):
                                keep.append(token)
    except sqlite3.Error as exc:
        raise Unsafe("无法核对当前路由例外") from exc
    # A positive CN proxy or block rule needs the same CN set as the
    # matcher. Never consult the downloaded CN v4 group in unified mode.
    protect_alias = use_alias and "cn" in codes
    if protect_alias:
        codes.remove("cn")
    return ipv4(keep + protected_geo(codes - {"private"})), protect_alias


def exceptions(env):
    try:
        values = networks(env.get("DAED_ROUTE_KEEP", ""))
    except ValueError as exc:
        raise Unsafe("请填写有效的 IPv4 地址或网段") from exc
    if len(values) > 512 or any(v.version != 4 or not v.prefixlen for v in values):
        raise Unsafe("请填写最多 512 个具体 IPv4 地址或网段")
    return ipv4(map(str, values))


def build(base, snapshot, keep, protect_alias=False):
    protected = merge(keep)
    core = ipv4(base)
    alias = ipv4(snapshot["nets"]) if snapshot else []
    additions = difference(alias, core)
    extra = [] if protect_alias else difference(additions, protected)
    result = merge(core + extra)
    return compact(result), {"base": len(compact(core)), "added": size(extra),
                             "protected": size(additions) - size(extra), "total": size(result)}


def _stamp():
    try:
        meta = STAMP.stat()
        return [meta.st_ino, meta.st_size, meta.st_mtime_ns]
    except OSError:
        return []


def cached():
    try:
        if CACHE.stat().st_size > 4 * 1024 * 1024:
            raise Unsafe("本地快照过大")
        data = json.loads(CACHE.read_bytes())
        if data.get("version") != 1 or not isinstance(data["hold"], bool):
            raise ValueError
        for key in ("current", "previous"):
            item = data[key]
            if item is None:
                continue
            entries = item["nets"]
            if (not isinstance(entries, list) or not 1000 <= len(entries) <= MAX_PREFIXES
                    or not all(isinstance(n, str) and ":" not in n and len(n) <= 18 for n in entries)
                    or item["id"] != digest(entries)
                    or not all(type(item[n]) is int and item[n] >= 0 for n in ("time", "ipv4", "ipv6"))):
                raise ValueError
            ranges = ipv4(entries)
            validate(ranges)
            if compact(ranges) != entries:
                raise ValueError
        return data
    except FileNotFoundError:
        return {"version": 1, "hold": False, "current": None, "previous": None}
    except (ValueError, TypeError, AttributeError, OSError, KeyError) as exc:
        raise Unsafe("本地快照校验失败，已暂停联动") from exc


def last_status():
    try:
        value = json.loads(STATUS.read_bytes())
        return value if isinstance(value, dict) else {}
    except (ValueError, OSError):
        return {}


def overview(env):
    on = linked(env)
    info = last_status() if on else {}
    if unified(env):
        info["coreRevision"] = ""
        try:
            pid, sha, count = core_request(b"?").decode("ascii").split()
            if (int(pid) == int(CORE_PID.read_text().strip()) and int(count) == info.get("prefixes")
                    and re.fullmatch("[0-9a-f]{64}", sha)):
                info["coreRevision"] = sha[:12]
        except (OSError, ValueError):
            pass
    return {**info, "enabled": on, "source": ALIAS,
            "auto": on and env.get("DAED_ROUTE_AUTO") == "1",
            "mode": env.get("DAED_BYPASS_MODE", "geoip_cn")}


def due(env):
    state = last_status()
    return (linked(env) and env.get("DAED_ROUTE_AUTO") == "1" and not state.get("hold") and
            (not state.get("automatic") or state.get("stamp") != _stamp() or state.get("error") or
             not 0 <= time.time() - state.get("checked", 0) < AUDIT_SECONDS))


def remember_status(write, state):
    # Monitoring cannot undo a successfully committed PF+cache transaction.
    try:
        write(STATUS, json.dumps(state, ensure_ascii=False))
    except OSError:
        pass


def warn(write, message):
    remember_status(write, {**last_status(), "error": message, "attempt": int(time.time())})


def prepare(env, base, db, config, run, action, active_pf=None):
    """Create a private candidate without modifying PF, status, or saved data."""
    state = cached()
    prior = state["current"]
    selected = prior
    signature = _stamp()
    proofs = {}
    error = ""
    if action == "restore":
        if not prior or state["hold"] or (unified(env) and not state["previous"]):
            raise Unsafe("没有可恢复的上一版")
        selected = state["previous"]
        state = dict(state, current=selected, previous=None, hold=True)
    elif action in ("preview", "sync", "auto") or (action == "start" and not prior and not state["hold"]):
        if action == "auto" and state["hold"]:
            raise Unsafe("已手动回退，自动同步暂停")
        try:
            incoming = read_source(config, run, proofs)
            if _stamp() != signature:
                raise Unsafe("防火墙正在更新，请稍后重试")
            try:
                check_change(prior, incoming)
            except Unsafe as exc:
                if action != "preview":
                    raise
                error = str(exc)
            selected = incoming
            changed = not prior or selected["id"] != prior["id"]
            if not changed:
                selected["time"] = prior["time"]
            state = dict(state, current=selected, hold=False,
                         previous=prior if changed else state["previous"])
        except Unsafe as exc:
            if action != "start":
                raise
            error = str(exc)
    if unified(env) and not selected:
        raise Unsafe("请先载入有效的 ChinaRoute 快照")
    keep, protect_alias = protected_ips(db, unified(env))
    keep += exceptions(env)
    entries, counts = build(base, selected, keep, protect_alias)
    # The final PF set deliberately differs from the raw alias. Independently
    # check the composed policy before any write, including restore/start.
    policy = {"base": [n for n in base if ":" not in n], "keep": keep, "protect_all": protect_alias}
    proofs["candidate"] = _prove("PF 旁路", selected["nets"] if selected else [], entries, **policy)
    if action == "preview" and prior:
        # New alias data may legitimately differ from the running version.
        # Compare the live PF table to the *committed* policy, not the preview.
        proofs["current"] = compare(selected["nets"], prior["nets"])
        proofs["activeRevision"] = prior["id"][:12]
        if unified(env):
            try:
                verify_core(prior)
                proofs["core"] = True
            except Unsafe:
                proofs["core"] = False
        if active_pf is not None and linked(env):
            try:
                proofs["live"] = compare(prior["nets"], active_pf, **policy)
            except (TypeError, ValueError):
                proofs["invalidTable"] = True
    old, _ = build(base, prior, keep, protect_alias)
    old_ranges, next_ranges = ipv4(old), ipv4(entries)
    result = {**counts, "proofs": proofs, "entries": len(entries), "hold": state["hold"],
              "incoming": size(difference(next_ranges, old_ranges)),
              "outgoing": size(difference(old_ranges, next_ranges)),
              "ipv4": selected["ipv4"] if selected else 0,
              "ipv6": selected["ipv6"] if selected else 0,
              "prefixes": len(selected["nets"]) if selected else 0,
              "revision": selected["id"][:12] if selected else "",
              "updated": selected["time"] if selected else 0,
              "rollback": bool(selected and not state["hold"] and (state["previous"] or not unified(env))),
              "previous": bool(state["previous"]), "error": error}
    if action in ("sync", "auto", "preview") or (action == "start" and not prior and selected):
        if _stamp() != signature:
            raise Unsafe("防火墙正在更新，请稍后重试")
        result.update(stamp=signature, checked=int(time.time()), automatic=(action == "auto"))
    else:
        # Re-applying saved state is not a successful check of the source.
        previous = last_status()
        for key in ("stamp", "checked", "error", "attempt", "automatic"):
            if key in previous and not error and action != "restore":
                result[key] = previous[key]
    return entries, state, result


def save_cache(write, state):
    if state != cached():
        CACHE.parent.mkdir(mode=0o700, exist_ok=True, parents=True)
        write(CACHE, json.dumps(state, separators=(",", ":")))


def commit(write, state, result):
    save_cache(write, state)
    remember_status(write, result)


def expected(env, base, db):
    current = cached()["current"]
    if unified(env):
        verify_core(current)
    keep, protect_alias = protected_ips(db, unified(env))
    return build(base, current, exceptions(env) + keep, protect_alias)[0]

