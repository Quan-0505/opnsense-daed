"""Read-only LAN IPv4 host discovery for OPNsense Rust DAED scope selection.

Combines FreeBSD ARP table entries, Kea DHCPv4 CSV leases, ISC dhcpd leases,
and OPNsense config.xml static reservations/host overrides so operators can pick
or exclude LAN devices by friendly name instead of memorizing IP addresses.
"""
import csv
import io
import ipaddress
from pathlib import Path
import re
import time
import xml.etree.ElementTree as ET

ARP_LINE_RE = re.compile(
    r"^(?P<host>\S+)\s+\((?P<ip>\d+\.\d+\.\d+\.\d+)\)\s+at\s+(?P<mac>[0-9a-fA-F:]+|\(incomplete\))\s+on\s+(?P<iface>\S+)"
)
MAC_RE = re.compile(r"^(?:[0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}$")
SAFE_LABEL_RE = re.compile(r"[^0-9A-Za-z._\-\u4e00-\u9fff ]+")


def _clean_label(raw, max_len=48):
    text = SAFE_LABEL_RE.sub("", str(raw or "").strip()).strip()
    if text in ("?", "(unknown)", "unknown", "localhost"):
        return ""
    return text[:max_len]


def _norm_mac(raw):
    text = str(raw or "").strip().lower()
    return text if MAC_RE.fullmatch(text) else ""


def _valid_ipv4(raw):
    try:
        addr = ipaddress.IPv4Address(str(raw or "").strip())
    except ValueError:
        return ""
    if addr.is_loopback or addr.is_multicast or addr.is_unspecified or addr.is_link_local:
        return ""
    return str(addr)


def parse_arp_output(arp_text):
    """Parse `arp -an` output into {ip: {mac, iface, hostname, online}}."""
    hosts = {}
    for line in (arp_text or "").splitlines():
        m = ARP_LINE_RE.match(line.strip())
        if not m:
            continue
        ip = _valid_ipv4(m.group("ip"))
        if not ip:
            continue
        mac = _norm_mac(m.group("mac"))
        if not mac:
            continue
        hosts[ip] = {
            "ip": ip,
            "mac": mac,
            "iface": m.group("iface").strip(),
            "hostname": _clean_label(m.group("host")),
            "online": True,
        }
    return hosts


def parse_kea_leases(csv_text, now=None):
    """Parse Kea DHCPv4 CSV lease file (/var/db/kea/kea-leases4.csv)."""
    if not csv_text or not csv_text.strip():
        return {}
    now = int(time.time() if now is None else now)
    records = {}
    reader = csv.DictReader(io.StringIO(csv_text))
    for row in reader:
        if not isinstance(row, dict):
            continue
        ip = _valid_ipv4(row.get("address"))
        if not ip:
            continue
        state = str(row.get("state") or "0").strip()
        try:
            expire = int(row.get("expire") or 0)
        except ValueError:
            expire = 0
        # Kea lease state 0 = default/active; later CSV lines override earlier ones.
        if state != "0" or (expire > 0 and expire < now - 300):
            records.pop(ip, None)
            continue
        records[ip] = {
            "ip": ip,
            "mac": _norm_mac(row.get("hwaddr")),
            "hostname": _clean_label(row.get("hostname")),
        }
    return records


def parse_dhcpd_leases(leases_text):
    """Parse ISC dhcpd.leases active blocks into {ip: {mac, hostname}}."""
    if not leases_text:
        return {}
    records = {}
    blocks = re.finditer(r"lease\s+(\d+\.\d+\.\d+\.\d+)\s*\{([^}]*)\}", leases_text, re.S)
    for m in blocks:
        ip = _valid_ipv4(m.group(1))
        if not ip:
            continue
        body = m.group(2)
        state_m = re.search(r"binding\s+state\s+(\w+)\s*;", body)
        if state_m and state_m.group(1).lower() not in ("active", "backup"):
            records.pop(ip, None)
            continue
        mac_m = re.search(r"hardware\s+ethernet\s+([0-9a-fA-F:]+)\s*;", body)
        host_m = re.search(r'client-hostname\s+"([^"]+)"\s*;', body)
        records[ip] = {
            "ip": ip,
            "mac": _norm_mac(mac_m.group(1) if mac_m else ""),
            "hostname": _clean_label(host_m.group(1) if host_m else ""),
        }
    return records


def parse_config_static_hosts(config_xml):
    """Extract static DHCP mappings and Unbound host overrides from OPNsense config.xml."""
    by_ip = {}
    by_mac = {}
    if not config_xml or not config_xml.strip():
        return by_ip, by_mac
    try:
        root = ET.fromstring(config_xml)
    except ET.ParseError:
        return by_ip, by_mac

    def _record(ip_raw, mac_raw, name_raw, descr_raw=""):
        ip = _valid_ipv4(ip_raw)
        mac = _norm_mac(mac_raw)
        label = _clean_label(descr_raw) or _clean_label(name_raw)
        if name_raw and descr_raw:
            clean_name = _clean_label(name_raw)
            clean_descr = _clean_label(descr_raw)
            label = clean_name if clean_name else clean_descr
        if ip and label:
            by_ip.setdefault(ip, {"hostname": label, "mac": mac})
        if mac and label:
            by_mac.setdefault(mac, label)

    # 1. ISC DHCP static maps
    for sm in root.findall("./dhcpd/*/staticmap"):
        _record(
            sm.findtext("ipaddr"),
            sm.findtext("mac"),
            sm.findtext("hostname"),
            sm.findtext("descr"),
        )

    # 2. Kea DHCPv4 reservations
    for res in root.findall("./OPNsense/Kea/dhcp4/reservations/reservation"):
        _record(
            res.findtext("ip_address"),
            res.findtext("hw_address"),
            res.findtext("hostname"),
            res.findtext("description"),
        )

    # 3. Unbound host overrides
    for host in root.findall("./OPNsense/unboundplus/hosts/host"):
        if (host.findtext("enabled") or "1").strip() == "0":
            continue
        _record(
            host.findtext("server"),
            "",
            host.findtext("hostname"),
            host.findtext("description"),
        )
    for host in root.findall("./unbound/hosts"):
        _record(
            host.findtext("ip"),
            "",
            host.findtext("host"),
            host.findtext("descr"),
        )

    return by_ip, by_mac


def discover_lan_hosts(
    lan_networks=(),
    gateway_ips=(),
    arp_text="",
    kea_text="",
    dhcpd_text="",
    config_xml="",
    current_client_ip="",
    now=None,
    limit=128,
):
    """Merge ARP, DHCP leases, and static mappings into a deduplicated host list."""
    nets = []
    for item in lan_networks or ():
        try:
            net = ipaddress.IPv4Network(str(item), strict=False)
            nets.append(net)
        except ValueError:
            continue

    gw_set = {ip for ip in (_valid_ipv4(x) for x in (gateway_ips or ())) if ip}
    cur_ip = _valid_ipv4(current_client_ip)

    def _in_managed_lan(ip_str):
        if ip_str in gw_set:
            return False
        if not nets:
            return True
        addr = ipaddress.IPv4Address(ip_str)
        for net in nets:
            if addr in net:
                if net.prefixlen <= 30 and (addr == net.network_address or addr == net.broadcast_address):
                    return False
                return True
        return False

    arp_map = parse_arp_output(arp_text)
    kea_map = parse_kea_leases(kea_text, now=now)
    dhcpd_map = parse_dhcpd_leases(dhcpd_text)
    static_by_ip, static_by_mac = parse_config_static_hosts(config_xml)

    all_ips = set(arp_map) | set(kea_map) | set(dhcpd_map) | set(static_by_ip)
    if cur_ip and _in_managed_lan(cur_ip):
        all_ips.add(cur_ip)

    results = []
    for ip in all_ips:
        if not _in_managed_lan(ip):
            continue
        arp_entry = arp_map.get(ip) or {}
        kea_entry = kea_map.get(ip) or {}
        dhcpd_entry = dhcpd_map.get(ip) or {}
        static_entry = static_by_ip.get(ip) or {}

        mac = arp_entry.get("mac") or kea_entry.get("mac") or dhcpd_entry.get("mac") or static_entry.get("mac") or ""
        hostname = (
            static_entry.get("hostname")
            or (static_by_mac.get(mac) if mac else "")
            or kea_entry.get("hostname")
            or dhcpd_entry.get("hostname")
            or arp_entry.get("hostname")
            or ""
        )
        source = (
            "static"
            if (static_entry or (mac and mac in static_by_mac))
            else ("dhcp" if (kea_entry or dhcpd_entry) else ("arp" if arp_entry else "session"))
        )
        results.append(
            {
                "ip": ip,
                "cidr": f"{ip}/32",
                "hostname": hostname,
                "mac": mac,
                "iface": arp_entry.get("iface") or "",
                "online": bool(arp_entry.get("online")) or ip == cur_ip,
                "source": source,
                "is_current_client": ip == cur_ip,
            }
        )

    results.sort(
        key=lambda item: (
            0 if item["is_current_client"] else 1,
            0 if item["online"] else 1,
            0 if item["hostname"] else 1,
            int(ipaddress.IPv4Address(item["ip"])),
        )
    )
    return {
        "status": "ok",
        "current_client_ip": cur_ip,
        "count": len(results),
        "hosts": results[:limit],
    }


def read_text_if_exists(path, max_bytes=4 * 1024 * 1024):
    p = Path(path)
    if not p.is_file():
        return ""
    try:
        with p.open("rb") as fh:
            return fh.read(max_bytes).decode("utf-8", errors="ignore")
    except OSError:
        return ""
