"""All-in-One Unbound DNS loop-free coordination check & Linux DAED config adapter.

1. Read-only inspection of OPNsense Unbound configuration and DAED's selected DNS
   upstreams to prevent mutual DNS forwarding loops when running DAED natively on
   the main OPNsense router instead of a sidecar Linux VM.
2. Lossless migration of Linux DAED `global` blocks (.dae text, JSON export, or
   SQLite configs table) to OPNsense FreeBSD TUN + PF Bypass conventions without
   altering nodes, subscriptions, groups, DNS or routing rules.
"""
from contextlib import closing
import ipaddress
import json
from pathlib import Path
import re
import sqlite3
import xml.etree.ElementTree as ET

LINUX_NIC_RE = re.compile(
    r"^(?:eth\d+|ens\d+[a-z0-9]*|enp\d+s\d+[a-z0-9]*|eno\d+|br-[a-z0-9_-]+|"
    r"pppoe-[a-z0-9_-]+|wlan\d+|wlp\d+s\d+[a-z0-9]*|veth[a-z0-9]+|docker\d+|tun\d+)$",
    re.IGNORECASE,
)

UPSTREAM_ENDPOINT_RE = re.compile(
    r"""(?:tcp\+udp|udp|tcp|tls|quic|https|h3)://(?:\[([0-9a-fA-F:]+)\]|([0-9]{1,3}(?:\.[0-9]{1,3}){3}|[A-Za-z0-9.-]+))(?::(\d{1,5}))?"""
)


def _extract_local_ipv4s(config_root):
    addrs = {"127.0.0.1"}
    if config_root is None:
        return addrs
    ifaces = config_root.find("interfaces")
    if ifaces is not None:
        for child in ifaces:
            ip = (child.findtext("ipaddr") or "").strip()
            try:
                addrs.add(str(ipaddress.IPv4Address(ip)))
            except ValueError:
                continue
    return addrs


def _parse_unbound_state(config_root):
    state = {
        "enabled": False,
        "port": 53,
        "forwarding_local": False,
        "forward_targets": [],
    }
    if config_root is None:
        return state

    # OPNsense 24.x-26.x stores settings in OPNsense/unboundplus and/or legacy unbound.
    plus = config_root.find("OPNsense/unboundplus")
    legacy = config_root.find("unbound")

    enabled = False
    port_raw = ""
    if plus is not None:
        gen = plus.find("general")
        if gen is not None:
            enabled = (gen.findtext("enabled") or "0").strip() == "1"
            port_raw = (gen.findtext("port") or "").strip()
    if not enabled and legacy is not None:
        enabled = legacy.find("enable") is not None and (legacy.findtext("enable") or "1").strip() != "0"
        if not port_raw:
            port_raw = (legacy.findtext("port") or "").strip()

    state["enabled"] = enabled
    if port_raw.isdigit() and 1 <= int(port_raw) <= 65535:
        state["port"] = int(port_raw)

    if plus is not None:
        for dot in plus.findall(".//dots/dot"):
            if (dot.findtext("enabled") or "1").strip() == "0":
                continue
            srv = (dot.findtext("server") or "").strip()
            prt = (dot.findtext("port") or "53").strip()
            if srv:
                state["forward_targets"].append((srv, int(prt) if prt.isdigit() else 53))
        for dom in plus.findall(".//domains/domain"):
            if (dom.findtext("enabled") or "1").strip() == "0":
                continue
            srv = (dom.findtext("server") or "").strip()
            prt = (dom.findtext("port") or "53").strip()
            if srv:
                for host_part, _, port_part in [srv.partition("@"), srv.partition("#")]:
                    if port_part.isdigit():
                        srv, prt = host_part, port_part
                        break
                state["forward_targets"].append((srv, int(prt) if str(prt).isdigit() else 53))

    if legacy is not None:
        for ov in legacy.findall("domainoverrides"):
            srv = (ov.findtext("ip") or "").strip()
            if srv:
                host_part, sep, port_part = (srv.partition("@") if "@" in srv else srv.partition("#"))
                prt = int(port_part) if sep and port_part.isdigit() else 53
                state["forward_targets"].append((host_part if sep else srv, prt))

    return state


def _selected_daed_dns_text(db_file):
    db_path = Path(db_file)
    if not db_path.is_file():
        return ""
    try:
        with closing(sqlite3.connect(f"file:{db_path}?mode=ro", uri=True, timeout=3.0)) as conn:
            tables = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
            selected_dns_id = None
            if "systems" in tables:
                cols = {r[1] for r in conn.execute("PRAGMA table_info(systems)")}
                for col in ("current_dns_id", "dns_id"):
                    if col in cols:
                        row = conn.execute(f"SELECT {col} FROM systems LIMIT 1").fetchone()
                        if row and row[0] is not None:
                            selected_dns_id = row[0]
                            break
            if "dns" in tables:
                cols = {r[1] for r in conn.execute("PRAGMA table_info(dns)")}
                text_col = next((c for c in ("dns", "content", "value", "raw") if c in cols), None)
                if text_col:
                    if selected_dns_id is not None:
                        row = conn.execute(f"SELECT {text_col} FROM dns WHERE id = ?", (selected_dns_id,)).fetchone()
                        if row and isinstance(row[0], str):
                            return row[0]
                    if "selected" in cols:
                        row = conn.execute(f"SELECT {text_col} FROM dns WHERE selected = 1 LIMIT 1").fetchone()
                        if row and isinstance(row[0], str):
                            return row[0]
                    row = conn.execute(f"SELECT {text_col} FROM dns LIMIT 1").fetchone()
                    if row and isinstance(row[0], str):
                        return row[0]
    except sqlite3.Error:
        return ""
    return ""


def parse_dns_upstreams(dns_text):
    """Extract (host, port) pairs from a DAED dns configuration block."""
    if not isinstance(dns_text, str) or not dns_text.strip():
        return []
    cleaned = re.sub(r"#[^\n]*", "", dns_text)
    default_ports = {"https": 443, "h3": 443, "tls": 853, "quic": 853}
    endpoints = []
    for match in re.finditer(
        r"""(tcp\+udp|udp|tcp|tls|quic|https|h3)://(?:\[([0-9a-fA-F:]+)\]|([0-9]{1,3}(?:\.[0-9]{1,3}){3}|[A-Za-z0-9.-]+))(?::(\d{1,5}))?""",
        cleaned,
    ):
        scheme, v6, host, port_s = match.groups()
        target = v6 or host or ""
        port = int(port_s) if port_s else default_ports.get(scheme.lower(), 53)
        if target:
            endpoints.append((target.lower(), port))
    return endpoints


def check_unbound_coordination(config_xml, db_file, env, dns_text_override=None):
    """Verify loop-free DNS coordination between OPNsense Unbound and local DAED."""
    dns_hijack = env.get("DAED_DNS_HIJACK", "1") == "1"
    root = None
    if config_xml and Path(config_xml).is_file():
        try:
            root = ET.parse(config_xml).getroot()
        except (ET.ParseError, OSError):
            root = None

    local_ips = _extract_local_ipv4s(root) | {"127.0.0.1", "::1", "localhost"}
    unbound = _parse_unbound_state(root)
    dns_text = dns_text_override if dns_text_override is not None else _selected_daed_dns_text(db_file)
    upstreams = parse_dns_upstreams(dns_text)

    if not unbound["enabled"] and not dns_hijack:
        return "idle", "本机 Unbound 与 DNS 接管均未启用", {"unbound": unbound, "loop": False}

    daed_points_to_unbound = any(
        host in local_ips and port == unbound["port"]
        for host, port in upstreams
    )
    daed_points_to_local_other = any(
        host in local_ips and port != unbound["port"]
        for host, port in upstreams
    )
    unbound_forwards_to_local = any(
        srv.lower() in local_ips
        for srv, _ in unbound["forward_targets"]
    )

    if unbound["enabled"] and daed_points_to_unbound and unbound_forwards_to_local:
        return (
            "fail",
            f"检测到本机 DNS 转发环路：DAED 上游指向本机 Unbound (:{unbound['port']})，且 Unbound 同时向本机地址转发",
            {"unbound_port": unbound["port"], "loop": True, "upstreams_checked": len(upstreams)},
        )

    if dns_hijack and unbound["enabled"] and unbound["port"] == 53 and daed_points_to_unbound and len(upstreams) == 1:
        return (
            "warn",
            "DAED 唯一上游指向本机 Unbound (:53)；请确认 Unbound 使用独立外部上游或改由 DAED 直连公共/代理 DNS",
            {"unbound_port": unbound["port"], "loop": False, "upstreams_checked": len(upstreams)},
        )

    if unbound["enabled"]:
        return (
            "pass",
            f"无转发环路 · 本机 Unbound (:{unbound['port']}) 与 DAED 协同正常（已核对 {len(upstreams)} 个 DAED 上游）",
            {
                "unbound_port": unbound["port"],
                "loop": False,
                "daed_uses_local_service": daed_points_to_unbound or daed_points_to_local_other,
                "upstreams_checked": len(upstreams),
            },
        )

    return (
        "pass",
        f"本机 Unbound 未启用 · DAED 独立接管 DNS（已核对 {len(upstreams)} 个上游）",
        {"unbound_port": None, "loop": False, "upstreams_checked": len(upstreams)},
    )


def _find_global_span(dae_text):
    """Locate the byte/char span of `global { ... }` ignoring `#` comments."""
    idx = 0
    n = len(dae_text)
    while idx < n:
        if dae_text[idx] == "#":
            nl = dae_text.find("\n", idx)
            idx = n if nl < 0 else nl + 1
            continue
        if dae_text[idx] in ("'", '"'):
            q = dae_text[idx]
            idx += 1
            while idx < n and dae_text[idx] != q:
                if dae_text[idx] == "\\" and q == '"':
                    idx += 2
                else:
                    idx += 1
            idx += 1
            continue
        m = re.match(r"\bglobal\s*\{", dae_text[idx:])
        if m:
            brace_open = idx + m.end() - 1
            depth = 1
            p = brace_open + 1
            while p < n and depth > 0:
                ch = dae_text[p]
                if ch == "#":
                    nl = dae_text.find("\n", p)
                    p = n if nl < 0 else nl + 1
                    continue
                if ch in ("'", '"'):
                    q = ch
                    p += 1
                    while p < n and dae_text[p] != q:
                        p += 2 if (dae_text[p] == "\\" and q == '"') else 1
                    p += 1
                    continue
                if ch == "{":
                    depth += 1
                elif ch == "}":
                    depth -= 1
                p += 1
            if depth == 0:
                return idx, brace_open + 1, p - 1
            return None
        idx += 1
    return None


def _is_linux_only_iface(token, valid_bsd_devs):
    tok = token.strip().strip("'\"").strip()
    if not tok or tok == "auto":
        return False
    if tok in valid_bsd_devs:
        return False
    if LINUX_NIC_RE.match(tok):
        return True
    return False


def adapt_linux_dae_config(dae_text, opnsense_lan_devs=(), opnsense_wan_devs=()):
    """Adapt Linux-specific interface declarations in `global {}` for OPNsense FreeBSD.

    Leaves all routing, dns, node, group, and subscription sections untouched.
    """
    if not isinstance(dae_text, str):
        raise ValueError("config text must be a string")
    span = _find_global_span(dae_text)
    if span is None:
        return {"changed": False, "text": dae_text, "changes": []}

    _, body_start, body_end = span
    global_body = dae_text[body_start:body_end]
    valid_devs = set(opnsense_lan_devs) | set(opnsense_wan_devs)
    target_lan = opnsense_lan_devs[0] if opnsense_lan_devs else "lo0"

    changes = []
    out_lines = []
    for line in global_body.splitlines(keepends=True):
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            out_lines.append(line)
            continue
        code_part, sep, comment_part = line.partition("#")
        m = re.match(r"^(\s*)(lan_interface|wan_interface)(\s*:\s*)([^#\r\n]+?)(\s*)$", code_part)
        if not m:
            out_lines.append(line)
            continue
        indent, key, colon, raw_vals, trailing = m.groups()
        ending = "\r\n" if line.endswith("\r\n") else ("\n" if line.endswith("\n") else "")
        comment_suffix = (sep + comment_part.rstrip("\r\n")) if sep else ""

        tokens = [t.strip() for t in raw_vals.split(",") if t.strip()]
        bad = [t for t in tokens if _is_linux_only_iface(t, valid_devs)]
        if not bad:
            out_lines.append(line)
            continue

        if key == "lan_interface":
            replacement = ", ".join(opnsense_lan_devs) if opnsense_lan_devs else target_lan
            changes.append({
                "field": "lan_interface",
                "from": tokens,
                "to": [x.strip() for x in replacement.split(",")],
            })
        else:
            replacement = ", ".join(opnsense_wan_devs) if opnsense_wan_devs else "auto"
            changes.append({
                "field": "wan_interface",
                "from": tokens,
                "to": [x.strip() for x in replacement.split(",")],
            })

        rebuilt = f"{indent}{key}{colon}{replacement}"
        if comment_suffix:
            rebuilt += " " + comment_suffix
        rebuilt += ending if ending else (trailing if not sep else "")
        out_lines.append(rebuilt)

    if not changes:
        return {"changed": False, "text": dae_text, "changes": []}

    new_body = "".join(out_lines)
    new_text = dae_text[:body_start] + new_body + dae_text[body_end:]
    return {"changed": True, "text": new_text, "changes": changes}


def adapt_json_backup(payload_obj, opnsense_lan_devs=(), opnsense_wan_devs=()):
    """Adapt Linux interface fields inside a DAED JSON backup object without touching secrets."""
    if not isinstance(payload_obj, dict):
        raise ValueError("JSON backup must be an object")
    cloned = json.loads(json.dumps(payload_obj))
    summaries = []
    # Support both top-level configs list and nested data.configs
    containers = [cloned]
    if isinstance(cloned.get("data"), dict):
        containers.append(cloned["data"])

    for box in containers:
        configs = box.get("configs")
        if not isinstance(configs, list):
            continue
        for idx, item in enumerate(configs):
            if not isinstance(item, dict):
                continue
            for field in ("config", "global", "content", "raw"):
                if isinstance(item.get(field), str):
                    text_in = item[field]
                    wrapped = field == "global" and not re.search(r"\bglobal\s*\{", text_in)
                    probe = f"global {{\n{text_in}\n}}" if wrapped else text_in
                    res = adapt_linux_dae_config(probe, opnsense_lan_devs, opnsense_wan_devs)
                    if res["changed"]:
                        if wrapped:
                            inner_span = _find_global_span(res["text"])
                            item[field] = res["text"][inner_span[1]:inner_span[2]].strip("\n")
                        else:
                            item[field] = res["text"]
                        summaries.append({
                            "index": idx,
                            "name": str(item.get("name") or f"config-{idx + 1}"),
                            "changes": res["changes"],
                        })
    return {"changed": bool(summaries), "backup": cloned, "items": summaries}


def migrate_sqlite_configs(db_file, opnsense_lan_devs=(), opnsense_wan_devs=(), apply=False, backup_fn=None):
    """Inspect or normalize Linux interface names inside daed.db's configs table."""
    db_path = Path(db_file)
    if not db_path.is_file():
        return {"status": "no_db", "changed": False, "items": []}

    uri = f"file:{db_path}" + ("" if apply else "?mode=ro")
    with closing(sqlite3.connect(uri, uri=True, timeout=5.0)) as conn:
        tables = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        if "configs" not in tables:
            return {"status": "ok", "changed": False, "items": []}
        cols = [r[1] for r in conn.execute("PRAGMA table_info(configs)")]
        text_col = next((c for c in ("global", "config", "content", "raw") if c in cols), None)
        if not text_col:
            return {"status": "ok", "changed": False, "items": []}
        name_col = "name" if "name" in cols else "id"
        rows = conn.execute(f"SELECT id, {name_col}, {text_col} FROM configs ORDER BY id").fetchall()

        updates = []
        items = []
        for row_id, row_name, raw_text in rows:
            if not isinstance(raw_text, str):
                continue
            wrapped = text_col == "global" and not re.search(r"\bglobal\s*\{", raw_text)
            probe = f"global {{\n{raw_text}\n}}" if wrapped else raw_text
            res = adapt_linux_dae_config(probe, opnsense_lan_devs, opnsense_wan_devs)
            if res["changed"]:
                final_text = res["text"]
                if wrapped:
                    sp = _find_global_span(final_text)
                    final_text = final_text[sp[1]:sp[2]].strip("\n")
                updates.append((final_text, row_id))
                items.append({
                    "id": row_id,
                    "name": str(row_name),
                    "changes": res["changes"],
                })

        if apply and updates:
            if backup_fn is not None:
                backup_fn()
            with conn:
                for new_val, row_id in updates:
                    conn.execute(f"UPDATE configs SET {text_col} = ? WHERE id = ?", (new_val, row_id))

        return {
            "status": "migrated" if (apply and updates) else "ok",
            "applied": bool(apply and updates),
            "changed": bool(updates),
            "items": items,
        }
