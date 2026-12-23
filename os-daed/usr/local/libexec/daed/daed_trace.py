#!/usr/bin/env python3
"""Read-only end-to-end route tracer for any domain or IPv4 address.

Answers "why did this site/device go direct or to a specific proxy group?" across 4 layers:
1. Client Interception Scope (observe / include / lan + exclude list)
2. DNS Request Rule & Controlled IPv4 Resolution (A records)
3. PF Kernel Direct Bypass (<daed_route4> / <daed_direct>)
4. Active DAED Routing Rules (geosite / geoip / dip / domain / dport / l4proto)
"""

import ipaddress
import re
import socket
import sqlite3
from pathlib import Path

import daed_chinaroute as china
import daed_crosslayer as cross
import daed_lint as lint_mod
import daed_policy as policy
import daed_rule_audit as rules
from daed_geo_match import Incomplete, Sites, geo_ranges, suffixes

DOMAIN_RE = re.compile(r"^(?=.{1,253}$)(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,63}$")


def normalize_target(raw):
    text = (raw or "").strip().lower()
    if "://" in text:
        text = text.split("://", 1)[1]
    text = text.split("/", 1)[0].split("?", 1)[0]
    if ":" in text and text.count(":") == 1:
        host, maybe_port = text.rsplit(":", 1)
        if maybe_port.isdigit():
            text = host
    text = text.rstrip(".")
    if not text:
        raise ValueError("empty target")
    try:
        ip = str(ipaddress.IPv4Address(text))
        return "ip", ip
    except ValueError:
        pass
    if not DOMAIN_RE.fullmatch(text):
        raise ValueError("target must be a valid domain or IPv4 address")
    return "domain", text


def _eval_client_scope(env, ifaces, client_ip):
    mode = policy.mode_of(env)
    lan_nets = []
    gw_ips = set()
    for item in ifaces:
        cidr = item.get("cidr") or (f"{item['ip']}/{item['subnet']}" if item.get("ip") and item.get("subnet") else "")
        if not cidr:
            continue
        try:
            net = ipaddress.ip_network(cidr, strict=False)
            if net.version == 4:
                lan_nets.append(net)
                gw_ips.add(cidr.split("/", 1)[0])
        except ValueError:
            pass

    if not client_ip:
        if mode == "observe":
            return {"client_ip": "", "mode": mode, "intercepted": False, "reason": "observe_mode"}
        return {"client_ip": "", "mode": mode, "intercepted": True, "reason": "simulated_managed_client"}

    try:
        addr = ipaddress.IPv4Address(client_ip)
    except ValueError:
        raise ValueError("client_ip must be a valid IPv4 address")

    if mode == "observe":
        return {"client_ip": client_ip, "mode": mode, "intercepted": False, "reason": "observe_mode"}

    excludes = _parse_v4_cidrs(env.get("DAED_EXCLUDE_SOURCES", ""))
    for net in excludes:
        if addr in net:
            return {"client_ip": client_ip, "mode": mode, "intercepted": False, "reason": "excluded"}

    if client_ip in gw_ips:
        return {"client_ip": client_ip, "mode": mode, "intercepted": False, "reason": "gateway_ip"}

    if mode == "include":
        includes = _parse_v4_cidrs(env.get("DAED_INCLUDE_SOURCES", ""))
        if any(addr in net for net in includes):
            return {"client_ip": client_ip, "mode": mode, "intercepted": True, "reason": "included"}
        return {"client_ip": client_ip, "mode": mode, "intercepted": False, "reason": "not_in_include_list"}

    if any(addr in net for net in lan_nets):
        return {"client_ip": client_ip, "mode": mode, "intercepted": True, "reason": "managed_lan"}
    return {"client_ip": client_ip, "mode": mode, "intercepted": False, "reason": "outside_managed_lan"}


def _parse_v4_cidrs(raw):
    nets = []
    for token in re.split(r"[\s,;]+", raw or ""):
        token = token.strip()
        if not token:
            continue
        try:
            net = ipaddress.ip_network(token, strict=False)
            if net.version == 4:
                nets.append(net)
        except ValueError:
            pass
    return nets


def _default_resolve_ipv4(host, timeout=3.0):
    old_to = socket.getdefaulttimeout()
    socket.setdefaulttimeout(timeout)
    try:
        infos = socket.getaddrinfo(host, None, socket.AF_INET, socket.SOCK_STREAM)
    except (socket.gaierror, OSError):
        return []
    finally:
        socket.setdefaulttimeout(old_to)
    ips = []
    for info in infos:
        ip = info[4][0]
        if ip not in ips:
            ips.append(ip)
    return ips[:8]


def _match_domain_atom(kind, val, host, sites, site_bits=0, host_tails=()):
    if not host:
        return False
    if kind == "full":
        return host == val
    if kind == "suffix":
        return val in host_tails
    if kind == "keyword":
        return val in host
    if kind == "regex":
        if sites is not None and ("regex", val) in sites.keys:
            return bool(sites.keys["regex", val] & site_bits)
        return bool(re.search(val, host))
    if kind == "geosite":
        if sites is None:
            return False
        mask = sites.keys.get(val.lower(), 0)
        return bool(mask & site_bits)
    return False


def _match_ip_atom(kind, val, ip_str, geoip_sets):
    if not ip_str:
        return False
    try:
        ip_int = int(ipaddress.IPv4Address(ip_str))
    except ValueError:
        return False
    if kind == "range":
        lo, hi = val
        return lo <= ip_int < hi
    if kind == "cidr":
        net = ipaddress.IPv4Network(val, strict=False)
        return int(net.network_address) <= ip_int <= int(net.broadcast_address)
    if kind == "geoip":
        ranges = geoip_sets.get(val.lower())
        if not ranges:
            return False
        lo, hi = 0, len(ranges) - 1
        while lo <= hi:
            mid = (lo + hi) // 2
            a, b = ranges[mid]
            if ip_int < a:
                hi = mid - 1
            elif ip_int >= b:
                lo = mid + 1
            else:
                return True
        return False
    return False


def _match_term(term, *, host, ip_str, proto, port, sites, site_bits, host_tails, geoip_sets, upstream=""):
    name = term.name
    matched = False
    if name == "domain":
        matched = any(_match_domain_atom(k, v, host, sites, site_bits, host_tails) for k, v in term.values)
    elif name == "dip":
        matched = any(_match_ip_atom(k, v, ip_str, geoip_sets) for k, v in term.values)
    elif name in ("dport", "l4proto", "ipversion"):
        n = {"dport": port, "l4proto": int(proto == "udp"), "ipversion": 0}[name]
        matched = any(lo <= n < hi for _, (lo, hi) in term.values)
    elif name == "qtype":
        matched = any(v == 1 for _, v in term.values)
    elif name == "upstream":
        matched = any(v == upstream for _, v in term.values)
    elif name == "pname":
        matched = False
    else:
        return None
    return (not matched) if term.negative else matched


def _choose_rule(decisions, **ctx):
    for dec in decisions:
        ok = True
        for term in dec.terms:
            res = _match_term(term, **ctx)
            if res is None or not res:
                ok = False
                break
        if ok:
            return dec
    return None


def _format_atom(name, kind, val):
    if name == "dip" and kind == "range" and isinstance(val, tuple) and len(val) == 2:
        a, b = val
        start = ipaddress.IPv4Address(a)
        end = ipaddress.IPv4Address(b - 1)
        if a + 1 == b:
            return str(start)
        nets = list(ipaddress.summarize_address_range(start, end))
        return str(nets[0]) if len(nets) == 1 else f"{start}-{end}"
    if name == "dport" and isinstance(val, tuple) and len(val) == 2:
        return str(val[0]) if val[0] + 1 == val[1] else f"{val[0]}-{val[1] - 1}"
    if name == "l4proto" and isinstance(val, tuple) and len(val) == 2:
        return "udp" if val[0] == 1 else "tcp"
    if name == "ipversion" and isinstance(val, tuple):
        return "ipv4" if val[0] == 0 else "ipv6"
    return f"{kind}:{val}" if kind else str(val)


def _format_rule_summary(dec):
    if not dec or not dec.terms:
        return "fallback"
    parts = []
    for term in dec.terms:
        prefix = "!" if term.negative else ""
        vals = ", ".join(_format_atom(term.name, k, v) for k, v in term.values[:3])
        if len(term.values) > 3:
            vals += ", ..."
        parts.append(f"{prefix}{term.name}({vals})")
    return " && ".join(parts)


def trace_target(
    *,
    target,
    env,
    ifaces,
    db_path,
    client_ip="",
    proto="tcp",
    port=443,
    pf_table="daed_direct",
    pf_test_fn=None,
    resolve_fn=None,
    geoip_path=None,
    geosite_path=None,
):
    """Run a 4-layer read-only diagnostic trace for `target` (domain or IPv4)."""
    kind, norm_target = normalize_target(target)
    proto = (proto or "tcp").strip().lower()
    if proto not in ("tcp", "udp"):
        raise ValueError("proto must be tcp or udp")
    port = int(port or 443)
    if not 1 <= port <= 65535:
        raise ValueError("port must be between 1 and 65535")

    scope_step = _eval_client_scope(env, ifaces, (client_ip or "").strip())

    # Load active DNS & Routing config from daed.db
    dns_text, route_text, groups = "", "", set()
    db_error = ""
    if db_path and Path(db_path).is_file():
        try:
            route_text, dns_text, grp_tuple, _ = cross.selected(Path(db_path))
            groups = set(grp_tuple)
        except (Incomplete, sqlite3.Error, OSError, ValueError, KeyError) as exc:
            db_error = str(exc)
    else:
        db_error = "daed.db unavailable"

    # Load GeoSite / GeoIP sets referenced in active rules
    geoip_p = Path(geoip_path) if geoip_path else china.GEO
    geosite_p = Path(geosite_path) if geosite_path else geoip_p.with_name("geosite.dat")

    dns_step = {
        "kind": kind,
        "query": norm_target,
        "resolved_ips": [],
        "dns_hijack": env.get("DAED_DNS_HIJACK", "1") == "1",
        "upstream": "",
        "upstream_kind": "other",
        "host_dns_mismatch": False,
        "rule_line": 0,
        "rule_summary": "",
        "error": "",
    }
    route_decisions = []
    dns_requests = []
    dns_servers = {}
    needed_geosites = set()
    needed_geoips = set()
    needed_regexes = set()

    if dns_text:
        try:
            dns_servers, dns_requests, _ = cross.parse_dns(dns_text)
            for dec in dns_requests:
                for term in dec.terms:
                    for k, v in term.values:
                        if k == "geosite":
                            needed_geosites.add(v.lower())
                        elif k == "geoip":
                            needed_geoips.add(v.lower())
                        elif k == "regex":
                            needed_regexes.add(v)
        except (Incomplete, ValueError) as exc:
            dns_step["error"] = f"dns parse: {exc}"

    route_parse_err = ""
    if route_text:
        try:
            route_decisions = cross.parse_routes(route_text, groups)
            for dec in route_decisions:
                for term in dec.terms:
                    for k, v in term.values:
                        if k == "geosite":
                            needed_geosites.add(v.lower())
                        elif k == "geoip":
                            needed_geoips.add(v.lower())
                        elif k == "regex":
                            needed_regexes.add(v)
        except (Incomplete, ValueError) as exc:
            route_parse_err = f"routing parse: {exc}"

    sites = None
    if (needed_geosites or needed_regexes) and geosite_p.is_file():
        try:
            sites = Sites(geosite_p, needed_geosites, needed_regexes)
        except (Incomplete, OSError, ValueError):
            sites = None

    geoip_sets = {}
    if needed_geoips and geoip_p.is_file():
        try:
            china4_spans = None
            if policy.linked(env):
                try:
                    cached = china.cached()
                    if cached and cached.get("current", {}).get("nets"):
                        china4_spans = china.ipv4(cached["current"]["nets"])
                except (OSError, ValueError, TypeError, KeyError):
                    china4_spans = None
            geoip_sets, _ = geo_ranges(geoip_p, needed_geoips, china4_spans)
        except (Incomplete, OSError, ValueError, TypeError):
            geoip_sets = {}

    host_tails = set(suffixes(norm_target)) if kind == "domain" else set()
    site_bits = sites.mask(norm_target) if (kind == "domain" and sites is not None) else 0

    if kind == "domain":
        if dns_requests:
            dns_hit = _choose_rule(
                dns_requests,
                host=norm_target,
                ip_str="",
                proto="udp",
                port=53,
                sites=sites,
                site_bits=site_bits,
                host_tails=host_tails,
                geoip_sets=geoip_sets,
            )
            if dns_hit:
                dns_step["upstream"] = dns_hit.target
                dns_step["upstream_kind"] = lint_mod.classify_dns_upstream(dns_hit.target, dns_servers)
                dns_step["rule_line"] = dns_hit.line
                dns_step["rule_summary"] = _format_rule_summary(dns_hit)
        resolver = resolve_fn or _default_resolve_ipv4
        ips = resolver(norm_target)
        dns_step["resolved_ips"] = list(ips)
    else:
        ips = [norm_target]
        dns_step["resolved_ips"] = ips

    # Step 3: PF Kernel Bypass Check per resolved IP
    pf_results = []
    for ip in ips:
        bypassed = False
        if pf_test_fn is not None:
            bypassed = bool(pf_test_fn(pf_table, ip))
        pf_results.append({"ip": ip, "pf_bypass": bypassed})

    raw_any_bypassed = any(r["pf_bypass"] for r in pf_results)
    raw_all_bypassed = bool(pf_results) and all(r["pf_bypass"] for r in pf_results)

    # When transparent DNS hijack is enabled and DAED DNS routes this domain to an
    # overseas upstream (e.g. googledns), the router's own local resolver may still
    # return a domestic CDN IP that appears in <daed_route4>. Managed LAN clients
    # will instead receive the overseas IP from DAED DNS and enter TUN normally.
    host_dns_mismatch = bool(
        kind == "domain"
        and dns_step["dns_hijack"]
        and dns_step["upstream_kind"] == "overseas"
        and raw_any_bypassed
    )
    dns_step["host_dns_mismatch"] = host_dns_mismatch

    pf_step = {
        "table": pf_table,
        "any_bypassed": False if host_dns_mismatch else raw_any_bypassed,
        "all_bypassed": False if host_dns_mismatch else raw_all_bypassed,
        "host_dns_bypassed": raw_any_bypassed,
        "ips": pf_results,
    }

    # Step 4: DAED Routing Rule Match (evaluate for domain + primary resolved IP)
    eval_ip = ips[0] if ips else ""
    route_step = {
        "proto": proto,
        "port": port,
        "matched": False,
        "outbound": "",
        "rule_line": 0,
        "rule_summary": "",
        "error": route_parse_err or db_error,
    }
    if route_decisions:
        hit = _choose_rule(
            route_decisions,
            host=norm_target if kind == "domain" else "",
            ip_str=eval_ip,
            proto=proto,
            port=port,
            sites=sites,
            site_bits=site_bits,
            host_tails=host_tails,
            geoip_sets=geoip_sets,
        )
        if hit:
            route_step["matched"] = True
            route_step["outbound"] = hit.target
            route_step["rule_line"] = hit.line
            route_step["rule_summary"] = _format_rule_summary(hit)

    # Synthesize final verdict
    if not scope_step["intercepted"]:
        verdict = "bypass_by_scope"
        verdict_target = "opnsense_gateway"
    elif pf_step["all_bypassed"]:
        verdict = "pf_kernel_direct"
        verdict_target = "direct"
    elif route_step["matched"]:
        verdict = "daed_rule"
        verdict_target = route_step["outbound"]
    else:
        verdict = "unknown"
        verdict_target = ""

    return {
        "status": "ok",
        "target": norm_target,
        "kind": kind,
        "proto": proto,
        "port": port,
        "verdict": verdict,
        "verdict_target": verdict_target,
        "scope": scope_step,
        "dns": dns_step,
        "pf": pf_step,
        "route": route_step,
    }
