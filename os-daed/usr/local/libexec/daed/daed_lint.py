#!/usr/bin/env python3
"""Read-only static rule conflict linter and client DoH/DoT bypass detector.

Catches subtle misconfigurations that syntax validation cannot see:
1. DNS / Routing asymmetry (e.g. domain routed via proxy, but DNS hits CN upstream ->
   returns CN CDN IP and gets hijacked into direct by PF <daed_route4>).
2. Shadowed / dead rules placed after an earlier `geosite:cn` match.
3. Overseas App Store subscription & billing split-brain (mix of direct/alidns and
   proxy/googledns across core subscription + auth + payment hosts).
4. LAN clients bypassing transparent DNS via encrypted DoH/DoT endpoints (e.g. dns.google:853/443).
"""

import ipaddress
import json
import re
import sqlite3
import time
from collections import defaultdict
from pathlib import Path

import daed_chinaroute as china
import daed_crosslayer as cross
import daed_policy as policy
from daed_geo_match import Incomplete, Sites, suffixes

CN_DNS_IPS = {
    "223.5.5.5", "223.6.6.6",
    "119.29.29.29", "119.28.28.28",
    "114.114.114.114", "114.114.115.115",
    "180.76.76.76", "1.2.4.8", "210.2.4.8",
}
OVERSEAS_DNS_IPS = {
    "8.8.8.8", "8.8.4.4",
    "1.1.1.1", "1.0.0.1",
    "9.9.9.9", "149.112.112.112",
    "208.67.222.222", "208.67.220.220",
}
DOH_DOT_HOSTS = {
    "dns.google", "dns.google.com", "8888.google",
    "cloudflare-dns.com", "1dot1dot1dot1.cloudflare-dns.com", "mozilla.cloudflare-dns.com",
    "dns.quad9.net", "dns9.quad9.net",
    "dns.alidns.com", "doh.pub", "dot.pub",
    "dns.adguard-dns.com", "dns.adguard.com",
    "doh.opendns.com", "dns.nextdns.io",
}
DOH_DOT_IPS = {"8.8.8.8", "8.8.4.4", "1.1.1.1", "1.0.0.1", "9.9.9.9", "223.5.5.5", "223.6.6.6"}

APPLE_SUB_PROBE_HOSTS = (
    "finance-app.itunes.apple.com",
    "amp-account.itunes.apple.com",
    "buy.itunes.apple.com",
    "apps.apple.com",
    "gsa.apple.com",
    "payments.apple.com",
)


def classify_dns_upstream(tag, servers):
    """Classify a DNS upstream tag as 'cn', 'overseas', or 'other'."""
    t = (tag or "").strip().lower()
    if t in ("", "asis", "reject", "accept"):
        return "other"
    info = servers.get(tag)
    if info and len(info) >= 4 and info[3] is not None:
        ip_str = str(info[3])
        if ip_str in CN_DNS_IPS:
            return "cn"
        if ip_str in OVERSEAS_DNS_IPS:
            return "overseas"
        try:
            addr = ipaddress.IPv4Address(ip_str)
            if addr.is_private or addr.is_loopback:
                return "cn"
        except ValueError:
            pass
    if any(k in t for k in ("ali", "dnspod", "cn", "china", "local", "domestic", "114", "baidu")):
        return "cn"
    if any(k in t for k in ("google", "cf", "cloudflare", "quad9", "overseas", "proxy", "remote", "foreign", "8888")):
        return "overseas"
    return "other"


def _sample_domain(kind, val):
    v = (val or "").strip().lower().lstrip(".")
    if not v or "." not in v:
        return ""
    if kind == "full":
        return v
    if kind == "suffix":
        return v
    return ""


def _eval_domain_against(decisions, host, sites, *, is_dns=False):
    tails = set(suffixes(host))
    bits = sites.mask(host) if sites is not None else 0
    for dec in decisions:
        ok = True
        for term in dec.terms:
            if term.name == "domain":
                matched = False
                for k, v in term.values:
                    if k == "full":
                        m = (host == v)
                    elif k == "suffix":
                        m = (v in tails)
                    elif k == "keyword":
                        m = (v in host)
                    elif k == "geosite":
                        m = bool(sites is not None and (sites.keys.get(v.lower(), 0) & bits))
                    elif k == "regex":
                        if sites is not None and ("regex", v) in sites.keys:
                            m = bool(sites.keys["regex", v] & bits)
                        else:
                            m = bool(re.search(v, host))
                    else:
                        m = False
                    if m:
                        matched = True
                        break
                res = (not matched) if term.negative else matched
            elif term.name == "qtype" and is_dns:
                m = any(v == 1 for _, v in term.values)
                res = (not m) if term.negative else m
            elif term.name in ("l4proto", "dport", "ipversion") and not is_dns:
                n = {"dport": 443, "l4proto": 0, "ipversion": 0}[term.name]
                m = any(lo <= n < hi for _, (lo, hi) in term.values)
                res = (not m) if term.negative else m
            elif term.name in ("dip", "pname"):
                # Cannot statically satisfy an IP-only or process-only positive rule with a domain sample.
                res = bool(term.negative)
            else:
                res = False
            if not res:
                ok = False
                break
        if ok:
            return dec
    return None


def _is_direct_outbound(target):
    return (target or "").strip().lower() in ("direct", "must_direct")


def _is_proxy_outbound(target):
    t = (target or "").strip().lower()
    return bool(t) and t not in ("direct", "must_direct", "block")


def audit_rules(db_path, env=None, *, geosite_path=None):
    """Run read-only static rule conflict checks on the active daed.db profile."""
    env = env or {}
    findings = []
    stats = {
        "dns_rules": 0,
        "route_rules": 0,
        "warnings": 0,
        "infos": 0,
        "china_bypass_active": policy.linked(env),
    }
    if not db_path or not Path(db_path).is_file():
        return {"status": "unavailable", "error": "daed.db unavailable", "findings": [], "stats": stats}

    try:
        route_text, dns_text, grp_tuple, _ = cross.selected(Path(db_path))
        groups = set(grp_tuple)
        servers, dns_req, _ = cross.parse_dns(dns_text)
        route_decs = cross.parse_routes(route_text, groups)
    except (Incomplete, sqlite3.Error, OSError, ValueError) as exc:
        return {"status": "unavailable", "error": str(exc), "findings": [], "stats": stats}

    stats["dns_rules"] = len(dns_req)
    stats["route_rules"] = len(route_decs)

    tags = {"cn", "apple", "apple-cn"}
    regexes = set()
    for dec in (*dns_req, *route_decs):
        for term in dec.terms:
            for k, v in term.values:
                if k == "geosite":
                    tags.add(v.lower())
                elif k == "regex":
                    regexes.add(v)

    gs_path = Path(geosite_path) if geosite_path else china.GEO.with_name("geosite.dat")
    sites = None
    if gs_path.is_file():
        try:
            sites = Sites(gs_path, tags, regexes)
        except (Incomplete, OSError, ValueError):
            sites = None

    def add_finding(code, severity, summary, detail, line=0, domains=()):
        findings.append({
            "code": code,
            "severity": severity,
            "summary": summary,
            "detail": detail,
            "line": int(line or 0),
            "domains": list(domains[:8]),
        })

    # 1. Detect shadowed rules placed AFTER `domain(geosite:cn) -> direct` (routing) or `qname(geosite:cn)` (DNS)
    cn_route_idx = None
    cn_route_line = 0
    for idx, dec in enumerate(route_decs):
        if _is_direct_outbound(dec.target) and len(dec.terms) == 1 and dec.terms[0].name == "domain" and not dec.terms[0].negative:
            if any(k == "geosite" and v.lower() == "cn" for k, v in dec.terms[0].values):
                cn_route_idx = idx
                cn_route_line = dec.line
                break

    if cn_route_idx is not None and sites is not None and "cn" in sites.keys:
        cn_mask = sites.keys["cn"]
        for dec in route_decs[cn_route_idx + 1:]:
            if not _is_proxy_outbound(dec.target):
                continue
            shadowed = []
            for term in dec.terms:
                if term.name != "domain" or term.negative:
                    continue
                for k, v in term.values:
                    sample = _sample_domain(k, v)
                    if sample and (sites.mask(sample) & cn_mask):
                        shadowed.append(sample)
            if shadowed:
                add_finding(
                    "shadowed_by_geosite_cn",
                    "warn",
                    f"路由第 {dec.line} 行（→ {dec.target}）有 {len(shadowed)} 个域名被前置 geosite:cn 遮蔽",
                    f"前置第 {cn_route_line} 行 domain(geosite:cn) -> direct 已包含 {', '.join(shadowed[:4])}，后续代理规则永远不会命中。",
                    line=dec.line,
                    domains=shadowed,
                )

    cn_dns_idx = None
    cn_dns_line = 0
    for idx, dec in enumerate(dns_req):
        if classify_dns_upstream(dec.target, servers) == "cn" and len(dec.terms) == 1 and dec.terms[0].name == "domain" and not dec.terms[0].negative:
            if any(k == "geosite" and v.lower() == "cn" for k, v in dec.terms[0].values):
                cn_dns_idx = idx
                cn_dns_line = dec.line
                break

    if cn_dns_idx is not None and sites is not None and "cn" in sites.keys:
        cn_mask = sites.keys["cn"]
        for dec in dns_req[cn_dns_idx + 1:]:
            if classify_dns_upstream(dec.target, servers) != "overseas":
                continue
            shadowed = []
            for term in dec.terms:
                if term.name != "domain" or term.negative:
                    continue
                for k, v in term.values:
                    sample = _sample_domain(k, v)
                    if sample and (sites.mask(sample) & cn_mask):
                        shadowed.append(sample)
            if shadowed:
                add_finding(
                    "dns_shadowed_by_geosite_cn",
                    "warn",
                    f"DNS 第 {dec.line} 行（→ {dec.target}）有 {len(shadowed)} 个域名被前置 geosite:cn 截胡",
                    f"前置第 {cn_dns_line} 行 qname(geosite:cn) -> {dns_req[cn_dns_idx].target} 会先截获 {', '.join(shadowed[:4])}。",
                    line=dec.line,
                    domains=shadowed,
                )

    # 2. Detect DNS / Routing asymmetry (proxy route but CN DNS upstream)
    proxy_cn_dns_hits = defaultdict(list)
    seen_hosts = set()
    for dec in route_decs:
        if not _is_proxy_outbound(dec.target):
            continue
        # Only inspect domain-based rules (skip UDP/443 block or IP rules)
        if any(t.name in ("l4proto", "dport", "dip", "pname") for t in dec.terms):
            continue
        for term in dec.terms:
            if term.name != "domain" or term.negative:
                continue
            for k, v in term.values:
                sample = _sample_domain(k, v)
                if not sample or sample in seen_hosts:
                    continue
                seen_hosts.add(sample)
                # Confirm this rule is actually the effective winner for `sample`
                eff_r = _eval_domain_against(route_decs, sample, sites, is_dns=False)
                if not eff_r or eff_r.line != dec.line:
                    continue
                eff_d = _eval_domain_against(dns_req, sample, sites, is_dns=True)
                if eff_d and classify_dns_upstream(eff_d.target, servers) == "cn":
                    proxy_cn_dns_hits[(dec.line, dec.target, eff_d.target)].append(sample)

    for (rline, outbound, upstream), doms in sorted(proxy_cn_dns_hits.items()):
        extra = "；当前启用 ChinaRoute 时，国内解析 IP 会直接命中 PF <daed_route4> 被内核直连旁路截胡。" if stats["china_bypass_active"] else "；可能返回国内边缘节点导致代理出口绕远。"
        add_finding(
            "dns_routing_asymmetry",
            "warn",
            f"DNS 与路由不对称：第 {rline} 行走 {outbound}，但 DNS 落入国内上游 {upstream}",
            f"受影响域名（{len(doms)} 个）：{', '.join(doms[:5])}{extra}",
            line=rline,
            domains=doms,
        )

    # 3. Overseas Apple App Store subscription & billing split-brain check
    apple_direct = []
    apple_proxy = []
    apple_cn_dns = []
    apple_overseas_dns = []
    for host in APPLE_SUB_PROBE_HOSTS:
        eff_r = _eval_domain_against(route_decs, host, sites, is_dns=False)
        eff_d = _eval_domain_against(dns_req, host, sites, is_dns=True)
        if eff_r:
            if _is_direct_outbound(eff_r.target):
                apple_direct.append(host)
            elif _is_proxy_outbound(eff_r.target):
                apple_proxy.append(host)
        if eff_d:
            uk = classify_dns_upstream(eff_d.target, servers)
            if uk == "cn":
                apple_cn_dns.append(host)
            elif uk == "overseas":
                apple_overseas_dns.append(host)

    if apple_direct and apple_proxy:
        add_finding(
            "apple_subscription_split",
            "warn",
            "Apple 订阅与支付链路存在跨区撕裂（部分直连、部分代理）",
            f"直连：{', '.join(apple_direct)}；代理：{', '.join(apple_proxy)}。登录外区 App Store 时可能导致「设置 → 订阅」点击无响应，建议统一出口与 DNS。",
            domains=apple_direct + apple_proxy,
        )
    elif apple_cn_dns and apple_overseas_dns:
        add_finding(
            "apple_subscription_dns_split",
            "warn",
            "Apple 订阅核心域名 DNS 上游分裂（国内与海外混杂）",
            f"国内 DNS：{', '.join(apple_cn_dns)}；海外 DNS：{', '.join(apple_overseas_dns)}。建议将外区订阅/鉴权/支付 DNS 统一至同一上游。",
            domains=apple_cn_dns + apple_overseas_dns,
        )

    # Check APNs courier.push.apple.com accidentally proxied
    apns_r = _eval_domain_against(route_decs, "courier.push.apple.com", sites, is_dns=False)
    if apns_r and _is_proxy_outbound(apns_r.target):
        add_finding(
            "apple_push_proxied",
            "info",
            f"Apple 推送服务 courier.push.apple.com 当前走代理（{apns_r.target}）",
            "建议在直连清单中使用 suffix:push.apple.com 替代单独的 courier2.push.apple.com，可减少推送重连抖动。",
            line=apns_r.line,
            domains=["courier.push.apple.com"],
        )

    stats["warnings"] = sum(1 for f in findings if f["severity"] == "warn")
    stats["infos"] = sum(1 for f in findings if f["severity"] == "info")
    return {
        "status": "ok",
        "ok": stats["warnings"] == 0,
        "findings": findings,
        "stats": stats,
    }


def detect_client_doh_dot(log_dir=Path("/usr/local/etc/daed/logs"), *, window_sec=3600, now_ts=None, max_lines=800):
    """Read-only scan of recent DAED flow logs for LAN clients using DoH/DoT endpoints."""
    p = Path(log_dir)
    if not p.is_dir():
        return {"status": "idle", "clients": [], "count": 0, "window_sec": int(window_sec)}
    now = float(now_ts if now_ts is not None else time.time())
    cutoff = now - max(60, int(window_sec))

    files = sorted(
        (fp for fp in p.glob("*.jsonl") if fp.is_file()),
        key=lambda fp: fp.stat().st_mtime,
    )[-2:]

    per_client = defaultdict(lambda: {"endpoints": defaultdict(int), "total": 0, "last_ts": ""})
    lines_read = 0
    for fp in reversed(files):
        try:
            raw_lines = fp.read_text(encoding="utf-8", errors="ignore").splitlines()
        except OSError:
            continue
        for raw in reversed(raw_lines):
            if lines_read >= max_lines:
                break
            lines_read += 1
            if not raw.startswith("{"):
                continue
            try:
                obj = json.loads(raw)
            except ValueError:
                continue
            ts_str = str(obj.get("ts") or "")
            if ts_str and len(ts_str) >= 19:
                try:
                    t_epoch = time.mktime(time.strptime(ts_str[:19], "%Y-%m-%dT%H:%M:%S"))
                    if t_epoch < cutoff:
                        continue
                except ValueError:
                    pass
            msg = str(obj.get("message") or "")
            m_src = re.match(r"^(\d{1,3}(?:\.\d{1,3}){3}):\d+\s+<->", msg)
            if not m_src:
                continue
            src_ip = m_src.group(1)
            fields = obj.get("fields") or {}
            sni = str(fields.get("sniffed") or "").strip().lower()
            dst_raw = str(fields.get("ip") or "")
            dst_ip, _, dst_port = dst_raw.rpartition(":")
            if not dst_port.isdigit():
                continue
            port_num = int(dst_port)
            is_doh = (sni in DOH_DOT_HOSTS and port_num in (443, 853))
            is_dot_ip = (port_num == 853 and dst_ip in DOH_DOT_IPS)
            if not (is_doh or is_dot_ip):
                continue
            ep = f"{sni or dst_ip}:{port_num}"
            entry = per_client[src_ip]
            entry["endpoints"][ep] += 1
            entry["total"] += 1
            if not entry["last_ts"]:
                entry["last_ts"] = ts_str[11:19] if len(ts_str) >= 19 else ts_str

    clients = []
    for ip, info in sorted(per_client.items(), key=lambda kv: (-kv[1]["total"], kv[0])):
        eps = [f"{k} (×{v})" for k, v in sorted(info["endpoints"].items(), key=lambda kv: -kv[1])[:4]]
        clients.append({
            "ip": ip,
            "hits": info["total"],
            "endpoints": eps,
            "last_seen": info["last_ts"],
        })
    return {
        "status": "ok",
        "clients": clients,
        "count": len(clients),
        "window_sec": int(window_sec),
    }
