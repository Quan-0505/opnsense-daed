"""Read-only, bounded cross-check of saved routing, DNS, geo assets and live PF.

The UI does not look up user domain names. It models a managed IPv4 LAN client
with a recognized hostname, no remote process name, and TCP/UDP port 443.
External acceptance tests can supply actual A answers for the fixed fixtures.
Only public fixture indices, line numbers, enums and aggregates may leave here.
"""
from collections import Counter
from contextlib import closing
from dataclasses import dataclass
import hashlib
import ipaddress
import json
from pathlib import Path
import re
import sqlite3
import time
from urllib.parse import urlsplit

import daed_chinaroute as china
import daed_rule_audit as rules
from daed_geo_match import Incomplete, Partition, Sites, geo_ranges, suffixes

PUBLIC = ("www.baidu.com", "www.qq.com", "www.google.com", "www.youtube.com",
          "chatgpt.com", "github.com", "telegram.org", "api.telegram.org",
          "kimi.ai", "minimax.io", "moonshot.ai", "qoder.com", "qwen.ai", "qwenlm.ai")
REPORT = Path("/var/run/daed/cross-acceptance.json")
VERSION = 6
MAX_EXAMPLES = 768
PROTOCOLS = ("tcp", "udp")
ROLES = ("direct", "block", "proxy", "ai", "tg", "group")
DNS_OPTIONS = {"request": ("asis", "reject"), "response": ("accept", "reject")}
QTYPE = {"A": 1, "AAAA": 28, "CNAME": 5, "MX": 15, "NS": 2, "PTR": 12, "TXT": 16,
         "SRV": 33, "HTTPS": 65, "SVCB": 64, "ANY": 255, "SOA": 6, "CAA": 257}


@dataclass(frozen=True)
class Decision:
    line: int
    terms: tuple
    target: str


def _dns_term(tokens, stage):
    prefix = tokens[0]
    negative = prefix.startswith("!")
    if prefix == "!":
        tokens = tokens[1:]
        prefix = tokens[0]
    name = prefix.removeprefix("!")
    if name not in ("qname", "qtype") and not (stage == "response" and name in ("ip", "upstream")):
        raise Incomplete("dnsSyntax")
    items = []
    for k, v in rules._params(tokens[1:]):
        if name in ("qname", "ip"):
            atom = rules._atom("domain" if name == "qname" else "dip", k, v)
        elif k:
            raise Incomplete("dnsSyntax")
        elif name == "upstream":
            atom = "server", v
        else:
            value = int(v) if v.isdecimal() else QTYPE.get(v.upper())
            if value is None or not (0 <= value <= 65535):
                raise Incomplete("dnsSyntax")
            atom = "type", value
        items.append(atom)
    if not items:
        raise Incomplete("dnsSyntax")
    return rules.Term({"ip": "dip", "qname": "domain"}.get(name, name), negative, tuple(items))


def _dns_rule(line, tokens, stage):
    cut = tokens.index("->")
    if cut+2 != len(tokens):
        raise Incomplete("dnsSyntax")
    terms = []
    start = 0
    for i in range(cut+1):
        if tokens[i] in ("&&", "->"):
            terms.append(_dns_term(tokens[start:i], stage))
            start = i+1
    if not 1 <= len(terms) <= 32:
        raise Incomplete("limit")
    return Decision(line, tuple(terms), rules._value(tokens[-1]))


def parse_dns(text):
    """Unsupported clauses stop the inference, never turn into a wildcard."""
    stack, seen, servers, defaults = [], set(), {}, {}
    chain = {k: [] for k in DNS_OPTIONS}
    parents = {"dns": ("",), "upstream": ("dns", ""), "routing": ("dns", ""),
               "request": ("routing",), "response": ("routing",)}
    for line, _, tokens in rules._statements(text):
        stage = stack[-1] if stack else ""
        if tokens == ["}"] and stack:
            stack.pop()
        elif len(tokens) == 2 and tokens[1] == "{":
            name = tokens[0]
            if stage not in parents.get(name, ()) or name in seen:
                raise Incomplete("dnsSyntax")
            seen.add(name)
            stack.append(name)
        elif stage == "upstream" and len(tokens) == 3 and tokens[1] == ":":
            tag = rules._value(tokens[0])
            if tag in servers or tag in ("reject", "accept", "asis") or len(servers) >= 64:
                raise Incomplete("dnsServers")
            u = urlsplit(rules._value(tokens[2]))
            if not u.hostname or u.scheme not in ("udp", "tcp", "udp+tcp", "tcp+udp",
                                                    "tls", "https", "quic", "h3", "http3"):
                raise Incomplete("dnsServers")
            if u.port == 0:
                raise Incomplete("dnsServers")
            try:
                addr = ipaddress.ip_address(u.hostname)
            except ValueError:
                addr = None
            servers[tag] = (len(servers)+1, line, u.scheme, addr)
        elif stage in chain:
            if len(tokens) == 3 and tokens[:2] == ["fallback", ":"]:
                if stage in defaults:
                    raise Incomplete("dnsSyntax")
                defaults[stage] = Decision(line, (), rules._value(tokens[2]))
            elif len(chain[stage]) < 128:
                chain[stage].append(_dns_rule(line, tokens, stage))
            else:
                raise Incomplete("limit")
        else:
            raise Incomplete("dnsSyntax")
    if stack or not seen:
        raise Incomplete("dnsSyntax")
    for stage, allowed in DNS_OPTIONS.items():
        chain[stage].append(defaults.get(stage, Decision(0, (), allowed[0])))
        for rule in chain[stage]:
            if rule.target not in servers and rule.target not in allowed:
                raise Incomplete("dnsServers")
            for term in rule.terms:
                if term.name == "upstream" and any(v != "asis" and v not in servers for _, v in term.values):
                    raise Incomplete("dnsServers")
    return servers, chain["request"], chain["response"]


def parse_routes(text, groups):
    if rules.analyze(text)["status"] != "ok":
        raise Incomplete("routing")
    route, fallback = [], None
    for start, end, tokens in rules._statements(text):
        if tokens in (["routing", "{"], ["}"]):
            continue
        if tokens[:2] == ["fallback", ":"]:
            fallback = Decision(start, (), rules._outbound(tokens[2:])[0])
        else:
            row = rules._parse(start, end, tokens)
            route.append(Decision(start, row.terms, row.action[0]))
    if not fallback:
        raise Incomplete("routing")
    route.append(fallback)
    for item in route:
        if item.target not in ("direct", "block") and item.target not in groups:
            raise Incomplete("group")
        if any(t.name not in ("domain", "dip", "dport", "pname", "ipversion", "l4proto") for t in item.terms):
            raise Incomplete("source")
    return route


def selected(db):
    with closing(sqlite3.connect(db.as_uri()+"?mode=ro", uri=True, timeout=1)) as conn:
        conn.execute("BEGIN")
        def read(table, column):
            query = (f'SELECT CASE WHEN length(CAST("{column}" AS BLOB)) <= ? THEN "{column}" END '
                     f'FROM {table} WHERE selected=1 LIMIT 2')
            rows = conn.execute(query, (rules.MAX_BYTES,)).fetchall()
            if len(rows) != 1 or not isinstance(rows[0][0], str) or "\0" in rows[0][0]:
                raise Incomplete("selection")
            return rows[0][0]
        routing, dns = read("routings", "routing"), read("dns", "dns")
        config_hash = hashlib.sha256(read("configs", "global").encode()).hexdigest()
        names = conn.execute("SELECT name FROM groups ORDER BY name LIMIT 1025").fetchall()
        if len(names) > 1024:
            raise Incomplete("limit")
        return routing, dns, tuple(n for n, in names), config_hash


def role(name):
    return name if name in ROLES else "group"


def _state(path):
    info = path.stat()
    return info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns


class Analysis:
    def __init__(self, profile, alias, base, live, hijack, site_path, ip_path):
        self.route = parse_routes(profile[0], profile[2])
        self.servers, self.request, self.response = parse_dns(profile[1])
        self.hijack = hijack
        self.singletons, tags, codes, patterns, numbers = set(), set(), {"cn", "private"}, set(), set()
        self.terms = [term for rows in (self.route, self.request, self.response)
                      for row in rows for term in row.terms]
        self.cost = sum(len(term.values) for term in self.terms)
        if self.cost > 8192:
            raise Incomplete("limit")
        for term in self.terms:
            for k, v in term.values:
                if k == "geosite":
                    tags.add(v.lower())
                elif k == "geoip":
                    codes.add(v.lower())
                elif k == "regex":
                    patterns.add(v)
                elif k == "ext":
                    raise Incomplete("external")
                elif k == "range" and term.name == "dip":
                    numbers.add(v)
                elif k in ("full", "suffix"):
                    if not v.startswith("."):
                        self.singletons.add(v)
                    if k == "suffix":
                        self.singletons.add("audit."+v.removeprefix("."))
        self.sites = Sites(site_path, tags, patterns)
        self.geo, self.ip_digest = geo_ranges(ip_path, codes, alias)
        flags = {"pf": live, "base": base, **{("geoip", k): v for k, v in self.geo.items()}}
        flags.update({("range", k): [k] for k in numbers})
        self.ip = Partition(flags)
        self.pf = self.ip.slots["pf"]
        self.base = self.ip.slots["base"]
        self.cn = self.ip.slots[("geoip", "cn")]
        self.private = self.ip.slots[("geoip", "private")]
        self.tg = self.ip.slots.get(("geoip", "telegram"), 0)
        self.limit = 8_000_000

    def domain(self, name):
        bits = self.sites.mask(name)
        tails = set(suffixes(name))
        result = {}
        for term in self.terms:
            if term.name != "domain":
                continue
            def test(k, v):
                if k == "geosite":
                    return self.sites.keys[v.lower()] & bits
                if k == "regex":
                    return self.sites.keys[k, v] & bits
                if k == "suffix":
                    return v in tails
                if k == "full":
                    return name == v
                if k == "keyword":
                    return v in name
                raise Incomplete("domain")
            result[term] = any(test(k, v) for k, v in term.values) != term.negative
        return bits, result

    def matches(self, term, domain, masks, proto, upstream, qtype):
        self.limit -= len(term.values) * max(1, len(masks) if term.name == "dip" else 1)
        if self.limit < 0:
            raise Incomplete("limit")
        name = term.name
        if name == "domain":
            return domain[term]
        if name == "dip":
            hit = any(self.ip.slots[k, v.lower() if k == "geoip" else v] & mask
                      for k, v in term.values for mask in masks)
        elif name in ("qtype", "upstream"):
            hit = any(v == (qtype if name == "qtype" else upstream) for _, v in term.values)
        elif name == "pname":
            hit = False  # A forwarded LAN packet has no remote process metadata.
        elif name in ("dport", "l4proto", "ipversion"):
            n = {"dport": 443, "l4proto": int(proto == "udp"), "ipversion": 0}[name]
            hit = any(lo <= n < hi for _, (lo, hi) in term.values)
        else:
            raise Incomplete("clause")
        return hit != term.negative

    def choose(self, rows, domain, masks=(), proto="tcp", upstream=None, qtype=1, trace=None):
        self.limit -= len(rows) + (self.cost if trace is not None else 0)
        if self.limit < 0:
            raise Incomplete("limit")
        winner = None
        for row in rows:
            yes = all(self.matches(t, domain, masks, proto, upstream, qtype) for t in row.terms)
            if trace is not None:
                trace.append(int(yes))
            if yes and winner is None:
                winner = row
                if trace is None:
                    break
        if winner is None:
            raise Incomplete("fallback")
        return winner

    def resolver(self, name):
        if name in self.servers:
            return self.servers[name][0]
        return 0 if name == "asis" else -1

    def examples(self):
        """Finite witnesses, including intersections of literal GeoSite selectors."""
        names = dict.fromkeys(PUBLIC)
        names.update(dict.fromkeys(sorted(self.singletons)))
        cn = self.sites.keys.get("cn", 0)
        seen = conflicts = 0
        truncated = False
        for values in (self.sites.full, self.sites.ends):
            for raw, bit in values.items():
                host = "audit"+raw if raw.startswith(".") else raw
                if not host.isascii() or not 0 < len(host) <= 253:
                    continue
                if bit & ~seen:
                    names[host] = None
                    seen |= bit
                if not cn:
                    continue
                both = bit | self.sites.full.get(host, 0)
                for tail in suffixes(host):
                    both |= self.sites.ends.get(tail, 0)
                if both & cn and both & ~cn:
                    conflicts += 1
                    if len(names) < MAX_EXAMPLES:
                        names[host] = None
                    elif host not in names:
                        truncated = True
        return list(names)[:MAX_EXAMPLES], conflicts, truncated or len(names) > MAX_EXAMPLES

    def _dest(self, target):
        if target is None or target.version != 4:
            return "host" if target is None else "ipv6"
        mask = self.ip.at(target)
        return "private" if mask & self.private else "cn" if mask & self.cn else "outside"

    def _redirect(self, domain, masks, server):
        """A redirect may get new addresses. Only unconditional loops are certain."""
        visited = set()
        depends_on_ip = False
        while server not in visited and len(visited) <= 64:
            visited.add(server)
            for row in self.response:
                depends_on_ip |= any(t.name == "dip" for t in row.terms)
                if all(self.matches(t, domain, masks, "tcp", server, 1) for t in row.terms):
                    if row.target in ("accept", "reject"):
                        if len(visited) > 1:
                            return "redirect"
                        return row.target
                    server = row.target
                    break
        return "possibleLoop" if depends_on_ip else "loop"

    def summary(self):
        names, overlaps, truncated = self.examples()
        cases, hints, positions = [], Counter(), Counter()
        # A class is a truth vector for all destination-IP tests, including
        # private, cn, Telegram, explicit prefixes, base, and the live PF table.
        keys = list(self.ip.sizes)
        if len(names) * len(keys) * max(1, self.cost) > 3_000_000:
            raise Incomplete("limit")
        window = 0 if 0 in keys else None
        literal = self.sites.keys.get("cn", 0)
        reached = set()
        for i, name in enumerate(names):
            bits, domain = self.domain(name)
            dns = self.choose(self.request, domain)
            dns6 = self.choose(self.request, domain, qtype=28)
            reached.add(dns.line)
            resolver = self.resolver(dns.target)
            if dns6.target != dns.target:
                hints["family"] += 1
            if resolver == -1:
                hints["reject"] += 1
            hazards = set()
            example = {"id": i, "dns": dns.line, "server": resolver,
                       "cn": bool(bits & literal), "sites": bits.bit_count()}
            for key in keys:
                if resolver != -1:
                    response = self._redirect(domain, [key], dns.target)
                    if response in ("loop", "possibleLoop", "redirect", "reject"):
                        hazards.add("dnsReject" if response == "reject" else response)
                    if response in ("reject", "loop"):
                        continue
                for proto in PROTOCOLS:
                    row = self.choose(self.route, domain, [key], proto)
                    if key == window:
                        example[proto] = {"line": row.line, "action": role(row.target)}
                    # Model the hypothetical DAED decision even when ordinary
                    # packets would stop at PF. This does not assert reachability.
                    if (resolver != -1 and key & self.pf and not key & self.base
                            and row.target != "direct" and any(t.name == "domain" for t in row.terms)):
                        hazards.add("conditional")
                    if (resolver != -1 and key == window and proto == "tcp" and bits & literal
                            and row.target != "direct"):
                        hazards.add("siteOverride")
                        positions[dns.line, row.line, role(row.target)] += 1
            hints.update(hazards)
            if i < len(PUBLIC):
                example["conditional"] = "conditional" in hazards
                example["loop"] = "loop" in hazards
                cases.append(example)
        tg_overlap = sum(n for k, n in self.ip.sizes.items() if k & self.tg and k & self.pf)
        operators = [{"id": i, "line": l, "type": proto, "area": self._dest(target)}
                     for i, l, proto, target in self.servers.values()]
        return {"status": "ok" if self.hijack and not truncated and window is not None else "partial",
                "dnsManaged": self.hijack, "examples": cases, "nameCount": len(names),
                "overrides": [{"dns": d, "route": r, "action": a, "count": count}
                              for (d, r, a), count in positions.most_common(16)],
                "operators": operators, "matched": len(reached), "request": len(self.request)-1,
                "response": len(self.response)-1, "hints": dict(hints), "truncated": truncated,
                "classes": len(keys), "segments": len(self.ip.bounds)-1,
                "addresses": sum(self.ip.sizes.values()), "telegram": bool(self.tg),
                "telegramOverlap": tg_overlap, "literalOverlap": overlaps,
                "geoSites": sum(isinstance(k, str) for k in self.sites.keys),
                "geoIPs": len(self.geo), "patterns": self.sites.patterns,
                "regex": self.sites.expressions, "scope": "ipv4"}

    def replay(self, rows, proof=None, policies=()):
        """Compare real managed A records with first-match and PF per answer.

        Accept one complete matrix of fixed test cases only. No domain names,
        IP addresses, resolver URLs or arbitrary group names are persisted.
        """
        expected = {(client, i, via) for client in (1, 2) for i in range(len(PUBLIC)) for via in PROTOCOLS}
        if not self.hijack or not isinstance(rows, list) or len(rows) != len(expected):
            raise Incomplete("samples")
        paths = Counter()
        selected = {r["host"]: r for r in policies}
        capture = {addr for r in policies for addr in r["capture"]}
        details = [Counter() for _ in PUBLIC]
        seen = [set() for _ in PUBLIC]
        for row in rows:
            if not isinstance(row, dict) or set(row) != {"client", "id", "via", "a"}:
                raise Incomplete("samples")
            index, values = row["id"], row["a"]
            key = row["client"], index, row["via"]
            if (type(index) is not int or type(row["client"]) is not int or key not in expected or
                    not isinstance(values, list) or not 1 <= len(values) <= 64):
                raise Incomplete("samples")
            expected.remove(key)
            record = details[index]
            policy = selected.get(PUBLIC[index])
            selection = (1 if policy["mode"] == "direct" else 2) if policy else 0
            group = policy["group"] if policy else None
            group_id = ROLES.index(role(group)) if group else 0
            answers = []
            for ip in sorted(set(values)):
                if not isinstance(ip, str):
                    raise Incomplete("samples")
                addr = ipaddress.IPv4Address(ip)
                if not addr.is_global or addr.is_multicast:
                    record["nonPublic"] += 1
                mask = self.ip.at(ip)
                if ip not in seen[index]:
                    seen[index].add(ip)
                    record["unique"] += 1
                    record["uniquePF"] += int(bool(mask & self.pf) and ip not in capture)
                    record["uniqueCN"] += int(bool(mask & self.cn))
                answers.append(mask)
            record["requests"] += 1
            _, domain = self.domain(PUBLIC[index])
            req, resp = [], []
            dns = self.choose(self.request, domain, trace=req)
            result = self.choose(self.response, domain, answers, upstream=dns.target, trace=resp)
            if dns.target == "reject" or result.target == "reject":
                record["rejected"] += 1
            elif result.target != "accept":
                record["redirect"] += 1
            for ip, mask in zip(sorted(set(values)), answers):
                focused = ip in capture
                known = bool(policy and ip in policy["known"])
                bypass = bool(mask & self.pf) and not focused
                if focused and (not mask & self.pf or mask & self.base):
                    raise Incomplete("changed")
                record["answers"] += 1
                record["cn"] += int(bool(mask & self.cn))
                record["bypass"] += int(bypass)
                record["base"] += int(bool(mask & self.base))
                for proto in PROTOCOLS:
                    route = []
                    hit = self.choose(self.route, domain, [mask], proto, trace=route)
                    target = role(hit.target)
                    # Preserve the original first match in the proof. The
                    # public receipt describes effective paths at this epoch.
                    effective = target
                    exact = bool(group and hit.target == group)
                    fallback = bool(known and focused and selection == 2 and target == "direct"
                                    and policy["fallback"] and self.choose(
                                        self.route, domain, [mask & ~self.cn], proto).target == group)
                    if fallback:
                        effective = role(group)
                    elif known and exact:
                        if selection == 1:
                            effective = "direct"
                    elif focused and target not in ("direct", "block"):
                        effective = "direct"
                    path = "pf" if bypass else effective
                    record[proto+"Bypass"] += int(bypass and effective != "direct")
                    record[proto+"_"+path] += 1
                    paths[index, PROTOCOLS.index(proto), hit.line, ROLES.index(effective), int(bypass)] += 1
                    if len(paths) > 512:
                        raise Incomplete("limit")
                    if proof is not None:
                        # Only Boolean match vectors, selected row indices and
                        # membership bits. No addresses, rule words or groups.
                        proof.append([req, self.request.index(dns), resp, self.response.index(result),
                                      route, self.route.index(hit), int(bool(mask & self.pf)),
                                      ROLES.index(target), (ROLES+("pf",)).index(path), index,
                                      PROTOCOLS.index(proto), int(bool(mask & self.cn)),
                                      int(bool(mask & self.base)), hit.line, selection, int(known), int(focused),
                                      group_id, int(exact), int(fallback)])
        return {"requests": len(rows), "clients": 2, "detail": [dict(d) for d in details],
                "paths": [[*case, count] for case, count in sorted(paths.items())],
                "totals": dict(sum(details, Counter()))}


def signature(values):
    return hashlib.sha256(json.dumps(values, separators=(",", ":"), sort_keys=True).encode()).hexdigest()


def valid_paths(paths, detail):
    """Reconcile per-line counts with each site's protocol and bypass totals."""
    if not isinstance(paths, list) or len(paths) > 512:
        return False
    found = [Counter() for _ in detail]
    for item in paths:
        if not isinstance(item, list) or len(item) != 6 or any(type(n) is not int for n in item):
            return False
        site, udp, line, result, pf, count = item
        if (not 0 <= site < len(detail) or udp not in (0, 1) or pf not in (0, 1)
                or not 1 <= line <= rules.MAX_BYTES or not 0 <= result < len(ROLES) or not 1 <= count <= 256):
            return False
        proto = PROTOCOLS[udp]
        found[site][proto+"_"+("pf" if pf else ROLES[result])] += count
        if pf and ROLES[result] != "direct":
            found[site][proto+"Bypass"] += count
    return all(counts == Counter({k: v for k, v in row.items() if k.startswith(PROTOCOLS)})
               for counts, row in zip(found, detail))


def last_samples(key, path):
    if not path.is_file() or path.is_symlink():
        return None
    try:
        if path.stat().st_size > 32768:
            return None
        item = json.loads(path.read_bytes())
        if (not isinstance(item, dict) or item.get("version") != VERSION or
                type(item.get("checked")) is not int or item["checked"] > time.time()+30 or
                item.pop("digest", None) != signature(item)):
            return None
        if item.get("key") != key:
            return {"status": "changed"}
        if time.time()-item["checked"] > 86400:
            return {"status": "expired", "checked": item["checked"]}
        allowed = {"answers", "cn", "nonPublic", "rejected", "redirect", "base", "requests", "bypass",
                   "unique", "uniquePF", "uniqueCN"}
        allowed.update(p+"_"+r for p in PROTOCOLS for r in ROLES+("pf",))
        allowed.update(p+"Bypass" for p in PROTOCOLS)
        detail = item["detail"]
        if not isinstance(detail, list) or len(detail) != len(PUBLIC):
            return None
        totals = Counter()
        for row in detail:
            if (not isinstance(row, dict) or row.get("requests") != 4 or not set(row) <= allowed
                    or any(type(x) is not int or not 0 <= x <= 256 for x in row.values())
                    or not 4 <= row.get("answers", 0) <= 256
                    or max(row.get(k, 0) for k in ("nonPublic", "base", "bypass", "cn")) > row["answers"]
                    or row.get("rejected", 0) + row.get("redirect", 0) > 4
                    or not 1 <= row.get("unique", 0) <= row["answers"]
                    or not 0 <= row.get("uniqueCN", -1) <= min(row["unique"], row.get("cn", 0))
                    or not 0 <= row.get("uniquePF", -1) <= min(row["unique"], row.get("bypass", 0))
                    or any(row.get(p+"Bypass", 0) > row.get("bypass", 0) for p in PROTOCOLS)
                    or any(row.get(p+"_pf", 0) != row.get("bypass", 0) for p in PROTOCOLS)):
                return None
            if any(sum(row.get(p+"_"+r, 0) for r in ROLES+("pf",)) != row["answers"] for p in PROTOCOLS):
                return None
            totals.update(row)
        totals = +totals  # Match Counter addition in replay, which drops zero counts.
        if (dict(totals) != item.get("totals") or item.get("clients") != 2
                or item.get("requests") != totals["requests"] or not valid_paths(item.get("paths"), detail)):
            return None
        checked = item.get("kernelAddresses", 0)
        if type(checked) is not int or not 0 <= checked <= min(512, totals["unique"]):
            return None
        return {"status": "sample", "checked": item["checked"], "detail": detail, "totals": dict(totals),
                "paths": item["paths"], "kernelAddresses": checked}
    except (ValueError, KeyError, TypeError, OSError):
        return None


def inspect(db, view, report=REPORT, *, inputs=None, proof=None, key_only=False):
    """Run after the PF lock has been released. No writes or DNS requests."""
    if not view:
        return {"status": "unavailable", "reason": "unverified"}
    site_path, ip_path = china.GEO.with_name("geosite.dat"), china.GEO
    before = _state(site_path), _state(ip_path)
    profile = selected(db)
    plan = Analysis(profile, view["alias"], view["base"], view["pf"], view["hijack"], site_path, ip_path)
    # An unrelated direct lease cannot affect a fixed public replay. Keep
    # every capture in the key because another site may share its address.
    scope = view
    if view.get("egress"):
        scope = dict(view, egress=[r for r in view["egress"] if r["host"] in PUBLIC or r["capture"]])
    key = signature((VERSION, PUBLIC, profile, scope, plan.sites.digest, plan.ip_digest))
    outcome = plan.summary()
    if (inputs is not None or key_only) and outcome["status"] != "ok":
        raise Incomplete("partial")
    if inputs is not None:
        sampled = plan.replay(inputs, proof, view.get("egress", ()))
    if (before != (_state(site_path), _state(ip_path)) or selected(db) != profile
            or china.core_request(b"?") != bytes.fromhex(view["token"])):
        raise Incomplete("changed")
    if key_only:
        return key
    if inputs is not None:
        receipt = {"key": key, "version": VERSION, "checked": int(time.time()), **sampled}
        return {**receipt, "digest": signature(receipt)}
    for rule in view.get("egress", ()):
        if rule["host"] in PUBLIC:
            outcome["examples"][PUBLIC.index(rule["host"])]["selection"] = role(rule["mode"])
    outcome["sample"] = last_samples(key, report) if outcome["status"] == "ok" else None
    return outcome


def safe_inspect(db, view):
    """A cross-check must never hide the independent address or routing audit."""
    try:
        return inspect(db, view)
    except Incomplete as exc:
        reason = str(exc)
    except (ValueError, OSError, KeyError, IndexError, TypeError, RuntimeError, sqlite3.Error, OverflowError):
        reason = "input"
    return {"status": "unavailable", "reason": reason}
