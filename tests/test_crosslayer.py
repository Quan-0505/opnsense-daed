"""Offline cross-layer fixtures. No imported databases, live probes or secrets."""
import copy
import ipaddress
import json
from pathlib import Path
import random
import re
import runpy
import subprocess
import sqlite3
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "os-daed/usr/local/libexec/daed"))
import daed_crosslayer as cross
import daed_geo_match as geo
from verification.antt import cross as checker


def varint(n):
    return bytes([n]) if n < 128 else bytes([(n & 127) | 128]) + varint(n >> 7)


def field(i, value):
    if isinstance(value, int):
        return varint(i*8) + varint(value)
    if isinstance(value, str):
        value = value.encode()
    return varint(i*8+2) + varint(len(value)) + value


def group(name, *rows, extra=b""):
    return field(1, field(1, name)+b"".join(field(2, row) for row in rows)+extra)


def domain(kind, value, attr=None):
    return field(1, kind)+field(2, value)+(field(3, field(1, attr)) if attr else b"")


def network(s):
    net = ipaddress.ip_network(s)
    return field(1, net.network_address.packed)+field(2, net.prefixlen)


SITES = (group("cn", domain(2, "baidu.com"), domain(3, "minimax.io", "special")) +
         group("ai", domain(3, "minimax.io"), domain(0, "hello"), domain(1, r"^x\d+\.test$")))
IPS = (group("CN", network("9.9.9.0/24"), network("2001:db8::/32")) +
       group("PRIVATE", network("10.0.0.0/8")) + group("TELEGRAM", network("1.1.1.0/24")))
DNS = """dns {
  upstream {
    local: 'udp://8.8.8.8:53'
    other: 'tls://example.test:853'
  }
  routing {
    request {
      qtype(AAAA) -> reject
      qname(geosite:cn) -> local
      fallback: other
    }
    response {
      upstream(other) && ip(geoip:private) -> reject
      fallback: accept
    }
  }
}"""
ROUTE = """routing {
    pname(test) -> block
    domain(geosite:ai) && l4proto(udp) && dport(443) -> block
    domain(geosite:ai) -> ai
    dip(geoip:telegram) -> tg
    dip(geoip:cn, geoip:private) -> direct
    fallback: proxy
}"""
ALIAS = cross.china.ipv4(["8.8.8.0/24"])
BASE = cross.china.ipv4(["10.0.0.0/8"])
PROFILE = ROUTE, DNS, ("proxy", "ai", "tg"), "hash"
VIEW = {"alias": ALIAS, "base": BASE, "pf": ALIAS+BASE, "sources": {"daed_clients4": ["10.0.0.0/8"]},
        "hijack": True, "token": "abcd"}


def rows():
    return [{"client": client, "id": index, "via": proto, "a": ["8.8.8.8", "8.8.8.8", "1.1.1.1"]}
            for client in (1, 2) for index in range(len(cross.PUBLIC)) for proto in cross.PROTOCOLS]


class CrossLayer(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.directory = Path(temp.name)
        self.site = self.directory/"geosite.dat"
        self.ip = self.directory/"geoip.dat"
        self.site.write_bytes(SITES)
        self.ip.write_bytes(IPS)
        self.report = self.directory/"receipt.json"

    def plan(self, dns=DNS, route=ROUTE, hijack=True):
        return cross.Analysis((route, dns, *PROFILE[2:]), ALIAS, BASE, ALIAS+BASE,
                              hijack, self.site, self.ip)

    def capture(self, **kwargs):
        with patch.object(cross.china, "GEO", self.ip), patch.object(cross, "selected", return_value=PROFILE), \
                patch.object(cross.china, "core_request", return_value=b"\xab\xcd"):
            return cross.inspect(None, VIEW, self.report, **kwargs)

    def test_category_matching_and_attributes(self):
        site = geo.Sites(self.site, {"ai", "cn", "cn@special"})
        ai, cn, special = (site.keys[key] for key in ("ai", "cn", "cn@special"))
        self.assertEqual(site.mask("minimax.io"), ai | cn | special)
        self.assertEqual(site.mask("www.minimax.io"), 0)
        self.assertEqual(site.mask("baidu.com"), cn)
        self.assertEqual(site.mask("www.baidu.com"), cn)
        self.assertEqual(site.mask("notbaidu.com"), 0)
        self.assertEqual(site.mask("x123.test"), ai)
        self.assertEqual(site.mask("helloworld"), ai)
        for tag in ("cn@other", "missing"):
            with self.assertRaises(geo.Incomplete):
                geo.Sites(self.site, {tag})

    def test_unknown_syntax_duplicate_and_malformed_assets(self):
        for pattern in (r"(?=abc)", r"(ab)\1", "a"*513, "(?i)test", "["):
            with self.assertRaises(geo.Incomplete):
                geo.expression(pattern)
        with self.assertRaises(geo.Incomplete):
            geo.accepts(geo.expression("(a+)+b")[1], "a"*128, [20])
        for raw in (SITES + SITES, group("cn", domain(17, "x")), b"\x0a\x80", b""):
            self.site.write_bytes(raw)
            with self.assertRaises((geo.Incomplete, ValueError, RuntimeError)):
                geo.Sites(self.site, {"cn"})
        for raw in (group("cn", network("1.1.1.0/24"), extra=field(3, 1)),
                    group("cn", field(1, b"1")), group("cn", field(1, b"1234")+field(2, 33))):
            self.ip.write_bytes(raw)
            with self.assertRaises(geo.Incomplete):
                geo.geo_ranges(self.ip, {"cn"}, ALIAS)

    def test_bounded_ascii_regular_expressions(self):
        randomizer = random.Random(194)
        for pattern in (r"^x\d+\.test$", "a(b|c)+d", "da{0,3}c", r"[^a-z0-5_]", "a*.*c$",
                        "^(?:a?|b){2,4}$", r"(ab|a)*bc", r"\w{1,2}\d?", "(a|b|c)?$"):
            must, plan = geo.expression(pattern)
            for _ in range(160):
                name = "".join(randomizer.choices("abcdx.2_9", k=randomizer.randint(1, 14)))
                self.assertEqual(bool(re.search(pattern, name)),
                                 must in name and geo.accepts(plan, name, [40000]), (pattern, name))

    def test_cn_only_overrides_ipv4(self):
        spans, _ = geo.geo_ranges(self.ip, {"cn", "private", "telegram"}, ALIAS)
        part = geo.Partition(spans)
        self.assertGreater(spans["cn"][-1][0], geo.V4)
        self.assertEqual(part.at("8.8.8.8"), part.slots["cn"])
        self.assertEqual(part.at("9.9.9.9"), 0)
        self.assertEqual(part.at("10.1.1.1"), part.slots["private"])
        self.assertEqual(part.at("1.1.1.1"), part.slots["telegram"])

    def test_partition_including_highest_address(self):
        rng = random.Random(118)
        for _ in range(25):
            ranges = {k: [(rng.randrange(100), rng.randrange(101, 255)) for _ in range(8)]
                      for k in range(6)}
            ranges[7] = [(geo.V4-2, geo.V4), (geo.V4, geo.V4+1)]
            ranges[8] = [(0, 1), (geo.V4+3, geo.V4+9)]
            part = geo.Partition(ranges)
            self.assertEqual(sum(part.sizes.values()), 2**32)
            for addr in (*range(256), geo.V4-3, geo.V4-2, geo.V4-1):
                mask = sum(part.slots[k] for k, values in ranges.items()
                           if any(a <= addr < b for a, b in values))
                self.assertEqual(part.at(addr), mask)

    def test_first_match_and_conditional_paths(self):
        plan = self.plan()
        dom = plan.domain("minimax.io")[1]
        self.assertEqual(plan.choose(plan.request, dom).target, "local")
        self.assertEqual(plan.choose(plan.request, dom, qtype=28).target, "reject")
        self.assertEqual(plan.choose(plan.response, dom, [plan.ip.at("10.0.0.1")],
                                     upstream="other").target, "reject")
        self.assertEqual(plan.choose(plan.route, dom, [plan.cn], "tcp").target, "ai")
        self.assertEqual(plan.choose(plan.route, dom, [plan.cn], "udp").target, "block")
        output = plan.summary()
        self.assertEqual(output["status"], "ok")
        self.assertEqual(output["overrides"][0]["count"], 1)
        self.assertEqual(output["addresses"], 2**32)
        self.assertEqual(output["telegramOverlap"], 0)
        self.assertGreater(output["hints"]["family"], 0)
        self.assertEqual(output["operators"][0]["area"], "cn")
        self.assertNotIn("example.test", json.dumps(output))
        self.assertNotIn("minimax.io", json.dumps(output))

    def test_redirect_loop_and_no_false_dns_coverage(self):
        unconditional = "upstream(local) -> other\n      upstream(other) -> local"
        rule = "upstream(other) && ip(geoip:private) -> reject"
        plan = self.plan(dns=DNS.replace(rule, unconditional))
        self.assertTrue(plan.summary()["hints"]["loop"])
        plan = self.plan(dns=DNS.replace(rule, "ip(geoip:cn) -> local"))
        self.assertTrue(plan.summary()["hints"]["possibleLoop"])
        plan = self.plan(dns=DNS.replace("qname(geosite:cn) -> local", "qname(geosite:cn) -> reject"))
        self.assertNotIn("siteOverride", plan.summary()["hints"])
        self.assertEqual(self.plan(hijack=False).summary()["status"], "partial")
        with patch.object(cross, "MAX_EXAMPLES", 8):
            self.assertEqual(self.capture()["status"], "partial")
            with self.assertRaises(geo.Incomplete):
                self.capture(key_only=True)

    def test_unsupported_inputs_not_promoted_to_success(self):
        for bad in (DNS.replace("AAAA", "UNKNOWN"), DNS.replace("fallback: other", "fallback: absent"),
                    DNS.replace("qname", "source"), DNS.replace("upstream(other)", "upstream(unknown)"),
                    DNS.replace("local:", "other:"), DNS.replace("udp://", "bad://")):
            with self.assertRaises((geo.Incomplete, ValueError)):
                self.plan(dns=bad)
        for rule in ("sip(192.0.2.0/24) -> proxy", "domain(foo) -> unknown"):
            with self.assertRaises(geo.Incomplete):
                self.plan(route=ROUTE.replace("pname(test) -> block", rule))
        self.assertEqual(cross.safe_inspect(None, {})["reason"], "unverified")
        with patch.object(cross.china, "GEO", self.ip), patch.object(cross, "selected", return_value=PROFILE), \
                patch.object(cross.china, "core_request", return_value=b"changed"):
            self.assertEqual(cross.safe_inspect(None, VIEW)["reason"], "changed")

    def test_complete_pairs_and_counts(self):
        traces = []
        receipt = self.capture(inputs=rows(), proof=traces)
        self.assertEqual(receipt["totals"]["answers"], 112)
        self.assertEqual(receipt["totals"]["bypass"], 56)
        self.assertEqual(receipt["detail"][9]["tcpBypass"], 4)
        self.assertEqual(len(traces), 224)
        self.assertEqual(self.capture(key_only=True), receipt["key"])
        self.assertNotIn("8.8.8.8", json.dumps(receipt))
        self.assertNotIn("minimax.io", json.dumps(receipt))
        receipt["cases"] = traces
        signatures = checker.account(receipt)
        self.assertEqual(sum(signatures.values()), 224)
        text = checker.render(signatures)
        self.assertEqual(text.count("pub path"), len(signatures))
        self.assertIn("pub excluded", text)
        self.assertIn("pub table15", text)
        for i, v in ((0, []), (6, 1), (7, 99), (8, 2), (9, 900), (10, 1), (11, 1)):
            bad = copy.deepcopy(receipt)
            bad["cases"][1 if i in (6, 11) else 0][i] = v
            with self.assertRaises(RuntimeError):
                checker.account(bad)
        receipt["cases"].pop()
        with self.assertRaises(RuntimeError):
            checker.account(receipt)

    def test_replay_rejects_missing_duplicate_and_unexpected_answers(self):
        matrix = rows()
        plan = self.plan()
        for bad in (matrix[:-1], matrix[1:]+[matrix[-1]], [{**matrix[0], "a": []}]+matrix[1:],
                    [{**matrix[0], "a": ["::1"]}]+matrix[1:], [{**matrix[0], "url": ""}]+matrix[1:]):
            with self.assertRaises(ValueError):
                plan.replay(bad)
        with self.assertRaises(geo.Incomplete):
            self.plan(hijack=False).replay(matrix)

    def test_kernel_point_comparison_is_independent_and_bounded(self):
        query = runpy.run_path(str(ROOT/"scripts/audit-crosslayer-live.py"))["check_kernel"]
        observations = rows()[:1]
        traces = []
        self.capture(inputs=rows(), proof=traces)
        queried = []
        def live(args, **opts):
            queried.append(args)
            self.assertEqual(args[-3:-1], ["-T", "test"])
            self.assertIn(args[-4], ("ChinaRoute", "daed_route4"))
            yes = args[-1] == "8.8.8.8"
            return subprocess.CompletedProcess(args, 0 if yes else 2, stderr=b"1/1" if yes else b"0/1")
        with patch.object(subprocess, "run", side_effect=live):
            self.assertEqual(query(observations, traces[:4]), 2)
            self.assertEqual(len(queried), 4)
            with self.assertRaises(ValueError):
                query(observations, traces[:6])
            for column in (6, 9, 10, 11):
                bad = copy.deepcopy(traces[:4])
                bad[0][column] = 1
                with self.assertRaises(ValueError):
                    query(observations, bad)
        for code, msg in ((0, b""), (2, b"1/1"), (0, b"11/1"), (1, b"bad")):
            with patch.object(subprocess, "run", return_value=subprocess.CompletedProcess([], code, stderr=msg)):
                with self.assertRaises(ValueError):
                    query(observations, traces[:4])

    def test_bad_path_totals_do_not_reach_dashboard(self):
        item = self.capture(inputs=rows())
        for error in ("line", "count", "site", "role", "kernel"):
            bad = copy.deepcopy(item)
            if error == "kernel":
                bad["kernelAddresses"] = 10000
            else:
                bad["paths"][0][{"line": 2, "count": 5, "site": 0, "role": 3}[error]] = -1
            bad.pop("digest")
            bad["digest"] = cross.signature(bad)
            self.report.write_text(json.dumps(bad))
            self.assertIsNone(self.capture()["sample"])

    def test_receipt_expiry_changes_and_integrity(self):
        item = self.capture(inputs=rows())
        self.report.write_text(json.dumps(item))
        self.assertEqual(self.capture()["sample"]["status"], "sample")
        self.assertEqual(cross.last_samples("different", self.report), {"status": "changed"})
        with patch.object(time, "time", return_value=item["checked"]+86401):
            self.assertEqual(self.capture()["sample"]["status"], "expired")
        with patch.object(time, "time", return_value=item["checked"]-100):
            self.assertIsNone(self.capture()["sample"])
        for name, value in (("answers", 0), ("bypass", 64), ("uniquePF", 42), ("script", 0),
                            ("tcpBypass", 10), ("tcp_pf", 99), ("cn", 11)):
            bad = copy.deepcopy(item)
            bad["detail"][0][name] = value
            bad.pop("digest")
            bad["digest"] = cross.signature(bad)
            self.report.write_text(json.dumps(bad))
            self.assertIsNone(self.capture()["sample"])
        item["checked"] -= 1
        self.report.write_text(json.dumps(item))
        self.assertIsNone(self.capture()["sample"])

    def test_only_one_selected_profile_allowed(self):
        path = self.directory/"config.sqlite"
        conn = sqlite3.connect(path)
        self.addCleanup(conn.close)
        for table, fieldname, value in (("routings", "routing", ROUTE), ("dns", "dns", DNS),
                                        ("configs", "global", "private")):
            conn.execute(f'create table {table}(selected INTEGER, "{fieldname}" TEXT)')
            conn.execute(f"insert into {table} values(1, ?)", (value,))
        conn.execute("create table groups(name TEXT)")
        conn.execute("insert into groups values('ai')")
        conn.commit()
        self.assertEqual(cross.selected(path)[:3], (ROUTE, DNS, ("ai",)))
        self.assertNotIn("private", cross.selected(path)[3])
        conn.execute("insert into dns values(1, 'other')")
        conn.commit()
        with self.assertRaises(geo.Incomplete):
            cross.selected(path)


if __name__ == "__main__":
    unittest.main()
