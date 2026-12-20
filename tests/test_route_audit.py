"""Independent reference examples and property checks. No production data."""
from pathlib import Path
import ipaddress
import json
import random
import sqlite3
import tempfile
import unittest
from unittest.mock import patch

import test_chinaroute as existing
from test_daed_helper import daed_helper as h
from daed_equivalence import compare, SPACE
import daed_rule_audit as audit

c = h.china


class AllAddresses(unittest.TestCase):
    def test_empty_full_top_and_overlaps(self):
        for x, y, count in [
            ([], [], 0),
            (["0.0.0.0/0"], ["0.0.0.0/1", "128.0.0.0/1"], SPACE),
            (["255.255.255.255", "0.0.0.0"], ["0.0.0.0/32", "255.255.255.255/32"], 2),
            (["10.0.0.0/8", "10.0.0.0/24"] * 3, ["10.0.0.0/8"], 1 << 24),
        ]:
            result = compare(x, y)
            self.assertTrue(result["equal"])
            self.assertEqual((result["expected"], result["observed"]), (count, count))
            self.assertEqual(result["space"], 4294967296)
        self.assertEqual(compare([], [])["spans"], 1)
        self.assertEqual(compare(["0.0.0.0/0"], ["0.0.0.0/1", "128.0.0.0/1"])["spans"], 2)

    def test_a_single_lost_host_and_same_size_replacement(self):
        result = compare(["255.255.255.254/31"], ["255.255.255.254"])
        self.assertFalse(result["equal"])
        self.assertEqual(result["missing"], 1)
        result = compare(["0.0.0.0"], ["255.255.255.255"])
        self.assertEqual((result["missing"], result["extra"]), (1, 1))
        self.assertFalse(result["equal"])

    def test_bad_inputs_do_not_produce_a_verdict(self):
        for value in ("0.0.0.9/24", "not-a-net", "::1", "1.2.3.4/33"):
            with self.assertRaises(ValueError):
                compare([], [value])
        for bad in ((-1, 2), (3, 3), (0, SPACE+1)):
            with self.assertRaises(ValueError):
                compare([], [], keep=[bad])

    def test_random_overlapping_intervals_against_explicit_enumeration(self):
        rng = random.Random(971)
        for _ in range(210):
            def one():
                bits = rng.randint(24, 32)
                return ipaddress.IPv4Network((rng.randrange(256), bits), strict=False)
            src, dst, base, keep = [[one() for _ in range(rng.randrange(11))] for _ in range(4)]
            def addresses(prefixes):
                return {address for subnet in prefixes for address in subnet}
            intervals = [(int(n.network_address), int(n.broadcast_address)+1) for n in keep]
            for protect in (False, True):
                proof = compare(map(str, src), map(str, dst), base=map(str, base),
                                keep=intervals, protect_all=protect)
                expected = addresses(base)
                if not protect:
                    expected |= addresses(src) - addresses(keep)
                actual = addresses(dst)
                self.assertEqual((proof["expected"], proof["observed"], proof["missing"], proof["extra"]),
                                 (len(expected), len(actual), len(expected-actual), len(actual-expected)))
                self.assertEqual(proof["equal"], expected == actual)

    def test_injected_equal_count_compactor_bug_fails_import(self):
        original = c.compact
        def swap_one(ranges):
            entries = original(ranges)
            index = next(i for i, row in enumerate(entries) if row.endswith("/32"))
            entries[index] = "255.255.255.255/32"
            return entries
        with patch.object(c, "compact", swap_one):
            with self.assertRaisesRegex(c.Unsafe, "缺少 1 .*多出 1"):
                c.parse_alias(existing.source())


class Readback(unittest.TestCase):
    setUp = existing.LinkOperations.setUp
    start = existing.LinkOperations.start
    command = existing.LinkOperations.command

    def test_independent_activity_and_source_drift(self):
        self.start()
        old = (c.STATUS.read_bytes(), c.CACHE.read_bytes())
        self.payload += "\n184.1.1.1"
        reply = h._route_change("preview", self.env)
        p = reply["preview"]["proofs"]
        self.assertEqual(reply["rules"]["rules"], 3)
        self.assertTrue(p["source"]["equal"] and p["candidate"]["equal"] and p["live"]["equal"])
        self.assertEqual(p["current"]["missing"], 1)
        self.assertTrue(p["anchor"])
        self.assertNotIn("core", p)
        self.assertEqual(old, (c.STATUS.read_bytes(), c.CACHE.read_bytes()))
        self.assertFalse(self.writes)

    def test_pf_has_the_same_count_but_wrong_contents(self):
        self.start()
        before = self.tables[c.TABLE].splitlines()
        row = next(n for n in before if n.startswith("180.4.") and n.endswith("/32"))
        self.tables[c.TABLE] = self.tables[c.TABLE].replace(row, "255.255.255.255/32")
        p = h._route_change("preview", self.env)["preview"]["proofs"]
        self.assertTrue(p["current"]["equal"])
        self.assertFalse(p["live"]["equal"])
        self.assertEqual((p["live"]["missing"], p["live"]["extra"]), (1, 1))
        self.assertFalse(self.writes)

    def test_reject_bad_pf_composition_before_sync(self):
        self.start()
        self.payload += "\n184.1.1.1"
        old = (self.tables.copy(), c.CACHE.read_bytes())
        original = c.build
        def wrong(base, snapshot, *args):
            entries, result = original(base, snapshot, *args)
            if "184.1.1.1/32" in entries:
                entries.remove("184.1.1.1/32")
            return entries, result
        with patch.object(c, "build", wrong):
            with self.assertRaisesRegex(c.Unsafe, "PF 旁路未通过"):
                h._route_change("auto", self.env)
        self.assertFalse(self.writes)
        self.assertEqual(old, (self.tables, c.CACHE.read_bytes()))

    def test_preview_status_independent_of_core_ack(self):
        self.start()
        self.env.update(DAED_BYPASS_MODE="alias_cn")
        with patch.object(c, "verify_core", side_effect=c.Unsafe("missing")):
            proof = h._route_change("preview", self.env)["preview"]["proofs"]
        self.assertIs(proof["core"], False)
        self.assertTrue(proof["live"]["equal"])
        self.assertFalse(self.writes)

    def test_rules_available_even_when_alias_is_invalid(self):
        from contextlib import redirect_stdout
        from io import StringIO
        self.start()
        self.payload = ""
        out = StringIO()
        with redirect_stdout(out):
            self.assertEqual(h.route_action("preview"), 0)
        data = json.loads(out.getvalue())
        self.assertEqual(data["status"], "failed")
        self.assertEqual(data["rules"]["checked"], 3)
        self.assertFalse(self.writes)


class Policy(unittest.TestCase):
    def report(self, *rows, **kwargs):
        return audit.analyze("\n".join((*rows, "fallback: proxy")), **kwargs)

    def test_multiline_quoted_nested_text_and_physical_lines(self):
        result = self.report("# start", "domain(", "  suffix:Example.org, # inline",
                             "  full:'ab#cd.test',", '  regex:"x(#|,|->)y"', ") &&",
                             "    l4proto(udp) -> block", "", "domain(full:www.example.org) -> proxy",
                             "domain(full:ab.example.org) && l4proto(udp) -> proxy")
        self.assertEqual(result["rules"], 3)
        self.assertEqual(result["status"], "ok")
        self.assertEqual(result["counts"]["conflict"], 1)
        self.assertEqual(result["counts"]["priority"], 1)
        self.assertEqual(result["issues"][0]["before"], [2])
        self.assertEqual(result["issues"][0]["line"], 10)
        self.assertNotIn("example", json.dumps(result))

    def test_unreachable_via_union_and_several_axes(self):
        r = self.report("dport(20-24) -> direct", "port(25-30) && l4proto(udp) -> direct",
                        "l4proto(udp) && dport(20-30) -> block", "dport(20-30) -> proxy")
        self.assertEqual(r["counts"]["conflict"], 1)
        self.assertEqual(r["issues"][0]["before"], [1, 2])
        self.assertEqual(r["issues"][0]["line"], 3)
        self.assertEqual(self.report("domain(a.test) -> direct", "domain(b.test) -> direct",
                         "domain(a.test,b.test) -> direct")["counts"]["duplicate"], 1)

    def test_networks_negation_aliases_and_must_semantics(self):
        result = self.report("!ip(10.0.0.0/8) -> must_direct", "dip(192.0.2.0/24) -> direct(must)",
                             "dip(10.0.0.0/9) -> direct", "dip(10.0.0.1) -> direct(mark:1)",
                             "dip('2001:db8::/32') -> block")
        self.assertEqual(result["counts"]["duplicate"], 1)
        self.assertEqual(result["counts"]["conflict"], 2)
        self.assertEqual(self.report("ipversion(4) -> direct", "dip('2001:db8::') -> block")
                         ["counts"]["conflict"], 0)
        self.assertEqual(self.report("dip('2001:db8::/32') -> block", "dip('2001:db8::') -> direct")
                         ["counts"]["conflict"], 1)

    def test_dynamic_tags_and_label_boundaries_are_conservative(self):
        r = self.report("domain(suffix:.a.test) -> direct", "domain(full:a.test) -> proxy",
                        "domain(full:not-a.test) -> proxy", "domain(geosite:cn) -> direct",
                        "domain(geosite:other) -> proxy", "domain(regex:'a.*') -> block",
                        "domain(full:aa.a.test) -> block")
        self.assertEqual(r["counts"]["conflict"], 1)
        self.assertEqual(r["symbolic"], 3)
        self.assertEqual(r["issues"][0]["line"], 7)
        r = self.report("!domain(geosite:cn) -> block", "domain(geosite:cn) -> direct")
        self.assertEqual(r["counts"]["conflict"] + r["counts"]["priority"], 0)

    def test_impossible_conditions_and_unsupported(self):
        r = self.report("dport(80) && !dport(1-1024) -> direct",
                        "domain(a.test) && !domain(a.test) -> block",
                        "l4proto(tcp) && l4proto(udp) -> block",
                        "ipversion(6) && dip(192.0.2.1) -> direct",
                        "future(foo) -> block", "pname(test) -> must_rules",
                        "l4proto(udp) -> direct", "l4proto(udp) -> must_direct")
        self.assertEqual(r["counts"]["impossible"], 4)
        self.assertEqual(r["counts"]["skipped"], 2)
        self.assertEqual(r["counts"]["conflict"], 1)
        self.assertEqual(r["status"], "partial")

    def test_potential_pf_collisions_are_separate_from_conflicts(self):
        r = self.report("dip(192.0.2.0/24) && dport(443) -> proxy",
                        "dip(192.0.2.220) && dport(53) -> block", "dip(geoip:telegram) -> group",
                        "dip(192.0.2.128/25) -> direct", "pname(foo) -> outside",
                        pf=c.ipv4(["192.0.2.128/25", "198.51.100.1"]),
                        named={"telegram": c.ipv4(["198.51.100.0/24"])})
        self.assertEqual(r["counts"]["conflict"], 0)
        self.assertEqual(r["counts"]["bypass"], 2)
        self.assertEqual(r["counts"]["process"], 1)
        self.assertEqual([x["addresses"] for x in r["issues"] if x["kind"] == "bypass"], [128, 1])

    def test_inverted_cn_pf_match_distinguishes_preexisting_exceptions(self):
        private = c.ipv4(["10.0.0.0/8"])
        domestic = c.ipv4(["192.0.2.0/24"])
        base = c.ipv4(["198.51.100.7", "10.0.0.0/8"])
        opts = dict(base=base, named={"cn": domestic, "private": private})
        rule = "!dip(geoip:cn, geoip:private) && dport(404) -> proxy"
        r = self.report(rule, pf=domestic + base, **opts)
        self.assertEqual((r["counts"]["base"], r["counts"]["bypass"]), (1, 0))
        self.assertEqual(r["issues"][0]["addresses"], 1)
        r = self.report(rule, pf=domestic + base + c.ipv4(["198.51.100.8"]), **opts)
        self.assertEqual((r["counts"]["base"], r["counts"]["bypass"]), (0, 1))
        self.assertEqual(r["issues"][0]["added"], 1)
        self.assertEqual(r["issues"][0]["addresses"], 2)

    def test_udp_exception_is_only_a_priority_hint(self):
        r = self.report("domain(suffix:example.org) && !dip(geoip:cn, geoip:private) && "
                        "l4proto(udp) && dport(443) -> block", "domain(suffix:example.org) -> proxy")
        self.assertEqual((r["counts"]["conflict"], r["counts"]["priority"]), (0, 1))
        self.assertTrue(r["issues"][0]["udp443"])

    def test_unsupported_and_resource_limits(self):
        self.assertEqual(audit.analyze(" ")["status"], "unavailable")
        self.assertEqual(audit.analyze("a"*300000)["status"], "unavailable")
        r = self.report(*["dip(192.0.2.1) -> route" for _ in range(500)])
        self.assertTrue(r["limited"])
        self.assertLessEqual(len(r["issues"]), audit.MAX_DETAILS)
        self.assertGreater(r["truncated"], 0)
        self.assertEqual(r["status"], "partial")
        r = self.report("!domain(a) -> direct", "!domain(b) -> direct", "domain(b) -> proxy")
        self.assertEqual(r["counts"]["skipped"], 2)
        self.assertEqual(r["counts"]["conflict"], 0)
        self.assertEqual(audit.analyze("domain(a) -> proxy")["status"], "partial")

    def test_selection_ambiguity_and_secrets_never_leak(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "test.db"
            self.assertEqual(audit.selected(path)["status"], "unavailable")
            self.assertFalse(path.exists())
            db = sqlite3.connect(path)
            try:
                db.executescript("""CREATE TABLE routings (selected INTEGER, routing TEXT);
                    INSERT INTO routings VALUES (1,'domain(private.test) -> secrets
                    domain(full:private.test) -> second
                    fallback: foo');
                    INSERT INTO routings VALUES (0,'bad stuff');""")
                before = path.read_bytes()
                result = audit.selected(path)
                self.assertEqual(result["status"], "ok")
                self.assertEqual(result["counts"]["conflict"], 1)
                self.assertNotRegex(json.dumps(result), r"private|foo|secrets|second")
                self.assertEqual(path.read_bytes(), before)
                db.execute("UPDATE routings SET selected=1")
                db.commit()
                self.assertEqual(audit.selected(path)["status"], "unavailable")
            finally:
                db.close()

    def test_against_small_first_match_interpreter(self):
        rng = random.Random(935)
        for _ in range(150):
            rows, masks, actions = [], [], []
            for _ in range(7):
                start = rng.randrange(8)
                end = rng.randrange(start, 8)
                proto = rng.choice(("tcp", "udp", "both"))
                target = rng.choice(("proxy", "block", "direct"))
                row = f"dport({start}-{end})"
                if proto != "both":
                    row += f" && l4proto({proto})"
                rows.append(row + " -> " + target)
                masks.append({(p, port) for p in ("tcp", "udp") for port in range(start, end+1)
                              if proto in (p, "both")})
                actions.append(target)
            expected = {}
            for i, mask in enumerate(masks):
                if not mask.difference(*masks[:i]):
                    winners = [next(x for x in range(i) if point in masks[x]) for point in mask]
                    expected[i+1] = "duplicate" if all(actions[j] == actions[i] for j in winners) else "conflict"
            result = self.report(*rows)
            actual = {x["line"]: x["kind"] for x in result["issues"] if x["kind"] in ("duplicate", "conflict")}
            self.assertEqual(actual, expected)


if __name__ == "__main__":
    unittest.main()
