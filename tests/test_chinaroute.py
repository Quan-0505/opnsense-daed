"""Bounded examples, no live PF, user configuration, or production credentials."""
import contextlib
import ipaddress
import json
import random
import sqlite3
import unittest
from unittest.mock import patch

import test_verified_policy as pf
from test_daed_helper import daed_helper as h

c = h.china
CONFIG = """<opnsense><aliases>
<alias><enabled>1</enabled><name>ChinaRoute</name><type>networkgroup</type>
<content>_private_network,ChinaIP,ChinaIP_404</content></alias>
<alias><enabled>1</enabled><name>ChinaIP</name><type>geoip</type><content>CN</content></alias>
<alias><enabled>1</enabled><name>ChinaIP_404</name><type>urltable</type></alias>
</aliases></opnsense>"""


def source():
    return "\n".join(["16.0.0.0/4", "223.5.5.0/24", "119.29.29.0/24", "2001:db8::/48",
                      "16.0.0.0/8"] + ["180.4.%d.%d" % (i // 128, (i % 128) * 2) for i in range(1200)])


class IntervalTests(unittest.TestCase):
    def test_equivalent_union_and_subtraction(self):
        rng = random.Random(3)
        for _ in range(100):
            def subset():
                return [(x, x + rng.randint(1, 25)) for x in (rng.randint(1, 300) for _ in range(20))]

            def expand(intervals):
                return {n for a, b in intervals for n in range(a, b)}

            a, b = subset(), subset()
            result = c.difference(c.merge(a), c.merge(b))
            self.assertEqual(expand(a) - expand(b), expand(result))
            self.assertEqual(c.ipv4(c.compact(result)), result)
            self.assertEqual(c.size(result), len(expand(a) - expand(b)))
        for case in ([(0, 256)], [(2**32-1, 2**32)], [(0, 1), (255, 257)]):
            self.assertEqual(c.ipv4(c.compact(case)), case)

    def test_empty_invalid_wide_truncated_and_foreign_sentinels(self):
        for bad in ("", "8.8.8.8", "0.0.0.0/0", "!192.0.2.0/24", "1.2.3.4/16", "2001:db8::/130",
                    "192.0.2.12/33", "1.2.3.400", "1.2.3.4/2x", "bad:address", "1.1.1.0/24"):
            with self.subTest(bad=bad), self.assertRaises(c.Unsafe):
                c.parse_alias(source() + "\n" + bad if bad else "")
        for short in ("119.29.29.0/24", source().replace("16.0.0.0/4", "")):
            with self.assertRaises(c.Unsafe):
                c.parse_alias(short)

    def test_guard_against_swap_with_equal_address_count(self):
        a = c.parse_alias(source())
        b = c.parse_alias(source().replace("16.0.0.0/", "32.0.0.0/"))
        with self.assertRaises(c.Unsafe):
            c.check_change(a, b)

    def test_unchanged_v6_rules_and_client_exclusion(self):
        lans = [dict(pf.LAN[0], ip6="2001:db8::1", subnet6="64")]
        env = dict(pf.SCOPE, DAED_IPV6_PROXY="1", DAED_DNS_HIJACK="1")
        original, hosts = h.compile_plan(env, lans, "base")
        for mode in ("alias_cn", "hybrid_cn"):
            new, managed = h.compile_plan(dict(env, DAED_BYPASS_MODE=mode), lans, "base")
            self.assertEqual(managed, hosts)
            self.assertEqual([x for x in new if " inet6 " in x], [x for x in original if " inet6 " in x])
            self.assertFalse(any(ipaddress.ip_address("192.0.2.37") in ipaddress.ip_network(n)
                                 for n in managed["daed_clients4"]))
            inet_rules = [x for x in new if " inet " in x]
            self.assertEqual(inet_rules[0], "block drop in quick on vtnet1 inet all tagged APPDPI_BLOCK")
            steer = [x for x in inet_rules if "route-to" in x]
            self.assertIn("port 53", steer[0])
            self.assertIn("to ! <daed_route4>", steer[1])
            self.assertNotIn("<ChinaRoute>", "\n".join(new))

    def test_exception_boundaries(self):
        for raw in ("::/0", "0.0.0.0/0", "bad", "127.0.0.1/8", "192.0.2.0/99"):
            with self.assertRaises(c.Unsafe):
                c.exceptions({"DAED_ROUTE_KEEP": raw})
        self.assertEqual(c.ipv4(["1.1.1.0/24"]), c.exceptions({"DAED_ROUTE_KEEP": "1.1.1.0/24"}))


class LinkOperations(unittest.TestCase):
    def setUp(self):
        pf.VerifiedOperations.setUp(self)
        self.payload = source()
        self.env.update(DAED_BYPASS_MODE="hybrid_cn", DAED_ROUTE_AUTO="1", DAED_ROUTE_KEEP="18.1.0.0/24")
        (self.d / "direct").write_text("10.0.0.0/8\n172.16.0.0/12\n192.168.0.0/16\nfc00::/7\n18.1.0.1\n")
        self.db = self.d / "db"
        db = sqlite3.connect(self.db)
        db.executescript("""
            CREATE TABLE routings (selected integer,routing text);
            CREATE TABLE nodes (address text);
            INSERT INTO nodes VALUES('19.1.2.3'),('mock.invalid');
            INSERT INTO routings VALUES (1,'dip(20.0.0.0/24) -> proxy
                !dip(geoip:cn) -> block
                dip(22.1.2.3) -> direct');
        """)
        db.close()
        self.enterContext(patch.object(h, "DB_FILE", self.db))
        self.enterContext(patch.multiple(c, STAMP=self.d / "stamp", CACHE=self.d / "config/cache",
                                         STATUS=self.d / "status"))
        h.CONFIG_XML.write_text(CONFIG)
        self.break_once = False
        self.writes = []

    def command(self, args, timeout=8):
        if args == ["/sbin/pfctl", "-t", "ChinaRoute", "-T", "show"]:
            self.calls.append(args)
            return 0, self.payload, ""
        result = pf.VerifiedOperations.command(self, args, timeout)
        if "replace" in args:
            self.writes.append(args[4])
            if self.break_once and args[4] == c.TABLE:
                self.break_once = False
                self.tables[c.TABLE] = "1.2.3.4"
        return result

    def start(self):
        self.assertEqual(h.apply_pf(), 0)
        self.assertEqual(h.verify_pf(), 0)
        self.assertIn(c.TABLE, self.tables)
        self.writes.clear()

    def test_manual_auto_and_deduplicated_noop(self):
        self.start()
        live = c.ipv4(self.tables[c.TABLE].splitlines())
        for addr in ("18.1.0.2", "19.1.2.3", "20.0.0.3"):
            self.assertEqual(c.size(c.difference(c.ipv4([addr]), live)), 1)
        self.assertFalse(c.difference(c.ipv4(["18.1.0.1", "22.1.2.3", "10.0.0.0/8"]), live))
        self.assertNotIn(":", self.tables[c.TABLE])
        self.assertFalse(h._route_change("sync", self.env)["changed"])
        self.assertFalse(self.writes)
        self.payload += "\n180.4.0.1"
        self.assertEqual(h._route_change("preview", self.env)["preview"]["incoming"], 1)
        self.assertFalse(self.writes)
        self.assertTrue(h._route_change("auto", self.env)["changed"])
        self.assertEqual(self.writes, [c.TABLE])
        self.assertEqual(h._route_change("auto", self.env)["status"], "idle")
        c.STAMP.write_text("new version")
        self.assertFalse(h._route_change("auto", self.env)["changed"])
        self.assertEqual(self.writes, [c.TABLE])
        self.assertEqual(h.verify_pf(), 0)

    def test_preview_is_read_only_and_invalid_source_keeps_previous(self):
        self.start()
        before = c.CACHE.read_bytes(), c.STATUS.read_bytes(), self.tables.copy()
        self.assertEqual(h._route_change("preview", self.env)["status"], "ok")
        self.assertEqual(before, (c.CACHE.read_bytes(), c.STATUS.read_bytes(), self.tables))
        self.payload = ""
        self.assertEqual(h.route_action("auto"), 1)
        self.assertTrue(c.overview(self.env)["error"])
        self.assertEqual(c.CACHE.read_bytes(), before[0])
        self.assertFalse(self.writes)
        self.assertEqual(h.apply_pf(), 0)
        self.assertEqual(self.tables, before[2])
        self.assertEqual(h.verify_pf(), 0)

    def test_corrupt_cache_and_disabled_member_rejected(self):
        self.start()
        h.CONFIG_XML.write_text(CONFIG.replace("<enabled>1", "<enabled>0"))
        with self.assertRaises(c.Unsafe):
            h._route_change("sync", self.env)
        self.assertFalse(self.writes)
        cache = c.cached()
        cache["current"]["nets"].append("8.8.8.8/32")
        c.CACHE.write_text(json.dumps(cache))
        with self.assertRaises(c.Unsafe):
            c.cached()

    def test_failure_after_pf_swap_recovers_in_place(self):
        self.start()
        previous = self.tables.copy()
        self.payload += "\n180.4.0.1"
        self.break_once = True
        with self.assertRaises(c.Unsafe):
            h._route_change("sync", self.env)
        self.assertEqual(self.writes, [c.TABLE, c.TABLE])
        self.assertEqual(self.tables, previous)
        self.assertEqual(h.verify_pf(), 0)
        with patch.object(c, "commit", side_effect=OSError("disk full")), self.assertRaises(c.Unsafe):
            h._route_change("sync", self.env)
        self.assertEqual(self.tables, previous)
        self.assertEqual(h.verify_pf(), 0)

    def test_rollback_pauses_across_restart_until_explicit_sync(self):
        self.start()
        first = self.tables.copy()
        self.payload += "\n180.4.0.1"
        h._route_change("sync", self.env)
        self.assertTrue(c.overview(self.env)["previous"])
        info = h._route_change("restore", self.env)
        self.assertTrue(info["chinaroute"]["hold"])
        self.assertEqual(first, self.tables)
        self.assertEqual(h._route_change("auto", self.env)["status"], "idle")
        self.start()
        self.assertEqual(first, self.tables)
        self.assertTrue(h._route_change("sync", self.env)["changed"])
        self.assertFalse(c.overview(self.env)["hold"])

    def test_first_restore_preserves_base_not_empty(self):
        self.start()
        h._route_change("restore", self.env)
        self.start()
        self.assertEqual(c.ipv4(self.tables[c.TABLE].splitlines()), c.ipv4(self.tables["daed_direct"].splitlines()))
        self.assertTrue(c.overview(self.env)["hold"])

    def unified(self):
        self.env.update(DAED_BYPASS_MODE="alias_cn", DAED_PF_GEOIP_CN="0")
        self.enterContext(patch.multiple(c, CORE_FILE=self.d / "active", CORE_PID=self.d / "pid",
                                         core_request=self.core))
        c.CORE_PID.write_text("73")
        self.assertEqual(h.route_init(), 0)
        self.live = c.CORE_FILE.read_text().splitlines()
        self.swaps = 0
        self.start()

    def core(self, data):
        if data.startswith(b"!"):
            values = c.CORE_FILE.read_text().splitlines()
            self.assertEqual(data[1:].decode(), c.digest(values))
            self.live = values
            self.swaps += 1
        return f"73 {c.digest(self.live)} {len(self.live)}\n".encode()

    def test_unified_boot_rejects_missing_source_and_reuses_only_verified_cache(self):
        payload, self.payload = self.payload, ""
        self.env.update(DAED_BYPASS_MODE="alias_cn")
        self.assertEqual(h.route_init(), 1)
        self.assertFalse(c.CACHE.exists())
        self.payload = payload
        self.unified()
        self.payload = ""
        c.CORE_FILE.unlink()
        self.assertEqual(h.route_init(), 0)
        self.assertEqual(c.CORE_FILE.read_text().splitlines(), self.live)
        self.assertFalse(c.overview(self.env)["rollback"])
        with self.assertRaises(c.Unsafe):
            h._route_change("restore", self.env)

    def test_unified_idempotence_exception_and_rollback(self):
        self.unified()
        self.assertFalse(h._route_change("sync", self.env)["changed"])
        first = self.live
        self.assertEqual(self.swaps, 0)
        self.payload += "\n180.4.0.1"
        result = h._route_change("auto", self.env)
        self.assertTrue(result["changed"])
        status = c.overview(self.env)
        self.assertEqual(status["coreRevision"], c.digest(self.live)[:12])
        self.assertEqual(status["revision"], status["coreRevision"])
        self.assertTrue(status["rollback"])
        self.assertIn("180.4.0.0/31", self.live)
        self.assertEqual(self.swaps, 1)
        h._route_change("restore", self.env)
        self.assertEqual(self.live, first)
        self.assertEqual(h.verify_pf(), 0)
        self.assertTrue(c.overview(self.env)["hold"])

    def test_unified_failure_after_core_swap_rolls_back_both(self):
        self.unified()
        initial = self.tables.copy(), self.live, c.CACHE.read_bytes()
        self.payload += "\n180.4.0.1"
        self.break_once = True
        with self.assertRaises(c.Unsafe):
            h._route_change("sync", self.env)
        self.assertEqual(self.swaps, 2)
        self.assertEqual((self.tables, self.live, c.CACHE.read_bytes()), initial)
        self.assertEqual(h.verify_pf(), 0)
        with patch.object(c, "commit", side_effect=OSError("disk full")), self.assertRaises(c.Unsafe):
            h._route_change("sync", self.env)
        self.assertEqual(self.swaps, 4)
        self.assertEqual((self.tables, self.live, c.CACHE.read_bytes()), initial)

    def test_positive_cn_match_excludes_alias_without_reading_builtin_cn(self):
        with contextlib.closing(sqlite3.connect(self.db)) as db, db:
            db.execute("UPDATE routings SET routing='dip(geoip:cn) -> proxy' WHERE selected=1")
        with patch.object(c, "GEO", self.d / "absent"):
            self.unified()
            self.assertEqual(c.ipv4(self.tables[c.TABLE].splitlines()), c.ipv4(self.tables["daed_direct"].splitlines()))
            self.assertGreater(c.overview(self.env)["protected"], 0)

    def test_unified_core_update_when_only_exempt_coverage_changes(self):
        self.env["DAED_ROUTE_KEEP"] += ",180.4.0.1/32"
        self.unified()
        self.payload += "\n180.4.0.1"
        result = h._route_change("auto", self.env)
        self.assertTrue(result["changed"])
        self.assertEqual(self.swaps, 1)
        self.assertFalse(self.writes)
        self.assertEqual(h.verify_pf(), 0)

    def test_unified_stale_core_pid_revision_and_interrupted_update(self):
        self.unified()
        known = list(self.live)
        c.CORE_PID.write_text("37")
        self.assertEqual(h.verify_pf(), 1)
        c.CORE_PID.write_text("73")
        self.live = self.live[1:]
        self.assertEqual(h.verify_pf(), 1)
        self.assertFalse(self.writes)
        self.start()
        self.assertEqual(self.live, known)
        self.payload += "\n180.4.0.1"

        def partial_reply(data):
            reply = self.core(data)
            return b"" if data.startswith(b"!") and self.live != known else reply

        with patch.object(c, "core_request", side_effect=partial_reply), self.assertRaises(c.Unsafe):
            h._route_change("sync", self.env)
        self.assertEqual(self.live, known)
        self.assertEqual(h.verify_pf(), 0)

    def test_scope_trial_no_update_and_auto_off(self):
        self.start()
        self.env["DAED_ROUTE_AUTO"] = "0"
        self.assertEqual(h._route_change("auto", self.env)["status"], "idle")
        self.env["DAED_ROUTE_AUTO"] = "1"
        h.TRIAL_FILE.touch()
        with self.assertRaises(c.Unsafe):
            h._route_change("sync", self.env)
        self.assertFalse(self.writes)
