"""Synthetic mixed-address hosts and dual-stack guardrails. No live network."""
import copy
from contextlib import closing
import ipaddress
import json
import runpy
import socket
import subprocess
from pathlib import Path
import sqlite3
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT/"os-daed/usr/local/libexec/daed"))
import daed_egress as speed
import daed_egress_probe as probe
import daed_policy as policy
import test_crosslayer as fixture

HOST = "minimax.io"
A, B = "8.8.8.8", "1.1.1.1"
NOW = 100000


def metrics(direct=800, ai=1000):
    return {m: speed.sample([ip]*5, [t]*5) for m, ip, t in (("direct", A, direct), ("ai", B, ai))}


def entry(direct=800, ai=1000):
    result = speed.pick(metrics(direct, ai), None, NOW)
    result.update(known=[A, B], pf=[A], seen={A: NOW, B: NOW}, addresses=2)
    return result


class Decision(unittest.TestCase):
    def test_first_window_and_tail(self):
        self.assertEqual(entry()["mode"], "direct")
        self.assertEqual(entry(1100)["mode"], "ai")
        self.assertEqual(entry(1000)["mode"], "direct")
        s = speed.sample([A]*5, [900, 920, 940, 950, 3300])
        self.assertEqual(s["median"], 940)
        self.assertEqual(s["score"], 940)
        v = metrics()
        v["direct"] = speed.sample([A]*15, [940]*14+[None])
        self.assertEqual(v["direct"]["score"], 1273)
        self.assertEqual(speed.pick(v, None, NOW)["mode"], "ai")

    def test_short_spike_cannot_flip_an_exit(self):
        first = entry()
        next_one = speed.pick(metrics(1500), first, NOW+600)
        self.assertEqual((next_one["mode"], next_one["streak"]), ("direct", 1))
        spam = speed.pick(metrics(1500), next_one, NOW+603)
        self.assertEqual(spam["streak"], 1)
        self.assertEqual(spam["mode"], "direct")
        stable = speed.pick(metrics(1030), next_one, NOW+1200)
        self.assertEqual((stable["mode"], stable["streak"]), ("direct", 0))
        swap = speed.pick(metrics(1500), next_one, NOW+1200)
        self.assertEqual((swap["mode"], swap["reason"]), ("ai", "faster"))

    def test_health_overrides_cooldown_and_timeout_is_not_zero(self):
        self.assertIsNone(speed.pick(metrics(None, None), entry(), NOW+1))
        nxt = speed.pick(metrics(None, 1200), entry(), NOW+1)
        self.assertEqual((nxt["mode"], nxt["reason"]), ("ai", "failover"))
        samples = speed.sample([A, B, A, B, A], [950, 120, 940, None, 930])
        self.assertEqual(samples["good"], [A])
        for value in (True, 0, -1, 12000):
            with self.assertRaises(ValueError):
                speed.sample([A]*5, [value]*5)
        with self.assertRaises(ValueError):
            speed.sample([A]*4, [100]*4)

    def test_wire_and_expiration(self):
        for mode, item in [("direct", entry()), ("ai", entry(1500))]:
            saved = {"entries": {HOST: item}}
            payload = speed.wire(saved, NOW+40)
            self.assertEqual(payload["rules"][0]["mode"], mode)
            self.assertEqual(speed.captures(payload), {A+"/32"} if mode=="ai" else set())
            self.assertEqual(speed.wire(saved, NOW-5)["rules"], [])
            self.assertEqual(speed.wire(saved, NOW+speed.LEASE)["rules"], [])
            self.assertNotIn(A, json.dumps(speed.report(saved, payload)))
            self.assertNotIn(B, json.dumps(speed.report(saved, payload)))

    def test_private_or_forged_addresses_rejected(self):
        for ip in ("127.0.0.1", "10.0.0.1", "192.168.42.1", "169.254.4.2", "224.1.1.1",
                   "100.64.0.1", "0.0.0.0", "192.0.2.2", "8.8.8.8/24", "::1"):
            item = entry()
            item["known"].append(ip)
            with self.assertRaises(ValueError):
                speed.wire({"entries": {HOST: item}}, NOW)
        with self.assertRaises(ValueError):
            speed.wire({"entries": {"unlisted.example": entry()}}, NOW)
        self.assertIsNone(probe.request("direct", "unlisted.example", A, ""))
        self.assertIsNone(probe.request("direct", HOST, "10.0.0.1", ""))

    def test_activation_is_local_and_explicit(self):
        env = {"DAED_BYPASS_MODE": "alias_cn", "DAED_ENABLED": "1",
               "DAED_DNS_HIJACK": "1", "DAED_ROUTE_AUTO": "1"}
        with patch.object(speed, "private", return_value=True), patch.object(speed, "MARKER") as flag:
            flag.read_bytes.return_value = b"https-v1\n"
            self.assertTrue(speed.enabled(env))
            for key in env:
                self.assertFalse(speed.enabled({**env, key: "0"}))
            flag.read_bytes.return_value = b"1\n"
            self.assertFalse(speed.enabled(env))
            flag.read_bytes.side_effect = FileNotFoundError
            self.assertFalse(speed.enabled(env))
        with patch.object(speed, "private", return_value=False):
            self.assertFalse(speed.enabled(env))

    def test_only_valid_public_answer_chains_are_measured(self):
        def read(lines):
            with patch.object(probe.subprocess, "run") as run:
                run.return_value.returncode = 0
                run.return_value.stdout = (";; ANSWER SECTION:\n"+lines+"\n;; AUTHORITY SECTION:\n").encode()
                return probe.answers(HOST)
        alias = HOST+". 60 IN CNAME edge.example.\n"
        address = "edge.example. 60 IN A "+B
        self.assertEqual(read(alias+address+"\n"+address), [B])
        for text in ("", address, alias+"other.example. 60 IN A "+B,
                     alias+"edge.example. 60 IN A 10.0.0.1",
                     alias+address+"\nedge.example. 60 IN AAAA ::1",
                     alias+address+"\nedge.example. 60 IN CNAME different.example."):
            with self.assertRaises(ValueError):
                read(text)
        with patch.object(probe.subprocess, "run") as run:
            with self.assertRaises(ValueError):
                probe.answers("other.example")
            run.assert_not_called()

    def test_readback_requires_the_running_core_and_pf_to_agree(self):
        state = {"entries": {HOST: entry(1500)}}
        payload = speed.wire(state, NOW)
        helper = Mock()
        with patch.object(speed, "private", return_value=True), patch.object(speed, "WIRE") as wire, \
                patch.object(speed, "acknowledge") as ack:
            wire.read_bytes.return_value = speed.encode(payload).encode()
            helper._active_sources.return_value = {A+"/32"}
            self.assertEqual(speed.verified(helper, state, NOW), payload)
            helper._active_sources.return_value = set()
            with self.assertRaisesRegex(RuntimeError, "PF selection"):
                speed.verified(helper, state, NOW)
            helper._active_sources.return_value = {A+"/32"}
            ack.side_effect = RuntimeError("unconfirmed domain selection")
            with self.assertRaisesRegex(RuntimeError, "unconfirmed"):
                speed.verified(helper, state, NOW)
            wire.read_bytes.return_value = b"{}"
            with self.assertRaisesRegex(RuntimeError, "domain map"):
                speed.verified(helper, state, NOW)

    def test_boot_restores_without_probing_and_rechecks_protected_ips(self):
        state = {"config": "public-plan", "entries": {HOST: entry()}}
        helper = Mock()
        with patch.object(speed, "read_state", return_value=state), \
                patch.object(probe, "identity", return_value="public-plan") as identity, \
                patch.object(probe, "request") as tries, \
                patch.object(probe.time, "time", return_value=NOW+200), patch.object(speed, "activate") as apply:
            helper.TRIAL_FILE.exists.return_value = False
            helper._desired_direct.return_value = ["127.0.0.0/8"]
            self.assertTrue(probe.bootstrap(helper, {}))
            self.assertEqual(apply.call_args.args[1], speed.wire(state, NOW+200))
            helper._desired_direct.return_value = [A+"/32"]
            self.assertTrue(probe.bootstrap(helper, {}))
            self.assertEqual(apply.call_args.args[1]["rules"], [])
            helper._desired_direct.return_value = []
            identity.return_value = "new-profile"
            self.assertTrue(probe.bootstrap(helper, {}))
            self.assertEqual(apply.call_args.args[1]["rules"], [])
            tries.assert_not_called()

    def test_rollback_of_partial_write(self):
        saved = {"entries": {HOST: entry()}}
        new = {"entries": {HOST: entry(2000)}}
        with patch.object(speed, "activate", side_effect=[RuntimeError, None]) as act:
            with self.assertRaises(RuntimeError):
                speed.install(None, new, saved, NOW)
        self.assertEqual(act.call_count, 2)
        self.assertEqual(act.call_args.args[1], speed.wire(saved, NOW))

    def test_ownership_precedes_pf_exception(self):
        class Helper:
            @staticmethod
            def _active_sources(name):
                return {"9.9.9.9/32"}
            @staticmethod
            def write_atomic(path, data):
                events.append("atomic")
        events = []
        def replace(_, ips):
            events.append(sorted(ips))
        def ack(payload, install=False):
            events.append("apply" if install else "verify")
        with patch.object(speed, "replace_pf", replace), patch.object(speed, "acknowledge", ack):
            speed.activate(Helper(), speed.wire({"entries": {HOST: entry(1800)}}, NOW))
        self.assertEqual(events, [[], "atomic", "apply", [A+"/32"], "verify"])

    def test_no_unverified_proxy_selection(self):
        with tempfile.TemporaryDirectory() as directory:
            db = Path(directory)/"mock.db"
            with closing(sqlite3.connect(db)) as conn:
                conn.executescript("""CREATE TABLE groups(id,name); CREATE TABLE nodes(id,link);
                 CREATE TABLE group_nodes(group_id,node_id); CREATE TABLE group_subscriptions(group_id);
                 INSERT INTO groups VALUES(1,'ai'); INSERT INTO group_nodes VALUES(1,9);
                 INSERT INTO nodes VALUES(9,'test://example.invalid');""")
                self.assertEqual(probe.binding(db), "test://example.invalid")
                conn.execute("INSERT INTO group_subscriptions VALUES(1)")
                conn.commit()
                self.assertIsNone(probe.binding(db))
                conn.execute("DELETE FROM group_subscriptions")
                conn.execute("UPDATE nodes SET link=?", ('test://example.invalid"\n}',))
                conn.commit()
                self.assertIsNone(probe.binding(db))
                conn.executescript("""UPDATE nodes SET link='test://example.invalid';
                    INSERT INTO nodes VALUES(10,'test://b.invalid'); INSERT INTO group_nodes VALUES(1,10);""")
                self.assertIsNone(probe.binding(db))


class Replay(unittest.TestCase):
    def test_full_answers_flag_applies_only_to_minimax(self):
        probe_dns = runpy.run_path(str(ROOT/"scripts/audit-crosslayer-live.py"))["probe"]
        sent = []

        class Requests:
            def __init__(self, *args):
                pass

            def __enter__(self):
                return self

            def __exit__(self, *args):
                pass

            def settimeout(self, seconds):
                pass

            def connect(self, dest):
                pass

            def getsockname(self):
                return ("192.0.2.1", 10000)

            def sendall(self, data):
                self.send(data[2:])

            def send(self, data):
                sent.append((data[12:21], int.from_bytes(data[-4:-2], "big")))
                raise OSError("stop after preparing query")

        with patch.object(socket, "socket", Requests):
            for alternate in (False, True):
                sent.clear()
                probe_dns(["minimax.io", "www.minimax.io", "other.example"], alternate)
                self.assertEqual(len(sent), 12)
                for label, flags in sent:
                    self.assertEqual(flags, 32768 if alternate and label.startswith(b"\7minimax") else 0)

    def test_shared_checks_keep_tls_identity_and_reject_wrong_destinations(self):
        request = runpy.run_path(str(ROOT/"scripts/check-egress-live.py"))["request_batch"]
        calls = []

        def respond(cmd, **opts):
            calls.append(cmd)
            self.assertNotIn("-k", cmd)
            self.assertNotIn("--insecure", cmd)
            self.assertIn("--noproxy", cmd)
            return subprocess.CompletedProcess(cmd, 0, stdout=b"200 192.0.2.1 55334 8.8.8.8 0 0.9 2")

        with patch.object(subprocess, "run", side_effect=respond):
            result = request([(A, HOST), (B, "www.minimax.io"), (None, HOST)])
            self.assertEqual([r["ok"] for r in result], [True, False, True])
            with self.assertRaises(AssertionError):
                request([(A, "other.example")])
        self.assertEqual(len(calls), 3)
        for cmd in calls:
            if "--resolve" in cmd:
                name = cmd[cmd.index("--resolve")+1].split(":")[0]
                self.assertEqual(cmd[-1], "https://"+name+"/")
            else:
                self.assertIn("--http2", cmd)

    def test_special_replay_cannot_replace_dashboard_sample(self):
        cmd = [sys.executable, "-I", "-B", str(ROOT/"scripts/audit-crosslayer-live.py"),
               "--remote", "invalid", "--full-answers", "--record"]
        cp = subprocess.run(cmd, capture_output=True, timeout=8)
        self.assertEqual(cp.returncode, 2)
        self.assertIn(b"read-only", cp.stderr)


class Integrated(unittest.TestCase):
    def setUp(self):
        t = fixture.CrossLayer()
        t.setUp()
        self.t = t
        self.addCleanup(t.doCleanups)
        t.ip.write_bytes(fixture.IPS.replace(b"\x01\x01\x01\x00", b"\x02\x02\x02\x00"))
        t.site.write_bytes(fixture.SITES + fixture.group("category-ai-!cn", fixture.domain(3, HOST)))
        self.route = fixture.ROUTE.replace("    domain(geosite:ai) && l4proto(udp) && dport(443) -> block\n", "")
        self.route = self.route.replace("geosite:ai", "geosite:category-ai-!cn")
        self.profile = (self.route, *fixture.PROFILE[1:])
        self.plan = t.plan(route=self.route)

    def collect(self, old=None, samples=None, later=0, lookup=lambda _: [A, B]):
        seen = []
        def measure(host, groups, link, now, n):
            seen.append(host)
            self.assertIn(n, (5,15))
            self.assertEqual(groups, {"direct": [A], "ai": [B]})
            return samples or metrics()
        result = probe.collect(self.profile, self.plan, "local-test", old or {}, NOW+later,
                               lookup=lookup, measure=measure)
        self.assertTrue(not seen or seen == [HOST])
        return result

    def test_only_a_real_conflict_is_sampled(self):
        self.assertEqual(self.collect()["entries"][HOST]["mode"], "direct")
        self.assertEqual(self.collect(samples=metrics(2000))["entries"][HOST]["mode"], "ai")
        self.assertEqual(self.collect(lookup=lambda _: [B])["entries"], {})
        self.assertEqual(self.collect(lookup=lambda _: [A,"127.0.0.1"])["entries"], {})
        self.assertEqual(self.collect(lookup=lambda _: [A,"10.2.3.4"])["entries"], {})

    def test_disabled_user_explicit_or_block(self):
        for line in ("domain(full:minimax.io) -> ai", "domain(full:minimax.io) -> direct",
                     "domain(full:minimax.io) && l4proto(udp) -> block"):
            route = self.route.replace("pname(test) -> block", line)
            plan = self.t.plan(route=route)
            out = probe.collect((route,*self.profile[1:]), plan, "mock", {}, NOW, lookup=lambda _: [A,B],
                                measure=lambda *a: self.fail("must not probe"))
            self.assertFalse(out["entries"])
        out = probe.collect(self.profile, self.plan, None, {}, NOW, lookup=lambda _: self.fail("ambiguous"))
        self.assertFalse(out["entries"])

    def test_no_refresh_on_double_failure(self):
        prior = self.collect()
        hold = self.collect(prior, metrics(None,None), later=600)
        self.assertEqual(hold["entries"][HOST]["measured"], NOW)
        self.assertEqual(hold["entries"][HOST]["reason"], "holding")
        self.assertNotIn(HOST, self.collect(hold, metrics(None, None), later=3600)["entries"])

    def test_lease_follows_last_seen_time_for_each_cached_address(self):
        prior = self.collect()
        row = prior["entries"][HOST]
        row["seen"]["1.1.1.2"] = NOW
        row["seen"]["1.1.1.3"] = NOW-speed.LEASE+10
        updated = self.collect(prior, later=600)
        kept = updated["entries"][HOST]
        self.assertIn("1.1.1.2", kept["known"])
        self.assertEqual(kept["seen"]["1.1.1.2"], NOW)
        self.assertNotIn("1.1.1.3", kept["known"])
        self.assertNotIn("1.1.1.2", kept["good"])
        next_round = self.collect(updated, later=speed.LEASE)
        self.assertNotIn("1.1.1.2", next_round["entries"][HOST]["known"])

    def test_timeout_does_not_renew_an_old_decision(self):
        def fail(_):
            raise TimeoutError
        prior = self.collect()
        idle = self.collect(prior, later=600, lookup=fail)
        self.assertEqual(idle["entries"][HOST]["reason"], "holding")
        self.assertEqual(speed.wire(idle, NOW+600)["expires"], NOW+speed.LEASE)
        self.assertFalse(self.collect(idle, later=speed.LEASE, lookup=fail)["entries"])

    def test_policy_and_gate_are_in_the_trace(self):
        for item in (entry(), entry(1500)):
            rules = speed.wire({"entries": {HOST: item}}, NOW)["rules"]
            proof = []
            with patch.object(fixture,"PROFILE",self.profile), patch.object(fixture,"VIEW",dict(fixture.VIEW,egress=rules)):
                data = self.t.capture(inputs=fixture.rows(),proof=proof)
            data["cases"]=proof
            fixture.checker.account(data)
            self.assertEqual({r[8] for r in proof if r[9]==9}, {0,6} if item["mode"]=="direct" else {3})
            self.assertEqual(data["detail"][9]["tcpBypass"],0)
            self.assertNotIn(A,json.dumps(data))
            damaged = copy.deepcopy(data)
            row = next(r for r in damaged["cases"] if r[9]==9)
            row[8] = 3 if row[8]!=3 else 0
            with self.assertRaises(RuntimeError):
                fixture.checker.account(damaged)

    def test_source_and_port_scope(self):
        env={"DAED_SCOPE_MODE":"lan","DAED_BYPASS_MODE":"alias_cn","DAED_DNS_HIJACK":"1",
             "DAED_EXCLUDE_SOURCES":"192.168.42.80/32","DAED_IPV6_PROXY":"0"}
        iface=[{"device":"mce0","ip":"192.168.42.1","subnet":"24"}]
        lines,tables=policy.compile_plan(env,iface,"/tmp/example",domain_egress=True)
        routes=[r for r in lines if "route-to" in r]
        self.assertEqual(len(routes),3)
        self.assertIn("port 53",routes[0])
        self.assertIn("from <daed_clients4> to <daed_fast4> port 443 no state",routes[1])
        self.assertIn("to ! <daed_route4>",routes[2])
        self.assertFalse(any(ipaddress.ip_address("192.168.42.80") in ipaddress.ip_network(n)
                             for n in tables["daed_clients4"]))
        for changes in (dict(DAED_DNS_HIJACK="0"), dict(DAED_BYPASS_MODE="hybrid_cn")):
            lines,_=policy.compile_plan(dict(env,**changes),iface,"/tmp/example",domain_egress=True)
            self.assertNotIn("daed_fast4","\n".join(lines))
