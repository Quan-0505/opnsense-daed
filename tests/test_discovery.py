"""Phase four: discovery, protected rules, group-aware leases and backpressure."""
from contextlib import closing
import copy
import json
from pathlib import Path
import sqlite3
import sys
import tempfile
import unittest
from unittest.mock import patch, Mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/"os-daed/usr/local/libexec/daed"))
import daed_egress as speed
import daed_egress_probe as probe
import test_crosslayer as f
import managed_discovery as audit

A, B, C = "8.8.8.8", "1.1.1.1", "8.8.8.9"
NEW = "cdn.ninth-domain.net"
NOW = 100000
GEN = "a"*64
ROUTE = f.ROUTE.replace("    domain(geosite:ai) && l4proto(udp) && dport(443) -> block\n", "")
LINKS = {"proxy": "test://group.invalid", "ai": "test://inference.invalid"}
HINTS = {NEW: (10, {A: 1, B: 10})}


def pick(host, groups, link, now, n, *, winner="proxy"):
    assert sorted(groups) in (["direct","proxy"], ["ai","direct"])
    assert link == LINKS[next(k for k in groups if k != "direct")]
    return {k: speed.sample([v[0]]*n, [100 if k == winner else 450]*n) for k,v in groups.items()}


class DynamicDomains(unittest.TestCase):
    def setUp(self):
        self.t = f.CrossLayer()
        self.t.setUp()
        self.addCleanup(self.t.doCleanups)
        self.t.ip.write_bytes(f.IPS.replace(b"\x01\x01\x01\x00", b"\x02\x02\x02\x00"))

    def run_plan(self, hints=HINTS, old=None, now=NOW, links=LINKS, route=ROUTE,
                 measure=pick, force=True, lookup=lambda _: [B], dns=f.DNS):
        profile = (route, dns, *f.PROFILE[2:])
        return probe.collect(profile, self.t.plan(dns=dns,route=route), links, old or {}, now,
                             observations=({"pid":1,"serial":len(hints)}, hints), force=force,
                             lookup=lookup, measure=measure, discovery=GEN)

    def audit(self, state, hints=HINTS, payload=None, groups=LINKS, view=f.VIEW):
        return audit.inventory(self.t.plan(route=ROUTE), (ROUTE, *f.PROFILE[1:]), view, set(groups),
                               state, speed.wire(state, NOW) if payload is None else payload, hints)

    def test_inventory_mixed_outside_controls_and_pending(self):
        hints = {f"outside-{i}.ninth-domain.net": HINTS[NEW] for i in range(17)}
        def test_measure(*args):
            return pick(*args, winner="direct" if args[0].startswith("outside-0.") else "proxy")
        state = self.run_plan(hints, measure=test_measure)
        with patch.object(probe, "answers", side_effect=AssertionError), \
                patch.object(probe, "compare", side_effect=AssertionError), \
                patch.object(speed, "install", side_effect=AssertionError):
            result = self.audit(state, hints)
        self.assertEqual((result["mixedEligible"], result["mixedSelected"], result["mixedAwaitingDecision"]),
                         (17, 8, 9))
        self.assertEqual((result["activeDNS"], result["direct"], result["viaGroup"]), (8, 1, 7))
        self.assertEqual((result["checkedAddresses"], result["captured"]), (16, 1))
        self.assertTrue(all(type(v) is int for v in result.values()))
        for token in ["outside-", "ninth-domain", A, B, "test://", GEN]:
            self.assertNotIn(token, json.dumps(result))

    def test_inventory_rejects_changed_route_and_wrong_capture(self):
        state = self.run_plan()
        for key, value in [("fallback", False), ("capture", []), ("good", [A]), ("group", "ai")]:
            with self.subTest(key=key), self.assertRaises(AssertionError):
                payload = speed.wire(state, NOW)
                payload["rules"][0][key] = value
                self.audit(state, payload=payload)
        with self.assertRaises(AssertionError):
            self.audit(state, groups={})
        with self.assertRaises(AssertionError):
            self.audit(state, view={**f.VIEW, "pf": []})

    def test_inventory_missing_group_and_single_path_are_not_waiting(self):
        hints = {NEW: HINTS[NEW], "only.ninth-domain.net": (0, {A:0}),
                 "protected.ninth-domain.net": (0, {B:0, "10.2.3.4":0})}
        result = self.audit({}, hints)
        self.assertEqual((result["mixedSingle"], result["mixedProtected"], result["mixedAwaitingDecision"]),
                         (1, 1, 1))
        other = self.audit({}, groups={})
        self.assertEqual((other["mixedUnbound"], other["mixedAwaitingDecision"]), (1, 0))

    def test_learned_fallback_and_privacy(self):
        state = self.run_plan()
        self.assertEqual(set(state["entries"]), {NEW})
        self.assertTrue(state["entries"][NEW]["fallback"])
        payload = speed.wire(state,NOW)
        self.assertEqual(payload["rules"][0]["mode"],"proxy")
        self.assertEqual(speed.captures(payload), {A+"/32"})
        report = speed.report(state, payload)
        self.assertTrue(report["dynamic"])
        self.assertEqual(report["rows"][0]["origin"], "dns")
        for private in [NEW, A, B, "test://", GEN, "ninth-domain"]:
            self.assertNotIn(private, json.dumps(report))
        self.assertNotIn("test://", json.dumps(state))

    def test_geosite_group_without_cn_category_and_independent_subdomains(self):
        route = ROUTE.replace("domain(geosite:ai) -> ai", "domain(geosite:ai) -> proxy")
        self.t.site.write_bytes(f.SITES.replace(b"hello",b"ninth"))
        names = [NEW, "ninth-domain.net", "www.ninth-domain.net"]
        learned = {n: HINTS[NEW] for n in names}
        state = self.run_plan(learned, route=route, measure=lambda *args:
                              pick(*args, winner="direct" if args[0]==NEW else "proxy"))
        self.assertEqual(set(state["entries"]), set(names))
        self.assertFalse(any(i["fallback"] for i in state["entries"].values()))
        self.assertEqual(state["entries"][NEW]["mode"], "direct")
        self.assertEqual(state["entries"][names[-1]]["mode"], "proxy")
        self.assertEqual(speed.captures(speed.wire(state, NOW)), {A+"/32"})

    def test_geosite_literals_and_suffixes_refresh_with_assets(self):
        self.t.site.write_bytes(f.group("cn", f.domain(2,"ninth-domain.net")) +
                                f.group("ai", f.domain(3,NEW), f.domain(3,"a.ninth-domain.net")))
        plan = self.t.plan(route=ROUTE)
        self.assertEqual(set(probe.auto_sources(plan)), {NEW,"a.ninth-domain.net"})
        state = self.run_plan({},lookup=lambda _: [A, B])
        self.assertEqual(state["lastTests"],2)
        self.assertEqual(state["entries"][NEW]["origin"],"geosite")
        self.assertEqual(state["entries"][NEW]["metrics"]["direct"]["rounds"],15)
        self.t.site.write_bytes(f.SITES)
        self.assertNotIn(NEW, probe.auto_sources(self.t.plan(route=ROUTE)))

    def test_avoid_forced_actions_ip_exceptions_and_manual_names(self):
        for row in ["domain(full:"+NEW+") -> proxy", "domain(suffix:ninth-domain.net) -> ai",
                    "domain(keyword:ninth) -> proxy", "domain(full:"+NEW+") -> direct",
                    "domain(full:"+NEW+") -> block", "dip(8.8.8.8) -> direct",
                    "dip(1.1.1.1) -> block", "dip(1.1.1.1) -> tg", "dip(8.8.8.8) -> must_direct"]:
            with self.subTest(row=row):
                state = self.run_plan(route=ROUTE.replace("pname(test) -> block",row),
                                      measure=lambda *a:self.fail("protected target probed"))
                self.assertFalse(state["entries"])
        for target in ["block","tg","direct","proxy(mark: 12)","must_proxy"]:
            with self.subTest(target=target):
                state = self.run_plan(route=ROUTE.replace("fallback: proxy", "fallback: "+target))
                self.assertFalse(state["entries"])

    def test_only_actual_mixed_answers_and_verified_bindings(self):
        for addr in [[A,C],[B],[A,"2.2.2.1"],[B,"10.0.0.1"],[A,B,"192.168.42.80"]]:
            result=self.run_plan({NEW:(0,{ip:0 for ip in addr})})
            self.assertFalse(result["entries"])
        other=self.run_plan(links={"ai":LINKS["ai"]})
        self.assertTrue(other["unbound"])
        self.assertFalse(other["entries"])
        self.assertFalse(self.run_plan(dns=f.DNS.replace("fallback: other", "fallback: reject"))["entries"])

    def test_more_than_eight_get_a_turn_without_duplicate_traffic(self):
        hints = {f"server-{i:02d}.ninth-domain.net": HINTS[NEW] for i in range(29)}
        old = {}
        visits = []
        def measured(*args):
            visits.append(args[0])
            return pick(*args)
        for n in range(4):
            old = self.run_plan(hints,old,NOW+n*60,measure=measured,force=False)
            self.assertEqual(old["pending"], max(0,len(hints)-8*(n+1)))
            self.assertLessEqual(old["lastTests"],8)
        self.assertEqual(set(visits),set(hints))
        self.assertEqual(len(visits),len(hints))
        self.assertEqual(len(speed.wire(old,NOW+300)["rules"]),29)
        self.assertFalse(self.run_plan(hints,old,NOW+300,force=False)["lastTests"])

    def test_refreshing_dns_cannot_starve_older_queued_names(self):
        # Refreshing the DNS records must not reissue a ticket at the
        # back of the queue. Ten normal batches fit between renewals.
        names = {f"load-{i:03}.ninth-domain.net": (0, {A:0, B:0}) for i in range(117)}
        state = {}
        for minute in range(16):
            state = self.run_plan(names, state, NOW+60*minute, force=False)
            self.assertLessEqual(state["lastTests"], 8)
            self.assertFalse(set(names).intersection(state["waiting"]))
        self.assertEqual(set(state["entries"]), set(names))
        empty = self.run_plan({}, state, NOW+60*16, force=False)
        self.assertEqual(empty["waiting"], {})

    def test_queue_at_capacity_keeps_moving_as_slots_are_renewed(self):
        names = {f"full-{i:03}.ninth-domain.net": (0, {A:0, B:0}) for i in range(26)}
        state, visited = {}, set()
        with patch.object(speed, "MAX_ROWS", 13):
            for minute in range(70):
                state = self.run_plan(names, state, NOW+60*minute, force=False)
                self.assertLessEqual(len(state["entries"]),13)
                visited.update(state["entries"])
        self.assertEqual(visited,set(names))

    def test_full_real_queue_eventually_visits_all_persistent_hints(self):
        # Simulated minute ticks. No network requests or production writes.
        names = {f"live{i:03d}.ninth-domain.net": HINTS[NEW] for i in range(speed.MAX_HINTS)}
        state, visited = {}, set()

        def measure(*args):
            visited.add(args[0])
            return pick(*args,winner="direct" if int(args[0][4:7])%2 else "proxy")

        for minute in range(121):
            state = self.run_plan(names,state,NOW+minute*60,measure=measure,force=False)
            self.assertLessEqual(state["lastTests"],probe.MAX_TESTS)
            self.assertLessEqual(len(state["entries"]),speed.MAX_ROWS)
            self.assertLessEqual(len(state["waiting"]),len(names)+probe.MAX_SEEDS)
            if visited == set(names):
                break
        self.assertEqual(len(visited),512)
        payload = speed.wire(state,NOW+minute*60)
        self.assertEqual(len(payload["rules"]),256)
        self.assertEqual(speed.captures(payload),{A+"/32"})
        full = self.audit(state, names, payload)
        self.assertEqual((full["mixedEligible"], full["activeDNS"], full["mixedAwaitingDecision"]),
                         (512, 256, 256))
        self.assertEqual(full["checkedAddresses"], 512)
        self.assertEqual(full["captured"], 1)

    def test_watchdog_backlog_idle_and_new_observation(self):
        # Run the actual auto dispatch gate, not just the inner scheduler.
        # Simulate storage, advisory locking, the socket and paired requests.
        from contextlib import nullcontext
        from types import SimpleNamespace
        names = {f"outside-{i}.ninth-domain.net": HINTS[NEW] for i in range(17)}
        helper = SimpleNamespace(DB_FILE=self.t.directory/"unused", pf_lock=nullcontext, parse_env=dict)
        plan = self.t.plan(route=ROUTE)
        state, seen = {}, []
        collect = probe.collect
        def measured(*args):
            seen.append(args[0])
            return pick(*args)
        def offline(*args, **kwargs):
            return collect(*args, **kwargs, lookup=lambda _: [B], measure=measured)
        def install(_, saved, prior, now):
            state.clear()
            state.update(json.loads(speed.encode(saved)))
        with (
            patch.dict(sys.modules, {"fcntl": SimpleNamespace(flock=Mock(), LOCK_EX=2, LOCK_NB=4)}),
            patch.object(speed, "LOCK", self.t.directory/"local.lock"),
            patch.object(speed, "enabled", return_value=True),
            patch.object(speed, "dynamic", return_value=True),
            patch.object(speed, "read_state", side_effect=lambda: copy.deepcopy(state)),
            patch.object(speed, "activate"),
            patch.object(speed, "install", side_effect=install),
            patch.object(speed, "verified", side_effect=lambda _, s, t: speed.wire(s, t)),
            patch.object(speed, "observations", side_effect=lambda: ({"pid":1, "serial":len(names)}, names)),
            patch.object(probe, "snapshot", return_value={**f.VIEW, "config":GEN}),
            patch.object(probe, "identity", return_value=GEN),
            patch.object(probe, "bindings", return_value=LINKS),
            patch.object(probe.cross, "selected", return_value=(ROUTE, *f.PROFILE[1:])),
            patch.object(probe.cross, "Analysis", return_value=plan),
            patch.object(probe, "collect", side_effect=offline),
            patch.object(probe.time, "time", return_value=NOW) as clock,
        ):
            for i, count in enumerate((8, 16, 17)):
                clock.return_value = NOW + i*60
                report = probe.refresh(helper, "auto")
                self.assertEqual(len(report["rows"]), count)
                self.assertEqual(report["pending"], 17-count)
            self.assertCountEqual(seen, names)
            clock.return_value = NOW+180
            self.assertEqual(probe.refresh(helper, "auto")["status"], "idle")
            names[NEW] = HINTS[NEW]
            self.assertEqual(probe.refresh(helper, "auto")["lastTests"], 1)
            self.assertEqual(seen[-1], NEW)
            clock.return_value = NOW+240
            names[NEW] = (0, {A:5, B:5, C:0})
            self.assertEqual(probe.refresh(helper, "auto")["lastTests"], 0)
            self.assertIn(C, state["entries"][NEW]["known"])
            self.assertEqual(state["entries"][NEW]["measured"], NOW+180)
            clock.return_value = NOW+600
            self.assertEqual(probe.refresh(helper, "auto")["lastTests"], 8)
            self.assertCountEqual(seen[-8:], seen[:8])

    def test_arrivals_do_not_postpone_older_rechecks(self):
        old=self.run_plan(force=False)
        due=NOW+speed.INTERVAL-30
        self.assertEqual(old["nextDue"],due)
        hints={**HINTS,"new.name.net":HINTS[NEW]}
        interleaved=self.run_plan(hints,old,NOW+120,force=False)
        self.assertEqual(interleaved["lastTests"],1)
        self.assertEqual(interleaved["nextDue"],due)
        renewed=self.run_plan(hints,interleaved,due,force=False)
        self.assertEqual(renewed["lastTests"],1)
        self.assertEqual(renewed["entries"][NEW]["measured"],due)
        self.assertEqual(renewed["nextDue"],due+120)

    def test_rotating_a_records_refresh_scope_but_not_the_lease(self):
        one=self.run_plan()
        rotate={NEW:(0,{B:4,C:0})}
        self.assertTrue(probe.new_answers(one,rotate))
        two=self.run_plan(rotate,one,NOW+60,force=False)
        self.assertFalse(probe.new_answers(two,rotate))
        self.assertEqual(two["lastTests"],0)
        self.assertEqual(two["entries"][NEW]["measured"],NOW)
        self.assertEqual(two["entries"][NEW]["seen"][C],NOW+60)
        self.assertEqual(speed.captures(speed.wire(two,NOW+60)),{A+"/32",C+"/32"})
        reject={NEW:(0,{B:1,"2.2.2.1":0})}
        three=self.run_plan(reject,two,NOW+90,force=False)
        self.assertFalse(probe.new_answers(three,reject))
        self.assertEqual(speed.wire(two,NOW+90),speed.wire(three,NOW+90))
        with patch.object(speed,"MAX_CAPTURE",1):
            limit=self.run_plan(rotate,one,NOW+60,force=False)
            self.assertEqual(limit["limited"],1)
            self.assertEqual(one["entries"],limit["entries"])

    def test_full_capacity_rotates_only_after_a_healthy_replacement(self):
        one=self.run_plan()
        row=one["entries"][NEW]
        row["admitted"]=NOW-speed.LEASE
        hints={"more.name.net":HINTS[NEW]}
        with patch.object(speed,"MAX_ROWS",1):
            fail=lambda *a: {k:speed.sample([v[0]]*a[-1],[None]*a[-1]) for k,v in a[1].items()}
            more=self.run_plan(hints,one,NOW+60,measure=fail,force=False)
            self.assertEqual(more["entries"],one["entries"])
            healthy=self.run_plan(hints,one,NOW+60,force=False)
            self.assertEqual(set(healthy["entries"]),set(hints))
            self.assertEqual(healthy["entries"]["more.name.net"]["admitted"],NOW+60)

    def test_stale_lease_does_not_disable_newer_domain(self):
        one = self.run_plan()
        two = self.run_plan({"new.name.net":HINTS[NEW]},one,NOW+50)
        self.assertEqual(len(speed.wire(two,NOW+51)["rules"]),2)
        self.assertEqual([r["host"] for r in speed.wire(two,NOW+speed.LEASE)["rules"]],["new.name.net"])
        empty = self.run_plan({},two,NOW+speed.LEASE+80)
        self.assertEqual(empty["entries"],{})

    def test_stale_hints_do_not_renew_unvisited_names(self):
        one = self.run_plan()
        old = self.run_plan({},one,NOW+800,measure=lambda *args:self.fail("stale DNS"))
        self.assertEqual(one["entries"],old["entries"])
        again = self.run_plan(HINTS,one,NOW+800)
        self.assertEqual(again["entries"][NEW]["seen"], {A:NOW+799,B:NOW+790})
        self.assertEqual(again["entries"][NEW]["metrics"]["direct"]["rounds"],5)

    def test_backpressure_keeps_a_fresh_lease(self):
        one = self.run_plan()
        with patch.object(speed,"MAX_ROWS",1):
            old = self.run_plan({"new.name.net":HINTS[NEW]},one,NOW+200)
        self.assertEqual(old["limited"],1)
        self.assertEqual(old["entries"],one["entries"])
        with patch.object(probe,"MAX_SECONDS",0):
            state=self.run_plan(old=one)
        self.assertEqual(state["pending"],2)
        self.assertEqual(state["entries"],one["entries"])

    def test_speed_through_non_ai_group(self):
        old = self.run_plan()
        slower = lambda *args: pick(*args,winner="direct")
        middle=self.run_plan(old=old,now=NOW+600,measure=slower)
        self.assertEqual(middle["entries"][NEW]["reason"],"pending")
        later=self.run_plan(old=middle,now=NOW+1200,measure=slower)
        self.assertEqual(later["entries"][NEW]["mode"],"direct")
        self.assertEqual(later["entries"][NEW]["reason"],"faster")
        self.assertFalse(speed.captures(speed.wire(later,NOW+1201)))

    def test_socket_hints_reject_corruption(self):
        data = dict(schema=1,pid=32,observed=100,serial=1,busy=0,dropped=0,
                    items=[[NEW,10,[[A,1],[B,10]]]])
        info,read = speed.decode_hints(data,32)
        self.assertEqual(read,HINTS)
        self.assertNotIn("items",info)
        for key,wrong in [("pid",45),("schema",2),("serial",-2),("busy",True),
                          ("items",[[NEW,1800,[[A,0]]]]),("items",[["local.test",0,[[B,0]]]]),
                          ("items",[[NEW,2,[["10.0.1.20",2]]]]),("items",data["items"]*2)]:
            with self.assertRaises(ValueError):
                speed.decode_hints({**data,key:wrong},32)

    def test_unsafe_names_never_start_a_probe(self):
        for name in ["localhost","--flag","1.1.1.1","foo.local","a.lan","a.corp","x.home",
                     "host.test","a.arpa","a.invalid","a.internal","foo.onion","x.example",
                     "x.co:123","a.com/","bad\nx.net","x..com","A.org","-a.co","a-.co",
                     "x."+"s"*64+".org", "192.0.2.1", "*.name.net", "ninth.net."]:
            with self.subTest(host=name),patch.object(probe.subprocess,"run") as run:
                self.assertFalse(speed.safe_host(name))
                self.assertIsNone(probe.request("proxy",name,B,"mock"))
                self.assertIsNone(probe.request("direct",name,A,None))
                run.assert_not_called()
        self.assertTrue(speed.safe_host("xn--bcher-kva.de"))

    def test_direct_is_pinned_without_argv_leaks(self):
        with patch.object(probe.subprocess, "run") as run:
            run.return_value.returncode=0
            run.return_value.stdout=b"204 0 0.287"
            self.assertEqual(probe.request("direct",NEW,A,None),287)
            args = " ".join(run.call_args.args[0])
            self.assertNotIn(NEW,args)
            self.assertNotIn(A,args)
            self.assertNotIn("-k",args)
            self.assertNotIn("--location",args)
            self.assertIn(f"{NEW}:443:{A}",run.call_args.kwargs["input"].decode())
            for output in (b"404 0 0.8",b"200 1 0.3",b"403 0 0.03"):
                run.return_value.stdout=output
                self.assertIsNone(probe.request("direct",NEW,A,None))

    def test_group_binding_uses_exactly_one_valid_member(self):
        path = Path(self.t.site).parent/"groups.db"
        with closing(sqlite3.connect(path)) as conn:
            conn.executescript("""create table groups(id,name); create table nodes(id,link);
                create table group_nodes(group_id,node_id); create table group_subscriptions(group_id);
                insert into groups values(1,'proxy'),(2,'ai'),(3,'tg'),(4,'video');
                insert into nodes values(1,'test://first.invalid'),(2,'test://second.invalid');
                insert into group_nodes values(1,1),(2,2),(3,2),(4,1);""")
            self.assertEqual(set(probe.bindings(path)), {"proxy","ai","video"})
            conn.executescript("insert into group_subscriptions values(4);insert into group_nodes values(2,1);")
            self.assertEqual(probe.bindings(path),{"proxy":"test://first.invalid"})

    def test_public_receipt_only_tracks_relevant_private_leases(self):
        def key(rules):
            with patch.object(f,"VIEW",dict(f.VIEW,egress=rules)):
                return self.t.capture(key_only=True)
        original=key([])
        self.assertEqual(original,key([dict(host=NEW,capture=[],mode="direct")]))
        self.assertNotEqual(original,key([dict(host=NEW,capture=[A],mode="proxy")]))
        self.assertNotEqual(original,key([dict(host="minimax.io",capture=[],mode="direct")]))

    def test_antt_can_replay_implicit_group_and_its_shared_neighbor(self):
        for winner in ("direct", "proxy"):
            data = synthetic_proof(self.t, winner)
            f.checker.account(data)
            self.assertEqual({r[8] for r in data["cases"] if r[9]==2},
                             {2} if winner=="proxy" else {0,6})
            self.assertNotIn("google",json.dumps(data))
            for slot in (17,18,19):
                damaged=copy.deepcopy(data)
                row=next(r for r in damaged["cases"] if r[9]==2 and r[6])
                row[slot]=1 if slot==17 else 1-row[slot]
                with self.assertRaises(RuntimeError):
                    f.checker.account(damaged)


def synthetic_proof(t,winner):
    record = {"host":"www.google.com","mode":winner,"group":"proxy","fallback":True,
              "known":[A,B],"capture":[A] if winner=="proxy" else [],"good":[B if winner=="proxy" else A]}
    view=dict(f.VIEW,egress=[record])
    cases=[]
    with patch.object(f,"PROFILE",(ROUTE,*f.PROFILE[1:])),patch.object(f,"VIEW",view):
        data=t.capture(inputs=f.rows(),proof=cases)
    return {**data,"cases":cases}


if __name__ == "__main__":
    unittest.main()
