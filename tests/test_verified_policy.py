"""Regression tests for configuration, error reporting and scoped PF transactions."""
import base64
import contextlib
import io
import ipaddress
import json
import struct
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from test_daed_helper import daed_helper as h


LAN = [{"key": "lan", "device": "vtnet1", "ip": "192.0.2.1", "subnet": "24"}]
SCOPE = {"DAED_SCOPE_MODE": "lan", "DAED_EXCLUDE_SOURCES": "192.0.2.37/32"}


class ScopeCompiler(unittest.TestCase):
    def test_scope_never_captures_protected_workstation(self):
        for mode in ["lan", "selected"]:
            env = dict(SCOPE, DAED_SCOPE_MODE=mode, DAED_INCLUDE_SOURCES="192.0.2.0/24")
            lines, tables = h.compile_plan(env, LAN, "/var/run/daed/test")
            found = {str(ip) for net in tables["daed_clients4"] for ip in ipaddress.ip_network(net)}
            self.assertEqual(found, {"192.0.2."+str(i) for i in range(2,255) if i != 37})
            self.assertFalse(any("from any" in line or "from 192.0.2.37 " in line for line in lines))
            self.assertTrue(all("from <daed_clients4>" in line for line in lines if "route-to" in line))

    def test_blank_typed_scope_never_selects_everyone(self):
        for value in ("", "  ", ",", "none", "0.0.0.0/0", "192.0.2.37", "192.0.2.15/24", "not-an-address"):
            with self.subTest(value=value), self.assertRaises(ValueError):
                h.compile_plan(dict(SCOPE, DAED_SCOPE_MODE="selected", DAED_INCLUDE_SOURCES=value), LAN, "file")

    def test_unset_or_unknown_scope(self):
        self.assertEqual(h.mode_of({}), "observe")
        with self.assertRaises(ValueError):
            h.mode_of({"DAED_SCOPE_MODE": "invalid"})
        with self.assertRaises(ValueError):
            h.compile_plan({"DAED_INCLUDE_SOURCES": " "}, LAN, "file")

    def test_multiple_lans_and_ipv6_exclusions(self):
        lans = [dict(LAN[0], ip6="2001:db8::1",subnet6="64"),
                dict(LAN[0],device="ix1",ip="198.51.100.1",ip6="2001:db8:1::1",subnet6="64")]
        env = dict(SCOPE, DAED_IPV6_PROXY="1", DAED_EXCLUDE_SOURCES="192.0.2.37/32,2001:db8::4/128")
        _, tables = h.compile_plan(env, lans, "test")
        self.assertEqual(len(tables), 4)
        self.assertFalse(any(ipaddress.ip_address("2001:db8::4") in ipaddress.ip_network(n)
                             for n in tables["daed_clients6"]))
        self.assertTrue(any(ipaddress.ip_address("2001:db8::5") in ipaddress.ip_network(n)
                            for n in tables["daed_clients6"]))

    def test_unsupported_ipv6_not_silent(self):
        with self.assertRaises(ValueError):
            h.compile_plan(dict(SCOPE,DAED_SCOPE_MODE="selected",DAED_INCLUDE_SOURCES="2001:db8::1"), LAN, "test")
        with self.assertRaises(ValueError):
            h.compile_plan(dict(SCOPE,DAED_IPV6_PROXY="1"), LAN, "test")

    def test_no_unknown_or_dynamic_lan_fallback(self):
        for ifaces in ([], [dict(LAN[0],ip="dhcp")], [dict(LAN[0],device="lo0")]):
            with self.assertRaises(ValueError):
                h.compile_plan(SCOPE, ifaces, "file")

    def test_preserve_native_management_and_lan_dns(self):
        rules = h.build_pf_anchor_lines(SCOPE, LAN)
        self.assertFalse(any("from any to (self)" in x for x in rules))
        self.assertEqual(sum("to any port 53" in x for x in rules), 1)
        self.assertNotIn("port 53", "\n".join(h.build_pf_anchor_lines(dict(SCOPE, DAED_DNS_HIJACK="0"),LAN)))

    def test_token_validation_does_not_accept_partial_changes(self):
        for value in ("no", "not a valid request", "{}", "null"):
            with self.assertRaises(ValueError):
                h._trial_request(value)


class VerifiedOperations(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.d = Path(tmp.name)
        entries = "10.0.0.0/8\n172.16.0.0/12\n192.168.0.0/16\nfc00::/7\n"
        (self.d/"direct").write_text(entries, encoding="utf-8")
        self.env = dict(SCOPE, DAED_ENABLED="1", DAED_BYPASS_MODE="private_only")
        self.lines = []
        self.tables = {}
        self.fault = None
        self.up = True
        self.ready = {"runtimeRunning":True,"productReady":True}
        self.calls = []
        p = patch.multiple(h, PF_ANCHOR_FILE=self.d/"anchor", PF_TABLE_FILE=self.d/"direct",
                           TRIAL_FILE=self.d/"trial", STATS_CACHE=self.d/"stat", CONFIG_XML=self.d/"cfg",
                           BACKUP_DIR=self.d/"no-backup", run_cmd=self.command,
                           parse_env=lambda:dict(self.env), resolve_opnsense_interfaces=lambda key:LAN,
                           _ready=lambda:dict(self.ready), _spawn_guard=lambda token:None, pf_lock=contextlib.nullcontext)
        p.start()
        self.addCleanup(p.stop)
        s = contextlib.redirect_stdout(io.StringIO())
        s.__enter__()
        self.addCleanup(s.__exit__,None,None,None)
        e = contextlib.redirect_stderr(io.StringIO())
        e.__enter__()
        self.addCleanup(e.__exit__,None,None,None)

    def command(self, args, timeout=8):
        self.calls.append(list(args))
        error = (1, "", "injected failure")
        if args[0].endswith("ifconfig"):
            return (0, "flags=101<UP,RUNNING>" if self.up else "flags=100<POINTOPOINT>", "")
        if args == ["/sbin/pfctl","-sr"]:
            return (0, 'anchor "daed" all' if self.fault != "root" else "", "")
        if args[0].endswith("arp"):
            return (0,"? (192.0.2.4) at 02:00:00:00:00:12 on vtnet1\n", "")
        self.assertEqual(args[:3], ["/sbin/pfctl","-a","daed"])
        if "-F" in args:
            if self.fault == "release":
                return error
            if self.fault != "residual":
                self.lines.clear()
            return 0,"",""
        if "-nf" in args:
            return error if self.fault == "syntax" else (0,"","")
        if args[3] == "-f":
            self.lines = []
            for line in Path(args[4]).read_text(encoding="utf-8").splitlines():
                if line.startswith("table <daed_clients"):
                    self.tables[line.split("<")[1].split(">")[0]] = line.split("{ ")[1].split(" }")[0].replace(", ","\n")
                if line.startswith("pass quick"):
                    self.lines.append(line)
                if line.startswith("pass in"):
                    for proto in ("tcp","udp"):
                        self.lines.append(line.replace("{ tcp, udp }",proto).replace("port 53", "port = domain"))
            return 0,"",""
        if "replace" in args:
            if self.fault == "replace":
                return error
            self.tables[args[4]] = Path(args[-1]).read_text(encoding="utf-8")
            return 0,"",""
        if "-vvs" in args:
            return 1, "", "metadata not available"
        if "show" in args:
            if self.fault == "show":
                return error
            if self.fault == "drift" and args[4]=="daed_clients4":
                return 0,"192.0.2.0/24",""
            return 0,self.tables.get(args[4],""),""
        if "-sr" in args or "-vsr" in args:
            return 0,"\n".join(self.lines),""
        self.fail("unexpected operation")

    def test_release_verification(self):
        self.assertEqual(h.apply_pf(),0)
        self.assertEqual(h.verify_pf(),0)
        for fault in ("release","residual"):
            self.fault=fault
            self.assertNotEqual(h.clear_pf(),0)
        self.fault=None
        self.assertEqual(h.clear_pf(),0)

    def test_replace_and_readback_failure_release_anchor(self):
        for fault in ("replace","show","drift"):
            self.fault=fault
            self.assertNotEqual(h.apply_pf(),0)
            self.assertFalse(self.lines)

    def test_precheck_failure_makes_no_runtime_write(self):
        for fault in ("syntax","root"):
            self.fault=fault
            self.assertNotEqual(h.apply_pf(),0)
        self.assertFalse(any("-f" in args for args in self.calls))

    def test_down_or_not_ready_does_not_arm(self):
        self.up=False
        self.assertNotEqual(h.apply_pf(),0)
        self.up=True
        self.ready={}
        self.assertNotEqual(h.apply_pf(),0)
        self.assertFalse(any("-f" in args for args in self.calls))

    def test_failed_table_read_never_uses_disk_count(self):
        self.fault="show"
        self.assertIsNone(h.inspect_pf()["direct_table_entries"])

    def test_trial_revert_timeout_and_unknown_ticket(self):
        self.assertEqual(h.apply_pf(),0)
        saved=self.lines[:]
        params={"scope_mode":"observe","include_sources":"","exclude_sources":""}
        value=base64.urlsafe_b64encode(json.dumps(params).encode()).decode().rstrip("=")
        for action in ("revert","confirm"):
            state=h._transaction("trial",value)
            self.assertEqual(state["status"],"pending")
            self.assertFalse(any("route-to" in line for line in self.lines))
            self.assertEqual(h._transaction("confirm","wrong")["status"],"expired")
            self.assertEqual(self.env["DAED_SCOPE_MODE"],"lan")
            if action=="confirm":
                t=h._pending()
                t["deadline"]=0
                h.write_atomic(h.TRIAL_FILE,json.dumps(t))
            self.assertEqual(h._transaction(action,state["id"])["status"],"restored")
            self.assertEqual(self.lines,saved)

    def test_scope_can_be_confirmed_once(self):
        self.assertEqual(h.apply_pf(),0)
        desired={"scope_mode":"selected","include_sources":"192.0.2.4","exclude_sources":"192.0.2.37"}
        value=base64.urlsafe_b64encode(json.dumps(desired).encode()).decode().rstrip("=")
        self.assertEqual(h._transaction("plan",value)["after"],1)
        state=h._transaction("trial",value)
        self.assertEqual(state["status"],"pending")
        def commit(old,new):
            self.assertEqual(old,h._scope_values(self.env))
            self.env.update(h._merge(self.env,new))
        with patch.object(h,"_save_scope",commit):
            self.assertEqual(h._transaction("confirm",state["id"])["status"],"confirmed")
            self.assertEqual(h._transaction("confirm",state["id"])["status"],"expired")
        self.assertFalse(h.TRIAL_FILE.exists())
        self.assertEqual(h.verify_pf(),0)

    def test_telemetry_never_claims_a_missing_anchor_is_healthy(self):
        pf=h.inspect_pf()
        self.assertEqual(h.health_state(True,self.ready,{"up":True},pf,"lan"),"degraded")
        self.assertEqual(h.health_state(True,{},{"up":True},pf,"lan"),"unknown")
        self.assertEqual(h.health_state(False,{},{"up":False},dict(pf,readable=False),"lan"),"unknown")

    def test_diagnostics_report_real_drops_and_missing_backup(self):
        tun=dict(up=True,counters_valid=True,ipkts=100,opkts=120,mtu=1500,ierrs=2,oerrs=0,idrop=17)
        with patch.multiple(h,read_pid_and_proc=lambda:dict(pid=111,rss_mb=12),inspect_tun=lambda:tun,
                            inspect_nics=lambda e:[],read_watchdog_pid=lambda:99,
                            dns_probe=lambda:(False,"SERVFAIL")),contextlib.redirect_stdout(io.StringIO()) as out:
            h.diagnose()
        result=json.loads(out.getvalue())
        self.assertFalse(result["ok"])
        self.assertIn("丢包 17",result["checks"][1]["detail"])
        self.assertEqual(result["checks"][2]["status"],"fail")
        self.assertEqual(result["checks"][-1]["status"],"warn")


class DnsSourceDiagnostics(unittest.TestCase):
    unrelated = ("USER COMMAND PID FD PROTO LOCAL FOREIGN\n"
                 "root daed 8 9 udp4 192.0.2.9:43832 198.51.100.1:53\n"
                 "root daed 7 3 udp4 192.0.2.9:53 198.51.100.1:4096\n"
                 "root daed 7 5 udp6 [::1]:33985 [::1]:53\n")

    def rows(self, count, local="192.0.2.5"):
        return self.unrelated + "".join(
            f"root daed 7 {i} udp4 {local}:{40000+i} 198.51.100.1:53\n" for i in range(count)
        )

    def test_detects_stale_sockets_and_checks_each_resolver_only_once(self):
        for local, expected in (("192.0.2.8", "warn"), ("192.0.2.5", "pass")):
            with self.subTest(local=local), patch.object(h, "run_cmd", return_value=(0, self.rows(4, local), "")), \
                    patch.object(h, "_dns_route_source", return_value=ipaddress.ip_address("192.0.2.5")) as probe:
                status, detail = h.dns_route_check(7)
                self.assertEqual(status, expected)
                probe.assert_called_once_with(ipaddress.ip_address("198.51.100.1"))
                self.assertIn("4/4" if expected == "warn" else "4 条", detail)
                self.assertNotIn(local, detail)
                self.assertNotIn("198.51.100.", detail)

    def test_ignores_other_processes_transports_and_inbound_packets(self):
        with patch.object(h, "run_cmd", return_value=(0, self.unrelated, "")), \
                patch.object(h, "_dns_route_source") as probe:
            self.assertEqual(h.dns_route_check(7)[0], "idle")
            probe.assert_not_called()

    def test_unavailable_route_and_failed_inspection_do_not_report_success(self):
        with patch.object(h, "run_cmd", return_value=(0, self.rows(1), "")), \
                patch.object(h, "_dns_route_source", side_effect=OSError("no route")):
            self.assertEqual(h.dns_route_check(7)[0], "warn")
        with patch.object(h, "run_cmd", return_value=(1, "", "error")):
            self.assertEqual(h.dns_route_check(7)[0], "warn")

    def test_limits_probe_count_on_large_lists(self):
        rows = "".join(f"root daed 7 {i} udp4 192.0.2.5:40000 198.51.100.{i}:53\n" for i in range(1, 50))
        with patch.object(h, "run_cmd", return_value=(0, rows, "")), \
                patch.object(h, "_dns_route_source", return_value=ipaddress.ip_address("192.0.2.5")) as probe:
            self.assertEqual(h.dns_route_check(7)[0], "warn")
            self.assertEqual(probe.call_count, 32)


class PerformanceSample(unittest.TestCase):
    def setUp(self):
        self.metrics = dict.fromkeys(h._PERF_FIELDS, 0)
        self.metrics.update(schema=1, valid=True, age_ms=360, interval_ms=1012, cpu_permille=37,
                            work_p95_bound_us=25, work_max_us=54, reactor="kqueue",
                            tcp_capacity=2048, udp_in_capacity=2048, udp_out_capacity=4096,
                            tun_pending_capacity=256)
        self.engine = {"active": True, "stats": self.metrics}
        self.ready = {"ready": True, "freebsdTun": self.engine}

    def test_excludes_recovered_backpressure_and_unknown_keys(self):
        self.metrics.update(tun_backpressure=100, tun_retries_ok=230,
                            tun_write_errors=2, tun_queue_full=3, udp_in_full=5,
                            udp_out_invalid=3, udp_out_closed=2, udp_in_closed=1,
                            private="private", bridge_errors=9)
        report = h.performance_sample(self.ready)
        self.assertEqual((report["state"], report["cpu_permille"]), ("active", 37))
        self.assertEqual((report["tun_failed"], report["udp_dropped"]), (5, 11))
        self.assertNotIn("private", report)
        self.assertEqual(report["bridge_errors"], 9)

    def test_bridge_error_counts_are_optional_and_reconciled(self):
        self.metrics["bridge_errors"] = 10
        self.assertNotIn("bridge_details", h.performance_sample(self.ready))
        valid = dict(reset=3, pipe=1, refused=2, other=4)
        self.metrics["bridge_details"] = dict(valid, private="excluded")
        report = h.performance_sample(self.ready)
        self.assertEqual(report["bridge_details"], valid)
        self.assertEqual(report["bridge_errors"], 10)
        for item in ([], None, {}, dict(valid, pipe=True), dict(valid, refused="2"),
                     dict(valid, reset=1), dict(valid, reset=-3, other=10)):
            with self.subTest(details=item), patch.dict(self.metrics, {"bridge_details": item}):
                report = h.performance_sample(self.ready)
                self.assertNotIn("bridge_details", report)
                self.assertEqual(report["state"], "active")
                self.assertEqual(report["bridge_errors"], 10)

    def test_only_validated_reject_counts_are_exposed(self):
        self.metrics["parse_rejects"] = 7
        self.assertNotIn("reject_details", h.performance_sample(self.ready))
        causes = dict(ip=0, other=1, fragment=0, udp=0, tcp=2, syn=4)
        self.metrics["reject_details"] = dict(causes, private="private")
        self.assertEqual(h.performance_sample(self.ready)["reject_details"], causes)
        for obj in (None, [], {}, dict(causes, other=True), dict(causes, fragment=1),
                    dict(causes, ip=-1, udp=1), dict(causes, other="1")):
            with self.subTest(details=obj), patch.dict(self.metrics, {"reject_details": obj}):
                report = h.performance_sample(self.ready)
                self.assertNotIn("reject_details", report)
                self.assertEqual(report["parse_rejects"], 7)
                self.assertEqual(report["state"], "active")

    def test_unknown_is_not_zero(self):
        self.assertEqual(h.performance_sample({}), {"state": "unknown"})
        self.assertEqual(h.performance_sample({"ready": True}), {"state": "unsupported"})
        self.assertEqual(h.performance_sample({"freebsdTun": {"active": False}}), {"state": "inactive"})
        self.engine["workerFailed"] = True
        self.assertEqual(h.performance_sample(self.ready), {"state": "failed"})
        self.engine.pop("workerFailed")
        self.metrics["valid"] = False
        self.assertEqual(h.performance_sample(self.ready), {"state": "warming"})
        self.metrics.update(valid=True, age_ms=6000)
        self.assertEqual(h.performance_sample(self.ready), {"state": "stale", "age_ms": 6000})
        self.metrics.update(age_ms=400, cpu_permille=None, reactor="poll")
        self.assertEqual(h.performance_sample(self.ready)["state"], "active")
        self.assertIsNone(h.performance_sample(self.ready)["cpu_permille"])

    def test_rejects_malformed_or_impossible_sample(self):
        for key, value in (("reactor", []), ("tcp_active", True), ("cpu_permille", 1001),
                           ("age_ms", -1), ("tcp_peak", 2050), ("tun_pending", 257),
                           ("udp_out_depth", 4100), ("udp_in_capacity", 0),
                           ("work_p95_bound_us", 56), ("interval_ms", 0),
                           ("signal_errors", 2**54)):
            with self.subTest(key=key), patch.dict(self.metrics, {key:value}):
                self.assertEqual(h.performance_sample(self.ready), {"state": "unknown"})
        del self.metrics["udp_out_closed"]
        self.assertEqual(h.performance_sample(self.ready), {"state": "unknown"})

    def test_pf_stats_use_anchor_and_name_or_fall_back(self):
        output = ("-pa-r--\tdaed_clients4\tdaed\n\tAddresses: 7\n"
                  "-pa-r--\tdaed_direct\tdaed\n\tAddresses:   5466\n"
                  "-pa-r--\tdaed_direct\tother\n\tAddresses:  15\n")
        with patch.object(h, "run_cmd", return_value=(0,output,"")) as run:
            self.assertEqual(h._direct_count(), 5466)
            self.assertEqual(run.call_count, 1)
        for malformed in (output + output, "", "daed_direct\tdaed\nAddresses:   42\n"):
            with patch.object(h, "run_cmd", side_effect=[(0,malformed,""),(0,"10.0.0.0/8\n\n","")]) as run:
                self.assertEqual(h._direct_count(), 1)
                self.assertEqual(run.call_count, 2)
        with patch.object(h, "run_cmd", return_value=(1,"","")):
            self.assertIsNone(h._direct_count())

    def test_failed_worker_never_reports_healthy(self):
        pf = dict(readable=True, routes=4, table_readable=True, direct_table_entries=12)
        readiness = dict(runtimeRunning=True, productReady=True, ready=False)
        self.assertEqual(h.health_state(True, readiness, {"up":True}, pf, "lan"), "degraded")


class DnsProbe(unittest.TestCase):
    def test_response_flags_transaction_answers_and_lengths(self):
        question=b"\x07example\x03com\x00\x00\x01\x00\x01"
        query=struct.pack("!6H",44,256,1,0,0,0)+question
        answer=struct.pack("!HHHIH4s",0xc00c,1,1,90,4,b"\xc0\x00\x02\x04")
        good=struct.pack("!6H",44,0x8180,1,1,0,0)+question+answer
        self.assertTrue(h.validate_dns_reply(query,good))
        for data in (good[:-1],query,b"",b"\x11\x22"+good[2:],
                     struct.pack("!6H",44,0x8182,1,0,0,0)+question,
                     struct.pack("!6H",44,0x8180,1,0,0,0)+question,
                     struct.pack("!6H",44,0x8380,1,1,0,0)+question+answer):
            with self.assertRaises(ValueError):
                h.validate_dns_reply(query,data)
