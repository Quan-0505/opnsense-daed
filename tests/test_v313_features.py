import json
import sqlite3
import sys
import tempfile
import unittest
import xml.etree.ElementTree as ET
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
LIBEXEC = ROOT / "os-daed/usr/local/libexec/daed"
if str(LIBEXEC) not in sys.path:
    sys.path.insert(0, str(LIBEXEC))

import daed_states as states_mod
import daed_trace as trace_mod


SAMPLE_PF_VVSS = """\
No ALTQ support in kernel
all tcp 198.51.100.10:443 <- 192.0.2.25:48922       ESTABLISHED:CLOSING
   age 00:06:43, expires in 00:09:14, 12:1 pkts
   id: 9a007a6b00000000 creatorid: dd53edaa
   origif: vtnet1
all tcp 100.64.10.20:48515 (192.168.77.25:48922) -> 198.51.100.10:443       CLOSING:ESTABLISHED
   age 00:06:43, expires in 00:09:14, 12:1 pkts
   id: 9b007a6b00000000 creatorid: dd53edaa route-to: 100.64.0.1@pppoe0
   origif: pppoe0
all udp 192.168.77.25:53123 -> 223.5.5.5:53       SINGLE:NO_TRAFFIC
   age 02:15:11, expires in 00:00:40, 120:0 pkts
   id: aa11bb2200000001 creatorid: dd53edaa
   origif: pppoe0
all udp 100.64.10.20:41641 -> 208.111.34.178:3478       MULTIPLE:MULTIPLE
   age 01:00:00, expires in 00:00:59, 50:50 pkts
   id: cc33dd4400000002 creatorid: dd53edaa
   origif: pppoe0
all udp 192.168.88.2:40000 -> 1.1.1.1:53       SINGLE:NO_TRAFFIC
   age 00:01:00, expires in 00:00:30, 5:0 pkts
   id: ee55ff6600000003 creatorid: dd53edaa
   origif: pppoe0
all udp 192.168.77.25:51820 -> 192.168.10.1:51820       MULTIPLE:MULTIPLE
   age 00:10:00, expires in 00:00:50, 9:9 pkts
   id: ff66778800000004 creatorid: dd53edaa
   origif: pppoe0
"""


def _make_trace_db(db_path):
    conn = sqlite3.connect(db_path)
    try:
        conn.executescript(
            """
            CREATE TABLE configs (id INTEGER PRIMARY KEY, name TEXT, selected INTEGER, global TEXT);
            CREATE TABLE dns (id INTEGER PRIMARY KEY, name TEXT, selected INTEGER, dns TEXT);
            CREATE TABLE routings (id INTEGER PRIMARY KEY, name TEXT, selected INTEGER, routing TEXT);
            CREATE TABLE groups (id INTEGER PRIMARY KEY, name TEXT);
            INSERT INTO configs (id, name, selected, global) VALUES (1, 'global', 1, 'global { lan_interface: vtnet1 }');
            INSERT INTO groups (id, name) VALUES (1, 'proxy'), (2, 'ai');
            INSERT INTO dns (id, name, selected, dns) VALUES (1, 'default', 1, '
                dns {
                    upstream {
                        alidns: "udp://223.5.5.5:53"
                        googledns: "tcp://8.8.8.8:53"
                    }
                    routing {
                        request {
                            qname(suffix: baidu.com) -> alidns
                            fallback: googledns
                        }
                        response {
                            fallback: accept
                        }
                    }
                }
            ');
            INSERT INTO routings (id, name, selected, routing) VALUES (1, 'default', 1, '
                routing {
                    domain(suffix: openai.com) -> ai
                    domain(suffix: baidu.com) -> direct
                    dip(1.1.1.1/32) && dport(443) -> proxy
                    fallback: proxy
                }
            ');
            """
        )
        conn.commit()
    finally:
        conn.close()


class V313StatesSweepTests(unittest.TestCase):
    def test_parse_and_detect_only_un_natted_wan_states(self):
        parsed = states_mod.parse_pf_states(SAMPLE_PF_VVSS)
        self.assertEqual(len(parsed), 6)
        # Double-NAT WAN IP 192.168.88.2 must never be flagged as leaked RFC1918
        bad = states_mod.find_un_natted_wan_states(
            parsed,
            wan_iface="pppoe0",
            wan_ips=["100.64.10.20", "192.168.88.2"],
        )
        self.assertEqual(len(bad), 1)
        self.assertEqual(bad[0]["left_ip"], "192.168.77.25")
        self.assertEqual(bad[0]["right_ip"], "223.5.5.5")
        self.assertEqual(bad[0]["id"], "aa11bb2200000001")
        self.assertEqual(bad[0]["creatorid"], "dd53edaa")

    def test_surgical_sweep_and_old_wan_ip_without_global_flush(self):
        with tempfile.TemporaryDirectory() as tmp:
            wan_state = Path(tmp) / "wan-ip.state"
            report = Path(tmp) / "state-sweep.json"
            wan_state.write_text(
                json.dumps({"wan_iface": "pppoe0", "wan_ip": "100.64.11.22", "updated_at": 1}),
                encoding="utf-8",
            )
            calls = []

            def fake_run(args, timeout=8):
                calls.append(list(args))
                if args[:4] == ["/sbin/route", "-n", "get", "default"]:
                    return 0, "   interface: pppoe0\n   gateway: 100.64.0.1\n", ""
                if args == ["/sbin/ifconfig", "pppoe0"]:
                    return 0, "pppoe0: flags=88d1<UP,POINTOPOINT,RUNNING>\n\tinet 100.64.10.20 --> 100.64.0.1\n", ""
                if args == ["/sbin/ifconfig"]:
                    return 0, "\tinet 192.0.2.1 netmask 0xffffff00\n\tinet 100.64.10.20 --> 100.64.0.1\n", ""
                if args == ["/sbin/pfctl", "-vvss"]:
                    return 0, SAMPLE_PF_VVSS, ""
                if args[:3] == ["/sbin/pfctl", "-k", "id"]:
                    return 0, "killed 1 states\n", ""
                if args[:2] == ["/sbin/pfctl", "-k"]:
                    return 0, "killed 3 states\n", ""
                return 1, "", "unexpected"

            dry = states_mod.sweep_stale_states(
                fake_run, dry_run=True, wan_state_path=wan_state, report_path=report
            )
            self.assertEqual(dry["status"], "ok")
            self.assertEqual(dry["un_natted_found"], 2)
            self.assertEqual(dry["un_natted_killed"], 0)
            self.assertEqual(dry["old_wan_ip"], "100.64.11.22")
            self.assertFalse(dry["old_wan_killed"])
            self.assertFalse(any("-k" in c or "-F" in c for c in calls))

            calls.clear()
            live = states_mod.sweep_stale_states(
                fake_run, dry_run=False, wan_state_path=wan_state, report_path=report
            )
            self.assertEqual(live["un_natted_killed"], 2)
            self.assertTrue(live["old_wan_killed"])
            self.assertIn(["/sbin/pfctl", "-k", "id", "-k", "aa11bb2200000001/dd53edaa"], calls)
            self.assertIn(["/sbin/pfctl", "-k", "100.64.11.22"], calls)
            self.assertFalse(any("-F" in c for c in calls))
            saved = json.loads(wan_state.read_text(encoding="utf-8"))
            self.assertEqual(saved["wan_ip"], "100.64.10.20")


class V313RouteTraceTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db = Path(self.tmp.name) / "daed.db"
        _make_trace_db(self.db)
        self.ifaces = [{"key": "lan", "device": "vtnet1", "cidr": "192.0.2.1/24"}]
        self.env = {
            "DAED_SCOPE_MODE": "lan",
            "DAED_INCLUDE_SOURCES": "",
            "DAED_EXCLUDE_SOURCES": "192.0.2.10/32",
            "DAED_DNS_HIJACK": "1",
        }

    def tearDown(self):
        self.tmp.cleanup()

    def test_excluded_client_bypasses_by_scope(self):
        res = trace_mod.trace_target(
            target="https://openai.com/v1/models",
            env=self.env,
            ifaces=self.ifaces,
            db_path=self.db,
            client_ip="192.0.2.10",
            pf_table="daed_route4",
            pf_test_fn=lambda tbl, ip: False,
            resolve_fn=lambda host: ["104.18.32.47"],
        )
        self.assertEqual(res["status"], "ok")
        self.assertEqual(res["target"], "openai.com")
        self.assertEqual(res["verdict"], "bypass_by_scope")
        self.assertFalse(res["scope"]["intercepted"])
        self.assertEqual(res["scope"]["reason"], "excluded")

    def test_pf_kernel_bypass_direct_verdict(self):
        res = trace_mod.trace_target(
            target="www.baidu.com",
            env=self.env,
            ifaces=self.ifaces,
            db_path=self.db,
            client_ip="192.0.2.25",
            pf_table="daed_route4",
            pf_test_fn=lambda tbl, ip: ip == "110.242.68.66",
            resolve_fn=lambda host: ["110.242.68.66"],
        )
        self.assertEqual(res["verdict"], "pf_kernel_direct")
        self.assertTrue(res["pf"]["all_bypassed"])
        self.assertEqual(res["dns"]["upstream"], "alidns")

    def test_daed_routing_rule_match_domain_and_ip(self):
        res_ai = trace_mod.trace_target(
            target="api.openai.com",
            env=self.env,
            ifaces=self.ifaces,
            db_path=self.db,
            client_ip="192.0.2.25",
            proto="tcp",
            port=443,
            pf_table="daed_route4",
            pf_test_fn=lambda tbl, ip: False,
            resolve_fn=lambda host: ["104.18.32.47"],
        )
        self.assertEqual(res_ai["verdict"], "daed_rule")
        self.assertEqual(res_ai["verdict_target"], "ai")
        self.assertEqual(res_ai["dns"]["upstream"], "googledns")

        res_ip = trace_mod.trace_target(
            target="1.1.1.1",
            env=self.env,
            ifaces=self.ifaces,
            db_path=self.db,
            client_ip="",
            proto="tcp",
            port=443,
            pf_table="daed_route4",
            pf_test_fn=lambda tbl, ip: False,
        )
        self.assertEqual(res_ip["kind"], "ip")
        self.assertEqual(res_ip["verdict"], "daed_rule")
        self.assertEqual(res_ip["verdict_target"], "proxy")

    def test_invalid_target_rejected(self):
        with self.assertRaises(ValueError):
            trace_mod.normalize_target("not a domain; rm -rf /")


class V313ArtifactsAndWidgetTests(unittest.TestCase):
    def test_native_widget_metadata_js_and_controller(self):
        meta_path = ROOT / "os-daed/usr/local/opnsense/www/js/widgets/Metadata/Daed.xml"
        js_path = ROOT / "os-daed/usr/local/opnsense/www/js/widgets/Daed.js"
        self.assertTrue(meta_path.is_file())
        self.assertTrue(js_path.is_file())
        tree = ET.parse(meta_path)
        self.assertEqual(tree.findtext("./Daed/filename"), "Daed.js")
        self.assertEqual(tree.findtext("./Daed/endpoints/endpoint"), "/api/daed/service/health")
        js = js_path.read_text(encoding="utf-8")
        self.assertIn("extends BaseTableWidget", js)
        self.assertIn("/api/daed/service/health", js)

        ctrl = (ROOT / "os-daed/usr/local/opnsense/mvc/app/controllers/OPNsense/Daed/Api/ServiceController.php").read_text(encoding="utf-8")
        for fn in ("healthAction", "sweepStatesAction", "traceRouteAction"):
            self.assertIn(f"function {fn}(", ctrl)

        actions = (ROOT / "os-daed/usr/local/opnsense/service/conf/actions.d/actions_daed.conf").read_text(encoding="utf-8")
        for sec in ("[health]", "[sweep-states]", "[sweep-states-dry]", "[trace-route]"):
            self.assertIn(sec, actions)

        wd = (ROOT / "os-daed/usr/local/libexec/daed/daed-watchdog.sh").read_text(encoding="utf-8")
        self.assertIn("/usr/bin/logger -t daed", wd)

        ver = json.loads((ROOT / "os-daed/usr/local/opnsense/version/daed").read_text(encoding="utf-8"))
        parts = tuple(int(x) for x in ver["product_version"].split(".")[:2])
        self.assertGreaterEqual(parts, (3, 13))


if __name__ == "__main__":
    unittest.main()
