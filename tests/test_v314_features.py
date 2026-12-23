import json
import sqlite3
import sys
import tempfile
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
LIBEXEC = ROOT / "os-daed/usr/local/libexec/daed"
if str(LIBEXEC) not in sys.path:
    sys.path.insert(0, str(LIBEXEC))

import daed_lint as lint_mod
import daed_trace as trace_mod


def _create_db(path, dns_text, route_text, groups=("proxy", "ai")):
    conn = sqlite3.connect(path)
    try:
        conn.executescript(
            """
            CREATE TABLE configs (id INTEGER PRIMARY KEY, name TEXT, selected INTEGER, global TEXT);
            CREATE TABLE dns (id INTEGER PRIMARY KEY, name TEXT, selected INTEGER, dns TEXT);
            CREATE TABLE routings (id INTEGER PRIMARY KEY, name TEXT, selected INTEGER, routing TEXT);
            CREATE TABLE groups (id INTEGER PRIMARY KEY, name TEXT);
            INSERT INTO configs (id, name, selected, global) VALUES (1, 'global', 1, 'global { lan_interface: vtnet1 }');
            """
        )
        for i, g in enumerate(groups, 1):
            conn.execute("INSERT INTO groups (id, name) VALUES (?, ?)", (i, g))
        conn.execute("INSERT INTO dns (id, name, selected, dns) VALUES (1, 'default', 1, ?)", (dns_text,))
        conn.execute("INSERT INTO routings (id, name, selected, routing) VALUES (1, 'default', 1, ?)", (route_text,))
        conn.commit()
    finally:
        conn.close()


class V314RuleLintTests(unittest.TestCase):
    def test_detects_dns_routing_asymmetry_and_apple_split(self):
        dns_text = """
        dns {
            upstream {
                alidns: "udp://223.5.5.5:53"
                googledns: "tcp+udp://8.8.8.8:53"
            }
            routing {
                request {
                    qname(
                        suffix:itunes.apple.com,
                        suffix:apps.apple.com,
                        full:gsa.apple.com,
                        suffix:example-asym.com
                    ) -> alidns
                    fallback: googledns
                }
                response {
                    fallback: accept
                }
            }
        }
        """
        route_text = """
        routing {
            domain(suffix:example-asym.com) -> proxy
            domain(
                suffix:itunes.apple.com,
                suffix:apps.apple.com,
                full:gsa.apple.com,
                full:courier2.push.apple.com
            ) -> direct
            fallback: proxy
        }
        """
        with tempfile.TemporaryDirectory() as tmp:
            db = Path(tmp) / "daed.db"
            _create_db(db, dns_text, route_text)
            res = lint_mod.audit_rules(db, env={"DAED_BYPASS_MODE": "alias_cn"}, geosite_path=Path(tmp) / "none.dat")
            self.assertEqual(res["status"], "ok")
            self.assertFalse(res["ok"])
            codes = {f["code"] for f in res["findings"]}
            self.assertIn("dns_routing_asymmetry", codes)
            self.assertIn("apple_subscription_split", codes)
            self.assertIn("apple_push_proxied", codes)

    def test_clean_apple_plan_a_passes_zero_warnings(self):
        dns_text = """
        dns {
            upstream {
                alidns: "udp://223.5.5.5:53"
                googledns: "tcp+udp://8.8.8.8:53"
            }
            routing {
                request {
                    qname(
                        full:iosapps.itunes.apple.com,
                        suffix:push.apple.com
                    ) -> alidns
                    qname(
                        suffix:itunes.apple.com,
                        suffix:apps.apple.com,
                        full:payments.apple.com,
                        full:gsa.apple.com
                    ) -> googledns
                    fallback: googledns
                }
                response {
                    fallback: accept
                }
            }
        }
        """
        route_text = """
        routing {
            domain(
                full:iosapps.itunes.apple.com,
                suffix:push.apple.com
            ) -> direct
            domain(
                suffix:itunes.apple.com,
                suffix:apps.apple.com,
                full:payments.apple.com,
                full:gsa.apple.com
            ) -> proxy
            fallback: proxy
        }
        """
        with tempfile.TemporaryDirectory() as tmp:
            db = Path(tmp) / "daed.db"
            _create_db(db, dns_text, route_text)
            res = lint_mod.audit_rules(db, env={"DAED_BYPASS_MODE": "alias_cn"}, geosite_path=Path(tmp) / "none.dat")
            self.assertEqual(res["status"], "ok")
            self.assertTrue(res["ok"])
            self.assertEqual(res["stats"]["warnings"], 0)
            self.assertEqual(res["findings"], [])

    def test_detect_client_doh_dot_filters_time_and_normal_traffic(self):
        with tempfile.TemporaryDirectory() as tmp:
            log_dir = Path(tmp)
            now = time.time()
            recent_ts = time.strftime("%Y-%m-%dT%H:%M:%S+08:00", time.localtime(now - 120))
            old_ts = time.strftime("%Y-%m-%dT%H:%M:%S+08:00", time.localtime(now - 7200))
            rows = [
                {"ts": old_ts, "message": "192.0.2.99:50000 <-> dns.google:853", "fields": {"sniffed": "dns.google", "ip": "8.8.8.8:853"}},
                {"ts": recent_ts, "message": "192.0.2.15:51001 <-> dns.google:853", "fields": {"sniffed": "dns.google", "ip": "8.8.8.8:853"}},
                {"ts": recent_ts, "message": "192.0.2.15:51002 <-> dns.google:443", "fields": {"sniffed": "dns.google", "ip": "8.8.8.8:443"}},
                {"ts": recent_ts, "message": "192.0.2.15:51003 <-> www.example.com:443", "fields": {"sniffed": "www.example.com", "ip": "93.184.216.34:443"}},
                {"ts": recent_ts, "message": "192.0.2.20:51004 <-> 1.1.1.1:853", "fields": {"sniffed": "", "ip": "1.1.1.1:853"}},
            ]
            (log_dir / "current.jsonl").write_text("\n".join(json.dumps(r) for r in rows) + "\n", encoding="utf-8")
            res = lint_mod.detect_client_doh_dot(log_dir, window_sec=3600, now_ts=now)
            self.assertEqual(res["status"], "ok")
            self.assertEqual(res["count"], 2)
            by_ip = {c["ip"]: c for c in res["clients"]}
            self.assertIn("192.0.2.15", by_ip)
            self.assertEqual(by_ip["192.0.2.15"]["hits"], 2)
            self.assertIn("192.0.2.20", by_ip)
            self.assertNotIn("192.0.2.99", by_ip)


class V314Trace20Tests(unittest.TestCase):
    def test_overseas_dns_eliminates_false_positive_pf_bypass(self):
        dns_text = """
        dns {
            upstream {
                alidns: "udp://223.5.5.5:53"
                googledns: "tcp+udp://8.8.8.8:53"
            }
            routing {
                request {
                    qname(suffix:itunes.apple.com) -> googledns
                    fallback: alidns
                }
                response {
                    fallback: accept
                }
            }
        }
        """
        route_text = """
        routing {
            domain(suffix:itunes.apple.com) -> proxy
            fallback: proxy
        }
        """
        with tempfile.TemporaryDirectory() as tmp:
            db = Path(tmp) / "daed.db"
            _create_db(db, dns_text, route_text)
            res = trace_mod.trace_target(
                target="bag.itunes.apple.com",
                env={"DAED_SCOPE_MODE": "lan", "DAED_DNS_HIJACK": "1"},
                ifaces=[{"key": "lan", "device": "vtnet1", "cidr": "192.0.2.1/24"}],
                db_path=db,
                pf_table="daed_route4",
                # Simulate router host local resolver returning a domestic IP in <daed_route4>
                resolve_fn=lambda h: ["125.89.170.131"],
                pf_test_fn=lambda tbl, ip: ip == "125.89.170.131",
                geosite_path=Path(tmp) / "none.dat",
                geoip_path=Path(tmp) / "none-ip.dat",
            )
            self.assertEqual(res["status"], "ok")
            self.assertEqual(res["dns"]["upstream"], "googledns")
            self.assertEqual(res["dns"]["upstream_kind"], "overseas")
            self.assertTrue(res["dns"]["host_dns_mismatch"])
            self.assertTrue(res["pf"]["host_dns_bypassed"])
            self.assertFalse(res["pf"]["all_bypassed"])
            self.assertEqual(res["verdict"], "daed_rule")
            self.assertEqual(res["verdict_target"], "proxy")


class V314WiringTests(unittest.TestCase):
    def test_version_and_endpoints_wired(self):
        ver = json.loads((ROOT / "os-daed/usr/local/opnsense/version/daed").read_text(encoding="utf-8"))
        self.assertEqual(ver["product_version"], "3.14.0")
        ctrl = (ROOT / "os-daed/usr/local/opnsense/mvc/app/controllers/OPNsense/Daed/Api/ServiceController.php").read_text(encoding="utf-8")
        self.assertIn("function ruleLintAction(", ctrl)
        actions = (ROOT / "os-daed/usr/local/opnsense/service/conf/actions.d/actions_daed.conf").read_text(encoding="utf-8")
        self.assertIn("[rule-lint]", actions)


if __name__ == "__main__":
    unittest.main()
