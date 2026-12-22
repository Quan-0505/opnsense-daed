"""Small serial and relay fixtures for the disposable FreeBSD lab."""

import json
import runpy
import unittest
from pathlib import Path

H2 = runpy.run_path(str(Path(__file__).parent / "guest" / "verify_h2.py"))


class GuestRecords(unittest.TestCase):
    def setUp(self):
        self.records = []
        self.raw = []
        for port in H2["PORTS"]:
            for enabled in (1, 0):
                local = port + 100 * enabled
                for i, kind in enumerate(H2["SEQUENCE"]):
                    sent = int(enabled and kind == "X" and port != 29901)
                    self.raw.append(
                        f"H39 {port} {local} {enabled} 0 {i} {kind} 12000 {sent} 1000 100000 1460 0"
                    )
                    if kind == "X":
                        self.records.append([port, local, kind, f"{i:08d}", 0, 0, True])
                    if sent:
                        self.records.append([port, local, "P", 1448, 1, 2.1, False])
        self.counters = {
            "sent": 2,
            "acked": 2,
            "frame_bytes": 3072,
            "early_retransmissions": 2,
            "limited": 1,
            "state": "off",
        }

    def check(self):
        text = "\r\n".join(
            self.raw + ["H39CNT " + json.dumps(self.counters), "END39-0"]
        )
        return H2["verify"](text, self.records, 1)

    def test_matched_loss_includes_limited_sample(self):
        result = self.check()
        self.assertEqual(result["pairs"], 33)
        self.assertEqual(result["bands"][1]["enabled"]["loss"]["count"], 1)
        self.assertEqual(result["bands"][1]["control"]["normal"]["p95_us"], 12000)
        self.assertEqual(result["limited"], 1)

    def test_first_normal_no_extension(self):
        self.raw[0] = self.raw[0].replace("12000 0", "12000 1")
        with self.assertRaises(ValueError):
            self.check()

    def test_wire_and_guest_must_match(self):
        self.records[0][1] += 1
        with self.assertRaises(ValueError):
            self.check()

    def test_duplicate_partial_disconnect_unconfirmed(self):
        self.raw.append(self.raw[0])
        with self.assertRaises(ValueError):
            self.check()
        self.raw.pop()
        self.counters["acked"] = 1
        with self.assertRaises(ValueError):
            self.check()
        self.counters["acked"] = 2
        self.counters["state"] = "stopped"
        with self.assertRaises(ValueError):
            self.check()
        self.counters["state"] = "off"
        self.raw.pop()
        with self.assertRaises(ValueError):
            self.check()


TUN = runpy.run_path(str(Path(__file__).parent / "guest" / "verify_tun.py"))


class TunRecords(unittest.TestCase):
    CASES = ("128 4 1048576 down",)

    def setUp(self):
        self.raw = "\r\n".join([
            *TUN["ENVIRONMENT"],
            "TEST39 0 before", 'T39 128 4 1048576 down 140 125 12 34 20 0 "kqueue"', "RT39 3 2",
            "TEST39 0 new", 'T39 128 4 1048576 down 70 72 12 34 20 0 "kqueue"', "RT39 0 0",
            "  3 data packets (4380 bytes) retransmitted", "  0 retransmit timeouts", "END39-0",
        ])

    def test_serial_report(self):
        case = TUN["verify"]([(self.raw, 1)], self.CASES)[self.CASES[0]]
        self.assertEqual(case["elapsed_us"]["paired"], -50)
        self.assertEqual(case["worker_us"]["after"]["peak"], 72)
        self.assertEqual(case["retrans"], [3, 0])

    def test_unpaired_partial_duplicate_out_of_order_or_wrong_version(self):
        for a, b in [("TEST39 0 before", "TEST39 0 new"), ("0 new", "1 new"),
                     ("RT39 0 0", ""), ("END39-0", "END39-1"),
                     ("128 4", "32 4"), ("kqueue", "poll"), ("lo0", "em0")]:
            with self.subTest(a=a), self.assertRaises(ValueError):
                TUN["parse"](self.raw.replace(a, b), 1, self.CASES)
        with self.assertRaises(ValueError):
            TUN["verify"]([(self.raw, 1), ("boot noise\n" + self.raw, 1)], self.CASES)
        with self.assertRaises(ValueError):
            TUN["parse"](self.raw + "\n" + self.raw.split("lo0\r\n")[1].replace("END39-0", ""),
                         2, self.CASES)

    def test_reject_retry_false_counter_and_rto(self):
        for a, b in [("3 data packets", "1 data packets"), ("0 retransmit", "1 retransmit"),
                     ("RT39 3 2", "RT39 3 4"), ('0 "kqueue"', '1 "kqueue"'), ("140 125", "140 0")]:
            with self.subTest(a=a), self.assertRaises(ValueError):
                TUN["parse"](self.raw.replace(a, b), 1, self.CASES)
