"""Offline fixtures for the latency checks and the paired FreeBSD replay."""
import datetime
import json
from pathlib import Path
import runpy
import struct
import tempfile
import time
import unittest
from unittest.mock import patch

HERE = Path(__file__).resolve().parent
OVERLAP = runpy.run_path(str(HERE / "retransmit_overlap.py"))
HTTPS = runpy.run_path(str(HERE / "perf_pairs.py"))
WINDOWS = runpy.run_path(str(HERE / "compare_windows.py"))
REPLAY = runpy.run_path(str(HERE / "freebsd_sweep.py"))


def session(route, micros):
    return dict(route=route, ok=True, case="google", pair=0, status=204, bytes=0, verified=True,
                proof="same", cipher="same", tls="TLSv1.3", alpn="http/1.1", destination="192.0.2.1",
                tcp_us=100, tls_us=900, request_us=micros - 1000, ttfb_us=micros, elapsed_us=micros,
                retrans=0, warm=[dict(ok=True, bytes=0, status=204, ttfb_us=500, retrans=1)])


class ReleaseWindows(unittest.TestCase):
    def samples(self):
        rows = []
        for case, n in WINDOWS["EXPECTED"].items():
            for i in range(n):
                for route in ("linux", "tun"):
                    r = dict(session(route, 100000), pair=i, case=case)
                    if case == "bulk":
                        r.update(status=200, bytes=1048576, warm=[])
                    rows.append(r)
        return rows

    def test_only_publish_matched_aggregates(self):
        rows = self.samples()
        for i in range(4):
            rows[2 * i]["proof"] = "mismatch"
        a = WINDOWS["window"](rows)
        self.assertEqual(a["summary"]["tun_cold"]["n"], 412)
        self.assertEqual(a["summary"]["linux_warm"]["median"], 500)
        self.assertEqual(a["report"]["google"]["rejected"], 4)
        self.assertNotIn("destination", json.dumps(a))
        self.assertNotIn("proof", json.dumps(a))
        rows[8]["proof"] = "mismatch"
        with self.assertRaises(ValueError):
            WINDOWS["window"](rows)

    def test_bad_and_missing_measurements_invalidate_the_trial(self):
        rows = self.samples()
        with self.assertRaises(ValueError):
            WINDOWS["window"](rows[:-1])
        with self.assertRaises(ValueError):
            WINDOWS["window"](rows + rows[:1])
        for delta in ({"ttfb_us": -1}, {"elapsed_us": True}, {"ok": False}, {"warm": []},
                      {"warm": [{"ok": False}]}, {"pair": -4}, {"route": "unexpected"}):
            with self.subTest(delta=delta), self.assertRaises(ValueError):
                WINDOWS["window"]([dict(rows[0], **delta), *rows[1:]])

    def test_no_recapture_or_reuse(self):
        with tempfile.TemporaryDirectory() as d:
            a, b = (Path(d) / k for k in ("a", "b"))
            a.write_text(json.dumps(session("tun", 4000)))
            b.write_bytes(a.read_bytes())
            seen = set()
            WINDOWS["read_batches"]([a], seen)
            with self.assertRaises(ValueError):
                WINDOWS["read_batches"]([b], seen)

    def test_before_after_thresholds(self):
        a, b = [WINDOWS["window"](self.samples()) for _ in range(2)]
        b["summary"]["tun_cold"].update(median=110000, ge300=4, ge200=5)
        b["summary"]["tun_warm"].update(p95=20500, p99=75500)
        self.assertTrue(all(WINDOWS["compare"](a, b).values()))
        b["summary"]["tun_cold"].update(median=110001, ge300=5, ge200=6)
        b["summary"]["tun_warm"].update(p95=20501, p99=75501)
        b["report"]["bulk"]["tun"]["elapsed_us"]["median"] = 150001
        failed = {k for k, v in WINDOWS["compare"](a, b).items() if not v}
        self.assertEqual(failed, {"tun_cold_median", "tun_cold_ge300", "ge200",
                                  "tun_warm_p95", "tun_warm_p99", "download"})


class Pairs(unittest.TestCase):
    def test_nearest_rank_and_median(self):
        d = HTTPS["distribution"]
        self.assertIsNone(d([]))
        self.assertEqual(d(range(20, 0, -1)),
                         dict(n=20, median=10.5, p95=19, p99=20, max=20))
        self.assertEqual(d([77])["p95"], 77)

    def test_order_does_not_bias_paired_differences(self):
        t, l = session("tun", 1200), session("linux", 2000)
        out = HTTPS["report"]([l, t, dict(t, pair=1), dict(l, pair=1)])["google"]
        self.assertEqual(out["attempted"], 2)
        self.assertEqual(out["tun_faster"], 2)
        self.assertEqual(out["tun_minus_linux_us"]["median"], -800)
        self.assertEqual(out["linux"]["warm_ttfb_us"]["median"], 500)
        self.assertEqual(out["tun"]["retrans"], 2)

    def test_bad_pair_never_counts_as_a_win(self):
        t, l = session("tun", 1200), session("linux", 2000)
        for change in (dict(ok=False), dict(verified=False), dict(proof=None),
                       dict(proof="changed"), dict(cipher="other"), dict(tls="TLSv1.2"),
                       dict(alpn="h2"), dict(route="tun"), dict(destination="192.0.2.15"),
                       dict(warm=[]), dict(bytes=30), dict(status=403)):
            with self.subTest(change=change):
                data = HTTPS["report"]([t, dict(l, **change)])["google"]
                self.assertEqual(data["rejected"], 1)
                self.assertNotIn("tun_faster", data)
        for group in ([t, l, l], [l]):
            self.assertEqual(HTTPS["report"](group)["google"]["rejected"], 1)
        self.assertEqual(HTTPS["report"]([dict(t, ok=False), l])["google"]["failed_requests"], 1)

    def test_both_sides_must_match_the_requested_case(self):
        t, l = session("tun", 1200), session("linux", 2000)
        for bad in (dict(bytes=1), dict(status=200), dict(proof=1), dict(proof=["x"] * 4),
                    dict(destination=None), dict(warm=[dict(ok=False)])):
            with self.subTest(bad=bad):
                self.assertFalse(HTTPS["paired"](dict(t, **bad), dict(l, **bad)))
        proof = ["x"] * 5 + [None]
        self.assertTrue(HTTPS["paired"](dict(t, proof=proof), dict(l, proof=proof)))

    def test_readback_filters_logs_and_masks_node_identity(self):
        t = time.time()
        req = ["192.0.2.25", 40123, "example.org", t]
        fields = dict(network="tcp4", sniffed="example.org", outbound="test-group",
                      dialer="secret-name", securityUnderlay="tls", protocolFraming="test",
                      transportUnderlay="transport")
        row = dict(ts=datetime.datetime.fromtimestamp(t, datetime.timezone.utc).isoformat(),
                   message="192.0.2.25:40123 <-> example.org:443", fields=fields)
        with tempfile.TemporaryDirectory() as tmp:
            f = Path(tmp) / "current.jsonl"
            f.write_text('partial\n' + json.dumps(row) + '\n')
            with patch("pathlib.Path", return_value=Path(tmp)):
                proof = HTTPS["path_proofs"]
                result = proof([req], "salt", True)["hits"]
                self.assertEqual(len(result[0]), 1)
                self.assertNotIn("secret-name", str(result))
                self.assertNotEqual(result, proof([req], "other", False)["hits"])
                self.assertEqual(proof([req, req], "salt", True)["hits"], [[], []])
                for i, value in enumerate(["192.0.2.26", 40124, "example.net", t - 99]):
                    other = list(req)
                    other[i] = value
                    self.assertEqual(proof([other], "salt", True)["hits"], [[]])

    def test_no_implicit_network_access(self):
        with patch("subprocess.run") as ssh, patch("socket.getaddrinfo") as dns, \
                patch("sys.platform", "linux"):
            for alias in ("-oBadOption", "gateway with spaces", "", "root@system"):
                with self.assertRaises(ValueError):
                    HTTPS["gateway"](alias, [], "", True)
            for address in ("10.0.0.1", "127.0.0.1", "224.0.0.1", "169.254.1.1", "::1"):
                with self.assertRaises(ValueError):
                    HTTPS["public_ip"](address)
            with self.assertRaises(ValueError):
                HTTPS["measure"](["192.0.2.1"] * 2, ["gw1", "gw2"], 8, 0)
            for sources, aliases in ((["192.0.2.1", "192.0.2.2"], ["gw1", "-test"]),
                                     (["192.0.2.1", "0.0.0.0"], ["gw1", "gw2"]),
                                     (["192.0.2.1"], ["gw1", "gw2"])):
                with self.assertRaises(ValueError):
                    HTTPS["measure"](sources, aliases, 2, 0)
            ssh.assert_not_called()
            dns.assert_not_called()

    def test_socket_stats_use_total_retransmissions(self):
        raw = bytearray(104)
        struct.pack_into("=I", raw, 68, 1234)
        struct.pack_into("=I", raw, 100, 7)
        class Sock:
            def getsockopt(self, *_):
                return raw
        with patch("socket.TCP_INFO", 11, create=True):
            self.assertEqual(HTTPS["tcp_info"](Sock()), dict(rtt_us=1234, retrans=7))


class OuterTcp(unittest.TestCase):
    def test_multiple_counters_per_window_count_only_once(self):
        trace = dict(period_us=55_000, responses=[[0, 200_000], [350_000, 50_000], [800_000, 300_000]],
                     events_us=[0, 20, 200_000, 455_001, 1_155_000])
        data = OVERLAP["analyze"](trace)
        self.assertEqual(data["slow"], 2)
        self.assertEqual(data["slow_hits"], 2)
        self.assertEqual(data["strict_slow_hits"], 1)
        self.assertEqual(data["slow_first_us"], [0, 355_000])
        self.assertEqual(data["strict_slow_first_us"], [0])
        self.assertEqual(data["other_hits"], 0)
        self.assertIsNone(data["control_median"])

    def test_equal_exposure_excludes_late_events_and_truncated_windows(self):
        trace = dict(period_us=55_000, responses=[[0, 410_000], [500_000, 7_000],
                     [550_000, 8_000], [800_000, 300_000], [1_200_000, 9_000]],
                     events_us=[200_000, 530_000, 530_001, 800_000, 1_200_001])
        data = OVERLAP["analyze"](trace, 200)
        self.assertEqual(data["strict_slow_hits"], 2)
        fixed = data["fixed_window"]
        self.assertEqual(fixed["width_us"], 200_000)
        self.assertEqual(fixed["slow"], dict(n=2, hits=1, isolated_n=2, isolated_hits=1))
        self.assertEqual(fixed["other"], dict(n=2, hits=1, isolated_n=1, isolated_hits=0))

    def test_equal_exposure_uses_selected_threshold_and_half_open_intervals(self):
        t = dict(period_us=1, responses=[[1000, 1000], [0, 1000]], events_us=[1000])
        fixed = OVERLAP["analyze"](t, 1)["fixed_window"]
        self.assertEqual(fixed["slow"], dict(n=2, hits=1, isolated_n=2, isolated_hits=1))
        self.assertEqual(fixed["other"]["n"], 0)
        t["responses"].append([0, 900])
        fixed = OVERLAP["analyze"](t, 1)["fixed_window"]
        self.assertEqual(fixed["slow"]["isolated_n"], 1)
        self.assertEqual(fixed["other"]["isolated_n"], 0)
        empty = OVERLAP["analyze"](t, 5)["fixed_window"]
        self.assertEqual(empty["other"]["n"], 0)

    def test_unmatched_and_invalid_observations_are_rejected(self):
        trace = dict(period_us=36_000, responses=[[0, 80_000]], events_us=[])
        second = dict(trace, responses=[[0, 1], [1, 5]])
        report = OVERLAP["report"]
        with self.assertRaises(ValueError):
            report(dict(tun=trace, linux=second), 200)
        for wrong in (dict(period_us=-2), dict(responses=[]), dict(events_us=[-1]),
                      dict(responses=[[1, 50]]), dict(responses=[[0, True]])):
            with self.assertRaises(ValueError):
                OVERLAP["analyze"](dict(trace, **wrong))

    def test_shift_controls_preserve_long_windows_and_wrap(self):
        trace = dict(period_us=1, responses=[[0, 500_000], [5_900_000, 100_000]], events_us=[0])
        data = OVERLAP["analyze"](trace)
        self.assertEqual(data["control_count"], 8)
        self.assertEqual(data["control_max"], 0)
        trace["responses"] = [[0, 30_000], [3_900_000, 400_000], [5_900_000, 100_000]]
        self.assertEqual(OVERLAP["analyze"](trace)["control_max"], 1)


class Replay(unittest.TestCase):
    def test_validated_bytes_and_error_counters(self):
        s = dict(valid=True, reactor="kqueue", tcp_accepted=2, tcp_connected=2,
                 from_bridge_bytes=128, tun_queue_full=0, bridge_errors=0)
        validate = REPLAY["validate"]
        validate("down 2 1 128", dict(bytes=128, stats=s), "kqueue")
        for change in (dict(valid=False), dict(tcp_connected=1), dict(from_bridge_bytes=129),
                       dict(tun_queue_full=1), dict(bridge_errors=2), dict(reactor="poll")):
            with self.subTest(change=change), self.assertRaises(ValueError):
                validate("down 2 1 128", dict(bytes=128, stats=dict(s, **change)), "kqueue")

    def test_scheduler_counters_are_bounded(self):
        sch = dict(shards=64, peak=2, checked=4, skipped=4)
        stats = dict(valid=True, reactor="kqueue", tcp_accepted=2, tcp_connected=2,
                     from_bridge_bytes=128, tcp_peak=2, turns_window=4, schedule=sch, udp_out=2)
        row = dict(bytes=128, replies=2, stats=stats)
        validate = REPLAY["validate"]
        case = "mix-down 2 1 128"
        validate(case, row, "kqueue")
        for change in (dict(checked=-1), dict(skipped=5), dict(shards=128), dict(peak=3)):
            with self.subTest(change=change), self.assertRaises(ValueError):
                validate(case, dict(row, stats=dict(stats, schedule=dict(sch, **change))), "kqueue")
        with self.assertRaises(ValueError):
            validate(case, dict(row, replies=1), "kqueue")

    def test_ingress_and_batch_accounting(self):
        q = dict(samples=100, peak=127, at_128=0, at_512=0, at_960=0, full_batches=4,
                 bulk_turns=20, limited_turns=10, upload_peak=2, yields=2)
        b = dict(turns=120, max_us=8800, p99_us=5000, over_5ms=1, over_25ms=0)
        s = dict(valid=True, reactor="kqueue", tcp_accepted=2, tcp_connected=2,
                 to_bridge_bytes=128, turns=120, ingress=q, batch=b)
        validate = REPLAY["validate"]
        validate("stream 2 1 128", dict(bytes=128, stats=s), "kqueue")
        tx = dict(starts=1, full=0, pending=0, peak=45, capacity=208, cpu_us=5,
                  groups=8, frames=60, fallback=0)
        ready = dict(s, writer=tx, tun_written_packets=67, ingress=dict(q, download_peak=2, mixed_turns=6))
        validate("stream 2 1 128", dict(bytes=128, stats=ready), "kqueue")
        for change in (dict(cpu_us=False), dict(starts=0), dict(frames=68), dict(groups=61),
                       dict(fallback=1), dict(full=121), dict(peak=209), dict(pending=1)):
            invalid = dict(ready, writer={**tx, **change})
            with self.subTest(change=change), self.assertRaises(ValueError):
                validate("stream 2 1 128", dict(bytes=128, stats=invalid), "kqueue")
        poll = dict(s, reactor="poll", ingress=dict(q, samples=0, peak=0))
        validate("stream 2 1 128", dict(bytes=128, stats=poll), "poll")
        for changes in (dict(batch=None), dict(ingress={}), dict(reactor="poll"),
                        dict(batch=dict(b, max_us=5000)), dict(batch=dict(b, turns=119)),
                        dict(ingress=dict(q, yields=30)), dict(ingress=dict(q, peak=128)),
                        dict(ingress=dict(q, samples=True)), dict(ingress=dict(q, upload_peak=3))):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                validate("stream 2 1 128", dict(bytes=128, stats=dict(s, **changes)),
                         changes.get("reactor", "kqueue"))

    def test_parallel_upload_budget_and_transport_isolation(self):
        cold = dict(matched=0, sent=0, acked=0, early_retransmissions=0, limited=0)
        idle = dict(attached=0, choices=0, changed=0, unavailable=0, observed_retransmissions=0)
        stats = dict(valid=True, reactor="kqueue", tcp_accepted=2, tcp_connected=2,
                     to_bridge_bytes=128, turns=3, parallel_upload=dict(probes=12, hits=9),
                     h2_tail=cold, carrier=idle)
        validate = REPLAY["validate"]
        case = "stream 2 1 128"
        validate(case, dict(bytes=128, stats=stats), "kqueue")
        for change in (dict(parallel_upload=dict(probes=13, hits=8)),
                       dict(parallel_upload=dict(probes=1, hits=2)),
                       dict(parallel_upload=dict(probes=True, hits=1)),
                       dict(parallel_upload=None), dict(h2_tail=dict(cold, sent=1)),
                       dict(h2_tail={}), dict(carrier=dict(idle, attached=1)),
                       dict(carrier=dict(idle, choices=False)), dict(reactor="poll")):
            with self.subTest(change=change), self.assertRaises(ValueError):
                validate(case, dict(bytes=128, stats=dict(stats, **change)),
                         change.get("reactor", "kqueue"))

    def make_batch(self, path, values):
        rows = []
        for case in REPLAY["workloads"]("focused"):
            _, n, busy, size = case.split()
            total = int(busy) * int(size)
            stats = dict(valid=True, reactor="kqueue", tcp_accepted=int(n), tcp_connected=int(n),
                         to_bridge_bytes=total, udp_out=5)
            for turn, pair in enumerate(values):
                for side, elapsed in enumerate(pair):
                    rows.append(dict(case=case, round=turn, side=side, stats=stats, replies=5,
                                     bytes=total, elapsed_us=elapsed, client_retries=side))
        # Swap file order for one side. Matching by position would give wrong ratios.
        rows.sort(key=lambda r: r["round"] if r["side"] == 0 else -r["round"])
        path.write_text("".join(json.dumps(row) + "\n" for row in rows))
        return ("focused", len(values), path)

    def test_combined_statistics_preserve_pairing_and_batch_boundaries(self):
        with tempfile.TemporaryDirectory() as tmp:
            a = self.make_batch(Path(tmp) / "first", [(10, 20), (100, 50)])
            b = self.make_batch(Path(tmp) / "second", [(1000, 1200)])
            rows = REPLAY["compare"]([a, b], "kqueue")
            self.assertEqual(len(rows), 3)
            for entry in rows.values():
                self.assertEqual(entry["pairs"], 3)
                self.assertEqual(entry["client_retries"], [0, 3])
                timing = entry["metrics"]["elapsed_us"]
                self.assertEqual((timing["baseline"], timing["candidate"]), (100, 50))
                self.assertEqual(timing["candidate_faster"], 1)
                self.assertAlmostEqual(timing["paired_change_pct"], 20)

    def test_combining_requires_unique_and_complete_valid_runs(self):
        with tempfile.TemporaryDirectory() as tmp:
            a = self.make_batch(Path(tmp) / "first", [(0, 1)])
            copy = self.make_batch(Path(tmp) / "copy", [(0, 1)])
            incorrect = self.make_batch(Path(tmp) / "wrong", [(10, -1)])
            result = REPLAY["compare"]([a], "kqueue")
            for entry in result.values():
                self.assertIsNone(entry["metrics"]["elapsed_us"]["paired_change_pct"])
            for inputs in ([], [a, copy], [a, incorrect], [("focused", 2, a[2])]):
                with self.subTest(inputs=inputs), self.assertRaises(ValueError):
                    REPLAY["compare"](inputs, "kqueue")
            with self.assertRaises(ValueError):
                REPLAY["compare"]([a], "poll")

    def test_missing_or_duplicate_rounds_never_reach_summary(self):
        row = dict(case="up 1 1 128", round=0, side=0)
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "rows.jsonl"
            for rows in ([], [row], [row, row, dict(row, side=1), dict(row, side=1)],
                         [row, dict(row, side=1)]):
                out.write_text("".join(json.dumps(r) + "\n" for r in rows))
                with self.assertRaises(ValueError):
                    REPLAY["summarize"](out, [row["case"]], 2)

    def test_late_upload_checks_error_types_and_survivor_data(self):
        details = dict(pipe=2, reset=1, refused=0, other=0)
        stats = dict(valid=True, reactor="kqueue", tcp_accepted=8, tcp_connected=8, tcp_active=5,
                     from_bridge_bytes=320, bridge_errors=3, bridge_details=details)
        row = dict(test="bridge-late", closed=3, survived=5, stats=stats)
        self.assertIn("bridge-late 8 3", REPLAY["workloads"]("late"))
        validate = REPLAY["validate"]
        validate("bridge-late 8 3", row, "kqueue")
        for change in (dict(tcp_active=6), dict(tcp_connected=7), dict(from_bridge_bytes=319),
                       dict(bridge_details=dict(details, pipe=1)), dict(bridge_details={}),
                       dict(bridge_details=dict(details, other=1)), dict(bridge_errors=2),
                       dict(bridge_details=dict(details, reset=-1, pipe=4))):
            with self.assertRaises(ValueError):
                validate("bridge-late 8 3", dict(row, stats=dict(stats, **change)), "kqueue")
        for change in (dict(test="bridge-reset"), dict(survived=4), dict(closed=2)):
            with self.assertRaises(ValueError):
                validate("bridge-late 8 3", dict(row, **change), "kqueue")

    def test_reset_requires_expected_survivors(self):
        s = dict(valid=True, reactor="poll", tcp_accepted=8, bridge_errors=3, tcp_active=5)
        row = dict(closed=3, stats=s)
        REPLAY["validate"]("bridge-reset 8 3", row, "poll")
        with self.assertRaises(ValueError):
            REPLAY["validate"]("bridge-reset 8 4", row, "poll")


if __name__ == "__main__":
    unittest.main()
