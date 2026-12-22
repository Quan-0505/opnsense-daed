"""Offline PF + TUN fixtures. No socket, process or network access."""

import importlib.util
import json
import tempfile
import unittest
from pathlib import Path


def source(name):
    spec = importlib.util.spec_from_file_location(
        name, Path(__file__).parent / "guest" / "queue" / f"{name}.py"
    )
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


runner = source("run_guest")
verify = source("verify_queue")
LINE = "new 0 -1 128 8 1048576 mix"
HEADER = "NETISR-MATCH\nRSS-READY\nRUN310 0 " + LINE + " 0\n"
END = "CPU310 1012 1052 6240\nDONE-SUITE 1\nNG-DONE\nEND39-0\n"
LINK = "NETISR310 20 50 10 10 2 1 5 4 0 0 0 0 0\nLINK310 88 0 10 0 2 0 3 4 1\n"
Q = {
    "samples": 12,
    "peak": 642,
    "at_128": 4,
    "at_512": 1,
    "at_960": 0,
    "full_batches": 6,
    "bulk_turns": 5,
    "upload_peak": 8,
    "limited_turns": 6,
    "yields": 2,
}
B = {"turns": 34, "over_5ms": 1, "over_25ms": 0, "p99_us": 9800, "max_us": 10241}
PROBES = {"sent": 4, "skipped": 0, "tcp": [207, 301], "udp": [21, 40, 81]}
WIRE = {
    "n": 128,
    "busy": 8,
    "id": 0,
    "us": 12500,
    "cpu": 389,
    "process": 542,
    "rx": 60,
    "tx": 16,
    "turns": 34,
    "peak": 128,
    "reactor": "kqueue",
    "q": Q,
    "batch": B,
    "echoes": 5,
}
CLI = {**PROBES, "id": 0, "setup": [115] * 128, "per": [12500] * 8, "rex": 2}


def compact(row):
    return json.dumps(row, separators=(",", ":"))


def vnet(q=Q, batch=B):
    return (
        HEADER
        + "PROBE310 "
        + compact(PROBES)
        + "\nDONE310 622 11003 12404 12500 -1\n"
        + LINK
        + f"BATCH310 {compact(batch)}\nMET310 1011 128 null null 4 {compact(q)} 2\n"
        + 'T39 128 8 1048576 mix 12500 393 34 60 16 0 "kqueue"\nRT39 2 1\n'
        + END
    )


def wire(gateway=WIRE):
    return HEADER + "WIRE_READY 0\n" + LINK + "WIRE_DONE " + compact(gateway) + "\n" + END


class QueueResults(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.base = Path(tmp.name) / "run"
        self.base.with_suffix(".plan").write_text(LINE + "\n", encoding="utf8")

    def read(self, data, client=None):
        if client is not None:
            self.base.with_suffix(".local").write_text(compact(client) + "\n", encoding="utf8")
        self.base.with_suffix(".raw").write_text(data, encoding="utf8")
        return verify.read(self.base, "wire" if client is not None else "vnet")

    def test_load_valid_samples(self):
        for data, client in [(vnet(), None), (wire(), CLI)]:
            rows = self.read(data, client)
            self.assertEqual(rows[0]["peak"], 642)
            if client is None:
                self.assertEqual(rows[0]["pending_peak"], 2)
            (s,) = list(verify.summarize(rows))
            self.assertEqual(s["verified_bytes"], 8388608)
            self.assertEqual(s["ip_queued"], [2, 1, 5, 4])
            self.assertEqual(s["tcp_us_p99"], 301)
            self.assertEqual(s["batch_over_5ms"], 1)
            self.assertEqual(s["udp_lost"], 1)
            self.assertEqual(s["ms_p50"], 12.5)
        self.assertNotIn("batch", self.read(vnet(None, None))[0])

    def test_adjacent_pairs_control_order_and_placement(self):
        row, = self.read(wire(), CLI)
        new = dict(row, elapsed=9.5)
        old = dict(row, idx=1, label="old")
        reverse = [dict(old, idx=2), dict(new, idx=3)]
        summary, = verify.paired([[new, old, *reverse]], "old", "new")
        self.assertEqual(summary["pairs"], 2)
        self.assertEqual(summary["baseline_first"], 1)
        self.assertEqual(summary["candidate_faster"], 2)
        self.assertEqual(summary["elapsed_change_pct"], -24.0)
        self.assertEqual(summary["worker_change_pct"], 0.0)
        for bad in (dict(label="new"), dict(elapsed=0), dict(idx=2), dict(pin=2),
                    dict(busy=4), dict(slot=2), dict(size=1555), dict(mode="down")):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                list(verify.paired([[new, {**old, **bad}]], "old", "new"))
        with self.assertRaises(ValueError):
            list(verify.paired([[new], [old]], "old", "new"))

    def test_separate_writer_and_input_counters(self):
        stats = dict(starts=1, fallback=0, pending=0, full=1, peak=14, capacity=240,
                     cpu_us=13, frames=15, groups=3)
        data = vnet().replace(LINK, "WRITER310 " + compact(stats) + "\n" + LINK)
        for r in (self.read(data)[0], self.read(wire(dict(WIRE, writer=stats)), CLI)[0]):
            self.assertEqual(r["work"], r["owner_us"] + 13)
            self.assertEqual((r["txpeak"], r["txcapacity"]), (14, 240))
        for bad in (dict(peak=241), dict(full=38), dict(capacity=2560), dict(private=432)):
            with self.subTest(bad=bad), self.assertRaises(AssertionError):
                self.read(wire(dict(WIRE, writer={**stats, **bad})), CLI)
        for bad in (dict(download_peak=129), dict(mixed_turns=39), dict(txus=5)):
            with self.subTest(bad=bad), self.assertRaises(AssertionError):
                self.read(wire(dict(WIRE, writer=stats, q={**Q, **bad})), CLI)

    def test_offload_delays_are_separate_from_reactor_work(self):
        stats = dict(starts=1, fallback=0, pending=0, full=1, peak=14, capacity=240,
                     cpu_us=13, frames=15, groups=3, queue_max_us=5000, write_max_us=5100,
                     slow_groups=2)
        row = self.read(wire(dict(WIRE, writer=stats, batch={**B, "wait_excess_us": 1600})), CLI)[0]
        self.assertEqual((row["txwait"], row["txwrite"], row["txslow"]), (5000, 5100, 2))
        self.assertEqual(row["batch"]["wait_excess_us"], 1600)
        for bad in (dict(slow_groups=0), dict(slow_groups=4), dict(write_max_us=5000),
                    dict(queue_max_us=-1), dict(slow_groups=True)):
            with self.subTest(bad=bad), self.assertRaises(AssertionError):
                self.read(wire(dict(WIRE, writer={**stats, **bad})), CLI)
        del stats["queue_max_us"]
        with self.assertRaises(AssertionError):
            self.read(wire(dict(WIRE, writer=stats)), CLI)

    def test_offloaded_writes_are_audited_and_charged_once(self):
        queue = dict(Q, txus=111, txframes=12, txgroups=2, txpeak=10, txpending=0,
                     txstarts=1, txfull=1, txfallback=0)
        (r,) = self.read(wire(dict(WIRE, q=queue)), CLI)
        self.assertEqual((r["work"], r["owner_us"], r["cpu"]), (500, 389, 542))
        self.assertEqual(r["work_per"], 62.5)
        (v,) = list(verify.summarize([r]))
        self.assertEqual((v["owner_us_per_MiB"], v["writer_us_per_MiB"]), (49, 14))
        for bad in (dict(txpeak=14), dict(txgroups=13), dict(txstarts=0), dict(txframes=17),
                    dict(txpending=1), dict(txfallback=1), dict(txfull=35), dict(txus=-1),
                    dict(txgroups=0), dict(full_batches=33)):
            with self.subTest(bad=bad), self.assertRaises(AssertionError):
                self.read(wire(dict(WIRE, q={**queue, **bad})), CLI)

    def test_client_recovery_and_both_sides_of_virtual_nic(self):
        capture = wire().replace(LINK, "VIRTIO310 100 90 3 4 5 6\n" + LINK)
        cli = dict(CLI, net=list(range(14)), ctrl_rex=1)
        (r,) = self.read(capture, cli)
        self.assertEqual((r["ctrl_rex"], r["probes_sent"], r["tap_odrop"]), (1, 1, 13))
        (s,) = list(verify.summarize([r]))
        self.assertEqual((s["virtio_ierr"], s["virtio_odrop"], s["fast_rex"]), (3, 6, 3))
        for bad in (dict(net=[0] * 10), dict(ctrl_rex=3), dict(net=[-1] * 14)):
            with self.subTest(bad=bad), self.assertRaises(AssertionError):
                self.read(capture, {**cli, **bad})
        for line in ("1 2", "100 90 -2 4 5 6", "0 0 0 0 0 0"):
            with self.subTest(line=line), self.assertRaises(AssertionError):
                self.read(capture.replace("100 90 3 4 5 6", line), cli)

    def test_reject_partial_mismatched_or_failed_capture(self):
        data = vnet()
        for bad in [
            data[:-7],
            data.replace("T39 128", "T39 3"),
            data.replace("mix 0", "mix2 0"),
            data.replace("RUN310 0", "RUN310 1"),
            data.replace(LINK, LINK + LINK),
            data.replace("RSS-READY", "RSS-PARTIAL"),
            data.replace("RT39 2", "RT39 -1"),
            "panic: failed\n" + data,
            data.replace('"peak":642', '"peak":642,"peak":17'),
        ]:
            with self.assertRaises((ValueError, AssertionError)):
                self.read(bad)
        for bad in [
            {"per": [10] * 7},
            {"sent": 1},
            {"rex": -1},
            {"id": 1},
            {"udp": [False]},
            {"skipped": True},
        ]:
            with self.assertRaises((ValueError, AssertionError)):
                self.read(wire(), {**CLI, **bad})

    def test_reject_false_precision_or_overwrite(self):
        for change in [
            {"peak": 128},
            {"at_960": 3},
            {"bulk_turns": 0},
            {"samples": 35},
            {"upload_peak": 129},
            {"limited_turns": -1},
            {"drops": 0},
        ]:
            with self.assertRaises(AssertionError):
                self.read(vnet(q={**Q, **change}))
        for change in [{"turns": 10}, {"over_25ms": 2}, {"p99_us": 11232}, {"over_5ms": False}]:
            with self.assertRaises(AssertionError):
                self.read(wire({**WIRE, "batch": {**B, **change}}), CLI)

    def test_invalid_plan_never_reaches_vm(self):
        for mode in ("vnet", "wire"):
            self.assertEqual(runner.validate_plan([LINE], mode), {"new"})
            for line in [
                "",
                LINE.replace("mix", "restart"),
                LINE.replace("new", "control"),
                LINE.replace(" 8 ", " 65 "),
                LINE.replace("128", "8"),
                LINE.replace("1048576", "12345"),
                LINE.replace("-1", "5"),
                LINE.replace("new", "../new"),
                LINE + "\n",
            ]:
                with self.assertRaises(ValueError):
                    runner.validate_plan([line], mode)
        for op in ("thin", "both", "burst", "ramp"):
            with self.assertRaises(ValueError):
                runner.validate_plan([LINE.replace("mix", op)], "vnet")
        with self.assertRaises(ValueError):
            runner.validate_plan([LINE.replace("mix", "ping")], "wire")
        with self.assertRaises(ValueError):
            runner.validate_plan([LINE] * 2401, "wire")


class QueueRelease(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.check = source("qualify_queue")
        cls.labels = {mode: (mode + "380", mode + "310") for mode in ("wire", "vnet")}

    def samples(self):
        captures = {}
        for mode, labels in self.labels.items():
            rows = captures[mode] = []
            for i, s in enumerate(self.check.plan(mode, *labels)):
                name, slot, pin, count, busy, size, verb = s.split()
                new = name == labels[1]
                case = f"{verb}-{busy}x{int(size) // 1048576}@{count}"
                rows.append(dict(idx=i, case=case, mode=verb, label=name, slot=int(slot),
                                 pin=int(pin), count=int(count), busy=int(busy), size=int(size),
                                 reactor="kqueue", txcapacity=208, txslow=0, txframes=100,
                                 txpending=0, txfallback=0, txwait=8, txwrite=9,
                                 batch=dict(wait_excess_us=11, turns=128, max_us=43, p99_us=28,
                                            over_5ms=0, over_25ms=0),
                                 drops=0 if new else 1, idrops=0, rex=0, sent=1, udp_lost=0,
                                 ip_drops=[0] * 4, ip_handled=[1] * 4, ip_queued=[1] * 4,
                                 other_drops=0, tcp=[140], udp=[20], work=300, cpu=400,
                                 work_per=300, cpu_per=400, elapsed=90 if new else 100,
                                 tap_ierr=0, tap_oerr=0, tap_idrop=0, tap_odrop=0,
                                 virtio_ierr=0, virtio_oerr=0, virtio_idrop=0, virtio_odrop=0,
                                 backlog_drop=0, recvq_drop=0, rex_failed=0, ctrl_rex=0, timeouts=0))
        return captures

    def test_plan_reproducible(self):
        import hashlib
        for mode, digest in [
            ("wire", "4d0b4fa59c4e721b5ed73bc4b6bc82180db9749e75090662388db5e00f107762"),
            ("vnet", "09881121ee37f5e071951bb4f66298fadd2da690e8db95625355411a32ddc51c"),
        ]:
            lines = list(self.check.plan(mode, *self.labels[mode]))
            runner.validate_plan(lines, mode)
            self.assertEqual(hashlib.sha256(("\n".join(lines) + "\n").encode()).hexdigest(), digest)
        for labels in [("aa", "aa"), ("xx", "../new")]:
            with self.assertRaises(ValueError):
                list(self.check.plan("wire", *labels))

    def test_quantitative_gates_keep_worst_observations(self):
        data = self.samples()
        ok, obs = self.check.qualify(data, self.labels)
        self.assertEqual(len(ok), 27)
        self.assertTrue(all(ok.values()))
        self.assertEqual(obs["wire"]["trials_per_side"], 360)
        self.assertEqual(obs["vnet"]["trials_per_side"], 264)
        for key in data:
            for row in data[key]:
                if row["label"] == self.labels[key][1]:
                    row.update(elapsed=120, work=350)
            r = next(t for t in data[key] if t["label"] == self.labels[key][1])
            r.update(drops=1, udp_lost=1, tcp=[200000], ip_drops=[0, 0, 1, 0], txfallback=1)
            if key == "wire":
                r["tap_odrop"] = 1
        actual, _ = self.check.qualify(data, self.labels)
        self.assertFalse(actual["wire_interfaces"])
        for key in data:
            for gate in ("tun", "udp", "isr", "tx", "tcp_stall", "multi_upload", "multi_upload_p95", "cpu"):
                self.assertFalse(actual[key + "_" + gate])

    def test_no_partial_or_biased_release(self):
        rows = self.samples()
        for problem in ("missing", "pinned", "slot", "path"):
            modified = rows["vnet"].copy()
            if problem == "missing":
                modified.pop()
            elif problem == "pinned":
                modified[0] = dict(modified[0], pin=1)
            elif problem == "slot":
                modified[0] = dict(modified[0], slot=0)
            else:
                modified[-1] = dict(modified[-1], reactor="poll")
            with self.assertRaises(ValueError):
                self.check.qualify({**rows, "vnet": modified}, self.labels)


if __name__ == "__main__":
    unittest.main()
