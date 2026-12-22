"""Generate and check the frozen 3.10.0 PF + TUN experiment. Offline only."""
import argparse
from collections import Counter
import json
from pathlib import Path
import re
import runpy
import statistics as st

_verify = runpy.run_path(str(Path(__file__).with_name("verify_queue.py")))
paired, pct, read = (_verify[key] for key in ("paired", "pct", "read"))

# Each case is (direction, active connections, MiB per connection, optional total).
CASES = {
    "wire": [
        ("mix", 4, 4, 32),
        ("mix", 4, 8),
        ("mix", 8, 8),
        ("mix", 16, 4),
        ("mix", 32, 2),
        ("mix", 64, 1),
        ("ramp", 32, 2),
        ("burst", 16, 4),
        ("thin", 8, 4),
        ("both", 16, 4),
        ("both", 64, 1),
        ("down", 1, 8, 16),
        ("down", 4, 8, 64),
        ("down", 32, 2),
        ("down", 64, 1),
    ],
    "vnet": [
        ("up", 1, 4, 16),
        ("up", 4, 4),
        ("up", 16, 4),
        ("mix", 4, 4, 64),
        ("mix", 8, 8),
        ("mix", 16, 4),
        ("mix", 32, 2),
        ("mix", 64, 1),
        ("ping", 8, 4),
        ("ping", 32, 2),
        ("ping", 64, 1),
    ],
}
PAIRS = 24


def plan(mode, old, new, seed=324):
    if old == new or not all(re.fullmatch("[a-z0-9]{2,25}", s) for s in (old, new)):
        raise ValueError("need distinct, valid program names")

    def permute(seq):
        # Reproduce the independent test driver's sequence on every Python version.
        nonlocal seed
        items = list(seq)
        for i in range(len(items) - 1, 0, -1):
            seed = (1664525 * seed + 1013904223) & 0xFFFFFFFF
            k = (seed * (i + 1)) >> 32
            items[i], items[k] = items[k], items[i]
        return items

    cases = CASES[mode]
    for turn in range(PAIRS):
        slot = (turn + 1) % 3
        if turn % 2 == 0:
            order = [permute([old, new]) for _ in cases]
        for i in permute(range(len(cases))):
            direction, busy, mib, *count = cases[i]
            total = count[0] if count else 128
            for label in order[i][::1 if turn % 2 == 0 else -1]:
                yield f"{label} {slot} -1 {total} {busy} {mib * 1048576} {direction}"


# Require every planned pair. Never drop a sample or silently fill in missing telemetry.
def qualify(captures, labels):
    if not __debug__:
        raise RuntimeError("validation requires Python without -O")
    tests, expected = CASES, PAIRS
    if set(captures) != set(tests) or set(labels) != set(tests):
        raise ValueError("require wire and vnet results")
    checks, observations = {}, {}
    for mode, rows in captures.items():
        old, new = labels[mode]
        spec = {(a, n, size * 1048576, total[0] if total else 128)
                for a, n, size, *total in tests[mode]}
        if len(rows) != 2 * expected * len(spec):
            raise ValueError("incomplete workload matrix")
        counts = Counter((r["mode"], r["busy"], r["size"], r["count"], r["slot"], r["label"]) for r in rows)
        if counts != {(*work, slot, version): expected // 3
                      for work in spec for slot in range(3) for version in [old, new]}:
            raise ValueError("load, placement, or coverage mismatch")
        tab = list(paired([rows], old, new))
        if (len(tab) != len(spec) or any(x["pin"] != -1 or x["pairs"] != expected or
                                         x["baseline_first"] * 2 != expected for x in tab)):
            raise ValueError("require unpinned balanced adjacent pairs")
        if not all(r["reactor"] == "kqueue" for r in rows):
            raise ValueError("unexpected reactor")
        heavy = [r for r in tab if r["case"].split("-")[0] == "mix" and
                 int(r["case"].split("-")[1].split("x")[0]) in (16, 32, 64)]
        assert len(heavy) == 3
        first, second = ([r for r in rows if r["label"] == name] for name in (old, new))
        for r in second:
            # A counter omitted by a build must not be counted as zero.
            assert r["txcapacity"] > 0 and r["txslow"] >= 0 and r["batch"]["wait_excess_us"] >= 0

        def pct_time(side, protocol, probability):
            return pct([t for r in side for t in r.get(protocol, [])], probability)

        def total(side, field):
            return sum(r[field] for r in side)

        def med(k):
            return st.median(t[k] for t in heavy)

        def check(name, cond):
            checks[mode + "_" + name] = bool(cond)

        check("tun", total(second, "drops") == total(second, "idrops") == 0)
        check("isr", not any(sum(r["ip_drops"]) or r["other_drops"] for r in second))
        check("udp", sum(r.get("udp_lost", 0) for r in second) == 0)
        check("tx", total(second, "txframes") > 0 and
              total(second, "txpending") == total(second, "txfallback") == 0)
        check("retransmits", total(second, "rex") <= total(first, "rex"))
        if mode == "wire":
            check("interfaces", not any(total(second, interface + "_" + field)
                  for interface in ["tap", "virtio"] for field in ["ierr", "oerr", "idrop", "odrop"]))
            check("client", not any(total(second, key)
                  for key in ["backlog_drop", "recvq_drop", "rex_failed", "ctrl_rex"]))
            check("timeouts", total(second, "timeouts") <= total(first, "timeouts"))
        for proto in ("tcp", "udp"):
            a, b = (pct_time(side, proto, .99) for side in (first, second))
            check(proto + "_p99", b <= 25000 and b <= a)
            check(proto + "_stall", pct_time(second, proto, 1) < 200000)
        check("multi_upload", med("elapsed_change_pct") < 0 and
              max(r["elapsed_change_pct"] for r in heavy) <= 10)
        check("multi_upload_p95", st.median(t["after"]["ms_p95"] /
              t["before"]["ms_p95"] for t in heavy) <= 1.0)
        check("cpu", med("worker_change_pct") <= 10 and med("process_change_pct") <= 10)
        observations[mode] = {
            "trials_per_side": len(second),
            "verified_bytes_per_side": sum(i["after"]["verified_bytes"] for i in tab),
            "heavy_median_pct": med("elapsed_change_pct"),
            "heavy_worker_pct": med("worker_change_pct"),
            "heavy_process_pct": med("process_change_pct"),
            "worst_case_elapsed_pct": max(t["elapsed_change_pct"] for t in tab),
            "worst_case_worker_pct": max(t["worker_change_pct"] for t in tab),
        }
    return checks, observations


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    sub = cli.add_subparsers(dest="cmd", required=True)
    gen = sub.add_parser("plan")
    gen.add_argument("mode", choices=CASES)
    gen.add_argument("baseline")
    gen.add_argument("candidate")
    gen.add_argument("--seed", type=int, default=324)
    accept = sub.add_parser("check")
    for mode in CASES:
        accept.add_argument("--" + mode, nargs=3, required=True, metavar=("RECORD", "OLD", "NEW"))
    args = cli.parse_args()
    if args.cmd == "plan":
        print("\n".join(plan(args.mode, args.baseline, args.candidate, args.seed)))
        return 0
    try:
        captures = {k: read(getattr(args, k)[0], k) for k in CASES}
        checks, obs = qualify(captures, {k: getattr(args, k)[1:] for k in CASES})
    except (OSError, KeyError, ValueError, AssertionError, TypeError, IndexError, RuntimeError):
        cli.error("incomplete, malformed, or unmatched PF + TUN capture")
    print(json.dumps(dict(checks=checks, observations=obs), indent=2))
    return 0 if all(checks.values()) else 1


if __name__ == "__main__":
    raise SystemExit(main())
