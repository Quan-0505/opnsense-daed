"""Alternate two offline FreeBSD TUN lab builds. Never opens a TUN device."""
import argparse
import json
import os
from pathlib import Path
import statistics
import subprocess
import sys
import time


def workloads(profile):
    if profile == "mixed":
        for n, busy in ((1, 1), (32, 1), (32, 4), (128, 16)):
            for kind in ("mix-down", "mix-up"):
                yield f"{kind} {n} {busy} {16777216 // busy}"
    elif profile == "focused":
        yield "stream 128 4 1048576"
        yield "stream 128 4 4194304"
        yield "mix-up 128 16 1048576"
    elif profile == "parallel":
        for n, busy in ((8, 4), (32, 4), (128, 4), (128, 16), (512, 4)):
            for kind in ("stream", "down"):
                yield f"{kind} {n} {busy} {16777216 // busy}"
        yield "stream 128 4 1048576"
    elif profile == "late":
        for n, busy in ((1, 1), (8, 3), (32, 16), (128, 24)):
            yield f"bridge-late {n} {busy}"
    elif profile == "safety":
        for n, busy in ((1, 1), (8, 3), (32, 16), (128, 24)):
            yield f"bridge-reset {n} {busy}"
            for kind in ("client-fin", "server-fin"):
                yield f"{kind} {n} {min(busy, 8)} 524417"
    elif profile in ("typical", "sparse", "heavy"):
        if profile == "typical":
            yield "udp 80 8192"
            sizes = (1, 8, 32, 128)
        elif profile == "sparse":
            sizes = (1, 32, 128, 256)
        else:
            sizes = (512, 1024)
        for n in sizes:
            yield f"down {n} 1 4194304"
            yield f"stream {n} 1 4194304"
            yield f"echo {n} 1 400"
            if profile == "typical":
                yield f"up {n} 1 4194304"
                if n > 1:
                    yield f"down {n} 4 1048576"
                    yield f"stream {n} 4 1048576"
    else:
        raise ValueError("unknown profile")


def headroom():
    if not sys.platform.startswith("freebsd"):
        raise RuntimeError("run the replay on a FreeBSD test host")
    # The gateway may be loading a new policy or flushing a cache.
    # Keep identical safety thresholds and give it time to finish.
    for attempt in range(31):
        values = subprocess.check_output([
            "sysctl", "-n", "vm.stats.vm.v_free_count", "vm.stats.vm.v_free_target",
            "vm.stats.vm.v_inactive_count", "hw.pagesize", "hw.ncpu",
        ], text=True, timeout=3)
        free, target, inactive, page, cpus = map(int, values.split())
        if ((free - target) * page >= 96 * 1024**2 and
                (free + inactive - target) * page >= 1024**3 and
                os.getloadavg()[0] < max(1, cpus * .85)):
            return
        if not attempt:
            print("Waiting for idle resources", flush=True)
        if attempt < 30:
            time.sleep(2)
    raise RuntimeError("insufficient idle resources")


def validate_queue(stats, reactor):
    if not {"ingress", "batch", "writer"}.intersection(stats):
        return  # older captures
    q, b = stats.get("ingress"), stats.get("batch")
    for block, keys in (
        (stats, ("turns", "tcp_accepted")),
        (q, ("samples", "peak", "at_128", "at_512", "at_960", "full_batches",
             "bulk_turns", "upload_peak", "limited_turns", "yields")),
        (b, ("turns", "p99_us", "max_us", "over_5ms", "over_25ms")),
    ):
        if not isinstance(block, dict) or any(
                type(block.get(k)) is not int or block[k] < 0 for k in keys):
            raise ValueError("incomplete PF + TUN accounting")
    turns = stats["turns"]
    excess = b.get("wait_excess_us", 0)
    if (type(excess) is not int or excess < 0 or
            not 0 < b["turns"] == turns or b["p99_us"] > b["max_us"] or
            not b["over_25ms"] <= b["over_5ms"] <= turns or
            any(bool(b[f"over_{n}ms"]) != (b["max_us"] > n * 1000) for n in (5, 25))):
        raise ValueError("invalid batch histogram")
    if (not q["at_960"] <= q["at_512"] <= q["at_128"] <= q["samples"] <= turns or
            bool(q["samples"]) != bool(q["peak"]) or
            any(bool(q[f"at_{n}"]) != (q["peak"] >= n) for n in (128, 512, 960)) or
            q["full_batches"] + q["yields"] > turns or q["limited_turns"] > turns or
            not q["yields"] <= q["bulk_turns"] <= turns or
            q["upload_peak"] > stats["tcp_accepted"] or (reactor == "poll" and q["samples"])):
        raise ValueError("invalid TUN read queue counters")
    if "writer" in stats:
        tx = stats["writer"]
        fields = ("starts", "fallback", "pending", "peak", "capacity", "full",
                  "cpu_us", "groups", "frames")
        times = ("queue_max_us", "write_max_us", "slow_groups")
        if isinstance(tx, dict) and set(times).intersection(tx):
            fields += times
            if any(type(tx.get(k)) is not int for k in (*times, "groups")):
                raise ValueError("incomplete writer timings")
            worst = max(tx["queue_max_us"], tx["write_max_us"])
            if (tx["slow_groups"] > tx["groups"] or bool(tx["slow_groups"]) != (worst > 5000)
                    or (not tx["groups"] and worst)):
                raise ValueError("invalid writer timings")
        if (not isinstance(tx, dict) or set(tx) != set(fields)
                or any(type(v) is not int or v < 0 for v in tx.values())
                or any(type(q.get(k)) is not int or q[k] < 0
                       for k in ("download_peak", "mixed_turns"))
                or type(stats.get("tun_written_packets")) is not int
                or q["download_peak"] > stats["tcp_accepted"] or q["mixed_turns"] > turns
                or tx["starts"] > 1 or tx["fallback"] or tx["pending"]
                or not 0 < tx["capacity"] <= 256 or tx["full"] > turns
                or not tx["peak"] <= min(tx["capacity"], tx["frames"])
                or not tx["groups"] <= tx["frames"] <= stats["tun_written_packets"]
                or tx["frames"] > tx["groups"] * tx["capacity"]
                or bool(tx["starts"]) != bool(tx["peak"])
                or bool(tx["peak"]) != bool(tx["frames"])):
            raise ValueError("invalid TUN write queue counters")


def validate(case, result, reactor):
    kind, count, busy, *size = case.split()
    count, busy = int(count), int(busy)
    stats = result["stats"]
    if not stats["valid"] or stats["reactor"] != reactor:
        raise ValueError("wrong reactor")
    # Older replays have none of these optional counters. A local replay
    # must never open a real carrier or send extension data, even on a host
    # whose separately running daemon has enabled the feature.
    validate_queue(stats, reactor)
    if "parallel_upload" in stats:
        block = stats["parallel_upload"]
        if (not isinstance(block, dict) or
                any(type(block.get(k)) is not int or block[k] < 0 for k in ("probes", "hits")) or
                block["hits"] > block["probes"] or block["probes"] > stats["turns"] * 4 or
                (reactor == "poll" and block["probes"])):
            raise ValueError("invalid parallel upload accounting")
    for name, keys in (
        ("carrier", ("attached", "choices", "changed", "unavailable", "observed_retransmissions")),
        ("h2_tail", ("matched", "sent", "acked", "early_retransmissions", "limited")),
    ):
        if name in stats:
            block = stats[name]
            if not isinstance(block, dict) or any(
                    type(block.get(k)) is not int or block[k] != 0 for k in keys):
                raise ValueError(f"{name} activity outside the local replay")
    if "schedule" in stats:
        sch = stats["schedule"]
        if (any(type(sch.get(k)) is not int or sch[k] < 0
                for k in ("shards", "peak", "checked", "skipped")) or
                sch["shards"] != 64 or sch["peak"] > stats["tcp_peak"] or
                sch["checked"] + sch["skipped"] > stats["turns_window"] * stats["tcp_peak"]):
            raise ValueError("invalid schedule counters")
    if result.get("connections", count) != count or result.get("active", busy) != busy:
        raise ValueError("unexpected connection count")
    if result.get("client_retries", 0) < 0:
        raise ValueError("invalid injector retries")
    disconnect = kind in ("bridge-reset", "bridge-late")
    for key, value in stats.items():
        if (key.endswith(("_errors", "_expired", "_rejected", "_full", "_invalid")) or
                key in ("parse_rejects", "udp_in_closed", "tun_pending")):
            expected = busy if disconnect and key == "bridge_errors" else 0
            if value != expected:
                raise ValueError(f"{case} {key}: {value}, expected {expected}")
    if kind == "udp":
        if result["packets"] != busy or stats["udp_in"] != busy or stats["udp_out"] != count:
            raise ValueError("UDP accounting mismatch")
        return
    if stats["tcp_accepted"] != count:
        raise ValueError("missing TCP connection")
    if disconnect:
        active = count - busy
        if (result["closed"] != busy or stats["tcp_active"] != active or
                stats.get("bridge_errors") != busy):
            raise ValueError("missing reset or survivor")
        if kind == "bridge-late":
            details = stats.get("bridge_details", {})
            if (result.get("test") != kind or result.get("survived") != active or
                    stats.get("tcp_connected") != count or
                    stats.get("from_bridge_bytes") != active * 64 or
                    any(type(details.get(k)) is not int or details[k] < 0
                        for k in ("reset", "pipe", "refused", "other")) or
                    details["reset"] + details["pipe"] != busy or
                    details["refused"] or details["other"]):
                raise ValueError("unexpected late-write accounting")
        return
    if stats["tcp_connected"] != count:
        raise ValueError("incomplete connect")
    if kind in ("down", "stream", "up", "mix-up", "mix-down"):
        key = "from_bridge_bytes" if kind in ("down", "mix-down") else "to_bridge_bytes"
        if result["bytes"] != int(size[0]) * busy or stats[key] != result["bytes"]:
            raise ValueError("TCP byte count mismatch")
        if kind.startswith("mix-") and not (result["replies"] == stats["udp_out"] > 0):
            raise ValueError("missing interleaved replies")
    elif kind in ("client-fin", "server-fin", "echo"):
        if kind == "echo":
            if result["requests"] != int(size[0]):
                raise ValueError("incomplete echo")
            expected = (int(size[0]) + 16) * 64
        else:
            expected = sum(int(size[0]) + k * 193 for k in range(busy))
            if result["verified_both"] != expected:
                raise ValueError("incomplete half-close")
        if not stats["to_bridge_bytes"] == expected == stats["from_bridge_bytes"]:
            raise ValueError("missing bidirectional data")
    else:
        raise ValueError("unknown workload")


def run_pair(args):
    paths = [p.resolve(strict=True) for p in (args.baseline, args.candidate)]
    if paths[0].samefile(paths[1]):
        raise ValueError("expected two distinct lab binaries")
    if not 1 <= args.rounds <= 40:
        raise ValueError("rounds must be 1..40")
    cases = list(workloads(args.profile))
    with args.out.open("x", encoding="utf-8") as out:
        for turn in range(args.rounds):
            for i, case in enumerate(cases):
                for side in ((0, 1) if (turn + i) % 2 == 0 else (1, 0)):
                    headroom()
                    cmd = ["/usr/bin/nice", "-n", "15", str(paths[side]), *case.split()]
                    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=24)
                    if proc.returncode:
                        raise RuntimeError(f"{paths[side].name} {case} {proc.stderr[:400]}")
                    row = json.loads(proc.stdout)
                    validate(case, row, args.reactor)
                    row.update(side=side, binary=paths[side].name, round=turn, case=case)
                    print(json.dumps(row, separators=(",", ":")), file=out, flush=True)
                    time.sleep(.13)
            print(f"{turn + 1}/{args.rounds} rounds verified", flush=True)
    summarize(args.out, cases, args.rounds)


def pairs(path, cases=None, rounds=None):
    """Check each file on its own, even if a second file has a missing round."""
    with path.open(encoding="utf-8") as f:
        rows = [json.loads(line) for line in f]
    if not rows:
        raise ValueError("empty replay")
    if cases is not None and {row["case"] for row in rows} != set(cases):
        raise ValueError("incomplete coverage")
    if any(type(row["side"]) is not int or row["side"] not in (0, 1)
           or type(row["round"]) is not int for row in rows):
        raise ValueError("unknown variant or round")
    for case in dict.fromkeys(row["case"] for row in rows):
        groups = [sorted((r for r in rows if r["case"] == case and r["side"] == i),
                         key=lambda r: r["round"]) for i in (0, 1)]
        expected = list(range(rounds if rounds is not None else len(groups[0])))
        if not expected or any([r["round"] for r in group] != expected for group in groups):
            raise ValueError("incomplete pairs")
        yield case, groups


MEASURES = ("elapsed_us", "transfer_cpu_us", "p95_us", "p99_us", "burst_us")


def compare(batches, reactor):
    """Pool by workload. Keep the two observations of each pair together."""
    from hashlib import sha256

    seen = set()
    pooled = {}
    for profile, count, source in batches:
        path = Path(source)
        digest = sha256(path.read_bytes()).digest()
        if digest in seen:
            raise ValueError("duplicate input file")
        seen.add(digest)
        if not 1 <= int(count) <= 40:
            raise ValueError("rounds must be 1..40 per batch")
        for case, (left, right) in pairs(path, workloads(profile), int(count)):
            for a, b in zip(left, right):
                validate(case, a, reactor)
                validate(case, b, reactor)
                pooled.setdefault(case, []).append((a, b))
    if not pooled:
        raise ValueError("no batches")
    result = {}
    for case, rows in pooled.items():
        metrics = {}
        for key in MEASURES:
            if not any(key in r for pair in rows for r in pair):
                continue
            if any(type(r.get(key)) is not int or r[key] < 0 for pair in rows for r in pair):
                raise ValueError(f"{case}: invalid or missing {key}")
            left = [a[key] for a, _ in rows]
            right = [b[key] for _, b in rows]
            # Keep a zero baseline in the medians. A percentage would be undefined.
            metrics[key] = dict(
                baseline=statistics.median(left), candidate=statistics.median(right),
                paired_change_pct=(statistics.median((b / a - 1) * 100 for a, b in zip(left, right))
                                   if min(left) > 0 else None),
                candidate_faster=sum(b < a for a, b in zip(left, right)),
            )
        retries = [sum(pair[i].get("client_retries", 0) for pair in rows) for i in (0, 1)]
        result[case] = dict(pairs=len(rows), metrics=metrics, client_retries=retries)
    return result


def summarize(path, cases=None, rounds=None):
    for case, groups in pairs(path, cases, rounds):
        keys = [k for k in MEASURES if k in groups[0][0]]
        parts = []
        for key in keys:
            a, b = (statistics.median(r[key] for r in rs) for rs in groups)
            pct = f"{100 * (b / a - 1):+.1f}%" if a else "n/a"
            parts.append(f"{key.removesuffix('_us')} {a:.0f}/{b:.0f} {pct}")
        retries = [sum(r.get("client_retries", 0) for r in group) for group in groups]
        if any(retries):
            parts.append(f"client retries {retries[0]}/{retries[1]}")
        print(case, "  ".join(parts))


def main():
    parser = argparse.ArgumentParser(
        description=__doc__, epilog="Use 'compare --help' to pool completed runs offline.")
    if sys.argv[1:2] == ["compare"]:
        parser.add_argument("--batch", nargs=3, metavar=("PROFILE", "ROUNDS", "FILE"),
                            action="append", required=True, help="Repeat once per complete run")
        parser.add_argument("--reactor", choices=["kqueue", "poll"], default="kqueue")
        args = parser.parse_args(sys.argv[2:])
        print(json.dumps(compare(args.batch, args.reactor), indent=2))
        return
    parser.add_argument("baseline", type=Path)
    parser.add_argument("candidate", type=Path)
    parser.add_argument("out", type=Path)
    parser.add_argument("--rounds", type=int, default=6)
    parser.add_argument("--profile", choices=["typical", "safety", "late", "sparse", "heavy", "mixed", "parallel", "focused"], default="typical")
    parser.add_argument("--reactor", choices=["kqueue", "poll"], default="kqueue")
    run_pair(parser.parse_args())


if __name__ == "__main__":
    main()
