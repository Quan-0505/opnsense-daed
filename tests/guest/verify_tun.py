"""Recompute paired native TUN measurements from offline FreeBSD serial output."""

import argparse
import hashlib
import json
import random
import re
from math import ceil
from pathlib import Path
from statistics import median

CASES = (
    "128 4 1048576 up", "128 4 4194304 up", "128 4 1048576 down",
    "32 4 4194304 up", "256 4 4194304 up", "128 1 4194304 up", "128 16 1048576 up",
)
CONFIRM = ("128 4 1048576 down", "128 4 4194304 up", "128 4 4194304 down", "128 1 1048576 down")
VERSIONS = ("before", "new")
ENVIRONMENT = ("lo0", "hw.ncpu: 4", "kern.hz: 100", "net.inet.tcp.functions_default: freebsd",
               "net.link.ifqmaxlen: 1024")


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def parse(raw, rounds, cases=CASES):
    """Require complete adjacent pairs and corroborate TCP counters with the guest kernel."""
    require(1 <= rounds <= 1000 and cases, "invalid run size")
    lines = raw.replace("\r", "").splitlines()
    require(all(item in lines for item in ENVIRONMENT), "unexpected guest environment")
    require([s for s in lines if s.startswith("END39-")] == ["END39-0"], "incomplete run")
    end = lines.index("END39-0")
    selected = [s for s in lines if s.startswith(("TEST39", "T39", "RT39"))]
    require(len(selected) == rounds * len(cases) * 6, "wrong number of serial records")
    require(not any(s.startswith(("TEST39", "T39", "RT39")) for s in lines[end:]), "late output")
    records = {}
    previous = None
    total = 0
    for i in range(0, len(selected), 3):
        ident, trial, tcp = selected[i:i+3]
        header = re.fullmatch(r"TEST39 (\d+) (before|new)", ident)
        measurement = re.fullmatch(
            r'T39 (\d+ \d+ \d+ (?:up|down)) (\d+) (\d+) (\d+) (\d+) (\d+) 0 "kqueue"', trial
        )
        retrans = re.fullmatch(r"RT39 (\d+) (\d+)", tcp)
        require(header and measurement and retrans, "malformed trial, retry or fallback")
        turn, name = int(header[1]), header[2]
        case = measurement[1]
        require(case in cases and turn < rounds and all(int(x) > 0 for x in measurement.groups()[1:]),
                "unknown case or invalid timing")
        key = (turn, case)
        if i % 6 == 0:
            require(key not in records, "duplicate pair")
            previous = key
            records[key] = {}
        require(key == previous and name not in records[key], "unpaired trial")
        count, peak = map(int, retrans.groups())
        require(peak <= count <= peak * int(case.split()[1]), "invalid per-socket counts")
        total += count
        records[key][name] = (int(measurement[2]), int(measurement[3]), count)

    for case in cases:
        first = [next(iter(records[t, case])) for t in range(rounds)]
        require(abs(first.count("new") - first.count("before")) <= 1, "unbalanced order")
    counters = "\n".join(lines[:end])
    require(re.findall(r"(?m)^[ \t]*(\d+) data packets \(\d+ bytes\) retransmitted$", counters)
            == [str(total)], "kernel retransmit count mismatch")
    require(re.findall(r"(?m)^[ \t]*(\d+) retransmit timeouts?$", counters) == ["0"],
            "retransmit timer expired or absent")
    return records


def distribution(values):
    a = sorted(values)
    return {"n": len(a), "median": median(a), "p95": a[ceil(len(a) * .95) - 1],
            "p99": a[ceil(len(a) * .99) - 1], "peak": a[-1]}


def paired(before, after):
    delta = [100 * (y / x - 1) for x, y in zip(before, after, strict=True)]
    randomizer = random.Random(390)
    samples = sorted(median(randomizer.choices(delta, k=len(delta))) for _ in range(5000))
    return {"before": distribution(before), "after": distribution(after), "paired": median(delta),
            "lo": samples[124], "hi": samples[4874], "faster": sum(x < 0 for x in delta)}


def verify(batches, cases=CASES):
    seen = set()
    table = {case: [] for case in cases}
    for text, rounds in batches:
        records = parse(text, rounds, cases)
        # Normalise boot noise, terminal line endings and test order for deduplication.
        key = hashlib.sha256(json.dumps(
            [[records[t, case][v] for v in VERSIONS] for t in range(rounds) for case in cases]
        ).encode()).digest()
        require(key not in seen, "duplicate measurement batch")
        seen.add(key)
        for case in cases:
            table[case].extend(records[t, case] for t in range(rounds))
    require(seen, "no input")
    result = {}
    for case, rows in table.items():
        def column(index):
            return [[r[v][index] for r in rows] for v in VERSIONS]

        result[case] = {"elapsed_us": paired(*column(0)), "worker_us": paired(*column(1)),
                        "retrans": [sum(c) for c in column(2)]}
    return result


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--batch", nargs=2, action="append", required=True, metavar=("SERIAL", "ROUNDS"))
    cli.add_argument("--confirm", action="store_true", help="use the four crossover workloads")
    args = cli.parse_args()
    try:
        data = verify(((Path(f).read_bytes().decode("ascii", errors="replace"), int(n))
                       for f, n in args.batch), CONFIRM if args.confirm else CASES)
        print(json.dumps(data, indent=2, allow_nan=False))
    except (ValueError, OSError) as error:
        cli.error(str(error))
