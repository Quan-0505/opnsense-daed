"""Recheck first-byte / outer TCP retransmission overlap from anonymous timestamps.

Use one file per measurement epoch. The two routes use their own relative
time origins. No packet capture, endpoint, SSH session or wall time is needed.
"""
import argparse
from bisect import bisect_left
import json
import math
from pathlib import Path
import statistics


def integer(value, low, high):
    if type(value) is not int or not low <= value <= high:
        raise ValueError("invalid timestamp, interval or threshold")
    return value


def windows(samples, threshold_us):
    if not isinstance(samples, list) or not samples or len(samples) > 4096:
        raise ValueError("provide 1..4096 verified response windows")
    rows = []
    for sample in samples:
        at, elapsed = sample
        rows.append((integer(at, 0, 3600_000_000), integer(elapsed, 1, 60_000_000)))
    rows.sort()
    if rows[0][0] != 0:
        raise ValueError("times must start at the first request on each path")
    return ([w for w in rows if w[1] >= threshold_us],
            [w for w in rows if w[1] < threshold_us],
            max(at + elapsed for at, elapsed in rows))


def analyze(trace, threshold_ms=200):
    threshold = integer(threshold_ms, 1, 60_000) * 1000
    interval = integer(trace["period_us"], 1, 1_000_000)
    slow, usual, duration = windows(trace["responses"], threshold)
    raw = trace["events_us"]
    if not isinstance(raw, list) or len(raw) > 100_000:
        raise ValueError("invalid counter observations")
    events = sorted(integer(t, 0, duration + interval) for t in raw)

    def overlap(rows, extra):
        n = 0
        for t, elapsed in rows:
            pos = bisect_left(events, t)
            n += pos < len(events) and events[pos] <= t + elapsed + extra
        return n

    # A long response has more time to pick up an unrelated counter increase.
    # Give every request the same exposure, independent of its actual duration.
    # A completed request can be followed by another one within this interval.
    # Count the subset without such a successor separately.
    rows = sorted(slow + usual)
    fixed_window = {"width_us": threshold}
    for category in ("slow", "other"):
        fixed_window[category] = dict(n=0, hits=0, isolated_n=0, isolated_hits=0)
    for i, (start, elapsed) in enumerate(rows):
        stop = start + threshold
        if stop > duration:  # Right-censored. Never assume missing time is clean.
            continue
        bucket = fixed_window["slow" if elapsed >= threshold else "other"]
        pos = bisect_left(events, start)
        hit = pos < len(events) and events[pos] < stop
        bucket["n"] += 1
        bucket["hits"] += hit
        if ((i == 0 or rows[i - 1][0] != start) and
                (i + 1 == len(rows) or rows[i + 1][0] >= stop)):
            bucket["isolated_n"] += 1
            bucket["isolated_hits"] += hit

    def first_counter(extra):
        # These are detection timestamps on shared transports, not loss times.
        offsets = []
        for start, elapsed in slow:
            pos = bisect_left(events, start)
            if pos < len(events) and events[pos] <= start + elapsed + extra:
                offsets.append(events[pos] - start)
        return sorted(offsets)

    def shifted(delta):
        # Rotate entire request windows and preserve their lengths. A wrapped
        # interval needs the first event of the next cycle, not another hit.
        hits = 0
        for t, elapsed in slow:
            if not circular:
                return 0
            begin = (t + delta) % duration
            pos = bisect_left(circular, begin)
            end = circular[pos] if pos < len(circular) else circular[0] + duration
            hits += end <= begin + elapsed + interval
        return hits

    circular = sorted(t % duration for t in events)
    # Exclude near-zero and near-full-cycle shifts. Cap work for long inputs.
    stop = (duration - 2_000_000) // 250_000
    step = max(1, math.ceil((stop - 8) * max(1, len(slow)) / 2_000_000))
    controls = [shifted(i * 250_000) for i in range(8, stop, step)] if slow else []
    return dict(
        n=len(slow) + len(usual), slow=len(slow), slow_hits=overlap(slow, interval),
        other_hits=overlap(usual, interval), strict_slow_hits=overlap(slow, 0),
        strict_other_hits=overlap(usual, 0), control_count=len(controls),
        control_median=statistics.median(controls) if controls else None,
        control_max=max(controls, default=None), fixed_window=fixed_window,
        slow_first_us=first_counter(interval), strict_slow_first_us=first_counter(0),
    )


def report(data, threshold_ms):
    if set(data) != {"tun", "linux"}:
        raise ValueError("expected a TUN trace and a Linux trace")
    result = {k: analyze(data[k], threshold_ms) for k in ("tun", "linux")}
    if result["tun"]["n"] != result["linux"]["n"]:
        raise ValueError("exclude both paths of every unverified pair")
    return result


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("trace", type=Path)
    parser.add_argument("--threshold-ms", type=int, default=200)
    args = parser.parse_args()
    print(json.dumps(report(json.loads(args.trace.read_text(encoding="utf-8")),
                            args.threshold_ms), indent=2))
