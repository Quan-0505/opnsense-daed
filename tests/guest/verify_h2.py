"""Reconcile the two independent records of the fixed short-tail VM experiment."""

import argparse
import json
from collections import Counter
from math import ceil
from pathlib import Path
from statistics import median

SEQUENCE = "WWWWWWXWWWW"
PORTS = range(29901, 29904)


def distribution(us):
    ordered = sorted(us)
    return {
        "count": len(ordered),
        "median_us": median(ordered),
        "p95_us": ordered[ceil(len(ordered) * 0.95) - 1],
        "max_us": ordered[-1],
    }


def verify(serial, records, rounds):
    """Reject partial runs, accidental drops and unconfirmed writes. Keep rate-limited samples."""
    lines = serial.replace("\r", "").splitlines()
    if (
        not 1 <= rounds <= 40
        or lines.count("END39-0") != 1
        or any("FAILED" in s or "panicked at" in s for s in lines)
    ):
        raise ValueError("incomplete guest")
    (totals,) = [json.loads(s.partition("H39CNT ")[2]) for s in lines if "H39CNT " in s]
    seen = {}
    sessions = {}
    expected_drops = Counter()
    expected_frames = Counter()
    for s in lines:
        if "H39 " not in s:
            continue
        port, local, mode, turn, i, kind, us, sent, _, _, _, _ = s.partition("H39 ")[
            2
        ].split()
        port, local, mode, turn, i, us, sent = map(
            int, (port, local, mode, turn, i, us, sent)
        )
        key = port, mode, turn, i
        if (
            port not in PORTS
            or mode not in (0, 1)
            or not 1 <= local <= 65535
            or not 0 <= turn < rounds
            or not 0 <= i < len(SEQUENCE)
            or kind != SEQUENCE[i]
            or key in seen
            or us <= 0
            or sent not in (0, 1)
        ):
            raise ValueError("unexpected measurement")
        if sessions.setdefault(key[:3], local) != local:
            raise ValueError("connection changed within a sequence")
        if sent and (not mode or kind != "X"):
            raise ValueError("extra frame on a normal or control request")
        seen[key] = us
        if kind == "X":
            expected_drops[(port, local, f"{turn * 100 + i:08d}")] += 1
        if sent:
            expected_frames[(port, local)] += 1
    if len(seen) != len(PORTS) * 2 * rounds * len(SEQUENCE):
        raise ValueError("missing response")
    drops = Counter()
    frames = Counter()
    for port, local, kind, tag, step, _, lost in records:
        if kind not in ("X", "P") or type(lost) is not bool:
            raise ValueError("unexpected relay event")
        if lost:
            if kind != "X" or step != 0:
                raise ValueError("not a single short-tail loss")
            drops[(port, local, tag)] += 1
        if kind == "P":
            frames[(port, local)] += 1
    if drops != expected_drops or frames != expected_frames:
        raise ValueError("relay and guest disagree")
    sent = sum(expected_frames.values())
    if (
        totals["sent"] != sent
        or totals["acked"] != sent
        or totals["frame_bytes"] != 3072
        or totals["state"] == "stopped"
        or not 0 <= totals["early_retransmissions"] <= sent
        or totals["limited"] != len(PORTS) * rounds - sent
    ):
        raise ValueError("invalid counters or missing acknowledgement")
    samples = {}
    for n, port in enumerate(PORTS, 1):
        samples[n] = {
            name: {
                k: distribution(
                    t
                    for (p, m, _, i), t in seen.items()
                    if p == port and m == mode and SEQUENCE[i] == marker
                )
                for k, marker in (("normal", "W"), ("loss", "X"))
            }
            for mode, name in enumerate(("control", "enabled"))
        }
    return {
        "pairs": len(seen) // 2,
        "sent": sent,
        "limited": totals["limited"],
        "early_retransmissions": totals["early_retransmissions"],
        "bands": samples,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("prefix", type=Path)
    parser.add_argument("rounds", type=int)
    a = parser.parse_args()
    try:
        serial = Path(str(a.prefix) + ".raw").read_text(
            encoding="ascii", errors="ignore"
        )
        records = json.loads(Path(str(a.prefix) + ".json").read_bytes())
        result = verify(serial, records, a.rounds)
    except (OSError, ValueError, KeyError, TypeError) as exc:
        parser.error(
            "could not verify the paired VM records (" + type(exc).__name__ + ")"
        )
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
