"""Offline release comparison for 3.9.0 and 3.10.0. Read local evidence, emit aggregate data only."""

import argparse
import hashlib
import json
import runpy
from collections import defaultdict
from pathlib import Path

PAIR = runpy.run_path(str(Path(__file__).with_name("perf_pairs.py")))
EXPECTED = {"google": 208, "youtube": 208, "bulk": 8}
ROUTES = {"tun", "linux"}


def read_batches(paths, seen):
    """Pair numbers restart per capture. Disallow accidental reuse, even under a new name."""
    rows = []
    for batch, path in enumerate(paths):
        content = Path(path).read_bytes()
        digest = hashlib.sha256(content).digest()
        if not content.strip() or digest in seen:
            raise ValueError("empty or repeated batch")
        seen.add(digest)
        for line in content.splitlines():
            row = json.loads(line)
            if type(row.get("pair")) is not int or row["pair"] < 0:
                raise ValueError("invalid capture index")
            rows.append(dict(row, pair=(batch, row["pair"])))
    return rows


def window(rows):
    pairs = defaultdict(dict)
    for r in rows:
        if r["case"] not in EXPECTED or r["route"] not in ROUTES:
            raise ValueError("unknown request case or route")
        group = pairs[r["case"], r["pair"]]
        if r["route"] in group:
            raise ValueError("duplicate route within one pair")
        group[r["route"]] = r
    values = defaultdict(list)
    for (case, _), group in pairs.items():
        if set(group) != ROUTES:
            raise ValueError("incomplete observation")
        # Errors must not disappear into an exclusion for an unmatched pair.
        for r in group.values():
            warm = r.get("warm", [])
            if not r.get("ok") or any(not x.get("ok") for x in warm):
                raise ValueError("failed request")
            if len(warm) != int(case != "bulk"):
                raise ValueError("incorrect number of follow-up requests")
        if not PAIR["paired"](group["tun"], group["linux"]):
            continue
        for route, r in group.items():
            for k in ("ttfb_us", "elapsed_us"):
                if type(r[k]) is not int or r[k] <= 0:
                    raise ValueError("invalid measurement")
            for item in (r, *r.get("warm", [])):
                for k in ("tcp_us", "tls_us", "request_us", "retrans"):
                    v = item.get(k, 0)
                    if type(v) is not int or v < 0:
                        raise ValueError("invalid timing or counter")
            if case != "bulk":
                second = r["warm"][0]["ttfb_us"]
                if type(second) is not int or second <= 0:
                    raise ValueError("invalid follow-up")
                values[route + "_cold"].append(r["ttfb_us"])
                values[route + "_warm"].append(second)
    results = PAIR["report"](rows)
    if set(results) != set(EXPECTED):
        raise ValueError("missing workload")
    for case, n in EXPECTED.items():
        r = results[case]
        if r["attempted"] != n or r["rejected"] > n // 50 or r["failed_requests"]:
            raise ValueError("insufficient comparable pairs")
    summary = {
        name: dict(
            PAIR["distribution"](v),
            ge200=sum(t >= 200000 for t in v),
            ge300=sum(t >= 300000 for t in v),
        )
        for name, v in values.items()
    }
    return {"report": results, "summary": summary}


def compare(before, after):
    """Fixed rejection thresholds, in microseconds. A performance pass alone cannot approve a release."""
    checks = {}
    counts = [0, 0]
    for key in ("tun_cold", "tun_warm"):
        a, b = [r["summary"][key] for r in (before, after)]
        checks[key + "_pairs"] = min(a["n"], b["n"]) >= 408
        for level, ratio, extra in (
            ("median", 1.10, 10000),
            ("p95", 1.15, 20000),
            ("p99", 1.20, 75000),
        ):
            checks[key + "_" + level] = b[level] <= max(
                ratio * a[level], a[level] + extra
            )
        checks[key + "_ge300"] = b["ge300"] <= a["ge300"] + 4
        counts[0] += a["ge200"]
        counts[1] += b["ge200"]
    checks["ge200"] = counts[1] <= counts[0] + 5
    a, b = (r["report"]["bulk"]["tun"]["elapsed_us"]["median"] for r in (before, after))
    checks["download"] = b <= max(a * 1.25, a + 50000)
    return checks


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--before", type=Path, nargs="+", required=True)
    ap.add_argument("--after", type=Path, nargs="+", required=True)
    args = ap.parse_args()
    seen = set()
    try:
        before, after = (
            window(read_batches(paths, seen)) for paths in (args.before, args.after)
        )
    except (OSError, ValueError, TypeError, KeyError, AttributeError, OverflowError):
        ap.error("invalid, repeated or incomplete evidence")
    checks = compare(before, after)
    print(json.dumps({"before": before, "after": after, "checks": checks}, indent=2))
    return 0 if all(checks.values()) else 1


if __name__ == "__main__":
    raise SystemExit(main())
