"""Read offline FreeBSD PF + TUN results. Fail on truncation or unmatched runs."""

import argparse
import csv
import hashlib
import json
import math
import re
import statistics as st
from collections import defaultdict
from pathlib import Path


def pct(a, p):
    return sorted(a)[max(0, math.ceil(p * len(a)) - 1)]


def _numbers(values):
    assert all(type(n) is int and n >= 0 for n in values)


def _unique(items):
    obj = dict(items)
    assert len(obj) == len(items), "duplicate measurement"
    return obj


def _decode(text):
    return json.loads(text, object_pairs_hook=_unique)


def _queue(row, counters, batch, writer=None):
    if writer is not None:
        names = {
            "cpu_us": "txus", "frames": "txframes", "groups": "txgroups",
            "peak": "txpeak", "pending": "txpending", "full": "txfull",
            "starts": "txstarts", "fallback": "txfallback", "capacity": "txcapacity",
        }
        assert isinstance(counters, dict) and isinstance(writer, dict)
        timing = {"queue_max_us": "txwait", "write_max_us": "txwrite", "slow_groups": "txslow"}
        if timing.keys() & writer.keys():
            names.update(timing)
        assert writer.keys() == names.keys() and counters.keys().isdisjoint(names.values())
        _numbers(writer.values())
        if "slow_groups" in writer:
            slow = writer["slow_groups"]
            assert slow <= writer["groups"]
            worst = max(writer["queue_max_us"], writer["write_max_us"])
            assert bool(slow) == (worst > 5000) and (writer["groups"] or not worst)
        assert writer["peak"] <= writer["capacity"] <= 256 and writer["capacity"] > 0
        counters = {**counters, **{name: writer[key] for key, name in names.items()}}
    if counters is None:
        assert batch is None
        return  # unmodified baseline
    assert isinstance(counters, dict)
    _numbers(counters.values())
    if "samples" in counters:
        q = counters
        assert 0 <= q["at_960"] <= q["at_512"] <= q["at_128"] <= q["samples"] <= row["turns"]
        assert (q["samples"] > 0) == (q["peak"] > 0)
        for limit in (128, 512, 960):
            assert (q["peak"] >= limit) == bool(q[f"at_{limit}"])
        assert q["upload_peak"] <= row["count"]
        assert q.get("download_peak", 0) <= row["count"]
        assert q.get("mixed_turns", 0) <= row["turns"]
        assert q["full_batches"] + q["yields"] <= row["turns"]
        assert q["yields"] <= q["bulk_turns"]
        assert max(q[k] for k in ("full_batches", "bulk_turns", "limited_turns")) <= row["turns"]
    elif "qevents" in counters:
        # Pre-release timing builds used short names.
        assert counters["q960"] <= counters["q512"] <= counters["q128"] <= counters["qevents"]
    else:
        assert "rxus" in counters and "readrx" in counters
    assert row.keys().isdisjoint(counters)
    row.update(counters)
    if batch is not None:
        _numbers(batch.values())
        assert batch["turns"] == row["turns"]
        assert batch["over_25ms"] <= batch["over_5ms"] <= row["turns"]
        assert batch["p99_us"] <= batch["max_us"]
        for ms in (5, 25):
            assert bool(batch[f"over_{ms}ms"]) == (batch["max_us"] > ms * 1000)
        row["batch"] = batch


def _isr(row, record):
    counters = [s.split()[1:] for s in record.splitlines() if s.startswith("NETISR310 ")]
    if not counters:
        return  # early pre-release VM
    assert len(counters) == 1 and len(counters[0]) == 13
    n = list(map(int, counters[0]))
    _numbers(n)
    row["ip_handled"] = n[:4]
    row["ip_queued"] = n[4:8]
    row["ip_drops"] = n[8:12]
    row["other_drops"] = n[12]


def read_vnet(f):
    f = Path(f)
    lines = f.with_suffix(".plan").read_text().strip().splitlines()
    data = f.with_suffix(".raw").read_bytes().replace(b"\r", b"").decode("utf-8", "replace") + "\n"
    assert all(
        k in data
        for k in [
            "RSS-READY\n",
            "NETISR-MATCH\n",
            f"DONE-SUITE {len(lines)}\n",
            "NG-DONE\n",
            "END39-0\n",
        ]
    ), f
    assert not re.search(r"panic:|FAIL310|panicked|FAILED|RSS-PARTIAL", data), f
    records = data.split("\nRUN310 ")[1:]
    assert len(records) == len(lines), (len(records), len(lines))
    rows = []
    for idx, (record, line) in enumerate(zip(records, lines, strict=True)):
        first, other = record.split("\n", 1)
        assert first.rsplit(" ", 1)[0] == f"{idx} {line}", first
        label, slot, pin, count, busy, size, mode = line.split()
        count, busy, size = map(int, (count, busy, size))

        def fields(prefix, other=other, first=first):
            vs = [s.split()[1:] for s in other.splitlines() if s.startswith(prefix + " ")]
            assert len(vs) == 1, (prefix, first)
            return vs[0]

        def nums(prefix):
            return list(map(int, fields(prefix)))

        t = fields("T39")
        assert t[:4] == list(map(str, (count, busy, size, mode))) and t[-1] in (
            '"kqueue"',
            '"poll"',
        )
        us, work, turns, rx, tx, back = map(int, t[4:-1])
        cpu, early, mid, late, pin2 = nums("DONE310")
        snd, drop, rcv, in_drop, u, nice, sy, intr, idle = nums("LINK310")
        user, syscpu, rss = nums("CPU310")
        rex, worst = nums("RT39")
        peak, active, probe, hit, shard, tuning, backlog = map(_decode, fields("MET310"))
        _numbers((peak, active, shard, backlog))
        assert (probe is None) == (hit is None)
        if probe is not None:
            _numbers((probe, hit))
            assert hit <= probe
        assert active == count and pin2 == int(pin) and 0 < early <= mid <= late <= us
        assert min(work, turns, rx, tx, snd, rcv) > 0 and min(drop, in_drop, rex, back) >= 0
        m = size * busy / 1048576
        c = {
            "run": f.stem,
            "idx": idx,
            "label": label,
            "slot": int(slot),
            "pin": pin2,
            "count": count,
            "busy": busy,
            "size": size,
            "mode": mode,
            "case": f"{mode}-{busy}x{size / 1048576:g}@{count}",
            "reactor": json.loads(t[-1]),
            "mib": m,
            "elapsed": us / 1000,
            "mbps": round(8 * size * busy / us, 3),
            "first": early / 1000,
            "mid": mid / 1000,
            "last": late / 1000,
            "spread": (late - early) / 1000,
            "work": work,
            "cpu": cpu,
            "work_per": round(work / m, 3),
            "cpu_per": round(cpu / m, 3),
            "rx": rx,
            "tx": tx,
            "turns": turns,
            "back": back,
            "pk_us": peak,
            "pending_peak": backlog,
            "shard": shard,
            "probe": probe or 0,
            "hit": hit or 0,
            "queued": snd,
            "drops": drop,
            "inject": rcv,
            "idrops": in_drop,
            "rex": rex,
            "worst": worst,
            "user": u,
            "nice": nice,
            "kernel": sy,
            "interrupt": intr,
            "idle": idle,
            "process_us": user + syscpu,
            "rss": rss,
            "stale": int(first.split()[-1]),
        }
        batch = _decode(" ".join(fields("BATCH310"))) if "\nBATCH310 " in record else None
        _isr(c, other)
        writer = _decode(" ".join(fields("WRITER310"))) if "\nWRITER310 " in record else None
        _queue(c, tuning, batch, writer)
        if "rxus" in c:
            assert c["readrx"] >= rx and c["rxus"] >= 0
            c["app_us"] = c["work"]
            c["work"] += c["rxus"]
            c["work_per"] = round(c["work"] / m, 3)
        for ext in ("PROBE310", "DETAIL310", "TIME310"):
            if "\n" + ext + " " in record:
                detail = _decode(" ".join(fields(ext)))
                assert c.keys().isdisjoint(detail)
                if ext == "TIME310":
                    _numbers(detail.values())
                    assert detail["worker_total_us"] + 100 >= work and detail["window_us"] >= us
                if ext == "PROBE310":
                    assert set(detail) == {"sent", "skipped", "tcp", "udp"}
                    assert detail["sent"] >= len(detail["udp"]) and detail["tcp"]
                    c["udp_lost"] = detail["sent"] - len(detail["udp"])
                    for k in ("udp", "tcp"):
                        v = detail[k]
                        c[k + "_n"] = len(v)
                        for per in (50, 95, 99, 100):
                            c[k + str(per)] = pct(v, per / 100) if v else 0
                c.update(detail)
        rows.append(c)
    return rows


def save(rows, dest):
    with open(dest, "w", encoding="utf8", newline="") as out:
        wr = csv.DictWriter(out, fieldnames=list(dict.fromkeys(k for row in rows for k in row)))
        wr.writeheader()
        wr.writerows(rows)


def read_wire(f):
    f = Path(f)
    lines = f.with_suffix(".plan").read_text().strip().splitlines()
    data = f.with_suffix(".raw").read_bytes().replace(b"\r", b"").decode("utf8", "replace") + "\n"
    local = f.with_suffix(".local").read_text().strip().splitlines()
    assert all(
        k in data
        for k in [
            "RSS-READY\n",
            "NETISR-MATCH\n",
            f"DONE-SUITE {len(lines)}\n",
            "NG-DONE\n",
            "END39-0\n",
        ]
    )
    assert not re.search(r"panic:|FAIL310|panicked|FAILED|RSS-PARTIAL", data)
    records = data.split("\nRUN310 ")[1:]
    assert len(records) == len(lines) == len(local)
    result = []
    for i, (first, line, c) in enumerate(zip(records, lines, local, strict=True)):
        assert first.splitlines()[0].rsplit(" ", 1)[0] == f"{i} {line}"
        label, slot, pin, count, busy, size, mode = line.split()
        count, busy, size = map(int, (count, busy, size))

        def field(prefix, first=first):
            (s,) = [s.split(" ", 1)[1] for s in first.splitlines() if s.startswith(prefix + " ")]
            return s

        client = _decode(c)
        gateway = _decode(field("WIRE_DONE"))
        _numbers(client["setup"])
        _numbers(client["per"])
        _numbers(gateway[k] for k in ("n", "busy", "us", "echoes", "peak"))
        assert client["id"] == gateway["id"] == int(field("WIRE_READY")) == i
        assert gateway["n"] == count == len(client["setup"]) and gateway["busy"] == busy == len(
            client["per"]
        )
        assert gateway["reactor"] in ("kqueue", "poll")
        assert min(gateway["cpu"], gateway["rx"], gateway["tx"], gateway["turns"]) > 0
        assert client["sent"] >= len(client["udp"]) and client["tcp"]
        assert gateway["echoes"] > len(client["udp"])
        tx, drop, rx, idrop, u, nice, sy, intr, idle = map(int, field("LINK310").split())
        user, syscpu, rss = map(int, field("CPU310").split())
        us = max(client["per"])
        assert min(client["per"]) > 0 and tx > 0 and rx > 0 and gateway["us"] + 25000 >= us
        mib = size * busy / 1048576
        d = {
            "run": f.stem,
            "idx": i,
            "label": label,
            "slot": int(slot),
            "pin": int(pin),
            "count": count,
            "busy": busy,
            "size": size,
            "mode": mode,
            "case": f"{mode}-{busy}x{size / 1048576:g}@{count}",
            "mib": mib,
            "elapsed": us / 1000,
            "mbps": round(8 * size * busy / us, 3),
            "first": min(client["per"]) / 1000,
            "mid": st.median(client["per"]) / 1000,
            "spread": (us - min(client["per"])) / 1000,
            "work": gateway["cpu"],
            "cpu": gateway["process"],
            "elapsed_gw": gateway["us"] / 1000,
            "work_per": round(gateway["cpu"] / mib, 3),
            "cpu_per": round(gateway["process"] / mib, 3),
            "rx": gateway["rx"],
            "tx": gateway["tx"],
            "turns": gateway["turns"],
            "reactor": gateway["reactor"],
            "queued": tx,
            "drops": drop,
            "inject": rx,
            "idrops": idrop,
            "rex": client["rex"],
            "user": u,
            "nice": nice,
            "kernel": sy,
            "interrupt": intr,
            "idle": idle,
            "process_us": user + syscpu,
            "rss": rss,
            "udp_lost": client["sent"] - len(client["udp"]),
            "sent": client["sent"],
            "skipped": client["skipped"],
        }
        if "net" in client:
            net = client["net"]
            keys = (
                "timeouts", "probes_sent", "rex_lost", "fast_rex", "spurious_timeout",
                "dsack", "backlog_drop", "recvq_drop", "rex_failed", "sack_reordered",
                "tap_ierr", "tap_idrop", "tap_oerr", "tap_odrop",
            )
            assert isinstance(net, list) and len(net) == len(keys)
            _numbers(net + [client["ctrl_rex"]])
            assert client["ctrl_rex"] <= client["rex"]
            d.update(zip(keys, net, strict=True))
            d["ctrl_rex"] = client["ctrl_rex"]
        if "\nVIRTIO310 " in first:
            v = list(map(int, field("VIRTIO310").split()))
            _numbers(v)
            assert len(v) == 6 and min(v[:2]) > 0
            for suffix, value in zip(("rx", "tx", "ierr", "oerr", "idrop", "odrop"), v, strict=True):
                d["virtio_" + suffix] = value
        _isr(d, first)
        _queue(d, gateway["q"], gateway.get("batch"), gateway.get("writer"))
        for k in ["tcp", "udp", "setup"]:
            seq = client[k]
            d[k] = seq
            for per in [50, 95, 99, 100]:
                d[k + str(per)] = pct(seq, per / 100) if seq else 0
        result.append(d)
    return result


def read(f, mode):
    if not __debug__:
        raise RuntimeError("run the validator without Python -O")
    f = Path(f)
    rows = read_wire(f) if mode == "wire" else read_vnet(f)
    assert rows and mode in ("wire", "vnet")
    for row in rows:
        assert re.fullmatch(r"[a-z0-9]{2,25}", row["label"])
        assert -1 <= row["pin"] <= 3 and row["slot"] in range(3)
        assert 0 < row["count"] <= 256
        assert 1 <= row["busy"] <= min(64, row["count"])
        assert 0 < row["size"] <= 16 * 1048576 and row["size"] % 65536 == 0
        assert row["mode"] in (
            ("mix", "both", "burst", "ramp", "thin", "down")
            if mode == "wire"
            else ("up", "down", "mix", "ping")
        )
        if mode == "wire" or row["mode"] in ("mix", "ping"):
            assert row["count"] > row["busy"]
            _numbers(row[k] for k in ("sent", "skipped", "udp_lost"))
            assert row["sent"] > 0 and row["tcp"] and row["skipped"] >= 0
            for k in ("tcp", "udp"):
                assert isinstance(row[k], list)
                _numbers(row[k])
        _numbers(row[k] for k in ("drops", "idrops", "rex", "kernel", "interrupt", "idle", "rss"))
        assert all(type(row[k]) is int and row[k] > 0 for k in ("work", "cpu", "rx", "tx", "turns"))
        if {"txus", "txgroups", "txframes"} & row.keys():
            # The in-process timer covers the owner only. The process clock
            # already covers every thread. Never credit offloading as a CPU saving.
            assert row["txgroups"] <= row["txframes"] <= row["tx"]
            assert bool(row["txgroups"]) == bool(row["txframes"])
            if "txstarts" in row:
                assert row["txstarts"] <= 1 and row["txfallback"] == row["txpending"] == 0
                assert row["txfull"] <= row["turns"]
                assert row["txpeak"] <= min(row["txframes"], 256)
                assert bool(row["txstarts"]) == bool(row["txpeak"]) == bool(row["txgroups"])
                assert row["txframes"] <= row["txgroups"] * 64
            row["owner_us"] = row["work"]
            row["work"] += row["txus"]
            row["work_per"] = round(row["work"] / row["mib"], 3)
    return rows


def summarize(rows):
    # Per-transfer completion times. Probe percentiles pool the individual RTTs.
    groups = defaultdict(list)
    for r in rows:
        groups[r["case"], r["pin"], r["label"]].append(r)
    for (case, pin, label), v in sorted(groups.items()):
        elapsed = [r["elapsed"] for r in v]
        result = {
            "case": case,
            "label": label,
            "pin": pin,
            "trials": len(v),
            "verified_bytes": sum(r["size"] * r["busy"] for r in v),
            "ms_p50": round(st.median(elapsed), 3),
            "ms_p95": pct(elapsed, 0.95),
            "ms_p99": pct(elapsed, 0.99),
            "ms_max": max(elapsed),
            "worker_us_per_MiB": round(st.median(r["work_per"] for r in v)),
            "process_us_per_MiB": round(st.median(r["cpu_per"] for r in v)),
        }
        for k in ("drops", "idrops", "rex", "sent", "udp_lost", "skipped"):
            result[k] = sum(r.get(k, 0) for r in v)
        if all("ip_drops" in r for r in v):
            for key in ("ip_handled", "ip_queued", "ip_drops"):
                result[key] = [sum(r[key][i] for r in v) for i in range(4)]
            result["other_drops"] = sum(r["other_drops"] for r in v)
        for key in (
            "timeouts", "probes_sent", "rex_lost", "fast_rex", "spurious_timeout",
            "dsack", "backlog_drop", "recvq_drop", "rex_failed", "sack_reordered",
            "tap_ierr", "tap_idrop", "tap_oerr", "tap_odrop", "ctrl_rex",
            "virtio_rx", "virtio_tx", "virtio_ierr", "virtio_oerr", "virtio_idrop", "virtio_odrop",
        ):
            if all(key in r for r in v):
                result[key] = sum(r[key] for r in v)
        if all("txus" in r for r in v):
            result["writer_us_per_MiB"] = round(st.median(r["txus"] / r["mib"] for r in v))
            result["owner_us_per_MiB"] = round(st.median(r["owner_us"] / r["mib"] for r in v))
            for key in ("txframes", "txgroups", "txstarts", "txfull"):
                if all(key in r for r in v):
                    result[key] = sum(r[key] for r in v)
            if all("txpeak" in r for r in v):
                result["txpeak"] = max(r["txpeak"] for r in v)
            if all("txslow" in r for r in v):
                result["tx_queue_max_us"] = max(r["txwait"] for r in v)
                result["tx_write_max_us"] = max(r["txwrite"] for r in v)
                result["tx_slow_groups"] = sum(r["txslow"] for r in v)
        if all("batch" in r for r in v):
            for key in ("turns", "over_5ms", "over_25ms"):
                result["batch_" + key] = sum(r["batch"][key] for r in v)
            result["batch_max_us"] = max(r["batch"]["max_us"] for r in v)
            if all("wait_excess_us" in r["batch"] for r in v):
                result["wait_excess_us"] = max(r["batch"]["wait_excess_us"] for r in v)
            result["max_trial_batch_p99_bound_us"] = max(r["batch"]["p99_us"] for r in v)
        for k in ("tcp", "udp"):
            probe = [t for r in v for t in r.get(k, [])]
            result[k + "_count"] = len(probe)
            for p in (95, 99, 100):
                result[f"{k}_us_p{p}"] = pct(probe, p / 100) if probe else None
        yield result


def paired(captures, baseline, candidate):
    """Match adjacent runs in the same capture. Never pair across a reboot."""
    if baseline == candidate:
        raise ValueError("two different labels required")
    groups = defaultdict(list)
    for rows in captures:
        if not rows or len(rows) % 2:
            raise ValueError("incomplete pairs")
        for i in range(0, len(rows), 2):
            a, b = rows[i:i + 2]
            if (a["idx"], b["idx"]) != (i, i + 1):
                raise ValueError("nonconsecutive capture")
            if {a["label"], b["label"]} != {baseline, candidate}:
                raise ValueError("wrong variants")
            if any(a[k] != b[k] for k in ("case", "slot", "pin", "count", "busy", "mode", "size")):
                raise ValueError("different workload or placement")
            if b["label"] == baseline:
                a, b = b, a
            if min(a["elapsed"], b["elapsed"]) <= 0:
                raise ValueError("invalid elapsed time")
            groups[a["case"], a["pin"]].append((a, b))
    if not groups:
        raise ValueError("no pairs")
    for (case, pin), pairs in sorted(groups.items()):
        old, new = zip(*pairs)
        before, = summarize(old)
        after, = summarize(new)
        first = sum(a["idx"] < b["idx"] for a, b in pairs)
        def change(key):
            return round(st.median(100 * (b[key] / a[key] - 1) for a, b in pairs), 2)

        yield {
            "case": case, "pin": pin, "pairs": len(pairs), "baseline_first": first,
            "candidate_faster": sum(b["elapsed"] < a["elapsed"] for a, b in pairs),
            "elapsed_change_pct": change("elapsed"),
            "worker_change_pct": change("work"),
            "process_change_pct": change("cpu"),
            "before": before, "after": after,
        }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=("vnet", "wire"))
    parser.add_argument("record", nargs="+", type=Path, help="base name of a trusted lab capture")
    parser.add_argument("--pair", nargs=2, metavar=("BASELINE", "CANDIDATE"),
                        help="require adjacent matched runs, report median paired changes")
    args = parser.parse_args()
    captures = []
    seen = set()
    for f in args.record:
        key = hashlib.sha256(f.resolve().with_suffix(".raw").read_bytes()).digest()
        if key in seen:
            parser.error("duplicate record")
        seen.add(key)
        captures.append(read(f, args.mode))
    results = paired(captures, *args.pair) if args.pair else summarize(
        row for capture in captures for row in capture
    )
    print(json.dumps(list(results), ensure_ascii=False, indent=2))
