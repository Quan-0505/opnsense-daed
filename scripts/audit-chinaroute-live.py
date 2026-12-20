#!/usr/local/bin/python3
"""Optional, paced read-only acceptance test on the FreeBSD appliance.

Check both edges of every constant-membership interval against the running
Rust matcher. Uses only the local read-only '?' and '=' socket operations.
This is intentionally outside the watchdog, dashboard and update lock.
Only aggregate results are printed.
"""
import hashlib
import ipaddress
import json
from pathlib import Path
import subprocess
import sys
import time

sys.path.insert(0, "/usr/local/libexec/daed")
import daed_chinaroute as china


def source():
    return subprocess.run(["/sbin/pfctl", "-t", "ChinaRoute", "-T", "show"],
                          check=True, capture_output=True, timeout=10).stdout


def check():
    started = time.monotonic()
    raw = source()
    snap = china.cached()["current"]
    china.verify_core(snap)
    token = china.core_request(b"?")
    origin = [ipaddress.IPv4Network(line.strip()) for line in raw.decode("ascii").splitlines()
              if line.strip() and ":" not in line]
    packed = [ipaddress.IPv4Network(row) for row in snap["nets"]]
    if not origin or not packed:
        raise ValueError
    edges = {0, 1 << 32}
    for group in (origin, packed):
        for net in group:
            edges.add(int(net.network_address))
            edges.add(int(net.broadcast_address) + 1)
    boundaries = sorted(edges)
    merged = iter(ipaddress.collapse_addresses(origin))
    current = next(merged)
    probes = errors = missing = extra = covered = 0
    for lo, hi in zip(boundaries, boundaries[1:]):
        while current and int(current.broadcast_address) < lo:
            current = next(merged, None)
        want = current is not None and int(current.network_address) <= lo
        if want:
            covered += hi - lo
        for point in ([lo] if hi-lo == 1 else [lo, hi-1]):
            reply = china.core_request(b"=" + point.to_bytes(4, "big"))
            if reply not in (b"\x00", b"\x01"):
                raise ValueError
            if (reply == b"\x01") != want:
                errors += 1
                missing += int(want)
                extra += int(not want)
            probes += 1
            if probes % 128 == 0:
                time.sleep(0.05)
                if china.core_request(b"?") != token:
                    raise ValueError
    china.verify_core(snap)
    if (china.core_request(b"?") != token or source() != raw or china.cached()["current"]["id"] != snap["id"]):
        raise ValueError
    return dict(revision=snap["id"][:12], sourceHash=hashlib.sha256(raw).hexdigest(),
                rows=len(origin), prefixes=len(packed), spans=len(boundaries)-1, covered=covered,
                edgeQueries=probes, mismatches=errors, missingEdges=missing, extraEdges=extra,
                seconds=round(time.monotonic()-started, 2))


if __name__ == "__main__":
    try:
        result = check()
    except (OSError, ValueError, subprocess.SubprocessError, KeyError, TypeError, StopIteration):
        sys.exit("Source, snapshot or running matcher unavailable or changed. No result.")
    print(json.dumps(result))
    sys.exit(int(bool(result["mismatches"])))
