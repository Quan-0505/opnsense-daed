"""Paired HTTPS measurements, with explicit path evidence and no saved payloads.

The controller provides the routing context. This worker never alters routes,
interfaces, DNS or PF. Only the fixed public test cases below can be requested.
Use a dedicated Linux client with two pre-routed addresses or a temporary lab.
"""
import argparse
import collections
import http.client
import ipaddress
import json
import math
import re
import socket
import ssl
import statistics
import struct
import sys
import time

CASES = {
    "google": ("www.google.com", "/generate_204", 204, 0),
    "youtube": ("www.youtube.com", "/generate_204", 204, 0),
    "bulk": ("speed.cloudflare.com", "/__down?bytes=1048576", 200, 1048576),
}


def context():
    tls = ssl.create_default_context()
    tls.minimum_version = tls.maximum_version = ssl.TLSVersion.TLSv1_3
    tls.set_alpn_protocols(["http/1.1"])
    return tls


def tcp_info(sock):
    """Linux tcp_info stable prefix. Take a snapshot without a packet capture."""
    raw = sock.getsockopt(socket.IPPROTO_TCP, socket.TCP_INFO, 104)
    return dict(rtt_us=struct.unpack_from("=I", raw, 68)[0],
                retrans=struct.unpack_from("=I", raw, 100)[0])


def public_ip(value):
    ip = ipaddress.IPv4Address(value)
    if not ip.is_global or ip.is_multicast:
        raise ValueError("public unicast IPv4 required")
    return str(ip)


class FirstByte(http.client.HTTPResponse):
    """Retain HTTPResponse's handling of chunking and Content-Length."""

    def _read_status(self):
        if not self.fp.peek(1):
            raise http.client.RemoteDisconnected("empty response")
        self.first_ns = time.perf_counter_ns()
        return super()._read_status()


def receive(sock, case, start, connected, handshake, keep=False):
    host, path, status, size = CASES[case]
    header = "keep-alive" if keep else "close"
    req = (f"GET {path} HTTP/1.1\r\nHost: {host}\r\nAccept-Encoding: identity\r\n"
           f"User-Agent: DAED-Perf/3.8\r\nConnection: {header}\r\n\r\n")
    sent = time.perf_counter_ns()
    sock.sendall(req.encode("ascii"))
    with FirstByte(sock) as reply:
        reply.begin()
        first = reply.first_ns
        headers = time.perf_counter_ns()
        body = reply.read(size + 1)
        done = time.perf_counter_ns()
        if (reply.status != status or len(body) != size or
                reply.getheader("Content-Encoding", "identity") != "identity"):
            raise ValueError("unexpected HTTP result")
        if size and reply.length not in (None, 0):
            raise ValueError("incomplete body")
        return dict(ok=True, status=reply.status, bytes=len(body),
                    tcp_us=(connected - start) // 1000,
                    tls_us=(handshake - connected) // 1000,
                    request_us=(first - sent) // 1000,
                    ttfb_us=(first - start) // 1000,
                    headers_us=(headers - start) // 1000,
                    body_us=(done - headers) // 1000,
                    elapsed_us=(done - start) // 1000,
                    **tcp_info(sock))


def probe(source, case, dst, tls, *, repeat=1, quick_ack=False):
    host = CASES[case][0]
    dst = public_ip(dst)
    if repeat not in (1, 2, 3) or (case == "bulk" and repeat != 1):
        raise ValueError("invalid repetition count")
    phase = "connect"
    record = {"case": case, "ok": False, "port": None, "stamp": time.time()}
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as raw:
        raw.settimeout(6)
        raw.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        raw.bind((source, 0))
        record["port"] = raw.getsockname()[1]
        try:
            start = time.perf_counter_ns()
            raw.connect((dst, 443))
            connected = time.perf_counter_ns()
            record.update(tcp_us=(connected - start) // 1000, syn=tcp_info(raw))
            phase = "tls"
            with tls.wrap_socket(raw, server_hostname=host) as sock:
                handshake = time.perf_counter_ns()
                record.update(tls_us=(handshake - connected) // 1000,
                              cipher=sock.cipher()[0], tls=sock.version(),
                              alpn=sock.selected_alpn_protocol(), handshake=tcp_info(sock))
                if (sock.session_reused or sock.version() != "TLSv1.3" or
                        sock.selected_alpn_protocol() != "http/1.1"):
                    raise ValueError("different TLS negotiation")
                phase = "http"
                if quick_ack:
                    sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_QUICKACK, 1)
                record.update(receive(sock, case, start, connected, handshake, repeat > 1))
                if repeat > 1:
                    record["warm"] = []
                    for idx in range(1, repeat):
                        phase = "keepalive"
                        stamp = time.perf_counter_ns()
                        record["warm"].append(receive(sock, case, stamp, stamp, stamp, idx + 1 < repeat))
        except (OSError, ValueError, http.client.HTTPException) as exc:
            record.update(ok=False, failed=phase, error=type(exc).__name__,
                          elapsed_us=(time.perf_counter_ns() - start) // 1000)
    return record


def worker(source):
    source = str(ipaddress.IPv4Address(source))
    tls = context()
    print(json.dumps(dict(os=sys.platform, python=sys.version.split()[0], ssl=ssl.OPENSSL_VERSION)),
          flush=True)
    for line in sys.stdin:
        try:
            opts = json.loads(line)
            result = probe(source, opts["case"], opts["dst"], tls, repeat=opts.get("repeat", 1),
                           quick_ack=opts.get("quick_ack", False))
        except (KeyError, TypeError, ValueError, OSError) as exc:
            result = {"ok": False, "failed": "request", "error": type(exc).__name__}
        print(json.dumps(result), flush=True)


def path_proofs(requests, nonce, tun):
    """Executed on the gateway. Return only matches, never logs or node names."""
    import datetime
    import hashlib
    import json
    from pathlib import Path
    import time

    path = Path("/usr/local/etc/daed/logs" if tun else "/tmp/log/daed")
    keys = ("outbound", "dialer", "transportUnderlay", "securityUnderlay",
            "protocolFraming", "streamWrapper")
    index = {}
    for i, (ip, port, host, stamp) in enumerate(requests):
        index.setdefault(f"{ip}:{port}", []).append((i, host, stamp))
    hits = [set() for _ in requests]
    if not path.is_dir():
        raise ValueError("no gateway logs")
    for file in path.glob("*.jsonl"):
        if file.stat().st_mtime < min(r[3] for r in requests) - 3:
            continue
        with file.open("rb") as f:
            f.seek(max(0, file.stat().st_size - 2400000))
            for line in f:
                if b"<->" not in line:
                    continue
                try:
                    item = json.loads(line)
                    addr, dst = item["message"].split("<->", 1)
                    matches = index.get(addr.strip())
                    if not matches or not dst.strip().endswith(":443"):
                        continue
                    fields = item["fields"]
                    if fields["network"].lower() != "tcp4":
                        continue
                    t = datetime.datetime.fromisoformat(item["ts"]).timestamp()
                    candidates = [i for i, host, start in matches if -3 <= t - start <= 15 and
                                  fields["sniffed"].lower().rstrip(".") == host]
                    if len(candidates) != 1 or not all(fields.get(k) for k in keys[:5]):
                        continue
                    data = json.dumps([fields.get(k, "") for k in keys])
                    hits[candidates[0]].add(hashlib.sha256((nonce + data).encode()).hexdigest())
                except (ValueError, KeyError, TypeError, AttributeError):
                    continue
    return {"hits": [sorted(h) for h in hits], "time": time.time()}


def check_alias(alias):
    if not isinstance(alias, str) or not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_-]{0,62}", alias):
        raise ValueError("invalid SSH alias")


def gateway(alias, requests, nonce, tun):
    import inspect
    import subprocess
    check_alias(alias)
    program = inspect.getsource(path_proofs) + "\nimport json\n"
    program += f"print(json.dumps(path_proofs({requests!r}, {nonce!r}, {tun!r})))\n"
    result = subprocess.run(
        ["ssh", "-T", "-o", "BatchMode=yes", "-o", "ConnectTimeout=5", alias, "python3 -I -B -"],
        input=program, capture_output=True, text=True, timeout=15)
    if result.returncode:
        raise RuntimeError("gateway verification failed")
    obj = json.loads(result.stdout)
    if abs(time.time() - obj["time"]) > 2:
        raise RuntimeError("synchronize gateway and client clocks before measuring")
    return obj["hits"]


def paired(a, b):
    """Reject unmatched sessions, path changes, TLS changes and failed requests."""
    if (a.get("route"), b.get("route")) != ("tun", "linux"):
        return False
    if not all(row.get("ok") and row.get("verified") and row.get("proof")
               and row.get("tls") == "TLSv1.3" and row.get("alpn") == "http/1.1"
               and row.get("cipher") for row in (a, b)):
        return False
    if not all(a.get(key) == b.get(key) for key in
               ("pair", "case", "cipher", "proof", "destination", "bytes", "status")):
        return False
    # Accept a single digest or the six separately salted field digests
    # used by the isolated single-address controller. Only the wrapper is optional.
    proof = a["proof"]
    if not isinstance(proof, str) and not (
            isinstance(proof, list) and len(proof) == 6
            and all(isinstance(v, str) and v for v in proof[:5])
            and (proof[5] is None or isinstance(proof[5], str))):
        return False
    if a.get("case") not in CASES or a.get("pair") is None:
        return False
    _, _, status, size = CASES[a["case"]]
    for row in (a, b):
        if isinstance(proof, str) and not row.get("destination"):
            return False
        for response in (row, *row.get("warm", [])):
            if (not response.get("ok") or response.get("bytes") != size
                    or response.get("status") != status):
                return False
    return len(a.get("warm", [])) == len(b.get("warm", []))


def distribution(values):
    ordered = sorted(values)
    if not ordered:
        return None
    def rank(pct):
        return ordered[math.ceil(len(ordered) * pct / 100) - 1]
    return {"n": len(ordered), "median": statistics.median(ordered),
            "p95": rank(95), "p99": rank(99), "max": ordered[-1]}


def report(rows):
    """Pair first. Keep both the attempted and the excluded count visible."""
    by_pair = collections.defaultdict(list)
    for row in rows:
        by_pair[row["case"], row["pair"]].append(row)
    out = {}
    samples = collections.defaultdict(list)
    for (case, _), group in by_pair.items():
        obj = out.setdefault(case, dict(attempted=0, rejected=0, failed_requests=0))
        obj["attempted"] += 1
        obj["failed_requests"] += sum(not row.get("ok") for row in group)
        group.sort(key=lambda r: r["route"] != "tun")
        if len(group) != 2 or not paired(*group):
            obj["rejected"] += 1
            continue
        samples[case].append(group)
    for case, pairs in samples.items():
        obj = out[case]
        obj["tun_faster"] = sum(t["ttfb_us"] < l["ttfb_us"] for t, l in pairs)
        obj["tun_minus_linux_us"] = distribution(t["ttfb_us"] - l["ttfb_us"] for t, l in pairs)
        for idx, route in enumerate(("tun", "linux")):
            entries = [pair[idx] for pair in pairs]
            obj[route] = {key: distribution(r[key] for r in entries)
                          for key in ("tcp_us", "tls_us", "request_us", "ttfb_us", "elapsed_us")}
            obj[route]["warm_ttfb_us"] = distribution(
                rr["ttfb_us"] for r in entries for rr in r.get("warm", []))
            obj[route]["retrans"] = sum((r.get("warm") or [r])[-1]["retrans"] for r in entries)
    return out


def measure(sources, gateways, rounds, downloads):
    """Both source addresses must already be routed by the operator."""
    import secrets
    if not sys.platform.startswith("linux"):
        raise RuntimeError("use a single Linux measurement client")
    if len(sources) != 2 or len(gateways) != 2:
        raise ValueError("expected exactly two sources and two gateways")
    for alias in gateways:
        check_alias(alias)
    sources = [str(ipaddress.IPv4Address(s)) for s in sources]
    if any(ipaddress.IPv4Address(s).is_unspecified or ipaddress.IPv4Address(s).is_multicast
           for s in sources):
        raise ValueError("bind to explicit unicast addresses")
    if sources[0] == sources[1] or gateways[0].lower() == gateways[1].lower():
        raise ValueError("two distinct pre-routed sources and gateways required")
    if not 1 <= rounds <= 200 or not 0 <= downloads <= 16:
        raise ValueError("use 1..200 rounds and 0..16 download pairs")
    targets = {key: public_ip(socket.getaddrinfo(host, 443, socket.AF_INET, socket.SOCK_STREAM)[0][4][0])
               for key, (host, *_) in CASES.items() if downloads or key != "bulk"}
    samples, tls = [], context()
    for case, dest in targets.items():
        for turn in range(downloads if case == "bulk" else rounds):
            pair = []
            keys = []
            for idx in ((0, 1) if turn % 2 == 0 else (1, 0)):
                row = probe(sources[idx], case, dest, tls, repeat=1 if case == "bulk" else 2)
                row.update(pair=turn, route=("tun", "linux")[idx], destination=dest)
                pair.append(row)
                keys.append([sources[idx], row["port"], CASES[case][0], row["stamp"]])
            nonce = secrets.token_hex(32)
            for attempt in range(3):
                proofs = [gateway(alias, keys, nonce, idx == 0) for idx, alias in enumerate(gateways)]
                if all(proofs[0][i] or proofs[1][i] for i in (0, 1)):
                    break
                if attempt < 2:
                    time.sleep(.5)
            for i, row in enumerate(pair):
                expected = int(row["route"] == "linux")
                hits = proofs[expected][i]
                row.update(verified=len(hits) == 1 and not proofs[1 - expected][i],
                           proof=hits[0] if hits else None)
            samples.extend(pair)
    return report(samples)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--worker", metavar="CLIENT_IPV4")
    mode.add_argument("--live", action="store_true")
    parser.add_argument("--sources", nargs=2, metavar=("TUN_IPV4", "LINUX_IPV4"))
    parser.add_argument("--gateways", nargs=2, metavar=("TUN_SSH", "LINUX_SSH"))
    parser.add_argument("--rounds", type=int, default=8)
    parser.add_argument("--downloads", type=int, default=0)
    args = parser.parse_args()
    if args.worker:
        worker(args.worker)
        return
    if not args.sources or not args.gateways:
        parser.error("--live requires --sources and --gateways")
    output = measure(args.sources, args.gateways, args.rounds, args.downloads)
    print(json.dumps(output, sort_keys=True, indent=2))
    if any(obj["rejected"] for obj in output.values()):
        raise SystemExit(1)


if __name__ == "__main__":
    main()
