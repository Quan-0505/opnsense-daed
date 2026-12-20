#!/usr/bin/env python3
"""Manual replay of fixed public A queries from the two managed LAN test clients.

Use the management host. The router path must point to this script in a
private directory. Without --record the run has no persistent side effects.
Only de-identified results are printed. Do not save the private DNS payload.
"""
import argparse
from functools import lru_cache
import inspect
import ipaddress
import json
from pathlib import Path
import re
import subprocess
import sys
import time


@lru_cache(maxsize=1)
def live_targets():
    """Load the same local inventory for all stages of one management run."""
    path = Path(__file__).resolve().parents[1] / ".local" / "live-targets.json"
    try:
        config = json.loads(path.read_text(encoding="utf-8-sig"))
        if not isinstance(config, dict) or set(config) != {"gateway", "clients", "legacy_gateway"}:
            raise ValueError
        clients = config["clients"]
        if not isinstance(clients, list) or len(clients) != 2:
            raise ValueError
        hosts = [config["gateway"], *clients]
        if not all(isinstance(host, str) and re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}", host)
                   for host in hosts) or len({host.lower() for host in hosts}) != 3:
            raise ValueError
        legacy = config["legacy_gateway"]
        if not isinstance(legacy, str) or str(ipaddress.IPv4Address(legacy)) != legacy:
            raise ValueError
        return config
    except (OSError, ValueError):
        raise SystemExit("Check .local/live-targets.json before running live tests. See docs/live-checks.md.") from None


def probe(names, full_answers=False):
    """No external dependencies on the test clients. Follow answer CNAMEs only."""
    import ipaddress
    import os
    import socket
    import struct

    def word(buf, offset):
        return struct.unpack_from("!H", buf, offset)[0]

    def label(buf, pos):
        labels, seen, resume = [], set(), None
        while 0 <= pos < len(buf) and len(seen) < 128 and pos not in seen:
            seen.add(pos)
            n = buf[pos]
            if n & 192 == 192:
                if resume is None:
                    resume = pos+2
                pos = word(buf, pos) & 16383
                continue
            pos += 1
            if not n:
                return ".".join(labels).lower(), resume or pos
            if n > 63 or pos+n > len(buf):
                break
            part = buf[pos:pos+n].decode("ascii")
            if "." in part:
                break
            labels.append(part)
            pos += n
        raise ValueError

    def decode(buf, tx, host):
        bits = word(buf, 2)
        if buf[:2] != tx or bits & 0xfa0f != 0x8000 or word(buf, 4) != 1:
            raise ValueError
        name, pos = label(buf, 12)
        if name != host or buf[pos:pos+4] != b"\0\1\0\1":
            raise ValueError
        pos += 4
        aliases, records = {}, {}
        count = word(buf, 6)
        if count > 256:
            raise ValueError
        for _ in range(count):
            owner, pos = label(buf, pos)
            kind, typ, ttl, size = struct.unpack_from("!HHIH", buf, pos)
            pos += 10
            if pos+size > len(buf):
                raise ValueError
            if kind == 1 and typ == 1 and size == 4:
                records.setdefault(owner, set()).add(str(ipaddress.IPv4Address(buf[pos:pos+4])))
            elif kind == 5 and typ == 1:
                nxt, end = label(buf, pos)
                if end != pos+size or (owner in aliases and aliases[owner] != nxt):
                    raise ValueError
                aliases[owner] = nxt
            pos += size
        for _ in range(17):
            if name not in aliases:
                return sorted(records.get(name, ()))
            name = aliases[name]
        raise ValueError

    def take(sock, n):
        data = bytearray()
        while len(data) < n:
            part = sock.recv(n-len(data))
            if not part:
                raise ValueError
            data.extend(part)
        return bytes(data)

    def query(host, via):
        tx = os.urandom(2)
        question = b"".join(bytes([len(l)])+l.encode("ascii") for l in host.split("."))
        # Request DNSSEC records for this exact name only. This exercises the
        # unfiltered response, without claiming to validate DNSSEC signatures.
        flags = 0x8000 if full_answers and host == "minimax.io" else 0
        packet = (tx + struct.pack("!HHHHH", 0x0100, 1, 0, 0, 1) + question + b"\0\0\1\0\1" +
                  b"\0" + struct.pack("!HHIH", 41, 1232, flags, 0))
        tcp = via == "tcp"
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM if tcp else socket.SOCK_DGRAM) as s:
            s.settimeout(3)
            s.connect(("8.8.8.8" if tcp else "223.5.5.5", 53))
            source = s.getsockname()[0]
            if tcp:
                s.sendall(struct.pack("!H", len(packet))+packet)
                data = take(s, word(take(s, 2), 0))
            else:
                s.send(packet)
                data = s.recv(8192)
        return source, decode(data, tx, host)

    rows, sources, failed = [], set(), []
    for i, name in enumerate(names):
        for proto in ("udp", "tcp"):
            for _ in range(2):
                try:
                    addr, replies = query(name, proto)
                    if replies:
                        sources.add(addr)
                        rows.append({"id": i, "via": proto, "a": replies})
                        break
                except (ValueError, OSError, IndexError, struct.error):
                    pass
            else:
                failed.append([i, proto])
    return {"rows": rows, "source": sorted(sources), "failed": failed}


def remote(argv, data, timeout):
    out = subprocess.run(["ssh", "-T", "-o", "BatchMode=yes", "-o", "ConnectTimeout=6", *argv],
                         input=data, capture_output=True, timeout=timeout)
    if out.returncode:
        raise ValueError("remote step failed")
    return json.loads(out.stdout)


def gather(names, full_answers=False):
    args = repr((names, bool(full_answers)))
    code = ("import json\n"+inspect.getsource(probe)+"\nprint(json.dumps(probe(*"+args+")))\n").encode()
    observations = []
    for host in live_targets()["clients"]:
        response = remote([host, "python3 -I -B -"], code, 140)
        if response["failed"]:
            print(host, "incomplete public cases", response["failed"], file=sys.stderr)
            raise ValueError
        observations.append(response)
    return observations


def check_kernel(rows, proof, with_focus=False):
    """Independently ask both live PF tables about each observed destination once."""
    def member(args, address):
        result = subprocess.run(["/sbin/pfctl", *args, "-T", "test", address],
                                timeout=3, capture_output=True, env={"LC_ALL": "C"})
        match = re.search(rb"(?<![0-9])([01])/1(?![0-9])", result.stderr)
        if not match or (result.returncode, match[1]) not in ((0, b"1"), (2, b"0")):
            raise ValueError("PF lookup failed")
        return int(match[1])

    checked = {}
    deadline = time.monotonic()+18
    pos = 0
    for row in rows:
        for text in sorted(set(row["a"])):
            address = str(ipaddress.IPv4Address(text))
            if address not in checked:
                if len(checked) >= 512 or time.monotonic() >= deadline:
                    raise ValueError("PF comparison bound")
                checked[address] = (member(["-t", "ChinaRoute"], address),
                                    member(["-a", "daed", "-t", "daed_route4"], address),
                                    member(["-a", "daed", "-t", "daed_fast4"], address) if with_focus else 0)
            for proto in (0, 1):
                trace = proof[pos]
                if ((trace[9], trace[10]) != (row["id"], proto)
                        or (trace[11], trace[6], trace[16]) != checked[address]):
                    raise ValueError("PF membership mismatch")
                pos += 1
    if not checked or pos != len(proof):
        raise ValueError("incomplete PF comparison")
    return len(checked)


def router(options):
    import runpy
    base = Path(__file__).resolve().parent/"lab" if options.lab else Path("/usr/local/libexec/daed")
    sys.path.insert(0, str(base))
    import daed_crosslayer as cross
    helper = runpy.run_path(str(base/"daed-helper.py"))
    view = {}
    with helper["pf_lock"]():
        preview = helper["_route_change"]("preview", helper["parse_env"](), view)
    if (not view or not view["hijack"] or not preview["preview"]["proofs"]["current"]["equal"]
            or preview["preview"].get("error")):
        raise ValueError
    if options.prepare:
        token = cross.inspect(helper["DB_FILE"], view, key_only=True)
        if not helper["_cross_current"](view):
            raise ValueError
        return {"key": token,
                "version": cross.VERSION, "fixtures": cross.signature(cross.PUBLIC),
                "time": int(time.time())}
    payload = json.loads(sys.stdin.buffer.read(131072))
    header = payload["ticket"]
    if (not 0 <= time.time()-header["time"] <= 240 or header["version"] != cross.VERSION
            or header["fixtures"] != cross.signature(cross.PUBLIC) or len(payload["data"]) != 2):
        raise ValueError
    allowed = [ipaddress.ip_network(net) for row in view["sources"].values() for net in row]
    rows, clients, proof = [], set(), []
    for i, item in enumerate(payload["data"], 1):
        if item["failed"] or len(item["source"]) != 1:
            raise ValueError
        ip = ipaddress.IPv4Address(item["source"][0])
        if ip in clients or not any(ip in net for net in allowed):
            raise ValueError
        clients.add(ip)
        rows.extend({**row, "client": i} for row in item["rows"])
    receipt = cross.inspect(helper["DB_FILE"], view, inputs=rows, proof=proof)
    receipt["kernelAddresses"] = check_kernel(rows, proof, bool(view.get("egress")))
    del receipt["digest"]
    receipt["digest"] = cross.signature(receipt)
    if header["key"] != receipt["key"] or not helper["_cross_current"](view):
        raise ValueError
    if options.record:
        if options.lab:
            raise ValueError
        helper["write_atomic"](cross.REPORT, json.dumps(receipt), mode=0o600)
        if cross.last_samples(receipt["key"], cross.REPORT)["totals"] != receipt["totals"]:
            raise ValueError
    if options.proof:
        receipt["cases"] = proof
    return receipt


def manage(options):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]/"os-daed/usr/local/libexec/daed"))
    import daed_crosslayer as cross
    if not re.fullmatch(r"/root/daed-[A-Za-z0-9-]+/audit-crosslayer-live\.py", options.remote):
        raise ValueError
    command = "python3 -I -B " + options.remote + " --router" + (" --lab" if options.lab else "")
    gateway = live_targets()["gateway"]
    ticket = remote([gateway, command + " --prepare"], b"", 45)
    if ticket["fixtures"] != cross.signature(cross.PUBLIC):
        raise ValueError
    data = gather(cross.PUBLIC, options.full_answers)
    if options.record:
        command += " --record"
    if options.proof:
        command += " --proof"
    result = remote([gateway, command], json.dumps({"ticket": ticket, "data": data}).encode(), 50)
    if (result["key"] != ticket["key"] or result["requests"] != len(cross.PUBLIC)*4
            or result["clients"] != 2):
        raise ValueError
    return result


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--remote", help="Path to this script inside a private directory on the gateway")
    parser.add_argument("--lab", action="store_true", help="Use staged files, no runtime writes")
    parser.add_argument("--record", action="store_true", help="Store only aggregate results in volatile runtime state")
    parser.add_argument("--proof", action="store_true", help="Include anonymous Boolean decisions on a private pipe")
    parser.add_argument("--full-answers", action="store_true",
                        help="Set DO for MiniMax to also verify original addresses, never replace dashboard data")
    parser.add_argument("--router", action="store_true", help=argparse.SUPPRESS)
    parser.add_argument("--prepare", action="store_true", help=argparse.SUPPRESS)
    options = parser.parse_args()
    if options.full_answers and (options.record or options.router):
        parser.error("Full-answer replay is read-only and runs on the management host.")
    if (options.lab and options.record) or (options.proof and sys.stdout.isatty()):
        parser.error("Lab is read-only. Proof output requires a private pipe.")
    if not (options.remote or options.router):
        parser.error("Specify --remote")
    try:
        report = router(options) if options.router else manage(options)
    except Exception:
        sys.exit("No complete replay. Verify the selected profiles, managed clients, assets and stable snapshot.")
    print(json.dumps(report, separators=(",", ":")))
