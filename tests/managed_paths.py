#!/usr/bin/env python3
"""Manual acceptance for a managed gateway. Never run by unittest or watchdog.

The management host coordinates two fixed managed clients. Only header counts
for this test's addresses and temporary source ports may leave the appliance.
No configuration edits, DNS cache resets, credentials, packet files or raw logs.
"""
import argparse
import concurrent.futures
import inspect
import ipaddress
import json
from pathlib import Path
import queue
import runpy
import subprocess
import sys
import threading
import time

DNS = ("223.5.5.5", "8.8.8.8")
QUESTIONS = ("www.baidu.com", "www.google.com")
SITES = (("www.google.com", "/generate_204"), ("www.youtube.com", "/generate_204"), ("chatgpt.com", "/"))
COLLECT = runpy.run_path(str(Path(__file__).resolve().parents[1]/"scripts/audit-crosslayer-live.py"))
probe = COLLECT["probe"]
SSH = ["ssh", "-T", "-o", "BatchMode=yes", "-o", "ConnectTimeout=6"]


def prepare(kind, dns, questions, sites):
    import socket
    import subprocess

    def reserve(name, address, protocol):
        # Reserve a short-lived port for which the tunnel can count headers.
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect((address, 53))
            source = s.getsockname()[0]
        choices = [socket.SOCK_STREAM] if protocol == "tcp" else [socket.SOCK_DGRAM]
        if protocol == "web":
            choices.append(socket.SOCK_STREAM)
        port = 0
        for typ in choices:
            s = socket.socket(socket.AF_INET, typ)
            held.append(s)
            s.bind((source, port))
            port = s.getsockname()[1]
        return [name, source, address, port, protocol]

    held, result = [], []
    try:
        if kind == "dns":
            for dest in dns:
                for name in questions:
                    for proto in ("udp", "tcp"):
                        result.append(reserve(name, dest, proto))
        else:
            import ipaddress
            assert "HTTP3" in subprocess.check_output(["curl", "--version"], text=True)
            for name, _ in sites:
                answer = probe([name])
                assert not answer["failed"] and len(answer["rows"]) == 2
                common = set.intersection(*(set(r["a"]) for r in answer["rows"]))
                public = sorted(s for s in common if ipaddress.IPv4Address(s).is_global and
                                not ipaddress.IPv4Address(s).is_multicast)
                assert public
                result.append(reserve(name, public[0], "web"))
        return result
    finally:
        for s in held:
            s.close()


def run_client(rows, sites):
    import os
    import socket
    import struct
    import subprocess

    def take(sock, n):
        data = b""
        while len(data) < n:
            block = sock.recv(n-len(data))
            if not block:
                raise ValueError
            data += block
        return data

    result = []
    for name, source, dest, port, protocol in rows:
        if protocol == "web":
            addr = name+":443:"+dest
            response = subprocess.run(
                ["curl", "-q", "--silent", "--noproxy", "*", "--head", "-4", "--http3",
                 "--local-port", str(port)+"-"+str(port+2), "--connect-timeout", "4", "--max-time", "6",
                 "--resolve", addr, "-o", "/dev/null", "-w",
                 "%{http_code} %{http_version} %{ssl_verify_result} %{local_port}",
                 "https://"+name+dict(sites)[name]], capture_output=True, timeout=9, check=True)
            status, version, cert, actual = response.stdout.decode("ascii").split()
            assert port <= int(actual) <= port+2 and cert == "0" and version in ("1.1", "2", "3")
            result.append({"status": int(status), "http": version, "port": int(actual)})
            continue
        tx = os.urandom(2)
        question = b"".join(bytes([len(x)])+x.encode("ascii") for x in name.split("."))+b"\0\0\1\0\1"
        query = tx+struct.pack("!HHHHH", 0x0100, 1, 0, 0, 0)+question
        tcp = protocol == "tcp"
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM if tcp else socket.SOCK_DGRAM) as sock:
            sock.settimeout(3)
            sock.bind((source, port))
            sock.connect((dest, 53))
            if tcp:
                sock.sendall(struct.pack("!H", len(query))+query)
                packet = take(sock, struct.unpack("!H", take(sock, 2))[0])
            else:
                sock.send(query)
                packet = sock.recv(4096)
        flags, count, answers = struct.unpack("!HHH", packet[2:8])
        result.append(packet[:2] == tx and flags & 0xfa0f == 0x8000 and count == 1 and answers > 0
                      and packet[12:12+len(question)] == question)
    return result


def count_headers(kind, flows, dns):
    """FreeBSD DLT_NULL + IPv4 + first four transport bytes. No payload."""
    import ipaddress
    import json
    import os
    import re
    import select
    import signal
    import struct
    import subprocess
    import time

    def pf(*args):
        return subprocess.check_output(["/sbin/pfctl", *args], text=True, timeout=4).splitlines()

    def member(dest, args):
        cmd = ["/sbin/pfctl", *args, "-T", "test", dest]
        p = subprocess.run(cmd, capture_output=True, timeout=4, env={"LC_ALL": "C"})
        match = re.search(rb"(?<![0-9])([01])/1(?![0-9])", p.stderr)
        assert match and (p.returncode, match[1]) in ((0, b"1"), (2, b"0"))
        return p.returncode == 0

    sources = [ipaddress.ip_network(net.strip()) for name in pf("-a", "daed", "-s", "Tables")
               if name.startswith("daed_clients4") for net in pf("-a", "daed", "-t", name, "-T", "show")
               if net.strip()]
    manager = ipaddress.ip_address(os.environ["SSH_CONNECTION"].split()[0])
    assert sources and not any(manager in net for net in sources)
    assert len({src for _, src, _, _, _ in flows}) == 2
    for dest in {row[2] for row in flows}:
        assert member(dest, ["-a", "daed", "-t", "daed_route4"]) == (dest == dns[0])
        if kind == "dns":
            assert member(dest, ["-t", "ChinaRoute"]) == (dest == dns[0])

    terms = []
    for _, src, dst, port, proto in flows:
        assert any(ipaddress.IPv4Address(src) in net for net in sources)
        assert str(ipaddress.IPv4Address(dst)) == dst and type(port) is int and 1024 < port < 65533
        if kind == "dns":
            assert dst in dns and proto in ("tcp", "udp")
            match, ports = proto, "port "+str(port)
        else:
            assert ipaddress.ip_address(dst).is_global and proto == "web"
            match, ports = "(tcp or udp)", f"portrange {port}-{port+2}"
        terms.append(f"({match} and src host {src} and dst host {dst} and src {ports})")
    service = 53 if kind == "dns" else 443
    rule = f"ip and dst port {service} and ("+" or ".join(terms)+")"
    command = ["/usr/sbin/tcpdump", "-n", "-p", "-U", "-s", "28", "-w", "-", "-i", "daed0",
               "-c", "160", rule]
    with subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env={"LC_ALL": "C"}) as p:
        try:
            assert select.select([p.stderr], [], [], 4)[0]
            assert b"listening on daed0" in p.stderr.readline()
            print("ready", flush=True)
            deadline = time.monotonic()+27
            while time.monotonic() < deadline and p.poll() is None:
                if select.select([0], [], [], .25)[0]:
                    break
        finally:
            if p.poll() is None:
                p.send_signal(signal.SIGINT)
            raw, err = p.communicate(timeout=4)
        assert p.returncode == 0 and not re.search(rb"[1-9][0-9]* packets dropped by kernel", err)
    endian = {b"\xd4\xc3\xb2\xa1": "<", b"\xa1\xb2\xc3\xd4": ">"}[raw[:4]]
    assert struct.unpack_from(endian+"I", raw, 20)[0] in (0, 108)
    counts = [{"tcp": 0, "udp": 0} for row in flows]
    pos = 24
    while pos < len(raw):
        size = struct.unpack_from(endian+"I", raw, pos+8)[0]
        assert size == 28
        packet = raw[pos+20:pos+16+size]
        pos += size+16
        if packet[0] != 69:
            continue
        proto = {6: "tcp", 17: "udp"}[packet[9]]
        src, dst = [str(ipaddress.IPv4Address(packet[i:i+4])) for i in (12, 16)]
        port, dport = struct.unpack_from("!HH", packet, 20)
        assert dport == service
        for i, (_, client, dest, token, mode) in enumerate(flows):
            if (src == client and dst == dest and
                    (token <= port <= token+2 if mode == "web" else token == port and proto == mode)):
                counts[i][proto] += 1
    print(json.dumps(counts))


def outbound(keys, since):
    import json
    from pathlib import Path
    from datetime import datetime
    indices = {src+":"+str(port): i for i, (src, port) in enumerate(keys)}
    result = [set() for _ in keys]
    log = Path("/usr/local/etc/daed/logs/current.jsonl")
    with log.open("rb") as stream:
        stream.seek(max(0, log.stat().st_size-2400000))
        for line in stream:
            try:
                item = json.loads(line)
                fields, text = item["fields"], item["message"]
                if datetime.fromisoformat(item["ts"]).timestamp() < since-2:
                    continue
                if "<->" not in text or fields["network"].lower() != "tcp4":
                    continue
                client = text.split("<->", 1)[0].strip()
                if client in indices:
                    result[indices[client]].add(fields["outbound"])
            except (KeyError, ValueError, TypeError, AttributeError):
                continue
    return [next(iter(row)) if len(row) == 1 and row <= {"ai", "proxy"} else None for row in result]


def call(host, function, *args):
    extra = inspect.getsource(probe) if function is prepare else ""
    source = extra + inspect.getsource(function)
    code = source + "\nimport json\nprint(json.dumps("+function.__name__+"(*"+repr(args)+")))\n"
    return COLLECT["remote"]([host, "python3 -I -B -"], code.encode(), 40)


def parallel(clients, fn):
    with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
        return dict(zip(clients, pool.map(fn, clients)))


def observe(kind):
    config = COLLECT["live_targets"]()
    gateway, clients = config["gateway"], config["clients"]
    matrix = parallel(clients, lambda host: call(host, prepare, kind, DNS, QUESTIONS, SITES))
    flows = [row for client in clients for row in matrix[client]]
    expected = ([(q, dest, p) for dest in DNS for q in QUESTIONS for p in ("udp", "tcp")]
                if kind == "dns" else [(name, None, "web") for name, _ in SITES])
    for client in clients:
        rows = matrix[client]
        assert len(rows) == len(expected) and len({row[1] for row in rows}) == 1
        for (name, src, dst, port, proto), (want, target, mode) in zip(rows, expected):
            ip = ipaddress.IPv4Address(dst)
            assert name == want and mode == proto and 1024 < port < 65533 and type(port) is int
            assert ipaddress.IPv4Address(src).is_private and ip.is_global and not ip.is_multicast
            assert target is None or dst == target
    script = inspect.getsource(count_headers)+"\ncount_headers(*"+repr((kind, flows, DNS))+")\n"
    command = 'python3 -I -B -u -c "import sys,json;exec(json.loads(sys.stdin.readline()))"'
    with subprocess.Popen([*SSH, gateway, command], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE) as proc:
        try:
            proc.stdin.write((json.dumps(script)+"\n").encode("ascii"))
            proc.stdin.flush()
            ready = queue.Queue()
            threading.Thread(target=lambda: ready.put(proc.stdout.readline()), daemon=True).start()
            if ready.get(timeout=14).strip() != b"ready":
                raise RuntimeError("counter unavailable or policy changed")
            start = COLLECT["remote"]([gateway, "python3 -I -B -"], b"import time;print(int(time.time()))\n", 7)
            records = parallel(clients, lambda host: call(host, run_client, matrix[host], SITES))
            time.sleep(1.2)
        finally:
            try:
                raw, _ = proc.communicate(input=b"\n", timeout=7)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.communicate()
                raise
    if proc.returncode:
        raise RuntimeError("counter failed")
    counts = json.loads(raw)
    values = [r for client in clients for r in records[client]]
    assert len(counts) == len(values) == len(flows)
    result = []
    if kind == "web":
        keys = [(flow[1], reply["port"]) for flow, reply in zip(flows, values)]
        groups = call(gateway, outbound, keys, start)
        if not all(groups):
            time.sleep(2)
            groups = call(gateway, outbound, keys, start)
    for i, (flow, reply, count) in enumerate(zip(flows, values, counts)):
        name, _, dest, _, proto = flow
        client = clients[i//len(expected)]
        row = {"client": client, "site": name, "protocol": proto, "tun": count}
        if kind == "dns":
            row.update(resolverInBypass=dest == DNS[0], answer=reply, ok=reply is True and count[proto] > 0)
        else:
            action = "ai" if name == "chatgpt.com" else "proxy"
            row.update(http=reply["http"], status=reply["status"], outbound=groups[i],
                       ok=(count["tcp"] > 0 and count["udp"] > 0 and reply["http"] == "2"
                           and reply["status"] in (200, 204) and groups[i] == action))
        result.append(row)
    return result


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--live", action="store_true", required=True,
                        help="Run the fixed, read-only checks on the managed LAN")
    args = parser.parse_args()
    if not args.live or sys.flags.optimize:
        sys.exit("Run with assertions enabled.")
    try:
        output = {k: observe(k) for k in ("dns", "web")}
    except Exception:
        sys.exit("No complete result. Check fixed clients, curl HTTP/3, firmware and policy.")
    print(json.dumps(output, separators=(",", ":")))
    if not all(r["ok"] for rows in output.values() for r in rows):
        sys.exit(1)
