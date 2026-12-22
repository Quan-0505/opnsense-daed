"""Private KVM link for the synthetic TCP latency test, no physical network."""

import fcntl
import heapq
import json
import os
import re
import select
import socket
import struct
import subprocess as sp
import sys
import threading
import time
from pathlib import Path

if not __debug__ or not sys.platform.startswith("linux"):
    raise SystemExit("Run under Linux in a fresh network namespace without -O.")
if not Path("lab.iso").is_file() or Path("lab.iso").is_symlink():
    raise SystemExit("Missing isolated guest image.")


def ip(*argv):
    return sp.check_output(["ip", *argv], text=True)


assert [x["ifname"] for x in json.loads(ip("-j", "link"))] == ["lo"]
assert (
    int(Path("/proc/meminfo").read_text().split("MemAvailable:")[1].split()[0])
    > 1900000
)
os.umask(0o077)
run = sys.argv[1]
assert run.isascii() and run.isalnum() and 1 <= len(run) <= 48
for suffix in (".raw", ".json"):
    if os.path.lexists(run + suffix):
        raise FileExistsError(run + suffix)
rounds = int(sys.argv[2])
cases = sys.argv[3]
assert 1 <= rounds <= 40 and 0 < len(cases) <= 80 and set(cases) <= set("WXHMDR")
ip("link", "set", "lo", "up")
tap = os.open("/dev/net/tun", os.O_RDWR | os.O_NONBLOCK)
fcntl.ioctl(tap, 0x400454CA, struct.pack("16sH", b"sim0", 0x1002))
ip("addr", "add", "198.18.0.1/24", "dev", "sim0")
ip("link", "set", "sim0", "up")
assert not json.loads(ip("-j", "route", "show", "default"))


def relay(conn):
    with conn, socket.socket() as uplink:
        try:
            uplink.settimeout(16)
            uplink.connect(("198.18.0.2", 29888))
            for sock in (conn, uplink):
                sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                sock.settimeout(16)
            while True:
                alive = select.select([conn, uplink], [], [], 16)[0]
                if not alive:
                    return
                for a in alive:
                    data = a.recv(65536)
                    if not data:
                        return
                    (conn if a == uplink else uplink).sendall(data)
        except OSError:
            pass


def serve(srv):
    while True:
        conn, _ = srv.accept()
        threading.Thread(target=relay, args=(conn,), daemon=True).start()


for port in range(29901, 29904):
    listener = socket.socket()
    listener.bind(("198.18.0.1", port))
    listener.listen()
    threading.Thread(target=serve, args=(listener,), daemon=True).start()
link = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
link.bind(("127.0.0.1", 28880))
endpoint = ("127.0.0.1", 28881)
qargs = [
    "qemu-system-x86_64",
    "-name",
    "lab39-sim",
    "-M",
    "pc,accel=kvm",
    "-cpu",
    "host",
    "-m",
    "512M",
    "-smp",
    "1",
    "-cdrom",
    "lab.iso",
    "-boot",
    "d",
    "-nodefaults",
    "-display",
    "none",
    "-monitor",
    "none",
    "-serial",
    "stdio",
    "-no-reboot",
    "-netdev",
    "socket,id=qnet,udp=127.0.0.1:28880,localaddr=127.0.0.1:28881",
    "-device",
    "e1000,netdev=qnet",
]
events = []
seen = {}
records = []
origin = time.monotonic()


# W is a normal request. The other requests carry a sequence tag.
# Drop the first client data segment with the tag for X, H and M, two
# for D. R gets a small extra delay on the first transmission only.
# The relay never touches the guest or host's application payload.
def feed(raw, out):
    delay = 0.002
    now = time.monotonic()
    if len(raw) > 53 and raw[12:14] == b"\x08\x00" and raw[23] == 6:
        t = 14 + (raw[14] & 15) * 4
        src, dst, seq = struct.unpack_from("!HHI", raw, t)
        port = dst if out else src
        if 29901 <= port <= 29903:
            delay = (0.006, 0.012, 0.024)[port - 29901]
            body = raw[
                t + 4 * (raw[t + 12] >> 4) : 14 + int.from_bytes(raw[16:18], "big")
            ]
            if out and len(body) >= 9 and body[:4] == bytes([0, 11, 247, 11]):
                records.append(
                    (
                        port,
                        src,
                        "P",
                        len(body),
                        seq,
                        round((now - origin) * 1e3, 3),
                        False,
                    )
                )
            marker = re.search(rb"[XHMDR][0-9]{8}a{4}", body) if out and body else None
            if marker is not None:
                body = body[marker.start() :]
                kind = chr(body[0])
                key = (src, seq, body[:9])
                step, first = seen.get(key, (0, now))
                seen[key] = (step + 1, first)
                drop = kind != "R" and step < (2 if kind == "D" else 1)
                if kind == "R" and step == 0:
                    delay += 0.002
                records.append(
                    (
                        port,
                        src,
                        kind,
                        body[1:9].decode(),
                        step,
                        round((now - first) * 1000, 3),
                        drop,
                    )
                )
                if drop:
                    return
    heapq.heappush(events, (now + delay, out, raw))


buf = bytearray()
sent = False
with sp.Popen(qargs, stdin=sp.PIPE, stdout=sp.PIPE, stderr=sp.STDOUT) as q:
    try:
        end = origin + 150 + rounds * (len(cases) * 2 + 12)
        while time.monotonic() < end and q.poll() is None:
            now = time.monotonic()
            while events and events[0][0] <= now:
                _, out, data = heapq.heappop(events)
                if out:
                    if os.write(tap, data) != len(data):
                        raise RuntimeError("short TAP write")
                else:
                    link.sendto(data, endpoint)
            wait = max(0, events[0][0] - time.monotonic()) if events else 0.5
            for f in select.select([q.stdout, link, tap], [], [], wait)[0]:
                if f == q.stdout:
                    chunk = os.read(f.fileno(), 32768)
                    if not chunk:
                        break
                    buf.extend(chunk)
                    if b"VM_READY39" in buf and not sent:
                        sent = True
                        q.stdin.write(
                            (
                                f"ifconfig em0 inet 198.18.0.2/24 up\nifconfig em0 -txcsum -rxcsum -tso\nsleep 2\nifconfig em0\nping -c 1 198.18.0.1\nROUNDS={rounds} CASES={cases} /lab/linkunit --ignored --test-threads=1 --nocapture guest_experiment::wire_test; rc=$?; sysctl net.inet.tcp.hostcache.list; echo END39-$rc\n"
                            ).encode()
                        )
                        q.stdin.flush()
                elif f == link:
                    frame, peer = link.recvfrom(65535)
                    assert peer == endpoint
                    feed(frame, True)
                elif f == tap:
                    feed(os.read(tap, 65535), False)
            if (
                re.search(rb"END39-[0-9]+[\r\n]", buf[-2048:])
                or b"panic: " in buf
                or (not sent and time.monotonic() > origin + 52)
            ):
                break
    finally:
        if q.poll() is None:
            q.terminate()
        q.wait(10)
        with Path(run + ".raw").open("xb") as stream:
            stream.write(buf)
        with Path(run + ".json").open("x") as stream:
            json.dump(records, stream)
        print(
            len(buf),
            len(records),
            round(time.monotonic() - origin, 2),
            bytes(buf[-780:]).decode("ascii", "ignore"),
        )
assert b"END39-0" in buf and buf.count(b"H39 ") == rounds * 6 * len(cases)
