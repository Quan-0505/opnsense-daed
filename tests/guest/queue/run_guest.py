"""Run the isolated PF queue benchmark from a trusted, disposable lab image.

Launch with unshare -n on a Linux build host. Never pass a live filesystem.
"""

import argparse
import json
import os
import re
import select
import shutil
import subprocess as sp
import tempfile
import time
from pathlib import Path

BOOT = """set net.inet.rss.enabled=1
set net.inet.rss.bits=2
set net.isr.dispatch=hybrid
set net.isr.maxthreads=4
set net.isr.bindthreads=1
set net.isr.maxqlimit=10240
set net.isr.defaultqlimit=2048
set net.bpf.maxbufsize=8388608
set kern.ipc.maxsockbuf=4262144
set net.link.ifqmaxlen=1024
"""
GUEST = Path(__file__).resolve().with_name("guest.sh")


def check_namespace():
    if os.readlink("/proc/self/ns/net") == os.readlink("/proc/1/ns/net"):
        raise RuntimeError("a dedicated network namespace is required")
    if [x["ifname"] for x in json.loads(ip("-j", "link"))] != ["lo"]:
        raise RuntimeError("the network namespace must be empty")


def ip(*args):
    return sp.check_output(["/usr/sbin/ip", *args], text=True)


def link(mode):
    if mode == "vnet":
        return ["-nic", "none"]
    ip("link", "set", "lo", "up")
    ip("tuntap", "add", "dev", "daedtap", "mode", "tap")
    ip("link", "set", "daedtap", "address", "02:bc:31:10:00:02")
    ip("addr", "add", "198.18.10.2/24", "dev", "daedtap")
    ip("link", "set", "daedtap", "up")
    ip(
        "neigh",
        "add",
        "198.18.10.1",
        "lladdr",
        "02:bc:31:10:00:01",
        "nud",
        "permanent",
        "dev",
        "daedtap",
    )
    ip("route", "add", "198.19.8.8/29", "via", "198.18.10.1", "dev", "daedtap")
    assert not ip("route", "show", "default").strip() and len(json.loads(ip("-j", "link"))) == 2
    return [
        "-netdev",
        "tap,id=wire310,ifname=daedtap,script=no,downscript=no,vhost=on",
        "-device",
        "virtio-net-pci,netdev=wire310,mac=02:bc:31:10:00:01,mq=off",
    ]


def validate_plan(lines, mode):
    if not 1 <= len(lines) <= 2400:
        raise ValueError("invalid case count")
    labels = set()
    for line in lines:
        if not re.fullmatch(
            r"[a-z0-9]{2,25} [012] (-1|[0-3]) [0-9]{1,3} [0-9]{1,2} [0-9]{1,8} [a-z]+", line
        ):
            raise ValueError("invalid plan line")
        label, _, _, count, active, size, verb = line.split()
        count, active, size = map(int, (count, active, size))
        if label in ("control", "variants", "plan310", "client"):
            raise ValueError("reserved name")
        if not (
            1 <= count <= 256
            and 1 <= active <= min(count, 64)
            and 0 < size <= 16777216
            and size % 65536 == 0
        ):
            raise ValueError("invalid probe dimensions")
        if verb not in (
            ("mix", "both", "burst", "ramp", "thin", "down")
            if mode == "wire"
            else ("up", "down", "mix", "ping")
        ):
            raise ValueError("unknown mode")
        if (mode == "wire" or verb in ("mix", "ping")) and active == count:
            raise ValueError("an idle socket is required for RTT samples")
        labels.add(label)
    if len(labels) > 15:
        raise ValueError("too many variants")
    return labels


def make_iso(tree, folder, bins, plan, labels):
    if tree == Path("/") or not (tree / "etc/daed-lab-only").read_text().strip() == "offline-vm-39":
        raise ValueError("expected an offline fixture")
    cd = folder / "cd"
    if tree in folder.parents:
        raise ValueError("stage outside the base image")
    shutil.copytree(
        tree, cd, symlinks=True, ignore=lambda d, names: ["lab"] if Path(d) == tree else []
    )
    loader = cd / "boot/loader.rc"
    if loader.resolve() != loader:
        raise ValueError("unsafe boot file")
    lines = loader.read_text().splitlines()
    anchor = "load /boot/kernel/kernel"
    if lines.count(anchor) != 1:
        raise ValueError("unexpected kernel command")
    settings = {l.split("=")[0] for l in BOOT.splitlines()}
    lines = [l for l in lines if l.split("=")[0] not in settings]
    lines.insert(lines.index(anchor), BOOT.strip())
    loader.write_text("\n".join(lines) + "\n")
    lab = cd / "lab"
    lab.mkdir()
    shutil.copyfile(GUEST, lab / "guest.sh")
    (lab / "plan310").write_text("\n".join(plan) + "\n")
    names = ["control", *sorted(labels)]
    (lab / "variants").write_text("\n".join(names) + "\n")
    for name in names:
        shutil.copyfile(bins / name, lab / name)
        (lab / name).chmod(0o555)
    iso = folder / "guest.iso"
    sp.run(
        [
            "genisoimage",
            "-quiet",
            "-R",
            "-b",
            "boot/cdboot",
            "-no-emul-boot",
            "-V",
            "LAB39",
            "-o",
            str(iso),
            str(cd),
        ],
        check=True,
    )
    return iso


def scheduler(pid, offset):
    data = {}
    for path in (Path("/proc") / str(pid) / "task").iterdir():
        try:
            comm = (path / "comm").read_text().strip()
            if "KVM" in comm or "CPU" in comm:
                data[comm] = list(map(int, (path / "schedstat").read_text().split()))
        except (FileNotFoundError, ProcessLookupError):
            pass
    line = Path("/proc/stat").read_text().splitlines()[0].split()
    return [time.monotonic_ns(), offset, int(line[8]), data]


def finish_client(client):
    # A new WIRE_READY or a complete suite proves that the previous
    # FreeBSD worker has stopped. Release only those finished sockets.
    client.communicate(input=bytes([24]), timeout=4)
    if client.returncode:
        raise RuntimeError("client failed")


def run(mode, bins, iso, plan, record):
    args = [
        "nice",
        "-n",
        "12",
        "qemu-system-x86_64",
        "-name",
        "daed-queue,debug-threads=on",
        "-M",
        "pc,accel=kvm",
        "-cpu",
        "host",
        "-m",
        "1024M",
        "-smp",
        "4",
        "-cdrom",
        str(iso),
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
        *link(mode),
    ]
    buf = bytearray()
    sent = False
    samples = []
    client = None
    marker = -1
    with sp.Popen(args, stdin=sp.PIPE, stdout=sp.PIPE, stderr=sp.STDOUT) as q:
        try:
            prev = 0
            deadline = time.monotonic() + max(300, len(plan) * 8)
            last = time.monotonic()
            while q.poll() is None and time.monotonic() < deadline and time.monotonic() - last < 90:
                if time.monotonic() - prev >= 0.05:
                    prev = time.monotonic()
                    samples.append(scheduler(q.pid, len(buf)))
                if not select.select([q.stdout], [], [], 0.05)[0]:
                    if client and client.poll() not in (0, None):
                        raise RuntimeError("client failed")
                    continue
                data = os.read(q.stdout.fileno(), 32768)
                if not data:
                    break
                buf.extend(data)
                last = time.monotonic()
                if not sent and b"VM_READY39" in buf:
                    sent = True
                    q.stdin.write(f"/bin/sh /lab/guest.sh {mode}; echo END39-$?\n".encode())
                    q.stdin.flush()
                for e in re.finditer(rb"\nWIRE_READY ([0-9]+)\r?\n", buf[-1024:]):
                    i = int(e[1])
                    if i <= marker:
                        continue
                    if client:
                        finish_client(client)
                    assert i == marker + 1 and mode == "wire"
                    marker = i
                    _, slot, _, count, busy, size, verb = plan[i].split()
                    env = dict(os.environ, DAED_WIRE_LAB="tap-only", WIRE_ID=str(i))
                    with record.with_suffix(".local").open("ab") as log:
                        client = sp.Popen(
                            [
                                "nice",
                                "-n",
                                "12",
                                str(bins / "client"),
                                count,
                                busy,
                                size,
                                verb,
                                slot,
                            ],
                            env=env,
                            stdin=sp.PIPE,
                            stdout=log,
                            stderr=log,
                        )
                if b"panic: " in buf[-2048:] or re.search(rb"END39-\d+[\r\n]", buf[-2048:]):
                    break
            if b"NG-DONE" not in buf or b"END39-0" not in buf:
                raise RuntimeError("incomplete guest")
            if mode == "wire":
                if marker != len(plan) - 1 or not client:
                    raise RuntimeError("incomplete client stream")
                finish_client(client)
        finally:
            for proc in [client, q]:
                if proc and proc.poll() is None:
                    proc.terminate()
                    try:
                        proc.wait(6)
                    except sp.TimeoutExpired:
                        proc.kill()
                        proc.wait(4)
            record.with_suffix(".raw").write_bytes(buf)
            record.with_suffix(".sched").write_text(json.dumps(samples, separators=(",", ":")))


def main():
    if not __debug__:
        raise RuntimeError("Python assertions required")
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("mode", choices=["vnet", "wire"])
    for key in ("tree", "bins", "plan", "output"):
        ap.add_argument(key, type=Path)
    args = ap.parse_args()
    check_namespace()
    os.umask(0o077)
    plan = args.plan.read_text().splitlines()
    labels = validate_plan(plan, args.mode)
    args.output.mkdir()
    record = args.output.resolve() / "queue"
    record.with_suffix(".plan").write_text("\n".join(plan) + "\n")
    with tempfile.TemporaryDirectory(dir=args.output.resolve()) as tmp:
        iso = make_iso(args.tree.resolve(), Path(tmp), args.bins, plan, labels)
        run(args.mode, args.bins.resolve(), iso, plan, record)
    print("Validate the complete capture with verify_queue.py", args.mode, record)


if __name__ == "__main__":
    main()
