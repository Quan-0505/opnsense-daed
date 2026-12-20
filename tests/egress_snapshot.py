#!/usr/local/bin/python3
"""Manual FreeBSD integration test. Only writes to a private, disposable fixture.

Pass the Rust test executable built from the same sources as the plugin.
No packets, PF writes, daemon changes or requests to the running core.
"""
import argparse
from contextlib import contextmanager
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import time

CASE = "freebsd_tun::chinaroute::tests::live_snapshot_in_isolated_directory"


def wait_for(proc, path):
    limit = time.monotonic()+50
    while not path.exists():
        if time.monotonic() > limit or proc.poll() is not None:
            raise RuntimeError("isolated test did not become ready")
        time.sleep(.05)


def write(path, data):
    temporary = path.with_suffix(".writing")
    with temporary.open("xb") as out:
        out.write(data)
    temporary.replace(path)


@contextmanager
def running(binary, folder):
    env = {"PATH": "/sbin:/bin:/usr/bin:/usr/sbin:/usr/local/bin",
           "DAED_ROUTE_TEST_DIR": str(folder), "DAED_BYPASS_MODE": "alias_cn"}
    with subprocess.Popen([binary, "--ignored", "--exact", CASE, "--test-threads=1"],
                          cwd=folder, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env) as proc:
        try:
            yield proc
            out, _ = proc.communicate(timeout=12)
            assert proc.returncode == 0 and b"1 passed; 0 failed" in out
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait(timeout=8)


def replay_discovery(china, speed, tables, snapshot, original, previous, now):
    """Use the selected profile and real data files, never network probes."""
    import daed_crosslayer as cross
    import daed_egress_probe as probe
    profile = cross.selected(Path("/usr/local/etc/daed/daed.db"))
    aliases = china.ipv4(original.decode("ascii").splitlines())
    plan = cross.Analysis(profile, aliases, [], aliases, True, china.GEO.with_name("geosite.dat"), china.GEO)
    info, observed = snapshot
    host, = observed
    # Expand the isolated resolver's mixed answer into 29 exact names.
    hints = {**observed, **{f"d{i:02d}."+host: observed[host] for i in range(28)}}
    visits = set()

    def measure(name, groups, link, epoch, n):
        assert name in hints and name not in visits and link == "fixture"
        assert set(groups) == {"direct", "proxy"} and all(groups.values())
        visits.add(name)
        winner = "direct" if len(visits)%2 else "proxy"
        return {k: speed.sample([ips[0]]*n, [100 if k == winner else 400]*n) for k,ips in groups.items()}

    state = {}
    for i in range(4):
        state = probe.collect(profile, plan, {"proxy": "fixture"}, state, now-240+i*60,
                              lookup=lambda _: ["8.8.8.8"], measure=measure,
                              observations=(info, hints), force=False, discovery=previous["discovery"])
        assert state["pending"] == max(0, len(hints)-(i+1)*8)
    assert visits == set(hints) == set(state["entries"])
    assert all(r["fallback"] and r["origin"] == "dns" for r in state["entries"].values())
    speed.install(tables, state, previous, now)
    ack = speed.verified(tables, state, now)
    assert len(ack["rules"]) == 29 and len(tables.active) == 1
    report = speed.report(state, ack)
    assert not any(name in json.dumps(report) for name in hints)
    assert {r["mode"] for r in report["rows"]} == {"direct", "proxy"}
    assert speed.observations()[1].keys() == observed.keys()
    return state


def capacity(china, speed, tables, previous, ranges, now):
    """Exercise both hard ceilings on the actual Rust control socket.

    Use the appliance's own public alias prefixes only as numbers. The
    temporary Tables instance records addresses and never calls pfctl.
    """
    def public():
        import itertools
        for network in ranges:
            # Skip private and reserved supernets without expanding them.
            if not network.is_global or network.is_multicast:
                continue
            for ip in itertools.islice(network, 4097):
                if speed.safe_ip(str(ip)):
                    yield str(ip)

    addr = public()
    state = {"entries": {}, "discovery": previous["discovery"]}
    for index in range(256):
        members = [next(addr) for _ in range(16)]
        state["entries"][f"bounded{index:03}.ninth-domain.net"] = {
            "mode":"proxy", "group":"proxy", "known":members+["8.8.8.8"], "pf":members,
            "good":["8.8.8.8"], "fallback":True, "measured":now}
    speed.install(tables, state, previous, now)
    accepted = speed.verified(tables, state, now)
    assert len(accepted["rules"]) == 256 and len(tables.active) == 4096
    ack = china.core_request(b"e")
    assert ack.split()[2] == b"256"
    # A correct transport digest must not authorize a 257th domain,
    # or an extra /32. Both failures must preserve the last good policy.
    for bad_rows in (True, False):
        invalid = speed.wire(state, now)
        rows = invalid["rules"]
        if bad_rows:
            rows.append({**rows[0], "host":"one-too-many.ninth-domain.net"})
        else:
            ip = next(addr)
            rows[0]["capture"].append(ip)
            rows[0]["known"].append(ip)
        write(speed.WIRE, speed.encode(invalid).encode())
        assert not china.core_request(b"E"+speed.digest(invalid).encode())
        assert china.core_request(b"e") == ack and len(tables.active) == 4096

    one = speed.wire(state, now)
    one["rules"][0]["expires"] = int(time.time())+2
    speed.activate(tables, one)
    time.sleep(2.2)
    assert china.core_request(b"e").split()[1:] == [speed.digest(one).encode(), b"255"]
    speed.install(tables, previous, state, int(time.time()))
    speed.verified(tables, previous, int(time.time()))
    return {"active":256, "captures":4096, "rejected":2, "afterOneExpired":255}


def exercise(binary, folder, lab, policy=False):
    lib = binary.parent/"lab" if lab else Path("/usr/local/libexec/daed")
    assert lib.resolve() == lib and lib.is_dir()
    assert all((lib/k).stat().st_uid == 0 and not (lib/k).stat().st_mode & 0o022
               for k in ["daed_chinaroute.py", "daed_egress.py"])
    sys.path.insert(0, str(lib))
    import daed_chinaroute as china
    import daed_egress as speed

    # The production snapshot is an input only. All service paths below point
    # at the isolated test directory before any socket operations.
    original = china.CORE_FILE.read_bytes()
    china.CORE_FILE = folder/"chinaroute4.cidr"
    china.CORE_SOCKET = folder/"chinaroute4.sock"
    china.CORE_PID = folder/"daed.pid"
    speed.WIRE = folder/"domain-egress.json"
    speed.LAST = folder/"domain-selection.json"
    assert not any(p.exists() for p in [china.CORE_FILE, china.CORE_SOCKET, speed.WIRE])
    write(china.CORE_FILE, original)
    extra = ipaddress.ip_network("1.1.1.55/32")
    ranges = [ipaddress.ip_network(line) for line in original.decode("ascii").splitlines()]
    assert all(extra.network_address not in net for net in ranges)
    modified = ("\n".join(map(str, sorted([*ranges, extra])))+"\n").encode()
    with running(binary, folder) as proc:
        write(china.CORE_PID, str(proc.pid).encode())
        wait_for(proc, china.CORE_SOCKET)
        assert china.CORE_SOCKET.is_socket() and stat.S_IMODE(china.CORE_SOCKET.stat().st_mode) == 0o600

        def snapshot(body, label):
            sha = hashlib.sha256(body).hexdigest().encode("ascii")
            write(china.CORE_FILE, body)
            status = china.core_request(b"!" + sha)
            count = len(body.splitlines())
            assert status == f"{proc.pid} ".encode() + sha + f" {count}\n".encode()
            assert china.core_request(b"?") == status
            (folder/label).touch()
            wait_for(proc, folder/(label+".ok"))

        snapshot(original, "before")
        ips = ["223.5.5.5", "8.8.8.8"]

        def choose(mode):
            return {"entries": {"minimax.io": {"measured": now, "known": ips, "pf": ips[:1],
                                               "mode": mode, "good": [ips[int(mode == "ai")]]}}}

        class Tables:
            """In-memory PF stand-in. The Rust socket and files remain real."""
            def __init__(self):
                self.active = set()
                self.fail_once = False

            def _active_sources(self, name):
                assert name == "daed_fast4"
                return set(self.active)

            def write_atomic(self, path, text):
                assert path.parent == folder
                if path == speed.LAST and self.fail_once:
                    self.fail_once = False
                    raise OSError("injected write failure")
                write(path, text.encode())

            def _pf(self, *args):
                assert args[:3] == ("-t", "daed_fast4", "-T")
                if args[3] == "flush":
                    self.active.clear()
                else:
                    assert args[3:5] == ("replace", "-f") and args[5].parent == folder
                    self.active = set(args[5].read_text().splitlines())

        now = int(time.time())
        tables = Tables()
        direct, ai = choose("direct"), choose("ai")
        speed.install(tables, direct, {}, now)
        assert not tables.active and speed.verified(tables, direct, now)["rules"][0]["mode"] == "direct"
        snapshot(modified, "added")
        speed.install(tables, ai, direct, now)
        assert tables.active == {ips[0]+"/32"}
        speed.verified(tables, ai, now)
        previous = china.core_request(b"e")
        saved = speed.LAST.read_bytes()
        for invalid in (b"E"+b"0"*64, b"E"+b"1"*64):
            assert not china.core_request(invalid)
            assert previous == china.core_request(b"e")
        invalid = speed.wire(ai, now)
        invalid["rules"][0]["host"] = "unlisted.invalid"
        write(speed.WIRE, speed.encode(invalid).encode())
        assert not china.core_request(b"E"+speed.digest(invalid).encode())
        assert previous == china.core_request(b"e")
        tables.fail_once = True
        try:
            speed.install(tables, direct, ai, now)
        except OSError as error:
            assert str(error) == "injected write failure"
        else:
            raise AssertionError("failed commit was accepted")
        assert speed.LAST.read_bytes() == saved
        assert previous == china.core_request(b"e") and tables.active == {ips[0]+"/32"}
        speed.verified(tables, ai, now)
        snapshot(original, "restored")
        speed.install(tables, direct, ai, now)
        assert not tables.active
        assert not china.core_request(b"D")
        name = "cdn.ninth-domain.net"
        learned = {"entries": {name: {"measured": now, "known": ips, "pf": ips[:1],
                   "mode": "proxy", "group": "proxy", "fallback": True, "good": ips[1:]}},
                   "discovery": "e"*64}
        speed.install(tables, learned, direct, now)
        assert tables.active == {ips[0]+"/32"} and speed.observations()[1] == {}
        (folder/"dynamic").touch()
        wait_for(proc, folder/"dynamic.ok")
        stats, names = speed.observations()
        # A plain and an AD/DO reply. The CD request must not count.
        assert stats["observed"] == 2 and stats["serial"] == len(names) == 1
        assert set(names[name][1]) == set(ips)
        limits = None
        if policy:
            learned = replay_discovery(china, speed, tables, (stats, names), original, learned, now)
            limits = capacity(china, speed, tables, learned, ranges, now)
        speed.install(tables, {**learned, "discovery": "f"*64}, learned, now)
        assert speed.observations()[1] == {}
        speed.install(tables, direct, learned, now)
        assert not tables.active and not china.core_request(b"D")
        expiring = speed.wire(direct, now)
        expiring["expires"] = expiring["rules"][0]["expires"] = int(time.time())+2
        speed.activate(tables, expiring)
        time.sleep(2.2)
        assert china.core_request(b"e").split() == [str(proc.pid).encode(), speed.digest(expiring).encode(), b"0"]
        speed.activate(tables, speed.wire({}, int(time.time())))
        (folder/"done").touch()
    return dict(snapshotChanges=3, direct=True, ai=True, staleDigestRejected=True,
                reservedHostRejected=True, dynamicFallback=True, discoveryReset=True, rollback=True, expired=True,
                simulatedPF=True, simulatedLeases=29 if policy else 0, limits=limits)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("--lab", action="store_true", help="Use staged helpers under the private test directory")
    parser.add_argument("--policy", action="store_true",
                        help="Read the gateway profile and Geo data for an extra isolated 29-name speed simulation")
    args = parser.parse_args()
    if sys.flags.optimize or sys.platform[:7] != "freebsd" or os.geteuid() != 0:
        sys.exit("Run on the test appliance as root with assertions enabled.")
    binary = args.binary.resolve(strict=True)
    assert binary.is_file() and binary.is_relative_to("/root")
    assert not binary.stat().st_mode & 0o022 and binary.stat().st_uid == 0
    assert binary.parent.stat().st_uid == 0 and not binary.parent.stat().st_mode & 0o077
    os.umask(0o077)
    with tempfile.TemporaryDirectory(dir=binary.parent, prefix="socket-") as temp:
        result = exercise(binary, Path(temp), args.lab, args.policy)
    print(json.dumps(result))
