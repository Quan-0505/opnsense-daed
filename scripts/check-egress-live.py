#!/usr/bin/env python3
"""Manual cached-address HTTPS acceptance for the managed gateway.

Only the two fixed managed test hosts make HTTPS requests. Import neither
private logs nor address lists into the report. No writes to the firewall.
"""
import argparse
from concurrent.futures import ThreadPoolExecutor
import inspect
import ipaddress
import json
from pathlib import Path
import runpy
import statistics
import sys
import time

DOMAIN = "minimax.io"
audit = runpy.run_path(str(Path(__file__).with_name("audit-crosslayer-live.py")))


def invoke(host, fn, args, seconds):
    source = "import json\n"+inspect.getsource(fn)+"\nprint(json.dumps("+fn.__name__+"(*"+repr(args)+")))\n"
    return audit["remote"]([host, "python3 -I -B -"], source.encode(), seconds)


def inspect_paths(sources, returned, before, shared=False):
    import ipaddress
    import os
    import runpy
    import subprocess
    import time
    from pathlib import Path

    def member(table, addr):
        args = ["/sbin/pfctl"]
        if table != "ChinaRoute":
            args.extend(["-a", "daed"])
        cp = subprocess.run([*args, "-t", table, "-T", "test", addr],
                            capture_output=True, timeout=4, env={"LC_ALL": "C"})
        assert (cp.returncode == 0 and b"1/1" in cp.stderr) or (cp.returncode == 2 and b"0/1" in cp.stderr)
        return cp.returncode == 0

    helper = runpy.run_path("/usr/local/libexec/daed/daed-helper.py")
    env = helper["parse_env"]()
    admin = os.environ["SSH_CONNECTION"].split()[0]
    assert admin not in sources and not member("daed_clients4", admin)
    assert len(set(sources)) == 2 and all(member("daed_clients4", ip) for ip in sources)
    assert env.get("DAED_DNS_HIJACK") == "1" and env.get("DAED_BYPASS_MODE") == "alias_cn"
    selection = "mixed"
    addresses = sorted(set(returned))
    if not before:
        info, rules = helper["_egress_status"](env)
        assert info["status"] == "active"
        rule, = [r for r in rules if r["host"] == "minimax.io"]
        if shared:
            assert not any(r["host"] == "www.minimax.io" for r in rules)
        selection = rule["mode"]
        assert selection in ("direct", "ai") and set(returned) <= set(rule["good"])
        addresses = sorted(set(rule["known"]))
    assert 2 <= len(addresses) <= 128
    paths = []
    for addr in addresses:
        ip = ipaddress.IPv4Address(addr)
        assert ip.is_global and not ip.is_multicast
        match = member("ChinaRoute", addr)
        assert member("daed_route4", addr) == match
        focus = not before and member("daed_fast4", addr)
        assert focus == (selection == "ai" and match)
        expect = "pf" if match and not focus else ("direct" if selection == "direct" else "ai")
        paths.append({"address": addr, "originalPF": match, "expected": expect})
    assert 0 < sum(p["originalPF"] for p in paths) < len(paths)
    return dict(selection=selection, paths=paths, start=int(time.time()),
                pid=int(Path("/var/run/daed/daed.pid").read_text()))


def request_batch(targets):
    import concurrent.futures
    import subprocess

    def check(target):
        address, name = target
        assert name in ("minimax.io", "www.minimax.io")
        route = ["--http1.1", "--resolve", name+":443:"+address] if address else ["--http2"]
        args = ["curl", "-q", "--noproxy", "*", "--silent", "--head", "-4", *route,
                "--connect-timeout", "4", "--max-time", "8", "--output", "/dev/null", "--write-out",
                "%{http_code} %{local_ip} %{local_port} %{remote_ip} %{ssl_verify_result} %{time_starttransfer} "
                "%{http_version}", "https://"+name+"/"]
        cp = subprocess.run(args, capture_output=True, timeout=11)
        vals = cp.stdout.decode("ascii").split()
        if cp.returncode or len(vals) != 7 or (address and vals[3] != address) or vals[4] != "0":
            return {"ok": False, "error": "transport" if cp.returncode else "unexpected", "reason": cp.returncode}
        return {"ok": 200 <= int(vals[0]) < 400, "code": int(vals[0]), "client": vals[1],
                "port": int(vals[2]), "duration": int(float(vals[5])*1000), "ip": vals[3], "http": vals[6]}

    with concurrent.futures.ThreadPoolExecutor(2) as ex:
        return list(ex.map(check, targets))


def confirm(tuples, start, pid, legacy_gateway):
    from datetime import datetime
    import json
    from pathlib import Path
    import re
    import subprocess

    assert int(Path("/var/run/daed/daed.pid").read_text()) == pid
    states = re.split(r"(?m)(?=^\S)", subprocess.check_output(["/sbin/pfctl", "-ss", "-vv"], text=True, timeout=8))
    found = [dict(pf=False, groups=[]) for _ in tuples]
    by_key = {}
    for i, (host, port, target) in enumerate(tuples):
        key = host+":"+str(port)
        by_key[key] = i
        found[i]["pf"] = any((key+" " in row or key+")" in row) and target+":443" in row
                             and (legacy_gateway + "@") not in row for row in states)
    assert len(by_key) == len(tuples)
    p = Path("/usr/local/etc/daed/logs/current.jsonl")
    with p.open("rb") as stream:
        stream.seek(max(0, p.stat().st_size-3_000_000))
        for raw in stream:
            try:
                row = json.loads(raw)
                if datetime.fromisoformat(row.get("ts", "")).timestamp() < start-2:
                    continue
            except (ValueError, TypeError, UnicodeError):
                continue
            msg = row.get("message", "")
            client = msg.split("<->", 1)[0].strip()
            if client not in by_key or "<->" not in msg:
                continue
            outbound = (row.get("fields") or {}).get("outbound")
            if outbound is not None:
                group = outbound if outbound in ("ai", "proxy", "direct", "block") else "other"
                groups = found[by_key[client]]["groups"]
                if group not in groups:
                    groups.append(group)
    return found


def run(before, system=False, shared=False):
    config = audit["live_targets"]()
    gateway, clients = config["gateway"], config["clients"]
    observations = audit["gather"]([DOMAIN])
    sources, answers = [], []
    for response in observations:
        source, = response["source"]
        sources.append(source)
        assert len(response["rows"]) == 2
        answers.extend(ip for row in response["rows"] for ip in row["a"])
    state = invoke(gateway, inspect_paths, (sources, answers, before, shared), 45)
    tests = state["paths"]
    counts, summary = [], []
    by_ip = {row["address"]: row for row in tests}
    # System mode makes independent connections with the actual resolver and cache.
    # Retain the destination only in transit for matching to PF and the gateway.
    if shared:
        # Same destination at the LAN boundary, different TLS names. Only exercise
        # addresses on which the exact-name override changes the original path.
        assert not (before or system)
        sample = [row["address"] for row in tests if row["originalPF"] == (state["selection"] == "ai")][:2]
        assert sample
        batches = [[(ip, name) for ip in sample for name in (DOMAIN, "www.minimax.io")]]
    elif system:
        batches = [[(None, DOMAIN)] for _ in range(3)]
    else:
        batches = [[(row["address"], DOMAIN) for row in tests[off:off+6]] for off in range(0, len(tests), 6)]
    for targets in batches:
        with ThreadPoolExecutor(2) as executor:
            results = list(executor.map(lambda host: invoke(host, request_batch, (targets,), 60), clients))
        flows, expected = [], []
        for client, host, source in zip(clients, results, sources):
            assert len(host) == len(targets)
            for resp, (_, name) in zip(host, targets):
                if not resp["ok"] or resp["client"] != source or resp["port"] <= 0:
                    # Keep enough context to distinguish timeout from an
                    # HTTP refusal. Do not include IP addresses or ports.
                    error = resp.get("error", "http" if not resp["ok"] else "source")
                    print("Client check failed", client, error, resp.get("reason", resp.get("code")),
                          file=sys.stderr)
                    raise AssertionError("test connection incomplete")
                case = by_ip[resp["ip"]]
                flows.append((source, resp["port"], case["address"]))
                route = case["expected"] if name == DOMAIN else ("direct" if case["originalPF"] else "ai")
                expected.append(dict(device=client, name=name, code=resp["code"], ms=resp["duration"],
                                     original="pf" if case["originalPF"] else "tun",
                                     currentDNS=case["address"] in answers, expected=route, http=resp["http"]))
        observed = [{"pf":False,"groups":[]} for _ in flows]
        for delay in (.55, 1.1, 2.2, 3.4):
            time.sleep(delay)
            updates = invoke(gateway, confirm, (flows, state["start"], state["pid"], config["legacy_gateway"]), 22)
            for row, update in zip(observed, updates):
                row["pf"] |= update["pf"]
                row["groups"] = sorted(set(row["groups"] + update["groups"]))
            if all(o["pf"] if e["expected"]=="pf" else o["groups"] for e,o in zip(expected, observed)):
                break
        for item, trace in zip(expected, observed):
            ok = (trace["pf"] and not trace["groups"]) if item["expected"] == "pf" else (
                trace["groups"] == [item["expected"]])
            summary.append(dict(item, ok=ok, **trace))
    after = invoke(gateway, inspect_paths, (sources, answers, before, shared), 45)
    assert all(after[k] == state[k] for k in ("selection","paths","pid"))
    for device in clients:
        values = [r["ms"] for r in summary if r["device"] == device and r["name"] == DOMAIN
                  and (system or shared or r["currentDNS"])]
        counts.append({"device":device, "median":statistics.median(values)})
    return {"selection":state["selection"], "system":system, "shared":shared, "addresses":len(tests), "dns":len(set(answers)), "medians":counts,
            "count":len(summary), "passed":sum(row["ok"] for row in summary), "rows":summary}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--live", action="store_true", required=True)
    parser.add_argument("--before", action="store_true")
    parser.add_argument("--system", action="store_true",
                        help="Test the client resolver and HTTP/2 three times instead of pinning each address")
    parser.add_argument("--shared", action="store_true",
                        help="Test the root name and www on the same cached IPs while preserving certificate checks")
    options = parser.parse_args()
    if options.shared and (options.system or options.before):
        parser.error("--shared requires a deployed selection and explicit address tests")
    if sys.flags.optimize:
        sys.exit("Run with assertions enabled.")
    try:
        data = run(options.before, options.system, options.shared)
    except Exception as exc:
        import traceback
        trace = traceback.extract_tb(exc.__traceback__)[-2:]
        print("Incomplete run", type(exc).__name__, [(f.name, f.lineno) for f in trace], file=sys.stderr)
        sys.exit(1)
    print(json.dumps(data, separators=(",",":")))
    if data["count"] != data["passed"]:
        sys.exit(1)
