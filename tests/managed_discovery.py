#!/usr/bin/env python3
"""Read-only discovery acceptance on the two managed test clients.

The --inventory mode never uses the site list or makes test queries.
The names below are test inputs only. Neither the core nor the scheduler
imports this module. Do not output observed host names, addresses or logs.
"""
import argparse
import json
from pathlib import Path
import runpy
import sys

CHECK = runpy.run_path(str(Path(__file__).parents[1]/"scripts/check-egress-live.py"))
CONTROL = "minimax.io"
SITES = (CONTROL, "platform.minimax.io", "chat.qwen.ai", "www.moonshot.ai", "www.qoder.com",
         "www.perplexity.ai", "huggingface.co", "www.coze.com", "www.microsoft.com",
         "www.mozilla.org", "www.office.com", "www.nvidia.com", "www.docker.com")


def inspect_gateway(sites, before=None, tests=None):
    import ipaddress
    import os
    import runpy
    import subprocess
    import time

    helper = runpy.run_path("/usr/local/libexec/daed/daed-helper.py")
    import daed_egress as speed
    import daed_egress_probe as probe
    import daed_chinaroute as china

    env = helper["parse_env"]()
    assert speed.dynamic(env)
    info, hints = speed.observations()
    if before is None:
        return {k: info[k] for k in ("pid", "observed", "busy", "dropped")}
    assert info["pid"] == before["pid"] and len(tests) == 2
    addresses = [set() for _ in sites]
    clients = set()
    protocols = {"udp", "tcp"}
    expected = {(i, p) for i in range(len(sites)) for p in protocols}
    for batch in tests:
        source, = batch["source"]
        clients.add(source)
        assert not batch["failed"] and len(batch["rows"]) == len(expected)
        assert {(r["id"], r["via"]) for r in batch["rows"]} == expected
        for row in batch["rows"]:
            assert row["a"] and all(map(speed.safe_ip, row["a"]))
            addresses[row["id"]].update(row["a"])
    assert len(clients) == 2
    args = ["/sbin/pfctl", "-a", "daed"]
    names = subprocess.check_output([*args, "-s", "Tables"], text=True, timeout=5)
    managed = [ipaddress.ip_network(n.strip()) for t in names.split() if t.startswith("daed_clients4")
               for n in subprocess.check_output([*args, "-t", t, "-T", "show"], text=True, timeout=5).splitlines()
               if n.strip()]
    assert all(any(ipaddress.ip_address(client) in n for n in managed) for client in clients)
    assert not any(ipaddress.ip_address(os.environ["SSH_CONNECTION"].split()[0]) in n for n in managed)
    with helper["pf_lock"]():
        gateway = helper["_egress_host"]()
        state = probe.snapshot(gateway, True)
        status, rules = probe.status(gateway, env)
    assert status["status"] == "active" and status["dynamic"]
    assert all(r["origin"] != "dns" or r["name"].startswith("#") for r in status["rows"])
    active = {r["host"] for r in rules}
    mixed = set()
    for site, answers in zip(sites, addresses):
        paths = set()
        for ip in answers:
            value = int(ipaddress.IPv4Address(ip))
            inside = any(lo <= value < hi for lo, hi in state["alias"])
            assert inside == any(lo <= value < hi for lo, hi in state["pf"])
            paths.add(inside)
        if len(paths) > 1:
            mixed.add(site)
    assert sites[0] in mixed and sites[0] in active
    assert mixed <= hints.keys() and not (active.intersection(sites) - (mixed | hints.keys()))
    assert china.core_request(b"?").hex() == state["token"]
    requests = len(expected)*len(clients)
    observed = info["observed"]-before["observed"]
    assert observed >= requests
    return dict(checked=int(time.time()), clients=len(clients), publicNames=len(sites), requests=requests,
                observedDelta=observed, answers=sum(map(len, addresses)), mixed=len(mixed),
                confirmed=len(mixed & hints.keys()), active=len(active.intersection(sites)),
                singlePathUnselected=len(set(sites)-mixed-active), excluded=True,
                dropped=info["dropped"]-before["dropped"], busy=info["busy"]-before["busy"])


def inventory(plan, profile, view, groups, state, payload, hints):
    """Audit every current selection and mixed name, without exporting either."""
    from bisect import bisect_right
    import ipaddress
    import daed_egress as speed
    import daed_egress_probe as probe

    def inside(networks, addr):
        value = int(ipaddress.IPv4Address(addr))
        index = bisect_right(networks, (value, 1 << 32)) - 1
        return index >= 0 and value < networks[index][1]

    names = set(probe.auto_sources(plan))
    flags = probe.actions(profile)
    rules = {row["host"]: row for row in payload["rules"]}
    assert len(rules) == len(payload["rules"])
    out = dict(geoOverlaps=len(names), geoEligible=0, mixed=len(hints), mixedEligible=0,
               mixedProtected=0, mixedUnbound=0, mixedSingle=0, mixedSelected=0,
               active=len(rules), activeDNS=0, direct=0, viaGroup=0, checkedAddresses=0)
    captured = set()
    for name in sorted(names | hints.keys() | rules.keys()):
        target = probe.classification(plan, profile, name, flags)
        bound = target and target[1].target in groups
        if name in names and bound:
            out["geoEligible"] += 1
        if name in hints:
            if not target:
                out["mixedProtected"] += 1
            elif not bound:
                out["mixedUnbound"] += 1
            else:
                try:
                    paths = probe.split(plan, target, hints[name][1])
                except ValueError:
                    out["mixedProtected"] += 1
                else:
                    if all(paths.values()):
                        out["mixedEligible"] += 1
                        out["mixedSelected"] += int(name in rules)
                    else:
                        out["mixedSingle"] += 1
        if name not in rules:
            continue
        row, saved = rules[name], state["entries"][name]
        assert bound and row["group"] == target[1].target
        assert saved["origin"] == ("geosite" if name in names else "dns")
        out["activeDNS"] += int(saved["origin"] == "dns")
        split = probe.split(plan, target, row["known"])
        assert all(split.values()) and set(row["good"]) <= set(split[row["mode"]])
        selected = saved["metrics"][row["mode"]]
        assert selected["score"] is not None and selected["ok"]*5 >= 4*selected["rounds"]
        direct = row["mode"] == "direct"
        out["direct" if direct else "viaGroup"] += 1
        for addr in row["known"]:
            cn = inside(view["alias"], addr)
            assert cn == inside(view["pf"], addr) == (addr in split["direct"])
            assert not inside(view["base"], addr)
            assert (addr in row["capture"]) == (cn and not direct)
            if cn:
                hit = plan.choose(plan.route, target[0], [plan.ip.at(addr)], "tcp")
                assert row["fallback"] == (hit.target == "direct")
            out["checkedAddresses"] += 1
        captured.update(addr+"/32" for addr in row["capture"])
    assert captured == speed.captures(payload)
    assert out["mixed"] == sum(out[k] for k in ("mixedProtected","mixedUnbound","mixedSingle","mixedEligible"))
    out["captured"] = len(captured)
    out["mixedAwaitingDecision"] = out["mixedEligible"] - out["mixedSelected"]
    return out


def inspect_inventory():
    import ipaddress
    import os
    import runpy
    import time
    helper = runpy.run_path("/usr/local/libexec/daed/daed-helper.py")
    import daed_chinaroute as china
    import daed_crosslayer as cross
    import daed_egress as speed
    import daed_egress_probe as probe

    gateway = helper["_egress_host"]()
    admin = ipaddress.IPv4Address(os.environ["SSH_CONNECTION"].split()[0])
    with gateway.pf_lock():
        env = gateway.parse_env()
        assert speed.dynamic(env) and env["DAED_EXCLUDE_SOURCES"] == str(admin)+"/32"
        tables = [k for k in gateway._pf("-s", "Tables").split() if k.startswith("daed_clients4")]
        assert tables and not any(admin in ipaddress.ip_network(n) for k in tables for n in gateway._active_sources(k))
        view = probe.snapshot(gateway)
        state = speed.read_state()
        assert state["config"] == state["discovery"] == view["config"]
        payload = speed.verified(gateway, state, int(time.time()))
        stats, hints = speed.observations()
    profile = cross.selected(gateway.DB_FILE)
    plan = cross.Analysis(profile, view["alias"], view["base"], view["pf"], True,
                          china.GEO.with_name("geosite.dat"), china.GEO)
    result = inventory(plan, profile, view, set(probe.bindings(gateway.DB_FILE)), state, payload, hints)
    with gateway.pf_lock():
        assert view == probe.snapshot(gateway) and state == speed.read_state()
        assert payload == speed.verified(gateway, state, int(time.time()))
        current, _ = speed.observations()
        assert all(current[k] == stats[k] for k in ("pid", "serial"))
    result.update(checked=int(time.time()), excluded=True, observed=stats["observed"])
    return result


def audit_all():
    import inspect
    code = ("import json\n"+inspect.getsource(inventory)+"\n"+inspect.getsource(inspect_inventory)
            +"\nprint(json.dumps(inspect_inventory()))\n")
    gateway = CHECK["audit"]["live_targets"]()["gateway"]
    return CHECK["audit"]["remote"]([gateway, "python3 -I -B -"], code.encode(), 50)


def run():
    gateway = CHECK["audit"]["live_targets"]()["gateway"]
    invoke = CHECK["invoke"]
    initial = invoke(gateway, inspect_gateway, (SITES,), 10)
    rows = CHECK["audit"]["gather"](SITES, full_answers=True)
    return invoke(gateway, inspect_gateway, (SITES, initial, rows), 30)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--live", action="store_true", required=True)
    parser.add_argument("--inventory", action="store_true",
                        help="Audit all live mixed names and selections on the gateway, without generating DNS traffic")
    args = parser.parse_args()
    if sys.flags.optimize:
        sys.exit("Run with assertions enabled.")
    try:
        result = audit_all() if args.inventory else run()
    except Exception:
        sys.exit("Incomplete check. Confirm the gateway profile, DNS answers, counters and managed test clients.")
    print(json.dumps(result, separators=(",", ":")))
