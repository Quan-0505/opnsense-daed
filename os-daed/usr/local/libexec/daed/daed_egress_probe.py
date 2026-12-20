"""Speed comparison for verified public sites with conflicting first-hop decisions.

Only invoked by the opt-in ChinaRoute check or a local administrative command.
Never send probes from, to, or on behalf of a client. Never write a proxy URL.
"""
from __future__ import annotations

import concurrent.futures as futures
from contextlib import closing
import ipaddress
import json
import os
import re
import sqlite3
import subprocess
import time

import daed_chinaroute as china
import daed_crosslayer as cross
import daed_egress as speed
from daed_policy import mode_of

ERRORS = (OSError, ValueError, RuntimeError, LookupError, sqlite3.Error, TypeError, AttributeError,
          OverflowError, subprocess.SubprocessError, cross.Incomplete)


MAX_SEEDS = 32
MAX_TESTS = 8
PAIR_BUDGET = 40
MAX_SECONDS = 90


def bindings(db):
    """Only a unique member can stand in for the actual group."""
    with closing(sqlite3.connect(db.as_uri()+"?mode=ro", uri=True, timeout=1)) as conn:
        rows = conn.execute("""
            SELECT g.name, CASE WHEN length(CAST(n.link AS BLOB)) BETWEEN 10 AND 16384 THEN n.link END
            FROM groups g JOIN group_nodes gn ON g.id=gn.group_id JOIN nodes n ON n.id=gn.node_id
            WHERE NOT EXISTS (SELECT 1 FROM group_subscriptions s WHERE s.group_id=g.id)
            GROUP BY g.name HAVING count(*)=1
            LIMIT 1025""").fetchall()
        if len(rows) > 1024:
            raise ValueError("group limit")
        return {name: link for name, link in rows if speed.safe_group(name) and isinstance(link, str)
                and re.fullmatch(r"[a-zA-Z0-9+.-]+://[^\s\"'\\\x00-\x1f]+", link)}


def binding(db, name="ai"):
    return bindings(db).get(name)


def policy_identity(db, env, revision):
    def asset(path):
        st = path.stat()
        return (st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns)
    return speed.digest((cross.selected(db), bindings(db), revision, env, speed.dynamic(env),
                         asset(china.GEO), asset(china.GEO.with_name("geosite.dat"))))


def answers(host):
    if not speed.safe_host(host):
        raise ValueError("invalid host")
    proc = subprocess.run(["/usr/bin/drill", "@127.0.0.1", host, "A"], timeout=4, capture_output=True)
    if proc.returncode or len(proc.stdout) > 65536:
        raise ValueError("lookup unavailable")
    rows = proc.stdout.decode("ascii").split(";; ANSWER SECTION:", 1)[1].split(";;", 1)[0]
    chain, ips, owner = 0, set(), host
    for row in rows.strip().splitlines():
        name, ttl, cls, typ, rdata = row.split()
        if name.lower().rstrip(".") != owner or cls != "IN" or not ttl.isdecimal():
            raise ValueError("invalid chain")
        if typ == "CNAME" and not ips and chain < 8:
            owner = rdata.lower().rstrip(".")
            chain += 1
        elif typ == "A" and speed.safe_ip(rdata):
            ips.add(rdata)
        else:
            raise ValueError("invalid answer")
    if not 1 <= len(ips) <= 64:
        raise ValueError("empty answer")
    return sorted(ips)


def direct(host, address):
    # Do not follow redirects. Require a valid system-trusted TLS certificate.
    cmd = ["/usr/local/bin/curl", "-q", "--noproxy", "*", "--silent", "--head", "--http1.1", "-4",
           "--connect-timeout", "3", "--max-time", "6", "--config", "-",
           "-o", "/dev/null", "-w", "%{http_code} %{ssl_verify_result} %{time_starttransfer}"]
    if not speed.safe_host(host) or not speed.safe_ip(address):
        return None
    # Do not put observed names in the command line or let curl resolve them.
    config = f'resolve = "{host}:443:{address}"\nurl = "https://{host}/"\n'
    result = subprocess.run(cmd, input=config.encode("ascii"), capture_output=True, timeout=8)
    if not result.returncode:
        code, trust, elapsed = result.stdout.split()
        if 200 <= int(code) < 400 and trust == b"0":
            return max(1, round(float(elapsed)*1000))
    return None


def through_group(host, address, link):
    # Isolated manual-probe process. Secrets travel in a private stdin pipe.
    content = ('global {\n  tcp_check_url: "https://'+host+'/", "'+address+'"\n'
               '  tcp_check_http_method: HEAD\n}\nnode {\n  "'+link+'"\n}\n'
               'routing {\n  fallback: direct\n}\n')
    request = dict(schemaVersion=1, scope="manual-latency-probe", reloadGeneration=1,
                   requestedLinks=[link], config={"source": "selected-state-snapshot", "content": content},
                   concurrency=1)
    env = dict(os.environ, DAED_EGRESS_STRICT="1", SSL_CERT_FILE="/usr/local/share/certs/ca-root-nss.crt",
               SSL_CERT_DIR="/etc/ssl/certs")
    result = subprocess.run(["/usr/local/bin/daed", "latency-probe-helper", "--stdin-json"],
                            input=json.dumps(request).encode(), capture_output=True, timeout=9, env=env)
    if not result.returncode:
        snap, = json.loads(result.stdout)["snapshots"]
        ms = snap["latencyMs"]
        if snap["alive"] is True and snap["networkType"] == "tcp4" and type(ms) is int and 0 < ms <= 6000:
            return ms
    return None


def request(mode, host, address, link):
    try:
        if not speed.safe_host(host) or not speed.safe_ip(address):
            return None
        if mode == "direct":
            return direct(host, address)
        if speed.safe_group(mode) and link:
            return through_group(host, address, link)
    except ERRORS:
        pass
    return None


def compare(host, groups, link, now, count=speed.ROUNDS, *, deadline=None):
    # Compare the two real paths available to the client. A fixed representative
    # and a rotating challenger get at least two opportunities per window.
    trials, results = {}, {m: [] for m in groups}
    for mode in groups:
        pool = groups[mode]
        pair = [pool[0], pool[1+(now//speed.INTERVAL) % (len(pool)-1)] if len(pool)>1 else pool[0]]
        trials[mode] = [pair[i % 2] for i in range(count)]
    with futures.ThreadPoolExecutor(max_workers=2) as pool:
        for i in range(count):
            if deadline is not None and time.monotonic() >= deadline:
                raise TimeoutError
            work = {m: pool.submit(request, m, host, trials[m][i], link) for m in groups}
            for mode, job in work.items():
                results[mode].append(job.result())
    return {m: speed.sample(trials[m], results[m]) for m in groups}


def auto_sources(plan):
    """Find concrete overlaps, including full names under matching suffixes.

    Do not enumerate arbitrary subdomains, audit fixtures or user pins. The
    managed resolver supplies real names outside all GeoSite categories.
    """
    cn = plan.sites.keys.get("cn", 0)
    if not cn:
        return []
    names = set()
    for table in (plan.sites.full, plan.sites.ends):
        for name, bit in table.items():
            if name.startswith(".") or not name.isascii():
                continue
            bits = bit | plan.sites.full.get(name, 0)
            for tail in cross.suffixes(name):
                bits |= plan.sites.ends.get(tail, 0)
            if bits & cn and bits & ~cn and speed.safe_host(name):
                names.add(name)
    return sorted(names)


def actions(profile):
    result = {}
    for start, end, tokens in cross.rules._statements(profile[0]):
        if tokens[:2] == ["fallback", ":"]:
            result[start] = cross.rules._outbound(tokens[2:])
        elif "->" in tokens:
            result[start] = cross.rules._parse(start, end, tokens).action
    return result


def classification(plan, profile, host, flags=None):
    """Only automatic decisions. No literal overrides, marks, blocks or must."""
    if not speed.safe_host(host):
        return None
    bits, domain = plan.domain(host)
    if any(bits & plan.sites.keys.get(tag, 0) for tag in ("telegram", "category-bank-cn")):
        return None
    dns = plan.choose(plan.request, domain)
    if plan.resolver(dns.target) <= 0:
        return None
    hit = plan.choose(plan.route, domain, [0], "tcp")
    if not speed.safe_group(hit.target):
        return None
    flags = actions(profile) if flags is None else flags
    if flags.get(hit.line) != (hit.target, False, 0):
        return None
    if hit.terms:
        if len(hit.terms) != 1 or hit.terms[0].name != "domain" or hit.terms[0].negative:
            return None
        # Literal exceptions take priority even on a combined category rule.
        tails = set(cross.suffixes(host))
        for k, v in hit.terms[0].values:
            if k == "geosite":
                continue
            if ((k == "suffix" and v in tails) or (k == "full" and host == v)
                    or (k == "keyword" and v in host) or k not in ("suffix", "full", "keyword")):
                return None
    udp = plan.choose(plan.route, domain, [0], "udp")
    if udp != hit and not (udp.target == "block" and any(t.name == "dip" and t.negative and
            ("geoip", "cn") in t.values for t in udp.terms)):
        return None
    return domain, hit, dns, flags, udp


def cn_only(row, flags):
    if (row.target != "direct" or len(row.terms) != 1 or
            flags.get(row.line) != ("direct", False, 0)):
        return False
    term = row.terms[0]
    return (term.name == "dip" and not term.negative and ("geoip", "cn") in term.values
            and all(v in (("geoip", "cn"), ("geoip", "private")) for v in term.values))


def split(plan, target, addresses):
    domain, hit, dns, flags, udp = target
    groups = {"direct": [], hit.target: []}
    masks = {}
    for ip in sorted(set(addresses)):
        if not speed.safe_ip(ip):
            raise ValueError("not a public address")
        mask = plan.ip.at(ipaddress.IPv4Address(ip))
        if mask & (plan.base | plan.private | plan.tg) or bool(mask & plan.pf) != bool(mask & plan.cn):
            raise ValueError("protected target")
        if mask not in masks:
            if plan._redirect(domain, [mask], dns.target) != "accept":
                raise ValueError("protected DNS")
            for proto in cross.PROTOCOLS:
                actual = plan.choose(plan.route, domain, [mask], proto)
                if actual == hit:
                    continue
                if proto == "udp" and actual == udp and udp.target == "block" and not mask & plan.pf:
                    continue  # Keep the original conditional UDP block.
                if (not mask & plan.pf or not cn_only(actual, flags)
                        or plan.choose(plan.route, domain, [mask & ~plan.cn], proto) != hit):
                    raise ValueError("protected route")
            masks[mask] = "direct" if mask & plan.pf else hit.target
        groups[masks[mask]].append(ip)
    if not masks or plan._redirect(domain, list(masks), dns.target) != "accept":
        raise ValueError("unconfirmed answer")
    return groups


def new_answers(state, hints):
    """A CDN rotation must not wait for the next full speed comparison."""
    return any(host in hints and not hints[host][1].keys() <= set(row["known"])
               and row.get("reviewed") != speed.digest(sorted(hints[host][1]))
               for host, row in state["entries"].items())


def extend_known(plan, target, old, hints, now):
    """Reclassify new addresses, without electing or extending a winner."""
    ips = hints[1]
    extra = ips.keys() - set(old["known"])
    if not extra:
        return old
    reviewed = {**old, "reviewed": speed.digest(sorted(ips))}
    known = sorted(set(old["known"]) | extra)
    if len(known) > 128:
        return reviewed
    try:
        pf = split(plan, target, known)["direct"]
    except ValueError:
        return reviewed
    return {**reviewed, "known": known, "pf": pf,
            "seen": {**old["seen"], **{ip: now-ips[ip] for ip in extra}}}


def schedule(plan, profile, old, now, hints, links, out, force):
    """Rotate both discovery sources independently. Old leases also get a turn."""
    flags = actions(profile)
    ready = {}
    names = auto_sources(plan)
    start = old.get("cursor", 0) % max(1, len(names))
    ordered = names[start:] + names[:start]
    seed_names = set(names)
    attempts = old.get("attempts", {})
    active = {k: v for k, v in old.get("entries", {}).items()
              if 0 <= now-v["measured"] < speed.LEASE}

    def eligible(host, source):
        target = classification(plan, profile, host, flags)
        if target is None:
            if source == "dns":
                out["protected"] += 1
        elif target[1].target not in links:
            out["unbound"] += 1
        else:
            ready[host] = target, source

    for host in sorted(set(hints) | set(active)):
        eligible(host, "geosite" if host in seed_names else "dns")
    steps = seeds = 0
    for host in ordered:
        if steps >= 512 or seeds >= MAX_SEEDS:
            break
        steps += 1
        if host not in ready and host not in hints:
            eligible(host, "geosite")
            seeds += int(host in ready)
    out["cursor"] = (start + steps) % max(1, len(names))
    out["overlaps"] = len(names)
    out["seeds"] = sum(origin == "geosite" for target, origin in ready.values())
    out["candidates"] = len(ready)
    out["attempts"] = {key: stamp for key, stamp in attempts.items() if 0 <= now-stamp < speed.LEASE}
    out["nextDue"] = now + speed.INTERVAL-30
    # A busy resolver can keep the age of every mixed answer close to
    # zero. Preserve a queue ticket across batches, independent of DNS TTL.
    waiting = old.get("waiting", {})
    out["waiting"] = {}
    todo = []
    for host, (target, source) in ready.items():
        previous = active.get(host)
        if previous and previous.get("group", "ai") != target[1].target:
            previous = None
        if previous:
            out["entries"][host] = previous
        # If a mixed DNS answer is no longer being observed, let it age out.
        if source == "dns" and host not in hints:
            continue
        key = speed.digest(host)
        stamp = out["attempts"].get(key, 0)
        if not force and stamp and now-stamp < speed.INTERVAL-30:
            out["nextDue"] = min(out["nextDue"], stamp+speed.INTERVAL-30)
            if previous and host in hints:
                reviewed = extend_known(plan, target, previous, hints[host], now)
                if reviewed is not previous:
                    out["entries"][host] = reviewed
            continue
        if stamp:
            due = stamp + speed.INTERVAL
        else:
            due = now - hints.get(host, (0,))[0]
        due = min(due, waiting.get(key, due))
        out["waiting"][key] = due
        # Renew leases at risk of expiring, otherwise oldest ticket first.
        urgent = bool(previous and now-previous["measured"] >= speed.LEASE-speed.INTERVAL)
        todo.append((not urgent, due, host))
    return [(name, *ready[name]) for _, _, name in sorted(todo)]


def collect(profile, plan, links, old, now, *, lookup=answers, measure=compare, observations=None,
            force=True, discovery=None):
    out = {"schema": 2, "checked": now, "failures": 0, "candidates": 0, "mixed": 0, "limited": 0,
           "protected": 0, "unbound": 0, "pending": 0, "lastTests": 0,
           "reason": "idle", "entries": {}, "discovery": discovery}
    if isinstance(links, str):
        links = {"ai": links}
    info, hints = observations or ({}, {})
    out.update(info, detected=len(hints))
    deadline = time.monotonic()+MAX_SECONDS
    todo = schedule(plan, profile, old, now, hints, links or {}, out, force)
    # Admission and PF limits apply to all rotations together. If they would
    # overflow, keep confirmed leases unchanged and retry at the next test.
    try:
        speed.wire(out, now)
    except ValueError:
        out["entries"] = {k: old["entries"][k] for k in out["entries"]}
        out["limited"] += 1
    budget = PAIR_BUDGET
    lookups = 0
    for index, (host, target, source) in enumerate(todo):
        if time.monotonic() >= deadline:
            out["pending"] += len(todo)-index
            break
        group = target[1].target
        previous = out["entries"].get(host)
        stamps = {}
        key = speed.digest(host)

        def hold():
            if previous:
                out["entries"][host] = {**previous, "reason": "holding"}

        try:
            # Actual answers come from the managed resolver, never a web request.
            if host in hints:
                _, members = hints[host]
                stamps = {ip: now-age for ip, age in members.items()}
            if source == "geosite":
                if lookups >= MAX_SEEDS:
                    out["pending"] += 1
                    continue
                lookups += 1
                stamps.update({ip: now for ip in lookup(host)})
            addresses = sorted(stamps, key=lambda ip: (-stamps[ip], ip))[:128]
        except ERRORS:
            out["attempts"][key] = now
            out["failures"] += 1
            hold()
            continue
        try:
            groups = split(plan, target, addresses)
            if not all(groups.values()):
                out["attempts"][key] = now
                if previous and set(addresses).intersection(previous["good"]):
                    hold()
                else:
                    out["entries"].pop(host, None)
                continue
            out["mixed"] += 1
            count = speed.INITIAL_ROUNDS if not previous and source == "geosite" else speed.ROUNDS
            if budget < count or out["lastTests"] >= MAX_TESTS:
                out["pending"] += 1
                continue
            retire = None
            if not previous and len(out["entries"]) >= speed.MAX_ROWS:
                # Busy names cannot occupy every slot indefinitely. Never
                # retire a fresh decision or evict for an unsuccessful test.
                contenders = [(r.get("admitted", r["since"]), k) for k, r in out["entries"].items()
                              if now-r.get("admitted", r["since"]) >= speed.LEASE]
                if not contenders:
                    out["limited"] += 1
                    continue
                retire = min(contenders)[1]
            budget -= count
            out["lastTests"] += 1
            out["attempts"][key] = now
            args = (host, groups, links[group], now, count)
            metrics = measure(*args, deadline=deadline) if measure is compare else measure(*args)
            current = speed.pick(metrics, previous, now)
            if current is None:
                out["failures"] += 1
                if previous and set(previous["good"]).intersection(addresses):
                    hold()
                else:
                    out["entries"].pop(host, None)
                continue
            retained = []
            if previous:
                retained = sorted((ip for ip, stamp in previous.get("seen", {}).items()
                                   if ip not in stamps and 0 <= now-stamp < speed.LEASE),
                                  key=lambda ip: -previous["seen"][ip])
            known = sorted(set(addresses + retained[:128-len(addresses)]))
            protected = split(plan, target, known)
            cn_address = protected["direct"][0]
            implicit = plan.choose(plan.route, target[0], [plan.ip.at(cn_address)], "tcp").target == "direct"
            current.update(known=known, addresses=len(addresses), pf=protected["direct"], group=group,
                           admitted=previous.get("admitted",previous["since"]) if previous else now,
                           fallback=implicit, origin=source,
                           seen={ip: stamps[ip] if ip in stamps else previous["seen"][ip] for ip in known})
            if retire:
                retired = out["entries"].pop(retire)
            out["entries"][host] = current
            try:
                speed.wire(out, now)
            except ValueError:
                out["entries"].pop(host, None)
                if retire:
                    out["entries"][retire] = retired
                hold()
                out["limited"] += 1
        except TimeoutError:
            out["failures"] += 1
            hold()
        except ERRORS:
            out["attempts"][key] = now
            out["protected"] += 1
            out["entries"].pop(host, None)
    out["waiting"] = {key: ticket for key, ticket in out["waiting"].items()
                      if out["attempts"].get(key) != now}
    if out["failures"] and not out["entries"]:
        out["reason"] = "failed"
    elif not links:
        out["reason"] = "unavailable"
    return out


def snapshot(helper, dry=False):
    env = helper.parse_env()
    if (not china.unified(env) or env.get("DAED_ENABLED") != "1" or mode_of(env) == "observe"
            or env.get("DAED_DNS_HIJACK") != "1" or not (dry or speed.enabled(env))
            or helper.TRIAL_FILE.exists() or helper.PF_ANCHOR_FILE.with_name("stopping").exists()
            or not helper._ready().get("runtimeRunning")):
        raise ValueError("inactive")
    base = helper._desired_direct(env)
    tables = helper._verify_base_plan(env, base)
    state = china.cached()
    current = state["current"]
    if state.get("hold") or not current or not any(k.startswith("daed_clients4") for k in tables):
        raise ValueError("no active scope")
    china.verify_core(current)
    active = helper._active_sources(china.TABLE)
    if active != set(china.expected(env, base, helper.DB_FILE)):
        raise ValueError("unexpected PF plan")
    return {"config": policy_identity(helper.DB_FILE, env, current["id"]),
            "token": china.core_request(b"?").hex(), "scope": speed.digest(tables),
            "alias": china.ipv4(current["nets"]), "base": china.ipv4(base), "pf": china.ipv4(active)}


def identity(helper, env):
    return policy_identity(helper.DB_FILE, env, china.cached()["current"]["id"])


def restorable(helper, env, now):
    state = speed.read_state()
    if state and state["config"] == identity(helper, env) and not helper.TRIAL_FILE.exists():
        payload = speed.wire(state, now)
        # Self, private and explicitly protected destinations always stay outside.
        base = china.ipv4(helper._desired_direct(env))
        if all(not any(lo <= int(ipaddress.IPv4Address(ip)) < hi for lo, hi in base)
               for row in payload["rules"] for ip in row["known"]):
            return state
    return {}


def bootstrap(helper, env):
    """Reconcile only local confirmed state; PF recovery never waits for HTTPS."""
    now = int(time.time())
    try:
        state = restorable(helper, env, now)
        if speed.dynamic(env):
            state["discovery"] = identity(helper, env)
        speed.activate(helper, speed.wire(state, now))
        return True
    except ERRORS:
        try:
            speed.activate(helper, speed.wire({}, now))
        except ERRORS:
            speed.replace_pf(helper, set())
        return False


def status(helper, env):
    if not speed.enabled(env):
        return {"status": "off", "rows": []}, []
    now = int(time.time())
    try:
        state = speed.read_state()
        if not state:
            return {"status": "unmeasured", "rows": []}, []
        if state.get("config") != identity(helper, env):
            return {"status": "changed", "rows": []}, []
        payload = speed.verified(helper, state, now)
        report = speed.report(state, payload)
        if report["dynamic"]:
            info, hints = speed.observations()
            report.update(observed=info["observed"], detected=len(hints), dropped=info["dropped"], busy=info["busy"])
        # Extending a lease with the same policy does not invalidate a receipt.
        return report, [{k:v for k,v in r.items() if k != "expires"} for r in payload["rules"]]
    except ERRORS:
        return {"status": "unavailable", "rows": []}, []


def refresh(helper, action):
    """Nonblocking singleton. Snapshot, release PF lock, sample, check again, commit."""
    import fcntl
    if action not in ("auto", "refresh", "dry"):
        raise ValueError("unknown command")
    dry = action == "dry"
    if not dry and not speed.enabled(helper.parse_env()):
        return {"status": "off", "rows": []}
    with speed.LOCK.open("a+") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            return {"status": "busy", "rows": []}
        now = int(time.time())
        saved = speed.read_state()
        if (action == "auto" and saved and not saved.get("pending") and
                saved["checked"] <= now < saved.get("nextDue", saved["checked"]+speed.INTERVAL-30)):
            env = helper.parse_env()
            if (saved["config"] == identity(helper, env) and
                    all(0 <= now-v["measured"] < speed.LEASE for v in saved["entries"].values())):
                try:
                    speed.verified(helper, saved, now)
                    if not speed.dynamic(env):
                        return {"status": "idle", "rows": []}
                    info, hints = speed.observations()
                    if (all(info[k] == saved.get(k) for k in ("pid", "serial"))
                            and not new_answers(saved, hints)):
                        return {"status": "idle", "rows": []}
                except ERRORS:
                    pass
        with helper.pf_lock():
            before = snapshot(helper, dry)
            prior = saved if saved.get("config") == before["config"] else {}
            dynamic = speed.dynamic(helper.parse_env())
            generation = before["config"] if dynamic else None
            if not dry and (not prior or prior.get("discovery") != generation):
                prior = {"discovery": generation}
                speed.activate(helper, speed.wire(prior, now))
            observed = speed.observations() if dynamic else None
        profile = cross.selected(helper.DB_FILE)
        plan = cross.Analysis(profile, before["alias"], before["base"], before["pf"], True,
                              china.GEO.with_name("geosite.dat"), china.GEO)
        state = collect(profile, plan, bindings(helper.DB_FILE), prior, now, observations=observed,
                        force=action != "auto", discovery=generation)
        state["config"] = before["config"]
        with helper.pf_lock():
            if before != snapshot(helper, dry) or saved != speed.read_state():
                raise ValueError("inputs changed")
            finished = int(time.time())
            if dry:
                return speed.report(state, speed.wire(state, finished))
            state["entries"] = {k:v for k,v in state["entries"].items()
                                if 0 <= finished-v["measured"] < speed.LEASE-2}
            speed.install(helper, state, prior, finished)
            return speed.report(state, speed.verified(helper, state, finished))


def command(helper, action):
    try:
        result = refresh(helper, action)
    except ERRORS:
        result = {"status": "unavailable", "rows": []}
    print(json.dumps(result, separators=(",", ":")))
    return int(result["status"] in ("failed", "unavailable"))
