"""Bounded, opt-in HTTPS egress selection. Never edit the saved user profile."""
from __future__ import annotations

import hashlib
import ipaddress
import json
import re
import socket
import stat
import statistics
import time

import daed_chinaroute as china

# No domain allowlist. Eligibility is derived from a verified policy and DNS.
MARKER = china.CACHE.with_name("domain-selection.enabled")
LAST = china.CORE_FILE.with_name("domain-decisions.json")
WIRE = china.CORE_FILE.with_name("domain-egress.json")
LOCK = WIRE.with_suffix(".lock")
TABLE = "daed_fast4"
MAX_ROWS = 256
MAX_CAPTURE = 4096
MAX_HINTS = 512
HORIZON = 1800
ROUNDS = 5
INITIAL_ROUNDS = 15
INTERVAL = 600
LEASE = 3600
DWELL = 1200
MAX_BYTES = 4*1024*1024
MAX_WIRE = 1024*1024
RESERVED = {"arpa", "invalid", "localhost", "local", "test", "example", "onion", "lan", "home",
            "internal", "alt", "corp"}
LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")


def safe_host(host):
    if not isinstance(host, str) or not 3 <= len(host) <= 253 or "." not in host:
        return False
    tail = host.rsplit(".", 1)[1]
    return (len(tail) >= 2 and "a" <= tail[0] <= "z" and tail not in RESERVED
            and all(LABEL.fullmatch(label) for label in host.split(".")))


def safe_group(group):
    return (isinstance(group, str) and 0 < len(group.encode("utf-8")) <= 128
            and group.isprintable() and group not in ("direct", "block", "tg", "must_rules"))


def encode(obj):
    return json.dumps(obj, sort_keys=True, ensure_ascii=True, separators=(",", ":"))+"\n"


def digest(obj):
    return hashlib.sha256(encode(obj).encode("ascii")).hexdigest()


def private(path):
    meta = path.lstat()
    return (stat.S_ISREG(meta.st_mode) and meta.st_uid == 0 and not meta.st_mode & 0o077
            and 0 < meta.st_size <= MAX_BYTES)


def enabled(env):
    if not (china.unified(env) and env.get("DAED_ENABLED") == "1" and
            env.get("DAED_DNS_HIJACK") == "1" and env.get("DAED_ROUTE_AUTO") == "1"):
        return False
    try:
        return private(MARKER) and MARKER.read_bytes() in (b"https-v1\n", b"https-v2\n")
    except OSError:
        return False


def dynamic(env):
    try:
        return enabled(env) and MARKER.read_bytes() == b"https-v2\n"
    except OSError:
        return False


def safe_ip(text):
    try:
        ip = ipaddress.IPv4Address(text)
    except (TypeError, ValueError):
        return False
    return (ip.is_global and not ip.is_multicast and ip not in ipaddress.IPv4Network("192.0.0.0/24")
            and str(ip) == text)


def sample(addresses, results):
    """Score one path. Each result is a validated request or None, never zero for timeouts."""
    n = len(addresses)
    if n not in (ROUNDS, INITIAL_ROUNDS) or len(results) != n:
        raise ValueError("incomplete rounds")
    ok, by_ip = [], {}
    for addr, ms in zip(addresses, results):
        if not safe_ip(addr):
            raise ValueError("unusable destination")
        by_ip.setdefault(addr, []).append(ms)
        if type(ms) is int and 1 <= ms <= 10000:
            ok.append(ms)
        elif ms is not None:
            raise ValueError("invalid timing")
    med = int(statistics.median(ok)) if ok else None
    good = [addr for addr, values in by_ip.items() if len(values) >= 2 and values.count(None)*5 <= len(values)
            and statistics.median(v for v in values if v is not None) <= med * 1.3 + 40]
    # A path with no repeatedly healthy endpoint cannot win a lease.
    score = med + round((n-len(ok))*5000/n) if good and 5*len(ok) >= 4*n else None
    return {"ok": len(ok), "rounds": n, "median": med, "score": score, "good": sorted(good)}


def pick(samples, previous, now):
    """Fastest healthy path initially, then require a sustained and meaningful win."""
    old = previous if previous and 0 <= now-previous["measured"] < LEASE else None
    groups = set(samples)-{"direct"}
    if "direct" not in samples or len(groups) != 1 or not safe_group(next(iter(groups))):
        raise ValueError("expected a direct and a proxy path")
    if old and old["mode"] not in samples:
        old = None
    valid = [m for m in samples if samples[m]["score"] is not None]
    if not valid:
        return None
    best = min(valid, key=lambda m: (samples[m]["score"], m != "direct"))
    selected, reason, streak, since = best, "initial", 0, now
    if old:
        prior = old["mode"]
        if prior not in valid:
            reason = "failover"
        else:
            since = old["since"]
            selected, reason = prior, "stable"
            a, b = samples[prior]["score"], samples[best]["score"]
            # Tiny RTT changes must not move sessions between public networks.
            if best != prior and a-b >= max(50, a*0.08):
                enough_time = now-old["measured"] >= INTERVAL-30
                streak = min(2, old["streak"]+int(enough_time))
                reason = "pending"
                if streak >= 2 and now-since >= DWELL:
                    selected, reason, streak, since = best, "faster", 0, now
    return {"mode": selected, "reason": reason, "since": since, "streak": streak, "measured": now,
            "good": samples[selected]["good"],
            "metrics": {m: {k: samples[m][k] for k in ("ok", "rounds", "median", "score")} for m in samples}}


def observations():
    """Receive only mixed names. Neither source addresses nor request data cross the socket."""
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as stream:
        stream.settimeout(2)
        stream.connect(str(china.CORE_SOCKET))
        stream.sendall(b"D")
        with stream.makefile("rb") as response:
            data = response.readline(2*1024*1024)
    if not data.endswith(b"\n"):
        raise ValueError("incomplete discovery")
    return decode_hints(json.loads(data), int(china.CORE_PID.read_text()))


def decode_hints(data, pid):
    if (data.get("schema") != 1 or data["pid"] != pid or not isinstance(data["items"], list) or
            len(data["items"]) > MAX_HINTS):
        raise ValueError("unexpected discovery data")
    info = {k: data[k] for k in ("observed", "serial", "dropped", "busy", "pid")}
    if any(type(v) is not int or not 0 <= v < 2**64 for v in info.values()):
        raise ValueError("invalid discovery counters")
    hints = {}
    for host, age, answers in data["items"]:
        if (not safe_host(host) or host in hints or type(age) is not int or not 0 <= age < HORIZON
                or not isinstance(answers, list) or not 1 <= len(answers) <= 64):
            raise ValueError("invalid discovery name")
        ips = {}
        for ip, stamp in answers:
            if not safe_ip(ip) or type(stamp) is not int or not 0 <= stamp < HORIZON:
                raise ValueError("invalid discovery address")
            ips[ip] = min(stamp, ips.get(ip, stamp))
        hints[host] = (age, ips)
    return info, hints


def read_state():
    try:
        if private(LAST):
            state = json.loads(LAST.read_bytes())
            check = state.pop("digest")
            if (digest(state) == check and state["schema"] == 2 and isinstance(state["entries"], dict)
                    and len(state["entries"]) <= MAX_ROWS and all(map(safe_host, state["entries"]))):
                return state
    except (ValueError, KeyError, TypeError, AttributeError, OSError):
        pass
    return {}


def wire(state, now):
    """Independent leases. The socket carries neither credentials nor client IDs."""
    rows, expiry = [], 0
    captured = set()
    generation = state.get("discovery")
    if generation is not None and not re.fullmatch("[0-9a-f]{64}", generation):
        raise ValueError("invalid identity")
    for host, entry in sorted(state.get("entries", {}).items()):
        if not 0 <= now-entry["measured"] < LEASE:
            continue
        mode, group = entry["mode"], entry.get("group", "ai")
        good, known, pf = set(entry["good"]), set(entry["known"]), set(entry["pf"])
        capture = pf if mode == group else set()
        captured.update(capture)
        if (not safe_host(host) or not safe_group(group) or mode not in ("direct", group)
                or not 0 < len(good) <= 8 or len(known) > 128 or len(captured) > MAX_CAPTURE
                or not good <= known or not pf < known or not pf or not all(map(safe_ip, known))
                or (not good <= pf if mode == "direct" else not good.isdisjoint(pf))):
            raise ValueError("unsafe projection")
        until = entry["measured"]+LEASE
        rows.append({"host": host, "mode": mode, "group": group, "good": sorted(good),
                     "known": sorted(known), "capture": sorted(capture), "expires": until,
                     "fallback": entry.get("fallback", False)})
        expiry = max(expiry, until)
    payload = {"schema": 2, "discovery": generation, "expires": expiry, "rules": rows}
    if len(rows) > MAX_ROWS or len(encode(payload)) > MAX_WIRE:
        raise ValueError("too many selections")
    return payload


def captures(payload):
    return {ip+"/32" for r in payload["rules"] for ip in r["capture"]}


def acknowledge(payload, install=False):
    sha = digest(payload)
    pid = int(china.CORE_PID.read_text().strip())
    request = b"E"+sha.encode("ascii") if install else b"e"
    if china.core_request(request) != f"{pid} {sha} {len(payload['rules'])}\n".encode("ascii"):
        raise RuntimeError("unconfirmed domain selection")


def replace_pf(helper, expected):
    if helper._active_sources(TABLE) == expected:
        return
    if expected:
        path = WIRE.with_suffix(".table")
        helper.write_atomic(path, "\n".join(sorted(expected))+"\n")
        helper._pf("-t", TABLE, "-T", "replace", "-f", path)
    else:
        helper._pf("-t", TABLE, "-T", "flush")
    if helper._active_sources(TABLE) != expected:
        raise RuntimeError("domain exception readback mismatch")


def activate(helper, payload):
    """Only the daemon's own table is touched. Acknowledge all three participants."""
    target = captures(payload)
    current = helper._active_sources(TABLE)
    # Withdraw stale capture first. Add new interception only after the
    # core recognizes both the site and other names on a shared CDN.
    if current-target:
        replace_pf(helper, current & target)
    helper.write_atomic(WIRE, encode(payload))
    acknowledge(payload, install=True)
    replace_pf(helper, target)
    acknowledge(payload)


def install(helper, state, previous, now):
    """Called under the existing PF lock, after all network work has finished."""
    if len(encode(state)) + 96 > MAX_BYTES:
        raise ValueError("oversize state")
    payload = wire(state, now)
    restore = wire(previous, now)
    try:
        activate(helper, payload)
        helper.write_atomic(LAST, encode({**state, "digest": digest(state)}))
    except (OSError, RuntimeError, ValueError):
        activate(helper, restore)
        raise


def verified(helper, state, now):
    payload = wire(state, now)
    if not private(WIRE) or json.loads(WIRE.read_bytes()) != payload:
        raise RuntimeError("domain map changed")
    acknowledge(payload)
    if helper._active_sources(TABLE) != captures(payload):
        raise RuntimeError("PF selection changed")
    return payload


def report(state, payload):
    """Only public policy examples and opaque labels for observed domains."""
    rows = []
    for rule in payload["rules"]:
        item = state["entries"][rule["host"]]
        public = item.get("origin") == "geosite"
        name = rule["host"] if public else "#" + digest([state.get("config"), rule["host"]])[:10]
        group = rule["group"] if rule["group"] in ("ai", "proxy") else "group"
        mode = "direct" if rule["mode"]=="direct" else group
        metrics = {"direct": item["metrics"]["direct"], group: item["metrics"][rule["group"]]}
        rows.append({"name": name, "mode": mode, "reason": item["reason"], "group": group,
                     "origin": "geosite" if public else "dns", "fallback": rule["fallback"],
                     "measured": item["measured"], "since": item["since"], "expires": rule["expires"],
                     "metrics": metrics, "addresses": item["addresses"],
                     "selected": len(rule["good"]), "captured": len(rule["capture"])})
    rows.sort(key=lambda r: (r["origin"]!="geosite", -r["measured"], r["name"]))
    return {"status": "active" if rows else state.get("reason", "idle"),
            "rows": rows, "checked": state.get("checked", 0),
            "expires": min((r["expires"] for r in rows), default=0), "rounds": ROUNDS,
            "interval": INTERVAL, "dynamic": bool(payload["discovery"]),
            **{k: state.get(k, 0) for k in ("candidates", "mixed", "failures", "seeds", "observed",
                "detected", "pending", "protected", "unbound", "busy", "dropped", "limited", "lastTests")}}
