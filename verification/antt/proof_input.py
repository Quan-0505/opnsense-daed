#!/usr/local/bin/python3
"""Export a one-shot private proof input from the gateway, only to a secured pipe.

No routes, names, outbound labels, endpoint lists, subscriptions or queries
are exported. Integers for ChinaRoute intervals still encode addresses: do
not log, commit, publish or give this output to a remote service.
"""
import argparse
from contextlib import closing
import hashlib
import ipaddress
from itertools import islice, product
import json
from pathlib import Path
import sqlite3
import subprocess
import sys


def policy(text, audit):
    """Map predicates to opaque IDs. Provide witnesses, not simulation results."""
    parsed = []
    fallback = 0
    for start, end, tokens in audit._statements(text):
        if tokens in (["routing", "{"], ["}"]):
            continue
        if tokens[:2] == ["fallback", ":"]:
            fallback = start
        else:
            parsed.append(audit._parse(start, end, tokens))
    result = audit.analyze(text)
    if result.get("status") != "ok" or not fallback or result["truncated"] or len(parsed) > 128:
        raise ValueError
    atoms = {}
    rules = []
    for rule in parsed:
        row = []
        for term in rule.terms:
            numbers = []
            for value in term.values:
                key = term.name, value
                numbers.append(atoms.setdefault(key, len(atoms)+1))
            row.append([int(term.negative), numbers])
        rules.append([rule.line, row])
    if len(atoms) > 1024:
        raise ValueError

    def find(*targets):
        groups = [(term.name, term.values) for rule in parsed if rule.line in targets
                  for term in rule.terms if not term.negative]
        for chosen in islice(product(*(v for _, v in groups)), 4096):
            if any(groups[i][0] == groups[j][0] and audit._apart(chosen[i], chosen[j])
                   for i in range(len(groups)) for j in range(i)):
                continue
            enabled = {number for (kind, value), number in atoms.items()
                       if any(kind == groups[i][0] and audit._within(v, value) for i, v in enumerate(chosen))}
            matches = [line for line, terms in rules if all(
                any(n in enabled for n in values) != bool(neg) for neg, values in terms)]
            if matches and matches[0] == targets[0] and set(targets) <= set(matches):
                return sorted(enabled)
        return None

    witnesses = [[line, find(line)] for line, _ in rules]
    pairs = [[row["before"][0], row["line"], find(row["before"][0], row["line"])]
             for row in result["issues"] if row["kind"] == "priority"]
    return dict(rules=rules, fallback=fallback, witnesses=witnesses, pairs=pairs, atoms=len(atoms))


def read_alias():
    return subprocess.run(["/sbin/pfctl", "-t", "ChinaRoute", "-T", "show"],
                          capture_output=True, timeout=10, check=True).stdout


def intervals(rows):
    out = []
    for row in rows:
        if not row.strip() or ":" in row:
            continue
        prefix = ipaddress.IPv4Network(row.strip())
        out.append((int(prefix.network_address), int(prefix.broadcast_address)+1))
    return out


def selected(path):
    with closing(sqlite3.connect(path.as_uri() + "?mode=ro", uri=True, timeout=1)) as db:
        rows = db.execute("SELECT routing FROM routings WHERE selected=1 LIMIT 2").fetchall()
    if len(rows) != 1 or not isinstance(rows[0][0], str):
        raise ValueError
    return rows[0][0]


def collect(lib):
    sys.path.insert(0, str(lib.resolve()))
    import daed_chinaroute as china
    import daed_rule_audit as audit
    path = Path("/usr/local/etc/daed/daed.db")
    snap = china.cached()["current"]
    china.verify_core(snap)
    token = china.core_request(b"?")
    raw = read_alias()
    text = selected(path)
    logic = policy(text, audit)
    packed = china.CORE_FILE.read_bytes()
    if (hashlib.sha256(packed).hexdigest() != snap["id"] or china.core_request(b"?") != token
            or read_alias() != raw or selected(path) != text):
        raise ValueError
    china.verify_core(snap)
    return dict(raw=intervals(raw.decode("ascii").splitlines()),
                packed=intervals(packed.decode("ascii").splitlines()), logic=logic,
                sourceHash=hashlib.sha256(raw).hexdigest(), revision=snap["id"],
                rulesHash=hashlib.sha256(text.encode("utf-8")).hexdigest())


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--lib", type=Path, default=Path("/usr/local/libexec/daed"))
    args = parser.parse_args()
    if sys.stdout.isatty():
        sys.exit("Private proof input requires a restricted pipe.")
    try:
        data = collect(args.lib)
    except Exception:
        sys.exit("No stable source, active matcher or supported rule set.")
    json.dump(data, sys.stdout, separators=(",", ":"))
