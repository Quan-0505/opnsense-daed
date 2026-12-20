#!/usr/bin/env python3
"""Recheck anonymized IPv4 DNS, routing and PF decisions in two AnTT kernels."""
import argparse
from collections import Counter
from hashlib import sha256
from itertools import product
import json
import os
from pathlib import Path
import re
import subprocess
import time

if __package__:
    from .check import execute, fingerprints, required
    from .generate import make_project
else:
    from check import execute, fingerprints, required
    from generate import make_project

VERSION = 6
SITES = 14
ROLES = ("direct", "block", "proxy", "ai", "tg", "group", "pf")
PROTOCOLS = ("tcp", "udp")
BOOL = ("false", "true")
PRELUDE = """from daed.Policy use choose
from Prim.Native.Nat use ℕ
from std.Bool use Bool, true, false, ◌&&◌
from std.Path use refl, ◌≡◌

-- 0 outside managed sources, 1 captured DNS, 2 PF bypass, >=3 core result.
abbrev pub gate : Bool → Bool → Bool → Bool → ℕ → ℕ
gate managed port53 capture pf route =
    choose managed (choose (port53 && capture) 1 (choose pf 2 route)) 0

pub excluded : (d e p : Bool) (r : ℕ) → gate false d e p r ≡ 0
excluded d e p r = refl

pub dnsFirst : (p : Bool) (r : ℕ) → gate true true true p r ≡ 1
dnsFirst p r = refl

pub pfFirst : (e : Bool) (r : ℕ) → gate true false e true r ≡ 2
pfFirst e r = refl

pub reachesCore : (e : Bool) (r : ℕ) → gate true false e false r ≡ r
reachesCore e r = refl

-- All arguments are facts about a single validated, managed 443 flow.
-- An exact name and its original group are required, or a second match
-- that removed only the automatic CN prefix and confirmed the target.
abbrev pub selected : Bool → Bool → Bool → Bool → Bool → Bool → Bool → ℕ → ℕ → ℕ
selected pf focus exact known direct other rescued raw group =
    choose focus (choose (rescued && known) group
        (choose (exact && known) (choose direct 3 raw) (choose other 3 raw)))
        (gate true false true pf (choose (exact && known && direct) 3 raw))

pub directCached : selected false false true true true true false 6 6 ≡ 3
directCached = refl

pub aiCached : selected true true true true false true false 6 6 ≡ 6
aiCached = refl

pub neighbor : selected true true true false false true false 6 6 ≡ 3
neighbor = refl

pub block : (s : Bool) → selected false false false s true false false 4 5 ≡ 4
block s = refl

pub proxyCached : selected true true false true false false true 3 5 ≡ 5
proxyCached = refl

pub wrongGroup : selected false false false true true true false 5 6 ≡ 5
wrongGroup = refl

pub noRescue : (g : ℕ) → selected true true false false false false true 3 g ≡ 3
noRescue g = refl

"""
NEGATIVE = {
    "badShared": ("selected true true true false false true false 6 6", 6),
    "badCached": ("selected false false true true true true false 6 6", 6),
    "badFallback": ("selected true true false true false false true 3 5", 3),
    "badGroup": ("selected false false false true true true false 5 6", 3),
    "badPF": ("gate true true true true 4", 2),
    "badSource": ("gate false false true false 6", 6),
    "badWinner": ("choose true 1 (choose true 2 0)", 2),
    "badRoute": ("gate true false true true 6", 6),
}


def digest(obj):
    return sha256(json.dumps(obj, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def account(receipt):
    """Bind every pair of protocol traces to its per-site totals before deduplication."""
    required(receipt["version"] == VERSION and receipt["requests"] == SITES*4 and
             receipt["clients"] == 2 and len(receipt["detail"]) == SITES, "wrong matrix")
    required(re.fullmatch("[a-f0-9]{64}", receipt["key"]), "missing policy identifier")
    body = {k: v for k, v in receipt.items() if k not in ("digest", "cases")}
    required(digest(body) == receipt["digest"], "receipt checksum mismatch")
    records = receipt["cases"]
    required(0 < len(records) == 2 * receipt["totals"]["answers"] <= SITES*512, "incomplete traces")
    observed = [Counter() for _ in range(SITES)]
    signatures, widths, actions = Counter(), {}, {}
    paths, selections = Counter(), {}
    for i, row in enumerate(records):
        required(len(row) == 20, "trace shape")
        request, req, response, resp, route, hit, pf, action, path, site, udp, cn, base, line, mode, known, focus, group, exact, rescue = row
        for j, (bits, pos) in enumerate(((request, req), (response, resp), (route, hit))):
            required(isinstance(bits, list) and 0 < len(bits) <= 512 and bits[-1] == 1 and
                     all(type(b) is int and b in (0, 1) for b in bits) and
                     type(pos) is int and 0 <= pos < len(bits) and
                     widths.setdefault(j, len(bits)) == len(bits), "invalid match vector")
        required(all(type(n) is int for n in row[6:]) and 0 <= site < SITES and
                 0 <= action < 6 and 0 <= path < 7 and udp == i % 2 and
                 {pf, cn, base, known, focus, exact, rescue} <= {0, 1} and line > 0 and mode in (0, 1, 2) and
                 ((not mode and not group) or (mode and group in (2, 3, 5))) and
                 selections.setdefault(site, (mode, group)) == (mode, group) and
                 (not exact or (group and action == group)) and
                 (group == 5 or exact == int(bool(group and action == group))) and
                 (not rescue or (focus and known and mode == 2 and action == 0)) and (not known or (mode and not base)) and
                 (not focus or (pf and cn and not base)) and
                 actions.setdefault(hit, (action, line)) == (action, line),
                 "invalid trace fields")
        if udp:
            tcp = records[i-1]
            required(all(tcp[x] == row[x] for x in (0, 1, 2, 3, 6, 9, 11, 12, 14, 15, 16, 17)), "unpaired traces")
        bypass = int(pf and not focus)
        eligible = exact and known
        effective = group if rescue else 0 if ((eligible and mode == 1) or
                          (not eligible and focus and action > 1)) else action
        required(path == (6 if bypass else effective), "different effective path")
        if mode:
            required((mode == 1 and path in (0, 6)) or (mode == 2 and path == group) or
                     (udp and action == path == 1),
                     "measured domain has divergent exits")
        paths[site, udp, line, effective, bypass] += 1
        record = observed[site]
        if not udp:
            record.update(answers=1, cn=cn, base=base, bypass=bypass)
        proto = PROTOCOLS[udp]
        record[proto+"_"+ROLES[path]] += 1
        record[proto+"Bypass"] += int(bypass and effective != 0)
        signatures[(tuple(request), req, tuple(response), resp, tuple(route), hit, pf, action, path, mode, known, focus, group, exact, rescue)] += 1
    required(receipt["paths"] == [[*k, n] for k, n in sorted(paths.items())], "wrong route line counts")
    totals = Counter()
    for sample, trace in zip(receipt["detail"], observed):
        required(sample.get("requests") == 4 and sample.get("answers", 0) >= 4 and
                 not any(sample.get(k) for k in ("nonPublic", "redirect", "rejected")),
                 "incomplete or unexpected DNS chain")
        compare = {k: v for k, v in sample.items() if k not in ("unique", "uniquePF", "uniqueCN", "requests")}
        required(Counter(compare) == trace, "trace and sample diverge")
        totals.update(sample)
    required(Counter(receipt["totals"]) == totals and sum(signatures.values()) == len(records),
             "trace accounting failed")
    required(len(signatures) * sum(widths.values()) <= 24000, "proof budget exceeded")
    return signatures


def claim(name, expr, value):
    return f"pub {name} : {expr} ≡ {value}\n{name} = refl\n\n"


def first(bits):
    term = "0"
    for i in reversed(range(len(bits))):
        term = f"choose {BOOL[bits[i]]} {i+1} ({term})"
    return term


def render(signatures):
    parts = [PRELUDE]
    for i, (managed, dns, capture, pf) in enumerate(product(range(2), repeat=4)):
        value = 0 if not managed else 1 if dns and capture else 2 if pf else 7
        term = "gate " + " ".join(BOOL[n] for n in (managed, dns, capture, pf)) + " 7"
        parts.append(claim("table"+str(i), term, value))
    for i, signature in enumerate(sorted(signatures)):
        request, req, response, resp, route, hit, pf, action, path, mode, known, focus, group, exact, rescue = signature
        for label, bits, winner in (("request", request, req), ("response", response, resp),
                                    ("route", route, hit)):
            parts.append(claim(label+str(i), first(bits), winner+1))
        facts = (pf, focus, exact, known, mode == 1, action > 1, rescue)
        term = "selected " + " ".join(BOOL[f] for f in facts) + f" {action+3} {group+3}"
        parts.append(claim("path"+str(i), term, 2 if path == 6 else path+3))
    return "".join(parts)


def run(source, folder, upstream, binaries):
    os.umask(0o077)
    started = time.monotonic()
    folder, upstream, binaries = map(Path.resolve, (folder, upstream, binaries))
    raw = source.read_bytes()
    required(len(raw) <= 8 * 1024 * 1024, "receipt too large")
    data = json.loads(raw)
    signatures = account(data)
    folder.mkdir(mode=0o700, exist_ok=False)
    lib = upstream/"antt/lib"
    for name, control in NEGATIVE.items():
        make_project(folder/name, lib, {"Trace": PRELUDE + claim(name, *control)})
    generated = render(signatures)
    make_project(folder/"verify", lib, {"Trace": generated})
    hashes = fingerprints(folder)
    tool = {name: sha256((binaries/name).read_bytes()).hexdigest() for name in ("antt", "antt-core")}
    rev = subprocess.check_output(["git", "-C", upstream, "rev-parse", "HEAD"]).decode().strip()
    common = ["--allow-native-ext", "nat", "-j", "2", "--process-memory", "3300MiB",
              "--memory-limit", "1550MiB"]
    expected = 13 + 16 + 4 * len(signatures)
    required(len(re.findall(r"^pub \w+ : ", generated, re.M)) == expected-2, "missing claims")
    for name in [*NEGATIVE, "verify"]:
        root = folder/name
        cache = root/"cold"
        cache.mkdir(mode=0o700)
        code, msg = execute(root, "elaboration", [binaries/"antt", "check", *common, root/"src"], cache)
        if name in NEGATIVE:
            required(code == 1 and "TypeMismatch" in msg and
                     "in "+chr(96)+name+chr(96) in msg and "1 rejected, 0 with holes" in msg,
                     "unexpected negative verdict for "+name)
            print(name, "rejected", flush=True)
            continue
        required(code == 0 and "0 not," in msg and "0 rejected, 0 with holes" in msg and
                 "ON TRUST" not in msg and "unchanged since" not in msg and
                 f"Trace.antt: {expected} declaration(s) admitted, 0 rejected" in msg,
                 "missing or unaccepted trace proof")
        code, report = execute(root, "kernel", [binaries/"antt-core", "--kernel", "both", *common, cache], cache)
        required(code == 0 and report.rstrip().endswith("passed") and "kernel: new" in report and
                 "kernel: proved" in report and report.count("0 files with statements alone") == 2,
                 "independent recheck failed")
    required(source.read_bytes() == raw and fingerprints(folder) == hashes, "inputs changed")
    result = dict(repository=rev, tool=tool, input=sha256(raw).hexdigest(), receipt=data["digest"],
                  rendered=digest(hashes), traces=len(data["cases"]), signatures=len(signatures),
                  requests=data["requests"], clients=data["clients"], answers=data["totals"]["answers"],
                  verified=expected-2, universal=6, examples=5, truthTable=16, kernels=["new", "proved"],
                  negative=list(NEGATIVE), seconds=round(time.monotonic()-started, 3))
    (folder/"summary.json").write_text(json.dumps(result, indent=2)+"\n", encoding="utf-8")
    return result


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for label in ("input", "output", "upstream", "binaries"):
        parser.add_argument(label, type=Path)
    opts = parser.parse_args()
    report = run(opts.input, opts.output, opts.upstream, opts.binaries)
    print(report["traces"], "traces", report["verified"], "claims", report["seconds"], "seconds")
