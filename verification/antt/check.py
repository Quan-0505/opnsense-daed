#!/usr/bin/env python3
"""Fresh elaboration and independent double recheck. Keep certificates private."""
import argparse
from collections import Counter
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import subprocess
import time

if __package__:
    from .generate import generate
else:
    from generate import generate


def required(value, reason):
    if not value:
        raise RuntimeError(reason)


def check_rendered(data, folder, result):
    """Account for the emitted certificates independently of the grouping code."""
    sides = {"origin": Counter(map(tuple, data["raw"])), "packed": Counter(map(tuple, data["packed"]))}
    ids = {"origin": [], "packed": [], "theorem": []}
    for part in range(result["parts"]):
        block = (folder / f"set{part:03}/src/Input.antt").read_text(encoding="utf-8")
        for line in block.splitlines():
            row = re.fullmatch(r"(origin|packed)(\d+) = (.+)", line)
            if row:
                side, index, body = row.groups()
                ids[side].append(int(index))
                leaves = re.findall(r"\((?:leaf|extra) (\d+) (\d+)\)", body)
                required(leaves, "empty certificate")
                sides[side].subtract((int(a), int(b)) for a, b in leaves)
            claim = re.fullmatch(r"pub verified(\d+) : Same origin\1 packed\1", line)
            if claim:
                ids["theorem"].append(int(claim[1]))
    for indices in ids.values():
        required(indices == list(range(result["runs"])), "missing or mismatched certificate")
    for counts in sides.values():
        required(not any(counts.values()), "emitted address inputs differ")
    cases = (folder / "routes/src/Cases.antt").read_text(encoding="utf-8")
    targets = data["logic"]["witnesses"]
    pairs = data["logic"]["pairs"]
    winners = [(int(i), int(line)) for i, line in re.findall(
        r"^pub winner(\d+) : first witness\1 ≡ (\d+)$", cases, re.M)]
    overlaps = [(int(i), int(line)) for i, line in re.findall(
        r"^pub overlap(\d+) : rule(\d+) witness\1 ≡ true$", cases, re.M)]
    required(winners == list(enumerate([x[0] for x in targets + pairs])), "missing winner")
    required(overlaps == list(enumerate([x[1] for x in pairs], len(targets))), "missing overlap")


def fingerprints(folder):
    return {str(p.relative_to(folder)): sha256(p.read_bytes()).hexdigest()
            for p in sorted(folder.glob("*/src/*.antt")) + sorted(folder.glob("*/antt-project.json"))}


def execute(root, name, args, cache):
    result = subprocess.run(list(map(str, args)), stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                            env={**os.environ, "LANG": "C.UTF-8", "ANTT_CACHE_DIR": str(cache)}, timeout=350)
    (root / (name + ".log")).write_bytes(result.stdout)
    return result.returncode, result.stdout.decode("utf-8", "replace")


def run(source, folder, upstream, bin_dir, batch):
    os.umask(0o077)
    started = time.monotonic()
    folder = folder.resolve()
    source, upstream, bin_dir = source.resolve(), upstream.resolve(), bin_dir.resolve()
    original = source.read_bytes()
    data = json.loads(original)
    result = generate(data, folder, upstream / "antt/lib", batch)
    required(len(result["hashes"]) == 3, "fingerprint missing")
    check_rendered(data, folder, result)
    rendered = fingerprints(folder)
    result["rendered"] = sha256(json.dumps(rendered, sort_keys=True).encode()).hexdigest()
    here = Path(__file__).resolve().parent
    result["model"] = {p.name: sha256(p.read_bytes()).hexdigest() for p in sorted((here/"src").glob("*.antt"))}
    print("inputs", result["source"], result["packed"], result["runs"], result["parts"], flush=True)
    result["tool"] = {name: sha256((bin_dir/name).read_bytes()).hexdigest() for name in ("antt", "antt-core")}
    result["input"] = sha256(original).hexdigest()
    repo_id = subprocess.check_output(["git", "-C", upstream, "rev-parse", "HEAD"]).decode().strip()
    result["repository"] = repo_id
    common = ["--allow-native-ext", "nat", "-j", "2", "--process-memory", "3300MiB",
              "--memory-limit", "1550MiB"]
    negative = {"rejectHole": "bad", "rejectMissing": "verified0", "rejectShifted": "verified0",
                "rejectWrongWinner": "winner0"}
    totals, seen = {}, []
    parts = ["routes"] + [f"set{i:03}" for i in range(result["parts"])]
    for name in list(negative) + parts:
        root = folder / name
        cache = root / "cold"
        cache.mkdir(mode=0o700)
        code, msg = execute(root, "elaboration", [bin_dir/"antt", "check", *common, root/"src"], cache)
        if name in negative:
            required(code == 1 and "TypeMismatch" in msg and
                     ("in " + chr(96) + negative[name] + chr(96)) in msg and
                     "1 rejected, 0 with holes" in msg, "unexpected negative control verdict for " + name)
            print(name, "rejected as intended", flush=True)
            continue
        required(code == 0 and "0 not," in msg and "0 rejected, 0 with holes" in msg and
                 "ON TRUST" not in msg and "unchanged since" not in msg, "unaccepted input " + name)
        if name == "routes":
            expected = 1 + 3 * (result["winners"] + result["overlaps"])
            required(f"Cases.antt: {expected} declaration(s) admitted, 0 rejected" in msg, "incomplete rules")
        else:
            file = (root/"src/Input.antt").read_text(encoding="utf-8")
            claims = [int(i) for i in re.findall(r"^pub verified([0-9]+) : Same ", file, re.M)]
            required(f"Input.antt: {3*len(claims)} declaration(s) admitted, 0 rejected" in msg, "incomplete module")
            seen.extend(claims)
        code, report = execute(root, "kernel", [bin_dir/"antt-core", "--kernel", "both", *common, cache], cache)
        required(code == 0 and report.rstrip().endswith("passed") and "kernel: new" in report and
                 "kernel: proved" in report and report.count("0 files with statements alone") == 2,
                 "core check failed " + name)
        totals[name] = int(re.search(r"checked: (\d+) items", report)[1])
        print(name, "both kernels passed", len(seen), "/", result["runs"], flush=True)
    required(seen == list(range(result["runs"])), "missing theorem")
    required(sha256(source.read_bytes()).hexdigest() == result["input"], "input changed")
    required(fingerprints(folder) == rendered, "proof files changed")
    result.update(runs_checked=len(seen), kernels=["new","proved"], negative=list(negative),
                  verified_modules=len(totals), seconds=round(time.monotonic()-started, 3))
    (folder/"summary.json").write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    return result


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    for name in ("input", "output", "upstream", "binaries"):
        parser.add_argument(name, type=Path)
    parser.add_argument("--batch", type=int, default=1600)
    args = parser.parse_args()
    summary = run(args.input, args.output, args.upstream, args.binaries, args.batch)
    print("all inputs accepted and negative controls rejected", summary["seconds"])
