#!/usr/bin/env python3
"""Generate closed AnTT claims from a trusted local proof_input.py snapshot.

Only integers are rendered. A witness is just a proposed proof. Invalid joins,
different endpoints and wrong routing winners must fail in AnTT. The compiler
host is private. Generated inputs, terms and caches contain address ranges.
"""
import argparse
from collections import Counter
import json
import os
from pathlib import Path
import re
import shutil

HEADER = """from daed.Model use Region, Same, equivalent, leaf, join, extra, scatter, keep
from native.Bridge use IsLe
from std.Path use refl
"""
POLICY = """from daed.Policy use choose, same_tag
from Prim.Native.Nat use ℕ
from std.Bool use Bool, true, false, not, ◌&&◌, ◌||◌
from std.Path use refl, ◌≡◌
"""


def tree(values, combine):
    if len(values) == 1:
        return values[0]
    mid = len(values) // 2
    return combine(tree(values[:mid], combine), tree(values[mid:], combine))


def runs(rows):
    groups = []
    end = -1
    for lo, hi in sorted(rows, key=lambda p: (p[0], -p[1])):
        if not all(type(n) is int for n in (lo, hi)) or not (0 <= lo < hi <= 2**32):
            raise ValueError("interval")
        if end < lo:
            groups.append(([], []))
        # All retained chain ends strictly increase, so subtrees are also
        # contiguous. Subsumed leaves get a separate bounding proof.
        chain, contained = groups[-1]
        (contained if hi <= end else chain).append((lo, hi))
        end = max(hi, end)
    if not groups or Counter(map(tuple, rows)) != Counter(p for g in groups for s in g for p in s):
        raise ValueError("input accounting")
    return groups


def expression(group):
    chain, contained = group
    full = tree([f"(leaf {x} {y})" for x, y in chain], lambda a, b: f"(join {a} {b} tt tt)")
    if contained:
        sub = tree([f"(extra {x} {y})" for x, y in contained], lambda a, b: f"(scatter {a} {b})")
        full = f"(keep {full} {sub} tt tt)"
    return full


def table_blocks(raw, packed, batch):
    left, right = runs(raw), runs(packed)
    if len(left) != len(right):
        raise ValueError("unpaired runs")
    text, leaves = [], 0
    for i, (a, b) in enumerate(zip(left, right, strict=True)):
        if leaves >= batch:
            yield HEADER + "".join(text)
            text, leaves = [], 0
        leaves += sum(map(len, a)) + sum(map(len, b))
        text.append(f"""
abbrev pub origin{i} : Region
unfolding IsLe
origin{i} = {expression(a)}

abbrev pub packed{i} : Region
unfolding IsLe
packed{i} = {expression(b)}

pub verified{i} : Same origin{i} packed{i}
unfolding origin{i} packed{i}
verified{i} = equivalent origin{i} packed{i} refl refl
""")
    if text:
        yield HEADER + "".join(text)


def routing(logic, *, wrong=False):
    """Certify which rule wins for each supplied abstract Boolean valuation."""
    def num(i):
        if type(i) is not int or not 0 < i <= 262144:
            raise ValueError("selector")
        return str(i)

    # A well-typed proof of a subset of the rules would be misleading.
    lines = [line for line, _ in logic["rules"]]
    if not lines or lines != sorted(set(lines)) or logic["fallback"] in lines:
        raise ValueError("ambiguous order")
    if [line for line, _ in logic["witnesses"]] != lines:
        raise ValueError("missing or duplicate rule witness")
    if any(a not in lines or b not in lines or a >= b for a, b, _ in logic["pairs"]):
        raise ValueError("bad priority order")
    keys = {i for _, terms in logic["rules"] for _, ids in terms for i in ids}
    if not 0 < logic["atoms"] <= 1024 or keys != set(range(1, logic["atoms"] + 1)):
        raise ValueError("bad condition index")

    def condition(term):
        negative, ids = term
        if type(negative) is not int or negative not in (0, 1) or not ids:
            raise ValueError("bad condition")
        pred = tree(["m " + num(i) for i in ids], lambda a, b: f"({a} || {b})")
        return "not (" + pred + ")" if negative else "(" + pred + ")"

    text = [POLICY]
    rest = num(logic["fallback"])
    for row, terms in reversed(logic["rules"]):
        idx = num(row)
        if not terms:
            raise ValueError("empty rule")
        pred = tree(list(map(condition, terms)), lambda a, b: f"({a} && {b})")
        text.append(f"\nabbrev rule{idx} : (ℕ → Bool) → Bool\nrule{idx} m = {pred}\n")
        rest = f"(choose (rule{idx} m) {idx} {rest})"
    text.append(f"\nabbrev first : (ℕ → Bool) → ℕ\nfirst m = {rest}\n")
    cases = [(a, None, v) for a, v in logic["witnesses"]] + logic["pairs"]
    checked = 0
    for i, (win, later, vals) in enumerate(cases):
        if vals is None:
            continue
        if not set(vals).issubset(keys):
            raise ValueError("unknown witness condition")
        checked += 1
        expr = tree([f"same_tag n {num(n)}" for n in vals], lambda a, b: f"({a} || {b})") if vals else "false"
        expected = num(logic["fallback"]) if wrong and i == 0 else num(win)
        text.append(f"""
abbrev witness{i} : ℕ → Bool
witness{i} n = {expr}

pub winner{i} : first witness{i} ≡ {expected}
winner{i} = refl
""")
        if later is not None:
            text.append(f"""
pub overlap{i} : rule{num(later)} witness{i} ≡ true
overlap{i} = refl
""")
    if checked != len(cases) or checked == 0:
        raise ValueError("not every abstract case has a witness")
    if not any(vals == [] for _, _, vals in cases):
        text[0] = text[0].replace('true, false, not', 'true, not')
    return "".join(text)


def make_project(folder, lib, modules):
    folder.mkdir(mode=0o700, parents=True, exist_ok=False)
    (folder / "src").mkdir(mode=0o700)
    mounts = {"std": os.path.relpath(lib, folder), "native": os.path.relpath(lib/"native", folder)}
    spec = {"name": "daed", "native-extensions": ["nat"], "mounts": mounts}
    (folder / "antt-project.json").write_text(json.dumps(spec), encoding="utf-8")
    here = Path(__file__).resolve().parent / "src"
    for name in ("Model", "Policy"):
        shutil.copyfile(here / (name + ".antt"), folder / "src" / (name + ".antt"))
    (folder / "src/Lib.antt").write_text("mod Model\nmod Policy\n" +
                                        "".join("mod " + k + "\n" for k in modules), encoding="utf-8")
    for name, block in modules.items():
        (folder / "src" / (name + ".antt")).write_text(block, encoding="utf-8")


def generate(data, dest, lib, batch):
    dest.mkdir(mode=0o700, parents=False, exist_ok=False)
    raw, packed = data["raw"], data["packed"]
    logic = data["logic"]
    chunks = list(table_blocks(raw, packed, batch))
    for index, block in enumerate(chunks):
        make_project(dest / f"set{index:03}", lib, {"Input": block})
    make_project(dest / "routes", lib, {"Cases": routing(logic)})
    # The changes below are deliberately incorrect. The shifted range has
    # unchanged size, the missing range loses one address and the join has a hole.
    bad = {
        "Missing": next(table_blocks([[0, 4]], [[0, 3]], 64)),
        "Shifted": next(table_blocks([[0, 2]], [[1, 3]], 64)),
        "Hole": HEADER + "\nabbrev bad : Region\nunfolding IsLe\nbad = join (leaf 0 2) (leaf 3 4) tt tt\n",
        "WrongWinner": routing(logic, wrong=True),
    }
    for label, body in bad.items():
        make_project(dest / ("reject" + label), lib, {"Bad": body})
    return {"source": len(raw), "packed": len(packed), "runs": len(runs(raw)), "parts": len(chunks),
            "winners": len(logic["witnesses"]), "overlaps": len(logic["pairs"]),
            "hashes": {k: data[k] for k in ("sourceHash", "revision", "rulesHash")
                       if re.fullmatch("[0-9a-f]{64}", data[k])}}


if __name__ == "__main__":
    os.umask(0o077)
    parser = argparse.ArgumentParser()
    parser.add_argument("input", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("lib", type=Path)
    parser.add_argument("--batch", type=int, default=1600)
    args = parser.parse_args()
    print(json.dumps(generate(json.loads(args.input.read_bytes()), args.output, args.lib, args.batch)))
