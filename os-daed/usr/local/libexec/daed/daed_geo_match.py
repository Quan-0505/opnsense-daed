"""Read only the GeoSite / GeoIP categories used in a saved DAED policy.

Input is untrusted data. Do not evaluate imported regular expressions in a
backtracking matcher. A supported pattern transforms sets of input positions.
Unknown syntax or exhausted bounds produce an incomplete audit.
"""
from bisect import bisect_right
from collections import defaultdict
import hashlib
import ipaddress
import os
import re

from daed_chinaroute import _messages
from daed_rule_audit import _union, V4

MAX_FILE = 128 * 1024 * 1024
MAX_GROUPS = 64


class Incomplete(ValueError):
    """Only a fixed reason, never a pattern, server name or IP address."""


def read_asset(path):
    with path.open("rb") as src:
        size = os.fstat(src.fileno()).st_size
        if not 0 < size <= MAX_FILE:
            raise Incomplete("asset")
        data = src.read(size + 1)
    if len(data) != size:
        raise Incomplete("asset")
    return memoryview(data), hashlib.sha256(data).hexdigest()


def records(raw, needed):
    remaining = set(needed)
    if not remaining or len(remaining) > MAX_GROUPS:
        raise Incomplete("categories")
    for key, row in _messages(raw):
        if key != 1 or not isinstance(row, memoryview):
            continue
        tag = next((bytes(x).decode("ascii").lower() for k, x in _messages(row)
                    if k == 1 and isinstance(x, memoryview)), "")
        if tag in needed:
            if tag not in remaining:
                raise Incomplete("ambiguous")
            remaining.remove(tag)
            yield tag, row
    if remaining:
        raise Incomplete("missing")


# Compile only regular operations with the same meaning on ASCII hostnames in
# the Rust matcher. Never call search() or match() on an imported expression.
def expression(pattern):
    if len(pattern) > 512 or not pattern.isascii():
        raise Incomplete("expression")
    try:
        from re import _parser as p
        parsed = p.parse(pattern, 0)
    except (ImportError, re.error, OverflowError, RecursionError):
        raise Incomplete("expression") from None
    if parsed.state.flags & ~int(re.UNICODE):
        raise Incomplete("expression")
    alphabet = set(range(128))
    classes = {
        p.CATEGORY_DIGIT: set(range(48, 58)),
        p.CATEGORY_WORD: {n for n in alphabet if chr(n).isalnum() or n == 95},
        p.CATEGORY_SPACE: set(b" \t\n\r\f\v"),
    }
    for neg, pos in ((p.CATEGORY_NOT_DIGIT, p.CATEGORY_DIGIT), (p.CATEGORY_NOT_WORD, p.CATEGORY_WORD),
                     (p.CATEGORY_NOT_SPACE, p.CATEGORY_SPACE)):
        classes[neg] = alphabet - classes[pos]

    def chars(parts):
        good = set()
        for kind, v in parts:
            if kind == p.LITERAL and v < 128:
                good.add(v)
            elif kind == p.RANGE and v[1] < 128:
                good.update(range(v[0], v[1]+1))
            elif kind == p.CATEGORY and v in classes:
                good.update(classes[v])
            elif kind != p.NEGATE:
                raise Incomplete("expression")
        return frozenset(alphabet - good if parts[0][0] == p.NEGATE else good)

    def build(parts, depth=0):
        if depth > 12:
            raise Incomplete("expression")
        result = []
        for kind, v in parts:
            if kind == p.LITERAL and v < 128:
                if result and result[-1][0] == "literal":
                    result[-1] = "literal", result[-1][1]+chr(v)
                else:
                    result.append(("literal", chr(v)))
            elif kind == p.IN:
                result.append(("class", chars(v)))
            elif kind == p.ANY:
                result.append(("class", alphabet-{10}))
            elif kind == p.NOT_LITERAL and v < 128:
                result.append(("class", alphabet-{v}))
            elif kind == p.AT and v in (p.AT_BEGINNING, p.AT_END):
                result.append(("anchor", v == p.AT_BEGINNING))
            elif kind == p.BRANCH:
                result.append(("branches", [build(b, depth+1) for b in v[1]]))
            elif kind == p.SUBPATTERN and not (v[1] or v[2]):
                result.extend(build(v[3], depth+1))
            elif kind in (p.MAX_REPEAT, p.MIN_REPEAT) and v[0] <= 253:
                result.append(("repeat", (v[0], min(254, v[1]), build(v[2], depth+1))))
            else:
                raise Incomplete("expression")
        return result

    plan = build(parsed)
    must = max((v for op, v in plan if op == "literal"), key=len, default="")
    return must, plan


def accepts(plan, name, budget):
    """Regular-language search. Collapse paths reaching the same position."""
    end = len(name)

    def visit(steps, positions):
        for kind, what in steps:
            if not positions:
                return set()
            budget[0] -= 1 + len(positions)
            if budget[0] < 0:
                raise Incomplete("limit")
            if kind == "literal":
                positions = {i+len(what) for i in positions if name.startswith(what, i)}
            elif kind == "class":
                positions = {i+1 for i in positions if i < end and ord(name[i]) in what}
            elif kind == "anchor":
                positions = positions & {0 if what else end}
            elif kind == "branches":
                positions = set().union(*(visit(b, positions) for b in what))
            else:
                low, high, sub = what
                out = set() if low else set(positions)
                for n in range(1, high+1):
                    nxt = visit(sub, positions)
                    if not nxt:
                        break
                    if n >= low or nxt == positions:
                        out.update(nxt)
                    if nxt == positions:
                        break
                    positions = nxt
                positions = out
        return positions

    return bool(visit(plan, set(range(end+1))))


def suffixes(name):
    yield name
    while "." in name:
        i = name.index(".")
        yield name[i:]
        name = name[i+1:]
        yield name


class Sites:
    """Use one bit per requested category. No regular expression runs on logs."""
    def __init__(self, path, tags, regex=()):
        self.full, self.ends = {}, {}
        self.other = []
        self.budget = [4_000_000]
        self.patterns = self.expressions = 0
        self.keys = {key: 1 << i for i, key in enumerate(sorted(tags))}
        self.digest = ""
        if len(tags) > MAX_GROUPS or len(regex) > 128:
            raise Incomplete("limit")
        by_code = defaultdict(list)
        for key, bit in self.keys.items():
            code, _, attr = key.lower().partition("@")
            by_code[code].append((attr, bit))
        if tags:
            raw, self.digest = read_asset(path)
            for code, entry in records(raw, by_code):
                targets = by_code[code]
                attrs_needed = any(attr for attr, _ in targets)
                found = 0
                for field, record in _messages(entry):
                    if field != 2:
                        continue
                    typ, text, attrs = 0, "", set()
                    for k, item in _messages(record):
                        if k == 1:
                            typ = item
                        elif k == 2 and isinstance(item, memoryview):
                            text = bytes(item).decode("utf-8")
                        elif k == 3 and attrs_needed:
                            attrs.update(bytes(x).decode("utf-8").lower() for j, x in _messages(item)
                                         if j == 1 and isinstance(x, memoryview))
                    if not text or len(text) > 1024:
                        raise Incomplete("asset")
                    mask = sum(b for attr, b in targets if not attr or attr in attrs)
                    if not mask:
                        continue
                    found |= mask
                    self.patterns += 1
                    if self.patterns > 650000:
                        raise Incomplete("limit")
                    if typ == 1:
                        self.add_expression(text, mask)
                    else:
                        text = text.rstrip(".").lower()
                        if not text:
                            raise Incomplete("asset")
                        if typ in (2, 3):
                            table = self.ends if typ == 2 else self.full
                            table[text] = table.get(text, 0) | mask
                        elif typ == 0:
                            self.other.append((text, None, mask))
                        else:
                            raise Incomplete("asset")
                if found != sum(b for _, b in targets):
                    raise Incomplete("empty")
        for i, text in enumerate(sorted(regex), len(tags)):
            self.keys[("regex", text)] = 1 << i
            self.add_expression(text, 1 << i)
        if len(self.other) > 1024:
            raise Incomplete("limit")

    def add_expression(self, text, bit):
        self.expressions += 1
        if self.expressions > 256:
            raise Incomplete("limit")
        self.other.append((*expression(text), bit))

    def mask(self, name):
        if not name or not name.isascii() or len(name) > 253:
            raise Incomplete("domain")
        result = self.full.get(name, 0)
        for tail in suffixes(name):
            result |= self.ends.get(tail, 0)
        for part, plan, bit in self.other:
            if bit & result != bit and part in name and (plan is None or accepts(plan, name, self.budget)):
                result |= bit
        return result


def geo_ranges(path, tags, china4):
    """Substitute only the IPv4 part of cn, preserving all other categories."""
    if not tags:
        return {}, ""
    raw, digest = read_asset(path)
    result = {}
    for code, entry in records(raw, tags):
        spans = []
        for field, record in _messages(entry):
            if field == 3 and record:
                raise Incomplete("inverse")
            if field != 2:
                continue
            item = dict(_messages(record))
            addr = item.get(1)
            if not isinstance(addr, memoryview) or len(addr) not in (4, 16):
                raise Incomplete("asset")
            size = len(addr) * 8
            width = item.get(2, 0)
            if not isinstance(width, int) or not 0 <= width <= size:
                raise Incomplete("asset")
            if code == "cn" and size == 32 and china4 is not None:
                continue
            block = 1 << (size-width)
            start = (int.from_bytes(addr, "big") // block) * block + (V4 if size == 128 else 0)
            spans.append((start, start+block))
            if len(spans) > 220000:
                raise Incomplete("limit")
        if code == "cn" and china4 is not None:
            spans.extend(china4)
        if not spans:
            raise Incomplete("empty")
        result[code] = _union(spans)
    return result, digest


class Partition:
    """Partition IPv4 by a vector of predicates, always covering [0, 2**32)."""
    def __init__(self, flags):
        if len(flags) > 256:
            raise Incomplete("limit")
        events, slots = {}, {}
        count = 0
        for index, (key, ranges) in enumerate(flags.items()):
            bit = slots[key] = 1 << index
            count += len(ranges)
            if count > 280000:
                raise Incomplete("limit")
            for low, high in _union(ranges):
                if low >= V4:
                    continue
                if not 0 <= low < high <= V4 + (1 << 128):
                    raise Incomplete("asset")
                # The integer encoding places :: just after the last IPv4.
                # A union can span the family boundary. Retain only its v4 part.
                high = min(high, V4)
                for point in (low, high):
                    events[point] = events.get(point, 0) ^ bit
        self.slots, self.bounds, self.masks = slots, [], []
        self.sizes = defaultdict(int)
        prev = current = 0
        for pos in sorted(set(events) | {0, V4}):
            if pos > prev:
                self.sizes[current] += pos-prev
            current ^= events.get(pos, 0)
            self.bounds.append(pos)
            self.masks.append(current)
            prev = pos
        if current or sum(self.sizes.values()) != V4:
            raise Incomplete("partition")

    def at(self, ip):
        number = int(ipaddress.IPv4Address(ip))
        return self.masks[bisect_right(self.bounds, number)-1]
