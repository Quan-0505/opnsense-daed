"""Read-only inspection of the selected DAED routing text.

Match the resident matcher's AND / OR / NOT and first-terminal semantics.
Do not execute a submitted pattern or expand the domain database here.
Unknown predicates never become wildcards. Only numbers and fixed enums
leave this module, never raw names, expressions, addresses or exceptions.
"""
from contextlib import closing
from dataclasses import dataclass
import ipaddress
import re
import sqlite3

MAX_BYTES = 256 * 1024
MAX_RULES = 384
MAX_VALUES = 512
MAX_DETAILS = 48
V4 = 1 << 32
IP_END = V4 + (1 << 128)
# PF hands only TCP/UDP to the TUN. Optional source metadata, unlike L4,
# needs an absent value when taking complements.
LIMITS = {"dip": IP_END, "sip": IP_END + 1, "dport": 65536, "sport": 65537,
          "l4proto": 2, "mac": (1 << 48) + 1, "dscp": 257}
ALIASES = {"ip": "dip", "port": "dport"}
OPAQUE = {"geosite", "geoip", "regex", "ext"}
TOKEN = re.compile(r'''"(?:[^"\\\n]|\\[^\n])*"|'[^'\n]*'|#[^\n]*|->|&&|[(),:{}]|(?:[^\s'"#(),:{}&>\-]|-(?!>))+|\S''')


@dataclass(frozen=True)
class Term:
    name: str
    negative: bool
    values: tuple


@dataclass(frozen=True)
class Rule:
    line: int
    end: int
    terms: tuple
    action: tuple


def _statements(text):
    """Keep physical line numbers even across long lists and comments."""
    pending = []
    depth = 0
    first = end = 0
    for line, row in enumerate(text.split("\n"), 1):
        tokens = [t for t in TOKEN.findall(row) if not t.startswith("#")]
        if not tokens:
            continue
        if pending and depth <= 0 and pending[-1] not in ("&&", "->", ":") and tokens[0] not in ("&&", "->"):
            yield first, end, pending
            pending, depth = [], 0
        if not pending:
            first = line
        end = line
        pending.extend(tokens)
        depth += tokens.count("(") - tokens.count(")")
    if pending:
        yield first, end, pending


def _value(token):
    if token.startswith(("'", '"')):
        if len(token) < 3 or token[0] != token[-1]:
            raise ValueError
        value = token[1:-1]
        if token[0] == '"':
            value = re.sub(r'\\([\\"nrt])', lambda m: {"n": "\n", "r": "\r", "t": "\t"}.get(m[1], m[1]), value)
        return value
    if token in ("(", ")", "&&", "->", "{", "}", ",", ":", "&", ">"):
        raise ValueError
    return token


def _params(tokens):
    if not tokens:
        return ()
    if tokens[0] != "(" or tokens[-1] != ")":
        raise ValueError
    values = []
    start = 1
    for i in range(1, len(tokens)):
        if tokens[i] not in (",", ")"):
            continue
        part = tokens[start:i]
        if len(part) == 3 and part[1] == ":":
            values.append((_value(part[0]), _value(part[2])))
        elif len(part) == 1:
            values.append(("", _value(part[0])))
        elif part or i != len(tokens)-1:
            raise ValueError
        if len(values) > MAX_VALUES or (tokens[i] == ")" and i != len(tokens)-1):
            raise ValueError
        start = i + 1
    return tuple(values)


def _outbound(tokens):
    name = _value(tokens[0])
    must = name.startswith("must_") and name != "must_rules"
    if must:
        name = name[5:]
    if not name or name.startswith("must_") and name != "must_rules":
        raise ValueError
    mark = 0
    for key, value in _params(tokens[1:]):
        if key == "mark":
            mark = int(value, 16 if value.startswith("0x") else 10)
            if not 0 <= mark < V4:
                raise ValueError
        elif not key and value == "must":
            must = True
        else:
            raise ValueError
    return name, must, mark


def _atom(name, key, value):
    if name == "domain":
        key = {"": "suffix", "domain": "suffix", "contains": "keyword"}.get(key, key)
        if key in ("full", "suffix", "keyword"):
            if not value.isascii() or not value.rstrip("."):
                raise ValueError
            return key, value.rstrip(".").lower()
        if key in ("geosite", "regex", "ext"):
            return key, value
    if name in ("dip", "sip") and key in ("geoip", "ext"):
        return key, value
    if key:
        raise ValueError
    if name in ("dip", "sip"):
        network = ipaddress.ip_network(value, strict=False)
        start = int(network.network_address) + (0 if network.version == 4 else V4)
        return "range", (start, start + network.num_addresses)
    if name == "ipversion":
        return "range", {"4": (0, V4), "6": (V4, IP_END)}[value]
    if name in ("sport", "dport"):
        lo, sep, hi = value.partition("-")
        first, last = int(lo), int(hi if sep else lo)
        if not 0 <= first <= last <= 65535:
            raise ValueError
        return "range", (first, last + 1)
    if name == "l4proto":
        return "range", {"tcp": (0, 1), "udp": (1, 2)}[value]
    if name == "mac" and re.fullmatch(r"(?:[0-9A-Fa-f]{1,2}:){5}[0-9A-Fa-f]{1,2}", value):
        mac = int("".join(v.zfill(2) for v in value.split(":")), 16)
        return "range", (mac, mac + 1)
    if name == "pname":
        return "process", value.encode("utf-8")[:16]
    if name == "dscp" and re.fullmatch(r"0|[1-9][0-9]{0,2}", value) and int(value) < 256:
        return "range", (int(value), int(value) + 1)
    raise ValueError


def _term(tokens):
    negative = tokens[0].startswith("!")
    name = tokens[0]
    if negative:
        if name == "!":
            tokens = tokens[1:]
            name = tokens[0]
        else:
            name = name[1:]
    name = ALIASES.get(name, name)
    values = tuple(sorted({_atom(name, key, val) for key, val in _params(tokens[1:])}))
    if not values:
        raise ValueError
    return Term(name, negative, values)


def _parse(first, end, tokens):
    i = tokens.index("->")
    terms = []
    start = 0
    for j in range(i + 1):
        if tokens[j] in ("&&", "->"):
            terms.append(_term(tokens[start:j]))
            start = j + 1
    if not 1 <= len(terms) <= 32 or sum(len(t.values) for t in terms) > MAX_VALUES:
        raise ValueError
    return Rule(first, end, tuple(terms), _outbound(tokens[i+1:]))


def _union(intervals):
    out = []
    for lo, hi in sorted(intervals):
        if out and lo <= out[-1][1]:
            out[-1] = (out[-1][0], max(out[-1][1], hi))
        else:
            out.append((lo, hi))
    return tuple(out)


def _minus(left, right):
    result = []
    j = 0
    for start, end in left:
        while j < len(right) and right[j][1] <= start:
            j += 1
        i = j
        while i < len(right) and right[i][0] < end:
            lo, hi = right[i]
            if start < lo:
                result.append((start, lo))
            start = max(start, hi)
            if start >= end:
                break
            i += 1
        if start < end:
            result.append((start, end))
    return tuple(result)


def _all(name):
    return ((0, LIMITS[name]),)


def _normalize(rule):
    """A product of finite interval unions plus symbolic AND conditions."""
    box, symbolic = {}, []
    for term in rule.terms:
        if any(k != "range" for k, _ in term.values):
            symbolic.append(term)
            continue
        name = "dip" if term.name == "ipversion" else term.name
        intervals = _union(v for _, v in term.values)
        before = box.get(name, _all(name))
        outside = _minus(before, intervals)
        box[name] = outside if term.negative else _minus(before, outside)
    return box, tuple(symbolic)


def _within(left, right):
    """A sufficient implication. Different opaque atoms have unknown overlap."""
    if left == right:
        return True
    a, x = left
    b, y = right
    if a == b == "range":
        return y[0] <= x[0] and x[1] <= y[1]
    if a in ("suffix", "full") and b == "suffix":
        suffix = y.removeprefix(".")
        return x.endswith("." + suffix) or x == suffix and not y.startswith(".")
    if a in ("keyword", "suffix", "full") and b == "keyword":
        return y in x
    return False


def _apart(left, right):
    a, x = left
    b, y = right
    if a == b == "range":
        return x[1] <= y[0] or y[1] <= x[0]
    if a == b == "process":
        return x != y
    if a == "full" and b in ("full", "suffix", "keyword"):
        return not _within(left, right)
    if b == "full" and a in ("suffix", "keyword"):
        return not _within(right, left)
    if a == b == "suffix":
        return not (_within(left, right) or _within(right, left))
    return False


class _Limit(Exception):
    pass


class _Budget:
    """Bound work even for many long lists or fragmented rectangular unions."""
    def __init__(self):
        self.remaining = 1_500_000

    def use(self, count=1):
        self.remaining -= count
        if self.remaining < 0:
            raise _Limit


def _implies(left, right, budget):
    if left.name != right.name:
        return False
    budget.use(len(left.values) * len(right.values))
    if left.negative and not right.negative:
        return False
    if not left.negative and right.negative:
        return all(_apart(a, b) for a in left.values for b in right.values)
    if left.negative:
        left, right = right, left
    return all(any(_within(a, b) for b in right.values) for a in left.values)


def _incompatible(left, right, budget):
    return _implies(left, Term(right.name, not right.negative, right.values), budget)


def _subtract_box(box, obstacle, budget):
    """Remove a whole earlier product. Each residue keeps every other axis."""
    inside, remaining = box.copy(), []
    for axis, intervals in obstacle.items():
        before = inside.get(axis, _all(axis))
        budget.use(1 + len(before) + len(intervals))
        outside = _minus(before, intervals)
        if outside == before:
            return [box], False
        if outside:
            remaining.append({**inside, axis: outside})
            inside[axis] = _minus(before, outside)
    return remaining, True


def _branches(terms):
    # One positive OR at a time is sufficient to prove coverage by multiple
    # earlier rules without unbounded expansion to disjunctive normal form.
    for i, term in enumerate(terms):
        if not term.negative and 1 < len(term.values) <= 128:
            for value in term.values:
                yield terms[:i] + (Term(term.name, False, (value,)),) + terms[i+1:]
            return
    yield terms


def _blockers(box, terms, earlier, budget):
    covered = {}
    complete = True
    for branch in _branches(terms):
        pending = [box]
        for rule, obstacle, required in earlier:
            budget.use(1 + len(branch) * len(required))
            if not all(any(_implies(t, need, budget) for t in branch) for need in required):
                continue
            rest = []
            for chunk in pending:
                budget.use()
                pieces, hit = _subtract_box(chunk, obstacle, budget)
                if hit:
                    covered[rule.line] = rule.action
                rest.extend(pieces)
                if len(rest) > 128:
                    raise _Limit
            pending = rest
            if not pending:
                break
        if pending:
            complete = False
    return covered if complete else {}


def _priority(box, terms, other, required, budget):
    # Hints require at least one shared positive selector. Do not imply a real
    # traffic hit: GeoSite/regex expansion and negative clauses can narrow it.
    common = box.keys() & other.keys()
    for name in common:
        budget.use(len(box[name]) + len(other[name]))
        if _minus(box[name], other[name]) == box[name]:
            return None
    shared = sorted(common)[0] if common else None
    for a in terms:
        for b in required:
            if a.name != b.name:
                continue
            if _incompatible(a, b, budget):
                return None
            if not a.negative and not b.negative:
                budget.use(len(a.values) * len(b.values))
                if any(_within(x, y) or _within(y, x) for x in a.values for y in b.values):
                    shared = a.name
    return shared


def _pf_risk(rule, box, pf, base, named, dns, budget):
    """Only explicit destination IP conditions of non-direct rules.

    This measures an IPv4 intersection, not packet counts or reachability.
    DNS interception precedes that bypass. Never infer a domain's addresses.
    """
    if not pf or rule.action[0] in ("direct", "must_rules"):
        return None
    dest = [t for t in rule.terms if t.name in ("dip", "ipversion")]
    if not any(t.name == "dip" for t in dest):
        return None
    if dns and box.get("dport") == ((53, 54),):
        return None
    ranges = ((0, V4),)
    for term in dest:
        pool = []
        for key, value in term.values:
            if key == "range":
                pool.append(value)
            elif key == "geoip" and value in named and named[value]:
                budget.use(len(named[value]))
                pool.extend(named[value])
            else:
                return None
        budget.use(len(pool) + len(ranges))
        other = _minus(ranges, _union(pool))
        ranges = other if term.negative else _minus(ranges, other)
    budget.use(2 * len(pf) + len(base) + 2 * len(ranges))
    overlap = _minus(ranges, _minus(ranges, pf))
    return sum(b-a for a, b in overlap), sum(b-a for a, b in _minus(overlap, base))


KINDS = ("conflict", "impossible", "duplicate", "bypass", "skipped", "priority", "process", "base")


def analyze(text, *, pf=(), base=(), named=None, dns=True):
    if not isinstance(text, str) or not text.strip() or "\x00" in text or len(text.encode("utf-8")) > MAX_BYTES:
        return {"status": "unavailable"}
    budget = _Budget()
    items = {k: [] for k in KINDS}
    counts = dict.fromkeys(KINDS, 0)
    rules = []
    earlier = []
    checked = symbolic = fallback = source_count = against_pf = 0
    limited = False

    def add(kind, line, end, **info):
        counts[kind] += 1
        if len(items[kind]) < MAX_DETAILS:
            items[kind].append(dict(kind=kind, line=line, end=end, **info))

    for first, end, tokens in _statements(text):
        if tokens in (["routing", "{"], ["}"]):
            continue
        is_fallback = tokens[:2] == ["fallback", ":"]
        if not is_fallback:
            source_count += 1
        if source_count > MAX_RULES:
            limited = True
            continue
        try:
            if is_fallback:
                if fallback or _outbound(tokens[2:])[0] == "must_rules":
                    raise ValueError
                fallback = first
            else:
                rules.append(_parse(first, end, tokens))
        except (IndexError, KeyError, ValueError):
            add("skipped", first, end)

    # The resident optimizer can merge adjacent negated singleton rules.
    # Avoid treating them as independent ORs or as proof for later rules.
    merged = set()
    for a, b in zip(rules, rules[1:]):
        if (len(a.terms) == len(b.terms) == 1 and a.terms[0].negative and b.terms[0].negative
                and a.terms[0].name == b.terms[0].name and a.action == b.action):
            merged.update((a.line, b.line))
    pf, base = _union(pf), _union(base)
    try:
        for rule in rules:
            line, end = rule.line, rule.end
            if line in merged or rule.action[0] == "must_rules":
                add("skipped", line, end)
                continue
            box, terms = _normalize(rule)
            if any(k in OPAQUE for t in terms for k, _ in t.values):
                symbolic += 1
            if any(t.name == "pname" for t in terms):
                add("process", line, end)
            if (any(not v for v in box.values())
                    or any(_incompatible(t, u, budget) for i, t in enumerate(terms) for u in terms[:i])):
                add("impossible", line, end)
                checked += 1
                continue
            hits = _blockers(box, terms, earlier, budget)
            if hits:
                kind = "duplicate" if all(x == rule.action for x in hits.values()) else "conflict"
                add(kind, line, end, before=sorted(hits)[:8], covering=len(hits))
            else:
                for prev, other, required in earlier:
                    if prev.action == rule.action:
                        continue
                    name = _priority(box, terms, other, required, budget)
                    if name:
                        # Do not export variants of private actions, ports or group names.
                        udp443 = (prev.action[0] == "block" and other.get("l4proto") == ((1, 2),)
                                  and other.get("dport") == ((443, 444),))
                        add("priority", line, end, before=[prev.line], axis=name, udp443=udp443)
                risk = _pf_risk(rule, box, pf, base, named or {}, dns, budget)
                if risk is not None:
                    against_pf += 1
                    overlap, added = risk
                    if added or (overlap and any(t.name == "dip" and not t.negative for t in rule.terms)):
                        add("bypass", line, end, addresses=overlap, added=added)
                    elif overlap:
                        # A broad negative match can include local/peer addresses
                        # already bypassed before ChinaRoute was imported.
                        add("base", line, end, addresses=overlap, added=0)
                earlier.append((rule, box, terms))
            checked += 1
    except _Limit:
        limited = True
    rows = [row for bucket in items.values() for row in bucket][:MAX_DETAILS]
    return {"status": "partial" if limited or counts["skipped"] or not fallback else "ok",
            "rules": source_count, "checked": checked, "symbolic": symbolic, "fallback": fallback,
            "counts": counts, "issues": rows, "limited": limited, "pfChecked": against_pf,
            "truncated": sum(counts.values()) - len(rows)}


def selected(path, **kwargs):
    """No database writes, no unselected profiles, no endpoint or log queries."""
    try:
        with closing(sqlite3.connect(path.as_uri() + "?mode=ro", uri=True, timeout=1)) as db:
            rows = db.execute("SELECT CASE WHEN length(CAST(routing AS BLOB)) <= ? THEN routing END "
                              "FROM routings WHERE selected=1 LIMIT 2", (MAX_BYTES,)).fetchall()
        if len(rows) == 1:
            return analyze(rows[0][0], **kwargs)
    except (sqlite3.Error, ValueError, OSError):
        pass
    return {"status": "unavailable"}
