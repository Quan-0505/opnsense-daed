"""Independent IPv4 set check for the ChinaRoute import boundary.

The importer uses inet_pton + merged intervals + greedy CIDR packing.
Here the standard library reparses the serialized inputs. Each endpoint adds
or removes a membership. Between two adjacent endpoints all predicates are
constant, including outside the first/last network. Compare every such span,
not just the size of each union. Never materialize one entry per address.
"""
from ipaddress import IPv4Network

SPACE = 1 << 32


def compare(source, actual, *, base=(), keep=(), protect_all=False):
    """Compare actual to base OR (source AND NOT keep), including overlaps.

    With just two arguments this compares two ordinary CIDR unions. The
    optional keep intervals are already half-open policy exceptions.
    Event codes 0..3 enter source, actual, base, keep; 4..7 leave them.
    Pack an endpoint and its 3-bit code into one int for large alias files.
    """
    events = [SPACE << 3]  # exclusive sentinel, even for 255.255.255.255
    for kind, entries in enumerate((source, actual, base)):
        for value in entries:
            network = IPv4Network(value, strict=True)
            lo = int(network.network_address)
            hi = lo + (1 << (32 - network.prefixlen))
            events.append((lo << 3) | kind)
            events.append((hi << 3) | 4 | kind)
    for lo, hi in keep:
        if not 0 <= lo < hi <= SPACE:
            raise ValueError("invalid IPv4 exception range")
        events.append((lo << 3) | 3)
        events.append((hi << 3) | 7)
    events.sort()
    active = [0, 0, 0, 0]
    start = spans = expected = observed = missing = extra = 0
    for event in events:
        end = event >> 3
        if end != start:
            spans += 1
            count = end - start
            want = active[2] > 0 or (active[0] > 0 and not protect_all and active[3] == 0)
            got = active[1] > 0
            if want:
                expected += count
                if not got:
                    missing += count
            if got:
                observed += count
                if not want:
                    extra += count
            start = end
        if end == SPACE:
            break
        active[event & 3] += -1 if event & 4 else 1
    return {"equal": not (missing or extra), "space": SPACE, "spans": spans,
            "expected": expected, "observed": observed, "missing": missing, "extra": extra}
