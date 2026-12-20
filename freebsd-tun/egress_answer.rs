//! Keep a healthy subset of a plain A answer. Never substitute an address,
//! edit a signed response, drop a CNAME or change the resolver's cached data.

use super::{BTreeMap, Instant, Ipv4Addr, Rule};

fn word(buf: &[u8], i: usize) -> Option<u16> {
    Some(u16::from_be_bytes(buf.get(i..i + 2)?.try_into().ok()?))
}

// Only backward pointers to prior labels. Forward or ambiguous compression
// is left to the original DNS implementation, unmodified.
fn name(buf: &[u8], pos: &mut usize, out: &mut [u8; 255]) -> Option<usize> {
    let mut cursor = *pos;
    let mut following = false;
    let mut n = 0;
    let mut limit = cursor;
    for _ in 0..128 {
        let size = *buf.get(cursor)? as usize;
        if size & 0xc0 == 0xc0 {
            let pointer = usize::from(word(buf, cursor)? & 0x3fff);
            if pointer < 12 || pointer >= limit {
                return None;
            }
            if !following {
                *pos = cursor + 2;
            }
            following = true;
            limit = pointer;
            cursor = pointer;
            continue;
        }
        cursor += 1;
        if size == 0 {
            if !following {
                *pos = cursor;
            }
            return Some(n);
        }
        if size > 63 || n + size + 1 > 254 {
            return None;
        }
        if n > 0 {
            out[n] = b'.';
            n += 1;
        }
        let label = buf.get(cursor..cursor + size)?;
        if !label
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
        {
            return None;
        }
        out[n..n + size].copy_from_slice(label);
        cursor += size;
        n += size;
    }
    None
}

// Plain OPT without options, extended RCODE, flags or DNSSEC. No TSIG.
fn tail(buf: &[u8], offset: usize) -> bool {
    match word(buf, 10) {
        Some(0) => offset == buf.len(),
        Some(1) => {
            buf.len() == offset + 11
                && buf[offset..offset + 3] == [0, 0, 41]
                && buf[offset + 5..] == [0; 6]
        }
        _ => false,
    }
}

// Discovery may also read AD/DO and a single EDNS(0) OPT. Never rewrite
// those replies. Reject malformed option lengths, TSIG, CD and error codes.
fn passive_tail(buf: &[u8], offset: usize) -> Option<()> {
    if word(buf, 10)? != 1
        || buf.get(offset..offset + 3)? != [0, 0, 41]
        || word(buf, offset + 5)? != 0
        || word(buf, offset + 7)? & !0x8000 != 0
        || offset + 11 + usize::from(word(buf, offset + 9)?) != buf.len()
    {
        return None;
    }
    let mut current = offset + 11;
    while current < buf.len() {
        current += 4 + usize::from(word(buf, current + 2)?);
    }
    (current == buf.len()).then_some(())
}

pub(super) fn select(
    q: &[u8],
    packet: &mut Vec<u8>,
    rules: &BTreeMap<String, Rule>,
    discover: bool,
) -> Option<()> {
    if word(q, 2)? & !0x0120 != 0
        || word(q, 4)? != 1
        || word(q, 6)? != 0
        || word(q, 8)? != 0
        || q.len() > 512
        || packet.len() > 8192
        || word(packet, 0)? != word(q, 0)?
        || word(packet, 2)? & !0x05a0 != 0x8000
        || word(packet, 4)? != 1
        || word(packet, 8)? != 0
    {
        return None;
    }
    let count = word(packet, 6)? as usize;
    if !(1..=72).contains(&count) {
        return None;
    }
    let mut owner = [0_u8; 255];
    let mut at = 12;
    let mut len = name(q, &mut at, &mut owner)?;
    if q.get(at..at + 4)? != [0, 1, 0, 1] {
        return None;
    }
    let mut editable = (q[3] | packet[3]) & 0x20 == 0;
    if !tail(q, at + 4) {
        passive_tail(q, at + 4)?;
        editable = false;
    }
    if !editable && !discover {
        return None;
    }
    owner[..len].make_ascii_lowercase();
    let host = owner;
    let host = std::str::from_utf8(&host[..len]).ok()?;
    let rule = rules.get(host).filter(|r| Instant::now() < r.until);
    if !discover && rule.is_none() {
        return None;
    }
    let mut addresses = [Ipv4Addr::UNSPECIFIED; 64];
    at += 4;
    if !q.get(12..at)?.eq_ignore_ascii_case(packet.get(12..at)?) {
        return None;
    }
    let mut slots = [(0_usize, 0_usize); 64];
    let mut chosen = [[0_u8; 8]; 8];
    let (mut a, mut keep, mut aliases) = (0, 0, 0);
    let mut label = [0_u8; 255];
    for _ in 0..count {
        let n = name(packet, &mut at, &mut label)?;
        if n == 0 || word(packet, at + 2)? != 1 {
            return None;
        }
        let typ = word(packet, at)?;
        let size = word(packet, at + 8)? as usize;
        let end = at + 10 + size;
        // A signature can follow an earlier CNAME. It contributes no address.
        if typ == 46
            && discover
            && size >= 20
            && end <= packet.len()
            && matches!(word(packet, at + 10)?, 1 | 5)
        {
            editable = false;
            at = end;
            continue;
        }
        if !label[..n].eq_ignore_ascii_case(&owner[..len]) {
            return None;
        }
        match typ {
            5 if a == 0 && aliases < 8 => {
                at += 10;
                len = name(packet, &mut at, &mut owner)?;
                if len == 0 || at != end {
                    return None;
                }
                aliases += 1;
            }
            1 if size == 4 && a < slots.len() => {
                let raw: [u8; 4] = packet.get(at + 10..end)?.try_into().ok()?;
                let addr = Ipv4Addr::from(raw);
                if !super::public(addr) {
                    return None;
                }
                slots[a] = (at, end);
                addresses[a] = addr;
                a += 1;
                if rule.is_some_and(|r| r.good.contains(&addr))
                    && keep < chosen.len()
                    && !chosen[..keep].iter().any(|x| x[4..] == raw)
                {
                    chosen[keep][..4].copy_from_slice(&packet[at + 4..at + 8]);
                    chosen[keep][4..].copy_from_slice(&raw);
                    keep += 1;
                }
                at = end;
            }
            _ => return None,
        }
    }
    if !tail(packet, at) {
        passive_tail(packet, at)?;
        editable = false;
    }
    if discover {
        super::discovery::observe(host, &addresses[..a]);
    }
    if !editable || keep == 0 || keep == a {
        return None;
    }
    // Keep the first N complete A slots, including all owner names and
    // backward pointers. Copy the chosen TTL and RDATA together.
    for i in 0..keep {
        let (start, end) = slots[i];
        packet[start + 4..start + 8].copy_from_slice(&chosen[i][..4]);
        packet[start + 10..end].copy_from_slice(&chosen[i][4..]);
    }
    let end = slots[keep - 1].1;
    packet.copy_within(at.., end);
    packet.truncate(end + packet.len() - at);
    packet[6..8].copy_from_slice(&((aliases + keep) as u16).to_be_bytes());
    Some(())
}

#[cfg(test)]
mod tests {
    use super::*;
    fn fixture() -> (Vec<u8>, Vec<u8>, Rule) {
        let q = b"\x12\x34\x01\0\0\x01\0\0\0\0\0\0\x07MiniMax\x02io\0\0\x01\0\x01".to_vec();
        let mut reply = q.clone();
        reply[2..4].copy_from_slice(&[0x81, 0x80]);
        reply[7] = 4;
        reply[11] = 1;
        reply.extend_from_slice(&[
            192, 12, 0, 5, 0, 1, 0, 0, 1, 0, 0, 6, 3, b'c', b'd', b'n', 192, 12,
        ]);
        let ptr = (q.len() + 12) as u8;
        for i in 1..=3 {
            reply.extend_from_slice(&[192, ptr, 0, 1, 0, 1, 0, 0, 0, i, 0, 4, 1, 2, 3, i]);
        }
        reply.extend_from_slice(&[0, 0, 41, 4, 208, 0, 0, 0, 0, 0, 0]);
        let rule = Rule {
            group: "ai".into(),
            fallback: false,
            until: Instant::now() + std::time::Duration::from_secs(60),
            direct: true,
            good: [Ipv4Addr::new(1, 2, 3, 3)].into_iter().collect(),
            known: Default::default(),
            capture: Default::default(),
        };
        (q, reply, rule)
    }

    fn select(q: &[u8], r: &mut Vec<u8>, rs: &[Rule]) -> Option<()> {
        let rule = rs.first()?;
        let map = BTreeMap::from([(
            "minimax.io".to_owned(),
            Rule {
                group: rule.group.clone(),
                fallback: rule.fallback,
                until: rule.until,
                direct: rule.direct,
                good: rule.good.clone(),
                known: rule.known.clone(),
                capture: rule.capture.clone(),
            },
        )]);
        super::select(q, r, &map, false)
    }

    #[test]
    fn keeps_alias_selected_ttl_compression_and_opt() {
        let (q, mut r, rule) = fixture();
        let mut expected = r.clone();
        expected[7] = 2;
        expected.drain(q.len() + 18..q.len() + 50);
        assert!(select(&q, &mut r, &[rule]).is_some());
        assert_eq!(r, expected);
    }

    #[test]
    fn edns_framing_is_checked_before_observation() {
        let (_, mut r, _) = fixture();
        let offset = r.len() - 11;
        r[offset + 7] = 128;
        r[offset + 10] = 6;
        r.extend_from_slice(&[0, 12, 0, 2, 0, 0]);
        assert!(!tail(&r, offset));
        assert!(passive_tail(&r, offset).is_some());
        for i in [0, 2, 5, 6, 7, 8, 9, 10, 14] {
            let mut broken = r.clone();
            broken[offset + i] ^= 1;
            assert!(passive_tail(&broken, offset).is_none());
        }
        for len in offset..r.len() {
            assert!(passive_tail(&r[..len], offset).is_none());
        }
    }

    #[test]
    fn no_empty_injected_signed_or_truncated_answers() {
        let (q, r, mut rule) = fixture();
        for len in 0..r.len() {
            let mut v = r[..len].to_vec();
            select(&q, &mut v, std::slice::from_ref(&rule));
            assert_eq!(v, r[..len]);
        }
        for (pos, mask) in [
            (2, 2),
            (3, 32),
            (3, 16),
            (9, 1),
            (r.len() - 4, 128),
            (q.len() + 1, 127),
            (q.len() + 21, 0x1b),
            (13, 1),
        ] {
            let mut packet = r.clone();
            packet[pos] ^= mask;
            let mut v = packet.clone();
            select(&q, &mut v, std::slice::from_ref(&rule));
            assert_eq!(v, packet);
        }
        let mut do_query = q.clone();
        do_query[11] = 1;
        do_query.extend_from_slice(&[0, 0, 41, 4, 208, 0, 0, 128, 0, 0, 0]);
        let mut v = r.clone();
        select(&do_query, &mut v, std::slice::from_ref(&rule));
        assert_eq!(v, r);
        rule.good = [Ipv4Addr::new(1, 2, 3, 7)].into_iter().collect();
        select(&q, &mut v, &[rule]);
        assert_eq!(v, r);
    }
}
