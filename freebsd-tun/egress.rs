//! Exact-host path selection for admitted, mixed IPv4 HTTPS answers.
//! No probes, DNS resolution, files or PF calls on packet/connection paths.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::sync::RwLock;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use dae_routing::Query;
use serde_json::Value;
use sha2::{Digest, Sha256};

#[path = "egress_answer.rs"]
mod answer;
#[path = "egress_discovery.rs"]
mod discovery;

const FILE: &str = "domain-egress.json";
const MAX_BYTES: u64 = 1024 * 1024;
static ACTIVE: RwLock<Option<Policy>> = RwLock::new(None);

struct Rule {
    group: String,
    fallback: bool,
    until: Instant,
    direct: bool,
    good: BTreeSet<Ipv4Addr>,
    known: BTreeSet<Ipv4Addr>,
    capture: BTreeSet<Ipv4Addr>,
}

struct Policy {
    digest: String,
    discovery: Option<String>,
    rules: BTreeMap<String, Rule>,
    captured: BTreeSet<Ipv4Addr>,
}

fn addresses(data: &Value) -> Option<BTreeSet<Ipv4Addr>> {
    let raw = data.as_array()?;
    if raw.len() > 128 {
        return None;
    }
    let mut addresses = BTreeSet::new();
    for item in raw {
        let ip = item.as_str()?.parse::<Ipv4Addr>().ok()?;
        if !public(ip) || !addresses.insert(ip) {
            return None;
        }
    }
    Some(addresses)
}

fn public(ip: Ipv4Addr) -> bool {
    let [a, b, c, _] = ip.octets();
    !(a == 0
        || a >= 224
        || ip.is_loopback()
        || ip.is_private()
        || ip.is_link_local()
        || ip.is_documentation()
        || (a == 100 && (64..=127).contains(&b))
        || (a == 192 && b == 0 && c == 0)
        || (a == 198 && (18..=19).contains(&b)))
}

// Both sides validate the same conservative ASCII DNS/HTTPS subset.
fn valid_name(name: &str) -> bool {
    if !(3..=253).contains(&name.len()) || !name.contains('.') {
        return false;
    }
    let tail = name.rsplit('.').next().unwrap_or("");
    tail.len() >= 2
        && tail.as_bytes()[0].is_ascii_lowercase()
        && !matches!(
            tail,
            "arpa"
                | "invalid"
                | "localhost"
                | "local"
                | "test"
                | "example"
                | "onion"
                | "lan"
                | "home"
                | "internal"
                | "alt"
                | "corp"
        )
        && name.split('.').all(|s| {
            (1..=63).contains(&s.len())
                && !s.starts_with('-')
                && !s.ends_with('-')
                && s.bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        })
}

impl Policy {
    fn parse(bytes: &[u8], now: u64, mono: Instant) -> Option<Self> {
        let data: Value = serde_json::from_slice(bytes).ok()?;
        let rows = data.get("rules")?.as_array()?;
        if data.get("schema")?.as_u64()? != 2 || rows.len() > 256 {
            return None;
        }
        let discovery = match data.get("discovery")? {
            Value::Null => None,
            Value::String(k) if k.len() == 64 && k.bytes().all(|b| b.is_ascii_hexdigit()) => {
                Some(k.clone())
            }
            _ => return None,
        };
        let mut rules = BTreeMap::new();
        let mut captured = BTreeSet::new();
        let mut latest = 0;
        for item in rows {
            let host = item.get("host")?.as_str()?;
            if !valid_name(host) || rules.contains_key(host) {
                return None;
            }
            let expires = item.get("expires")?.as_u64()?;
            latest = latest.max(expires);
            let seconds = expires.checked_sub(now)?;
            if !(1..=3600).contains(&seconds) {
                return None;
            }
            let group = item.get("group")?.as_str()?;
            if group.is_empty()
                || group.len() > 128
                || group.chars().any(char::is_control)
                || matches!(group, "direct" | "block" | "tg" | "must_rules" | "")
            {
                return None;
            }
            let fallback = item.get("fallback")?.as_bool()?;
            let mode = item.get("mode")?.as_str()?;
            let direct = mode == "direct";
            if !direct && mode != group {
                return None;
            }
            let known = addresses(item.get("known")?)?;
            let good = addresses(item.get("good")?)?;
            let capture = addresses(item.get("capture")?)?;
            captured.extend(capture.iter().copied());
            if good.is_empty()
                || good.len() > 8
                || !good.is_subset(&known)
                || !capture.is_subset(&known)
                || !capture.is_disjoint(&good)
                || direct != capture.is_empty()
                || captured.len() > 4096
            {
                return None;
            }
            // Defend the PF boundary independently of the controller.
            if super::chinaroute::active()
                && (good
                    .iter()
                    .any(|&ip| super::chinaroute::contains(ip) != direct)
                    || known.iter().any(|&ip| {
                        !direct && (capture.contains(&ip) != super::chinaroute::contains(ip))
                    }))
            {
                return None;
            }
            rules.insert(
                host.to_owned(),
                Rule {
                    group: group.to_owned(),
                    fallback,
                    until: mono.checked_add(Duration::from_secs(seconds))?,
                    direct,
                    good,
                    known,
                    capture,
                },
            );
        }
        if latest != data.get("expires")?.as_u64()? {
            return None;
        }
        Some(Self {
            digest: format!("{:x}", Sha256::digest(bytes)),
            discovery,
            rules,
            captured,
        })
    }

    fn route(
        &self,
        domain: &str,
        ip: Ipv4Addr,
        original: u8,
        groups: &BTreeMap<String, u8>,
        now: Instant,
    ) -> Option<u8> {
        let name = domain.strip_suffix('.').unwrap_or(domain);
        let normalized;
        let key = if name.bytes().any(|b| b.is_ascii_uppercase()) {
            normalized = name.to_ascii_lowercase();
            &normalized
        } else {
            name
        };
        if let Some(rule) = self.rules.get(key)
            && now < rule.until
            && rule.known.contains(&ip)
            && let Some(&id) = groups.get(&rule.group)
            && id >= 2
        {
            if original == id {
                return rule.direct.then_some(0);
            }
            if original == 0 && !rule.direct && rule.fallback && rule.capture.contains(&ip) {
                // The caller also requires the live rule, with just CN
                // suppressed, to yield the exact same unmarked group.
                return Some(id);
            }
        }
        // Removing an address from PF bypass must not send unrelated names
        // to a proxy. The matcher handles MUST, marks and BLOCK before here.
        (original >= 2 && self.captured.contains(&ip)).then_some(0)
    }
}

fn forward(query: &Query, original: u8, groups: &BTreeMap<String, u8>) -> Option<u8> {
    let IpAddr::V4(ip) = query.dest else {
        return None;
    };
    ACTIVE
        .read()
        .ok()?
        .as_ref()?
        .route(&query.domain, ip, original, groups, Instant::now())
}

fn filter(query: &[u8], packet: &mut Vec<u8>) {
    if let Ok(active) = ACTIVE.read()
        && let Some(p) = active.as_ref()
        && (p.discovery.is_some() || !p.rules.is_empty())
    {
        answer::select(query, packet, &p.rules, p.discovery.is_some());
    }
}

pub(super) fn discovered(stream: &mut UnixStream) -> Option<()> {
    if ACTIVE.read().ok()?.as_ref()?.discovery.is_none() {
        return None;
    }
    discovery::snapshot(stream)
}

pub(super) fn install() {
    dae_routing::FORWARD_EGRESS.get_or_init(|| forward);
    dae_routing::FILTER_A.get_or_init(|| filter);
}

// Use the same root-only channel as the verified ChinaRoute snapshot.
// e reads the acknowledgement; E accepts a digest, never a path or peer URL.
pub(super) fn command(stream: &mut UnixStream, root: &Path, set: bool) -> Option<()> {
    if set {
        let mut expected = [0_u8; 64];
        stream.read_exact(&mut expected).ok()?;
        let file = File::options()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW)
            .open(root.join(FILE))
            .ok()?;
        let stat = file.metadata().ok()?;
        if !stat.is_file() || stat.uid() != 0 || stat.mode() & 0o077 != 0 || stat.len() > MAX_BYTES
        {
            return None;
        }
        let mut data = Vec::new();
        file.take(MAX_BYTES + 1).read_to_end(&mut data).ok()?;
        if data.len() as u64 != stat.len() {
            return None;
        }
        let now = SystemTime::now().duration_since(UNIX_EPOCH).ok()?.as_secs();
        let p = Policy::parse(&data, now, Instant::now())?;
        if p.digest.as_bytes() != expected {
            return None;
        }
        let mut active = ACTIVE.write().ok()?;
        if active.as_ref().and_then(|p| p.discovery.as_ref()) != p.discovery.as_ref() {
            discovery::reset()?;
        }
        *active = Some(p);
    }
    let reply = {
        let lock = ACTIVE.read().ok()?;
        let pid = std::process::id();
        if let Some(p) = lock.as_ref() {
            let at = Instant::now();
            let count = p.rules.values().filter(|rule| at < rule.until).count();
            format!("{} {} {}\n", pid, p.digest, count)
        } else {
            format!("{pid} - 0\n")
        }
    };
    stream.write_all(reply.as_bytes()).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture() -> Value {
        serde_json::json!({"schema":2,"discovery":null,"expires":1200,"rules":[
           {"host":"cdn.new-name.net","group":"ai","fallback":false,"expires":1150,"mode":"direct","known":["1.2.3.4","1.2.3.5"],
            "good":["1.2.3.4"],"capture":[]},
           {"host":"other.host.net","group":"proxy","fallback":true,"expires":1200,"mode":"proxy","known":["1.2.3.5","1.2.3.6"],
            "good":["1.2.3.6"],"capture":["1.2.3.5"]}
        ]})
    }

    #[test]
    fn independent_leases_shared_ip_and_guarded_fallback() {
        let now = Instant::now();
        let p = Policy::parse(fixture().to_string().as_bytes(), 1000, now).unwrap();
        let common = Ipv4Addr::new(1, 2, 3, 5);
        let foreign = Ipv4Addr::new(1, 2, 3, 4);
        let groups = BTreeMap::from([("proxy".to_string(), 2), ("ai".to_string(), 3)]);
        let check =
            |name, ip, id, sec| p.route(name, ip, id, &groups, now + Duration::from_secs(sec));
        assert_eq!(check("CDN.NEW-name.net.", foreign, 3, 0), Some(0));
        assert_eq!(check("x.cdn.new-name.net", foreign, 3, 0), None);
        assert_eq!(check("cdn.new-name.net", foreign, 2, 0), None);
        assert_eq!(check("cdn.new-name.net", foreign, 3, 151), None);
        assert_eq!(check("other.host.net", common, 0, 151), Some(2));
        assert_eq!(check("other.host.net", common, 2, 151), None);
        assert_eq!(check("other.host.net", common, 3, 151), Some(0));
        assert_eq!(check("other.host.net", common, 0, 200), None);
        assert_eq!(check("neighbor.net", common, 2, 0), Some(0));
        assert_eq!(check("", common, 0, 0), None);
        assert_eq!(check("", common, 2, 999), Some(0));
    }

    #[test]
    fn invalid_updates_are_rejected_as_a_unit() {
        for name in [
            "a",
            "x..com",
            "-b.local",
            "localhost",
            "bad.invalid",
            "foo.arpa",
            "127.0.0.1",
            "x.co:123",
            "a.local",
            "a.example",
            "bad.com/",
            "*.org",
            "UPPER.org",
            "cdn.new-name.net",
        ] {
            let mut f = fixture();
            f["rules"][1]["host"] = name.into();
            assert!(Policy::parse(f.to_string().as_bytes(), 1000, Instant::now()).is_none());
        }
        for (key, bad) in [
            ("mode", "ai"),
            ("mode", "block"),
            ("group", "tg"),
            ("group", "direct"),
        ] {
            let mut f = fixture();
            f["rules"][1][key] = bad.into();
            assert!(Policy::parse(f.to_string().as_bytes(), 1000, Instant::now()).is_none());
        }
        for bad in ["192.168.1.1", "224.0.0.1", "127.0.0.1", "1.2.3.8"] {
            let mut f = fixture();
            f["rules"][0]["good"][0] = bad.into();
            assert!(Policy::parse(f.to_string().as_bytes(), 1000, Instant::now()).is_none());
        }
        assert!(Policy::parse(fixture().to_string().as_bytes(), 1150, Instant::now()).is_none());
    }
}
