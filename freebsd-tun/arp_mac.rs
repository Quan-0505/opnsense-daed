use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::process::Command;
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

const ARP_CACHE_TTL: Duration = Duration::from_secs(30);

struct ArpCache {
    refreshed_at: Instant,
    entries: HashMap<IpAddr, [u8; 6]>,
}

static ARP_CACHE: OnceLock<Mutex<ArpCache>> = OnceLock::new();

pub fn lookup_client_mac(ip: IpAddr) -> [u8; 6] {
    let cache = ARP_CACHE.get_or_init(|| {
        Mutex::new(ArpCache {
            refreshed_at: Instant::now() - ARP_CACHE_TTL - Duration::from_secs(1),
            entries: HashMap::new(),
        })
    });
    let mut guard = cache.lock().unwrap_or_else(|e| e.into_inner());
    if guard.refreshed_at.elapsed() >= ARP_CACHE_TTL {
        let mut next = HashMap::new();
        parse_arp_v4(&mut next);
        parse_ndp_v6(&mut next);
        guard.entries = next;
        guard.refreshed_at = Instant::now();
    }
    guard.entries.get(&ip).copied().unwrap_or([0; 6])
}

fn parse_mac(text: &str) -> Option<[u8; 6]> {
    let mut out = [0u8; 6];
    let mut parts = text.split(':');
    for slot in &mut out {
        let part = parts.next()?;
        *slot = u8::from_str_radix(part, 16).ok()?;
    }
    if parts.next().is_some() {
        return None;
    }
    Some(out)
}

fn parse_arp_v4(out: &mut HashMap<IpAddr, [u8; 6]>) {
    let Ok(output) = Command::new("/usr/sbin/arp").arg("-an").output() else {
        return;
    };
    if !output.status.success() {
        return;
    }
    let stdout = String::from_utf8_lossy(&output.stdout);
    for line in stdout.lines() {
        let Some(lp) = line.find('(') else { continue };
        let Some(rp) = line[lp + 1..].find(')') else { continue };
        let ip_str = &line[lp + 1..lp + 1 + rp];
        let Ok(ip) = ip_str.parse::<Ipv4Addr>() else { continue };
        let rest = &line[lp + 1 + rp..];
        let Some(at_pos) = rest.find(" at ") else { continue };
        let mac_token = rest[at_pos + 4..].split_whitespace().next().unwrap_or("");
        if let Some(mac) = parse_mac(mac_token) {
            out.insert(IpAddr::V4(ip), mac);
        }
    }
}

fn parse_ndp_v6(out: &mut HashMap<IpAddr, [u8; 6]>) {
    let Ok(output) = Command::new("/usr/sbin/ndp").arg("-an").output() else {
        return;
    };
    if !output.status.success() {
        return;
    }
    let stdout = String::from_utf8_lossy(&output.stdout);
    for line in stdout.lines().skip(1) {
        let mut cols = line.split_whitespace();
        let Some(ip_raw) = cols.next() else { continue };
        let Some(mac_raw) = cols.next() else { continue };
        let ip_clean = ip_raw.split('%').next().unwrap_or(ip_raw);
        let Ok(ip) = ip_clean.parse::<Ipv6Addr>() else { continue };
        if let Some(mac) = parse_mac(mac_raw) {
            out.insert(IpAddr::V6(ip), mac);
        }
    }
}
