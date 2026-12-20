//! Short-lived hints from the managed resolver. A hint never authorizes a
//! connection or changes a reply. Only the owner-only socket can read it.
use super::{Digest, Instant, Ipv4Addr, Sha256};
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::io::Write;
use std::os::unix::net::UnixStream;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{LazyLock, Mutex};
use std::time::Duration;

const WINDOW: Duration = Duration::from_secs(1800);
const SINGLES: usize = 8192;
const MIXED: usize = 512;
const MAX_A: usize = 64;
static LOST: AtomicU64 = AtomicU64::new(0);
static WINDOW_DATA: LazyLock<Mutex<Window>> = LazyLock::new(|| Mutex::new(Window::default()));

#[derive(Default)]
struct Window {
    // Keep only a digest and one representative for one-sided answers.
    recent: HashMap<[u8; 32], (Instant, bool, Ipv4Addr)>,
    order: VecDeque<([u8; 32], Instant)>,
    mixed: BTreeMap<String, Entry>,
    serial: u64,
    observed: u64,
    dropped: u64,
}

struct Entry {
    cn: Instant,
    other: Instant,
    addresses: Vec<(Ipv4Addr, Instant)>,
}

impl Window {
    fn expire(&mut self, now: Instant) {
        self.mixed
            .retain(|_, v| now.duration_since(v.cn.min(v.other)) < WINDOW);
        while let Some(&(key, at)) = self.order.front() {
            if now.duration_since(at) < WINDOW && self.order.len() < SINGLES {
                break;
            }
            self.order.pop_front();
            if self.recent.get(&key).is_some_and(|r| r.0 == at) {
                self.recent.remove(&key);
            }
        }
    }

    fn note(
        &mut self,
        name: &str,
        ips: &[Ipv4Addr],
        cn: Option<Ipv4Addr>,
        other: Option<Ipv4Addr>,
        now: Instant,
    ) {
        self.observed = self.observed.saturating_add(1);
        let found = self.mixed.get(name);
        if found.is_none() || found.is_some_and(|r| now.duration_since(r.cn.min(r.other)) >= WINDOW)
        {
            let key: [u8; 32] = Sha256::digest(name.as_bytes()).into();
            let prior = self
                .recent
                .get(&key)
                .copied()
                .filter(|&(at, _, _)| now.duration_since(at) < WINDOW);
            let side = cn.is_some();
            if (cn.is_none() || other.is_none()) && prior.is_none_or(|(_, was, _)| was == side) {
                // Repeated lookups by busy clients must not evict every other domain.
                if prior.is_none_or(|(at, _, _)| now.duration_since(at).as_secs() >= 60) {
                    while self.order.len() >= SINGLES {
                        if let Some((id, stamp)) = self.order.pop_front()
                            && self.recent.get(&id).is_some_and(|r| r.0 == stamp)
                        {
                            self.recent.remove(&id);
                        }
                    }
                    self.order.push_back((key, now));
                    self.recent.insert(key, (now, side, ips[0]));
                }
                return;
            }
            self.recent.remove(&key);
            self.expire(now);
            if self.mixed.len() >= MIXED {
                if let Some(first) = self
                    .mixed
                    .iter()
                    .min_by_key(|(_, v)| v.cn.max(v.other))
                    .map(|(k, _)| k.clone())
                {
                    self.mixed.remove(&first);
                }
                self.dropped = self.dropped.saturating_add(1);
            }
            let prev = prior.map(|p| p.0).unwrap_or(now);
            let mut addresses = Vec::new();
            if let Some((at, _, ip)) = prior {
                addresses.push((ip, at));
            }
            self.mixed.insert(
                name.to_owned(),
                Entry {
                    cn: prev,
                    other: prev,
                    addresses,
                },
            );
            self.serial = self.serial.wrapping_add(1);
        }
        let Some(item) = self.mixed.get_mut(name) else {
            return;
        };
        if cn.is_some() {
            item.cn = now;
        }
        if other.is_some() {
            item.other = now;
        }
        item.addresses
            .retain(|(ip, at)| now.duration_since(*at) < WINDOW && !ips.contains(ip));
        // Retain representatives from both sides even across rotating answers.
        for ip in ips
            .iter()
            .copied()
            .filter(|ip| Some(*ip) != cn && Some(*ip) != other)
            .chain(cn)
            .chain(other)
        {
            if item.addresses.len() >= MAX_A {
                item.addresses.remove(0);
            }
            item.addresses.push((ip, now));
        }
    }
}

pub(super) fn observe(name: &str, ips: &[Ipv4Addr]) {
    if ips.is_empty() || ips.len() > MAX_A || !super::valid_name(name) {
        return;
    }
    let (mut cn, mut other) = (None, None);
    for &ip in ips {
        if super::super::chinaroute::contains(ip) {
            cn = Some(ip);
        } else {
            other = Some(ip);
        }
        if cn.is_some() && other.is_some() {
            break;
        }
    }
    if let Ok(mut w) = WINDOW_DATA.try_lock() {
        w.note(name, ips, cn, other, Instant::now());
    } else {
        LOST.fetch_add(1, Ordering::Relaxed);
    }
}

pub(super) fn reset() -> Option<()> {
    *WINDOW_DATA.lock().ok()? = Window::default();
    LOST.store(0, Ordering::Relaxed);
    Some(())
}

pub(super) fn snapshot(stream: &mut UnixStream) -> Option<()> {
    let now = Instant::now();
    let (items, observed, serial, dropped) = {
        let mut w = WINDOW_DATA.lock().ok()?;
        w.expire(now);
        let items = w
            .mixed
            .iter()
            .map(|(name, e)| {
                let addresses: Vec<_> = e
                    .addresses
                    .iter()
                    .filter(|(_, at)| now.duration_since(*at) < WINDOW)
                    .map(|(ip, at)| (*ip, now.duration_since(*at).as_secs()))
                    .collect();
                (
                    name.clone(),
                    now.duration_since(e.cn.min(e.other)).as_secs(),
                    addresses,
                )
            })
            .collect::<Vec<_>>();
        (items, w.observed, w.serial, w.dropped)
    };
    serde_json::to_writer(
        &mut *stream,
        &serde_json::json!({"schema":1, "pid":std::process::id(),
        "items":items, "observed":observed, "serial":serial, "dropped":dropped,
        "busy":LOST.load(Ordering::Relaxed)}),
    )
    .ok()?;
    stream.write_all(b"\n").ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn single_answers_are_anonymous_and_rotations_are_found() {
        let mut w = Window::default();
        let a = Ipv4Addr::new(1, 2, 3, 4);
        let b = Ipv4Addr::new(8, 8, 4, 4);
        let t = Instant::now();
        w.note("one.host.net", &[a], Some(a), None, t);
        w.note("two.host.net", &[b], None, Some(b), t);
        assert!(w.mixed.is_empty());
        assert_eq!(w.recent.len(), 2);
        w.note(
            "one.host.net",
            &[b],
            None,
            Some(b),
            t + Duration::from_secs(1),
        );
        assert_eq!(w.mixed["one.host.net"].addresses.len(), 2);
        w.note(
            "two.host.net",
            &[a, b],
            Some(a),
            Some(b),
            t + Duration::from_secs(5),
        );
        assert_eq!(w.serial, 2);
        w.expire(t + WINDOW);
        assert_eq!(w.mixed.len(), 1);
        w.expire(t + WINDOW + Duration::from_secs(5));
        assert!(w.mixed.is_empty());
    }
    #[test]
    fn overflow_is_bounded_and_does_not_starve_new_names() {
        let mut w = Window::default();
        let a = Ipv4Addr::new(1, 2, 3, 4);
        let b = Ipv4Addr::new(8, 8, 4, 4);
        let t = Instant::now();
        for i in 0..SINGLES + 50 {
            w.note(&format!("{i}.example.net"), &[a], Some(a), None, t);
        }
        assert_eq!(w.recent.len(), SINGLES);
        for i in 0..MIXED + 3 {
            w.note(
                &format!("d{i}.example.net"),
                &[a, b],
                Some(a),
                Some(b),
                t + Duration::from_secs(i as u64),
            );
        }
        assert_eq!(w.mixed.len(), MIXED);
        assert_eq!(w.dropped, 3);
        assert!(!w.mixed.contains_key("d0.example.net"));
        assert!(w.mixed.contains_key(&format!("d{}.example.net", MIXED + 2)));
    }
}
