//! The packet worker owns the hot counters. Only the reply producers share atomics.
//! Publish once per second in memory; never log individual flows or write a sample file.
use serde_json::{Value, json};
use std::sync::{
    Mutex,
    atomic::{AtomicU64, Ordering},
};
use std::time::Instant;

pub(super) const MAX_TCP: usize = 2048;
pub(super) const UDP_IN: usize = 2048;
pub(super) const UDP_OUT: usize = 4096;
pub(super) const RETRY_MAX: usize = 256;
const BUCKETS_US: [u64; 16] = [
    10,
    25,
    50,
    100,
    250,
    500,
    750,
    1000,
    1500,
    2500,
    5000,
    10000,
    25000,
    50000,
    200000,
    u64::MAX,
];

#[derive(Clone, Copy, Default)]
pub(super) struct TxStats {
    pub starts: u64,
    pub fallback: u64,
    pub full: u64,
    pub peak: usize,
    pub pending: usize,
    pub cpu_us: u64,
    pub groups: u64,
    pub queue_max_us: u64,
    pub write_max_us: u64,
    pub slow_groups: u64,
    pub frames: u64,
}
#[derive(Clone, Copy, Default)]
pub(super) struct Writes {
    pub writer: TxStats,
    pub frames: u64,
    pub bytes: u64,
    pub blocked: u64,
    pub retried: u64,
    pub failed: u64,
    pub overflow: u64,
    pub peak: usize,
}

#[derive(Clone, Copy, Default)]
pub(super) struct Rejects {
    pub ip: u64,
    pub other: u64,
    pub fragment: u64,
    pub udp: u64,
    pub tcp: u64,
    pub syn: u64,
}
impl Rejects {
    fn total(self) -> u64 {
        self.ip + self.other + self.fragment + self.udp + self.tcp + self.syn
    }
}
#[derive(Clone, Copy, Default)]
pub(super) struct BridgeErrors {
    reset: u64,
    pipe: u64,
    refused: u64,
    other: u64,
}
impl BridgeErrors {
    pub(super) fn record(&mut self, kind: std::io::ErrorKind) {
        use std::io::ErrorKind;
        match kind {
            ErrorKind::ConnectionReset => self.reset += 1,
            ErrorKind::BrokenPipe => self.pipe += 1,
            ErrorKind::ConnectionRefused => self.refused += 1,
            _ => self.other += 1,
        }
    }
    fn total(self) -> u64 {
        self.reset + self.pipe + self.refused + self.other
    }
}
// Never treat a direct-read or a poll fallback sentinel as a queue sample.
#[derive(Clone, Copy, Default)]
pub(super) struct Ingress {
    pub samples: u64,
    pub peak: usize,
    pub at_128: u64,
    pub at_512: u64,
    pub at_960: u64,
    pub full_batches: u64,
    pub bulk_turns: u64,
    pub upload_peak: usize,
    pub download_peak: usize,
    pub mixed_turns: u64,
    pub limited_turns: u64,
    pub yields: u64,
}
impl Ingress {
    pub fn sample(&mut self, pending: usize) {
        if pending == usize::MAX || pending == 0 {
            return;
        }
        self.samples += 1;
        self.peak = self.peak.max(pending);
        self.at_128 += u64::from(pending >= 128);
        self.at_512 += u64::from(pending >= 512);
        self.at_960 += u64::from(pending >= 960);
    }
    fn to_json(self) -> Value {
        json!({
            "samples":self.samples,"peak":self.peak,"at_128":self.at_128,
            "at_512":self.at_512,"at_960":self.at_960,"full_batches":self.full_batches,
            "bulk_turns":self.bulk_turns,"upload_peak":self.upload_peak,
            "download_peak":self.download_peak,"mixed_turns":self.mixed_turns,"limited_turns":self.limited_turns,"yields":self.yields,
        })
    }
}

#[derive(Clone, Copy, Default)]
pub(super) struct Totals {
    pub kqueue: bool,
    pub tcp_active: usize,
    pub tcp_peak: usize,
    pub bridge_visits: u64,
    pub bridge_possible: u64,
    pub shard_peak: usize,
    pub ingress: Ingress,
    pub accepted: u64,
    pub rejected: u64,
    pub connected: u64,
    pub bridge_errors: BridgeErrors,
    pub half_open_expired: u64,
    pub idle_expired: u64,
    pub closing_expired: u64,
    pub to_bridge: u64,
    pub from_bridge: u64,
    pub packets: u64,
    pub bytes: u64,
    pub read_errors: u64,
    pub rejects: Rejects,
    pub poll_errors: u64,
    pub wait_excess_us: u64,
    pub udp_in: u64,
    pub udp_full: u64,
    pub udp_closed: u64,
    pub in_depth: usize,
    pub in_peak: usize,
    pub out_depth: usize,
    pub write_depth: usize,
    pub writes: Writes,
    pub turns: u64,
}
#[derive(Clone, Copy, Default)]
struct Window {
    n: u64,
    max_us: u64,
    hist: [u64; BUCKETS_US.len()],
}
impl Window {
    fn record(&mut self, us: u64) {
        self.n += 1;
        self.max_us = self.max_us.max(us);
        let bin = BUCKETS_US.partition_point(|&bound| bound < us);
        self.hist[bin] += 1;
    }
    // Upper edge of the measured bucket, not a precise quantile.
    fn p95_bound(&self) -> u64 {
        self.bound(95)
    }
    fn bound(&self, percentile: u64) -> u64 {
        if self.n == 0 {
            return 0;
        }
        let mut count = 0;
        for (i, n) in self.hist.iter().enumerate() {
            count += n;
            if count * 100 >= self.n * percentile {
                return BUCKETS_US[i].min(self.max_us);
            }
        }
        self.max_us
    }
    fn merge(&mut self, window: &Self) {
        self.n += window.n;
        self.max_us = self.max_us.max(window.max_us);
        for (dst, n) in self.hist.iter_mut().zip(window.hist) {
            *dst += n;
        }
    }
    fn above(&self, threshold: u64) -> u64 {
        self.hist[BUCKETS_US.partition_point(|&us| us <= threshold)..]
            .iter()
            .sum()
    }
}

#[derive(Clone, Copy)]
struct Sample {
    at: Instant,
    instance: u64,
    rx_ip_bytes: u64,
    tx_ip_bytes: u64,
    bridge_checked: u64,
    bridge_skipped: u64,
    totals: Totals,
    window: Window,
    lifetime: Window,
    cpu_permille: Option<u64>,
    interval_ms: u64,
}
#[derive(Default)]
pub struct Counters {
    sample: Mutex<Option<Sample>>,
    pub(super) reply_full: AtomicU64,
    pub(super) reply_closed: AtomicU64,
    pub(super) reply_invalid: AtomicU64,
    pub(super) reply_ok: AtomicU64,
    pub(super) reply_peak: AtomicU64,
    pub(super) signal_errors: AtomicU64,
}
impl Counters {
    pub fn snapshot(&self) -> Value {
        let Some(s) = *self.sample.lock().unwrap_or_else(|e| e.into_inner()) else {
            return json!({"schema":1,"valid":false});
        };
        let t = s.totals;
        let u = Ordering::Relaxed;
        let batch = json!({
            "p99_us":s.lifetime.bound(99),"max_us":s.lifetime.max_us,
            "over_5ms":s.lifetime.above(5000),"over_25ms":s.lifetime.above(25000),
            "turns":s.lifetime.n,"wait_excess_us":t.wait_excess_us,
        });
        let w = t.writes.writer;
        let writer = json!({
            "starts":w.starts,"fallback":w.fallback,"full":w.full,
            "pending":w.pending,"peak":w.peak,"capacity":super::tun_io::TX_CAPACITY,
            "cpu_us":w.cpu_us,"frames":w.frames,"groups":w.groups,
            "queue_max_us":w.queue_max_us,"write_max_us":w.write_max_us,"slow_groups":w.slow_groups,
        });
        let b = t.bridge_errors;
        let bridge_details = json!({
            "reset": b.reset, "pipe": b.pipe, "refused": b.refused, "other": b.other,
        });
        let r = t.rejects;
        let details = json!({
            "ip": r.ip, "other": r.other, "fragment": r.fragment,
            "udp": r.udp, "tcp": r.tcp, "syn": r.syn,
        });
        json!({
            "schema":1, "valid":true, "age_ms":s.at.elapsed().as_millis() as u64,
            "interval_ms":s.interval_ms, "cpu_permille":s.cpu_permille,
            "instance":s.instance,"rx_ip_bytes_window":s.rx_ip_bytes,"tx_ip_bytes_window":s.tx_ip_bytes,
            "turns":t.turns, "turns_window":s.window.n,
            "work_p95_bound_us":s.window.p95_bound(),"work_max_us":s.window.max_us,
            "poll_errors":t.poll_errors,"signal_errors":self.signal_errors.load(u),
            "reactor":if t.kqueue {"kqueue"} else {"poll"},"tcp_active":t.tcp_active,"tcp_peak":t.tcp_peak,"tcp_capacity":MAX_TCP,
            "ingress":t.ingress.to_json(), "batch":batch,"writer":writer,
            "schedule":{"shards":super::tcp_stack::SHARDS, "peak":t.shard_peak,
                        "checked":s.bridge_checked,"skipped":s.bridge_skipped},
            "tcp_accepted":t.accepted,"tcp_rejected":t.rejected,
            "tcp_connected":t.connected,"bridge_errors":t.bridge_errors.total(),
            "bridge_details": bridge_details,
            "half_open_expired":t.half_open_expired,"idle_expired":t.idle_expired,
            "closing_expired":t.closing_expired,"to_bridge_bytes":t.to_bridge,
            "from_bridge_bytes":t.from_bridge,
            "tun_read_packets":t.packets,"tun_read_bytes":t.bytes,
            "tun_read_errors":t.read_errors,"parse_rejects":r.total(),
            "reject_details":details,
            "tun_written_packets":t.writes.frames,"tun_written_bytes":t.writes.bytes,
            "tun_backpressure":t.writes.blocked,"tun_retries_ok":t.writes.retried,
            "tun_write_errors":t.writes.failed,"tun_queue_full":t.writes.overflow,
            "tun_pending":t.write_depth,"tun_pending_peak":t.writes.peak,"tun_pending_capacity":RETRY_MAX,
            "udp_in":t.udp_in,"udp_in_full":t.udp_full,"udp_in_closed":t.udp_closed,
            "udp_in_depth":t.in_depth,"udp_in_peak":t.in_peak,"udp_in_capacity":UDP_IN,
            "udp_out":self.reply_ok.load(u),"udp_out_full":self.reply_full.load(u),
            "udp_out_closed":self.reply_closed.load(u),"udp_out_invalid":self.reply_invalid.load(u),
            "udp_out_depth":t.out_depth,"udp_out_peak":self.reply_peak.load(u),"udp_out_capacity":UDP_OUT,
        })
    }
}
pub(super) fn cpu_ns() -> Option<u64> {
    let mut t: libc::timespec = unsafe { std::mem::zeroed() };
    // SAFETY: the clock writes one valid timespec or returns an error.
    if unsafe { libc::clock_gettime(libc::CLOCK_THREAD_CPUTIME_ID, &mut t) } != 0 {
        return None;
    }
    Some(t.tv_sec as u64 * 1_000_000_000 + t.tv_nsec as u64)
}
pub(super) struct Meter {
    pub totals: Totals,
    window: Window,
    lifetime: Window,
    start: Instant,
    cpu: Option<u64>,
    instance: u64,
    prev_ip_bytes: (u64, u64),
    prev_bridge: (u64, u64),
}
impl Meter {
    pub fn new() -> Self {
        Self {
            totals: Totals::default(),
            window: Window::default(),
            lifetime: Window::default(),
            start: Instant::now(),
            cpu: cpu_ns(),
            instance: {
                static NEXT: AtomicU64 = AtomicU64::new(1);
                NEXT.fetch_add(1, Ordering::Relaxed)
            },
            prev_ip_bytes: (0, 0),
            prev_bridge: (0, 0),
        }
    }
    pub fn end_turn(&mut self, counters: &Counters, since: Instant, last: bool) {
        let now = Instant::now();
        self.totals.turns += 1;
        self.window
            .record(now.duration_since(since).as_nanos().div_ceil(1000) as u64);
        let elapsed = now.duration_since(self.start);
        if !last && elapsed.as_secs() == 0 {
            return;
        }
        let cpu = cpu_ns();
        let cpu_permille = cpu.zip(self.cpu).map(|(end, start)| {
            ((end.saturating_sub(start) as u128 * 1000) / elapsed.as_nanos().max(1)).min(1000)
                as u64
        });
        // Exclude FreeBSD's four-byte AF header from the IP byte rates.
        let rx = self.totals.bytes.saturating_sub(4 * self.totals.packets);
        let tx = self
            .totals
            .writes
            .bytes
            .saturating_sub(4 * self.totals.writes.frames);
        // This is a count of skipped inspections, not an estimated CPU saving.
        let checked = self.totals.bridge_visits.saturating_sub(self.prev_bridge.0);
        let possible = self
            .totals
            .bridge_possible
            .saturating_sub(self.prev_bridge.1);
        debug_assert!(checked <= possible);
        self.prev_bridge = (self.totals.bridge_visits, self.totals.bridge_possible);
        // Fold the completed one-second window once, outside the per-turn path.
        self.lifetime.merge(&self.window);
        *counters.sample.lock().unwrap_or_else(|e| e.into_inner()) = Some(Sample {
            at: now,
            instance: self.instance,
            rx_ip_bytes: rx.saturating_sub(self.prev_ip_bytes.0),
            tx_ip_bytes: tx.saturating_sub(self.prev_ip_bytes.1),
            bridge_checked: checked,
            bridge_skipped: possible.saturating_sub(checked),
            totals: self.totals,
            window: self.window,
            lifetime: self.lifetime,
            cpu_permille,
            interval_ms: elapsed.as_millis() as u64,
        });
        self.prev_ip_bytes = (rx, tx);
        self.cpu = cpu;
        self.start = now;
        self.window = Window::default();
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn bridge_checks_are_per_window() {
        let c = Counters::default();
        let mut meter = Meter::new();
        meter.totals.shard_peak = 2;
        for i in 1..=2 {
            meter.totals.bridge_possible += 21;
            meter.totals.bridge_visits += i;
            meter.end_turn(&c, Instant::now(), true);
            let s = c.snapshot();
            assert_eq!(s["schedule"]["checked"], i);
            assert_eq!(s["schedule"]["skipped"], 21 - i);
            assert_eq!(s["schedule"]["peak"], 2);
        }
    }

    #[test]
    fn bridge_errors_expose_only_reconciled_counts() {
        use std::io::ErrorKind;
        let c = Counters::default();
        let mut w = Meter::new();
        for kind in [
            ErrorKind::ConnectionReset,
            ErrorKind::BrokenPipe,
            ErrorKind::ConnectionRefused,
            ErrorKind::NotConnected,
            ErrorKind::WriteZero,
        ] {
            w.totals.bridge_errors.record(kind);
        }
        w.end_turn(&c, Instant::now(), true);
        let s = c.snapshot();
        assert_eq!(s["bridge_errors"], 5);
        assert_eq!(
            s["bridge_details"],
            json!({"reset":1,"pipe":1,"refused":1,"other":2})
        );
    }
    #[test]
    fn input_rejection_causes_reconcile_with_legacy_total() {
        let c = Counters::default();
        let mut w = Meter::new();
        w.totals.rejects = Rejects {
            ip: 1,
            other: 2,
            fragment: 4,
            udp: 8,
            tcp: 16,
            syn: 32,
        };
        w.end_turn(&c, Instant::now(), true);
        let s = c.snapshot();
        assert_eq!(s["parse_rejects"], 63);
        assert_eq!(
            s["reject_details"],
            json!({
                "ip":1,"other":2,"fragment":4,"udp":8,"tcp":16,"syn":32
            })
        );
    }
    #[test]
    fn samples_exclude_af_and_reset_windows() {
        let m = Counters::default();
        let mut w = Meter::new();
        w.totals.bytes = 204;
        w.totals.packets = 1;
        w.totals.writes.bytes = 68;
        w.totals.writes.frames = 2;
        w.end_turn(&m, Instant::now(), true);
        let first = m.snapshot();
        assert_eq!(first["rx_ip_bytes_window"], 200);
        assert_eq!(first["tx_ip_bytes_window"], 60);
        w.end_turn(&m, Instant::now(), true);
        assert_eq!(m.snapshot()["rx_ip_bytes_window"], 0);
        assert_eq!(m.snapshot()["tx_ip_bytes_window"], 0);
        assert_ne!(w.instance, Meter::new().instance);
    }
    #[test]
    fn queue_samples_do_not_include_poll_sentinels() {
        let mut q = Ingress::default();
        for n in [usize::MAX, 0, 127, 128, 511, 512, 959, 960, 1000] {
            q.sample(n);
        }
        assert_eq!(q.samples, 7);
        assert_eq!(q.peak, 1000);
        assert_eq!((q.at_128, q.at_512, q.at_960), (6, 4, 2));
    }
    #[test]
    fn merged_latency_is_weighted_by_turns_including_old_spikes() {
        let mut fast = Window::default();
        let mut slow = Window::default();
        for _ in 0..98 {
            fast.record(21);
        }
        for n in [5000, 5001, 25000, 25001] {
            slow.record(n);
        }
        assert_eq!(fast.bound(99), 21);
        fast.merge(&slow);
        assert_eq!(fast.n, 102);
        assert_eq!(fast.above(5000), 3);
        assert_eq!(fast.above(25000), 1);
        assert_eq!(fast.bound(99), 25000);
        assert_eq!(fast.max_us, 25001);
        let mut m = Meter::new();
        let c = Counters::default();
        for n in 1..=3 {
            m.end_turn(&c, Instant::now(), true);
            let s = c.snapshot();
            assert_eq!(s["batch"]["turns"], n);
            assert_eq!(s["turns"], n);
            assert_eq!(s["turns_window"], 1);
        }
    }
    #[test]
    fn quantile_bound_overflow_and_warmup() {
        assert_eq!(Counters::default().snapshot()["valid"], false);
        let mut w = Window::default();
        for _ in 0..95 {
            w.record(23);
        }
        for _ in 0..5 {
            w.record(45_000);
        }
        assert_eq!(w.p95_bound(), 25);
        w.record(45_000);
        assert_eq!(w.p95_bound(), 45_000);
    }
}
