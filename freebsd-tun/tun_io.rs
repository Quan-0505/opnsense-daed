//! A TUN read is synchronously consumed by smoltcp. The output scratch buffer
//! is reused immediately. Large bursts hand off ordered copies to one bounded
//! writer. Quiet traffic and the fallback path write synchronously.
use super::l3_udp::af_prefix_for_ip_packet;
use super::metrics::{RETRY_MAX, Writes};
use smoltcp::phy::{
    Checksum, ChecksumCapabilities, Device, DeviceCapabilities, Medium, RxToken, TxToken,
};
use smoltcp::time::Instant as SmolInstant;
use std::collections::VecDeque;
use std::io;
use std::os::fd::RawFd;
use std::time::{Duration, Instant};

enum Outcome {
    Sent,
    Blocked,
    Error,
}

fn send(fd: RawFd, frame: &[u8]) -> Outcome {
    loop {
        // SAFETY: fd belongs to the owner or its writer; the kernel sees only this initialized slice.
        let n = unsafe { libc::write(fd, frame.as_ptr().cast(), frame.len()) };
        if n == frame.len() as isize {
            return Outcome::Sent;
        }
        // Never send a short packet's tail as a second TUN packet.
        if n >= 0 {
            return Outcome::Error;
        }
        let e = io::Error::last_os_error();
        if e.kind() == io::ErrorKind::Interrupted {
            continue;
        }
        return if e.kind() == io::ErrorKind::WouldBlock || e.raw_os_error() == Some(libc::ENOBUFS) {
            Outcome::Blocked
        } else {
            Outcome::Error
        };
    }
}

#[path = "tx_worker.rs"]
mod tx_worker;
use tx_worker::Writer;
pub(super) const TX_CAPACITY: usize = tx_worker::CAPACITY;
const LARGE_THRESHOLD: usize = 3;
const KEEP_HOT: u8 = 64;
const RETRY_LIMIT: Duration = Duration::from_millis(50);

pub(super) struct Egress {
    writer: Option<Writer>,
    disabled_until: Option<Instant>,
    pub allow: bool,
    hot: u8,
    large: usize,
    // Fairness budgets count admissions on this thread. Actual delivery
    // is charged only from the worker's completed bundles or write(2).
    pub submitted: u64,
    mtu: usize,
    fd: RawFd,
    scratch: Vec<u8>,
    backlog: VecDeque<Vec<u8>>,
    retry: Option<Instant>,
    blocked_since: Option<Instant>,
    pub writes: Writes,
}
impl Egress {
    pub fn new(fd: RawFd, mtu: usize) -> Self {
        Self {
            fd,
            mtu,
            writer: None,
            disabled_until: None,
            allow: true,
            hot: 0,
            large: 0,
            submitted: 0,
            scratch: vec![0; mtu + 4],
            backlog: VecDeque::new(),
            retry: None,
            blocked_since: None,
            writes: Writes::default(),
        }
    }
    pub fn depth(&self) -> usize {
        self.backlog.len()
    }
    pub fn device<'a>(&'a mut self, rx: Option<&'a [u8]>) -> TunDevice<'a> {
        TunDevice { out: self, rx }
    }
    pub fn finish(&mut self) {
        if let Some(mut w) = self.writer.take() {
            w.close(&mut self.writes);
        }
    }
    pub fn turn(&mut self) {
        self.large = 0;
        self.hot = self.hot.saturating_sub(1);
        if let Some(w) = &mut self.writer {
            w.turn(&mut self.writes);
            if w.should_retire() {
                self.finish();
                self.writes.writer.fallback += 1;
                self.disabled_until = Some(Instant::now() + Duration::from_secs(30));
            }
        }
    }
    pub fn full(&mut self) -> bool {
        self.writer
            .as_mut()
            .is_some_and(|w| !w.available(&mut self.writes))
    }
    fn deliver(&mut self, buf: &[u8]) -> bool {
        if !self.backlog.is_empty() {
            return false;
        }
        let writer_ready = self
            .disabled_until
            .is_none_or(|until| Instant::now() >= until);
        if buf.len() > 768 && self.allow && writer_ready {
            self.large += 1;
            if self.large >= LARGE_THRESHOLD {
                self.hot = KEEP_HOT;
                if self.writer.is_none() {
                    match Writer::start(self.fd, self.mtu) {
                        Ok(w) => {
                            self.disabled_until = None;
                            self.writes.writer.starts += 1;
                            self.writer = Some(w);
                        }
                        Err(_) => {
                            self.writes.writer.fallback += 1;
                            self.disabled_until = Some(Instant::now() + Duration::from_secs(30));
                        }
                    }
                }
            }
        }
        self.submitted += 1;
        if let Some(w) = &mut self.writer {
            // Switch back to inline writes only after every earlier frame
            // has been accounted for and there is no partial bundle.
            if self.hot > 0 || w.pending() {
                self.hot = self.hot.max(1);
                return w.add(buf, &mut self.writes);
            }
        }
        match send(self.fd, buf) {
            Outcome::Sent => {
                self.writes.frames += 1;
                self.writes.bytes += buf.len() as u64;
                true
            }
            Outcome::Blocked => {
                self.mark_blocked();
                false
            }
            Outcome::Error => {
                self.writes.failed += 1;
                true
            }
        }
    }
    fn mark_blocked(&mut self) {
        self.writes.blocked += 1;
        let now = Instant::now();
        self.blocked_since.get_or_insert(now);
        self.retry = Some(now + Duration::from_millis(1));
    }
    fn retain(&mut self, frame: Vec<u8>) {
        if self.backlog.len() >= RETRY_MAX {
            self.writes.overflow += 1;
            return;
        }
        self.backlog.push_back(frame);
        self.writes.peak = self.writes.peak.max(self.backlog.len());
    }
    pub fn reply(&mut self, frame: Vec<u8>) {
        // UDP 回包始终独立于 TCP 回写线程，直接同步写 TUN：
        // 1) 保证所有 UDP 回包严格 FIFO 保序，绝不因快慢路径混用而乱序；
        // 2) 避免短小 UDP 探针排在 208 帧 TCP 下载大包后被回写池阻塞。
        if self.backlog.is_empty() {
            self.submitted += 1;
            match send(self.fd, &frame) {
                Outcome::Sent => {
                    self.writes.frames += 1;
                    self.writes.bytes += frame.len() as u64;
                    return;
                }
                Outcome::Error => {
                    self.writes.failed += 1;
                    return;
                }
                Outcome::Blocked => {
                    self.mark_blocked();
                }
            }
        }
        self.retain(frame);
    }
    pub fn flush(&mut self, now: Instant) {
        if self.hot == 0
            && let Some(w) = &mut self.writer
            && w.pending()
        {
            w.harvest(&mut self.writes);
        }
        if self.backlog.is_empty() || self.retry.is_some_and(|t| t > now) {
            return;
        }
        if let Some(w) = &mut self.writer {
            w.harvest(&mut self.writes);
            if w.pending() {
                return;
            }
        }
        self.retry = None;
        // FreeBSD TUN may report writable even when mbufs are exhausted.
        // Never spin on POLLOUT, and cap both memory and time under pressure.
        for _ in 0..128 {
            let Some(frame) = self.backlog.front() else {
                break;
            };
            match send(self.fd, frame) {
                Outcome::Sent => {
                    self.writes.retried += 1;
                    self.writes.frames += 1;
                    self.writes.bytes += frame.len() as u64;
                    self.blocked_since = None;
                }
                Outcome::Blocked => {
                    if self
                        .blocked_since
                        .is_some_and(|ts| now.saturating_duration_since(ts) >= RETRY_LIMIT)
                    {
                        self.writes.failed += self.backlog.len() as u64;
                        self.backlog.clear();
                        self.blocked_since = None;
                        break;
                    }
                    self.mark_blocked();
                    break;
                }
                Outcome::Error => {
                    self.writes.failed += 1;
                    self.blocked_since = None;
                }
            }
            self.backlog.pop_front();
        }
    }
}
pub(super) struct TunDevice<'a> {
    out: &'a mut Egress,
    rx: Option<&'a [u8]>,
}
pub(super) struct Rx<'a>(&'a [u8]);
impl RxToken for Rx<'_> {
    fn consume<R, F: FnOnce(&[u8]) -> R>(self, f: F) -> R {
        f(self.0)
    }
}
pub(super) struct Tx<'a>(&'a mut Egress);
impl TxToken for Tx<'_> {
    fn consume<R, F: FnOnce(&mut [u8]) -> R>(self, len: usize, f: F) -> R {
        let out = self.0;
        let mut buf = std::mem::take(&mut out.scratch);
        if buf.len() < len + 4 {
            buf.resize(len + 4, 0);
        }
        let frame = &mut buf[..len + 4];
        frame[4..].fill(0);
        let result = f(&mut frame[4..]);
        if let Some(af) = af_prefix_for_ip_packet(&frame[4..]) {
            frame[..4].copy_from_slice(&af);
            if !out.deliver(frame) {
                if out.depth() < RETRY_MAX {
                    out.retain(frame.to_vec());
                } else {
                    out.writes.overflow += 1;
                }
            }
        } else {
            out.writes.failed += 1;
        }
        out.scratch = buf;
        result
    }
}
impl Device for TunDevice<'_> {
    type RxToken<'a>
        = Rx<'a>
    where
        Self: 'a;
    type TxToken<'a>
        = Tx<'a>
    where
        Self: 'a;
    fn receive(&mut self, _: SmolInstant) -> Option<(Rx<'_>, Tx<'_>)> {
        Some((Rx(self.rx.take()?), Tx(self.out)))
    }
    fn transmit(&mut self, _: SmolInstant) -> Option<Tx<'_>> {
        if self.out.depth() >= RETRY_MAX || self.out.full() {
            return None;
        }
        Some(Tx(self.out))
    }
    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ip;
        caps.max_transmission_unit = self.out.mtu;
        let mut sums = ChecksumCapabilities::ignored();
        // Local inbound checksums may be deferred by the FreeBSD driver.
        sums.ipv4 = Checksum::Tx;
        sums.tcp = Checksum::Tx;
        sums.udp = Checksum::Tx;
        sums.icmpv4 = Checksum::Tx;
        sums.icmpv6 = Checksum::Tx;
        caps.checksum = sums;
        caps
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::fd::AsRawFd;
    use std::os::unix::net::UnixDatagram;

    fn send_tcp(out: &mut Egress, len: usize, fill: impl FnOnce(&mut [u8])) {
        out.device(None)
            .transmit(SmolInstant::ZERO)
            .unwrap()
            .consume(len, |buf| {
                buf[0] = 0x45;
                fill(buf);
            });
    }

    #[test]
    fn singletons_stay_inline_and_start_failure_is_sticky() {
        let (a, b) = UnixDatagram::pair().unwrap();
        a.set_nonblocking(true).unwrap();
        b.set_read_timeout(Some(Duration::from_secs(1))).unwrap();
        let mut out = Egress::new(a.as_raw_fd(), 1500);
        for i in 0..96u8 {
            out.reply(vec![i; 52]);
            let mut v = [0; 64];
            assert_eq!(b.recv(&mut v).unwrap(), 52);
            assert_eq!(v[..52], [i; 52]);
            out.turn();
        }
        assert_eq!(out.writes.writer.starts, 0);
        assert_eq!(out.writes.frames, 96);
        // Missing descriptors and an excessive pool budget must not start
        // a thread. The regular descriptor remains usable after refusal.
        assert!(Writer::start(-1, 1500).is_err());
        out.mtu = usize::MAX;
        out.allow = true;
        for i in 0..2u8 {
            out.large = LARGE_THRESHOLD - 1;
            send_tcp(&mut out, 800, |buf| buf[1..].fill(i));
            out.turn();
            let mut v = [0; 840];
            assert_eq!(b.recv(&mut v).unwrap(), 804);
            assert_eq!(v[4], 0x45);
            assert_eq!(v[5..804], [i; 799]);
        }
        assert_eq!(out.writes.writer.fallback, 1);
        assert!(out.disabled_until.is_some() && out.writer.is_none());
        assert_eq!(out.writes.failed, 0);
        assert_eq!(out.writes.frames, 98);
    }

    #[test]
    fn mixed_replies_and_reused_scratch_stay_ordered_across_wraps() {
        let (a, b) = UnixDatagram::pair().unwrap();
        a.set_nonblocking(true).unwrap();
        b.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        let mut out = Egress::new(a.as_raw_fd(), 1500);
        out.allow = true;
        let frames = TX_CAPACITY * 7 + 5;
        let reader = std::thread::spawn(move || {
            let mut nbytes = 0;
            for i in 0..frames {
                let mut v = [0u8; 1024];
                let n = b.recv(&mut v).unwrap();
                assert_eq!(u32::from_be_bytes(v[8..12].try_into().unwrap()) as usize, i);
                if i == 1 {
                    assert_eq!(n, 884);
                    assert_eq!(v[883], 9);
                } else {
                    assert_eq!(n, 68);
                    assert_eq!(v[4], 0x45);
                    assert!(v[12..68].iter().all(|&byte| byte == 0));
                }
                nbytes += n;
            }
            nbytes
        });
        let mut submitted = 0;
        let start = Instant::now();
        while submitted < frames {
            assert!(start.elapsed() < Duration::from_secs(4));
            out.flush(Instant::now());
            if out.depth() == 0 && !out.full() {
                let id = (submitted as u32).to_be_bytes();
                if submitted == 1 {
                    out.large = LARGE_THRESHOLD - 1;
                    send_tcp(&mut out, 880, |buf| {
                        buf[1..].fill(9);
                        buf[4..8].copy_from_slice(&id);
                    });
                } else {
                    send_tcp(&mut out, 64, |buf| {
                        buf[4..8].copy_from_slice(&id);
                    });
                }
                submitted += 1;
                if !submitted.is_multiple_of(37) {
                    continue;
                }
            }
            out.turn();
            out.hot = KEEP_HOT;
        }
        out.turn();
        while out.writes.frames < frames as u64 {
            assert!(start.elapsed() < Duration::from_secs(4));
            out.flush(Instant::now());
            out.turn();
            std::thread::sleep(Duration::from_micros(100));
        }
        out.finish();
        let expected = reader.join().unwrap();
        assert_eq!(out.writes.frames, frames as u64);
        assert_eq!(out.writes.bytes, expected as u64);
        let w = out.writes.writer;
        assert_eq!((w.starts, w.fallback, w.pending), (1, 0, 0));
        assert!(w.groups > 0 && w.frames > TX_CAPACITY as u64 && w.peak <= TX_CAPACITY);
        assert_eq!(out.writes.failed + out.writes.overflow, 0);
    }

    #[test]
    fn worker_is_joined_before_inline_writes_resume() {
        let (a, b) = UnixDatagram::pair().unwrap();
        a.set_nonblocking(true).unwrap();
        b.set_read_timeout(Some(Duration::from_secs(1))).unwrap();
        let mut out = Egress::new(a.as_raw_fd(), 1500);
        out.allow = true;
        out.large = LARGE_THRESHOLD - 1;
        send_tcp(&mut out, 800, |buf| buf[1..].fill(3));
        send_tcp(&mut out, 40, |buf| buf[1..].fill(4));
        assert_eq!(out.writes.frames, 0);
        out.finish();
        assert_eq!(out.writes.frames, 2);
        assert_eq!(out.writes.writer.pending, 0);
        // UDP replies always bypass tx_worker and write directly in order.
        out.reply(vec![5; 55]);
        let mut v = [0u8; 900];
        assert_eq!(b.recv(&mut v).unwrap(), 804);
        assert_eq!(v[4], 0x45);
        assert!(v[5..804].iter().all(|&byte| byte == 3));
        assert_eq!(b.recv(&mut v).unwrap(), 44);
        assert_eq!(v[4], 0x45);
        assert!(v[5..44].iter().all(|&byte| byte == 4));
        assert_eq!(b.recv(&mut v).unwrap(), 55);
        assert!(v[..55].iter().all(|&byte| byte == 5));
        out.finish();
        assert_eq!(out.writes.frames, 3);
        assert_eq!(out.writes.writer.frames, 2);
    }

    #[test]
    fn writer_retires_on_persistent_backpressure_and_preserves_owner_fd() {
        let (a, b) = UnixDatagram::pair().unwrap();
        a.set_nonblocking(true).unwrap();
        b.set_nonblocking(true).unwrap();
        for _ in 0..16384 {
            if a.send(&[0; 900]).is_err() {
                break;
            }
        }
        let mut out = Egress::new(a.as_raw_fd(), 1500);
        out.allow = true;
        out.large = LARGE_THRESHOLD - 1;
        send_tcp(&mut out, 900, |buf| buf[1..].fill(1));
        let start = Instant::now();
        while out.writes.failed == 0 {
            assert!(start.elapsed() < Duration::from_secs(3));
            out.turn();
            std::thread::sleep(Duration::from_millis(1));
        }
        assert!(out.writer.is_some());
        assert_eq!(out.writes.writer.fallback, 0);
        assert!(out.writes.writer.write_max_us >= 50_000);
        assert_eq!(out.writes.writer.slow_groups, 1);
        assert_eq!(out.writes.failed, 1);
        assert_eq!(out.writes.frames, 0);
        let mut buf = [0; 950];
        while b.recv(&mut buf).is_ok() {}
        out.finish();
        assert_eq!(out.writes.writer.pending, 0);
        out.reply(vec![3; 900]);
        assert_eq!(b.recv(&mut buf).unwrap(), 900);
        assert_eq!(buf[0], 3);
        assert_eq!(out.writes.frames, 1);
        assert!(out.disabled_until.is_none());
    }

    #[test]
    fn retry_fifo_is_bounded_and_does_not_overtake() {
        let (a, b) = UnixDatagram::pair().unwrap();
        a.set_nonblocking(true).unwrap();
        b.set_nonblocking(true).unwrap();
        let mut out = Egress::new(a.as_raw_fd(), 1500);
        out.mark_blocked();
        out.retain(vec![1]);
        out.reply(vec![2]);
        out.flush(out.retry.unwrap() - Duration::from_micros(1));
        assert!(b.recv(&mut [0]).is_err());
        out.flush(out.retry.unwrap());
        for n in [1, 2] {
            let mut data = [0];
            assert_eq!(b.recv(&mut data).unwrap(), 1);
            assert_eq!(data, [n]);
        }
        assert_eq!(out.writes.retried, 2);
        assert_eq!(out.writes.failed, 0);
        for _ in 0..=RETRY_MAX {
            out.retain(vec![3]);
        }
        assert_eq!(out.writes.overflow, 1);
        assert_eq!(out.depth(), RETRY_MAX);
        assert!(out.device(None).transmit(SmolInstant::ZERO).is_none());
    }

    #[test]
    fn persistent_backpressure_expires_without_blocking() {
        let (a, _b) = UnixDatagram::pair().unwrap();
        a.set_nonblocking(true).unwrap();
        let mut out = Egress::new(a.as_raw_fd(), 1500);
        // Exercise the synchronous path separately from writer retirement.
        out.disabled_until = Some(Instant::now() + Duration::from_secs(30));
        for _ in 0..16384 {
            out.reply(vec![9; 1000]);
            if out.depth() > 0 {
                break;
            }
        }
        assert_eq!(out.depth(), 1);
        out.reply(vec![8; 1000]);
        out.flush(Instant::now() + Duration::from_millis(60));
        assert_eq!(out.depth(), 0);
        assert_eq!(out.writes.failed, 2);
        assert_eq!(out.writes.retried, 0);
    }
}
