//! A TUN read is synchronously consumed by smoltcp. The output scratch buffer
//! may be reused as soon as write(2) returns. Only blocked datagrams are copied.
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
        // SAFETY: fd belongs to the event loop; the kernel sees only this initialized slice.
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
pub(super) struct Egress {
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
    fn deliver(&mut self, buf: &[u8]) -> bool {
        if !self.backlog.is_empty() {
            return false;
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
        if !self.deliver(&frame) {
            self.retain(frame);
        }
    }
    pub fn flush(&mut self, now: Instant) {
        if self.backlog.is_empty() || self.retry.is_some_and(|t| t > now) {
            return;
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
                    if self.blocked_since.is_some_and(|ts| {
                        now.saturating_duration_since(ts) >= Duration::from_millis(50)
                    }) {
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
        if self.out.depth() >= RETRY_MAX {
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
