// A single writer may take over when a download burst would otherwise keep
// the reader away from TUN. Flow state and physical reads stay on the owner.
// A bundle holds consecutive datagrams, never a byte stream: every frame gets
// its own write(2), including the 4-byte address-family header.
use super::super::metrics::cpu_ns;
use super::{Outcome, RETRY_LIMIT, Writes, send};
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::sync::mpsc::{self, Receiver, SyncSender};
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

const GROUP: usize = 16;
const POOL: usize = 13;
pub(super) const CAPACITY: usize = GROUP * POOL;
const _: () = assert!(GROUP > 0 && POOL > 1 && CAPACITY <= 256);

struct Bundle {
    data: Vec<u8>,
    ends: [usize; GROUP + 1],
    count: usize,
    completed: Writes,
    hard_error: bool,
    cpu: Option<u64>,
    submitted: Instant,
}
impl Bundle {
    fn new(mtu: usize) -> Self {
        Self {
            data: Vec::with_capacity(GROUP * (mtu + 4)),
            ends: [0; GROUP + 1],
            count: 0,
            completed: Writes::default(),
            hard_error: false,
            cpu: None,
            submitted: Instant::now(),
        }
    }
    fn add(&mut self, bytes: &[u8]) {
        self.data.extend_from_slice(bytes);
        self.count += 1;
        self.ends[self.count] = self.data.len();
    }
    fn transmit(&mut self, fd: RawFd, blocked: &mut Option<Instant>, closing: &AtomicBool) {
        let done = &mut self.completed;
        for edge in self.ends[..=self.count].windows(2) {
            let frame = &self.data[edge[0]..edge[1]];
            let mut retry = false;
            let mut backoff_us = 50u64;
            loop {
                match send(fd, frame) {
                    Outcome::Sent => {
                        done.frames += 1;
                        done.bytes += frame.len() as u64;
                        done.retried += u64::from(retry);
                        *blocked = None;
                    }
                    Outcome::Error => {
                        done.failed += 1;
                        self.hard_error = true;
                        *blocked = None;
                    }
                    Outcome::Blocked => {
                        done.blocked += 1;
                        if !closing.load(Ordering::Relaxed)
                            && blocked.get_or_insert_with(Instant::now).elapsed() < RETRY_LIMIT
                        {
                            retry = true;
                            if backoff_us <= 50 {
                                thread::yield_now();
                            } else {
                                thread::sleep(Duration::from_micros(backoff_us));
                            }
                            backoff_us = (backoff_us * 2).min(1000);
                            continue;
                        }
                        // Do not restart the deadline for each member of a blocked train.
                        // Transient TUN queue congestion drops the frame instead of permanently retiring tx_worker.
                        done.failed += 1;
                    }
                }
                break;
            }
        }
    }
}

pub(super) struct Writer {
    closing: Arc<AtomicBool>,
    send: Option<SyncSender<Bundle>>,
    done: Receiver<Bundle>,
    spare: Vec<Bundle>,
    thread: Option<JoinHandle<Option<u64>>>,
    pending: usize,
    retire: bool,
}
impl Writer {
    pub(super) fn start(fd: RawFd, mtu: usize) -> io::Result<Self> {
        // Keep the pool below 4 MiB even on unusually large interfaces.
        if fd < 0 || mtu > 4 * 1024 * 1024 / CAPACITY - 4 {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let closing = Arc::new(AtomicBool::new(false));
        let stopping = Arc::clone(&closing);
        // SAFETY: F_DUPFD_CLOEXEC takes an integer, never a pointer. A bad
        // descriptor fails cleanly. Both handles refer to the same TUN.
        let duplicate = unsafe { libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, 0) };
        if duplicate < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: ownership of the new descriptor transfers exactly once.
        let out = unsafe { OwnedFd::from_raw_fd(duplicate) };
        let (send, rx) = mpsc::sync_channel::<Bundle>(POOL);
        let (ret, done) = mpsc::sync_channel(POOL);
        let spare = (0..POOL).map(|_| Bundle::new(mtu)).collect();
        let thread = thread::Builder::new()
            .name("daed-tun-tx".into())
            .spawn(move || {
                let mut n = 0usize;
                let mut blocked = None;
                while let Ok(mut b) = rx.recv() {
                    // One timestamp per boundary, never per packet. Distinguish
                    // a bundle waiting for service from a long write/retry loop.
                    let start = Instant::now();
                    let waiting = start.saturating_duration_since(b.submitted);
                    b.transmit(out.as_raw_fd(), &mut blocked, &stopping);
                    let elapsed = start.elapsed();
                    b.completed.writer.queue_max_us = waiting.as_micros() as u64;
                    b.completed.writer.write_max_us = elapsed.as_micros() as u64;
                    n = n.wrapping_add(1);
                    if n.is_multiple_of(32) {
                        b.cpu = cpu_ns();
                    }
                    // There are exactly POOL bundles. With one still in hand the
                    // return queue always has room, even during a shutdown join.
                    if ret.send(b).is_err() {
                        break;
                    }
                }
                cpu_ns()
            })?;
        Ok(Self {
            closing,
            send: Some(send),
            done,
            spare,
            thread: Some(thread),
            pending: 0,
            retire: false,
        })
    }
    fn submit(&mut self) {
        if self.spare.last().is_none_or(|b| b.count == 0) {
            return;
        }
        if let (Some(sender), Some(mut b)) = (&self.send, self.spare.pop()) {
            b.submitted = Instant::now();
            self.pending += b.count;
            // Likewise, pushing this bundle can never wait for a channel slot.
            if sender.try_send(b).is_err() {
                self.retire = true;
            }
        }
    }
    fn collect(&mut self, mut b: Bundle, writes: &mut Writes) {
        self.pending -= b.count;
        writes.frames += b.completed.frames;
        writes.bytes += b.completed.bytes;
        writes.blocked += b.completed.blocked;
        writes.retried += b.completed.retried;
        writes.failed += b.completed.failed;
        writes.writer.frames += b.completed.frames;
        writes.writer.groups += 1;
        let observed = b.completed.writer;
        writes.writer.queue_max_us = writes.writer.queue_max_us.max(observed.queue_max_us);
        writes.writer.write_max_us = writes.writer.write_max_us.max(observed.write_max_us);
        writes.writer.slow_groups +=
            u64::from(observed.queue_max_us.max(observed.write_max_us) > 5000);
        if let Some(ns) = b.cpu.take() {
            writes.writer.cpu_us = ns / 1000;
        }
        if b.hard_error {
            self.retire = true;
        }
        b.count = 0;
        b.hard_error = false;
        b.completed = Writes::default();
        b.data.clear();
        self.spare.push(b);
    }
    pub(super) fn harvest(&mut self, writes: &mut Writes) {
        // Only when there is no partial bundle in spare: later packets can
        // never jump in front of a partial group while collecting results.
        while self.pending > 0 {
            match self.done.try_recv() {
                Ok(b) => self.collect(b, writes),
                Err(mpsc::TryRecvError::Empty) => break,
                Err(mpsc::TryRecvError::Disconnected) => {
                    self.retire = true;
                    break;
                }
            }
        }
    }
    pub(super) fn should_retire(&self) -> bool {
        self.retire
    }
    pub(super) fn pending(&self) -> bool {
        self.pending > 0
    }
    pub(super) fn available(&mut self, writes: &mut Writes) -> bool {
        if self.spare.is_empty() {
            self.harvest(writes);
        }
        !self.retire && !self.spare.is_empty()
    }
    pub(super) fn add(&mut self, frame: &[u8], writes: &mut Writes) -> bool {
        if !self.available(writes) {
            return false;
        }
        let Some(b) = self.spare.last_mut() else {
            return false;
        };
        b.add(frame);
        writes.writer.peak = writes.writer.peak.max(self.pending + b.count);
        if b.count == GROUP {
            self.submit();
        }
        true
    }
    pub(super) fn turn(&mut self, writes: &mut Writes) {
        self.submit();
        self.harvest(writes);
        if self.spare.is_empty() && !self.retire {
            writes.writer.full += 1;
            // A full pool stops egress. Try one bounded wait before yielding
            // back to reads, bridge traffic, UDP replies and timers.
            if let Ok(b) = self.done.recv_timeout(Duration::from_micros(80)) {
                self.collect(b, writes);
                self.harvest(writes);
            }
        }
        writes.writer.pending = self.pending;
    }
    pub(super) fn close(&mut self, writes: &mut Writes) {
        self.closing.store(true, Ordering::Relaxed);
        self.submit();
        self.send.take();
        let cpu = self.thread.take().and_then(|h| h.join().ok()).flatten();
        self.harvest(writes);
        if let Some(ns) = cpu {
            writes.writer.cpu_us = ns / 1000;
        }
        writes.failed += self.pending as u64;
        writes.writer.pending = 0;
        self.pending = 0;
    }
}
impl Drop for Writer {
    fn drop(&mut self) {
        if self.thread.is_some() {
            self.close(&mut Writes::default());
        }
    }
}
