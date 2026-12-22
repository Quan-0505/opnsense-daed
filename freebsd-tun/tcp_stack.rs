use std::collections::HashSet;
use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::net::UnixDatagram;
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};
use std::time::{Duration, Instant as StdInstant};

use super::FREEBSD_TCP_BRIDGE_MAP;
use super::events::ReadyQueue;
use super::l3_udp::{encode_tun_udp_frame, ip_protocol_of_packet, is_tcp_syn_only, parse_l3_udp};
pub use super::metrics::Counters;
use super::metrics::{MAX_TCP, Meter, Totals, UDP_IN, UDP_OUT};
use super::tun_io::Egress;
use dae_datapath::udp_io::{UdpOriginalDstPacket, UdpPayload};
use smoltcp::iface::{Config as IfaceConfig, Interface, PollResult, SocketHandle, SocketSet};
use smoltcp::socket::tcp::{self, State as TcpState};
use smoltcp::time::Instant as SmolInstant;
use smoltcp::wire::{HardwareAddress, IpAddress, IpCidr, IpEndpoint, Ipv4Address, Ipv6Address};
use tokio::sync::mpsc;

const TCP_SOCKET_BUF_BYTES: usize = 256 * 1024;
const HALF_OPEN: Duration = Duration::from_secs(6);
const IDLE: Duration = Duration::from_secs(90);
const CLOSING: Duration = Duration::from_secs(4);
const FIN_GRACE: Duration = Duration::from_millis(20);
const MAX_WAIT_MS: i32 = 50;
const BATCH: usize = 128;
// While bulk TCP is busy, check for short replies at bounded intervals.
// This splits the existing per-turn UDP budget, never increases it.
const REPLY_QUANTUM: usize = 8;
const INGRESS_STRIDE: usize = 16;
const EGRESS_STRIDE: u64 = 8;
pub(super) const SHARDS: usize = 64;
const SOLO_PASSES: usize = 32;
const SHARED_PASSES: usize = 16;
const _: () = assert!(SHARDS.is_power_of_two() && SHARDS <= u64::BITS as usize);

// One bit per socket set. Iteration costs one step per ready shard, even
// when the other shards hold hundreds of idle connections.
fn selected(mask: u64, first: usize) -> impl Iterator<Item = usize> {
    let mut remaining = mask.rotate_right(first as u32);
    std::iter::from_fn(move || {
        if remaining == 0 {
            return None;
        }
        let index = remaining.trailing_zeros() as usize;
        remaining &= remaining - 1;
        Some((first + index) % u64::BITS as usize)
    })
}

#[derive(Default)]
struct Schedule {
    active: u64,
    bridge: u64,
    egress: u64,
    timed: u64,
}

impl Schedule {
    fn wake(&mut self, id: usize) {
        self.bridge |= 1 << id;
    }

    fn clear(&mut self, id: usize) {
        let keep = !(1 << id);
        self.active &= keep;
        self.bridge &= keep;
        self.egress &= keep;
        self.timed &= keep;
    }

    fn pending(&self) -> bool {
        self.bridge | self.egress != 0
    }
}

fn delay(until: SmolInstant, now: SmolInstant) -> i32 {
    let ms = until.total_millis().saturating_sub(now.total_millis());
    ms.clamp(1, MAX_WAIT_MS as i64) as i32
}

// Limit speculative reads to the small-flow case. With many sockets the
// readiness queue is cheaper than probing TUN ahead of bridge notifications.
const UPLOAD_PROBE_FLOWS: usize = 8;
const UPLOAD_PROBE_BUDGET: u8 = 3;

// Grow the batch only while receiving an upload burst. Quiet turns never
// poll for imaginary traffic. UDP and timers still get service within a burst.
const BULK_BYTES: u64 = 8192;
const BULK_PACKETS: usize = 640;
const BULK_TIME: Duration = Duration::from_micros(1050);
const BULK_HOLD: u8 = 4;

fn bulk_turns(previous: u8, bytes: u64, writers: usize, ready: bool) -> u8 {
    if !ready {
        0
    } else if bytes >= BULK_BYTES {
        if writers >= 4 { BULK_HOLD } else { 1 }
    } else {
        previous.saturating_sub(1)
    }
}

struct Stack {
    iface: Interface,
    sockets: SocketSet<'static>,
    flows: Vec<TcpBridgeFlow>,
    deadline: Option<SmolInstant>,
}
impl Stack {
    fn new(out: &mut Egress) -> Self {
        let mut iface = Interface::new(
            IfaceConfig::new(HardwareAddress::Ip),
            &mut out.device(None),
            SmolInstant::from_micros(0),
        );
        iface.set_any_ip(true);
        iface.update_ip_addrs(|a| {
            let _ = a.push(IpCidr::new(
                IpAddress::Ipv4(Ipv4Address::new(0, 0, 0, 1)),
                0,
            ));
            let _ = a.push(IpCidr::new(
                IpAddress::Ipv6(Ipv6Address::new(0, 0, 0, 0, 0, 0, 0, 1)),
                0,
            ));
        });
        let _ = iface
            .routes_mut()
            .add_default_ipv4_route(Ipv4Address::new(0, 0, 0, 1));
        let _ = iface
            .routes_mut()
            .add_default_ipv6_route(Ipv6Address::new(0, 0, 0, 0, 0, 0, 0, 1));
        Self {
            iface,
            sockets: SocketSet::new(Vec::new()),
            flows: Vec::new(),
            deadline: None,
        }
    }
}
// A given TCP four-tuple always enters the same socket set. smoltcp scans that
// set linearly for every incoming packet, so keep the sets small without locks.
fn shard(packet: &[u8]) -> Option<usize> {
    let off = match packet.first()? >> 4 {
        4 => {
            let off = usize::from(packet[0] & 15) * 4;
            if off < 20 || packet.len() < off + 20 || (packet[6] & 0x3f) != 0 || packet[7] != 0 {
                return None;
            }
            off
        }
        6 if packet.len() >= 60 => 40,
        _ => return None,
    };
    let hdr = usize::from(packet[off + 12] >> 4) * 4;
    if hdr < 20 || off + hdr > packet.len() {
        return None;
    }
    let ports = u32::from_be_bytes(packet[off..off + 4].try_into().ok()?);
    let ip_off = if off == 40 && packet[0] >> 4 == 6 {
        20
    } else {
        12
    };
    let host = u32::from_be_bytes(packet[ip_off..ip_off + 4].try_into().ok()?);
    let dest = if ip_off == 20 { 36 } else { 16 };
    let addr = u32::from_be_bytes(packet[dest..dest + 4].try_into().ok()?);
    let hash = ports ^ host.rotate_left(11) ^ addr.rotate_left(7);
    Some((hash.wrapping_mul(0x9e37_79b1) >> (32 - SHARDS.ilog2())) as usize)
}

// Only inspect flags on the rejection path. Never retain the original packet.
fn has_fragment_header(ip: &[u8]) -> bool {
    match ip.first().map(|b| b >> 4) {
        Some(4) if ip.len() >= 20 => ip[6] & 0x3f != 0 || ip[7] != 0,
        Some(6) if ip.len() >= 40 => ip[6] == 44,
        _ => false,
    }
}

// One owner maintains both histograms. Count progressing transfers, excluding idle
// TCP sessions. Each active flow owns one vote, moved on forward progress.
// Time jumps expire the entire ring in O(1), even after suspend.
const SLOTS: usize = 5;
const SLOT_US: u64 = 5600;
const START_CREDIT: usize = 16 * 1024;
const DOWN_START: usize = 20 * 1024;
const MIN_CREDIT: usize = 8 * 1024;
const MAX_BUDGET: usize = 1280 * 1024;
const MIXED_UP: usize = 720;
const MIXED_DOWN: usize = 704;
const DOWN: usize = 1184;
const BURST_LIMIT: u64 = 256;
const MIXED_LIMIT: u64 = 144;

fn kernel_queue_size() -> Option<usize> {
    let mut size: libc::c_int = 0;
    let mut len = std::mem::size_of_val(&size);
    // SAFETY: valid, writable c_int and length. No new value, read only.
    let rc = unsafe {
        libc::sysctlbyname(
            c"net.link.ifqmaxlen".as_ptr(),
            (&mut size as *mut libc::c_int).cast(),
            &mut len,
            std::ptr::null_mut(),
            0,
        )
    };
    if rc == 0 && len == std::mem::size_of_val(&size) && size > 0 {
        Some(size as usize)
    } else {
        None
    }
}

struct Recent {
    budget: usize,
    packets: usize,
    tick: u64,
    bins: [usize; SLOTS],
    active: usize,
}
impl Recent {
    fn new(mtu: usize, queue: Option<usize>) -> Self {
        // if_tuntap copies the system default at creation. This is a hint
        // rather than an exact measure of available slots. Reserve space for
        // SYNs, datagrams, control packets, and the other direction's ACKs.
        let packets = queue.unwrap_or(512).min(1024);
        let payload = mtu.saturating_sub(96).min(1280);
        let budget = (packets * payload).clamp(START_CREDIT, MAX_BUDGET);
        Self {
            budget,
            packets,
            tick: 0,
            bins: [0; SLOTS],
            active: 0,
        }
    }
    fn advance(&mut self, at: Duration) {
        let tick = at.as_micros() as u64 / SLOT_US + 1;
        if tick <= self.tick {
            return;
        }
        if tick - self.tick >= SLOTS as u64 {
            self.active = 0;
            self.bins.fill(0);
        } else {
            for idx in (self.tick + 1)..=tick {
                self.active -= std::mem::take(&mut self.bins[idx as usize % SLOTS]);
            }
        }
        self.tick = tick;
    }
    fn mark(&mut self, last: &mut u64) {
        if *last == self.tick {
            return;
        }
        if *last > 0 && self.tick - *last < SLOTS as u64 {
            self.bins[*last as usize % SLOTS] -= 1;
        } else {
            self.active += 1;
        }
        *last = self.tick;
        self.bins[self.tick as usize % SLOTS] += 1;
    }
    fn share(&self, bytes_per_packet: usize) -> usize {
        // Per-flow credit, not a reservation. A sender may still consume
        // its previously announced right edge. Limit only future growth.
        let total = self
            .budget
            .min((self.packets * bytes_per_packet).max(START_CREDIT));
        (total / self.active.max(1)).clamp(MIN_CREDIT, TCP_SOCKET_BUF_BYTES)
    }
    fn upload(&self, mixed: bool) -> usize {
        let bytes = if mixed {
            MIXED_UP
        } else {
            match self.active {
                0..=9 => 1280,
                10..=24 => 1248,
                _ => 896,
            }
        };
        self.share(bytes)
    }
    fn read_limit(&self, last: u64, share: usize) -> usize {
        // Fallback poll and bridge reads must use the same threshold. A
        // readable fd with no credit would otherwise cause a busy loop.
        if self.fresh(last) {
            share.min(DOWN_START)
        } else {
            share
        }
    }
    fn fresh(&self, last: u64) -> bool {
        last == 0 || self.tick.saturating_sub(last) >= SLOTS as u64
    }
}

struct TcpBridgeFlow {
    upload_tick: u64,
    download_tick: u64,
    handle: SocketHandle,
    peer: SocketAddr,
    original_dst: SocketAddr,
    bridge: Option<TcpStream>,
    connecting: bool,
    registration: Option<SocketAddr>,
    poll_slot: Option<usize>,
    ready: i16,
    revisit: bool,
    read_pending: bool,
    bridge_eof: bool,
    bridge_write_shutdown: bool,
    write_blocked: bool,
    last_active: StdInstant,
}
impl TcpBridgeFlow {
    fn forget_registration(&mut self) {
        if let Some(key) = self.registration.take() {
            if let Ok(mut map) = FREEBSD_TCP_BRIDGE_MAP.lock() {
                if map.get(&key) == Some(&(self.peer, self.original_dst)) {
                    map.remove(&key);
                }
            }
        }
    }
}
struct Wake {
    sender: UnixDatagram,
    armed: AtomicBool,
}
impl Wake {
    fn notify(&self, metrics: &Counters) {
        // At most one message for a whole burst while poll is sleeping.
        if self.armed.swap(false, Ordering::SeqCst) {
            if let Err(e) = self.sender.send(&[1]) {
                if e.kind() != io::ErrorKind::WouldBlock {
                    metrics.signal_errors.fetch_add(1, Ordering::Relaxed);
                }
            }
        }
    }
}
pub struct TunIo {
    udp_tx: mpsc::Sender<UdpOriginalDstPacket>,
    replies: mpsc::Receiver<Vec<u8>>,
    signal: UnixDatagram,
    wake: Arc<Wake>,
    counters: Arc<Counters>,
}
type Channels = (
    TunIo,
    mpsc::Receiver<UdpOriginalDstPacket>,
    dae_resident_udp::TunUdpReplySink,
    Arc<Counters>,
);
impl TunIo {
    pub fn new() -> io::Result<Channels> {
        let (udp_tx, rx) = mpsc::channel(UDP_IN);
        let (tx, replies) = mpsc::channel(UDP_OUT);
        let (sender, signal) = UnixDatagram::pair()?;
        sender.set_nonblocking(true)?;
        signal.set_nonblocking(true)?;
        let wake = Arc::new(Wake {
            sender,
            armed: AtomicBool::new(false),
        });
        let counters = Arc::new(Counters::default());
        let w = Arc::clone(&wake);
        let m = Arc::clone(&counters);
        let sink = Arc::new(move |src: SocketAddr, dst: SocketAddr, payload: &[u8]| {
            let permit = tx.try_reserve().map_err(|e| {
                if matches!(e, mpsc::error::TrySendError::Full(_)) {
                    m.reply_full.fetch_add(1, Ordering::Relaxed);
                } else {
                    m.reply_closed.fetch_add(1, Ordering::Relaxed);
                }
                format!("FreeBSD UDP reply queue: {e}")
            })?;
            let frame = encode_tun_udp_frame(src, dst, payload).inspect_err(|_| {
                m.reply_invalid.fetch_add(1, Ordering::Relaxed);
            })?;
            m.reply_peak
                .fetch_max((UDP_OUT - tx.capacity()) as u64, Ordering::Relaxed);
            permit.send(frame);
            m.reply_ok.fetch_add(1, Ordering::Relaxed);
            w.notify(&m);
            Ok(())
        });
        Ok((
            Self {
                udp_tx,
                replies,
                signal,
                wake,
                counters: Arc::clone(&counters),
            },
            rx,
            sink,
            counters,
        ))
    }

    fn drain_replies(&mut self, out: &mut Egress, remaining: &mut usize, limit: usize) {
        if *remaining == 0 || out.depth() != 0 {
            return;
        }
        for _ in 0..self.replies.len().min(*remaining).min(limit) {
            let Ok(frame) = self.replies.try_recv() else {
                break;
            };
            *remaining -= 1;
            out.reply(frame);
            if out.depth() != 0 {
                break;
            }
        }
    }

    fn incoming_udp(&self, ip: &[u8], totals: &mut Totals) {
        let Some(udp) = parse_l3_udp(ip) else {
            if has_fragment_header(ip) {
                totals.rejects.fragment += 1;
            } else {
                totals.rejects.udp += 1;
            }
            return;
        };
        match self.udp_tx.try_reserve() {
            Ok(permit) => {
                totals.in_peak = totals.in_peak.max(UDP_IN - self.udp_tx.capacity());
                permit.send(UdpOriginalDstPacket {
                    payload: UdpPayload::from_vec(udp.payload.to_vec()),
                    peer: udp.src,
                    original_dst: Some(udp.dst),
                });
                totals.udp_in += 1;
            }
            Err(mpsc::error::TrySendError::Full(_)) => totals.udp_full += 1,
            Err(mpsc::error::TrySendError::Closed(_)) => totals.udp_closed += 1,
        }
    }

    pub fn run(
        mut self,
        tun_fd: OwnedFd,
        mtu: usize,
        bridge_addr: SocketAddr,
        stop: Arc<AtomicBool>,
    ) {
        let fd = tun_fd.as_raw_fd();
        let mut out = Egress::new(fd, mtu);
        let epoch = StdInstant::now();
        let mut stacks: Vec<_> = (0..SHARDS).map(|_| Stack::new(&mut out)).collect();
        let mut work = Schedule::default();
        let mut tuples = HashSet::new();
        let mut read_buf = vec![0u8; 65536 + 128];
        let mut fds = Vec::with_capacity(256);
        let mut meter = Meter::new();
        let mut queue = ReadyQueue::new(fd, self.signal.as_raw_fd()).ok();
        let mut timeout = MAX_WAIT_MS;
        let mut rotate = 0usize;
        let mut poll_failures = 0;
        let mut burst = 0;
        let mut bulk = 0;
        let packets = kernel_queue_size();
        let mut uploads = Recent::new(mtu, packets);
        let mut downloads = Recent::new(mtu, packets);
        let mut down_cap = DOWN_START;
        // Record handles during the bridge walk; assigning a common limit
        // afterwards avoids rewarding whichever shard happened to run first.
        let mut progressed = Vec::with_capacity(SHARDS);
        let mut next_cleanup = StdInstant::now();
        while !stop.load(Ordering::Acquire) {
            if queue.is_none() {
                fds.clear();
                fds.push(libc::pollfd {
                    fd,
                    events: libc::POLLIN,
                    revents: 0,
                });
                fds.push(libc::pollfd {
                    fd: self.signal.as_raw_fd(),
                    events: libc::POLLIN,
                    revents: 0,
                });
                for id in selected(work.active, 0) {
                    let stack = &mut stacks[id];
                    for flow in &mut stack.flows {
                        flow.poll_slot = None;
                        let Some(bridge) = &flow.bridge else {
                            continue;
                        };
                        let sock = stack.sockets.get::<tcp::Socket>(flow.handle);
                        let mut ev = 0;
                        if !flow.bridge_eof
                            && !flow.connecting
                            && sock.can_send()
                            && sock.send_queue()
                                < downloads.read_limit(flow.download_tick, down_cap)
                        {
                            ev |= libc::POLLIN;
                        }
                        if flow.connecting || (!flow.bridge_write_shutdown && sock.can_recv()) {
                            ev |= libc::POLLOUT;
                        }
                        if ev != 0 {
                            flow.poll_slot = Some(fds.len());
                            fds.push(libc::pollfd {
                                fd: bridge.as_raw_fd(),
                                events: ev,
                                revents: 0,
                            });
                        }
                    }
                }
            }
            // On a sustained upload, probe for the next packet before going
            // back to kevent. An empty probe goes straight to the normal wait,
            // and a short budget keeps bridge events and timers responsive.
            let mut first_packet = None;
            if burst != 0
                && queue.is_some()
                && tuples.len() <= UPLOAD_PROBE_FLOWS
                && out.depth() == 0
            {
                // SAFETY: fd is the worker's nonblocking TUN. No other read
                // overwrites this buffer until first_packet has been consumed.
                let n = unsafe { libc::read(fd, read_buf.as_mut_ptr().cast(), read_buf.len()) };
                if n > 0 {
                    first_packet = Some(n);
                } else {
                    if n < 0
                        && !matches!(
                            io::Error::last_os_error().kind(),
                            io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                        )
                    {
                        meter.totals.read_errors += 1;
                    }
                    burst = 0;
                }
            }
            // A queued retry already bounds the wait to 1 ms. Waking for
            // more replies while blocked would spin and fill the retry FIFO.
            if timeout > 0 && first_packet.is_none() && out.depth() == 0 {
                // Publish our intention to sleep *before* testing the reply queue.
                self.wake.armed.store(true, Ordering::SeqCst);
                if !self.replies.is_empty() {
                    timeout = 0;
                }
            }
            // Count only time beyond the requested readiness wait. Idle
            // sleeps and time spent servicing runnable work stay separate.
            let waiting_since = StdInstant::now();
            let events = if first_packet.is_some() {
                // Nonblocking reads and poll() do not report a queue depth.
                Ok((libc::POLLIN, 0, usize::MAX))
            } else if let Some(q) = &mut queue {
                q.wait(timeout, |(id, idx), mask| {
                    if let Some(f) = stacks[id].flows.get_mut(idx) {
                        f.ready |= mask;
                        work.wake(id);
                    }
                })
            } else {
                // SAFETY: fds contains one initialized descriptor per requested event.
                let rc =
                    unsafe { libc::poll(fds.as_mut_ptr(), fds.len() as libc::nfds_t, timeout) };
                if rc < 0 {
                    Err(io::Error::last_os_error())
                } else {
                    Ok((fds[0].revents, fds[1].revents, usize::MAX))
                }
            };
            self.wake.armed.store(false, Ordering::Release);
            let started = StdInstant::now();
            if stop.load(Ordering::Acquire) {
                break;
            }
            let t = &mut meter.totals;
            if first_packet.is_none() {
                let waited = started.saturating_duration_since(waiting_since);
                let budget = Duration::from_millis(timeout.max(0) as u64);
                let excess = waited.saturating_sub(budget).as_micros() as u64;
                t.wait_excess_us = t.wait_excess_us.max(excess);
            }
            let (tun_event, wake_event, pending) = match events {
                Ok(e) => e,
                Err(e) => {
                    if e.kind() == io::ErrorKind::Interrupted {
                        continue;
                    }
                    t.poll_errors += 1;
                    if queue.take().is_some() {
                        timeout = 0;
                        continue;
                    }
                    poll_failures += 1;
                    if poll_failures >= 5 {
                        break;
                    }
                    std::thread::sleep(Duration::from_millis(1));
                    continue;
                }
            };
            poll_failures = 0;
            if tun_event & (libc::POLLNVAL | libc::POLLHUP | libc::POLLERR) != 0 {
                t.read_errors += 1;
                break;
            }
            if wake_event & libc::POLLIN != 0 {
                let mut byte = [0; 1];
                while self.signal.recv(&mut byte).is_ok() {}
            }
            out.flush(started);
            let mut replies_left = BATCH;
            self.drain_replies(&mut out, &mut replies_left, BATCH);
            if tun_event & libc::POLLIN != 0 {
                let batch_stamp = smol_at(epoch, started);
                t.ingress.sample(pending);
                let before_batch = t.packets;
                let quota = if bulk != 0 {
                    BULK_PACKETS
                } else if pending != usize::MAX && pending >= BATCH * 2 {
                    224
                } else {
                    BATCH
                };
                t.ingress.bulk_turns += u64::from(quota > BATCH);
                for nread in 0..pending.min(quota) {
                    // A soft deadline checked once every two reply quanta.
                    // Always process at least a normal batch when available.
                    if nread >= BATCH
                        && nread % (2 * INGRESS_STRIDE) == 0
                        && (out.depth() > 0 || started.elapsed() >= BULK_TIME)
                    {
                        t.ingress.yields += 1;
                        break;
                    }
                    if nread != 0 && nread % INGRESS_STRIDE == 0 && !self.replies.is_empty() {
                        self.drain_replies(&mut out, &mut replies_left, REPLY_QUANTUM);
                    }
                    // SAFETY: read_buf is valid for its entire length, fd remains owned here.
                    let n = first_packet.take().unwrap_or_else(|| unsafe {
                        libc::read(fd, read_buf.as_mut_ptr().cast(), read_buf.len())
                    });
                    if n < 0 {
                        let e = io::Error::last_os_error();
                        if e.kind() == io::ErrorKind::Interrupted {
                            continue;
                        }
                        if e.kind() != io::ErrorKind::WouldBlock {
                            t.read_errors += 1;
                        }
                        break;
                    }
                    if n <= 4 {
                        t.rejects.ip += 1;
                        break;
                    }
                    t.packets += 1;
                    t.bytes += n as u64;
                    let ip = &read_buf[4..n as usize];
                    match ip_protocol_of_packet(ip) {
                        Some(17) => self.incoming_udp(ip, t),
                        Some(6) => {
                            let Some(id) = shard(ip) else {
                                if has_fragment_header(ip) {
                                    t.rejects.fragment += 1;
                                } else {
                                    t.rejects.tcp += 1;
                                }
                                continue;
                            };
                            let stack = &mut stacks[id];
                            work.wake(id);
                            let mut new_flow = None;
                            if let Some(tuple) = is_tcp_syn_only(ip) {
                                if !tuples.contains(&tuple) {
                                    if tuples.len() >= MAX_TCP {
                                        t.rejected += 1;
                                        continue;
                                    }
                                    new_flow =
                                        accept_new_tcp_flow(&mut stack.sockets, tuple.0, tuple.1);
                                    if new_flow.is_none() {
                                        t.rejected += 1;
                                        continue;
                                    }
                                }
                            }
                            // Each SYN is consumed before another wildcard listener is added.
                            stack.iface.poll_ingress_single(
                                batch_stamp,
                                &mut out.device(Some(ip)),
                                &mut stack.sockets,
                            );
                            if let Some(flow) = new_flow {
                                let state = stack.sockets.get::<tcp::Socket>(flow.handle).state();
                                if matches!(state, TcpState::Closed | TcpState::Listen) {
                                    stack.sockets.remove(flow.handle);
                                    t.rejects.syn += 1;
                                } else {
                                    tuples.insert((flow.peer, flow.original_dst));
                                    stack.flows.push(flow);
                                    work.active |= 1 << id;
                                    t.shard_peak = t.shard_peak.max(stack.flows.len());
                                    t.accepted += 1;
                                    t.tcp_peak = t.tcp_peak.max(tuples.len());
                                }
                            }
                        }
                        Some(_) if has_fragment_header(ip) => t.rejects.fragment += 1,
                        Some(_) => t.rejects.other += 1,
                        None => t.rejects.ip += 1,
                    }
                }
                t.ingress.full_batches += u64::from(t.packets - before_batch == quota as u64);
            }

            let now = StdInstant::now();
            // A ready bridge or a TUN packet wakes its shard. Housekeeping still
            // visits idle flows on a bounded cadence, even under constant load.
            let cleanup = now >= next_cleanup;
            if cleanup {
                next_cleanup = now + Duration::from_millis(200);
            }
            let queued = queue.is_some();
            let upload_before = t.to_bridge;
            t.bridge_possible += tuples.len() as u64;
            let triggered = std::mem::take(&mut work.bridge);
            let visit = if cleanup || !queued {
                work.active
            } else {
                triggered & work.active
            };
            uploads.advance(now.saturating_duration_since(epoch));
            downloads.advance(now.saturating_duration_since(epoch));
            down_cap = downloads.share(if uploads.active > 0 { MIXED_DOWN } else { DOWN });
            progressed.clear();
            for id in selected(visit, 0) {
                let stack = &mut stacks[id];
                let flows = &mut stack.flows;
                let mut i = 0;
                while i < flows.len() {
                    let flow = &mut flows[i];
                    let ready = if queued {
                        std::mem::take(&mut flow.ready)
                    } else {
                        flow.poll_slot.map(|idx| fds[idx].revents).unwrap_or(0)
                    };
                    if !queued && !cleanup && triggered & (1 << id) == 0 && ready == 0 {
                        i += 1;
                        continue;
                    }
                    work.egress |= 1 << id;
                    t.bridge_visits += 1;
                    let sock = stack.sockets.get_mut::<tcp::Socket>(flow.handle);
                    flow.revisit = false;
                    let was = flow.bridge.as_ref().map(|s| s.as_raw_fd());
                    let waiting = flow.connecting || flow.write_blocked;
                    let previous = t.to_bridge;
                    let recv_before = t.from_bridge;
                    let cap = downloads.read_limit(flow.download_tick, down_cap);
                    let remove = match pump(flow, sock, bridge_addr, ready, now, t, cap) {
                        Ok(remove) => remove,
                        Err(error) => {
                            t.bridge_errors.record(error.kind());
                            // abort() only schedules the RST. Keep the socket in its
                            // shard until egress consumes the tuple, otherwise a quiet
                            // client may never discover that its local bridge failed.
                            sock.abort();
                            flow.bridge = None;
                            flow.connecting = false;
                            flow.forget_registration();
                            flow.last_active = now;
                            flow.revisit = true;
                            false
                        }
                    };
                    // A blocked writer is not a new upload. Small probes
                    // also must not divide the whole window budget.
                    if !remove && t.to_bridge.saturating_sub(previous) >= 1024 {
                        uploads.mark(&mut flow.upload_tick);
                        progressed.push((id, flow.handle));
                    }
                    if !remove && t.from_bridge.saturating_sub(recv_before) >= 1024 {
                        downloads.mark(&mut flow.download_tick);
                    }
                    if flow.revisit {
                        work.wake(id);
                    }
                    let current = if remove {
                        None
                    } else {
                        flow.bridge.as_ref().map(|s| s.as_raw_fd())
                    };
                    if let Some(q) = queue.as_mut() {
                        // Writable sockets are the norm. Request a single notification
                        // only for a pending connect or after the bridge returned EAGAIN.
                        let need_write = flow.connecting || flow.write_blocked;
                        if was != current {
                            if let Some(old) = was {
                                q.remove(old);
                            }
                        }
                        if let Some(new) = current {
                            let change = if was != current {
                                q.insert(new, (id, i), need_write)
                            } else if need_write && (!waiting || ready & libc::POLLOUT != 0) {
                                q.writable(new)
                            } else {
                                Ok(())
                            };
                            if change.is_err() {
                                queue = None;
                                t.poll_errors += 1;
                                work.wake(id);
                            }
                        }
                    }
                    if !remove && current.is_some() && !flow.connecting {
                        if flow.read_pending
                            && sock.can_send()
                            && sock.send_queue() < cap
                            && !flow.bridge_eof
                            || sock.can_recv() && !flow.write_blocked && !flow.bridge_write_shutdown
                        {
                            // A fairness budget ran out before EAGAIN. EV_CLEAR may
                            // not fire again until we drain the remaining work.
                            work.wake(id);
                        }
                    }
                    if remove {
                        flow.forget_registration();
                        tuples.remove(&(flow.peer, flow.original_dst));
                        stack.sockets.remove(flow.handle);
                        flows.swap_remove(i);
                        if let Some(q) = queue.as_mut() {
                            if let Some(s) = flows.get(i).and_then(|f| f.bridge.as_ref()) {
                                q.moved(s.as_raw_fd(), (id, i));
                            }
                        }
                    } else {
                        i += 1;
                    }
                }

                if flows.is_empty() {
                    stack.deadline = None;
                    work.clear(id);
                }
            }
            let mixed = uploads.active > 0 && downloads.active > 0;
            t.ingress.mixed_turns += u64::from(mixed);
            t.ingress.download_peak = t.ingress.download_peak.max(downloads.active);
            if !progressed.is_empty() {
                let window = uploads.upload(mixed);
                t.ingress.upload_peak = t.ingress.upload_peak.max(uploads.active);
                t.ingress.limited_turns += u64::from(window < TCP_SOCKET_BUF_BYTES);
                for &(id, handle) in &progressed {
                    stacks[id]
                        .sockets
                        .get_mut::<tcp::Socket>(handle)
                        .set_receive_limit(window);
                }
            }
            // A bridge updates its own socket set. A due TCP timer only needs
            // egress. Do not pump idle bridges again to finish a send burst.
            let mut next = MAX_WAIT_MS;
            let ts = smol_at(epoch, now);
            for id in selected(work.timed & !work.egress, 0) {
                if let Some(d) = stacks[id].deadline {
                    if d <= ts {
                        work.egress |= 1 << id;
                    } else {
                        next = next.min(delay(d, ts));
                    }
                }
            }
            out.allow = downloads.active >= 2 || (mixed && downloads.active >= 1);
            let before = out.submitted;
            let tx_limit = if mixed { MIXED_LIMIT } else { BURST_LIMIT };
            let scheduled = work.egress;
            // Longer bursts save waits with one sender. Keep the per-shard
            // budget shorter when more than one socket set needs service.
            let passes = if scheduled.is_power_of_two() {
                SOLO_PASSES
            } else {
                SHARED_PASSES
            };
            let mut cursor = None;
            let mut next_reply_check = EGRESS_STRIDE;
            for id in selected(scheduled, rotate) {
                if out.submitted - before >= tx_limit || out.depth() != 0 || out.full() {
                    // Keep this and all remaining bits for the next turn.
                    cursor = Some(id);
                    break;
                }
                let stack = &mut stacks[id];
                let bit = 1 << id;
                work.timed &= !bit;
                cursor.get_or_insert((id + 1) % SHARDS);
                for _ in 0..passes {
                    if out.submitted - before >= next_reply_check {
                        if !self.replies.is_empty() {
                            self.drain_replies(&mut out, &mut replies_left, REPLY_QUANTUM);
                        }
                        next_reply_check = out.submitted - before + EGRESS_STRIDE;
                    }
                    if out.submitted - before >= tx_limit || out.depth() != 0 || out.full() {
                        break;
                    }
                    if !matches!(
                        stack
                            .iface
                            .poll_egress(ts, &mut out.device(None), &mut stack.sockets),
                        PollResult::SocketStateChanged
                    ) {
                        work.egress &= !bit;
                        stack.deadline = stack.iface.poll_at(ts, &stack.sockets);
                        if let Some(d) = stack.deadline {
                            work.timed |= bit;
                            next = next.min(delay(d, ts));
                        }
                        break;
                    }
                }
            }
            rotate = cursor.unwrap_or(rotate);
            timeout = if out.depth() > 0 {
                1
            } else if work.pending() {
                0
            } else {
                next
            };
            burst = if burst > 0 {
                burst - 1
            } else if t.to_bridge != upload_before
                && tuples.len() <= UPLOAD_PROBE_FLOWS
                && out.depth() == 0
                && queue.is_some()
            {
                UPLOAD_PROBE_BUDGET
            } else {
                0
            };
            bulk = bulk_turns(
                bulk,
                t.to_bridge.saturating_sub(upload_before),
                uploads.active,
                !cleanup && out.depth() == 0,
            );
            if let Some(q) = queue.as_mut() {
                if q.upload_activity(bulk != 0 && uploads.active >= 20)
                    .is_err()
                {
                    // The full poll path rebuilds descriptors on the next turn.
                    queue = None;
                    t.poll_errors += 1;
                    timeout = 0;
                }
            }
            out.turn();
            t.kqueue = queue.is_some();
            t.tcp_active = tuples.len();
            t.in_depth = UDP_IN - self.udp_tx.capacity();
            t.out_depth = self.replies.len();
            t.writes = out.writes;
            t.write_depth = out.depth();
            meter.end_turn(&self.counters, started, false);
        }
        out.finish();
        meter.totals.writes = out.writes;
        for flow in stacks.iter_mut().flat_map(|s| &mut s.flows) {
            flow.forget_registration();
        }
        meter.end_turn(&self.counters, StdInstant::now(), true);
    }
}

fn pump(
    flow: &mut TcpBridgeFlow,
    sock: &mut tcp::Socket<'_>,
    addr: SocketAddr,
    ready: libc::c_short,
    now: StdInstant,
    t: &mut Totals,
    cap: usize,
) -> io::Result<bool> {
    let state = sock.state();
    let elapsed = now.saturating_duration_since(flow.last_active);
    // A FIN can carry the tail of the request. TIME-WAIT only closes the
    // transport, not the receive ring. Drain it, propagate EOF and allow a
    // final egress pass to ACK the FIN before releasing this socket.
    if state == TcpState::Closed {
        // smoltcp clears an aborted tuple after exactly one dispatch. A full
        // TUN send queue or the per-pass egress budget can defer that dispatch.
        flow.revisit = sock.remote_endpoint().is_some() && elapsed < CLOSING;
        return Ok(!flow.revisit);
    }
    if state == TcpState::TimeWait
        && flow.bridge_write_shutdown
        && !sock.can_recv()
        && elapsed >= FIN_GRACE
    {
        return Ok(true);
    }
    if matches!(state, TcpState::Listen | TcpState::SynReceived) || flow.connecting {
        if elapsed >= HALF_OPEN {
            t.half_open_expired += 1;
            return Ok(true);
        }
    }
    if flow.bridge.is_none()
        && !flow.bridge_eof
        && matches!(state, TcpState::Established | TcpState::CloseWait)
    {
        open_bridge(flow, addr)?;
        flow.last_active = now;
        if !flow.connecting {
            t.connected += 1;
        }
    }
    if ready & libc::POLLNVAL != 0 {
        return Err(io::ErrorKind::NotConnected.into());
    }
    if flow.connecting {
        if ready == 0 {
            return Ok(false);
        }
        if let Some(err) = flow.bridge.as_ref().unwrap().take_error()? {
            return Err(err);
        }
        flow.connecting = false;
        t.connected += 1;
        flow.last_active = now;
    }
    if let Some(stream) = flow.bridge.as_mut() {
        // The smoltcp rings are the bridge buffers. A short write consumes
        // only the bytes accepted by the local socket, preserving backpressure.
        if !flow.bridge_write_shutdown
            && (!flow.write_blocked || ready & (libc::POLLOUT | libc::POLLERR | libc::POLLHUP) != 0)
        {
            for _ in 0..4 {
                if !sock.can_recv() {
                    break;
                }
                let Ok(result) = sock.recv(|data| {
                    let res = stream.write(data);
                    (res.as_ref().copied().unwrap_or(0), res)
                }) else {
                    break;
                };
                match result {
                    Ok(0) => return Err(io::ErrorKind::WriteZero.into()),
                    Ok(n) => {
                        flow.write_blocked = false;
                        t.to_bridge += n as u64;
                        flow.last_active = now;
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                        flow.write_blocked = true;
                        break;
                    }
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                    Err(e) => return Err(e),
                }
            }
        }
        flow.read_pending |= ready & (libc::POLLIN | libc::POLLERR | libc::POLLHUP) != 0;
        if !flow.bridge_eof && flow.read_pending {
            for _ in 0..4 {
                // Include unacknowledged data. If a receiver slows down, leave
                // its unread bytes on the bridge; a TUN ACK wakes this shard.
                let space = cap.saturating_sub(sock.send_queue());
                if space == 0 || !sock.can_send() {
                    break;
                }
                let Ok(result) = sock.send(|buf| {
                    let amt = buf.len().min(space);
                    let res = stream.read(&mut buf[..amt]);
                    (res.as_ref().copied().unwrap_or(0), res)
                }) else {
                    break;
                };
                match result {
                    Ok(0) => {
                        flow.bridge_eof = true;
                        flow.last_active = now;
                        sock.close();
                        break;
                    }
                    Ok(n) => {
                        t.from_bridge += n as u64;
                        flow.last_active = now;
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                        flow.read_pending = false;
                        break;
                    }
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                    Err(e) => return Err(e),
                }
            }
        }
        if !flow.bridge_write_shutdown && !sock.may_recv() && !sock.can_recv() {
            let _ = stream.shutdown(std::net::Shutdown::Write);
            flow.bridge_write_shutdown = true;
            flow.last_active = now;
        }
    }
    if flow.bridge_write_shutdown && flow.bridge_eof {
        flow.bridge = None;
    }
    let idle = now.saturating_duration_since(flow.last_active);
    // A one-sided FIN still permits a slow reply in the other direction.
    if flow.bridge_eof && flow.bridge_write_shutdown && sock.send_queue() == 0 && idle >= CLOSING
        || (flow.bridge_eof || flow.bridge_write_shutdown) && idle >= IDLE
    {
        t.closing_expired += 1;
        return Ok(true);
    }
    if idle >= IDLE {
        t.idle_expired += 1;
        return Ok(true);
    }
    Ok(false)
}

fn accept_new_tcp_flow(
    sockets: &mut SocketSet<'_>,
    peer: SocketAddr,
    original_dst: SocketAddr,
) -> Option<TcpBridgeFlow> {
    let rx = tcp::SocketBuffer::new(vec![0u8; TCP_SOCKET_BUF_BYTES]);
    let tx = tcp::SocketBuffer::new(vec![0u8; TCP_SOCKET_BUF_BYTES]);
    let mut sock = tcp::Socket::new(rx, tx);
    sock.set_nagle_enabled(false);
    sock.set_ack_delay(None);
    sock.listen(IpEndpoint::from(original_dst)).ok()?;
    sock.set_receive_limit(START_CREDIT);
    Some(TcpBridgeFlow {
        upload_tick: 0,
        download_tick: 0,
        handle: sockets.add(sock),
        peer,
        original_dst,
        bridge: None,
        connecting: false,
        registration: None,
        poll_slot: None,
        ready: 0,
        revisit: false,
        read_pending: false,
        bridge_eof: false,
        bridge_write_shutdown: false,
        write_blocked: false,
        last_active: StdInstant::now(),
    })
}

fn socket_address(ip: std::net::Ipv4Addr, port: u16) -> libc::sockaddr_in {
    let mut sin: libc::sockaddr_in = unsafe { std::mem::zeroed() };
    sin.sin_len = std::mem::size_of::<libc::sockaddr_in>() as u8;
    sin.sin_family = libc::AF_INET as _;
    sin.sin_port = port.to_be();
    sin.sin_addr.s_addr = u32::from_ne_bytes(ip.octets());
    sin
}

fn open_bridge(flow: &mut TcpBridgeFlow, addr: SocketAddr) -> io::Result<()> {
    let SocketAddr::V4(dst) = addr else {
        return Err(io::ErrorKind::InvalidInput.into());
    };
    if !dst.ip().is_loopback() {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    // Non-blocking from creation: an overloaded accept queue cannot stall other flows.
    let fd = unsafe {
        libc::socket(
            libc::AF_INET,
            libc::SOCK_STREAM | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
            0,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: socket returned a new, owned file descriptor.
    let stream = unsafe { TcpStream::from_raw_fd(fd) };
    stream.set_nodelay(true)?;
    let source = socket_address(std::net::Ipv4Addr::LOCALHOST, 0);
    if unsafe {
        libc::bind(
            fd,
            (&source as *const libc::sockaddr_in).cast(),
            source.sin_len as _,
        )
    } != 0
    {
        return Err(io::Error::last_os_error());
    }
    let local = stream.local_addr()?;
    // The accepting thread needs the original tuple before connect can complete.
    FREEBSD_TCP_BRIDGE_MAP
        .lock()
        .map_err(|_| io::Error::other("bridge map unavailable"))?
        .insert(local, (flow.peer, flow.original_dst));
    flow.registration = Some(local);
    let dest = socket_address(*dst.ip(), dst.port());
    if unsafe {
        libc::connect(
            fd,
            (&dest as *const libc::sockaddr_in).cast(),
            dest.sin_len as _,
        )
    } != 0
    {
        let err = io::Error::last_os_error();
        if err.raw_os_error() != Some(libc::EINPROGRESS) {
            return Err(err);
        }
        flow.connecting = true;
    }
    flow.bridge = Some(stream);
    Ok(())
}

fn smol_at(epoch: StdInstant, now: StdInstant) -> SmolInstant {
    let micros = now.duration_since(epoch).as_micros().min(i64::MAX as u128) as i64;
    SmolInstant::from_micros(micros)
}

#[cfg(test)]
mod tests {
    #[test]
    fn batch_extension_is_earned_and_expires() {
        assert_eq!(bulk_turns(0, 8191, 64, true), 0);
        assert_eq!(bulk_turns(0, 8192, 1, true), 1);
        assert_eq!(bulk_turns(0, 8192, 4, true), BULK_HOLD);
        assert_eq!(bulk_turns(2, 0, 4, true), 1);
        assert_eq!(bulk_turns(0, 0, 1, true), 0);
        assert_eq!(bulk_turns(BULK_HOLD, 9000, 10, false), 0);
    }
    #[test]
    fn upload_votes_follow_recent_progress_only() {
        let mut s = super::Recent::new(1500, Some(1024));
        let mut flows = [0; 128];
        s.advance(std::time::Duration::ZERO);
        for tick in 0..300usize {
            if tick == 131 {
                s.advance(std::time::Duration::from_secs(100));
            }
            let now = (tick as u64 * super::SLOT_US) + if tick >= 131 { 100_000_000 } else { 0 };
            s.advance(std::time::Duration::from_micros(now));
            for i in 0..tick % 21 {
                s.mark(&mut flows[(i * 107 + tick) % 128]);
                s.mark(&mut flows[(i * 107 + tick) % 128]);
            }
            let expected = flows
                .iter()
                .filter(|&&v| v > 0 && s.tick - v < super::SLOTS as u64)
                .count();
            assert_eq!(s.active, expected);
            assert_eq!(s.active, s.bins.iter().sum::<usize>());
        }
        s.advance(std::time::Duration::from_secs(200));
        assert_eq!(s.active, 0);
        assert_eq!(s.upload(false), super::TCP_SOCKET_BUF_BYTES);
    }
    #[test]
    fn poll_and_pump_share_the_cold_start_limit() {
        let mut recent = Recent::new(1500, Some(1024));
        recent.advance(Duration::ZERO);
        let mut seen = 0;
        assert_eq!(recent.read_limit(seen, TCP_SOCKET_BUF_BYTES), DOWN_START);
        recent.mark(&mut seen);
        assert_eq!(
            recent.read_limit(seen, TCP_SOCKET_BUF_BYTES),
            TCP_SOCKET_BUF_BYTES
        );
        assert_eq!(recent.read_limit(seen, MIN_CREDIT), MIN_CREDIT);
        recent.advance(Duration::from_micros(SLOT_US * SLOTS as u64));
        assert_eq!(recent.read_limit(seen, TCP_SOCKET_BUF_BYTES), DOWN_START);
        assert_eq!(recent.read_limit(seen, MIN_CREDIT), MIN_CREDIT);
    }
    #[test]
    fn credit_caps_and_unknown_queue() {
        let mut s = super::Recent::new(1500, Some(1024));
        assert_eq!(s.budget, super::MAX_BUDGET);
        assert_eq!(s.upload(false), super::TCP_SOCKET_BUF_BYTES);
        s.active = 32;
        assert_eq!(s.upload(false), 1024 * 896 / 32);
        s.active = 64;
        assert_eq!(s.upload(false), 1024 * 896 / 64);
        s.active = 2048;
        assert_eq!(s.upload(false), super::MIN_CREDIT);
        assert_eq!(super::Recent::new(1500, None).budget, super::MAX_BUDGET / 2);
        assert_eq!(
            super::Recent::new(1500, Some(10)).budget,
            super::START_CREDIT
        );
        assert_eq!(
            super::Recent::new(usize::MAX, Some(usize::MAX)).budget,
            super::MAX_BUDGET
        );
        assert!(super::Recent::new(576, Some(1024)).budget < super::MAX_BUDGET);
    }
    use super::*;
    #[test]
    fn malformed_udp_and_fragments_have_separate_counts() {
        let (w, _rx, _send, _m) = TunIo::new().unwrap();
        let mut t = Totals::default();
        let mut ip = [0u8; 40];
        ip[0] = 0x45;
        ip[6] = 0x40; // Don't Fragment, not a fragment.
        ip[9] = 17;
        w.incoming_udp(&ip[..24], &mut t);
        ip[6] = 0x20; // First fragment with MF, truncated UDP header.
        w.incoming_udp(&ip[..24], &mut t);
        ip[6] = 0;
        ip[7] = 1;
        w.incoming_udp(&ip, &mut t);
        assert_eq!((t.rejects.udp, t.rejects.fragment), (1, 2));
        assert_eq!((t.udp_in, t.udp_full, t.udp_closed), (0, 0, 0));
        ip[0] = 0x60;
        ip[6] = 44;
        assert!(has_fragment_header(&ip));
        assert!(!has_fragment_header(&ip[..39]));
        assert!(!has_fragment_header(&[]));
    }
    #[test]
    fn udp_capacity_reservation_and_closed_receiver() {
        let (mut worker, rx, send, counters) = TunIo::new().unwrap();
        let a = "192.0.2.10:56789".parse().unwrap();
        let b = "198.51.100.10:53".parse().unwrap();
        let other = "[2001:db8::1]:53".parse().unwrap();
        assert!(send(a, other, b"invalid").is_err());
        assert_eq!(counters.reply_invalid.load(Ordering::Relaxed), 1);
        for n in 0..UDP_OUT {
            send(b, a, &n.to_be_bytes()).unwrap();
        }
        assert!(send(b, a, b"full").is_err());
        assert_eq!(counters.reply_full.load(Ordering::Relaxed), 1);
        for n in 0..UDP_OUT {
            let pkt = worker.replies.try_recv().unwrap();
            assert_eq!(parse_l3_udp(&pkt[4..]).unwrap().payload, &n.to_be_bytes());
        }
        let mut totals = Totals::default();
        let ip = encode_tun_udp_frame(a, b, b"input").unwrap();
        for _ in 0..=UDP_IN {
            worker.incoming_udp(&ip[4..], &mut totals);
        }
        assert_eq!(totals.udp_in, UDP_IN as u64);
        assert_eq!(totals.in_peak, UDP_IN);
        assert_eq!(totals.udp_full, 1);
        drop(rx);
        worker.incoming_udp(&ip[4..], &mut totals);
        assert_eq!(totals.udp_closed, 1);
        drop(worker);
        assert!(send(b, a, b"closed").is_err());
        assert_eq!(counters.reply_closed.load(Ordering::Relaxed), 1);
    }
    #[test]
    fn replies_coalesce_one_wakeup_per_wait() {
        let (w, _rx, send, m) = TunIo::new().unwrap();
        let a = "[2001:db8::4]:123".parse().unwrap();
        let b = "[2001:db8::5]:59000".parse().unwrap();
        for _ in 0..2 {
            w.wake.armed.store(true, Ordering::SeqCst);
            for _ in 0..40 {
                send(a, b, b"test").unwrap();
            }
            assert_eq!(w.signal.recv(&mut [0]).unwrap(), 1);
            assert_eq!(
                w.signal.recv(&mut [0]).unwrap_err().kind(),
                io::ErrorKind::WouldBlock
            );
        }
        assert_eq!(m.signal_errors.load(Ordering::Relaxed), 0);
    }
    #[test]
    fn interleaved_udp_respects_turn_budget_and_order() {
        let (a, b) = UnixDatagram::pair().unwrap();
        a.set_read_timeout(Some(Duration::from_secs(1))).unwrap();
        b.set_nonblocking(true).unwrap();
        let mut out = Egress::new(b.as_raw_fd(), 1500);
        let (mut w, _rx, reply, _) = TunIo::new().unwrap();
        let src = "192.0.2.5:53".parse().unwrap();
        let dst = "192.0.2.6:60000".parse().unwrap();
        for n in 0..7_u8 {
            reply(src, dst, &[n]).unwrap();
        }
        let mut left = 5;
        w.drain_replies(&mut out, &mut left, 2);
        assert_eq!((left, w.replies.len()), (3, 5));
        w.drain_replies(&mut out, &mut left, BATCH);
        w.drain_replies(&mut out, &mut left, BATCH);
        assert_eq!((left, w.replies.len()), (0, 2));
        left = BATCH;
        w.drain_replies(&mut out, &mut left, BATCH);
        assert_eq!((left, w.replies.len()), (BATCH - 2, 0));
        let mut data = [0; 128];
        for n in 0..7_u8 {
            let len = a.recv(&mut data).unwrap();
            let udp = parse_l3_udp(&data[4..len]).unwrap();
            assert_eq!((udp.src, udp.dst, udp.payload), (src, dst, &[n][..]));
        }
    }

    #[test]
    fn rotation_and_deduplication_cover_the_high_bit() {
        let mut w = Schedule::default();
        for id in [0, 10, 10, SHARDS - 1] {
            w.wake(id);
        }
        let order = |first| selected(w.bridge, first).collect::<Vec<_>>();
        assert_eq!(order(0), [0, 10, SHARDS - 1]);
        assert_eq!(order(1), [10, SHARDS - 1, 0]);
        assert_eq!(order(SHARDS - 1), [SHARDS - 1, 0, 10]);
        assert_eq!(selected(0, 4).count(), 0);
        for start in 0..SHARDS {
            let all: Vec<_> = selected(u64::MAX, start).collect();
            assert_eq!(all.len(), 64);
            assert_eq!(all[0], start);
            assert_eq!(all.into_iter().collect::<HashSet<_>>().len(), 64);
        }
    }

    #[test]
    fn retiring_a_shard_preserves_other_events_and_timers() {
        let mut w = Schedule {
            active: 9,
            bridge: 9,
            egress: 9,
            timed: 9,
        };
        w.clear(0);
        assert_eq!((w.active, w.bridge, w.egress, w.timed), (8, 8, 8, 8));
        assert!(w.pending());
        w.clear(3);
        assert!(!w.pending());
        assert_eq!(w.timed, 0);
        let now = SmolInstant::from_millis(100);
        assert_eq!(delay(SmolInstant::from_millis(99), now), 1);
        assert_eq!(delay(SmolInstant::from_millis(126), now), 26);
        assert_eq!(delay(SmolInstant::from_millis(190), now), MAX_WAIT_MS);
    }

    #[test]
    fn ipv6_ack_and_syn_reach_the_same_set() {
        let mut packet = [0u8; 60];
        packet[0] = 0x60;
        packet[6] = 6;
        packet[40..42].copy_from_slice(&37521u16.to_be_bytes());
        packet[42..44].copy_from_slice(&443u16.to_be_bytes());
        packet[52] = 0x50;
        packet[53] = 2;
        let id = shard(&packet).unwrap();
        assert!(id < SHARDS);
        packet[53] = 16;
        assert_eq!(shard(&packet), Some(id));
        packet[52] = 0x60;
        assert!(shard(&packet).is_none());
    }

    #[test]
    fn tuple_partition_is_stable_and_rejects_fragments() {
        let mut packet = [0u8; 40];
        packet[0] = 0x45;
        packet[9] = 6;
        packet[32] = 0x50;
        packet[33] = 0x02;
        let mut seen = HashSet::new();
        for port in 24000u16..24256 {
            packet[20..22].copy_from_slice(&port.to_be_bytes());
            let s = shard(&packet).unwrap();
            assert!(s < SHARDS);
            packet[33] = 0x10;
            assert_eq!(shard(&packet), Some(s));
            seen.insert(s);
        }
        assert_eq!(seen.len(), SHARDS);
        packet[6] = 0x20;
        assert_eq!(shard(&packet), None);
        for n in 0..40 {
            assert_eq!(shard(&packet[..n]), None);
        }
    }
    #[test]
    fn non_loopback_bridge_is_rejected_before_connect() {
        let mut sockets = SocketSet::new(Vec::new());
        let peer = "192.0.2.10:51327".parse().unwrap();
        let dst = "198.51.100.10:443".parse().unwrap();
        let mut flow = accept_new_tcp_flow(&mut sockets, peer, dst).unwrap();
        assert_eq!(
            open_bridge(&mut flow, dst).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
        assert!(flow.bridge.is_none() && flow.registration.is_none());
    }
}
