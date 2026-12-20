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
const SHARDS: usize = 16;
// Limit speculative reads to the small-flow case. With many sockets the
// readiness queue is cheaper than probing TUN ahead of bridge notifications.
const UPLOAD_PROBE_FLOWS: usize = 8;
const UPLOAD_PROBE_BUDGET: u8 = 3;

struct Stack {
    iface: Interface,
    sockets: SocketSet<'static>,
    active: usize,
    dirty: bool,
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
            active: 0,
            dirty: false,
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
    Some(((hash.wrapping_mul(0x9e37_79b1) >> 28) as usize) & (SHARDS - 1))
}

// Only inspect flags on the rejection path. Never retain the original packet.
fn has_fragment_header(ip: &[u8]) -> bool {
    match ip.first().map(|b| b >> 4) {
        Some(4) if ip.len() >= 20 => ip[6] & 0x3f != 0 || ip[7] != 0,
        Some(6) if ip.len() >= 40 => ip[6] == 44,
        _ => false,
    }
}

struct TcpBridgeFlow {
    handle: SocketHandle,
    shard: usize,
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
        let mut flows: Vec<TcpBridgeFlow> = Vec::new();
        let mut tuples = HashSet::new();
        let mut read_buf = vec![0u8; 65536 + 128];
        let mut fds = Vec::with_capacity(256);
        let mut meter = Meter::new();
        let mut queue = ReadyQueue::new(fd, self.signal.as_raw_fd()).ok();
        let mut timeout = MAX_WAIT_MS;
        let mut rotate = 0usize;
        let mut poll_failures = 0;
        let mut burst = 0;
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
                for flow in &mut flows {
                    flow.poll_slot = None;
                    let Some(bridge) = &flow.bridge else {
                        continue;
                    };
                    let sock = stacks[flow.shard].sockets.get::<tcp::Socket>(flow.handle);
                    let mut ev = 0;
                    if !flow.bridge_eof && !flow.connecting && sock.can_send() {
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
            // On a sustained upload, probe for the next packet before going
            // back to kevent. An empty probe goes straight to the normal wait,
            // and a short budget keeps bridge events and timers responsive.
            let mut first_packet = None;
            if burst != 0 && queue.is_some() && flows.len() <= UPLOAD_PROBE_FLOWS {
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
            if timeout > 0 && first_packet.is_none() {
                // Publish our intention to sleep *before* testing the reply queue.
                self.wake.armed.store(true, Ordering::SeqCst);
                if !self.replies.is_empty() {
                    timeout = 0;
                }
            }
            let events = if first_packet.is_some() {
                Ok((libc::POLLIN, 0, BATCH))
            } else if let Some(q) = &mut queue {
                q.wait(timeout, |idx, mask| {
                    if let Some(f) = flows.get_mut(idx) {
                        f.ready |= mask;
                    }
                })
            } else {
                // SAFETY: fds contains one initialized descriptor per requested event.
                let rc =
                    unsafe { libc::poll(fds.as_mut_ptr(), fds.len() as libc::nfds_t, timeout) };
                if rc < 0 {
                    Err(io::Error::last_os_error())
                } else {
                    Ok((fds[0].revents, fds[1].revents, BATCH))
                }
            };
            self.wake.armed.store(false, Ordering::Release);
            let started = StdInstant::now();
            if stop.load(Ordering::Acquire) {
                break;
            }
            let t = &mut meter.totals;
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
            for _ in 0..self.replies.len().min(BATCH) {
                let Ok(frame) = self.replies.try_recv() else {
                    break;
                };
                out.reply(frame);
            }
            if tun_event & libc::POLLIN != 0 {
                let batch_stamp = smol_at(epoch, started);
                for _ in 0..pending.min(BATCH) {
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
                            stack.dirty = true;
                            let mut new_flow = None;
                            if let Some(tuple) = is_tcp_syn_only(ip) {
                                if !tuples.contains(&tuple) {
                                    if flows.len() >= MAX_TCP {
                                        t.rejected += 1;
                                        continue;
                                    }
                                    new_flow = accept_new_tcp_flow(
                                        &mut stack.sockets,
                                        id,
                                        tuple.0,
                                        tuple.1,
                                    );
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
                                    flows.push(flow);
                                    stack.active += 1;
                                    t.accepted += 1;
                                    t.tcp_peak = t.tcp_peak.max(flows.len());
                                }
                            }
                        }
                        Some(_) if has_fragment_header(ip) => t.rejects.fragment += 1,
                        Some(_) => t.rejects.other += 1,
                        None => t.rejects.ip += 1,
                    }
                }
            }

            let now = StdInstant::now();
            // A ready bridge or a TUN packet wakes its shard. Housekeeping still
            // visits idle flows on a bounded cadence, even under constant load.
            let cleanup = now >= next_cleanup;
            if cleanup {
                next_cleanup = now + Duration::from_millis(200);
            }
            let mut i = 0;
            let queued = queue.is_some();
            let upload_before = t.to_bridge;
            let mut revisit = false;
            while i < flows.len() {
                let flow = &mut flows[i];
                let stack = &mut stacks[flow.shard];
                let ready = if queued {
                    std::mem::take(&mut flow.ready)
                } else {
                    flow.poll_slot.map(|idx| fds[idx].revents).unwrap_or(0)
                };
                if !stack.dirty && ready == 0 && !cleanup && !flow.revisit {
                    i += 1;
                    continue;
                }
                stack.dirty = true;
                let sock = stack.sockets.get_mut::<tcp::Socket>(flow.handle);
                flow.revisit = false;
                let was = flow.bridge.as_ref().map(|s| s.as_raw_fd());
                let waiting = flow.connecting || flow.write_blocked;
                let remove = match pump(flow, sock, bridge_addr, ready, now, t) {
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
                revisit |= flow.revisit;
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
                            q.insert(new, i, need_write)
                        } else if need_write && (!waiting || ready & libc::POLLOUT != 0) {
                            q.writable(new)
                        } else {
                            Ok(())
                        };
                        if change.is_err() {
                            queue = None;
                            t.poll_errors += 1;
                            revisit = true;
                        }
                    }
                }
                if !remove && current.is_some() && !flow.connecting {
                    if flow.read_pending && sock.can_send() && !flow.bridge_eof
                        || sock.can_recv() && !flow.write_blocked && !flow.bridge_write_shutdown
                    {
                        // A fairness budget ran out before EAGAIN. EV_CLEAR may
                        // not fire again until we drain the remaining work.
                        flow.revisit = true;
                        revisit = true;
                    }
                }
                if remove {
                    flow.forget_registration();
                    tuples.remove(&(flow.peer, flow.original_dst));
                    stack.sockets.remove(flow.handle);
                    stack.active -= 1;
                    flows.swap_remove(i);
                    if let Some(q) = queue.as_mut() {
                        if let Some(s) = flows.get(i).and_then(|f| f.bridge.as_ref()) {
                            q.moved(s.as_raw_fd(), i);
                        }
                    }
                } else {
                    i += 1;
                }
            }

            // smoltcp emits at most one segment per socket per poll_egress call.
            // Send bounded bursts before rebuilding the descriptor list, rotating
            // the first shard and returning to reads after a packet budget.
            let before = out.writes.frames;
            let mut more = revisit;
            let ts = smol_at(epoch, now);
            let (first, count) = match flows.as_slice() {
                [] => (0, 0),
                [one] => (one.shard, 1),
                _ => (rotate, SHARDS),
            };
            for j in 0..count {
                let stack = &mut stacks[(first + j) % SHARDS];
                if stack.active == 0 || (!stack.dirty && !stack.deadline.is_some_and(|d| d <= ts)) {
                    continue;
                }
                stack.dirty = false;
                for pass in 0..12 {
                    if out.writes.frames - before >= 256 || out.depth() != 0 {
                        stack.dirty = true;
                        more = true;
                        break;
                    }
                    if !matches!(
                        stack
                            .iface
                            .poll_egress(ts, &mut out.device(None), &mut stack.sockets),
                        PollResult::SocketStateChanged
                    ) {
                        break;
                    }
                    if pass == 11 {
                        stack.dirty = true;
                        more = true;
                    }
                }
                if !stack.dirty {
                    stack.deadline = stack.iface.poll_at(ts, &stack.sockets);
                }
            }
            rotate = (rotate + 1) % SHARDS;
            timeout = if out.depth() > 0 {
                1
            } else if more {
                0
            } else {
                MAX_WAIT_MS
            };
            if timeout > 1 && !flows.is_empty() {
                for j in 0..count {
                    let stack = &stacks[(first + j) % SHARDS];
                    if stack.active == 0 {
                        continue;
                    }
                    if let Some(d) = stack.deadline {
                        let ms = d.total_millis().saturating_sub(ts.total_millis());
                        timeout = timeout.min(ms.clamp(1, MAX_WAIT_MS as i64) as i32);
                    }
                }
            }
            burst = if burst > 0 {
                burst - 1
            } else if t.to_bridge != upload_before
                && flows.len() <= UPLOAD_PROBE_FLOWS
                && out.depth() == 0
                && queue.is_some()
            {
                UPLOAD_PROBE_BUDGET
            } else {
                0
            };
            t.kqueue = queue.is_some();
            t.tcp_active = flows.len();
            t.in_depth = UDP_IN - self.udp_tx.capacity();
            t.out_depth = self.replies.len();
            t.writes = out.writes;
            t.write_depth = out.depth();
            meter.end_turn(&self.counters, started, false);
        }
        for flow in &mut flows {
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
                if !sock.can_send() {
                    break;
                }
                let Ok(result) = sock.send(|buf| {
                    let res = stream.read(buf);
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
    shard: usize,
    peer: SocketAddr,
    original_dst: SocketAddr,
) -> Option<TcpBridgeFlow> {
    let rx = tcp::SocketBuffer::new(vec![0u8; TCP_SOCKET_BUF_BYTES]);
    let tx = tcp::SocketBuffer::new(vec![0u8; TCP_SOCKET_BUF_BYTES]);
    let mut sock = tcp::Socket::new(rx, tx);
    sock.set_nagle_enabled(false);
    sock.set_ack_delay(None);
    sock.listen(to_smol_endpoint(original_dst)).ok()?;
    Some(TcpBridgeFlow {
        handle: sockets.add(sock),
        shard,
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

fn to_smol_endpoint(addr: SocketAddr) -> IpEndpoint {
    match addr {
        SocketAddr::V4(v4) => {
            let o = v4.ip().octets();
            IpEndpoint::new(
                IpAddress::Ipv4(Ipv4Address::new(o[0], o[1], o[2], o[3])),
                v4.port(),
            )
        }
        SocketAddr::V6(v6) => IpEndpoint::new(
            IpAddress::Ipv6(Ipv6Address::from_octets(v6.ip().octets())),
            v6.port(),
        ),
    }
}

fn smol_at(epoch: StdInstant, now: StdInstant) -> SmolInstant {
    let micros = now.duration_since(epoch).as_micros().min(i64::MAX as u128) as i64;
    SmolInstant::from_micros(micros)
}

#[cfg(test)]
mod tests {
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
        let mut flow = accept_new_tcp_flow(&mut sockets, 0, peer, dst).unwrap();
        assert_eq!(
            open_bridge(&mut flow, dst).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
        assert!(flow.bridge.is_none() && flow.registration.is_none());
    }
}
