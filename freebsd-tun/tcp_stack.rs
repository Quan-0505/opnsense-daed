use std::cell::RefCell;
use std::collections::{HashMap, VecDeque};
use std::io::{self, Read, Write};
use std::rc::Rc;
use std::net::{SocketAddr, TcpStream};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};
use std::time::{Duration, Instant as StdInstant};

use smoltcp::iface::{Config as IfaceConfig, Interface, SocketHandle, SocketSet};
use smoltcp::phy::{Checksum, ChecksumCapabilities, Device, DeviceCapabilities, Medium, RxToken, TxToken};
use smoltcp::socket::tcp::{self, State as TcpState};
use smoltcp::time::Instant as SmolInstant;
use smoltcp::wire::{HardwareAddress, IpAddress, IpCidr, IpEndpoint, Ipv4Address, Ipv6Address};
use tokio::sync::mpsc;

use dae_datapath::udp_io::{UdpOriginalDstPacket, UdpPayload};

use super::FREEBSD_TCP_BRIDGE_MAP;
use super::l3_udp::{
    af_prefix_for_ip_packet, encode_tun_udp_frame, ip_protocol_of_packet, is_tcp_syn_only,
    parse_l3_udp,
};

const TCP_SOCKET_BUF_BYTES: usize = 256 * 1024;
const TUN_READ_BUF_BYTES: usize = 65536 + 128;
const PACKET_POOL_MAX_ITEMS: usize = 1024;
const MAX_ACTIVE_TCP_FLOWS: usize = 2048;
const IDLE_TCP_TIMEOUT: Duration = Duration::from_secs(90);
const HALF_OPEN_TCP_TIMEOUT: Duration = Duration::from_secs(6);
const CLOSING_TCP_TIMEOUT: Duration = Duration::from_secs(4);
const HALF_CLOSED_TCP_TIMEOUT: Duration = Duration::from_secs(15);
const POLL_MAX_WAIT_MS: i32 = 10;

type PacketPool = Rc<RefCell<Vec<Vec<u8>>>>;

fn pool_take(pool: &PacketPool, min_cap: usize) -> Vec<u8> {
    if let Some(mut buf) = pool.borrow_mut().pop() {
        buf.clear();
        if buf.capacity() < min_cap {
            buf.reserve(min_cap - buf.capacity());
        }
        buf
    } else {
        Vec::with_capacity(min_cap.max(1600))
    }
}

fn pool_return(pool: &PacketPool, mut buf: Vec<u8>) {
    let mut guard = pool.borrow_mut();
    if guard.len() < PACKET_POOL_MAX_ITEMS && buf.capacity() <= 16384 {
        buf.clear();
        guard.push(buf);
    }
}

struct VirtualTunDevice {
    mtu: usize,
    pool: PacketPool,
    rx_queue: VecDeque<Vec<u8>>,
    tx_queue: VecDeque<Vec<u8>>,
}

impl VirtualTunDevice {
    fn new(mtu: usize) -> Self {
        Self {
            mtu,
            pool: Rc::new(RefCell::new(Vec::with_capacity(256))),
            rx_queue: VecDeque::with_capacity(512),
            tx_queue: VecDeque::with_capacity(512),
        }
    }

    fn push_rx_slice(&mut self, pkt: &[u8]) {
        let mut buf = pool_take(&self.pool, pkt.len());
        buf.extend_from_slice(pkt);
        self.rx_queue.push_back(buf);
    }

    fn recycle_buf(&self, buf: Vec<u8>) {
        pool_return(&self.pool, buf);
    }
}

struct VirtualRxToken {
    buf: Vec<u8>,
    pool: PacketPool,
}

impl RxToken for VirtualRxToken {
    fn consume<R, F>(self, f: F) -> R
    where
        F: FnOnce(&[u8]) -> R,
    {
        let result = f(&self.buf);
        pool_return(&self.pool, self.buf);
        result
    }
}

struct VirtualTxToken<'a> {
    tx_queue: &'a mut VecDeque<Vec<u8>>,
    pool: PacketPool,
}

impl<'a> TxToken for VirtualTxToken<'a> {
    fn consume<R, F>(self, len: usize, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        let mut buf = pool_take(&self.pool, len);
        buf.resize(len, 0);
        let result = f(&mut buf);
        self.tx_queue.push_back(buf);
        result
    }
}

impl Device for VirtualTunDevice {
    type RxToken<'a>
        = VirtualRxToken
    where
        Self: 'a;
    type TxToken<'a>
        = VirtualTxToken<'a>
    where
        Self: 'a;

    fn receive(&mut self, _timestamp: SmolInstant) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        let pkt = self.rx_queue.pop_front()?;
        let rx = VirtualRxToken {
            buf: pkt,
            pool: Rc::clone(&self.pool),
        };
        let tx = VirtualTxToken {
            tx_queue: &mut self.tx_queue,
            pool: Rc::clone(&self.pool),
        };
        Some((rx, tx))
    }

    fn transmit(&mut self, _timestamp: SmolInstant) -> Option<Self::TxToken<'_>> {
        Some(VirtualTxToken {
            tx_queue: &mut self.tx_queue,
            pool: Rc::clone(&self.pool),
        })
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ip;
        caps.max_transmission_unit = self.mtu;
        // Skip RX checksum verification (NIC RXCSUM/LRO on FreeBSD may defer checksum),
        // always compute valid TX checksums for packets injected back into /dev/tun.
        let mut csum = ChecksumCapabilities::ignored();
        csum.ipv4 = Checksum::Tx;
        csum.tcp = Checksum::Tx;
        csum.udp = Checksum::Tx;
        csum.icmpv4 = Checksum::Tx;
        csum.icmpv6 = Checksum::Tx;
        caps.checksum = csum;
        caps
    }
}

struct TcpBridgeFlow {
    handle: SocketHandle,
    bridge: Option<TcpStream>,
    peer: SocketAddr,
    original_dst: SocketAddr,
    to_bridge: VecDeque<u8>,
    to_smol: VecDeque<u8>,
    bridge_eof: bool,
    bridge_write_shutdown: bool,
    smol_closed_send: bool,
    closing_since: Option<StdInstant>,
    last_active: StdInstant,
}

pub fn make_udp_reply_sink(
    reply_tx: std::sync::mpsc::SyncSender<Vec<u8>>,
) -> dae_resident_udp::TunUdpReplySink {
    Arc::new(move |src: SocketAddr, dst: SocketAddr, payload: &[u8]| {
        let frame = encode_tun_udp_frame(src, dst, payload)?;
        reply_tx
            .try_send(frame)
            .map_err(|err| format!("enqueue FreeBSD TUN UDP reply: {err}"))
    })
}

pub fn run_tun_event_loop(
    tun_fd: OwnedFd,
    mtu: usize,
    bridge_listen_addr: SocketAddr,
    udp_ingress_tx: mpsc::Sender<UdpOriginalDstPacket>,
    udp_reply_rx: std::sync::mpsc::Receiver<Vec<u8>>,
    stop: Arc<AtomicBool>,
) {
    let mut device = VirtualTunDevice::new(mtu);
    let mut iface = Interface::new(IfaceConfig::new(HardwareAddress::Ip), &mut device, smol_now());
    iface.set_any_ip(true);
    iface.update_ip_addrs(|addrs| {
        // /0 wildcard CIDRs + explicit default routes so smoltcp accepts & replies for any hijacked destination IP
        let _ = addrs.push(IpCidr::new(IpAddress::Ipv4(Ipv4Address::new(0, 0, 0, 1)), 0));
        let _ = addrs.push(IpCidr::new(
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

    let mut sockets = SocketSet::new(vec![]);
    let mut flows: Vec<TcpBridgeFlow> = Vec::new();
    let mut active_tuples: HashMap<(SocketAddr, SocketAddr), SocketHandle> = HashMap::new();
    let mut read_buf = vec![0u8; TUN_READ_BUF_BYTES.max(mtu + 128)];
    let mut tmp_buf = vec![0u8; 64 * 1024];
    let mut pollfds: Vec<libc::pollfd> = Vec::with_capacity(256);
    let mut last_cleanup = StdInstant::now();

    while !stop.load(Ordering::Relaxed) {
        let mut did_work = false;

        while let Ok(frame) = udp_reply_rx.try_recv() {
            let _ = write_tun_frame(tun_fd.as_raw_fd(), &frame);
            did_work = true;
        }

        for _ in 0..128 {
            let n = unsafe {
                libc::read(
                    tun_fd.as_raw_fd(),
                    read_buf.as_mut_ptr().cast::<libc::c_void>(),
                    read_buf.len(),
                )
            };
            if n <= 4 {
                break;
            }
            did_work = true;
            let ip_pkt = &read_buf[4..n as usize];
            match ip_protocol_of_packet(ip_pkt) {
                Some(17) => {
                    if let Some(udp) = parse_l3_udp(ip_pkt) {
                        let pkt = UdpOriginalDstPacket {
                            payload: UdpPayload::from_vec(udp.payload.to_vec()),
                            peer: udp.src,
                            original_dst: Some(udp.dst),
                        };
                        let _ = udp_ingress_tx.try_send(pkt);
                    }
                }
                Some(6) => {
                    if let Some((src, dst)) = is_tcp_syn_only(ip_pkt) {
                        let tuple = (src, dst);
                        if !active_tuples.contains_key(&tuple) && flows.len() < MAX_ACTIVE_TCP_FLOWS
                        {
                            // Drain any earlier queued packets before adding a new Listen socket
                            // so concurrent SYNs to the same CDN IP bind 1-to-1 without stealing slots.
                            if !device.rx_queue.is_empty() {
                                iface.poll(smol_now(), &mut device, &mut sockets);
                            }
                            if let Some(flow) =
                                accept_new_tcp_flow(&mut sockets, bridge_listen_addr, src, dst)
                            {
                                active_tuples.insert(tuple, flow.handle);
                                flows.push(flow);
                                device.push_rx_slice(ip_pkt);
                                iface.poll(smol_now(), &mut device, &mut sockets);
                                continue;
                            }
                        }
                    }
                    device.push_rx_slice(ip_pkt);
                }
                _ => {}
            }
        }

        let ts = smol_now();
        if matches!(
            iface.poll(ts, &mut device, &mut sockets),
            smoltcp::iface::PollResult::SocketStateChanged
        ) {
            did_work = true;
        }

        let now = StdInstant::now();
        let mut i = 0;
        while i < flows.len() {
            let mut drop_flow = false;
            {
                let flow = &mut flows[i];
                let sock = sockets.get_mut::<tcp::Socket>(flow.handle);

                if flow.bridge.is_none()
                    && !flow.bridge_eof
                    && matches!(sock.state(), TcpState::Established | TcpState::CloseWait)
                {
                    if ensure_bridge_connected(flow, bridge_listen_addr) {
                        flow.last_active = now;
                        did_work = true;
                    } else {
                        sock.abort();
                        drop_flow = true;
                    }
                }

                if !flow.bridge_eof && sock.can_recv() && flow.to_bridge.len() < TCP_SOCKET_BUF_BYTES
                {
                    let room = TCP_SOCKET_BUF_BYTES - flow.to_bridge.len();
                    let _ = sock.recv(|data| {
                        let take = data.len().min(room);
                        flow.to_bridge.extend(&data[..take]);
                        if take > 0 {
                            flow.last_active = now;
                            did_work = true;
                        }
                        (take, ())
                    });
                }

                if !flow.to_bridge.is_empty() {
                    if let Some(ref mut bridge) = flow.bridge {
                        let (a, _) = flow.to_bridge.as_slices();
                        match bridge.write(a) {
                            Ok(0) => {
                                flow.bridge = None;
                                flow.bridge_eof = true;
                                flow.closing_since.get_or_insert(now);
                                did_work = true;
                            }
                            Ok(n) => {
                                flow.to_bridge.drain(..n);
                                flow.last_active = now;
                                did_work = true;
                            }
                            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                            Err(_) => {
                                flow.bridge = None;
                                flow.bridge_eof = true;
                                sock.abort();
                                drop_flow = true;
                            }
                        }
                    } else {
                        flow.to_bridge.clear();
                    }
                }

                for _ in 0..4 {
                    if flow.bridge_eof || drop_flow || flow.to_smol.len() >= TCP_SOCKET_BUF_BYTES {
                        break;
                    }
                    let Some(ref mut bridge) = flow.bridge else {
                        break;
                    };
                    let max_read = (TCP_SOCKET_BUF_BYTES - flow.to_smol.len()).min(tmp_buf.len());
                    match bridge.read(&mut tmp_buf[..max_read]) {
                        Ok(0) => {
                            // Peer (dae-resident-tcp) finished and sent FIN.
                            // Immediately close & drop loopback TcpStream so kernel never piles up CLOSE_WAIT/FIN_WAIT_2!
                            flow.bridge_eof = true;
                            flow.bridge = None;
                            flow.to_bridge.clear();
                            flow.closing_since.get_or_insert(now);
                            did_work = true;
                            break;
                        }
                        Ok(n) => {
                            flow.to_smol.extend(&tmp_buf[..n]);
                            flow.last_active = now;
                            did_work = true;
                        }
                        Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                        Err(_) => {
                            flow.bridge = None;
                            flow.bridge_eof = true;
                            sock.abort();
                            drop_flow = true;
                            break;
                        }
                    }
                }

                if !flow.to_smol.is_empty() && sock.can_send() {
                    let (a, _) = flow.to_smol.as_slices();
                    if let Ok(sent) = sock.send_slice(a) {
                        if sent > 0 {
                            flow.to_smol.drain(..sent);
                            flow.last_active = now;
                            did_work = true;
                        }
                    }
                }

                if flow.bridge_eof && flow.to_smol.is_empty() && !flow.smol_closed_send {
                    sock.close();
                    flow.smol_closed_send = true;
                    flow.closing_since.get_or_insert(now);
                    did_work = true;
                }

                let state = sock.state();
                if matches!(state, TcpState::CloseWait | TcpState::Closed)
                    && flow.to_bridge.is_empty()
                    && !flow.bridge_write_shutdown
                {
                    if let Some(ref bridge) = flow.bridge {
                        let _ = bridge.shutdown(std::net::Shutdown::Write);
                    }
                    flow.bridge_write_shutdown = true;
                    flow.closing_since.get_or_insert(now);
                }

                // Aggressive, leak-free teardown for closed, half-open, and post-EOF states:
                let half_open_expired = matches!(state, TcpState::Listen | TcpState::SynReceived)
                    && now.duration_since(flow.last_active) > HALF_OPEN_TCP_TIMEOUT;
                let closing_expired = flow.bridge_eof
                    && flow.to_smol.is_empty()
                    && flow
                        .closing_since
                        .is_some_and(|t| now.duration_since(t) > CLOSING_TCP_TIMEOUT);
                let half_closed_expired = flow.bridge_write_shutdown
                    && now.duration_since(flow.last_active) > HALF_CLOSED_TCP_TIMEOUT;

                if state == TcpState::Closed
                    || (flow.bridge_eof
                        && flow.to_smol.is_empty()
                        && matches!(
                            state,
                            TcpState::TimeWait
                                | TcpState::Closed
                                | TcpState::Closing
                                | TcpState::LastAck
                        ))
                    || half_open_expired
                    || closing_expired
                    || half_closed_expired
                    || now.duration_since(flow.last_active) > IDLE_TCP_TIMEOUT
                {
                    flow.bridge = None;
                    sock.abort();
                    drop_flow = true;
                }
            }

            if drop_flow {
                let mut removed = flows.swap_remove(i);
                removed.bridge = None;
                active_tuples.remove(&(removed.peer, removed.original_dst));
                sockets.remove(removed.handle);
                did_work = true;
            } else {
                i += 1;
            }
        }

        if did_work {
            iface.poll(smol_now(), &mut device, &mut sockets);
        }

        while let Some(pkt) = device.tx_queue.pop_front() {
            if let Some(af) = af_prefix_for_ip_packet(&pkt) {
                let _ = write_tun_packet_iov(tun_fd.as_raw_fd(), &af, &pkt);
                did_work = true;
            }
            device.recycle_buf(pkt);
        }

        if last_cleanup.elapsed() >= Duration::from_secs(30) {
            last_cleanup = StdInstant::now();
            if let Ok(mut map) = FREEBSD_TCP_BRIDGE_MAP.lock() {
                if map.len() > MAX_ACTIVE_TCP_FLOWS * 2 {
                    map.clear();
                }
            }
        }

        if !did_work {
            pollfds.clear();
            pollfds.push(libc::pollfd {
                fd: tun_fd.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            });
            for flow in &flows {
                let mut ev: libc::c_short = 0;
                if !flow.bridge_eof && flow.to_smol.len() < TCP_SOCKET_BUF_BYTES {
                    ev |= libc::POLLIN;
                }
                if !flow.to_bridge.is_empty() {
                    ev |= libc::POLLOUT;
                }
                if ev != 0 {
                    if let Some(ref bridge) = flow.bridge {
                        pollfds.push(libc::pollfd {
                            fd: bridge.as_raw_fd(),
                            events: ev,
                            revents: 0,
                        });
                    }
                }
            }
            let wait_ms = iface
                .poll_delay(smol_now(), &sockets)
                .map(|d| (d.total_millis() as i32).clamp(1, POLL_MAX_WAIT_MS))
                .unwrap_or(POLL_MAX_WAIT_MS);
            unsafe {
                libc::poll(pollfds.as_mut_ptr(), pollfds.len() as libc::nfds_t, wait_ms);
            }
        }
    }
}

fn accept_new_tcp_flow(
    sockets: &mut SocketSet<'_>,
    _bridge_listen_addr: SocketAddr,
    peer: SocketAddr,
    original_dst: SocketAddr,
) -> Option<TcpBridgeFlow> {
    let rx_buf = tcp::SocketBuffer::new(vec![0u8; TCP_SOCKET_BUF_BYTES]);
    let tx_buf = tcp::SocketBuffer::new(vec![0u8; TCP_SOCKET_BUF_BYTES]);
    let mut socket = tcp::Socket::new(rx_buf, tx_buf);
    socket.set_nagle_enabled(false);
    socket.set_ack_delay(None);
    let listen_ep = to_smol_endpoint(original_dst);
    if socket.listen(listen_ep).is_err() {
        return None;
    }
    let handle = sockets.add(socket);
    Some(TcpBridgeFlow {
        handle,
        bridge: None,
        peer,
        original_dst,
        to_bridge: VecDeque::new(),
        to_smol: VecDeque::new(),
        bridge_eof: false,
        bridge_write_shutdown: false,
        smol_closed_send: false,
        closing_since: None,
        last_active: StdInstant::now(),
    })
}

fn ensure_bridge_connected(flow: &mut TcpBridgeFlow, bridge_listen_addr: SocketAddr) -> bool {
    if flow.bridge.is_some() {
        return true;
    }
    let SocketAddr::V4(dst_v4) = bridge_listen_addr else {
        return false;
    };

    // 1. Create socket and bind to 127.0.0.1:0 FIRST so we know the exact ephemeral port
    //    BEFORE initiating connect() — 100% eliminating the accept() vs map.insert() race!
    let fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_STREAM, 0) };
    if fd < 0 {
        return false;
    }
    let mut bind_addr: libc::sockaddr_in = unsafe { std::mem::zeroed() };
    bind_addr.sin_len = std::mem::size_of::<libc::sockaddr_in>() as u8;
    bind_addr.sin_family = libc::AF_INET as libc::sa_family_t;
    bind_addr.sin_port = 0;
    bind_addr.sin_addr = libc::in_addr {
        s_addr: u32::from_ne_bytes([127, 0, 0, 1]),
    };
    if unsafe {
        libc::bind(
            fd,
            (&bind_addr as *const libc::sockaddr_in).cast::<libc::sockaddr>(),
            std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
        )
    } != 0
    {
        unsafe { libc::close(fd) };
        return false;
    }

    let mut local_sin: libc::sockaddr_in = unsafe { std::mem::zeroed() };
    let mut local_len = std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t;
    if unsafe {
        libc::getsockname(
            fd,
            (&mut local_sin as *mut libc::sockaddr_in).cast::<libc::sockaddr>(),
            &mut local_len,
        )
    } != 0
    {
        unsafe { libc::close(fd) };
        return false;
    }
    let local_port = u16::from_be(local_sin.sin_port);
    let local_bridge_addr = SocketAddr::V4(std::net::SocketAddrV4::new(
        std::net::Ipv4Addr::LOCALHOST,
        local_port,
    ));

    // 2. Register metadata BEFORE connect() so accept_loop NEVER sees a missing entry.
    if let Ok(mut map) = FREEBSD_TCP_BRIDGE_MAP.lock() {
        map.insert(local_bridge_addr, (flow.peer, flow.original_dst));
    }

    // 3. Now connect to the loopback bridge listener.
    let mut dst_sin: libc::sockaddr_in = unsafe { std::mem::zeroed() };
    dst_sin.sin_len = std::mem::size_of::<libc::sockaddr_in>() as u8;
    dst_sin.sin_family = libc::AF_INET as libc::sa_family_t;
    dst_sin.sin_port = dst_v4.port().to_be();
    dst_sin.sin_addr = libc::in_addr {
        s_addr: u32::from_ne_bytes(dst_v4.ip().octets()),
    };
    if unsafe {
        libc::connect(
            fd,
            (&dst_sin as *const libc::sockaddr_in).cast::<libc::sockaddr>(),
            std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
        )
    } != 0
    {
        if let Ok(mut map) = FREEBSD_TCP_BRIDGE_MAP.lock() {
            map.remove(&local_bridge_addr);
        }
        unsafe { libc::close(fd) };
        return false;
    }

    let bridge = unsafe { TcpStream::from_raw_fd(fd) };
    let _ = bridge.set_nodelay(true);
    let _ = bridge.set_nonblocking(true);
    flow.bridge = Some(bridge);
    true
}

fn to_smol_endpoint(addr: SocketAddr) -> IpEndpoint {
    match addr {
        SocketAddr::V4(v4) => {
            let o = v4.ip().octets();
            IpEndpoint::new(IpAddress::Ipv4(Ipv4Address::new(o[0], o[1], o[2], o[3])), v4.port())
        }
        SocketAddr::V6(v6) => IpEndpoint::new(
            IpAddress::Ipv6(Ipv6Address::from_octets(v6.ip().octets())),
            v6.port(),
        ),
    }
}

fn write_tun_packet_iov(fd: libc::c_int, af: &[u8; 4], pkt: &[u8]) -> io::Result<()> {
    let iov = [
        libc::iovec {
            iov_base: af.as_ptr() as *mut libc::c_void,
            iov_len: af.len(),
        },
        libc::iovec {
            iov_base: pkt.as_ptr() as *mut libc::c_void,
            iov_len: pkt.len(),
        },
    ];
    let rc = unsafe { libc::writev(fd, iov.as_ptr(), 2) };
    if rc < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

fn write_tun_frame(fd: libc::c_int, frame: &[u8]) -> io::Result<()> {
    let rc = unsafe {
        libc::write(
            fd,
            frame.as_ptr().cast::<libc::c_void>(),
            frame.len(),
        )
    };
    if rc < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

fn smol_now() -> SmolInstant {
    static EPOCH: std::sync::OnceLock<StdInstant> = std::sync::OnceLock::new();
    let start = EPOCH.get_or_init(StdInstant::now);
    let micros = start.elapsed().as_micros().min(i64::MAX as u128) as i64;
    SmolInstant::from_micros(micros)
}
