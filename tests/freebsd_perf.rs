//! Offline TUN benchmark. Uses only a Unix datagram pair and a loopback TCP listener.
//! No physical interface, config database, PF, TUN device or external host is accessed.
#![allow(unexpected_cfgs)]
use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpListener};
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::net::UnixDatagram;
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};
use std::thread;
use std::time::{Duration, Instant};

use dae_datapath::udp_io::UdpOriginalDstPacket;
#[cfg(not(daed_original))]
use dae_resident_dataplane::freebsd_tun::tcp_stack;
use dae_resident_dataplane::freebsd_tun::{l3_udp, take_tcp_bridge_metadata};
#[cfg(daed_original)]
mod original {
    pub use dae_resident_dataplane::freebsd_tun::{FREEBSD_TCP_BRIDGE_MAP, l3_udp};
    pub mod tcp_stack;
}
use dae_resident_udp::TunUdpReplySink;
#[cfg(daed_original)]
use original::tcp_stack;
use serde_json::{Value, json};
use smoltcp::iface::{Config, Interface, SocketSet};
use smoltcp::phy::{Device, DeviceCapabilities, Medium, RxToken, TxToken};
use smoltcp::socket::tcp;
use smoltcp::time::Instant as T;
use smoltcp::wire::{HardwareAddress, IpAddress, IpCidr, Ipv4Address};
use tokio::sync::mpsc;

fn thread_us() -> u64 {
    let mut t: libc::timespec = unsafe { std::mem::zeroed() };
    assert_eq!(
        unsafe { libc::clock_gettime(libc::CLOCK_THREAD_CPUTIME_ID, &mut t) },
        0
    );
    t.tv_sec as u64 * 1_000_000 + t.tv_nsec as u64 / 1000
}
struct Bench {
    pipe: UnixDatagram,
    listener: TcpListener,
    stop: Arc<AtomicBool>,
    worker: thread::JoinHandle<u64>,
    reply: TunUdpReplySink,
    ingress: mpsc::Receiver<UdpOriginalDstPacket>,
    #[cfg(not(daed_original))]
    metrics: Arc<tcp_stack::Counters>,
}
impl Bench {
    fn new() -> Self {
        let (a, b) = UnixDatagram::pair().unwrap();
        for s in [&a, &b] {
            s.set_nonblocking(true).unwrap();
            let size: libc::c_int = 1024 * 1024;
            for opt in [libc::SO_SNDBUF, libc::SO_RCVBUF] {
                if opt == libc::SO_SNDBUF
                    && std::env::var_os("DAED_LAB_TIGHT").is_some()
                    && s.as_raw_fd() == b.as_raw_fd()
                {
                    continue;
                }
                let rc = unsafe {
                    libc::setsockopt(
                        s.as_raw_fd(),
                        libc::SOL_SOCKET,
                        opt,
                        (&size as *const libc::c_int).cast(),
                        std::mem::size_of_val(&size) as _,
                    )
                };
                assert_eq!(rc, 0, "{}", io::Error::last_os_error());
            }
        }
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let addr = listener.local_addr().unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let work_stop = stop.clone();
        let fd: OwnedFd = b.into();
        #[cfg(daed_original)]
        let (reply, ingress, worker) = {
            let (rq, ingress) = mpsc::channel(2048);
            let (tx, rx) = std::sync::mpsc::sync_channel(4096);
            let reply = tcp_stack::make_udp_reply_sink(tx);
            let worker = thread::spawn(move || {
                let st = thread_us();
                tcp_stack::run_tun_event_loop(fd, 1500, addr, rq, rx, work_stop);
                thread_us() - st
            });
            (reply, ingress, worker)
        };
        #[cfg(not(daed_original))]
        let (reply, ingress, worker, metrics) = {
            let (io, ingress, reply, metrics) = tcp_stack::TunIo::new().unwrap();
            let worker = thread::spawn(move || {
                let st = thread_us();
                io.run(fd, 1500, addr, work_stop);
                thread_us() - st
            });
            (reply, ingress, worker, metrics)
        };
        Self {
            pipe: a,
            listener,
            stop,
            worker,
            reply,
            ingress,
            #[cfg(not(daed_original))]
            metrics,
        }
    }
    fn finish(self) -> (u64, Value) {
        self.stop.store(true, Ordering::Release);
        // Let the bounded wait expire. No synthetic short frame at shutdown.
        let cost = self.worker.join().unwrap();
        #[cfg(daed_original)]
        let stats = Value::Null;
        #[cfg(not(daed_original))]
        let stats = self.metrics.snapshot();
        (cost, stats)
    }
}
fn wait_read(s: &UnixDatagram, ms: i32) -> bool {
    let mut item = libc::pollfd {
        fd: s.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };
    unsafe { libc::poll(&mut item, 1, ms) > 0 }
}
fn udp_test(idle: usize, burst: usize) {
    let mut b = Bench::new();
    let src: SocketAddr = "192.0.2.10:59000".parse().unwrap();
    let dst: SocketAddr = "198.51.100.3:53".parse().unwrap();
    let mut buf = [0u8; 2000];
    let mut samples = Vec::new();
    for i in 0..idle {
        thread::sleep(Duration::from_micros(750 + (i * 199 % 1301) as u64));
        let stamp = Instant::now();
        let data = (i as u64).to_be_bytes();
        (b.reply)(dst, src, &data).unwrap();
        assert!(wait_read(&b.pipe, 1000));
        let n = b.pipe.recv(&mut buf).unwrap();
        let micros = stamp.elapsed().as_micros() as u64;
        let p = l3_udp::parse_l3_udp(&buf[4..n]).unwrap();
        assert_eq!((p.src, p.dst, p.payload), (dst, src, &data[..]));
        samples.push(micros);
    }
    samples.sort_unstable();
    let mut data = [0u8; 320];
    let start = Instant::now();
    let mut seen = 0;
    for base in (0..burst).step_by(16) {
        for n in base..(base + 16).min(burst) {
            data[0..8].copy_from_slice(&(n as u64).to_be_bytes());
            let packet = l3_udp::encode_tun_udp_frame(src, dst, &data).unwrap();
            b.pipe.send(&packet).unwrap();
        }
        while seen < (base + 16).min(burst) {
            let pkt = b.ingress.blocking_recv().unwrap();
            assert_eq!(pkt.peer, src);
            assert_eq!(pkt.original_dst, Some(dst));
            assert_eq!(&pkt.payload.as_slice()[..8], &(seen as u64).to_be_bytes());
            seen += 1;
        }
    }
    let us = start.elapsed().as_micros() as u64;
    let (cpu, m) = b.finish();
    println!(
        "{}",
        json!({"test":"udp","idle":idle,"median_us":samples[idle/2],"p95_us":samples[idle*95/100],"max_us":samples.last(),"packets":seen,"burst_us":us,"worker_us":cpu,"stats":m})
    );
}

struct Wire<'a> {
    pipe: &'a UnixDatagram,
    rx: [u8; 2048],
    tx: [u8; 2048],
}
struct Incoming<'a>(&'a [u8]);
struct Outgoing<'a>(&'a UnixDatagram, &'a mut [u8]);
impl RxToken for Incoming<'_> {
    fn consume<R, F: FnOnce(&[u8]) -> R>(self, f: F) -> R {
        f(self.0)
    }
}
impl TxToken for Outgoing<'_> {
    fn consume<R, F: FnOnce(&mut [u8]) -> R>(self, len: usize, f: F) -> R {
        self.1[..4].copy_from_slice(&l3_udp::FREEBSD_AF_INET.to_be_bytes());
        let r = f(&mut self.1[4..4 + len]);
        assert_eq!(self.0.send(&self.1[..len + 4]).unwrap(), len + 4);
        r
    }
}
impl Device for Wire<'_> {
    type RxToken<'a>
        = Incoming<'a>
    where
        Self: 'a;
    type TxToken<'a>
        = Outgoing<'a>
    where
        Self: 'a;
    fn receive(&mut self, _: T) -> Option<(Incoming<'_>, Outgoing<'_>)> {
        let len = self.pipe.recv(&mut self.rx).ok()?;
        Some((
            Incoming(&self.rx[4..len]),
            Outgoing(self.pipe, &mut self.tx),
        ))
    }
    fn transmit(&mut self, _: T) -> Option<Outgoing<'_>> {
        Some(Outgoing(self.pipe, &mut self.tx))
    }
    fn capabilities(&self) -> DeviceCapabilities {
        let mut c = DeviceCapabilities::default();
        c.medium = Medium::Ip;
        c.max_transmission_unit = 1500;
        c
    }
}

fn block(k: usize) -> Vec<u8> {
    (0usize..8192)
        .map(|j| (j.wrapping_mul(121) ^ (j >> 4) ^ (k * 151)) as u8)
        .collect()
}
fn verify(buf: &[u8], key: &[u8], mut offset: usize) {
    let mut rest = buf;
    while !rest.is_empty() {
        let start = offset % key.len();
        let n = rest.len().min(key.len() - start);
        assert_eq!(
            &rest[..n],
            &key[start..start + n],
            "stream mismatch at {offset}"
        );
        offset += n;
        rest = &rest[n..];
    }
}
fn tcp_test(count: usize, busy: usize, each: usize, upload: bool, half: bool) {
    assert!(count <= 256 && busy > 0 && busy <= count);
    let b = Bench::new();
    let mut dev = Wire {
        pipe: &b.pipe,
        rx: [0; 2048],
        tx: [0; 2048],
    };
    let mut iface = Interface::new(Config::new(HardwareAddress::Ip), &mut dev, T::ZERO);
    let local = IpAddress::Ipv4(Ipv4Address::new(192, 0, 2, 10));
    let remote = IpAddress::Ipv4(Ipv4Address::new(192, 0, 2, 200));
    iface.update_ip_addrs(|a| a.push(IpCidr::new(local, 24)).unwrap());
    let mut clients = SocketSet::new(Vec::new());
    let mut handles = Vec::new();
    let mut servers = Vec::new();
    let mut keys = Vec::new();
    for i in 0..count {
        let rx = tcp::SocketBuffer::new(vec![0; 65536]);
        let tx = tcp::SocketBuffer::new(vec![0; 65536]);
        let mut c = tcp::Socket::new(rx, tx);
        c.set_nagle_enabled(false);
        c.set_ack_delay(None);
        c.connect(iface.context(), (remote, 443), (local, (24000 + i) as u16))
            .unwrap();
        handles.push(clients.add(c));
        servers.push(None);
        keys.push(block(i));
    }
    let mut connected = 0;
    let mut sent = vec![0usize; count];
    let mut recv = vec![0usize; count];
    let mut buf = [0u8; 16384];
    let born = Instant::now();
    // "up" exercises one client dispatch per poll; "stream" permits a train
    // of up to 16 sends before the same client waits for an ACK or a read.
    let continuous = std::env::args().nth(1).as_deref() == Some("stream");
    let reset = std::env::args().nth(1).as_deref() == Some("bridge-reset");
    let mut ready = None;
    let mut client_fin = vec![false; count];
    let mut server_fin = vec![false; count];
    let mut client_eof = vec![false; count];
    let mut server_eof = vec![false; count];
    let mut reverse_sent = vec![0usize; count];
    let mut reverse_got = vec![0usize; count];
    loop {
        assert!(
            born.elapsed() < Duration::from_secs(20),
            "timeout accepted={connected} sent={sent:?} received={recv:?}"
        );
        let ts = T::from_micros(born.elapsed().as_micros() as i64);
        iface.poll(ts, &mut dev, &mut clients);
        while let Ok((s, a)) = b.listener.accept() {
            let (peer, dst) = take_tcp_bridge_metadata(a).expect("bridge metadata");
            assert_eq!(dst, "192.0.2.200:443".parse::<SocketAddr>().unwrap());
            let idx = peer.port() as usize - 24000;
            assert!(servers[idx].is_none());
            s.set_nonblocking(true).unwrap();
            s.set_nodelay(true).unwrap();
            servers[idx] = Some(s);
            connected += 1;
        }
        if connected == count && ready.is_none() {
            ready = Some(Instant::now());
            if reset {
                // Force an abortive close on the test's own loopback sockets only.
                // A completely idle client must still learn about this failure.
                for srv in servers.iter_mut().take(busy) {
                    let stream = srv.take().unwrap();
                    let linger = libc::linger {
                        l_onoff: 1,
                        l_linger: 0,
                    };
                    // SAFETY: the stream owns a valid fd and linger is initialized.
                    let rc = unsafe {
                        libc::setsockopt(
                            stream.as_raw_fd(),
                            libc::SOL_SOCKET,
                            libc::SO_LINGER,
                            (&linger as *const libc::linger).cast(),
                            std::mem::size_of_val(&linger) as _,
                        )
                    };
                    assert_eq!(rc, 0);
                    drop(stream);
                }
            }
        }
        if reset {
            if let Some(start) = ready {
                let closed = handles
                    .iter()
                    .take(busy)
                    .filter(|h| clients.get::<tcp::Socket>(**h).state() == tcp::State::Closed)
                    .count();
                assert!(
                    start.elapsed() < Duration::from_secs(1),
                    "only {closed}/{busy} idle clients received the connection reset within 1 s"
                );
                if closed == busy {
                    // Check the surviving connections after the table has compacted.
                    for k in busy..count {
                        let sock = clients.get_mut::<tcp::Socket>(handles[k]);
                        if sent[k] == 0 {
                            servers[k]
                                .as_mut()
                                .unwrap()
                                .write_all(&keys[k][..64])
                                .unwrap();
                            sent[k] = 64;
                        }
                        if sock.can_recv() {
                            let n = sock.recv_slice(&mut buf).unwrap();
                            verify(&buf[..n], &keys[k], recv[k]);
                            recv[k] += n;
                        }
                    }
                    if recv[busy..].iter().all(|&n| n == 64) {
                        break;
                    }
                }
            }
            wait_read(&b.pipe, 1);
            continue;
        }
        let mut progress = false;
        if let Some(started) = ready.filter(|_| half) {
            // Exchange data past FIN in each direction. Stagger readers, keeping
            // other flows active while some run into socket backpressure.
            for k in 0..busy {
                let key = &keys[k];
                let socket = clients.get_mut::<tcp::Socket>(handles[k]);
                let stream = servers[k].as_mut().unwrap();
                let held = k % 2 == 0 && started.elapsed() < Duration::from_millis(145);
                let size = each + k * 193;
                if (upload || client_eof[k]) && !client_fin[k] && socket.can_send() {
                    let offset = sent[k] % key.len();
                    let n = (size - sent[k]).min(key.len() - offset);
                    let wrote = socket.send_slice(&key[offset..offset + n]).unwrap();
                    sent[k] += wrote;
                    progress |= wrote != 0;
                    if sent[k] == size {
                        socket.close();
                        client_fin[k] = true;
                    }
                }
                if !server_eof[k] && !(held && upload) {
                    match stream.read(&mut buf) {
                        Ok(0) => {
                            assert_eq!(recv[k], size);
                            server_eof[k] = true;
                        }
                        Ok(n) => {
                            verify(&buf[..n], key, recv[k]);
                            recv[k] += n;
                            progress = true;
                        }
                        Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                        Err(e) => panic!("{e}"),
                    }
                }
                if (!upload || server_eof[k]) && !server_fin[k] {
                    let offset = reverse_sent[k] % key.len();
                    let n = (size - reverse_sent[k]).min(key.len() - offset);
                    match stream.write(&key[offset..offset + n]) {
                        Ok(n) => {
                            assert_ne!(n, 0);
                            reverse_sent[k] += n;
                            progress = true;
                        }
                        Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                        Err(e) => panic!("{e}"),
                    }
                    if reverse_sent[k] == size {
                        stream.shutdown(std::net::Shutdown::Write).unwrap();
                        server_fin[k] = true;
                    }
                }
                if !client_eof[k] && !(!upload && held) {
                    if socket.can_recv() {
                        let n = socket.recv_slice(&mut buf).unwrap();
                        verify(&buf[..n], key, reverse_got[k]);
                        reverse_got[k] += n;
                        progress |= n != 0;
                    }
                    if !socket.may_recv() {
                        assert_eq!(reverse_got[k], size);
                        client_eof[k] = true;
                    }
                }
            }
            if client_eof[..busy].iter().all(|&v| v) && server_eof[..busy].iter().all(|&v| v) {
                assert_eq!(recv, reverse_got);
                assert_eq!(sent, reverse_sent);
                break;
            }
        } else if ready.is_some() {
            for i in 0..busy {
                let k = count - 1 - i; // exercise connections near the end of the socket set
                let key = &keys[k];
                let socket = clients.get_mut::<tcp::Socket>(handles[k]);
                let stream = servers[k].as_mut().unwrap();
                for _ in 0..8 {
                    if sent[k] >= each {
                        break;
                    }
                    let offset = sent[k] % key.len();
                    let n = (each - sent[k]).min(key.len() - offset);
                    let data = &key[offset..offset + n];
                    let len = if upload {
                        if !socket.can_send() {
                            break;
                        }
                        socket.send_slice(data).unwrap()
                    } else {
                        match stream.write(data) {
                            Ok(n) => n,
                            Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                            Err(e) => panic!("{e}"),
                        }
                    };
                    if len == 0 {
                        break;
                    }
                    sent[k] += len;
                    progress = true;
                }
                loop {
                    if recv[k] >= each {
                        break;
                    }
                    let n = if upload {
                        match stream.read(&mut buf) {
                            Ok(0) => panic!("premature EOF"),
                            Ok(n) => n,
                            Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                            Err(e) => panic!("{e}"),
                        }
                    } else {
                        if !socket.can_recv() {
                            break;
                        }
                        socket.recv_slice(&mut buf).unwrap()
                    };
                    if n == 0 {
                        break;
                    }
                    verify(&buf[..n], key, recv[k]);
                    recv[k] += n;
                    progress = true;
                    assert!(recv[k] <= each);
                }
            }
            if recv.iter().sum::<usize>() == each * busy {
                break;
            }
        }
        if continuous && ready.is_some() {
            for _ in 1..16 {
                if !matches!(
                    iface.poll_egress(ts, &mut dev, &mut clients),
                    smoltcp::iface::PollResult::SocketStateChanged
                ) {
                    break;
                }
                progress = true;
            }
        }
        if !progress {
            wait_read(&b.pipe, 1);
        }
    }
    let elapsed = ready.unwrap().elapsed();
    let setup = ready.unwrap().duration_since(born);
    if reset {
        // A reset reaches the client during egress, but the completed socket
        // leaves the flow table on the next pass. Wait for a later reply before
        // asking the worker to stop, without sleeping or inflating reset time.
        let client: SocketAddr = "192.0.2.10:59000".parse().unwrap();
        let server: SocketAddr = "198.51.100.3:53".parse().unwrap();
        (b.reply)(server, client, b"drained").unwrap();
        let deadline = Instant::now() + Duration::from_secs(1);
        loop {
            assert!(
                Instant::now() < deadline && wait_read(&b.pipe, 1000),
                "worker did not drain"
            );
            let n = b.pipe.recv(&mut buf).unwrap();
            if let Some(packet) = l3_udp::parse_l3_udp(&buf[4..n]) {
                assert_eq!(
                    (packet.src, packet.dst, packet.payload),
                    (server, client, &b"drained"[..])
                );
                break;
            }
        }
    }
    let (cpu, m) = b.finish();
    if reset {
        assert_eq!(m["bridge_errors"], busy);
        assert_eq!(m["tcp_active"], count - busy);
        println!(
            "{}",
            json!({"test":"bridge-reset","closed":busy,"survived":count-busy,
            "worker_us":cpu,"elapsed_us":elapsed.as_micros() as u64,"stats":m})
        );
        return;
    }
    if half {
        let bytes = recv.iter().sum::<usize>();
        assert_eq!(m["to_bridge_bytes"], bytes as u64);
        assert_eq!(m["from_bridge_bytes"], bytes as u64);
        println!(
            "{}",
            json!({"test":"halfclose","verified_both":bytes,"connections":count,"worker_us":cpu,"elapsed_us":elapsed.as_micros() as u64,"stats":m})
        );
        return;
    }
    println!(
        "{}",
        json!({"test":if continuous{"stream"}else if upload{"upload"}else{"download"},"connections":count,"active":busy,"bytes":each*busy,"setup_us":setup.as_micros() as u64,"elapsed_us":elapsed.as_micros() as u64,"worker_us":cpu,"stats":m})
    );
}
fn main() {
    let args: Vec<_> = std::env::args().collect();
    let val = |i: usize| args[i].parse::<usize>().unwrap();
    match args[1].as_str() {
        "udp" => udp_test(val(2), val(3)),
        "bridge-reset" => tcp_test(val(2), val(3), 0, false, false),
        "down" | "up" | "stream" => tcp_test(val(2), val(3), val(4), args[1] != "down", false),
        "client-fin" | "server-fin" => {
            tcp_test(val(2), val(3), val(4), args[1] == "client-fin", true)
        }
        _ => panic!("expected udp, down, up, stream, client-fin, server-fin or bridge-reset"),
    }
}
