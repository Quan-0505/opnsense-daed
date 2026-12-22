// Synthetic TCP traffic on an isolated TAP. Same pattern on both ends.
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::sync::{
    Arc, Barrier,
    atomic::{AtomicBool, Ordering},
};
use std::{
    thread,
    time::{Duration, Instant},
};
fn safe(sock: &TcpStream) {
    sock.set_nodelay(true).unwrap();
    sock.set_read_timeout(Some(Duration::from_secs(15)))
        .unwrap();
    sock.set_write_timeout(Some(Duration::from_secs(15)))
        .unwrap();
}
fn read_n<const N: usize>(s: &mut TcpStream) -> [u8; N] {
    let mut r = [0; N];
    s.read_exact(&mut r).unwrap();
    r
}
fn parse() -> (usize, usize, usize, String, SocketAddr, usize) {
    let a = std::env::args().collect::<Vec<_>>();
    let n: usize = a[1].parse().unwrap();
    let busy: usize = a[2].parse().unwrap();
    let size: usize = a[3].parse().unwrap();
    let mode = a[4].clone();
    let slot: usize = a[5].parse().unwrap();
    let token: usize = std::env::var("WIRE_ID").unwrap().parse().unwrap();
    assert!(slot <= 2 && (2..=256).contains(&n) && (1..=64).contains(&busy) && busy < n);
    assert!(size > 0 && size <= 16 * 1024 * 1024 && size.is_multiple_of(65536));
    assert!(matches!(
        mode.as_str(),
        "mix" | "down" | "both" | "burst" | "ramp" | "thin"
    ));
    let dst = format!("198.19.8.{}:443", 10 + slot).parse().unwrap();
    (n, busy, size, mode, dst, token)
}
fn launch_streams(
    sockets: Vec<TcpStream>,
    busy: usize,
    mode: &str,
    size: usize,
    token: usize,
    barrier: Arc<Barrier>,
    client: bool,
) -> Vec<thread::JoinHandle<(TcpStream, Instant)>> {
    sockets
        .into_iter()
        .enumerate()
        .map(|(id, mut sock)| {
            let port = mode.to_string();
            let b = barrier.clone();
            thread::spawn(move || {
                let up = port != "down" && (port != "both" || id % 2 == 0);
                let sender = up == client;
                let payload: Vec<u8> = (0..65536)
                    .map(|i| ((i * 1009 + id * 17 + token * 7) % 251) as u8)
                    .collect();
                let mut data = payload.clone();
                if port == "burst" {
                    if sender {
                        sock.write_all(&payload).unwrap();
                        assert_eq!(read_n::<1>(&mut sock), [4]);
                    } else {
                        sock.read_exact(&mut data).unwrap();
                        assert_eq!(data, payload);
                        sock.write_all(&[4]).unwrap();
                    }
                }
                b.wait();
                if sender && port == "ramp" && id >= 4 {
                    thread::sleep(Duration::from_millis(12 + 4 * (id * 4 / busy) as u64));
                }
                for seq in 0..size / 65536 {
                    if sender {
                        data[..8].copy_from_slice(&(seq as u64).to_le_bytes());
                        let step = if port == "thin" { 512 } else { 65536 };
                        for chunk in data.chunks_exact(step) {
                            sock.write_all(chunk).unwrap();
                        }
                    } else {
                        sock.read_exact(&mut data).unwrap();
                        assert_eq!(&data[..8], &(seq as u64).to_le_bytes());
                        assert!(data[8..] == payload[8..]);
                    }
                }
                if sender {
                    assert_eq!(read_n::<1>(&mut sock), [42]);
                } else {
                    sock.write_all(&[42]).unwrap();
                }
                (sock, Instant::now())
            })
        })
        .collect()
}

#[cfg(target_os = "linux")]
mod side {
    use super::*;
    use std::net::{Ipv4Addr, UdpSocket};
    use std::os::fd::AsRawFd;
    // Namespace counters keep TCP loss probes and NIC drops separate from
    // FreeBSD's PF-to-TUN queue. Never sample a host outside this test TAP.
    fn stats() -> [u64; 14] {
        let mut report = [0; 14];
        let table = std::fs::read_to_string("/proc/net/netstat").unwrap();
        let mut lines = table.lines();
        let fields = lines.find(|l| l.starts_with("TcpExt:")).unwrap();
        let values = lines.next().unwrap();
        assert!(values.starts_with("TcpExt:"));
        for (i, name) in [
            "TCPTimeouts",
            "TCPLossProbes",
            "TCPLostRetransmit",
            "TCPFastRetrans",
            "TCPSpuriousRTOs",
            "TCPDSACKRecv",
            "TCPBacklogDrop",
            "TCPRcvQDrop",
            "TCPRetransFail",
            "TCPSACKReorder",
        ]
        .iter()
        .enumerate()
        {
            let pos = fields.split_whitespace().position(|s| s == *name).unwrap();
            report[i] = values.split_whitespace().nth(pos).unwrap().parse().unwrap();
        }
        let links = std::fs::read_to_string("/proc/net/dev").unwrap();
        let tap = links
            .lines()
            .find_map(|l| l.trim_start().strip_prefix("daedtap:"))
            .unwrap();
        for (i, col) in [2, 3, 10, 11].into_iter().enumerate() {
            report[10 + i] = tap.split_whitespace().nth(col).unwrap().parse().unwrap();
        }
        report
    }
    fn retrans(s: &TcpStream) -> u32 {
        unsafe extern "C" {
            fn wire_retrans(fd: i32) -> u32;
        }
        unsafe { wire_retrans(s.as_raw_fd()) }
    }
    pub(super) fn drive() {
        assert_eq!(std::env::var("DAED_WIRE_LAB").unwrap(), "tap-only");
        let mut ifaces: Vec<_> = std::fs::read_to_string("/proc/net/dev")
            .unwrap()
            .lines()
            .skip(2)
            .map(|l| l.split(':').next().unwrap().trim().to_string())
            .collect();
        ifaces.sort();
        assert_eq!(ifaces, ["daedtap", "lo"]);
        let (n, busy, size, mode, dst, token) = parse();
        let mut idle = Vec::new();
        let mut streams = Vec::new();
        let mut setup = Vec::new();
        for i in 0..n {
            let at = Instant::now();
            let mut s = TcpStream::connect_timeout(&dst, Duration::from_secs(3)).unwrap();
            assert_eq!(s.local_addr().unwrap().ip(), Ipv4Addr::new(198, 18, 10, 2));
            safe(&s);
            s.write_all(&(((token as u64) << 32) + i as u64).to_be_bytes())
                .unwrap();
            assert_eq!(read_n::<1>(&mut s), [7]);
            setup.push(at.elapsed().as_micros());
            if i + busy < n {
                idle.push(s)
            } else {
                streams.push(s)
            }
        }
        let mut ctrl = idle.pop().unwrap();
        let udp = UdpSocket::bind("198.18.10.2:0").unwrap();
        udp.connect(dst).unwrap();
        udp.set_read_timeout(Some(Duration::from_millis(6)))
            .unwrap();
        let mut data = [0x35; 72];
        data[..8].copy_from_slice(&(token as u64).to_le_bytes());
        let mut ready = false;
        for _ in 0..40 {
            udp.send(&data).unwrap();
            let mut r = [0; 100];
            if udp.recv(&mut r).unwrap_or(0) == 72 && r[..72] == data {
                ready = true;
                break;
            }
        }
        assert!(ready);
        let counters = stats();
        let rx = udp.try_clone().unwrap();
        let live = Arc::new(AtomicBool::new(true));
        let epoch = Instant::now();
        let b = Arc::new(Barrier::new(busy + 2));
        let ls = live.clone();
        let t = b.clone();
        let send = thread::spawn(move || {
            t.wait();
            let mut count = 0u64;
            let mut skipped = 0;
            let mut next = Instant::now();
            loop {
                count += 1;
                data[8..16].copy_from_slice(&(epoch.elapsed().as_micros() as u64).to_le_bytes());
                data[16..24].copy_from_slice(&count.to_le_bytes());
                assert_eq!(udp.send(&data).unwrap(), 72);
                next += Duration::from_millis(2);
                while Instant::now() > next {
                    next += Duration::from_millis(2);
                    skipped += 1;
                }
                thread::sleep(next.saturating_duration_since(Instant::now()));
                if !ls.load(Ordering::Acquire) {
                    break;
                }
            }
            (count, skipped)
        });
        let lr = live.clone();
        let receive = thread::spawn(move || {
            let mut values = Vec::new();
            let mut done = None;
            let mut last = 0;
            let mut r = [0u8; 128];
            loop {
                if !lr.load(Ordering::Acquire)
                    && done.get_or_insert_with(Instant::now).elapsed() >= Duration::from_millis(60)
                {
                    break;
                }
                match rx.recv(&mut r) {
                    Ok(72) => {
                        assert_eq!(r[..8], (token as u64).to_le_bytes());
                        if r[8..16] == [0x35; 8] {
                            continue;
                        }
                        let num = u64::from_le_bytes(r[16..24].try_into().unwrap());
                        assert!(num > last);
                        last = num;
                        assert_eq!(r[24..72], [0x35; 48]);
                        let stamp = u64::from_le_bytes(r[8..16].try_into().unwrap());
                        values.push(epoch.elapsed().as_micros() as u64 - stamp);
                    }
                    Err(e)
                        if matches!(
                            e.kind(),
                            std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                        ) => {}
                    _ => panic!("invalid probe"),
                }
            }
            values
        });
        let jobs = launch_streams(streams, busy, &mode, size, token, b.clone(), true);
        ctrl.write_all(&[17]).unwrap();
        assert_eq!(read_n::<1>(&mut ctrl), [18]);
        let mut tcp = Vec::new();
        let start = Instant::now();
        b.wait();
        loop {
            let mut r = [12u8; 96];
            r[1..9].copy_from_slice(&(tcp.len() as u64).to_be_bytes());
            let s = Instant::now();
            ctrl.write_all(&r).unwrap();
            assert_eq!(read_n::<96>(&mut ctrl), r);
            tcp.push(s.elapsed().as_micros());
            if jobs.iter().all(|j| j.is_finished()) {
                break;
            }
            thread::sleep(Duration::from_millis(2));
            if jobs.iter().all(|j| j.is_finished()) {
                break;
            }
        }
        live.store(false, Ordering::Release);
        let results = jobs
            .into_iter()
            .map(|j| j.join().unwrap())
            .collect::<Vec<_>>();
        let mut per = results
            .iter()
            .map(|x| x.1.duration_since(start).as_micros())
            .collect::<Vec<_>>();
        per.sort();
        let ctrl_rex = retrans(&ctrl);
        let rex: u32 = results.iter().map(|x| retrans(&x.0)).sum::<u32>() + ctrl_rex;
        let mut net = stats();
        for (value, start) in net.iter_mut().zip(counters) {
            *value -= start;
        }
        let (sent, skipped) = send.join().unwrap();
        ctrl.write_all(&[255; 96]).unwrap();
        assert_eq!(read_n::<1>(&mut ctrl), [19]);
        let udp = receive.join().unwrap();
        assert!(udp.len() <= sent as usize);
        ctrl.write_all(&[20]).unwrap();
        println!(
            "{{\"id\":{token},\"tcp\":{tcp:?},\"udp\":{udp:?},\"sent\":{sent},\"skipped\":{skipped},\"rex\":{rex},\"net\":{net:?},\"ctrl_rex\":{ctrl_rex},\"per\":{per:?},\"setup\":{setup:?}}}"
        );
        // The previous worker goes away after the last delivery marker.
        // Waiting for an ACK to a later FIN would leave orphaned sockets
        // retransmitting into subsequent trials in this network namespace.
        std::io::stdout().flush().unwrap();
        let mut finished = [0u8; 1];
        std::io::stdin().read_exact(&mut finished).unwrap();
        assert_eq!(finished, [24]);
        unsafe extern "C" {
            fn wire_finish(fd: i32);
        }
        for s in idle.iter().chain(results.iter().map(|r| &r.0)).chain([&ctrl]) {
            // SAFETY: all test descriptors are live and owned by this client.
            unsafe { wire_finish(s.as_raw_fd()) };
        }
        drop((ctrl, results, idle));
    }
}
#[cfg(target_os = "freebsd")]
mod side {
    use super::*;
    use dae_resident_dataplane::freebsd_tun::{take_tcp_bridge_metadata, tcp_stack};
    use std::net::TcpListener;
    use std::os::fd::{FromRawFd, OwnedFd};
    unsafe extern "C" {
        fn begin_counts();
        fn end_counts();
        fn pin_lab_thread(cpu: i32);
        fn lab_thread_clock() -> libc::clockid_t;
    }
    fn clock(which: libc::clockid_t) -> u64 {
        let mut ts: libc::timespec = unsafe { std::mem::zeroed() };
        assert_eq!(unsafe { libc::clock_gettime(which, &mut ts) }, 0);
        ts.tv_sec as u64 * 1000000 + ts.tv_nsec as u64 / 1000
    }
    pub(super) fn drive() {
        assert_eq!(
            std::fs::read_to_string("/etc/daed-lab-only")
                .unwrap()
                .trim(),
            "offline-vm-39"
        );
        assert_eq!(std::env::var("DAED_LAB_RUN").unwrap(), "/lab/plan310");
        assert_eq!(std::env::var("DAED_TUN_NAME").unwrap(), "vmtun39");
        let (n, busy, size, mode, dst, token) = parse();
        let a: Vec<_> = std::env::args().collect();
        let pin: i32 = a[7].parse().unwrap();
        let dev = unsafe { OwnedFd::from_raw_fd(a[6].parse().unwrap()) };
        let fd = dev.try_clone().unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let (io, mut ingress, reply, metrics) = tcp_stack::TunIo::new().unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let run = stop.clone();
        let (tx, rx) = std::sync::mpsc::sync_channel(1);
        let worker = thread::spawn(move || {
            unsafe {
                pin_lab_thread(pin);
            }
            tx.send(unsafe { lab_thread_clock() }).unwrap();
            io.run(fd, 1500, addr, run);
        });
        let worker_clock = rx.recv().unwrap();
        let udp_srv = thread::spawn(move || {
            let mut seen = 0;
            while let Some(pkt) = ingress.blocking_recv() {
                assert_eq!(pkt.original_dst, Some(dst));
                if pkt.payload[0..8] == (token as u64).to_le_bytes() {
                    assert_eq!(pkt.payload.len(), 72);
                    reply(dst, pkt.peer, &pkt.payload).unwrap();
                    seen += 1;
                }
            }
            seen
        });
        println!("WIRE_READY {token}");
        std::io::stdout().flush().unwrap();
        let mut streams = Vec::new();
        let mut idle = Vec::new();
        for i in 0..n {
            let (mut sock, peer) = listener.accept().unwrap();
            safe(&sock);
            let (s, d) = take_tcp_bridge_metadata(peer).unwrap();
            assert_eq!(d, dst);
            assert_eq!(s.ip().to_string(), "198.18.10.2");
            assert_eq!(
                read_n::<8>(&mut sock),
                (((token as u64) << 32) + i as u64).to_be_bytes()
            );
            sock.write_all(&[7]).unwrap();
            if i + busy < n {
                idle.push(sock)
            } else {
                streams.push(sock)
            }
        }
        let mut control = idle.pop().unwrap();
        let barrier = Arc::new(Barrier::new(busy + 1));
        let jobs = launch_streams(streams, busy, &mode, size, token, barrier.clone(), false);
        assert_eq!(read_n::<1>(&mut control), [17]);
        unsafe {
            begin_counts();
        }
        let start = Instant::now();
        let cpu0 = clock(worker_clock);
        let process0 = clock(libc::CLOCK_PROCESS_CPUTIME_ID);
        control.write_all(&[18]).unwrap();
        barrier.wait();
        loop {
            let r = read_n::<96>(&mut control);
            if r[0] == 255 {
                break;
            }
            assert_eq!(r[0], 12);
            control.write_all(&r).unwrap();
        }
        let held = jobs
            .into_iter()
            .map(|j| j.join().unwrap())
            .collect::<Vec<_>>();
        let cpu = clock(worker_clock) - cpu0;
        let process = clock(libc::CLOCK_PROCESS_CPUTIME_ID) - process0;
        let us = start.elapsed().as_micros();
        unsafe {
            end_counts();
        }
        control.write_all(&[19]).unwrap();
        assert_eq!(read_n::<1>(&mut control), [20]);
        stop.store(true, Ordering::Release);
        worker.join().unwrap();
        let echoes = udp_srv.join().unwrap();
        let m = metrics.snapshot();
        for k in [
            "tcp_rejected",
            "tun_queue_full",
            "tun_read_errors",
            "tun_write_errors",
            "bridge_errors",
            "poll_errors",
            "signal_errors",
            "tun_pending",
        ] {
            assert_eq!(m[k], 0, "{k}");
        }
        assert_eq!(m["tcp_connected"], n);
        assert!(echoes > 0);
        println!(
            "WIRE_DONE {}",
            serde_json::json!({"id":token,"n":n,"busy":busy,"us":us,
        "cpu":cpu,"process":process,"echoes":echoes,"peak":m["tcp_peak"],
        "turns":m["turns"],"rx":m["tun_read_packets"],"tx":m["tun_written_packets"],
        "batch":m["batch"],"writer":m["writer"],"reactor":m["reactor"],"q":m.get("ingress").unwrap_or(&m["tuning"])})
        );
        drop((held, idle, control, dev));
    }
}
fn main() {
    side::drive();
}
