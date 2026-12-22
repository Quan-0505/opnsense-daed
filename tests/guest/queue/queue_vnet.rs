//! Disposable VM only. Native FreeBSD TCP to a real if_tuntap interface,
//! with a loopback bridge on the other side and byte-for-byte verification.
use dae_resident_dataplane::freebsd_tun::{take_tcp_bridge_metadata, tcp_stack};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
unsafe extern "C" {
    fn open_client(slot: i32, fd: i32, streams: i32, extra: i32) -> i32;
    fn next_client() -> i32;
    fn begin_counts();
    fn end_counts();
    fn pin_lab_thread(cpu: i32);
    fn count_retransmissions(fd: i32) -> u32;
    fn lab_thread_clock() -> libc::clockid_t;
}
use std::sync::{
    Arc, Barrier,
    atomic::{AtomicBool, Ordering},
};
use std::{
    thread,
    time::{Duration, Instant},
};
fn cpu() -> u64 {
    clock(libc::CLOCK_THREAD_CPUTIME_ID)
}
fn clock(which: libc::clockid_t) -> u64 {
    let mut ts: libc::timespec = unsafe { std::mem::zeroed() };
    assert_eq!(unsafe { libc::clock_gettime(which, &mut ts) }, 0);
    ts.tv_sec as u64 * 1_000_000 + ts.tv_nsec as u64 / 1000
}
fn main() {
    // Never run on the router. The isolated boot image has no persistent
    // disks and is started without emulated NICs in a fresh network namespace.
    assert_eq!(
        std::fs::read_to_string("/etc/daed-lab-only")
            .unwrap()
            .trim(),
        "offline-vm-39"
    );
    assert_eq!(std::env::var("DAED_TUN_NAME").as_deref(), Ok("vmtun39"));
    let args: Vec<_> = std::env::args().collect();
    let count: usize = args[1].parse().unwrap();
    let busy: usize = args[2].parse().unwrap();
    let size: usize = args[3].parse().unwrap();
    let probe = matches!(args[4].as_str(), "mix" | "ping");
    let upload = match args[4].as_str() {
        "up" | "mix" => true,
        "down" | "ping" => false,
        _ => panic!(),
    };
    assert!(
        (1..=256).contains(&count)
            && busy > 0
            && busy <= count.min(64)
            && (!probe || busy < count)
            && size.is_multiple_of(65536)
            && size <= 16 * 1024 * 1024
    );
    let slot: i32 = args[5].parse().unwrap();
    let pin: i32 = args[7].parse().unwrap();
    // SAFETY: the controller passes an owned open TUN descriptor in the VM only.
    let dev = unsafe {
        OwnedFd::from_raw_fd(open_client(
            slot,
            args[6].parse().unwrap(),
            count as i32,
            probe as i32,
        ))
    };
    let fd = dev.try_clone().unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let (io, _ingress, _reply, metrics) = tcp_stack::TunIo::new().unwrap();
    let run = stop.clone();
    let (clock_tx, clock_rx) = std::sync::mpsc::sync_channel(1);
    let worker = thread::spawn(move || {
        unsafe {
            pin_lab_thread(pin);
        }
        clock_tx.send(unsafe { lab_thread_clock() }).unwrap();
        let start = cpu();
        io.run(fd, 1500, addr, run);
        cpu() - start
    });
    let worker_clock = clock_rx.recv().unwrap();
    let connecting = Instant::now();
    let udp = probe.then(|| unsafe { std::net::UdpSocket::from_raw_fd(next_client()) });
    let mut idle = Vec::new();
    let mut clients = Vec::new();
    let mut servers = Vec::new();
    let dst = format!("198.19.8.{}:443", 10 + slot)
        .parse::<SocketAddr>()
        .unwrap();
    for i in 0..count {
        let client = unsafe { TcpStream::from_raw_fd(next_client()) };
        let (server, peer) = listener.accept().unwrap();
        let (s, d) = take_tcp_bridge_metadata(peer).unwrap();
        assert_eq!(s, client.local_addr().unwrap());
        assert_eq!(d, dst);
        for sock in [&client, &server] {
            sock.set_nodelay(true).unwrap();
            sock.set_write_timeout(Some(Duration::from_secs(8)))
                .unwrap();
            sock.set_read_timeout(Some(Duration::from_secs(8))).unwrap();
        }
        if i + busy < count {
            idle.push((client, server));
        } else {
            let (tx, rx) = if upload {
                (client, server)
            } else {
                (server, client)
            };
            clients.push(tx);
            servers.push(rx);
        }
    }
    let setup_us = connecting.elapsed().as_micros() as u64;
    let launch = Arc::new(Barrier::new(2 * busy + 1 + if probe { 4 } else { 0 }));
    let measuring = Arc::new(AtomicBool::new(true));
    let mut udp_srv = None;
    let mut udp_rx = None;
    let mut udp_tx = None;
    let mut tcp_echo = None;
    let mut tcp_ping = None;
    if probe {
        let epoch = Instant::now();
        let mut ingress = _ingress;
        let udp = udp.unwrap();
        let peer = udp.local_addr().unwrap();
        udp_srv = Some(thread::spawn(move || {
            while let Some(packet) = ingress.blocking_recv() {
                assert_eq!((Some(dst), peer), (packet.original_dst, packet.peer));
                _reply(dst, peer, &packet.payload).unwrap();
            }
        }));
        udp.set_read_timeout(Some(Duration::from_millis(60)))
            .unwrap();
        let warm = [9u8; 64];
        udp.send(&warm).unwrap();
        let mut r = [0; 256];
        assert_eq!(udp.recv(&mut r).unwrap(), 64);
        assert_eq!(r[..64], warm);
        let recv = udp.try_clone().unwrap();
        let live = measuring.clone();
        let l = launch.clone();
        udp_rx = Some(thread::spawn(move || {
            let mut intervals = Vec::new();
            let mut finished = None;
            let mut next = 0;
            l.wait();
            loop {
                if !live.load(Ordering::Acquire) {
                    if finished.get_or_insert_with(Instant::now).elapsed()
                        > Duration::from_millis(36)
                    {
                        break;
                    }
                }
                let mut r = [0; 96];
                match recv.recv(&mut r) {
                    Ok(72) => {
                        let now = epoch.elapsed().as_micros() as u64;
                        let seq = u64::from_le_bytes(r[..8].try_into().unwrap());
                        let then = u64::from_le_bytes(r[8..16].try_into().unwrap());
                        assert!(seq >= next && r[16..72].iter().all(|&n| n == 0xab));
                        next = seq + 1;
                        intervals.push(now - then);
                    }
                    Ok(other) => panic!("unexpected probe size {other}"),
                    Err(e)
                        if matches!(
                            e.kind(),
                            std::io::ErrorKind::WouldBlock
                                | std::io::ErrorKind::TimedOut
                                | std::io::ErrorKind::Interrupted
                        ) => {}
                    Err(e) => panic!("{e}"),
                }
            }
            intervals
        }));
        let live = measuring.clone();
        let l = launch.clone();
        udp_tx = Some(thread::spawn(move || {
            let mut sent = 0u64;
            let mut frame = [0xabu8; 72];
            let mut skipped = 0u64;
            l.wait();
            let mut due = Instant::now();
            let cadence = Duration::from_micros(2000);
            loop {
                let stamp = epoch.elapsed().as_micros() as u64;
                frame[..8].copy_from_slice(&sent.to_le_bytes());
                frame[8..16].copy_from_slice(&stamp.to_le_bytes());
                assert_eq!(udp.send(&frame).unwrap(), 72);
                sent += 1;
                due += cadence;
                while due < Instant::now() {
                    skipped += 1;
                    due += cadence;
                }
                thread::sleep(due.saturating_duration_since(Instant::now()));
                if !live.load(Ordering::Acquire) {
                    break;
                }
            }
            (sent, skipped)
        }));
        let (mut client, mut server) = idle.pop().unwrap();
        let l = launch.clone();
        tcp_echo = Some(thread::spawn(move || {
            let mut r = [0; 96];
            l.wait();
            loop {
                server.read_exact(&mut r).unwrap();
                if r[0] == 255 {
                    break;
                }
                server.write_all(&r).unwrap();
            }
            server
        }));
        let live = measuring.clone();
        let l = launch.clone();
        tcp_ping = Some(thread::spawn(move || {
            let mut r = [0; 96];
            let mut data = [0u8; 96];
            let mut intervals = Vec::new();
            l.wait();
            loop {
                let start = Instant::now();
                data[1..9].copy_from_slice(&(intervals.len() as u64).to_be_bytes());
                client.write_all(&data).unwrap();
                client.read_exact(&mut r).unwrap();
                intervals.push(start.elapsed().as_micros() as u64);
                assert_eq!(data, r);
                thread::sleep(Duration::from_micros(2000));
                if !live.load(Ordering::Acquire) {
                    break;
                }
            }
            data[0] = 255;
            client.write_all(&data).unwrap();
            (client, intervals)
        }));
    }
    let mut jobs = Vec::new();
    for (i, (mut tx, mut rx)) in clients.into_iter().zip(servers.into_iter()).enumerate() {
        let data: Vec<u8> = (0..65536usize)
            .map(|n| (n.wrapping_mul(1051) + i * 91) as u8)
            .collect();
        let expected = data.clone();
        let l1 = launch.clone();
        let l2 = launch.clone();
        jobs.push(thread::spawn(move || {
            let mut buf = vec![0; 65536];
            l1.wait();
            for seq in 0..size / 65536 {
                rx.read_exact(&mut buf).unwrap();
                assert_eq!(&buf[..8], &(seq as u64).to_le_bytes());
                assert!(buf[8..] == expected[8..]);
            }
            (Instant::now(), rx)
        }));
        jobs.push(thread::spawn(move || {
            let mut data = data;
            l2.wait();
            for seq in 0..size / 65536 {
                data[..8].copy_from_slice(&(seq as u64).to_le_bytes());
                tx.write_all(&data).unwrap();
            }
            (Instant::now(), tx)
        }));
    }
    unsafe {
        begin_counts();
    }
    let worker_start = clock(worker_clock);
    let active_start = clock(libc::CLOCK_PROCESS_CPUTIME_ID);
    let start = Instant::now();
    launch.wait();
    let kept: Vec<_> = jobs.into_iter().map(|j| j.join().unwrap()).collect();
    let window_us = start.elapsed().as_micros() as u64;
    let elapsed = kept
        .iter()
        .map(|(t, _)| t.duration_since(start).as_micros())
        .max()
        .unwrap();
    let got_cpu = clock(libc::CLOCK_PROCESS_CPUTIME_ID).saturating_sub(active_start);
    let cost = clock(worker_clock).checked_sub(worker_start).unwrap();
    unsafe {
        end_counts();
    }
    measuring.store(false, Ordering::Release);
    let mut extra_bytes = 0;
    let mut report = serde_json::json!({});
    if probe {
        let (client, tcp) = tcp_ping.unwrap().join().unwrap();
        idle.push((client, tcp_echo.unwrap().join().unwrap()));
        let (sent, skipped) = udp_tx.unwrap().join().unwrap();
        let udp = udp_rx.unwrap().join().unwrap();
        assert!(sent >= udp.len() as u64);
        extra_bytes = (tcp.len() + usize::from(upload)) * 96;
        report = serde_json::json!({"udp":udp,"tcp":tcp,"sent":sent,"skipped":skipped});
    }
    if probe {
        println!("PROBE310 {}", report);
    }
    let mut received: Vec<_> = kept
        .iter()
        .step_by(2)
        .map(|(at, _)| at.duration_since(start).as_micros())
        .collect();
    received.sort_unstable();
    println!(
        "DONE310 {} {} {} {} {}",
        got_cpu,
        received[0],
        received[busy / 2],
        received[busy - 1],
        pin
    );
    stop.store(true, Ordering::Release);
    let worker_lifetime = worker.join().unwrap();
    println!(
        "TIME310 {}",
        serde_json::json!({"setup_us":setup_us, "window_us":window_us,
        "worker_total_us":worker_lifetime,"drain_us":(start.elapsed().as_micros() as u64)-window_us})
    );
    if let Some(s) = udp_srv {
        s.join().unwrap();
    }
    let m = metrics.snapshot();
    if let Some(batch) = m.get("batch") {
        println!("BATCH310 {batch}");
    }
    if let Some(writer) = m.get("writer") {
        println!("WRITER310 {writer}");
    }
    println!(
        "MET310 {} {} {} {} {} {} {}",
        m["work_max_us"],
        m["tcp_peak"],
        m["parallel_upload"]["probes"],
        m["parallel_upload"]["hits"],
        m["schedule"]["peak"],
        m.get("ingress").unwrap_or(&m["tuning"]),
        m["tun_pending_peak"]
    );
    for key in [
        "tcp_rejected",
        "tun_queue_full",
        "tun_read_errors",
        "tun_write_errors",
        "bridge_errors",
        "poll_errors",
        "signal_errors",
        "tun_pending",
    ] {
        assert_eq!(m[key], 0, "{key}");
    }
    assert_eq!(m["tcp_connected"], count);
    assert_eq!(
        m[if upload {
            "to_bridge_bytes"
        } else {
            "from_bridge_bytes"
        }],
        size * busy + extra_bytes
    );
    println!(
        "T39 {count} {busy} {size} {} {elapsed} {cost} {} {} {} {} {}",
        args[4],
        m["turns"],
        m["tun_read_packets"],
        m["tun_written_packets"],
        m["tun_backpressure"],
        m["reactor"]
    );
    // Do not leave FIN_WAIT timers in the guest for a TUN peer which is
    // already shut down. Count TCP retransmissions before tearing down.
    let mut rexmits = 0u64;
    let mut worst = 0u32;
    for (_, socket) in &kept {
        // SAFETY: the connected socket stays open for the entire call.
        let r = unsafe { count_retransmissions(socket.as_raw_fd()) };
        rexmits += u64::from(r);
        worst = worst.max(r);
    }
    println!("RT39 {rexmits} {worst}");
    let close = libc::linger {
        l_onoff: 1,
        l_linger: 0,
    };
    for sock in kept
        .iter()
        .map(|x| &x.1)
        .chain(idle.iter().flat_map(|p| [&p.0, &p.1]))
    {
        let rc = unsafe {
            libc::setsockopt(
                sock.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_LINGER,
                (&close as *const libc::linger).cast(),
                std::mem::size_of_val(&close) as _,
            )
        };
        assert_eq!(rc, 0);
    }
    drop((kept, idle, dev));
}
