//! Disposable VM only. Native FreeBSD TCP to a real if_tuntap interface,
//! with a loopback bridge on the other side and byte-for-byte verification.
use dae_resident_dataplane::freebsd_tun::{
    take_tcp_bridge_metadata, tcp_stack, tun_device::FreeBsdTunDevice,
};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::os::fd::AsRawFd;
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
    let upload = match args[4].as_str() {
        "up" => true,
        "down" => false,
        _ => panic!(),
    };
    assert!(
        (1..=256).contains(&count)
            && busy > 0
            && busy <= count.min(16)
            && size.is_multiple_of(65536)
            && size <= 16 * 1024 * 1024
    );
    let dev = FreeBsdTunDevice::open_and_configure().unwrap();
    let fd = dev.try_clone_fd().unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let (io, _ingress, _reply, metrics) = tcp_stack::TunIo::new().unwrap();
    let run = stop.clone();
    let worker = thread::spawn(move || {
        let start = cpu();
        io.run(fd, 1500, addr, run);
        cpu() - start
    });
    let mut idle = Vec::new();
    let mut clients = Vec::new();
    let mut servers = Vec::new();
    let dst = "198.18.0.2:443".parse::<SocketAddr>().unwrap();
    for i in 0..count {
        let client = TcpStream::connect_timeout(&dst, Duration::from_secs(3)).unwrap();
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
    // Only main and TUN exist before the barrier helpers are spawned.
    let setup_worker = clock(libc::CLOCK_PROCESS_CPUTIME_ID).saturating_sub(cpu());
    let launch = Arc::new(Barrier::new(2 * busy + 1));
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
    let start = Instant::now();
    launch.wait();
    let kept: Vec<_> = jobs.into_iter().map(|j| j.join().unwrap()).collect();
    let elapsed = kept
        .iter()
        .map(|(t, _)| t.duration_since(start).as_micros())
        .max()
        .unwrap();
    stop.store(true, Ordering::Release);
    let cost = worker.join().unwrap().saturating_sub(setup_worker);
    let m = metrics.snapshot();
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
        size * busy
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
        let mut info = [0u8; 256];
        let mut len = info.len() as libc::socklen_t;
        let rc = unsafe {
            libc::getsockopt(
                socket.as_raw_fd(),
                libc::IPPROTO_TCP,
                libc::TCP_INFO,
                info.as_mut_ptr().cast(),
                &mut len,
            )
        };
        assert_eq!(rc, 0);
        assert_eq!(len, 256);
        let r = u32::from_ne_bytes(info[120..124].try_into().unwrap());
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
