// Append only to the patched freebsd_link/tail.rs in a disposable test checkout.
// This test bypasses the endpoint opt-in on a synthetic, local HTTP/2 relay.
#[cfg(test)]
mod guest_experiment {
    use super::*;
    use bytes::Bytes;
    use std::os::fd::AsFd;
    use tokio::net::{TcpListener, TcpStream};

    async fn listen(s: TcpStream) {
        s.set_nodelay(true).unwrap();
        let mut server = h2::server::handshake(s).await.unwrap();
        while let Some(Ok((req, mut respond))) = server.accept().await {
            tokio::spawn(async move {
                let mut req = req.into_body();
                let mut bytes = Vec::new();
                while let Some(data) = req.data().await {
                    let data = data.unwrap();
                    req.flow_control().release_capacity(data.len()).unwrap();
                    bytes.extend_from_slice(&data);
                }
                let response = http::Response::builder().status(200).body(()).unwrap();
                let mut stream = respond.send_response(response, false).unwrap();
                stream.send_data(bytes.into(), true).unwrap();
            });
        }
    }
    async fn client(port: u16, enable: bool, kinds: String, k: usize) {
        let s = TcpStream::connect(("198.18.0.1", port)).await.unwrap();
        s.set_nodelay(true).unwrap();
        let local = s.local_addr().unwrap().port();
        let fd = Arc::new(s.as_fd().try_clone_to_owned().unwrap());
        let io = Guarded {
            inner: s,
            probe: enable.then(|| Box::new(Probe::new(fd.clone()))),
        };
        let (mut sender, conn) = h2::client::handshake(io).await.unwrap();
        let task = tokio::spawn(conn);
        for (n, kind) in kinds.chars().enumerate() {
            let len = match kind {
                'H' => 1800,
                'M' => 7200,
                _ => 231,
            };
            let mut data = format!("{kind}{:08}", k * 100 + n).into_bytes();
            data.resize(len, b'a');
            let start = Instant::now();
            let before = SENT.load(Ordering::Relaxed);
            sender = sender.ready().await.unwrap();
            let (resp, mut st) = sender
                .send_request(
                    http::Request::builder()
                        .method("POST")
                        .uri("https://guest.example/")
                        .body(())
                        .unwrap(),
                    false,
                )
                .unwrap();
            st.send_data(Bytes::copy_from_slice(&data), true).unwrap();
            let mut body = resp.await.unwrap().into_body();
            let mut out = Vec::new();
            while let Some(part) = body.data().await {
                let b = part.unwrap();
                body.flow_control().release_capacity(b.len()).unwrap();
                out.extend_from_slice(&b);
            }
            let us = start.elapsed().as_micros();
            assert_eq!(out, data);
            let s = Sample::read(&fd).unwrap();
            println!(
                "H39 {port} {local} {} {k} {n} {kind} {us} {} {} {} {} {}",
                enable as u8,
                SENT.load(Ordering::Relaxed) - before,
                s.rtt,
                s.rto,
                s.mss,
                s.rexmits
            );
            time::sleep(Duration::from_millis(12)).await;
        }
        // Keep the driver and sender alive while the breaker checks peer health.
        tokio::spawn(async move {
            time::sleep(Duration::from_millis(2250)).await;
            drop(sender);
            task.abort();
        });
    }
    #[tokio::test]
    #[ignore]
    async fn wire_test() {
        assert_eq!(
            std::fs::read_to_string("/etc/daed-lab-only")
                .unwrap()
                .trim(),
            "offline-vm-39"
        );
        let rounds: usize = std::env::var("ROUNDS").unwrap().parse().unwrap();
        let cases = std::env::var("CASES").unwrap();
        assert!((1..=40).contains(&rounds));
        assert!((1..=80).contains(&cases.len()) && cases.bytes().all(|v| b"WXHMDR".contains(&v)));
        let listener = TcpListener::bind(("198.18.0.2", 29888)).await.unwrap();
        tokio::spawn(async move {
            while let Ok((s, _)) = listener.accept().await {
                tokio::spawn(listen(s));
            }
        });
        for k in 0..rounds {
            for port in [29901u16, 29902, 29903] {
                let start = Instant::now();
                for enable in [k % 2 == 0, k % 2 != 0] {
                    time::timeout(
                        Duration::from_secs(14),
                        client(port, enable, cases.clone(), k),
                    )
                    .await
                    .unwrap();
                }
                time::sleep_until(start + Duration::from_millis(1540)).await;
            }
        }
        time::sleep(Duration::from_millis(2280)).await;
        println!("H39CNT {}", stats());
        assert!(!TRIPPED.load(Ordering::Acquire));
    }
}
