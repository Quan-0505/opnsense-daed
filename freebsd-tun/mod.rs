use std::collections::HashMap;
use std::net::{SocketAddr, TcpListener, UdpSocket};
use std::sync::{
    Arc, LazyLock, Mutex,
    atomic::{AtomicBool, Ordering},
};
use std::thread::JoinHandle;

use dae_config::Config;
use dae_datapath::udp_io::UdpOriginalDstPacket;
use serde_json::{Value, json};
use tokio::sync::mpsc;

pub mod arp_mac;
pub mod l3_udp;
pub mod pf_direct;
pub mod tcp_stack;
pub mod tun_device;

pub use arp_mac::lookup_client_mac;
pub use pf_direct::sync_pf_direct_table;
use tun_device::FreeBsdTunDevice;

pub static FREEBSD_TCP_BRIDGE_MAP: LazyLock<Mutex<HashMap<SocketAddr, (SocketAddr, SocketAddr)>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

static FREEBSD_UDP_INGRESS_RX: LazyLock<Mutex<Option<mpsc::Receiver<UdpOriginalDstPacket>>>> =
    LazyLock::new(|| Mutex::new(None));

static ACTIVE_FREEBSD_TUN_HANDLE: LazyLock<Mutex<Option<FreeBsdTunEngineHandle>>> =
    LazyLock::new(|| Mutex::new(None));

const OPNSENSE_DAED_HELPER: &str = "/usr/local/libexec/daed/daed-helper.py";

pub fn apply_opnsense_pf_anchor() {
    if std::path::Path::new(OPNSENSE_DAED_HELPER).exists() {
        let _ = std::process::Command::new(OPNSENSE_DAED_HELPER)
            .arg("apply-pf")
            .output();
    }
}

pub fn clear_opnsense_pf_anchor() {
    if std::path::Path::new(OPNSENSE_DAED_HELPER).exists() {
        let _ = std::process::Command::new(OPNSENSE_DAED_HELPER)
            .arg("clear-pf")
            .output();
    } else {
        let _ = std::process::Command::new("/sbin/pfctl")
            .args(["-a", "daed", "-F", "all"])
            .output();
    }
}

pub struct FreeBsdTunEngineHandle {
    pub ifname: String,
    pub bridge_listen_addr: SocketAddr,
    stop: Arc<AtomicBool>,
    worker: Option<JoinHandle<()>>,
    tun_device: Option<FreeBsdTunDevice>,
}

impl FreeBsdTunEngineHandle {
    pub fn shutdown(&mut self) {
        if self.worker.is_none() && self.tun_device.is_none() {
            return;
        }
        // 停机第一时间清空 OPNsense PF 锚点，确保客户端毫秒级回落原生直连不黑洞
        clear_opnsense_pf_anchor();
        self.stop.store(true, Ordering::SeqCst);
        dae_resident_udp::clear_tun_udp_reply_sink();
        if let Ok(mut rx_slot) = FREEBSD_UDP_INGRESS_RX.lock() {
            *rx_slot = None;
        }
        if let Ok(mut map) = FREEBSD_TCP_BRIDGE_MAP.lock() {
            map.clear();
        }
        if let Some(handle) = self.worker.take() {
            let _ = handle.join();
        }
        // worker 退出并释放克隆 fd 后，立即关闭主 tun fd 并执行 ifconfig daed0 destroy
        let _ = self.tun_device.take();
    }
}

impl Drop for FreeBsdTunEngineHandle {
    fn drop(&mut self) {
        self.shutdown();
    }
}

pub struct StartedFreeBsdTunListeners {
    pub ifname: String,
    pub bridge_listen_addr: SocketAddr,
    pub tcp_listener: TcpListener,
    pub udp_socket: UdpSocket,
    pub pf_sync: Value,
}

pub fn start_freebsd_tun_engine(config: &Config) -> Result<StartedFreeBsdTunListeners, String> {
    stop_freebsd_tun_engine();

    let tun_device = FreeBsdTunDevice::open_and_configure()?;
    let ifname = tun_device.ifname().to_owned();
    let mtu = tun_device.mtu();
    let worker_fd = tun_device
        .try_clone_fd()
        .map_err(|err| format!("clone FreeBSD tun fd: {err}"))?;

    let tcp_listener = TcpListener::bind("127.0.0.1:0")
        .map_err(|err| format!("bind FreeBSD TCP bridge listener: {err}"))?;
    let bridge_listen_addr = tcp_listener
        .local_addr()
        .map_err(|err| format!("read FreeBSD TCP bridge local addr: {err}"))?;

    let udp_socket = UdpSocket::bind("127.0.0.1:0")
        .map_err(|err| format!("bind FreeBSD UDP placeholder socket: {err}"))?;

    let (udp_ingress_tx, udp_ingress_rx) = mpsc::channel::<UdpOriginalDstPacket>(2048);
    if let Ok(mut slot) = FREEBSD_UDP_INGRESS_RX.lock() {
        *slot = Some(udp_ingress_rx);
    }

    let (udp_reply_tx, udp_reply_rx) = std::sync::mpsc::sync_channel::<Vec<u8>>(4096);
    dae_resident_udp::register_tun_udp_reply_sink(tcp_stack::make_udp_reply_sink(udp_reply_tx));

    let pf_sync = sync_pf_direct_table(config);

    let stop = Arc::new(AtomicBool::new(false));
    let worker_stop = Arc::clone(&stop);
    let worker = std::thread::Builder::new()
        .name("daed-freebsd-tun".to_owned())
        .spawn(move || {
            tcp_stack::run_tun_event_loop(
                worker_fd,
                mtu,
                bridge_listen_addr,
                udp_ingress_tx,
                udp_reply_rx,
                worker_stop,
            );
        })
        .map_err(|err| format!("spawn FreeBSD TUN worker thread: {err}"))?;

    if let Ok(mut active) = ACTIVE_FREEBSD_TUN_HANDLE.lock() {
        *active = Some(FreeBsdTunEngineHandle {
            ifname: ifname.clone(),
            bridge_listen_addr,
            stop,
            worker: Some(worker),
            tun_device: Some(tun_device),
        });
    }

    Ok(StartedFreeBsdTunListeners {
        ifname,
        bridge_listen_addr,
        tcp_listener,
        udp_socket,
        pf_sync,
    })
}

pub fn stop_freebsd_tun_engine() {
    if let Ok(mut active) = ACTIVE_FREEBSD_TUN_HANDLE.lock() {
        if let Some(mut handle) = active.take() {
            handle.shutdown();
        }
    }
}

pub fn take_tcp_bridge_metadata(bridge_peer: SocketAddr) -> Option<(SocketAddr, SocketAddr)> {
    FREEBSD_TCP_BRIDGE_MAP
        .lock()
        .ok()
        .and_then(|mut map| map.remove(&bridge_peer))
}

pub fn take_udp_ingress_receiver() -> Option<mpsc::Receiver<UdpOriginalDstPacket>> {
    FREEBSD_UDP_INGRESS_RX
        .lock()
        .ok()
        .and_then(|mut slot| slot.take())
}

pub fn freebsd_tun_status_json() -> Value {
    if let Ok(active) = ACTIVE_FREEBSD_TUN_HANDLE.lock() {
        if let Some(h) = active.as_ref() {
            return json!({
                "backend": "freebsd-tun-smoltcp",
                "interface": h.ifname,
                "bridgeListenAddr": h.bridge_listen_addr.to_string(),
                "active": !h.stop.load(Ordering::Relaxed),
            });
        }
    }
    json!({
        "backend": "freebsd-tun-smoltcp",
        "active": false,
    })
}
