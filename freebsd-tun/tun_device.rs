use std::ffi::CStr;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::process::Command;

unsafe extern "C" {
    fn fdevname(fd: libc::c_int) -> *const libc::c_char;
}

const TUNSIFHEAD: libc::c_ulong = 0x8004_7460;
const DEFAULT_TUN_NAME: &str = "daed0";
const DEFAULT_TUN_IPV4_LOCAL: &str = "198.18.0.1";
const DEFAULT_TUN_IPV4_PEER: &str = "198.18.0.2";
const DEFAULT_TUN_IPV6_CIDR: &str = "fd00:daed::1/64";
const DEFAULT_TUN_MTU: u16 = 1500;

pub struct FreeBsdTunDevice {
    fd: Option<OwnedFd>,
    ifname: String,
    mtu: usize,
}

impl FreeBsdTunDevice {
    pub fn open_and_configure() -> Result<Self, String> {
        let target_name = std::env::var("DAED_TUN_NAME")
            .ok()
            .filter(|v| !v.trim().is_empty())
            .unwrap_or_else(|| DEFAULT_TUN_NAME.to_owned());

        let _ = Command::new("/sbin/ifconfig")
            .args([&target_name, "destroy"])
            .output();

        let raw_fd = unsafe {
            libc::open(
                c"/dev/tun".as_ptr(),
                libc::O_RDWR | libc::O_NONBLOCK | libc::O_CLOEXEC,
            )
        };
        if raw_fd < 0 {
            return Err(format!(
                "open /dev/tun failed: {}",
                io::Error::last_os_error()
            ));
        }
        let fd = unsafe { OwnedFd::from_raw_fd(raw_fd) };

        let initial_name = unsafe {
            let ptr = fdevname(fd.as_raw_fd());
            if ptr.is_null() {
                return Err("fdevname(/dev/tun) returned null".to_owned());
            }
            CStr::from_ptr(ptr).to_string_lossy().into_owned()
        };

        let enable_head: libc::c_int = 1;
        let rc = unsafe { libc::ioctl(fd.as_raw_fd(), TUNSIFHEAD, &enable_head) };
        if rc < 0 {
            return Err(format!(
                "ioctl(TUNSIFHEAD) on {initial_name} failed: {}",
                io::Error::last_os_error()
            ));
        }

        let ifname = if initial_name != target_name {
            run_ifconfig(&[&initial_name, "name", &target_name])?;
            target_name
        } else {
            initial_name
        };

        let mtu_val: u16 = std::env::var("DAED_TUN_MTU")
            .ok()
            .and_then(|v| v.trim().parse::<u16>().ok())
            .map(|v| v.clamp(1280, 9000))
            .unwrap_or(DEFAULT_TUN_MTU);
        let mtu_str = mtu_val.to_string();
        run_ifconfig(&[
            &ifname,
            "inet",
            DEFAULT_TUN_IPV4_LOCAL,
            DEFAULT_TUN_IPV4_PEER,
            "netmask",
            "255.255.255.252",
            "mtu",
            &mtu_str,
            "up",
        ])?;
        let _ = Command::new("/sbin/ifconfig")
            .args([&ifname, "inet6", DEFAULT_TUN_IPV6_CIDR, "up"])
            .output();

        Ok(Self {
            fd: Some(fd),
            ifname,
            mtu: mtu_val as usize,
        })
    }

    pub fn ifname(&self) -> &str {
        &self.ifname
    }

    pub fn mtu(&self) -> usize {
        self.mtu
    }

    pub fn try_clone_fd(&self) -> io::Result<OwnedFd> {
        let raw_fd = self
            .fd
            .as_ref()
            .ok_or_else(|| io::Error::new(io::ErrorKind::BrokenPipe, "FreeBSD tun fd already closed"))?
            .as_raw_fd();
        let dup_fd = unsafe { libc::fcntl(raw_fd, libc::F_DUPFD_CLOEXEC, 0) };
        if dup_fd < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(unsafe { OwnedFd::from_raw_fd(dup_fd) })
    }
}

impl Drop for FreeBsdTunDevice {
    fn drop(&mut self) {
        // FreeBSD 必须先关闭 /dev/tun 描述符，否则 ifconfig destroy 可能因设备仍被持有而失败
        let _ = self.fd.take();
        let _ = Command::new("/sbin/ifconfig")
            .args([&self.ifname, "destroy"])
            .output();
    }
}

fn run_ifconfig(args: &[&str]) -> Result<(), String> {
    let output = Command::new("/sbin/ifconfig")
        .args(args)
        .output()
        .map_err(|err| format!("spawn ifconfig {:?}: {err}", args))?;
    if !output.status.success() {
        return Err(format!(
            "ifconfig {:?} failed: {}",
            args,
            String::from_utf8_lossy(&output.stderr).trim()
        ));
    }
    Ok(())
}
