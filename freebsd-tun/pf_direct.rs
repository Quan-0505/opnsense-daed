use std::collections::BTreeSet;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::net::IpAddr;
use std::os::unix::io::AsRawFd;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use dae_config::Config;

const DEFAULT_PF_TABLE_NAME: &str = "daed_direct";
const DEFAULT_PF_TABLE_FILE: &str = "/var/run/daed/pf_direct.table";
const DEFAULT_PF_LOCK_FILE: &str = "/var/run/daed/policy.lock";
const DEFAULT_PFCTL_BIN: &str = "/sbin/pfctl";
const DEFAULT_IFCONFIG_BIN: &str = "/sbin/ifconfig";
const DEFAULT_PF_ANCHOR: &str = "daed";
const LOCK_WAIT_MS: u64 = 5000;

static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

const BASE_DIRECT_CIDRS: &[&str] = &[
    "0.0.0.0/8",
    "10.0.0.0/8",
    "100.64.0.0/10",
    "127.0.0.0/8",
    "169.254.0.0/16",
    "172.16.0.0/12",
    "192.0.0.0/24",
    "192.0.2.0/24",
    "192.168.0.0/16",
    "198.18.0.0/15",
    "224.0.0.0/4",
    "240.0.0.0/4",
    "::1/128",
    "fc00::/7",
    "fe80::/10",
    "ff00::/8",
];

fn env_or(key: &str, default: &str) -> String {
    std::env::var(key)
        .ok()
        .map(|v| v.trim().to_owned())
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| default.to_owned())
}

fn write_atomic_file(path: &Path, content: &str) -> std::io::Result<()> {
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)?;
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("pf_direct.table");
    let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp = parent.join(format!(".{name}.tmp.{}.{seq}", std::process::id()));
    let write_res = (|| -> std::io::Result<()> {
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp)?;
        f.write_all(content.as_bytes())?;
        f.sync_all()?;
        drop(f);
        fs::rename(&tmp, path)?;
        Ok(())
    })();
    if write_res.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    write_res
}

struct PolicyLockGuard {
    file: std::fs::File,
}

impl Drop for PolicyLockGuard {
    fn drop(&mut self) {
        unsafe {
            let _ = libc::flock(self.file.as_raw_fd(), libc::LOCK_UN);
        }
    }
}

fn acquire_policy_lock(lock_path: &Path, timeout_ms: u64) -> Result<PolicyLockGuard, String> {
    if let Some(parent) = lock_path.parent() {
        fs::create_dir_all(parent).map_err(|err| format!("create lock dir failed: {err}"))?;
    }
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(lock_path)
        .map_err(|err| format!("open policy lock failed: {err}"))?;
    let deadline = Instant::now() + Duration::from_millis(timeout_ms);
    loop {
        let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
        if rc == 0 {
            return Ok(PolicyLockGuard { file });
        }
        let errno = std::io::Error::last_os_error().raw_os_error();
        if errno != Some(libc::EWOULDBLOCK) && errno != Some(libc::EAGAIN) {
            return Err(format!("flock policy lock failed: errno={errno:?}"));
        }
        if Instant::now() >= deadline {
            return Err("policy lock busy".to_owned());
        }
        thread::sleep(Duration::from_millis(50));
    }
}

fn normalize_cidr(raw: &str) -> Option<String> {
    let token = raw.trim().split('%').next().unwrap_or("").trim();
    if token.is_empty() {
        return None;
    }
    if let Some((ip_part, prefix_part)) = token.split_once('/') {
        let ip: IpAddr = ip_part.parse().ok()?;
        let prefix: u8 = prefix_part.parse().ok()?;
        match ip {
            IpAddr::V4(v4) => {
                if prefix > 32 {
                    return None;
                }
                let mask = if prefix == 0 { 0 } else { !0u32 << (32 - prefix) };
                if (u32::from(v4) & !mask) != 0 {
                    return None;
                }
                Some(format!("{v4}/{prefix}"))
            }
            IpAddr::V6(v6) => {
                if prefix > 128 {
                    return None;
                }
                let mask = if prefix == 0 { 0 } else { !0u128 << (128 - prefix) };
                if (u128::from(v6) & !mask) != 0 {
                    return None;
                }
                Some(format!("{v6}/{prefix}"))
            }
        }
    } else {
        match token.parse::<IpAddr>().ok()? {
            IpAddr::V4(v4) => Some(format!("{v4}/32")),
            IpAddr::V6(v6) => Some(format!("{v6}/128")),
        }
    }
}

fn parse_ifconfig_native_addrs(text: &str) -> BTreeSet<String> {
    let mut addrs = BTreeSet::new();
    for line in text.lines() {
        let leading = line.chars().next().is_some_and(|c| c == ' ' || c == '\t');
        if !leading {
            continue;
        }
        let mut parts = line.split_whitespace();
        let Some(family) = parts.next() else { continue };
        if family != "inet" && family != "inet6" {
            continue;
        }
        let Some(addr_tok) = parts.next() else { continue };
        if let Some(norm) = normalize_cidr(addr_tok) {
            addrs.insert(norm);
        }
    }
    addrs
}

fn parse_pf_table_output(text: &str) -> Result<BTreeSet<String>, String> {
    let mut entries = BTreeSet::new();
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let norm = normalize_cidr(trimmed)
            .ok_or_else(|| format!("invalid prefix from pfctl: {trimmed}"))?;
        entries.insert(norm);
    }
    Ok(entries)
}

fn collect_extra_cidrs(cidrs: &mut BTreeSet<String>) {
    for key in ["DAED_PF_EXTRA_DIRECT", "DAED_EXTRA_DIRECT_CIDRS"] {
        if let Ok(extra) = std::env::var(key) {
            for token in extra.split(|c: char| c == ',' || c == ';' || c.is_whitespace()) {
                let trimmed = token.trim();
                if !trimmed.is_empty() {
                    if let Some(norm) = normalize_cidr(trimmed) {
                        cidrs.insert(norm);
                    }
                }
            }
        }
    }
}

fn render_cidrs(cidrs: &BTreeSet<String>) -> String {
    let mut content = String::new();
    for cidr in cidrs {
        content.push_str(cidr);
        content.push('\n');
    }
    content
}

pub fn sync_pf_direct_table(config: &Config) -> serde_json::Value {
    let table_name = env_or("DAED_PF_TABLE_NAME", DEFAULT_PF_TABLE_NAME);
    let table_path = PathBuf::from(env_or("DAED_PF_TABLE_FILE", DEFAULT_PF_TABLE_FILE));
    let lock_path = PathBuf::from(env_or("DAED_PF_LOCK_PATH", DEFAULT_PF_LOCK_FILE));
    let pfctl_bin = env_or("DAED_PFCTL", DEFAULT_PFCTL_BIN);
    let ifconfig_bin = env_or("DAED_IFCONFIG", DEFAULT_IFCONFIG_BIN);
    let sync_mode = env_or("DAED_PF_SYNC_MODE", "anchor");

    let mut core_cidrs = BTreeSet::<String>::new();
    for base in BASE_DIRECT_CIDRS {
        core_cidrs.insert((*base).to_owned());
    }

    for rule in &config.routing.rules {
        let target = rule.outbound.name.trim();
        if target != "direct" && target != "must_direct" {
            continue;
        }
        if rule.and_functions.len() == 1 {
            let cond = &rule.and_functions[0];
            if cond.name == "dip" && !cond.not {
                let raw = cond.to_config_string(true, false, false);
                if let Some(inner) = raw.strip_prefix("dip(").and_then(|s| s.strip_suffix(')')) {
                    for arg in inner.split(',') {
                        let trimmed = arg.trim().trim_matches('"').trim_matches('\'');
                        if let Some(norm) = normalize_cidr(trimmed) {
                            core_cidrs.insert(norm);
                        }
                    }
                }
            }
        }
    }

    collect_extra_cidrs(&mut core_cidrs);

    let geoip_cn_enabled = std::env::var("DAED_PF_GEOIP_CN")
        .map(|v| matches!(v.trim(), "1" | "true" | "TRUE" | "yes" | "on"))
        .unwrap_or(false);
    if geoip_cn_enabled {
        let asset_dir = env_or("DAE_LOCATION_ASSET", "/usr/local/share/dae");
        let geoip_path = Path::new(&asset_dir).join("geoip.dat");
        if let Ok(bytes) = fs::read(&geoip_path) {
            extract_geoip_country_cidrs(&bytes, "CN", &mut core_cidrs);
        }
    }

    sync_pf_entries(
        &table_name,
        &table_path,
        &lock_path,
        &pfctl_bin,
        &ifconfig_bin,
        &sync_mode,
        &core_cidrs,
    )
}

fn sync_pf_entries(
    table_name: &str,
    table_path: &Path,
    lock_path: &Path,
    pfctl_bin: &str,
    ifconfig_bin: &str,
    sync_mode: &str,
    core_cidrs: &BTreeSet<String>,
) -> serde_json::Value {
    if sync_mode.eq_ignore_ascii_case("file-only") {
        let content = render_cidrs(core_cidrs);
        return match write_atomic_file(table_path, &content) {
            Ok(()) => serde_json::json!({
                "status": "pass",
                "mode": "file-only",
                "table": table_name,
                "entries": core_cidrs.len(),
                "file": table_path.to_string_lossy(),
            }),
            Err(err) => serde_json::json!({
                "status": "warn",
                "mode": "file-only",
                "table": table_name,
                "entries": core_cidrs.len(),
                "error": format!("write pf table file failed: {err}"),
            }),
        };
    }

    let _lock = match acquire_policy_lock(lock_path, LOCK_WAIT_MS) {
        Ok(guard) => guard,
        Err(err) => {
            return serde_json::json!({
                "status": "warn",
                "table": table_name,
                "entries": core_cidrs.len(),
                "error": err,
            });
        }
    };

    let core_content = render_cidrs(core_cidrs);
    if let Err(err) = write_atomic_file(table_path, &core_content) {
        return serde_json::json!({
            "status": "warn",
            "table": table_name,
            "entries": core_cidrs.len(),
            "error": format!("write pf table file failed: {err}"),
        });
    }

    // 与 daed-helper.py:_desired_direct 保持一致：PF 表始终合并本机原生接口地址，
    // 绝不把缺失原生地址的纯核心表覆盖进 anchor，也不再污染根级 daed_direct 表。
    let ifconfig_out = match Command::new(ifconfig_bin).arg("-a").output() {
        Ok(out) if out.status.success() => out,
        Ok(out) => {
            return serde_json::json!({
                "status": "warn",
                "table": table_name,
                "entries": core_cidrs.len(),
                "file": table_path.to_string_lossy(),
                "error": format!(
                    "read interface addresses failed: {}",
                    String::from_utf8_lossy(&out.stderr).trim()
                ),
            });
        }
        Err(err) => {
            return serde_json::json!({
                "status": "warn",
                "table": table_name,
                "entries": core_cidrs.len(),
                "file": table_path.to_string_lossy(),
                "error": format!("spawn ifconfig failed: {err}"),
            });
        }
    };
    let native_addrs = parse_ifconfig_native_addrs(&String::from_utf8_lossy(&ifconfig_out.stdout));
    let mut desired_pf = core_cidrs.clone();
    desired_pf.extend(native_addrs);

    let current_out = Command::new(pfctl_bin)
        .args(["-a", DEFAULT_PF_ANCHOR, "-t", table_name, "-T", "show"])
        .output();
    if let Ok(out) = current_out {
        if out.status.success() {
            if let Ok(current_pf) = parse_pf_table_output(&String::from_utf8_lossy(&out.stdout)) {
                if current_pf == desired_pf {
                    return serde_json::json!({
                        "status": "pass",
                        "table": table_name,
                        "coreEntries": core_cidrs.len(),
                        "entries": desired_pf.len(),
                        "unchanged": true,
                        "file": table_path.to_string_lossy(),
                    });
                }
            }
        }
    }

    let parent = table_path.parent().unwrap_or_else(|| Path::new("."));
    let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let merged_path = parent.join(format!(".pf_direct.merged.{}.{seq}", std::process::id()));
    let merged_content = render_cidrs(&desired_pf);
    if let Err(err) = write_atomic_file(&merged_path, &merged_content) {
        return serde_json::json!({
            "status": "warn",
            "table": table_name,
            "coreEntries": core_cidrs.len(),
            "entries": desired_pf.len(),
            "error": format!("write merged pf table failed: {err}"),
        });
    }

    let output = Command::new(pfctl_bin)
        .args([
            "-a",
            DEFAULT_PF_ANCHOR,
            "-t",
            table_name,
            "-T",
            "replace",
            "-f",
            merged_path.to_string_lossy().as_ref(),
        ])
        .output();
    let _ = fs::remove_file(&merged_path);
    match output {
        Ok(out) if out.status.success() => serde_json::json!({
            "status": "pass",
            "table": table_name,
            "coreEntries": core_cidrs.len(),
            "entries": desired_pf.len(),
            "unchanged": false,
            "file": table_path.to_string_lossy(),
        }),
        Ok(out) => serde_json::json!({
            "status": "skipped",
            "table": table_name,
            "coreEntries": core_cidrs.len(),
            "entries": desired_pf.len(),
            "reason": String::from_utf8_lossy(&out.stderr).trim().to_owned(),
        }),
        Err(err) => serde_json::json!({
            "status": "skipped",
            "table": table_name,
            "coreEntries": core_cidrs.len(),
            "entries": desired_pf.len(),
            "reason": format!("spawn pfctl failed: {err}"),
        }),
    }
}

// 轻量零依赖 V2Ray geoip.dat (Protobuf GeoIPList -> GeoIP -> CIDR) 提取器
fn extract_geoip_country_cidrs(data: &[u8], target_code: &str, out: &mut BTreeSet<String>) {
    let mut pos = 0usize;
    while pos < data.len() {
        let Some((tag, next)) = read_varint(data, pos) else { break };
        pos = next;
        let field = tag >> 3;
        let wire = tag & 0x07;
        match wire {
            2 => {
                let Some((len, start)) = read_varint(data, pos) else { break };
                let end = start.saturating_add(len as usize);
                if end > data.len() { break; }
                if field == 1 {
                    parse_geoip_entry(&data[start..end], target_code, out);
                }
                pos = end;
            }
            0 => {
                let Some((_, next)) = read_varint(data, pos) else { break };
                pos = next;
            }
            1 => pos = pos.saturating_add(8),
            5 => pos = pos.saturating_add(4),
            _ => break,
        }
    }
}

fn parse_geoip_entry(entry: &[u8], target_code: &str, out: &mut BTreeSet<String>) {
    let mut pos = 0usize;
    let mut code = "";
    let mut cidr_slices: Vec<&[u8]> = Vec::new();
    while pos < entry.len() {
        let Some((tag, next)) = read_varint(entry, pos) else { break };
        pos = next;
        let field = tag >> 3;
        let wire = tag & 0x07;
        match wire {
            2 => {
                let Some((len, start)) = read_varint(entry, pos) else { break };
                let end = start.saturating_add(len as usize);
                if end > entry.len() { break; }
                if field == 1 {
                    if let Ok(s) = std::str::from_utf8(&entry[start..end]) {
                        code = s;
                    }
                } else if field == 2 {
                    cidr_slices.push(&entry[start..end]);
                }
                pos = end;
            }
            0 => {
                let Some((_, next)) = read_varint(entry, pos) else { break };
                pos = next;
            }
            1 => pos = pos.saturating_add(8),
            5 => pos = pos.saturating_add(4),
            _ => break,
        }
    }
    if !code.eq_ignore_ascii_case(target_code) {
        return;
    }
    for slice in cidr_slices {
        if let Some(cidr_str) = parse_cidr_msg(slice) {
            out.insert(cidr_str);
        }
    }
}

fn parse_cidr_msg(msg: &[u8]) -> Option<String> {
    let mut pos = 0usize;
    let mut ip_bytes: &[u8] = &[];
    let mut prefix: u32 = 0;
    while pos < msg.len() {
        let (tag, next) = read_varint(msg, pos)?;
        pos = next;
        let field = tag >> 3;
        let wire = tag & 0x07;
        match wire {
            2 => {
                let (len, start) = read_varint(msg, pos)?;
                let end = start.saturating_add(len as usize);
                if end > msg.len() { return None; }
                if field == 1 {
                    ip_bytes = &msg[start..end];
                }
                pos = end;
            }
            0 => {
                let (val, next) = read_varint(msg, pos)?;
                if field == 2 {
                    prefix = val as u32;
                }
                pos = next;
            }
            1 => pos = pos.saturating_add(8),
            5 => pos = pos.saturating_add(4),
            _ => return None,
        }
    }
    match ip_bytes.len() {
        4 => {
            let ip = std::net::Ipv4Addr::new(ip_bytes[0], ip_bytes[1], ip_bytes[2], ip_bytes[3]);
            Some(format!("{ip}/{prefix}"))
        }
        16 => {
            let mut arr = [0u8; 16];
            arr.copy_from_slice(ip_bytes);
            let ip = std::net::Ipv6Addr::from(arr);
            Some(format!("{ip}/{prefix}"))
        }
        _ => None,
    }
}

fn read_varint(data: &[u8], mut pos: usize) -> Option<(u64, usize)> {
    let mut result = 0u64;
    let mut shift = 0u32;
    while pos < data.len() && shift < 64 {
        let byte = data[pos];
        pos += 1;
        result |= u64::from(byte & 0x7f) << shift;
        if (byte & 0x80) == 0 {
            return Some((result, pos));
        }
        shift += 7;
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    fn make_temp_dir(tag: &str) -> PathBuf {
        let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("pf-direct-test-{tag}-{}-{seq}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn write_script(path: &Path, body: &str) {
        fs::write(path, body).unwrap();
        let mut perm = fs::metadata(path).unwrap().permissions();
        perm.set_mode(0o755);
        fs::set_permissions(path, perm).unwrap();
    }

    #[test]
    fn normalizes_prefixes_and_native_addrs() {
        assert_eq!(normalize_cidr("192.0.2.1").as_deref(), Some("192.0.2.1/32"));
        assert_eq!(normalize_cidr("10.0.0.0/8").as_deref(), Some("10.0.0.0/8"));
        assert_eq!(normalize_cidr("192.0.2.1/24"), None);
        assert_eq!(normalize_cidr("fe80::1%lo0").as_deref(), Some("fe80::1/128"));
        assert_eq!(normalize_cidr("2001:db8::").as_deref(), Some("2001:db8::/128"));

        let sample = "lo0: flags=8049<UP,LOOPBACK>\n\tinet 127.0.0.1 netmask 0xff000000\n\tinet6 ::1 prefixlen 128\n\tinet6 fe80::1%lo0 prefixlen 64 scopeid 0x1\nmce0: flags=8843<UP>\n\tinet 192.0.2.1 netmask 0xffffff00\n";
        let parsed = parse_ifconfig_native_addrs(sample);
        let expected: BTreeSet<String> = [
            "127.0.0.1/32",
            "192.0.2.1/32",
            "::1/128",
            "fe80::1/128",
        ]
        .into_iter()
        .map(str::to_owned)
        .collect();
        assert_eq!(parsed, expected);
    }

    #[test]
    fn sync_preserves_native_addresses_skips_unchanged_and_avoids_root_table() {
        let dir = make_temp_dir("lifecycle");
        let table_file = dir.join("pf_direct.table");
        let lock_file = dir.join("policy.lock");
        let active_file = dir.join("active.table");
        let log_file = dir.join("pfctl.log");
        let ifconfig = dir.join("fake-ifconfig");
        let pfctl = dir.join("fake-pfctl");

        write_script(
            &ifconfig,
            "#!/bin/sh\nprintf 'lo0: flags=8049\\n\\tinet 127.0.0.1 netmask 0xff000000\\n\\tinet6 fe80::1%%lo0 prefixlen 64\\nmce0: flags=8843\\n\\tinet 192.0.2.1 netmask 0xffffff00\\n'\n",
        );
        write_script(
            &pfctl,
            &format!(
                "#!/bin/sh\necho \"$*\" >> '{}'\nif [ \"$1\" != \"-a\" ] || [ \"$2\" != \"daed\" ]; then echo root-table-forbidden >&2; exit 9; fi\nif [ \"$5\" = \"-T\" ] && [ \"$6\" = \"show\" ]; then\n  [ -f '{}' ] && cat '{}'\n  exit 0\nfi\nif [ \"$5\" = \"-T\" ] && [ \"$6\" = \"replace\" ] && [ \"$7\" = \"-f\" ]; then\n  cp \"$8\" '{}'\n  exit 0\nfi\nexit 2\n",
                log_file.display(),
                active_file.display(),
                active_file.display(),
                active_file.display(),
            ),
        );

        let mut core: BTreeSet<String> = BASE_DIRECT_CIDRS.iter().map(|s| (*s).to_owned()).collect();
        core.insert("198.51.100.10/32".to_owned());

        // 1. 冷启动：pf_direct.table 不含原生地址；anchor 表含原生地址；不碰根表。
        let r1 = sync_pf_entries(
            "daed_direct",
            &table_file,
            &lock_file,
            pfctl.to_str().unwrap(),
            ifconfig.to_str().unwrap(),
            "anchor",
            &core,
        );
        assert_eq!(r1["status"], "pass");
        assert_eq!(r1["unchanged"], false);
        let file_set = parse_pf_table_output(&fs::read_to_string(&table_file).unwrap()).unwrap();
        assert!(!file_set.contains("192.0.2.1/32"));
        assert!(file_set.contains("198.51.100.10/32"));
        let active_set = parse_pf_table_output(&fs::read_to_string(&active_file).unwrap()).unwrap();
        assert!(active_set.contains("192.0.2.1/32"));
        assert!(active_set.contains("127.0.0.1/32"));
        assert!(active_set.contains("fe80::1/128"));
        assert!(active_set.contains("198.51.100.10/32"));

        // 2. 只改分组热加载：集合完全相同，跳过 pfctl -T replace。
        fs::write(&log_file, "").unwrap();
        let r2 = sync_pf_entries(
            "daed_direct",
            &table_file,
            &lock_file,
            pfctl.to_str().unwrap(),
            ifconfig.to_str().unwrap(),
            "anchor",
            &core,
        );
        assert_eq!(r2["status"], "pass");
        assert_eq!(r2["unchanged"], true);
        let log2 = fs::read_to_string(&log_file).unwrap();
        assert!(!log2.contains("replace"), "unexpected replace on unchanged reload: {log2}");

        // 3. 真改直连地址热加载：保留原生地址并更新新增 CIDR。
        core.insert("203.0.113.7/32".to_owned());
        let r3 = sync_pf_entries(
            "daed_direct",
            &table_file,
            &lock_file,
            pfctl.to_str().unwrap(),
            ifconfig.to_str().unwrap(),
            "anchor",
            &core,
        );
        assert_eq!(r3["status"], "pass");
        assert_eq!(r3["unchanged"], false);
        let active3 = parse_pf_table_output(&fs::read_to_string(&active_file).unwrap()).unwrap();
        assert!(active3.contains("192.0.2.1/32"));
        assert!(active3.contains("203.0.113.7/32"));

        // 4. ifconfig 失败时返回 warn 且不破坏已有 active 表。
        write_script(&ifconfig, "#!/bin/sh\nexit 1\n");
        core.insert("203.0.113.8/32".to_owned());
        let r4 = sync_pf_entries(
            "daed_direct",
            &table_file,
            &lock_file,
            pfctl.to_str().unwrap(),
            ifconfig.to_str().unwrap(),
            "anchor",
            &core,
        );
        assert_eq!(r4["status"], "warn");
        let active4 = parse_pf_table_output(&fs::read_to_string(&active_file).unwrap()).unwrap();
        assert!(active4.contains("192.168.5.1/32"));
        assert!(!active4.contains("203.0.113.8/32"));

        // 5. file-only 模式只更新纯核心文件，不调用 pfctl。
        fs::write(&log_file, "").unwrap();
        let r5 = sync_pf_entries(
            "daed_direct",
            &table_file,
            &lock_file,
            pfctl.to_str().unwrap(),
            ifconfig.to_str().unwrap(),
            "file-only",
            &core,
        );
        assert_eq!(r5["status"], "pass");
        assert_eq!(r5["mode"], "file-only");
        assert_eq!(fs::read_to_string(&log_file).unwrap(), "");
        let file5 = parse_pf_table_output(&fs::read_to_string(&table_file).unwrap()).unwrap();
        assert!(file5.contains("203.0.113.8/32"));
        assert!(!file5.contains("192.168.5.1/32"));

        let _ = fs::remove_dir_all(&dir);
    }
}
