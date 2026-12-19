use std::collections::BTreeSet;
use std::fs;
use std::path::Path;
use std::process::Command;

use dae_config::Config;

const DEFAULT_PF_TABLE_NAME: &str = "daed_direct";
const DEFAULT_PF_TABLE_FILE: &str = "/var/run/daed/pf_direct.table";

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

pub fn sync_pf_direct_table(config: &Config) -> serde_json::Value {
    let table_name = std::env::var("DAED_PF_TABLE_NAME")
        .ok()
        .filter(|v| !v.trim().is_empty())
        .unwrap_or_else(|| DEFAULT_PF_TABLE_NAME.to_owned());

    let mut cidrs = BTreeSet::<String>::new();
    for base in BASE_DIRECT_CIDRS {
        cidrs.insert((*base).to_owned());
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
                        if looks_like_ip_or_cidr(trimmed) {
                            cidrs.insert(trimmed.to_owned());
                        }
                    }
                }
            }
        }
    }


    // 支持 OPNsense 插件传入额外内核直连 CIDR（逗号/换行分隔）
    if let Ok(extra) = std::env::var("DAED_PF_EXTRA_DIRECT") {
        for token in extra.split(|c: char| c == ',' || c == ';' || c.is_whitespace()) {
            let trimmed = token.trim();
            if !trimmed.is_empty() && looks_like_ip_or_cidr(trimmed) {
                cidrs.insert(trimmed.to_owned());
            }
        }
    }

    // 万兆内核直连旁路模式：从 geoip.dat 提取全部 CN IPv4/IPv6 CIDR 写入 pf Radix 表
    let geoip_cn_enabled = std::env::var("DAED_PF_GEOIP_CN")
        .map(|v| matches!(v.trim(), "1" | "true" | "TRUE" | "yes" | "on"))
        .unwrap_or(false);
    if geoip_cn_enabled {
        let asset_dir = std::env::var("DAE_LOCATION_ASSET")
            .ok()
            .filter(|v| !v.trim().is_empty())
            .unwrap_or_else(|| "/usr/local/share/dae".to_owned());
        let geoip_path = Path::new(&asset_dir).join("geoip.dat");
        if let Ok(bytes) = fs::read(&geoip_path) {
            extract_geoip_country_cidrs(&bytes, "CN", &mut cidrs);
        }
    }

    let table_path = Path::new(DEFAULT_PF_TABLE_FILE);
    if let Some(parent) = table_path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    let mut content = String::new();
    for cidr in &cidrs {
        content.push_str(cidr);
        content.push('\n');
    }
    if let Err(err) = fs::write(table_path, &content) {
        return serde_json::json!({
            "status": "warn",
            "table": table_name,
            "entries": cidrs.len(),
            "error": format!("write pf table file failed: {err}"),
        });
    }

    let _ = Command::new("/sbin/pfctl")
        .args(["-a", "daed", "-t", &table_name, "-T", "replace", "-f", DEFAULT_PF_TABLE_FILE])
        .output();
    let output = Command::new("/sbin/pfctl")
        .args(["-t", &table_name, "-T", "replace", "-f", DEFAULT_PF_TABLE_FILE])
        .output();
    match output {
        Ok(out) if out.status.success() => serde_json::json!({
            "status": "pass",
            "table": table_name,
            "entries": cidrs.len(),
            "file": DEFAULT_PF_TABLE_FILE,
        }),
        Ok(out) => serde_json::json!({
            "status": "skipped",
            "table": table_name,
            "entries": cidrs.len(),
            "reason": String::from_utf8_lossy(&out.stderr).trim().to_owned(),
        }),
        Err(err) => serde_json::json!({
            "status": "skipped",
            "table": table_name,
            "entries": cidrs.len(),
            "reason": format!("spawn pfctl failed: {err}"),
        }),
    }
}

fn looks_like_ip_or_cidr(s: &str) -> bool {
    if let Some((ip_part, prefix_part)) = s.split_once('/') {
        ip_part.parse::<std::net::IpAddr>().is_ok() && prefix_part.parse::<u8>().is_ok()
    } else {
        s.parse::<std::net::IpAddr>().is_ok()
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
