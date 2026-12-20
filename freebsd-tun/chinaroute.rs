//! One read-only IPv4 index shared by the FreeBSD router and DNS matchers.
//! The plugin prepares the input, PF and the last-good record under one lock.
//! The core never fetches aliases or performs I/O on a connection's lookup path.

use std::fs::{self, File, Permissions};
use std::io::{Read, Write};
use std::net::Ipv4Addr;
use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::Path;
use std::sync::{Mutex, RwLock};
use std::time::Duration;

use sha2::{Digest, Sha256};

const ROOT: &str = "/var/run/daed";
const FILE: &str = "chinaroute4.cidr";
const SOCKET: &str = "chinaroute4.sock";
static CURRENT: RwLock<Option<Snapshot>> = RwLock::new(None);
static LISTENING: Mutex<bool> = Mutex::new(false);

struct Snapshot {
    id: String,
    ranges: Vec<(u32, u32)>,
}

impl Snapshot {
    fn parse(text: &str) -> Option<Self> {
        let mut ranges = Vec::new();
        let mut size = 0_u64;
        for line in text.lines() {
            let (ip, width) = line.split_once('/')?;
            let start = u32::from(ip.parse::<Ipv4Addr>().ok()?);
            let bits = width.parse::<u8>().ok()?;
            if !(1..=32).contains(&bits) || ranges.len() >= 48_000 {
                return None;
            }
            let mask = u32::MAX >> (bits - 1) >> 1;
            if start & mask != 0 || ranges.last().is_some_and(|&(_, end)| end >= start) {
                return None;
            }
            size += u64::from(mask) + 1;
            ranges.push((start, start | mask));
        }
        if !text.ends_with('\n')
            || ranges.len() < 1000
            || !(220_000_000..=1_150_000_000).contains(&size)
        {
            return None;
        }
        let data = Self {
            id: format!("{:x}", Sha256::digest(text.as_bytes())),
            ranges,
        };
        if !data.matches(Ipv4Addr::new(223, 5, 5, 5))
            || !data.matches(Ipv4Addr::new(119, 29, 29, 29))
            || [[1, 1, 1, 1], [8, 8, 8, 8], [8, 8, 4, 4], [9, 9, 9, 9]]
                .into_iter()
                .any(|ip| data.matches(Ipv4Addr::from(ip)))
        {
            return None;
        }
        Some(data)
    }

    fn matches(&self, ip: Ipv4Addr) -> bool {
        let ip = u32::from(ip);
        let pos = self.ranges.partition_point(|&(start, _)| start <= ip);
        pos != 0 && self.ranges[pos - 1].1 >= ip
    }
}

pub(super) fn active() -> bool {
    CURRENT.read().map_or(true, |s| s.is_some())
}

pub(super) fn contains(ip: Ipv4Addr) -> bool {
    CURRENT
        .read()
        .is_ok_and(|s| s.as_ref().is_some_and(|data| data.matches(ip)))
}

fn load(path: &Path, expected: Option<&[u8]>) -> Option<()> {
    let file = File::open(path).ok()?;
    let stat = file.metadata().ok()?;
    if !stat.is_file() || stat.uid() != 0 || stat.mode() & 0o077 != 0 || stat.len() > 1_000_000 {
        return None;
    }
    let mut text = String::new();
    file.take(1_000_001).read_to_string(&mut text).ok()?;
    if text.len() != stat.len() as usize {
        return None;
    }
    let next = Snapshot::parse(&text)?;
    if expected.is_some_and(|digest| next.id.as_bytes() != digest) {
        return None;
    }
    *CURRENT.write().ok()? = Some(next);
    Some(())
}

// Local owner-only socket. No request can select a file, pass configuration,
// start a service or change PF. An update requires the expected SHA-256.
fn serve(mut stream: UnixStream, path: &Path) -> Option<()> {
    let limit = Some(Duration::from_secs(1));
    stream.set_read_timeout(limit).ok()?;
    stream.set_write_timeout(limit).ok()?;
    let mut cmd = [0u8; 1];
    stream.read_exact(&mut cmd).ok()?;
    match cmd[0] {
        b'D' => return super::egress::discovered(&mut stream),
        b'e' | b'E' => return super::egress::command(&mut stream, path.parent()?, cmd[0] == b'E'),
        b'?' => (),
        b'!' => {
            let mut sha = [0u8; 64];
            stream.read_exact(&mut sha).ok()?;
            load(path, Some(&sha))?;
        }
        b'=' => {
            let mut ip = [0u8; 4];
            stream.read_exact(&mut ip).ok()?;
            return stream.write_all(&[u8::from(contains(ip.into()))]).ok();
        }
        _ => return None,
    }
    let reply = {
        let locked = CURRENT.read().ok()?;
        let data = locked.as_ref()?;
        format!("{} {} {}\n", std::process::id(), data.id, data.ranges.len())
    };
    stream.write_all(reply.as_bytes()).ok()
}

pub(crate) fn start() -> Result<(), String> {
    if std::env::var("DAED_BYPASS_MODE").as_deref() != Ok("alias_cn") {
        return Ok(());
    }
    start_in(Path::new(ROOT))
}

pub(crate) fn start_in(root: &Path) -> Result<(), String> {
    let mut started = LISTENING
        .lock()
        .map_err(|_| "ChinaRoute initialization failed")?;
    if *started {
        return Ok(());
    }
    let file = root.join(FILE);
    let socket = root.join(SOCKET);
    let dir = fs::symlink_metadata(root).map_err(|e| e.to_string())?;
    if !dir.is_dir() || dir.uid() != 0 || dir.mode() & 0o022 != 0 {
        return Err("unsafe ChinaRoute runtime directory".into());
    }
    load(&file, None).ok_or("invalid ChinaRoute IPv4 snapshot")?;
    if let Ok(stale) = fs::symlink_metadata(&socket) {
        if !stale.file_type().is_socket()
            || stale.uid() != 0
            || UnixStream::connect(&socket).is_ok()
        {
            return Err("ChinaRoute socket already in use".into());
        }
        fs::remove_file(&socket).map_err(|e| e.to_string())?;
    }
    let listener = UnixListener::bind(&socket).map_err(|e| e.to_string())?;
    fs::set_permissions(&socket, Permissions::from_mode(0o600)).map_err(|e| e.to_string())?;
    dae_routing::prefix::CHINA_ROUTE4.get_or_init(|| contains);
    super::egress::install();
    std::thread::Builder::new()
        .name("daed-route4".to_owned())
        .spawn(move || {
            for request in listener.incoming() {
                match request {
                    Ok(stream) => {
                        let _ = serve(stream, &file);
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                    Err(_) => std::thread::sleep(Duration::from_secs(1)),
                }
            }
        })
        .map_err(|e| e.to_string())?;
    *started = true;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ordered_lookup_boundaries_and_gap() {
        let data = Snapshot {
            id: String::new(),
            ranges: vec![(1, 2), (5, 5), (20, u32::MAX)],
        };
        for n in [1, 2, 5, 20, u32::MAX] {
            assert!(data.matches(Ipv4Addr::from(n)));
        }
        for n in [0u32, 3, 4, 6, 19] {
            assert!(!data.matches(Ipv4Addr::from(n)));
        }
        assert!(Snapshot::parse("0.0.0.0/0\n").is_none());
        assert!(Snapshot::parse("10.0.0.0/8\n10.0.0.1/32\n").is_none());
    }

    #[test]
    #[ignore = "requires a private FreeBSD fixture with the real assets and a PF test driver"]
    fn live_snapshot_in_isolated_directory() {
        use crate::geodata::{
            GeodataResolutionReport, GeodataResolver,
            expand_resident_dns_response_ip_params_with_resolver, load_geoip_params,
            load_geosite_params,
        };
        use crate::host_routing_plan::build_resident_userspace_routing_matcher_with_geodata;
        use dae_core_types::OutboundIndex;
        use dae_routing::{IpPrefix, Query, SharedIpPrefixSet};
        let root = std::path::PathBuf::from(std::env::var("DAED_ROUTE_TEST_DIR").unwrap())
            .canonicalize()
            .unwrap();
        assert!(root.starts_with("/root") && root.components().count() >= 4);
        assert_eq!(std::env::var("DAED_BYPASS_MODE").unwrap(), "alias_cn");
        start_in(&root).unwrap();
        let resolver = GeodataResolver::new(["/usr/local/share/dae"]);
        let mut report = GeodataResolutionReport::default();
        let params = load_geoip_params(&resolver, "geoip", "cn", &mut report).unwrap();
        assert_eq!(params.iter().filter(|p| !p.val.contains(':')).count(), 1);
        assert!(params.iter().any(|p| p.val.contains(':')));
        assert!(params.iter().any(|p| p.val == IpPrefix::CHINA_ROUTE4_TOKEN));
        for code in ["telegram", "private"] {
            let group = load_geoip_params(&resolver, "geoip", code, &mut report).unwrap();
            assert!(group.iter().all(|p| p.val != IpPrefix::CHINA_ROUTE4_TOKEN));
            assert!(
                group
                    .iter()
                    .any(|p| p.val.parse::<IpPrefix>().unwrap().addr().is_ipv4())
            );
        }
        for code in ["cn", "telegram"] {
            assert!(
                !load_geosite_params(&resolver, "geosite", code, &mut report)
                    .unwrap()
                    .is_empty()
            );
        }
        let dns = expand_resident_dns_response_ip_params_with_resolver(
            &[dae_config::Param {
                key: "geoip".into(),
                val: "CN".into(),
                ..Default::default()
            }],
            &resolver,
        )
        .unwrap();
        let dns = SharedIpPrefixSet::new(dns.iter().map(|p| IpPrefix::parse(&p.val).unwrap()));
        let single =
            SharedIpPrefixSet::new([IpPrefix::parse(IpPrefix::CHINA_ROUTE4_TOKEN).unwrap()]);
        let matcher = |rule: &str| {
            let text = format!("global {{\nallow_insecure: false\n}}\nrouting {{\n{rule}\n}}");
            let config =
                dae_config::schema::build_config(&dae_config::parser::parse_config(&text).unwrap())
                    .unwrap();
            build_resident_userspace_routing_matcher_with_geodata(&config, &resolver).unwrap()
        };
        let positive = matcher("dip(geoip:cn) -> direct\nfallback: block");
        let negative = matcher("!dip(geoip:cn, geoip:private) -> block\nfallback: direct");
        let check = |address: &str, local: bool| {
            let ip = address.parse().unwrap();
            assert_eq!(single.contains(ip), local);
            assert_eq!(dns.contains(ip), local);
            let out = if local {
                OutboundIndex::DIRECT
            } else {
                OutboundIndex::BLOCK
            };
            assert_eq!(positive.match_query(&Query::tcp(ip, 443, "")).unwrap(), out);
            assert_eq!(negative.match_query(&Query::udp(ip, 443, "")).unwrap(), out);
        };
        check("223.5.5.5", true);
        check("8.8.8.8", false);
        let started = std::time::Instant::now();
        for (stage, local) in [("before", false), ("added", true), ("restored", false)] {
            while !root.join(stage).exists() {
                assert!(started.elapsed() < Duration::from_secs(150));
                std::thread::sleep(Duration::from_millis(50));
            }
            check("1.1.1.55", local);
            fs::write(root.join(format!("{stage}.ok")), "ok").unwrap();
        }
        // A dynamically learned fallback domain and its neighbour share a
        // CN address. This uses the real matcher, hooks, DNS parser and socket.
        while !root.join("dynamic").exists() {
            assert!(started.elapsed() < Duration::from_secs(155));
            std::thread::sleep(Duration::from_millis(30));
        }
        use dae_routing::{RoutingLpmSet, RoutingMatchKind, RoutingMatchSet, RoutingMatcher};
        let build = |literal: bool, target: OutboundIndex, marked: bool, must: bool| {
            let prefix = if literal {
                "223.5.5.5/32"
            } else {
                IpPrefix::CHINA_ROUTE4_TOKEN
            };
            let mut m = RoutingMatcher::from_typed_sets(
                vec![],
                vec![RoutingLpmSet {
                    index: 0,
                    prefixes: vec![prefix.parse::<IpPrefix>().unwrap()],
                }],
                vec![
                    RoutingMatchSet {
                        kind: RoutingMatchKind::IpSet { lpm_index: 0 },
                        outbound: target,
                        not: false,
                        must,
                        mark: u32::from(marked),
                    },
                    RoutingMatchSet {
                        kind: RoutingMatchKind::Fallback,
                        outbound: OutboundIndex(2),
                        not: false,
                        must: false,
                        mark: 0,
                    },
                ],
            )
            .unwrap();
            m.freebsd_groups.insert("proxy".into(), 2);
            m
        };
        let direct = OutboundIndex::DIRECT;
        let raw = build(false, direct, false, false);
        let name = "cdn.ninth-domain.net";
        let dest = "223.5.5.5".parse().unwrap();
        for mut q in [Query::tcp(dest, 443, name), Query::udp(dest, 443, name)] {
            assert_eq!(raw.match_forwarded(&q).unwrap().outbound, direct);
            q.source = Some("10.1.1.2".parse().unwrap());
            assert_eq!(raw.match_query(&q).unwrap(), direct);
            assert_eq!(raw.match_forwarded(&q).unwrap().outbound, OutboundIndex(2));
            assert_eq!(raw.match_query(&q).unwrap(), direct);
            for (literal, action, mark, must) in [
                (true, direct, false, false),
                (false, OutboundIndex::BLOCK, false, false),
                (false, direct, true, false),
                (false, direct, false, true),
            ] {
                let guard = build(literal, action, mark, must);
                assert_eq!(guard.match_forwarded(&q).unwrap().outbound, action);
            }
            q.dest_port = 80;
            assert_eq!(raw.match_forwarded(&q).unwrap().outbound, direct);
            q.dest_port = 443;
            q.domain = "other.ninth-domain.net".to_owned();
            assert_eq!(raw.match_forwarded(&q).unwrap().outbound, direct);
        }
        let query = b"\x11\x11\x01\0\0\x01\0\0\0\0\0\0\x03cdn\x0cninth-domain\x03net\0\0\x01\0\x01";
        let mut reply = query.to_vec();
        reply[2] = 0x81;
        reply[3] = 0x80;
        reply[7] = 2;
        for ip in [[223, 5, 5, 5], [8, 8, 8, 8]] {
            reply.extend_from_slice(&[192, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4]);
            reply.extend_from_slice(&ip);
        }
        let mut signed_query = query.to_vec();
        signed_query[11] = 1;
        signed_query.extend_from_slice(&[0, 0, 41, 4, 208, 0, 0, 128, 0, 0, 0]);
        let mut signed_reply = reply.clone();
        signed_reply[3] |= 0x20;
        signed_reply[7] += 1;
        signed_reply.extend_from_slice(&[192, 12, 0, 46, 0, 1, 0, 0, 0, 60, 0, 20, 0, 1]);
        signed_reply.extend_from_slice(&[0; 18]);
        let unchanged = signed_reply.clone();
        dae_routing::FILTER_A.get().unwrap()(&signed_query, &mut signed_reply);
        assert_eq!(signed_reply, unchanged);
        signed_query[3] |= 0x10;
        dae_routing::FILTER_A.get().unwrap()(&signed_query, &mut signed_reply);
        assert_eq!(signed_reply, unchanged);
        dae_routing::FILTER_A.get().unwrap()(query, &mut reply);
        assert_eq!(reply[7], 1);
        assert_eq!(&reply[reply.len() - 4..], &[8, 8, 8, 8]);
        fs::write(root.join("dynamic.ok"), "ok").unwrap();
        while !root.join("done").exists() {
            assert!(started.elapsed() < Duration::from_secs(165));
            std::thread::sleep(Duration::from_millis(50));
        }
    }
}
