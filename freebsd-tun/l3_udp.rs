use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};

pub const FREEBSD_AF_INET: u32 = libc::AF_INET as u32;
pub const FREEBSD_AF_INET6: u32 = libc::AF_INET6 as u32;

pub struct ParsedUdpPacket<'a> {
    pub src: SocketAddr,
    pub dst: SocketAddr,
    pub payload: &'a [u8],
}

pub fn parse_l3_udp(packet: &[u8]) -> Option<ParsedUdpPacket<'_>> {
    if packet.is_empty() {
        return None;
    }
    let version = packet[0] >> 4;
    match version {
        4 => {
            if packet.len() < 20 {
                return None;
            }
            let ihl = ((packet[0] & 0x0f) as usize) * 4;
            if ihl < 20 || packet.len() < ihl + 8 {
                return None;
            }
            if packet[9] != 17 {
                return None;
            }
            let frag = u16::from_be_bytes([packet[6], packet[7]]);
            if (frag & 0x1fff) != 0 {
                return None;
            }
            let total_len = u16::from_be_bytes([packet[2], packet[3]]) as usize;
            let end = total_len.min(packet.len());
            if end < ihl + 8 {
                return None;
            }
            let src_ip = Ipv4Addr::new(packet[12], packet[13], packet[14], packet[15]);
            let dst_ip = Ipv4Addr::new(packet[16], packet[17], packet[18], packet[19]);
            let udp = &packet[ihl..end];
            let src_port = u16::from_be_bytes([udp[0], udp[1]]);
            let dst_port = u16::from_be_bytes([udp[2], udp[3]]);
            let udp_len = u16::from_be_bytes([udp[4], udp[5]]) as usize;
            if udp_len < 8 || udp_len > udp.len() {
                return None;
            }
            Some(ParsedUdpPacket {
                src: SocketAddr::V4(SocketAddrV4::new(src_ip, src_port)),
                dst: SocketAddr::V4(SocketAddrV4::new(dst_ip, dst_port)),
                payload: &udp[8..udp_len],
            })
        }
        6 => {
            if packet.len() < 48 || packet[6] != 17 {
                return None;
            }
            let payload_len = u16::from_be_bytes([packet[4], packet[5]]) as usize;
            let end = (40 + payload_len).min(packet.len());
            if end < 48 {
                return None;
            }
            let mut src_bytes = [0u8; 16];
            let mut dst_bytes = [0u8; 16];
            src_bytes.copy_from_slice(&packet[8..24]);
            dst_bytes.copy_from_slice(&packet[24..40]);
            let udp = &packet[40..end];
            let src_port = u16::from_be_bytes([udp[0], udp[1]]);
            let dst_port = u16::from_be_bytes([udp[2], udp[3]]);
            let udp_len = u16::from_be_bytes([udp[4], udp[5]]) as usize;
            if udp_len < 8 || udp_len > udp.len() {
                return None;
            }
            Some(ParsedUdpPacket {
                src: SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::from(src_bytes), src_port, 0, 0)),
                dst: SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::from(dst_bytes), dst_port, 0, 0)),
                payload: &udp[8..udp_len],
            })
        }
        _ => None,
    }
}

pub fn encode_tun_udp_frame(src: SocketAddr, dst: SocketAddr, payload: &[u8]) -> Result<Vec<u8>, String> {
    match (src, dst) {
        (SocketAddr::V4(s), SocketAddr::V4(d)) => {
            let udp_len = 8 + payload.len();
            let total_len = 20 + udp_len;
            if total_len > u16::MAX as usize {
                return Err("IPv4 UDP packet exceeds 65535 bytes".to_owned());
            }
            let mut frame = Vec::with_capacity(4 + total_len);
            frame.extend_from_slice(&FREEBSD_AF_INET.to_be_bytes());
            let ip_start = frame.len();
            frame.push(0x45);
            frame.push(0x00);
            frame.extend_from_slice(&(total_len as u16).to_be_bytes());
            frame.extend_from_slice(&0u16.to_be_bytes());
            frame.extend_from_slice(&0x4000u16.to_be_bytes());
            frame.push(64);
            frame.push(17);
            frame.extend_from_slice(&0u16.to_be_bytes());
            frame.extend_from_slice(&s.ip().octets());
            frame.extend_from_slice(&d.ip().octets());
            let ip_cksum = checksum16(&frame[ip_start..ip_start + 20]);
            frame[ip_start + 10..ip_start + 12].copy_from_slice(&ip_cksum.to_be_bytes());
            let udp_start = frame.len();
            frame.extend_from_slice(&s.port().to_be_bytes());
            frame.extend_from_slice(&d.port().to_be_bytes());
            frame.extend_from_slice(&(udp_len as u16).to_be_bytes());
            frame.extend_from_slice(&0u16.to_be_bytes());
            frame.extend_from_slice(payload);
            let udp_cksum = udp_v4_checksum(s.ip().octets(), d.ip().octets(), &frame[udp_start..]);
            frame[udp_start + 6..udp_start + 8].copy_from_slice(&udp_cksum.to_be_bytes());
            Ok(frame)
        }
        (SocketAddr::V6(s), SocketAddr::V6(d)) => {
            let udp_len = 8 + payload.len();
            if udp_len > u16::MAX as usize {
                return Err("IPv6 UDP packet exceeds 65535 bytes".to_owned());
            }
            let mut frame = Vec::with_capacity(4 + 40 + udp_len);
            frame.extend_from_slice(&FREEBSD_AF_INET6.to_be_bytes());
            frame.extend_from_slice(&[0x60, 0x00, 0x00, 0x00]);
            frame.extend_from_slice(&(udp_len as u16).to_be_bytes());
            frame.push(17);
            frame.push(64);
            frame.extend_from_slice(&s.ip().octets());
            frame.extend_from_slice(&d.ip().octets());
            let udp_start = frame.len();
            frame.extend_from_slice(&s.port().to_be_bytes());
            frame.extend_from_slice(&d.port().to_be_bytes());
            frame.extend_from_slice(&(udp_len as u16).to_be_bytes());
            frame.extend_from_slice(&0u16.to_be_bytes());
            frame.extend_from_slice(payload);
            let udp_cksum = udp_v6_checksum(s.ip().octets(), d.ip().octets(), &frame[udp_start..]);
            frame[udp_start + 6..udp_start + 8].copy_from_slice(&udp_cksum.to_be_bytes());
            Ok(frame)
        }
        _ => Err(format!("mismatched IP families for UDP reply: {src} -> {dst}")),
    }
}

pub fn is_tcp_syn_only(packet: &[u8]) -> Option<(SocketAddr, SocketAddr)> {
    if packet.is_empty() {
        return None;
    }
    match packet[0] >> 4 {
        4 => {
            if packet.len() < 40 {
                return None;
            }
            let ihl = ((packet[0] & 0x0f) as usize) * 4;
            if ihl < 20 || packet.len() < ihl + 20 || packet[9] != 6 {
                return None;
            }
            let flags = packet[ihl + 13];
            if (flags & 0x16) != 0x02 {
                return None;
            }
            let src_ip = Ipv4Addr::new(packet[12], packet[13], packet[14], packet[15]);
            let dst_ip = Ipv4Addr::new(packet[16], packet[17], packet[18], packet[19]);
            let src_port = u16::from_be_bytes([packet[ihl], packet[ihl + 1]]);
            let dst_port = u16::from_be_bytes([packet[ihl + 2], packet[ihl + 3]]);
            Some((
                SocketAddr::V4(SocketAddrV4::new(src_ip, src_port)),
                SocketAddr::V4(SocketAddrV4::new(dst_ip, dst_port)),
            ))
        }
        6 => {
            if packet.len() < 60 || packet[6] != 6 {
                return None;
            }
            let flags = packet[40 + 13];
            if (flags & 0x16) != 0x02 {
                return None;
            }
            let mut src_b = [0u8; 16];
            let mut dst_b = [0u8; 16];
            src_b.copy_from_slice(&packet[8..24]);
            dst_b.copy_from_slice(&packet[24..40]);
            let src_port = u16::from_be_bytes([packet[40], packet[41]]);
            let dst_port = u16::from_be_bytes([packet[42], packet[43]]);
            Some((
                SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::from(src_b), src_port, 0, 0)),
                SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::from(dst_b), dst_port, 0, 0)),
            ))
        }
        _ => None,
    }
}

pub fn ip_protocol_of_packet(packet: &[u8]) -> Option<u8> {
    if packet.is_empty() {
        return None;
    }
    match packet[0] >> 4 {
        4 if packet.len() >= 20 => Some(packet[9]),
        6 if packet.len() >= 40 => Some(packet[6]),
        _ => None,
    }
}

pub fn af_prefix_for_ip_packet(packet: &[u8]) -> Option<[u8; 4]> {
    if packet.is_empty() {
        return None;
    }
    match packet[0] >> 4 {
        4 => Some(FREEBSD_AF_INET.to_be_bytes()),
        6 => Some(FREEBSD_AF_INET6.to_be_bytes()),
        _ => None,
    }
}

fn fold_checksum(mut sum: u32) -> u16 {
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

fn sum_bytes(bytes: &[u8]) -> u32 {
    let mut sum = 0u32;
    let mut chunks = bytes.chunks_exact(2);
    for chunk in &mut chunks {
        sum += u16::from_be_bytes([chunk[0], chunk[1]]) as u32;
    }
    if let Some(&rem) = chunks.remainder().first() {
        sum += (rem as u32) << 8;
    }
    sum
}

fn checksum16(bytes: &[u8]) -> u16 {
    fold_checksum(sum_bytes(bytes))
}

fn udp_v4_checksum(src: [u8; 4], dst: [u8; 4], udp_segment: &[u8]) -> u16 {
    let sum = sum_bytes(&src)
        + sum_bytes(&dst)
        + 17u32
        + (udp_segment.len() as u32)
        + sum_bytes(udp_segment);
    let cksum = fold_checksum(sum);
    if cksum == 0 { 0xffff } else { cksum }
}

fn udp_v6_checksum(src: [u8; 16], dst: [u8; 16], udp_segment: &[u8]) -> u16 {
    let sum = sum_bytes(&src)
        + sum_bytes(&dst)
        + (udp_segment.len() as u32)
        + 17u32
        + sum_bytes(udp_segment);
    let cksum = fold_checksum(sum);
    if cksum == 0 { 0xffff } else { cksum }
}


#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr, SocketAddrV4, SocketAddrV6};

    #[test]
    fn roundtrip_ipv4_udp_tun_frame() {
        let src = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(8, 8, 8, 8), 53));
        let dst = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(192, 168, 1, 100), 54321));
        let payload = b"hello-dns-reply";
        let frame = encode_tun_udp_frame(src, dst, payload).expect("encode ipv4 udp");
        assert_eq!(&frame[..4], &af_prefix_for_ip_packet(&frame[4..]).unwrap());
        assert_eq!(ip_protocol_of_packet(&frame[4..]), Some(17));
        let parsed = parse_l3_udp(&frame[4..]).expect("parse ipv4 udp");
        assert_eq!(parsed.src, src);
        assert_eq!(parsed.dst, dst);
        assert_eq!(parsed.payload, payload);
    }

    #[test]
    fn roundtrip_ipv6_udp_tun_frame() {
        let src = SocketAddr::V6(SocketAddrV6::new(
            Ipv6Addr::new(0x2001, 0x4860, 0x4860, 0, 0, 0, 0, 0x8888),
            53,
            0,
            0,
        ));
        let dst = SocketAddr::V6(SocketAddrV6::new(
            Ipv6Addr::new(0xfd00, 0xdaed, 0, 0, 0, 0, 0, 2),
            44444,
            0,
            0,
        ));
        let payload = b"v6-udp-payload";
        let frame = encode_tun_udp_frame(src, dst, payload).expect("encode ipv6 udp");
        assert_eq!(ip_protocol_of_packet(&frame[4..]), Some(17));
        let parsed = parse_l3_udp(&frame[4..]).expect("parse ipv6 udp");
        assert_eq!(parsed.src, src);
        assert_eq!(parsed.dst, dst);
        assert_eq!(parsed.payload, payload);
    }

    #[test]
    fn detect_ipv4_tcp_syn_only_distinguishes_syn_and_syn_ack() {
        let mut pkt = vec![0u8; 40];
        pkt[0] = 0x45;
        pkt[9] = 6;
        pkt[12..16].copy_from_slice(&[192, 168, 1, 100]);
        pkt[16..20].copy_from_slice(&[142, 250, 1, 1]);
        pkt[20..22].copy_from_slice(&50000u16.to_be_bytes());
        pkt[22..24].copy_from_slice(&443u16.to_be_bytes());
        pkt[33] = 0x02; // SYN only
        let tuple = is_tcp_syn_only(&pkt).expect("SYN must match");
        assert_eq!(tuple.0, SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(192, 168, 1, 100), 50000)));
        assert_eq!(tuple.1, SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(142, 250, 1, 1), 443)));

        pkt[33] = 0x12; // SYN+ACK must NOT match
        assert!(is_tcp_syn_only(&pkt).is_none());
    }
}
