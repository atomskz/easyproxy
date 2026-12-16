//! Datagram boundaries for the user-mode relay. Checksums are set by WinDivert.
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use crate::flow::Flow;

fn word(buf: &[u8], offset: usize) -> u16 {
    u16::from_be_bytes([buf[offset], buf[offset + 1]])
}

// The prototype accepts ordinary, non-fragmented UDP only.
pub fn parse(packet: &[u8]) -> Option<(Flow, &[u8])> {
    let (src, dst, offset) = match packet.first()? >> 4 {
        4 if packet.len() >= 28
            && packet[9] == 17
            && word(packet, 2) as usize == packet.len()
            && word(packet, 6) & 0x3fff == 0 =>
        {
            let off = usize::from(packet[0] & 15) * 4;
            if off < 20 {
                return None;
            }
            let ip = |i: usize| {
                IpAddr::V4(Ipv4Addr::from(
                    <[u8; 4]>::try_from(&packet[i..i + 4]).unwrap(),
                ))
            };
            (ip(12), ip(16), off)
        }
        6 if packet.len() >= 48
            && packet[6] == 17
            && word(packet, 4) as usize + 40 == packet.len() =>
        {
            let ip = |i: usize| {
                IpAddr::V6(Ipv6Addr::from(
                    <[u8; 16]>::try_from(&packet[i..i + 16]).unwrap(),
                ))
            };
            (ip(8), ip(24), 40)
        }
        _ => return None,
    };
    let udp = packet.get(offset..)?;
    if udp.len() < 8 || word(udp, 4) as usize != udp.len() {
        return None;
    }
    Some((
        Flow {
            local: SocketAddr::new(src, word(udp, 0)),
            remote: SocketAddr::new(dst, word(udp, 2)),
        },
        &udp[8..],
    ))
}

impl Flow {
    pub fn reply(self, data: &[u8]) -> Option<Vec<u8>> {
        let udp_len = u16::try_from(data.len().checked_add(8)?).ok()?;
        let mut p = match (self.remote.ip(), self.local.ip()) {
            (IpAddr::V4(peer), IpAddr::V4(local)) => {
                let mut h = vec![0; 20];
                h[0] = 0x45;
                h[2..4].copy_from_slice(&udp_len.checked_add(20)?.to_be_bytes());
                h[8] = 64;
                h[9] = 17;
                h[12..16].copy_from_slice(&peer.octets());
                h[16..20].copy_from_slice(&local.octets());
                h
            }
            (IpAddr::V6(peer), IpAddr::V6(local)) => {
                let mut h = vec![0; 40];
                h[0] = 0x60;
                h[4..6].copy_from_slice(&udp_len.to_be_bytes());
                h[6] = 17;
                h[7] = 64;
                h[8..24].copy_from_slice(&peer.octets());
                h[24..40].copy_from_slice(&local.octets());
                h
            }
            _ => return None,
        };
        p.extend(self.remote.port().to_be_bytes());
        p.extend(self.local.port().to_be_bytes());
        p.extend(udp_len.to_be_bytes());
        p.extend([0, 0]);
        p.extend(data);
        Some(p)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn replies_preserve_payload_and_swap_addresses() {
        for (src, dst) in [
            ("192.0.2.1:99", "203.0.113.1:3333"),
            ("[2001:db8::1]:99", "[2001:db8::2]:3333"),
        ] {
            let flow = Flow {
                local: src.parse().unwrap(),
                remote: dst.parse().unwrap(),
            };
            for msg in [&b""[..], b"hi", &[7; 1200]] {
                let b = flow.reply(msg).unwrap();
                let (r, p) = parse(&b).unwrap();
                assert_eq!((r.remote, r.local, p), (flow.local, flow.remote, msg));
                for end in 0..b.len() {
                    assert!(parse(&b[..end]).is_none());
                }
            }
        }
    }
    #[test]
    fn local_discovery_and_non_unicast_stay_direct() {
        let mut flow = Flow {
            local: "192.0.2.1:99".parse().unwrap(),
            remote: "1.1.1.1:53".parse().unwrap(),
        };
        assert!(flow.eligible());
        for dst in [
            "127.0.0.1:10808",
            "224.0.0.251:5353",
            "255.255.255.255:67",
            "169.254.1.1:8000",
            "[::1]:10808",
            "[ff02::fb]:5353",
            "[fe80::1]:9001",
        ] {
            flow.remote = dst.parse().unwrap();
            assert!(!flow.eligible(), "{dst}");
        }
    }

    #[test]
    fn rejects_fragments_and_inconsistent_lengths() {
        let flow = Flow {
            local: "192.0.2.1:99".parse().unwrap(),
            remote: "1.1.1.1:53".parse().unwrap(),
        };
        let mut b = flow.reply(b"test").unwrap();
        b[6] = 0x20;
        assert!(parse(&b).is_none());
        b[6] = 0;
        b[25] = 2;
        assert!(parse(&b).is_none());
        assert!(flow.reply(&[0; 65508]).is_none());
    }
}
