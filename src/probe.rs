use crate::socks::Association;
use std::{
    io,
    net::{SocketAddr, ToSocketAddrs},
    time::{SystemTime, UNIX_EPOCH},
};

pub fn dns_query(id: u16) -> Vec<u8> {
    let mut buf = id.to_be_bytes().to_vec();
    buf.extend([1, 0, 0, 1, 0, 0, 0, 0, 0, 0]);
    buf.extend(b"\x07example\x03com\x00\x00\x01\x00\x01");
    buf
}

pub fn valid_dns(query: &[u8], r: &[u8]) -> bool {
    query.len() >= 12
        && r.len() > query.len()
        && r[..2] == query[..2]
        && r[2] & 0xfa == 0x80
        && r[3] & 15 == 0
        && r[4..6] == [0, 1]
        && r[6..8] != [0, 0]
        && r[12..query.len()] == query[12..]
}

pub(crate) fn stun_request(id: u128) -> Vec<u8> {
    let mut buf = vec![0, 1, 0, 0, 0x21, 0x12, 0xa4, 0x42];
    buf.extend(&id.to_be_bytes()[4..]);
    buf
}

pub(crate) fn valid_stun(query: &[u8], r: &[u8]) -> bool {
    if query.len() < 20
        || r.len() < 20
        || r[..2] != [1, 1]
        || r[4..20] != query[4..20]
        || u16::from_be_bytes([r[2], r[3]]) as usize != r.len() - 20
    {
        return false;
    }
    let mut attrs = &r[20..];
    while attrs.len() >= 4 {
        let n = u16::from_be_bytes([attrs[2], attrs[3]]) as usize;
        let size = 4 + n.next_multiple_of(4);
        if attrs.len() < size {
            return false;
        }
        if attrs[..2] == [0, 0x20] && matches!(n, 8 | 20) {
            return matches!((attrs[5], n), (1, 8) | (2, 20));
        }
        attrs = &attrs[size..];
    }
    false
}

pub fn run(server: SocketAddr, n: usize, separate: bool, reverse: bool) -> io::Result<()> {
    let session = Association::open(server)?;
    let extra = if separate {
        Some([Association::open(server)?, Association::open(server)?])
    } else {
        None
    };
    println!(
        "Association mode: {}",
        if separate {
            "per destination"
        } else if reverse {
            "shared, STUN first"
        } else {
            "shared, DNS first"
        }
    );
    println!(
        "SOCKS5 {server} UDP ASSOCIATE accepted, relay {}",
        session.relay()?
    );
    let dns = "1.1.1.1:53".parse().unwrap();
    let resolve = |host: &str, port: u16| {
        (host, port)
            .to_socket_addrs()?
            .find(|a| match a {
                SocketAddr::V4(addr) => {
                    let ip = addr.ip();
                    !ip.is_private()
                        && !ip.is_loopback()
                        && !ip.is_unspecified()
                        && !ip.is_multicast()
                        && !ip.is_link_local()
                        && !ip.is_broadcast()
                }
                SocketAddr::V6(_) => false,
            })
            .ok_or_else(|| io::Error::other("no STUN IPv4 address"))
    };
    let stun = resolve("stun.cloudflare.com", 3478);
    let google = resolve("stun.l.google.com", 19302);
    let mut ok = [0; 3];
    let seed = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    for i in 0..n {
        let id = seed + i as u128;
        let q = dns_query(id as u16);
        let probe_stun = |addr: &io::Result<SocketAddr>, num: u128, index: usize| {
            let req = stun_request(num);
            let session = extra.as_ref().map_or(&session, |a| &a[index]);
            match addr {
                Ok(dest) => session.request(*dest, &req, |r| valid_stun(&req, r)),
                Err(e) => Err(io::Error::other(format!("STUN resolution: {e}"))),
            }
        };
        for j in if reverse { [1, 2, 0] } else { [0, 1, 2] } {
            let resp = match j {
                0 => session.request(dns, &q, |r| valid_dns(&q, r)),
                1 => probe_stun(&stun, id * 2, 0),
                _ => probe_stun(&google, id * 2 + 1, 1),
            };
            let name = ["DNS :53", "STUN :3478", "STUN :19302"][j];
            match resp {
                Ok(t) => {
                    ok[j] += 1;
                    println!(
                        "{name} matched response in {:.1} ms",
                        t.as_secs_f64() * 1000.0
                    );
                }
                Err(e) => println!("{name} failed: {e}"),
            }
        }
    }
    println!(
        "Validated responses via SOCKS5: DNS {}/{n}, STUN :3478 {}/{n}, STUN :19302 {}/{n}",
        ok[0], ok[1], ok[2]
    );
    if ok == [n; 3] {
        Ok(())
    } else {
        Err(io::Error::other("incomplete UDP probe"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn truncated_queries_and_responses_do_not_panic() {
        let reply = [1; 32];
        for n in 0..12 {
            assert!(!valid_dns(&reply[..n], &reply));
            assert!(!valid_dns(&dns_query(42), &reply[..n]));
        }
        let mut response = [0; 20];
        response[0..2].copy_from_slice(&[1, 1]);
        for n in 0..20 {
            assert!(!valid_stun(&reply[..n], &response));
            assert!(!valid_stun(&reply, &response[..n]));
        }
    }

    #[test]
    fn stun_rejects_mismatched_truncated_or_empty_responses() {
        let q = stun_request(3);
        let mut r = q.clone();
        r[0] = 1;
        assert!(!valid_stun(&q, &r));
        r[3] = 12;
        r.extend([0, 32, 0, 8, 0, 1, 1, 2, 3, 4, 5, 6]);
        assert!(valid_stun(&q, &r));
        assert!(!valid_stun(&stun_request(2), &r));
        assert!(!valid_stun(&q, &r[..25]));
    }
    #[test]
    fn dns_checks_id_and_question() {
        let q = dns_query(50);
        let mut r = q.clone();
        r[2] = 0x81;
        r[7] = 1;
        r.extend([192, 12, 0, 1, 0, 1, 0, 0, 0, 30, 0, 4, 192, 0, 2, 1]);
        assert!(valid_dns(&q, &r));
        assert!(!valid_dns(&dns_query(4), &r));
        r[13] ^= 1;
        assert!(!valid_dns(&q, &r));
    }
}
