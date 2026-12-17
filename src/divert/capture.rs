//! Read-only WinDivert observation for the process attribution benchmark.
use super::{
    Address, Api, Owner, lookup,
    packet_io::{self, Listener, SNIFF},
};
use std::{
    io,
    sync::mpsc::{self, Receiver},
};
use windows_sys::Win32::System::Performance::{QueryPerformanceCounter, QueryPerformanceFrequency};

// One fixed destination per family in each observation session.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct Key {
    pub v6: bool,
    pub proto: u8,
    pub src: u16,
}
pub enum Event {
    Packet(Key, i64),
    Metadata {
        key: Key,
        timestamp: i64,
        owner: Option<Owner>,
        ready: i64,
        socket: bool,
    },
}

// All readers in a test share one fixed destination per family.
fn packet_key(packet: &[u8], port: u16, external: bool) -> Option<Key> {
    let (v6, offset, proto) = match packet.first()? >> 4 {
        4 if external && packet.get(16..20)? == [1, 1, 1, 1] && packet[9] == 17 => {
            (false, usize::from(packet[0] & 15) * 4, 17)
        }
        4 if !external && packet.get(12..20)? == [127, 0, 0, 1, 127, 0, 0, 1] => {
            (false, usize::from(packet[0] & 15) * 4, packet[9])
        }
        6 if !external
            && packet.get(8..24)? == std::net::Ipv6Addr::LOCALHOST.octets()
            && packet.get(24..40)? == std::net::Ipv6Addr::LOCALHOST.octets() =>
        {
            (true, 40, packet[6])
        }
        _ => return None,
    };
    let p = packet.get(offset..)?;
    if offset < 20 || p.get(2..4)? != port.to_be_bytes() {
        return None;
    }
    if proto != 17 && !(proto == 6 && (p.get(13)? & 0x12) == 2) {
        return None;
    }
    Some(Key {
        v6,
        proto,
        src: u16::from_be_bytes([p[0], p[1]]),
    })
}

fn socket_key(addr: &Address, port: u16, external: bool) -> Option<Key> {
    let event = (addr.flags >> 8) & 255;
    // Do not credit FLOW_ESTABLISHED for TCP: a SYN must be routed before that.
    if !(event == 4 || (event == 1 && addr.protocol == 17)) || addr.remote_port != port {
        return None;
    }
    let v6 = match addr.remote {
        [0x01010101, 0xffff, 0, 0] if external && addr.protocol == 17 => false,
        [0x7f000001, 0xffff, 0, 0] if !external => false,
        [1, 0, 0, 0] if !external => true,
        _ => return None,
    };
    Some(Key {
        v6,
        proto: addr.protocol,
        src: addr.local_port,
    })
}

fn observation(
    a: Address,
    packet: &[u8],
    network: bool,
    port: u16,
    external: bool,
) -> Option<Event> {
    if network {
        return Some(Event::Packet(
            packet_key(packet, port, external)?,
            a.timestamp,
        ));
    }
    let key = socket_key(&a, port, external)?;
    let owner = lookup(a.pid);
    let mut ready = 0;
    // SAFETY: address timestamp and this counter use the same QPC clock.
    unsafe {
        QueryPerformanceCounter(&mut ready);
    }
    Some(Event::Metadata {
        key,
        timestamp: a.timestamp,
        owner,
        ready,
        socket: (a.flags & 255) == 3,
    })
}

pub struct Capture {
    readers: Vec<Listener>,
    events: Receiver<Event>,
}
impl Capture {
    pub fn open(port: u16) -> io::Result<Self> {
        let network = format!(
            "loopback and ((tcp.Syn and !tcp.Ack and tcp.DstPort == {port}) or udp.DstPort == {port})"
        );
        Self::start(port, false, &format!("remotePort == {port}"), &network)
    }

    pub fn external(ports: &[u16; 4]) -> io::Result<Self> {
        let only = |field: &str| {
            ports
                .iter()
                .map(|p| format!("{field} == {p}"))
                .collect::<Vec<_>>()
                .join(" or ")
        };
        let network = format!(
            "outbound and ip.DstAddr == 1.1.1.1 and udp.DstPort == 53 and ({})",
            only("udp.SrcPort")
        );
        let meta = format!("remotePort == 53 and ({})", only("localPort"));
        Self::start(53, true, &meta, &network)
    }

    fn start(port: u16, external: bool, meta: &str, network: &str) -> io::Result<Self> {
        let api = Api::load()?;
        let mut readers = Vec::new();
        let (sender, events) = mpsc::channel();
        for (layer, filter) in [(3, meta), (2, meta), (0, network)] {
            let handle = packet_io::open(&api, filter, layer, 0, SNIFF)?;
            let sender = sender.clone();
            readers.push(Listener::start(handle, layer == 0, move |a, packet| {
                if let Some(event) = observation(a, packet, layer == 0, port, external) {
                    let _ = sender.send(event);
                }
            })?);
        }
        Ok(Self { readers, events })
    }
    pub fn finish(mut self) -> io::Result<(Vec<Event>, i64)> {
        let mut freq = 0;
        // SAFETY: pointer to writable i64.
        if unsafe { QueryPerformanceFrequency(&mut freq) } == 0 || freq <= 0 {
            return Err(io::Error::last_os_error());
        }
        for reader in &mut self.readers {
            reader.stop()?;
        }
        for reader in &mut self.readers {
            reader.finish()?;
        }
        Ok((self.events.try_iter().collect(), freq))
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_first_outgoing_test_packets() {
        let mut buf = [0u8; 40];
        buf[0] = 0x45;
        buf[9] = 6;
        buf[12..20].copy_from_slice(&[127, 0, 0, 1, 127, 0, 0, 1]);
        buf[20..24].copy_from_slice(&[10, 0, 1, 2]);
        buf[33] = 2;
        assert_eq!(
            packet_key(&buf, 258, false),
            Some(Key {
                proto: 6,
                v6: false,
                src: 2560
            })
        );
        for end in 0..34 {
            assert!(packet_key(&buf[..end], 258, false).is_none());
        }
        buf[33] = 18;
        assert!(packet_key(&buf, 258, false).is_none());
        buf[9] = 17;
        assert!(packet_key(&buf, 259, false).is_none());
        assert_eq!(packet_key(&buf, 258, false).unwrap().proto, 17);
        assert!(packet_key(&buf, 258, true).is_none());
        buf[16..20].fill(1);
        assert!(packet_key(&buf, 258, false).is_none());
        assert_eq!(packet_key(&buf, 258, true).unwrap().proto, 17);
    }
}
