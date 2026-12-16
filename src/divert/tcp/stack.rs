//! One isolated IP endpoint per selected connection. No listening OS socket.
use super::{Flow, parse};
use smoltcp::{
    iface::{Config, Interface, SocketHandle, SocketSet},
    phy::{self, Checksum, Device, DeviceCapabilities, Medium},
    socket::tcp::{Socket, SocketBuffer, State},
    time::Instant as Tick,
    wire::{HardwareAddress, IpCidr},
};
use std::{
    collections::{VecDeque, hash_map::RandomState},
    hash::BuildHasher,
    io::{self, ErrorKind, Read, Write},
    net::{Shutdown, TcpStream},
    sync::{
        atomic::{AtomicBool, Ordering::Relaxed},
        mpsc::{Receiver, RecvTimeoutError},
    },
    time::{Duration, Instant},
};

#[derive(Default)]
struct Link {
    pending: VecDeque<Vec<u8>>,
    output: Vec<Vec<u8>>,
}
struct Input(Vec<u8>);
struct Output<'a>(&'a mut Vec<Vec<u8>>);
impl phy::RxToken for Input {
    fn consume<R, F: FnOnce(&[u8]) -> R>(self, f: F) -> R {
        f(&self.0)
    }
}
impl phy::TxToken for Output<'_> {
    fn consume<R, F: FnOnce(&mut [u8]) -> R>(self, len: usize, f: F) -> R {
        let mut bytes = vec![0; len];
        let result = f(&mut bytes);
        self.0.push(bytes);
        result
    }
}
impl Device for Link {
    type RxToken<'a> = Input;
    type TxToken<'a> = Output<'a>;
    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ip;
        caps.max_transmission_unit = 1500;
        // Only our local Windows output enters this device. Offloaded TX
        // checksums may be incomplete. Always compute checksums on replies.
        caps.checksum.ipv4 = Checksum::Tx;
        caps.checksum.tcp = Checksum::Tx;
        caps
    }
    fn receive(&mut self, _: Tick) -> Option<(Input, Output<'_>)> {
        Some((Input(self.pending.pop_front()?), Output(&mut self.output)))
    }
    fn transmit(&mut self, _: Tick) -> Option<Output<'_>> {
        Some(Output(&mut self.output))
    }
}

pub(super) struct Stack {
    flow: Flow,
    link: Link,
    iface: Interface,
    sockets: SocketSet<'static>,
    handle: SocketHandle,
    start: Instant,
}
impl Stack {
    pub fn new(flow: Flow, first: Vec<u8>) -> Self {
        let mut link = Link::default();
        link.pending.push_back(first);
        let mut config = Config::new(HardwareAddress::Ip);
        config.random_seed = RandomState::new().hash_one(flow);
        let mut iface = Interface::new(config, &mut link, Tick::from_millis(0));
        iface.update_ip_addrs(|ips| ips.push(IpCidr::new(flow.remote.ip().into(), 0)).unwrap());
        let mut sockets = SocketSet::new(vec![]);
        let buffer = || SocketBuffer::new(vec![0; 128 * 1024]);
        let mut socket = Socket::new(buffer(), buffer());
        socket.set_ack_delay(None);
        socket.set_nagle_enabled(false);
        let handle = sockets.add(socket);
        Self {
            flow,
            link,
            iface,
            sockets,
            handle,
            start: Instant::now(),
        }
    }
    fn socket(&mut self) -> &mut Socket<'static> {
        self.sockets.get_mut(self.handle)
    }

    fn poll(&mut self, deliver: &mut impl FnMut(&[u8]) -> io::Result<()>) -> io::Result<()> {
        self.iface.poll(
            Tick::from_millis(self.start.elapsed().as_millis() as i64),
            &mut self.link,
            &mut self.sockets,
        );
        for packet in self.link.output.drain(..) {
            let (f, _) =
                parse(&packet).ok_or_else(|| io::Error::other("unexpected TCP stack output"))?;
            if f.local != self.flow.remote || f.remote != self.flow.local {
                return Err(io::Error::other("TCP reply tuple mismatch"));
            }
            deliver(&packet)?;
        }
        Ok(())
    }

    pub fn abort(&mut self, deliver: &mut impl FnMut(&[u8]) -> io::Result<()>) -> io::Result<()> {
        // With the initial SYN still pending, a closed endpoint signals refusal.
        self.socket().abort();
        self.poll(deliver)
    }

    pub fn relay(
        &mut self,
        mut stream: TcpStream,
        prefix: Vec<u8>,
        rx: Receiver<Vec<u8>>,
        stop: &AtomicBool,
        grant: &crate::divert::route::Grant,
        deliver: &mut impl FnMut(&[u8]) -> io::Result<()>,
    ) -> io::Result<()> {
        let dest = self.flow.remote;
        self.socket().listen(dest).map_err(io::Error::other)?;
        let mut early = prefix.as_slice();
        let mut half_closed = false;
        let mut last = Instant::now();
        loop {
            self.link.pending.extend(rx.try_iter().take(32));
            self.poll(deliver)?;
            let tcp = self.socket();
            if tcp.state() == State::Closed || (tcp.state() == State::TimeWait && !tcp.can_recv()) {
                return Ok(());
            }
            if stop.load(Relaxed) || !grant.valid() {
                return self.abort(deliver);
            }
            if last.elapsed() > Duration::from_secs(300)
                || (matches!(tcp.state(), State::Listen | State::SynReceived)
                    && last.elapsed() > Duration::from_secs(12))
            {
                return Err(io::Error::new(ErrorKind::TimedOut, "TCP relay idle"));
            }
            let mut progress = false;
            if tcp.can_recv() {
                let sent = tcp
                    .recv(|data| {
                        let result = stream.write(data);
                        (result.as_ref().copied().unwrap_or(0), result)
                    })
                    .map_err(io::Error::other)?;
                match sent {
                    Ok(0) => return Err(io::Error::from(ErrorKind::WriteZero)),
                    Ok(n) => {
                        grant.sent(n);
                        progress = true;
                    }
                    Err(e) if e.kind() == ErrorKind::WouldBlock => {}
                    Err(e) => return Err(e),
                }
            }
            if !half_closed
                && !tcp.may_recv()
                && matches!(
                    tcp.state(),
                    State::CloseWait | State::LastAck | State::Closing
                )
            {
                stream.shutdown(Shutdown::Write)?;
                half_closed = true;
            }
            if tcp.can_send() {
                if !early.is_empty() {
                    let n = tcp.send_slice(early).map_err(io::Error::other)?;
                    grant.received(n);
                    early = &early[n..];
                    progress = true;
                } else {
                    let got = tcp
                        .send(|space| {
                            let result = stream.read(space);
                            (result.as_ref().copied().unwrap_or(0), result)
                        })
                        .map_err(io::Error::other)?;
                    match got {
                        Ok(0) => {
                            tcp.close();
                            progress = true;
                        }
                        Ok(n) => {
                            grant.received(n);
                            progress = true;
                        }
                        Err(e) if e.kind() == ErrorKind::WouldBlock => {}
                        Err(e) => return Err(e),
                    }
                }
            }
            if progress {
                last = Instant::now();
                continue;
            }
            match rx.recv_timeout(Duration::from_millis(3)) {
                Ok(packet) => self.link.pending.push_back(packet),
                Err(RecvTimeoutError::Disconnected) => return self.abort(deliver),
                Err(RecvTimeoutError::Timeout) => {}
            }
        }
    }
}

#[cfg(test)]
mod tests;
