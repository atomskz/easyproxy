//! One isolated IP endpoint per selected connection. No listening OS socket.
use super::{Flow, parse};
use crate::divert::diagnostics::Cause;
use crate::divert::tasks::Receiver;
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
    io::{self, ErrorKind},
    pin::Pin,
    sync::atomic::{AtomicBool, Ordering::Relaxed},
    task::Poll,
    time::{Duration, Instant},
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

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
        Self::with_capacity(flow, first, 64 * 1024)
    }

    pub fn reject(
        flow: Flow,
        first: Vec<u8>,
        deliver: &mut impl FnMut(&[u8]) -> io::Result<()>,
    ) -> io::Result<()> {
        // A closed endpoint only needs to emit a reset, never buffer a stream.
        Self::with_capacity(flow, first, 1).abort(deliver)
    }

    fn with_capacity(flow: Flow, first: Vec<u8>, capacity: usize) -> Self {
        let mut link = Link::default();
        link.pending.push_back(first);
        let mut config = Config::new(HardwareAddress::Ip);
        config.random_seed = RandomState::new().hash_one(flow);
        let mut iface = Interface::new(config, &mut link, Tick::from_millis(0));
        iface.update_ip_addrs(|ips| ips.push(IpCidr::new(flow.remote.ip().into(), 0)).unwrap());
        let mut sockets = SocketSet::new(vec![]);
        let buffer = || SocketBuffer::new(vec![0; capacity]);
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

    pub async fn relay(
        &mut self,
        mut stream: impl AsyncRead + AsyncWrite + Unpin,
        prefix: Vec<u8>,
        mut rx: Receiver,
        stop: &AtomicBool,
        grant: &crate::divert::route::Grant,
        deliver: &mut impl FnMut(&[u8]) -> io::Result<()>,
    ) -> io::Result<()> {
        let mut dirty = false;
        let dest = self.flow.remote;
        self.socket().listen(dest).map_err(io::Error::other)?;
        let mut early = prefix.as_slice();
        let mut half_closed = false;
        let mut last = Instant::now();
        let mut turns = 0;
        loop {
            for _ in 0..32 {
                let Ok(packet) = rx.try_recv() else { break };
                self.link.pending.push_back(packet.data);
            }
            self.poll(deliver)?;
            let tcp = self.socket();
            if tcp.state() == State::Closed || (tcp.state() == State::TimeWait && half_closed) {
                return Ok(());
            }
            if stop.load(Relaxed) || !grant.valid() {
                return self.abort(deliver);
            }
            if last.elapsed() > Duration::from_secs(300)
                || (matches!(tcp.state(), State::Listen | State::SynReceived)
                    && last.elapsed() > Duration::from_secs(12))
            {
                let cause = if matches!(tcp.state(), State::Listen | State::SynReceived) {
                    Cause::OpeningTimeout
                } else {
                    Cause::Idle
                };
                return Err(cause.tag(io::Error::new(ErrorKind::TimedOut, "TCP relay idle")));
            }
            let now = Tick::from_millis(self.start.elapsed().as_millis() as i64);
            let check = Duration::from_millis(100);
            let delay = self
                .iface
                .poll_delay(now, &self.sockets)
                .map(Duration::from)
                .unwrap_or(check)
                .min(check);
            // Poll the transport itself: rustls can have plaintext ready even
            // when the underlying TCP socket has no new readiness event.
            let tcp = self.socket();
            let transfer = std::future::poll_fn(|cx| {
                let mut progress = false;
                if !dirty && tcp.can_recv() {
                    let sent = tcp
                        .recv(|data| {
                            let result = Pin::new(&mut stream).poll_write(cx, data);
                            let n = match &result {
                                Poll::Ready(Ok(n)) => *n,
                                _ => 0,
                            };
                            (n, result)
                        })
                        .map_err(io::Error::other)?;
                    if let Poll::Ready(n) = sent {
                        let n = n?;
                        if n == 0 {
                            return Poll::Ready(Err(io::Error::from(ErrorKind::WriteZero)));
                        }
                        grant.sent(n);
                        dirty = true;
                        progress = true;
                    }
                }
                // A TLS write can accept plaintext while ciphertext is still
                // pending. Keep reading in the reverse direction during a stall.
                if dirty && let Poll::Ready(result) = Pin::new(&mut stream).poll_flush(cx) {
                    result?;
                    dirty = false;
                    progress = true;
                }
                if !dirty
                    && !half_closed
                    && !tcp.may_recv()
                    && matches!(
                        tcp.state(),
                        State::CloseWait | State::LastAck | State::Closing | State::TimeWait
                    )
                    && let Poll::Ready(result) = Pin::new(&mut stream).poll_shutdown(cx)
                {
                    result?;
                    half_closed = true;
                    progress = true;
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
                                let mut buf = ReadBuf::new(space);
                                let result = Pin::new(&mut stream).poll_read(cx, &mut buf);
                                let n = buf.filled().len();
                                (n, result.map_ok(|_| n))
                            })
                            .map_err(io::Error::other)?;
                        if let Poll::Ready(n) = got {
                            match n? {
                                0 => tcp.close(),
                                n => grant.received(n),
                            }
                            progress = true;
                        }
                    }
                }
                if progress {
                    Poll::Ready(Ok(()))
                } else {
                    Poll::Pending
                }
            });
            tokio::select! {
                biased;
                result = transfer => {
                    result?;
                    last = Instant::now();
                    turns += 1;
                    if turns == 8 {
                        tokio::task::yield_now().await;
                        turns = 0;
                    }
                    continue;
                },
                packet = rx.recv() => match packet {
                    Some(p) => self.link.pending.push_back(p.data),
                    None => return self.abort(deliver),
                },
                _ = tokio::time::sleep(delay) => {}
            }
            turns = 0;
        }
    }
}

#[cfg(test)]
mod tests;
