//! Child process of the opt-in WinDivert load test. One socket per flow.
use std::{
    io::{self, Read, Write},
    net::{Ipv4Addr, SocketAddr},
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpStream, UdpSocket},
    task::JoinSet,
    time::timeout,
};

const DEADLINE: Duration = Duration::from_secs(3);

enum Client {
    Tcp(TcpStream),
    Udp(UdpSocket),
}

impl Client {
    async fn connect(addr: SocketAddr, udp: bool) -> io::Result<Self> {
        if udp {
            let socket = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).await?;
            socket.connect(addr).await?;
            Ok(Self::Udp(socket))
        } else {
            let stream = TcpStream::connect(addr).await?;
            stream.set_nodelay(true)?;
            Ok(Self::Tcp(stream))
        }
    }

    async fn echo(&mut self, id: u32, round: u32) -> io::Result<()> {
        let mut data = [0xA5; 1024];
        data[..4].copy_from_slice(&id.to_le_bytes());
        data[4..8].copy_from_slice(&round.to_le_bytes());
        let mut buf = [0; 1025];
        let n = match self {
            Self::Tcp(s) => {
                s.write_all(&data).await?;
                s.read_exact(&mut buf[..data.len()]).await?
            }
            Self::Udp(s) => {
                s.send(&data).await?;
                s.recv(&mut buf).await?
            }
        };
        if buf[..n] != data {
            return Err(io::Error::other("incorrect echo"));
        }
        Ok(())
    }
}

async fn batch(addr: SocketAddr, udp: bool, count: u32) -> io::Result<Vec<(u32, Client)>> {
    let mut opens = JoinSet::new();
    for id in 0..count {
        opens.spawn(async move {
            timeout(DEADLINE, async {
                let mut socket = Client::connect(addr, udp).await?;
                socket.echo(id, 0).await?;
                Ok::<_, io::Error>((id, socket))
            })
            .await
        });
        if id % 8 == 7 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }
    let mut live = vec![];
    while let Some(result) = opens.join_next().await {
        if let Ok(Ok(socket)) = result? {
            live.push(socket);
        }
    }
    Ok(live)
}

async fn exercise(clients: Vec<(u32, Client)>, rounds: u32) -> io::Result<(usize, u128)> {
    let mut tasks = JoinSet::new();
    for (id, mut client) in clients {
        tasks.spawn(async move {
            let mut timings = Vec::new();
            for round in 1..=rounds {
                let t = Instant::now();
                match timeout(DEADLINE, client.echo(id, round)).await {
                    Ok(Ok(())) => timings.push(t.elapsed().as_micros()),
                    _ => break,
                }
            }
            timings
        });
    }
    let mut timings = vec![];
    while let Some(result) = tasks.join_next().await {
        timings.extend(result?);
    }
    timings.sort_unstable();
    Ok((
        timings.len(),
        timings
            .get(timings.len() * 95 / 100)
            .copied()
            .unwrap_or_default(),
    ))
}

#[tokio::main(flavor = "multi_thread", worker_threads = 2)]
async fn main() -> io::Result<()> {
    // The parent sends the port only after the driver has installed a local
    // catch-all drop guard below the router for this test-only destination.
    let mut command = [0; 8];
    io::stdin().read_exact(&mut command)?;
    let [a, b, c, d, e, f, g, h] = command;
    let addr = SocketAddr::from(([192, 0, 2, 1], u16::from_be_bytes([a, b])));
    let tcp = u16::from_be_bytes([c, d]) as u32;
    let udp = u16::from_be_bytes([e, f]) as u32;
    let rounds = u16::from_be_bytes([g, h]) as u32;
    assert!(tcp <= 512 && udp <= 512 && (1..=512).contains(&rounds));
    let (a, b) = tokio::try_join!(batch(addr, false, tcp), batch(addr, true, udp))?;
    println!("{} {}", a.len(), b.len());
    io::stdout().flush()?;
    io::stdin().read_exact(&mut [0])?;
    let ((t, pt), (u, pu)) = tokio::try_join!(exercise(a, rounds), exercise(b, rounds))?;
    println!("{t} {u} {pt} {pu}");
    Ok(())
}
