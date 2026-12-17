//! Independent TCP and UDP executors. The packet listener never waits for a slot.
use std::{io, sync::Arc, time::Duration};
use tokio::{
    runtime::{Builder, Runtime},
    sync::{OwnedSemaphorePermit, Semaphore, mpsc},
    task::JoinSet,
};

pub(super) struct Sessions {
    runtime: Runtime,
    active: JoinSet<()>,
    limit: usize,
}

impl Sessions {
    pub fn new(limit: usize) -> io::Result<Self> {
        // Only proxy negotiation uses blocking sockets. A slow proxy must not
        // tie up the threads servicing established tunnels.
        // Leave capacity for capture and the desktop apps. On larger machines
        // a few concurrent WinDivert sends keep bursts from queuing behind I/O.
        let workers = std::thread::available_parallelism().map_or(2, |n| (n.get() / 4).clamp(2, 4));
        let runtime = Builder::new_multi_thread()
            .worker_threads(workers)
            .max_blocking_threads(16)
            .thread_keep_alive(Duration::from_secs(1))
            .enable_all()
            .build()?;
        Ok(Self {
            runtime,
            active: JoinSet::new(),
            limit,
        })
    }

    pub fn full(&mut self) -> io::Result<bool> {
        while let Some(done) = self.active.try_join_next() {
            done.map_err(io::Error::other)?;
        }
        Ok(self.active.len() >= self.limit)
    }

    pub fn spawn(&mut self, task: impl Future<Output = ()> + Send + 'static) {
        self.active.spawn_on(task, self.runtime.handle());
    }

    pub fn finish(&mut self) -> io::Result<()> {
        self.runtime.block_on(async {
            let mut result = Ok(());
            while let Some(done) = self.active.join_next().await {
                if let Err(e) = done {
                    result = Err(io::Error::other(e));
                }
            }
            result
        })
    }
}

// Packet count alone allows a queue of large datagrams to consume megabytes.
// Reserve both resources before copying. Dropping queued packets releases both.
const BYTE_LIMIT: usize = 256 * 1024;

pub(super) struct Packet {
    pub data: Vec<u8>,
    _bytes: OwnedSemaphorePermit,
}

pub(super) struct Queue {
    tx: mpsc::Sender<Packet>,
    bytes: Arc<Semaphore>,
}
pub(super) type Receiver = mpsc::Receiver<Packet>;
pub(super) type QueueError = mpsc::error::TrySendError<()>;

impl Queue {
    pub fn new(count: usize) -> (Self, Receiver) {
        let (tx, rx) = mpsc::channel(count);
        (
            Self {
                tx,
                bytes: Arc::new(Semaphore::new(BYTE_LIMIT)),
            },
            rx,
        )
    }

    pub fn push(&self, data: &[u8]) -> Result<(), QueueError> {
        let slot = self.tx.try_reserve()?;
        let bytes = self
            .bytes
            .clone()
            .try_acquire_many_owned(data.len() as u32)
            .map_err(|_| QueueError::Full(()))?;
        slot.send(Packet {
            data: data.to_owned(),
            _bytes: bytes,
        });
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn zero_length_datagrams_still_consume_queue_slots() {
        let (queue, mut rx) = Queue::new(1);
        queue.push(&[]).unwrap();
        assert!(matches!(queue.push(&[]), Err(QueueError::Full(()))));
        assert!(rx.try_recv().unwrap().data.is_empty());
        queue.push(&[1]).unwrap();
    }

    #[test]
    fn bounded_queue_releases_capacity_on_receive_and_close() {
        let (queue, mut rx) = Queue::new(8);
        let payload = vec![1; BYTE_LIMIT / 4];
        for _ in 0..4 {
            queue.push(&payload).unwrap();
        }
        assert!(matches!(queue.push(&[1]), Err(QueueError::Full(()))));
        drop(rx.try_recv().unwrap());
        queue.push(&payload).unwrap();
        drop(rx);
        assert!(matches!(queue.push(&[1]), Err(QueueError::Closed(()))));
    }

    #[test]
    fn a_completed_session_releases_its_slot() -> io::Result<()> {
        let mut pool = Sessions::new(1)?;
        let (tx, rx) = tokio::sync::oneshot::channel::<()>();
        pool.spawn(async move {
            let _ = rx.await;
        });
        assert!(pool.full()?);
        drop(tx);
        let start = std::time::Instant::now();
        while pool.full()? {
            assert!(start.elapsed() < Duration::from_secs(2));
            std::thread::sleep(Duration::from_millis(1));
        }
        pool.spawn(async {});
        pool.finish()
    }
}
