//! Common WinDivert I/O and lifetime management for TCP and UDP.
use super::{Address, Api, Handle};
use std::{
    ffi::CString,
    io, ptr,
    sync::Arc,
    thread::{self, JoinHandle},
};
pub(super) const SNIFF: u64 = 1 | 4;
pub(super) fn open(
    api: &Arc<Api>,
    filter: &str,
    layer: i32,
    priority: i16,
    flags: u64,
) -> io::Result<Arc<Handle>> {
    let filter = CString::new(filter).map_err(io::Error::other)?;
    // SAFETY: NUL terminated native filter. The API stays alive with the handle.
    let raw = unsafe { (api.open)(filter.as_ptr().cast(), layer, priority, flags) };
    if raw == -1 {
        return Err(io::Error::other(format!(
            "WinDivert layer {layer}: {}",
            io::Error::last_os_error()
        )));
    }
    Ok(Arc::new(Handle {
        api: api.clone(),
        raw,
    }))
}

impl Handle {
    fn read_packets(
        &self,
        network: bool,
        mut handle: impl FnMut(Address, &[u8]),
    ) -> io::Result<()> {
        let mut packet = vec![0u8; if network { 65575 } else { 0 }];
        let buf = if network {
            packet.as_mut_ptr()
        } else {
            ptr::null_mut()
        };
        loop {
            let mut addr = Address::default();
            let mut len = 0u32;
            // SAFETY: synchronous receive into an owned writable allocation.
            if unsafe { (self.api.recv)(self.raw, buf, packet.len() as u32, &mut len, &mut addr) }
                == 0
            {
                let err = io::Error::last_os_error();
                if err.raw_os_error() == Some(232) {
                    return Ok(());
                }
                return Err(err);
            }
            let payload = packet.get(..len as usize).ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    "invalid WinDivert packet length",
                )
            })?;
            handle(addr, payload);
        }
    }

    pub(super) fn forward(&self, addr: &Address, packet: &[u8]) -> io::Result<()> {
        let mut n = 0;
        // SAFETY: packet and network address remain live for the synchronous send.
        if unsafe { (self.api.send)(self.raw, packet.as_ptr(), packet.len() as u32, &mut n, addr) }
            == 0
        {
            return Err(io::Error::last_os_error());
        }
        if n as usize != packet.len() {
            return Err(io::Error::other("short WinDivert send"));
        }
        Ok(())
    }
}

pub(super) struct Listener {
    handle: Arc<Handle>,
    stopped: bool,
    worker: Option<JoinHandle<io::Result<()>>>,
}
impl Listener {
    pub(super) fn start(
        handle: Arc<Handle>,
        network: bool,
        callback: impl FnMut(Address, &[u8]) + Send + 'static,
    ) -> io::Result<Self> {
        let h = handle.clone();
        let worker = thread::Builder::new().spawn(move || h.read_packets(network, callback))?;
        Ok(Self {
            handle,
            stopped: false,
            worker: Some(worker),
        })
    }
    pub(super) fn stop(&mut self) -> io::Result<()> {
        if !self.stopped {
            // SAFETY: only stop receiving. In-flight packets may still be sent.
            if unsafe { (self.handle.api.shutdown)(self.handle.raw, 1) } == 0 {
                return Err(io::Error::last_os_error());
            }
            self.stopped = true;
        }
        Ok(())
    }
    pub(super) fn running(&self) -> bool {
        !self.stopped && self.worker.as_ref().is_some_and(|w| !w.is_finished())
    }
    pub(super) fn finish(&mut self) -> io::Result<()> {
        self.stop()?;
        if let Some(worker) = self.worker.take() {
            worker
                .join()
                .map_err(|_| io::Error::other("WinDivert thread stopped"))??;
        }
        Ok(())
    }
}
impl Drop for Listener {
    fn drop(&mut self) {
        let _ = self.finish();
    }
}
