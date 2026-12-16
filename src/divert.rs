//! WinDivert 2.2 adapter. Existing owner benchmarks are strictly read-only.
pub mod account;
mod identity;
mod packet_io;
pub fn user_process(pid: u32) -> Option<PathBuf> {
    identity::same_user(pid)
        .then(|| lookup(pid).map(|p| p.path))
        .flatten()
}
pub mod route;
pub mod tcp;
pub mod udp;
use crate::bench::{Event, Key, Owner};
use sha2::{Digest, Sha256};
use std::{
    env,
    ffi::{CString, OsString},
    fs::File,
    io::{self, Read},
    os::windows::{
        ffi::{OsStrExt, OsStringExt},
        fs::OpenOptionsExt,
    },
    path::PathBuf,
    ptr,
    sync::Arc,
    thread::{self, JoinHandle},
};
use windows_sys::Win32::{
    Foundation::{CloseHandle, FILETIME, FreeLibrary},
    System::{
        LibraryLoader::{GetProcAddress, LOAD_LIBRARY_SEARCH_SYSTEM32, LoadLibraryExW},
        Performance::{QueryPerformanceCounter, QueryPerformanceFrequency},
        Threading::{
            GetProcessTimes, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION,
            QueryFullProcessImageNameW,
        },
    },
};

type Open = unsafe extern "system" fn(*const u8, i32, i16, u64) -> isize;
type Recv = unsafe extern "system" fn(isize, *mut u8, u32, *mut u32, *mut Address) -> i32;
type Shutdown = unsafe extern "system" fn(isize, i32) -> i32;
type Close = unsafe extern "system" fn(isize) -> i32;
type SendPacket = unsafe extern "system" fn(isize, *const u8, u32, *mut u32, *const Address) -> i32;
type Checksums = unsafe extern "system" fn(*mut u8, u32, *mut Address, u64) -> i32;

#[repr(C)]
#[derive(Default, Clone, Copy)]
struct Address {
    timestamp: i64,
    flags: u32,
    reserved: u32,
    // WinDivert 2.2 WINDIVERT_DATA_SOCKET and WINDIVERT_DATA_FLOW share a layout.
    endpoint: u64,
    parent: u64,
    pid: u32,
    local: [u32; 4],
    remote: [u32; 4],
    local_port: u16,
    remote_port: u16,
    protocol: u8,
    padding: [u8; 7],
}
const _: () =
    assert!(size_of::<Address>() == 80 && std::mem::offset_of!(Address, local_port) == 68);

struct Module(isize);
impl Drop for Module {
    fn drop(&mut self) {
        // SAFETY: this is the one owned reference returned by LoadLibraryExW.
        unsafe {
            FreeLibrary(self.0 as _);
        }
    }
}

struct Api {
    _module: Module,
    _pinned: [File; 2],
    open: Open,
    recv: Recv,
    shutdown: Shutdown,
    close: Close,
    send: SendPacket,
    checksums: Checksums,
}

impl Api {
    fn load() -> io::Result<Arc<Self>> {
        let exe = env::current_exe()?;
        let mut dir = exe.parent().unwrap();
        // Cargo runs integration test executables from <profile>/deps.
        if dir.ends_with("deps") {
            dir = dir.parent().unwrap();
        }
        let dir = dir.join("../vendor/WinDivert-2.2.2-A/x64");
        let check = |name: &str, digest: &str| -> io::Result<File> {
            let path = dir.join(name);
            let mut file = File::options()
                .read(true)
                .share_mode(1)
                .open(&path)
                .map_err(|e| {
                    io::Error::other(format!("{}: {e}. Run scripts/prepare.ps1", path.display()))
                })?;
            let mut bytes = Vec::new();
            file.read_to_end(&mut bytes)?;
            if format!("{:x}", Sha256::digest(bytes)) != digest {
                return Err(io::Error::other(format!("wrong SHA-256 for {name}")));
            }
            Ok(file)
        };
        let dll = check(
            "WinDivert.dll",
            "c1e060ee19444a259b2162f8af0f3fe8c4428a1c6f694dce20de194ac8d7d9a2",
        )?;
        let sys = check(
            "WinDivert64.sys",
            "8da085332782708d8767bcace5327a6ec7283c17cfb85e40b03cd2323a90ddc2",
        )?;
        let path: Vec<_> = dir
            .join("WinDivert.dll")
            .as_os_str()
            .encode_wide()
            .chain([0])
            .collect();
        // SAFETY: absolute nul-terminated path, locked and hash-checked files,
        // symbols have the signatures in the official 2.2.2-A header.
        unsafe {
            let raw = LoadLibraryExW(path.as_ptr(), ptr::null_mut(), LOAD_LIBRARY_SEARCH_SYSTEM32);
            if raw.is_null() {
                return Err(io::Error::last_os_error());
            }
            let module = Module(raw as isize);
            macro_rules! function {
                ($name:expr,$ty:ty) => {{
                    let symbol = GetProcAddress(raw, $name.as_ptr().cast())
                        .ok_or_else(io::Error::last_os_error)?;
                    std::mem::transmute::<unsafe extern "system" fn() -> isize, $ty>(symbol)
                }};
            }
            Ok(Arc::new(Self {
                _module: module,
                _pinned: [dll, sys],
                open: function!(c"WinDivertOpen", Open),
                recv: function!(c"WinDivertRecv", Recv),
                shutdown: function!(c"WinDivertShutdown", Shutdown),
                close: function!(c"WinDivertClose", Close),
                send: function!(c"WinDivertSend", SendPacket),
                checksums: function!(c"WinDivertHelperCalcChecksums", Checksums),
            }))
        }
    }
}

fn lookup(pid: u32) -> Option<Owner> {
    // SAFETY: limited-query handle, initialized writable buffers, length in WCHARs.
    let mut path = [0u16; 32768];
    let mut size = path.len() as u32;
    let [mut start, mut exit, mut kernel, mut user] = [FILETIME::default(); 4];
    unsafe {
        let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if handle.is_null() {
            return None;
        }
        let ok = QueryFullProcessImageNameW(handle, 0, path.as_mut_ptr(), &mut size) != 0
            && GetProcessTimes(handle, &mut start, &mut exit, &mut kernel, &mut user) != 0;
        CloseHandle(handle);
        ok.then(|| Owner {
            pid,
            path: PathBuf::from(OsString::from_wide(&path[..size as usize])),
            created: (start.dwHighDateTime as u64) << 32 | start.dwLowDateTime as u64,
        })
    }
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

struct Handle {
    api: Arc<Api>,
    raw: isize,
}
impl Drop for Handle {
    fn drop(&mut self) {
        // SAFETY: all reader references are gone.
        unsafe {
            (self.api.close)(self.raw);
        }
    }
}

impl Handle {
    fn collect(&self, network: bool, port: u16, external: bool) -> io::Result<Vec<Event>> {
        let mut results = vec![];
        let mut buf = vec![0u8; 65535];
        let (p, len) = if network {
            (buf.as_mut_ptr(), buf.len() as u32)
        } else {
            (ptr::null_mut(), 0)
        };
        loop {
            let mut a = Address::default();
            let mut n = 0;
            // SAFETY: synchronous receive, live handle and fixed buffers for the entire call.
            if unsafe { (self.api.recv)(self.raw, p, len, &mut n, &mut a) } == 0 {
                let err = io::Error::last_os_error();
                if err.raw_os_error() == Some(232) {
                    break;
                } // ERROR_NO_DATA after shutdown
                return Err(err);
            }
            if network {
                if let Some(key) = packet_key(&buf[..n as usize], port, external) {
                    results.push(Event::Packet(key, a.timestamp));
                }
            } else if let Some(key) = socket_key(&a, port, external) {
                let owner = lookup(a.pid);
                let mut ready = 0;
                // SAFETY: address timestamp and this counter use the same QPC clock.
                unsafe {
                    QueryPerformanceCounter(&mut ready);
                }
                results.push(Event::Metadata {
                    key,
                    timestamp: a.timestamp,
                    owner,
                    ready,
                    socket: (a.flags & 255) == 3,
                });
            }
        }
        Ok(results)
    }
}

struct Reader {
    handle: Arc<Handle>,
    worker: Option<JoinHandle<io::Result<Vec<Event>>>>,
}
impl Reader {
    fn finish(&mut self) -> io::Result<Vec<Event>> {
        let Some(worker) = self.worker.take() else {
            return Ok(vec![]);
        };
        // SAFETY: shutdown wakes the blocking receiver; close follows join.
        if unsafe { (self.handle.api.shutdown)(self.handle.raw, 1) } == 0 {
            return Err(io::Error::last_os_error());
        }
        worker
            .join()
            .map_err(|_| io::Error::other("WinDivert reader panicked"))?
    }
}
impl Drop for Reader {
    fn drop(&mut self) {
        let _ = self.finish();
    }
}

pub struct Capture(Vec<Reader>);
impl Capture {
    pub fn open(port: u16) -> io::Result<Self> {
        let network = format!(
            "loopback and ((tcp.Syn and !tcp.Ack and tcp.DstPort == {port}) or udp.DstPort == {port})"
        );
        Self::start(port, false, format!("remotePort == {port}"), network)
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
        Self::start(53, true, meta, network)
    }

    fn start(port: u16, external: bool, meta: String, network: String) -> io::Result<Self> {
        let api = Api::load()?;
        let mut readers = vec![];
        for (layer, filter) in [(3, meta.clone()), (2, meta), (0, network)] {
            let filter = CString::new(filter).unwrap();
            const SNIFF_RECV_ONLY: u64 = 1 | 4;
            // SAFETY: filter and library stay live during the call.
            let raw = unsafe { (api.open)(filter.as_ptr().cast(), layer, 0, SNIFF_RECV_ONLY) };
            if raw == -1 {
                let e = io::Error::last_os_error();
                return Err(io::Error::other(format!(
                    "WinDivertOpen layer {layer}: {e}"
                )));
            }
            let handle = Arc::new(Handle {
                api: api.clone(),
                raw,
            });
            let h = handle.clone();
            let worker = thread::spawn(move || h.collect(layer == 0, port, external));
            readers.push(Reader {
                handle,
                worker: Some(worker),
            });
        }
        Ok(Self(readers))
    }
    pub fn finish(mut self) -> io::Result<(Vec<Event>, i64)> {
        let mut freq = 0;
        // SAFETY: pointer to writable i64.
        if unsafe { QueryPerformanceFrequency(&mut freq) } == 0 || freq <= 0 {
            return Err(io::Error::last_os_error());
        }
        let mut events = vec![];
        for r in &mut self.0 {
            events.extend(r.finish()?);
        }
        Ok((events, freq))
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
