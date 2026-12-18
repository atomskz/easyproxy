//! WinDivert 2.2 adapter. Existing owner benchmarks are strictly read-only.
pub mod account;
pub(crate) mod capture;
pub mod diagnostics;
mod identity;
#[cfg(test)]
mod load;
mod packet_io;
pub mod route;
mod tasks;
pub mod tcp;
pub mod udp;
use crate::vendor;
use std::{
    env,
    ffi::OsString,
    fs::File,
    io::{self, Read},
    os::windows::{
        ffi::{OsStrExt, OsStringExt},
        fs::OpenOptionsExt,
    },
    path::PathBuf,
    ptr,
    sync::Arc,
};
use windows_sys::Win32::{
    Foundation::{CloseHandle, FILETIME, FreeLibrary},
    System::{
        LibraryLoader::{GetProcAddress, LOAD_LIBRARY_SEARCH_SYSTEM32, LoadLibraryExW},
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
        let dir = vendor::directory(&env::current_exe()?)?;
        let check = |name: &str| -> io::Result<File> {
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
            vendor::verify(name, &bytes)?;
            Ok(file)
        };
        let dll = check(vendor::DLL)?;
        let sys = check(vendor::DRIVER)?;
        let path: Vec<_> = dir
            .join(vendor::DLL)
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

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct Owner {
    pub pid: u32,
    pub path: PathBuf,
    pub created: u64,
}

pub fn user_process(pid: u32) -> Option<PathBuf> {
    account::same_user(pid)
        .then(|| lookup(pid).map(|p| p.path))
        .flatten()
}

fn lookup(pid: u32) -> Option<Owner> {
    let mut path = [0u16; 32768];
    let mut size = path.len() as u32;
    let [mut start, mut exit, mut kernel, mut user] = [FILETIME::default(); 4];
    // SAFETY: The handle is queried synchronously. size is the buffer capacity in WCHARs.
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
