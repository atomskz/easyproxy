//! Windows SCM integration shared with the desktop controller.
use super::wide;
use std::{
    fs::File,
    io,
    os::windows::{fs::OpenOptionsExt, io::AsRawHandle},
    ptr, thread,
    time::{Duration, Instant},
};
use windows_sys::{
    Win32::{
        Foundation::{ERROR_PIPE_BUSY, ERROR_SERVICE_DOES_NOT_EXIST, LocalFree},
        Security::{
            Authorization::{
                ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
            },
            SECURITY_ATTRIBUTES,
        },
        Storage::FileSystem::{
            FILE_READ_DATA, FILE_WRITE_DATA, SECURITY_IDENTIFICATION, SECURITY_SQOS_PRESENT,
            SYNCHRONIZE,
        },
        System::{Pipes::GetNamedPipeServerProcessId, Services::*},
    },
    core::w,
};
mod host;
mod install;
mod registration;
pub(super) use host::await_message;
pub use host::dispatch;
pub use install::{conflicting_install_directory, install, remove, update};
use registration::Registration;

const NAME: *const u16 = w!("EasyProxyRouting");
// Start preserves the proxy hostname and snapshots include TLS error causes.
const PROTOCOL: u32 = 15;
fn pipe_name() -> String {
    format!(r"\\.\pipe\easyproxy-routing-v{PROTOCOL}")
}
pub const SERVICE_ARG: &str = "--service-v1";
pub const UPDATE_REQUIRED: &str = "Update the Windows service in Settings";
pub const NEWER_SERVICE: &str = "The service is newer. Update the desktop app";
pub const PIPE_MISSING: &str = "Service unavailable. Reinstall the Windows service in Settings";
pub const REQUIRED: &str = "Install the Windows service in Settings for automatic routing";
pub const UNAVAILABLE: &str = "The easyproxy service is not running";
const BUSY: &str = "Routing is already active in another window";

struct Security(*mut std::ffi::c_void);
impl Security {
    fn new(sddl: &str) -> io::Result<Self> {
        let mut sd = ptr::null_mut();
        // SAFETY: The SDDL is nul-terminated and the returned allocation is owned by Security.
        if unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                wide(sddl).as_ptr(),
                SDDL_REVISION_1,
                &mut sd,
                ptr::null_mut(),
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(Self(sd))
    }
    fn attributes(&self) -> SECURITY_ATTRIBUTES {
        SECURITY_ATTRIBUTES {
            nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: self.0,
            bInheritHandle: 0,
        }
    }
}
impl Drop for Security {
    fn drop(&mut self) {
        // SAFETY: Conversion returned one LocalAlloc descriptor owned by this wrapper.
        unsafe {
            LocalFree(self.0);
        }
    }
}
fn valid_sid(s: &str) -> bool {
    s.len() <= 184
        && s.strip_prefix("S-1-").is_some_and(|s| {
            s.split('-')
                .all(|c| !c.is_empty() && c.bytes().all(|b| b.is_ascii_digit()))
        })
}

struct Handle(SC_HANDLE);
impl Drop for Handle {
    fn drop(&mut self) {
        // SAFETY: Only non-null SCM handles are wrapped and this is their sole owner.
        unsafe {
            CloseServiceHandle(self.0);
        }
    }
}
impl Handle {
    fn wrap(h: SC_HANDLE) -> io::Result<Self> {
        if h.is_null() {
            Err(io::Error::last_os_error())
        } else {
            Ok(Self(h))
        }
    }
    fn manager(access: u32) -> io::Result<Self> {
        // SAFETY: Null pointers select the local machine and its active services database.
        Self::wrap(unsafe { OpenSCManagerW(ptr::null(), ptr::null(), SC_MANAGER_CONNECT | access) })
    }
    fn open(access: u32) -> io::Result<Self> {
        let manager = Self::manager(0)?;
        // SAFETY: The manager remains live and NAME is a static, nul-terminated service name.
        Self::wrap(unsafe { OpenServiceW(manager.0, NAME, SERVICE_QUERY_STATUS | access) })
    }
    fn query(&self) -> io::Result<SERVICE_STATUS_PROCESS> {
        let mut status = SERVICE_STATUS_PROCESS::default();
        let mut n = 0;
        // SAFETY: The output buffer matches SC_STATUS_PROCESS_INFO and its exact byte size.
        if unsafe {
            QueryServiceStatusEx(
                self.0,
                SC_STATUS_PROCESS_INFO,
                (&mut status as *mut SERVICE_STATUS_PROCESS).cast(),
                size_of_val(&status) as u32,
                &mut n,
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(status)
    }
}
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum State {
    Missing,
    UpdateRequired,
    Newer,
    Stopped,
    Running(u32),
}
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Action {
    Install,
    Update,
    Remove,
}
pub fn status() -> io::Result<State> {
    let handle = match Handle::open(SERVICE_QUERY_CONFIG) {
        Ok(h) => h,
        Err(e) if e.raw_os_error() == Some(ERROR_SERVICE_DOES_NOT_EXIST as i32) => {
            return Ok(State::Missing);
        }
        Err(e) => return Err(e),
    };
    match Registration::read(&handle, &install::root()?)?.compare() {
        std::cmp::Ordering::Less => return Ok(State::UpdateRequired),
        std::cmp::Ordering::Greater => return Ok(State::Newer),
        std::cmp::Ordering::Equal => {}
    }
    let s = handle.query()?;
    Ok(
        if s.dwCurrentState == SERVICE_RUNNING && s.dwProcessId != 0 {
            State::Running(s.dwProcessId)
        } else {
            State::Stopped
        },
    )
}

fn open_pipe(name: &str) -> io::Result<File> {
    File::options()
        .access_mode(FILE_READ_DATA | FILE_WRITE_DATA | SYNCHRONIZE)
        .security_qos_flags(SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION)
        .open(name)
}

/// Never transmit a configuration to a pipe that isn't owned by the SCM service.
/// Identification-only QoS also prevents the server from impersonating the caller.
pub fn connect(required: bool) -> io::Result<Option<File>> {
    let start = Instant::now();
    let pipe = pipe_name();
    loop {
        match status().map_err(|e| io::Error::other(format!("SCM · {e}")))? {
            State::Missing if !required => return Ok(None),
            State::Missing => return Err(io::Error::other(REQUIRED)),
            State::UpdateRequired => return Err(io::Error::other(UPDATE_REQUIRED)),
            State::Newer => return Err(io::Error::other(NEWER_SERVICE)),
            State::Stopped if start.elapsed() > Duration::from_secs(8) => {
                return Err(io::Error::other(UNAVAILABLE));
            }
            State::Stopped => {}
            State::Running(pid) => match open_pipe(&pipe) {
                Ok(file) => {
                    let mut actual = 0;
                    // SAFETY: The connected File owns the pipe and actual is a writable process ID.
                    if unsafe { GetNamedPipeServerProcessId(file.as_raw_handle(), &mut actual) }
                        == 0
                        || actual != pid
                        || status()? != State::Running(pid)
                    {
                        return Err(io::Error::other("Unexpected service pipe owner"));
                    }
                    return Ok(Some(file));
                }
                Err(e) if e.raw_os_error() == Some(ERROR_PIPE_BUSY as i32) => {
                    if start.elapsed() > Duration::from_millis(700) {
                        return Err(io::Error::other(BUSY));
                    }
                }
                Err(e)
                    if e.kind() == io::ErrorKind::NotFound
                        && start.elapsed() < Duration::from_secs(3) => {}
                Err(e) if e.kind() == io::ErrorKind::NotFound => {
                    return Err(io::Error::other(PIPE_MISSING));
                }
                Err(e) => return Err(io::Error::other(format!("Service pipe · {e}"))),
            },
        }
        thread::sleep(Duration::from_millis(50));
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn sid_is_a_single_numeric_principal() {
        assert!(super::valid_sid("S-1-5-21-1-2-3-1001"));
        for invalid in [
            "",
            "BA",
            "S-1-5-21-",
            "S-1-5-18)(A;;GA;;;WD",
            "S-1-5-21 123",
        ] {
            assert!(!super::valid_sid(invalid));
        }
    }
}
