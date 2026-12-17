//! User/session boundary for a relay hosted by the Windows service.
use std::{
    io,
    os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle},
    path::PathBuf,
    ptr,
};
use windows_sys::Win32::{
    Foundation::{HANDLE, LocalFree},
    Security::{
        Authorization::ConvertSidToStringSidW, GetTokenInformation, ImpersonateLoggedOnUser,
        RevertToSelf, TOKEN_DUPLICATE, TOKEN_INFORMATION_CLASS, TOKEN_QUERY, TOKEN_USER,
        TokenElevation, TokenSessionId, TokenUser,
    },
    System::Threading::{OpenProcess, OpenProcessToken, PROCESS_QUERY_LIMITED_INFORMATION},
};

fn checked(value: i32) -> io::Result<()> {
    if value == 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}
fn token(pid: u32, access: u32) -> io::Result<OwnedHandle> {
    // SAFETY: fresh process and token handles are each closed exactly once.
    unsafe {
        let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if h.is_null() {
            return Err(io::Error::last_os_error());
        }
        let process = OwnedHandle::from_raw_handle(h);
        let mut token = ptr::null_mut();
        checked(OpenProcessToken(
            process.as_raw_handle(),
            access,
            &mut token,
        ))?;
        Ok(OwnedHandle::from_raw_handle(token))
    }
}
fn number(token: HANDLE, field: TOKEN_INFORMATION_CLASS) -> io::Result<u32> {
    let mut result = 0u32;
    let mut size = 0;
    // SAFETY: The only requested classes are TokenSessionId and TokenElevation, both DWORDs.
    unsafe {
        checked(GetTokenInformation(
            token,
            field,
            (&mut result as *mut u32).cast(),
            4,
            &mut size,
        ))?;
    }
    Ok(result)
}
fn sid(token: HANDLE) -> io::Result<String> {
    let mut data = [0usize; 128];
    let mut n = 0;
    let mut string = ptr::null_mut();
    // SAFETY: aligned TOKEN_USER and inline SID stay live through conversion.
    unsafe {
        checked(GetTokenInformation(
            token,
            TokenUser,
            data.as_mut_ptr().cast(),
            size_of_val(&data) as u32,
            &mut n,
        ))?;
        checked(ConvertSidToStringSidW(
            (*data.as_ptr().cast::<TOKEN_USER>()).User.Sid,
            &mut string,
        ))?;
        let mut len = 0;
        while *string.add(len) != 0 {
            len += 1;
        }
        let result = String::from_utf16_lossy(std::slice::from_raw_parts(string, len));
        LocalFree(string.cast());
        Ok(result)
    }
}
pub fn current_sid() -> io::Result<String> {
    sid(token(std::process::id(), TOKEN_QUERY)?.as_raw_handle())
}

pub(super) fn same_user(pid: u32) -> bool {
    // The process token is stable. Only cache a successful lookup, never
    // cache a target PID because Windows may reuse it between scans.
    static USER: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    if USER.get().is_none() {
        let Ok(user) = current_sid() else {
            return false;
        };
        let _ = USER.set(user);
    }
    token(pid, TOKEN_QUERY)
        .and_then(|t| sid(t.as_raw_handle()))
        .is_ok_and(|user| USER.get() == Some(&user))
}

pub struct Client {
    token: OwnedHandle,
    sid: String,
    session: u32,
    pub(super) image: PathBuf,
}
impl Client {
    pub fn from_pipe_peer(pid: u32, session: u32, owner: &str) -> io::Result<Self> {
        let denied = || io::Error::from(io::ErrorKind::PermissionDenied);
        let image = super::lookup(pid).ok_or_else(denied)?;
        let token = token(pid, TOKEN_QUERY | TOKEN_DUPLICATE)?;
        let user = sid(token.as_raw_handle())?;
        if session == 0
            || user != owner
            || number(token.as_raw_handle(), TokenSessionId)? != session
            || super::lookup(pid).is_none_or(|p| p.created != image.created)
        {
            return Err(denied());
        }
        Ok(Self {
            token,
            sid: user,
            session,
            image: image.path,
        })
    }
    pub(super) fn allows(&self, pid: u32) -> bool {
        let Ok(t) = token(pid, TOKEN_QUERY) else {
            return false;
        };
        let raw = t.as_raw_handle();
        number(raw, TokenSessionId).ok() == Some(self.session)
            && number(raw, TokenElevation).ok() == Some(0)
            && sid(raw).is_ok_and(|s| s == self.sid)
    }
    /// Only access user-provided files and DPAPI while acting as the pipe client.
    /// No relay threads are created until impersonation has been reverted.
    pub fn as_user<T>(&self, f: impl FnOnce() -> io::Result<T>) -> io::Result<T> {
        struct Revert;
        impl Drop for Revert {
            fn drop(&mut self) {
                // SAFETY: This guard runs on the thread that successfully impersonated the client.
                if unsafe { RevertToSelf() } == 0 {
                    std::process::abort();
                }
            }
        }
        // SAFETY: Client owns the token throughout impersonation and the guard restores this thread.
        unsafe {
            checked(ImpersonateLoggedOnUser(self.token.as_raw_handle()))?;
        }
        let _guard = Revert;
        f()
    }
}
