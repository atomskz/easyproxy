//! Single local client. The service is idle at boot. No capture until Start.
use super::super::{Event, MAX_REPLY, MAX_REQUEST, run_worker, send};
use super::{NAME, Security, pipe_name, valid_sid, wide};
use crate::divert::account::Client;
use std::{
    fs::File,
    io,
    os::windows::io::{AsRawHandle, FromRawHandle},
    ptr,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicPtr, Ordering},
    },
    thread,
    time::{Duration, Instant},
};
use windows_sys::Win32::{
    Foundation::{
        ERROR_NO_DATA, ERROR_PIPE_CONNECTED, ERROR_PIPE_LISTENING, ERROR_SERVICE_SPECIFIC_ERROR,
        INVALID_HANDLE_VALUE,
    },
    Storage::FileSystem::{FILE_FLAG_FIRST_PIPE_INSTANCE, PIPE_ACCESS_DUPLEX},
    System::{Pipes::*, Services::*},
};

static STOP: AtomicBool = AtomicBool::new(false);
static STATUS: AtomicPtr<std::ffi::c_void> = AtomicPtr::new(ptr::null_mut());
fn report(state: u32, err: u32) {
    let s = SERVICE_STATUS {
        dwServiceType: SERVICE_WIN32_OWN_PROCESS,
        dwCurrentState: state,
        dwControlsAccepted: if state == SERVICE_RUNNING {
            SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN
        } else {
            0
        },
        dwWin32ExitCode: if err == 0 {
            0
        } else {
            ERROR_SERVICE_SPECIFIC_ERROR
        },
        dwServiceSpecificExitCode: err,
        dwWaitHint: if matches!(state, SERVICE_START_PENDING | SERVICE_STOP_PENDING) {
            20000
        } else {
            0
        },
        ..Default::default()
    };
    // SAFETY: The SCM handle is published before reporting and s lives through the call.
    unsafe {
        SetServiceStatus(STATUS.load(Ordering::Acquire), &s);
    }
}
unsafe extern "system" fn control(code: u32) {
    if matches!(code, SERVICE_CONTROL_STOP | SERVICE_CONTROL_SHUTDOWN) {
        report(SERVICE_STOP_PENDING, 0);
        STOP.store(true, Ordering::Release);
    }
}
unsafe extern "system" fn main_service(_: u32, _: *mut *mut u16) {
    // SAFETY: Static service name and handler remain valid for the dispatcher lifetime.
    let h = unsafe { RegisterServiceCtrlHandlerW(NAME, Some(control)) };
    if h.is_null() {
        return;
    }
    STATUS.store(h, Ordering::Release);
    report(SERVICE_START_PENDING, 0);
    let code = match serve() {
        Ok(()) => 0,
        Err(e) => e.raw_os_error().unwrap_or(1) as u32,
    };
    report(SERVICE_STOPPED, code);
}
pub fn dispatch() -> io::Result<()> {
    let table = [
        SERVICE_TABLE_ENTRYW {
            lpServiceName: NAME.cast_mut(),
            lpServiceProc: Some(main_service),
        },
        SERVICE_TABLE_ENTRYW::default(),
    ];
    // SAFETY: The null-terminated table stays on this stack until the dispatcher returns.
    if unsafe { StartServiceCtrlDispatcherW(table.as_ptr()) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}
fn serve() -> io::Result<()> {
    let owner = std::env::args()
        .nth(2)
        .filter(|s| valid_sid(s))
        .ok_or_else(|| io::Error::other("missing service owner"))?;
    let mut pipe = listen(&pipe_name(), &owner)?;
    let h = pipe.as_raw_handle();
    report(SERVICE_RUNNING, 0);
    while !STOP.load(Ordering::Acquire) {
        // SAFETY: File owns a synchronous server pipe, so no OVERLAPPED pointer is required.
        if unsafe { ConnectNamedPipe(h, ptr::null_mut()) } == 0 {
            let error = io::Error::last_os_error();
            match error.raw_os_error().unwrap_or(0) as u32 {
                ERROR_PIPE_CONNECTED => {
                    let result = peer(&pipe, &owner)
                        .and_then(|client| run_worker(&mut pipe, None, Some(Arc::new(client))));
                    if let Err(e) = result {
                        let _ = send(&mut pipe, &Event::Failed(e.to_string()));
                    }
                    // Give the peer time to consume a final event. Never block
                    // shutdown waiting for a client to read the pipe.
                    let until = Instant::now() + Duration::from_secs(2);
                    while Instant::now() < until
                        && !STOP.load(Ordering::Acquire)
                        && peek(&pipe).is_ok()
                    {
                        thread::sleep(Duration::from_millis(10));
                    }
                    // SAFETY: No reads remain pending on this server instance after run_worker returns.
                    unsafe {
                        DisconnectNamedPipe(h);
                    }
                }
                ERROR_PIPE_LISTENING => thread::sleep(Duration::from_millis(75)),
                // SAFETY: The previous client has closed the still-owned server instance.
                ERROR_NO_DATA => unsafe {
                    DisconnectNamedPipe(h);
                },
                _ => return Err(error),
            }
        }
    }
    Ok(())
}
fn peer(pipe: &File, owner: &str) -> io::Result<Client> {
    let mut pid = 0;
    let mut session = 0;
    // SAFETY: Both output DWORDs and the borrowed pipe handle are live for these queries.
    unsafe {
        if GetNamedPipeClientProcessId(pipe.as_raw_handle(), &mut pid) == 0
            || GetNamedPipeClientSessionId(pipe.as_raw_handle(), &mut session) == 0
        {
            return Err(io::Error::last_os_error());
        }
    }
    Client::from_pipe_peer(pid, session, owner)
}
fn peek(pipe: &File) -> io::Result<(u32, usize)> {
    let mut header = [0u8; 4];
    let mut total = 0;
    // SAFETY: The four-byte header and the available-byte count are writable through the call.
    let ok = unsafe {
        PeekNamedPipe(
            pipe.as_raw_handle(),
            header.as_mut_ptr().cast(),
            4,
            ptr::null_mut(),
            &mut total,
            ptr::null_mut(),
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok((total, u32::from_le_bytes(header) as usize))
}
pub(crate) fn await_message(pipe: &File) -> io::Result<()> {
    let start = Instant::now();
    loop {
        if STOP.load(Ordering::Acquire) {
            return Err(io::Error::other("service stopping"));
        }
        let (total, len) = peek(pipe)?;
        if total >= 4 {
            if len > MAX_REQUEST {
                return Err(io::Error::other("invalid service message size"));
            }
            if total as usize >= len + 4 {
                return Ok(());
            }
        }
        if start.elapsed() > Duration::from_secs(15) {
            return Err(io::Error::from(io::ErrorKind::TimedOut));
        }
        thread::sleep(Duration::from_millis(25));
    }
}
fn listen(name: &str, owner: &str) -> io::Result<File> {
    // Windows also needs FILE_READ_ATTRIBUTES on open.
    // Generic write would also grant FILE_CREATE_PIPE_INSTANCE.
    let security = Security::new(&format!("D:P(A;;GA;;;SY)(A;;0x00100083;;;{owner})"))?;
    // SAFETY: The UTF-16 name and the security descriptor outlive pipe creation.
    let h = unsafe {
        CreateNamedPipeW(
            wide(name).as_ptr(),
            PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE,
            PIPE_REJECT_REMOTE_CLIENTS | PIPE_NOWAIT,
            1,
            (MAX_REPLY + 4) as u32,
            (MAX_REQUEST + 4) as u32,
            0,
            &security.attributes(),
        )
    };
    if h == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: The fresh non-invalid handle is transferred exactly once to File.
    Ok(unsafe { File::from_raw_handle(h) })
}

#[cfg(test)]
mod tests {
    #[test]
    fn https_start_over_local_pipe_with_and_without_service_identity() -> std::io::Result<()> {
        use crate::{
            divert::account::current_sid,
            ipc::{self, Command, MAX_REQUEST, vault::Locked},
            proxy::Endpoint,
            socks::Credentials,
            tunnel::{Mode, Resolved},
        };
        use std::{path::PathBuf, sync::Arc};
        let name = format!(r"\\.\pipe\easyproxy-tls-test-{}", std::process::id());
        let owner = current_sid()?;
        let mut server = super::listen(&name, &owner)?;
        let mut client = super::super::open_pipe(&name)?;
        let peer = Arc::new(super::peer(&server, &owner)?);
        let address = "127.0.0.1:8443".parse().unwrap();
        let endpoint = Endpoint::new("proxy.example.test", 8443)?;
        let credentials = Credentials {
            username: "test-user".into(),
            password: "example-secret".into(),
        };
        let login = Locked::seal(&credentials, Mode::Https, &endpoint)?;
        for identity in [None, Some(&peer)] {
            for host in ["proxy.example.test", "other.example.test", "127.0.0.1"] {
                let resolved = Resolved::new(&Endpoint::new(host, 8443)?, address)?;
                let start = Command::Start(
                    Mode::Https,
                    resolved,
                    vec![PathBuf::from("example.exe").into()],
                    Some(login.clone()),
                );
                let bytes = serde_json::to_vec(&start)?;
                let json = String::from_utf8_lossy(&bytes);
                assert!(
                    !json.contains(&credentials.password) && !json.contains(&credentials.username)
                );
                ipc::write_frame(&mut client, &bytes, MAX_REQUEST)?;
                if identity.is_some() {
                    super::await_message(&server)?;
                }
                let received = ipc::receive(&mut server, MAX_REQUEST)?;
                let rules = ipc::start_rules(received, identity);
                if host == "proxy.example.test" {
                    let rules = rules?;
                    assert_eq!(rules.mode, Mode::Https);
                    assert_eq!(rules.server, address);
                } else {
                    assert!(rules.is_err());
                }
            }
        }
        Ok(())
    }

    #[test]
    fn client_can_open_pipe_with_limited_access() -> std::io::Result<()> {
        use super::super::open_pipe;
        use std::{
            io::{Read, Write},
            os::windows::io::AsRawHandle,
        };
        use windows_sys::Win32::System::Pipes::GetNamedPipeServerProcessId;
        let name = format!(r"\\.\pipe\easyproxy-test-{}", std::process::id());
        let user = crate::divert::account::current_sid()?;
        let mut server = super::listen(&name, &user).expect("server pipe");
        let mut client = open_pipe(&name).expect("client pipe");
        let mut actual = 0;
        assert_ne!(
            // SAFETY: The client owns its handle and actual points to a writable DWORD.
            unsafe { GetNamedPipeServerProcessId(client.as_raw_handle(), &mut actual) },
            0
        );
        assert_eq!(actual, std::process::id());
        client.write_all(b"test")?;
        let mut buf = [0; 4];
        server.read_exact(&mut buf)?;
        assert_eq!(buf, *b"test");
        Ok(())
    }
}
