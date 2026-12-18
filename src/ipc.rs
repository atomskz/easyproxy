//! Service-first local IPC. A one-shot elevated worker remains available
//! for explicit manual starts on machines without the service.
pub mod service;
pub mod vault;
use crate::{
    divert::{
        account::Client,
        route::{Relay, Rules, Snapshot, TestScope},
        user_process,
    },
    filter::AppRule,
    tunnel::{Mode, Resolved},
};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use std::{
    env,
    ffi::OsStr,
    fs::File,
    io::{self, Read, Write},
    os::windows::{
        ffi::OsStrExt,
        fs::OpenOptionsExt,
        io::{AsRawHandle, FromRawHandle, OwnedHandle},
    },
    process, ptr,
    sync::{
        Arc,
        mpsc::{self, Receiver, RecvTimeoutError, Sender},
    },
    thread,
    time::{Duration, Instant},
};
use windows_sys::Win32::{
    Foundation::{
        ERROR_ALREADY_EXISTS, ERROR_PIPE_CONNECTED, ERROR_PIPE_LISTENING, GetLastError,
        INVALID_HANDLE_VALUE,
    },
    Storage::FileSystem::{
        FILE_FLAG_FIRST_PIPE_INSTANCE, PIPE_ACCESS_DUPLEX, SECURITY_IDENTIFICATION,
        SECURITY_SQOS_PRESENT,
    },
    System::{
        Pipes::*,
        Threading::{CreateMutexW, GetExitCodeProcess, GetProcessId, WaitForSingleObject},
    },
    UI::Shell::{SEE_MASK_NOASYNC, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW, ShellExecuteExW},
};
const MAX_REQUEST: usize = 512 * 1024;
// Replies also include recently disabled apps and 64-bit counters.
const MAX_REPLY: usize = 2 * MAX_REQUEST;
const TOO_LARGE: &str = "Слишком большой список приложений";
#[derive(Serialize, Deserialize)]
pub enum Command {
    Start(Mode, Resolved, Vec<AppRule>, Option<vault::Locked>),
    Update(Vec<AppRule>),
    Poll,
    Stop,
}
#[derive(Serialize, Deserialize)]
pub enum Event {
    Applied(Snapshot),
    Sample(Snapshot),
    Rejected(String),
    Stopped(Snapshot),
    Failed(String),
}

fn write_frame(pipe: &mut impl Write, bytes: &[u8], limit: usize) -> io::Result<()> {
    if bytes.len() > limit {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, TOO_LARGE));
    }
    pipe.write_all(&(bytes.len() as u32).to_le_bytes())?;
    pipe.write_all(bytes)
}

fn send(pipe: &mut File, event: &Event) -> io::Result<()> {
    write_frame(pipe, &serde_json::to_vec(event)?, MAX_REPLY)
}

fn exchange(pipe: &mut (impl Read + Write), command: &Command) -> io::Result<Event> {
    let bytes = serde_json::to_vec(command)?;
    // Reject oversized edits before writing a partial request. The worker
    // stays connected and continues to enforce the last accepted rules.
    if bytes.len() > MAX_REQUEST && matches!(command, Command::Update(_)) {
        return Ok(Event::Rejected(TOO_LARGE.into()));
    }
    write_frame(pipe, &bytes, MAX_REQUEST)
        .map_err(|e| io::Error::other(format!("IPC write · {e}")))?;
    receive(pipe, MAX_REPLY).map_err(|e| io::Error::other(format!("IPC read · {e}")))
}

fn receive<T: DeserializeOwned>(pipe: &mut impl Read, limit: usize) -> io::Result<T> {
    let mut n = [0; 4];
    pipe.read_exact(&mut n)?;
    let len = u32::from_le_bytes(n) as usize;
    if len > limit {
        return Err(io::Error::other("Invalid local message"));
    }
    let mut bytes = vec![0; len];
    pipe.read_exact(&mut bytes)?;
    Ok(serde_json::from_slice(&bytes)?)
}
fn wide(s: impl AsRef<OsStr>) -> Vec<u16> {
    s.as_ref().encode_wide().chain([0]).collect()
}
fn name(pid: u32) -> String {
    format!(r"\\.\pipe\easyproxy-window-{pid}")
}
fn elevate(arguments: &str) -> io::Result<OwnedHandle> {
    let path = wide(env::current_exe()?);
    let params = wide(arguments);
    let verb = wide("runas");
    // All command lines here are fixed switches, a PID or a numeric SID.
    // SAFETY: All command strings outlive the synchronous ShellExecuteExW call.
    unsafe {
        let mut info = SHELLEXECUTEINFOW {
            cbSize: size_of::<SHELLEXECUTEINFOW>() as u32,
            fMask: SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NOASYNC,
            lpVerb: verb.as_ptr(),
            lpFile: path.as_ptr(),
            lpParameters: params.as_ptr(),
            nShow: 0,
            ..Default::default()
        };
        if ShellExecuteExW(&mut info) == 0 || info.hProcess.is_null() {
            return Err(io::Error::last_os_error());
        }
        Ok(OwnedHandle::from_raw_handle(info.hProcess))
    }
}
pub fn manage_service(action: service::Action) -> io::Result<()> {
    let cmd = match action {
        service::Action::Install => format!(
            "--install-service {}",
            crate::divert::account::current_sid()?
        ),
        service::Action::Update => "--update-service".into(),
        service::Action::Remove => "--remove-service".into(),
    };
    let child = elevate(&cmd)?;
    let mut code = 0;
    // SAFETY: The process handle stays owned across both calls and code is writable.
    unsafe {
        if WaitForSingleObject(child.as_raw_handle(), u32::MAX) != 0
            || GetExitCodeProcess(child.as_raw_handle(), &mut code) == 0
        {
            return Err(io::Error::last_os_error());
        }
    }
    if code != 0 {
        return Err(io::Error::from_raw_os_error(code as i32));
    }
    Ok(())
}
fn launch() -> io::Result<File> {
    let pid = process::id();
    let pipe_name = wide(name(pid));
    // SAFETY: The name lives through creation. File owns the pipe and child owns the process.
    unsafe {
        let h = CreateNamedPipeW(
            pipe_name.as_ptr(),
            PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE,
            PIPE_REJECT_REMOTE_CLIENTS | PIPE_NOWAIT,
            1,
            65536,
            65536,
            0,
            ptr::null(),
        );
        if h == INVALID_HANDLE_VALUE {
            return Err(io::Error::last_os_error());
        }
        let pipe = File::from_raw_handle(h);
        let child = elevate(&format!("--worker {pid}"))?;
        let expected = GetProcessId(child.as_raw_handle());
        let start = Instant::now();
        loop {
            let connected = ConnectNamedPipe(h, ptr::null_mut());
            let err = GetLastError();
            if connected == 0 && !matches!(err, ERROR_PIPE_CONNECTED | ERROR_PIPE_LISTENING) {
                return Err(io::Error::from_raw_os_error(err as i32));
            }
            let mut actual = 0;
            if GetNamedPipeClientProcessId(h, &mut actual) != 0 && actual != 0 {
                if actual != expected {
                    return Err(io::Error::other("Неожиданный процесс в канале связи"));
                }
                if SetNamedPipeHandleState(h, &PIPE_WAIT, ptr::null(), ptr::null()) == 0 {
                    return Err(io::Error::last_os_error());
                }
                return Ok(pipe);
            }
            if start.elapsed() > Duration::from_secs(12)
                || WaitForSingleObject(child.as_raw_handle(), 25) == 0
            {
                return Err(io::Error::other(
                    "Сетевой процесс завершился до подключения",
                ));
            }
        }
    }
}

fn start_rules(command: Command, client: Option<&Arc<Client>>) -> io::Result<Arc<Rules>> {
    let Command::Start(mode, server, paths, locked) = command else {
        return Err(io::Error::other("Expected start"));
    };
    let build = || {
        let auth = locked
            .map(|a| match mode {
                Mode::Https => a.open(mode, server.endpoint()?),
                _ => a.open(mode, server.address),
            })
            .transpose()?;
        Rules::resolved(paths, mode, server, auth)
    };
    if let Some(c) = client {
        c.as_user(build)?.for_client(c.clone())
    } else {
        build()
    }
}

fn run_worker(
    pipe: &mut File,
    scope: Option<TestScope<'_>>,
    client: Option<Arc<Client>>,
) -> io::Result<()> {
    let next = |pipe: &mut File| -> io::Result<Command> {
        if client.is_some() {
            service::await_message(pipe)?;
        }
        receive(pipe, MAX_REQUEST)
    };
    let rules = start_rules(next(pipe)?, client.as_ref())?;
    let relay = Relay::start(rules, scope)?;
    send(pipe, &Event::Applied(relay.snapshot()?))?;
    loop {
        let event = match next(pipe)? {
            Command::Update(rules) => match relay.update_rules(rules) {
                Ok(()) => Event::Applied(relay.snapshot()?),
                Err(e) => Event::Rejected(e.to_string()),
            },
            Command::Poll => Event::Sample(relay.snapshot()?),
            Command::Stop => {
                let last = relay.finish_snapshot()?;
                return send(pipe, &Event::Stopped(last));
            }
            _ => return Err(io::Error::other("Unexpected command")),
        };
        send(pipe, &event)?;
    }
}

pub fn worker(parent: u32, scope: Option<TestScope<'_>>) -> io::Result<()> {
    let mut pipe = File::options()
        .read(true)
        .write(true)
        .security_qos_flags(SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION)
        .open(name(parent))?;
    let mut actual = 0;
    // SAFETY: live pipe handle, writable PID, valid mutex name and unique owner.
    let _guard = unsafe {
        if GetNamedPipeServerProcessId(pipe.as_raw_handle(), &mut actual) == 0
            || actual != parent
            || user_process(actual).as_ref() != Some(&env::current_exe()?)
        {
            return Err(io::Error::other("Unexpected parent"));
        }
        let h = CreateMutexW(
            ptr::null(),
            0,
            wide(r"Local\easyproxy-running-relay").as_ptr(),
        );
        let exists = GetLastError() == ERROR_ALREADY_EXISTS;
        if h.is_null() {
            return Err(io::Error::last_os_error());
        }
        let mutex = OwnedHandle::from_raw_handle(h);
        if exists {
            return send(
                &mut pipe,
                &Event::Failed("Перенаправление уже включено в другом окне".into()),
            );
        }
        mutex
    };
    if let Err(e) = run_worker(&mut pipe, scope, None) {
        let _ = send(&mut pipe, &Event::Failed(e.to_string()));
    }
    Ok(())
}

pub struct Controller {
    pub commands: Sender<Command>,
    pub events: Receiver<Event>,
}
impl Controller {
    pub fn spawn(start: Command, required: bool) -> Self {
        let (commands, rx) = mpsc::channel();
        let (tx, events) = mpsc::sync_channel(4);
        thread::spawn(move || {
            let run = || -> io::Result<()> {
                let mut pipe = match service::connect(required)? {
                    Some(pipe) => pipe,
                    None => launch()?,
                };
                let mut command = start;
                loop {
                    let event = exchange(&mut pipe, &command)?;
                    let done = matches!(event, Event::Failed(_) | Event::Stopped(_));
                    if matches!(event, Event::Sample(_)) {
                        if let Err(mpsc::TrySendError::Disconnected(_)) = tx.try_send(event) {
                            return Ok(());
                        }
                    } else if tx.send(event).is_err() || done {
                        return Ok(());
                    }
                    command = match rx.recv_timeout(Duration::from_millis(500)) {
                        Ok(c) => c,
                        Err(RecvTimeoutError::Disconnected) => Command::Stop,
                        Err(RecvTimeoutError::Timeout) => Command::Poll,
                    }
                }
            };
            if let Err(e) = run() {
                let _ = tx.send(Event::Failed(if e.raw_os_error() == Some(1223) {
                    "Запуск отменён в окне Windows".into()
                } else {
                    e.to_string()
                }));
            }
        });
        Self { commands, events }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::{io::Cursor, path::PathBuf};

    #[test]
    fn samples_preserve_active_and_cumulative_counts() -> io::Result<()> {
        use crate::divert::diagnostics::Cause;
        let mut snapshot = Snapshot {
            active_tcp: 128,
            active_udp: 256,
            ..Default::default()
        };
        snapshot.diagnostics.tcp_errors = 3;
        snapshot.diagnostics.udp_errors = 11;
        snapshot.diagnostics.udp_limited = 9;
        snapshot.diagnostics.tcp[Cause::Idle] = 3;
        snapshot.diagnostics.udp[Cause::Capacity] = 9;
        snapshot.diagnostics.udp[Cause::Stale] = 2;
        snapshot.diagnostics.udp_sent = u64::from(u32::MAX) + 1;
        snapshot.diagnostics.stale_syn_dropped = 9;
        snapshot.apps.push(crate::divert::route::Traffic {
            idle_timeouts: 3,
            ..Default::default()
        });
        let mut wire = Vec::new();
        write_frame(
            &mut wire,
            &serde_json::to_vec(&Event::Sample(snapshot))?,
            MAX_REPLY,
        )?;
        let Event::Sample(sample) = receive(&mut wire.as_slice(), MAX_REPLY)? else {
            panic!("unexpected reply")
        };
        assert_eq!((sample.active_tcp, sample.active_udp), (128, 256));
        assert_eq!(sample.diagnostics.errors(), 14);
        assert_eq!(sample.diagnostics.udp_limited, 9);
        assert_eq!(sample.diagnostics.tcp[Cause::Idle], 3);
        assert_eq!(sample.diagnostics.udp[Cause::Stale], 2);
        assert_eq!(sample.diagnostics.udp_sent, u64::from(u32::MAX) + 1);
        assert_eq!(sample.diagnostics.stale_syn_dropped, 9);
        assert_eq!(sample.diagnostics.idle_timeouts(), 3);
        assert_eq!(sample.diagnostics.routing_errors(), 11);
        assert_eq!(sample.apps[0].idle_timeouts, 3);
        Ok(())
    }

    #[test]
    fn start_and_update_preserve_filters() -> io::Result<()> {
        let server = Mode::Socks5.default_server();
        let mut rule = AppRule::from(PathBuf::from("a.exe"));
        rule.filter.addresses.push("10.0.0.0/8".parse().unwrap());
        for command in [
            Command::Start(Mode::Socks5, server.into(), vec![rule.clone()], None),
            Command::Update(vec![rule.clone()]),
        ] {
            let mut wire = Vec::new();
            write_frame(&mut wire, &serde_json::to_vec(&command)?, MAX_REQUEST)?;
            let decoded: Command = receive(&mut wire.as_slice(), MAX_REQUEST)?;
            match decoded {
                Command::Start(_, _, rules, _) | Command::Update(rules) => {
                    assert_eq!(rules, [rule.clone()])
                }
                _ => panic!("unexpected command"),
            }
        }
        Ok(())
    }

    #[test]
    fn oversized_edit_keeps_the_session_usable() {
        let mut pipe = Cursor::new(Vec::new());
        let command = Command::Update(vec![PathBuf::from("a".repeat(MAX_REQUEST)).into()]);
        assert!(matches!(
            exchange(&mut pipe, &command),
            Ok(Event::Rejected(_))
        ));
        assert!(pipe.into_inner().is_empty());
    }

    #[test]
    fn invalid_length_or_partial_message_is_rejected() {
        assert!(receive::<Command>(&mut u32::MAX.to_le_bytes().as_slice(), MAX_REQUEST).is_err());
        assert_eq!(
            receive::<Command>(&mut &[5, 0, 0, 0, 1][..], MAX_REQUEST)
                .err()
                .unwrap()
                .kind(),
            io::ErrorKind::UnexpectedEof
        );
    }
}
