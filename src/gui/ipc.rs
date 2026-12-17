//! Service-first local IPC. A one-shot elevated worker remains available
//! for explicit manual starts on machines without the service.
#[path = "service.rs"]
pub mod service;
#[path = "vault.rs"]
pub mod vault;
use easyproxy::{
    divert::{
        account::Client,
        route::{Relay, Rules, Snapshot, TestScope},
        user_process,
    },
    filter::AppRule,
    tunnel::Mode,
};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use std::{
    env,
    ffi::OsStr,
    fs::File,
    io::{self, Read, Write},
    net::SocketAddr,
    os::windows::{
        ffi::OsStrExt,
        fs::OpenOptionsExt,
        io::{AsRawHandle, FromRawHandle, OwnedHandle},
    },
    path::PathBuf,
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
const MAX: usize = 512 * 1024;
#[derive(Serialize, Deserialize)]
pub enum Command<T = AppRule> {
    Start(Mode, SocketAddr, Vec<T>, Option<vault::Locked>),
    Update(Vec<T>),
    Poll,
    Stop,
}
impl Command {
    // A v1 service only accepts paths. Never silently discard an active filter.
    fn legacy(self) -> Result<Command<PathBuf>, Event> {
        let paths = |rules: Vec<AppRule>| {
            rules
                .into_iter()
                .map(|rule| rule.filter.is_default().then_some(rule.path))
                .collect::<Option<Vec<_>>>()
        };
        Ok(match self {
            Self::Start(mode, server, rules, auth) => Command::Start(
                mode,
                server,
                paths(rules).ok_or_else(|| Event::Failed(service::UPGRADE.into()))?,
                auth,
            ),
            Self::Update(rules) => Command::Update(
                paths(rules).ok_or_else(|| Event::Rejected(service::UPGRADE.into()))?,
            ),
            Self::Poll => Command::Poll,
            Self::Stop => Command::Stop,
        })
    }
}
#[derive(Serialize, Deserialize)]
pub enum Event {
    Applied(Snapshot),
    Sample(Snapshot),
    Rejected(String),
    Stopped(Snapshot),
    Failed(String),
}

fn send(pipe: &mut File, message: &impl Serialize) -> io::Result<()> {
    let bytes = serde_json::to_vec(message)?;
    if bytes.len() > MAX {
        return Err(io::Error::other("Слишком большой список приложений"));
    }
    pipe.write_all(&(bytes.len() as u32).to_le_bytes())?;
    pipe.write_all(&bytes)
}
fn receive<T: DeserializeOwned>(pipe: &mut File) -> io::Result<T> {
    let mut n = [0; 4];
    pipe.read_exact(&mut n)?;
    let len = u32::from_le_bytes(n) as usize;
    if len > MAX {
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
pub fn manage_service(install: bool) -> io::Result<()> {
    let cmd = if install {
        format!(
            "--install-service {}",
            easyproxy::divert::account::current_sid()?
        )
    } else {
        "--remove-service".into()
    };
    let child = elevate(&cmd)?;
    let mut code = 0;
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

fn run_worker(
    pipe: &mut File,
    scope: Option<TestScope<'_>>,
    client: Option<Arc<Client>>,
) -> io::Result<()> {
    let next = |pipe: &mut File| -> io::Result<Command> {
        if client.is_some() {
            service::await_message(pipe)?;
        }
        receive(pipe)
    };
    let Command::Start(mode, server, paths, locked) = next(pipe)? else {
        return Err(io::Error::other("Expected start"));
    };
    let build = || {
        let auth = locked.map(|a| a.open(mode, server)).transpose()?;
        Rules::with_auth(paths, mode, server, auth)
    };
    let rules = if let Some(c) = &client {
        c.as_user(build)?.for_client(c.clone())?
    } else {
        build()?
    };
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
                let (mut pipe, legacy) = match service::connect(required)? {
                    Some(connection) => connection,
                    None => (launch()?, false),
                };
                fn exchange(pipe: &mut File, cmd: &impl Serialize) -> io::Result<Event> {
                    send(pipe, cmd).map_err(|e| io::Error::other(format!("IPC write · {e}")))?;
                    receive(pipe).map_err(|e| io::Error::other(format!("IPC read · {e}")))
                }
                let mut command = start;
                loop {
                    let event = if legacy {
                        match command.legacy() {
                            Ok(cmd) => exchange(&mut pipe, &cmd)?,
                            Err(reason) => reason,
                        }
                    } else {
                        exchange(&mut pipe, &command)?
                    };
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

    #[test]
    fn ipc_carries_filters_and_legacy_services_never_drop_them() {
        let server = "127.0.0.1:10808".parse().unwrap();
        let mut rule = AppRule::from(PathBuf::from("a.exe"));
        let start = |r| Command::Start(Mode::Socks5, server, vec![r], None);
        assert!(
            matches!(start(rule.clone()).legacy(), Ok(Command::Start(_,_,paths,_)) if paths == [rule.path.clone()])
        );
        rule.filter.addresses.push("10.0.0.0/8".parse().unwrap());
        let bytes = serde_json::to_vec(&start(rule.clone())).unwrap();
        let cmd: Command = serde_json::from_slice(&bytes).unwrap();
        assert!(matches!(&cmd, Command::Start(_,_,rules,_) if rules[0] == rule));
        assert!(matches!(cmd.legacy(), Err(Event::Failed(msg)) if msg == service::UPGRADE));
        let update = Command::Update(vec![rule]);
        assert!(matches!(update.legacy(), Err(Event::Rejected(msg)) if msg == service::UPGRADE));
    }
}
