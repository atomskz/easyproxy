//! One live application list and proxy endpoint for the two packet paths.
use super::{identity, tcp, udp};
use crate::filter::{AddressFilter, AppRule};
use crate::tunnel::Mode;
use std::{
    fs, io,
    net::{SocketAddr, UdpSocket},
    os::windows::ffi::OsStrExt,
    path::{Path, PathBuf},
    sync::{
        Arc, RwLock,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    thread,
    time::{Duration, Instant},
};
use windows_sys::Win32::Globalization::{CSTR_EQUAL, CompareStringOrdinal};

pub fn same_exe(a: &Path, b: &Path) -> bool {
    if a == b || a.as_os_str().eq_ignore_ascii_case(b.as_os_str()) {
        return true;
    }
    if a.as_os_str().as_encoded_bytes().is_ascii() && b.as_os_str().as_encoded_bytes().is_ascii() {
        return false;
    }
    let a: Vec<_> = a.as_os_str().encode_wide().collect();
    let b: Vec<_> = b.as_os_str().encode_wide().collect();
    // SAFETY: exact UTF-16 lengths, including paths not representable as UTF-8.
    unsafe {
        CompareStringOrdinal(a.as_ptr(), a.len() as i32, b.as_ptr(), b.len() as i32, 1)
            == CSTR_EQUAL
    }
}

// A bare executable name is an explicit, directory-independent selector.
// All other accepted selectors are absolute paths. Never match a suffix.
pub fn is_name(path: &Path) -> bool {
    path.file_name() == Some(path.as_os_str())
        && path
            .extension()
            .is_some_and(|s| s.eq_ignore_ascii_case("exe"))
        && path.to_str().is_some_and(|s| {
            !s.starts_with(' ')
                && !s.contains(['<', '>', ':', '"', '/', '\\', '|', '?', '*'])
                && !s.chars().any(char::is_control)
                && s.encode_utf16().count() <= 255
        })
}
pub fn matches_exe(rule: &Path, image: &Path) -> bool {
    if rule.is_absolute() {
        return same_exe(rule, image);
    }
    is_name(rule)
        && image
            .file_name()
            .is_some_and(|s| same_exe(rule, Path::new(s)))
}
pub fn overlap(a: &Path, b: &Path) -> bool {
    matches_exe(a, b) || matches_exe(b, a)
}

#[derive(Default, Debug)]
pub(crate) struct Meter {
    pub rx: AtomicU64,
    pub tx: AtomicU64,
}
#[derive(Default, Debug)]
pub(crate) struct Grant {
    // All filter revisions in one activation share the TCP lifetime and meter.
    revoked: Arc<AtomicBool>,
    udp_obsolete: AtomicBool,
    filter: AddressFilter,
    pub meter: Arc<Meter>,
}
impl Grant {
    pub fn valid(&self) -> bool {
        !self.revoked.load(Ordering::Acquire)
    }
    pub(super) fn valid_udp(&self) -> bool {
        self.valid() && !self.udp_obsolete.load(Ordering::Acquire)
    }
    pub fn received(&self, n: usize) {
        self.meter.rx.fetch_add(n as u64, Ordering::Relaxed);
    }
    pub fn sent(&self, n: usize) {
        self.meter.tx.fetch_add(n as u64, Ordering::Relaxed);
    }
}
#[derive(Clone, Debug, Default, serde::Serialize, serde::Deserialize)]
pub struct Traffic {
    pub path: PathBuf,
    pub rx: u64,
    pub tx: u64,
}
#[derive(Clone, Debug, Default, serde::Serialize, serde::Deserialize)]
pub struct Snapshot {
    pub apps: Vec<Traffic>,
    pub unknown: u64,
    pub blocked: u64,
    pub errors: u64,
}
pub struct Rules {
    apps: RwLock<Vec<(PathBuf, Arc<Grant>)>>,
    pub(super) epoch: AtomicU64,
    pub mode: Mode,
    pub server: SocketAddr,
    pub(super) local_proxy: bool,
    pub(super) auth: Option<crate::socks::Credentials>,
    active: AtomicBool,
    pub(super) client: Option<Arc<super::account::Client>>,
}
impl Rules {
    pub fn new(paths: Vec<PathBuf>, mode: Mode, server: SocketAddr) -> io::Result<Arc<Self>> {
        Self::with_auth(
            paths.into_iter().map(AppRule::from).collect(),
            mode,
            server,
            None,
        )
    }
    pub fn with_auth(
        rules: Vec<AppRule>,
        mode: Mode,
        server: SocketAddr,
        auth: Option<crate::socks::Credentials>,
    ) -> io::Result<Arc<Self>> {
        crate::proxy::validate(server)?;
        // A proxy on this PC may also listen on its LAN address. Check once
        // per ruleset, without sending any packets or binding the proxy port.
        let local_proxy =
            server.ip().is_loopback() || UdpSocket::bind(SocketAddr::new(server.ip(), 0)).is_ok();
        let mut apps = Vec::<(PathBuf, Arc<Grant>)>::new();
        let own = std::env::current_exe()?;
        for AppRule { path, filter } in rules {
            filter.validate()?;
            let path = if is_name(&path) {
                path
            } else if !path.is_absolute()
                || path
                    .extension()
                    .is_none_or(|s| !s.eq_ignore_ascii_case("exe"))
                || !path.is_file()
            {
                return Err(io::Error::other(format!(
                    "expected an absolute path to an existing .exe: {}",
                    path.display()
                )));
            } else {
                std::path::absolute(path)?
            };
            if matches_exe(&path, &own) {
                return Err(io::Error::other("cannot proxy easyproxy itself"));
            }
            if let Some((existing, grant)) = apps.iter().find(|(a, _)| overlap(a, &path)) {
                if !same_exe(existing, &path) || grant.filter != filter {
                    return Err(io::Error::other("name and path rules overlap"));
                }
            } else {
                apps.push((
                    path,
                    Arc::new(Grant {
                        filter,
                        ..Grant::default()
                    }),
                ));
            }
        }
        if apps.is_empty() {
            return Err(io::Error::other("no applications selected"));
        }
        Ok(Arc::new(Self {
            apps: RwLock::new(apps),
            epoch: AtomicU64::new(0),
            mode,
            server,
            local_proxy,
            auth,
            active: AtomicBool::new(false),
            client: None,
        }))
    }
    pub fn for_client(
        mut self: Arc<Self>,
        client: Arc<super::account::Client>,
    ) -> io::Result<Arc<Self>> {
        if self.selects(&client.image) {
            return Err(io::Error::other("cannot proxy easyproxy itself"));
        }
        Arc::get_mut(&mut self)
            .ok_or_else(|| io::Error::other("rules already active"))?
            .client = Some(client);
        Ok(self)
    }
    pub(super) fn selects(&self, path: &Path) -> bool {
        self.grant(path).is_some()
    }
    pub(super) fn grant_for(
        &self,
        path: &Path,
        destination: std::net::IpAddr,
    ) -> Option<Arc<Grant>> {
        self.grant(path).filter(|g| g.filter.proxies(destination))
    }
    pub(super) fn grant(&self, path: &Path) -> Option<Arc<Grant>> {
        self.apps
            .read()
            .unwrap()
            .iter()
            .find(|(p, g)| g.valid() && matches_exe(p, path))
            .map(|(_, g)| g.clone())
    }
    // A grant belongs to one activation. A removed application retains only
    // its totals. Re-enabling it must never revive old sockets.
    fn apply(&self, next: &Rules) {
        let fresh = next.apps.read().unwrap();
        let mut current = self.apps.write().unwrap();
        for (path, g) in current.iter_mut() {
            let Some((_, replacement)) = fresh.iter().find(|(p, _)| same_exe(path, p)) else {
                g.revoked.store(true, Ordering::Release);
                continue;
            };
            if !g.valid() || g.filter != replacement.filter {
                // Invalidate queued UDP sends and late replies too. Existing
                // TCP streams retain their route until the app is disabled.
                g.udp_obsolete.store(true, Ordering::Release);
                *g = Arc::new(Grant {
                    meter: g.meter.clone(),
                    revoked: if g.valid() {
                        g.revoked.clone()
                    } else {
                        Arc::default()
                    },
                    filter: replacement.filter.clone(),
                    ..Grant::default()
                });
            }
        }
        for (path, grant) in fresh.iter() {
            if !current.iter().any(|(p, _)| same_exe(path, p)) {
                current.push((path.clone(), grant.clone()));
            }
        }
        self.epoch.fetch_add(1, Ordering::Release);
    }
    fn traffic(&self) -> Vec<Traffic> {
        self.apps
            .read()
            .unwrap()
            .iter()
            .map(|(p, g)| Traffic {
                path: p.clone(),
                rx: g.meter.rx.load(Ordering::Relaxed),
                tx: g.meter.tx.load(Ordering::Relaxed),
            })
            .collect()
    }
    pub(super) fn activate(&self) {
        self.active.store(true, Ordering::Release);
    }
    pub(super) fn active(&self) -> bool {
        self.active.load(Ordering::Acquire)
    }
}

fn read_paths(input: &str) -> impl Iterator<Item = PathBuf> + '_ {
    input
        .trim_start_matches('\u{feff}')
        .lines()
        .map(str::trim)
        .filter(|s| !s.is_empty() && !s.starts_with('#'))
        .map(PathBuf::from)
}

pub struct Options {
    rules: Arc<Rules>,
    duration: Duration,
}
impl Options {
    pub fn parse(args: &[String]) -> io::Result<Self> {
        let mode = match args.first().map(String::as_str) {
            Some("socks5") => Mode::Socks5,
            Some("http") => Mode::Http,
            _ => return Err(io::Error::other("route requires socks5 or http")),
        };
        let mut server = None;
        let mut seconds = None;
        let mut apps = vec![];
        let mut args = args[1..].iter();
        while let Some(arg) = args.next() {
            let mut value = || {
                args.next()
                    .ok_or_else(|| io::Error::other(format!("missing value for {arg}")))
            };
            match arg.as_str() {
                "--proxy" if server.is_none() => server = Some(value()?.as_str()),
                "--seconds" if seconds.is_none() => seconds = Some(value()?.as_str()),
                "--apps" => {
                    let file = value()?;
                    let text = fs::read_to_string(file)
                        .map_err(|e| io::Error::other(format!("{file}: {e}")))?;
                    apps.extend(read_paths(&text));
                }
                s if s.starts_with('-') => {
                    return Err(io::Error::other(format!("unknown or repeated option: {s}")));
                }
                _ => apps.push(PathBuf::from(arg)),
            }
        }
        let seconds = seconds
            .unwrap_or("60")
            .parse::<u64>()
            .map_err(io::Error::other)?;
        if !(1..=3600).contains(&seconds) {
            return Err(io::Error::other("duration must be 1..=3600 seconds"));
        }
        let server = server
            .unwrap_or(mode.default_server())
            .parse::<crate::proxy::Endpoint>()?
            .select()?;
        Ok(Self {
            rules: Rules::new(apps, mode, server)?,
            duration: Duration::from_secs(seconds),
        })
    }
    pub fn run(self) -> io::Result<()> {
        let rules = self.rules;
        println!(
            "Proxy {:?} {} for {}s. Selected applications:",
            rules.mode,
            rules.server,
            self.duration.as_secs()
        );
        for (path, _) in rules.apps.read().unwrap().iter() {
            println!("  {}", path.display());
        }
        if rules.mode == Mode::Http {
            eprintln!(
                "WARNING: HTTP CONNECT only supports TCP. Selected UDP will be blocked (including voice and QUIC)."
            );
        }
        println!(
            "Existing TCP connections, unknown owners and unsupported packets use the normal route."
        );
        let relay = Relay::start(rules, None)?;
        println!("TCP + UDP rules active");
        let done = wait(self.duration, || relay.tcp.running() && relay.udp.running());
        let (tcp, udp) = relay.finish()?;
        println!("TCP {}\nUDP {}", tcp.summary(), udp.summary());
        if !done {
            return Err(io::Error::other("WinDivert receiver exited early"));
        }
        if !tcp.clean() || !udp.clean() {
            return Err(io::Error::other("routing ended with warnings"));
        }
        Ok(())
    }
}

pub(super) fn wait(duration: Duration, running: impl Fn() -> bool) -> bool {
    let start = Instant::now();
    while start.elapsed() < duration {
        if !running() {
            return false;
        }
        thread::sleep(
            duration
                .saturating_sub(start.elapsed())
                .min(Duration::from_millis(100)),
        );
    }
    true
}

pub struct TestScope<'a> {
    pub tcp_ports: &'a [u16],
    pub dest: SocketAddr,
    pub tcp_audit: tcp::Audit,
    pub udp_ports: &'a [u16],
    pub udp_audit: udp::Audit,
}

pub struct Relay {
    rules: Arc<Rules>,
    tcp: tcp::Relay,
    udp: udp::Relay,
}
impl Relay {
    pub fn start(rules: Arc<Rules>, scope: Option<TestScope<'_>>) -> io::Result<Self> {
        let tcp_test = scope
            .as_ref()
            .map(|s| (s.tcp_ports, s.dest, s.tcp_audit.clone()));
        let udp_test = scope.map(|s| (s.udp_ports, s.udp_audit));
        // Start in pass-through mode. A failed second open drops the first
        // listener before either can select an application.
        let udp = udp::Relay::prepare(rules.clone(), udp_test, true)?;
        let tcp = tcp::Relay::prepare(rules.clone(), tcp_test)?;
        if !tcp.running() || !udp.running() {
            return Err(io::Error::other("could not start both receivers"));
        }
        rules.activate();
        Ok(Self { rules, tcp, udp })
    }
    pub fn update(&self, paths: Vec<PathBuf>) -> io::Result<()> {
        self.update_rules(paths.into_iter().map(AppRule::from).collect())
    }
    pub fn update_rules(&self, rules: Vec<AppRule>) -> io::Result<()> {
        let build = || Rules::with_auth(rules, self.rules.mode, self.rules.server, None);
        let next = if let Some(c) = &self.rules.client {
            c.as_user(build)?.for_client(c.clone())?
        } else {
            build()?
        };
        identity::check_target(&next)?;
        self.rules.apply(&next);
        Ok(())
    }
    pub fn snapshot(&self) -> io::Result<Snapshot> {
        if !self.tcp.running() || !self.udp.running() {
            return Err(io::Error::other("WinDivert receiver exited early"));
        }
        Ok(Self::totals(
            &self.rules,
            self.tcp.stats(),
            self.udp.stats(),
        ))
    }
    fn totals(rules: &Rules, tcp: &tcp::Stats, udp: &udp::Counters) -> Snapshot {
        let (tu, te) = tcp.health();
        let (uu, ue, blocked) = udp.health();
        Snapshot {
            apps: rules.traffic(),
            unknown: tu + uu,
            errors: te + ue,
            blocked,
        }
    }

    pub fn finish_snapshot(self) -> io::Result<Snapshot> {
        let rules = self.rules.clone();
        let (tcp, udp) = self.finish()?;
        Ok(Self::totals(&rules, &tcp, &udp))
    }

    pub fn finish(mut self) -> io::Result<(Arc<tcp::Stats>, Arc<udp::Counters>)> {
        // Stop both captures before waiting for any CONNECT/ASSOCIATE workers.
        let a = self.tcp.stop();
        let b = self.udp.stop();
        let tcp = self.tcp.finish();
        let udp = self.udp.finish();
        a?;
        b?;
        Ok((tcp?, udp?))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn combine_file_and_explicit_paths_without_duplicates() -> io::Result<()> {
        let system = PathBuf::from(std::env::var_os("SystemRoot").unwrap()).join("System32");
        let first = system.join("cmd.exe");
        let second = system
            .join("WindowsPowerShell")
            .join("v1.0")
            .join("powershell.exe");
        let list = std::env::temp_dir().join(format!("easyproxy-apps-{}.txt", std::process::id()));
        {
            use std::io::Write;
            let mut file = fs::File::create_new(&list)?;
            writeln!(
                file,
                "\u{feff}# selected\r\n{}\r\n{}",
                first.display(),
                first.display()
            )?;
        }
        let result = Options::parse(&[
            "socks5".into(),
            "--apps".into(),
            list.display().to_string(),
            second.display().to_string(),
            "--seconds".into(),
            "75".into(),
            "--proxy".into(),
            "[::1]:12000".into(),
        ]);
        fs::remove_file(list)?;
        let opts = result?;
        assert_eq!(opts.rules.apps.read().unwrap().len(), 2);
        assert!(opts.rules.selects(&first) && opts.rules.selects(&second));
        assert_eq!(opts.duration, Duration::from_secs(75));
        assert_eq!(opts.rules.server, "[::1]:12000".parse().unwrap());
        assert_eq!(opts.rules.mode, Mode::Socks5);
        let http = Options::parse(&["http".into(), first.display().to_string()])?;
        assert_eq!(http.rules.server, "127.0.0.1:10809".parse().unwrap());
        assert_eq!(http.duration, Duration::from_secs(60));
        for invalid in [
            vec!["socks5"],
            vec!["socks5", "--apps"],
            vec!["http", "--seconds", "0"],
            vec!["socks5", "--proxy", "bad"],
        ] {
            assert!(
                Options::parse(&invalid.into_iter().map(String::from).collect::<Vec<_>>()).is_err()
            );
        }
        Ok(())
    }

    #[test]
    fn list_file_supports_windows_lines_comments_and_spaces() {
        let text = "\u{feff}# apps\r\n  C:\\Program Files\\app.exe \r\n\r\nD:\\two.exe\n";
        let paths = read_paths(text).collect::<Vec<_>>();
        assert_eq!(
            paths,
            [
                PathBuf::from(r"C:\Program Files\app.exe"),
                PathBuf::from(r"D:\two.exe")
            ]
        );
        assert!(same_exe(
            Path::new(r"C:\Тест\App.exe"),
            Path::new(r"c:\тест\APP.EXE")
        ));
        assert!(!same_exe(
            Path::new(r"C:\A\app.exe"),
            Path::new(r"C:\B\app.exe")
        ));
    }
    #[test]
    fn validate_complete_list_before_activation() -> io::Result<()> {
        let app = std::env::current_exe()?.with_file_name("missing.exe");
        let system = PathBuf::from(std::env::var_os("SystemRoot").unwrap())
            .join("System32")
            .join("cmd.exe");
        let server = Mode::Socks5.default_server().parse().unwrap();
        assert!(Rules::new(vec![system.clone(), app], Mode::Socks5, server).is_err());
        assert!(Rules::new(vec![std::env::current_exe()?], Mode::Socks5, server).is_err());
        assert!(Rules::new(vec![], Mode::Socks5, server).is_err());
        for address in ["192.0.2.1:8080", "[2001:db8::1]:1080"] {
            let remote = Rules::new(vec![system.clone()], Mode::Socks5, address.parse().unwrap())?;
            assert!(!remote.local_proxy);
            identity::check_target(&remote)?;
        }
        for address in ["0.0.0.0:80", "[::]:1080", "224.1.1.1:1080", "192.0.2.1:0"] {
            assert!(
                Rules::new(vec![system.clone()], Mode::Http, address.parse().unwrap()).is_err()
            );
        }
        let rule = Rules::new(vec![system.clone(), system.clone()], Mode::Socks5, server)?;
        assert_eq!(rule.apps.read().unwrap().len(), 1);
        assert!(rule.selects(&system));
        assert!(!rule.active());
        rule.activate();
        assert!(rule.active());
        Ok(())
    }

    #[test]
    fn filter_edits_preserve_tcp_and_meters_and_expire_only_changed_udp_grants() -> io::Result<()> {
        let a = AppRule::from(PathBuf::from("a.exe"));
        let b = AppRule::from(PathBuf::from("b.exe"));
        let server = "127.0.0.1:10808".parse().unwrap();
        let build = |rules| Rules::with_auth(rules, Mode::Http, server, None);
        let live = build(vec![a.clone(), b.clone()])?;
        let ip = "192.168.1.1".parse().unwrap();
        let original = live.grant_for(&a.path, ip).unwrap();
        let other = live.grant_for(&b.path, ip).unwrap();
        original.sent(25);
        let mut changed = a.clone();
        changed.filter.bypass_private = true;
        assert!(build(vec![a.clone(), changed.clone()]).is_err());
        let revision = build(vec![changed.clone(), b.clone()])?;
        live.apply(&revision);
        assert!(original.valid() && !original.valid_udp());
        assert!(live.selects(&a.path) && live.grant_for(&a.path, ip).is_none());
        assert!(other.valid_udp() && Arc::ptr_eq(&other, &live.grant_for(&b.path, ip).unwrap()));
        let updated = live
            .grant_for(&a.path, "192.0.2.3".parse().unwrap())
            .unwrap();
        original.sent(2);
        updated.sent(5);
        assert_eq!(live.traffic()[0].tx, 32);
        let without_a = build(vec![b])?;
        live.apply(&without_a);
        assert!(!original.valid() && !updated.valid());
        let restored = build(vec![a])?;
        live.apply(&restored);
        assert!(live.grant_for(&changed.path, ip).unwrap().valid_udp());
        assert!(!original.valid() && !updated.valid_udp());
        Ok(())
    }

    #[test]
    fn list_edits_preserve_unaffected_flows_and_never_revive_revoked_grants() -> io::Result<()> {
        let dir = PathBuf::from(std::env::var_os("SystemRoot").unwrap()).join("System32");
        let (a, b) = (dir.join("cmd.exe"), dir.join("notepad.exe"));
        let rules = |paths| {
            Rules::new(
                paths,
                Mode::Socks5,
                Mode::Socks5.default_server().parse().unwrap(),
            )
        };
        let active = rules(vec![a.clone(), b.clone()])?;
        let first = active.grant(&a).unwrap();
        let other = active.grant(&b).unwrap();
        first.received(500);
        first.sent(300);
        let reduced = rules(vec![b.clone()])?;
        active.apply(&reduced);
        assert!(active.grant(&a).is_none());
        assert!(!first.valid());
        assert!(Arc::ptr_eq(&other, &active.grant(&b).unwrap()));
        let restored = rules(vec![a.clone(), b.clone()])?;
        active.apply(&restored);
        let fresh = active.grant(&a).unwrap();
        assert!(fresh.valid() && !first.valid());
        assert!(Arc::ptr_eq(&other, &active.grant(&b).unwrap()));
        fresh.received(7);
        let stats = active.traffic();
        assert_eq!((stats[0].rx, stats[0].tx), (507, 300));
        assert_eq!(stats.len(), 2);
        Ok(())
    }

    #[test]
    fn name_only_matches_across_versions_and_never_partially() -> io::Result<()> {
        let mode = Mode::Socks5;
        let server = mode.default_server().parse().unwrap();
        let rules = Rules::new(vec!["Discord.exe".into()], mode, server)?;
        let a = rules.grant(Path::new(r"C:\v1\discord.EXE")).unwrap();
        let b = rules.grant(Path::new(r"D:\v2\Discord.exe")).unwrap();
        assert!(Arc::ptr_eq(&a, &b));
        assert!(!rules.selects(Path::new(r"C:\v1\mydiscord.exe")));
        for bad in [
            "sub/app.exe",
            r"..\app.exe",
            "*.exe",
            "a:b.exe",
            "app.exe/",
            "app.dll",
            "a?.exe",
            ".exe",
        ] {
            assert!(Rules::new(vec![bad.into()], mode, server).is_err());
        }
        let cmd = PathBuf::from(std::env::var_os("SystemRoot").unwrap()).join("System32/cmd.exe");
        assert!(Rules::new(vec!["cmd.exe".into(), cmd], mode, server).is_err());
        let own = std::env::current_exe()?.file_name().unwrap().into();
        assert!(Rules::new(vec![own], mode, server).is_err());
        Ok(())
    }
}
