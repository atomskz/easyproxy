use super::ipc::vault::Locked;
use easyproxy::{
    divert::route::{is_name, same_exe},
    filter::{AddressFilter, AppRule},
    proxy::Endpoint,
    tunnel::Mode,
};
use serde::{Deserialize, Serialize};
use std::{
    env, fs,
    io::{self, Write},
    net::SocketAddr,
    path::{Path, PathBuf},
};

#[derive(Clone, Serialize, Deserialize)]
pub struct Item {
    pub path: PathBuf,
    pub enabled: bool,
    #[serde(default, skip_serializing_if = "AddressFilter::is_default")]
    pub filter: AddressFilter,
}
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct Preferences {
    pub english: bool,
    pub dark: Option<bool>,
    pub scale: u16,
    pub startup: bool,
    pub start_in_tray: bool,
    pub start_active: bool,
}
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum Launch {
    Skip,
    Idle,
    Active,
}
impl Preferences {
    pub fn launch_in_tray(&self, at_sign_in: bool) -> bool {
        at_sign_in && self.startup && self.start_in_tray
    }

    pub fn launch(&self, at_sign_in: bool) -> Launch {
        if !at_sign_in {
            return Launch::Idle;
        }
        if !self.startup {
            Launch::Skip
        } else if self.start_active {
            Launch::Active
        } else {
            Launch::Idle
        }
    }
}
impl Default for Preferences {
    fn default() -> Self {
        Self {
            english: true,
            dark: None,
            scale: 100,
            startup: false,
            start_in_tray: false,
            start_active: false,
        }
    }
}
#[derive(Clone, Serialize, Deserialize)]
pub struct Config {
    pub version: u8,
    pub mode: Mode,
    #[serde(alias = "ipv6", deserialize_with = "read_host")]
    pub host: String,
    pub port: String,
    #[serde(default)]
    alternate_port: Option<String>,
    pub apps: Vec<Item>,
    #[serde(default)]
    pub prefs: Preferences,
    #[serde(default)]
    pub logins: Vec<Locked>,
}
impl Default for Config {
    fn default() -> Self {
        Self {
            version: 1,
            mode: Mode::Socks5,
            host: "127.0.0.1".into(),
            port: "10808".into(),
            alternate_port: None,
            apps: vec![],
            prefs: Preferences::default(),
            logins: vec![],
        }
    }
}
// Previous profiles stored the loopback address as an IPv6 toggle.
fn read_host<'de, D: serde::Deserializer<'de>>(deserializer: D) -> Result<String, D::Error> {
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Host {
        Name(String),
        Legacy(bool),
    }
    Host::deserialize(deserializer).map(|value| match value {
        Host::Name(host) => host,
        Host::Legacy(true) => "::1".into(),
        Host::Legacy(false) => "127.0.0.1".into(),
    })
}
pub(super) fn profile_dir() -> io::Result<PathBuf> {
    let root =
        env::var_os("LOCALAPPDATA").ok_or_else(|| io::Error::other("Не найден профиль Windows"))?;
    Ok(PathBuf::from(root).join("easyproxy"))
}
fn file() -> io::Result<PathBuf> {
    Ok(profile_dir()?.join("settings.json"))
}
impl Config {
    pub fn load() -> io::Result<Self> {
        match fs::read(file()?) {
            Ok(bytes) => {
                let saved: Self = serde_json::from_slice(&bytes)?;
                if saved.version != 1 {
                    return Err(io::Error::other("Несовместимая версия настроек"));
                }
                Ok(saved)
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                let mut config = Self::default();
                let apps = env::current_exe()?.with_file_name("../../apps.txt");
                if let Ok(input) = fs::read_to_string(apps) {
                    for s in input
                        .trim_start_matches('\u{feff}')
                        .lines()
                        .map(str::trim)
                        .filter(|s| !s.is_empty() && !s.starts_with('#'))
                    {
                        let path = PathBuf::from(s);
                        if !config.contains(&path) && (path.is_absolute() || is_name(&path)) {
                            config.apps.push(Item {
                                enabled: is_name(&path) || path.is_file(),
                                path,
                                filter: AddressFilter::default(),
                            });
                        }
                    }
                }
                Ok(config)
            }
            Err(e) => Err(e),
        }
    }
    pub fn save(&self) -> io::Result<()> {
        let dest = file()?;
        fs::create_dir_all(dest.parent().unwrap())?;
        let temp = dest.with_extension(format!("{}.tmp", std::process::id()));
        let mut file = fs::File::create(&temp)?;
        file.write_all(&serde_json::to_vec_pretty(self)?)?;
        file.sync_all()?;
        drop(file);
        fs::rename(temp, dest)
    }
    pub fn select_mode(&mut self, mode: Mode) {
        if self.mode == mode {
            return;
        }
        let port = self
            .alternate_port
            .take()
            .unwrap_or_else(|| mode.default_server().rsplit(':').next().unwrap().into());
        self.alternate_port = Some(std::mem::replace(&mut self.port, port));
        self.mode = mode;
    }
    pub fn server(&self) -> Result<Endpoint, String> {
        let port = self
            .port
            .trim()
            .parse::<u16>()
            .ok()
            .filter(|n| *n > 0)
            .ok_or("Порт должен быть от 1 до 65535")?;
        Endpoint::new(&self.host, port).map_err(|e| e.to_string())
    }
    pub fn login(&self) -> Option<&Locked> {
        let server = self.server().ok()?.to_string();
        self.logins
            .iter()
            .find(|a| a.server == server && a.mode == self.mode)
    }
    // Keep saved credentials bound to the configured name. Only the encrypted
    // session copy passed to the worker is bound to the selected numeric IP.
    pub fn session_login(&self, server: SocketAddr) -> io::Result<Option<Locked>> {
        let Some(login) = self.login() else {
            return Ok(None);
        };
        let endpoint = self.server().map_err(io::Error::other)?;
        if let Endpoint::Ip(ip) = endpoint {
            if ip != server {
                return Err(io::Error::other("proxy credentials do not match endpoint"));
            }
            return Ok(Some(login.clone()));
        }
        let credentials = login.open(self.mode, endpoint)?;
        Locked::seal(&credentials, self.mode, server).map(Some)
    }
    pub fn enabled(&self) -> Vec<AppRule> {
        self.apps
            .iter()
            .filter(|a| a.enabled)
            .map(|a| AppRule {
                path: a.path.clone(),
                filter: a.filter.clone(),
            })
            .collect()
    }
    pub fn contains(&self, path: &Path) -> bool {
        self.apps.iter().any(|a| same_exe(&a.path, path))
    }
}

pub fn probe(mode: Mode, endpoint: Endpoint, locked: Option<Locked>) -> Result<String, String> {
    use easyproxy::{socks::Association, tunnel};
    let auth = locked
        .map(|a| a.open(mode, &endpoint))
        .transpose()
        .map_err(|e| e.to_string())?;
    let mut stream =
        tunnel::dial_endpoint(&endpoint).map_err(|e| format!("Прокси недоступен. {e}"))?;
    let server = stream.peer_addr().map_err(|e| e.to_string())?;
    // A remote proxy cannot reach a listener on the client's loopback.
    // Only the explicit Check button requests this external CONNECT.
    let local;
    let dest = if server.ip().is_loopback() {
        local = std::net::TcpListener::bind(SocketAddr::new(server.ip(), 0))
            .map_err(|e| e.to_string())?;
        local.local_addr().map_err(|e| e.to_string())?
    } else {
        SocketAddr::from(([1, 1, 1, 1], 443))
    };
    let tcp = tunnel::establish_with(&mut stream, mode, dest, auth.as_ref())
        .map_err(|e| format!("CONNECT · {e}"));
    drop(stream);
    if mode == Mode::Http {
        tcp?;
        return Ok("TCP CONNECT принят  ·  UDP через прокси блокируется".into());
    }
    let udp = Association::open_with(server, auth.as_ref());
    match (tcp, udp) {
        (Ok(_), Ok(_)) => Ok("TCP CONNECT и UDP ASSOCIATE приняты".into()),
        (Err(e), Ok(_)) => Err(format!("UDP разрешён. {e}")),
        (Ok(_), Err(e)) => Err(format!("TCP принят. UDP · {e}")),
        (Err(e), Err(_)) => Err(e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn old_items_route_all_and_disabled_items_retain_filters() -> io::Result<()> {
        let apps = serde_json::from_str(
            r#"[{"path":"first.exe","enabled":true},{"path":"second.exe","enabled":false}]"#,
        )?;
        let mut profile = Config {
            apps,
            ..Default::default()
        };
        assert!(profile.enabled()[0].filter.is_default());
        let filter = &mut profile.apps[1].filter;
        filter.bypass_private = true;
        filter.mode = easyproxy::filter::FilterMode::Include;
        filter.addresses.push("2001:db8:1::/48".parse().unwrap());
        let saved = serde_json::to_value(&profile)?;
        assert!(saved["apps"][0].get("filter").is_none());
        assert_eq!(
            saved["apps"][1]["filter"]["addresses"][0],
            "2001:db8:1::/48"
        );
        let mut restored: Config = serde_json::from_value(saved)?;
        assert_eq!(restored.enabled().len(), 1);
        restored.apps[1].enabled = true;
        let rules = restored.enabled();
        assert_eq!(rules[1].filter, profile.apps[1].filter);
        assert!(!rules[1].filter.proxies("192.0.2.1".parse().unwrap()));
        assert!(rules[0].filter.proxies("192.0.2.1".parse().unwrap()));
        Ok(())
    }

    #[test]
    fn legacy_loopback_profiles_migrate_without_changing_login_keys() -> io::Result<()> {
        for (ipv6, host, key) in [
            (false, "127.0.0.1", "127.0.0.1:10808"),
            (true, "::1", "[::1]:10808"),
        ] {
            let old = serde_json::json!({
                "version": 1, "mode":"Socks5", "ipv6":ipv6, "port":"10808", "apps":[],
                "logins":[{"mode":"Socks5", "server":key, "ciphertext":[1,2,3]}],
            });
            let config: Config = serde_json::from_value(old)?;
            assert_eq!(config.login().unwrap().server, key);
            let saved = serde_json::to_value(config)?;
            assert!(saved.get("ipv6").is_none());
            assert_eq!(saved["host"], host);
        }
        Ok(())
    }

    #[test]
    fn hostname_login_is_bound_to_the_name_and_only_rekeyed_for_the_session() -> io::Result<()> {
        let mut config = Config {
            host: "Proxy.Example.org".into(),
            ..Config::default()
        };
        let auth = easyproxy::socks::Credentials {
            username: "test-user".into(),
            password: "example-secret".into(),
        };
        let endpoint = config.server().unwrap();
        config
            .logins
            .push(Locked::seal(&auth, config.mode, &endpoint)?);
        let json = serde_json::to_string(&config)?;
        assert!(!json.contains(&auth.password));
        let mut config: Config = serde_json::from_str(&json)?;
        config.host.make_ascii_lowercase();
        let ip = "192.0.2.1:10808".parse().unwrap();
        let session = config.session_login(ip)?.unwrap();
        assert!(session.open(config.mode, ip)?.password == auth.password);
        assert!(session.open(config.mode, &endpoint).is_err());
        assert_eq!(config.login().unwrap().server, endpoint.to_string());
        config.mode = Mode::Http;
        assert!(config.login().is_none());
        config.mode = Mode::Socks5;
        config.port = "10809".into();
        assert!(config.login().is_none());
        config.port = "10808".into();
        for other in ["other.example.org", "192.0.2.1"] {
            config.host = other.into();
            assert!(config.login().is_none());
        }
        Ok(())
    }

    #[test]
    #[ignore = "requires a non-loopback IPv4 interface"]
    fn non_loopback_connect_and_udp_round_trip() -> io::Result<()> {
        use easyproxy::socks::Association;
        use std::{
            io::Read,
            net::{TcpListener, UdpSocket},
            thread,
            time::Duration,
        };

        // Select the interface without sending a datagram. Both endpoints
        // run on this machine and the mock never forwards a CONNECT request.
        let route = UdpSocket::bind("0.0.0.0:0")?;
        route.connect("192.0.2.1:9")?;
        let ip = route.local_addr()?.ip();
        assert!(!ip.is_loopback());
        let proxy = TcpListener::bind((ip, 0))?;
        let server = proxy.local_addr()?;
        let udp = UdpSocket::bind((ip, 0))?;
        let timeout = Some(Duration::from_secs(5));
        udp.set_read_timeout(timeout)?;
        let mock = thread::spawn(move || -> io::Result<()> {
            let accept = || -> io::Result<_> {
                let (stream, peer) = proxy.accept()?;
                assert_eq!(peer.ip(), ip);
                stream.set_read_timeout(timeout)?;
                Ok(stream)
            };
            let mut http = accept()?;
            let expected = b"CONNECT 1.1.1.1:443 HTTP/1.1\r\nHost: 1.1.1.1:443\r\n\r\n";
            let mut header = vec![0; expected.len()];
            http.read_exact(&mut header)?;
            assert_eq!(header, expected);
            http.write_all(b"HTTP/1.1 200 OK\r\n\r\n")?;
            for (command, echo) in [(1, false), (3, false), (3, true)] {
                let mut stream = accept()?;
                let mut hello = [0; 3];
                stream.read_exact(&mut hello)?;
                assert_eq!(hello, [5, 1, 0]);
                stream.write_all(&[5, 0])?;
                let mut request = [0; 10];
                stream.read_exact(&mut request)?;
                if command == 1 {
                    assert_eq!(request, [5, 1, 0, 1, 1, 1, 1, 1, 1, 187]);
                } else {
                    assert_eq!(request, [5, 3, 0, 1, 0, 0, 0, 0, 0, 0]);
                }
                let [hi, lo] = udp.local_addr()?.port().to_be_bytes();
                stream.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, hi, lo])?;
                if echo {
                    let mut packet = [0; 128];
                    let (len, peer) = udp.recv_from(&mut packet)?;
                    assert_eq!(peer.ip(), ip);
                    assert_eq!(
                        &packet[..len],
                        b"\x00\x00\x00\x01\xc0\x00\x02\x02\x23\x28ping"
                    );
                    udp.send_to(&packet[..len], peer)?;
                    assert_eq!(stream.read(&mut [0])?, 0);
                }
            }
            Ok(())
        });
        for mode in [Mode::Http, Mode::Socks5] {
            probe(mode, Endpoint::Ip(server), None).map_err(io::Error::other)?;
        }
        let assoc = Association::open(server)?;
        assoc.request("192.0.2.2:9000".parse().unwrap(), b"ping", |body| {
            body == b"ping"
        })?;
        drop(assoc);
        mock.join().unwrap()
    }

    #[test]
    fn english_is_the_default_and_saved_language_takes_precedence() {
        assert!(Config::default().prefs.english);
        assert!(serde_json::from_str::<Preferences>("{}").unwrap().english);
        for english in [false, true] {
            let prefs = Preferences {
                english,
                ..Default::default()
            };
            let data = serde_json::to_vec(&prefs).unwrap();
            assert_eq!(
                serde_json::from_slice::<Preferences>(&data)
                    .unwrap()
                    .english,
                english
            );
        }
    }

    #[test]
    fn settings_remember_ports_and_disabled_rules() {
        let mut c = Config {
            port: "9999".into(),
            apps: vec![Item {
                path: PathBuf::from(r"C:\Игры\A.exe"),
                enabled: false,
                filter: AddressFilter::default(),
            }],
            ..Config::default()
        };
        c.select_mode(Mode::Http);
        assert_eq!(c.server().unwrap(), "127.0.0.1:10809".parse().unwrap());
        c.host = "::1".into();
        c.port = "8888".into();
        let mut restored: Config =
            serde_json::from_slice(&serde_json::to_vec(&c).unwrap()).unwrap();
        assert!(restored.enabled().is_empty());
        assert!(restored.contains(Path::new(r"c:\игры\a.exe")));
        restored.select_mode(Mode::Socks5);
        assert_eq!(restored.server().unwrap(), "[::1]:9999".parse().unwrap());
        restored.select_mode(Mode::Http);
        assert_eq!(restored.port, "8888");
        for bad in ["0", "65536", "", "xyz"] {
            restored.port = bad.into();
            assert!(restored.server().is_err());
        }
    }

    #[test]
    fn tray_start_is_opt_in_and_independent_of_routing() {
        let mut p: Preferences =
            serde_json::from_str(r#"{"startup":true,"start_active":true,"tray":true}"#).unwrap();
        assert!(!p.launch_in_tray(true));
        p.start_in_tray = true;
        for active in [false, true] {
            p.start_active = active;
            let saved: Preferences =
                serde_json::from_slice(&serde_json::to_vec(&p).unwrap()).unwrap();
            assert!(saved.launch_in_tray(true));
            assert!(!saved.launch_in_tray(false));
            assert!(serde_json::to_value(&saved).unwrap().get("tray").is_none());
            assert_eq!(
                saved.launch(true),
                if active { Launch::Active } else { Launch::Idle }
            );
            assert_eq!(saved.launch(false), Launch::Idle);
        }
        p.startup = false;
        assert!(!p.launch_in_tray(true));
        assert_eq!(p.launch(true), Launch::Skip);
    }

    #[test]
    fn old_settings_are_manual_and_only_logon_can_auto_connect() {
        let mut c:Config = serde_json::from_str(r#"{"version":1,"mode":"Socks5","port":"10808","ipv6":false,"apps":[{"path":"C:\\Old\\App.exe","enabled":true}]}"#).unwrap();
        assert!(c.prefs == Preferences::default());
        assert_eq!(c.prefs.launch(true), Launch::Skip);
        assert!(c.login().is_none());
        assert!(c.apps[0].path.is_absolute());
        c.prefs.startup = true;
        assert_eq!(c.prefs.launch(true), Launch::Idle);
        c.prefs.start_active = true;
        assert_eq!(c.prefs.launch(true), Launch::Active);
        assert_eq!(c.prefs.launch(false), Launch::Idle);
        c.prefs.startup = false;
        assert_eq!(c.prefs.launch(true), Launch::Skip);
    }
}
