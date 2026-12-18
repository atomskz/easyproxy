use super::ipc::vault::Locked;
use easyproxy::{
    divert::route::same_exe,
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
impl Item {
    pub fn enabled_rules(apps: &[Self]) -> Vec<AppRule> {
        apps.iter()
            .filter(|a| a.enabled)
            .map(|a| AppRule {
                path: a.path.clone(),
                filter: a.filter.clone(),
            })
            .collect()
    }
}
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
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
    version: u8,
    pub mode: Mode,

    pub host: String,
    pub port: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    alternate_port: Option<String>,
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    ports: std::collections::BTreeMap<Mode, String>,
    pub apps: Vec<Item>,
    pub prefs: Preferences,
    pub logins: Vec<Locked>,
}
impl Default for Config {
    fn default() -> Self {
        Self {
            version: FORMAT,
            mode: Mode::Socks5,
            host: Mode::Socks5.default_server().ip().to_string(),
            port: Mode::Socks5.default_server().port().to_string(),
            alternate_port: None,
            ports: Default::default(),
            apps: vec![],
            prefs: Preferences::default(),
            logins: vec![],
        }
    }
}
const FORMAT: u8 = 1;
pub(super) fn profile_dir() -> io::Result<PathBuf> {
    let root =
        env::var_os("LOCALAPPDATA").ok_or_else(|| io::Error::other("Не найден профиль Windows"))?;
    Ok(PathBuf::from(root).join("easyproxy"))
}
impl Config {
    pub fn load() -> io::Result<Self> {
        Self::read_from(&profile_dir()?.join("settings.json"))
    }
    fn read_from(path: &Path) -> io::Result<Self> {
        let bytes = match fs::read(path) {
            Ok(bytes) => bytes,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Self::default()),
            Err(e) => return Err(e),
        };
        let saved: Self = serde_json::from_slice(&bytes)?;
        if saved.version != FORMAT {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Unsupported settings format",
            ));
        }
        Ok(saved)
    }
    pub fn save(&self) -> io::Result<()> {
        let dir = profile_dir()?;
        fs::create_dir_all(&dir)?;
        self.write_to(&dir.join("settings.json"))
    }
    fn write_to(&self, dest: &Path) -> io::Result<()> {
        let bytes = serde_json::to_vec_pretty(self)?;
        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let temp = dest.with_extension(format!("{}-{nonce}.tmp", std::process::id()));
        let mut file = fs::File::create_new(&temp)?;
        let result = file.write_all(&bytes).and_then(|_| file.sync_all());
        drop(file);
        let result = result.and_then(|_| fs::rename(&temp, dest));
        if result.is_err() {
            let _ = fs::remove_file(temp);
        }
        result
    }
    pub fn select_mode(&mut self, mode: Mode) {
        if self.mode == mode {
            return;
        }
        // Profiles through 0.2.2 stored only the other protocol's port.
        if let Some(port) = self.alternate_port.take() {
            let other = if self.mode == Mode::Socks5 {
                Mode::Http
            } else {
                Mode::Socks5
            };
            self.ports.entry(other).or_insert(port);
        }
        let port = self
            .ports
            .remove(&mode)
            .unwrap_or_else(|| mode.default_server().port().to_string());
        self.ports
            .insert(self.mode, std::mem::replace(&mut self.port, port));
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
    // HTTPS keeps the DNS identity through IPC and certificate verification.
    // The original protocols still rekey their session copy to the chosen IP.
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
        if self.mode == Mode::Https {
            return Ok(Some(login.clone()));
        }
        let credentials = login.open(self.mode, endpoint)?;
        Locked::seal(&credentials, self.mode, server).map(Some)
    }
    pub fn contains(&self, path: &Path) -> bool {
        self.apps.iter().any(|a| same_exe(&a.path, path))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn unfiltered_items_route_all_and_disabled_items_retain_filters() -> io::Result<()> {
        let apps = serde_json::from_str(
            r#"[{"path":"first.exe","enabled":true},{"path":"second.exe","enabled":false}]"#,
        )?;
        let mut profile = Config {
            apps,
            ..Default::default()
        };
        assert!(Item::enabled_rules(&profile.apps)[0].filter.is_default());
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
        assert_eq!(Item::enabled_rules(&restored.apps).len(), 1);
        restored.apps[1].enabled = true;
        let rules = Item::enabled_rules(&restored.apps);
        assert_eq!(rules[1].filter, profile.apps[1].filter);
        assert!(!rules[1].filter.proxies("192.0.2.1".parse().unwrap()));
        assert!(rules[0].filter.proxies("192.0.2.1".parse().unwrap()));
        Ok(())
    }

    #[test]
    fn settings_io_preserves_unreadable_profiles_and_cleans_failed_writes() -> io::Result<()> {
        let dir = env::temp_dir().join(format!("easyproxy-profile-{}", std::process::id()));
        fs::create_dir(&dir)?;
        let path = dir.join("settings.json");
        let mut config = Config::read_from(&path)?;
        assert!(config.apps.is_empty());
        config.write_to(&path)?;
        config.host = "proxy.example.org".into();
        config.write_to(&path)?;
        assert_eq!(Config::read_from(&path)?.host, config.host);
        config.version = FORMAT + 1;
        config.write_to(&path)?;
        assert!(Config::read_from(&path).is_err());
        fs::write(&path, b"broken")?;
        assert!(Config::read_from(&path).is_err());
        assert_eq!(fs::read(&path)?, b"broken");
        fs::remove_file(&path)?;
        fs::create_dir(&path)?;
        assert!(config.write_to(&path).is_err());
        fs::remove_dir(path)?;
        fs::remove_dir(dir)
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
    fn english_is_the_default_and_saved_language_takes_precedence() {
        assert!(Config::default().prefs.english);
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
    fn legacy_ports_and_https_logins_survive_restart() -> io::Result<()> {
        let mut old = serde_json::to_value(Config::default())?;
        old["mode"] = "Http".into();
        old["port"] = "8080".into();
        old["alternate_port"] = "1080".into();
        old["host"] = "proxy.example.test".into();
        assert!(old.get("ports").is_none());
        let mut config: Config = serde_json::from_value(old)?;
        config.select_mode(Mode::Https);
        assert_eq!(config.port, "443");
        config.port = "8443".into();
        let endpoint = config.server().unwrap();
        let c = easyproxy::socks::Credentials {
            username: "name".into(),
            password: "example-secret".into(),
        };
        config
            .logins
            .push(Locked::seal(&c, Mode::Https, &endpoint)?);
        let saved = serde_json::to_string(&config)?;
        assert!(!saved.contains(&c.password));
        let mut config: Config = serde_json::from_str(&saved)?;
        assert_eq!(config.mode, Mode::Https);
        let ip = "192.0.2.1:8443".parse().unwrap();
        let session = config.session_login(ip)?.unwrap();
        assert!(session.open(Mode::Https, &endpoint)?.password == c.password);
        assert!(session.open(Mode::Http, &endpoint).is_err());
        assert!(session.open(Mode::Https, ip).is_err());
        config.select_mode(Mode::Socks5);
        assert_eq!(config.port, "1080");
        config.select_mode(Mode::Http);
        assert_eq!(config.port, "8080");
        config.port = "8443".into();
        assert!(config.login().is_none());
        config.select_mode(Mode::Https);
        assert_eq!(config.port, "8443");
        assert!(config.login().is_some());
        config.host = "other.example.test".into();
        assert!(config.login().is_none());
        Ok(())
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
        assert!(Item::enabled_rules(&restored.apps).is_empty());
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
        let mut p = Preferences {
            startup: true,
            start_active: true,
            ..Default::default()
        };
        assert!(!p.launch_in_tray(true));
        p.start_in_tray = true;
        for active in [false, true] {
            p.start_active = active;
            let saved: Preferences =
                serde_json::from_slice(&serde_json::to_vec(&p).unwrap()).unwrap();
            assert!(saved.launch_in_tray(true));
            assert!(!saved.launch_in_tray(false));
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
    fn only_logon_can_auto_connect() {
        let mut c = Config::default();
        assert_eq!(c.prefs.launch(true), Launch::Skip);
        c.prefs.startup = true;
        assert_eq!(c.prefs.launch(true), Launch::Idle);
        c.prefs.start_active = true;
        assert_eq!(c.prefs.launch(true), Launch::Active);
        assert_eq!(c.prefs.launch(false), Launch::Idle);
        c.prefs.startup = false;
        assert_eq!(c.prefs.launch(true), Launch::Skip);
    }
}
