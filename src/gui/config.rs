use super::ipc::vault::Locked;
use easyproxy::{
    divert::route::{is_name, same_exe},
    tunnel::Mode,
};
use serde::{Deserialize, Serialize};
use std::{
    env, fs,
    io::{self, Write},
    net::{IpAddr, SocketAddr},
    path::{Path, PathBuf},
};

#[derive(Clone, Serialize, Deserialize)]
pub struct Item {
    pub path: PathBuf,
    pub enabled: bool,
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
    pub ipv6: bool,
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
            ipv6: false,
            port: "10808".into(),
            alternate_port: None,
            apps: vec![],
            prefs: Preferences::default(),
            logins: vec![],
        }
    }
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
    pub fn server(&self) -> Result<SocketAddr, String> {
        let port = self
            .port
            .parse::<u16>()
            .ok()
            .filter(|n| *n > 0)
            .ok_or("Порт должен быть от 1 до 65535")?;
        let ip: IpAddr = if self.ipv6 {
            std::net::Ipv6Addr::LOCALHOST.into()
        } else {
            std::net::Ipv4Addr::LOCALHOST.into()
        };
        Ok(SocketAddr::new(ip, port))
    }
    pub fn login(&self) -> Option<&Locked> {
        let server = self.server().ok()?;
        self.logins
            .iter()
            .find(|a| a.server == server && a.mode == self.mode)
    }
    pub fn enabled(&self) -> Vec<PathBuf> {
        self.apps
            .iter()
            .filter(|a| a.enabled)
            .map(|a| a.path.clone())
            .collect()
    }
    pub fn contains(&self, path: &Path) -> bool {
        self.apps.iter().any(|a| same_exe(&a.path, path))
    }
}

pub fn probe(mode: Mode, server: SocketAddr, locked: Option<Locked>) -> Result<String, String> {
    use easyproxy::{socks::Association, tunnel};
    let auth = locked
        .map(|a| a.open(mode, server))
        .transpose()
        .map_err(|e| e.to_string())?;
    let mut stream = tunnel::dial(server).map_err(|e| format!("Прокси недоступен. {e}"))?;
    let local =
        std::net::TcpListener::bind(SocketAddr::new(server.ip(), 0)).map_err(|e| e.to_string())?;
    let dest = local.local_addr().map_err(|e| e.to_string())?;
    let tcp = tunnel::establish_with(&mut stream, mode, dest, auth.as_ref())
        .map_err(|e| format!("CONNECT · {e}"));
    if mode == Mode::Http {
        tcp?;
        return Ok("TCP CONNECT принят  ·  UDP будет заблокирован".into());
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
            }],
            ..Config::default()
        };
        c.select_mode(Mode::Http);
        assert_eq!(c.server().unwrap(), "127.0.0.1:10809".parse().unwrap());
        c.ipv6 = true;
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
