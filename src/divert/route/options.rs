//! Command line routing and explicit --apps list files.
use super::{Relay, Rules, wait};
use crate::tunnel::Mode;
use std::{fs, io, path::PathBuf, sync::Arc, time::Duration};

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
            Some("https") => Mode::Https,
            _ => return Err(io::Error::other("route requires socks5, http or https")),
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
        let server = mode.resolve_server(server)?;
        Ok(Self {
            rules: Rules::from_server(apps, mode, server)?,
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
        for (path, _) in rules.apps.read().unwrap().active.iter() {
            println!("  {}", path.display());
        }
        if rules.mode.tcp_only() {
            eprintln!(
                "WARNING: CONNECT only supports TCP. Selected UDP will be blocked (including voice and QUIC)."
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

#[cfg(test)]
mod tests {
    use super::super::same_exe;
    use super::*;
    use std::path::Path;
    #[test]
    fn https_cli_preserves_dns_identity_and_defaults_to_443() -> io::Result<()> {
        let default = Options::parse(&["https".into(), "client.exe".into()])?;
        assert_eq!(default.rules.server, "127.0.0.1:443".parse().unwrap());
        assert!(default.rules.tls.is_some());
        assert_eq!(
            Mode::Https.resolve_server(Some("127.0.0.1"))?.address,
            default.rules.server
        );
        assert_eq!(
            Mode::Https.resolve_server(Some("[::1]"))?.address,
            "[::1]:443".parse().unwrap()
        );
        let proxy = Mode::Https.resolve_server(Some("[::1]:8443"))?;
        assert_eq!(proxy.endpoint()?.to_string(), "[::1]:8443");
        let socket = std::net::TcpListener::bind("127.0.0.1:0")?;
        let host = format!("localhost:{}", socket.local_addr()?.port());
        let resolved = Mode::Https.resolve_server(Some(&host))?;
        assert_eq!(resolved.endpoint()?.to_string(), host);
        assert!(resolved.address.ip().is_loopback());
        Ok(())
    }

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
        assert_eq!(opts.rules.apps.read().unwrap().active.len(), 2);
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
}
