#[cfg(windows)]
use easyproxy::{bench, divert, split, tcp_test, tunnel};
use easyproxy::{probe, proxy::Endpoint};
use std::{env, error::Error, process::ExitCode};

const USAGE: &str = "Usage: easyproxy gui\n       easyproxy udp|udp-shared|udp-reverse [host:port] [samples]
       easyproxy baseline|owners [rounds]
       easyproxy owners-external
       easyproxy split-test [host:port]
       easyproxy tcp-test
       easyproxy route-test [--filters]
       easyproxy route <socks5|http|https> [--proxy host:port] [--seconds 60] [--apps file] [exe-path-or-name ...]
       easyproxy route-udp <full-exe-path> [seconds] [host:port]
       easyproxy route-tcp <full-exe-path> <socks5|http|https> [seconds] [host:port]";

#[cfg(windows)]
fn bench_command(args: &[String]) -> Result<(), Box<dyn Error>> {
    let observe = args[0] != "baseline";
    let mut report = String::new();
    let result = if args[0] == "route-test" {
        let filters_only = match args.get(1).map(String::as_str) {
            None => false,
            Some("--filters") => true,
            _ => return Err(USAGE.into()),
        };
        tcp_test::verify_combined(&mut report, filters_only)
    } else if args[0] == "tcp-test" {
        if args.len() != 1 {
            return Err(USAGE.into());
        }
        tcp_test::verify(&mut report)
    } else if args[0] == "split-test" {
        split::verify(
            args.get(1)
                .map_or("127.0.0.1:10808", String::as_str)
                .parse::<Endpoint>()?
                .select()?,
            &mut report,
        )
    } else if args[0] == "owners-external" {
        if args.len() != 1 {
            return Err(USAGE.into());
        }
        bench::external(&mut report)
    } else {
        let n = args.get(1).map_or("500", String::as_str).parse()?;
        if !(2..=1000).contains(&n) {
            return Err("rounds must be in 2..=1000".into());
        }
        bench::run(n, observe, &mut report)
    };
    if let Err(e) = &result {
        report.push_str(&format!("ERROR: {e}\n"));
    }
    print!("{report}");
    if observe {
        use std::io::Write;
        let label = if args[0] == "route-test" {
            "route"
        } else if args[0] == "tcp-test" {
            "tcp"
        } else if args[0] == "split-test" {
            "split"
        } else {
            "owners"
        };
        let path =
            env::current_exe()?.with_file_name(format!("{label}-{}.txt", std::process::id()));
        std::fs::File::create_new(path)?.write_all(report.as_bytes())?;
    }
    result?;
    Ok(())
}

fn run() -> Result<(), Box<dyn Error>> {
    let args: Vec<_> = env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("--help" | "-h") if args.len() == 1 => println!("{USAGE}"),
        #[cfg(windows)]
        None | Some("gui") if args.len() <= 1 => {
            std::process::Command::new(env::current_exe()?.with_file_name("easyproxy-gui.exe"))
                .spawn()?;
        }
        #[cfg(windows)]
        Some("route") => divert::route::Options::parse(&args[1..])?.run()?,
        #[cfg(windows)]
        Some(
            "owners" | "baseline" | "owners-external" | "split-test" | "tcp-test" | "route-test",
        ) if args.len() <= 2 => bench_command(&args)?,
        #[cfg(windows)]
        Some("__split-client" | "__split-failure") if args.len() == 1 => {
            split::client(args[0] == "__split-failure")?
        }
        #[cfg(windows)]
        Some("__tcp-client" | "__route-client") if args.len() == 1 => {
            tcp_test::client(args[0] == "__route-client")?
        }
        #[cfg(windows)]
        Some("route-udp" | "route-tcp") if (2..=5).contains(&args.len()) => {
            let path = std::path::PathBuf::from(&args[1]);
            if !path.is_absolute()
                || !path.is_file()
                || path
                    .extension()
                    .is_none_or(|x| !x.eq_ignore_ascii_case("exe"))
            {
                return Err("Expected absolute path to an existing .exe".into());
            }
            let mode = if args[0] == "route-tcp" {
                Some(match args.get(2).map(String::as_str) {
                    Some("socks5") => tunnel::Mode::Socks5,
                    Some("http") => tunnel::Mode::Http,
                    Some("https") => tunnel::Mode::Https,
                    _ => return Err(USAGE.into()),
                })
            } else {
                None
            };
            let pos = 2 + usize::from(mode.is_some());
            if args.len() > pos + 2 {
                return Err(USAGE.into());
            }
            let seconds: u64 = args.get(pos).map_or("60", String::as_str).parse()?;
            if !(1..=3600).contains(&seconds) {
                return Err("Duration must be 1..=3600 seconds".into());
            }
            let proxy = mode
                .unwrap_or(tunnel::Mode::Socks5)
                .resolve_server(args.get(pos + 1).map(String::as_str))?;
            let server = proxy.address;
            if let Some(mode) = mode {
                let relay =
                    divert::tcp::Relay::start(std::path::absolute(path)?, mode, proxy, None)?;
                println!(
                    "TCP relay active for {} via {mode:?} {server} for {seconds}s",
                    args[1]
                );
                println!("Existing TCP connections, unknown owners and UDP use the normal route.");
                let stats = relay.run_for(std::time::Duration::from_secs(seconds))?;
                println!("{}", stats.summary());
                if !stats.clean() {
                    return Err("TCP relay ended with warnings".into());
                }
                return Ok(());
            }
            let relay = divert::udp::Relay::start(std::path::absolute(path)?, server, None)?;
            println!(
                "UDP relay active for {} via {server} for {seconds}s",
                args[1]
            );
            println!("Unknown owners and unsupported IP packets use the normal route.");
            let stats = relay.run_for(std::time::Duration::from_secs(seconds))?;
            println!("{}", stats.summary());
            if !stats.clean() {
                return Err("UDP relay ended with warnings".into());
            }
        }
        #[cfg(windows)]
        Some("__dns-client") if args.len() == 1 => bench::external_client()?,
        #[cfg(windows)]
        Some("__client") if args.len() == 3 => {
            let n = args[2].parse()?;
            if !(2..=1000).contains(&n) {
                return Err("bad rounds".into());
            }
            bench::client(args[1].parse()?, n)?;
        }
        Some("udp" | "udp-shared" | "udp-reverse") if args.len() <= 3 => {
            let server = args
                .get(1)
                .map_or("127.0.0.1:10808", String::as_str)
                .parse::<Endpoint>()?
                .select()?;
            let n = args.get(2).map_or("3", String::as_str).parse()?;
            if !(1..=10).contains(&n) {
                return Err("samples must be in 1..=10".into());
            }
            probe::run(server, n, args[0] == "udp", args[0] == "udp-reverse")?;
        }
        _ => return Err(USAGE.into()),
    }
    Ok(())
}
fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("easyproxy: {e}");
            ExitCode::FAILURE
        }
    }
}
