//! The SCM image path identifies both the installed release and its wire protocol.
//! Only accept commands produced by our installer under the machine's Program Files.
use super::{Handle, PROTOCOL, SERVICE_ARG, valid_sid};
use semver::Version;
use std::{
    cmp::Ordering,
    io,
    path::{Path, PathBuf},
};
use windows_sys::Win32::System::Services::{QUERY_SERVICE_CONFIGW, QueryServiceConfigW};

pub(super) const IMAGE: &str = r"bin\easyproxy-service.exe";

fn build() -> (Version, u32) {
    (
        Version::parse(env!("CARGO_PKG_VERSION")).expect("Cargo version"),
        PROTOCOL,
    )
}

pub(super) struct Registration {
    pub dir: PathBuf,
    pub owner: String,
    // Installations before the versioned layout used the root directly.
    version: Option<(Version, u32)>,
}

impl Registration {
    pub fn current(root: &Path, owner: &str) -> Self {
        let (version, protocol) = build();
        Self {
            dir: root.join(format!("v{version}-ipc{protocol}")),
            owner: owner.to_owned(),
            version: Some((version, protocol)),
        }
    }

    pub fn compare(&self) -> Ordering {
        self.version.cmp(&Some(build()))
    }

    pub fn command(&self) -> String {
        format!(
            "\"{}\" {SERVICE_ARG} {}",
            self.dir.join(IMAGE).display(),
            self.owner
        )
    }

    fn parse(root: &Path, command: &str) -> Option<Self> {
        let (path, owner) = command
            .strip_prefix('"')?
            .split_once(&format!("\" {SERVICE_ARG} "))?;
        if !valid_sid(owner) {
            return None;
        }
        let dir = Path::new(path).parent()?.parent()?;
        let version = if dir == root {
            None
        } else {
            let folder = dir.strip_prefix(root).ok()?.to_str()?.strip_prefix('v')?;
            let (version, protocol) = folder.rsplit_once("-ipc")?;
            let version = Version::parse(version).ok()?;
            let protocol = protocol.parse::<u32>().ok()?;
            Some((version, protocol))
        };
        let dir = match &version {
            None => root.to_owned(),
            Some((v, p)) => root.join(format!("v{v}-ipc{p}")),
        };
        let registration = Self {
            dir,
            owner: owner.to_owned(),
            version,
        };
        (registration.command() == command).then_some(registration)
    }

    pub fn read(service: &Handle, root: &Path) -> io::Result<Self> {
        let mut buf = [0usize; 1024];
        let mut needed = 0;
        let config = buf.as_mut_ptr().cast::<QUERY_SERVICE_CONFIGW>();
        // SAFETY: The aligned buffer owns the configuration and its strings through conversion.
        let command = unsafe {
            if QueryServiceConfigW(service.0, config, size_of_val(&buf) as u32, &mut needed) == 0 {
                return Err(io::Error::last_os_error());
            }
            let image = (*config).lpBinaryPathName;
            if image.is_null()
                || (*config).dwServiceType
                    != windows_sys::Win32::System::Services::SERVICE_WIN32_OWN_PROCESS
            {
                return Err(io::Error::other("unexpected service configuration"));
            }
            let mut len = 0;
            while *image.add(len) != 0 {
                len += 1;
            }
            String::from_utf16(std::slice::from_raw_parts(image, len))
                .map_err(|_| io::Error::other("invalid service command"))?
        };
        Self::parse(root, &command).ok_or_else(|| io::Error::other("unexpected service executable"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    const SID: &str = "S-1-5-21-1-2-3-1001";

    #[test]
    fn recognizes_legacy_current_and_future_service_commands() {
        let root = Path::new(r"C:\Program Files\easyproxy");
        let legacy = format!("\"{}\" --service-v1 {SID}", root.join(IMAGE).display());
        let old = Registration::parse(root, &legacy).unwrap();
        assert_eq!(old.compare(), Ordering::Less);
        let current = Registration::current(root, &old.owner);
        let previous = format!(
            "\"{}\" --service-v1 {SID}",
            root.join("v0.2.2-ipc14").join(IMAGE).display()
        );
        let upgrade = Registration::parse(root, &previous).unwrap();
        assert_eq!(upgrade.compare(), Ordering::Less);
        assert_eq!(
            Registration::current(root, &upgrade.owner).command(),
            current.command()
        );
        let actual = Registration::parse(root, &current.command()).unwrap();
        assert_eq!(actual.compare(), Ordering::Equal);
        assert_eq!(actual.owner, SID);
        let (_, protocol) = build();
        let current_version = env!("CARGO_PKG_VERSION");
        for (replacement, expected) in [("0.0.0", Ordering::Less), ("999.0.0", Ordering::Greater)] {
            let cmd = actual.command().replace(current_version, replacement);
            assert_eq!(Registration::parse(root, &cmd).unwrap().compare(), expected);
        }
        for (replacement, expected) in [
            (protocol - 1, Ordering::Less),
            (protocol + 1, Ordering::Greater),
        ] {
            let cmd = actual
                .command()
                .replace(&format!("-ipc{protocol}"), &format!("-ipc{replacement}"));
            assert_eq!(Registration::parse(root, &cmd).unwrap().compare(), expected);
        }
    }

    #[test]
    fn rejects_foreign_paths_and_extra_arguments() {
        let root = Path::new(r"C:\Program Files\easyproxy");
        let cmd = Registration::current(root, SID).command();
        for invalid in [
            cmd.replace("easyproxy-service.exe", "other.exe"),
            cmd.replace("Program Files", "Temp"),
            cmd.replace(r"\v", r"\..\v"),
            cmd.replace(r"\v", r"\other\v"),
            cmd.replace(SID, "BA"),
            format!("{cmd} --extra"),
        ] {
            assert!(Registration::parse(root, &invalid).is_none(), "{invalid}");
        }
    }
}
