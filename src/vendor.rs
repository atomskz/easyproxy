//! The service installer and runtime must accept the same WinDivert binaries.
use sha2::{Digest, Sha256};
use std::{
    io,
    path::{Path, PathBuf},
};

pub(crate) const DIR: &str = r"vendor\WinDivert-2.2.2-A";
pub(crate) const DLL: &str = r"x64\WinDivert.dll";
pub(crate) const DRIVER: &str = r"x64\WinDivert64.sys";
pub(crate) const FILES: [&str; 3] = [DLL, DRIVER, "LICENSE"];

pub(crate) fn directory(exe: &Path) -> io::Result<PathBuf> {
    let missing = || io::Error::other("cannot locate the WinDivert directory");
    let mut bin = exe.parent().ok_or_else(missing)?;
    // Cargo puts test executables in <profile>/deps.
    if bin.ends_with("deps") {
        bin = bin.parent().ok_or_else(missing)?;
    }
    Ok(bin.parent().ok_or_else(missing)?.join(DIR))
}

pub(crate) fn verify(name: &str, bytes: &[u8]) -> io::Result<()> {
    let digest = match name {
        DLL => "c1e060ee19444a259b2162f8af0f3fe8c4428a1c6f694dce20de194ac8d7d9a2",
        DRIVER => "8da085332782708d8767bcace5327a6ec7283c17cfb85e40b03cd2323a90ddc2",
        "LICENSE" => return Ok(()),
        _ => return Err(io::Error::other("unexpected WinDivert file")),
    };
    if format!("{:x}", Sha256::digest(bytes)) != digest {
        return Err(io::Error::other(format!("wrong SHA-256 for {name}")));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn package_and_cargo_layouts_share_the_same_vendor_tree() {
        let expected = Path::new(r"C:\easyproxy").join(DIR);
        for exe in [
            r"C:\easyproxy\bin\easyproxy-gui.exe",
            r"C:\easyproxy\release\easyproxy.exe",
            r"C:\easyproxy\release\deps\gui-session.exe",
        ] {
            assert_eq!(directory(Path::new(exe)).unwrap(), expected);
        }
        assert!(directory(Path::new(r"C:\easyproxy.exe")).is_err());
    }
    #[test]
    fn unknown_or_modified_binaries_are_rejected() {
        for name in [DLL, DRIVER, "unknown.dll"] {
            assert!(verify(name, b"wrong bytes").is_err());
        }
    }
}
