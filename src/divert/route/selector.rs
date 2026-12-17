//! Windows executable name and absolute path comparison.
use std::{
    io,
    os::windows::ffi::OsStrExt,
    path::{Path, PathBuf},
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

pub fn normalize_selector(path: PathBuf) -> io::Result<PathBuf> {
    if is_name(&path) {
        return Ok(path);
    }
    if !path.is_absolute()
        || path
            .extension()
            .is_none_or(|s| !s.eq_ignore_ascii_case("exe"))
        || !path.is_file()
    {
        return Err(io::Error::other(format!(
            "expected an absolute path to an existing .exe: {}",
            path.display()
        )));
    }
    std::path::absolute(path)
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
