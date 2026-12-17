//! Per-user Windows sign-in registration.
use std::{io, os::windows::ffi::OsStrExt, path::Path};
use windows_sys::{
    Win32::{
        Foundation::{ERROR_FILE_NOT_FOUND, ERROR_MORE_DATA},
        System::Registry::{
            HKEY_CURRENT_USER, REG_SZ, RRF_RT_REG_SZ, RegDeleteKeyValueW, RegGetValueW,
            RegSetKeyValueW,
        },
    },
    core::w,
};
const RUN: *const u16 = w!("Software\\Microsoft\\Windows\\CurrentVersion\\Run");
const NAME: *const u16 = w!("easyproxy");

fn startup_command(exe: &Path) -> io::Result<Vec<u16>> {
    let command: Vec<_> = "\""
        .encode_utf16()
        .chain(exe.as_os_str().encode_wide())
        .chain("\" --startup".encode_utf16())
        .chain([0])
        .collect();
    if command.len() > 260 {
        return Err(io::Error::other("startup path too long"));
    }
    Ok(command)
}
pub fn register(enabled: bool) -> io::Result<()> {
    if enabled {
        ensure_command(RUN, &std::env::current_exe()?).map(|_| ())
    } else {
        delete_value(RUN)
    }
}

// Only a manual launch can adopt a new location. A delayed --startup from
// the previous folder must never put the old command back.
pub fn refresh_startup(enabled: bool, at_sign_in: bool) -> io::Result<()> {
    refresh_value(RUN, enabled, at_sign_in).map(|_| ())
}

fn refresh_value(key: *const u16, enabled: bool, at_sign_in: bool) -> io::Result<bool> {
    if enabled && !at_sign_in {
        ensure_command(key, &std::env::current_exe()?)
    } else {
        Ok(false)
    }
}

fn ensure_command(key: *const u16, exe: &Path) -> io::Result<bool> {
    let command = startup_command(exe)?;
    let mut buf = [0u16; 260];
    let mut bytes = size_of_val(&buf) as u32;
    // SAFETY: The caller supplies a nul-terminated subkey and the buffer has the given size.
    let code = unsafe {
        RegGetValueW(
            HKEY_CURRENT_USER,
            key,
            NAME,
            RRF_RT_REG_SZ,
            std::ptr::null_mut(),
            buf.as_mut_ptr().cast(),
            &mut bytes,
        )
    };
    match code {
        0 if buf[..bytes as usize / 2] == command => return Ok(false),
        0 | ERROR_FILE_NOT_FOUND | ERROR_MORE_DATA => {}
        _ => return Err(io::Error::from_raw_os_error(code as i32)),
    }
    // SAFETY: All strings are nul-terminated. The byte count includes the terminator.
    let code = unsafe {
        RegSetKeyValueW(
            HKEY_CURRENT_USER,
            key,
            NAME,
            REG_SZ,
            command.as_ptr().cast(),
            (command.len() * 2) as u32,
        )
    };
    if code == 0 {
        Ok(true)
    } else {
        Err(io::Error::from_raw_os_error(code as i32))
    }
}
fn delete_value(key: *const u16) -> io::Result<()> {
    // SAFETY: Both strings are nul-terminated. Delete only our per-user value.
    let code = unsafe { RegDeleteKeyValueW(HKEY_CURRENT_USER, key, NAME) };
    if code == 0 || code == ERROR_FILE_NOT_FOUND {
        Ok(())
    } else {
        Err(io::Error::from_raw_os_error(code as i32))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ptr;
    #[test]
    fn run_value_quotes_the_binary_and_passes_only_the_startup_flag() {
        let cmd = startup_command(Path::new(r"C:\Program Files\Тест\easyproxy-gui.exe")).unwrap();
        assert_eq!(
            String::from_utf16(&cmd).unwrap(),
            "\"C:\\Program Files\\Тест\\easyproxy-gui.exe\" --startup\0"
        );
    }

    #[test]
    #[ignore = "Uses a disposable, volatile registry key, never the Run key"]
    fn round_trip_in_temporary_registry_key() -> io::Result<()> {
        use windows_sys::Win32::System::Registry::*;
        let path: Vec<_> = format!("Software\\easyproxy-test-{}\0", std::process::id())
            .encode_utf16()
            .collect();
        let mut handle = ptr::null_mut();
        let mut disposition = 0;
        // SAFETY: the test proceeds only if its own unique subkey was just created.
        unsafe {
            let rc = RegCreateKeyExW(
                HKEY_CURRENT_USER,
                path.as_ptr(),
                0,
                ptr::null(),
                REG_OPTION_VOLATILE,
                KEY_QUERY_VALUE | KEY_SET_VALUE,
                ptr::null(),
                &mut handle,
                &mut disposition,
            );
            assert_eq!(rc, 0);
            RegCloseKey(handle);
            assert_eq!(disposition, REG_CREATED_NEW_KEY);
            let result = (|| -> io::Result<()> {
                ensure_command(path.as_ptr(), Path::new(r"C:\Old folder\easyproxy-gui.exe"))?;
                let moved = Path::new(r"D:\Новый путь\easyproxy-gui.exe");
                assert!(ensure_command(path.as_ptr(), moved)?);
                assert!(!ensure_command(path.as_ptr(), moved)?);
                assert!(ensure_command(path.as_ptr(), Path::new(&"x".repeat(260))).is_err());
                assert!(!refresh_value(path.as_ptr(), false, false)?);
                assert!(!refresh_value(path.as_ptr(), true, true)?);
                let mut buf = [0u16; 260];
                let mut bytes = size_of_val(&buf) as u32;
                let rc = RegGetValueW(
                    HKEY_CURRENT_USER,
                    path.as_ptr(),
                    w!("easyproxy"),
                    RRF_RT_REG_SZ,
                    ptr::null_mut(),
                    buf.as_mut_ptr().cast(),
                    &mut bytes,
                );
                if rc != 0 || buf[..bytes as usize / 2] != startup_command(moved)? {
                    return Err(io::Error::other("unexpected startup command"));
                }
                assert!(refresh_value(path.as_ptr(), true, false)?);
                assert!(!refresh_value(path.as_ptr(), true, false)?);
                assert!(!ensure_command(path.as_ptr(), &std::env::current_exe()?)?);
                delete_value(path.as_ptr())?;
                let rc = RegGetValueW(
                    HKEY_CURRENT_USER,
                    path.as_ptr(),
                    w!("easyproxy"),
                    RRF_RT_REG_SZ,
                    ptr::null_mut(),
                    ptr::null_mut(),
                    &mut bytes,
                );
                if rc != ERROR_FILE_NOT_FOUND {
                    return Err(io::Error::other("value still present"));
                }
                Ok(())
            })();
            assert_eq!(RegDeleteKeyW(HKEY_CURRENT_USER, path.as_ptr()), 0);
            result
        }
    }
}
