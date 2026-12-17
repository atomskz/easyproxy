//! Per-user Windows sign-in registration.
use std::{io, os::windows::ffi::OsStrExt, path::Path};
use windows_sys::{
    Win32::{
        Foundation::ERROR_FILE_NOT_FOUND,
        System::Registry::{HKEY_CURRENT_USER, REG_SZ, RegDeleteKeyValueW, RegSetKeyValueW},
    },
    core::w,
};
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
    let key = w!("Software\\Microsoft\\Windows\\CurrentVersion\\Run");
    update_value(key, enabled)
}
fn update_value(key: windows_sys::core::PCWSTR, enabled: bool) -> io::Result<()> {
    let name = w!("easyproxy");
    // SAFETY: strings are nul-terminated. Set/delete only our per-user value.
    let code = unsafe {
        if enabled {
            let command = startup_command(&std::env::current_exe()?)?;
            RegSetKeyValueW(
                HKEY_CURRENT_USER,
                key,
                name,
                REG_SZ,
                command.as_ptr().cast(),
                (command.len() * 2) as u32,
            )
        } else {
            RegDeleteKeyValueW(HKEY_CURRENT_USER, key, name)
        }
    };
    if code == 0 || (!enabled && code == ERROR_FILE_NOT_FOUND) {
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
                update_value(path.as_ptr(), true)?;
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
                if rc != 0
                    || buf[..bytes as usize / 2] != startup_command(&std::env::current_exe()?)?
                {
                    return Err(io::Error::other("unexpected startup command"));
                }
                update_value(path.as_ptr(), false)?;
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
