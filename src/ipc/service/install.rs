//! Elevated install/uninstall. Never register an executable in the build tree.
use super::{Handle, NAME, SERVICE_ARG, Security, State, status, valid_sid, wide};
use crate::vendor::{self, DIR as VENDOR, FILES};
use std::{
    env,
    ffi::OsString,
    fs,
    io::{self, Write},
    os::windows::{ffi::OsStringExt, fs::MetadataExt},
    path::{Path, PathBuf},
    ptr, thread,
    time::{Duration, Instant},
};
use windows_sys::{
    Win32::{
        Storage::FileSystem::{CreateDirectoryW, DELETE, FILE_ATTRIBUTE_REPARSE_POINT},
        System::{Com::CoTaskMemFree, Services::*},
        UI::Shell::{FOLDERID_ProgramFilesX64, SHGetKnownFolderPath},
    },
    core::w,
};

const IMAGE: &str = r"bin\easyproxy-service.exe";
const DIRS: [&str; 4] = ["bin", "vendor", VENDOR, r"vendor\WinDivert-2.2.2-A\x64"];
fn root() -> io::Result<PathBuf> {
    // Resolve the machine Program Files location independently of user environment variables.
    // SAFETY: The shell returns a nul-terminated string owned by the caller via CoTaskMem.
    unsafe {
        let mut path = ptr::null_mut();
        if SHGetKnownFolderPath(&FOLDERID_ProgramFilesX64, 0, ptr::null_mut(), &mut path) < 0 {
            return Err(io::Error::other("cannot resolve Program Files"));
        }
        let mut n = 0;
        while *path.add(n) != 0 {
            n += 1;
        }
        let dir = PathBuf::from(OsString::from_wide(std::slice::from_raw_parts(path, n)));
        CoTaskMemFree(path.cast());
        Ok(dir.join("easyproxy"))
    }
}
fn command(dir: &Path, sid: &str) -> String {
    format!("\"{}\" {SERVICE_ARG} {sid}", dir.join(IMAGE).display())
}
fn put(dest: &Path, bytes: &[u8]) -> io::Result<()> {
    let mut f = fs::File::create_new(dest)?;
    f.write_all(bytes)?;
    f.sync_all()
}
fn stage(dir: &Path) -> io::Result<()> {
    for d in DIRS {
        fs::create_dir(dir.join(d))?;
    }
    let exe = env::current_exe()?;
    let source = vendor::directory(&exe)?;
    for f in FILES {
        let bytes = fs::read(source.join(f))?;
        vendor::verify(f, &bytes)?;
        put(&dir.join(VENDOR).join(f), &bytes)?;
    }
    put(&dir.join(IMAGE), &fs::read(exe)?)
}
fn cleanup(dir: &Path) -> io::Result<()> {
    // Do not traverse reparse points or recursively delete a directory.
    for d in std::iter::once(dir.to_path_buf()).chain(DIRS.map(|p| dir.join(p))) {
        match fs::symlink_metadata(d) {
            Ok(m) if m.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 => {
                return Err(io::Error::other("unexpected reparse point"));
            }
            Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
            _ => {}
        }
    }
    for path in std::iter::once(dir.join(IMAGE)).chain(FILES.map(|p| dir.join(VENDOR).join(p))) {
        let start = Instant::now();
        loop {
            match fs::remove_file(&path) {
                Ok(()) => break,
                Err(e) if e.kind() == io::ErrorKind::NotFound => break,
                Err(_) if start.elapsed() < Duration::from_secs(5) => {
                    thread::sleep(Duration::from_millis(100))
                }
                Err(e) => return Err(e),
            }
        }
    }
    for path in DIRS
        .into_iter()
        .rev()
        .map(|p| dir.join(p))
        .chain([dir.to_path_buf()])
    {
        if let Err(e) = fs::remove_dir(path)
            && e.kind() != io::ErrorKind::NotFound
        {
            return Err(e);
        }
    }
    Ok(())
}
fn wait(service: &Handle, state: u32) -> io::Result<()> {
    let start = Instant::now();
    loop {
        let s = service.query()?;
        if s.dwCurrentState == state {
            return Ok(());
        }
        if s.dwCurrentState == SERVICE_STOPPED && state == SERVICE_RUNNING {
            return Err(io::Error::from_raw_os_error(
                s.dwServiceSpecificExitCode.max(s.dwWin32ExitCode) as i32,
            ));
        }
        if start.elapsed() > Duration::from_secs(25) {
            return Err(io::Error::from(io::ErrorKind::TimedOut));
        }
        thread::sleep(Duration::from_millis(100));
    }
}
fn stop_and_delete(service: &Handle) -> io::Result<()> {
    let state = service.query()?.dwCurrentState;
    if !matches!(state, SERVICE_STOPPED | SERVICE_STOP_PENDING)
        // SAFETY: The handle has stop access and the status buffer is writable for the call.
        && unsafe {
            ControlService(
                service.0,
                SERVICE_CONTROL_STOP,
                &mut SERVICE_STATUS::default(),
            )
        } == 0
    {
        return Err(io::Error::last_os_error());
    }
    wait(service, SERVICE_STOPPED)?;
    // SAFETY: The stopped service handle was opened with DELETE access.
    if unsafe { DeleteService(service.0) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}
fn create(dir: &Path, sid: &str) -> io::Result<()> {
    let manager = Handle::manager(SC_MANAGER_CREATE_SERVICE)?;
    let cmd = wide(command(dir, sid));
    // SAFETY: All strings are nul-terminated. SCM copies the command before returning.
    let service = Handle::wrap(unsafe {
        CreateServiceW(
            manager.0,
            NAME,
            w!("easyproxy Routing"),
            SERVICE_QUERY_STATUS | SERVICE_START | SERVICE_STOP | DELETE,
            SERVICE_WIN32_OWN_PROCESS,
            SERVICE_AUTO_START,
            SERVICE_ERROR_NORMAL,
            cmd.as_ptr(),
            ptr::null(),
            ptr::null_mut(),
            ptr::null(),
            ptr::null(),
            ptr::null(),
        )
    })?;
    // SAFETY: The service has start access and no argument vector is supplied.
    let result = if unsafe { StartServiceW(service.0, 0, ptr::null()) } == 0 {
        Err(io::Error::last_os_error())
    } else {
        wait(&service, SERVICE_RUNNING)
    };
    if result.is_err() {
        stop_and_delete(&service)?;
    }
    result
}
pub fn install(sid: &str) -> io::Result<()> {
    if !valid_sid(sid) {
        return Err(io::Error::other("invalid service owner"));
    }
    if status()? != State::Missing {
        return Err(io::Error::from(io::ErrorKind::AlreadyExists));
    }
    let dir = root()?;
    // Refuse to repurpose any existing directory. Create destination files
    // with an inherited protected ACL, rather than copying the build ACL.
    let acl = Security::new("D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;GRGX;;;BU)")?;
    // SAFETY: Both the path and the descriptor referenced by the attributes remain live.
    if unsafe { CreateDirectoryW(wide(&dir).as_ptr(), &acl.attributes()) } == 0 {
        return Err(io::Error::last_os_error());
    }
    let result = stage(&dir).and_then(|_| create(&dir, sid));
    if result.is_err() && matches!(status(), Ok(State::Missing)) {
        cleanup(&dir)?;
    }
    result
}
pub fn remove() -> io::Result<()> {
    let dir = root()?;
    let service = Handle::open(SERVICE_QUERY_CONFIG | DELETE | SERVICE_STOP)?;
    let mut buf = [0usize; 1024];
    let mut needed = 0;
    let config = buf.as_mut_ptr().cast::<QUERY_SERVICE_CONFIGW>();
    // Only remove the service registered with our exact, quoted Program Files path.
    // SAFETY: The aligned buffer owns the configuration and its strings until the check ends.
    unsafe {
        if QueryServiceConfigW(service.0, config, size_of_val(&buf) as u32, &mut needed) == 0 {
            return Err(io::Error::last_os_error());
        }
        let image = (*config).lpBinaryPathName;
        if image.is_null() {
            return Err(io::Error::other("missing service executable"));
        }
        let mut len = 0;
        while *image.add(len) != 0 {
            len += 1;
        }
        let existing = String::from_utf16_lossy(std::slice::from_raw_parts(image, len));
        if !existing
            .strip_prefix(&command(&dir, ""))
            .is_some_and(valid_sid)
        {
            return Err(io::Error::other("unexpected service executable"));
        }
    }
    stop_and_delete(&service)?;
    drop(service);
    cleanup(&dir)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[ignore = "requires the verified WinDivert package from scripts/prepare.ps1"]
    fn stages_and_removes_only_test_service_files() -> io::Result<()> {
        let dir = env::temp_dir().join(format!("easyproxy-stage-{}", std::process::id()));
        fs::create_dir(&dir)?;
        let result = stage(&dir).and_then(|()| {
            assert_eq!(
                fs::metadata(dir.join(IMAGE))?.len(),
                fs::metadata(env::current_exe()?)?.len()
            );
            for name in FILES {
                vendor::verify(name, &fs::read(dir.join(VENDOR).join(name))?)?;
            }
            Ok(())
        });
        cleanup(&dir)?;
        assert!(!dir.exists());
        result
    }
}
