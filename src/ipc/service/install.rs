//! Elevated service management. Never register an executable in the build tree.
use super::{
    Handle, NAME, Registration, Security, State, registration::IMAGE, status, valid_sid, wide,
};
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
        Foundation::ERROR_ALREADY_EXISTS,
        Storage::FileSystem::{CreateDirectoryW, DELETE, FILE_ATTRIBUTE_REPARSE_POINT},
        System::{Com::CoTaskMemFree, Services::*},
        UI::Shell::{FOLDERID_ProgramFilesX64, SHGetKnownFolderPath},
    },
    core::w,
};

const DIRS: [&str; 4] = ["bin", "vendor", VENDOR, r"vendor\WinDivert-2.2.2-A\x64"];
pub(super) fn root() -> io::Result<PathBuf> {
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

// The elevated installer returns only a Windows error code. Confirm the
// destination is still an ordinary directory before suggesting a rename.
pub fn conflicting_install_directory(error: &io::Error) -> Option<PathBuf> {
    root().ok().filter(|dir| directory_conflict(dir, error))
}

fn directory_conflict(dir: &Path, error: &io::Error) -> bool {
    error.raw_os_error() == Some(ERROR_ALREADY_EXISTS as i32)
        && fs::symlink_metadata(dir)
            .is_ok_and(|m| m.is_dir() && m.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT == 0)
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
fn check_directory(dir: &Path) -> io::Result<()> {
    match fs::symlink_metadata(dir) {
        Ok(m) if m.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 => {
            Err(io::Error::other("unexpected reparse point"))
        }
        Err(e) if e.kind() != io::ErrorKind::NotFound => Err(e),
        _ => Ok(()),
    }
}
fn cleanup(dir: &Path, keep_dir: bool) -> io::Result<()> {
    // Do not traverse reparse points or recursively delete a directory.
    check_directory(dir)?;
    for d in DIRS {
        check_directory(&dir.join(d))?;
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
        .chain((!keep_dir).then(|| dir.to_path_buf()))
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
fn stop(service: &Handle) -> io::Result<()> {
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
    wait(service, SERVICE_STOPPED)
}
fn stop_and_delete(service: &Handle) -> io::Result<()> {
    stop(service)?;
    // SAFETY: The stopped service handle was opened with DELETE access.
    if unsafe { DeleteService(service.0) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}
fn start(service: &Handle) -> io::Result<()> {
    // SAFETY: The service has start access and no argument vector is supplied.
    if unsafe { StartServiceW(service.0, 0, ptr::null()) } == 0 {
        return Err(io::Error::last_os_error());
    }
    wait(service, SERVICE_RUNNING)
}
fn create(registration: &Registration) -> io::Result<()> {
    let manager = Handle::manager(SC_MANAGER_CREATE_SERVICE)?;
    let cmd = wide(registration.command());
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
    let result = start(&service);
    if result.is_err() {
        stop_and_delete(&service)?;
    }
    result
}
fn create_directory(dir: &Path) -> io::Result<()> {
    // Refuse to repurpose any existing directory. Create destination files
    // with an inherited protected ACL, rather than copying the build ACL.
    let acl = Security::new("D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;GRGX;;;BU)")?;
    // SAFETY: Both the path and the descriptor referenced by the attributes remain live.
    if unsafe { CreateDirectoryW(wide(dir).as_ptr(), &acl.attributes()) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn prepare(registration: &Registration) -> io::Result<()> {
    create_directory(&registration.dir)?;
    if let Err(e) = stage(&registration.dir) {
        cleanup(&registration.dir, false)?;
        return Err(e);
    }
    Ok(())
}

pub fn install(sid: &str) -> io::Result<()> {
    if !valid_sid(sid) {
        return Err(io::Error::other("invalid service owner"));
    }
    if status()? != State::Missing {
        return Err(io::Error::from(io::ErrorKind::AlreadyExists));
    }
    let root = root()?;
    let new = Registration::current(&root, sid);
    create_directory(&root)?;
    if let Err(e) = prepare(&new) {
        fs::remove_dir(&root)?;
        return Err(e);
    }
    let result = create(&new);
    if result.is_err() && matches!(status(), Ok(State::Missing)) {
        cleanup(&new.dir, false)?;
        fs::remove_dir(root)?;
    }
    result
}

fn set_image(service: &Handle, registration: &Registration) -> io::Result<()> {
    let cmd = wide(registration.command());
    // SAFETY: SCM copies the command synchronously. All other settings are unchanged.
    if unsafe {
        ChangeServiceConfigW(
            service.0,
            SERVICE_NO_CHANGE,
            SERVICE_NO_CHANGE,
            SERVICE_NO_CHANGE,
            cmd.as_ptr(),
            ptr::null(),
            ptr::null_mut(),
            ptr::null(),
            ptr::null(),
            ptr::null(),
            ptr::null(),
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

pub fn update() -> io::Result<()> {
    let root = root()?;
    check_directory(&root)?;
    let service =
        Handle::open(SERVICE_QUERY_CONFIG | SERVICE_CHANGE_CONFIG | SERVICE_START | SERVICE_STOP)?;
    let old = Registration::read(&service, &root)?;
    if !old.compare().is_lt() {
        return Err(io::Error::from(io::ErrorKind::AlreadyExists));
    }
    check_directory(&old.dir)?;
    let new = Registration::current(&root, &old.owner);
    let running = match service.query()?.dwCurrentState {
        SERVICE_RUNNING => true,
        SERVICE_STOPPED => false,
        _ => return Err(io::Error::from(io::ErrorKind::ResourceBusy)),
    };

    // Stage and verify the whole package before interrupting the previous service.
    prepare(&new)?;
    if let Err(e) = stop(&service) {
        cleanup(&new.dir, false)?;
        return Err(e);
    }
    let switch = set_image(&service, &new).and_then(|()| start(&service));
    if let Err(error) = switch {
        // Keep both copies until the SCM points back to the original executable.
        stop(&service)?;
        set_image(&service, &old)?;
        let restart = if running { start(&service) } else { Ok(()) };
        cleanup(&new.dir, false)?;
        restart?;
        return Err(error);
    }
    // Older releases stored bin and vendor directly inside the shared root.
    cleanup(&old.dir, old.dir == root)
}

pub fn remove() -> io::Result<()> {
    let root = root()?;
    check_directory(&root)?;
    let service = Handle::open(SERVICE_QUERY_CONFIG | DELETE | SERVICE_STOP)?;
    let installed = Registration::read(&service, &root)?;
    stop_and_delete(&service)?;
    drop(service);
    cleanup(&installed.dir, false)?;
    if installed.dir != root {
        fs::remove_dir(root)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn install_conflict_requires_an_existing_folder_and_the_matching_error() -> io::Result<()> {
        let dir = env::temp_dir().join(format!("easyproxy-conflict-{}", std::process::id()));
        fs::create_dir(&dir)?;
        let error = create_directory(&dir).unwrap_err();
        assert!(directory_conflict(&dir, &error));
        assert!(!directory_conflict(
            &dir,
            &io::ErrorKind::PermissionDenied.into()
        ));
        assert!(!directory_conflict(&env::current_exe()?, &error));
        fs::remove_dir(&dir)?;
        assert!(!directory_conflict(&dir, &error));
        Ok(())
    }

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
        cleanup(&dir, false)?;
        assert!(!dir.exists());
        result
    }
}
