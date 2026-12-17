use easyproxy::divert::{route::same_exe, user_process};
use eframe::egui;
use std::{
    io,
    mem::size_of,
    os::windows::ffi::OsStrExt,
    path::{Path, PathBuf},
    ptr,
    sync::mpsc::{self, Receiver},
    thread,
    time::Duration,
};
use windows_sys::Win32::{
    Foundation::{CloseHandle, INVALID_HANDLE_VALUE},
    Graphics::Gdi::*,
    System::Diagnostics::ToolHelp::*,
    UI::{
        Shell::{SHFILEINFOW, SHGFI_ICON, SHGetFileInfoW},
        WindowsAndMessaging::{DI_NORMAL, DestroyIcon, DrawIconEx},
    },
};

pub fn local_time() -> String {
    let mut time = windows_sys::Win32::Foundation::SYSTEMTIME::default();
    // SAFETY: GetLocalTime writes to a valid SYSTEMTIME for this call.
    unsafe { windows_sys::Win32::System::SystemInformation::GetLocalTime(&mut time) };
    format!("{:02}:{:02}:{:02}", time.wHour, time.wMinute, time.wSecond)
}

pub fn processes() -> io::Result<Vec<PathBuf>> {
    let mut ids = Vec::new();
    // SAFETY: ToolHelp writes one initialized PROCESSENTRY32W at a time.
    unsafe {
        let snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if snap == INVALID_HANDLE_VALUE {
            return Err(io::Error::last_os_error());
        }
        let mut item = PROCESSENTRY32W {
            dwSize: size_of::<PROCESSENTRY32W>() as u32,
            ..Default::default()
        };
        let mut ok = Process32FirstW(snap, &mut item);
        while ok != 0 {
            ids.push(item.th32ProcessID);
            ok = Process32NextW(snap, &mut item);
        }
        CloseHandle(snap);
    }
    let own = std::env::current_exe()?;
    let paths: Vec<_> = ids
        .into_iter()
        .filter_map(user_process)
        .filter(|p| !same_exe(p, &own))
        .collect();
    Ok(unique_processes(paths))
}

fn unique_processes(mut paths: Vec<PathBuf>) -> Vec<PathBuf> {
    paths.sort_by_cached_key(|p| p.to_string_lossy().to_lowercase());
    paths.dedup_by(|a, b| same_exe(a, b));
    paths.sort_by_cached_key(|p| name(p).to_lowercase());
    paths
}
pub fn monitor() -> Receiver<io::Result<Vec<PathBuf>>> {
    let (tx, rx) = mpsc::sync_channel(1);
    thread::spawn(move || {
        while tx.send(processes()).is_ok() {
            thread::sleep(Duration::from_secs(2))
        }
    });
    rx
}
pub fn name(path: &Path) -> String {
    path.file_name()
        .unwrap_or_default()
        .to_string_lossy()
        .into_owned()
}

pub fn icon(path: &Path) -> Option<egui::ColorImage> {
    let file: Vec<_> = path.as_os_str().encode_wide().chain([0]).collect();
    // SAFETY: draw a shell-owned copy of the icon into a 32x32 top-down
    // bitmap. Copy pixels before restoring and releasing all GDI objects.
    unsafe {
        let mut entry = SHFILEINFOW::default();
        if SHGetFileInfoW(
            file.as_ptr(),
            0,
            &mut entry,
            size_of::<SHFILEINFOW>() as u32,
            SHGFI_ICON,
        ) == 0
        {
            return None;
        }
        let icon = entry.hIcon;
        if icon.is_null() {
            return None;
        }
        let dc = CreateCompatibleDC(ptr::null_mut());
        if dc.is_null() {
            DestroyIcon(icon);
            return None;
        }
        let info = BITMAPINFO {
            bmiHeader: BITMAPINFOHEADER {
                biSize: size_of::<BITMAPINFOHEADER>() as u32,
                biWidth: 32,
                biHeight: -32,
                biPlanes: 1,
                biBitCount: 32,
                biCompression: BI_RGB,
                ..Default::default()
            },
            ..Default::default()
        };
        let mut bits = ptr::null_mut();
        let bitmap = CreateDIBSection(dc, &info, DIB_RGB_COLORS, &mut bits, ptr::null_mut(), 0);
        let mut result = None;
        if !bitmap.is_null() {
            let prev = SelectObject(dc, bitmap);
            ptr::write_bytes(bits.cast::<u8>(), 0, 4096);
            if DrawIconEx(dc, 0, 0, icon, 32, 32, 0, ptr::null_mut(), DI_NORMAL) != 0 {
                GdiFlush();
                let mut rgba = std::slice::from_raw_parts(bits.cast::<u8>(), 4096).to_vec();
                for px in rgba.as_chunks_mut::<4>().0 {
                    px.swap(0, 2);
                }
                result = Some(egui::ColorImage::from_rgba_premultiplied([32, 32], &rgba));
            }
            SelectObject(dc, prev);
            DeleteObject(bitmap);
        }
        DeleteDC(dc);
        DestroyIcon(icon);
        result
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn process_paths_with_different_casing_are_deduplicated() {
        let paths = unique_processes(vec![
            r"C:\Test\App.exe".into(),
            r"C:\Tools\App.exe".into(),
            r"c:\test\APP.EXE".into(),
            r"C:\Игры\Тест.exe".into(),
            r"c:\игры\тест.exe".into(),
        ]);
        assert_eq!(paths.len(), 3);
        assert!(
            paths
                .iter()
                .any(|p| same_exe(p, Path::new(r"C:\Tools\App.exe")))
        );
    }
}
