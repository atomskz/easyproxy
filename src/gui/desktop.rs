//! Windows notification-area integration, owned by the UI thread.
use super::{Mode, RoutingAction, State, Window, lang::translator};
use eframe::egui;
use raw_window_handle::{HasWindowHandle, RawWindowHandle};
use std::{cell::RefCell, rc::Weak};
use std::{
    io,
    path::{Path, PathBuf},
    ptr,
};
use windows_sys::{
    Win32::{
        Foundation::{HWND, POINT},
        UI::{Shell::*, WindowsAndMessaging::*},
    },
    core::w,
};

mod startup;
pub use startup::{refresh_startup, register};

const CALLBACK: u32 = WM_APP + 187;
const END_TRAY_START: u32 = WM_APP + 188;
const ROUTING_REQUESTED: u32 = WM_APP + 189;
const TRAY_ID: usize = 0x4550;
const HOST_ID: usize = TRAY_ID + 1;
const PROPERTY: *const u16 = w!("easyproxy.tray.1");
fn taskbar_created() -> u32 {
    static MESSAGE: std::sync::OnceLock<u32> = std::sync::OnceLock::new();
    // SAFETY: The message name is a static nul-terminated string.
    *MESSAGE.get_or_init(|| unsafe { RegisterWindowMessageW(w!("TaskbarCreated")) })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct TrayStatus {
    pub state: State,
    pub all_off: bool,
    pub action: Option<RoutingAction>,
    pub english: bool,
    pub error: bool,
}
impl TrayStatus {
    fn color(self) -> egui::Color32 {
        use egui::Color32;
        match self.state {
            State::Running if !self.all_off => Color32::from_rgb(12, 168, 111),
            State::Idle if self.error => Color32::from_rgb(207, 60, 78),
            State::Idle => Color32::from_rgb(113, 126, 146),
            _ => Color32::from_rgb(225, 151, 15),
        }
    }

    pub(super) fn label(self) -> &'static str {
        if self.all_off {
            translator(self.english)("Все правила выключены", "All rules are off")
        } else {
            self.state.label(self.english)
        }
    }

    fn tip(self) -> &'static str {
        if self.error {
            translator(self.english)("Ошибка · Откройте easyproxy", "Error · Open easyproxy")
        } else {
            self.label()
        }
    }

    fn menu_label(self) -> &'static str {
        let tr = translator(self.english);
        match self.action {
            Some(RoutingAction::Start(Mode::Https)) => tr(
                "Включить HTTPS (UDP через прокси блокируется)",
                "Enable HTTPS routing (proxied UDP blocked)",
            ),
            Some(RoutingAction::Start(Mode::Http)) => tr(
                "Включить HTTP (UDP через прокси блокируется)",
                "Enable HTTP routing (proxied UDP blocked)",
            ),
            Some(RoutingAction::Start(Mode::Socks5)) => {
                tr("Включить перенаправление", "Enable routing")
            }
            Some(RoutingAction::Stop) => tr("Выключить перенаправление", "Disable routing"),
            Some(RoutingAction::CancelWait) => tr("Отменить ожидание прокси", "Cancel proxy wait"),
            None if self.state == State::Idle => tr("Включить перенаправление", "Enable routing"),
            None => self.state.label(self.english),
        }
    }
}

// One notification icon per UI thread. The window procedure only sees a
// snapshot and a weak controller handle. Don't borrow across native calls:
// Windows may re-enter the subclass while displaying the popup menu.
struct Tray {
    hwnd: HWND,
    main: HWND,
    registered: bool,
    notified: bool,
    marker: Option<PathBuf>,
    status: TrayStatus,
    request: Option<RoutingAction>,
    window: Weak<RefCell<Window>>,
}
thread_local! {
    static TRAY: RefCell<Option<Tray>> = const { RefCell::new(None) };
}
fn current(hwnd: HWND) -> Option<TrayStatus> {
    TRAY.with_borrow(|slot| slot.as_ref().filter(|t| t.hwnd == hwnd).map(|t| t.status))
}

fn request(hwnd: HWND, status: TrayStatus) {
    let queued = TRAY.with_borrow_mut(|slot| {
        if let Some(tray) = slot
            && tray.hwnd == hwnd
            && tray.request.is_none()
            && status == tray.status
            && status.action.is_some()
        {
            tray.request = status.action;
            return true;
        }
        false
    });
    if queued {
        // Defer work until after TrackPopupMenu has unwound.
        // SAFETY: The tray host receives an integer-only message with no borrowed payload.
        unsafe { PostMessageW(hwnd, ROUTING_REQUESTED, 0, 0) };
    }
}

pub(super) fn take_request() -> Option<RoutingAction> {
    TRAY.with_borrow_mut(|slot| slot.as_mut()?.request.take())
}

pub(super) fn publish(next: TrayStatus) {
    let Some((hwnd, prev)) = TRAY.with_borrow(|slot| slot.as_ref().map(|t| (t.hwnd, t.status)))
    else {
        return;
    };
    if prev == next {
        return;
    }
    let updated = (prev.color() != next.color() || prev.tip() != next.tip())
        .then(|| notify(hwnd, NIM_MODIFY, next) || notify(hwnd, NIM_ADD, next));
    TRAY.with_borrow_mut(|slot| {
        if let Some(t) = slot
            && t.hwnd == hwnd
        {
            t.status = next;
            if let Some(ok) = updated {
                t.registered = ok;
            }
        }
    });
}

fn notify(hwnd: HWND, action: u32, status: TrayStatus) -> bool {
    let mut data = NOTIFYICONDATAW {
        cbSize: size_of::<NOTIFYICONDATAW>() as u32,
        hWnd: hwnd,
        uID: TRAY_ID as u32,
        uFlags: NIF_ICON | NIF_TIP | NIF_MESSAGE,
        uCallbackMessage: CALLBACK,
        ..Default::default()
    };
    if action == NIM_DELETE {
        // SAFETY: The shell identifies the icon by the initialized window and ID fields.
        return unsafe { Shell_NotifyIconW(action, &data) != 0 };
    }
    let tip = format!("easyproxy · {}", status.tip());
    let n = data.szTip.len() - 1;
    for (out, ch) in data.szTip[..n].iter_mut().zip(tip.encode_utf16()) {
        *out = ch;
    }
    let mut icon = super::view::colored_icon(status.color());
    for pixel in icon.rgba.as_chunks_mut::<4>().0 {
        pixel.swap(0, 2);
    }
    let mask = vec![0u8; (icon.width.div_ceil(16) * 2 * icon.height) as usize];
    // SAFETY: The mask and BGRA data cover every pixel. The shell copies the icon synchronously.
    unsafe {
        let owned = CreateIcon(
            ptr::null_mut(),
            icon.width as i32,
            icon.height as i32,
            1,
            32,
            mask.as_ptr(),
            icon.rgba.as_ptr(),
        );
        data.hIcon = if owned.is_null() {
            LoadIconW(ptr::null_mut(), IDI_APPLICATION)
        } else {
            owned
        };
        let ok = Shell_NotifyIconW(action, &data) != 0;
        if !owned.is_null() {
            DestroyIcon(owned);
        }
        ok
    }
}
// Remember delivery separately from editable preferences. Even a damaged or
// outdated settings file must not be overwritten when the window is closed.
fn notify_once(marker: Option<&Path>, send: impl FnOnce() -> bool) -> bool {
    if marker.is_some_and(Path::is_file) {
        return true;
    }
    if !send() {
        return false;
    }
    if let Some(path) = marker
        && let Some(parent) = path.parent()
    {
        let _ = std::fs::create_dir_all(parent).and_then(|_| std::fs::File::create_new(path));
    }
    true
}

fn show_close_notice(hwnd: HWND, english: bool) -> bool {
    #[cfg(test)]
    tray_tests::CLOSE_NOTICES.with(|count| count.set(count.get() + 1));
    let tr = translator(english);
    let mut data = NOTIFYICONDATAW {
        cbSize: size_of::<NOTIFYICONDATAW>() as u32,
        hWnd: hwnd,
        uID: TRAY_ID as u32,
        uFlags: NIF_INFO,
        dwInfoFlags: NIIF_INFO | NIIF_NOSOUND,
        ..Default::default()
    };
    let title = tr(
        "easyproxy свёрнута в трей",
        "easyproxy is in the system tray",
    );
    let text = tr(
        "Щёлкните по значку, чтобы открыть окно. Чтобы закрыть программу, нажмите на значок правой кнопкой и выберите «Выход».",
        "Click the icon to open the window. To quit, right-click the icon and select Exit.",
    );
    for (out, ch) in data.szInfoTitle.iter_mut().zip(title.encode_utf16()) {
        *out = ch;
    }
    for (out, ch) in data.szInfo.iter_mut().zip(text.encode_utf16()) {
        *out = ch;
    }
    // SAFETY: The shell reads the fixed-size text buffers before returning.
    unsafe { Shell_NotifyIconW(NIM_MODIFY, &data) != 0 }
}

fn first_close() {
    let pending = TRAY.with_borrow(|slot| {
        let tray = slot.as_ref()?;
        (!tray.notified).then(|| (tray.hwnd, tray.status.english, tray.marker.clone()))
    });
    if let Some((hwnd, english, marker)) = pending
        && notify_once(marker.as_deref(), || show_close_notice(hwnd, english))
    {
        TRAY.with_borrow_mut(|slot| {
            if let Some(t) = slot {
                t.notified = true;
            }
        });
    }
}

fn main_window() -> HWND {
    TRAY.with_borrow(|slot| slot.as_ref().map_or(ptr::null_mut(), |t| t.main))
}

fn restore(hwnd: HWND) {
    let main = main_window();
    // SAFETY: Both windows belong to the UI thread, which owns the current tray state.
    unsafe {
        if main.is_null() {
            PostMessageW(hwnd, END_TRAY_START, 0, 0);
        } else {
            ShowWindow(main, SW_RESTORE);
            SetForegroundWindow(main);
        }
    }
}
pub fn restore_existing(at_sign_in: bool) -> bool {
    unsafe extern "system" fn visit(hwnd: HWND, result: isize) -> i32 {
        // SAFETY: EnumWindows calls synchronously, with a pointer to our local handle.
        unsafe {
            if !GetPropW(hwnd, PROPERTY).is_null() {
                *(result as *mut HWND) = hwnd;
                return 0;
            }
        }
        1
    }
    let mut found: HWND = ptr::null_mut();
    // SAFETY: visit runs synchronously and found is writable until enumeration ends.
    unsafe {
        EnumWindows(Some(visit), (&mut found as *mut HWND) as isize);
        if found.is_null() {
            return false;
        }
        // A second logon invocation must not open a window the user hid.
        if !at_sign_in {
            PostMessageW(found, CALLBACK, TRAY_ID, WM_LBUTTONUP as isize);
        }
    }
    true
}
const OPEN: u32 = 1;
const ROUTING: u32 = 2;
const EXIT: u32 = 3;

fn create_menu(status: TrayStatus) -> HMENU {
    let tr = translator(status.english);
    // SAFETY: AppendMenuW copies each nul-terminated label while its buffer is live.
    unsafe {
        let menu = CreatePopupMenu();
        if menu.is_null() {
            return menu;
        }
        let append = |id: u32, text: &str, flags: u32| {
            let text: Vec<u16> = text.encode_utf16().chain([0]).collect();
            AppendMenuW(menu, flags, id as usize, text.as_ptr()) != 0
        };
        let enabled = if status.action.is_some() {
            MF_ENABLED
        } else {
            MF_GRAYED
        };
        if !append(OPEN, tr("Открыть easyproxy", "Open easyproxy"), MF_STRING)
            || !append(ROUTING, status.menu_label(), MF_STRING | enabled)
            || !append(0, "", MF_SEPARATOR)
            || !append(EXIT, tr("Выход", "Exit"), MF_STRING)
        {
            DestroyMenu(menu);
            return ptr::null_mut();
        }
        menu
    }
}

fn menu(hwnd: HWND, status: TrayStatus) {
    // SAFETY: the popup owns no resources beyond the synchronous menu call.
    let action = unsafe {
        let menu = create_menu(status);
        if menu.is_null() {
            return;
        }
        let mut p = POINT::default();
        GetCursorPos(&mut p);
        SetForegroundWindow(hwnd);
        let action = TrackPopupMenu(
            menu,
            TPM_RETURNCMD | TPM_RIGHTBUTTON,
            p.x,
            p.y,
            0,
            hwnd,
            ptr::null(),
        );
        DestroyMenu(menu);
        PostMessageW(hwnd, WM_NULL, 0, 0);
        action as u32
    };
    select(hwnd, status, action);
}
fn select(hwnd: HWND, status: TrayStatus, action: u32) {
    match action {
        OPEN => restore(hwnd),
        ROUTING => request(hwnd, status),
        // SAFETY: Only the UI thread removes its own subclass and posts integer messages.
        EXIT => unsafe {
            let main = main_window();
            if main.is_null() {
                PostMessageW(hwnd, END_TRAY_START, 1, 0);
            } else {
                // Only an explicit Exit bypasses close-to-tray.
                RemoveWindowSubclass(main, Some(main_proc), TRAY_ID);
                PostMessageW(main, WM_CLOSE, 0, 0);
                if IsWindowVisible(main) == 0 {
                    PostMessageW(main, WM_PAINT, 0, 0);
                }
            }
        },
        _ => {}
    }
}

// Explorer can restart or be unavailable at sign-in. Keep the receiver
// alive and retry registration on its timer, even if the status is unchanged.
fn ensure_icon() -> bool {
    let Some((hwnd, status, registered)) =
        TRAY.with_borrow(|slot| slot.as_ref().map(|t| (t.hwnd, t.status, t.registered)))
    else {
        return false;
    };
    if registered {
        return true;
    }
    let ok = notify(hwnd, NIM_ADD, status) || notify(hwnd, NIM_MODIFY, status);
    TRAY.with_borrow_mut(|slot| {
        if let Some(t) = slot {
            t.registered = ok;
        }
    });
    ok
}

unsafe extern "system" fn main_proc(
    hwnd: HWND,
    msg: u32,
    wp: usize,
    lp: isize,
    _id: usize,
    _data: usize,
) -> isize {
    if msg == WM_CLOSE {
        // Keep a visible control surface while the notification area is unavailable.
        // SAFETY: This callback runs on the thread owning the live main window.
        unsafe {
            if IsWindowVisible(hwnd) != 0 && ensure_icon() {
                ShowWindow(hwnd, SW_HIDE);
                if IsWindowVisible(hwnd) == 0 {
                    first_close();
                }
            }
        }
        return 0;
    }
    if msg == WM_NCDESTROY {
        // SAFETY: Remove the exact callback and ID used when attaching this window.
        unsafe { RemoveWindowSubclass(hwnd, Some(main_proc), TRAY_ID) };
        TRAY.with_borrow_mut(|slot| {
            if let Some(t) = slot {
                t.main = ptr::null_mut();
            }
        });
    }
    // SAFETY: Forward the original callback parameters while the subclass chain is active.
    unsafe { DefSubclassProc(hwnd, msg, wp, lp) }
}

unsafe extern "system" fn handle(
    hwnd: HWND,
    msg: u32,
    wp: usize,
    lp: isize,
    _id: usize,
    _data: usize,
) -> isize {
    match msg {
        // The invisible notification host is destroyed only by Desktop::drop.
        WM_CLOSE => return 0,
        WM_TIMER | ROUTING_REQUESTED if msg == ROUTING_REQUESTED || wp == TRAY_ID => {
            ensure_icon();
            let main = main_window();
            if main.is_null()
                // SAFETY: The tray host and main window share this UI thread.
                || (msg == WM_TIMER && unsafe { IsWindowVisible(main) != 0 && IsIconic(main) == 0 })
            {
                return 0;
            }
            let window = TRAY.with_borrow(|slot| slot.as_ref()?.window.upgrade());
            if let Some(window) = window
                && let Ok(mut app) = window.try_borrow_mut()
            {
                app.tick();
                let status = app.tray_status(app.config.prefs.english);
                drop(app);
                publish(status);
            }
            return 0;
        }
        CALLBACK if wp == TRAY_ID => {
            match lp as u32 {
                WM_LBUTTONUP | WM_LBUTTONDBLCLK | NIN_BALLOONUSERCLICK => restore(hwnd),
                WM_RBUTTONUP | WM_CONTEXTMENU => {
                    if let Some(status) = current(hwnd) {
                        menu(hwnd, status);
                    }
                }
                _ => {}
            }
            return 0;
        }
        other if other != 0 && other == taskbar_created() => {
            TRAY.with_borrow_mut(|slot| {
                if let Some(t) = slot {
                    t.registered = false;
                }
            });
            ensure_icon();
        }
        _ => {}
    }
    // SAFETY: Forward the original callback parameters while the subclass chain is active.
    unsafe { DefSubclassProc(hwnd, msg, wp, lp) }
}

#[derive(Debug, PartialEq, Eq)]
pub enum TrayAction {
    Open,
    Exit,
}

/// A single hidden top-level window owns the icon throughout the session.
/// Opening eframe after a tray-only launch leaves the original icon intact.
#[derive(Default)]
pub struct Desktop {
    host: HWND,
}
impl Desktop {
    fn ensure_host(&mut self, status: TrayStatus) -> io::Result<HWND> {
        if !self.host.is_null() {
            publish(status);
            return Ok(self.host);
        }
        if TRAY.with_borrow(Option::is_some) {
            return Err(io::Error::other("cannot install tray handler"));
        }
        // SAFETY: STATIC is a system class. The UI thread takes ownership of the new host.
        let hwnd = unsafe {
            CreateWindowExW(
                WS_EX_TOOLWINDOW,
                w!("STATIC"),
                w!("easyproxy"),
                WS_POPUP,
                0,
                0,
                0,
                0,
                ptr::null_mut(),
                ptr::null_mut(),
                ptr::null_mut(),
                ptr::null(),
            )
        };
        if hwnd.is_null() {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: The host was created on this thread. The callback and property name are static.
        if unsafe {
            SetWindowSubclass(hwnd, Some(handle), TRAY_ID, 0) == 0
                || SetPropW(hwnd, PROPERTY, HOST_ID as *mut _) == 0
                || SetTimer(hwnd, TRAY_ID, 200, None) == 0
        } {
            // SAFETY: Registration failed before ownership was transferred to Desktop.
            unsafe { DestroyWindow(hwnd) };
            return Err(io::Error::other("cannot install tray handler"));
        }
        self.host = hwnd;
        TRAY.set(Some(Tray {
            hwnd,
            main: ptr::null_mut(),
            status,
            request: None,
            window: Weak::new(),
            registered: false,
            notified: false,
            marker: super::config::profile_dir()
                .ok()
                .map(|path| path.join("tray-notice-shown")),
        }));
        ensure_icon();
        Ok(hwnd)
    }

    pub(super) fn attach_window(
        &mut self,
        cc: &eframe::CreationContext<'_>,
        window: Weak<RefCell<Window>>,
        status: TrayStatus,
    ) -> io::Result<()> {
        let main = match cc.window_handle().map(|h| h.as_raw()) {
            Ok(RawWindowHandle::Win32(h)) => h.hwnd.get() as HWND,
            _ => return Err(io::Error::other("cannot install tray handler")),
        };
        self.ensure_host(status)?;
        // SAFETY: eframe provided this thread's live Win32 window. The subclass uses no raw state.
        if unsafe { SetWindowSubclass(main, Some(main_proc), TRAY_ID, 0) } == 0 {
            return Err(io::Error::other("cannot install tray handler"));
        }
        TRAY.with_borrow_mut(|slot| {
            if let Some(t) = slot {
                t.main = main;
                t.window = window;
            }
        });
        Ok(())
    }

    pub(super) fn run_in_tray(
        &mut self,
        mut tick: impl FnMut() -> TrayStatus,
    ) -> io::Result<TrayAction> {
        let hwnd = self.ensure_host(tick())?;
        let start = std::time::Instant::now();
        // SAFETY: Only messages obtained by GetMessageW on this thread are dispatched.
        unsafe {
            let mut msg = MSG::default();
            loop {
                match GetMessageW(&mut msg, ptr::null_mut(), 0, 0) {
                    -1 => return Err(io::Error::last_os_error()),
                    0 => return Ok(TrayAction::Exit),
                    _ => {}
                }
                if msg.hwnd == hwnd {
                    match msg.message {
                        END_TRAY_START => {
                            if msg.wParam != 0 {
                                return Ok(TrayAction::Exit);
                            }
                            publish(tick());
                            return Ok(TrayAction::Open);
                        }
                        ROUTING_REQUESTED | WM_TIMER
                            if msg.message == ROUTING_REQUESTED || msg.wParam == TRAY_ID =>
                        {
                            if !ensure_icon()
                                && start.elapsed() >= std::time::Duration::from_secs(4)
                            {
                                return Err(io::Error::other("cannot add tray icon"));
                            }
                            publish(tick());
                            continue;
                        }
                        _ => {}
                    }
                }
                TranslateMessage(&msg);
                DispatchMessageW(&msg);
            }
        }
    }
}
impl Drop for Desktop {
    fn drop(&mut self) {
        if self.host.is_null() {
            return;
        }
        if let Some(tray) = TRAY.take() {
            if !tray.main.is_null() {
                // SAFETY: The UI thread detaches its original callback before releasing the tray state.
                unsafe { RemoveWindowSubclass(tray.main, Some(main_proc), TRAY_ID) };
            }
            notify(self.host, NIM_DELETE, tray.status);
        }
        // SAFETY: The host belongs to this Desktop and is destroyed once, on its creating thread.
        unsafe {
            KillTimer(self.host, TRAY_ID);
            RemovePropW(self.host, PROPERTY);
            RemoveWindowSubclass(self.host, Some(handle), TRAY_ID);
            DestroyWindow(self.host);
        }
    }
}
#[cfg(test)]
mod tray_tests;

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    #[ignore = "Requires an interactive desktop with the Windows notification area"]
    fn tray_host_stays_hidden_until_open_or_exit() -> io::Result<()> {
        use windows_sys::Win32::System::Threading::GetCurrentThreadId;
        unsafe extern "system" fn find(hwnd: HWND, out: isize) -> i32 {
            if current(hwnd).is_some() {
                // EnumThreadWindows is synchronous and only visits this test's thread.
                // SAFETY: EnumThreadWindows passes the writable HWND provided by the test below.
                unsafe { *(out as *mut HWND) = hwnd };
                return 0;
            }
            1
        }
        for expected in [TrayAction::Open, TrayAction::Exit] {
            let mut ticks = 0;
            let mut hwnd: HWND = ptr::null_mut();
            let status = TrayStatus {
                state: State::Idle,
                all_off: false,
                action: Some(RoutingAction::Start(Mode::Socks5)),
                english: false,
                error: false,
            };
            let mut desktop = Desktop::default();
            let result = desktop.run_in_tray(|| {
                ticks += 1;
                assert!(ticks < 30, "tray callback did not terminate the loop");
                // SAFETY: Enumeration is synchronous and the output slot outlives the callback.
                unsafe {
                    EnumThreadWindows(
                        GetCurrentThreadId(),
                        Some(find),
                        (&mut hwnd as *mut HWND) as isize,
                    );
                    if hwnd.is_null() {
                        return status;
                    }
                    assert_eq!(IsWindowVisible(hwnd), 0);
                    if ticks >= 3 {
                        let sent = if expected == TrayAction::Open {
                            PostMessageW(hwnd, CALLBACK, TRAY_ID, WM_LBUTTONUP as isize)
                        } else {
                            select(hwnd, status, EXIT);
                            1
                        };
                        assert_ne!(sent, 0);
                    }
                }
                status
            })?;
            assert_eq!(result, expected);
            assert!(!hwnd.is_null());
            assert_eq!(current(hwnd), Some(status));
            drop(desktop);
            // SAFETY: IsWindow checks the numeric handle after its owner has been dropped.
            assert_eq!(unsafe { IsWindow(hwnd) }, 0);
        }
        Ok(())
    }
}
