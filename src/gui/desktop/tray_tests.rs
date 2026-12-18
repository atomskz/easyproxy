//! Exercise the actual window, popup menu and shell icon without modifying
//! Run, launching an elevated worker or capturing any traffic.
use super::super::{Command, Config, Controller, Item, Window};
use super::*;
use easyproxy::{divert::route::Snapshot, ipc::Event};
use std::sync::mpsc;
use std::time::{Duration, Instant};

thread_local! {
    pub(super) static CLOSE_NOTICES: std::cell::Cell<u32> = const { std::cell::Cell::new(0) };
}

fn test_window() -> Window {
    let mut config = Config::default();
    config.apps.push(Item {
        path: "tray-fixture.exe".into(),
        enabled: true,
        filter: Default::default(),
    });
    let mut app = Window::new(config, false);
    app.connect = |start, required| {
        assert!(!required, "a menu command is a manual start");
        assert!(matches!(start, Command::Start(Mode::Socks5, _, paths, None)
            if paths.len() == 1 && paths[0].path.to_str() == Some("tray-fixture.exe")));
        let (commands, rx) = mpsc::channel();
        let (tx, events) = mpsc::channel();
        std::thread::spawn(move || {
            tx.send(Event::Applied(Snapshot::default())).unwrap();
            assert!(matches!(
                rx.recv_timeout(Duration::from_secs(8)),
                Ok(Command::Stop)
            ));
            tx.send(Event::Stopped(Snapshot::default())).unwrap();
        });
        Controller { commands, events }
    };
    app
}

#[test]
fn tray_labels_colors_and_stale_commands() {
    let mut app = test_window();
    let idle = app.tray_status(false);
    assert_eq!(idle.menu_label(), "Включить перенаправление");
    assert_eq!(app.tray_status(true).menu_label(), "Enable routing");
    app.config.mode = Mode::Http;
    app.apply_tray_action(idle.action.unwrap());
    assert_eq!(app.state, State::Idle);
    assert!(app.tray_status(false).menu_label().contains("UDP"));
    app.config.apps[0].enabled = false;
    assert!(app.routing_action().is_none());
    app.state = State::Running;
    let paused = app.tray_status(false);
    assert_eq!(paused.tip(), "Все правила выключены");
    assert_eq!(app.tray_status(true).tip(), "All rules are off");
    assert_eq!(paused.action, Some(RoutingAction::Stop));
    app.config.apps[0].enabled = true;
    let active = app.tray_status(false);
    assert_ne!(paused.color(), active.color());
    assert_eq!(active.menu_label(), "Выключить перенаправление");
    assert_eq!(app.tray_status(true).menu_label(), "Disable routing");
    app.state = State::Waiting;
    let waiting = app.tray_status(false);
    assert_eq!(waiting.action, Some(RoutingAction::CancelWait));
    app.waiting = Some(crate::session::wait_for_proxy(
        easyproxy::proxy::Endpoint::Ip(Mode::Http.default_server()),
        Some(Duration::ZERO),
    ));
    app.apply_tray_action(RoutingAction::CancelWait);
    assert_eq!(app.state, State::Idle);
    assert!(app.waiting.is_none());
    app.config.apps[0].enabled = true;
    app.apply_tray_action(RoutingAction::Stop);
    assert_eq!(app.state, State::Idle);
    app.config.port.clear();
    app.apply_tray_action(RoutingAction::Start(Mode::Http));
    let failed = app.tray_status(false);
    assert!(failed.error);
    assert_eq!(failed.action, Some(RoutingAction::Start(Mode::Http)));
    for state in [State::Starting, State::Updating, State::Stopping] {
        app.state = state;
        let progress = app.tray_status(false);
        assert!(progress.action.is_none());
        assert_eq!(progress.color(), waiting.color());
    }
    let colors = [idle, active, waiting, failed].map(|s| s.color());
    for (i, c) in colors.iter().enumerate() {
        assert!(!colors[..i].contains(c));
        let icon = super::super::view::colored_icon(*c);
        assert_eq!(icon.rgba.as_chunks::<4>().0[32 * 64 + 10], c.to_array());
    }
}

#[derive(Default)]
struct Cycle {
    step: u8,
}

impl Cycle {
    fn advance(&mut self, hwnd: HWND) -> bool {
        // SAFETY: Both windows belong to the event loop running this test.
        unsafe {
            assert_eq!(IsWindowVisible(hwnd), 0);
            assert_eq!(IsWindowVisible(main_window()), 0);
        }
        let status = current(hwnd).expect("attached tray");
        let popup = create_menu(status);
        assert!(!popup.is_null());
        // SAFETY: The test owns the menu, reads it synchronously, then destroys it once.
        let (id, flags) = unsafe {
            let id = GetMenuItemID(popup, 1);
            let flags = GetMenuState(popup, id, MF_BYCOMMAND);
            DestroyMenu(popup);
            (id, flags)
        };
        assert_eq!(id, ROUTING);
        assert_eq!(flags & MF_GRAYED == 0, status.action.is_some());
        match (self.step, status.state) {
            (0, State::Idle) | (1, State::Running) => {
                assert!(!status.error);
                select(hwnd, status, id);
                self.step += 1;
            }
            (2, State::Idle) => {
                assert!(!status.error);
                return true;
            }
            _ => {}
        }
        false
    }
}

#[test]
#[ignore = "Requires an interactive Windows desktop"]
fn tray_cycle_before_first_open() -> io::Result<()> {
    let mut app = test_window();
    let mut cycle = Cycle::default();
    let start = Instant::now();
    let result = Desktop::default().run_in_tray(|| {
        assert!(start.elapsed() < Duration::from_secs(7));
        app.tick();
        if let Some(hwnd) = TRAY.with_borrow(|slot| slot.as_ref().map(|t| t.hwnd))
            && cycle.advance(hwnd)
        {
            select(hwnd, current(hwnd).unwrap(), EXIT);
        }
        app.tray_status(false)
    })?;
    assert_eq!(result, TrayAction::Exit);
    assert_eq!(cycle.step, 2);
    assert!(app.worker.is_none());
    Ok(())
}

#[test]
fn first_close_is_persistent_and_retries_failed_notification() -> io::Result<()> {
    let path = std::env::temp_dir().join(format!("easyproxy-close-test-{}", std::process::id()));
    assert!(!path.exists());
    assert!(!notify_once(Some(&path), || false));
    assert!(!path.exists());
    assert!(notify_once(Some(&path), || true));
    assert!(path.is_file());
    assert!(notify_once(Some(&path), || panic!(
        "duplicate notification"
    )));
    std::fs::remove_file(path)
}

#[test]
#[ignore = "Shows the first-close notification on the Windows desktop"]
fn tray_cycle_after_close_to_tray() {
    // winit allows one event loop per process. Exercise two actual launches
    // against one isolated local profile, including the first-close marker.
    const PHASE: &str = "EASYPROXY_TEST_TRAY_LAUNCH";
    if let Ok(phase) = std::env::var(PHASE) {
        window_cycle(phase == "second");
        return;
    }
    let root = std::env::temp_dir().join(format!("easyproxy-tray-{}", std::process::id()));
    std::fs::create_dir(&root).unwrap();
    let profile = root.join("easyproxy");
    let marker = profile.join("tray-notice-shown");
    for phase in ["first", "second"] {
        let result = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--ignored",
                "--exact",
                "desktop::tray_tests::tray_cycle_after_close_to_tray",
                "--nocapture",
            ])
            .env("LOCALAPPDATA", &root)
            .env(PHASE, phase)
            .status()
            .unwrap();
        assert!(result.success(), "{phase} launch failed");
        assert!(marker.is_file());
    }
    std::fs::remove_file(marker).unwrap();
    std::fs::remove_dir(profile).unwrap();
    std::fs::remove_dir(root).unwrap();
}

fn window_cycle(start_hidden: bool) {
    use std::{cell::Cell, rc::Rc};
    use winit::platform::windows::EventLoopBuilderExtWindows;
    let marker = super::super::config::profile_dir()
        .unwrap()
        .join("tray-notice-shown");
    assert_eq!(marker.is_file(), start_hidden);
    let mut app = test_window();
    if start_hidden {
        let status = app.tray_status(false);
        let mut opened = false;
        let result = app
            .desktop
            .run_in_tray(|| {
                if !opened
                    && let Some(hwnd) = TRAY.with_borrow(|slot| slot.as_ref().map(|t| t.hwnd))
                {
                    opened = true;
                    select(hwnd, status, OPEN);
                }
                status
            })
            .unwrap();
        assert_eq!(result, TrayAction::Open);
        assert!(TRAY.with_borrow(|s| s.as_ref().is_some_and(|t| !t.notified)));
    }
    let initial_host = app.desktop.host as usize;
    let done = Rc::new(Cell::new(false));
    let finished = done.clone();
    let test_marker = marker.clone();
    let opts = eframe::NativeOptions {
        event_loop_builder: Some(Box::new(move |builder| {
            let mut cycle = Cycle::default();
            let start = Instant::now();
            let mut phase = 0;
            builder.with_any_thread(true).with_msg_hook(move |raw| {
                // SAFETY: winit passes a live MSG pointer to this hook. No reference escapes the hook.
                let msg = unsafe { &*raw.cast::<MSG>() };
                let host = msg.hwnd;
                let Some(status) = current(host) else {
                    return false;
                };
                if msg.message == CALLBACK && msg.lParam as u32 == NIN_BALLOONSHOW {
                    println!("Windows reported showing the tray notification");
                }
                if msg.message != WM_TIMER || msg.wParam != TRAY_ID {
                    return false;
                }
                let main = main_window();
                // SAFETY: The hook runs on the thread owning the main window.
                let visible = unsafe { IsWindowVisible(main) != 0 };
                if start.elapsed() > Duration::from_secs(8) {
                    select(host, status, EXIT);
                    return false;
                }
                assert!(TRAY.with_borrow(|slot| slot.as_ref().unwrap().registered));
                if start_hidden {
                    assert_eq!(host as usize, initial_host);
                }
                match (phase, visible) {
                    (0, true) => {
                        // SAFETY: WM_CLOSE carries no pointers and targets the test window.
                        unsafe { PostMessageW(main, WM_CLOSE, 0, 0) };
                        phase = 1;
                    }
                    (1, false) => {
                        assert!(test_marker.is_file());
                        assert!(TRAY.with_borrow(|slot| slot.as_ref().unwrap().notified));
                        select(host, status, OPEN);
                        phase = 2;
                    }
                    (2, true) => {
                        // SAFETY: WM_CLOSE carries no pointers and targets the test window.
                        unsafe { PostMessageW(main, WM_CLOSE, 0, 0) };
                        phase = 3;
                    }
                    (3, false) if cycle.advance(host) => {
                        finished.set(true);
                        select(host, status, EXIT);
                    }
                    _ => {}
                }
                false
            });
        })),
        viewport: egui::ViewportBuilder::default().with_inner_size([556., 606.]),
        ..Default::default()
    };
    eframe::run_native(
        "easyproxy tray test",
        opts,
        Box::new(move |cc| Ok(Box::new(app.attach_window(cc)))),
    )
    .unwrap();
    assert!(done.get(), "hidden GUI did not complete routing cycle");
    assert!(TRAY.with_borrow(Option::is_none));
    let sent = CLOSE_NOTICES.get();
    assert_eq!(sent, u32::from(!start_hidden));
    println!("Start in tray = {start_hidden}, close notifications = {sent}");
}
