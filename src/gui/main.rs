#![windows_subsystem = "windows"]
mod check;
mod config;
mod desktop;
mod diagnostics;
mod journal;
mod lang;
mod session;
mod system;
mod usage;
mod view;

use config::{Config, Item};
use easyproxy::divert::route::{matches_exe, normalize_selector, overlap};
use easyproxy::ipc::{self, Command, Controller};
use easyproxy::tunnel::Mode;
use eframe::egui;
use journal::{Event as LogEvent, Journal};
use session::ProxyWait;
use std::{
    cell::RefCell,
    collections::HashMap,
    path::PathBuf,
    rc::Rc,
    sync::mpsc::{self, Receiver},
    thread,
    time::{Duration, Instant},
};
use usage::Usage;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum State {
    Idle,
    Waiting,
    Starting,
    Running,
    Updating,
    Stopping,
}
impl State {
    fn label(self, english: bool) -> &'static str {
        let tr = lang::translator(english);
        match self {
            State::Idle => tr("Выключено", "Off"),
            State::Waiting => tr("Ожидание прокси…", "Waiting for proxy…"),
            State::Starting => tr("Запуск…", "Starting…"),
            State::Stopping => tr("Остановка…", "Stopping…"),
            State::Updating => tr("Применяем правила…", "Updating rules…"),
            State::Running => tr("Перенаправление включено", "Routing enabled"),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RoutingAction {
    Start(Mode),
    Stop,
    CancelWait,
}
#[derive(Copy, Clone)]
enum Dialog {
    Add,
    Details(usize),
    Filters(usize),
    Info,
    Diagnostics,
    Help,
    ConfirmHttp,
    Settings,
    Auth,
    ByName,
}
struct Window {
    config: Config,
    desktop: desktop::Desktop,
    service: Result<ipc::service::State, String>,
    service_job: Option<ServiceJob>,
    service_check: Instant,
    login: easyproxy::socks::Credentials,
    dialog_error: Option<String>,
    resize: Option<egui::Vec2>,
    pending: Option<Vec<Item>>,
    state: State,
    connect: fn(Command, bool) -> Controller,
    worker: Option<Controller>,
    waiting: Option<ProxyWait>,
    usage: Usage,
    journal: Journal,
    processes: Vec<PathBuf>,
    scan: Option<Receiver<std::io::Result<Vec<PathBuf>>>>,
    icons: HashMap<PathBuf, Option<egui::TextureHandle>>,
    checking: Option<Receiver<Result<String, String>>>,
    notice: Option<(String, bool)>,
    dialog: Option<Dialog>,
    filters: view::FilterDraft,
    closing_popup: Option<view::ClosingPopup>,
    query: String,
    focus_search: bool,
    started: Option<Instant>,
    elapsed: Duration,
    save_at: Option<Instant>,
}
struct ServiceJob {
    action: ipc::service::Action,
    result: Receiver<std::io::Result<()>>,
}
// A hidden Win32 window may never receive a repaint. Its native timer and
// the visible eframe UI drive the same controller on the same thread.
struct AttachedWindow(Rc<RefCell<Window>>);
impl eframe::App for AttachedWindow {
    fn update(&mut self, ctx: &egui::Context, frame: &mut eframe::Frame) {
        self.0.borrow_mut().update(ctx, frame);
    }
    fn on_exit(&mut self, gl: Option<&eframe::glow::Context>) {
        self.0.borrow_mut().on_exit(gl);
    }
}
impl Window {
    fn attach_window(mut self, cc: &eframe::CreationContext<'_>) -> AttachedWindow {
        self.scan = Some(system::monitor());
        view::fonts(&cc.egui_ctx);
        let prefs = &self.config.prefs;
        cc.egui_ctx.options_mut(|o| {
            o.zoom_with_keyboard = false;
            o.zoom_factor = prefs.scale as f32 / 100.;
        });
        let status = self.tray_status(prefs.english);
        let window = Rc::new(RefCell::new(self));
        {
            let mut app = window.borrow_mut();
            if let Err(e) = app
                .desktop
                .attach_window(cc, Rc::downgrade(&window), status)
            {
                app.fail(e);
            }
        }
        AttachedWindow(window)
    }

    fn new(config: Config, startup: bool) -> Self {
        let mut window = Self {
            desktop: desktop::Desktop::default(),
            service: ipc::service::status().map_err(|e| e.to_string()),
            service_job: None,
            service_check: Instant::now(),
            login: Default::default(),
            dialog_error: None,
            resize: None,
            config,
            notice: None,
            state: State::Idle,
            connect: Controller::spawn,
            worker: None,
            waiting: None,
            usage: Usage::default(),
            journal: Journal::default(),
            processes: vec![],
            scan: None,
            icons: HashMap::new(),
            pending: None,
            checking: None,
            dialog: None,
            filters: Default::default(),
            closing_popup: None,
            query: String::new(),
            focus_search: false,
            started: None,
            elapsed: Duration::ZERO,
            save_at: None,
        };
        use ipc::service::{self, State as Service};
        window.journal.record(LogEvent::Opened);
        match window.service {
            Ok(Service::UpdateRequired) => {
                window.report_failure(LogEvent::ServiceUpdateRequired, service::UPDATE_REQUIRED)
            }
            Ok(Service::Newer) => {
                window.report_failure(LogEvent::AppUpdateRequired, service::NEWER_SERVICE)
            }
            Ok(Service::Missing) if startup => {
                window.report_failure(LogEvent::ServiceRequired, service::REQUIRED)
            }
            _ if startup => window.start(true),
            _ => {}
        }
        window
    }
    fn report_failure(&mut self, event: LogEvent, msg: impl ToString) {
        self.journal.record(event);
        self.fail(msg);
    }
    fn fail(&mut self, msg: impl ToString) {
        self.notice = Some((
            lang::message(&msg.to_string(), self.config.prefs.english),
            true,
        ));
    }
    fn preferences(&mut self, prefs: config::Preferences) -> std::io::Result<()> {
        let old = self.config.prefs.clone();
        let startup = old.startup != prefs.startup;
        if startup {
            desktop::register(prefs.startup)?;
        }
        self.config.prefs = prefs;
        if let Err(e) = self.config.save() {
            if startup {
                let _ = desktop::register(old.startup);
            }
            self.config.prefs = old;
            return Err(e);
        }
        if old.english != self.config.prefs.english {
            self.notice = None;
        }
        Ok(())
    }
    fn save(&mut self) {
        self.save_at = None;
        if let Err(e) = self.config.save() {
            self.fail(format!("Не удалось сохранить настройки. {e}"));
        }
    }
    fn editable(&self) -> bool {
        self.service_job.is_none() && matches!(self.state, State::Idle | State::Running)
    }
    fn add(&mut self, path: PathBuf) {
        let Ok(path) = normalize_selector(path) else {
            self.fail("Выберите исполняемый файл другого приложения");
            return;
        };
        if self.config.contains(&path) {
            self.fail("Приложение уже в списке");
            return;
        }
        if std::env::current_exe().is_ok_and(|own| matches_exe(&path, &own)) {
            self.fail("Выберите исполняемый файл другого приложения");
            return;
        }
        if self.config.apps.iter().any(|a| overlap(&a.path, &path)) {
            self.fail("name and path rules overlap");
            return;
        }
        let mut next = self.config.apps.clone();
        next.push(Item {
            path,
            enabled: true,
            filter: Default::default(),
        });
        self.update_list(next);
    }
    fn change_service(&mut self, action: ipc::service::Action) {
        if !self.editable() || self.state != State::Idle {
            return;
        }
        let (tx, rx) = mpsc::channel();
        self.service_job = Some(ServiceJob { action, result: rx });
        self.dialog_error = None;
        self.notice = None;
        thread::spawn(move || {
            let _ = tx.send(ipc::manage_service(action));
        });
    }
    fn tick(&mut self) {
        if let Some(action) = desktop::take_request() {
            self.apply_tray_action(action);
        }
        self.poll_service();
        self.poll_processes();
        self.poll_check();
        self.poll_routing();
        if self.save_at.is_some_and(|when| when <= Instant::now()) {
            self.save();
        }
    }

    fn poll_service(&mut self) {
        use ipc::service::{Action, State as Service};
        let finished = self.service_job.as_ref().and_then(|job| {
            let result = match job.result.try_recv() {
                Ok(result) => result,
                Err(mpsc::TryRecvError::Disconnected) => {
                    Err(std::io::Error::other("service setup interrupted"))
                }
                Err(mpsc::TryRecvError::Empty) => return None,
            };
            Some((job.action, result))
        });
        if finished.is_some()
            || (self.service_job.is_none()
                && matches!(self.dialog, Some(Dialog::Settings))
                && self.service_check.elapsed() > Duration::from_secs(2))
        {
            self.service = ipc::service::status().map_err(|e| e.to_string());
            self.service_check = Instant::now();
        }
        if let Some((action, result)) = finished {
            self.service_job = None;
            let tr = lang::translator(self.config.prefs.english);
            let text = match result {
                Ok(()) => {
                    self.journal.record(LogEvent::ServiceChanged(action));
                    if action == Action::Update && matches!(self.service, Ok(Service::Running(_))) {
                        self.notice = Some((
                            tr("Служба Windows обновлена", "Windows service updated").to_owned(),
                            false,
                        ));
                    }
                    return;
                }
                Err(e) if e.raw_os_error() == Some(1223) => {
                    self.journal.record(LogEvent::ServiceCancelled);
                    tr("Действие отменено", "Action cancelled").to_string()
                }
                Err(e) => {
                    self.journal.record(LogEvent::ServiceFailed);
                    self.service_error(action, &e)
                }
            };
            if matches!(self.dialog, Some(Dialog::Settings)) {
                self.dialog_error = Some(text);
            } else {
                self.fail(text);
            }
        }
    }

    fn service_error(&self, action: ipc::service::Action, error: &std::io::Error) -> String {
        use ipc::service::{Action, State as Service};
        let tr = lang::translator(self.config.prefs.english);
        let summary = match (action, &self.service) {
            (Action::Install, Ok(Service::Missing))
                if let Some(dir) = ipc::service::conflicting_install_directory(error) =>
            {
                return lang::install_folder_exists(&dir, self.config.prefs.english);
            }
            (Action::Update, Ok(Service::UpdateRequired)) => tr(
                "Не удалось обновить службу. Сохранена прежняя версия.",
                "Service update failed. The previous version is still installed.",
            ),
            (Action::Update, Ok(Service::Running(_))) => tr(
                "Служба обновлена. Не удалось удалить старые файлы.",
                "Service updated. Could not remove the old files.",
            ),
            _ => tr("Ошибка настройки службы", "Service setup failed"),
        };
        format!("{summary} · {error}")
    }

    fn poll_processes(&mut self) {
        while let Some(scan) = &self.scan {
            match scan.try_recv() {
                Ok(Ok(paths)) => {
                    self.icons.retain(|p, _| {
                        paths.contains(p) || self.config.apps.iter().any(|a| a.path == *p)
                    });
                    self.processes = paths;
                }
                Ok(Err(e)) => self.fail(format!("Не удалось получить список процессов. {e}")),
                Err(mpsc::TryRecvError::Empty) => break,
                Err(mpsc::TryRecvError::Disconnected) => {
                    self.scan = None;
                    self.processes.clear();
                    self.fail("Process monitor stopped");
                }
            }
        }
    }

    fn poll_check(&mut self) {
        if let Some(rx) = &self.checking {
            let result = match rx.try_recv() {
                Ok(result) => result,
                Err(mpsc::TryRecvError::Disconnected) => Err("Proxy check interrupted".into()),
                Err(mpsc::TryRecvError::Empty) => return,
            };
            self.checking = None;
            match result {
                Ok(note) => {
                    self.journal.record(LogEvent::CheckPassed);
                    self.notice = Some((lang::message(&note, self.config.prefs.english), false))
                }
                Err(e) => self.report_failure(LogEvent::CheckFailed, e),
            }
        }
    }
}
impl eframe::App for Window {
    fn update(&mut self, ctx: &egui::Context, _: &mut eframe::Frame) {
        self.tick();
        let prefs = &self.config.prefs;
        let theme = match prefs.dark {
            Some(true) => egui::ThemePreference::Dark,
            Some(false) => egui::ThemePreference::Light,
            None => egui::ThemePreference::System,
        };
        if ctx.options(|o| o.theme_preference) != theme {
            ctx.set_theme(theme);
        }
        let zoom = prefs.scale as f32 / 100.;
        if (ctx.zoom_factor() - zoom).abs() > 0.001 {
            self.resize = Some(ctx.screen_rect().size().clamp(MIN, MAX));
            ctx.set_zoom_factor(zoom);
        } else if let Some(size) = self.resize.take() {
            use egui::ViewportCommand as V;
            ctx.send_viewport_cmd(V::MaxInnerSize(MAX));
            ctx.send_viewport_cmd(V::MinInnerSize(MIN));
            ctx.send_viewport_cmd(V::InnerSize(size));
        }
        let editing_login = matches!(self.dialog, Some(Dialog::Auth));
        self.view(ctx);
        if editing_login && !matches!(self.dialog, Some(Dialog::Auth)) {
            ctx.data_mut(|d| {
                for id in ["login-name", "login-password"] {
                    d.remove::<egui::text_edit::TextEditState>(egui::Id::new(id));
                }
            });
            self.login = Default::default();
        }
        if self.dialog.is_none() {
            self.dialog_error = None;
        }
        desktop::publish(self.tray_status(self.config.prefs.english));
        ctx.request_repaint_after(Duration::from_millis(
            if self.state == State::Idle && self.checking.is_none() {
                400
            } else {
                120
            },
        ));
    }
    fn on_exit(&mut self, _: Option<&eframe::glow::Context>) {
        if let Some(c) = self.worker.take() {
            let _ = c.commands.send(Command::Stop);
        }
        if self.save_at.is_some() {
            self.save();
        }
    }
}
const MIN: egui::Vec2 = egui::vec2(524., 546.);
const MAX: egui::Vec2 = egui::vec2(740., 850.);
fn main() {
    let mut args = std::env::args().skip(1);
    let action = args.next();
    let operation = match action.as_deref() {
        Some(ipc::service::SERVICE_ARG) => Some(ipc::service::dispatch()),
        Some("--install-service") => Some(ipc::service::install(&args.next().unwrap_or_default())),
        Some("--update-service") => Some(ipc::service::update()),
        Some("--remove-service") => Some(ipc::service::remove()),
        _ => None,
    };
    if let Some(result) = operation {
        if let Err(e) = result {
            std::process::exit(e.raw_os_error().unwrap_or(1));
        }
        return;
    }
    if action.as_deref() == Some("--worker") {
        if let Some(pid) = args.next().and_then(|v| v.parse().ok()) {
            let _ = ipc::worker(pid, None);
        }
        return;
    }
    let startup = action.as_deref() == Some("--startup");
    let mut config = match Config::load() {
        Ok(config) => config,
        Err(e) => {
            // Never autosave defaults over an unreadable or unsupported profile.
            rfd::MessageDialog::new()
                .set_title("easyproxy")
                .set_description(format!(
                    "Could not load settings. {e}\n\nYour file is unchanged. Repair or rename %LOCALAPPDATA%\\easyproxy\\settings.json and start easyproxy again.\n\nНе удалось загрузить настройки. Файл сохранён без изменений. Исправьте или переименуйте его и запустите easyproxy снова."
                ))
                .set_level(rfd::MessageLevel::Error)
                .show();
            return;
        }
    };
    let launch = config.prefs.launch(startup);
    if launch == config::Launch::Skip {
        return;
    }
    // A previous copy may still own the tray icon after a portable upgrade.
    // Refresh the path before handing the window back to that instance.
    let startup_error = desktop::refresh_startup(config.prefs.startup, startup)
        .err()
        .map(|e| {
            let tr = lang::translator(config.prefs.english);
            format!(
                "{} · {}",
                tr("Не удалось обновить автозапуск", "Could not update startup"),
                lang::message(&e.to_string(), config.prefs.english)
            )
        });
    if desktop::restore_existing(startup) {
        if let Some(error) = startup_error {
            rfd::MessageDialog::new()
                .set_title("easyproxy")
                .set_description(error)
                .set_level(rfd::MessageLevel::Warning)
                .show();
        }
        return;
    }
    config.prefs.scale = config.prefs.scale.clamp(80, 140);
    let scale = config.prefs.scale as f32 / 100.;
    let mut window = Window::new(config, launch == config::Launch::Active);
    if let Some(error) = startup_error {
        window.fail(error);
    }
    if window.config.prefs.launch_in_tray(startup) {
        let english = window.config.prefs.english;
        let mut desktop = std::mem::take(&mut window.desktop);
        let result = desktop.run_in_tray(|| {
            window.tick();
            window.tray_status(english)
        });
        window.desktop = desktop;
        match result {
            Ok(desktop::TrayAction::Open) => {}
            Ok(desktop::TrayAction::Exit) => {
                eframe::App::on_exit(&mut window, None);
                return;
            }
            // Never strand a running process without a way to control it.
            Err(e) => window.fail(e),
        }
    }
    let opts = eframe::NativeOptions {
        centered: true,
        viewport: egui::ViewportBuilder::default()
            .with_title("easyproxy")
            .with_icon(view::app_icon())
            .with_inner_size(egui::vec2(556., 606.) * scale)
            .with_min_inner_size(MIN * scale)
            .with_max_inner_size(MAX * scale)
            .with_maximize_button(false),
        ..Default::default()
    };
    if let Err(e) = eframe::run_native(
        "easyproxy",
        opts,
        Box::new(move |cc| Ok(Box::new(window.attach_window(cc)))),
    ) {
        rfd::MessageDialog::new()
            .set_title("easyproxy")
            .set_description(e.to_string())
            .set_level(rfd::MessageLevel::Error)
            .show();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn proxy_check_and_service_events_exclude_private_details() {
        let mut window = Window::new(Config::default(), false);
        window.journal.clear();
        for result in [
            Ok("private.example.org".into()),
            Err("private login".into()),
        ] {
            let (tx, rx) = mpsc::channel();
            window.checking = Some(rx);
            tx.send(result).unwrap();
            window.poll_check();
        }
        for result in [Ok(()), Err(std::io::Error::other("private file path"))] {
            let (tx, rx) = mpsc::channel();
            window.service_job = Some(ServiceJob {
                action: ipc::service::Action::Update,
                result: rx,
            });
            tx.send(result).unwrap();
            window.poll_service();
        }
        let log = window.journal.copy_text(true);
        assert!(log.contains("Proxy check passed"));
        assert!(log.contains("Proxy check failed"));
        assert!(log.contains("Windows service updated"));
        assert!(log.contains("Windows service setup failed"));
        assert!(!log.contains("private"));
    }

    #[test]
    fn disconnected_tasks_release_controls_and_stale_processes() {
        let mut window = Window::new(Config::default(), false);
        window.checking = Some(mpsc::channel().1);
        window.poll_check();
        assert!(window.checking.is_none());
        assert!(window.notice.as_ref().is_some_and(|(_, error)| *error));
        window.scan = Some(mpsc::channel().1);
        window.processes.push("test.exe".into());
        window.poll_processes();
        assert!(window.scan.is_none());
        assert!(window.processes.is_empty());
    }
}
