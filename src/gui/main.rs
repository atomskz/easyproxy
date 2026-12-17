#![windows_subsystem = "windows"]
mod config;
mod desktop;
mod ipc;
mod lang;
mod system;
mod view;

use config::{Config, Item};
use easyproxy::divert::route::{Rules, Snapshot, is_name, matches_exe, overlap, same_exe};
use easyproxy::proxy::Endpoint;
use easyproxy::tunnel::Mode;
use eframe::egui;
use ipc::{Command, Controller, Event};
use std::{
    cell::RefCell,
    collections::{HashMap, VecDeque},
    net::SocketAddr,
    path::{Path, PathBuf},
    rc::Rc,
    sync::mpsc::{self, Receiver},
    thread,
    time::{Duration, Instant},
};

#[derive(Default)]
struct Usage {
    snapshot: Snapshot,
    rates: Vec<(PathBuf, [f64; 2])>,
    total: [u64; 2],
    speed: [f64; 2],
    recent: VecDeque<[f64; 2]>,
    last: Option<Instant>,
}
impl Usage {
    fn sample(&mut self, s: Snapshot, now: Instant) {
        let dt = self
            .last
            .map_or(0.5, |then| now.duration_since(then).as_secs_f64().max(0.01));
        self.rates.clear();
        self.total = [0; 2];
        self.speed = [0.; 2];
        for entry in &s.apps {
            let prev = self
                .snapshot
                .apps
                .iter()
                .find(|old| same_exe(&old.path, &entry.path));
            let rate = [
                entry.rx.saturating_sub(prev.map_or(0, |t| t.rx)) as f64 / dt,
                entry.tx.saturating_sub(prev.map_or(0, |t| t.tx)) as f64 / dt,
            ];
            self.rates.push((entry.path.clone(), rate));
            self.total[0] += entry.rx;
            self.total[1] += entry.tx;
            self.speed[0] += rate[0];
            self.speed[1] += rate[1];
        }
        if self.recent.len() >= 60 {
            self.recent.pop_front();
        }
        self.recent.push_back(self.speed);
        self.snapshot = s;
        self.last = Some(now);
    }
    fn for_app(&self, path: &Path) -> ([f64; 2], [u64; 2]) {
        let rate = self
            .rates
            .iter()
            .find(|(p, _)| same_exe(p, path))
            .map_or([0.; 2], |(_, r)| *r);
        let total = self
            .snapshot
            .apps
            .iter()
            .find(|a| same_exe(&a.path, path))
            .map_or([0; 2], |a| [a.rx, a.tx]);
        (rate, total)
    }
    fn idle(&mut self) {
        self.speed = [0.; 2];
        self.rates.clear();
        self.last = None;
    }
}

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
    ConfirmHttp,
    Settings,
    Auth,
    ByName,
}
struct Window {
    config: Config,
    desktop: desktop::Desktop,
    service: Result<ipc::service::State, String>,
    service_job: Option<Receiver<std::io::Result<bool>>>,
    service_check: Instant,
    login: easyproxy::socks::Credentials,
    dialog_error: Option<String>,
    resize: Option<egui::Vec2>,
    pending: Option<Config>,
    state: State,
    connect: fn(Command, bool) -> Controller,
    worker: Option<Controller>,
    waiting: Option<ProxyWait>,
    usage: Usage,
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

    fn new(config: Config, notice: Option<(String, bool)>, startup: bool) -> Self {
        let mut window = Self {
            desktop: desktop::Desktop::default(),
            service: ipc::service::status().map_err(|e| e.to_string()),
            service_job: None,
            service_check: Instant::now(),
            login: Default::default(),
            dialog_error: None,
            resize: None,
            config,
            notice,
            state: State::Idle,
            connect: Controller::spawn,
            worker: None,
            waiting: None,
            usage: Usage::default(),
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
        if startup {
            if matches!(window.service, Ok(ipc::service::State::Missing)) {
                window.fail(ipc::service::REQUIRED);
            } else {
                window.start(true);
            }
        }
        window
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
    fn routing_action(&self) -> Option<RoutingAction> {
        if self.checking.is_some() || self.service_job.is_some() {
            return None;
        }
        match self.state {
            State::Idle
                if self.config.apps.iter().any(|a| a.enabled)
                    && !matches!(self.dialog, Some(Dialog::Auth | Dialog::Filters(_))) =>
            {
                Some(RoutingAction::Start(self.config.mode))
            }
            State::Running => Some(RoutingAction::Stop),
            State::Waiting => Some(RoutingAction::CancelWait),
            _ => None,
        }
    }
    fn tray_status(&self, english: bool) -> desktop::TrayStatus {
        desktop::TrayStatus {
            state: self.state,
            action: self.routing_action(),
            english,
            error: self.state == State::Idle && matches!(self.notice, Some((_, true))),
        }
    }
    fn apply_tray_action(&mut self, action: RoutingAction) {
        // A menu may have been open across a state change. Never turn a
        // delayed Stop into Start or reuse approval for another proxy mode.
        if self.routing_action() != Some(action) {
            return;
        }
        match action {
            RoutingAction::Start(_) => {
                if matches!(self.dialog, Some(Dialog::ConfirmHttp)) {
                    self.dialog = None;
                }
                self.start(false);
            }
            RoutingAction::Stop | RoutingAction::CancelWait => self.stop(),
        }
    }
    fn update_list(&mut self, next: Config) {
        if !self.editable() {
            return;
        }
        self.notice = None;
        let paths = next.enabled();
        if self.worker.is_some() {
            if paths.is_empty() {
                self.pending = Some(next);
                self.stop();
                return;
            }
            if self.dispatch(Command::Update(paths)) {
                self.pending = Some(next);
                self.state = State::Updating;
            }
        } else {
            self.config = next;
            self.save();
        }
    }
    fn add(&mut self, path: PathBuf) {
        if self.config.contains(&path) {
            self.fail("Приложение уже в списке");
            return;
        }
        if (!is_name(&path) && (!path.is_absolute() || !path.is_file()))
            || path
                .extension()
                .is_none_or(|s| !s.eq_ignore_ascii_case("exe"))
            || std::env::current_exe().is_ok_and(|own| matches_exe(&path, &own))
        {
            self.fail("Выберите исполняемый файл другого приложения");
            return;
        }
        if self.config.apps.iter().any(|a| overlap(&a.path, &path)) {
            self.fail("name and path rules overlap");
            return;
        }
        let mut next = self.config.clone();
        next.apps.push(Item {
            path,
            enabled: true,
            filter: Default::default(),
        });
        self.update_list(next);
    }
    fn start(&mut self, require_service: bool) {
        self.state = State::Idle;
        let server = match self.config.server() {
            Ok(s) => s,
            Err(e) => {
                self.fail(e);
                return;
            }
        };
        if !self.config.apps.iter().any(|app| app.enabled) {
            self.fail("Сначала выберите приложение");
            return;
        }
        if self.save_at.is_some() {
            self.save();
        }
        if let Endpoint::Ip(ip) = server
            && !require_service
        {
            self.start_resolved(ip, false);
        } else {
            self.notice = None;
            self.state = State::Waiting;
            let timeout = require_service.then_some(Duration::from_secs(30));
            self.waiting = Some(wait_for_proxy(server, timeout));
        }
    }
    fn start_resolved(&mut self, server: SocketAddr, require_service: bool) {
        self.state = State::Idle;
        let paths = self.config.enabled();
        let mode = self.config.mode;
        if let Err(e) = Rules::with_auth(paths.clone(), mode, server, None) {
            self.fail(e);
            return;
        }
        let login = match self.config.session_login(server) {
            Ok(login) => login,
            Err(error) => {
                self.fail(error);
                return;
            }
        };
        self.notice = None;
        self.state = State::Starting;
        self.worker = Some((self.connect)(
            Command::Start(mode, server, paths, login),
            require_service,
        ));
    }
    fn dispatch(&mut self, cmd: Command) -> bool {
        if self
            .worker
            .as_ref()
            .is_some_and(|c| c.commands.send(cmd).is_ok())
        {
            return true;
        }
        self.offline();
        self.fail("Нет связи с сетевым процессом");
        false
    }
    fn stop(&mut self) {
        if self.waiting.take().is_some() {
            self.state = State::Idle;
            return;
        }
        if self.dispatch(Command::Stop) {
            self.state = State::Stopping;
        }
    }
    fn offline(&mut self) {
        self.worker = None;
        self.state = State::Idle;
        self.pending = None;
        self.started = None;
        self.usage.idle();
    }
    fn check(&mut self) {
        let server = match self.config.server() {
            Ok(s) => s,
            Err(e) => {
                self.fail(e);
                return;
            }
        };
        let mode = self.config.mode;
        let (tx, rx) = mpsc::channel();
        self.notice = None;
        self.checking = Some(rx);
        let locked = self.config.login().cloned();
        thread::spawn(move || {
            let _ = tx.send(config::probe(mode, server, locked));
        });
    }
    fn change_service(&mut self, install: bool) {
        if !self.editable() || self.state != State::Idle {
            return;
        }
        let (tx, rx) = mpsc::channel();
        self.service_job = Some(rx);
        self.dialog_error = None;
        self.notice = None;
        thread::spawn(move || {
            let _ = tx.send(ipc::manage_service(install).map(|()| install));
        });
    }
    fn tick(&mut self) {
        if let Some(action) = desktop::take_request() {
            self.apply_tray_action(action);
        }
        let finished = self.service_job.as_ref().and_then(|r| match r.try_recv() {
            Ok(result) => Some(result),
            Err(mpsc::TryRecvError::Disconnected) => {
                Some(Err(std::io::Error::other("service setup interrupted")))
            }
            Err(mpsc::TryRecvError::Empty) => None,
        });
        if finished.is_some()
            || (matches!(self.dialog, Some(Dialog::Settings))
                && self.service_check.elapsed() > Duration::from_secs(2))
        {
            self.service = ipc::service::status().map_err(|e| e.to_string());
            self.service_check = Instant::now();
        }
        if let Some(result) = finished {
            self.service_job = None;
            let tr = lang::translator(self.config.prefs.english);
            let error = match result {
                // An existing Run entry may still point at an older build that
                // asks for UAC at sign-in. Update it from the desktop process.
                Ok(true) if self.config.prefs.startup => desktop::register(true).err().map(|e| {
                    format!(
                        "{} · {e}",
                        tr(
                            "Служба установлена. Не удалось обновить автозапуск",
                            "Service installed. Could not update startup path",
                        )
                    )
                }),
                Ok(_) => None,
                Err(e) if e.raw_os_error() == Some(1223) => {
                    Some(tr("Действие отменено", "Action cancelled").to_string())
                }
                Err(e) => Some(format!(
                    "{} · {e}",
                    tr("Ошибка настройки службы", "Service setup failed")
                )),
            };
            if let Some(text) = error {
                if matches!(self.dialog, Some(Dialog::Settings)) {
                    self.dialog_error = Some(text);
                } else {
                    self.fail(text);
                }
            }
        }
        if let Some(wait) = &self.waiting {
            let require_service = wait.require_service;
            match wait.result.try_recv() {
                Ok(result) => {
                    self.waiting = None;
                    match result {
                        Ok(server) => self.start_resolved(server, require_service),
                        Err(error) => {
                            self.state = State::Idle;
                            self.fail(error);
                        }
                    }
                }
                Err(mpsc::TryRecvError::Disconnected) => {
                    self.waiting = None;
                    self.state = State::Idle;
                    self.fail("Прокси недоступен.");
                }
                Err(mpsc::TryRecvError::Empty) => {}
            }
        }
        while let Some(result) = self.scan.as_ref().and_then(|scan| scan.try_recv().ok()) {
            match result {
                Ok(paths) => self.processes = paths,
                Err(e) => self.fail(format!("Не удалось получить список процессов. {e}")),
            }
        }
        if let Some(result) = self.checking.as_ref().and_then(|r| r.try_recv().ok()) {
            self.checking = None;
            match result {
                Ok(note) => {
                    self.notice = Some((lang::message(&note, self.config.prefs.english), false))
                }
                Err(e) => self.fail(e),
            }
        }
        if let Some(start) = self.started {
            self.elapsed = start.elapsed();
        }
        while let Some(c) = &self.worker {
            let event = match c.events.try_recv() {
                Ok(e) => e,
                Err(mpsc::TryRecvError::Empty) => break,
                Err(_) => Event::Failed("Потеряна связь с сетевым процессом".into()),
            };
            match event {
                Event::Applied(s) => {
                    if self.state == State::Starting {
                        self.usage = Usage::default();
                        self.started = Some(Instant::now());
                        self.elapsed = Duration::ZERO;
                    }
                    if let Some(c) = self.pending.take() {
                        self.config = c;
                        self.save();
                    }
                    self.usage.sample(s, Instant::now());
                    self.state = State::Running;
                }
                Event::Sample(s) => self.usage.sample(s, Instant::now()),
                Event::Rejected(e) => {
                    self.pending = None;
                    self.state = State::Running;
                    self.fail(format!("Список не изменён. {e}"));
                }
                Event::Failed(e) => {
                    self.offline();
                    self.fail(e);
                }
                Event::Stopped(s) => {
                    self.usage.sample(s, Instant::now());
                    if let Some(c) = self.pending.take() {
                        self.config = c;
                        self.save();
                    }
                    self.offline();
                }
            }
        }
        if self.save_at.is_some_and(|when| when <= Instant::now()) {
            self.save();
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
// Keep DNS and sign-in retries off the UI thread. Dropping the wait cancels
// startup, even if a DNS lookup is still in progress.
struct ProxyWait {
    result: Receiver<Result<SocketAddr, String>>,
    require_service: bool,
    _cancel_on_drop: mpsc::Sender<()>,
}
fn wait_for_proxy(endpoint: Endpoint, timeout: Option<Duration>) -> ProxyWait {
    let (tx, rx) = mpsc::channel();
    let (guard, cancel) = mpsc::channel();
    thread::spawn(move || {
        let Some(limit) = timeout else {
            let _ = tx.send(endpoint.select().map_err(|e| e.to_string()));
            return;
        };
        let start = Instant::now();
        while start.elapsed() < limit {
            let remaining = limit.saturating_sub(start.elapsed());
            if let Ok(stream) = endpoint.connect(remaining.min(Duration::from_secs(5)))
                && let Ok(server) = stream.peer_addr()
            {
                let _ = tx.send(Ok(server));
                return;
            }
            if !matches!(
                cancel.recv_timeout(Duration::from_millis(450)),
                Err(mpsc::RecvTimeoutError::Timeout)
            ) {
                return;
            }
        }
        let _ = tx.send(Err("Прокси недоступен.".into()));
    });
    ProxyWait {
        result: rx,
        require_service: timeout.is_some(),
        _cancel_on_drop: guard,
    }
}
const MIN: egui::Vec2 = egui::vec2(524., 546.);
const MAX: egui::Vec2 = egui::vec2(740., 850.);
fn main() {
    let mut args = std::env::args().skip(1);
    let operation = match args.next().as_deref() {
        Some(ipc::service::PROTOCOL) => Some(ipc::service::dispatch()),
        Some("--install-service") => Some(ipc::service::install(&args.next().unwrap_or_default())),
        Some("--remove-service") => Some(ipc::service::remove()),
        _ => None,
    };
    if let Some(result) = operation {
        if let Err(e) = result {
            std::process::exit(e.raw_os_error().unwrap_or(1));
        }
        return;
    }
    if std::env::args().nth(1).as_deref() == Some("--worker") {
        if let Some(pid) = std::env::args().nth(2).and_then(|v| v.parse().ok()) {
            let _ = ipc::worker(pid, None);
        }
        return;
    }
    let startup = std::env::args().nth(1).as_deref() == Some("--startup");
    if desktop::restore_existing(startup) {
        return;
    }
    let (mut config, notice) = match Config::load() {
        Ok(c) => (c, None),
        Err(e) => {
            let config = Config::default();
            let error = lang::message(
                &format!("Ошибка чтения настроек. {e}"),
                config.prefs.english,
            );
            (config, Some((error, true)))
        }
    };
    let launch = config.prefs.launch(startup);
    if launch == config::Launch::Skip && notice.is_none() {
        return;
    }
    config.prefs.scale = config.prefs.scale.clamp(80, 140);
    let scale = config.prefs.scale as f32 / 100.;
    let mut window = Window::new(config, notice, launch == config::Launch::Active);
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
    use easyproxy::divert::route::Traffic;
    #[test]
    fn totals_and_speed_are_per_application() {
        let mut u = Usage::default();
        let now = Instant::now();
        let data = |rx, tx| Snapshot {
            apps: vec![
                Traffic {
                    path: "a".into(),
                    rx,
                    tx,
                },
                Traffic {
                    path: "b".into(),
                    rx: 1,
                    tx: 2,
                },
            ],
            ..Default::default()
        };
        u.sample(data(32, 10), now);
        u.sample(data(72, 20), now + Duration::from_secs(2));
        assert_eq!(u.for_app(Path::new("a")), ([20., 5.], [72, 20]));
        assert_eq!(u.total, [73, 22]);
        assert_eq!(u.speed, [20., 5.]);
        u.idle();
        assert_eq!(u.total, [73, 22]);
        assert_eq!(u.speed, [0.; 2]);
    }

    #[test]
    fn logon_wait_checks_only_the_provided_local_endpoint() -> std::io::Result<()> {
        let listener = std::net::TcpListener::bind("127.0.0.1:0")?;
        let addr = listener.local_addr()?;
        assert_eq!(
            wait_for_proxy(
                Endpoint::new("localhost", addr.port())?,
                Some(Duration::from_secs(2))
            )
            .result
            .recv_timeout(Duration::from_secs(3))
            .unwrap()
            .unwrap(),
            addr
        );
        assert!(
            wait_for_proxy(Endpoint::Ip(addr), Some(Duration::ZERO))
                .result
                .recv()
                .unwrap()
                .is_err()
        );
        Ok(())
    }
}
