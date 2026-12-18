//! Desktop routing lifecycle. Only the worker acknowledges active rules.
use super::{Dialog, Item, LogEvent, RoutingAction, State, Usage, Window, check, desktop};
use easyproxy::{
    divert::route::Snapshot,
    ipc::{Command, Event},
    proxy::Endpoint,
};
use std::{
    net::SocketAddr,
    sync::mpsc::{self, Receiver},
    thread,
    time::{Duration, Instant},
};

impl Window {
    pub(super) fn routing_action(&self) -> Option<RoutingAction> {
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
    pub(super) fn tray_status(&self, english: bool) -> desktop::TrayStatus {
        desktop::TrayStatus {
            state: self.state,
            all_off: self.state == State::Running && !self.config.apps.iter().any(|a| a.enabled),
            action: self.routing_action(),
            english,
            error: self.state == State::Idle && matches!(self.notice, Some((_, true))),
        }
    }
    pub(super) fn apply_tray_action(&mut self, action: RoutingAction) {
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
    pub(super) fn update_list(&mut self, next: Vec<Item>) {
        if !self.editable() {
            return;
        }
        self.notice = None;
        if self.worker.is_some() {
            // Removing the last row stops routing. A disabled row can be
            // switched back on without losing the worker or session totals.
            if next.is_empty() {
                self.pending = Some(next);
                self.stop();
                return;
            }
            if self.dispatch(Command::Update(Item::enabled_rules(&next))) {
                self.pending = Some(next);
                self.state = State::Updating;
            }
        } else {
            self.config.apps = next;
            self.journal.record(LogEvent::RulesUpdated);
            self.save();
        }
    }

    pub(super) fn start(&mut self, require_service: bool) {
        self.state = State::Idle;
        let server = match self.config.server() {
            Ok(s) => s,
            Err(e) => {
                self.report_failure(LogEvent::InvalidProxy, e);
                return;
            }
        };
        if !self.config.apps.iter().any(|app| app.enabled) {
            self.report_failure(LogEvent::NoApps, "Сначала выберите приложение");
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
            self.journal.record(LogEvent::Waiting);
            let timeout = require_service.then_some(Duration::from_secs(30));
            self.waiting = Some(wait_for_proxy(server, timeout));
        }
    }
    fn start_resolved(&mut self, server: SocketAddr, require_service: bool) {
        self.state = State::Idle;
        let paths = Item::enabled_rules(&self.config.apps);
        let mode = self.config.mode;
        let server = match self.config.server().and_then(|endpoint| {
            easyproxy::tunnel::Resolved::new(&endpoint, server).map_err(|e| e.to_string())
        }) {
            Ok(proxy) => proxy,
            Err(error) => {
                self.report_failure(LogEvent::InvalidProxy, error);
                return;
            }
        };
        let login = match self.config.session_login(server.address) {
            Ok(login) => login,
            Err(error) => {
                self.report_failure(LogEvent::LoginFailed, error);
                return;
            }
        };
        self.notice = None;
        self.state = State::Starting;
        self.journal.record(LogEvent::Starting(mode));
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
        self.report_failure(LogEvent::WorkerLost, "Нет связи с сетевым процессом");
        false
    }
    pub(super) fn stop(&mut self) {
        if self.waiting.take().is_some() {
            self.state = State::Idle;
            self.journal.record(LogEvent::Cancelled);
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
    pub(super) fn check(&mut self) {
        let server = match self.config.server() {
            Ok(s) => s,
            Err(e) => {
                self.report_failure(LogEvent::InvalidProxy, e);
                return;
            }
        };
        let mode = self.config.mode;
        let (tx, rx) = mpsc::channel();
        self.notice = None;
        self.checking = Some(rx);
        let locked = self.config.login().cloned();
        thread::spawn(move || {
            let _ = tx.send(check::probe(mode, server, locked));
        });
    }

    fn accept_pending(&mut self) {
        if let Some(apps) = self.pending.take() {
            self.config.apps = apps;
            self.journal.record(LogEvent::RulesUpdated);
            self.save();
        }
    }

    fn sample(&mut self, snapshot: Snapshot) {
        self.usage
            .history
            .observe(self.elapsed, &self.usage.diagnostics, &snapshot.diagnostics);
        self.journal
            .observe(&self.usage.diagnostics, &snapshot.diagnostics);
        self.usage.sample(snapshot, Instant::now());
    }

    pub(super) fn poll_routing(&mut self) {
        if let Some(wait) = &self.waiting {
            let require_service = wait.require_service;
            match wait.result.try_recv() {
                Ok(result) => {
                    self.waiting = None;
                    match result {
                        Ok(server) => self.start_resolved(server, require_service),
                        Err(error) => {
                            self.state = State::Idle;
                            self.report_failure(LogEvent::ProxyUnavailable, error);
                        }
                    }
                }
                Err(mpsc::TryRecvError::Disconnected) => {
                    self.waiting = None;
                    self.state = State::Idle;
                    self.report_failure(LogEvent::ProxyUnavailable, "Прокси недоступен.");
                }
                Err(mpsc::TryRecvError::Empty) => {}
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
                        self.usage.mode = Some(self.config.mode);
                        self.started = Some(Instant::now());
                        self.elapsed = Duration::ZERO;
                        self.journal.record(LogEvent::Started);
                    }
                    self.accept_pending();
                    self.sample(s);
                    self.state = State::Running;
                }
                Event::Sample(s) => self.sample(s),
                Event::Rejected(e) => {
                    self.pending = None;
                    self.state = State::Running;
                    self.report_failure(LogEvent::RulesRejected, format!("Список не изменён. {e}"));
                }
                Event::Failed(e) => {
                    let reason = if self.state == State::Starting {
                        LogEvent::StartFailed
                    } else {
                        LogEvent::WorkerLost
                    };
                    self.offline();
                    self.report_failure(reason, e);
                }
                Event::Stopped(s) => {
                    self.sample(s);
                    self.accept_pending();
                    self.offline();
                    self.journal.record(LogEvent::Stopped);
                }
            }
        }
    }
}
// Keep DNS and sign-in retries off the UI thread. Dropping the wait cancels
// startup, even if a DNS lookup is still in progress.
pub(super) struct ProxyWait {
    result: Receiver<Result<SocketAddr, String>>,
    require_service: bool,
    _cancel_on_drop: mpsc::Sender<()>,
}
pub(super) fn wait_for_proxy(endpoint: Endpoint, timeout: Option<Duration>) -> ProxyWait {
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

#[cfg(test)]
mod tests {
    use super::*;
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

    #[test]
    fn session_diagnostics_are_deltas_and_never_copy_worker_messages() {
        use crate::{Config, Controller};
        use easyproxy::divert::{diagnostics::Cause, route::Diagnostics};
        let mut app = Window::new(Config::default(), false);
        app.journal.clear();
        let (commands, _rx) = mpsc::channel();
        let (tx, events) = mpsc::channel();
        app.worker = Some(Controller { commands, events });
        app.state = State::Starting;
        let mut s = Snapshot {
            active_tcp: 6,
            active_udp: 9,
            archived: [10, 11],
            diagnostics: Diagnostics {
                unknown: 5,
                blocked: 4,
                tcp_errors: 2,
                udp_errors: 3,
                tcp_limited: 1,
                udp_limited: 2,
                ..Default::default()
            },
            ..Default::default()
        };
        s.diagnostics.tcp[Cause::Capacity] = 1;
        s.diagnostics.tcp[Cause::Idle] = 1;
        s.diagnostics.udp[Cause::Capacity] = 2;
        s.diagnostics.udp[Cause::Stale] = 1;
        s.diagnostics.udp[Cause::OwnerMissing] = 5;
        tx.send(Event::Applied(s.clone())).unwrap();
        tx.send(Event::Sample(s.clone())).unwrap();
        app.poll_routing();
        let text = app.journal.copy_text(true);
        assert_eq!(text.lines().count(), 7);
        assert!(text.contains("TCP · Idle timeout · +1"));
        assert!(text.contains("UDP · Capacity limit · +2"));
        assert!(text.contains("UDP · No owner record · +5"));
        assert_eq!((app.usage.active_tcp, app.usage.active_udp), (6, 9));
        app.journal.clear();
        tx.send(Event::Sample(s.clone())).unwrap();
        app.poll_routing();
        assert!(app.journal.entries().is_empty());
        s.diagnostics.udp_errors += 1;
        s.diagnostics.udp[Cause::Stale] += 1;
        s.active_tcp = 4;
        tx.send(Event::Sample(s.clone())).unwrap();
        tx.send(Event::Rejected("secret-proxy.example.org".into()))
            .unwrap();
        app.poll_routing();
        assert_eq!((app.usage.active_tcp, app.usage.active_udp), (4, 9));
        assert_eq!(app.journal.entries().len(), 2);
        assert!(
            app.journal
                .copy_text(false)
                .contains("UDP · Устаревший ответ · +1")
        );
        tx.send(Event::Failed("secret-user:secret-password".into()))
            .unwrap();
        app.poll_routing();
        assert_eq!((app.usage.active_tcp, app.usage.active_udp), (0, 0));
        assert_eq!(app.usage.total, [10, 11]);
        assert_eq!(app.usage.diagnostics.errors(), 6);
        for english in [true, false] {
            assert!(!app.journal.copy_text(english).contains("secret"));
        }

        app.state = State::Starting;
        let (commands, _rx) = mpsc::channel();
        let (tx, events) = mpsc::channel();
        app.worker = Some(Controller { commands, events });
        tx.send(Event::Applied(Snapshot::default())).unwrap();
        tx.send(Event::Stopped(s)).unwrap();
        app.poll_routing();
        let text = app.journal.copy_text(true);
        assert!(text.contains("Routing worker disconnected"));
        assert!(text.contains("UDP · Stale reply · +2"));
        assert!(text.ends_with("Routing disabled"));
        assert_eq!((app.usage.active_tcp, app.usage.active_udp), (0, 0));
    }
}
