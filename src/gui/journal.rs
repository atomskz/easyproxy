//! Desktop-only, bounded history. Never retain arbitrary error text, rule
//! paths, proxy endpoints or credentials in the shareable event log.
use super::{lang::translator, system};
use easyproxy::{
    divert::{diagnostics::Cause, route::Diagnostics},
    ipc::service::Action,
    tunnel::Mode,
};
use std::{
    collections::VecDeque,
    time::{Duration, Instant},
};

pub(super) const CAPACITY: usize = 200;
const GROUP_INTERVAL: Duration = Duration::from_secs(10);

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Problem {
    Tcp(Cause),
    Udp(Cause),
    Blocked,
}

#[derive(Clone, Copy)]
pub(super) enum Event {
    Opened,
    Waiting,
    Cancelled,
    Starting(Mode),
    Started,
    StartFailed,
    InvalidProxy,
    NoApps,
    LoginFailed,
    ProxyUnavailable,
    RulesUpdated,
    RulesRejected,
    WorkerLost,
    Stopped,
    CheckPassed,
    CheckFailed,
    ServiceRequired,
    ServiceUpdateRequired,
    AppUpdateRequired,
    ServiceChanged(Action),
    ServiceFailed,
    ServiceCancelled,
    Problem(Problem, u64),
}

impl Event {
    pub fn warning(self) -> bool {
        if matches!(self, Self::Problem(Problem::Tcp(Cause::Idle), _)) {
            return false;
        }
        matches!(
            self,
            Self::StartFailed
                | Self::InvalidProxy
                | Self::NoApps
                | Self::LoginFailed
                | Self::ProxyUnavailable
                | Self::RulesRejected
                | Self::WorkerLost
                | Self::CheckFailed
                | Self::ServiceRequired
                | Self::ServiceUpdateRequired
                | Self::AppUpdateRequired
                | Self::ServiceFailed
                | Self::Problem(..)
        )
    }

    pub fn message(self, english: bool) -> String {
        let tr = translator(english);
        match self {
            Self::Opened => {
                return format!(
                    "easyproxy {} · {}",
                    env!("CARGO_PKG_VERSION"),
                    tr("Запуск программы", "App started")
                );
            }
            Self::Waiting => tr("Ожидание прокси", "Waiting for proxy"),
            Self::Cancelled => tr("Запуск отменён", "Start cancelled"),
            Self::Starting(Mode::Socks5) => tr("Запуск через SOCKS5", "Starting via SOCKS5"),
            Self::Starting(Mode::Https) => tr("Запуск через HTTPS", "Starting via HTTPS"),
            Self::Starting(Mode::Http) => {
                tr("Запуск через HTTP CONNECT", "Starting via HTTP CONNECT")
            }
            Self::Started => tr("Перенаправление включено", "Routing enabled"),
            Self::StartFailed => tr(
                "Не удалось включить перенаправление",
                "Could not start routing",
            ),
            Self::InvalidProxy => tr(
                "Проверьте адрес и порт прокси",
                "Check the proxy address and port",
            ),
            Self::NoApps => tr("Нет выбранных приложений", "No apps selected"),
            Self::LoginFailed => tr(
                "Не удалось прочитать данные входа",
                "Could not read the proxy login",
            ),
            Self::ProxyUnavailable => tr("Прокси недоступен", "Proxy unavailable"),
            Self::RulesUpdated => tr("Правила обновлены", "Rules updated"),
            Self::RulesRejected => tr("Изменения правил отклонены", "Rule update rejected"),
            Self::WorkerLost => tr(
                "Нет связи с сетевым процессом",
                "Routing worker disconnected",
            ),
            Self::Stopped => tr("Перенаправление выключено", "Routing disabled"),
            Self::CheckPassed => tr("Проверка прокси пройдена", "Proxy check passed"),
            Self::CheckFailed => tr("Проверка прокси не пройдена", "Proxy check failed"),
            Self::ServiceRequired => tr(
                "Для автозапуска нужна служба Windows",
                "Automatic routing requires the Windows service",
            ),
            Self::ServiceUpdateRequired => {
                tr("Обновите службу Windows", "Update the Windows service")
            }
            Self::AppUpdateRequired => tr("Обновите easyproxy", "Update easyproxy"),
            Self::ServiceChanged(Action::Install) => {
                tr("Служба Windows установлена", "Windows service installed")
            }
            Self::ServiceChanged(Action::Update) => {
                tr("Служба Windows обновлена", "Windows service updated")
            }
            Self::ServiceChanged(Action::Remove) => {
                tr("Служба Windows удалена", "Windows service removed")
            }
            Self::ServiceFailed => tr(
                "Ошибка настройки службы Windows",
                "Windows service setup failed",
            ),
            Self::ServiceCancelled => tr("Настройка службы отменена", "Service setup cancelled"),
            Self::Problem(problem, amount) => {
                let (protocol, label) = match problem {
                    Problem::Tcp(cause) => ("TCP", crate::diagnostics::label(cause, true, tr)),
                    Problem::Udp(cause) => ("UDP", crate::diagnostics::label(cause, false, tr)),
                    Problem::Blocked => ("UDP", tr("Заблокировано", "Blocked")),
                };
                return format!("{protocol} · {label} · +{amount}");
            }
        }
        .to_owned()
    }
}

pub(super) struct Entry {
    pub time: String,
    pub event: Event,
    created: Instant,
}

#[derive(Default)]
pub(super) struct Journal {
    entries: VecDeque<Entry>,
}

impl Journal {
    pub fn record(&mut self, event: Event) {
        self.insert(event, Instant::now());
    }

    fn insert(&mut self, event: Event, now: Instant) {
        // Keep the first occurrence's time. Never group across a lifecycle
        // change, even if a new routing session starts within the interval.
        if let Event::Problem(kind, n) = event {
            for entry in self.entries.iter_mut().rev() {
                let Event::Problem(previous, count) = &mut entry.event else {
                    break;
                };
                if now.duration_since(entry.created) >= GROUP_INTERVAL {
                    break;
                }
                if *previous == kind {
                    *count += n;
                    return;
                }
            }
        }
        if self.entries.len() == CAPACITY {
            self.entries.pop_front();
        }
        self.entries.push_back(Entry {
            time: system::local_time(),
            event,
            created: now,
        });
    }

    pub fn observe(&mut self, old: &Diagnostics, new: &Diagnostics) {
        let mut delta = |kind, before: u64, after: u64| {
            if after > before {
                self.record(Event::Problem(kind, after - before));
            }
        };
        for &c in Cause::TCP.iter().chain(Cause::TCP_OWNERS) {
            delta(Problem::Tcp(c), old.tcp[c], new.tcp[c]);
        }
        for &c in Cause::UDP.iter().chain(Cause::UDP_OWNERS) {
            delta(Problem::Udp(c), old.udp[c], new.udp[c]);
        }
        delta(Problem::Blocked, old.blocked, new.blocked);
    }

    pub fn entries(&self) -> &VecDeque<Entry> {
        &self.entries
    }

    pub fn clear(&mut self) {
        self.entries.clear();
    }

    pub fn copy_text(&self, english: bool) -> String {
        self.entries
            .iter()
            .map(|entry| format!("{}  {}", entry.time, entry.event.message(english)))
            .collect::<Vec<_>>()
            .join("\r\n")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_tcp_idle_is_informational_among_timeouts() {
        assert!(!Event::Problem(Problem::Tcp(Cause::Idle), 78).warning());
        for cause in [
            Cause::OpeningTimeout,
            Cause::HandshakeTimeout,
            Cause::Timeout,
            Cause::OwnerMissing,
        ] {
            assert!(Event::Problem(Problem::Tcp(cause), 1).warning());
        }
        assert!(Event::Problem(Problem::Udp(Cause::Timeout), 1).warning());
    }

    #[test]
    fn bounded_history_keeps_the_latest_events_in_order() {
        let mut log = Journal::default();
        log.record(Event::Opened);
        for _ in 1..CAPACITY {
            log.record(Event::Started);
        }
        log.record(Event::Stopped);
        let text = log.copy_text(true);
        assert_eq!(text.lines().count(), CAPACITY);
        assert!(text.lines().next().unwrap().ends_with("Routing enabled"));
        assert!(text.ends_with("Routing disabled"));
        assert!(!text.contains("App started"));
        for line in text.lines() {
            assert_eq!(line[0..8].split(':').count(), 3);
            assert_eq!(&line[8..10], "  ");
        }
        assert!(log.copy_text(false).ends_with("Перенаправление выключено"));
        log.clear();
        assert!(log.copy_text(true).is_empty());
    }

    #[test]
    fn bursts_are_grouped_by_kind_and_bounded_by_time_and_lifecycle() {
        let mut log = Journal::default();
        let now = Instant::now();
        let tcp = |n| Event::Problem(Problem::Tcp(Cause::Reset), n);
        log.insert(tcp(2), now);
        log.insert(Event::Problem(Problem::Blocked, 4), now);
        log.insert(tcp(5), now + GROUP_INTERVAL / 2);
        log.insert(tcp(3), now + GROUP_INTERVAL);
        log.insert(Event::RulesUpdated, now + GROUP_INTERVAL);
        log.insert(tcp(1), now + GROUP_INTERVAL);
        assert_eq!(log.entries().len(), 5);
        let entries = log.copy_text(true);
        let messages: Vec<_> = entries.lines().map(|line| &line[10..]).collect();
        assert_eq!(
            messages,
            [
                "TCP · Connection reset · +7",
                "UDP · Blocked · +4",
                "TCP · Connection reset · +3",
                "Rules updated",
                "TCP · Connection reset · +1"
            ]
        );
    }
}
