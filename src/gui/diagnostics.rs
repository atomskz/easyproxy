//! The same fixed vocabulary feeds both the UI and the shareable report.
use super::{
    Usage,
    lang::{Translate, translator},
};
use easyproxy::{
    divert::diagnostics::{Breakdown, Cause},
    divert::route::Diagnostics,
    tunnel::Mode,
};
use std::{collections::VecDeque, fmt::Write, time::Duration};

// Each sample contributes only its delta to the observed hour of the session.
// Never keep packet contents, per-app data or absolute timestamps here.
#[derive(Default)]
pub(super) struct History(VecDeque<(u64, [u64; 7])>);

impl History {
    pub fn observe(&mut self, elapsed: Duration, old: &Diagnostics, new: &Diagnostics) {
        let hour = elapsed.as_secs() / 3600;
        if self.0.back().is_none_or(|(last, _)| *last != hour) {
            if self.0.len() == 48 {
                self.0.pop_front();
            }
            self.0.push_back((hour, [0; 7]));
        }
        let fields = |d: &Diagnostics| {
            [
                d.tcp_attempts,
                d.tcp_connected,
                d.tcp_routing_errors(),
                d.idle_timeouts(),
                d.udp_errors,
                d.tcp.sum(Cause::TCP_OWNERS),
                d.udp.sum(Cause::UDP_OWNERS),
            ]
        };
        let (_, counts) = self.0.back_mut().unwrap();
        for (total, (before, after)) in counts
            .iter_mut()
            .zip(fields(old).into_iter().zip(fields(new)))
        {
            *total += after.saturating_sub(before);
        }
    }

    fn append(&self, text: &mut String, english: bool) {
        if self.0.is_empty() {
            return;
        }
        let tr = translator(english);
        text.push_str(tr(
            "\r\n[По часам сеанса · последние 48 наблюдаемых часов]\r\nЧас\tПопытки TCP\tТуннели TCP\tОшибки TCP\tТаймауты простоя TCP\tОшибки UDP\tБез владельца TCP\tБез владельца UDP\r\n",
            "\r\n[Session hours · last 48 observed hours]\r\nHour\tTCP attempts\tTCP tunnels\tTCP errors\tTCP idle timeouts\tUDP errors\tTCP unknown\tUDP unknown\r\n",
        ));
        for (hour, values) in &self.0 {
            write!(text, "{}", hour + 1).unwrap();
            for value in values {
                write!(text, "\t{value}").unwrap();
            }
            text.push_str("\r\n");
        }
    }
}

pub(super) fn label(cause: Cause, tcp: bool, tr: Translate) -> &'static str {
    match cause {
        Cause::ProxyDial => tr(
            "Не удалось подключиться к прокси",
            "Proxy connection failed",
        ),
        Cause::Refused => tr("Отказ CONNECT", "CONNECT refused"),
        Cause::Authentication => tr("Отказ в доступе к прокси", "Proxy access denied"),
        Cause::TlsUntrusted => tr(
            "Недоверенный сертификат прокси",
            "Untrusted proxy certificate",
        ),
        Cause::TlsValidity => tr(
            "Сертификат вне срока действия",
            "Proxy certificate outside validity period",
        ),
        Cause::TlsName => tr(
            "Имя прокси не совпадает с сертификатом",
            "Proxy certificate name mismatch",
        ),
        Cause::TlsTimeout => tr("Таймаут TLS", "TLS handshake timeout"),
        Cause::TlsHandshake => tr("Ошибка подключения по TLS", "TLS handshake failed"),
        Cause::HandshakeTimeout => tr("Таймаут подключения через прокси", "Proxy setup timeout"),
        Cause::Handshake if tcp => tr("Другие ошибки CONNECT", "Other CONNECT failures"),
        Cause::Handshake => tr("Ошибка открытия UDP ASSOCIATE", "UDP ASSOCIATE failed"),
        Cause::Idle => tr("Таймаут простоя", "Idle timeout"),
        Cause::OpeningTimeout => tr("Таймаут открытия TCP", "TCP opening timeout"),
        Cause::Reset => tr("Сброс соединения", "Connection reset"),
        Cause::Timeout => tr("Другие таймауты", "Other timeouts"),
        Cause::QueueFull => tr("Очередь переполнена", "Queue full"),
        Cause::QueueClosed => tr("Очередь закрыта", "Queue closed"),
        Cause::Capacity => tr("Отказ по лимиту", "Capacity limit"),
        Cause::ControlClosed => tr("Канал управления закрыт", "Control channel closed"),
        Cause::Stale => tr("Устаревший ответ", "Stale reply"),
        Cause::Other => tr("Прочие ошибки", "Other errors"),
        Cause::OwnerTable => tr("Таблица Windows недоступна", "Windows table unavailable"),
        Cause::OwnerMissing if tcp => tr("Нет записи SYN_SENT", "No SYN_SENT record"),
        Cause::OwnerMissing => tr("Нет данных о владельце", "No owner record"),
        Cause::OwnerAmbiguous => tr("Несколько владельцев", "Ambiguous owner"),
        Cause::ProcessUnavailable => tr("Процесс недоступен", "Process unavailable"),
        Cause::ProcessChanged => tr("Процесс сменился", "Process changed"),
        Cause::OwnerMismatch => tr("Расхождение PID", "PID mismatch"),
        Cause::SocketChanged => tr("Сокет сменился", "Socket changed"),
        Cause::LookupTimeout => tr("Поиск дольше 20 мс", "Lookup exceeded 20 ms"),
    }
}

pub(super) struct Section {
    pub title: &'static str,
    pub rows: Vec<(&'static str, String)>,
}

pub(super) struct Report(pub Vec<Section>);

fn percent(n: u64, total: u64, english: bool) -> String {
    if total == 0 {
        return "—".into();
    }
    let text = format!("{:.2}%", 100. * n as f64 / total as f64);
    if english {
        text
    } else {
        text.replace('.', ",")
    }
}

impl Report {
    pub fn new(usage: &Usage, elapsed: &str, english: bool) -> Self {
        let tr = translator(english);
        let d = &usage.diagnostics;
        let mode = match usage.mode {
            Some(Mode::Socks5) => "SOCKS5",
            Some(Mode::Http) => "HTTP CONNECT",
            Some(Mode::Https) => "HTTPS CONNECT",
            None => "—",
        };
        let activity = Section {
            title: tr("За весь сеанс", "Session totals"),
            rows: vec![
                (tr("Длительность", "Duration"), elapsed.into()),
                (tr("Тип прокси", "Proxy type"), mode.into()),
                (
                    tr("Получено, байт", "Bytes received"),
                    usage.total[0].to_string(),
                ),
                (
                    tr("Отправлено, байт", "Bytes sent"),
                    usage.total[1].to_string(),
                ),
                (
                    tr("Ошибки перенаправления", "Routing errors"),
                    d.routing_errors().to_string(),
                ),
                (
                    tr("Таймауты простоя TCP", "TCP idle timeouts"),
                    d.idle_timeouts().to_string(),
                ),
                (
                    tr("Владелец не определён", "Unknown owner"),
                    d.unknown.to_string(),
                ),
            ],
        };
        let tcp = Section {
            title: tr("TCP · Соединения", "TCP · Connections"),
            rows: vec![
                (
                    tr("Попытки через прокси", "Proxy attempts"),
                    d.tcp_attempts.to_string(),
                ),
                (
                    tr("Открыто туннелей", "Tunnels opened"),
                    d.tcp_connected.to_string(),
                ),
                (
                    tr("Доля открытых туннелей", "Tunnels opened / attempts"),
                    percent(d.tcp_connected, d.tcp_attempts, english),
                ),
                (
                    tr("Активно сейчас", "Active now"),
                    usage.active_tcp.to_string(),
                ),
                (
                    tr("Напрямую с известным владельцем", "Direct with known owner"),
                    d.tcp_direct.to_string(),
                ),
                (
                    tr("Пакеты RST от приложений", "RST packets from apps"),
                    d.tcp_app_resets.to_string(),
                ),
            ],
        };
        let udp = Section {
            title: tr("UDP · Сессии и пакеты", "UDP · Sessions and packets"),
            rows: vec![
                (
                    tr("Попытки UDP ASSOCIATE", "UDP ASSOCIATE attempts"),
                    d.udp_attempts.to_string(),
                ),
                (
                    tr("Открыто сессий", "Associations opened"),
                    d.udp_opened.to_string(),
                ),
                (
                    tr("Активно сейчас", "Active now"),
                    usage.active_udp.to_string(),
                ),
                (
                    tr("Отправлено через прокси", "Sent via proxy"),
                    d.udp_sent.to_string(),
                ),
                (
                    tr("Доставлено ответов", "Replies delivered"),
                    d.udp_replies.to_string(),
                ),
                (
                    tr("Заблокировано пакетов", "Packets blocked"),
                    d.blocked.to_string(),
                ),
            ],
        };
        let group = |title, values: &Breakdown, causes: &[Cause], is_tcp, lookups: Option<u64>| {
            let total = match lookups {
                Some(_) => values.sum(causes),
                None if is_tcp => d.tcp_routing_errors(),
                None => d.udp_errors,
            };
            let mut rows = if let Some(lookups) = lookups {
                vec![
                    (tr("Всего проверок", "Owner lookups"), lookups.to_string()),
                    (tr("Без владельца", "Unresolved"), total.to_string()),
                    (
                        tr("Доля без владельца", "Unresolved share"),
                        percent(total, lookups, english),
                    ),
                ]
            } else {
                vec![(tr("Всего", "Total"), total.to_string())]
            };
            rows.extend(
                causes
                    .iter()
                    .filter(|&&c| c != Cause::Idle && values[c] > 0)
                    .map(|&c| (label(c, is_tcp, tr), values[c].to_string())),
            );
            Section { title, rows }
        };
        let mut sections = vec![
            activity,
            tcp,
            group(
                tr("TCP · Ошибки", "TCP · Errors"),
                &d.tcp,
                Cause::TCP,
                true,
                None,
            ),
            udp,
            group(
                tr("UDP · Ошибки", "UDP · Errors"),
                &d.udp,
                Cause::UDP,
                false,
                None,
            ),
            group(
                tr("TCP · Владелец не определён", "TCP · Unknown owner"),
                &d.tcp,
                Cause::TCP_OWNERS,
                true,
                Some(d.tcp_attempts + d.tcp_direct + d.tcp.sum(Cause::TCP_OWNERS)),
            ),
            group(
                tr("UDP · Владелец не определён", "UDP · Unknown owner"),
                &d.udp,
                Cause::UDP_OWNERS,
                false,
                Some(d.udp_lookups),
            ),
        ];
        if d.stale_syn_dropped + d.stale_syn_repeats > 0 {
            sections.push(Section {
                title: tr("TCP · Закрытые сокеты", "TCP · Closed sockets"),
                rows: vec![
                    (
                        tr("Отброшено устаревших SYN", "Stale SYNs discarded"),
                        d.stale_syn_dropped.to_string(),
                    ),
                    (
                        tr("Подавлено повторов", "Retransmissions suppressed"),
                        d.stale_syn_repeats.to_string(),
                    ),
                ],
            });
        }
        Self(sections)
    }

    pub fn copy_text(&self, history: &History, english: bool) -> String {
        let mut text = format!("easyproxy {}\r\n", env!("CARGO_PKG_VERSION"));
        for section in &self.0 {
            write!(text, "\r\n[{}]\r\n", section.title).unwrap();
            for (name, value) in &section.rows {
                write!(text, "{name}\t{value}\r\n").unwrap();
            }
        }
        history.append(&mut text, english);
        text
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn percentages_handle_empty_sessions_and_use_attempts_as_denominator() {
        assert_eq!(percent(0, 0, true), "—");
        assert_eq!(percent(7, 8, true), "87.50%");
        assert_eq!(percent(7, 8, false), "87,50%");
    }

    #[test]
    fn long_sessions_keep_cumulative_counts_and_bounded_hourly_deltas() {
        let mut usage = Usage::default();
        for hour in 0..50 {
            let start = Duration::from_secs(hour * 3600);
            let mut next = usage.diagnostics;
            next.tcp_attempts += 4;
            next.tcp_connected += 3;
            next.tcp_errors += 1;
            next.tcp[Cause::Idle] += 1;
            next.unknown += 2;
            next.udp[Cause::OwnerMismatch] += 2;
            next.udp_lookups += 100;
            usage.history.observe(start, &usage.diagnostics, &next);
            usage
                .history
                .observe(start + Duration::from_secs(30), &next, &next);
            usage.diagnostics = next;
        }
        usage.idle();
        assert_eq!(usage.history.0.len(), 48);
        assert_eq!(usage.history.0.front().unwrap().0, 2);
        let text = Report::new(&usage, "50:00:00", true).copy_text(&usage.history, true);
        assert!(text.contains("Proxy attempts\t200"));
        assert!(text.contains("TCP idle timeouts\t50"));
        assert!(text.contains("Routing errors\t0"));
        assert!(text.contains("Unresolved share\t2.00%"));
        assert!(text.contains("TCP errors\tTCP idle timeouts\tUDP errors"));
        assert!(text.ends_with("50\t4\t3\t0\t1\t0\t0\t2\r\n"));
        let ru = Report::new(&usage, "50:00:00", false).copy_text(&usage.history, false);
        assert!(ru.contains("Ошибки TCP\tТаймауты простоя TCP\tОшибки UDP"));
        assert!(ru.ends_with("50\t4\t3\t0\t1\t0\t0\t2\r\n"));
    }
}
