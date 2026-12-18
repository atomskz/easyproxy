//! Per-application traffic samples and the last 60 throughput readings.
use easyproxy::divert::route::{Diagnostics, Snapshot, same_exe};
use std::{
    collections::{HashMap, VecDeque},
    path::{Path, PathBuf},
    time::Instant,
};

#[derive(Default, Clone, Copy)]
struct Reading {
    rate: [f64; 2],
    total: [u64; 2],
    idle_timeouts: u64,
}

#[derive(Default)]
pub(super) struct Usage {
    pub(super) history: crate::diagnostics::History,
    pub(super) mode: Option<easyproxy::tunnel::Mode>,
    readings: HashMap<PathBuf, Reading>,
    pub(super) diagnostics: Diagnostics,
    pub(super) active_tcp: u64,
    pub(super) active_udp: u64,
    pub(super) total: [u64; 2],
    pub(super) speed: [f64; 2],
    pub(super) recent: VecDeque<[f64; 2]>,
    last: Option<Instant>,
}
impl Usage {
    pub(super) fn sample(&mut self, s: Snapshot, now: Instant) {
        let dt = self
            .last
            .map_or(0.5, |then| now.duration_since(then).as_secs_f64().max(0.01));
        self.diagnostics = s.diagnostics;
        self.active_tcp = s.active_tcp;
        self.active_udp = s.active_udp;
        self.total = s.archived;
        self.speed = [0.; 2];
        let mut current = HashMap::with_capacity(s.apps.len());
        for entry in s.apps {
            let prev = self.reading(&entry.path);
            let total = [entry.rx, entry.tx];
            let rate = std::array::from_fn(|i| total[i].saturating_sub(prev.total[i]) as f64 / dt);
            current.insert(
                entry.path,
                Reading {
                    rate,
                    total,
                    idle_timeouts: entry.idle_timeouts,
                },
            );
            for i in 0..2 {
                self.total[i] += total[i];
                self.speed[i] += rate[i];
            }
        }
        self.readings = current;
        if self.recent.len() >= 60 {
            self.recent.pop_front();
        }
        self.recent.push_back(self.speed);
        self.last = Some(now);
    }
    fn reading(&self, path: &Path) -> Reading {
        // Paths normally stay identical between polls. A re-added rule may
        // change capitalization but still refer to the same executable.
        self.readings
            .get(path)
            .or_else(|| {
                self.readings
                    .iter()
                    .find(|(p, _)| same_exe(p, path))
                    .map(|(_, r)| r)
            })
            .copied()
            .unwrap_or_default()
    }

    pub(super) fn for_app(&self, path: &Path) -> ([f64; 2], [u64; 2]) {
        let reading = self.reading(path);
        (reading.rate, reading.total)
    }
    pub(super) fn idle_apps(&self) -> Vec<(&Path, u64)> {
        let mut rows: Vec<_> = self
            .readings
            .iter()
            .filter(|(_, r)| r.idle_timeouts > 0)
            .map(|(path, r)| (path.as_path(), r.idle_timeouts))
            .collect();
        rows.sort_unstable_by_key(|row| (std::cmp::Reverse(row.1), row.0));
        rows
    }
    pub(super) fn idle(&mut self) {
        self.active_tcp = 0;
        self.active_udp = 0;
        self.speed = [0.; 2];
        for reading in self.readings.values_mut() {
            reading.rate = [0.; 2];
        }
        self.last = None;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use easyproxy::divert::route::Traffic;
    use std::time::Duration;
    #[test]
    fn totals_and_speed_are_per_application() {
        let mut u = Usage::default();
        let now = Instant::now();
        let data = |rx, tx| Snapshot {
            apps: vec![
                Traffic {
                    path: "a".into(),
                    idle_timeouts: 7,
                    rx,
                    tx,
                },
                Traffic {
                    path: "b".into(),
                    idle_timeouts: 0,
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
        assert_eq!(u.idle_apps(), [(Path::new("a"), 7)]);
        u.idle();
        assert_eq!(u.total, [73, 22]);
        assert_eq!(u.speed, [0.; 2]);
        assert_eq!(u.for_app(Path::new("A")), ([0., 0.], [72, 20]));
    }

    #[test]
    fn archived_traffic_counts_towards_totals_but_not_current_speed() {
        let mut usage = Usage::default();
        usage.sample(
            Snapshot {
                archived: [120, 45],
                ..Default::default()
            },
            Instant::now(),
        );
        assert_eq!(usage.total, [120, 45]);
        assert_eq!(usage.speed, [0.; 2]);
    }
}
