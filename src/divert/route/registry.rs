//! Keep live grants separate from recent counters. Removed applications
//! must never participate in packet lookups or retain address filters.
use super::{Grant, Meter, Snapshot, Traffic, same_exe};
use std::{
    collections::VecDeque,
    path::{Path, PathBuf},
    sync::{Arc, atomic::Ordering},
};

type Entry = (PathBuf, Arc<Grant>);
const RECENT_APPS: usize = 128;
const RECENT_PATH_BYTES: usize = 64 * 1024;

#[derive(Default)]
pub(super) struct Registry {
    pub(super) active: Vec<Entry>,
    recent: VecDeque<(PathBuf, Arc<Meter>)>,
    draining: Vec<Arc<Meter>>,
    archived: [u64; 2],
}

impl Meter {
    fn add_to(&self, total: &mut [u64; 2]) {
        total[0] += self.rx.load(Ordering::Relaxed);
        total[1] += self.tx.load(Ordering::Relaxed);
    }

    fn sample(&self, path: &Path) -> Traffic {
        Traffic {
            path: path.to_owned(),
            rx: self.rx.load(Ordering::Relaxed),
            tx: self.tx.load(Ordering::Relaxed),
            idle_timeouts: self.idle_timeouts.load(Ordering::Relaxed),
        }
    }
}

impl Registry {
    pub(super) fn new(active: Vec<Entry>) -> Self {
        Self {
            active,
            ..Self::default()
        }
    }

    pub(super) fn apply(&mut self, fresh: &[Entry], epoch: u64) {
        let mut previous = std::mem::take(&mut self.active);
        self.active = fresh
            .iter()
            .map(|(path, next)| {
                let grant = if let Some(i) = previous.iter().position(|(p, _)| same_exe(p, path)) {
                    let (_, old) = previous.swap_remove(i);
                    if old.filter == next.filter {
                        old
                    } else {
                        // Established TCP connections share the revocation flag.
                        // UDP must discard queued sends and late replies immediately.
                        old.udp_obsolete.store(true, Ordering::Release);
                        Arc::new(Grant {
                            filter: next.filter.clone(),
                            // A filter edit alone must never reset a direct socket.
                            resumed_at: 0,
                            revoked: old.revoked.clone(),
                            meter: old.meter.clone(),
                            ..Default::default()
                        })
                    }
                } else if let Some(i) = self.recent.iter().position(|(p, _)| same_exe(p, path)) {
                    let (_, meter) = self.recent.remove(i).unwrap();
                    // Reuse counters only. A new lifetime cannot revive old sockets.
                    Arc::new(Grant {
                        filter: next.filter.clone(),
                        resumed_at: epoch,
                        meter,
                        ..Default::default()
                    })
                } else {
                    next.clone()
                };
                (path.clone(), grant)
            })
            .collect();

        for (path, old) in previous {
            old.revoked.store(true, Ordering::Release);
            self.recent.push_back((path, old.meter.clone()));
        }
        self.trim_history();
    }

    fn trim_history(&mut self) {
        let mut bytes: usize = self.recent.iter().map(|(p, _)| p.as_os_str().len()).sum();
        while self.recent.len() > RECENT_APPS || bytes > RECENT_PATH_BYTES {
            let (path, meter) = self.recent.pop_front().unwrap();
            bytes -= path.as_os_str().len();
            self.draining.push(meter);
        }
        // Workers that still own a grant may finish an in-flight write.
        self.draining.retain(|meter| {
            if Arc::strong_count(meter) > 1 {
                return true;
            }
            meter.add_to(&mut self.archived);
            false
        });
    }

    pub(super) fn snapshot(&self) -> Snapshot {
        let mut archived = self.archived;
        for meter in &self.draining {
            meter.add_to(&mut archived);
        }
        let live = self.active.iter().map(|(p, g)| g.meter.sample(p));
        let recent = self.recent.iter().map(|(p, m)| m.sample(p));
        Snapshot {
            apps: live.chain(recent).collect(),
            archived,
            ..Default::default()
        }
    }
}
