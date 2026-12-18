//! Suppress a delayed SYN only for an unambiguous, already closed socket.
use super::{Rules, Table, counter, lookup, matches_target, owner_rows, query_table};
use crate::{divert::Api, flow::Flow};
use std::{
    io,
    sync::{Arc, atomic::Ordering::Acquire},
    time::SystemTime,
};
use windows_sys::Win32::{
    NetworkManagement::IpHelper::{MIB_TCP_STATE_ESTAB, MIB_TCP_STATE_SYN_SENT},
    System::Performance::{QueryPerformanceCounter, QueryPerformanceFrequency},
};

mod sockets;

pub(crate) struct Tcp {
    hz: i64,
    watch: Option<sockets::Watch>,
}

pub(crate) fn tcp(api: &Arc<Api>, watch: bool) -> Tcp {
    let hz = frequency();
    let watch = (watch && hz > 0)
        .then(|| sockets::Watch::start(api, hz).ok())
        .flatten();
    Tcp { hz, watch }
}

impl Tcp {
    pub fn stale(&self, rules: &Rules, flow: Flow, at: i64, epoch: u64) -> bool {
        is_stale(rules, flow, at, epoch, self.hz, || {
            self.watch.as_ref()?.closed(flow, at)
        })
    }
}

fn is_stale(
    rules: &Rules,
    flow: Flow,
    at: i64,
    epoch: u64,
    hz: i64,
    mut closed: impl FnMut() -> Option<sockets::Evidence>,
) -> bool {
    let Some(e) = closed() else {
        return false;
    };
    // A live or reused tuple, an unreadable table or a rule update defeats the guard.
    e.timestamp > 0
        && e.timestamp <= at
        && e.endpoint != 0
        && e.closed_at.is_some_and(|t| t >= at && t <= counter())
        && rules.epoch.load(Acquire) == epoch
        && lookup(e.pid).is_some_and(|owner| {
            observed_time(e.timestamp, hz).is_some_and(|when| owner.created <= when)
                && matches_target(&owner, rules, flow).is_ok_and(|grant| grant.is_some())
        })
        && matches!(no_live_socket(flow), Ok(true))
        && closed() == Some(e)
        && rules.epoch.load(Acquire) == epoch
}

fn frequency() -> i64 {
    let mut hz = 0;
    // SAFETY: the performance counter frequency is written to a live i64.
    if unsafe { QueryPerformanceFrequency(&mut hz) } == 0 {
        0
    } else {
        hz
    }
}

// Process creation times are Windows FILETIME values. Reject a reused PID
// when the current process was created after the observed socket or packet.
fn observed_time(timestamp: i64, hz: i64) -> Option<u64> {
    let mut counter = 0;
    // SAFETY: WinDivert timestamps and this writable counter use QPC.
    let ok = unsafe { QueryPerformanceCounter(&mut counter) } != 0;
    if hz <= 0 || timestamp <= 0 || !ok || counter < timestamp {
        return None;
    }
    let now = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .ok()?;
    let ticks = (now.as_secs() + 11_644_473_600) * 10_000_000 + u64::from(now.subsec_nanos() / 100);
    let elapsed = (counter - timestamp) as u128 * 10_000_000 / hz as u128;
    ticks.checked_sub(elapsed.try_into().ok()?)
}

fn no_live_socket(flow: Flow) -> io::Result<bool> {
    // Both states come from one fresh table, independent of TcpOwners::sampled.
    let mut data = vec![0; 2048];
    let syn = Table::Tcp(flow.remote, MIB_TCP_STATE_SYN_SENT);
    query_table(flow.local, syn, &mut data)?;
    let sent = owner_rows(flow.local, syn, &data)?;
    let open = owner_rows(
        flow.local,
        Table::Tcp(flow.remote, MIB_TCP_STATE_ESTAB),
        &data,
    )?;
    Ok(sent.is_empty() && open.is_empty())
}

#[cfg(test)]
#[path = "review/syn/tests.rs"]
mod tests;
