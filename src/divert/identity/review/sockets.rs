//! Bounded socket history for verifying that a captured SYN is already stale.
use super::super::addr;
use crate::{
    divert::{
        Address, Api,
        packet_io::{Listener, SNIFF, open},
    },
    flow::Flow,
};
use std::{
    collections::VecDeque,
    io,
    net::SocketAddr,
    sync::{Arc, Mutex},
};

const MAX_EVENTS: usize = 4096;
const CONNECT: u32 = 4;
const CLOSE: u32 = 7;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Evidence {
    pub pid: u32,
    pub timestamp: i64,
    pub endpoint: u64,
    pub closed_at: Option<i64>,
}

pub(super) struct Watch {
    listener: Listener,
    history: Arc<Mutex<VecDeque<Address>>>,
    hz: i64,
}

fn kind(a: &Address) -> u32 {
    (a.flags >> 8) & 255
}

impl Watch {
    pub fn start(api: &Arc<Api>, hz: i64) -> io::Result<Self> {
        let history = Arc::new(Mutex::new(VecDeque::<Address>::new()));
        let records = history.clone();
        let listener = Listener::start(
            open(api, "protocol == 6", 3, 0, SNIFF)?,
            false,
            move |a, _| {
                if !matches!(kind(&a), CONNECT | CLOSE) || a.timestamp <= 0 {
                    return;
                }
                let mut queue = records.lock().unwrap();
                while queue.len() == MAX_EVENTS
                    || queue
                        .front()
                        .is_some_and(|e| a.timestamp - e.timestamp > 2 * hz)
                {
                    queue.pop_front();
                }
                queue.push_back(a);
            },
        )?;
        Ok(Self {
            listener,
            history,
            hz,
        })
    }

    pub fn running(&self) -> bool {
        self.hz > 0 && self.listener.running()
    }

    pub fn closed(&self, flow: Flow, at: i64) -> Option<Evidence> {
        if !self.running() {
            return None;
        }
        closed_before_decision(&self.history.lock().unwrap(), flow, at, self.hz)
    }
}

fn matches_flow(e: &Address, flow: Flow) -> bool {
    e.local_port == flow.local.port()
        && SocketAddr::new(addr(e.remote), e.remote_port) == flow.remote
        && (addr(e.local).is_unspecified() || addr(e.local) == flow.local.ip())
}

fn closed_before_decision(
    history: &VecDeque<Address>,
    flow: Flow,
    at: i64,
    hz: i64,
) -> Option<Evidence> {
    let e = correlate(history, flow, at, hz)?;
    if e.endpoint == 0 || e.closed_at? < at || e.pid == 4 {
        return None;
    }
    // CLOSE may omit address fields. Reject explicitly conflicting values.
    if history.iter().any(|a| {
        kind(a) == CLOSE
            && a.pid == e.pid
            && a.endpoint == e.endpoint
            && Some(a.timestamp) == e.closed_at
            && ((a.local_port != 0 && a.local_port != flow.local.port())
                || (a.remote_port != 0 && a.remote_port != flow.remote.port())
                || (!addr(a.local).is_unspecified() && addr(a.local) != flow.local.ip())
                || (!addr(a.remote).is_unspecified() && addr(a.remote) != flow.remote.ip()))
    }) {
        return None;
    }
    // A second use of this tuple or endpoint could describe a different SYN.
    // Never use an ambiguous match to suppress a packet.
    if history.iter().any(|a| {
        kind(a) == CONNECT
            && a.timestamp >= e.timestamp
            && (a.endpoint == e.endpoint || matches_flow(a, flow))
            && (a.timestamp != e.timestamp
                || a.pid != e.pid
                || a.endpoint != e.endpoint
                || !matches_flow(a, flow))
    }) {
        return None;
    }
    Some(e)
}

fn correlate(history: &VecDeque<Address>, flow: Flow, at: i64, hz: i64) -> Option<Evidence> {
    // Match a unique recent outbound CONNECT that preceded the packet.
    // The local address can still be wildcard at the socket layer.
    let mut matches = history.iter().rev().filter(|e| {
        kind(e) == CONNECT
            && e.pid != 0
            && matches_flow(e, flow)
            && e.timestamp <= at
            && at - e.timestamp <= hz
    });
    let event = matches.next()?;
    if matches.any(|e| e.pid != event.pid || e.endpoint != event.endpoint) {
        return None;
    }
    let closed_at = history
        .iter()
        .filter(|e| {
            event.endpoint != 0
                && kind(e) == CLOSE
                && e.endpoint == event.endpoint
                && e.pid == event.pid
                && e.timestamp >= event.timestamp
        })
        .map(|e| e.timestamp)
        .min();
    Some(Evidence {
        pid: event.pid,
        timestamp: event.timestamp,
        endpoint: event.endpoint,
        closed_at,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn connect() -> Address {
        Address {
            flags: CONNECT << 8,
            protocol: 6,
            pid: 101,
            local: [0xc0000201, 0xffff, 0, 0],
            remote: [0xc6336402, 0xffff, 0, 0],
            local_port: 43000,
            remote_port: 443,
            timestamp: 950,
            endpoint: 51,
            ..Default::default()
        }
    }

    fn find(events: &[Address]) -> Option<Evidence> {
        let flow = Flow {
            local: "192.0.2.1:43000".parse().unwrap(),
            remote: "198.51.100.2:443".parse().unwrap(),
        };
        correlate(&VecDeque::from(events.to_vec()), flow, 1000, 1000)
    }

    #[test]
    fn pairs_close_only_with_the_matching_endpoint() {
        let event = connect();
        let mut close = Address {
            flags: CLOSE << 8,
            timestamp: 1003,
            ..event
        };
        assert_eq!(find(&[event, close]).unwrap().closed_at, Some(1003));
        close.endpoint += 1;
        assert!(find(&[event, close]).unwrap().closed_at.is_none());
        assert_eq!(
            find(&[Address {
                local: [0; 4],
                ..event
            }])
            .unwrap()
            .pid,
            101
        );
    }

    #[test]
    fn only_a_unique_ordered_pair_may_suppress_a_syn() {
        let flow = Flow {
            local: "192.0.2.1:43000".parse().unwrap(),
            remote: "198.51.100.2:443".parse().unwrap(),
        };
        let event = connect();
        let close = Address {
            flags: CLOSE << 8,
            timestamp: 1001,
            ..event
        };
        let check =
            |events: &[Address]| closed_before_decision(&events.to_vec().into(), flow, 1000, 1000);
        assert!(check(&[event, close]).is_some());
        assert!(check(&[event]).is_none());
        assert!(
            check(&[
                event,
                Address {
                    timestamp: 999,
                    ..close
                }
            ])
            .is_none()
        );
        assert!(
            check(&[
                event,
                Address {
                    remote_port: 80,
                    ..close
                }
            ])
            .is_none()
        );
        assert!(
            check(&[
                event,
                Address {
                    endpoint: 123,
                    ..close
                }
            ])
            .is_none()
        );
        assert!(check(&[event, Address { pid: 999, ..close }]).is_none());
        assert!(
            check(&[
                event,
                close,
                Address {
                    timestamp: 1002,
                    endpoint: 123,
                    ..event
                }
            ])
            .is_none()
        );
        assert!(
            check(&[
                event,
                close,
                Address {
                    timestamp: 1002,
                    local_port: 43001,
                    ..event
                }
            ])
            .is_none()
        );
        assert!(check(&[Address { pid: 4, ..event }, Address { pid: 4, ..close }]).is_none());
        assert!(
            check(&[
                Address {
                    endpoint: 0,
                    ..event
                },
                Address {
                    endpoint: 0,
                    ..close
                }
            ])
            .is_none()
        );
    }

    #[test]
    fn ignores_late_stale_ambiguous_and_unrelated_events() {
        let event = connect();
        assert!(find(&[event, Address { pid: 102, ..event }]).is_none());
        assert!(
            find(&[
                event,
                Address {
                    endpoint: 52,
                    ..event
                }
            ])
            .is_none()
        );
        for unrelated in [
            Address {
                timestamp: 1001,
                ..event
            },
            Address {
                remote_port: 53,
                ..event
            },
            Address {
                local_port: 43001,
                ..event
            },
            Address {
                local: [0xc0000202, 0xffff, 0, 0],
                ..event
            },
            Address {
                remote: [0xc6336401, 0xffff, 0, 0],
                ..event
            },
        ] {
            assert!(find(&[unrelated]).is_none());
        }
        let flow = Flow {
            local: "192.0.2.1:43000".parse().unwrap(),
            remote: "198.51.100.2:443".parse().unwrap(),
        };
        assert!(correlate(&[event].into(), flow, 1951, 1000).is_none());
    }
}
