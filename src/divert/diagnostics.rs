//! Aggregate session counters. The discriminants are part of the IPC format.
use std::{
    fmt, io,
    sync::atomic::{AtomicU64, Ordering::Relaxed},
};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(usize)]
pub enum Cause {
    ProxyDial,
    Refused,
    Authentication,
    HandshakeTimeout,
    Handshake,
    Idle,
    OpeningTimeout,
    Reset,
    Timeout,
    QueueFull,
    QueueClosed,
    Capacity,
    ControlClosed,
    Stale,
    Other,
    OwnerTable,
    OwnerMissing,
    OwnerAmbiguous,
    ProcessUnavailable,
    ProcessChanged,
    OwnerMismatch,
    SocketChanged,
    LookupTimeout,
    TlsUntrusted,
    TlsValidity,
    TlsName,
    TlsTimeout,
    TlsHandshake,
}

const COUNT: usize = Cause::TlsHandshake as usize + 1;

impl Cause {
    pub const TCP: &[Self] = &[
        Self::ProxyDial,
        Self::Refused,
        Self::Authentication,
        Self::HandshakeTimeout,
        Self::Handshake,
        Self::TlsUntrusted,
        Self::TlsValidity,
        Self::TlsName,
        Self::TlsTimeout,
        Self::TlsHandshake,
        Self::OpeningTimeout,
        Self::Idle,
        Self::Reset,
        Self::Timeout,
        Self::QueueFull,
        Self::Capacity,
        Self::Other,
    ];
    pub const UDP: &[Self] = &[
        Self::Authentication,
        Self::HandshakeTimeout,
        Self::Handshake,
        Self::ControlClosed,
        Self::Stale,
        Self::Reset,
        Self::Timeout,
        Self::QueueFull,
        Self::QueueClosed,
        Self::Capacity,
        Self::Other,
    ];
    pub const TCP_OWNERS: &[Self] = &[
        Self::OwnerTable,
        Self::OwnerMissing,
        Self::OwnerAmbiguous,
        Self::ProcessUnavailable,
        Self::ProcessChanged,
    ];
    pub const UDP_OWNERS: &[Self] = &[
        Self::OwnerTable,
        Self::OwnerMissing,
        Self::OwnerAmbiguous,
        Self::ProcessUnavailable,
        Self::ProcessChanged,
        Self::OwnerMismatch,
        Self::SocketChanged,
        Self::LookupTimeout,
    ];

    // Keep the original kind and text for callers and CLI diagnostics.
    // Charge the error once, where the existing worker counts the failure.
    pub(super) fn tag(self, source: io::Error) -> io::Error {
        io::Error::new(
            source.kind(),
            Tagged {
                cause: self,
                source,
            },
        )
    }

    pub(super) fn handshake(source: io::Error) -> io::Error {
        use crate::tunnel::tls::Failure;
        use io::ErrorKind::*;
        if let Some(failure) = source.get_ref().and_then(|e| e.downcast_ref::<Failure>()) {
            return match failure {
                Failure::Untrusted => Self::TlsUntrusted,
                Failure::Validity => Self::TlsValidity,
                Failure::Name => Self::TlsName,
                Failure::Timeout => Self::TlsTimeout,
                Failure::Handshake => Self::TlsHandshake,
            }
            .tag(source);
        }
        match source.kind() {
            TimedOut | WouldBlock => Self::HandshakeTimeout,
            PermissionDenied => Self::Authentication,
            _ => Self::Handshake,
        }
        .tag(source)
    }

    pub(super) fn classify(error: &io::Error) -> Self {
        if let Some(tag) = error.get_ref().and_then(|e| e.downcast_ref::<Tagged>()) {
            return tag.cause;
        }
        match error.kind() {
            io::ErrorKind::ConnectionReset => Self::Reset,
            io::ErrorKind::TimedOut => Self::Timeout,
            _ => Self::Other,
        }
    }
}

#[derive(Debug)]
struct Tagged {
    cause: Cause,
    source: io::Error,
}
impl fmt::Display for Tagged {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.source.fmt(f)
    }
}
impl std::error::Error for Tagged {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.source)
    }
}

#[derive(Default)]
pub(super) struct Counters([AtomicU64; COUNT]);
impl Counters {
    pub fn record(&self, cause: Cause) {
        self.0[cause as usize].fetch_add(1, Relaxed);
    }

    pub fn snapshot(&self) -> Breakdown {
        Breakdown(std::array::from_fn(|i| self.0[i].load(Relaxed)))
    }
}

#[derive(Debug, Default, Clone, Copy, serde::Serialize, serde::Deserialize)]
pub struct Breakdown([u64; COUNT]);

impl std::ops::Index<Cause> for Breakdown {
    type Output = u64;
    fn index(&self, cause: Cause) -> &u64 {
        &self.0[cause as usize]
    }
}

impl std::ops::IndexMut<Cause> for Breakdown {
    fn index_mut(&mut self, cause: Cause) -> &mut u64 {
        &mut self.0[cause as usize]
    }
}

impl Breakdown {
    pub fn sum(&self, group: &[Cause]) -> u64 {
        group.iter().map(|&cause| self[cause]).sum()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stage_takes_priority_over_io_kind_without_leaking_error_text() {
        use io::ErrorKind::*;
        let failure = || io::Error::new(TimedOut, "private.example");
        let counts = Counters::default();
        for (error, expected) in [
            (failure(), Cause::Timeout),
            (Cause::handshake(failure()), Cause::HandshakeTimeout),
            (Cause::Idle.tag(failure()), Cause::Idle),
            (Cause::OpeningTimeout.tag(failure()), Cause::OpeningTimeout),
            (Cause::ProxyDial.tag(failure()), Cause::ProxyDial),
        ] {
            assert_eq!(error.kind(), TimedOut);
            assert_eq!(error.to_string(), "private.example");
            let cause = Cause::classify(&error);
            assert_eq!(cause, expected);
            counts.record(cause);
        }
        assert_eq!(Cause::classify(&ConnectionReset.into()), Cause::Reset);
        assert_eq!(
            Cause::classify(&Cause::handshake(PermissionDenied.into())),
            Cause::Authentication
        );
        let sample = counts.snapshot();
        assert_eq!(sample.sum(Cause::TCP), 5);
        assert_eq!(sample.sum(Cause::TCP_OWNERS), 0);
        assert!(!serde_json::to_string(&sample).unwrap().contains("private"));
    }

    #[test]
    fn tls_causes_are_aggregated_without_details() {
        use crate::tunnel::tls::Failure;
        let counters = Counters::default();
        for (error, expected) in [
            (Failure::Name, Cause::TlsName),
            (Failure::Untrusted, Cause::TlsUntrusted),
            (Failure::Validity, Cause::TlsValidity),
            (Failure::Timeout, Cause::TlsTimeout),
            (Failure::Handshake, Cause::TlsHandshake),
        ] {
            let tagged = Cause::handshake(io::Error::other(error));
            let cause = Cause::classify(&tagged);
            assert_eq!(cause, expected);
            counters.record(cause);
        }
        assert_eq!(counters.snapshot().sum(Cause::TCP), 5);
        assert_eq!(counters.snapshot().sum(Cause::UDP), 0);
    }

    #[test]
    fn every_reason_has_one_bucket_per_applicable_protocol() {
        let mut covered = [false; COUNT];
        for (errors, owners) in [
            (Cause::TCP, Cause::TCP_OWNERS),
            (Cause::UDP, Cause::UDP_OWNERS),
        ] {
            let mut used = [false; COUNT];
            for &cause in errors.iter().chain(owners) {
                let i = cause as usize;
                assert!(!used[i], "duplicate {cause:?}");
                used[i] = true;
                covered[i] = true;
            }
        }
        assert!(covered.into_iter().all(|c| c));
    }
}
