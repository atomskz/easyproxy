//! Directional endpoints, keyed independently in the TCP and UDP routers.
use std::net::{IpAddr, SocketAddr};
#[derive(Debug, Copy, Clone, Hash, PartialEq, Eq)]
pub struct Flow {
    pub local: SocketAddr,
    pub remote: SocketAddr,
}

impl Flow {
    pub fn eligible(self) -> bool {
        let ip = self.remote.ip();
        if self.local.port() == 0
            || self.remote.port() == 0
            || ip.is_loopback()
            || ip.is_multicast()
            || ip.is_unspecified()
        {
            return false;
        }
        match ip {
            IpAddr::V4(ip) => !ip.is_broadcast() && !ip.is_link_local(),
            IpAddr::V6(ip) => !ip.is_unicast_link_local(),
        }
    }
}
