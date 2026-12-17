//! Per-application destination filters shared by the GUI, worker and service.
use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use std::{fmt, io, net::IpAddr, path::PathBuf, str::FromStr};

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct AppRule {
    pub path: PathBuf,
    pub filter: AddressFilter,
}

impl From<PathBuf> for AppRule {
    fn from(path: PathBuf) -> Self {
        Self {
            path,
            filter: AddressFilter::default(),
        }
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FilterMode {
    #[default]
    Exclude,
    Include,
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct Destination(IpNet);

impl FromStr for Destination {
    type Err = &'static str;
    fn from_str(value: &str) -> Result<Self, Self::Err> {
        let value = value.trim();
        let net = if let Ok(ip) = value.parse::<IpAddr>() {
            IpNet::from(ip.to_canonical())
        } else {
            let net = value
                .parse::<IpNet>()
                .map_err(|_| "Enter an IP address or CIDR subnet")?;
            match net {
                IpNet::V6(v6) if v6.prefix_len() >= 96 && v6.addr().to_ipv4_mapped().is_some() => {
                    IpNet::new(net.addr().to_canonical(), v6.prefix_len() - 96).unwrap()
                }
                _ => net,
            }
        };
        Ok(Self(net.trunc()))
    }
}

impl TryFrom<String> for Destination {
    type Error = &'static str;
    fn try_from(value: String) -> Result<Self, Self::Error> {
        value.parse()
    }
}
impl From<Destination> for String {
    fn from(value: Destination) -> Self {
        value.to_string()
    }
}
impl fmt::Display for Destination {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.0.prefix_len() == self.0.max_prefix_len() {
            self.0.addr().fmt(f)
        } else {
            self.0.fmt(f)
        }
    }
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AddressFilter {
    pub bypass_private: bool,
    pub mode: FilterMode,
    pub addresses: Vec<Destination>,
}

impl AddressFilter {
    pub fn is_default(&self) -> bool {
        !self.bypass_private && self.mode == FilterMode::Exclude && self.addresses.is_empty()
    }

    pub fn validate(&self) -> io::Result<()> {
        if self.mode == FilterMode::Include && self.addresses.is_empty() {
            return Err(io::Error::other(
                "Add at least one address in Only listed mode",
            ));
        }
        Ok(())
    }

    pub fn proxies(&self, ip: IpAddr) -> bool {
        let ip = ip.to_canonical();
        if self.bypass_private
            && match ip {
                IpAddr::V4(v4) => v4.is_private(),
                IpAddr::V6(v6) => v6.is_unique_local(),
            }
        {
            return false;
        }
        let listed = self.addresses.iter().any(|entry| entry.0.contains(&ip));
        listed == (self.mode == FilterMode::Include)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn addresses_normalize_networks_and_reject_non_ip_inputs() {
        for (text, expected) in [
            (" 192.0.2.1/32 ", "192.0.2.1"),
            ("10.0.1.5/16", "10.0.0.0/16"),
            ("2001:DB8::a/128", "2001:db8::a"),
            ("2001:db8:55::123/32", "2001:db8::/32"),
            ("::ffff:192.0.2.9/120", "192.0.2.0/24"),
        ] {
            let dest = text.parse::<Destination>().unwrap();
            assert_eq!(dest.to_string(), expected);
            assert_eq!(
                dest,
                serde_json::from_str(&serde_json::to_string(&dest).unwrap()).unwrap()
            );
        }
        for value in [
            "",
            "one.example.com",
            "10.0.0.256",
            "192.0.2.1:80",
            "[::1]:443",
            "10.1.2.3/33",
            "2001:db8::/129",
            "192.0.2.1/-1",
            "10.0.0.1/",
        ] {
            assert!(value.parse::<Destination>().is_err(), "{value}");
        }
    }

    #[test]
    fn both_modes_match_exact_addresses_and_cidr_boundaries() {
        let mut f = AddressFilter::default();
        assert!(f.proxies("192.168.1.1".parse().unwrap()));
        f.addresses = [
            "192.0.2.4",
            "203.0.113.128/25",
            "2001:db8:1::/48",
            "2001:db8:2::5",
        ]
        .map(|s| s.parse().unwrap())
        .to_vec();
        for mode in [FilterMode::Exclude, FilterMode::Include] {
            f.mode = mode;
            for value in [
                "192.0.2.4",
                "::ffff:192.0.2.4",
                "203.0.113.128",
                "203.0.113.255",
                "2001:db8:1:ffff::",
                "2001:db8:2::5",
            ] {
                assert_eq!(
                    f.proxies(value.parse().unwrap()),
                    mode == FilterMode::Include,
                    "{value}"
                );
            }
            for value in ["192.0.2.3", "203.0.113.127", "2001:db8:2::6"] {
                assert_eq!(
                    f.proxies(value.parse().unwrap()),
                    mode == FilterMode::Exclude,
                    "{value}"
                );
            }
        }
        f.addresses.clear();
        assert!(f.validate().is_err());
    }

    #[test]
    fn private_bypass_wins_even_over_an_explicit_include() {
        let filter = AddressFilter {
            bypass_private: true,
            mode: FilterMode::Include,
            addresses: ["0.0.0.0/0", "::/0"].map(|s| s.parse().unwrap()).to_vec(),
        };
        for value in [
            "10.1.2.3",
            "172.16.0.1",
            "172.31.255.255",
            "192.168.2.3",
            "::ffff:10.1.2.3",
            "fc00::1",
            "fdff:abcd::1",
        ] {
            assert!(!filter.proxies(value.parse().unwrap()), "{value}");
        }
        for value in [
            "172.15.255.255",
            "172.32.0.1",
            "192.169.0.1",
            "100.64.0.1",
            "2001:db8::1",
        ] {
            assert!(filter.proxies(value.parse().unwrap()), "{value}");
        }
    }
}
