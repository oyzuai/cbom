use std::{
    collections::BTreeSet,
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream},
    time::Duration,
};

pub(super) const MAX_TARGETS: usize = 20;
pub(super) const MAX_ANSWERS: usize = 32;

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub(super) enum Host {
    Ip(IpAddr),
    Dns(String),
}

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub(super) struct Target {
    pub(super) host: Host,
    pub(super) port: u16,
}

impl Target {
    pub(super) fn parse(input: &str) -> Result<Self, &'static str> {
        let invalid = "invalid target: expected a DNS name or IP address with an optional port";
        let (host, port) = if let Some(bracketed) = input.strip_prefix('[') {
            let (ip, port) = bracketed.split_once("]:").ok_or(invalid)?;
            if !ip.contains(':') {
                return Err(invalid);
            }
            (ip, parse_port(port).ok_or(invalid)?)
        } else if input.bytes().filter(|&byte| byte == b':').count() == 1 {
            let (host, port) = input.split_once(':').ok_or(invalid)?;
            (host, parse_port(port).ok_or(invalid)?)
        } else {
            (input, 443)
        };
        let host = if let Ok(ip) = host.parse::<IpAddr>() {
            let normalized = normalize(ip);
            if ip.is_ipv6() && host.contains('.') && normalized.is_ipv6() {
                return Err(invalid);
            }
            Host::Ip(normalized)
        } else {
            let name = host.strip_suffix('.').unwrap_or(host);
            let last = name.rsplit('.').next().unwrap_or_default();
            if name.len() > 253
                || last.bytes().all(|c| c.is_ascii_digit())
                || last.get(..2).is_some_and(|p| p.eq_ignore_ascii_case("0x"))
                || !name.split('.').all(|label| {
                    (1..=63).contains(&label.len())
                        && !label.starts_with('-')
                        && !label.ends_with('-')
                        && label
                            .bytes()
                            .all(|c| c.is_ascii_alphanumeric() || c == b'-')
                })
            {
                return Err(invalid);
            }
            Host::Dns(name.to_ascii_lowercase())
        };
        Ok(Self { host, port })
    }

    pub(super) fn authority(&self) -> String {
        match &self.host {
            Host::Ip(ip) => SocketAddr::new(*ip, self.port).to_string(),
            Host::Dns(name) => format!("{name}:{}", self.port),
        }
    }

    pub(super) fn sni(&self) -> Option<&str> {
        match &self.host {
            Host::Dns(name) => Some(name),
            Host::Ip(_) => None,
        }
    }
}

fn parse_port(port: &str) -> Option<u16> {
    if !port.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    port.parse().ok().filter(|&port| port > 0)
}

fn normalize(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(ip, IpAddr::V4),
        _ => ip,
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Decision {
    Public,
    Private,
}

#[derive(Clone, Copy, Debug)]
pub(super) struct Checked(SocketAddr, Decision);

impl Checked {
    pub(super) fn socket(self) -> SocketAddr {
        self.0
    }
}

pub(super) fn connect(address: Checked, remaining: Duration) -> io::Result<TcpStream> {
    let Checked(socket, Decision::Public | Decision::Private) = address;
    TcpStream::connect_timeout(&socket, remaining)
}

pub(super) struct AddressPolicy {
    allow_private: bool,
    broadcasts: Option<BTreeSet<Ipv4Addr>>,
}

impl AddressPolicy {
    pub(super) fn new(allow_private: bool) -> Self {
        Self {
            allow_private,
            broadcasts: local_broadcasts(),
        }
    }

    pub(super) fn pin(
        &self,
        answers: impl IntoIterator<Item = SocketAddr>,
        port: u16,
    ) -> Result<Option<(Checked, usize)>, &'static str> {
        let mut allowed = BTreeSet::new();
        for answer in answers {
            if matches!(answer, SocketAddr::V6(v6) if v6.scope_id() != 0) {
                return Err("forbidden address: scoped IPv6");
            }
            let ip = normalize(answer.ip());
            let decision = self.check(ip)?;
            allowed.insert((ip, decision == Decision::Private));
        }
        Ok(allowed.first().map(|&(ip, private)| {
            let decision = if private {
                Decision::Private
            } else {
                Decision::Public
            };
            (Checked(SocketAddr::new(ip, port), decision), allowed.len())
        }))
    }

    fn check(&self, ip: IpAddr) -> Result<Decision, &'static str> {
        let private = match ip {
            IpAddr::V4(ip) => {
                let bytes = ip.octets();
                match bytes {
                    [0 | 224..=255, ..]
                    | [169, 254, ..]
                    | [100, 100, 100, 200]
                    | [168, 63, 129, 16] => return Err("forbidden address"),
                    [10 | 127, ..]
                    | [172, 16..=31, ..]
                    | [192, 168, ..]
                    | [100, 64..=127, ..]
                    | [192, 0, 0, _]
                    | [198, 18..=19, ..] => true,
                    _ => false,
                }
            }
            IpAddr::V6(ip) => {
                let segments = ip.segments();
                if ip == Ipv6Addr::LOCALHOST {
                    true
                } else if matches!(
                    segments,
                    [0xfd00, 0xec2, 0, ..] | [0x2002, ..] | [0x2001, 0, ..]
                ) || ip == Ipv6Addr::new(0xfd20, 0xce, 0, 0, 0, 0, 0, 0x254)
                    || ip == Ipv6Addr::new(0xfd00, 0xc1, 0, 0, 0, 0, 0xa9fe, 0xa9fe)
                {
                    return Err("forbidden address");
                } else {
                    match segments[0] {
                        0xfc00..=0xfdff | 0xfec0..=0xfeff => true,
                        0x2000..=0x3fff => false,
                        _ => return Err("forbidden address"),
                    }
                }
            }
        };
        if let IpAddr::V4(ip) = ip {
            let broadcasts = self
                .broadcasts
                .as_ref()
                .ok_or("address policy unavailable: could not read local IPv4 routing data")?;
            if broadcasts.contains(&ip) {
                return Err("forbidden address: directed broadcast");
            }
        }
        match (private, self.allow_private) {
            (false, _) => Ok(Decision::Public),
            (true, true) => Ok(Decision::Private),
            (true, false) => Err("forbidden address: use --allow-private for private addresses"),
        }
    }
}

// Linux lists the routes it considers broadcast, including subnet-directed ones.
#[cfg(target_os = "linux")]
fn local_broadcasts() -> Option<BTreeSet<Ipv4Addr>> {
    read_broadcasts(std::fs::File::open("/proc/net/fib_trie").ok()?).ok()
}

#[cfg(target_os = "linux")]
fn read_broadcasts(reader: impl io::Read) -> io::Result<BTreeSet<Ipv4Addr>> {
    use std::io::Read;

    const MAX_ROUTES: usize = 1 << 20;
    let mut routes = String::new();
    reader
        .take(MAX_ROUTES as u64 + 1)
        .read_to_string(&mut routes)?;
    if routes.len() > MAX_ROUTES {
        return Err(io::Error::other("routing snapshot exceeds its size limit"));
    }
    let mut address: Option<Ipv4Addr> = None;
    let mut broadcasts = BTreeSet::new();
    for line in routes.lines().map(str::trim) {
        if let Some(ip) = line.strip_prefix("|-- ") {
            address = ip.parse().ok();
        } else if line.starts_with('/') && line.split_ascii_whitespace().nth(2) == Some("BROADCAST")
        {
            let ip = address.ok_or_else(|| io::Error::other("invalid broadcast route"))?;
            broadcasts.insert(ip);
        }
    }
    Ok(broadcasts)
}

#[cfg(not(target_os = "linux"))]
fn local_broadcasts() -> Option<BTreeSet<Ipv4Addr>> {
    Some(BTreeSet::new())
}

fn unsupported_lookup() -> io::Error {
    io::ErrorKind::Unsupported.into()
}

#[cfg(all(target_os = "linux", target_env = "gnu"))]
pub(super) fn resolve(name: &str, port: u16, read_limit: usize) -> io::Result<Vec<SocketAddr>> {
    use std::net::ToSocketAddrs;

    let config = read_name_service_file("/etc/nsswitch.conf")?;
    let hosts = read_name_service_file("/etc/hosts")?;
    lookup_linux(&config, &hosts, name, port, read_limit, |absolute| {
        let addresses = (absolute, port)
            .to_socket_addrs()?
            .take(read_limit)
            .collect();
        if config != read_name_service_file("/etc/nsswitch.conf")?
            || hosts != read_name_service_file("/etc/hosts")?
        {
            return Err(unsupported_lookup());
        }
        Ok(addresses)
    })
}

#[cfg(all(target_os = "linux", target_env = "gnu"))]
fn read_name_service_file(path: &str) -> io::Result<String> {
    use std::io::Read;

    const MAX_CONFIG: usize = 1 << 20;
    let mut text = String::new();
    std::fs::File::open(path)
        .and_then(|file| file.take(MAX_CONFIG as u64 + 1).read_to_string(&mut text))
        .map_err(|_| unsupported_lookup())?;
    if text.len() > MAX_CONFIG {
        return Err(unsupported_lookup());
    }
    Ok(text)
}

#[cfg(all(target_os = "linux", target_env = "gnu"))]
fn lookup_linux(
    config: &str,
    hosts: &str,
    name: &str,
    port: u16,
    read_limit: usize,
    dns: impl FnOnce(&str) -> io::Result<Vec<SocketAddr>>,
) -> io::Result<Vec<SocketAddr>> {
    fn without_comment(line: &str) -> &str {
        line.split_once('#').map_or(line, |(text, _)| text)
    }

    let mut orders = config.lines().map(without_comment).filter_map(|line| {
        let (database, entries) = line.split_once(':')?;
        (database.trim() == "hosts").then_some(entries)
    });
    let mut order = orders
        .next()
        .ok_or_else(unsupported_lookup)?
        .split_ascii_whitespace();
    let dns_enabled = match (order.next(), order.next(), order.next(), orders.next()) {
        (Some("files"), None, None, None) => false,
        (Some("files"), Some("dns"), None, None) => true,
        _ => return Err(unsupported_lookup()),
    };

    let mut addresses = Vec::new();
    for line in hosts.lines().map(without_comment) {
        let mut fields = line.split_ascii_whitespace();
        let Some(address) = fields.next() else {
            continue;
        };
        if fields.any(|alias| {
            alias
                .strip_suffix('.')
                .unwrap_or(alias)
                .eq_ignore_ascii_case(name)
        }) {
            let ip = address.parse().map_err(|_| unsupported_lookup())?;
            addresses.push(SocketAddr::new(ip, port));
            if addresses.len() == read_limit {
                break;
            }
        }
    }
    if addresses.is_empty() && dns_enabled {
        return dns(&format!("{name}."));
    }
    Ok(addresses)
}

#[cfg(not(all(target_os = "linux", target_env = "gnu")))]
pub(super) fn resolve(_: &str, _: u16, _: usize) -> io::Result<Vec<SocketAddr>> {
    Err(unsupported_lookup())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn site_local_ipv6_requires_private_permission() {
        for endpoint in ["[fec0::1]:443", "[feff::1]:443"] {
            let address: SocketAddr = endpoint.parse().unwrap();
            assert!(AddressPolicy::new(false).pin([address], 443).is_err());
            let (pin, _) = AddressPolicy::new(true)
                .pin([address], 443)
                .unwrap()
                .unwrap();
            assert_eq!(pin.socket(), address);
        }
    }

    #[test]
    fn normalized_targets_and_port_bounds() {
        for (input, output) in [
            ("WwW.example.:65535", "www.example:65535"),
            ("[2001:db8::1]:1", "[2001:db8::1]:1"),
            ("[::ffff:c000:201]:443", "192.0.2.1:443"),
            ("::ffff:192.0.2.1", "192.0.2.1:443"),
        ] {
            assert_eq!(Target::parse(input).unwrap().authority(), output);
        }
        let longest = format!(
            "{}.{}.{}.{}",
            "a".repeat(63),
            "b".repeat(63),
            "c".repeat(63),
            "d".repeat(61)
        );
        assert!(Target::parse(&longest).is_ok());
        assert!(Target::parse(&(longest + "d")).is_err());
        assert!(Target::parse(&("a".repeat(64) + ".example")).is_err());
    }

    #[test]
    fn every_resolver_address_must_pass_before_pinning() {
        let check = AddressPolicy {
            allow_private: true,
            broadcasts: Some(["192.0.2.255".parse().unwrap()].into()),
        };
        let answers = [
            "[2001:db8::1]:111",
            "198.51.100.1:222",
            "192.0.2.2:333",
            "[::ffff:c000:202]:444",
        ]
        .map(|ip| ip.parse().unwrap());
        let (pin, count) = check.pin(answers, 443).unwrap().unwrap();
        assert_eq!(pin.socket(), "192.0.2.2:443".parse().unwrap());
        assert_eq!(count, 3);
        for denied in [
            "192.0.2.255:1",
            "100.100.100.200:1",
            "[fd00:ec2::255]:1",
            "[64:ff9b::c000:201]:1",
        ] {
            assert!(check
                .pin(answers.into_iter().chain([denied.parse().unwrap()]), 443)
                .is_err());
        }
    }
}
