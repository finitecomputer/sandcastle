//! The rules, as Cloudflare's containers have them: the internet on or
//! off, and intercepts, each HTTP (a host or a `*.` glob on 80 or a given
//! port, `*` on 80, an `ip:port`, or a range on 80) or HTTPS (a host or a
//! glob on 443 or a given port, or `*` on 443), counted as Cloudflare
//! counts them (128 entries; a host or `*` is two, an address or range
//! one; at most 64 host targets and 128 address targets). A port is 1 to
//! 65535. Allow and deny lists, and an HTTP host or glob on a port of its
//! own (`name:port`, `*.glob:port`: a platform on a plain-HTTP port, a
//! local stack's), are sandcastle's own, beyond Cloudflare's. Whatever
//! the rules say, a private address and the node's own are refused unless
//! a range allows them by name, or the node's front door serves the name
//! (`FrontDoor`, the operator's, also sandcastle's own); and nothing
//! reaches a tunnel's port directly (`TUNNEL_PORTS`).

use std::collections::BTreeMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Allow and deny entries (sandcastle's own lists).
pub const RULES_MAX: usize = 128;
/// Intercept entries, as Cloudflare counts them.
pub const INTERCEPT_ENTRIES_MAX: usize = 128;
pub const HOST_TARGETS_MAX: usize = 64;
pub const ADDR_TARGETS_MAX: usize = 128;
pub const HOST_BYTES_MAX: usize = 253;
pub const PLACEHOLDERS_MAX: usize = 16;
pub const PLACEHOLDER_BYTES_MIN: usize = 8;
pub const VALUE_BYTES_MAX: usize = 8 * 1024;
/// Ports a guest never reaches on the internet, whatever the rules say:
/// cloudflared's edge (TCP for http2, UDP for QUIC; Cloudflare's "tunnel
/// with firewall" page), the only port its tunnels use. A tunnel from a
/// guest would put what it serves on the internet, beside everything the
/// guest holds; Fragment shares an app as a fragment instead (its
/// FIN-980). Ngrok and the like run over 443 and 22, which no port rule
/// can single out. A guest sends no UDP but to the engine's resolver (the
/// vm crate's `nft_ruleset`), so this TCP floor in `Compiled::addr` is the
/// whole of it. An intercept on such a port is the platform's own and
/// stays.
pub const TUNNEL_PORTS: [u16; 1] = [7844];
/// A front door's names and ports.
pub const FRONT_DOOR_HOSTS_MAX: usize = 16;
pub const FRONT_DOOR_PORTS_MAX: usize = 8;

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct Placeholder {
    pub placeholder: String,
    pub value: String,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Action {
    /// The request goes to the handler (celld's callback; a stand-in here).
    Handler,
    /// Placeholders in the request's headers become their values, and it
    /// goes on to the real host.
    Substitute { placeholders: Vec<Placeholder> },
}

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Scheme {
    Http,
    Https,
}

impl Scheme {
    pub fn port(self) -> u16 {
        match self {
            Scheme::Http => 80,
            Scheme::Https => 443,
        }
    }
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct Intercept {
    pub scheme: Scheme,
    /// A host, a `*.` glob, or `*`; for HTTP also an `ip:port` or a range.
    /// A host or a glob may end in `:port` (on HTTP, sandcastle's own).
    pub target: String,
    pub action: Action,
}

impl Intercept {
    pub fn http(target: &str, action: Action) -> Intercept {
        Intercept { scheme: Scheme::Http, target: target.into(), action }
    }
    pub fn https(target: &str, action: Action) -> Intercept {
        Intercept { scheme: Scheme::Https, target: target.into(), action }
    }
}

/// What an intercept matches.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Target {
    Host(Glob),
    Any,
    AddrPort(IpAddr, u16),
    Range(Cidr),
}

impl Target {
    /// Cloudflare's count: a host or `*` is two entries (IPv4 and IPv6),
    /// an address or a range one.
    pub fn entries(&self) -> usize {
        match self {
            Target::Host(_) | Target::Any => 2,
            Target::AddrPort(..) | Target::Range(_) => 1,
        }
    }
}

/// A target's `:port`, when it ends in one: what comes before it, and the
/// port, 1 to 65535. Nothing when it names no port.
fn split_port(s: &str) -> Result<Option<(&str, u16)>, RuleError> {
    match s.rsplit_once(':') {
        Some((before, p)) if p.bytes().all(|b| b.is_ascii_digit()) => match p.parse::<u16>() {
            Ok(port) if port > 0 => Ok(Some((before, port))),
            _ => Err(RuleError::Pattern(s.into())),
        },
        _ => Ok(None),
    }
}

/// Parses an intercept's target and the port it applies to.
pub fn parse_target(scheme: Scheme, s: &str) -> Result<(Target, u16), RuleError> {
    let bad = || RuleError::Pattern(s.into());
    if s == "*" {
        return Ok((Target::Any, scheme.port()));
    }
    if scheme == Scheme::Http {
        if let Some(c) = Cidr::parse(s) {
            return Ok((Target::Range(c), 80));
        }
        if let Ok(sa) = s.parse::<std::net::SocketAddr>() {
            return match sa.port() {
                0 => Err(bad()),
                port => Ok((Target::AddrPort(sa.ip(), port), port)),
            };
        }
        if let Ok(ip) = s.parse::<IpAddr>() {
            let len = if ip.is_ipv4() { 32 } else { 128 };
            return Ok((Target::Range(Cidr { net: ip, len }), 80));
        }
    }
    // A host or a glob, on the scheme's port unless it names one; never
    // an address (HTTPS takes none, and HTTP's are taken above).
    let (host, port) = split_port(s)?.unwrap_or((s, scheme.port()));
    if host.parse::<IpAddr>().is_ok() || Cidr::parse(host).is_some() {
        return Err(bad());
    }
    Glob::parse(host).map(|g| (Target::Host(g), port)).ok_or_else(bad)
}

/// Checks a set of intercepts against Cloudflare's limits.
pub fn check_intercepts(rules: &[Intercept]) -> Result<Vec<(Target, u16)>, RuleError> {
    let mut parsed = Vec::with_capacity(rules.len());
    let (mut entries, mut hosts, mut addrs) = (0, 0, 0);
    for r in rules {
        let (t, port) = parse_target(r.scheme, &r.target)?;
        entries += t.entries();
        match t {
            Target::Host(_) | Target::Any => hosts += 1,
            Target::AddrPort(..) | Target::Range(_) => addrs += 1,
        }
        parsed.push((t, port));
    }
    if entries > INTERCEPT_ENTRIES_MAX {
        return Err(RuleError::Intercepts(format!("{entries} entries pass the limit of {INTERCEPT_ENTRIES_MAX}")));
    }
    if hosts > HOST_TARGETS_MAX {
        return Err(RuleError::Intercepts(format!("{hosts} host targets pass the limit of {HOST_TARGETS_MAX}")));
    }
    if addrs > ADDR_TARGETS_MAX {
        return Err(RuleError::Intercepts(format!("{addrs} address targets pass the limit of {ADDR_TARGETS_MAX}")));
    }
    Ok(parsed)
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq, Default)]
pub struct Policy {
    pub internet: bool,
    #[serde(default)]
    pub allow: Vec<String>,
    #[serde(default)]
    pub deny: Vec<String>,
    #[serde(default)]
    pub intercept: Vec<Intercept>,
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum RuleError {
    #[error("{0} rules pass the limit of {RULES_MAX}")]
    TooMany(usize),
    #[error("not a host[:port], glob[:port], address, ip:port, or range: {0:.80}")]
    Pattern(String),
    #[error("a placeholder: {0}")]
    Placeholder(&'static str),
    #[error("intercepts: {0}")]
    Intercepts(String),
    #[error("front_door: {0}")]
    FrontDoor(String),
}

/// The node's front door (sandcastle's own, the operator's): the names the
/// node's own platform and its apps answer on, and the address that serves
/// each of their ports. On Cloudflare a container reaches its platform's
/// apps at their public addresses; a self-hosted node's names point at the
/// node itself (its tailnet's or its LAN's address, or loopback), which the
/// guard refuses. A connection by one of these names, on one of these
/// ports, goes as bytes to the front door's address, its TLS end to end
/// with the node's own certificate. The guard does not judge that address,
/// since the operator named it; whether the name may be reached at all is
/// still the rules' (the internet, allow and deny), as for any name, and
/// every other name, port and address is judged as it was.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq, Default)]
#[serde(deny_unknown_fields)]
pub struct FrontDoor {
    /// Hosts or `*.` globs: `box.example.org`, `*.box.example.org`.
    pub hosts: Vec<String>,
    /// A port the names are dialed on, and the address serving it:
    /// `{"443": "127.0.0.1:443"}`.
    pub ports: BTreeMap<u16, SocketAddr>,
}

/// As the engine's start says it: its names, then each port and the
/// address serving it (`chat.example.net, *.apps.example.net; 443 to
/// 127.0.0.1:443`), so an operator sees the door the engine took.
impl std::fmt::Display for FrontDoor {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let ports: Vec<String> = self.ports.iter().map(|(port, to)| format!("{port} to {to}")).collect();
        write!(f, "{}; {}", self.hosts.join(", "), ports.join(", "))
    }
}

/// A front door, parsed and checked; none by default.
#[derive(Clone, Debug, Default)]
pub struct Door {
    hosts: Vec<Glob>,
    ports: BTreeMap<u16, SocketAddr>,
}

impl FrontDoor {
    pub fn compile(&self) -> Result<Door, RuleError> {
        let bad = |m: String| RuleError::FrontDoor(m);
        if self.hosts.is_empty() || self.hosts.len() > FRONT_DOOR_HOSTS_MAX {
            return Err(bad(format!("1 to {FRONT_DOOR_HOSTS_MAX} hosts")));
        }
        if self.ports.is_empty() || self.ports.len() > FRONT_DOOR_PORTS_MAX {
            return Err(bad(format!("1 to {FRONT_DOOR_PORTS_MAX} ports")));
        }
        let mut hosts = Vec::with_capacity(self.hosts.len());
        for h in &self.hosts {
            // A name, never an address: the door is found by the name the
            // guest looked up.
            let glob = (h.parse::<IpAddr>().is_err()).then(|| Glob::parse(h)).flatten();
            hosts.push(glob.ok_or_else(|| bad(format!("not a host or a *. glob: {h:.80}")))?);
        }
        for (port, to) in &self.ports {
            let ip = to.ip();
            if *port == 0 || to.port() == 0 || ip.is_unspecified() || ip.is_multicast() || ip == IpAddr::from([255, 255, 255, 255]) {
                return Err(bad(format!("{port}: {to} is not a port and an address to dial")));
            }
        }
        Ok(Door { hosts, ports: self.ports.clone() })
    }
}

/// A host pattern: exact, or `*.suffix` for any name below the suffix.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Glob {
    suffix: String,
    wildcard: bool,
}

impl Glob {
    pub fn parse(s: &str) -> Option<Glob> {
        let s = s.trim_end_matches('.').to_ascii_lowercase();
        let (wildcard, rest) = match s.strip_prefix("*.") {
            Some(r) => (true, r.to_string()),
            None => (false, s),
        };
        let ok = !rest.is_empty()
            && rest.len() <= HOST_BYTES_MAX
            && rest.split('.').all(|l| !l.is_empty() && l.len() <= 63 && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-'));
        ok.then_some(Glob { suffix: rest, wildcard })
    }

    pub fn matches(&self, host: &str) -> bool {
        let host = host.trim_end_matches('.').to_ascii_lowercase();
        if self.wildcard {
            host.len() > self.suffix.len() + 1
                && host.ends_with(&self.suffix)
                && host.as_bytes()[host.len() - self.suffix.len() - 1] == b'.'
        } else {
            host == self.suffix
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Cidr {
    net: IpAddr,
    len: u8,
}

impl Cidr {
    pub fn parse(s: &str) -> Option<Cidr> {
        let (a, l) = s.split_once('/')?;
        let net: IpAddr = a.parse().ok()?;
        let len: u8 = l.parse().ok()?;
        let max = if net.is_ipv4() { 32 } else { 128 };
        (len <= max).then_some(Cidr { net, len })
    }

    pub fn contains(&self, ip: IpAddr) -> bool {
        match (self.net, ip) {
            (IpAddr::V4(n), IpAddr::V4(a)) => {
                let mask = if self.len == 0 { 0 } else { u32::MAX << (32 - self.len) };
                u32::from(n) & mask == u32::from(a) & mask
            }
            (IpAddr::V6(n), IpAddr::V6(a)) => {
                let mask = if self.len == 0 { 0 } else { u128::MAX << (128 - self.len) };
                u128::from(n) & mask == u128::from(a) & mask
            }
            _ => false,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Pattern {
    Host(Glob),
    Addr(IpAddr),
    AddrPort(IpAddr, u16),
    Range(Cidr),
}

impl Pattern {
    pub fn parse(s: &str) -> Result<Pattern, RuleError> {
        if let Some(c) = Cidr::parse(s) {
            return Ok(Pattern::Range(c));
        }
        if let Ok(ip) = s.parse::<IpAddr>() {
            return Ok(Pattern::Addr(ip));
        }
        if let Ok(sa) = s.parse::<std::net::SocketAddr>() {
            return Ok(Pattern::AddrPort(sa.ip(), sa.port()));
        }
        Glob::parse(s).map(Pattern::Host).ok_or_else(|| RuleError::Pattern(s.into()))
    }

    fn matches(&self, ip: Option<IpAddr>, port: u16, host: Option<&str>) -> bool {
        match (self, ip, host) {
            (Pattern::Host(g), _, Some(h)) => g.matches(h),
            (Pattern::Addr(a), Some(i), _) => *a == i,
            (Pattern::AddrPort(a, p), Some(i), _) => *a == i && *p == port,
            (Pattern::Range(c), Some(i), _) => c.contains(i),
            _ => false,
        }
    }
}

/// Whether `ip` is on the public internet: not private, loopback,
/// link-local (cloud metadata), shared (CGNAT), multicast, reserved, or
/// the benchmark and documentation ranges.
pub fn is_public(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(a) => {
            let o = a.octets();
            !(a.is_private()
                || a.is_loopback()
                || a.is_link_local()
                || a.is_multicast()
                || a.is_broadcast()
                || a.is_unspecified()
                || a.is_documentation()
                || o[0] == 0
                || (o[0] == 100 && (64..128).contains(&o[1]))
                || (o[0] == 198 && (18..20).contains(&o[1]))
                || o[0] >= 240)
        }
        IpAddr::V6(a) => {
            if let Some(v4) = a.to_ipv4_mapped() {
                return is_public(IpAddr::V4(v4));
            }
            let s = a.segments();
            !(a.is_loopback()
                || a.is_unspecified()
                || a.is_multicast()
                || (s[0] & 0xfe00) == 0xfc00
                || (s[0] & 0xffc0) == 0xfe80)
        }
    }
}

/// The rules, parsed and checked.
#[derive(Clone, Debug)]
pub struct Compiled {
    pub internet: bool,
    allow: Vec<Pattern>,
    deny: Vec<Pattern>,
    intercept: Vec<(Target, u16, Action)>,
    node_addrs: Vec<IpAddr>,
    door: Arc<Door>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum NameDecision {
    Intercept(usize),
    Resolve,
    Refuse,
}

#[derive(Debug, PartialEq, Eq)]
pub enum AddrDecision {
    Intercept(usize),
    Splice,
    Refuse(&'static str),
}

impl Policy {
    pub fn compile(&self, node_addrs: &[IpAddr]) -> Result<Compiled, RuleError> {
        let n = self.allow.len() + self.deny.len();
        if n > RULES_MAX {
            return Err(RuleError::TooMany(n));
        }
        let allow = self.allow.iter().map(|s| Pattern::parse(s)).collect::<Result<_, _>>()?;
        let deny = self.deny.iter().map(|s| Pattern::parse(s)).collect::<Result<_, _>>()?;
        let targets = check_intercepts(&self.intercept)?;
        let mut intercept = Vec::new();
        for ((t, port), i) in targets.into_iter().zip(&self.intercept) {
            if let Action::Substitute { placeholders } = &i.action {
                if placeholders.len() > PLACEHOLDERS_MAX {
                    return Err(RuleError::Placeholder("too many"));
                }
                for p in placeholders {
                    if p.placeholder.len() < PLACEHOLDER_BYTES_MIN {
                        return Err(RuleError::Placeholder("shorter than 8 bytes, so it could match by chance"));
                    }
                    if p.value.len() > VALUE_BYTES_MAX || p.value.contains(['\r', '\n']) {
                        return Err(RuleError::Placeholder("a value too long or with a line break"));
                    }
                }
            }
            intercept.push((t, port, i.action.clone()));
        }
        Ok(Compiled { internet: self.internet, allow, deny, intercept, node_addrs: node_addrs.to_vec(), door: Arc::default() })
    }
}

impl Compiled {
    pub fn action(&self, i: usize) -> &Action {
        &self.intercept[i].2
    }

    /// What a name resolves to: intercepted names (and every name, under
    /// a `*` intercept) always resolve (to a fake address), even with the
    /// internet off; others only when the rules let the guest reach them.
    pub fn name(&self, host: &str) -> NameDecision {
        if let Some(i) = self.intercept.iter().position(|(t, ..)| match t {
            Target::Host(g) => g.matches(host),
            Target::Any => true,
            _ => false,
        }) {
            return NameDecision::Intercept(i);
        }
        if self.deny.iter().any(|p| p.matches(None, 0, Some(host))) {
            return NameDecision::Refuse;
        }
        if self.internet || self.allow.iter().any(|p| p.matches(None, 0, Some(host))) {
            return NameDecision::Resolve;
        }
        NameDecision::Refuse
    }

    /// What a connection to `ip:port` (for `host`, when the guest looked
    /// it up) may do. The node's own addresses are never reached, and no
    /// tunnel's port is reached on the internet (`TUNNEL_PORTS`).
    pub fn addr(&self, ip: IpAddr, port: u16, host: Option<&str>) -> AddrDecision {
        match self.by_rules(ip, port, host) {
            AddrDecision::Splice if TUNNEL_PORTS.contains(&port) => AddrDecision::Refuse("a tunnel's port"),
            d => d,
        }
    }

    fn by_rules(&self, ip: IpAddr, port: u16, host: Option<&str>) -> AddrDecision {
        if let Some(h) = host {
            // A connection by name went to the name's fake address; the
            // real one is checked when the proxy resolves it (`reachable`).
            let hit = self.intercept.iter().position(|(t, p, _)| {
                *p == port
                    && match t {
                        Target::Host(g) => g.matches(h),
                        Target::Any => true,
                        _ => false,
                    }
            });
            if let Some(i) = hit {
                return AddrDecision::Intercept(i);
            }
            return match self.name(h) {
                NameDecision::Refuse => AddrDecision::Refuse("the name is not allowed"),
                // Intercepted on another port, or not at all: the name's
                // real address, if the internet or a rule allows it.
                _ if self.deny.iter().any(|p| p.matches(None, port, Some(h))) => AddrDecision::Refuse("denied"),
                _ if self.internet || self.allow.iter().any(|p| p.matches(None, port, Some(h))) => AddrDecision::Splice,
                _ => AddrDecision::Refuse("the internet is off"),
            };
        }
        let hit = self.intercept.iter().position(|(t, p, _)| match t {
            Target::AddrPort(a, ap) => *a == ip && *ap == port,
            Target::Range(c) => c.contains(ip) && *p == port,
            Target::Any => *p == port,
            Target::Host(_) => false,
        });
        if let Some(i) = hit {
            return AddrDecision::Intercept(i);
        }
        if self.node_addrs.contains(&ip) {
            return AddrDecision::Refuse("the node's own address");
        }
        if self.deny.iter().any(|p| p.matches(Some(ip), port, host)) {
            return AddrDecision::Refuse("denied");
        }
        let allowed = self.allow.iter().any(|p| p.matches(Some(ip), port, host));
        if !is_public(ip) && !self.allow.iter().any(|p| matches!(p, Pattern::Range(c) if c.contains(ip))) {
            return AddrDecision::Refuse("not a public address");
        }
        if allowed || self.internet {
            AddrDecision::Splice
        } else {
            AddrDecision::Refuse("the internet is off")
        }
    }
}

impl Compiled {
    /// The rules with the node's front door.
    pub fn with_front_door(mut self, door: Arc<Door>) -> Compiled {
        self.door = door;
        self
    }

    /// Where a connection by `host` on `port` goes when the node's front
    /// door serves them: its address (refused only when a deny names it),
    /// or nothing, and the name is resolved as any other.
    pub fn front_door(&self, host: &str, port: u16) -> Option<Result<SocketAddr, &'static str>> {
        let to = *self.door.ports.get(&port)?;
        if !self.door.hosts.iter().any(|g| g.matches(host)) {
            return None;
        }
        Some(if self.deny.iter().any(|p| p.matches(Some(to.ip()), to.port(), None)) { Err("denied") } else { Ok(to) })
    }

    /// Whether a real address a name resolved to may be dialed: not the
    /// node's, not denied, and public unless a range allows it.
    pub fn reachable(&self, ip: IpAddr, port: u16) -> bool {
        !self.node_addrs.contains(&ip)
            && !self.deny.iter().any(|p| p.matches(Some(ip), port, None))
            && (is_public(ip) || self.allow.iter().any(|p| matches!(p, Pattern::Range(c) if c.contains(ip))))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn globs_at_their_edges() {
        let g = Glob::parse("*.example.com").unwrap();
        assert!(g.matches("a.example.com") && g.matches("a.b.example.com") && g.matches("A.Example.COM."));
        assert!(!g.matches("example.com") && !g.matches("badexample.com") && !g.matches("example.com.evil"));
        let e = Glob::parse("example.com").unwrap();
        assert!(e.matches("example.com") && !e.matches("a.example.com"));
        for bad in ["", "*.", "a..b", "a b", "*.*.x", &format!("{}.x", "a".repeat(64))] {
            assert!(Glob::parse(bad).is_none(), "{bad}");
        }
    }

    #[test]
    fn ranges_at_their_edges() {
        let c = Cidr::parse("10.0.0.0/8").unwrap();
        assert!(c.contains(ip("10.255.255.255")) && !c.contains(ip("11.0.0.0")));
        assert!(Cidr::parse("0.0.0.0/0").unwrap().contains(ip("1.2.3.4")));
        assert!(Cidr::parse("1.2.3.4/33").is_none());
        assert!(Cidr::parse("fd00::/8").unwrap().contains(ip("fd12::1")));
        assert!(!Cidr::parse("fd00::/8").unwrap().contains(ip("10.0.0.1")));
    }

    #[test]
    fn public_addresses() {
        for a in ["1.1.1.1", "93.184.215.14", "2606:4700::1111"] {
            assert!(is_public(ip(a)), "{a}");
        }
        for a in ["10.0.0.1", "172.16.0.1", "192.168.1.1", "127.0.0.1", "169.254.169.254", "100.64.0.1", "198.18.0.1", "0.0.0.0", "255.255.255.255", "::1", "fd00::1", "fe80::1", "::ffff:10.0.0.1"] {
            assert!(!is_public(ip(a)), "{a}");
        }
    }

    // Goal: each Cloudflare target form parses, and the forms it refuses
    // are refused.
    #[test]
    fn intercept_targets() {
        assert_eq!(parse_target(Scheme::Https, "a.example.com").unwrap().1, 443);
        assert_eq!(parse_target(Scheme::Https, "*.example.com:8443").unwrap().1, 8443);
        assert_eq!(parse_target(Scheme::Https, "*").unwrap(), (Target::Any, 443));
        assert!(parse_target(Scheme::Https, "10.0.0.0/8").is_err(), "https takes no ranges");
        assert!(parse_target(Scheme::Https, "1.2.3.4").is_err());
        assert_eq!(parse_target(Scheme::Http, "1.2.3.4:8080").unwrap(), (Target::AddrPort(ip("1.2.3.4"), 8080), 8080));
        assert!(matches!(parse_target(Scheme::Http, "10.0.0.0/8").unwrap(), (Target::Range(_), 80)));
        assert!(matches!(parse_target(Scheme::Http, "10.1.2.3").unwrap(), (Target::Range(_), 80)));
        assert!(parse_target(Scheme::Http, "not a target!").is_err());
    }

    // Goal: an HTTP host or glob takes a port of its own (sandcastle's,
    // beyond Cloudflare's), 1 to 65535, and is on 80 without one; every
    // other form is as it was, and a port that is no port is refused, on
    // either scheme.
    #[test]
    fn http_hosts_take_a_port() {
        let host = |s: &str, port: u16| (Target::Host(Glob::parse(s).unwrap()), port);
        assert_eq!(parse_target(Scheme::Http, "*.fragment.localhost:8790").unwrap(), host("*.fragment.localhost", 8790));
        assert_eq!(parse_target(Scheme::Http, "fragment.localhost:41234").unwrap(), host("fragment.localhost", 41234));
        assert_eq!(parse_target(Scheme::Http, "*.fragment.localhost").unwrap(), host("*.fragment.localhost", 80), "no port is 80, as before");
        assert_eq!(parse_target(Scheme::Http, "a.example.com:80").unwrap(), host("a.example.com", 80));
        assert_eq!(parse_target(Scheme::Http, "a.example.com:1").unwrap(), host("a.example.com", 1));
        assert_eq!(parse_target(Scheme::Http, "a.example.com:65535").unwrap(), host("a.example.com", 65535));
        assert_eq!(parse_target(Scheme::Http, "A.Example.com.:8080").unwrap(), host("a.example.com", 8080));
        assert_eq!(parse_target(Scheme::Https, "a.example.com:65535").unwrap(), host("a.example.com", 65535));
        // the address forms are unchanged
        assert_eq!(parse_target(Scheme::Http, "1.2.3.4:8080").unwrap(), (Target::AddrPort(ip("1.2.3.4"), 8080), 8080));
        assert_eq!(parse_target(Scheme::Http, "[fd00::1]:8080").unwrap(), (Target::AddrPort(ip("fd00::1"), 8080), 8080));
        assert_eq!(parse_target(Scheme::Http, "*").unwrap(), (Target::Any, 80));
        for (scheme, bad) in [
            (Scheme::Http, "a.example.com:0"),
            (Scheme::Http, "*.example.com:0"),
            (Scheme::Http, "a.example.com:65536"),
            (Scheme::Http, "a.example.com:99999999999"),
            (Scheme::Http, "a.example.com:"),
            (Scheme::Http, "a.example.com:80:80"),
            (Scheme::Http, "a.example.com:http"),
            (Scheme::Http, "a.example.com:-1"),
            (Scheme::Http, ":8080"),
            (Scheme::Http, "*:8080"),
            (Scheme::Http, "*.:8080"),
            (Scheme::Http, "1.2.3.4:0"),
            (Scheme::Http, "1.2.3.4:65536"),
            (Scheme::Http, "10.0.0.0/8:80"),
            (Scheme::Https, "a.example.com:0"),
            (Scheme::Https, "a.example.com:"),
            (Scheme::Https, "1.2.3.4:443"),
            (Scheme::Https, "[fd00::1]:443"),
        ] {
            assert!(matches!(parse_target(scheme, bad), Err(RuleError::Pattern(_))), "{scheme:?} {bad}");
        }
    }

    // Goal: a host with a port counts as any host does: 64 targets (128
    // entries) fit, a 65th is refused.
    #[test]
    fn hosts_with_ports_count_as_hosts() {
        let hosts = |n: usize| (0..n).map(|i| Intercept::http(&format!("*.h{i}.localhost:8790"), Action::Handler)).collect::<Vec<_>>();
        check_intercepts(&hosts(HOST_TARGETS_MAX)).unwrap();
        assert!(matches!(check_intercepts(&hosts(HOST_TARGETS_MAX + 1)), Err(RuleError::Intercepts(_))));
        let mut mixed = hosts(32);
        mixed.extend((0..64).map(|i| Intercept::http(&format!("10.{i}.0.0/16"), Action::Handler)));
        check_intercepts(&mixed).unwrap();
        mixed.push(Intercept::http("plain.localhost", Action::Handler));
        assert!(matches!(check_intercepts(&mixed), Err(RuleError::Intercepts(_))), "130 entries");
    }

    // Goal: a name intercepted on its port is caught there by the name the
    // guest looked up, as a platform on a local stack's port is
    // (`http://<app>.fragment.localhost:8790/`), with the internet on or
    // off; on 80 it is caught only where it is intercepted on 80 too, and
    // another port is the name's real host, if anything.
    #[test]
    fn a_name_is_caught_on_its_port() {
        let fake = ip("198.18.0.7");
        for internet in [true, false] {
            let c = Policy {
                internet,
                intercept: vec![
                    Intercept::http("*.fragment.localhost", Action::Handler),
                    Intercept::http("*.fragment.localhost:8790", Action::Handler),
                    Intercept::http("fragment.localhost:41234", Action::Handler),
                ],
                ..Policy::default()
            }
            .compile(&[])
            .unwrap();
            assert_eq!(c.name("shelf--e2e.fragment.localhost"), NameDecision::Intercept(0));
            assert_eq!(c.name("fragment.localhost"), NameDecision::Intercept(2));
            assert_eq!(c.addr(fake, 80, Some("shelf--e2e.fragment.localhost")), AddrDecision::Intercept(0));
            assert_eq!(c.addr(fake, 8790, Some("shelf--e2e.fragment.localhost")), AddrDecision::Intercept(1));
            assert_eq!(c.addr(fake, 8790, Some("Shelf--E2E.fragment.localhost.")), AddrDecision::Intercept(1));
            assert_eq!(c.addr(fake, 41234, Some("fragment.localhost")), AddrDecision::Intercept(2));
            // the glob's port is not its apex's, nor the apex's the glob's
            assert_ne!(c.addr(fake, 8790, Some("fragment.localhost")), AddrDecision::Intercept(1));
            assert_ne!(c.addr(fake, 41234, Some("a.fragment.localhost")), AddrDecision::Intercept(2));
            // another port: the name's real host, which the internet decides
            let elsewhere = c.addr(fake, 8791, Some("shelf--e2e.fragment.localhost"));
            assert_eq!(elsewhere, if internet { AddrDecision::Splice } else { AddrDecision::Refuse("the internet is off") });
            // by address alone, a host's port catches nothing
            assert_eq!(c.addr(ip("93.184.215.14"), 8790, None), if internet { AddrDecision::Splice } else { AddrDecision::Refuse("the internet is off") });
        }
        // a port alone, with no intercept on 80: 80 is the real host's
        let only = Policy { internet: false, intercept: vec![Intercept::http("*.fragment.localhost:8790", Action::Handler)], ..Policy::default() }.compile(&[]).unwrap();
        assert_eq!(only.name("a.fragment.localhost"), NameDecision::Intercept(0), "an intercepted name resolves whatever its port");
        assert_eq!(only.addr(fake, 8790, Some("a.fragment.localhost")), AddrDecision::Intercept(0));
        assert_eq!(only.addr(fake, 80, Some("a.fragment.localhost")), AddrDecision::Refuse("the internet is off"));
    }

    // Goal: Cloudflare's accounting: 64 host targets (128 entries) fit and
    // a 65th is refused; 128 ranges fit and a 129th is refused.
    #[test]
    fn intercept_accounting() {
        let hosts = |n: usize| (0..n).map(|i| Intercept::https(&format!("h{i}.example.com"), Action::Handler)).collect::<Vec<_>>();
        check_intercepts(&hosts(HOST_TARGETS_MAX)).unwrap();
        assert!(matches!(check_intercepts(&hosts(HOST_TARGETS_MAX + 1)), Err(RuleError::Intercepts(_))));
        let ranges = |n: usize| (0..n).map(|i| Intercept::http(&format!("10.{}.{}.0/24", i / 256, i % 256), Action::Handler)).collect::<Vec<_>>();
        check_intercepts(&ranges(ADDR_TARGETS_MAX)).unwrap();
        assert!(matches!(check_intercepts(&ranges(ADDR_TARGETS_MAX + 1)), Err(RuleError::Intercepts(_))));
        let mut mixed = hosts(32);
        mixed.extend(ranges(64));
        check_intercepts(&mixed).unwrap();
        mixed.push(Intercept::http("10.250.0.0/16", Action::Handler));
        assert!(matches!(check_intercepts(&mixed), Err(RuleError::Intercepts(_))), "129 entries");
    }

    // Goal: address intercepts match by address and port; `*` for HTTP
    // takes every port-80 connection.
    #[test]
    fn address_intercepts() {
        let c = Policy {
            internet: false,
            intercept: vec![Intercept::http("10.9.0.0/16", Action::Handler), Intercept::http("1.2.3.4:8080", Action::Handler)],
            ..Policy::default()
        }
        .compile(&[])
        .unwrap();
        assert_eq!(c.addr(ip("10.9.1.1"), 80, None), AddrDecision::Intercept(0));
        assert_eq!(c.addr(ip("10.9.1.1"), 81, None), AddrDecision::Refuse("not a public address"));
        assert_eq!(c.addr(ip("1.2.3.4"), 8080, None), AddrDecision::Intercept(1));
        let all = Policy { internet: false, intercept: vec![Intercept::http("*", Action::Handler)], ..Policy::default() }.compile(&[]).unwrap();
        assert_eq!(all.addr(ip("93.184.215.14"), 80, None), AddrDecision::Intercept(0));
        assert_eq!(all.addr(ip("93.184.215.14"), 443, None), AddrDecision::Refuse("the internet is off"));
        assert_eq!(all.name("anything.example"), NameDecision::Intercept(0), "a * target resolves every name");
    }

    // Goal: 128 rules are allowed and 129 refused, as Cloudflare's.
    #[test]
    fn rule_limit() {
        let p = |n: usize| Policy { internet: false, allow: (0..n).map(|i| format!("h{i}.example.com")).collect(), ..Policy::default() };
        p(RULES_MAX).compile(&[]).unwrap();
        assert_eq!(p(RULES_MAX + 1).compile(&[]).unwrap_err(), RuleError::TooMany(RULES_MAX + 1));
        let bad = Policy { deny: vec!["not a pattern!".into()], ..Policy::default() };
        assert!(matches!(bad.compile(&[]), Err(RuleError::Pattern(_))));
        let short = Policy {
            intercept: vec![Intercept::https("a.com", Action::Substitute { placeholders: vec![Placeholder { placeholder: "SHORT".into(), value: "v".into() }] })],
            ..Policy::default()
        };
        assert!(matches!(short.compile(&[]), Err(RuleError::Placeholder(_))));
    }

    // Goal: each decision at its boundary: intercepted names whatever the
    // internet, the node's addresses and private ranges never, deny over
    // allow, the internet off refusing the rest.
    #[test]
    fn decisions() {
        // A public address standing in for the node's own, so only the
        // node rule can refuse it.
        let node = ip("9.9.9.9");
        assert!(is_public(node));
        let on = Policy {
            internet: true,
            deny: vec!["blocked.example.com".into(), "1.2.3.4:443".into()],
            intercept: vec![Intercept::https("model.example.com", Action::Handler)],
            ..Policy::default()
        }
        .compile(&[node])
        .unwrap();
        assert_eq!(on.name("model.example.com"), NameDecision::Intercept(0));
        assert_eq!(on.name("example.org"), NameDecision::Resolve);
        assert_eq!(on.name("blocked.example.com"), NameDecision::Refuse);
        assert_eq!(on.addr(ip("93.184.215.14"), 443, Some("example.org")), AddrDecision::Splice);
        assert_eq!(on.addr(ip("93.184.215.14"), 443, Some("model.example.com")), AddrDecision::Intercept(0));
        // Intercepted for HTTPS only: port 80 to the name is the real host.
        assert_eq!(on.addr(ip("198.18.0.1"), 80, Some("model.example.com")), AddrDecision::Splice);
        assert_eq!(on.addr(node, 22, None), AddrDecision::Refuse("the node's own address"));
        assert_eq!(on.addr(ip("10.0.0.1"), 80, None), AddrDecision::Refuse("not a public address"));
        assert_eq!(on.addr(ip("169.254.169.254"), 80, None), AddrDecision::Refuse("not a public address"));
        assert_eq!(on.addr(ip("1.2.3.4"), 443, None), AddrDecision::Refuse("denied"));
        assert_eq!(on.addr(ip("1.2.3.4"), 80, None), AddrDecision::Splice);
        // By name: the fake address is not judged; the resolved one is.
        assert_eq!(on.addr(ip("198.18.0.3"), 443, Some("example.com")), AddrDecision::Splice);
        assert!(on.reachable(ip("93.184.215.14"), 443));
        assert!(!on.reachable(node, 443) && !on.reachable(ip("10.0.0.1"), 443) && !on.reachable(ip("1.2.3.4"), 443));

        let off = Policy {
            internet: false,
            allow: vec!["api.example.net".into(), "10.9.0.0/16".into()],
            intercept: vec![Intercept::https("*.internal.example", Action::Handler)],
            ..Policy::default()
        }
        .compile(&[node])
        .unwrap();
        assert_eq!(off.name("example.org"), NameDecision::Refuse);
        assert_eq!(off.name("api.example.net"), NameDecision::Resolve);
        assert_eq!(off.name("x.internal.example"), NameDecision::Intercept(0));
        assert_eq!(off.addr(ip("1.1.1.1"), 443, None), AddrDecision::Refuse("the internet is off"));
        assert_eq!(off.addr(ip("93.184.215.14"), 443, Some("api.example.net")), AddrDecision::Splice);
        assert_eq!(off.addr(ip("10.9.1.1"), 5432, None), AddrDecision::Splice, "a range allows a private address by name");
        assert_eq!(off.addr(ip("10.8.1.1"), 5432, None), AddrDecision::Refuse("not a public address"));
    }

    // Goal (fragment's FIN-980): a guest never reaches cloudflared's edge,
    // by its name or by an address, with the internet on or a rule that
    // allows it, while the ports beside it and 443 to the same hosts still
    // go; an intercept on the port (the platform's own) still catches.
    #[test]
    fn a_tunnels_port_is_never_reached() {
        let edge = ip("198.41.192.7");
        let fake = ip("198.18.0.9");
        let on = Policy { internet: true, ..Policy::default() }.compile(&[]).unwrap();
        let allowed = Policy { internet: false, allow: vec!["198.41.192.0/20".into(), "*.argotunnel.com".into()], ..Policy::default() }.compile(&[]).unwrap();
        for (rules, c) in [("the internet on", &on), ("an allow rule", &allowed)] {
            assert_eq!(c.addr(edge, 7844, None), AddrDecision::Refuse("a tunnel's port"), "by address, {rules}");
            assert_eq!(c.addr(fake, 7844, Some("region1.v2.argotunnel.com")), AddrDecision::Refuse("a tunnel's port"), "by name, {rules}");
            for port in [443, 7843, 7845] {
                assert_eq!(c.addr(edge, port, None), AddrDecision::Splice, "{port} by address, {rules}");
                assert_eq!(c.addr(fake, port, Some("region1.v2.argotunnel.com")), AddrDecision::Splice, "{port} by name, {rules}");
            }
        }
        let caught = Policy { internet: true, intercept: vec![Intercept::https("h2.cftunnel.com:7844", Action::Handler)], ..Policy::default() }.compile(&[]).unwrap();
        assert_eq!(caught.addr(fake, 7844, Some("h2.cftunnel.com")), AddrDecision::Intercept(0));
        assert_eq!(caught.addr(fake, 7844, Some("region2.v2.argotunnel.com")), AddrDecision::Refuse("a tunnel's port"));
    }

    fn door(hosts: &[&str], ports: &[(u16, &str)]) -> FrontDoor {
        FrontDoor { hosts: hosts.iter().map(|h| h.to_string()).collect(), ports: ports.iter().map(|(p, a)| (*p, a.parse().unwrap())).collect() }
    }

    // Goal: the node's front door is reached by the names the operator
    // gave, on the ports it gave, at its address, though that address is
    // the node's own, loopback or the tailnet's; the guard still refuses
    // every address dialed as such and every other name, and the door
    // opens nothing the rules close (the internet off, a deny).
    #[test]
    fn the_front_door_is_reached_by_its_names_alone() {
        let tailnet = ip("100.77.1.73");
        let d = Arc::new(door(&["box.example.org", "*.box.example.org"], &[(443, "127.0.0.1:8791"), (80, "100.77.1.73:80")]).compile().unwrap());
        let on = Policy { internet: true, ..Policy::default() }.compile(&[tailnet, ip("127.0.0.1")]).unwrap().with_front_door(d.clone());
        let at = |a: &str| Some(Ok(a.parse::<SocketAddr>().unwrap()));
        assert_eq!(on.front_door("box.example.org", 443), at("127.0.0.1:8791"));
        assert_eq!(on.front_door("todo--k2.box.example.org", 443), at("127.0.0.1:8791"));
        assert_eq!(on.front_door("Todo--K2.Box.Example.org.", 443), at("127.0.0.1:8791"));
        assert_eq!(on.front_door("a.b.box.example.org", 80), at("100.77.1.73:80"));
        // not its name, not its port: nothing, so the name resolves as any
        for (h, port) in [("notbox.example.org", 443), ("example.org", 443), ("box.example.org.evil", 443), ("box.example.org", 22), ("a.box.example.org", 8443)] {
            assert_eq!(on.front_door(h, port), None, "{h}:{port}");
        }
        // the guard as before: the door's address dialed as an address,
        // the rest of the tailnet, loopback, the node's own
        assert!(!on.reachable(ip("127.0.0.1"), 8791) && !on.reachable(tailnet, 443) && !on.reachable(ip("100.64.0.9"), 443));
        assert_eq!(on.addr(tailnet, 80, None), AddrDecision::Refuse("the node's own address"));
        assert_eq!(on.addr(ip("100.101.149.94"), 443, None), AddrDecision::Refuse("not a public address"));
        assert_eq!(on.addr(ip("192.168.5.2"), 443, None), AddrDecision::Refuse("not a public address"));
        // by name, the internet on: spliced (to the door, when it resolves)
        assert_eq!(on.addr(ip("198.18.0.4"), 443, Some("todo--k2.box.example.org")), AddrDecision::Splice);
        // the internet off: the door opens nothing
        let off = Policy { internet: false, ..Policy::default() }.compile(&[tailnet]).unwrap().with_front_door(d.clone());
        assert_eq!(off.name("todo--k2.box.example.org"), NameDecision::Refuse);
        assert_eq!(off.addr(ip("198.18.0.4"), 443, Some("todo--k2.box.example.org")), AddrDecision::Refuse("the name is not allowed"));
        // a deny of the name, or of the door's address, holds
        let denied = Policy { internet: true, deny: vec!["*.box.example.org".into(), "100.77.1.73:80".into()], ..Policy::default() }.compile(&[tailnet]).unwrap().with_front_door(d);
        assert_eq!(denied.addr(ip("198.18.0.4"), 443, Some("todo--k2.box.example.org")), AddrDecision::Refuse("the name is not allowed"));
        assert_eq!(denied.front_door("box.example.org", 80), Some(Err("denied")));
        // no door: nothing
        assert_eq!(Policy { internet: true, ..Policy::default() }.compile(&[]).unwrap().front_door("box.example.org", 443), None);
    }

    // Goal: the engine's start names its front door as the operator wrote
    // it: every name, then each port and its address.
    #[test]
    fn a_front_door_is_said_as_written() {
        let d = door(&["chat.example.net", "*.apps.example.net"], &[(443, "127.0.0.1:443"), (80, "127.0.0.1:8080")]);
        assert_eq!(d.to_string(), "chat.example.net, *.apps.example.net; 80 to 127.0.0.1:8080, 443 to 127.0.0.1:443");
    }

    // Goal: a front door is checked whole: names, never addresses or `*`;
    // 1 to 16 names and 1 to 8 ports; an address that can be dialed.
    #[test]
    fn front_doors_at_their_edges() {
        door(&["box.example.org"], &[(443, "127.0.0.1:443")]).compile().unwrap();
        let many: Vec<String> = (0..FRONT_DOOR_HOSTS_MAX).map(|i| format!("h{i}.example.org")).collect();
        let many: Vec<&str> = many.iter().map(String::as_str).collect();
        door(&many, &[(443, "[::1]:443")]).compile().unwrap();
        let mut more = many.clone();
        more.push("one.more.example.org");
        let ports: Vec<(u16, &str)> = (1..=FRONT_DOOR_PORTS_MAX as u16).map(|p| (p, "10.0.0.1:443")).collect();
        door(&["a.example"], &ports).compile().unwrap();
        let mut more_ports = ports.clone();
        more_ports.push((9999, "10.0.0.1:443"));
        for bad in [
            door(&[], &[(443, "127.0.0.1:443")]),
            door(&more, &[(443, "127.0.0.1:443")]),
            door(&["box.example.org"], &[]),
            door(&["a.example"], &more_ports),
            door(&["*"], &[(443, "127.0.0.1:443")]),
            door(&["*.*.example.org"], &[(443, "127.0.0.1:443")]),
            door(&["100.77.1.73"], &[(443, "127.0.0.1:443")]),
            door(&["::1"], &[(443, "127.0.0.1:443")]),
            door(&["box example.org"], &[(443, "127.0.0.1:443")]),
            door(&["box.example.org"], &[(0, "127.0.0.1:443")]),
            door(&["box.example.org"], &[(443, "127.0.0.1:0")]),
            door(&["box.example.org"], &[(443, "0.0.0.0:443")]),
            door(&["box.example.org"], &[(443, "[::]:443")]),
            door(&["box.example.org"], &[(443, "224.0.0.1:443")]),
            door(&["box.example.org"], &[(443, "255.255.255.255:443")]),
        ] {
            assert!(matches!(bad.compile(), Err(RuleError::FrontDoor(_))), "{bad:?}");
        }
    }
}
