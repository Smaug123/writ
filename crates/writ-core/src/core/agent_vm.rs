//! Plan an agent VM's network and firewall rules before installing them on the
//! host. Use [`AgentNetworkPool`] to check that the session subnets belong to the
//! broker. The ruleset builders describe what to load. The privileged helper runs
//! `pfctl`.

use std::collections::BTreeSet;
use std::net::{Ipv4Addr, Ipv6Addr};

use super::SessionId;

const AGENT_IPV4_PREFIX: u8 = 24;
const AGENT_IPV6_PREFIX: u8 = 64;

/// An IPv4 subnet, such as `10.1.2.0/24`. The address must identify the network
/// itself.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct Ipv4Cidr {
    network: Ipv4Addr,
    prefix: u8,
}

/// An IPv6 subnet, such as `fd00:1::/64`. The address must identify the network
/// itself.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct Ipv6Cidr {
    network: Ipv6Addr,
    prefix: u8,
}

/// A broker listener port from 1024 to 65535. Use
/// [`BrokerPortRange::require_contains`] to check the host's configured limits as
/// well.
#[derive(Copy, Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct BrokerPort(u16);

/// One or more broker ports, sorted and deduplicated.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BrokerPorts(Vec<BrokerPort>);

/// The inclusive range of listener ports that this host allows an agent VM to
/// reach.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct BrokerPortRange {
    min: BrokerPort,
    max: BrokerPort,
}

/// A session's IPv4 and IPv6 subnets, both checked against an [`AgentNetworkPool`].
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct AgentNetwork {
    ipv4: Ipv4Cidr,
    ipv6: Ipv6Cidr,
}

/// Source subnets to use in the session firewall. Include IPv6 only when the VM
/// actually uses the planned IPv6 subnet. An IPv4-only session blocks IPv6 on the
/// VM's interfaces once they exist.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct AgentFirewallNetwork {
    ipv4: Ipv4Cidr,
    ipv6: Option<Ipv6Cidr>,
}

/// The broker's address space for VM sessions. Each session uses an IPv4 `/24` and
/// an IPv6 `/64`.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct AgentNetworkPool {
    ipv4_base: Ipv4Cidr,
    ipv6_base: Ipv6Cidr,
}

/// Address family as named by the host's packet filter (PF).
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum IpFamily {
    Inet,
    Inet6,
}

/// A source subnet in an IPv4 or IPv6 firewall rule.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum PfCidr {
    Inet(Ipv4Cidr),
    Inet6(Ipv6Cidr),
}

/// The single broker address that an allow rule lets the VM contact.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum PfHost {
    Inet(Ipv4Addr),
    Inet6(Ipv6Addr),
}

/// Name of the PF anchor that groups one session's firewall rules.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PfAnchorName(String);

/// A host interface name, such as `bridge100` or `vmenet0`, that can appear in a PF
/// rule.
#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct PfInterface(String);

/// Allow TCP from the session subnet to the broker on the ports in
/// [`PfRuleset::broker_ports`]. Before the VM starts, the rule can match on any
/// interface. Once attached, it matches only the named interface.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PfAllowRule {
    interface: Option<PfInterface>,
    source: PfCidr,
    destination: PfHost,
}

/// Block traffic from the session subnet on any interface. The broker can use this
/// rule before the VM's host interfaces exist.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PfDenyRule {
    source: PfCidr,
    label: String,
}

/// Block all remaining traffic of one address family on the named interface,
/// regardless of the source address. See [`session_attached_pf_ruleset`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PfInterfaceDenyRule {
    interface: PfInterface,
    family: IpFamily,
    label: String,
}

/// One rule in a session's PF anchor. The first matching rule decides what happens
/// to the packet.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum PfRule {
    Allow(PfAllowRule),
    Deny(PfDenyRule),
    InterfaceDeny(PfInterfaceDenyRule),
}

/// The ordered firewall rules for one session. Use [`session_firewall_pf_ruleset`]
/// before the VM starts. For IPv4-only sessions, switch to
/// [`session_attached_pf_ruleset`] when the interfaces are known.
///
/// [`render_pf`] produces the rules to load. Supply [`Self::anchor`] to `pfctl`
/// separately.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PfRuleset {
    anchor: PfAnchorName,
    broker_ports: BrokerPorts,
    rules: Vec<PfRule>,
}

/// Why the requested VM network or firewall settings cannot be used.
#[derive(Debug, thiserror::Error, Eq, PartialEq)]
pub enum AgentVmConfigError {
    #[error("invalid CIDR prefix {prefix}; maximum is {max}")]
    PrefixOutOfRange { prefix: u8, max: u8 },
    #[error("CIDR address {address}/{prefix} is not the network address")]
    HostBitsSet { address: String, prefix: u8 },
    #[error("agent IPv4 subnets must be /24, got /{0}")]
    AgentIpv4Prefix(u8),
    #[error("agent IPv6 subnets must be /64, got /{0}")]
    AgentIpv6Prefix(u8),
    #[error("agent IPv4 pool prefix must not be longer than /24, got /{0}")]
    AgentIpv4PoolPrefix(u8),
    #[error("agent IPv6 pool prefix must not be longer than /64, got /{0}")]
    AgentIpv6PoolPrefix(u8),
    #[error("agent IPv4 pool must be inside RFC1918 private space, got {0}")]
    NonPrivateIpv4Pool(Ipv4Cidr),
    #[error("agent IPv6 pool must be inside fc00::/7 ULA space, got {0}")]
    NonUlaIpv6Pool(Ipv6Cidr),
    #[error("broker port 0 asks the OS to choose a port and is not a stable broker endpoint")]
    BrokerPortZero,
    #[error("broker port must be unprivileged, got {0}")]
    PrivilegedBrokerPort(u16),
    #[error("at least one broker port is required")]
    EmptyBrokerPorts,
    #[error("broker port range is empty: minimum {min} is greater than maximum {max}")]
    EmptyBrokerPortRange { min: u16, max: u16 },
    #[error("broker port {port} is outside configured range {min}-{max}")]
    BrokerPortOutsideRange { port: u16, min: u16, max: u16 },
    #[error("subnet index {index} does not fit inside base prefix /{base_prefix}")]
    SubnetIndexOutOfRange { index: u16, base_prefix: u8 },
    #[error("agent IPv4 subnet {subnet} is not inside configured pool {pool}")]
    AgentIpv4SubnetOutsidePool { subnet: Ipv4Cidr, pool: Ipv4Cidr },
    #[error("agent IPv6 subnet {subnet} is not inside configured pool {pool}")]
    AgentIpv6SubnetOutsidePool { subnet: Ipv6Cidr, pool: Ipv6Cidr },
    #[error("broker host {broker_host} is not inside the session subnet {subnet}")]
    BrokerHostOutsideSubnet {
        broker_host: Ipv4Addr,
        subnet: Ipv4Cidr,
    },
    #[error(
        "a broker host override (broker_placement = vm) requires an IPv4-only firewall scope, \
         but the session has an IPv6 scope that would still expose the host IPv6 gateway"
    )]
    BrokerHostWithIpv6FirewallScope,
    #[error(
        "invalid PF interface name {0:?}: expected a short ASCII-alphanumeric token led by a letter"
    )]
    InvalidPfInterface(String),
    #[error("an interface-scoped session anchor needs at least one interface")]
    NoSessionInterfaces,
    #[error(
        "an interface-scoped IPv6 deny is only valid without an IPv6 firewall scope, \
         but the session has an IPv6 scope whose allow it would contradict"
    )]
    Ipv6DenyInterfaceWithIpv6Scope,
}

impl Ipv4Cidr {
    /// Build a subnet with a prefix of 0 to 32 bits. Reject addresses with host
    /// bits set, for example `10.1.2.3/24`.
    pub fn new(network: Ipv4Addr, prefix: u8) -> Result<Self, AgentVmConfigError> {
        if prefix > 32 {
            return Err(AgentVmConfigError::PrefixOutOfRange { prefix, max: 32 });
        }
        let raw = u32::from(network);
        if raw & !ipv4_mask(prefix) != 0 {
            return Err(AgentVmConfigError::HostBitsSet {
                address: network.to_string(),
                prefix,
            });
        }
        Ok(Self { network, prefix })
    }

    /// The network address with all host bits clear.
    pub fn network(self) -> Ipv4Addr {
        self.network
    }

    /// Number of bits in the network prefix.
    pub fn prefix(self) -> u8 {
        self.prefix
    }

    /// Return the address immediately after the network address. Apple containers
    /// use this as the gateway. Requires a prefix of at most 30 bits, checked in
    /// debug builds.
    pub fn first_host(self) -> Ipv4Addr {
        debug_assert!(
            self.prefix <= 30,
            "a /{} has no host addresses",
            self.prefix
        );
        Ipv4Addr::from(u32::from(self.network) + 1)
    }

    /// Check whether every address in `other` belongs to this subnet. Equal subnets
    /// count.
    pub fn contains_subnet(self, other: Self) -> bool {
        self.prefix <= other.prefix
            && (u32::from(other.network) & ipv4_mask(self.prefix)) == u32::from(self.network)
    }

    /// Check whether this address falls within the subnet, including its endpoints.
    pub fn contains_addr(self, addr: Ipv4Addr) -> bool {
        (u32::from(addr) & ipv4_mask(self.prefix)) == u32::from(self.network)
    }
}

impl std::fmt::Display for Ipv4Cidr {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}/{}", self.network, self.prefix)
    }
}

impl Ipv6Cidr {
    /// Build a subnet with a prefix of 0 to 128 bits. Reject addresses with host
    /// bits set, for example `fd00::1/64`.
    pub fn new(network: Ipv6Addr, prefix: u8) -> Result<Self, AgentVmConfigError> {
        if prefix > 128 {
            return Err(AgentVmConfigError::PrefixOutOfRange { prefix, max: 128 });
        }
        let raw = u128::from(network);
        if raw & !ipv6_mask(prefix) != 0 {
            return Err(AgentVmConfigError::HostBitsSet {
                address: network.to_string(),
                prefix,
            });
        }
        Ok(Self { network, prefix })
    }

    /// The network address with all host bits clear.
    pub fn network(self) -> Ipv6Addr {
        self.network
    }

    /// Number of bits in the network prefix.
    pub fn prefix(self) -> u8 {
        self.prefix
    }

    /// Return the address immediately after the network address. Requires a prefix
    /// of at most 126 bits, checked in debug builds.
    pub fn first_host(self) -> Ipv6Addr {
        debug_assert!(
            self.prefix <= 126,
            "a /{} has no host addresses",
            self.prefix
        );
        Ipv6Addr::from(u128::from(self.network) + 1)
    }

    /// Check whether every address in `other` belongs to this subnet. Equal subnets
    /// count.
    pub fn contains_subnet(self, other: Self) -> bool {
        self.prefix <= other.prefix
            && (u128::from(other.network) & ipv6_mask(self.prefix)) == u128::from(self.network)
    }

    /// Check whether this address falls within the subnet, including its endpoints.
    pub fn contains_addr(self, addr: Ipv6Addr) -> bool {
        (u128::from(addr) & ipv6_mask(self.prefix)) == u128::from(self.network)
    }
}

impl std::fmt::Display for Ipv6Cidr {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}/{}", self.network, self.prefix)
    }
}

/// Why `<address>/<prefix>` text is not an [`Ipv4Cidr`] or [`Ipv6Cidr`].
///
/// Messages omit the offending text: the caller names the field and quotes
/// the value, this only says which part was wrong.
#[derive(Debug, thiserror::Error, Eq, PartialEq)]
pub enum CidrParseError {
    #[error("CIDR value must contain '/'")]
    MissingSlash,
    #[error("invalid address: {0}")]
    Address(std::net::AddrParseError),
    #[error("invalid prefix length: {0}")]
    Prefix(std::num::ParseIntError),
    #[error(transparent)]
    Shape(AgentVmConfigError),
}

fn split_cidr(raw: &str) -> Result<(&str, &str), CidrParseError> {
    raw.split_once('/').ok_or(CidrParseError::MissingSlash)
}

impl std::str::FromStr for Ipv4Cidr {
    type Err = CidrParseError;

    /// `a.b.c.d/n`, refusing host bits (see [`Ipv4Cidr::new`]).
    fn from_str(raw: &str) -> Result<Self, CidrParseError> {
        let (addr, prefix) = split_cidr(raw)?;
        let addr = addr.parse::<Ipv4Addr>().map_err(CidrParseError::Address)?;
        let prefix = prefix.parse::<u8>().map_err(CidrParseError::Prefix)?;
        Self::new(addr, prefix).map_err(CidrParseError::Shape)
    }
}

impl std::str::FromStr for Ipv6Cidr {
    type Err = CidrParseError;

    /// `addr/n`, refusing host bits (see [`Ipv6Cidr::new`]).
    fn from_str(raw: &str) -> Result<Self, CidrParseError> {
        let (addr, prefix) = split_cidr(raw)?;
        let addr = addr.parse::<Ipv6Addr>().map_err(CidrParseError::Address)?;
        let prefix = prefix.parse::<u8>().map_err(CidrParseError::Prefix)?;
        Self::new(addr, prefix).map_err(CidrParseError::Shape)
    }
}

impl BrokerPort {
    /// Reject port zero and privileged ports below 1024.
    pub fn new(port: u16) -> Result<Self, AgentVmConfigError> {
        if port == 0 {
            return Err(AgentVmConfigError::BrokerPortZero);
        }
        if port < 1024 {
            return Err(AgentVmConfigError::PrivilegedBrokerPort(port));
        }
        Ok(Self(port))
    }

    /// Return the port number.
    pub fn get(self) -> u16 {
        self.0
    }
}

impl BrokerPorts {
    /// Collect the supplied ports in ascending order, removing duplicates. An empty
    /// list is an error.
    pub fn new(ports: impl IntoIterator<Item = BrokerPort>) -> Result<Self, AgentVmConfigError> {
        let unique: BTreeSet<_> = ports.into_iter().collect();
        if unique.is_empty() {
            return Err(AgentVmConfigError::EmptyBrokerPorts);
        }
        Ok(Self(unique.into_iter().collect()))
    }

    /// Borrow the distinct ports in ascending order.
    pub fn as_slice(&self) -> &[BrokerPort] {
        &self.0
    }

    fn render_pf_set(&self) -> String {
        self.0
            .iter()
            .map(|p| p.get().to_string())
            .collect::<Vec<_>>()
            .join(", ")
    }
}

impl BrokerPortRange {
    /// Accept a range of unprivileged ports, including both endpoints. The minimum
    /// must not exceed the maximum.
    pub fn new(min: u16, max: u16) -> Result<Self, AgentVmConfigError> {
        if min > max {
            return Err(AgentVmConfigError::EmptyBrokerPortRange { min, max });
        }
        Ok(Self {
            min: BrokerPort::new(min)?,
            max: BrokerPort::new(max)?,
        })
    }

    pub fn min(self) -> BrokerPort {
        self.min
    }

    pub fn max(self) -> BrokerPort {
        self.max
    }

    /// Check whether `port` is between the two limits, inclusive.
    pub fn contains(self, port: BrokerPort) -> bool {
        self.min <= port && port <= self.max
    }

    /// Check every listener port. The error names the lowest port outside the
    /// configured range.
    pub fn require_contains(self, ports: &BrokerPorts) -> Result<(), AgentVmConfigError> {
        for port in ports.as_slice() {
            if !self.contains(*port) {
                return Err(AgentVmConfigError::BrokerPortOutsideRange {
                    port: port.get(),
                    min: self.min.get(),
                    max: self.max.get(),
                });
            }
        }
        Ok(())
    }
}

impl AgentNetwork {
    fn new(ipv4: Ipv4Cidr, ipv6: Ipv6Cidr) -> Result<Self, AgentVmConfigError> {
        if ipv4.prefix != AGENT_IPV4_PREFIX {
            return Err(AgentVmConfigError::AgentIpv4Prefix(ipv4.prefix));
        }
        if ipv6.prefix != AGENT_IPV6_PREFIX {
            return Err(AgentVmConfigError::AgentIpv6Prefix(ipv6.prefix));
        }
        Ok(Self { ipv4, ipv6 })
    }

    pub fn ipv4(self) -> Ipv4Cidr {
        self.ipv4
    }

    pub fn ipv6(self) -> Ipv6Cidr {
        self.ipv6
    }

    /// Whether the two networks share any addresses. They might come from different
    /// pools, so comparing their indices isn't enough.
    pub fn overlaps(self, other: Self) -> bool {
        // All agent networks have the same prefix lengths, so two subnets either are the
        // same or have nothing in common.
        self.ipv4 == other.ipv4 || self.ipv6 == other.ipv6
    }

    /// The first host address in the session's IPv4 subnet.
    pub fn ipv4_gateway(self) -> Ipv4Addr {
        self.ipv4.first_host()
    }
}

impl AgentFirewallNetwork {
    // Keep construction module-private so callers claim firewall scopes through
    // AgentNetworkPool rather than bypassing pool containment checks.
    fn new(ipv4: Ipv4Cidr, ipv6: Option<Ipv6Cidr>) -> Result<Self, AgentVmConfigError> {
        if ipv4.prefix != AGENT_IPV4_PREFIX {
            return Err(AgentVmConfigError::AgentIpv4Prefix(ipv4.prefix));
        }
        if let Some(ipv6) = ipv6
            && ipv6.prefix != AGENT_IPV6_PREFIX
        {
            return Err(AgentVmConfigError::AgentIpv6Prefix(ipv6.prefix));
        }
        Ok(Self { ipv4, ipv6 })
    }

    pub fn ipv4(self) -> Ipv4Cidr {
        self.ipv4
    }

    /// The guest's IPv6 subnet, if the firewall uses one.
    pub fn ipv6(self) -> Option<Ipv6Cidr> {
        self.ipv6
    }

    /// The gateway address used when the broker runs on the host.
    pub fn ipv4_gateway(self) -> Ipv4Addr {
        self.ipv4.first_host()
    }

    /// The first host address of the IPv6 subnet, if present.
    pub fn ipv6_gateway(self) -> Option<Ipv6Addr> {
        self.ipv6.map(Ipv6Cidr::first_host)
    }
}

impl From<AgentNetwork> for AgentFirewallNetwork {
    fn from(value: AgentNetwork) -> Self {
        Self {
            ipv4: value.ipv4(),
            ipv6: Some(value.ipv6()),
        }
    }
}

impl AgentNetworkPool {
    /// Create a pool from a private IPv4 network (RFC 1918) and a unique local IPv6
    /// network (`fc00::/7`). Each must have room for at least one session.
    pub fn new(ipv4_base: Ipv4Cidr, ipv6_base: Ipv6Cidr) -> Result<Self, AgentVmConfigError> {
        if ipv4_base.prefix > AGENT_IPV4_PREFIX {
            return Err(AgentVmConfigError::AgentIpv4PoolPrefix(ipv4_base.prefix));
        }
        if ipv6_base.prefix > AGENT_IPV6_PREFIX {
            return Err(AgentVmConfigError::AgentIpv6PoolPrefix(ipv6_base.prefix));
        }
        if !is_rfc1918_cidr(ipv4_base) {
            return Err(AgentVmConfigError::NonPrivateIpv4Pool(ipv4_base));
        }
        if !is_ula_cidr(ipv6_base) {
            return Err(AgentVmConfigError::NonUlaIpv6Pool(ipv6_base));
        }
        Ok(Self {
            ipv4_base,
            ipv6_base,
        })
    }

    pub fn ipv4_base(self) -> Ipv4Cidr {
        self.ipv4_base
    }

    pub fn ipv6_base(self) -> Ipv6Cidr {
        self.ipv6_base
    }

    /// Select the IPv4 and IPv6 subnets at the same zero-based index. The index
    /// must fit both pools. Repeating the index returns the same pair, so the
    /// caller must keep track of which indices are in use.
    pub fn allocate(self, index: u16) -> Result<AgentNetwork, AgentVmConfigError> {
        let ipv4 = allocate_ipv4_agent_subnet(self.ipv4_base, index)?;
        let ipv6 = allocate_ipv6_agent_subnet(self.ipv6_base, index)?;
        AgentNetwork::new(ipv4, ipv6)
    }

    /// Check that the given `/24` and `/64` belong to the configured pools. This
    /// checks membership only. The caller tracks which subnets are available.
    pub fn claim(self, ipv4: Ipv4Cidr, ipv6: Ipv6Cidr) -> Result<AgentNetwork, AgentVmConfigError> {
        if !self.ipv4_base.contains_subnet(ipv4) {
            return Err(AgentVmConfigError::AgentIpv4SubnetOutsidePool {
                subnet: ipv4,
                pool: self.ipv4_base,
            });
        }
        if !self.ipv6_base.contains_subnet(ipv6) {
            return Err(AgentVmConfigError::AgentIpv6SubnetOutsidePool {
                subnet: ipv6,
                pool: self.ipv6_base,
            });
        }
        AgentNetwork::new(ipv4, ipv6)
    }

    /// Check the subnets the firewall will use. The IPv4 `/24` and any supplied
    /// IPv6 `/64` must belong to the configured pools.
    pub fn claim_firewall(
        self,
        ipv4: Ipv4Cidr,
        ipv6: Option<Ipv6Cidr>,
    ) -> Result<AgentFirewallNetwork, AgentVmConfigError> {
        if !self.ipv4_base.contains_subnet(ipv4) {
            return Err(AgentVmConfigError::AgentIpv4SubnetOutsidePool {
                subnet: ipv4,
                pool: self.ipv4_base,
            });
        }
        if let Some(ipv6) = ipv6
            && !self.ipv6_base.contains_subnet(ipv6)
        {
            return Err(AgentVmConfigError::AgentIpv6SubnetOutsidePool {
                subnet: ipv6,
                pool: self.ipv6_base,
            });
        }
        AgentFirewallNetwork::new(ipv4, ipv6)
    }
}

impl IpFamily {
    pub(crate) fn pf_name(self) -> &'static str {
        match self {
            Self::Inet => "inet",
            Self::Inet6 => "inet6",
        }
    }
}

impl PfCidr {
    pub fn family(self) -> IpFamily {
        match self {
            Self::Inet(_) => IpFamily::Inet,
            Self::Inet6(_) => IpFamily::Inet6,
        }
    }
}

impl std::fmt::Display for PfCidr {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Inet(c) => c.fmt(f),
            Self::Inet6(c) => c.fmt(f),
        }
    }
}

impl PfHost {
    pub fn family(self) -> IpFamily {
        match self {
            Self::Inet(_) => IpFamily::Inet,
            Self::Inet6(_) => IpFamily::Inet6,
        }
    }
}

impl std::fmt::Display for PfHost {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Inet(addr) => addr.fmt(f),
            Self::Inet6(addr) => addr.fmt(f),
        }
    }
}

impl PfInterface {
    // BSD reserves the last byte of IFNAMSIZ for the terminating NUL.
    const MAX_LEN: usize = 15;

    /// Accept up to 15 ASCII letters and digits, starting with a letter. This
    /// checks the name's syntax only.
    pub fn new(name: impl Into<String>) -> Result<Self, AgentVmConfigError> {
        // Names from ifconfig go straight into pf.conf. The accepted alphabet
        // excludes whitespace, comments and PF syntax.
        let name = name.into();
        let mut chars = name.chars();
        let valid = name.len() <= Self::MAX_LEN
            && matches!(chars.next(), Some(c) if c.is_ascii_alphabetic())
            && chars.all(|c| c.is_ascii_alphanumeric());
        if valid {
            Ok(Self(name))
        } else {
            Err(AgentVmConfigError::InvalidPfInterface(name))
        }
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Display for PfInterface {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl PfInterfaceDenyRule {
    fn new(interface: PfInterface, family: IpFamily, label: impl Into<String>) -> Self {
        Self {
            interface,
            family,
            label: label.into(),
        }
    }

    pub fn interface(&self) -> &PfInterface {
        &self.interface
    }

    pub fn family(&self) -> IpFamily {
        self.family
    }

    pub fn label(&self) -> &str {
        &self.label
    }
}

impl PfAnchorName {
    /// Return the anchor named `writ/session/<session-id>` for this session.
    pub fn for_session(session_id: SessionId) -> Self {
        let session_id = session_id.to_string();
        // `SessionId` is a UUID; its Display form is ASCII hex plus hyphens,
        // so it is safe to use as one PF anchor path component.
        debug_assert!(
            session_id
                .chars()
                .all(|c| c.is_ascii_hexdigit() || c == '-')
        );
        Self(format!("writ/session/{session_id}"))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl PfAllowRule {
    fn new(interface: Option<PfInterface>, source: PfCidr, destination: PfHost) -> Self {
        debug_assert_eq!(
            source.family(),
            destination.family(),
            "allow rule source and destination must share an IP family",
        );
        Self {
            interface,
            source,
            destination,
        }
    }

    /// Interface the packet must arrive on. `None` allows any interface.
    pub fn interface(&self) -> Option<&PfInterface> {
        self.interface.as_ref()
    }

    pub fn family(&self) -> IpFamily {
        self.source.family()
    }

    pub fn source(&self) -> PfCidr {
        self.source
    }

    pub fn destination(&self) -> PfHost {
        self.destination
    }
}

impl PfDenyRule {
    fn new(source: PfCidr, label: impl Into<String>) -> Self {
        Self {
            source,
            label: label.into(),
        }
    }

    pub fn family(&self) -> IpFamily {
        self.source.family()
    }

    pub fn source(&self) -> PfCidr {
        self.source
    }

    pub fn label(&self) -> &str {
        &self.label
    }
}

impl PfRuleset {
    fn new(anchor: PfAnchorName, broker_ports: BrokerPorts, rules: Vec<PfRule>) -> Self {
        Self {
            anchor,
            broker_ports,
            rules,
        }
    }

    /// Name to pass to `pfctl` when loading these rules.
    pub fn anchor(&self) -> &PfAnchorName {
        &self.anchor
    }

    /// The TCP ports shared by all the rules that allow traffic to the broker.
    pub fn broker_ports(&self) -> &BrokerPorts {
        &self.broker_ports
    }

    /// The rules in load order.
    pub fn rules(&self) -> &[PfRule] {
        &self.rules
    }
}

/// Counter label for IPv4 traffic blocked on a VM interface.
pub const IPV4_IFACE_DENY_LABEL: &str = "writ deny agent v4 iface";
/// Counter label for IPv6 traffic blocked on a VM interface.
pub const IPV6_IFACE_DENY_LABEL: &str = "writ deny agent v6 iface";

/// Build the initial dual-stack rules for a broker on the host. The VM reaches the
/// broker at each subnet's gateway.
pub fn session_pf_ruleset(
    session_id: SessionId,
    network: AgentNetwork,
    broker_ports: &BrokerPorts,
) -> PfRuleset {
    session_firewall_pf_ruleset(session_id, network.into(), broker_ports, None)
}

/// Return the VM's IPv4 source subnet and the broker address it can reach.
fn ipv4_allow_endpoints(
    network: AgentFirewallNetwork,
    broker_ipv4_host: Option<Ipv4Addr>,
) -> (PfCidr, PfHost) {
    let allow_host = broker_ipv4_host.unwrap_or_else(|| network.ipv4_gateway());
    (PfCidr::Inet(network.ipv4()), PfHost::Inet(allow_host))
}

/// Build the initial firewall rules before the VM's interfaces exist. The rules
/// allow TCP from each session subnet to the broker ports and block other traffic
/// from that subnet.
///
/// For a broker in another VM, supply its IPv4 address. For a host broker, pass
/// `None` to use the IPv4 gateway. If the network includes IPv6, those rules use
/// its IPv6 gateway.
///
/// These rules match by source address on any interface. They leave traffic from
/// other addresses undecided. Dual-stack sessions keep these rules. For an
/// IPv4-only session, replace them with [`session_attached_pf_ruleset`] once the
/// host interfaces exist.
pub fn session_firewall_pf_ruleset(
    session_id: SessionId,
    network: AgentFirewallNetwork,
    broker_ports: &BrokerPorts,
    broker_ipv4_host: Option<Ipv4Addr>,
) -> PfRuleset {
    let (source, destination) = ipv4_allow_endpoints(network, broker_ipv4_host);
    let mut allow = vec![PfAllowRule::new(None, source, destination)];
    let mut deny = vec![PfDenyRule::new(
        PfCidr::Inet(network.ipv4()),
        "writ deny agent v4",
    )];
    if let Some(ipv6) = network.ipv6() {
        let ipv6_gateway = ipv6.first_host();
        allow.push(PfAllowRule::new(
            None,
            PfCidr::Inet6(ipv6),
            PfHost::Inet6(ipv6_gateway),
        ));
        deny.push(PfDenyRule::new(PfCidr::Inet6(ipv6), "writ deny agent v6"));
    }
    let rules = allow
        .into_iter()
        .map(PfRule::Allow)
        .chain(deny.into_iter().map(PfRule::Deny))
        .collect();
    PfRuleset::new(
        PfAnchorName::for_session(session_id),
        broker_ports.clone(),
        rules,
    )
}

/// Build rules for an IPv4-only VM once the host has identified its interfaces.
/// Supply at least one interface, for example the VM's bridge and its `vmenet`
/// members. An IPv6 subnet is an error because these rules block all IPv6 traffic
/// on the listed interfaces.
///
/// On each interface, allow TCP from the session subnet to the broker ports, then
/// block all remaining IPv4 and IPv6 traffic. These rules leave traffic on other
/// interfaces undecided. As in [`session_firewall_pf_ruleset`], `None` selects the
/// IPv4 gateway for a broker running on the host.
pub fn session_attached_pf_ruleset(
    session_id: SessionId,
    network: AgentFirewallNetwork,
    broker_ports: &BrokerPorts,
    broker_ipv4_host: Option<Ipv4Addr>,
    interfaces: &[PfInterface],
) -> Result<PfRuleset, AgentVmConfigError> {
    if network.ipv6().is_some() {
        return Err(AgentVmConfigError::Ipv6DenyInterfaceWithIpv6Scope);
    }
    if interfaces.is_empty() {
        return Err(AgentVmConfigError::NoSessionInterfaces);
    }
    // Match the final blocks by interface. The guest can change its source address,
    // and the IPv6 prefix Apple assigns can differ from the one the broker planned.
    let (source, destination) = ipv4_allow_endpoints(network, broker_ipv4_host);
    let rules = interfaces
        .iter()
        .flat_map(|interface| {
            [
                PfRule::Allow(PfAllowRule::new(
                    Some(interface.clone()),
                    source,
                    destination,
                )),
                PfRule::InterfaceDeny(PfInterfaceDenyRule::new(
                    interface.clone(),
                    IpFamily::Inet,
                    IPV4_IFACE_DENY_LABEL,
                )),
                PfRule::InterfaceDeny(PfInterfaceDenyRule::new(
                    interface.clone(),
                    IpFamily::Inet6,
                    IPV6_IFACE_DENY_LABEL,
                )),
            ]
        })
        .collect();
    Ok(PfRuleset::new(
        PfAnchorName::for_session(session_id),
        broker_ports.clone(),
        rules,
    ))
}

/// `on <iface> ` when the rule is interface-scoped, nothing otherwise.
fn render_pf_scope(interface: Option<&PfInterface>) -> String {
    interface
        .map(|interface| format!("on {interface} "))
        .unwrap_or_default()
}

/// Render the `pf.conf` text to load. It contains the broker port list followed by
/// the rules in order. Pass the anchor name separately.
pub fn render_pf(ruleset: &PfRuleset) -> String {
    let mut out = String::new();
    out.push_str(&format!(
        "broker_ports = \"{{ {} }}\"\n\n",
        ruleset.broker_ports().render_pf_set()
    ));
    for rule in ruleset.rules() {
        match rule {
            PfRule::Allow(rule) => out.push_str(&format!(
                "pass in quick {}{} proto tcp from {} to {} port $broker_ports keep state\n",
                render_pf_scope(rule.interface()),
                rule.family().pf_name(),
                rule.source(),
                rule.destination(),
            )),
            PfRule::Deny(rule) => out.push_str(&format!(
                "block return in quick {} from {} to any label \"{}\"\n",
                rule.family().pf_name(),
                rule.source(),
                rule.label(),
            )),
            PfRule::InterfaceDeny(rule) => out.push_str(&format!(
                "block return in quick on {} {} all label \"{}\"\n",
                rule.interface(),
                rule.family().pf_name(),
                rule.label(),
            )),
        }
    }
    out
}

fn ipv4_mask(prefix: u8) -> u32 {
    if prefix == 0 {
        0
    } else {
        u32::MAX << (32 - prefix)
    }
}

fn ipv6_mask(prefix: u8) -> u128 {
    if prefix == 0 {
        0
    } else {
        u128::MAX << (128 - prefix)
    }
}

fn is_rfc1918_cidr(cidr: Ipv4Cidr) -> bool {
    [
        Ipv4Cidr {
            network: Ipv4Addr::new(10, 0, 0, 0),
            prefix: 8,
        },
        Ipv4Cidr {
            network: Ipv4Addr::new(172, 16, 0, 0),
            prefix: 12,
        },
        Ipv4Cidr {
            network: Ipv4Addr::new(192, 168, 0, 0),
            prefix: 16,
        },
    ]
    .into_iter()
    .any(|private| private.contains_subnet(cidr))
}

fn is_ula_cidr(cidr: Ipv6Cidr) -> bool {
    Ipv6Cidr {
        network: Ipv6Addr::from(0xfc00u128 << 112),
        prefix: 7,
    }
    .contains_subnet(cidr)
}

fn allocate_ipv4_agent_subnet(base: Ipv4Cidr, index: u16) -> Result<Ipv4Cidr, AgentVmConfigError> {
    if base.prefix > AGENT_IPV4_PREFIX {
        return Err(AgentVmConfigError::SubnetIndexOutOfRange {
            index,
            base_prefix: base.prefix,
        });
    }
    let capacity = 1u32 << (AGENT_IPV4_PREFIX - base.prefix);
    if u32::from(index) >= capacity {
        return Err(AgentVmConfigError::SubnetIndexOutOfRange {
            index,
            base_prefix: base.prefix,
        });
    }
    let raw = u32::from(base.network) + (u32::from(index) << (32 - AGENT_IPV4_PREFIX));
    Ipv4Cidr::new(Ipv4Addr::from(raw), AGENT_IPV4_PREFIX)
}

fn allocate_ipv6_agent_subnet(base: Ipv6Cidr, index: u16) -> Result<Ipv6Cidr, AgentVmConfigError> {
    if base.prefix > AGENT_IPV6_PREFIX {
        return Err(AgentVmConfigError::SubnetIndexOutOfRange {
            index,
            base_prefix: base.prefix,
        });
    }
    let capacity = 1u128 << (AGENT_IPV6_PREFIX - base.prefix);
    if u128::from(index) >= capacity {
        return Err(AgentVmConfigError::SubnetIndexOutOfRange {
            index,
            base_prefix: base.prefix,
        });
    }
    let raw = u128::from(base.network) + (u128::from(index) << (128 - AGENT_IPV6_PREFIX));
    Ipv6Cidr::new(Ipv6Addr::from(raw), AGENT_IPV6_PREFIX)
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;
    use uuid::Uuid;

    fn session_id() -> SessionId {
        SessionId::from_uuid(Uuid::from_u128(1))
    }

    fn sample_pool() -> AgentNetworkPool {
        AgentNetworkPool::new(
            Ipv4Cidr::new(Ipv4Addr::new(192, 168, 126, 0), 24).unwrap(),
            Ipv6Cidr::new("fd83:b6f2:e57:f536::".parse().unwrap(), 64).unwrap(),
        )
        .unwrap()
    }

    fn sample_ports() -> BrokerPorts {
        BrokerPorts::new([
            BrokerPort::new(18081).unwrap(),
            BrokerPort::new(18080).unwrap(),
            BrokerPort::new(18080).unwrap(),
        ])
        .unwrap()
    }

    fn arb_private_ipv4_base() -> impl Strategy<Value = Ipv4Cidr> {
        prop_oneof![
            arb_ipv4_base_in(Ipv4Addr::new(10, 0, 0, 0), 8, AGENT_IPV4_PREFIX),
            arb_ipv4_base_in(Ipv4Addr::new(172, 16, 0, 0), 12, AGENT_IPV4_PREFIX),
            arb_ipv4_base_in(Ipv4Addr::new(192, 168, 0, 0), 16, AGENT_IPV4_PREFIX),
        ]
    }

    fn arb_private_ipv4_base_with_multiple_agent_subnets() -> impl Strategy<Value = Ipv4Cidr> {
        prop_oneof![
            arb_ipv4_base_in(Ipv4Addr::new(10, 0, 0, 0), 8, AGENT_IPV4_PREFIX - 1),
            arb_ipv4_base_in(Ipv4Addr::new(172, 16, 0, 0), 12, AGENT_IPV4_PREFIX - 1),
            arb_ipv4_base_in(Ipv4Addr::new(192, 168, 0, 0), 16, AGENT_IPV4_PREFIX - 1),
        ]
    }

    fn arb_ipv4_base_in(
        range_base: Ipv4Addr,
        range_prefix: u8,
        max_prefix: u8,
    ) -> BoxedStrategy<Ipv4Cidr> {
        (range_prefix..=max_prefix)
            .prop_flat_map(move |prefix| {
                let slots = 1u32 << (prefix - range_prefix);
                (Just(prefix), 0u32..slots)
            })
            .prop_map(move |(prefix, slot)| {
                let raw = u32::from(range_base) + (slot << (32 - prefix));
                Ipv4Cidr::new(Ipv4Addr::from(raw), prefix).unwrap()
            })
            .boxed()
    }

    fn arb_ula_ipv6_base() -> impl Strategy<Value = Ipv6Cidr> {
        arb_ula_ipv6_base_up_to(AGENT_IPV6_PREFIX)
    }

    fn arb_ula_ipv6_base_with_multiple_agent_subnets() -> impl Strategy<Value = Ipv6Cidr> {
        arb_ula_ipv6_base_up_to(AGENT_IPV6_PREFIX - 1)
    }

    fn arb_ula_ipv6_base_up_to(max_prefix: u8) -> BoxedStrategy<Ipv6Cidr> {
        (7u8..=max_prefix)
            .prop_flat_map(|prefix| {
                let slots = 1u64 << (prefix - 7);
                (Just(prefix), 0u64..slots)
            })
            .prop_map(|(prefix, slot)| {
                let raw = (0xfc00u128 << 112) + (u128::from(slot) << (128 - prefix));
                Ipv6Cidr::new(Ipv6Addr::from(raw), prefix).unwrap()
            })
            .boxed()
    }

    fn arb_pool_and_index() -> impl Strategy<Value = (AgentNetworkPool, u16)> {
        (arb_private_ipv4_base(), arb_ula_ipv6_base()).prop_flat_map(|(ipv4, ipv6)| {
            let pool = AgentNetworkPool::new(ipv4, ipv6).unwrap();
            let capacity = pool_index_capacity(pool);
            arb_index_below(capacity).prop_map(move |index| (pool, index))
        })
    }

    fn arb_pool_and_distinct_indexes() -> impl Strategy<Value = (AgentNetworkPool, u16, u16)> {
        (
            arb_private_ipv4_base_with_multiple_agent_subnets(),
            arb_ula_ipv6_base_with_multiple_agent_subnets(),
        )
            .prop_flat_map(|(ipv4, ipv6)| {
                let pool = AgentNetworkPool::new(ipv4, ipv6).unwrap();
                let capacity = pool_index_capacity(pool);
                arb_index_below(capacity).prop_flat_map(move |left| {
                    let rest = capacity - 1;
                    arb_index_below(rest).prop_map(move |offset| {
                        let right = (u32::from(left) + 1 + u32::from(offset)) % capacity;
                        (pool, left, right as u16)
                    })
                })
            })
    }

    fn arb_pool_and_next_index() -> impl Strategy<Value = (AgentNetworkPool, u16)> {
        (
            arb_private_ipv4_base_with_multiple_agent_subnets(),
            arb_ula_ipv6_base_with_multiple_agent_subnets(),
        )
            .prop_flat_map(|(ipv4, ipv6)| {
                let pool = AgentNetworkPool::new(ipv4, ipv6).unwrap();
                let capacity = pool_index_capacity(pool);
                arb_index_below(capacity - 1).prop_map(move |index| (pool, index))
            })
    }

    fn arb_broker_ports() -> impl Strategy<Value = BrokerPorts> {
        prop::collection::vec(1024u16..=u16::MAX, 1..8).prop_map(|ports| {
            BrokerPorts::new(ports.into_iter().map(|port| BrokerPort::new(port).unwrap())).unwrap()
        })
    }

    fn arb_index_below(capacity: u32) -> BoxedStrategy<u16> {
        assert!((1..=65536).contains(&capacity));
        if capacity == 65536 {
            any::<u16>().boxed()
        } else {
            (0..capacity as u16).boxed()
        }
    }

    fn pool_index_capacity(pool: AgentNetworkPool) -> u32 {
        let ipv4_capacity = 1u32 << (AGENT_IPV4_PREFIX - pool.ipv4_base().prefix());
        let ipv6_capacity = 1u128 << (AGENT_IPV6_PREFIX - pool.ipv6_base().prefix());
        let bounded_ipv6_capacity = u32::try_from(ipv6_capacity).unwrap_or(65536);
        ipv4_capacity.min(bounded_ipv6_capacity).min(65536)
    }

    fn rendered_broker_ports(rendered: &str) -> Vec<u16> {
        let line = rendered
            .lines()
            .find(|line| line.starts_with("broker_ports = "))
            .expect("rendered PF rules should define broker_ports");
        let ports = line
            .strip_prefix("broker_ports = \"{ ")
            .and_then(|rest| rest.strip_suffix(" }\""))
            .expect("broker_ports macro should use the expected PF set syntax");
        ports
            .split(", ")
            .map(|port| port.parse().unwrap())
            .collect()
    }

    #[test]
    fn broker_ports_are_unprivileged_sorted_and_deduped() {
        assert!(matches!(
            BrokerPort::new(0),
            Err(AgentVmConfigError::BrokerPortZero)
        ));
        assert!(matches!(
            BrokerPort::new(1023),
            Err(AgentVmConfigError::PrivilegedBrokerPort(1023))
        ));
        let ports = sample_ports();
        assert_eq!(
            ports.as_slice().iter().map(|p| p.get()).collect::<Vec<_>>(),
            vec![18080, 18081],
        );
    }

    #[test]
    fn pool_rejects_public_ipv4_and_non_ula_ipv6() {
        assert!(matches!(
            AgentNetworkPool::new(
                Ipv4Cidr::new(Ipv4Addr::new(8, 8, 8, 0), 24).unwrap(),
                Ipv6Cidr::new("fd83:b6f2:e57:f536::".parse().unwrap(), 64).unwrap(),
            ),
            Err(AgentVmConfigError::NonPrivateIpv4Pool(_))
        ));
        assert!(matches!(
            AgentNetworkPool::new(
                Ipv4Cidr::new(Ipv4Addr::new(10, 0, 0, 0), 8).unwrap(),
                Ipv6Cidr::new("2001:db8::".parse().unwrap(), 32).unwrap(),
            ),
            Err(AgentVmConfigError::NonUlaIpv6Pool(_))
        ));
    }

    #[test]
    fn network_pool_allocates_expected_subnets() {
        let pool = AgentNetworkPool::new(
            Ipv4Cidr::new(Ipv4Addr::new(192, 168, 0, 0), 16).unwrap(),
            Ipv6Cidr::new("fd83:b6f2:e57::".parse().unwrap(), 48).unwrap(),
        )
        .unwrap();
        let first = pool.allocate(0).unwrap();
        let second = pool.allocate(1).unwrap();
        assert_eq!(first.ipv4().to_string(), "192.168.0.0/24");
        assert_eq!(first.ipv4_gateway(), Ipv4Addr::new(192, 168, 0, 1));
        assert_eq!(second.ipv4().to_string(), "192.168.1.0/24");
        assert_eq!(second.ipv4_gateway(), Ipv4Addr::new(192, 168, 1, 1));
        assert_eq!(first.ipv6().to_string(), "fd83:b6f2:e57::/64");
        assert_eq!(second.ipv6().to_string(), "fd83:b6f2:e57:1::/64");
    }

    #[test]
    fn agent_network_requires_container_session_prefixes() {
        assert!(matches!(
            AgentNetwork::new(
                Ipv4Cidr::new(Ipv4Addr::new(192, 168, 0, 0), 16).unwrap(),
                Ipv6Cidr::new("fd83:b6f2:e57:f536::".parse().unwrap(), 64).unwrap(),
            ),
            Err(AgentVmConfigError::AgentIpv4Prefix(16))
        ));
        assert!(matches!(
            AgentNetwork::new(
                Ipv4Cidr::new(Ipv4Addr::new(192, 168, 126, 0), 24).unwrap(),
                Ipv6Cidr::new("fd83:b6f2:e57::".parse().unwrap(), 48).unwrap(),
            ),
            Err(AgentVmConfigError::AgentIpv6Prefix(48))
        ));
    }

    #[test]
    fn network_pool_rejects_index_outside_base() {
        let pool = AgentNetworkPool::new(
            Ipv4Cidr::new(Ipv4Addr::new(10, 9, 8, 0), 24).unwrap(),
            Ipv6Cidr::new("fd83:b6f2:e57:f536::".parse().unwrap(), 64).unwrap(),
        )
        .unwrap();
        assert!(matches!(
            pool.allocate(1),
            Err(AgentVmConfigError::SubnetIndexOutOfRange { .. })
        ));
    }

    #[test]
    fn network_pool_claims_valid_session_subnets_inside_base() {
        let pool = AgentNetworkPool::new(
            Ipv4Cidr::new(Ipv4Addr::new(192, 168, 0, 0), 16).unwrap(),
            Ipv6Cidr::new("fd83:b6f2:e57::".parse().unwrap(), 48).unwrap(),
        )
        .unwrap();
        let allocated = pool.allocate(7).unwrap();
        let claimed = pool.claim(allocated.ipv4(), allocated.ipv6()).unwrap();
        assert_eq!(claimed, allocated);
    }

    #[test]
    fn network_pool_claim_rejects_subnets_outside_base() {
        let pool = AgentNetworkPool::new(
            Ipv4Cidr::new(Ipv4Addr::new(192, 168, 0, 0), 16).unwrap(),
            Ipv6Cidr::new("fd83:b6f2:e57::".parse().unwrap(), 48).unwrap(),
        )
        .unwrap();
        assert!(matches!(
            pool.claim(
                Ipv4Cidr::new(Ipv4Addr::new(10, 0, 0, 0), 24).unwrap(),
                Ipv6Cidr::new("fd83:b6f2:e57:1::".parse().unwrap(), 64).unwrap(),
            ),
            Err(AgentVmConfigError::AgentIpv4SubnetOutsidePool { .. })
        ));
        assert!(matches!(
            pool.claim(
                Ipv4Cidr::new(Ipv4Addr::new(192, 168, 1, 0), 24).unwrap(),
                Ipv6Cidr::new("fd83:b6f2:e58::".parse().unwrap(), 64).unwrap(),
            ),
            Err(AgentVmConfigError::AgentIpv6SubnetOutsidePool { .. })
        ));
    }

    #[test]
    fn network_pool_can_claim_ipv4_only_firewall_scope() {
        let pool = AgentNetworkPool::new(
            Ipv4Cidr::new(Ipv4Addr::new(192, 168, 0, 0), 16).unwrap(),
            Ipv6Cidr::new("fd83:b6f2:e57::".parse().unwrap(), 48).unwrap(),
        )
        .unwrap();
        let scope = pool
            .claim_firewall(
                Ipv4Cidr::new(Ipv4Addr::new(192, 168, 7, 0), 24).unwrap(),
                None,
            )
            .unwrap();
        assert_eq!(scope.ipv4().to_string(), "192.168.7.0/24");
        assert_eq!(scope.ipv6(), None);
    }

    #[test]
    fn broker_port_range_rejects_empty_or_privileged_ranges() {
        assert!(matches!(
            BrokerPortRange::new(65535, 65534),
            Err(AgentVmConfigError::EmptyBrokerPortRange {
                min: 65535,
                max: 65534,
            })
        ));
        assert!(matches!(
            BrokerPortRange::new(80, 65535),
            Err(AgentVmConfigError::PrivilegedBrokerPort(80))
        ));
    }

    #[test]
    fn broker_port_range_validates_all_broker_ports() {
        let range = BrokerPortRange::new(18080, 18081).unwrap();
        assert!(range.require_contains(&sample_ports()).is_ok());
        let err = BrokerPortRange::new(18081, 18081)
            .unwrap()
            .require_contains(&sample_ports())
            .unwrap_err();
        assert_eq!(
            err,
            AgentVmConfigError::BrokerPortOutsideRange {
                port: 18080,
                min: 18081,
                max: 18081,
            }
        );
    }

    #[test]
    fn session_pf_ruleset_is_structured_and_inspectable() {
        let network = sample_pool().allocate(0).unwrap();
        let ruleset = session_pf_ruleset(session_id(), network, &sample_ports());

        assert_eq!(
            ruleset.anchor().as_str(),
            "writ/session/00000000-0000-0000-0000-000000000001",
        );
        assert_eq!(
            ruleset
                .broker_ports()
                .as_slice()
                .iter()
                .map(|p| p.get())
                .collect::<Vec<_>>(),
            vec![18080, 18081],
        );
        let [
            PfRule::Allow(allow_v4),
            PfRule::Allow(allow_v6),
            PfRule::Deny(deny_v4),
            PfRule::Deny(deny_v6),
        ] = ruleset.rules()
        else {
            panic!("unexpected rules: {:?}", ruleset.rules());
        };
        assert_eq!(allow_v4.interface(), None);
        assert_eq!(allow_v4.source(), PfCidr::Inet(network.ipv4()));
        assert_eq!(allow_v4.destination(), PfHost::Inet(network.ipv4_gateway()),);
        assert_eq!(allow_v6.interface(), None);
        assert_eq!(allow_v6.source(), PfCidr::Inet6(network.ipv6()));
        assert_eq!(
            allow_v6.destination(),
            PfHost::Inet6(network.ipv6().first_host()),
        );
        assert_eq!(deny_v4.label(), "writ deny agent v4");
        assert_eq!(deny_v6.label(), "writ deny agent v6");
    }

    #[test]
    fn render_pf_renders_ruleset_body_without_anchor() {
        let network = sample_pool().allocate(0).unwrap();
        let ruleset = session_pf_ruleset(session_id(), network, &sample_ports());
        assert_eq!(
            render_pf(&ruleset),
            concat!(
                "broker_ports = \"{ 18080, 18081 }\"\n",
                "\n",
                "pass in quick inet proto tcp from 192.168.126.0/24 to 192.168.126.1 port $broker_ports keep state\n",
                "pass in quick inet6 proto tcp from fd83:b6f2:e57:f536::/64 to fd83:b6f2:e57:f536::1 port $broker_ports keep state\n",
                "block return in quick inet from 192.168.126.0/24 to any label \"writ deny agent v4\"\n",
                "block return in quick inet6 from fd83:b6f2:e57:f536::/64 to any label \"writ deny agent v6\"\n",
            ),
        );
    }

    #[test]
    fn render_pf_can_render_ipv4_only_firewall_scope() {
        let network = sample_pool().allocate(0).unwrap();
        let firewall_scope = AgentFirewallNetwork::new(network.ipv4(), None).unwrap();
        let ruleset =
            session_firewall_pf_ruleset(session_id(), firewall_scope, &sample_ports(), None);
        assert_eq!(ruleset.rules().len(), 2);
        assert_eq!(
            render_pf(&ruleset),
            concat!(
                "broker_ports = \"{ 18080, 18081 }\"\n",
                "\n",
                "pass in quick inet proto tcp from 192.168.126.0/24 to 192.168.126.1 port $broker_ports keep state\n",
                "block return in quick inet from 192.168.126.0/24 to any label \"writ deny agent v4\"\n",
            ),
        );
    }

    #[test]
    fn render_pf_renders_the_attached_anchor_per_interface() {
        let network = sample_pool().allocate(0).unwrap();
        let firewall_scope = AgentFirewallNetwork::new(network.ipv4(), None).unwrap();
        let interfaces = [
            PfInterface::new("bridge100").unwrap(),
            PfInterface::new("vmenet0").unwrap(),
        ];
        let ruleset = session_attached_pf_ruleset(
            session_id(),
            firewall_scope,
            &sample_ports(),
            None,
            &interfaces,
        )
        .unwrap();
        assert_eq!(ruleset.rules().len(), 6);
        assert_eq!(
            render_pf(&ruleset),
            concat!(
                "broker_ports = \"{ 18080, 18081 }\"\n",
                "\n",
                "pass in quick on bridge100 inet proto tcp from 192.168.126.0/24 to 192.168.126.1 port $broker_ports keep state\n",
                "block return in quick on bridge100 inet all label \"writ deny agent v4 iface\"\n",
                "block return in quick on bridge100 inet6 all label \"writ deny agent v6 iface\"\n",
                "pass in quick on vmenet0 inet proto tcp from 192.168.126.0/24 to 192.168.126.1 port $broker_ports keep state\n",
                "block return in quick on vmenet0 inet all label \"writ deny agent v4 iface\"\n",
                "block return in quick on vmenet0 inet6 all label \"writ deny agent v6 iface\"\n",
            ),
        );
    }

    #[test]
    fn the_attached_anchor_refuses_an_ipv6_scope_and_no_interfaces() {
        let network = sample_pool().allocate(0).unwrap();
        let interface = PfInterface::new("bridge100").unwrap();
        let dual_stack = AgentFirewallNetwork::new(network.ipv4(), Some(network.ipv6())).unwrap();
        assert_eq!(
            session_attached_pf_ruleset(
                session_id(),
                dual_stack,
                &sample_ports(),
                None,
                std::slice::from_ref(&interface),
            )
            .unwrap_err(),
            AgentVmConfigError::Ipv6DenyInterfaceWithIpv6Scope,
        );
        let ipv4_only = AgentFirewallNetwork::new(network.ipv4(), None).unwrap();
        assert_eq!(
            session_attached_pf_ruleset(session_id(), ipv4_only, &sample_ports(), None, &[])
                .unwrap_err(),
            AgentVmConfigError::NoSessionInterfaces,
        );
    }

    #[test]
    fn pf_interface_rejects_names_with_pf_metacharacters() {
        // A real interface name parses; anything carrying a pf.conf metacharacter,
        // an empty string, a digit-led token, or an over-long token is refused so
        // it can never be rendered into a rule.
        for good in ["bridge100", "vmenet0", "en0", "utun5", "awdl0"] {
            assert!(PfInterface::new(good).is_ok(), "{good} should parse");
        }
        for bad in [
            "",
            "0bridge",
            "br idge",
            "bridge100 all",
            "bridge\"",
            "bridge;rm",
            "bridge\n",
            "br{idge}",
            "verylonginterface0",
        ] {
            assert!(
                matches!(
                    PfInterface::new(bad),
                    Err(AgentVmConfigError::InvalidPfInterface(_))
                ),
                "{bad:?} should be rejected"
            );
        }
    }

    #[test]
    fn broker_host_override_retargets_the_allow_rule_to_the_broker_vm_ip() {
        let network = sample_pool().allocate(0).unwrap();
        let firewall_scope = AgentFirewallNetwork::new(network.ipv4(), None).unwrap();
        // The broker VM sits on the agent subnet (.5), not the gateway (.1).
        let broker_vm_ip = Ipv4Addr::new(192, 168, 126, 5);
        let rendered = render_pf(&session_firewall_pf_ruleset(
            session_id(),
            firewall_scope,
            &sample_ports(),
            Some(broker_vm_ip),
        ));
        // The `pass quick` allow targets the broker VM IP (and precedes the
        // subnet deny), so the agent reaches its broker VM...
        assert!(
            rendered.contains(
                "pass in quick inet proto tcp from 192.168.126.0/24 to 192.168.126.5 port $broker_ports"
            ),
            "{rendered}"
        );
        // ...while the gateway is no longer specially allowed (it falls under the
        // blanket deny).
        assert!(!rendered.contains("to 192.168.126.1 port"), "{rendered}");
    }

    proptest! {
        /// `Display` and `FromStr` are inverse on every valid CIDR of either
        /// family.
        #[test]
        fn ipv4_cidr_display_round_trips(raw in any::<u32>(), prefix in 0u8..=32) {
            let cidr = Ipv4Cidr::new(Ipv4Addr::from(raw & ipv4_mask(prefix)), prefix).unwrap();
            prop_assert_eq!(cidr.to_string().parse::<Ipv4Cidr>(), Ok(cidr));
        }

        #[test]
        fn ipv6_cidr_display_round_trips(raw in any::<u128>(), prefix in 0u8..=128) {
            let cidr = Ipv6Cidr::new(Ipv6Addr::from(raw & ipv6_mask(prefix)), prefix).unwrap();
            prop_assert_eq!(cidr.to_string().parse::<Ipv6Cidr>(), Ok(cidr));
        }

        /// Whatever the text, a parse names the first part that is wrong:
        /// no slash, then the address, then the prefix digits, then the
        /// shape rules `new` enforces. An accepted value re-parses to
        /// itself.
        #[test]
        fn ipv4_cidr_parse_names_the_first_fault(raw in "[0-9./+a-f:]{0,20}") {
            let expected = match raw.split_once('/') {
                None => Err(CidrParseError::MissingSlash),
                Some((addr, prefix)) => match (addr.parse::<Ipv4Addr>(), prefix.parse::<u8>()) {
                    (Err(e), _) => Err(CidrParseError::Address(e)),
                    (Ok(_), Err(e)) => Err(CidrParseError::Prefix(e)),
                    (Ok(addr), Ok(prefix)) => Ipv4Cidr::new(addr, prefix).map_err(CidrParseError::Shape),
                },
            };
            let parsed = raw.parse::<Ipv4Cidr>();
            prop_assert_eq!(&parsed, &expected);
            if let Ok(cidr) = parsed {
                prop_assert_eq!(cidr.to_string().parse::<Ipv4Cidr>(), Ok(cidr));
            }
        }

        #[test]
        fn ipv6_cidr_parse_names_the_first_fault(raw in "[0-9./+a-f:]{0,24}") {
            let expected = match raw.split_once('/') {
                None => Err(CidrParseError::MissingSlash),
                Some((addr, prefix)) => match (addr.parse::<Ipv6Addr>(), prefix.parse::<u8>()) {
                    (Err(e), _) => Err(CidrParseError::Address(e)),
                    (Ok(_), Err(e)) => Err(CidrParseError::Prefix(e)),
                    (Ok(addr), Ok(prefix)) => Ipv6Cidr::new(addr, prefix).map_err(CidrParseError::Shape),
                },
            };
            let parsed = raw.parse::<Ipv6Cidr>();
            prop_assert_eq!(&parsed, &expected);
            if let Ok(cidr) = parsed {
                prop_assert_eq!(cidr.to_string().parse::<Ipv6Cidr>(), Ok(cidr));
            }
        }
    }

    proptest! {
        /// The first host lies inside its subnet and is not the network
        /// address, in either family, for every prefix that leaves host bits.
        #[test]
        fn ipv4_first_host_is_inside_the_subnet(raw in any::<u32>(), prefix in 0u8..=30) {
            let cidr = Ipv4Cidr::new(Ipv4Addr::from(raw & ipv4_mask(prefix)), prefix).unwrap();
            let host = cidr.first_host();
            prop_assert!(cidr.contains_addr(host));
            prop_assert_ne!(host, cidr.network());
        }

        #[test]
        fn ipv6_first_host_is_inside_the_subnet(raw in any::<u128>(), prefix in 0u8..=126) {
            let cidr = Ipv6Cidr::new(Ipv6Addr::from(raw & ipv6_mask(prefix)), prefix).unwrap();
            let host = cidr.first_host();
            prop_assert!(cidr.contains_addr(host));
            prop_assert_ne!(host, cidr.network());
        }
    }

    proptest! {
        #[test]
        fn ipv4_constructor_rejects_any_host_bit(raw in any::<u32>(), prefix in 0u8..32) {
            let bad = (raw & ipv4_mask(prefix)) | 1;
            prop_assert!(
                matches!(
                    Ipv4Cidr::new(Ipv4Addr::from(bad), prefix),
                    Err(AgentVmConfigError::HostBitsSet { .. })
                ),
                "expected HostBitsSet for {bad:#010x}/{prefix}"
            );
        }

        #[test]
        fn ipv6_constructor_rejects_any_host_bit(raw in any::<u128>(), prefix in 0u8..128) {
            let bad = (raw & ipv6_mask(prefix)) | 1;
            prop_assert!(
                matches!(
                    Ipv6Cidr::new(Ipv6Addr::from(bad), prefix),
                    Err(AgentVmConfigError::HostBitsSet { .. })
                ),
                "expected HostBitsSet for {bad:#034x}/{prefix}"
            );
        }

        #[test]
        fn pf_interface_accepts_only_injection_safe_names(raw in ".{0,40}") {
            // Whatever the input, an accepted PfInterface is an injection-safe
            // token (letter-led, ASCII-alphanumeric, bounded) — so it can never
            // introduce a pf.conf metacharacter when rendered.
            if let Ok(iface) = PfInterface::new(raw.clone()) {
                let name = iface.as_str();
                prop_assert_eq!(name, raw.as_str());
                prop_assert!(!name.is_empty() && name.len() <= PfInterface::MAX_LEN);
                prop_assert!(name.chars().next().is_some_and(|c| c.is_ascii_alphabetic()));
                prop_assert!(name.chars().all(|c| c.is_ascii_alphanumeric()));
                // The rendered rules stay single, well-formed lines.
                let rendered = render_pf(&session_attached_pf_ruleset(
                    session_id(),
                    AgentFirewallNetwork::new(sample_pool().allocate(0).unwrap().ipv4(), None).unwrap(),
                    &sample_ports(),
                    None,
                    std::slice::from_ref(&iface),
                ).unwrap());
                let rule_lines: Vec<_> = rendered
                    .lines()
                    .filter(|l| l.contains(" on "))
                    .collect();
                prop_assert_eq!(rule_lines.len(), 3);
                prop_assert_eq!(
                    rule_lines[0],
                    format!("pass in quick on {name} inet proto tcp from 192.168.126.0/24 to 192.168.126.1 port $broker_ports keep state")
                );
                prop_assert_eq!(
                    rule_lines[1],
                    format!("block return in quick on {name} inet all label \"writ deny agent v4 iface\"")
                );
                prop_assert_eq!(
                    rule_lines[2],
                    format!("block return in quick on {name} inet6 all label \"writ deny agent v6 iface\"")
                );
            }
        }

        #[test]
        fn allocated_subnets_stay_inside_base((pool, index) in arb_pool_and_index()) {
            let network = pool.allocate(index).unwrap();
            prop_assert!(pool.ipv4_base().contains_subnet(network.ipv4()));
            prop_assert!(pool.ipv6_base().contains_subnet(network.ipv6()));
            prop_assert!(network.ipv4().contains_addr(network.ipv4_gateway()));
        }

        #[test]
        fn different_indexes_allocate_different_subnets((pool, left, right) in arb_pool_and_distinct_indexes()) {
            let left = pool.allocate(left).unwrap();
            let right = pool.allocate(right).unwrap();
            prop_assert_ne!(left.ipv4(), right.ipv4());
            prop_assert_ne!(left.ipv6(), right.ipv6());
        }

        #[test]
        fn ipv4_allocation_stride_is_one_slash_24((pool, index) in arb_pool_and_next_index()) {
            let left = pool.allocate(index).unwrap();
            let right = pool.allocate(index + 1).unwrap();
            prop_assert_eq!(u32::from(right.ipv4().network()) - u32::from(left.ipv4().network()), 256);
        }

        #[test]
        fn rendered_ports_are_sorted_deduped_and_defined_once(ports in arb_broker_ports()) {
            let network = sample_pool().allocate(0).unwrap();
            let ruleset = session_pf_ruleset(session_id(), network, &ports);
            let rendered = render_pf(&ruleset);

            let expected_ports = ports.as_slice().iter().map(|port| port.get()).collect::<Vec<_>>();
            prop_assert_eq!(rendered_broker_ports(&rendered), expected_ports);
            prop_assert_eq!(rendered.lines().filter(|line| line.starts_with("broker_ports = ")).count(), 1);
            prop_assert!(rendered.contains("port $broker_ports"));
        }

        #[test]
        fn rendered_allow_rules_pin_destination_to_subnet_gateway(
            (pool, index) in arb_pool_and_index(),
        ) {
            let network = pool.allocate(index).unwrap();
            let ruleset = session_pf_ruleset(session_id(), network, &sample_ports());
            let rendered = render_pf(&ruleset);
            let v6_gateway = network.ipv6().first_host();
            let v4_clause = format!(
                "from {} to {} port $broker_ports",
                network.ipv4(),
                network.ipv4_gateway(),
            );
            let v6_clause = format!(
                "from {} to {} port $broker_ports",
                network.ipv6(),
                v6_gateway,
            );

            for line in rendered.lines() {
                if line.starts_with("pass in quick") {
                    prop_assert!(
                        !line.contains(" to any "),
                        "allow rule must pin destination, got: {line}",
                    );
                }
            }

            prop_assert!(
                rendered.contains(&v4_clause),
                "expected rendered rules to contain {v4_clause:?}",
            );
            prop_assert!(
                rendered.contains(&v6_clause),
                "expected rendered rules to contain {v6_clause:?}",
            );
        }

        #[test]
        fn pool_claim_accepts_every_allocated_subnet((pool, index) in arb_pool_and_index()) {
            let network = pool.allocate(index).unwrap();
            prop_assert_eq!(pool.claim(network.ipv4(), network.ipv6()).unwrap(), network);
        }

        #[test]
        fn pool_claim_firewall_accepts_every_allocated_ipv4_without_ipv6((pool, index) in arb_pool_and_index()) {
            let network = pool.allocate(index).unwrap();
            let claimed = pool.claim_firewall(network.ipv4(), None).unwrap();
            prop_assert_eq!(claimed.ipv4(), network.ipv4());
            prop_assert_eq!(claimed.ipv6(), None);
        }

        #[test]
        fn broker_port_range_contains_exactly_ports_between_bounds(
            left in 1024u16..=u16::MAX,
            right in 1024u16..=u16::MAX,
            port in 1024u16..=u16::MAX,
        ) {
            let min = left.min(right);
            let max = left.max(right);
            let range = BrokerPortRange::new(min, max).unwrap();
            let port = BrokerPort::new(port).unwrap();
            prop_assert_eq!(range.contains(port), min <= port.get() && port.get() <= max);
        }
    }
}
