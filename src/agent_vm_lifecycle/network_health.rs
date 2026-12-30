//! Detect when a running VM loses the network path to its broker.
//!
//! For example, the host’s vmnet bridge can disappear after sleep even though
//! `container network inspect` still reports a running network.
//! [`evaluate_host_path`] checks whether the gateway address is still present
//! on the host. This avoids relying on an untrusted guest. If the address
//! remains in place but the bridge stops forwarding traffic, this check
//! cannot detect the failure.

use std::net::Ipv4Addr;

/// How many consecutive failed checks it takes to report the broker as
/// unreachable. Ignore checks that could not read the host’s interfaces.
pub const NETWORK_HEALTH_FAILURE_THRESHOLD: u32 = 3;

// The wire/data type lives in writ-core (shared by the daemon, CLI, protocol,
// and audit log); this module owns the host-side debounced tracker that
// produces it. Re-exported so `agent_vm_lifecycle::NetworkHealth` is unchanged.
pub use crate::core::NetworkHealth;

/// The result of one check on the host.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum ProbeObservation {
    /// The gateway address is present on a usable host interface.
    Reachable,
    /// No usable host interface has the gateway address.
    Unreachable,
    /// The host could not list its interfaces. Leave the session’s health and
    /// failure count unchanged.
    Indeterminate,
}

impl ProbeObservation {
    /// Every observation, for tests that range over all of them.
    pub const ALL: [Self; 3] = [Self::Reachable, Self::Unreachable, Self::Indeterminate];
}

/// One IPv4 address on a host interface.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct HostIface {
    pub name: String,
    pub addr: Ipv4Addr,
    pub up: bool,
    pub loopback: bool,
}

/// Check whether an active host interface other than loopback has the
/// broker’s gateway address.
pub fn evaluate_host_path(ifaces: &[HostIface], gateway: Ipv4Addr) -> ProbeObservation {
    let present = ifaces
        .iter()
        .any(|i| !i.loopback && i.up && i.addr == gateway);
    if present {
        ProbeObservation::Reachable
    } else {
        ProbeObservation::Unreachable
    }
}

/// A change in a session's debounced [`NetworkHealth`].
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct HealthTransition {
    pub from: NetworkHealth,
    pub to: NetworkHealth,
}

impl HealthTransition {
    /// The auditable edge: the session just became unreachable.
    pub fn is_islanding(self) -> bool {
        self.to == NetworkHealth::Unreachable
    }
}

/// Track one session’s connection to the broker. Report it as unreachable
/// after [`NETWORK_HEALTH_FAILURE_THRESHOLD`] failed checks. A successful
/// check resets the count. An inconclusive one leaves it unchanged.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ProbeDebounce {
    health: NetworkHealth,
    consecutive_failures: u32,
}

impl Default for ProbeDebounce {
    fn default() -> Self {
        Self {
            health: NetworkHealth::Unknown,
            consecutive_failures: 0,
        }
    }
}

impl ProbeDebounce {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn health(&self) -> NetworkHealth {
        self.health
    }

    pub fn consecutive_failures(&self) -> u32 {
        self.consecutive_failures
    }

    /// Record one check and return a transition only if the session’s
    /// reported health changed.
    pub fn observe(&mut self, observation: ProbeObservation) -> Option<HealthTransition> {
        let from = self.health;
        match observation {
            ProbeObservation::Reachable => {
                self.consecutive_failures = 0;
                self.health = NetworkHealth::Reachable;
            }
            ProbeObservation::Unreachable => {
                self.consecutive_failures = self.consecutive_failures.saturating_add(1);
                if self.consecutive_failures >= NETWORK_HEALTH_FAILURE_THRESHOLD {
                    self.health = NetworkHealth::Unreachable;
                }
            }
            ProbeObservation::Indeterminate => {}
        }
        (self.health != from).then_some(HealthTransition {
            from,
            to: self.health,
        })
    }
}

/// List the host’s IPv4 interfaces. If the lookup fails, report
/// [`ProbeObservation::Indeterminate`] so a missing observation leaves the
/// session’s health unchanged.
#[cfg(unix)]
pub fn host_interfaces() -> std::io::Result<Vec<HostIface>> {
    use std::ffi::CStr;

    let mut head: *mut libc::ifaddrs = std::ptr::null_mut();
    // SAFETY: `getifaddrs` writes a freshly-allocated list head into `head` on
    // success (rc 0) and leaves it untouched on failure.
    if unsafe { libc::getifaddrs(&mut head) } != 0 {
        return Err(std::io::Error::last_os_error());
    }

    // Free the list on every return path, including a panic in the loop.
    struct FreeOnDrop(*mut libc::ifaddrs);
    impl Drop for FreeOnDrop {
        fn drop(&mut self) {
            // SAFETY: `self.0` is the head returned by a successful `getifaddrs`
            // and is freed exactly once.
            unsafe { libc::freeifaddrs(self.0) };
        }
    }
    let _guard = FreeOnDrop(head);

    let mut out = Vec::new();
    let mut cur = head;
    while !cur.is_null() {
        // SAFETY: `cur` is non-null and points to a valid node in the list.
        let entry = unsafe { &*cur };
        cur = entry.ifa_next;

        if entry.ifa_addr.is_null() {
            continue;
        }
        // SAFETY: `ifa_addr` is non-null; reading the family tag is valid for
        // any sockaddr.
        let family = unsafe { (*entry.ifa_addr).sa_family };
        if i32::from(family) != libc::AF_INET {
            continue;
        }
        // SAFETY: family is AF_INET, so `ifa_addr` points to a `sockaddr_in`.
        let sin = unsafe { &*(entry.ifa_addr as *const libc::sockaddr_in) };
        // `s_addr` is in network byte order; its in-memory bytes are the octets
        // in order, so `to_ne_bytes` yields them endian-independently.
        let addr = Ipv4Addr::from(sin.sin_addr.s_addr.to_ne_bytes());

        let name = if entry.ifa_name.is_null() {
            String::new()
        } else {
            // SAFETY: when non-null, `ifa_name` is a NUL-terminated C string.
            unsafe { CStr::from_ptr(entry.ifa_name) }
                .to_string_lossy()
                .into_owned()
        };

        let flags = entry.ifa_flags as i32;
        out.push(HostIface {
            name,
            addr,
            up: flags & libc::IFF_UP != 0,
            loopback: flags & libc::IFF_LOOPBACK != 0,
        });
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    fn iface(name: &str, addr: [u8; 4], up: bool, loopback: bool) -> HostIface {
        HostIface {
            name: name.to_string(),
            addr: Ipv4Addr::from(addr),
            up,
            loopback,
        }
    }

    const GW: Ipv4Addr = Ipv4Addr::new(192, 168, 252, 1);

    #[test]
    fn evaluate_reachable_when_gateway_bound_to_up_iface() {
        let ifaces = vec![
            iface("lo0", [127, 0, 0, 1], true, true),
            iface("vmenet0", [192, 168, 252, 1], true, false),
        ];
        assert_eq!(evaluate_host_path(&ifaces, GW), ProbeObservation::Reachable);
    }

    #[test]
    fn evaluate_unreachable_when_gateway_absent() {
        // The observed failure: gateway alias gone from every interface.
        let ifaces = vec![
            iface("lo0", [127, 0, 0, 1], true, true),
            iface("en0", [192, 168, 8, 180], true, false),
        ];
        assert_eq!(
            evaluate_host_path(&ifaces, GW),
            ProbeObservation::Unreachable
        );
    }

    #[test]
    fn evaluate_unreachable_when_gateway_only_on_down_or_loopback_iface() {
        let down = vec![iface("vmenet0", [192, 168, 252, 1], false, false)];
        assert_eq!(evaluate_host_path(&down, GW), ProbeObservation::Unreachable);
        let loopback_only = vec![iface("lo0", [192, 168, 252, 1], true, true)];
        assert_eq!(
            evaluate_host_path(&loopback_only, GW),
            ProbeObservation::Unreachable
        );
    }

    #[test]
    fn evaluate_empty_snapshot_is_unreachable() {
        assert_eq!(evaluate_host_path(&[], GW), ProbeObservation::Unreachable);
    }

    fn obs() -> impl Strategy<Value = ProbeObservation> {
        prop::sample::select(ProbeObservation::ALL.to_vec())
    }

    proptest! {
        // A single Reachable always wins: health Reachable, counter cleared.
        #[test]
        fn reachable_resets(seq in proptest::collection::vec(obs(), 0..40)) {
            let mut d = ProbeDebounce::new();
            for o in seq {
                d.observe(o);
            }
            d.observe(ProbeObservation::Reachable);
            prop_assert_eq!(d.health(), NetworkHealth::Reachable);
            prop_assert_eq!(d.consecutive_failures(), 0);
        }

        // It takes exactly THRESHOLD consecutive Unreachable from a fresh
        // tracker to declare Unreachable — not one fewer.
        #[test]
        fn threshold_is_exact(n in 0u32..NETWORK_HEALTH_FAILURE_THRESHOLD) {
            let mut d = ProbeDebounce::new();
            for _ in 0..n {
                d.observe(ProbeObservation::Unreachable);
            }
            prop_assert_ne!(d.health(), NetworkHealth::Unreachable);
            // The remaining failures up to the threshold flip it.
            for _ in n..NETWORK_HEALTH_FAILURE_THRESHOLD {
                d.observe(ProbeObservation::Unreachable);
            }
            prop_assert_eq!(d.health(), NetworkHealth::Unreachable);
        }

        // Indeterminate is a pure no-op: folding a sequence yields the same
        // health and counter as folding it with all Indeterminates removed.
        #[test]
        fn indeterminate_is_noop(seq in proptest::collection::vec(obs(), 0..40)) {
            let mut with = ProbeDebounce::new();
            for o in &seq {
                with.observe(*o);
            }
            let mut without = ProbeDebounce::new();
            for o in seq.iter().filter(|o| **o != ProbeObservation::Indeterminate) {
                without.observe(*o);
            }
            prop_assert_eq!(with, without);
        }

        // At most one islanding transition can occur without an intervening
        // recovery (a transition whose `to` is not Unreachable).
        #[test]
        fn no_double_islanding_without_recovery(seq in proptest::collection::vec(obs(), 0..60)) {
            let mut d = ProbeDebounce::new();
            let mut islanded = false;
            for o in seq {
                if let Some(t) = d.observe(o) {
                    if t.is_islanding() {
                        prop_assert!(!islanded, "two islanding transitions without recovery");
                        islanded = true;
                    } else {
                        islanded = false;
                    }
                }
            }
        }

        // `observe` only ever reports a transition when the health value
        // actually changed.
        #[test]
        fn transition_iff_health_changed(seq in proptest::collection::vec(obs(), 0..40)) {
            let mut d = ProbeDebounce::new();
            for o in seq {
                let before = d.health();
                let t = d.observe(o);
                let after = d.health();
                prop_assert_eq!(t.is_some(), before != after);
                if let Some(t) = t {
                    prop_assert_eq!(t.from, before);
                    prop_assert_eq!(t.to, after);
                }
            }
        }
    }

    // The FFI edge: loopback is always present and up on a sane host, and the
    // pure core agrees that 127.0.0.1 is "reachable" against that real snapshot.
    #[cfg(unix)]
    #[test]
    fn host_interfaces_reports_loopback() {
        let ifaces = host_interfaces().expect("getifaddrs should succeed");
        let lo = ifaces
            .iter()
            .find(|i| i.addr == Ipv4Addr::LOCALHOST)
            .expect("loopback 127.0.0.1 should be present");
        assert!(lo.up, "loopback should be up");
        assert!(lo.loopback, "loopback should carry IFF_LOOPBACK");
        assert_eq!(
            evaluate_host_path(&ifaces, Ipv4Addr::new(203, 0, 113, 1)),
            ProbeObservation::Unreachable,
            "an unbound TEST-NET-3 gateway must read as unreachable"
        );
    }
}
