//! Check whether the host’s firewall counters and listener logs match the
//! expected isolation for an agent VM.
//!
//! Use [`grade_deny_window`] to count packets blocked between two
//! observations. A rule missing from both observations could look like a
//! count of zero, so even when you expect no traffic, the rule must be
//! present.
//!
//! [`listener`] checks the host’s access log. [`guest`] checks the guest’s
//! account of the same test. Guest answers can make the result inconclusive,
//! but the host’s observations must establish success.

pub mod guest;
pub mod listener;

use writ_core::core::{
    IPV4_IFACE_DENY_LABEL, IPV6_IFACE_DENY_LABEL, PfCounterDeltaError, PfCounterSnapshot,
};

/// Which address family to check. A packet may be counted on the bridge or on
/// one of its member interfaces, so the check includes all their matching
/// rules.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum DeniedFamily {
    Ipv4,
    Ipv6,
}

impl DeniedFamily {
    /// The label PF uses for rules that block this family on a particular
    /// interface.
    pub fn label(self) -> &'static str {
        match self {
            Self::Ipv4 => IPV4_IFACE_DENY_LABEL,
            Self::Ipv6 => IPV6_IFACE_DENY_LABEL,
        }
    }
}

/// How many additional packets the firewall should have blocked during the
/// test.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum DenyExpectation {
    /// At least this many packets must have been blocked.
    RoseByAtLeast(u64),
    /// No new packets should have been counted.
    Unmoved,
}

/// The change in blocked packet counts for one address family.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct DenyReading {
    /// Total increase across all matching rules.
    pub packets: u64,
    /// Number of interface rules included in the total.
    pub rules: usize,
}

/// Why the observed counters don’t establish the expected result.
#[derive(Clone, Debug, Eq, PartialEq, thiserror::Error)]
pub enum DenyRefusal {
    /// The rules changed or a counter went backwards between readings.
    #[error("the two counter readings are not of one loaded anchor: {0}")]
    NotOneAnchor(#[from] PfCounterDeltaError),
    /// No rule for this family was tied to an interface.
    #[error(
        "the anchor has no interface-scoped {family:?} deny to count ({label:?}); a window with \
         no such rule counts nothing, which is indistinguishable from a guest that sent nothing"
    )]
    NoSuchDeny {
        family: DeniedFamily,
        label: &'static str,
    },
    /// The count didn’t match the expectation.
    #[error("the {family:?} denies counted {observed:?} across the window, expected {expected:?}")]
    Unmet {
        family: DeniedFamily,
        expected: DenyExpectation,
        observed: DenyReading,
    },
}

/// Compare two readings of one session’s PF anchor. Return the increase in
/// packets blocked for `family` if it matches `expected`. Refuse readings
/// with different sets of rules or decreasing counters.
pub fn grade_deny_window(
    before: &PfCounterSnapshot,
    after: &PfCounterSnapshot,
    family: DeniedFamily,
    expected: DenyExpectation,
) -> Result<DenyReading, DenyRefusal> {
    let delta = before.delta(after)?;
    let label = family.label();
    let mut observed = DenyReading {
        packets: 0,
        rules: 0,
    };
    for (key, counters) in delta.iter() {
        // Both halves of the key, because either alone admits a rule this
        // window is not about. The label alone would count a rule scoped to
        // no interface — which the wire format allows even though the helper
        // never files one that way — and a document carrying only that would
        // then satisfy `Unmoved` with no interface deny in it at all.
        if key.label() != label || key.interface().is_none() {
            continue;
        }
        observed.packets = observed.packets.saturating_add(counters.packets);
        observed.rules += 1;
    }
    if observed.rules == 0 {
        return Err(DenyRefusal::NoSuchDeny { family, label });
    }
    let met = match expected {
        DenyExpectation::RoseByAtLeast(least) => observed.packets >= least,
        DenyExpectation::Unmoved => observed.packets == 0,
    };
    if met {
        Ok(observed)
    } else {
        Err(DenyRefusal::Unmet {
            family,
            expected,
            observed,
        })
    }
}

#[cfg(test)]
mod tests;
