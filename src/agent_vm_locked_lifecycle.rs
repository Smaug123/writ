//! Track startup of a locked agent VM. [`LockedPhase`] tells you how far
//! startup got. [`LockedLifecycle`] stores that phase and the observations
//! made on the way, such as the interfaces the firewall protects.
//!
//! To start a session, begin with [`Claimed`] and advance through the startup
//! steps in order. The host must install the final firewall and read the
//! initializer’s readiness record before it can attempt to release the
//! workload.
//!
//! A crash can happen between sending the signal and recording its success.
//! Treat [`LockedPhase::ReleaseAttempted`] as a possibly running workload
//! during recovery.

use crate::agent_vm_firewall::PfInstallPhase;
use crate::core::PfInterface;

/// Signal sent to PID 1 to let it run the workload. The initializer blocks
/// the signal until it is ready to receive it.
pub const LOCKED_RELEASE_SIGNAL: &str = "USR1";

/// The last recorded step of startup. Phases are ordered from the initial
/// claim to release.
#[derive(Copy, Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum LockedPhase {
    /// The session ID and subnet have been reserved.
    Claimed,
    /// The host checked the network and installed the initial firewall rules.
    /// The bridge appears only once the VM starts.
    NetworkValidated,
    /// The VM is running its initializer.
    AgentVmStarted,
    /// The host installed the rules on the bridge and its members, checked
    /// the rules and confirmed that the interfaces still match.
    FinalFirewallInstalled,
    /// The initializer reported that it dropped its capabilities and switched
    /// to the unprivileged user.
    GuestSecurityLocked,
    /// The host recorded its intention to signal the guest. The signal may
    /// already have been delivered.
    ReleaseAttempted,
    /// The release signal was sent and reported success.
    WorkloadReleased,
}

impl LockedPhase {
    /// Every phase, in order.
    pub const ALL: [Self; 7] = [
        Self::Claimed,
        Self::NetworkValidated,
        Self::AgentVmStarted,
        Self::FinalFirewallInstalled,
        Self::GuestSecurityLocked,
        Self::ReleaseAttempted,
        Self::WorkloadReleased,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Claimed => "claimed",
            Self::NetworkValidated => "network_validated",
            Self::AgentVmStarted => "agent_vm_started",
            Self::FinalFirewallInstalled => "final_firewall_installed",
            Self::GuestSecurityLocked => "guest_security_locked",
            Self::ReleaseAttempted => "release_attempted",
            Self::WorkloadReleased => "workload_released",
        }
    }

    /// Parse the spelling [`Self::as_str`] writes, and nothing else.
    pub fn parse(text: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|phase| phase.as_str() == text)
    }

    /// Whether the workload might be running. This is true from
    /// [`Self::ReleaseAttempted`] onwards, even if the host never recorded a
    /// successful signal.
    pub fn workload_may_be_running(self) -> bool {
        self >= Self::ReleaseAttempted
    }
}

impl std::fmt::Display for LockedPhase {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Interfaces covered by the session’s PF rules and the last installation
/// step the helper completed. A complete install reaches
/// [`PfInstallPhase::Reresolve`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FirewallFacts {
    interfaces: Vec<PfInterface>,
    install_phase: PfInstallPhase,
}

/// The final firewall must protect at least one interface.
#[derive(Copy, Clone, Debug, Eq, PartialEq, thiserror::Error)]
#[error("the final firewall is scoped to at least one interface")]
pub struct NoInterfacesError;

impl FirewallFacts {
    /// Record the interfaces and the last completed step. An empty list of
    /// interfaces is an error.
    pub fn new(
        interfaces: Vec<PfInterface>,
        install_phase: PfInstallPhase,
    ) -> Result<Self, NoInterfacesError> {
        if interfaces.is_empty() {
            return Err(NoInterfacesError);
        }
        Ok(Self {
            interfaces,
            install_phase,
        })
    }

    /// The interfaces covered by the final rules.
    pub fn interfaces(&self) -> &[PfInterface] {
        &self.interfaces
    }

    /// The last step the firewall helper completed.
    pub fn install_phase(&self) -> PfInstallPhase {
        self.install_phase
    }
}

/// The isolation ABI version reported by the running initializer in its
/// `security-ready` message. The host checks the image label separately
/// before launch.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct GuestFacts {
    isolation_abi: u32,
}

impl GuestFacts {
    pub fn new(isolation_abi: u32) -> Self {
        Self { isolation_abi }
    }

    pub fn isolation_abi(self) -> u32 {
        self.isolation_abi
    }
}

/// The startup phase and observations stored for one locked session.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum LockedLifecycle {
    Claimed,
    NetworkValidated,
    AgentVmStarted,
    FinalFirewallInstalled(FirewallFacts),
    GuestSecurityLocked(FirewallFacts, GuestFacts),
    ReleaseAttempted(FirewallFacts, GuestFacts),
    WorkloadReleased(FirewallFacts, GuestFacts),
}

impl LockedLifecycle {
    pub fn phase(&self) -> LockedPhase {
        match self {
            Self::Claimed => LockedPhase::Claimed,
            Self::NetworkValidated => LockedPhase::NetworkValidated,
            Self::AgentVmStarted => LockedPhase::AgentVmStarted,
            Self::FinalFirewallInstalled(_) => LockedPhase::FinalFirewallInstalled,
            Self::GuestSecurityLocked(_, _) => LockedPhase::GuestSecurityLocked,
            Self::ReleaseAttempted(_, _) => LockedPhase::ReleaseAttempted,
            Self::WorkloadReleased(_, _) => LockedPhase::WorkloadReleased,
        }
    }

    /// The firewall facts, for the phases that have them.
    pub fn firewall(&self) -> Option<&FirewallFacts> {
        match self {
            Self::Claimed | Self::NetworkValidated | Self::AgentVmStarted => None,
            Self::FinalFirewallInstalled(firewall)
            | Self::GuestSecurityLocked(firewall, _)
            | Self::ReleaseAttempted(firewall, _)
            | Self::WorkloadReleased(firewall, _) => Some(firewall),
        }
    }

    /// Reconstruct the required preceding snapshot, including all
    /// observations already known at that point. Returns `None` at the first
    /// phase. Comparing this with the stored record detects skipped steps and
    /// changes to earlier observations.
    pub fn previous(&self) -> Option<LockedLifecycle> {
        match self {
            Self::Claimed => None,
            Self::NetworkValidated => Some(Self::Claimed),
            Self::AgentVmStarted => Some(Self::NetworkValidated),
            Self::FinalFirewallInstalled(_) => Some(Self::AgentVmStarted),
            Self::GuestSecurityLocked(firewall, _) => {
                Some(Self::FinalFirewallInstalled(firewall.clone()))
            }
            Self::ReleaseAttempted(firewall, guest) => {
                Some(Self::GuestSecurityLocked(firewall.clone(), *guest))
            }
            Self::WorkloadReleased(firewall, guest) => {
                Some(Self::ReleaseAttempted(firewall.clone(), *guest))
            }
        }
    }

    /// The guest facts, for the phases that have them.
    pub fn guest(&self) -> Option<GuestFacts> {
        match self {
            Self::Claimed
            | Self::NetworkValidated
            | Self::AgentVmStarted
            | Self::FinalFirewallInstalled(_) => None,
            Self::GuestSecurityLocked(_, guest)
            | Self::ReleaseAttempted(_, guest)
            | Self::WorkloadReleased(_, guest) => Some(*guest),
        }
    }
}

// Each step consumes the previous one. Keep the fields private so a caller
// can’t skip a required check.

/// The session ID and subnet are reserved. Start here to advance a session
/// through the locked startup sequence.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Claimed(());

/// The network is validated and the initial firewall rules are in place.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NetworkValidated(());

/// The agent VM is running its initializer.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AgentVmStarted(());

/// The host installed and checked the rules on the VM’s interfaces.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FinalFirewallInstalled(FirewallFacts);

/// The guest published its `security-ready` record.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GuestSecurityLocked(FirewallFacts, GuestFacts);

/// The host intends to release the workload. Persist this step before sending
/// a signal.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ReleaseAttempted(FirewallFacts, GuestFacts);

/// The release signal was sent and reported success.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct WorkloadReleased(FirewallFacts, GuestFacts);

impl Claimed {
    /// Begin a locked session's start.
    pub fn new() -> Self {
        Self(())
    }

    /// The network was created, inspected and validated, and the bootstrap
    /// anchor is loaded.
    pub fn network_validated(self) -> NetworkValidated {
        NetworkValidated(())
    }

    pub fn lifecycle(&self) -> LockedLifecycle {
        LockedLifecycle::Claimed
    }
}

impl Default for Claimed {
    fn default() -> Self {
        Self::new()
    }
}

impl NetworkValidated {
    /// The agent VM was started and its initializer is holding for release.
    pub fn agent_vm_started(self) -> AgentVmStarted {
        AgentVmStarted(())
    }

    pub fn lifecycle(&self) -> LockedLifecycle {
        LockedLifecycle::NetworkValidated
    }
}

impl AgentVmStarted {
    /// Record the helper’s report after replacing the initial rules with
    /// rules for the VM’s interfaces.
    pub fn final_firewall_installed(self, firewall: FirewallFacts) -> FinalFirewallInstalled {
        FinalFirewallInstalled(firewall)
    }

    pub fn lifecycle(&self) -> LockedLifecycle {
        LockedLifecycle::AgentVmStarted
    }
}

impl FinalFirewallInstalled {
    /// The guest initializer's `security-ready` record was read from the
    /// host's own bounded `container logs` channel.
    pub fn guest_security_locked(self, guest: GuestFacts) -> GuestSecurityLocked {
        GuestSecurityLocked(self.0, guest)
    }

    pub fn firewall(&self) -> &FirewallFacts {
        &self.0
    }

    pub fn lifecycle(&self) -> LockedLifecycle {
        LockedLifecycle::FinalFirewallInstalled(self.0.clone())
    }
}

impl GuestSecurityLocked {
    /// Declare the intent to release the guest. This step alone sends no
    /// signal. The state store must first record the attempt.
    pub fn release_attempted(self) -> ReleaseAttempted {
        ReleaseAttempted(self.0, self.1)
    }

    pub fn firewall(&self) -> &FirewallFacts {
        &self.0
    }

    pub fn guest(&self) -> GuestFacts {
        self.1
    }

    pub fn lifecycle(&self) -> LockedLifecycle {
        LockedLifecycle::GuestSecurityLocked(self.0.clone(), self.1)
    }
}

impl ReleaseAttempted {
    /// The signal was sent and reported success.
    pub fn workload_released(self) -> WorkloadReleased {
        WorkloadReleased(self.0, self.1)
    }

    pub fn firewall(&self) -> &FirewallFacts {
        &self.0
    }

    pub fn guest(&self) -> GuestFacts {
        self.1
    }

    pub fn lifecycle(&self) -> LockedLifecycle {
        LockedLifecycle::ReleaseAttempted(self.0.clone(), self.1)
    }
}

impl WorkloadReleased {
    pub fn firewall(&self) -> &FirewallFacts {
        &self.0
    }

    pub fn guest(&self) -> GuestFacts {
        self.1
    }

    pub fn lifecycle(&self) -> LockedLifecycle {
        LockedLifecycle::WorkloadReleased(self.0.clone(), self.1)
    }
}

#[cfg(test)]
mod tests;
