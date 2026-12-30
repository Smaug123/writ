//! Plan and simulate the steps PID 1 takes before it waits for the host.
//!
//! The order matters. For example, changing the user ID from root to the
//! workload’s ID discards `CAP_SETGID`. A later attempt to clear supplementary
//! groups would then fail. Use [`simulate`] to check a plan against these rules
//! without running the Linux initializer.
//!
//! ```
//! use writ_guest_init::handoff::{InterfaceName, handoff_plan, simulate};
//!
//! let interfaces = [InterfaceName::new("lo")?, InterfaceName::new("eth0")?];
//! let mut plan = handoff_plan(&interfaces);
//! simulate(&plan, &interfaces)?;
//!
//! // A plan must finish by checking that PID 1 has given up its privileges.
//! plan.pop();
//! assert!(simulate(&plan, &interfaces).is_err());
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```

use std::collections::BTreeSet;

use crate::capability_argv::TemporaryCapability;
use crate::{LOCKED_GID, LOCKED_UID};

/// A guest network interface name suitable for use in
/// `/proc/sys/net/ipv6/conf/<name>/`.
#[derive(Clone, Debug, Eq, PartialEq, Hash, PartialOrd, Ord)]
pub struct InterfaceName(String);

/// Why a string is not an interface name.
#[derive(Clone, Debug, Eq, PartialEq, thiserror::Error)]
pub enum InterfaceNameError {
    #[error("interface name is empty")]
    Empty,
    #[error("interface name {0:?} is longer than 15 bytes")]
    TooLong(String),
    #[error("interface name {0:?} contains a path separator, whitespace, or control byte")]
    ForbiddenByte(String),
    #[error("interface name {0:?} is a path component that does not name an interface")]
    DotName(String),
}

impl InterfaceName {
    /// Maximum length in bytes, excluding the terminating NUL (`IFNAMSIZ - 1`).
    pub const MAX_LEN: usize = 15;

    /// Check the length and spelling of a name. Reject empty names, `.`, `..`,
    /// slashes, ASCII whitespace and control bytes.
    pub fn new(name: impl Into<String>) -> Result<Self, InterfaceNameError> {
        let name = name.into();
        if name.is_empty() {
            return Err(InterfaceNameError::Empty);
        }
        if name.len() > Self::MAX_LEN {
            return Err(InterfaceNameError::TooLong(name));
        }
        if name == "." || name == ".." {
            return Err(InterfaceNameError::DotName(name));
        }
        if name
            .bytes()
            .any(|b| b == b'/' || b == b'\0' || b.is_ascii_whitespace() || b.is_ascii_control())
        {
            return Err(InterfaceNameError::ForbiddenByte(name));
        }
        Ok(Self(name))
    }

    /// The name as supplied, without a terminating NUL.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Which `/proc/sys/net/ipv6/conf/<scope>/` tree a sysctl is written under.
#[derive(Clone, Debug, Eq, PartialEq, Hash, PartialOrd, Ord)]
pub enum SysctlScope {
    /// The kernel’s `all` setting for existing interfaces.
    All,
    /// The `default` setting for interfaces created later.
    Default,
    /// A specific interface, such as `eth0`.
    Interface(InterfaceName),
}

impl SysctlScope {
    /// The path component under `conf/`.
    pub fn path_component(&self) -> &str {
        match self {
            Self::All => "all",
            Self::Default => "default",
            Self::Interface(name) => name.as_str(),
        }
    }
}

/// An IPv6 sysctl the handoff writes.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash, PartialOrd, Ord)]
pub enum Ipv6Sysctl {
    /// Whether to accept router advertisements.
    AcceptRa,
    /// Whether to configure addresses automatically.
    Autoconf,
    /// How many router solicitations to send.
    RouterSolicitations,
    /// Whether to disable IPv6.
    DisableIpv6,
}

impl Ipv6Sysctl {
    /// Write these settings in order. First stop the guest from acquiring
    /// addresses, then disable IPv6 to flush existing addresses.
    pub const ALL: [Self; 4] = [
        Self::AcceptRa,
        Self::Autoconf,
        Self::RouterSolicitations,
        Self::DisableIpv6,
    ];

    /// The file name under the scope directory.
    pub fn file_name(self) -> &'static str {
        match self {
            Self::AcceptRa => "accept_ra",
            Self::Autoconf => "autoconf",
            Self::RouterSolicitations => "router_solicitations",
            Self::DisableIpv6 => "disable_ipv6",
        }
    }

    /// The value the locked profile writes.
    pub fn locked_value(self) -> &'static str {
        match self {
            Self::AcceptRa | Self::Autoconf | Self::RouterSolicitations => "0",
            Self::DisableIpv6 => "1",
        }
    }

    /// A missing `disable_ipv6` file stops the handoff. Some kernels omit other
    /// settings for particular interfaces, so the initializer writes those only
    /// where present.
    pub fn must_exist(self) -> bool {
        matches!(self, Self::DisableIpv6)
    }
}

/// One of the four directory trees the initializer transfers to the workload.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash, PartialOrd, Ord)]
pub enum OwnedDirectory {
    /// The guest’s runtime directory.
    Runtime,
    /// The locked identity's home.
    Home,
    /// The workspace the agent runs in.
    Workspace,
    /// The writable, private Nix store.
    NixStore,
}

impl OwnedDirectory {
    /// Directories to prepare, in the order the initializer visits them.
    pub const ALL: [Self; 4] = [Self::Runtime, Self::Home, Self::Workspace, Self::NixStore];

    /// The absolute path in the official image. For example, the host uses `Home`
    /// to set `HOME` to the same directory the initializer gives the workload.
    pub fn official_image_path(self) -> &'static str {
        match self {
            Self::Runtime => "/run/writ-agent-vm",
            Self::Home => "/home/writ",
            Self::Workspace => "/workspace",
            Self::NixStore => "/nix",
        }
    }
}

/// An operation PID 1 performs before starting the workload. If any step fails,
/// PID 1 stops without launching the workload.
#[derive(Clone, Debug, Eq, PartialEq, Hash, PartialOrd, Ord)]
pub enum HandoffStep {
    /// Create the directory if needed and transfer it and its contents to the
    /// workload. Requires `CAP_CHOWN`.
    PrepareOwnedDirectory(OwnedDirectory),
    /// Write one IPv6 setting as root with `CAP_NET_ADMIN`.
    WriteSysctl {
        scope: SysctlScope,
        sysctl: Ipv6Sysctl,
    },
    /// Check for surviving IPv6 addresses and live routes, allowing loopback.
    VerifyNoIpv6,
    /// Remove every capability from the bounding set. Requires `CAP_SETPCAP`.
    DropBoundingSet,
    /// Clear the inheritable and ambient capability sets.
    ClearInheritableAndAmbient,
    /// Prevent the workload from gaining privileges through `exec`.
    SetNoNewPrivs,
    /// Remove all supplementary group memberships. Requires `CAP_SETGID`.
    ClearSupplementaryGroups,
    /// Set the real, effective and saved group IDs. Changing them requires
    /// `CAP_SETGID`.
    SetResgid(u32),
    /// Set the real, effective and saved user IDs. Leaving root requires
    /// `CAP_SETUID` and gives up the remaining effective capabilities.
    SetResuid(u32),
    /// Verify the final IDs, groups, capability sets, `NoNewPrivs` and signal
    /// mask before announcing readiness. The simulation also checks that the plan
    /// completed the directory and IPv6 steps.
    VerifyLockedIdentity,
}

/// Build the steps for the interfaces present when the guest starts. Pass all
/// interface names, including loopback. The plan also covers the kernel’s `all`
/// and `default` settings.
pub fn handoff_plan(interfaces: &[InterfaceName]) -> Vec<HandoffStep> {
    let mut steps = Vec::new();
    for dir in OwnedDirectory::ALL {
        steps.push(HandoffStep::PrepareOwnedDirectory(dir));
    }
    // Some kernels leave individual settings unchanged after a write to `all`.
    // Write each named interface explicitly as well.
    let scopes: Vec<SysctlScope> = [SysctlScope::All, SysctlScope::Default]
        .into_iter()
        .chain(interfaces.iter().cloned().map(SysctlScope::Interface))
        .collect();
    for sysctl in Ipv6Sysctl::ALL {
        for scope in &scopes {
            steps.push(HandoffStep::WriteSysctl {
                scope: scope.clone(),
                sysctl,
            });
        }
    }
    steps.push(HandoffStep::VerifyNoIpv6);
    steps.push(HandoffStep::DropBoundingSet);
    steps.push(HandoffStep::ClearInheritableAndAmbient);
    steps.push(HandoffStep::SetNoNewPrivs);
    steps.push(HandoffStep::ClearSupplementaryGroups);
    steps.push(HandoffStep::SetResgid(LOCKED_GID));
    steps.push(HandoffStep::SetResuid(LOCKED_UID));
    steps.push(HandoffStep::VerifyLockedIdentity);
    steps
}

/// The state of PID 1 in the simulation. It tracks the user and group IDs,
/// supplementary groups, the five capability sets, `NoNewPrivs` and which
/// directory and IPv6 steps have completed. It models only the temporary
/// capabilities in [`TemporaryCapability::ALL`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ProcessModel {
    uid: u32,
    gid: u32,
    supplementary_groups_cleared: bool,
    effective: BTreeSet<TemporaryCapability>,
    permitted: BTreeSet<TemporaryCapability>,
    inheritable: BTreeSet<TemporaryCapability>,
    ambient: BTreeSet<TemporaryCapability>,
    bounding: BTreeSet<TemporaryCapability>,
    no_new_privs: bool,
    disable_ipv6_written: BTreeSet<SysctlScope>,
    ipv6_verified: bool,
    owned: BTreeSet<OwnedDirectory>,
    /// A successful [`HandoffStep::VerifyLockedIdentity`] must be the final step
    /// and may run only once.
    handed_off: bool,
}

impl ProcessModel {
    /// Start the model as root with all five temporary capabilities in each set.
    pub fn at_launch() -> Self {
        // Launchers can populate the inheritable and ambient sets. Assume both
        // start full so a plan that forgets to clear the inheritable set fails
        // the final check.
        let temporary: BTreeSet<_> = TemporaryCapability::ALL.into_iter().collect();
        Self {
            uid: 0,
            gid: 0,
            supplementary_groups_cleared: false,
            effective: temporary.clone(),
            permitted: temporary.clone(),
            inheritable: temporary.clone(),
            ambient: temporary.clone(),
            bounding: temporary,
            no_new_privs: false,
            disable_ipv6_written: BTreeSet::new(),
            ipv6_verified: false,
            owned: BTreeSet::new(),
            handed_off: false,
        }
    }

    /// Check that PID 1 has the required identity, privileges, directories and
    /// IPv6 settings. Return the first unmet requirement.
    pub fn is_locked(&self, interfaces: &[InterfaceName]) -> Result<(), LockedStateViolation> {
        if self.uid != LOCKED_UID {
            return Err(LockedStateViolation::Uid(self.uid));
        }
        if self.gid != LOCKED_GID {
            return Err(LockedStateViolation::Gid(self.gid));
        }
        if !self.supplementary_groups_cleared {
            return Err(LockedStateViolation::SupplementaryGroups);
        }
        for (name, set) in [
            ("effective", &self.effective),
            ("permitted", &self.permitted),
            ("inheritable", &self.inheritable),
            ("ambient", &self.ambient),
            ("bounding", &self.bounding),
        ] {
            if !set.is_empty() {
                return Err(LockedStateViolation::CapabilitySetNotEmpty(name));
            }
        }
        if !self.no_new_privs {
            return Err(LockedStateViolation::NoNewPrivsUnset);
        }
        if !self.ipv6_verified {
            return Err(LockedStateViolation::Ipv6Unverified);
        }
        let mut required: BTreeSet<SysctlScope> = [SysctlScope::All, SysctlScope::Default].into();
        required.extend(interfaces.iter().cloned().map(SysctlScope::Interface));
        if let Some(missing) = required.difference(&self.disable_ipv6_written).next() {
            return Err(LockedStateViolation::DisableIpv6NotWritten(missing.clone()));
        }
        if let Some(dir) = OwnedDirectory::ALL.iter().find(|d| !self.owned.contains(d)) {
            return Err(LockedStateViolation::DirectoryNotOwned(*dir));
        }
        Ok(())
    }
}

/// A condition the model still needs to satisfy before the workload can start.
#[derive(Clone, Debug, Eq, PartialEq, thiserror::Error)]
pub enum LockedStateViolation {
    #[error("uid is {0}, not {LOCKED_UID}")]
    Uid(u32),
    #[error("gid is {0}, not {LOCKED_GID}")]
    Gid(u32),
    #[error("supplementary groups were not cleared")]
    SupplementaryGroups,
    #[error("the {0} capability set is not empty")]
    CapabilitySetNotEmpty(&'static str),
    #[error("NoNewPrivs is not set")]
    NoNewPrivsUnset,
    #[error("IPv6 absence was not verified")]
    Ipv6Unverified,
    #[error("disable_ipv6 was not written for scope {}", .0.path_component())]
    DisableIpv6NotWritten(SysctlScope),
    #[error("{0:?} was not handed to the locked identity")]
    DirectoryNotOwned(OwnedDirectory),
}

/// Why a step could not run in the model.
#[derive(Clone, Debug, Eq, PartialEq, thiserror::Error)]
pub enum StepRefusal {
    #[error("needs effective {0:?}, which the process no longer holds")]
    MissingCapability(TemporaryCapability),
    #[error("needs uid 0, but the process is uid {0}")]
    NotRoot(u32),
    #[error("cannot verify IPv6 absence before disable_ipv6 is written for every scope")]
    Ipv6NotYetDisabled,
    #[error("the locked identity is not established: {0}")]
    NotLocked(#[from] LockedStateViolation),
    /// The plan ended without [`HandoffStep::VerifyLockedIdentity`].
    #[error("the plan does not end with the locked-identity verification")]
    NotTerminal,
    /// Another step followed [`HandoffStep::VerifyLockedIdentity`], possibly a
    /// second verification.
    #[error("the locked-identity verification already ran; nothing runs after it")]
    AfterVerification,
}

/// The step at which a simulation stopped, and why.
#[derive(Clone, Debug, Eq, PartialEq, thiserror::Error)]
#[error("step {index} ({step:?}) refused: {reason}")]
pub struct SimulationFailure {
    /// Zero-based index of the failed step, or `steps.len()` if the final
    /// verification was missing.
    pub index: usize,
    /// The step that failed, or the verification the plan omitted.
    pub step: HandoffStep,
    /// Which requirement the step failed to meet.
    pub reason: StepRefusal,
}

/// Check the plan against the model and return its final state or the first
/// failure. Pass the same interfaces you supplied to [`handoff_plan`].
///
/// For success, the plan must end with exactly one
/// [`HandoffStep::VerifyLockedIdentity`] and the model must pass that check. Use
/// [`precedence_violations`] if you want to see multiple ordering errors at once.
pub fn simulate(
    steps: &[HandoffStep],
    interfaces: &[InterfaceName],
) -> Result<ProcessModel, SimulationFailure> {
    let mut model = ProcessModel::at_launch();
    for (index, step) in steps.iter().enumerate() {
        model
            .apply(step, interfaces)
            .map_err(|reason| SimulationFailure {
                index,
                step: step.clone(),
                reason,
            })?;
    }
    if model.handed_off {
        Ok(model)
    } else {
        Err(SimulationFailure {
            index: steps.len(),
            step: HandoffStep::VerifyLockedIdentity,
            reason: StepRefusal::NotTerminal,
        })
    }
}

impl ProcessModel {
    fn require(&self, capability: TemporaryCapability) -> Result<(), StepRefusal> {
        if self.effective.contains(&capability) {
            Ok(())
        } else {
            Err(StepRefusal::MissingCapability(capability))
        }
    }

    fn apply(
        &mut self,
        step: &HandoffStep,
        interfaces: &[InterfaceName],
    ) -> Result<(), StepRefusal> {
        if self.handed_off {
            return Err(StepRefusal::AfterVerification);
        }
        match step {
            HandoffStep::PrepareOwnedDirectory(dir) => {
                self.require(TemporaryCapability::Chown)?;
                self.owned.insert(*dir);
            }
            HandoffStep::WriteSysctl { scope, sysctl } => {
                if self.uid != 0 {
                    return Err(StepRefusal::NotRoot(self.uid));
                }
                self.require(TemporaryCapability::NetAdmin)?;
                if *sysctl == Ipv6Sysctl::DisableIpv6 {
                    self.disable_ipv6_written.insert(scope.clone());
                }
            }
            HandoffStep::VerifyNoIpv6 => {
                let mut required: BTreeSet<SysctlScope> =
                    [SysctlScope::All, SysctlScope::Default].into();
                required.extend(interfaces.iter().cloned().map(SysctlScope::Interface));
                if !required.is_subset(&self.disable_ipv6_written) {
                    return Err(StepRefusal::Ipv6NotYetDisabled);
                }
                self.ipv6_verified = true;
            }
            HandoffStep::DropBoundingSet => {
                self.require(TemporaryCapability::Setpcap)?;
                self.bounding.clear();
            }
            HandoffStep::ClearInheritableAndAmbient => {
                self.inheritable.clear();
                self.ambient.clear();
            }
            HandoffStep::SetNoNewPrivs => {
                self.no_new_privs = true;
            }
            HandoffStep::ClearSupplementaryGroups => {
                self.require(TemporaryCapability::Setgid)?;
                self.supplementary_groups_cleared = true;
            }
            HandoffStep::SetResgid(gid) => {
                if self.gid != *gid {
                    self.require(TemporaryCapability::Setgid)?;
                }
                self.gid = *gid;
            }
            HandoffStep::SetResuid(uid) => {
                if self.uid != *uid {
                    self.require(TemporaryCapability::Setuid)?;
                }
                let leaving_root = self.uid == 0 && *uid != 0;
                self.uid = *uid;
                if leaving_root {
                    // The initializer leaves KEEPCAPS off, so Linux clears these
                    // sets when the process stops being root.
                    self.permitted.clear();
                    self.effective.clear();
                    self.ambient.clear();
                }
            }
            HandoffStep::VerifyLockedIdentity => {
                self.is_locked(interfaces)?;
                self.handed_off = true;
            }
        }
        Ok(())
    }
}

/// An ordering or completeness rule checked independently of [`simulate`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum PrecedenceViolation {
    /// A step needed privileges that PID 1 gave up when it left root. Repeating
    /// the current user or group ID is allowed.
    PrivilegedStepAfterIdentityChange(HandoffStep),
    /// The plan checked for IPv6 before writing `disable_ipv6` everywhere.
    VerifyNoIpv6BeforeDisable,
    /// The plan needs exactly one final identity check, all its prerequisites and
    /// the required user and group IDs at the end.
    VerifyLockedIdentityNotLast,
}

/// List the rules a plan breaks. An empty result means the plan satisfies the
/// same requirements that [`simulate`] checks step by step.
pub fn precedence_violations(
    steps: &[HandoffStep],
    interfaces: &[InterfaceName],
) -> Vec<PrecedenceViolation> {
    let mut violations = Vec::new();

    let (mut uid, mut gid) = (0u32, 0u32);
    let mut identity_changed = false;
    for step in steps {
        let privileged = match step {
            HandoffStep::PrepareOwnedDirectory(_)
            | HandoffStep::WriteSysctl { .. }
            | HandoffStep::DropBoundingSet
            | HandoffStep::ClearSupplementaryGroups => true,
            HandoffStep::SetResgid(g) => *g != gid,
            HandoffStep::SetResuid(u) => *u != uid,
            HandoffStep::VerifyNoIpv6
            | HandoffStep::ClearInheritableAndAmbient
            | HandoffStep::SetNoNewPrivs
            | HandoffStep::VerifyLockedIdentity => false,
        };
        if identity_changed && privileged {
            violations.push(PrecedenceViolation::PrivilegedStepAfterIdentityChange(
                step.clone(),
            ));
        }
        match step {
            HandoffStep::SetResgid(g) => gid = *g,
            HandoffStep::SetResuid(u) => {
                if uid == 0 && *u != 0 {
                    identity_changed = true;
                }
                uid = *u;
            }
            _ => {}
        }
    }

    let mut required: BTreeSet<SysctlScope> = [SysctlScope::All, SysctlScope::Default].into();
    required.extend(interfaces.iter().cloned().map(SysctlScope::Interface));
    let mut written = BTreeSet::new();
    for step in steps {
        match step {
            HandoffStep::WriteSysctl {
                scope,
                sysctl: Ipv6Sysctl::DisableIpv6,
            } => {
                written.insert(scope.clone());
            }
            HandoffStep::VerifyNoIpv6 if !required.is_subset(&written) => {
                violations.push(PrecedenceViolation::VerifyNoIpv6BeforeDisable);
                break;
            }
            _ => {}
        }
    }

    let is_last_and_complete = steps.last() == Some(&HandoffStep::VerifyLockedIdentity)
        && steps[..steps.len() - 1]
            .iter()
            .all(|s| *s != HandoffStep::VerifyLockedIdentity)
        && {
            // Everything the verification checks must have happened.
            let has = |p: &dyn Fn(&HandoffStep) -> bool| steps.iter().any(p);
            OwnedDirectory::ALL
                .iter()
                .all(|d| has(&|s| *s == HandoffStep::PrepareOwnedDirectory(*d)))
                && has(&|s| *s == HandoffStep::VerifyNoIpv6)
                && has(&|s| *s == HandoffStep::DropBoundingSet)
                && has(&|s| *s == HandoffStep::ClearInheritableAndAmbient)
                && has(&|s| *s == HandoffStep::SetNoNewPrivs)
                && has(&|s| *s == HandoffStep::ClearSupplementaryGroups)
                // A later setresgid can undo an earlier one. Check the final IDs.
                && gid == LOCKED_GID
                && uid == LOCKED_UID
        };
    if !is_last_and_complete {
        violations.push(PrecedenceViolation::VerifyLockedIdentityNotLast);
    }

    violations
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    fn arb_interface_name() -> impl Strategy<Value = InterfaceName> {
        // Start with a letter and keep the name within the 15-byte limit.
        "[a-z][a-z0-9]{0,14}".prop_map(|s| InterfaceName::new(s).unwrap())
    }

    fn arb_interfaces() -> impl Strategy<Value = Vec<InterfaceName>> {
        proptest::collection::btree_set(arb_interface_name(), 0..4)
            .prop_map(|set| set.into_iter().collect())
    }

    /// Show the expected plan for a single interface in full.
    #[test]
    fn the_canonical_plan_matches_the_design() {
        let eth0 = InterfaceName::new("eth0").unwrap();
        let plan = handoff_plan(std::slice::from_ref(&eth0));
        let ws = |scope: SysctlScope, sysctl| HandoffStep::WriteSysctl { scope, sysctl };
        let iface = || SysctlScope::Interface(eth0.clone());
        let expected = vec![
            HandoffStep::PrepareOwnedDirectory(OwnedDirectory::Runtime),
            HandoffStep::PrepareOwnedDirectory(OwnedDirectory::Home),
            HandoffStep::PrepareOwnedDirectory(OwnedDirectory::Workspace),
            HandoffStep::PrepareOwnedDirectory(OwnedDirectory::NixStore),
            ws(SysctlScope::All, Ipv6Sysctl::AcceptRa),
            ws(SysctlScope::Default, Ipv6Sysctl::AcceptRa),
            ws(iface(), Ipv6Sysctl::AcceptRa),
            ws(SysctlScope::All, Ipv6Sysctl::Autoconf),
            ws(SysctlScope::Default, Ipv6Sysctl::Autoconf),
            ws(iface(), Ipv6Sysctl::Autoconf),
            ws(SysctlScope::All, Ipv6Sysctl::RouterSolicitations),
            ws(SysctlScope::Default, Ipv6Sysctl::RouterSolicitations),
            ws(iface(), Ipv6Sysctl::RouterSolicitations),
            ws(SysctlScope::All, Ipv6Sysctl::DisableIpv6),
            ws(SysctlScope::Default, Ipv6Sysctl::DisableIpv6),
            ws(iface(), Ipv6Sysctl::DisableIpv6),
            HandoffStep::VerifyNoIpv6,
            HandoffStep::DropBoundingSet,
            HandoffStep::ClearInheritableAndAmbient,
            HandoffStep::SetNoNewPrivs,
            HandoffStep::ClearSupplementaryGroups,
            HandoffStep::SetResgid(LOCKED_GID),
            HandoffStep::SetResuid(LOCKED_UID),
            HandoffStep::VerifyLockedIdentity,
        ];
        assert_eq!(plan, expected);
    }

    /// After `setresuid` drops `CAP_SETGID`, `setgroups` would fail with `EPERM`.
    /// The model should refuse that second call.
    #[test]
    fn dropping_setgid_before_setgroups_cannot_complete() {
        let mut steps = handoff_plan(&[]);
        let setgroups = steps
            .iter()
            .position(|s| *s == HandoffStep::ClearSupplementaryGroups)
            .unwrap();
        let moved = steps.remove(setgroups);
        let resuid = steps
            .iter()
            .position(|s| matches!(s, HandoffStep::SetResuid(_)))
            .unwrap();
        steps.insert(resuid + 1, moved);
        let failure = simulate(&steps, &[]).expect_err("must not complete");
        assert_eq!(failure.step, HandoffStep::ClearSupplementaryGroups);
        assert_eq!(
            failure.reason,
            StepRefusal::MissingCapability(TemporaryCapability::Setgid)
        );
    }

    #[test]
    fn interface_names_are_bounded_and_path_safe() {
        assert!(InterfaceName::new("eth0").is_ok());
        assert!(InterfaceName::new("a".repeat(15)).is_ok());
        assert_eq!(
            InterfaceName::new("a".repeat(16)),
            Err(InterfaceNameError::TooLong("a".repeat(16)))
        );
        assert_eq!(InterfaceName::new(""), Err(InterfaceNameError::Empty));
        for bad in ["eth 0", "eth/0", "eth\n0", "eth\u{0}0"] {
            assert!(
                matches!(
                    InterfaceName::new(bad),
                    Err(InterfaceNameError::ForbiddenByte(_))
                ),
                "{bad:?}"
            );
        }
        for dot in [".", ".."] {
            assert!(matches!(
                InterfaceName::new(dot),
                Err(InterfaceNameError::DotName(_))
            ));
        }
    }

    /// One change to the plan. A full shuffle almost always fails, so we also try
    /// smaller changes that can pass, such as dropping an optional `accept_ra`
    /// write. Deleting and repeating steps also exercise rules that reordering
    /// alone cannot test.
    ///
    /// Use indices modulo the current length so each edit stays in bounds even
    /// after a deletion.
    #[derive(Clone, Debug)]
    enum Mutation {
        Shuffle(Vec<usize>),
        AdjacentSwaps(Vec<usize>),
        /// Move one step, keeping the rest in order. For example, move the final
        /// verification into the middle.
        Relocate {
            from: usize,
            to: usize,
        },
        /// Remove the step at a position.
        Drop(usize),
        /// Insert a copy of the step at `from` so that it lands at `to`.
        Duplicate {
            from: usize,
            to: usize,
        },
        /// Change the ID passed to a `setresgid` or `setresuid` call. For
        /// example, change the group back to 0. Skip this edit if no such call
        /// remains.
        Retarget {
            nth: usize,
            id: u32,
        },
    }

    fn arb_mutation(len: usize) -> impl Strategy<Value = Mutation> {
        prop_oneof![
            Just((0..len).collect::<Vec<_>>())
                .prop_shuffle()
                .prop_map(Mutation::Shuffle),
            proptest::collection::vec(0..len.saturating_sub(1), 0..4)
                .prop_map(Mutation::AdjacentSwaps),
            (0..len, 0..len).prop_map(|(from, to)| Mutation::Relocate { from, to }),
            (0..len).prop_map(Mutation::Drop),
            (0..len, 0..=len).prop_map(|(from, to)| Mutation::Duplicate { from, to }),
            (
                0..len,
                prop_oneof![
                    Just(0u32),
                    Just(LOCKED_GID),
                    Just(LOCKED_GID + 1),
                    any::<u32>()
                ]
            )
                .prop_map(|(nth, id)| Mutation::Retarget { nth, id }),
        ]
    }

    /// Between one and three edits, applied in order.
    fn arb_mutations(len: usize) -> impl Strategy<Value = Vec<Mutation>> {
        proptest::collection::vec(arb_mutation(len), 1..=3)
    }

    fn apply_mutation(steps: &[HandoffStep], mutation: &Mutation) -> Vec<HandoffStep> {
        let len = steps.len();
        if len == 0 {
            return Vec::new();
        }
        let at = |i: usize| i % len;
        match mutation {
            Mutation::Shuffle(perm) => {
                // A previous edit may have changed the plan’s length. Map indices
                // into range, keep the first occurrence of each and append any
                // missing indices.
                let mut seen = BTreeSet::new();
                let mut order: Vec<usize> = perm
                    .iter()
                    .map(|&i| at(i))
                    .filter(|i| seen.insert(*i))
                    .collect();
                order.extend((0..len).filter(|i| !seen.contains(i)));
                order.iter().map(|&i| steps[i].clone()).collect()
            }
            Mutation::AdjacentSwaps(swaps) => {
                let mut out = steps.to_vec();
                if len >= 2 {
                    for &i in swaps {
                        let i = i % (len - 1);
                        out.swap(i, i + 1);
                    }
                }
                out
            }
            Mutation::Relocate { from, to } => {
                let mut out = steps.to_vec();
                let step = out.remove(at(*from));
                out.insert(at(*to), step);
                out
            }
            Mutation::Drop(i) => {
                let mut out = steps.to_vec();
                out.remove(at(*i));
                out
            }
            Mutation::Duplicate { from, to } => {
                let mut out = steps.to_vec();
                let step = out[at(*from)].clone();
                out.insert(to % (len + 1), step);
                out
            }
            Mutation::Retarget { nth, id } => {
                let mut out = steps.to_vec();
                let id_steps: Vec<usize> = out
                    .iter()
                    .enumerate()
                    .filter(|(_, s)| {
                        matches!(s, HandoffStep::SetResgid(_) | HandoffStep::SetResuid(_))
                    })
                    .map(|(i, _)| i)
                    .collect();
                if let Some(&i) = id_steps.get(nth % id_steps.len().max(1)) {
                    out[i] = match &out[i] {
                        HandoffStep::SetResgid(_) => HandoffStep::SetResgid(*id),
                        HandoffStep::SetResuid(_) => HandoffStep::SetResuid(*id),
                        _ => unreachable!(),
                    };
                }
                out
            }
        }
    }

    fn apply_mutations(steps: &[HandoffStep], mutations: &[Mutation]) -> Vec<HandoffStep> {
        mutations
            .iter()
            .fold(steps.to_vec(), |plan, m| apply_mutation(&plan, m))
    }

    /// Both checks should reject a plan that omits verification or continues
    /// afterwards.
    #[test]
    fn a_plan_that_does_not_end_in_verification_is_refused() {
        let failure = simulate(&[], &[]).expect_err("an empty plan is not a handoff");
        assert_eq!(failure.reason, StepRefusal::NotTerminal);
        assert_eq!(failure.index, 0);

        let mut unverified = handoff_plan(&[]);
        assert_eq!(unverified.pop(), Some(HandoffStep::VerifyLockedIdentity));
        let failure = simulate(&unverified, &[]).expect_err("the plan must verify");
        assert_eq!(failure.reason, StepRefusal::NotTerminal);
        assert_eq!(failure.index, unverified.len());
        assert!(
            precedence_violations(&unverified, &[])
                .contains(&PrecedenceViolation::VerifyLockedIdentityNotLast)
        );

        // The verification succeeds. Even a harmless step after it must fail.
        let mut early = handoff_plan(&[]);
        let harmless = HandoffStep::WriteSysctl {
            scope: SysctlScope::All,
            sysctl: Ipv6Sysctl::AcceptRa,
        };
        let at = early.iter().position(|s| *s == harmless).unwrap();
        let step = early.remove(at);
        early.push(step); // ..., VerifyLockedIdentity, WriteSysctl(all, accept_ra)
        let failure = simulate(&early, &[]).expect_err("verification must be last");
        assert_eq!(failure.reason, StepRefusal::AfterVerification);
        assert_eq!(failure.index, early.len() - 1);
        assert!(
            precedence_violations(&early, &[])
                .contains(&PrecedenceViolation::VerifyLockedIdentityNotLast)
        );
    }

    /// Both checks should reject a plan that leaves inheritable capabilities in
    /// place or verifies the final identity twice.
    #[test]
    fn a_plan_missing_a_mandatory_step_or_verifying_twice_is_refused() {
        let mut without_clear = handoff_plan(&[]);
        let at = without_clear
            .iter()
            .position(|s| *s == HandoffStep::ClearInheritableAndAmbient)
            .unwrap();
        without_clear.remove(at);
        let failure = simulate(&without_clear, &[]).expect_err("the inheritable set survives");
        assert_eq!(failure.step, HandoffStep::VerifyLockedIdentity);
        assert_eq!(
            failure.reason,
            StepRefusal::NotLocked(LockedStateViolation::CapabilitySetNotEmpty("inheritable"))
        );
        assert!(
            precedence_violations(&without_clear, &[])
                .contains(&PrecedenceViolation::VerifyLockedIdentityNotLast)
        );

        let mut twice = handoff_plan(&[]);
        twice.push(HandoffStep::VerifyLockedIdentity);
        let failure = simulate(&twice, &[]).expect_err("verification runs once");
        assert_eq!(failure.reason, StepRefusal::AfterVerification);
        assert_eq!(failure.index, twice.len() - 1);
        assert!(
            precedence_violations(&twice, &[])
                .contains(&PrecedenceViolation::VerifyLockedIdentityNotLast)
        );
    }

    /// While still root, PID 1 could set the workload’s group ID and then change
    /// it back to 0. Both checks must reject the final ID.
    #[test]
    fn an_id_changed_back_after_being_locked_is_refused_by_both_oracles() {
        let plan = handoff_plan(&[]);
        let resgid = plan
            .iter()
            .position(|s| *s == HandoffStep::SetResgid(LOCKED_GID))
            .unwrap();
        let resuid = plan
            .iter()
            .position(|s| *s == HandoffStep::SetResuid(LOCKED_UID))
            .unwrap();
        for (label, step, at) in [
            ("gid back to 0", HandoffStep::SetResgid(0), resgid + 1),
            (
                "gid to another id",
                HandoffStep::SetResgid(LOCKED_GID + 1),
                resgid + 1,
            ),
            (
                "uid to another id",
                HandoffStep::SetResuid(LOCKED_UID + 1),
                resuid,
            ),
        ] {
            let mut steps = plan.clone();
            steps.insert(at, step);
            let simulated = simulate(&steps, &[]);
            let violations = precedence_violations(&steps, &[]);
            assert!(simulated.is_err(), "{label}: model accepted {steps:?}");
            assert!(!violations.is_empty(), "{label}: rules accepted {steps:?}");
        }
    }

    /// Remove each mandatory step in turn. Both checks should report a failure.
    #[test]
    fn every_mandatory_step_is_load_bearing_in_both_oracles() {
        let plan = handoff_plan(&[]);
        for (index, step) in plan.iter().enumerate() {
            let mut without = plan.clone();
            without.remove(index);
            let optional = matches!(
                step,
                HandoffStep::WriteSysctl {
                    sysctl: Ipv6Sysctl::AcceptRa
                        | Ipv6Sysctl::Autoconf
                        | Ipv6Sysctl::RouterSolicitations,
                    ..
                }
            );
            let simulated = simulate(&without, &[]);
            let violations = precedence_violations(&without, &[]);
            assert_eq!(
                simulated.is_ok(),
                optional,
                "dropping {step:?}: model says {:?}",
                simulated.as_ref().map(|_| ()).map_err(|e| e.to_string())
            );
            assert_eq!(
                violations.is_empty(),
                optional,
                "dropping {step:?}: rules say {violations:?}"
            );
        }
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(2000))]

        /// The canonical plan completes for any interface set and leaves the
        /// model locked.
        #[test]
        fn the_canonical_plan_completes_and_locks(interfaces in arb_interfaces()) {
            let model = simulate(&handoff_plan(&interfaces), &interfaces)
                .unwrap_or_else(|e| panic!("{e}"));
            prop_assert_eq!(model.is_locked(&interfaces), Ok(()));
            prop_assert!(precedence_violations(&handoff_plan(&interfaces), &interfaces).is_empty());
        }

        /// After up to three edits, the simulation should accept exactly the
        /// plans that satisfy all the ordering rules.
        #[test]
        fn the_model_and_the_precedence_rules_agree(
            (interfaces, mutations) in arb_interfaces().prop_flat_map(|i| {
                let len = handoff_plan(&i).len();
                (Just(i), arb_mutations(len))
            }),
        ) {
            let steps = apply_mutations(&handoff_plan(&interfaces), &mutations);
            let simulated = simulate(&steps, &interfaces);
            let violations = precedence_violations(&steps, &interfaces);
            prop_assert_eq!(
                simulated.is_ok(),
                violations.is_empty(),
                "model says {:?} but precedence rules say {:?} for {:?} (from {:?})",
                simulated.as_ref().map(|_| ()).map_err(|e| e.to_string()),
                violations,
                steps,
                mutations
            );
        }

        /// Every successful simulation must end in the locked state.
        #[test]
        fn an_accepted_plan_ends_locked(
            (interfaces, mutations) in arb_interfaces().prop_flat_map(|i| {
                let len = handoff_plan(&i).len();
                (Just(i), arb_mutations(len))
            }),
        ) {
            let steps = apply_mutations(&handoff_plan(&interfaces), &mutations);
            if let Ok(model) = simulate(&steps, &interfaces) {
                prop_assert_eq!(model.is_locked(&interfaces), Ok(()));
                prop_assert_eq!(steps.last(), Some(&HandoffStep::VerifyLockedIdentity));
                prop_assert_eq!(
                    steps.iter().filter(|s| **s == HandoffStep::VerifyLockedIdentity).count(),
                    1
                );
            }
        }
    }

    /// Check that the generator exercises accepted and rejected plans for each
    /// kind of edit, except full shuffles.
    #[test]
    fn the_mutation_generator_reaches_both_outcomes_for_every_kind() {
        let mut runner = proptest::test_runner::TestRunner::new(ProptestConfig::with_cases(4000));
        // Count accepted and refused plans separately for each kind of edit. Use
        // one edit per plan so we know which kind to credit.
        let counts: [(std::cell::Cell<u32>, std::cell::Cell<u32>); 6] =
            std::array::from_fn(|_| (std::cell::Cell::new(0), std::cell::Cell::new(0)));
        let kind = |m: &Mutation| match m {
            Mutation::Shuffle(_) => 0,
            Mutation::AdjacentSwaps(_) => 1,
            Mutation::Relocate { .. } => 2,
            Mutation::Drop(_) => 3,
            Mutation::Duplicate { .. } => 4,
            Mutation::Retarget { .. } => 5,
        };
        runner
            .run(
                &arb_interfaces().prop_flat_map(|i| {
                    let len = handoff_plan(&i).len();
                    (Just(i), arb_mutation(len))
                }),
                |(interfaces, mutation)| {
                    let steps = apply_mutation(&handoff_plan(&interfaces), &mutation);
                    let (accepted, refused) = &counts[kind(&mutation)];
                    if simulate(&steps, &interfaces).is_ok() {
                        accepted.set(accepted.get() + 1);
                    } else {
                        refused.set(refused.get() + 1);
                    }
                    Ok(())
                },
            )
            .unwrap();
        let counts = counts.map(|(a, r)| (a.get(), r.get()));
        // Expect about 670 examples of each edit. A random shuffle of roughly 24
        // steps almost always fails. For the other edits even the less common
        // result occurs about 15% of the time, around 100 examples with a
        // standard deviation of 9. A count below 40 suggests a change in the
        // generator.
        assert!(counts[0].1 >= 200, "shuffle refused only {counts:?}");
        for (name, (accepted, refused)) in ["swaps", "relocate", "drop", "duplicate", "retarget"]
            .iter()
            .zip(&counts[1..])
        {
            assert!(
                *accepted >= 40 && *refused >= 40,
                "{name}: accepted {accepted}, refused {refused}: {counts:?}"
            );
        }
    }
}
