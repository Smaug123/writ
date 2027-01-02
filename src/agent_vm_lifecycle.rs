//! Plan, start and stop agent VMs with Apple `container`.
//!
//! An [`AgentVmSessionPlan`] lists the network, firewall and VM operations
//! for a session. You can inspect those operations before running them. Use a
//! managed start to save the information needed for cleanup after a restart.
//! The locked profile also requires the state store before the guest can
//! begin work.

use std::ffi::OsString;
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::net::Ipv4Addr;
#[cfg(unix)]
use std::os::fd::AsRawFd;
use std::path::{Path, PathBuf};
use std::process::Command;

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::broker_vm::{BrokerVmNames, broker_vm_removal_invocations};
use crate::core::{
    AgentNetwork, AgentNetworkPool, AgentVmConfigError, BrokerPortRange, BrokerPorts, Ipv4Cidr,
    Ipv6Cidr, SessionId,
};
use crate::process_spawn;

mod parse;
use parse::validate_ipv4_only_observed_ipv6;
pub use parse::{
    AppleNetworkInspection, GuestBridgeDiscovery, GuestBridgeDiscoveryError, GuestIpv6Inspection,
    GuestIpv6InspectionError, NetworkInspectionError, parse_bridge_for_gateway,
};
mod state_store;
pub use state_store::{
    AgentVmSessionState, AgentVmSessionStateError, AgentVmSessionStateStore, RecordedRelease,
    ReleaseSignal, SessionLifecycle, StateSchema, default_agent_vm_state_dir,
};
mod network_health;
#[cfg(unix)]
pub use network_health::host_interfaces;
pub use network_health::{
    HealthTransition, HostIface, NETWORK_HEALTH_FAILURE_THRESHOLD, NetworkHealth, ProbeDebounce,
    ProbeObservation, evaluate_host_path,
};

mod invocation;

mod plan;

mod cleanup;
use cleanup::*;

const IPV4_ONLY_PRELAUNCH_SCRIPT: &str = concat!(
    "set -eu\n",
    "mkdir -p /run/writ-agent-vm\n",
    "while [ ! -f /run/writ-agent-vm/start ]; do sleep 0.2; done\n",
    "exec \"$@\"",
);

// Apple `container` grants `NET_RAW` by default. The initial IPv4 rules rely
// on the packet’s source subnet, so the workload must lack both `NET_RAW` and
// `NET_ADMIN`. The default already excludes `NET_ADMIN`. The guest needs only
// ordinary TCP sockets to check connectivity and reach the broker. The locked
// profile has its own capability list in `writ_guest_init::capability_argv`.
const IPV4_ONLY_CAPABILITY_ARGV: [&str; 2] = ["--cap-drop", "NET_RAW"];

// Disable IPv6 at boot for `Ipv4OnlyNoGuestIpv6`. The guest kernel starts
// without an IPv6 stack, so even a root process cannot turn it back on. This
// works when Apple `container` mounts `/proc/sys` read-only. An IPv4-only
// network alone is insufficient because vmnet can still send router
// advertisements.
const IPV4_ONLY_KERNEL_ARGV: [&str; 2] = ["--kernel-arg", "ipv6.disable=1"];

// Verify the result before releasing the guest. The normal boot argument
// leaves no IPv6 sysctls. If either `disable_ipv6` file exists, try to set it
// and require it to read back as `1`. A snapshot with no addresses would be
// inconclusive on its own because a router advertisement could arrive later.
// Report the addresses and default routes as a separate check.
//
// BusyBox `test -w` can report a writable file on a read-only mount. Suppress
// the redirection error in a subshell and use the value we read back to judge
// success. Use `cat` because BusyBox `read` can return an error even when it
// read the value correctly.
const GUEST_IPV6_ENFORCE_AND_PROBE_SCRIPT: &str = r#"set -e
for scope in all default; do
  path="/proc/sys/net/ipv6/conf/$scope/disable_ipv6"
  [ -e "$path" ] || continue
  ( printf 1 > "$path" ) 2>/dev/null || true
  state="$(cat "$path" 2>/dev/null)" || state=
  [ "$state" = 1 ] || { echo "writ-ipv6-not-disabled $path=$state"; exit 1; }
done
if ! command -v ip >/dev/null 2>&1; then echo writ-ip-command-missing; exit 77; fi
ip -6 -o addr show 2>&1
ip -6 route show default 2>&1"#;

const GUEST_IPV6_PROBE_UNAVAILABLE_MARKER: &str = "writ-ip-command-missing";
const GUEST_IPV6_PROBE_ATTEMPTS: usize = 40;
const _: () = assert!(
    GUEST_IPV6_PROBE_ATTEMPTS > 0,
    "wait_for_guest_ipv6_inspection requires at least one attempt"
);
const GUEST_IPV6_PROBE_DELAY: std::time::Duration = std::time::Duration::from_millis(250);
// Apple Container removals can lag command return briefly. Keep the
// postcondition wait bounded: after three seconds, report that cleanup could
// not prove absence instead of claiming success.
const RESOURCE_ABSENCE_ATTEMPTS: usize = 30;
const RESOURCE_ABSENCE_DELAY: std::time::Duration = std::time::Duration::from_millis(100);
/// How long one attempt to clean up a session may take. It normally takes a few
/// seconds. A failed attempt keeps the session's record, so it can be repeated.
const CLEANUP_TIME_LIMIT: std::time::Duration = std::time::Duration::from_secs(60);
const GUEST_ENV_FILE_DISPLAY: &str = "<runtime-env-file>";
// Keep this list in sync with guestRuntimeDirs in flake.nix. The image
// provides conventional mount targets, and the lifecycle makes them writable
// per-session tmpfs state at container start.
const AGENT_VM_TMPFS_MOUNTS: &[&str] = &["/tmp", "/run", "/var/tmp", "/root"];

/// Apple Container label key stamped on the session's network and agent VM,
/// carrying the [`AgentVmOwnerToken`] of the start attempt that created them.
const AGENT_VM_OWNER_LABEL: &str = "writ.owner";

/// A new `writ.owner` label for each start attempt. Use `container inspect`
/// to see which attempt created a network or VM.
///
/// The label is for diagnosis only. Cleanup removes resources by name. Never
/// reuse a session ID across state directories or concurrent invocations on
/// the same host.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AgentVmOwnerToken(String);

impl AgentVmOwnerToken {
    /// A fresh random token. Every start attempt gets its own, so no two
    /// concurrent attempts (even for the same `SessionId`) share one.
    pub fn generate() -> Self {
        Self(format!("writ-{}", Uuid::new_v4().simple()))
    }

    /// Wrap a caller-supplied token (used by tests for a deterministic label).
    pub fn new(raw: impl Into<String>) -> Self {
        Self(raw.into())
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// A session’s network, guest command and resources. Build the plan with a
/// fresh session ID and an admitted IPv6 mode. The plan describes the
/// operations without reserving a subnet or starting a VM.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AgentVmSessionPlan {
    session_id: SessionId,
    pool: AgentNetworkPool,
    subnet_index: u16,
    network: AgentNetwork,
    names: AgentVmNames,
    broker_ports: BrokerPorts,
    broker_port_range: BrokerPortRange,
    ipv6_mode: Ipv6IsolationMode,
    /// When a broker VM owns the shared network, agent startup skips network
    /// creation. Both placements require host firewall rules.
    broker_placement: BrokerPlacement,
    /// The address the firewall lets the agent reach on the broker ports. Use
    /// the broker VM’s address for a dedicated broker. The default is the
    /// subnet gateway.
    broker_pf_host: Option<Ipv4Addr>,
    image: ContainerImage,
    guest_env: Vec<AgentVmGuestEnvVar>,
    guest_command: Vec<String>,
    resources: AgentVmResources,
    tools: AgentVmToolPaths,
    /// A fresh label for this start attempt. It helps operators identify
    /// resources and plays no part in deciding which ones to remove.
    owner_token: AgentVmOwnerToken,
}

/// What to remove when an agent session ends. For a managed VM, recover this
/// plan from [`AgentVmSessionState::to_stop_plan`] so cleanup uses the
/// original network settings.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AgentVmSessionStopPlan {
    session_id: SessionId,
    pool: AgentNetworkPool,
    network: AgentNetwork,
    firewall_ipv6: Option<Ipv6Cidr>,
    names: AgentVmNames,
    /// The agent cleanup removes its own firewall rules in both placements. A
    /// dedicated broker VM owns the shared network and removes it separately.
    broker_placement: BrokerPlacement,
    tools: AgentVmToolPaths,
}

/// Host resource names derived from one session ID.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AgentVmNames {
    network: String,
    vm: String,
}

/// The image reference passed to Apple `container`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ContainerImage(String);

/// One entry in the private file that supplies the guest environment.
#[derive(Clone, Eq, PartialEq)]
pub struct AgentVmGuestEnvVar {
    name: String,
    value: String,
}

/// CPU and memory limits for one guest.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct AgentVmResources {
    cpus: u16,
    memory_mib: u32,
}

/// Paths to the tools the host uses to run the VM and configure its firewall.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AgentVmToolPaths {
    container: PathBuf,
    pf_helper: PathBuf,
    sudo: PathBuf,
    /// How long one attempt to clean up a session may take.
    cleanup_time_limit: std::time::Duration,
}

/// A program and its arguments. The caller can inspect them before choosing
/// how to run the command and capture its output.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ProcessInvocation {
    program: PathBuf,
    args: Vec<OsString>,
}

/// Output from a command, including a command that failed. For example,
/// `container inspect` may exit with an error while a VM is being created.
#[derive(Clone, Debug)]
pub struct BoundedOutput {
    /// The child’s exit status, or `None` if waiting for it failed.
    pub status: Option<std::process::ExitStatus>,
    pub stdout: String,
    pub stderr: String,
    /// Whether either stream exceeded the byte limit.
    pub truncated: bool,
}

/// The last bytes of a command’s combined output. Useful when the cause of a
/// crash appears at the end of a long log.
#[derive(Clone, Debug)]
pub struct CapturedTail {
    /// The retained tail (lossy UTF-8; a byte split mid-codepoint becomes a
    /// replacement char).
    pub text: String,
    /// Whether older bytes were discarded to stay within the cap.
    pub truncated: bool,
}

/// Append `bytes` to a tail ring buffer that retains only its last `max_bytes`,
/// bumping `total` by the bytes seen. Draining older bytes here (rather than at
/// the end) bounds retained memory to `max_bytes` regardless of stream length.
fn push_ring_tail(
    ring: &mut std::collections::VecDeque<u8>,
    total: &mut usize,
    bytes: &[u8],
    max_bytes: usize,
) {
    *total = total.saturating_add(bytes.len());
    ring.extend(bytes.iter().copied());
    while ring.len() > max_bytes {
        ring.pop_front();
    }
}

/// A startup command as it appears in a dry run.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum AgentVmStartInvocation {
    /// The command is complete.
    Static(ProcessInvocation),
    /// The runner will supply a private file containing the guest
    /// environment. The displayed command uses a placeholder for its path.
    RuntimeGuestEnvFile {
        invocation: ProcessInvocation,
        display_shell: String,
    },
}

/// One operation in [`AgentVmSessionPlan::start_steps`]. Use
/// [`AgentVmSessionPlan::start_invocations`] to display the commands in a dry
/// run.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum AgentVmStartStep {
    /// Check that this host has no network with the requested name before
    /// creating one.
    ProbeNetworkAbsent(ResourcePresenceProbe),
    /// Create the session network when the broker runs on the host.
    CreateNetwork(ProcessInvocation),
    /// Check that the network matches the planned subnet and gateway.
    InspectAndValidateNetwork(ProcessInvocation),
    /// Install the initial rules before starting the VM.
    InstallFirewall(ProcessInvocation),
    /// Check that no VM already uses the session’s name.
    ProbeVmAbsent(ResourcePresenceProbe),
    /// Start the guest. An IPv4-only guest waits for permission to run its
    /// command.
    StartVm(AgentVmStartInvocation),
    /// Once the VM joins the network, restrict the bridge and its members to
    /// the broker’s IPv4 endpoint. The helper finds those interfaces from the
    /// gateway address.
    InstallGuestIpv6Deny(ProcessInvocation),
    /// Check the guest’s IPv6 settings, addresses and default routes.
    ProbeAndValidateGuestIpv6 { probe_invocation: ProcessInvocation },
    /// Let the guest run the requested command after all checks pass.
    ReleaseGuestCommand(ProcessInvocation),
}

/// A command that lists resources and the name to look for in its output. The
/// startup plan includes these checks so a dry run shows them too.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ResourcePresenceProbe {
    invocation: ProcessInvocation,
    name: String,
}

/// An HTTP endpoint the guest uses to contact the session’s broker.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BrokerUrl(String);

/// How the session handles IPv6. The session record keeps this mode so a
/// later stop can clean up even if the operator changes
/// [`ConfiguredIpv6Profile`].
#[derive(Copy, Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Ipv6IsolationMode {
    /// Require the planned IPv4 subnet and IPv6 `/64`.
    DualStackRequired,
    /// Disable IPv6 in the guest and block it on the host bridge. Hold the
    /// command until the host has verified both checks.
    Ipv4OnlyNoGuestIpv6,
    /// Use the host’s IPv6 block and a guest initializer that disables IPv6
    /// and drops privileges before running the workload. Only a managed
    /// session can use this mode. The state store must record the release
    /// attempt before issuing a [`ReleaseSignal`].
    Ipv4OnlyLockedV1,
}

impl Ipv6IsolationMode {
    /// Every mode, for tests that range over all of them.
    pub const ALL: [Self; 3] = [
        Self::DualStackRequired,
        Self::Ipv4OnlyNoGuestIpv6,
        Self::Ipv4OnlyLockedV1,
    ];

    /// Whether the caller must supply a command. Both IPv4-only modes hold
    /// that command until the host releases it.
    pub fn requires_guest_command(self) -> bool {
        match self {
            Self::DualStackRequired => false,
            Self::Ipv4OnlyNoGuestIpv6 | Self::Ipv4OnlyLockedV1 => true,
        }
    }

    /// Whether to save the network’s IPv6 `/64` for the firewall. Both
    /// IPv4-only modes block IPv6 by interface and must omit this field.
    pub fn has_firewall_ipv6_cidr(self) -> bool {
        match self {
            Self::DualStackRequired => true,
            Self::Ipv4OnlyNoGuestIpv6 | Self::Ipv4OnlyLockedV1 => false,
        }
    }

    /// Whether the workload runs as user and group 1000. In this mode set
    /// `HOME` to the directory the initializer gave that user.
    pub fn runs_as_the_locked_identity(self) -> bool {
        match self {
            Self::DualStackRequired | Self::Ipv4OnlyNoGuestIpv6 => false,
            Self::Ipv4OnlyLockedV1 => true,
        }
    }

    /// Whether a session can start without recording a release attempt in a
    /// state store.
    pub fn startable_without_a_state_store(self) -> bool {
        match self {
            Self::DualStackRequired | Self::Ipv4OnlyNoGuestIpv6 => true,
            Self::Ipv4OnlyLockedV1 => false,
        }
    }
}

/// The IPv6 profile the operator requested. Before planning a new session,
/// call
/// [`admit_on_this_host`](crate::agent_vm_locked_admission::admit_on_this_host)
/// to check whether this host can use it.
///
/// A refusal affects new sessions only. The daemon can still start and clean
/// up old sessions using the [`Ipv6IsolationMode`] saved for each one.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConfiguredIpv6Profile {
    /// Require IPv4 and IPv6. The profile passes admission, but startup also
    /// checks for the planned IPv6 `/64`. Writ requests only an IPv4 subnet
    /// from Apple `container`, so network validation currently refuses this
    /// profile.
    DualStackRequired,
    /// Disable IPv6 in the guest and block it on the host bridge. This
    /// profile requires no host probes at admission. Startup still checks the
    /// network and guest before running the command.
    Ipv4OnlyNoGuestIpv6,
    /// Require an unprivileged workload and a host that matches a verified
    /// platform record. The guest initializer disables IPv6 and drops its
    /// capabilities before the workload starts. The list of verified
    /// platforms ships empty, so this profile currently refuses all new
    /// sessions.
    Ipv4OnlyLockedV1,
}

impl ConfiguredIpv6Profile {
    /// Whether admission runs commands on the host. Check this before
    /// requesting a decision during a dry run, which must execute no
    /// commands.
    pub fn is_decided_by_the_host(self) -> bool {
        match self {
            Self::DualStackRequired | Self::Ipv4OnlyNoGuestIpv6 => false,
            Self::Ipv4OnlyLockedV1 => true,
        }
    }
}

/// Where a session’s broker runs. Saved sessions retain this choice so
/// cleanup can remove the right resources.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum BrokerPlacement {
    /// Run the broker inside `writd`. The guest connects to the subnet
    /// gateway.
    #[default]
    Host,
    /// Run the broker in a separate VM on the agent’s network. The daemon
    /// refuses new sessions with this setting until it can isolate IPv6
    /// traffic between guests.
    Vm,
}

/// A summary of startup progress for listings. For a locked session, check
/// [`AgentVmSessionState::locked_phase`] before deciding whether the guest
/// could already be running.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AgentVmSessionStateStatus {
    Starting,
    Running,
}

impl AgentVmSessionStateStatus {
    /// Every status, for tests that range over all of them.
    pub const ALL: [Self; 2] = [Self::Starting, Self::Running];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Starting => "starting",
            Self::Running => "running",
        }
    }
}

/// How far cleanup needs to go after a failed start. Include any resource
/// that a command could have created before reporting an error.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum CompletedStartStep {
    /// Remove the session network if this start created it.
    NetworkCreated,
    /// Remove the firewall rules and any network this start created.
    FirewallInstalled,
    /// Confirm the VM is gone before removing firewall rules and the network.
    VmStarted,
}

/// Where startup stopped. [`cleanup_step_after_start_outcome`] uses this to
/// decide which resources might still exist.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum StartOutcome {
    Started,
    /// The pre-create network-absence probe failed (present, or unprobeable):
    /// nothing was created, so no cleanup.
    NetworkAbsenceProbeFailed,
    CreateNetworkFailed,
    InspectNetworkFailed,
    ParseNetworkInspectionFailed,
    ValidateNetworkInspectionFailed,
    InstallFirewallFailed,
    /// The pre-start VM-absence probe failed: the network and PF anchor exist and
    /// are ours, but the VM is not — clean back through the network and PF only.
    VmAbsenceProbeFailed,
    StartVmFailed,
    /// The post-start re-install of the session PF anchor with the interface-scoped
    /// IPv6 deny failed — the pf-helper could not discover the agent's bridge, or
    /// the load failed. The network, PF anchor, and VM exist and are ours.
    InstallGuestIpv6DenyFailed,
    ProbeGuestIpv6Failed,
    ValidateGuestIpv6Failed,
    ReleaseGuestCommandFailed,
}

impl StartOutcome {
    /// Every outcome, for tests that range over all of them.
    pub const ALL: [Self; 13] = [
        Self::Started,
        Self::NetworkAbsenceProbeFailed,
        Self::CreateNetworkFailed,
        Self::InspectNetworkFailed,
        Self::ParseNetworkInspectionFailed,
        Self::ValidateNetworkInspectionFailed,
        Self::InstallFirewallFailed,
        Self::VmAbsenceProbeFailed,
        Self::StartVmFailed,
        Self::InstallGuestIpv6DenyFailed,
        Self::ProbeGuestIpv6Failed,
        Self::ValidateGuestIpv6Failed,
        Self::ReleaseGuestCommandFailed,
    ];
}

#[derive(Debug, thiserror::Error, Eq, PartialEq)]
pub enum AgentVmLifecycleConfigError {
    #[error(transparent)]
    AgentVm(#[from] AgentVmConfigError),
    #[error("container image must not be empty")]
    EmptyImage,
    #[error("CPU count must be at least 1")]
    EmptyCpuCount,
    #[error("memory must be at least 1 MiB")]
    EmptyMemory,
    #[error("IPv4-only guest IPv6 preflight requires an explicit guest command")]
    EmptyGuestCommandForIpv4OnlyNoGuestIpv6,
    #[error("guest environment variable name must not be empty")]
    EmptyGuestEnvName,
    #[error("guest environment variable name must start with ASCII letter or underscore: {0}")]
    InvalidGuestEnvNameStart(String),
    #[error(
        "guest environment variable name must contain only ASCII letters, digits, or underscores: {0}"
    )]
    InvalidGuestEnvNameByte(String),
    #[error("guest environment variable {name} value must not contain NUL or newline bytes")]
    InvalidGuestEnvValue { name: String },
}

#[derive(Debug, thiserror::Error)]
pub enum ProcessInvocationError {
    /// The command could not be spawned at all (missing/non-executable binary,
    /// fork failure). It provably never executed, so it performed no side
    /// effects — start-failure cleanup relies on this to skip cleanup for a
    /// creating step whose command never ran.
    #[error("cannot run {program} {args}: {source}")]
    Run {
        program: String,
        args: String,
        source: std::io::Error,
    },
    /// The command spawned but collecting its exit status/output failed. Unlike
    /// [`Self::Run`], the command *did* execute and may have performed its side
    /// effect before the wait failed, so cleanup must not treat it as a no-op.
    #[error("{program} {args} spawned but collecting its result failed: {source}")]
    WaitOutput {
        program: String,
        args: String,
        source: std::io::Error,
    },
    /// The time ran out, either before the command started or while it was running. In
    /// the second case it was killed, but may have done its work first.
    #[error("{program} {args} did not finish in time")]
    TimedOut { program: String, args: String },
    #[error("{program} {args} failed with status {status}: {stderr}")]
    Failed {
        program: String,
        args: String,
        status: String,
        stderr: String,
    },
    #[error("{program} {args} still lists resource after cleanup: {message}")]
    ResourceStillPresent {
        program: String,
        args: String,
        message: String,
    },
}

/// Errors from one cleanup attempt. Keep the session record so cleanup can be
/// retried.
#[derive(Debug)]
pub struct CleanupErrors {
    count: usize,
    summary: String,
    errors: Vec<ProcessInvocationError>,
}

#[derive(Debug, thiserror::Error)]
pub enum StartFailure {
    #[error(transparent)]
    Process(#[from] ProcessInvocationError),
    /// A network already bearing this session's name existed before we tried to
    /// create it. The name is host-global but ownership is per-state-dir, so it
    /// may belong to another owner; we refuse to create — and, crucially,
    /// start-failure cleanup must not remove it.
    #[error(
        "network {network} already exists before create; refusing (it may belong to another owner)"
    )]
    NetworkAlreadyPresent { network: String },
    /// The pre-create existence probe itself failed, so absence could not be
    /// established. `network create` was never attempted, so nothing was created
    /// — cleanup must remove nothing (a probe failure is not evidence the network
    /// is ours).
    #[error("failed to probe for a pre-existing network before create: {source}")]
    NetworkPresenceProbeFailed {
        #[source]
        source: ProcessInvocationError,
    },
    /// An agent VM already bearing this session's name existed before start. Like
    /// the network, the name is host-global but ownership is per-state-dir, so we
    /// refuse rather than start — and cleanup must not remove the VM.
    #[error("agent VM {vm} already exists before start; refusing (it may belong to another owner)")]
    VmAlreadyPresent { vm: String },
    /// The pre-start VM existence probe itself failed, so VM ownership could not
    /// be established. Cleanup removes the network and PF anchor (ours) but not
    /// the VM.
    #[error("failed to probe for a pre-existing agent VM before start: {source}")]
    VmPresenceProbeFailed {
        #[source]
        source: ProcessInvocationError,
    },
    #[error(transparent)]
    NetworkInspection(#[from] NetworkInspectionError),
    #[error(transparent)]
    GuestIpv6Inspection(#[from] GuestIpv6InspectionError),
    #[error(transparent)]
    GuestEnvironment(#[from] GuestEnvironmentError),
}

#[derive(Debug, thiserror::Error)]
pub enum GuestEnvironmentError {
    #[error("cannot {operation} guest environment file {path}: {source}")]
    Io {
        operation: &'static str,
        path: PathBuf,
        source: std::io::Error,
    },
}

#[derive(Debug, thiserror::Error)]
pub enum AgentVmLifecycleRunError {
    /// This start path has no state store, and the locked profile's release
    /// signal exists only once a store has recorded the attempt to send it.
    /// See [`Ipv6IsolationMode::Ipv4OnlyLockedV1`].
    #[error(
        "the ipv4_only_locked_v1 profile can only be started as a managed session: \
         its release signal is minted by the state store, which this start path has none of"
    )]
    LockedProfileNeedsAStateStore,
    /// The locked prefix was handed a plan that is not a locked one. The two
    /// entry points are not interchangeable: this one stops at the bootstrap
    /// anchor and leaves a session with no VM, which for any other mode is a
    /// half-started session rather than a step.
    #[error("the locked start prefix was given a {mode:?} plan, which it does not start")]
    NotALockedProfile { mode: Ipv6IsolationMode },
    #[error(transparent)]
    Start(Box<StartFailure>),
    #[error("start failed: {original}; cleanup also failed: {cleanup}")]
    CleanupAfterFailure {
        #[source]
        original: Box<StartFailure>,
        cleanup: Box<CleanupErrors>,
    },
}

#[derive(Debug, thiserror::Error)]
pub enum AgentVmSessionManagerError {
    #[error(transparent)]
    State(#[from] AgentVmSessionStateError),
    #[error(transparent)]
    Start(#[from] AgentVmLifecycleRunError),
    #[error(transparent)]
    Stop(#[from] CleanupErrors),
    #[error("start failed: {start}; removing state also failed: {state}")]
    StartStateCleanup {
        start: Box<AgentVmLifecycleRunError>,
        state: Box<AgentVmSessionStateError>,
    },
    #[error(
        "session started but recording running state failed: {state}; starting state remains for cleanup"
    )]
    RunningStateUpdateAfterStart {
        state: Box<AgentVmSessionStateError>,
    },
    /// The VM, firewall, and network cleanup succeeded; only the local state
    /// record removal failed. Retrying managed stop is safe and should remove
    /// the stale record once the state directory is writable again.
    #[error("session stopped but removing state failed: {state}")]
    StateRemoveAfterStop {
        state: Box<AgentVmSessionStateError>,
    },
}

impl From<StartFailure> for AgentVmLifecycleRunError {
    fn from(value: StartFailure) -> Self {
        Self::Start(Box::new(value))
    }
}

impl CleanupErrors {
    fn new(errors: Vec<ProcessInvocationError>) -> Self {
        assert!(!errors.is_empty());
        let summary = errors
            .iter()
            .enumerate()
            .map(|(index, err)| format!("{}: {err}", index + 1))
            .collect::<Vec<_>>()
            .join("; ");
        Self {
            count: errors.len(),
            summary,
            errors,
        }
    }

    pub fn errors(&self) -> &[ProcessInvocationError] {
        &self.errors
    }

    /// Consume into the underlying errors, so a caller running additional cleanup
    /// (e.g. the broker VM teardown) can merge them into one [`CleanupErrors`].
    pub fn into_errors(self) -> Vec<ProcessInvocationError> {
        self.errors
    }
}

impl std::fmt::Display for CleanupErrors {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} cleanup step(s) failed: {}", self.count, self.summary)
    }
}

impl std::error::Error for CleanupErrors {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        self.errors
            .first()
            .map(|err| err as &(dyn std::error::Error + 'static))
    }
}

/// Which resources may need cleanup after this outcome. Returns `None` on
/// success or when the first check failed before creating anything.
///
/// For example, if a VM already uses the requested name, leave it alone and
/// clean up only the firewall and network. If the VM start command ran and
/// then failed, check for a partially started VM too.
pub fn cleanup_step_after_start_outcome(outcome: StartOutcome) -> Option<CompletedStartStep> {
    match outcome {
        StartOutcome::Started | StartOutcome::NetworkAbsenceProbeFailed => None,
        StartOutcome::CreateNetworkFailed
        | StartOutcome::InspectNetworkFailed
        | StartOutcome::ParseNetworkInspectionFailed
        | StartOutcome::ValidateNetworkInspectionFailed => Some(CompletedStartStep::NetworkCreated),
        // A firewall install that *ran* may have loaded the PF anchor before
        // failing (e.g. the helper is killed, or its post-load stdout breaks),
        // since the `pfctl -a … -f` load is atomic but the command can still exit
        // nonzero afterwards. So clean the anchor + network. A true spawn failure
        // (the helper never ran) is demoted to `NetworkCreated` in
        // `cleanup_phase_for_failure`.
        StartOutcome::InstallFirewallFailed | StartOutcome::VmAbsenceProbeFailed => {
            Some(CompletedStartStep::FirewallInstalled)
        }
        StartOutcome::StartVmFailed
        | StartOutcome::InstallGuestIpv6DenyFailed
        | StartOutcome::ProbeGuestIpv6Failed
        | StartOutcome::ValidateGuestIpv6Failed
        | StartOutcome::ReleaseGuestCommandFailed => Some(CompletedStartStep::VmStarted),
    }
}

impl AgentVmSessionStopPlan {
    /// Rebuild a stop plan from the session’s original settings. The subnet
    /// index must be valid for the supplied pool. Use the IPv6 mode and
    /// broker placement from startup even if the daemon’s configuration has
    /// changed.
    pub fn new(
        session_id: SessionId,
        pool: AgentNetworkPool,
        subnet_index: u16,
        ipv6_mode: Ipv6IsolationMode,
        broker_placement: BrokerPlacement,
        tools: AgentVmToolPaths,
    ) -> Result<Self, AgentVmLifecycleConfigError> {
        let network = pool.allocate(subnet_index)?;
        let firewall_ipv6 = firewall_ipv6_cidr_for_mode(ipv6_mode, network);
        Ok(Self {
            session_id,
            pool,
            network,
            firewall_ipv6,
            names: AgentVmNames::for_session(session_id),
            broker_placement,
            tools,
        })
    }

    fn from_validated_parts(
        session_id: SessionId,
        pool: AgentNetworkPool,
        network: AgentNetwork,
        firewall_ipv6: Option<Ipv6Cidr>,
        names: AgentVmNames,
        broker_placement: BrokerPlacement,
        tools: AgentVmToolPaths,
    ) -> Self {
        // Persisted state has already been parsed and cross-checked against the
        // pool, subnet index, session-derived names, and IPv6 mode. Reusing the
        // recorded network keeps cleanup tied to exactly the facts that start
        // persisted, rather than reinterpreting caller-supplied stop arguments.
        Self {
            session_id,
            pool,
            network,
            firewall_ipv6,
            names,
            broker_placement,
            tools,
        }
    }

    pub fn session_id(&self) -> SessionId {
        self.session_id
    }

    pub fn network(&self) -> AgentNetwork {
        self.network
    }

    pub fn names(&self) -> &AgentVmNames {
        &self.names
    }

    /// List the removal commands for display. Use [`stop_agent_vm_session`]
    /// to run them with the checks that keep the firewall in place until the
    /// VM is gone.
    pub fn stop_invocations(&self) -> Vec<ProcessInvocation> {
        // Both placements remove the agent VM and its host PF anchor: an
        // `--internal` network blocks internet egress but not host reachability,
        // so the agent VM is PF-filtered from host services in vm mode too. Only
        // the shared network differs — in vm mode the broker arm owns and removes
        // it, so the agent teardown leaves it alone.
        let mut invocations = self.vm_removal_invocations();
        invocations.push(self.remove_firewall_invocation());
        if self.broker_placement == BrokerPlacement::Host {
            invocations.extend(self.network_removal_invocations());
        }
        invocations
    }

    fn vm_removal_invocations(&self) -> Vec<ProcessInvocation> {
        vec![
            ProcessInvocation::new(
                self.tools.container.clone(),
                ["rm".to_string(), "-f".to_string(), self.names.vm.clone()],
            ),
            ProcessInvocation::new(
                self.tools.container.clone(),
                ["stop".to_string(), self.names.vm.clone()],
            ),
            ProcessInvocation::new(
                self.tools.container.clone(),
                ["delete".to_string(), self.names.vm.clone()],
            ),
            ProcessInvocation::new(
                self.tools.container.clone(),
                ["rm".to_string(), self.names.vm.clone()],
            ),
        ]
    }

    fn vm_presence_probe(&self) -> ResourcePresenceProbe {
        ResourcePresenceProbe::new(
            ProcessInvocation::new(
                self.tools.container.clone(),
                [
                    "list".to_string(),
                    "--all".to_string(),
                    "--quiet".to_string(),
                ],
            ),
            self.names.vm.clone(),
        )
    }

    /// The pf-helper removal. As for install, the pools are not passed: the
    /// helper validates the subnet against its root-owned policy file.
    fn remove_firewall_invocation(&self) -> ProcessInvocation {
        let mut args = vec![
            self.tools.pf_helper.as_os_str().to_os_string(),
            OsString::from("remove"),
            OsString::from("--session-id"),
            OsString::from(self.session_id.to_string()),
            OsString::from("--ipv4-cidr"),
            OsString::from(self.network.ipv4().to_string()),
        ];
        if let Some(ipv6) = self.firewall_ipv6 {
            args.extend([
                OsString::from("--ipv6-cidr"),
                OsString::from(ipv6.to_string()),
            ]);
        }
        ProcessInvocation::new(self.tools.sudo.clone(), args)
    }

    fn network_removal_invocations(&self) -> Vec<ProcessInvocation> {
        vec![
            ProcessInvocation::new(
                self.tools.container.clone(),
                [
                    "network".to_string(),
                    "rm".to_string(),
                    self.names.network.clone(),
                ],
            ),
            ProcessInvocation::new(
                self.tools.container.clone(),
                [
                    "network".to_string(),
                    "delete".to_string(),
                    self.names.network.clone(),
                ],
            ),
        ]
    }

    fn network_presence_probe(&self) -> ResourcePresenceProbe {
        ResourcePresenceProbe::new(
            ProcessInvocation::new(
                self.tools.container.clone(),
                [
                    "network".to_string(),
                    "list".to_string(),
                    "--quiet".to_string(),
                ],
            ),
            self.names.network.clone(),
        )
    }
}

impl AgentVmNames {
    /// Derive the same network and VM names for startup and cleanup. The
    /// names are shared across the host, so use a fresh ID for each session.
    pub fn for_session(session_id: SessionId) -> Self {
        let names = Self {
            network: format!("writ-agent-net-{session_id}"),
            vm: format!("writ-agent-vm-{session_id}"),
        };
        debug_assert!(names.network.len() <= 63);
        debug_assert!(names.vm.len() <= 63);
        names
    }

    pub fn network(&self) -> &str {
        &self.network
    }

    pub fn vm(&self) -> &str {
        &self.vm
    }
}

impl ContainerImage {
    /// Reject an empty or whitespace-only image name. The host checks whether
    /// the image exists later.
    pub fn new(image: impl Into<String>) -> Result<Self, AgentVmLifecycleConfigError> {
        let image = image.into();
        if image.trim().is_empty() {
            return Err(AgentVmLifecycleConfigError::EmptyImage);
        }
        Ok(Self(image))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Debug for AgentVmGuestEnvVar {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AgentVmGuestEnvVar")
            .field("name", &self.name)
            .field("value", &"<redacted>")
            .finish()
    }
}

impl AgentVmGuestEnvVar {
    /// Use a shell variable name and a single-line value without NUL bytes.
    /// Choose values that Apple’s environment file parser preserves
    /// literally. Avoid leading or trailing whitespace, `#` and extra `=`
    /// characters.
    pub fn new(
        name: impl Into<String>,
        value: impl Into<String>,
    ) -> Result<Self, AgentVmLifecycleConfigError> {
        let name = name.into();
        let value = value.into();
        validate_guest_env_name(&name)?;
        if value
            .bytes()
            .any(|byte| matches!(byte, b'\0' | b'\n' | b'\r'))
        {
            return Err(AgentVmLifecycleConfigError::InvalidGuestEnvValue { name });
        }
        Ok(Self { name, value })
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn value(&self) -> &str {
        &self.value
    }
}

pub(crate) struct TempGuestEnvFile {
    path: PathBuf,
}

impl TempGuestEnvFile {
    pub(crate) fn create(vars: &[AgentVmGuestEnvVar]) -> Result<Self, GuestEnvironmentError> {
        let path = std::env::temp_dir().join(format!("writ-agent-vm-env-{}", Uuid::new_v4()));
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options
            .open(&path)
            .map_err(|source| GuestEnvironmentError::Io {
                operation: "create",
                path: path.clone(),
                source,
            })?;
        for var in vars {
            writeln!(file, "{}={}", var.name(), var.value()).map_err(|source| {
                GuestEnvironmentError::Io {
                    operation: "write",
                    path: path.clone(),
                    source,
                }
            })?;
        }
        file.sync_all()
            .map_err(|source| GuestEnvironmentError::Io {
                operation: "sync",
                path: path.clone(),
                source,
            })?;
        Ok(Self { path })
    }

    pub(crate) fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempGuestEnvFile {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

impl AgentVmResources {
    /// Set the CPU count and memory in MiB. Both must be greater than zero.
    pub fn new(cpus: u16, memory_mib: u32) -> Result<Self, AgentVmLifecycleConfigError> {
        if cpus == 0 {
            return Err(AgentVmLifecycleConfigError::EmptyCpuCount);
        }
        if memory_mib == 0 {
            return Err(AgentVmLifecycleConfigError::EmptyMemory);
        }
        Ok(Self { cpus, memory_mib })
    }

    pub fn cpus(self) -> u16 {
        self.cpus
    }

    pub fn memory_mib(self) -> u32 {
        self.memory_mib
    }
}

impl AgentVmToolPaths {
    /// Record the executable paths. The tools need only be present when their
    /// commands run.
    pub fn new(
        container: impl Into<PathBuf>,
        pf_helper: impl Into<PathBuf>,
        sudo: impl Into<PathBuf>,
    ) -> Self {
        Self {
            container: container.into(),
            pf_helper: pf_helper.into(),
            sudo: sudo.into(),
            cleanup_time_limit: CLEANUP_TIME_LIMIT,
        }
    }

    /// Don't make a test wait for the whole [`CLEANUP_TIME_LIMIT`].
    #[cfg(test)]
    pub(crate) fn with_cleanup_time_limit(mut self, limit: std::time::Duration) -> Self {
        self.cleanup_time_limit = limit;
        self
    }

    pub fn container(&self) -> &Path {
        &self.container
    }

    /// The privileged PF helper, always invoked through [`Self::sudo`].
    pub fn pf_helper(&self) -> &Path {
        &self.pf_helper
    }

    pub fn sudo(&self) -> &Path {
        &self.sudo
    }
}

impl AgentVmStartInvocation {
    pub fn program(&self) -> &Path {
        self.invocation().program()
    }

    pub fn args_lossy(&self) -> Vec<String> {
        self.invocation().args_lossy()
    }

    /// Show the command with shell quoting and a placeholder for any guest
    /// environment file.
    pub fn display_shell(&self) -> String {
        match self {
            Self::Static(invocation) => invocation.display_shell(),
            Self::RuntimeGuestEnvFile { display_shell, .. } => display_shell.clone(),
        }
    }

    fn invocation(&self) -> &ProcessInvocation {
        match self {
            Self::Static(invocation) | Self::RuntimeGuestEnvFile { invocation, .. } => invocation,
        }
    }
}

impl AgentVmStartStep {
    /// Show which command this step would run. A dry run cannot show the
    /// result of a check that depends on the command’s output.
    pub fn into_display_invocation(self) -> AgentVmStartInvocation {
        match self {
            Self::ProbeNetworkAbsent(probe) | Self::ProbeVmAbsent(probe) => {
                AgentVmStartInvocation::Static(probe.into_invocation())
            }
            Self::CreateNetwork(inv)
            | Self::InspectAndValidateNetwork(inv)
            | Self::InstallFirewall(inv)
            | Self::InstallGuestIpv6Deny(inv)
            | Self::ReleaseGuestCommand(inv) => AgentVmStartInvocation::Static(inv),
            Self::StartVm(inv) => inv,
            Self::ProbeAndValidateGuestIpv6 { probe_invocation } => {
                AgentVmStartInvocation::Static(probe_invocation)
            }
        }
    }
}

/// Cleanup phase to run if `step` fails, or `None` when its failure leaves
/// nothing to clean. The absence-probe steps create nothing themselves, so their
/// phase reflects only what earlier steps created: `ProbeNetworkAbsent` runs
/// first (nothing yet → `None`), while `ProbeVmAbsent` runs after the network and
/// PF anchor exist (→ `FirewallInstalled`, network + PF, no VM). `InstallFirewall`
/// may have loaded its anchor before failing, so it too cleans back through
/// `FirewallInstalled` (a true spawn failure is demoted in
/// `cleanup_phase_for_failure`). The property test
/// `step_cleanup_phase_agrees_with_outcome_oracle` pins this to
/// [`cleanup_step_after_start_outcome`] for every outcome the step can produce.
pub fn step_cleanup_phase(step: &AgentVmStartStep) -> Option<CompletedStartStep> {
    match step {
        AgentVmStartStep::ProbeNetworkAbsent(_) => None,
        AgentVmStartStep::CreateNetwork(_) | AgentVmStartStep::InspectAndValidateNetwork(_) => {
            Some(CompletedStartStep::NetworkCreated)
        }
        AgentVmStartStep::InstallFirewall(_) | AgentVmStartStep::ProbeVmAbsent(_) => {
            Some(CompletedStartStep::FirewallInstalled)
        }
        AgentVmStartStep::StartVm(_)
        | AgentVmStartStep::InstallGuestIpv6Deny(_)
        | AgentVmStartStep::ProbeAndValidateGuestIpv6 { .. }
        | AgentVmStartStep::ReleaseGuestCommand(_) => Some(CompletedStartStep::VmStarted),
    }
}

/// Every [`StartOutcome`] (other than `Started`) the step can produce on
/// failure. The runner is required to use only these outcomes for the step.
pub fn step_failure_outcomes(step: &AgentVmStartStep) -> Vec<StartOutcome> {
    match step {
        AgentVmStartStep::ProbeNetworkAbsent(_) => vec![StartOutcome::NetworkAbsenceProbeFailed],
        AgentVmStartStep::CreateNetwork(_) => vec![StartOutcome::CreateNetworkFailed],
        AgentVmStartStep::InspectAndValidateNetwork(_) => vec![
            StartOutcome::InspectNetworkFailed,
            StartOutcome::ParseNetworkInspectionFailed,
            StartOutcome::ValidateNetworkInspectionFailed,
        ],
        AgentVmStartStep::InstallFirewall(_) => vec![StartOutcome::InstallFirewallFailed],
        AgentVmStartStep::ProbeVmAbsent(_) => vec![StartOutcome::VmAbsenceProbeFailed],
        AgentVmStartStep::StartVm(_) => vec![StartOutcome::StartVmFailed],
        AgentVmStartStep::InstallGuestIpv6Deny(_) => {
            vec![StartOutcome::InstallGuestIpv6DenyFailed]
        }
        AgentVmStartStep::ProbeAndValidateGuestIpv6 { .. } => vec![
            StartOutcome::ProbeGuestIpv6Failed,
            StartOutcome::ValidateGuestIpv6Failed,
        ],
        AgentVmStartStep::ReleaseGuestCommand(_) => vec![StartOutcome::ReleaseGuestCommandFailed],
    }
}

impl ResourcePresenceProbe {
    fn new(invocation: ProcessInvocation, name: String) -> Self {
        Self { invocation, name }
    }

    fn contains_resource(&self) -> Result<bool, ProcessInvocationError> {
        self.contains_resource_in(self.invocation.output()?)
    }

    fn contains_resource_before(
        &self,
        deadline: CleanupDeadline,
    ) -> Result<bool, ProcessInvocationError> {
        self.contains_resource_in(self.invocation.output_before(deadline)?)
    }

    fn contains_resource_in(
        &self,
        output: std::process::Output,
    ) -> Result<bool, ProcessInvocationError> {
        if !output.status.success() {
            return Err(self.invocation.failed_from_output(output));
        }
        Ok(resource_list_contains_exact_line(
            &output.stdout,
            &self.name,
        ))
    }

    fn resource_still_present(&self, message: impl Into<String>) -> ProcessInvocationError {
        self.invocation.resource_still_present(message)
    }

    /// The underlying list command, for projecting the probe into the dry-run
    /// start-invocation sequence.
    fn into_invocation(self) -> ProcessInvocation {
        self.invocation
    }
}

impl BrokerUrl {
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Run an already admitted plan without saving a session record. On failure,
/// try to remove the resources this attempt may have created. A locked plan
/// needs the state store to release the guest, so this function rejects it
/// before creating anything.
///
/// Use a fresh session ID for every start on this host, including starts in
/// other state directories. This function checks for existing networks and
/// VMs before creating them. It cannot prevent two simultaneous starts with
/// the same ID from passing both checks. The daemon’s outer cleanup can
/// remove either session’s resources by name, regardless of the
/// [`AgentVmOwnerToken`] label.
pub fn start_agent_vm_session(plan: &AgentVmSessionPlan) -> Result<(), AgentVmLifecycleRunError> {
    if !plan.ipv6_mode().startable_without_a_state_store() {
        return Err(AgentVmLifecycleRunError::LockedProfileNeedsAStateStore);
    }
    run_start_steps(plan)
}

/// For a locked session, prepare the network and initial firewall and check
/// that the VM name is free. The daemon must still run
/// [`AgentVmSessionPlan::locked_start_sequence`] to create and release the
/// guest.
fn start_locked_session_prefix(plan: &AgentVmSessionPlan) -> Result<(), AgentVmLifecycleRunError> {
    let mode = plan.ipv6_mode();
    if mode != Ipv6IsolationMode::Ipv4OnlyLockedV1 {
        return Err(AgentVmLifecycleRunError::NotALockedProfile { mode });
    }
    run_start_steps(plan)
}

/// Run each step the plan describes, cleaning up after the first failure.
fn run_start_steps(plan: &AgentVmSessionPlan) -> Result<(), AgentVmLifecycleRunError> {
    for step in plan.start_steps() {
        if let Err((failure, outcome)) = run_start_step(plan, &step) {
            return fail_after_cleanup(failure, plan, outcome);
        }
    }
    Ok(())
}

/// Execute a single start step. Errors carry the [`StartOutcome`] the runner
/// reports to [`fail_after_cleanup`]; the property test
/// `step_cleanup_phase_agrees_with_outcome_oracle` pins the outcome set per
/// step type to [`cleanup_step_after_start_outcome`].
fn run_start_step(
    plan: &AgentVmSessionPlan,
    step: &AgentVmStartStep,
) -> Result<(), (StartFailure, StartOutcome)> {
    match step {
        // Prove absence before creating. The network name is host-global but
        // ownership is per-state-dir (or the caller may be the unmanaged raw
        // path), so a network already bearing this session's name is not ours to
        // create — nor, on a later failure, to remove. Refuse rather than risk
        // disrupting another owner's live session. Only after this confirms
        // absence does CreateNetwork run, so a create failure can safely be
        // cleaned as our own partial creation. Best-effort: a concurrent creator
        // in the window between this probe and create still races; true
        // exclusivity needs the managed state-store lock.
        AgentVmStartStep::ProbeNetworkAbsent(probe) => match probe.contains_resource() {
            Ok(true) => Err((
                StartFailure::NetworkAlreadyPresent {
                    network: plan.names().network().to_string(),
                },
                StartOutcome::NetworkAbsenceProbeFailed,
            )),
            Ok(false) => Ok(()),
            // The probe failed, so create never ran and nothing was created:
            // the outcome maps to no teardown.
            Err(source) => Err((
                StartFailure::NetworkPresenceProbeFailed { source },
                StartOutcome::NetworkAbsenceProbeFailed,
            )),
        },
        AgentVmStartStep::CreateNetwork(invocation) => invocation
            .run()
            .map_err(|err| (err.into(), StartOutcome::CreateNetworkFailed)),
        AgentVmStartStep::InspectAndValidateNetwork(invocation) => {
            let output = match invocation.output() {
                Ok(out) if out.status.success() => out,
                Ok(out) => {
                    return Err((
                        invocation.failed_from_output(out).into(),
                        StartOutcome::InspectNetworkFailed,
                    ));
                }
                Err(err) => return Err((err.into(), StartOutcome::InspectNetworkFailed)),
            };
            let inspection =
                AppleNetworkInspection::parse(&String::from_utf8_lossy(&output.stdout))
                    .map_err(|err| (err.into(), StartOutcome::ParseNetworkInspectionFailed))?;
            plan.validate_network_inspection(&inspection)
                .map_err(|err| (err.into(), StartOutcome::ValidateNetworkInspectionFailed))
        }
        AgentVmStartStep::InstallFirewall(invocation) => invocation
            .run()
            .map_err(|err| (err.into(), StartOutcome::InstallFirewallFailed)),
        // Prove the agent VM absent before starting it (the network and PF anchor
        // already exist and are ours). A present or unprobeable VM is not ours, so
        // refuse — cleanup then removes the network and PF but not the VM.
        AgentVmStartStep::ProbeVmAbsent(probe) => match probe.contains_resource() {
            Ok(true) => Err((
                StartFailure::VmAlreadyPresent {
                    vm: plan.names().vm().to_string(),
                },
                StartOutcome::VmAbsenceProbeFailed,
            )),
            Ok(false) => Ok(()),
            Err(source) => Err((
                StartFailure::VmPresenceProbeFailed { source },
                StartOutcome::VmAbsenceProbeFailed,
            )),
        },
        AgentVmStartStep::StartVm(_) => plan
            .run_start_vm_invocation()
            .map_err(|err| (err, StartOutcome::StartVmFailed)),
        AgentVmStartStep::InstallGuestIpv6Deny(invocation) => invocation
            .run()
            .map_err(|err| (err.into(), StartOutcome::InstallGuestIpv6DenyFailed)),
        AgentVmStartStep::ProbeAndValidateGuestIpv6 { probe_invocation } => {
            let inspection = wait_for_guest_ipv6_inspection(probe_invocation)
                .map_err(|err| (err, StartOutcome::ProbeGuestIpv6Failed))?;
            inspection
                .require_no_routable_ipv6()
                .map_err(|err| (err.into(), StartOutcome::ValidateGuestIpv6Failed))
        }
        AgentVmStartStep::ReleaseGuestCommand(invocation) => invocation
            .run()
            .map_err(|err| (err.into(), StartOutcome::ReleaseGuestCommandFailed)),
    }
}

/// Remove the agent VM and confirm it has gone before removing the firewall
/// rules. A host broker’s session also removes the network. A dedicated
/// broker VM manages its shared network separately.
///
/// If cleanup fails, preserve the session details and retry. An already
/// absent VM or network counts as removed.
pub fn stop_agent_vm_session(plan: &AgentVmSessionStopPlan) -> Result<(), CleanupErrors> {
    run_stop_plan_cleanup(plan, CleanupDeadline::after(plan.tools.cleanup_time_limit))
}

/// Reserve the subnet, boot the VM and mark the session as running. Hold the
/// store lock throughout so a concurrent stop cannot remove the record during
/// boot.
///
/// To boot unrelated sessions in parallel, use
/// [`claim_agent_vm_session_subnet`] with a lock per session. Locked profiles
/// need [`complete_locked_session_prefix`] and the remaining locked startup
/// steps.
pub fn start_managed_agent_vm_session(
    store: &AgentVmSessionStateStore,
    plan: &AgentVmSessionPlan,
) -> Result<AgentVmSessionState, AgentVmSessionManagerError> {
    let _lock = store.lock_store()?;
    let starting = store.create_starting_unlocked(plan)?;
    if let Err(start) = start_agent_vm_session(plan) {
        if start_failure_left_dirty_infrastructure(&start) {
            return Err(start.into());
        }
        return match store.remove_unlocked(plan.session_id()) {
            Ok(()) => Err(start.into()),
            Err(state) => Err(AgentVmSessionManagerError::StartStateCleanup {
                start: Box::new(start),
                state: Box::new(state),
            }),
        };
    }
    store.mark_running_unlocked(&starting).map_err(|state| {
        AgentVmSessionManagerError::RunningStateUpdateAfterStart {
            state: Box::new(state),
        }
    })
}

/// Reserve a subnet by saving a `Starting` record. Hold a lock for this
/// session from before the claim until startup finishes. A concurrent stop
/// must take the same lock, or it could remove the record before the VM
/// starts.
///
/// The store lock covers the write only, so other sessions can boot in
/// parallel. Only one process may own the state directory. See
/// [`AgentVmSessionStateStore`].
pub fn claim_agent_vm_session_subnet(
    store: &AgentVmSessionStateStore,
    plan: &AgentVmSessionPlan,
) -> Result<AgentVmSessionState, AgentVmSessionManagerError> {
    Ok(store.create_starting(plan)?)
}

/// Boot the VM and mark the record returned by
/// [`claim_agent_vm_session_subnet`] as running. Keep the session lock
/// throughout. The store lock is free during boot.
pub fn complete_agent_vm_session_start(
    store: &AgentVmSessionStateStore,
    plan: &AgentVmSessionPlan,
    starting: AgentVmSessionState,
) -> Result<AgentVmSessionState, AgentVmSessionManagerError> {
    run_start_rolling_back_the_claim(store, plan, start_agent_vm_session)?;
    store.mark_running(&starting).map_err(|state| {
        AgentVmSessionManagerError::RunningStateUpdateAfterStart {
            state: Box::new(state),
        }
    })
}

/// Prepare a locked session’s network and initial firewall after claiming its
/// subnet. Success leaves the record in
/// [`LockedPhase::Claimed`](crate::agent_vm_locked_lifecycle::LockedPhase::Claimed).
/// Once the broker is listening, call
/// [`run_locked_start`](crate::agent_vm_locked_session::run_locked_start) to
/// start and release the guest.
pub fn complete_locked_session_prefix(
    store: &AgentVmSessionStateStore,
    plan: &AgentVmSessionPlan,
) -> Result<(), AgentVmSessionManagerError> {
    run_start_rolling_back_the_claim(store, plan, start_locked_session_prefix)
}

/// Remove the claim after a failed start only if cleanup succeeded. Otherwise
/// the next cleanup attempt needs that record.
fn run_start_rolling_back_the_claim(
    store: &AgentVmSessionStateStore,
    plan: &AgentVmSessionPlan,
    start: impl FnOnce(&AgentVmSessionPlan) -> Result<(), AgentVmLifecycleRunError>,
) -> Result<(), AgentVmSessionManagerError> {
    let Err(start) = start(plan) else {
        return Ok(());
    };
    if start_failure_left_dirty_infrastructure(&start) {
        return Err(start.into());
    }
    match store.remove(plan.session_id()) {
        Ok(()) => Err(start.into()),
        Err(state) => Err(AgentVmSessionManagerError::StartStateCleanup {
            start: Box::new(start),
            state: Box::new(state),
        }),
    }
}

fn start_failure_left_dirty_infrastructure(error: &AgentVmLifecycleRunError) -> bool {
    matches!(error, AgentVmLifecycleRunError::CleanupAfterFailure { .. })
}

/// Stop a session and remove its record. Hold the store lock throughout so a
/// concurrent start cannot reuse this session’s resources.
pub fn stop_managed_agent_vm_session(
    store: &AgentVmSessionStateStore,
    session_id: SessionId,
    tools: AgentVmToolPaths,
) -> Result<(), AgentVmSessionManagerError> {
    let _lock = store.lock_store()?;
    let state = store.load_unlocked(session_id)?;
    cleanup_managed_agent_vm_session_unlocked(&state, tools)?;
    remove_managed_agent_vm_session_state_unlocked(store, session_id)
}

/// Tear down the VM, firewall and network while keeping the session record
/// for retries. Once audit closure, HTTP shutdown and the remaining cleanup
/// succeed, call [`remove_managed_agent_vm_session_state`].
///
/// Hold the same session lock across both calls. The store lock protects only
/// the initial read, so other sessions can stop in parallel.
pub fn cleanup_managed_agent_vm_session(
    store: &AgentVmSessionStateStore,
    session_id: SessionId,
    tools: AgentVmToolPaths,
) -> Result<(), AgentVmSessionManagerError> {
    let state = store.load(session_id)?;
    cleanup_managed_agent_vm_session_unlocked(&state, tools)
}

/// Remove the session record after all cleanup succeeds. Keep the lock held
/// since [`cleanup_managed_agent_vm_session`] until this returns.
pub fn remove_managed_agent_vm_session_state(
    store: &AgentVmSessionStateStore,
    session_id: SessionId,
) -> Result<(), AgentVmSessionManagerError> {
    store
        .remove(session_id)
        .map_err(|state| AgentVmSessionManagerError::StateRemoveAfterStop {
            state: Box::new(state),
        })
}

fn remove_managed_agent_vm_session_state_unlocked(
    store: &AgentVmSessionStateStore,
    session_id: SessionId,
) -> Result<(), AgentVmSessionManagerError> {
    store.remove_unlocked(session_id).map_err(|state| {
        AgentVmSessionManagerError::StateRemoveAfterStop {
            state: Box::new(state),
        }
    })
}

fn cleanup_managed_agent_vm_session_unlocked(
    state: &AgentVmSessionState,
    tools: AgentVmToolPaths,
) -> Result<(), AgentVmSessionManagerError> {
    // No wildcard: adding a future status must revisit managed-stop cleanup
    // semantics before this match compiles.
    match state.status() {
        // A managed start that failed during rollback intentionally leaves a
        // Starting record behind. It carries the same cleanup facts as a
        // Running record, so managed stop must accept both.
        AgentVmSessionStateStatus::Starting | AgentVmSessionStateStatus::Running => {}
    }
    // Capture the container tool before `to_stop_plan` consumes `tools`; the vm
    // placement broker teardown needs it after the agent VM is stopped.
    let container = tools.container().to_path_buf();
    let deadline = CleanupDeadline::after(tools.cleanup_time_limit);
    let agent_result = run_stop_plan_cleanup(&state.to_stop_plan(tools), deadline);
    // A clean agent teardown means the agent VM was proven absent (and its
    // firewall/network cleanup succeeded) — the precondition for removing the shared
    // internal network the broker arm owns. A conservative proxy: if any agent-side
    // step errored we preserve the shared network, fail closed, and let a later
    // retry remove it once the agent VM is provably gone.
    let agent_vm_absent = agent_result.is_ok();
    let mut errors = match agent_result {
        Ok(()) => Vec::new(),
        Err(agent) => agent.into_errors(),
    };
    // For vm placement the broker arm owns a dedicated broker VM plus the shared
    // network the agent only joined; tear them down *after* the agent VM is gone.
    // Idempotent + absence-based like the agent VM/network cleanup, so lagging Apple
    // Container removals and already-absent resources on retry don't fail the stop.
    // The shared-network step is gated on `agent_vm_absent` so a possibly-live agent
    // is never stranded off its network prematurely. Failures are collected
    // alongside the agent ones. All names derive from session identity, so no launch
    // plan is needed. (The per-session host material dir — copied secrets included —
    // is removed by the daemon, which owns that path policy.)
    if state.broker_placement() == BrokerPlacement::Vm
        && let Err(broker) = run_broker_vm_cleanup_until_absent(
            &container,
            state.session_id(),
            state.names().network(),
            agent_vm_absent,
            deadline,
        )
    {
        errors.extend(broker.into_errors());
    }
    finish_cleanup_errors(errors).map_err(Into::into)
}

fn derive_session_network(
    session_id: SessionId,
    pool: AgentNetworkPool,
    subnet_index: u16,
) -> Result<(AgentNetwork, AgentVmNames), AgentVmLifecycleConfigError> {
    Ok((
        pool.allocate(subnet_index)?,
        AgentVmNames::for_session(session_id),
    ))
}

fn firewall_ipv6_cidr_for_mode(
    ipv6_mode: Ipv6IsolationMode,
    network: AgentNetwork,
) -> Option<Ipv6Cidr> {
    ipv6_mode.has_firewall_ipv6_cidr().then(|| network.ipv6())
}

fn validate_guest_env_name(name: &str) -> Result<(), AgentVmLifecycleConfigError> {
    let Some(first) = name.bytes().next() else {
        return Err(AgentVmLifecycleConfigError::EmptyGuestEnvName);
    };
    if !first.is_ascii_alphabetic() && first != b'_' {
        return Err(AgentVmLifecycleConfigError::InvalidGuestEnvNameStart(
            name.to_string(),
        ));
    }
    if !name
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
    {
        return Err(AgentVmLifecycleConfigError::InvalidGuestEnvNameByte(
            name.to_string(),
        ));
    }
    Ok(())
}

fn resource_list_contains_exact_line(raw: &[u8], name: &str) -> bool {
    String::from_utf8_lossy(raw)
        .lines()
        .any(|line| line.trim() == name)
}

fn wait_for_guest_ipv6_inspection(
    invocation: &ProcessInvocation,
) -> Result<GuestIpv6Inspection, StartFailure> {
    for attempt in 0..GUEST_IPV6_PROBE_ATTEMPTS {
        let err = match invocation.output() {
            Ok(output) if output.status.success() => {
                return Ok(GuestIpv6Inspection::parse(&String::from_utf8_lossy(
                    &output.stdout,
                ))?);
            }
            Ok(output)
                if output.status.code() == Some(77)
                    && String::from_utf8_lossy(&output.stdout)
                        .contains(GUEST_IPV6_PROBE_UNAVAILABLE_MARKER) =>
            {
                return Err(GuestIpv6InspectionError::ProbeToolUnavailable.into());
            }
            Ok(output) => invocation.failed_from_output(output),
            Err(err) => err,
        };
        if attempt + 1 == GUEST_IPV6_PROBE_ATTEMPTS {
            return Err(err.into());
        }
        std::thread::sleep(GUEST_IPV6_PROBE_DELAY);
    }
    unreachable!("GUEST_IPV6_PROBE_ATTEMPTS > 0 ensures the loop body always returns")
}

fn shell_quote(raw: &str) -> String {
    if !raw.is_empty()
        && raw
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | '/' | ':' | '='))
    {
        raw.to_string()
    } else {
        format!("'{}'", raw.replace('\'', "'\\''"))
    }
}

#[cfg(test)]
mod cleanup_tests;
#[cfg(test)]
mod guest_env_tests;
#[cfg(test)]
mod invocation_tests;
#[cfg(test)]
mod network_inspection_tests;
/// The configuration boundary: which profiles are recognised, which admit a
/// session, and what an older binary does with a spelling it has never seen.
#[cfg(test)]
mod configured_profile_tests {
    use super::*;

    /// A profile and the mode it admits to are spelled the same.
    ///
    /// The two types are now the same set, so what an operator wrote in
    /// `ipv6_mode` is what a state record for that session says — and an
    /// operator reading a record is reading their own word back. A pairing
    /// that drifted would make the config and the record disagree about one
    /// session while both remaining valid.
    ///
    /// The list is written out and its length checked, so a variant added to
    /// either side has to be paired here rather than inherit an answer.
    #[test]
    fn a_profile_and_the_mode_it_admits_to_are_spelled_the_same() {
        let pairs = [
            (
                ConfiguredIpv6Profile::DualStackRequired,
                Ipv6IsolationMode::DualStackRequired,
            ),
            (
                ConfiguredIpv6Profile::Ipv4OnlyNoGuestIpv6,
                Ipv6IsolationMode::Ipv4OnlyNoGuestIpv6,
            ),
            (
                ConfiguredIpv6Profile::Ipv4OnlyLockedV1,
                Ipv6IsolationMode::Ipv4OnlyLockedV1,
            ),
        ];
        assert_eq!(pairs.len(), Ipv6IsolationMode::ALL.len());
        for (profile, mode) in pairs {
            assert_eq!(
                serde_json::to_string(&profile).unwrap(),
                serde_json::to_string(&mode).unwrap(),
                "{profile:?}"
            );
        }
    }

    /// An older binary's spelling of the mode, which is the point of this
    /// test: a set with no locked variant.
    ///
    /// Written out rather than borrowed from the production type. Until the
    /// locked mode existed, [`Ipv6IsolationMode`] *was* this set and could
    /// stand in for the older binary; now that it has the variant, a stand-in
    /// has to be something that does not.
    #[derive(Debug, serde::Deserialize)]
    #[serde(rename_all = "snake_case")]
    enum OlderIpv6IsolationMode {
        #[allow(dead_code)]
        DualStackRequired,
        #[allow(dead_code)]
        Ipv4OnlyNoGuestIpv6,
    }

    /// The new spelling parses here, and is refused by a binary that predates
    /// it — which is what makes rolling back fail closed.
    ///
    /// An older `writd` reads `ipv4_only_locked_v1` as an unknown variant and
    /// refuses to start, rather than falling back to some default and running
    /// a config it does not understand. That is the behaviour a rollback
    /// depends on, so it is asserted rather than assumed.
    #[test]
    fn the_locked_spelling_parses_here_and_is_unknown_to_an_older_binary() {
        assert_eq!(
            serde_json::from_str::<ConfiguredIpv6Profile>("\"ipv4_only_locked_v1\"").unwrap(),
            ConfiguredIpv6Profile::Ipv4OnlyLockedV1
        );
        assert_eq!(
            serde_json::from_str::<Ipv6IsolationMode>("\"ipv4_only_locked_v1\"").unwrap(),
            Ipv6IsolationMode::Ipv4OnlyLockedV1
        );
        // Exactly what an older binary's field type does with it.
        assert!(serde_json::from_str::<OlderIpv6IsolationMode>("\"ipv4_only_locked_v1\"").is_err());

        // The spellings that binary does know still mean the same thing to it.
        for spelling in ["dual_stack_required", "ipv4_only_no_guest_ipv6"] {
            let quoted = format!("\"{spelling}\"");
            assert!(
                serde_json::from_str::<OlderIpv6IsolationMode>(&quoted).is_ok(),
                "{spelling}"
            );
            assert!(
                serde_json::from_str::<Ipv6IsolationMode>(&quoted).is_ok(),
                "{spelling}"
            );
            assert!(
                serde_json::from_str::<ConfiguredIpv6Profile>(&quoted).is_ok(),
                "{spelling}"
            );
        }
    }
}

#[cfg(test)]
mod state_schema_tests;
#[cfg(test)]
mod state_store_tests;
#[cfg(test)]
pub(crate) mod test_support;

/// Property-based specification for `agent_vm_lifecycle`.
///
/// The example/edge-case tests in the sibling `*_tests` modules pin
/// specific scenarios; this module asserts the same contracts hold
/// for *arbitrary* inputs — plan/pool allocation, the start-outcome →
/// cleanup mapping, network-inspection matching, guest IPv6 posture
/// and persisted-state round-tripping.
#[cfg(test)]
mod spec {
    use super::test_support::*;
    use super::*;
    use crate::core::BrokerPort;
    use proptest::prelude::*;
    use std::net::{Ipv4Addr, Ipv6Addr};
    use uuid::Uuid;

    fn arb_broker_ports_and_range() -> impl Strategy<Value = (BrokerPorts, BrokerPortRange)> {
        (
            prop::collection::vec(1024u16..=65535, 1..=4),
            0u16..=1024,
            0u16..=1024,
        )
            .prop_map(|(ports, min_slack, max_slack)| {
                let broker_ports = BrokerPorts::new(
                    ports
                        .iter()
                        .copied()
                        .map(BrokerPort::new)
                        .collect::<Result<Vec<_>, _>>()
                        .unwrap(),
                )
                .unwrap();
                let min_port = broker_ports
                    .as_slice()
                    .iter()
                    .map(|port| port.get())
                    .min()
                    .unwrap();
                let max_port = broker_ports
                    .as_slice()
                    .iter()
                    .map(|port| port.get())
                    .max()
                    .unwrap();
                let range_min = min_port.saturating_sub(min_slack).max(1024);
                let range_max = max_port.saturating_add(max_slack);
                (
                    broker_ports,
                    BrokerPortRange::new(range_min, range_max).unwrap(),
                )
            })
    }

    fn arb_plan() -> impl Strategy<Value = AgentVmSessionPlan> {
        (
            any::<u128>(),
            any::<u8>(),
            any::<u8>(),
            any::<u16>(),
            any::<u16>(),
            any::<u8>(),
            arb_broker_ports_and_range(),
            prop::sample::select(Ipv6IsolationMode::ALL.to_vec()),
            "[a-z][a-z0-9]{0,7}(:[a-z0-9]{1,8})?",
            prop::collection::vec("[a-z][a-z0-9_-]{0,7}", 1..=4),
            1u16..=8,
            64u32..=8192,
        )
            .prop_map(
                |(
                    raw_session_id,
                    ipv4_second_octet,
                    ula_suffix,
                    ipv6_second_segment,
                    ipv6_third_segment,
                    subnet_index,
                    (broker_ports, broker_port_range),
                    ipv6_mode,
                    image,
                    guest_command,
                    cpus,
                    memory_mib,
                )| {
                    let pool = AgentNetworkPool::new(
                        Ipv4Cidr::new(Ipv4Addr::new(10, ipv4_second_octet, 0, 0), 16).unwrap(),
                        Ipv6Cidr::new(
                            Ipv6Addr::new(
                                0xfd00 | u16::from(ula_suffix),
                                ipv6_second_segment,
                                ipv6_third_segment,
                                0,
                                0,
                                0,
                                0,
                                0,
                            ),
                            48,
                        )
                        .unwrap(),
                    )
                    .unwrap();
                    AgentVmSessionPlan::new(
                        SessionId::from_uuid(Uuid::from_u128(raw_session_id)),
                        pool,
                        u16::from(subnet_index),
                        broker_ports,
                        broker_port_range,
                        ipv6_mode,
                        ContainerImage::new(image).unwrap(),
                        guest_command,
                        AgentVmResources::new(cpus, memory_mib).unwrap(),
                        AgentVmToolPaths::new("container", "writ-agent-vm-pf-helper", "sudo"),
                    )
                    .unwrap()
                },
            )
    }

    fn arb_guest_env_value() -> impl Strategy<Value = String> {
        prop::collection::vec(
            prop_oneof![1u32..=9, 11u32..=12, 14u32..=0xd7ff, 0xe000u32..=0x10ffff]
                .prop_map(|codepoint| char::from_u32(codepoint).unwrap()),
            0..=64,
        )
        .prop_map(|chars| chars.into_iter().collect())
    }

    fn inspection_for_plan(plan: &AgentVmSessionPlan) -> AppleNetworkInspection {
        let network = plan.network();
        AppleNetworkInspection {
            ipv4_subnet: network.ipv4(),
            ipv4_gateway: network.ipv4_gateway(),
            ipv6_subnet: Some(network.ipv6()),
            ipv6_gateway: Some(Ipv6Addr::from(u128::from(network.ipv6().network()) + 1)),
        }
    }

    fn state_json_value(state: &AgentVmSessionState) -> serde_json::Value {
        serde_json::from_slice(&state.to_json_bytes().unwrap()).unwrap()
    }

    fn assert_state_json_rejected(raw: serde_json::Value) {
        let encoded = serde_json::to_vec(&raw).unwrap();
        let err = AgentVmSessionState::from_json_bytes(&encoded).unwrap_err();
        assert!(matches!(err, AgentVmSessionStateError::Corrupt { .. }));
    }

    proptest! {
        #[test]
        fn ipv4_only_mode_accepts_observed_ula_ipv6_without_treating_it_as_pf_scope(index in any::<u8>()) {
            let alternate_index = u16::from(index.wrapping_add(1));
            let index = u16::from(index);
            let dual_stack_plan = plan(index);
            let ipv4_only_plan = plan_with_ipv6_mode(index, Ipv6IsolationMode::Ipv4OnlyNoGuestIpv6);
            let matching = inspection_for_plan(&dual_stack_plan);

            let matching_subnet_without_gateway = AppleNetworkInspection {
                ipv6_gateway: None,
                ..matching.clone()
            };
            prop_assert_eq!(
                dual_stack_plan.validate_network_inspection(&matching_subnet_without_gateway),
                Err(NetworkInspectionError::MissingField("ipv6Gateway"))
            );
            prop_assert_eq!(
                ipv4_only_plan.validate_network_inspection(&matching_subnet_without_gateway),
                Ok(())
            );

            let alternate = pool().allocate(alternate_index).unwrap();
            let apple_chosen_subnet_without_gateway = AppleNetworkInspection {
                ipv6_subnet: Some(alternate.ipv6()),
                ipv6_gateway: None,
                ..matching.clone()
            };
            prop_assert_eq!(
                ipv4_only_plan.validate_network_inspection(&apple_chosen_subnet_without_gateway),
                Ok(())
            );

            let public_subnet_without_gateway = AppleNetworkInspection {
                ipv6_subnet: Some(Ipv6Cidr::new("2001:db8::".parse().unwrap(), 64).unwrap()),
                ipv6_gateway: None,
                ..matching.clone()
            };
            let got_invalid_public_subnet = matches!(
                ipv4_only_plan.validate_network_inspection(&public_subnet_without_gateway),
                Err(NetworkInspectionError::InvalidField { field: "ipv6Subnet", .. })
            );
            prop_assert!(got_invalid_public_subnet);

            let gateway_without_subnet = AppleNetworkInspection {
                ipv6_subnet: None,
                ..matching.clone()
            };
            prop_assert_eq!(
                ipv4_only_plan.validate_network_inspection(&gateway_without_subnet),
                Err(NetworkInspectionError::MissingField("ipv6Subnet"))
            );

            let outside_gateway = AppleNetworkInspection {
                ipv6_subnet: Some(alternate.ipv6()),
                ipv6_gateway: Some(Ipv6Addr::from(u128::from(alternate.ipv6().network()) + (1u128 << 64))),
                ..matching
            };
            let got_gateway_outside_subnet = matches!(
                ipv4_only_plan.validate_network_inspection(&outside_gateway),
                Err(NetworkInspectionError::Ipv6GatewayOutsideSubnet { .. })
            );
            prop_assert!(got_gateway_outside_subnet);
        }
    }

    proptest! {
        #[test]
        fn guest_environment_accepts_any_shell_name_and_single_line_value(
            name in "[A-Za-z_][A-Za-z0-9_]{0,32}",
            value in arb_guest_env_value(),
        ) {
            let var = AgentVmGuestEnvVar::new(name.clone(), value.clone()).unwrap();

            prop_assert_eq!(var.name(), name);
            prop_assert_eq!(var.value(), value);
        }
    }

    proptest! {
        #[test]
        fn planned_network_matches_pool_allocation(index in any::<u8>()) {
            let index = u16::from(index);
            let plan = plan(index);
            prop_assert_eq!(plan.network(), pool().allocate(index).unwrap());
        }

        #[test]
        fn start_outcome_maps_to_the_expected_cleanup(
            outcome in prop::sample::select(StartOutcome::ALL.to_vec()),
        ) {
            let cleanup = plan(7).cleanup_after_start_outcome(outcome);
            let expected_len = match outcome {
                // Success, or a network-absence-probe failure that created nothing.
                StartOutcome::Started | StartOutcome::NetworkAbsenceProbeFailed => 0,
                // Network / inspect failure: remove the network (rm + delete = 2).
                StartOutcome::CreateNetworkFailed
                | StartOutcome::InspectNetworkFailed
                | StartOutcome::ParseNetworkInspectionFailed
                | StartOutcome::ValidateNetworkInspectionFailed => 2,
                // Firewall-install failure (may have loaded the anchor) or a
                // VM-absence-probe failure: PF removal (1) + network (2), no VM.
                StartOutcome::InstallFirewallFailed | StartOutcome::VmAbsenceProbeFailed => 3,
                // VM started (or later): VM (4) + PF (1) + network (2).
                StartOutcome::StartVmFailed
                | StartOutcome::InstallGuestIpv6DenyFailed
                | StartOutcome::ProbeGuestIpv6Failed
                | StartOutcome::ValidateGuestIpv6Failed
                | StartOutcome::ReleaseGuestCommandFailed => 7,
            };
            prop_assert_eq!(cleanup.len(), expected_len);
            let only_removes = cleanup.iter().all(|cmd| {
                let rendered = cmd.display_shell();
                !rendered.contains(" network create ") && !rendered.contains(" install ") && !rendered.contains(" run ")
            });
            prop_assert!(only_removes);
        }

        /// The runner reports a step's failure as one of `step_failure_outcomes(step)`,
        /// and `fail_after_cleanup` then asks the oracle which cleanup phase to run.
        /// For the runner to agree with `step_cleanup_phase` by construction, every
        /// outcome the step can produce must map to that step's cleanup phase.
        #[test]
        fn step_cleanup_phase_agrees_with_outcome_oracle(plan in arb_plan()) {
            for step in plan.start_steps() {
                let phase = step_cleanup_phase(&step);
                for outcome in step_failure_outcomes(&step) {
                    prop_assert_eq!(
                        cleanup_step_after_start_outcome(outcome),
                        phase,
                        "step {:?} outcome {:?} disagrees with oracle",
                        step,
                        outcome,
                    );
                }
            }
        }
    }

    proptest! {

        #[test]
        fn network_inspection_accepts_exact_match_and_rejects_each_mutated_field(index in any::<u8>()) {
            let alternate_index = u16::from(index.wrapping_add(1));
            let index = u16::from(index);
            let plan = plan(index);
            let matching = inspection_for_plan(&plan);
            prop_assert_eq!(plan.validate_network_inspection(&matching), Ok(()));

            let alternate = pool().allocate(alternate_index).unwrap();

            let wrong_v4_subnet = AppleNetworkInspection {
                ipv4_subnet: alternate.ipv4(),
                ..matching.clone()
            };
            let got_v4_subnet_mismatch = matches!(
                plan.validate_network_inspection(&wrong_v4_subnet),
                Err(NetworkInspectionError::Ipv4SubnetMismatch { .. })
            );
            prop_assert!(got_v4_subnet_mismatch);

            let wrong_v4_gateway = AppleNetworkInspection {
                ipv4_gateway: Ipv4Addr::from(u32::from(plan.network().ipv4_gateway()) + 1),
                ..matching.clone()
            };
            let got_v4_gateway_mismatch = matches!(
                plan.validate_network_inspection(&wrong_v4_gateway),
                Err(NetworkInspectionError::Ipv4GatewayMismatch { .. })
            );
            prop_assert!(got_v4_gateway_mismatch);

            let wrong_v6_subnet = AppleNetworkInspection {
                ipv6_subnet: Some(alternate.ipv6()),
                ..matching.clone()
            };
            let got_v6_subnet_mismatch = matches!(
                plan.validate_network_inspection(&wrong_v6_subnet),
                Err(NetworkInspectionError::Ipv6SubnetMismatch { .. })
            );
            prop_assert!(got_v6_subnet_mismatch);

            let wrong_v6_gateway = AppleNetworkInspection {
                ipv6_gateway: Some(Ipv6Addr::from(u128::from(alternate.ipv6().network()) + 1)),
                ..matching.clone()
            };
            let got_v6_gateway_mismatch = matches!(
                plan.validate_network_inspection(&wrong_v6_gateway),
                Err(NetworkInspectionError::Ipv6GatewayMismatch { .. })
            );
            prop_assert!(got_v6_gateway_mismatch);

            // Gateway in subnet but not the canonical first host address: PF
            // pins to network+1, so anything else must be rejected up-front.
            let in_subnet_wrong_v6_gateway = AppleNetworkInspection {
                ipv6_gateway: Some(Ipv6Addr::from(u128::from(plan.network().ipv6().network()) + 2)),
                ..matching
            };
            let got_in_subnet_mismatch = matches!(
                plan.validate_network_inspection(&in_subnet_wrong_v6_gateway),
                Err(NetworkInspectionError::Ipv6GatewayMismatch { .. })
            );
            prop_assert!(got_in_subnet_mismatch);
        }

        #[test]
        fn guest_ipv6_posture_rejects_any_ula_address(
            second in any::<u8>(),
            third in any::<u16>(),
            fourth in any::<u16>(),
            host in 1u16..=u16::MAX,
        ) {
            let first_segment = 0xfd00u16 | u16::from(second);
            let addr = Ipv6Addr::new(first_segment, third, fourth, 0, 0, 0, 0, host);
            let raw = format!("2: eth0    inet6 {addr}/64 scope global");
            let got = GuestIpv6Inspection::parse(&raw)
                .unwrap()
                .require_no_routable_ipv6();
            prop_assert_eq!(got, Err(GuestIpv6InspectionError::NonLinkLocalAddress(addr)));
        }

        #[test]
        fn guest_ipv6_posture_accepts_any_link_local_address(
            low_first_segment_bits in 0u16..=0x003f,
            second in any::<u16>(),
            third in any::<u16>(),
            host in any::<u16>(),
        ) {
            let addr = Ipv6Addr::new(0xfe80 | low_first_segment_bits, second, third, 0, 0, 0, 0, host);
            let raw = format!("2: eth0    inet6 {addr}/64 scope link");
            GuestIpv6Inspection::parse(&raw)
                .unwrap()
                .require_no_routable_ipv6()
                .unwrap();
        }

        #[test]
        fn persisted_session_state_roundtrips_to_the_same_stop_plan(
            plan in arb_plan(),
            status in prop::sample::select(AgentVmSessionStateStatus::ALL.to_vec()),
        ) {
            let state = AgentVmSessionState::from_start_plan(
                &plan,
                status,
            );
            let encoded = state.to_json_bytes().unwrap();
            let decoded = AgentVmSessionState::from_json_bytes(&encoded).unwrap();

            prop_assert_eq!(&decoded, &state);
            prop_assert_eq!(
                decoded
                    .to_stop_plan(AgentVmToolPaths::new("container", "writ-agent-vm-pf-helper", "sudo"))
                    .stop_invocations(),
                plan.stop_plan().stop_invocations()
            );
        }

        #[test]
        fn persisted_session_state_rejects_each_mutated_cross_checked_field(
            plan in arb_plan(),
        ) {
            let state = AgentVmSessionState::from_start_plan(
                &plan,
                AgentVmSessionStateStatus::Running,
            );
            let alternate = plan
                .pool
                .allocate((plan.subnet_index().wrapping_add(1)) % 256)
                .unwrap();
            let mut rejected = 0;

            let mut wrong_session_id = state_json_value(&state);
            wrong_session_id["session_id"] = serde_json::Value::String(
                SessionId::from_uuid(Uuid::from_u128(state.session_id().as_uuid().as_u128() ^ 1))
                    .to_string(),
            );
            assert_state_json_rejected(wrong_session_id);
            rejected += 1;

            let current_ipv4_base = plan.pool.ipv4_base().network().octets();
            let mut wrong_ipv4_pool = state_json_value(&state);
            wrong_ipv4_pool["ipv4_pool"] = serde_json::Value::String(
                Ipv4Cidr::new(
                    Ipv4Addr::new(10, current_ipv4_base[1].wrapping_add(1), 0, 0),
                    16,
                )
                .unwrap()
                .to_string(),
            );
            assert_state_json_rejected(wrong_ipv4_pool);
            rejected += 1;

            let current_ipv6_base = plan.pool.ipv6_base().network().segments();
            let mut wrong_ipv6_pool = state_json_value(&state);
            wrong_ipv6_pool["ipv6_pool"] = serde_json::Value::String(
                Ipv6Cidr::new(
                    Ipv6Addr::new(
                        current_ipv6_base[0] ^ 0x0100,
                        current_ipv6_base[1],
                        current_ipv6_base[2],
                        0,
                        0,
                        0,
                        0,
                        0,
                    ),
                    48,
                )
                .unwrap()
                .to_string(),
            );
            assert_state_json_rejected(wrong_ipv6_pool);
            rejected += 1;

            let mut wrong_subnet_index = state_json_value(&state);
            wrong_subnet_index["subnet_index"] =
                serde_json::Value::from(u64::from((plan.subnet_index().wrapping_add(1)) % 256));
            assert_state_json_rejected(wrong_subnet_index);
            rejected += 1;

            let mut wrong_ipv4 = state_json_value(&state);
            wrong_ipv4["ipv4_cidr"] = serde_json::Value::String(alternate.ipv4().to_string());
            assert_state_json_rejected(wrong_ipv4);
            rejected += 1;

            let mut wrong_ipv6 = state_json_value(&state);
            wrong_ipv6["ipv6_cidr"] = serde_json::Value::String(alternate.ipv6().to_string());
            assert_state_json_rejected(wrong_ipv6);
            rejected += 1;

            let mut wrong_network_name = state_json_value(&state);
            wrong_network_name["network_name"] =
                serde_json::Value::String(format!("{}-wrong", state.names().network()));
            assert_state_json_rejected(wrong_network_name);
            rejected += 1;

            let mut wrong_vm_name = state_json_value(&state);
            wrong_vm_name["vm_name"] =
                serde_json::Value::String(format!("{}-wrong", state.names().vm()));
            assert_state_json_rejected(wrong_vm_name);
            rejected += 1;

            let mut wrong_firewall_ipv6 = state_json_value(&state);
            // Whatever the mode records, record the other thing.
            wrong_firewall_ipv6["firewall_ipv6_cidr"] =
                if plan.ipv6_mode().has_firewall_ipv6_cidr() {
                    serde_json::Value::Null
                } else {
                    serde_json::Value::String(state.network().ipv6().to_string())
                };
            assert_state_json_rejected(wrong_firewall_ipv6);
            rejected += 1;

            prop_assert_eq!(rejected, 9);
        }
    }
}
