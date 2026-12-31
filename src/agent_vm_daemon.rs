//! How `writd` starts and stops agent VMs and cleans up after a restart.
//!
//! For a host broker, the daemon binds a socket to reserve a port. It asks
//! the firewall helper to allow that port during VM startup. The daemon must
//! have a listening broker before it signals the guest to begin work.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::sync::{Mutex, watch};

use crate::agent_run::{AgentPrompt, AgentRunId};
use crate::agent_vm_guest_log::{
    ChannelWaitError, GuestBootstrapChannel, GuestBootstrapRecord, GuestLogChannel,
};
use crate::agent_vm_lifecycle::{
    AgentVmGuestEnvVar, AgentVmLifecycleConfigError, AgentVmNames, AgentVmResources,
    AgentVmSessionManagerError, AgentVmSessionPlan, AgentVmSessionState, AgentVmSessionStateError,
    AgentVmSessionStateStatus, AgentVmSessionStateStore, AgentVmToolPaths, BoundedOutput,
    BrokerPlacement, ConfiguredIpv6Profile, ContainerImage, HostIface, Ipv6IsolationMode,
    NetworkHealth, ProbeDebounce, ProbeObservation, ProcessInvocation, ProcessInvocationError,
    claim_agent_vm_session_subnet, cleanup_managed_agent_vm_session,
    complete_agent_vm_session_start, complete_locked_session_prefix, evaluate_host_path,
    host_interfaces, remove_managed_agent_vm_session_state, start_agent_vm_session,
};
use crate::agent_vm_locked_admission::{
    AdmittedProfile, LockedV1Admission, LockedV1Refused, admit_on_this_host,
};
use crate::agent_vm_locked_session::{LockedStartError, run_locked_start};
use writ_guest_init::handoff::OwnedDirectory;

use crate::audit::{
    AgentRunAuditRecord, AgentVmNetworkHealthEventRecord, AuditError, AuditLog, NixCacheAuditEntry,
    NixCacheAuditRoute,
};
use crate::broker_log_forwarder::BrokerLogForwarder;
use crate::broker_vm::{
    BROKER_VM_LOG_FILE, BrokerVmSessionPaths, BrokerVmSessionRequest, broker_url,
    materialize_broker_vm_session,
};
use crate::broker_vm_runner::launch_broker_vm;
use crate::core::{
    AgentKind, AgentNetwork, AgentNetworkPool, AgentVmConfigError, BrokerPort, BrokerPorts,
    SessionId, SessionRecord, UnixMillis,
};
use crate::git_push_staging::GitPushStagingStore;
use crate::protocol::AgentVmSessionInfo;
use crate::secret::SecretStore;
use crate::server::BrokerState;
use crate::vm_git::AgentVmWorkspaceBootstrap;
use crate::vm_http::{
    BrokerListening, RunningVmHttpSession, VM_NIX_BASIC_LOGIN, VM_NIX_CACHE_PATH_PREFIX,
    VM_NIX_PREWARM_PATH_PREFIX, VmHttpAgentRunService, VmHttpBearerToken, VmHttpGitPushService,
    VmHttpRuntimeConfig, VmHttpRuntimeError, VmHttpRuntimeShutdownError,
    prepare_vm_http_session_with_agent_runs,
};

pub use crate::vm_git::{
    VM_BROKER_TOKEN_ENV as AGENT_VM_BROKER_TOKEN_ENV, VM_BROKER_URL_ENV as AGENT_VM_BROKER_URL_ENV,
};

mod guest_command;
use guest_command::{
    build_agent_run_guest_command, workspace_bootstrap_audit_record, wrap_guest_command,
};

#[cfg(test)]
pub(crate) use guest_command::nix_conf_prologue_script_for_test;

mod run_outcome;
pub(crate) use run_outcome::wait_for_agent_run_end;
pub use run_outcome::{WaitForAgentRunOutcomeError, wait_for_agent_run_outcome};

mod daemon_impl;

pub const AGENT_VM_NIX_CACHE_URL_ENV: &str = "WRIT_NIX_CACHE_URL";
/// Set this URL when the broker has a local pre-warm cache. The guest then
/// prepares its Nix development shell using only the broker’s
/// `/v1/nix/prewarm` endpoint. Otherwise it uses the session’s usual cache
/// proxy.
pub use crate::vm_git::VM_NIX_PREWARM_URL_ENV as AGENT_VM_NIX_PREWARM_URL_ENV;
/// The locked profile gives the unprivileged workload its own writable home.
/// Other profiles use the image’s `HOME`.
pub const AGENT_VM_HOME_ENV: &str = "HOME";
pub const AGENT_VM_NIX_BASIC_LOGIN_ENV: &str = "WRIT_NIX_BASIC_LOGIN";
pub const AGENT_VM_NIX_NETRC_ENV: &str = "WRIT_NIX_NETRC";
pub const AGENT_VM_NIX_NETRC_PATH: &str = "/run/writ-agent-vm/netrc";
pub const AGENT_VM_NIX_TRUSTED_PUBLIC_KEYS_ENV: &str = "WRIT_NIX_TRUSTED_PUBLIC_KEYS";
pub const AGENT_VM_NIX_CONF_DIR_ENV: &str = "NIX_CONF_DIR";
/// Set to `1` for either IPv4-only profile. The guest must then have no
/// global-scope IPv6 address at boot. Dual-stack sessions set this to `0`.
/// Every profile still checks that the guest can reach the broker and cannot
/// reach the public internet over IPv4.
pub const AGENT_VM_EGRESS_GATE_REQUIRE_NO_IPV6_ENV: &str = "WRIT_EGRESS_GATE_REQUIRE_NO_IPV6";
pub const AGENT_VM_NIX_CONF_DIR: &str = "/run/writ-agent-vm/nix-conf";
const AGENT_VM_WORKSPACE_BROKER_READY_PATH: &str = "/run/writ-agent-vm/broker-ready";
const AGENT_VM_WORKSPACE_BOOTSTRAP_OK_PATH: &str = "/run/writ-agent-vm/bootstrap-ok";
const AGENT_VM_WORKSPACE_BOOTSTRAP_FAILED_PATH: &str = "/run/writ-agent-vm/bootstrap-failed";
const AGENT_VM_WORKSPACE_BOOTSTRAP_TIMEOUT: Duration = Duration::from_secs(20 * 60);
const AGENT_VM_WORKSPACE_BOOTSTRAP_QUICK_POLL_INTERVAL: Duration = Duration::from_millis(500);
/// How long the daemon waits for a broker VM to boot and publish its ready file
/// (broker_placement = vm) before giving up and tearing it down.
const BROKER_VM_READY_TIMEOUT: Duration = Duration::from_secs(3 * 60);
/// How often the daemon polls the broker VM's ready file on the shared mount.
const BROKER_VM_READY_POLL_INTERVAL: Duration = Duration::from_millis(250);
const AGENT_VM_WORKSPACE_BOOTSTRAP_SLOW_POLL_INTERVAL: Duration = Duration::from_secs(2);
const AGENT_VM_WORKSPACE_BOOTSTRAP_QUICK_POLLS: u32 = 10;
const AGENT_VM_WORKSPACE_BOOTSTRAP_FAILURE_MESSAGE_LIMIT: usize = 16 * 1024;
// Limit each `container exec` response on the host. A guest controls the
// failure file and could otherwise exhaust host memory. Exceeding this limit
// fails startup.
const AGENT_VM_CONTAINER_EXEC_OUTPUT_LIMIT: usize = 1024 * 1024;
// Nix can print megabytes of progress before the line that explains a
// failure. Ask the guest for the end of the file so that line survives the
// host’s capture limit. Request more than the message limit so we can tell
// when to mark the message as truncated. The host enforces its own limit even
// if the guest ignores this request.
const AGENT_VM_WORKSPACE_BOOTSTRAP_FAILURE_TAIL_CAPTURE: usize =
    4 * AGENT_VM_WORKSPACE_BOOTSTRAP_FAILURE_MESSAGE_LIMIT;
const _: () = assert!(
    AGENT_VM_WORKSPACE_BOOTSTRAP_FAILURE_TAIL_CAPTURE < AGENT_VM_CONTAINER_EXEC_OUTPUT_LIMIT,
    "the cooperative failure tail must stay below the exec capture cap so a \
     well-behaved guest never trips WorkspaceBootstrapOutputTooLarge",
);
// We keep the end of a long failure message, so mark the missing part at the
// beginning.
const AGENT_VM_WORKSPACE_BOOTSTRAP_FAILURE_TRUNCATION_MARKER: &str = "[truncated]\n";
const AGENT_VM_WORKSPACE_BOOTSTRAP_PREWARM_SAMPLE_LIMIT: usize = 5;

/// Settings for the VM, the HTTP broker and the directory where the daemon
/// saves agent logs.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AgentVmDaemonRuntimeConfig {
    lifecycle: AgentVmLifecycleRuntimeConfig,
    vm_http: VmHttpRuntimeConfig,
    /// Directory for each run’s standard output and error logs. Set in the
    /// top-level daemon configuration.
    agent_run_log_root: crate::config::AgentRunLogRoot,
}

/// The broker VM needs both the raw host configuration and the audit database
/// path that `writd` actually opened, including any `--audit-db` override.
#[derive(Clone, Debug, Eq, PartialEq)]
struct BrokerVmHostFacts {
    host_config_json: String,
    host_audit_db: PathBuf,
}

/// How the daemon allocates subnets, launches guests and finds sessions to
/// clean up.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AgentVmLifecycleRuntimeConfig {
    pool: AgentNetworkPool,
    subnet_index_min: u16,
    subnet_index_max: u16,
    state_store: AgentVmSessionStateStore,
    /// The operator’s choice. Even if this host cannot start new sessions
    /// under that profile, `writd` must be able to stop and clean up existing
    /// ones.
    ipv6_profile: ConfiguredIpv6Profile,
    broker_placement: BrokerPlacement,
    image: ContainerImage,
    /// Required when a separate VM runs the broker.
    broker_image: Option<ContainerImage>,
    /// Set by [`Self::with_broker_vm_host_facts`] for a separate broker VM.
    broker_vm_host_facts: Option<BrokerVmHostFacts>,
    resources: AgentVmResources,
    tools: AgentVmToolPaths,
}

/// A running HTTP session and the agent run slot it holds. Removing the
/// session releases the slot.
struct RunningAgentVm {
    session: RunningVmHttpSession,
    /// `None` if this isn't an agent run.
    _slot: Option<Arc<crate::server::AgentRunSlot>>,
}

type FailedStops = HashMap<SessionId, Option<RunPlace>>;

/// How a session that couldn't be stopped counts towards the limits on runs.
enum RunPlace {
    /// It still has the slot that it started with.
    Original(#[allow(dead_code)] Arc<crate::server::AgentRunSlot>),
    /// It is from before a restart, so it didn't have a slot.
    Existing(#[allow(dead_code)] crate::server::ExistingAgentRun),
}

/// Manage agent VMs on this host. Each daemon needs exclusive use of its
/// session state directory.
pub struct AgentVmDaemon {
    config: AgentVmDaemonRuntimeConfig,
    running: Mutex<HashMap<SessionId, RunningAgentVm>>,
    // Hold this while choosing a free subnet and recording the claim. Release
    // it before booting so sessions with different subnets can start in
    // parallel.
    subnet_allocation_lock: Mutex<()>,
    // Run one set of host probes at a time. A direct session start has no
    // queue limit, so otherwise every connecting client could launch five
    // subprocesses at once. Each request waits for fresh evidence collected
    // after it arrived. Each probe has its own deadline.
    admission_lock: Mutex<()>,
    // Keep start and stop in order for the same session. Drop the entry when
    // the last user releases the lock.
    session_locks: Mutex<HashMap<SessionId, Arc<Mutex<()>>>>,
    /// Agent runs that have been accepted — their ids returned to a caller —
    /// but have not yet started.
    accepted_agent_runs: Arc<AcceptedAgentRunRegistry>,
    /// The latest broker reachability check for each running session. These
    /// observations expire when the daemon exits.
    network_health: Arc<std::sync::Mutex<HashMap<SessionId, NetworkHealth>>>,
    // Start one monitor when the first request supplies an audit log handle.
    health_monitor: std::sync::Mutex<Option<NetworkHealthMonitorHandle>>,
    /// Sessions that should have been stopped but couldn't be. Their VMs might still be
    /// running. [`Self::retry_failed_stops`] tries again. An agent run counts towards the
    /// limits on runs until then.
    failed_stops: Arc<std::sync::Mutex<FailedStops>>,
    /// Limits how many old sessions we clean up in the background at the same time. See
    /// [`MAX_CONCURRENT_CLEANUPS`].
    cleanup_permits: tokio::sync::Semaphore,
    // A dedicated broker VM has no entry in `running`. Keeping its log
    // forwarder here lets us report the session as attached and drain the log
    // when the session ends.
    vm_broker_attached: Mutex<HashMap<SessionId, BrokerLogForwarder>>,
}

/// The session ID and broker URL for a guest that completed setup.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AgentVmStarted {
    session_id: SessionId,
    broker_url: String,
}

/// The IDs and broker URL for a started agent run. Use the run ID to look up
/// its eventual result.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AgentRunStarted {
    session_id: SessionId,
    run_id: AgentRunId,
    broker_url: String,
}

/// A run waiting for a slot. You can give the caller both IDs immediately, so
/// they can stop the run while it waits.
///
/// Pass this value to [`AgentVmDaemon::complete_agent_run_session`] to start
/// the run. Dropping it cancels the reservation and frees its place in the
/// queue. The daemon has yet to open an audit session or boot a VM.
#[derive(Debug)]
pub struct AcceptedAgentRun {
    session_id: SessionId,
    run_id: AgentRunId,
    // Use the decision made when we accepted this run. Repeating the host
    // checks could give a different answer after we replied to the caller.
    admitted: AdmittedProfile,
    label: Option<String>,
    agent_kind: AgentKind,
    agent_model: String,
    workspace: AgentVmWorkspaceBootstrap,
    prompt: AgentPrompt,
    tags: AgentRunTags,
    /// This run's claim on the admission bound, taken at accept time so that a
    /// run writd will not queue is refused *before* its ids are handed out.
    place: crate::server::AgentRunQueuePlace,
    /// This run's entry in the daemon's accepted-run registry, which is also how
    /// it learns it has been stopped.
    registration: AcceptedAgentRunRegistration,
}

impl AcceptedAgentRun {
    /// Use this ID to stop the run, even while it waits in the queue.
    pub fn session_id(&self) -> SessionId {
        self.session_id
    }

    /// Use this ID to look up the prompt and logs once the run starts.
    pub fn run_id(&self) -> AgentRunId {
        self.run_id
    }
}

/// Runs that are still waiting to start. Removing an entry drops the sender,
/// which wakes any task waiting for that run’s slot.
#[derive(Debug, Default)]
struct AcceptedAgentRunRegistry(
    std::sync::Mutex<HashMap<SessionId, tokio::sync::oneshot::Sender<std::convert::Infallible>>>,
);

impl AcceptedAgentRunRegistry {
    fn entries(
        &self,
    ) -> std::sync::MutexGuard<
        '_,
        HashMap<SessionId, tokio::sync::oneshot::Sender<std::convert::Infallible>>,
    > {
        self.0.lock().unwrap_or_else(|poison| poison.into_inner())
    }

    /// Remove a pending run. Start and stop both call this under the session
    /// lock. The first caller to remove the entry decides whether the run
    /// starts.
    fn take(&self, session_id: SessionId) -> bool {
        self.entries().remove(&session_id).is_some()
    }
}

/// Dropping a pending run also removes it from the registry. Each request has
/// a fresh session ID, so a delayed removal can only affect its own run.
#[derive(Debug)]
struct AcceptedAgentRunRegistration {
    session_id: SessionId,
    registry: Arc<AcceptedAgentRunRegistry>,
    /// Wakes when `stop_session` removes this run from the registry.
    stopped: tokio::sync::oneshot::Receiver<std::convert::Infallible>,
}

impl Drop for AcceptedAgentRunRegistration {
    fn drop(&mut self) {
        self.registry.take(self.session_id);
    }
}

/// Tags that Writ stores unchanged on the audit record for a run.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct AgentRunTags {
    /// ID supplied by `StartAgentRun` to match the run to a caller’s request.
    pub correlation_id: Option<crate::agent_run::CorrelationId>,
    /// Reason for the run, supplied by `RunAgent`.
    pub purpose: Option<crate::agent_run::RunPurpose>,
}

#[derive(Debug, thiserror::Error)]
pub enum AgentVmDaemonRuntimeConfigError {
    #[error("managed agent VM HTTP bind address must be 0.0.0.0, got {0}")]
    NonWildcardVmHttpBindAddr(Ipv4Addr),
}

#[derive(Debug, thiserror::Error)]
pub enum AgentVmLifecycleRuntimeConfigError {
    #[error("agent VM subnet index range is empty: minimum {min} is greater than maximum {max}")]
    EmptySubnetIndexRange { min: u16, max: u16 },
    #[error(
        "broker_placement = vm requires an agent_vm.lifecycle.broker_image (the dedicated broker VM image)"
    )]
    BrokerImageRequiredForVmPlacement,
    /// Only dual-stack is refused here. A closed ipv4-only profile still
    /// constructs under vm placement, because `writd` has to start under it to
    /// reconcile what is already running; the start path then refuses.
    #[error(
        "broker_placement = vm cannot run under ipv6_mode = dual_stack_required: the broker VM \
         creates an IPv4-only internal network and the broker host-PF override is IPv4-only"
    )]
    VmPlacementRequiresIpv4Only,
    #[error(transparent)]
    AgentVm(#[from] AgentVmConfigError),
}

#[derive(Debug, thiserror::Error)]
pub enum AgentVmDaemonError {
    #[error("agent VM guest command must not be empty")]
    EmptyGuestCommand,
    #[error(
        "broker_placement = vm requires a session agent_kind (the broker mints with that agent's \
         GitHub App and selects its proxy secret); none was supplied"
    )]
    AgentKindRequiredForVmBroker,
    #[error(
        "agent-run sessions are not supported with broker_placement = vm: the v1 broker VM serves \
         clone + nix-cache + proxies only, with no agent-run route. Use broker_placement = host."
    )]
    AgentRunUnsupportedForVmBroker,
    /// This host cannot start a new session under the configured IPv6
    /// profile. Existing sessions keep their recorded mode and can still be
    /// stopped.
    #[error("no new session may start under the configured IPv6 profile: {0}")]
    Ipv6ProfileRefused(#[from] LockedV1Refused),
    /// A dedicated broker VM cannot yet isolate IPv6 traffic between guests.
    /// The host firewall may miss traffic that the shared network switches
    /// directly between them. Choose `broker_placement = host` for new
    /// sessions. Existing sessions are unaffected.
    #[error(
        "broker_placement = vm cannot confine IPv6 between guests: host PF does not see frames \
         switched directly between guests on the shared vmnet, and the broker VM does not yet \
         install its own internal-interface firewall. New sessions are refused until it does. \
         Use broker_placement = host."
    )]
    Ipv6ConfinementUnavailableForVmBroker,
    /// The operator stopped this run while it was queued. The daemon never
    /// opened an audit session or booted a VM.
    #[error(
        "agent run session {session_id} was stopped while it was still waiting for a slot, so it \
         never started: no VM was booted and nothing was recorded under it. This is the requested \
         outcome of a `writ agent-vm stop` that arrived before the run did."
    )]
    AgentRunStoppedBeforeStart { session_id: SessionId },
    /// The daemon had no room to queue the request.
    #[error(transparent)]
    AgentRunQueueFull(#[from] crate::server::AgentRunQueueFull),
    #[error(
        "broker_placement = vm runtime config is incomplete (missing {0}); this is a writd wiring \
         bug — the daemon should carry it for vm placement"
    )]
    VmBrokerRuntimeConfigIncomplete(&'static str),
    #[error("bringing up the broker VM for session {session_id} failed: {source}")]
    BrokerVmLaunch {
        session_id: SessionId,
        #[source]
        source: crate::broker_vm_runner::BrokerVmLaunchError,
    },
    #[error("materialising broker VM session material failed: {0}")]
    BrokerVmMaterialize(#[from] crate::broker_vm::BrokerVmSessionError),
    #[error("cannot resolve the host audit DB path for the broker VM mount: {0}")]
    BrokerVmAuditDbPath(#[source] std::io::Error),
    #[error("refusing to mount the broker VM audit directory read-write: {0}")]
    BrokerVmAuditDirNotDedicated(#[from] crate::config::AuditDirNotDedicated),
    #[error("agent VM workspace destination must be absolute: {0}")]
    RelativeWorkspaceDestination(PathBuf),
    #[error("agent VM workspace destination must be valid UTF-8: {0}")]
    NonUtf8WorkspaceDestination(PathBuf),
    #[error("no available agent VM subnet index in configured range {min}-{max}")]
    NoAvailableSubnet { min: u16, max: u16 },
    #[error("agent VM start for session {session_id} failed: {source}")]
    StartFailed {
        session_id: SessionId,
        #[source]
        source: Box<AgentVmDaemonError>,
    },
    #[error(transparent)]
    AgentVm(#[from] AgentVmConfigError),
    #[error(transparent)]
    LifecycleConfig(#[from] AgentVmLifecycleConfigError),
    #[error(transparent)]
    State(#[from] AgentVmSessionStateError),
    #[error(transparent)]
    VmHttp(#[from] VmHttpRuntimeError),
    #[error(transparent)]
    Manager(#[from] AgentVmSessionManagerError),
    #[error("agent VM lifecycle task failed: {0}")]
    Join(#[from] tokio::task::JoinError),
    #[error("agent VM workspace bootstrap {step} command could not be spawned: {source}")]
    WorkspaceBootstrapSpawn {
        step: &'static str,
        source: std::io::Error,
    },
    #[error("agent VM workspace bootstrap {step} command failed with status {status}: {stderr}")]
    WorkspaceBootstrapCommandFailed {
        step: &'static str,
        status: String,
        stderr: String,
    },
    #[error(
        "agent VM workspace bootstrap {step} command did not complete within its {timeout:?} deadline"
    )]
    WorkspaceBootstrapExecTimedOut {
        step: &'static str,
        timeout: Duration,
    },
    #[error(
        "agent VM workspace bootstrap {step} command produced more than {limit} bytes of output"
    )]
    WorkspaceBootstrapOutputTooLarge { step: &'static str, limit: usize },
    #[error("agent VM workspace bootstrap failed: {message}")]
    WorkspaceBootstrapFailed { message: String },
    /// A locked session failed to start. Always tear it down.
    /// [`LockedStartError::workload_may_be_running`] indicates whether the
    /// guest could have started work before the error.
    #[error("agent VM locked start failed: {source}")]
    LockedStartFailed {
        #[source]
        source: Box<LockedStartError>,
    },
    /// The daemon could not read a single bounded bootstrap record from the
    /// guest log. A guest that reports a failure returns
    /// [`Self::WorkspaceBootstrapFailed`] instead.
    #[error("agent VM locked bootstrap channel could not be read: {0}")]
    LockedBootstrapUnread(String),
    #[error("agent VM workspace bootstrap timed out after {timeout:?}")]
    WorkspaceBootstrapTimedOut { timeout: Duration },
    #[error(
        "agent VM workspace bootstrap failed ({bootstrap}), and cleanup also failed: {cleanup}"
    )]
    WorkspaceBootstrapCleanupFailed { bootstrap: String, cleanup: String },
    #[error("agent VM audit operation failed: {0}")]
    Audit(#[from] AuditError),
    #[error(transparent)]
    HttpShutdown(#[from] VmHttpRuntimeShutdownError),
    #[error(
        "agent VM stop failed to close audit session and shut down VM HTTP task: audit: {audit}; http: {http}"
    )]
    StopBothFailed {
        audit: Box<AuditError>,
        http: Box<VmHttpRuntimeShutdownError>,
    },
    #[error("could not open git push staging store at {path:?}: {source}")]
    GitPushStagingOpen {
        path: PathBuf,
        source: std::io::Error,
    },
    #[error(transparent)]
    BrokerMaterialRemove(#[from] BrokerMaterialRemoveError),
}

/// The daemon could not remove the broker’s files, which may include copies
/// of secrets. Keep the session record so the next boot retries removal.
#[derive(Debug, thiserror::Error)]
#[error("removing broker VM material dir {path} failed: {source}")]
pub struct BrokerMaterialRemoveError {
    path: PathBuf,
    source: std::io::Error,
}

/// Which saved sessions the daemon cleaned up at boot and which still need
/// attention. A restarted daemon cannot resume a host broker’s session
/// because the previous process held its socket and token.
#[derive(Debug, Default, Eq, PartialEq)]
pub struct AgentVmReconcileReport {
    cleaned: Vec<SessionId>,
    detached: Vec<AgentVmReconcileFailure>,
    failed: Vec<AgentVmReconcileFailure>,
}

/// A session the daemon could not clean up at boot, with the step that failed
/// and the underlying error.
#[derive(Debug)]
pub struct AgentVmReconcileFailure {
    session_id: SessionId,
    stage: AgentVmReconcileStage,
    error: AgentVmReconcileStageError,
}

/// The step that failed while cleaning up a saved session. The daemon tries
/// to close the audit session before teardown. If both fail, this report
/// lists the teardown failure and the daemon logs the audit error.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum AgentVmReconcileStage {
    /// Stop the VM and remove its firewall rules and network, including
    /// anything left by an earlier cleanup attempt.
    Cleanup,
    /// Close the audit session to revoke the broker’s authority. A session
    /// that is already closed counts as success.
    AuditClose,
    /// Remove the broker VM’s files, including copies of secrets, once the VM
    /// is gone. Keep the session record until removal succeeds.
    MaterialRemove,
    /// Remove the persisted state record so the subnet index and per-session
    /// names are released for reuse.
    StateRemove,
}

#[derive(Debug, thiserror::Error)]
pub enum AgentVmReconcileStageError {
    #[error(transparent)]
    Manager(#[from] AgentVmSessionManagerError),
    #[error(transparent)]
    Audit(#[from] AuditError),
    #[error(transparent)]
    Material(#[from] BrokerMaterialRemoveError),
    #[error("reconcile worker task failed: {0}")]
    Join(#[from] tokio::task::JoinError),
}

#[derive(Debug, thiserror::Error)]
pub enum AgentVmReconcileError {
    #[error("could not load persisted agent VM session records: {0}")]
    LoadAll(#[source] AgentVmSessionStateError),
    #[error("reconcile load-all worker task failed: {0}")]
    Join(#[from] tokio::task::JoinError),
}

impl AgentVmDaemonRuntimeConfig {
    /// Combine the session settings with a broker that listens on `0.0.0.0`.
    /// Any other bind address is an error.
    pub fn new(
        lifecycle: AgentVmLifecycleRuntimeConfig,
        vm_http: VmHttpRuntimeConfig,
        agent_run_log_root: crate::config::AgentRunLogRoot,
    ) -> Result<Self, AgentVmDaemonRuntimeConfigError> {
        Self::check_bind_addr(vm_http.bind_addr())?;
        Ok(Self {
            lifecycle,
            vm_http,
            agent_run_log_root,
        })
    }

    /// Require `0.0.0.0` for the VM HTTP listener. Use this to check the
    /// address before creating directories or building the rest of the
    /// configuration.
    pub fn check_bind_addr(bind_addr: Ipv4Addr) -> Result<(), AgentVmDaemonRuntimeConfigError> {
        if !bind_addr.is_unspecified() {
            return Err(AgentVmDaemonRuntimeConfigError::NonWildcardVmHttpBindAddr(
                bind_addr,
            ));
        }
        Ok(())
    }

    /// Supply the host configuration and audit database path for a dedicated
    /// broker VM. A host broker ignores both arguments.
    pub fn with_broker_vm_host_facts(
        mut self,
        host_config_json: &str,
        host_audit_db: &Path,
    ) -> Self {
        self.lifecycle = self
            .lifecycle
            .with_broker_vm_host_facts(host_config_json, host_audit_db);
        self
    }

    pub fn lifecycle(&self) -> &AgentVmLifecycleRuntimeConfig {
        &self.lifecycle
    }

    pub fn vm_http(&self) -> &VmHttpRuntimeConfig {
        &self.vm_http
    }

    pub fn agent_run_log_root(&self) -> &Path {
        self.agent_run_log_root.as_path()
    }
}

impl AgentVmLifecycleRuntimeConfig {
    /// Choose an inclusive range of subnet indices within `pool`. Reject an
    /// empty range or an endpoint outside the pool.
    ///
    /// A dedicated broker VM requires its own image and an IPv4-only profile.
    /// A host broker ignores `broker_image`. The daemon checks whether it can
    /// actually start a session when the request arrives.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        pool: AgentNetworkPool,
        subnet_index_min: u16,
        subnet_index_max: u16,
        state_store: AgentVmSessionStateStore,
        ipv6_profile: ConfiguredIpv6Profile,
        broker_placement: BrokerPlacement,
        image: ContainerImage,
        broker_image: Option<ContainerImage>,
        resources: AgentVmResources,
        tools: AgentVmToolPaths,
    ) -> Result<Self, AgentVmLifecycleRuntimeConfigError> {
        if subnet_index_min > subnet_index_max {
            return Err(AgentVmLifecycleRuntimeConfigError::EmptySubnetIndexRange {
                min: subnet_index_min,
                max: subnet_index_max,
            });
        }
        // Enforce the broker_image invariant at the type boundary: `Some` iff
        // `Vm`. The vm arm launches a second VM from the image (so it is
        // required, else nothing runs), and host placement runs no broker VM (so
        // any image is ignored) — keeping `broker_image()` meaningful regardless
        // of which constructor path built the config.
        let broker_image = match broker_placement {
            BrokerPlacement::Vm => Some(
                broker_image
                    .ok_or(AgentVmLifecycleRuntimeConfigError::BrokerImageRequiredForVmPlacement)?,
            ),
            BrokerPlacement::Host => None,
        };
        // The broker VM creates an IPv4-only `--internal` network and the broker
        // host-PF override rejects an IPv6 firewall scope, so vm placement is
        // incompatible with dual-stack. Reject it here rather than launch a broker
        // VM whose agent start then fails every time.
        if broker_placement == BrokerPlacement::Vm
            && ipv6_profile == ConfiguredIpv6Profile::DualStackRequired
        {
            return Err(AgentVmLifecycleRuntimeConfigError::VmPlacementRequiresIpv4Only);
        }
        pool.allocate(subnet_index_min)?;
        pool.allocate(subnet_index_max)?;
        Ok(Self {
            pool,
            subnet_index_min,
            subnet_index_max,
            state_store,
            ipv6_profile,
            broker_placement,
            image,
            broker_image,
            broker_vm_host_facts: None,
            resources,
            tools,
        })
    }

    /// Supply the configuration text that `writd` read and the audit database
    /// path it resolved after applying any `--audit-db` override. A host
    /// broker ignores both arguments.
    pub fn with_broker_vm_host_facts(
        mut self,
        host_config_json: &str,
        host_audit_db: &Path,
    ) -> Self {
        self.broker_vm_host_facts = match self.broker_placement {
            BrokerPlacement::Vm => Some(BrokerVmHostFacts {
                host_config_json: host_config_json.to_string(),
                host_audit_db: host_audit_db.to_path_buf(),
            }),
            BrokerPlacement::Host => None,
        };
        self
    }

    /// Where the session is configured to run its broker.
    pub fn broker_placement(&self) -> BrokerPlacement {
        self.broker_placement
    }

    /// The dedicated broker VM image; `Some` exactly when
    /// `broker_placement == Vm` (enforced by [`Self::new`]).
    pub fn broker_image(&self) -> Option<&ContainerImage> {
        self.broker_image.as_ref()
    }

    /// The original configuration text, if supplied for a dedicated broker
    /// VM.
    pub fn host_config_json(&self) -> Option<&str> {
        self.broker_vm_host_facts
            .as_ref()
            .map(|facts| facts.host_config_json.as_str())
    }

    /// The resolved host audit database path, if supplied for a dedicated
    /// broker VM.
    pub fn host_audit_db(&self) -> Option<&Path> {
        self.broker_vm_host_facts
            .as_ref()
            .map(|facts| facts.host_audit_db.as_path())
    }

    pub fn pool(&self) -> AgentNetworkPool {
        self.pool
    }

    pub fn subnet_index_min(&self) -> u16 {
        self.subnet_index_min
    }

    pub fn subnet_index_max(&self) -> u16 {
        self.subnet_index_max
    }

    pub fn state_store(&self) -> &AgentVmSessionStateStore {
        &self.state_store
    }
}

impl AgentVmReconcileReport {
    pub fn cleaned(&self) -> &[SessionId] {
        &self.cleaned
    }

    /// Sessions that the daemon couldn't clean up, but that needn't stop it from starting.
    /// Each has lost its access to the broker and keeps its record.
    pub fn detached(&self) -> &[AgentVmReconcileFailure] {
        &self.detached
    }

    /// Sessions that make it unsafe for the daemon to start.
    pub fn failed(&self) -> &[AgentVmReconcileFailure] {
        &self.failed
    }

    /// Whether the daemon may start.
    pub fn is_clean(&self) -> bool {
        self.failed.is_empty()
    }
}

impl AgentVmReconcileFailure {
    pub fn session_id(&self) -> SessionId {
        self.session_id
    }

    pub fn stage(&self) -> AgentVmReconcileStage {
        self.stage
    }

    pub fn error(&self) -> &AgentVmReconcileStageError {
        &self.error
    }
}

impl AgentVmReconcileStage {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Cleanup => "cleanup",
            Self::AuditClose => "audit_close",
            Self::MaterialRemove => "material_remove",
            Self::StateRemove => "state_remove",
        }
    }
}

impl PartialEq for AgentVmReconcileFailure {
    fn eq(&self, other: &Self) -> bool {
        self.session_id == other.session_id
            && self.stage == other.stage
            && self.error.to_string() == other.error.to_string()
    }
}

impl Eq for AgentVmReconcileFailure {}

/// How often the network-health monitor re-checks every running session's
/// host-side broker reachability. Cheap: one shared `getifaddrs` snapshot per
/// tick regardless of the number of sessions.
const NETWORK_HEALTH_PROBE_INTERVAL: Duration = Duration::from_secs(15);

/// How many old sessions to clean up at the same time, at startup or when trying again. Each
/// cleanup uses a thread and runs commands, so clearing a large backlog all at once could
/// starve the rest of the daemon.
const MAX_CONCURRENT_CLEANUPS: usize = 8;

/// How often to try again to stop the sessions that couldn't be stopped before.
const FAILED_STOP_RETRY_INTERVAL: Duration = Duration::from_secs(60);

/// Handle to the single daemon-lifetime network-health monitor task. Dropping
/// the daemon signals shutdown and aborts the task.
struct NetworkHealthMonitorHandle {
    shutdown: watch::Sender<bool>,
    task: tokio::task::JoinHandle<()>,
}

/// One monitor tick over an already-resolved set of `(session, gateway)` pairs.
///
/// Pure but for the shared `published` map it updates: it folds each session's
/// host-path observation into that session's debounce, publishes any changed
/// health value, and returns the islanding transitions (`-> Unreachable`) the
/// caller should audit. Debounce and published entries for sessions no longer
/// present are pruned. Kept side-effect-thin so it is unit-testable without a
/// container, the disk, or the clock.
fn network_health_tick(
    snapshot: &std::io::Result<Vec<HostIface>>,
    sessions: &[(SessionId, Ipv4Addr)],
    debounces: &mut HashMap<SessionId, ProbeDebounce>,
    published: &std::sync::Mutex<HashMap<SessionId, NetworkHealth>>,
) -> Vec<(SessionId, crate::agent_vm_lifecycle::HealthTransition, u32)> {
    let alive: HashSet<SessionId> = sessions.iter().map(|(id, _)| *id).collect();
    let mut islanding = Vec::new();
    for (session_id, gateway) in sessions {
        let observation = match snapshot {
            Ok(ifaces) => evaluate_host_path(ifaces, *gateway),
            // A snapshot we could not take is not evidence of islanding.
            Err(_) => ProbeObservation::Indeterminate,
        };
        let debounce = debounces.entry(*session_id).or_default();
        if let Some(transition) = debounce.observe(observation) {
            published.lock().unwrap().insert(*session_id, transition.to);
            if transition.is_islanding() {
                islanding.push((*session_id, transition, debounce.consecutive_failures()));
            }
        }
    }
    debounces.retain(|id, _| alive.contains(id));
    published.lock().unwrap().retain(|id, _| alive.contains(id));
    islanding
}

/// The daemon-lifetime monitor loop. Every `interval` it takes one host
/// interface snapshot (via `snapshot`, injected so tests can drive it) and
/// evaluates every running session's gateway against it, recording one audit
/// event per islanding transition (best-effort). Detection is entirely
/// host-side; the untrusted guest is never probed.
async fn run_network_health_monitor<F>(
    state_store: AgentVmSessionStateStore,
    failed_stops: Arc<std::sync::Mutex<FailedStops>>,
    published: Arc<std::sync::Mutex<HashMap<SessionId, NetworkHealth>>>,
    audit: Arc<AuditLog>,
    interval: Duration,
    mut shutdown: watch::Receiver<bool>,
    snapshot: F,
) where
    F: Fn() -> std::io::Result<Vec<HostIface>> + Send + Sync + 'static,
{
    let mut debounces: HashMap<SessionId, ProbeDebounce> = HashMap::new();
    loop {
        tokio::select! {
            biased;
            _ = shutdown.changed() => break,
            _ = tokio::time::sleep(interval) => {}
        }
        if *shutdown.borrow() {
            break;
        }

        let snapshot = snapshot();
        let store = state_store.clone();
        let states = match tokio::task::spawn_blocking(move || store.load_all()).await {
            Ok(Ok(states)) => states,
            // A transient load failure (or join error) says nothing about any
            // session's network; try again next tick.
            _ => continue,
        };
        // Nothing serves a session that we are trying to stop, so its network doesn't
        // matter.
        let being_stopped: BTreeSet<SessionId> =
            failed_stops.lock().unwrap().keys().copied().collect();
        let sessions: Vec<(SessionId, Ipv4Addr)> = states
            .iter()
            .filter(|state| state.status() == AgentVmSessionStateStatus::Running)
            .filter(|state| !being_stopped.contains(&state.session_id()))
            .map(|state| (state.session_id(), state.network().ipv4_gateway()))
            .collect();

        for (session_id, transition, consecutive_failures) in
            network_health_tick(&snapshot, &sessions, &mut debounces, &published)
        {
            let record = AgentVmNetworkHealthEventRecord {
                session_id,
                observed_at: UnixMillis::now(),
                from_health: transition.from,
                to_health: transition.to,
                consecutive_failures,
            };
            if let Err(err) = audit.record_agent_vm_network_health_event(&record) {
                tracing::warn!(
                    session_id = %session_id,
                    error = %err,
                    "failed to record agent VM network-health event",
                );
            }
        }
    }
}

impl Drop for AgentVmDaemon {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.health_monitor.lock()
            && let Some(handle) = guard.take()
        {
            let _ = handle.shutdown.send(true);
            handle.task.abort();
        }
    }
}

#[cfg(test)]
mod broker_image_invariant_tests {
    use super::*;
    use crate::core::{Ipv4Cidr, Ipv6Cidr};
    use std::net::{Ipv4Addr, Ipv6Addr};

    fn build(
        placement: BrokerPlacement,
        broker_image: Option<&str>,
    ) -> Result<AgentVmLifecycleRuntimeConfig, AgentVmLifecycleRuntimeConfigError> {
        let pool = AgentNetworkPool::new(
            Ipv4Cidr::new(Ipv4Addr::new(192, 168, 0, 0), 16).unwrap(),
            Ipv6Cidr::new("fd83:b6f2:e57::".parse::<Ipv6Addr>().unwrap(), 48).unwrap(),
        )
        .unwrap();
        AgentVmLifecycleRuntimeConfig::new(
            pool,
            252,
            253,
            AgentVmSessionStateStore::new("/tmp/writ-test-broker-image-invariant"),
            ConfiguredIpv6Profile::Ipv4OnlyNoGuestIpv6,
            placement,
            ContainerImage::new("agent:latest").unwrap(),
            broker_image.map(|image| ContainerImage::new(image).unwrap()),
            AgentVmResources::new(1, 512).unwrap(),
            AgentVmToolPaths::new("/bin/container", "/bin/pf", "/bin/sudo"),
        )
    }

    #[test]
    fn host_discards_a_supplied_broker_image() {
        // Even the public constructor keeps `broker_image()` == None for Host.
        let cfg = build(BrokerPlacement::Host, Some("broker:latest")).unwrap();
        assert!(cfg.broker_image().is_none());
    }

    #[test]
    fn vm_requires_and_keeps_the_broker_image() {
        assert!(matches!(
            build(BrokerPlacement::Vm, None),
            Err(AgentVmLifecycleRuntimeConfigError::BrokerImageRequiredForVmPlacement)
        ));
        let cfg = build(BrokerPlacement::Vm, Some("broker:latest")).unwrap();
        assert_eq!(
            cfg.broker_image().map(ContainerImage::as_str),
            Some("broker:latest")
        );
    }

    #[test]
    fn vm_placement_rejects_dual_stack() {
        // The broker VM creates an IPv4-only internal network and its host-PF
        // override is IPv4-only, so vm + dual-stack is rejected at construction.
        let pool = AgentNetworkPool::new(
            Ipv4Cidr::new(Ipv4Addr::new(192, 168, 0, 0), 16).unwrap(),
            Ipv6Cidr::new("fd83:b6f2:e57::".parse::<Ipv6Addr>().unwrap(), 48).unwrap(),
        )
        .unwrap();
        let result = AgentVmLifecycleRuntimeConfig::new(
            pool,
            252,
            253,
            AgentVmSessionStateStore::new("/tmp/writ-test-vm-dual-stack"),
            ConfiguredIpv6Profile::DualStackRequired,
            BrokerPlacement::Vm,
            ContainerImage::new("agent:latest").unwrap(),
            Some(ContainerImage::new("broker:latest").unwrap()),
            AgentVmResources::new(1, 512).unwrap(),
            AgentVmToolPaths::new("/bin/container", "/bin/pf", "/bin/sudo"),
        );
        assert!(matches!(
            result,
            Err(AgentVmLifecycleRuntimeConfigError::VmPlacementRequiresIpv4Only)
        ));
    }

    #[test]
    fn broker_audit_paths_resolve_relative_db_to_a_nonempty_mount_dir() {
        // A relative single-component audit DB path must not yield an empty mount
        // source (Path::parent() of "audit.db" is Some("")).
        let (db, dir) = resolve_broker_audit_paths(Path::new("audit.db")).unwrap();
        assert!(db.is_absolute());
        assert!(
            !dir.as_os_str().is_empty() && dir.is_absolute(),
            "mount dir must be a real absolute path, got {dir:?}"
        );
        // An absolute path's directory is preserved.
        let (_, dir) = resolve_broker_audit_paths(Path::new("/var/lib/writ/audit.db")).unwrap();
        assert_eq!(dir, Path::new("/var/lib/writ"));
    }
}

#[cfg(test)]
mod network_health_monitor_tests {
    use super::*;

    fn snapshot_with_gateway(gateway: Ipv4Addr) -> std::io::Result<Vec<HostIface>> {
        Ok(vec![
            HostIface {
                name: "lo0".into(),
                addr: Ipv4Addr::LOCALHOST,
                up: true,
                loopback: true,
            },
            HostIface {
                name: "vmenet0".into(),
                addr: gateway,
                up: true,
                loopback: false,
            },
        ])
    }

    fn snapshot_without_gateway() -> std::io::Result<Vec<HostIface>> {
        Ok(vec![HostIface {
            name: "lo0".into(),
            addr: Ipv4Addr::LOCALHOST,
            up: true,
            loopback: true,
        }])
    }

    fn published_health(
        published: &std::sync::Mutex<HashMap<SessionId, NetworkHealth>>,
        id: SessionId,
    ) -> Option<NetworkHealth> {
        published.lock().unwrap().get(&id).copied()
    }

    #[test]
    fn flips_to_unreachable_after_threshold_then_recovers() {
        let id = SessionId::new();
        let gateway = Ipv4Addr::new(192, 168, 252, 1);
        let sessions = vec![(id, gateway)];
        let mut debounces = HashMap::new();
        let published = std::sync::Mutex::new(HashMap::new());

        // A healthy tick publishes Reachable (Unknown -> Reachable is not islanding).
        let events = network_health_tick(
            &snapshot_with_gateway(gateway),
            &sessions,
            &mut debounces,
            &published,
        );
        assert!(events.is_empty());
        assert_eq!(
            published_health(&published, id),
            Some(NetworkHealth::Reachable)
        );

        // THRESHOLD-1 unreachable ticks: still Reachable, no event yet.
        for _ in 0..(crate::agent_vm_lifecycle::NETWORK_HEALTH_FAILURE_THRESHOLD - 1) {
            let events = network_health_tick(
                &snapshot_without_gateway(),
                &sessions,
                &mut debounces,
                &published,
            );
            assert!(events.is_empty());
        }
        assert_eq!(
            published_health(&published, id),
            Some(NetworkHealth::Reachable)
        );

        // The threshold-th unreachable tick: exactly one islanding event.
        let events = network_health_tick(
            &snapshot_without_gateway(),
            &sessions,
            &mut debounces,
            &published,
        );
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].0, id);
        assert!(events[0].1.is_islanding());
        assert_eq!(
            published_health(&published, id),
            Some(NetworkHealth::Unreachable)
        );

        // Recovery flips back to Reachable and emits no islanding event.
        let events = network_health_tick(
            &snapshot_with_gateway(gateway),
            &sessions,
            &mut debounces,
            &published,
        );
        assert!(events.iter().all(|event| !event.1.is_islanding()));
        assert_eq!(
            published_health(&published, id),
            Some(NetworkHealth::Reachable)
        );
    }

    #[test]
    fn indeterminate_snapshot_never_islands() {
        let id = SessionId::new();
        let gateway = Ipv4Addr::new(192, 168, 252, 1);
        let sessions = vec![(id, gateway)];
        let mut debounces = HashMap::new();
        let published = std::sync::Mutex::new(HashMap::new());
        let failed: std::io::Result<Vec<HostIface>> =
            Err(std::io::Error::other("getifaddrs failed"));

        for _ in 0..(crate::agent_vm_lifecycle::NETWORK_HEALTH_FAILURE_THRESHOLD + 2) {
            let events = network_health_tick(&failed, &sessions, &mut debounces, &published);
            assert!(events.is_empty());
        }
        // Health stays Unknown — a snapshot we could not take is not islanding.
        assert_eq!(published_health(&published, id), None);
    }

    #[test]
    fn prunes_sessions_that_disappear() {
        let id = SessionId::new();
        let gateway = Ipv4Addr::new(192, 168, 252, 1);
        let mut debounces = HashMap::new();
        let published = std::sync::Mutex::new(HashMap::new());

        network_health_tick(
            &snapshot_with_gateway(gateway),
            &[(id, gateway)],
            &mut debounces,
            &published,
        );
        assert!(published.lock().unwrap().contains_key(&id));

        // A tick that no longer lists the session prunes its state.
        network_health_tick(
            &snapshot_with_gateway(gateway),
            &[],
            &mut debounces,
            &published,
        );
        assert!(!published.lock().unwrap().contains_key(&id));
        assert!(debounces.is_empty());
    }
}

fn choose_subnet_index(
    lifecycle: &AgentVmLifecycleRuntimeConfig,
) -> Result<(u16, AgentNetwork), AgentVmDaemonError> {
    let saved = lifecycle.state_store.load_all()?;
    for index in lifecycle.subnet_index_min..=lifecycle.subnet_index_max {
        let network = lifecycle.pool.allocate(index)?;
        // Compare addresses. The pool may have changed since a session was saved.
        if !saved.iter().any(|state| state.network().overlaps(network)) {
            return Ok((index, network));
        }
    }
    Err(AgentVmDaemonError::NoAvailableSubnet {
        min: lifecycle.subnet_index_min,
        max: lifecycle.subnet_index_max,
    })
}

/// The ports that saved sessions' firewall rules let them reach. A session might still be
/// running even though nothing listens on its port, so don't give the port to another.
fn saved_broker_ports(
    store: &AgentVmSessionStateStore,
) -> Result<BTreeSet<BrokerPort>, AgentVmSessionStateError> {
    let saved = store.load_all()?;
    let ports = saved
        .iter()
        .flat_map(|state| state.broker_ports().as_slice());
    Ok(ports.copied().collect())
}

fn nix_cache_url_for_broker_url(broker_url: &str) -> String {
    format!(
        "{}{}",
        broker_url.trim_end_matches('/'),
        VM_NIX_CACHE_PATH_PREFIX
    )
}

/// Resolve the host audit DB path and the directory the broker VM mounts to reach
/// it. Returns `(absolute_db, mount_dir)`. The path is made absolute (relative to
/// writd's cwd, where the host opened the DB) first, so a relative single-component
/// path like `audit.db` — whose `parent()` is empty — does not yield a `source=`
/// (empty) virtiofs mount the broker VM cannot open.
fn resolve_broker_audit_paths(
    host_audit_db: &Path,
) -> Result<(PathBuf, PathBuf), AgentVmDaemonError> {
    let absolute =
        std::path::absolute(host_audit_db).map_err(AgentVmDaemonError::BrokerVmAuditDbPath)?;
    let mount_dir = absolute
        .parent()
        .ok_or(AgentVmDaemonError::VmBrokerRuntimeConfigIncomplete(
            "host_audit_db parent",
        ))?
        .to_path_buf();
    Ok((absolute, mount_dir))
}

/// Remove a directory tree, treating an already-absent path as success. Used for
/// the best-effort removal of a session's broker-VM material directory.
fn remove_dir_all_if_present(dir: &Path) -> std::io::Result<()> {
    match std::fs::remove_dir_all(dir) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(err),
    }
}

fn nix_prewarm_url_for_broker_url(broker_url: &str) -> String {
    format!(
        "{}{}",
        broker_url.trim_end_matches('/'),
        VM_NIX_PREWARM_PATH_PREFIX
    )
}

fn workspace_bootstrap_poll_interval(poll_count: u32) -> Duration {
    if poll_count < AGENT_VM_WORKSPACE_BOOTSTRAP_QUICK_POLLS {
        AGENT_VM_WORKSPACE_BOOTSTRAP_QUICK_POLL_INTERVAL
    } else {
        AGENT_VM_WORKSPACE_BOOTSTRAP_SLOW_POLL_INTERVAL
    }
}

fn normalise_workspace_bootstrap_failure_message(raw: &str) -> String {
    // Replace terminal-corrupting control characters (anything other than
    // newlines and tabs) so echoing the message back to the operator is safe.
    let scrubbed: String = raw
        .chars()
        .map(|ch| {
            if ch.is_control() && ch != '\n' && ch != '\t' {
                '?'
            } else {
                ch
            }
        })
        .collect();

    if scrubbed.len() <= AGENT_VM_WORKSPACE_BOOTSTRAP_FAILURE_MESSAGE_LIMIT {
        return scrubbed;
    }

    // Keep the tail, not the head: Nix prints the line that actually explains
    // the failure last, after a long run of `copying path ...` substitution
    // progress, so the head is noise and the tail is the diagnosis. Take at most
    // LIMIT bytes from the end, snapping forward to a char boundary so we never
    // split a multi-byte character.
    let mut start = scrubbed.len() - AGENT_VM_WORKSPACE_BOOTSTRAP_FAILURE_MESSAGE_LIMIT;
    while !scrubbed.is_char_boundary(start) {
        start += 1;
    }
    format!(
        "{AGENT_VM_WORKSPACE_BOOTSTRAP_FAILURE_TRUNCATION_MARKER}{}",
        &scrubbed[start..]
    )
}

fn workspace_bootstrap_prewarm_diagnostic_from_audit(
    audit: &AuditLog,
    session_id: SessionId,
) -> Option<String> {
    let entries = match audit.list_nix_cache_requests_for_session(session_id) {
        Ok(entries) => entries,
        Err(err) => {
            tracing::warn!(
                %session_id,
                error = %err,
                "could not read Nix cache audit rows for workspace bootstrap diagnostic",
            );
            return None;
        }
    };
    workspace_bootstrap_prewarm_diagnostic(&entries)
}

fn workspace_bootstrap_prewarm_diagnostic(entries: &[NixCacheAuditEntry]) -> Option<String> {
    let mut narinfo_hits = 0usize;
    let mut narinfo_misses = 0usize;
    let mut nar_hits = 0usize;
    let mut nar_misses = 0usize;
    let mut missing_narinfo_hashes = Vec::new();

    for entry in entries {
        if !is_prewarm_target(&entry.target) {
            continue;
        }
        match (entry.route, entry.http_status) {
            (NixCacheAuditRoute::NarInfo, Some(200)) => narinfo_hits += 1,
            (NixCacheAuditRoute::NarInfo, Some(404)) => {
                narinfo_misses += 1;
                if missing_narinfo_hashes.len() < AGENT_VM_WORKSPACE_BOOTSTRAP_PREWARM_SAMPLE_LIMIT
                {
                    missing_narinfo_hashes.push(prewarm_narinfo_hash(&entry.target));
                }
            }
            (NixCacheAuditRoute::Nar, Some(200)) => nar_hits += 1,
            (NixCacheAuditRoute::Nar, Some(404)) => nar_misses += 1,
            (NixCacheAuditRoute::CacheInfo | NixCacheAuditRoute::Unsupported, _)
            | (NixCacheAuditRoute::NarInfo | NixCacheAuditRoute::Nar, _) => {}
        }
    }

    if narinfo_misses == 0 && nar_misses == 0 {
        return None;
    }

    let mut lines = vec![format!(
        "pre-warm cache diagnostic: strict /v1/nix/prewarm substituter had misses during \
         workspace bootstrap (narinfo: {narinfo_misses} missing, {narinfo_hits} served; \
         nar: {nar_misses} missing, {nar_hits} served)."
    )];
    if !missing_narinfo_hashes.is_empty() {
        lines.push(format!(
            "first missing narinfo hashes: {}",
            missing_narinfo_hashes.join(", ")
        ));
    }
    lines.push(
        "refresh the pre-warm cache for this repo/commit, or retry with \
         `--warm sources`/`--warm none` if devShell warming is not required."
            .to_string(),
    );
    Some(lines.join("\n"))
}

fn is_prewarm_target(target: &str) -> bool {
    target
        .strip_prefix(VM_NIX_PREWARM_PATH_PREFIX)
        .is_some_and(|suffix| suffix.starts_with('/'))
}

fn prewarm_narinfo_hash(target: &str) -> String {
    target
        .strip_prefix(VM_NIX_PREWARM_PATH_PREFIX)
        .and_then(|suffix| suffix.strip_prefix('/'))
        .and_then(|suffix| suffix.strip_suffix(".narinfo"))
        .filter(|hash| !hash.contains('/'))
        .unwrap_or(target)
        .to_string()
}

impl AgentVmStarted {
    pub fn session_id(&self) -> SessionId {
        self.session_id
    }

    pub fn broker_url(&self) -> &str {
        &self.broker_url
    }
}

impl AgentRunStarted {
    pub fn session_id(&self) -> SessionId {
        self.session_id
    }

    pub fn run_id(&self) -> AgentRunId {
        self.run_id
    }

    pub fn broker_url(&self) -> &str {
        &self.broker_url
    }
}

fn close_audit_session_best_effort<S: SecretStore + Send + Sync>(
    state: &BrokerState<S>,
    session_id: SessionId,
) {
    if let Err(err) = state.audit.close_session(session_id, UnixMillis::now()) {
        tracing::warn!(
            session_id = %session_id,
            error = %err,
            "agent VM start cleanup could not close audit session",
        );
    }
}

#[cfg(test)]
mod guest_command_tests;
#[cfg(test)]
mod lifecycle_tests;
#[cfg(test)]
mod run_outcome_tests;
#[cfg(test)]
mod test_support;

/// Property-based specification for the daemon's subnet allocator.
///
/// The example/edge-case tests in the sibling `*_tests` modules pin
/// specific scenarios; this module asserts the selection contract holds
/// for *arbitrary* occupancy: `choose_subnet_index` returns the first
/// unused index in the configured range, or reports the range full with
/// its exact bounds.
#[cfg(test)]
mod spec {
    use super::test_support::*;
    use super::*;
    use crate::core::{Ipv4Cidr, Ipv6Cidr};
    use proptest::prelude::*;

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(32))]

        #[test]
        fn choose_subnet_index_returns_first_unused_or_reports_full(
            min in 0u16..=250,
            occupied in prop::collection::vec(any::<bool>(), 1..=6),
        ) {
            let dir = tempfile::tempdir().unwrap();
            let args_log = dir.path().join("args.log");
            let env_path_log = dir.path().join("env-path.log");
            let env_log = dir.path().join("env.log");
            let fake_tool = write_fake_tool(dir.path(), &args_log, &env_path_log, &env_log);
            let max = min + occupied.len() as u16 - 1;
            let (config, state_store) =
                daemon_config_with_subnet_range(dir.path(), &fake_tool, min, max);
            for (offset, is_occupied) in occupied.iter().copied().enumerate() {
                if is_occupied {
                    occupy_subnet(&state_store, min + offset as u16);
                }
            }
            let daemon = AgentVmDaemon::new(config);
            let expected = occupied
                .iter()
                .position(|is_occupied| !*is_occupied)
                .map(|offset| min + offset as u16);

            match expected {
                Some(index) => prop_assert_eq!(daemon.choose_subnet_index().unwrap().0, index),
                None => match daemon.choose_subnet_index() {
                    Err(AgentVmDaemonError::NoAvailableSubnet { min: err_min, max: err_max }) => {
                        prop_assert_eq!(err_min, min);
                        prop_assert_eq!(err_max, max);
                    }
                    other => prop_assert!(false, "unexpected subnet selection result: {other:?}"),
                },
            }
        }

        /// The operator may have changed the pool since a session was saved. The new
        /// session still gets the first subnet that doesn't overlap any saved one.
        #[test]
        fn choose_subnet_index_avoids_sessions_from_another_pool(
            min in 0u16..=250,
            // The old pool is `192.168.<third>.0/17` with the same or another IPv6 prefix.
            upper_half in any::<bool>(),
            same_ipv6 in any::<bool>(),
            saved in prop::collection::btree_set(0u16..128, 0..6),
        ) {
            let dir = tempfile::tempdir().unwrap();
            let max = min + 5;
            let (config, store) =
                daemon_config_with_subnet_range(dir.path(), Path::new("/unused"), min, max);
            let third = if upper_half { 128 } else { 0 };
            let ipv6 = if same_ipv6 { "fd83:b6f2:e57::" } else { "fd83:b6f2:e58::" };
            let old_pool = AgentNetworkPool::new(
                Ipv4Cidr::new(Ipv4Addr::new(192, 168, third, 0), 17).unwrap(),
                Ipv6Cidr::new(ipv6.parse().unwrap(), 48).unwrap(),
            )
            .unwrap();
            for index in &saved {
                occupy_subnet_in(&store, old_pool, *index);
            }

            // Subnet `i` of the new pool is `192.168.<i>.0/24`, with IPv6 subnet `i`.
            let is_free = |index: &u16| {
                let same_ipv4 = saved.iter().any(|old| old + u16::from(third) == *index);
                !same_ipv4 && !(same_ipv6 && saved.contains(index))
            };
            let expected = (min..=max).find(is_free);
            let got = AgentVmDaemon::new(config).choose_subnet_index().ok();
            prop_assert_eq!(got.map(|(index, _)| index), expected);
        }
    }
}
