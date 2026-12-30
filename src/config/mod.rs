//! Read the settings `writd` uses at startup. Deserialize the JSON file into
//! [`DaemonConfig`], then call [`check_daemon_sections`] to resolve defaults,
//! report configuration errors together and prepare the required directories.

use std::net::{Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde::Deserialize;
use writ_core::byte_size::ByteSize;

use crate::agent_run::AgentRunTimeout;
use crate::agent_vm_daemon::{
    AgentVmDaemonRuntimeConfig, AgentVmDaemonRuntimeConfigError, AgentVmLifecycleRuntimeConfig,
    AgentVmLifecycleRuntimeConfigError,
};
use crate::agent_vm_lifecycle::{
    AgentVmLifecycleConfigError, AgentVmResources, AgentVmSessionStateStore, AgentVmToolPaths,
    BrokerPlacement, ConfiguredIpv6Profile, ContainerImage, default_agent_vm_state_dir,
};
use crate::commit_publisher::{CommitPublisher, Committer};
use crate::core::{
    AgentNetworkPool, AgentVmConfigError, BrokerPortRange, CidrParseError, Ipv4Cidr, Ipv6Cidr,
};
use crate::flake_lock::{FlakeProvisionBounds, FlakeProvisionBoundsError};
use crate::flake_provision_from_mirror::MirrorFlakeProvisionConfig;
use crate::github::GitHubAppRegistryConfig;
use crate::nix_binary_cache::{NixTrustedPublicKeys, NixTrustedPublicKeysError};
use crate::notes_repo::{NotesRepo, NotesRepoError};
use crate::policy::PolicyConfig;
use crate::secret::{SecretKey, SecretStore};
use crate::server::RunAgentSpawnConfig;
use crate::signing::{EnsureOutcome, SigningKeyStoreError, ensure_signing_key};
use crate::vm_git::{VmGitPushBodyLimits, VmGitPushBodyLimitsError};
use crate::vm_git_bundle::{
    DEFAULT_GIT_CLONE_BASE_URL, GitCloneBaseUrl, GitCloneBundlePlanError, GitCredentialBoundary,
    GitSecretEnvVar, GitSecretEnvVarError,
};
use crate::vm_git_mirror_cache::{MirrorCache, MirrorCacheBounds};
use crate::vm_http::{
    DEFAULT_CLAUDE_ANTHROPIC_VERSION, VmHttpClaudeProxyAuthKind, VmHttpClaudeProxyConfig,
    VmHttpClaudeProxyConfigError, VmHttpFlakeProvisionConfig, VmHttpGitCloneConfig,
    VmHttpNixCacheConfig, VmHttpNixCacheConfigError, VmHttpOpenAiProxyAuthKind,
    VmHttpOpenAiProxyConfig, VmHttpOpenAiProxyConfigError, VmHttpRuntimeConfig,
};
use writ_core::path_shape::{PathShapeError, require_absolute};

pub(crate) mod accumulate;
pub use accumulate::Errors;
use accumulate::{Accumulator, all_recorded};

mod audit_dir;
pub use audit_dir::{
    AuditDirNotDedicated, LegacyAuditDbNotMigrated, ensure_audit_db_entry_is_regular_file,
    ensure_audit_dir_is_dedicated, legacy_audit_db_needs_migration, legacy_default_audit_db_path,
    path_entry_present,
};

pub mod default_paths;
pub use default_paths::{BaseDirError, DefaultPath};

/// Settings for one `writd` process. Restart the daemon to apply changes.
///
/// For example, this configuration lets Claude run on the host and request write
/// access to `smaug123/writ`.
///
/// ```json
/// {
///   "github_apps": {
///     "claude": {
///       "app_id": 12345,
///       "installation_id": 67890,
///       "installation_owner": "smaug123",
///       "private_key_secret": "claude-gh-app-pk"
///     }
///   },
///   "policy": {
///     "default_ttl": 3600,
///     "writable_repos": ["smaug123/writ"]
///   },
///   "run_agent": {
///     "spawn_command": "/usr/local/bin/claude",
///     "spawn_agent_kind": "claude",
///     "spawn_args": ["--headless"]
///   }
/// }
/// ```
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DaemonConfig {
    /// Configure at least one GitHub App. A session can request tokens only if its
    /// [`crate::core::AgentKind`] has an entry here.
    pub github_apps: GitHubAppRegistryConfig,
    /// Which repositories agents may write to and how long a token may last.
    pub policy: PolicyConfig,
    /// How to start agent VMs and serve their HTTP requests. The daemon starts a VM
    /// only when a session needs one.
    #[serde(default)]
    pub agent_vm: Option<AgentVmDaemonConfig>,
    /// Where to keep long-lived secrets such as the GitHub App private key.
    /// Defaults to a file store at [`default_secret_store_path`]. Use `{ "type":
    /// "keyring" }` for the OS keychain.
    #[serde(default)]
    pub secret_store: Option<SecretStoreConfig>,
    /// Override the default Unix socket path. If absent, uses
    /// `$XDG_RUNTIME_DIR/writ/writd.sock` (see [`default_paths::SOCKET`]).
    #[serde(default)]
    pub socket_path: Option<PathBuf>,
    /// Path to the audit database. Defaults to
    /// `$XDG_DATA_HOME/writ/audit/audit.db`. A broker VM mounts the containing
    /// directory read-write. Give the database its own directory as described in
    /// [`ensure_audit_dir_is_dedicated`].
    #[serde(default)]
    pub audit_db: Option<PathBuf>,
    /// Enable the read-only HTTP API for local clients. Omit this section to leave
    /// the listener off and skip writing its bearer token.
    #[serde(default)]
    pub ui_http: Option<UiHttpConfig>,
    /// Enable `RunAgent`. At startup the daemon opens the notes repository and
    /// loads a signing key for the results. Host runs also use the command
    /// configured here. A VM started with `StartAgentRun` works without this
    /// section.
    #[serde(default)]
    pub run_agent: Option<RunAgentDaemonConfig>,
    /// Who to publish approved pushes as. If this is missing, writd refuses to
    /// approve pushes. You can still stage, list and reject them.
    #[serde(default)]
    pub git_push_publish: Option<GitPushPublishConfig>,
    /// Where to store agent output. Both host and VM runs write `stdout.log` and
    /// `stderr.log` under `<root>/<run-id>/`. Defaults to
    /// [`default_agent_run_log_root`].
    ///
    /// The audit log records absolute paths. Changing this setting affects future
    /// runs only. Keep existing logs at their original paths.
    #[serde(default)]
    pub agent_run_log_root: Option<PathBuf>,
    /// Maximum number of agent runs that can execute at once, shared by
    /// `RunAgent` and `StartAgentRun`. Must be positive. Defaults to
    /// [`DEFAULT_MAX_CONCURRENT_AGENT_RUNS`](crate::server::DEFAULT_MAX_CONCURRENT_AGENT_RUNS).
    ///
    /// A run counts until its agent finishes and its VM has stopped. Further
    /// runs wait in a queue. An agent that gets stuck keeps its place until you
    /// stop it. Use `writ agent-vm list` to find the sessions and `writ
    /// agent-vm stop <session-id>` to free a slot. At startup the daemon tears
    /// down sessions from the previous process.
    #[serde(default)]
    pub max_concurrent_agent_runs: Option<std::num::NonZeroUsize>,
    /// How many extra runs the daemon can accept while all execution slots are
    /// busy. Must be positive. Defaults to
    /// [`DEFAULT_MAX_PENDING_AGENT_RUNS`](crate::server::DEFAULT_MAX_PENDING_AGENT_RUNS).
    ///
    /// For example, with two execution slots and four pending places, the daemon
    /// can hold six runs. It rejects a seventh immediately so the caller can retry
    /// later. A longer queue can absorb a burst of requests, but retains more
    /// prompts in memory and increases the wait for later runs.
    #[serde(default)]
    pub max_pending_agent_runs: Option<std::num::NonZeroUsize>,
}

/// How local clients reach the read-only HTTP API. This listener is separate from
/// the Unix socket and the HTTP listeners for agent VMs.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UiHttpConfig {
    /// A loopback address and fixed nonzero port, for example `127.0.0.1:8080`.
    /// Clients send a bearer token over plain HTTP, so the API must stay local.
    pub bind: SocketAddr,
    /// Override the path the daemon writes the bearer file to.
    /// Defaults to [`default_paths::UI_HTTP_BEARER`].
    #[serde(default)]
    pub bearer_path: Option<PathBuf>,
}

/// The UI listener would be reachable off-host or could change ports on restart.
#[derive(Debug, thiserror::Error, Eq, PartialEq)]
pub enum UiHttpConfigError {
    #[error("ui_http.bind must be a loopback address (got {0})")]
    NonLoopbackBind(SocketAddr),
    #[error(
        "ui_http.bind must specify a fixed non-zero port (got {0}); \
         the documented API requires a stable port for clients to connect to"
    )]
    EphemeralPortBind(SocketAddr),
}

impl UiHttpConfig {
    /// Check the listener address before binding. For example, `0.0.0.0:0` produces
    /// two errors because it listens on all interfaces and requests a random port.
    pub fn validate(&self) -> Result<(), Errors<UiHttpConfigError>> {
        let mut errors = Accumulator::new();
        if !self.bind.ip().is_loopback() {
            let _ = errors.record::<()>(Err(UiHttpConfigError::NonLoopbackBind(self.bind)));
        }
        if self.bind.port() == 0 {
            let _ = errors.record::<()>(Err(UiHttpConfigError::EphemeralPortBind(self.bind)));
        }
        errors.finish()
    }

    /// Where the daemon will write the bearer token, using
    /// [`default_paths::UI_HTTP_BEARER`] if the operator omitted the path.
    pub fn bearer_path_or_default(&self) -> Result<PathBuf, BaseDirError> {
        default_paths::UI_HTTP_BEARER.or_resolve(self.bearer_path.clone())
    }
}

/// How `RunAgent` records signed results and starts agents on the host. All host
/// runs use one executable and one agent kind. VM runs use the same signing key and
/// notes repository but run the agent in the guest.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RunAgentDaemonConfig {
    /// Absolute path to the bare Git repository that holds signed results. Defaults
    /// to `$XDG_DATA_HOME/writ/repo`. The daemon creates it on first use at startup
    /// and reopens it on later starts.
    #[serde(default)]
    pub notes_repo_path: Option<PathBuf>,
    /// Name of the secret containing Writ's signing key in PEM format. The daemon
    /// generates an Ed25519 keypair if the secret is missing. Defaults to
    /// `writ-signing-key`.
    #[serde(default)]
    pub signing_key_secret: Option<SecretKey>,
    /// Absolute path to the agent executable for host runs.
    pub spawn_command: PathBuf,
    /// Which agent [`Self::spawn_command`] starts. Writ records this kind in the
    /// audit log and refuses sessions that specify a different kind. For example, a
    /// session for Codex cannot run the configured Claude binary.
    pub spawn_agent_kind: crate::core::AgentKind,
    /// Extra args passed to [`Self::spawn_command`] before the prompt
    /// arrives on the child's stdin.
    #[serde(default)]
    pub spawn_args: Vec<String>,
    /// After this many seconds the daemon kills the host agent and its process
    /// group. Omit the field to wait indefinitely. The JSON parser accepts values
    /// from 1 through [`crate::agent_run::MAX_AGENT_RUN_TIMEOUT_SECS`].
    ///
    /// VM runs have a separate deadline for the guest to upload its result.
    #[serde(default)]
    pub spawn_timeout_secs: Option<AgentRunTimeout>,
}

/// The `git_push_publish` section of the configuration, which says who to
/// publish commits as.
///
/// writ only publishes commits that GitHub marks as Verified. For that, the
/// signing key must be registered on the GitHub account that owns the
/// committer's email address, with the type "Signing Key".
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GitPushPublishConfig {
    pub committer: Committer,
    /// Name of the SSH signing key in the secret store. Defaults to
    /// `writ-signing-key`, which is also used to sign the records of agent
    /// runs. The key is created when writd first starts.
    #[serde(default)]
    pub signing_key_secret: Option<SecretKey>,
}

fn default_signing_key_secret() -> SecretKey {
    SecretKey::new(DEFAULT_WRIT_SIGNING_KEY_SECRET)
        .expect("DEFAULT_WRIT_SIGNING_KEY_SECRET is a valid SecretKey")
}

impl GitPushPublishConfig {
    pub fn materialize(
        &self,
        store: &dyn SecretStore,
    ) -> Result<CommitPublisher, SigningKeyStoreError> {
        let key = self
            .signing_key_secret
            .clone()
            .unwrap_or_else(default_signing_key_secret);
        Ok(CommitPublisher {
            committer: self.committer.clone(),
            signing_key: ensure_signing_key(store, &key)?.into_signing_key(),
        })
    }
}

/// Name of the secret that holds Writ's SSH signing key unless the operator chooses
/// another name.
pub const DEFAULT_WRIT_SIGNING_KEY_SECRET: &str = "writ-signing-key";

impl RunAgentDaemonConfig {
    /// Return the configured repository path or derive it from
    /// [`default_paths::NOTES_REPO`].
    pub fn notes_repo_path_or_default(&self) -> Result<PathBuf, BaseDirError> {
        default_paths::NOTES_REPO.or_resolve(self.notes_repo_path.clone())
    }

    /// Return the configured secret name or [`DEFAULT_WRIT_SIGNING_KEY_SECRET`].
    pub fn signing_key_secret_or_default(&self) -> SecretKey {
        self.signing_key_secret
            .clone()
            .unwrap_or_else(default_signing_key_secret)
    }

    /// Open or create the notes repository, then load the signing key from `store`.
    /// If the key is missing, generate and save one. Check
    /// [`RunAgentBootState::signing`] to see whether this call created it.
    ///
    /// Pass the log root and notes path returned by [`check_daemon_sections`]. The
    /// log root is shared with VM runs.
    pub fn materialize(
        &self,
        store: &dyn SecretStore,
        agent_run_log_root: AgentRunLogRoot,
        notes_repo_path: PathBuf,
    ) -> Result<RunAgentBootState, RunAgentBootError> {
        let notes_repo = NotesRepo::init_or_open(&notes_repo_path).map_err(|source| {
            RunAgentBootError::NotesRepo {
                path: notes_repo_path.clone(),
                source,
            }
        })?;
        let signing_key_secret = self.signing_key_secret_or_default();
        let signing_outcome = ensure_signing_key(store, &signing_key_secret).map_err(|source| {
            RunAgentBootError::SigningKey {
                key: signing_key_secret.as_str().to_string(),
                source,
            }
        })?;
        Ok(RunAgentBootState {
            notes_repo,
            signing: signing_outcome,
            spawn: RunAgentSpawnConfig {
                command: self.spawn_command.clone(),
                args: self.spawn_args.clone(),
                agent_kind: self.spawn_agent_kind,
                log_root: agent_run_log_root,
                timeout: self.spawn_timeout_secs,
            },
        })
    }
}

/// Resources the daemon needs to run agents and record their results.
#[derive(Debug)]
pub struct RunAgentBootState {
    /// Repository for signed results.
    pub notes_repo: NotesRepo,
    /// Signing key and whether this startup generated it.
    pub signing: EnsureOutcome,
    /// Command, agent kind, log directory and timeout for host runs.
    pub spawn: RunAgentSpawnConfig,
}

/// The repository or signing key that prevented `RunAgent` from starting up.
#[derive(Debug, thiserror::Error)]
pub enum RunAgentBootError {
    #[error("opening writ notes repo at {path}: {source}", path = path.display())]
    NotesRepo {
        path: PathBuf,
        #[source]
        source: NotesRepoError,
    },
    #[error("ensuring writ signing key under secret {key:?}: {source}")]
    SigningKey {
        key: String,
        #[source]
        source: SigningKeyStoreError,
    },
}

/// How the daemon manages agent VMs and handles requests from their guests.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentVmDaemonConfig {
    /// Create a VM, allocate its network and keep the state needed to stop it.
    pub lifecycle: AgentVmLifecycleConfig,
    /// Serve Git, Nix and model requests from the agent VM.
    pub vm_http: AgentVmHttpConfig,
}

/// Settings for starting and stopping agent VMs. Call [`Self::to_runtime_config`]
/// before allocating a session.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentVmLifecycleConfig {
    /// IPv4 network in CIDR notation from which Writ allocates session subnets.
    pub ipv4_pool: String,
    /// IPv6 network in CIDR notation for those same sessions.
    pub ipv6_pool: String,
    /// First subnet index available for a session.
    pub subnet_index_min: u16,
    /// Last subnet index available for a session.
    pub subnet_index_max: u16,
    /// Program used to manage the VMs. Defaults to `container`.
    #[serde(default = "default_container_program")]
    pub container: PathBuf,
    /// Program used to run the packet filter helper with elevated privileges.
    /// Defaults to `sudo`.
    #[serde(default = "default_sudo_program")]
    pub sudo: PathBuf,
    /// Helper that installs and removes packet filter rules.
    pub pf_helper: PathBuf,
    /// Where to persist session state so Writ can clean up VMs after a restart.
    #[serde(default)]
    pub state_dir: Option<PathBuf>,
    /// IPv6 isolation profile. Writ can read a profile that no longer permits new
    /// sessions so it can still stop VMs that used it.
    pub ipv6_mode: ConfiguredIpv6Profile,
    /// Run each session's broker on the host (the default) or in a dedicated VM.
    /// Choose `vm` to work around the macOS vmnet `accept()` issue.
    #[serde(default)]
    pub broker_placement: BrokerPlacement,
    /// Container image for the agent.
    pub image: String,
    /// Image for a dedicated broker VM. Required for `vm` placement and ignored for
    /// host placement.
    #[serde(default)]
    pub broker_image: Option<String>,
    /// Virtual CPUs for the agent VM.
    pub cpus: u16,
    /// Memory for the agent VM in MiB.
    pub memory_mib: u32,
}

/// Settings for the HTTP broker that serves requests from an agent VM. Use
/// [`Self::check`] to validate them before creating any directories.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentVmHttpConfig {
    /// Local IPv4 bind address. The daemon requires the default, `0.0.0.0`.
    #[serde(default = "default_vm_http_bind_addr")]
    pub bind_addr: Ipv4Addr,
    /// First port available for a session's HTTP listener.
    pub broker_port_min: u16,
    /// Last port available for a session's HTTP listener.
    pub broker_port_max: u16,
    /// Git executable for preparing clones. Defaults to `git`.
    #[serde(default = "default_vm_http_git_program")]
    pub git_program: PathBuf,
    /// `nix` binary the broker runs to provision a flake's locked inputs
    /// (`nix flake archive`). Only used when flake-input provisioning is
    /// enabled (`flake_mirror_cache_dir` set).
    #[serde(default = "default_vm_http_nix_program")]
    pub nix_program: PathBuf,
    /// Base URL to which the broker appends the repository name when cloning.
    #[serde(default = "default_git_clone_base_url")]
    pub git_clone_base_url: String,
    /// Git credential helper invoked through `GIT_ASKPASS`.
    pub askpass_program: PathBuf,
    /// Environment variable that supplies the token to the helper. Defaults to
    /// `WRIT_GIT_TOKEN`.
    #[serde(default = "default_vm_git_token_env")]
    pub token_env: String,
    /// Private directory for temporary clones and other broker files. Defaults to
    /// [`default_vm_http_work_root`].
    #[serde(default)]
    pub work_root: Option<PathBuf>,
    /// Time limit in seconds for cloning a repository.
    #[serde(default = "default_clone_timeout_secs")]
    pub clone_timeout_secs: u64,
    /// Largest Git bundle the broker may return for a clone.
    #[serde(default = "default_max_bundle_bytes")]
    pub max_bundle_bytes: ByteSize,
    /// Upstream Nix cache to query when the local caches miss.
    #[serde(default = "default_nix_cache_url")]
    pub nix_cache_url: String,
    /// Keys trusted to sign cache entries, including those in the prewarmed cache.
    #[serde(default = "default_nix_cache_trusted_public_keys")]
    pub nix_cache_trusted_public_keys: Vec<String>,
    /// Maximum size of a Nix cache metadata response.
    #[serde(default = "default_nix_cache_max_metadata_bytes")]
    pub nix_cache_max_metadata_bytes: ByteSize,
    /// Maximum size of a Nix archive response.
    #[serde(default = "default_nix_cache_max_nar_bytes")]
    pub nix_cache_max_nar_bytes: ByteSize,
    /// Local cache of flake inputs. The broker checks here before fetching from the
    /// upstream Nix cache. Defaults to `<work_root>/flake-input-cache`.
    #[serde(default)]
    pub flake_input_cache_dir: Option<PathBuf>,
    /// Optional read-only cache of Nix store paths needed for development shells.
    /// Populate it separately, for example with `nix copy`. The broker looks here
    /// first, then in [`Self::flake_input_cache_dir`], then upstream.
    ///
    /// The broker never creates this directory. A missing or empty directory
    /// contributes no entries. For signed, input-addressed paths the signing key
    /// must be in [`Self::nix_cache_trusted_public_keys`].
    #[serde(default)]
    pub nix_prewarm_cache_dir: Option<PathBuf>,
    /// Set this directory to keep a bare Git mirror for each repository and
    /// revision and enable `/v1/nix/flake/provision`. The broker uses the mirror to
    /// check out the revision when the guest requests its locked inputs. Mirrors
    /// can contain private code, so Writ creates the directory with mode `0700`.
    ///
    /// Omit this setting to discard mirrors after reading each bundle and leave the
    /// endpoint disabled.
    #[serde(default)]
    pub flake_mirror_cache_dir: Option<PathBuf>,
    /// Target number of mirrors to retain. After each clone the broker removes the
    /// oldest mirrors until it meets both the count and size limits. It skips
    /// mirrors in use, so the cache may temporarily exceed either limit.
    #[serde(default = "default_flake_mirror_cache_max_entries")]
    pub flake_mirror_cache_max_entries: usize,
    /// Target size of the mirror cache. See
    /// [`Self::flake_mirror_cache_max_entries`] for how eviction works.
    #[serde(default = "default_flake_mirror_cache_max_bytes")]
    pub flake_mirror_cache_max_bytes: ByteSize,
    /// Where to create temporary checkouts for `nix flake archive`. Writ creates
    /// the directory with mode `0700`. Defaults to `<work_root>/flake-materialize`.
    #[serde(default)]
    pub flake_materialize_scratch_dir: Option<PathBuf>,
    /// Reject a request if the lock file contains more than this many inputs.
    #[serde(default = "default_flake_provision_max_input_count")]
    pub flake_provision_max_input_count: usize,
    /// Maximum total size of the archives for one request. The broker declines to
    /// publish archives that exceed the limit.
    #[serde(default = "default_flake_provision_max_total_bytes")]
    pub flake_provision_max_total_bytes: ByteSize,
    /// Time limit in seconds for one `nix flake archive` invocation.
    #[serde(default = "default_flake_provision_timeout_secs")]
    pub flake_provision_timeout_secs: u64,
    /// Enable the broker's Claude API proxy.
    #[serde(default)]
    pub claude_proxy: Option<AgentVmHttpClaudeProxyConfig>,
    /// Enable the broker's OpenAI API proxy.
    #[serde(default)]
    pub openai_proxy: Option<AgentVmHttpOpenAiProxyConfig>,
    /// Where to hold Git pushes awaiting approval. Defaults to
    /// `<work_root>/git-push-staging`.
    #[serde(default)]
    pub git_push_staging_root: Option<PathBuf>,
    /// Maximum size of the entire push request body.
    #[serde(default = "default_git_push_max_body_bytes")]
    pub git_push_max_body_bytes: ByteSize,
    /// Maximum size of the metadata within a push request.
    #[serde(default = "default_git_push_max_metadata_bytes")]
    pub git_push_max_metadata_bytes: ByteSize,
    /// Maximum size of the Git bundle within a push request.
    #[serde(default = "default_git_push_max_bundle_bytes")]
    pub git_push_max_bundle_bytes: ByteSize,
}

/// How the broker authenticates and bounds requests to the Claude API.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentVmHttpClaudeProxyConfig {
    /// Base URL of the API that receives the request.
    pub upstream_base_url: String,
    /// Name of the secret containing the upstream credential.
    pub auth_secret: SecretKey,
    /// How to use the credential when forwarding a request.
    pub auth_kind: VmHttpClaudeProxyAuthKind,
    /// Value to send in the `anthropic-version` header.
    #[serde(default = "default_claude_anthropic_version")]
    pub anthropic_version: String,
    /// Request timeout in seconds.
    pub timeout_secs: u64,
    /// Largest request body the broker will forward.
    pub max_request_bytes: ByteSize,
    /// Largest response body the broker will return.
    pub max_response_bytes: ByteSize,
}

/// How the broker authenticates and bounds requests to the OpenAI API.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentVmHttpOpenAiProxyConfig {
    /// Base URL of the API that receives the request.
    pub upstream_base_url: String,
    /// Name of the secret containing the upstream credential.
    pub auth_secret: SecretKey,
    /// How to use the credential when forwarding a request.
    pub auth_kind: VmHttpOpenAiProxyAuthKind,
    /// Request timeout in seconds.
    pub timeout_secs: u64,
    /// Largest request body the broker will forward.
    pub max_request_bytes: ByteSize,
    /// Largest response body the broker will return.
    pub max_response_bytes: ByteSize,
}

/// Where to store long-lived credentials such as GitHub App keys.
#[derive(Clone, Debug, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum SecretStoreConfig {
    /// Use a directory of private files. This works on headless Linux hosts.
    File { path: PathBuf },
    /// Use macOS Keychain or the freedesktop Secret Service.
    Keyring {
        #[serde(default = "default_keyring_service")]
        service: String,
    },
}

/// A setting or directory that prevents the VM's HTTP broker from starting.
#[derive(Debug, thiserror::Error)]
pub enum AgentVmHttpConfigError {
    /// A key was left to its default and the environment could not supply one.
    #[error(transparent)]
    BaseDir(#[from] BaseDirError),
    #[error(transparent)]
    BrokerPortRange(#[from] AgentVmConfigError),
    #[error(transparent)]
    TokenEnv(#[from] GitSecretEnvVarError),
    #[error(transparent)]
    GitClone(#[from] GitCloneBundlePlanError),
    #[error(transparent)]
    NixCache(#[from] VmHttpNixCacheConfigError),
    #[error(transparent)]
    NixTrustedPublicKeys(#[from] NixTrustedPublicKeysError),
    #[error(transparent)]
    ClaudeProxy(#[from] VmHttpClaudeProxyConfigError),
    #[error(transparent)]
    OpenAiProxy(#[from] VmHttpOpenAiProxyConfigError),
    #[error(transparent)]
    GitPushBodyLimits(#[from] VmGitPushBodyLimitsError),
    #[error(transparent)]
    PathShape(#[from] PathShapeError),
    #[error("git push staging root {path:?} could not be created: {source}")]
    GitPushStagingRootCreate {
        path: PathBuf,
        source: std::io::Error,
    },
    #[error("git push staging root {path:?} is not writable: {source}")]
    GitPushStagingRootProbe {
        path: PathBuf,
        source: std::io::Error,
    },
    #[error("vm_http work root {path:?} could not be created at mode 0700: {source}")]
    WorkRootCreate {
        path: PathBuf,
        source: std::io::Error,
    },
    #[error("vm_http work root {path:?} is not a directory")]
    WorkRootNotDirectory { path: PathBuf },
    #[error(
        "vm_http work root {path:?} has group/world access bits (mode {mode:04o}); \
         use a dedicated 0700 directory"
    )]
    WorkRootInsecure { path: PathBuf, mode: u32 },
    #[error("flake input cache dir {path:?} could not be created: {source}")]
    FlakeInputCacheDirCreate {
        path: PathBuf,
        source: std::io::Error,
    },
    #[error("flake input cache dir {path:?} is not writable: {source}")]
    FlakeInputCacheDirProbe {
        path: PathBuf,
        source: std::io::Error,
    },
    #[error("nix pre-warm cache dir {path:?} exists but is not a listable directory: {source}")]
    NixPrewarmCacheDirUnusable {
        path: PathBuf,
        source: std::io::Error,
    },
    #[error(transparent)]
    FlakeProvisionBounds(#[from] FlakeProvisionBoundsError),
}

/// Settings and directories prepared by [`check_daemon_sections`]. The daemon can
/// now open its stores and bind its listeners.
#[derive(Debug)]
pub struct CheckedDaemonSections {
    /// Runtime settings for agent VMs if the `agent_vm` section is present.
    pub agent_vm: Option<AgentVmDaemonRuntimeConfig>,
    /// Execution slots and queue capacity shared by all agent runs.
    pub agent_run_slots: crate::server::AgentRunSlots,
    /// Prepared directory for host and VM run logs.
    pub agent_run_log_root: AgentRunLogRoot,
    /// Where to open the secret store, with the default applied.
    pub secret_store: SecretStoreConfig,
    /// Where to open the notes repository if `run_agent` is enabled.
    pub notes_repo_path: Option<PathBuf>,
    /// Where to write the bearer token once the UI listener is bound. Absent when
    /// the UI is disabled.
    pub ui_http_bearer_path: Option<PathBuf>,
}

/// Resolve defaults and check the supplied sections together. For example, an
/// invalid `ui_http.bind` and an excessive run limit appear in the same report. No
/// directories are created if these checks fail.
///
/// Once the settings pass, prepare the agent log directory even if neither run mode
/// is configured. Also prepare the broker directories if `agent_vm` is present. An
/// I/O error at this stage can leave some directories in place.
pub fn check_daemon_sections(
    agent_vm: Option<&AgentVmDaemonConfig>,
    ui_http: Option<&UiHttpConfig>,
    agent_run_log_root: Option<&Path>,
    secret_store: Option<&SecretStoreConfig>,
    run_agent: Option<&RunAgentDaemonConfig>,
    max_concurrent_agent_runs: Option<std::num::NonZeroUsize>,
    max_pending_agent_runs: Option<std::num::NonZeroUsize>,
) -> Result<CheckedDaemonSections, Errors<DaemonConfigError>> {
    let mut errors = Accumulator::new();
    // Report bad limits alongside the other settings before creating directories.
    let agent_run_slots = errors.record_from(
        crate::server::AgentRunSlots::new(
            max_concurrent_agent_runs.unwrap_or(crate::server::DEFAULT_MAX_CONCURRENT_AGENT_RUNS),
            max_pending_agent_runs.unwrap_or(crate::server::DEFAULT_MAX_PENDING_AGENT_RUNS),
        )
        .map_err(DaemonConfigError::from),
    );
    let agent_vm = errors.record_many(agent_vm.map(AgentVmDaemonConfig::check).transpose());
    let ui_http_validated = errors.record_many(ui_http.map(UiHttpConfig::validate).transpose());
    // Defaults depend on the environment. Resolve them here so a missing base
    // directory cannot interrupt startup after the daemon has opened the audit
    // database or bound a listener.
    let secret_store = errors.record_from(match secret_store {
        Some(configured) => Ok(configured.clone()),
        None => default_paths::SECRET_STORE
            .resolve()
            .map(|path| SecretStoreConfig::File { path }),
    });
    let ui_http_bearer_path = errors.record_from(
        ui_http
            .map(UiHttpConfig::bearer_path_or_default)
            .transpose(),
    );
    let notes_repo_path = errors.record_from(
        run_agent
            .map(RunAgentDaemonConfig::notes_repo_path_or_default)
            .transpose(),
    );
    // Validate the path whether it came from the file or from the environment.
    let agent_run_log_root = errors.record_from(
        match agent_run_log_root.map(Path::to_path_buf) {
            Some(configured) => Ok(configured),
            None => default_agent_run_log_root().map_err(DaemonConfigError::from),
        }
        .and_then(|path| AgentRunLogRoot::check(path).map_err(DaemonConfigError::from)),
    );
    let (
        agent_vm,
        _ui_http,
        agent_run_log_root,
        secret_store,
        ui_http_bearer_path,
        notes_repo_path,
        agent_run_slots,
    ) = errors.unpack(all_recorded!(
        agent_vm,
        ui_http_validated,
        agent_run_log_root,
        secret_store,
        ui_http_bearer_path,
        notes_repo_path,
        agent_run_slots
    ))?;

    // Run both preparations so the operator hears about both failures. The VM plan
    // needs only the path. Creating the log directory first is safe even under
    // `vm_http.work_root` because every new parent is private.
    let mut errors = Accumulator::new();
    let prepared = errors.record_from(agent_run_log_root.prepare());
    let agent_vm = errors.record_many(
        agent_vm
            .map(|plan| plan.materialize(agent_run_log_root.clone()))
            .transpose(),
    );
    let (agent_vm, ()) = errors.unpack(all_recorded!(agent_vm, prepared))?;
    Ok(CheckedDaemonSections {
        agent_run_slots,
        agent_vm,
        agent_run_log_root,
        secret_store,
        ui_http_bearer_path,
        notes_repo_path,
    })
}

/// A problem found while turning a [`DaemonConfig`] into runtime state.
///
/// Exists so failures from the independent top-level sections accumulate into
/// one report: without a common type, a bad `agent_vm` section would be
/// reported and a bad `ui_http` section only discovered on the next boot.
#[derive(Debug, thiserror::Error)]
pub enum DaemonConfigError {
    #[error(transparent)]
    AgentVm(#[from] AgentVmDaemonConfigError),
    #[error(transparent)]
    AgentRunSlots(#[from] crate::server::AgentRunSlotsError),
    #[error(transparent)]
    UiHttp(#[from] UiHttpConfigError),
    #[error(transparent)]
    AgentRunLogRoot(#[from] AgentRunLogRootError),
    /// A key was left to its default and the environment could not supply one.
    /// Reported through the same accumulator as every other config error so an
    /// operator fixing a config gets the whole list, not one problem per
    /// restart.
    #[error(transparent)]
    BaseDir(#[from] BaseDirError),
}

/// Absolute path to the shared agent log directory. [`Self::check`] validates the
/// path. Call [`Self::prepare`] to create the directory and check write access.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AgentRunLogRoot(PathBuf);

impl AgentRunLogRoot {
    /// Reject an empty or relative path without touching the filesystem.
    pub fn check(path: PathBuf) -> Result<Self, AgentRunLogRootError> {
        require_absolute("agent run log root", &path)?;
        Ok(Self(path))
    }

    /// Borrow the checked path.
    pub fn as_path(&self) -> &Path {
        &self.0
    }

    /// Take ownership of the checked path.
    pub fn into_path_buf(self) -> PathBuf {
        self.0
    }

    /// Create missing directories with owner-only access, set the log directory to
    /// mode `0700` even if it exists, and check that Writ can write there.
    ///
    /// The log directory itself must not be a symlink. Choose a trusted location
    /// because this check does not verify ownership or protect against changes to
    /// parent directories.
    pub fn prepare(&self) -> Result<(), AgentRunLogRootError> {
        // Changing permissions through a symlink would change its target, which
        // could be an unrelated directory.
        match std::fs::symlink_metadata(&self.0) {
            Ok(metadata) if metadata.file_type().is_symlink() => {
                return Err(AgentRunLogRootError::Symlink {
                    path: self.0.clone(),
                });
            }
            Ok(_) => {}
            // Absent is the ordinary case; anything else is reported by the
            // creation attempt below, which names the same path.
            Err(_) => {}
        }
        // New parents must be private too. For example, creating
        // `<work_root>/agent-runs` may also create `work_root`, which the VM broker
        // rejects if anyone else can access it.
        writ_core::private_fs::create_dir_all_0700(&self.0).map_err(|source| {
            AgentRunLogRootError::Create {
                path: self.0.clone(),
                source,
            }
        })?;
        probe_writable(&self.0, ".writ-agent-run-log-probe").map_err(|source| {
            AgentRunLogRootError::Probe {
                path: self.0.clone(),
                source,
            }
        })
    }
}

/// An invalid log path or a failure to prepare the log directory.
#[derive(Debug, thiserror::Error)]
pub enum AgentRunLogRootError {
    #[error(
        "agent run log root {path:?} is a symlink; refusing to follow it, since preparing the \
         root would re-mode and write into whatever it points at"
    )]
    Symlink { path: PathBuf },
    #[error(transparent)]
    Shape(#[from] PathShapeError),
    #[error("agent run log root {path:?} could not be created: {source}")]
    Create {
        path: PathBuf,
        source: std::io::Error,
    },
    #[error("agent run log root {path:?} is not writable: {source}")]
    Probe {
        path: PathBuf,
        source: std::io::Error,
    },
}

#[derive(Debug, thiserror::Error)]
pub enum AgentVmDaemonConfigError {
    #[error(transparent)]
    VmHttp(#[from] AgentVmHttpConfigError),
    #[error(transparent)]
    AgentVm(#[from] AgentVmConfigError),
    #[error(transparent)]
    Lifecycle(#[from] AgentVmLifecycleConfigError),
    #[error(transparent)]
    StateDir(#[from] BaseDirError),
    #[error(transparent)]
    LifecycleRuntime(#[from] AgentVmLifecycleRuntimeConfigError),
    #[error(transparent)]
    Runtime(#[from] AgentVmDaemonRuntimeConfigError),
    /// The top-level `agent_run_log_root` is not an `agent_vm` key, but the
    /// test-only `AgentVmDaemonConfig::to_runtime_config` prepares it
    /// alongside this section, so its faults have to be expressible in that
    /// method's report.
    #[error(transparent)]
    AgentRunLogRoot(#[from] AgentRunLogRootError),
    #[error("agent VM config field {field} has invalid CIDR {value:?}: {message}")]
    InvalidCidr {
        field: &'static str,
        value: String,
        message: String,
    },
}

impl AgentVmDaemonConfig {
    /// Prepare just the VM and log directories in tests. The daemon calls
    /// [`check_daemon_sections`] to validate all its sections first.
    #[cfg(test)]
    pub fn to_runtime_config(
        &self,
        agent_run_log_root: AgentRunLogRoot,
    ) -> Result<AgentVmDaemonRuntimeConfig, Errors<AgentVmDaemonConfigError>> {
        let mut errors = Accumulator::new();
        let plan = errors.record_many(self.check());
        let prepared = errors.record_from(agent_run_log_root.prepare());
        // Even if the log directory failed, check the VM directories too so the
        // report includes both problems.
        let runtime = match plan {
            Ok(plan) => errors.record_many(plan.materialize(agent_run_log_root.clone())),
            Err(failed) => Err(failed),
        };
        let (runtime, ()) = errors.unpack(all_recorded!(runtime, prepared))?;
        Ok(runtime)
    }

    /// Check the lifecycle and HTTP settings together, including the daemon's bind
    /// address. The returned plan defers directory creation until
    /// [`AgentVmDaemonPlan::materialize`].
    pub fn check(&self) -> Result<AgentVmDaemonPlan, Errors<AgentVmDaemonConfigError>> {
        let mut errors = Accumulator::new();
        let lifecycle = errors.record_many(self.lifecycle.to_runtime_config());
        let vm_http_plan = errors.record_many(self.vm_http.check());
        // The bind check needs only the address. Report it even if another setting
        // prevents us from building the runtime config.
        let _bind_addr = errors.record_from(AgentVmDaemonRuntimeConfig::check_bind_addr(
            self.vm_http.bind_addr,
        ));
        let (lifecycle, vm_http) = errors.unpack(all_recorded!(lifecycle, vm_http_plan))?;
        Ok(AgentVmDaemonPlan { lifecycle, vm_http })
    }
}

/// Checked agent VM settings. Keep this plan while validating other sections so an
/// error elsewhere leaves the filesystem untouched.
#[derive(Debug)]
pub struct AgentVmDaemonPlan {
    lifecycle: AgentVmLifecycleRuntimeConfig,
    vm_http: VmHttpPlan,
}

impl AgentVmDaemonPlan {
    /// Prepare the VM broker directories and build the runtime configuration. Pass
    /// the shared log directory from [`DaemonConfig::agent_run_log_root`]. The
    /// caller is responsible for preparing that directory separately.
    pub fn materialize(
        self,
        agent_run_log_root: AgentRunLogRoot,
    ) -> Result<AgentVmDaemonRuntimeConfig, Errors<AgentVmDaemonConfigError>> {
        let vm_http = self.vm_http.materialize().map_err(Errors::map_into)?;
        AgentVmDaemonRuntimeConfig::new(self.lifecycle, vm_http, agent_run_log_root)
            .map_err(|err| Errors::single(err.into()))
    }
}

impl AgentVmLifecycleConfig {
    /// Check the lifecycle settings and build the configuration used to manage
    /// sessions. The error report groups independent problems together.
    pub fn to_runtime_config(
        &self,
    ) -> Result<AgentVmLifecycleRuntimeConfig, Errors<AgentVmDaemonConfigError>> {
        let mut errors = Accumulator::new();
        let ipv4_pool = errors.record(parse_cidr_config::<Ipv4Cidr>("ipv4_pool", &self.ipv4_pool));
        let ipv6_pool = errors.record(parse_cidr_config::<Ipv6Cidr>("ipv6_pool", &self.ipv6_pool));
        let pool = all_recorded!(ipv4_pool, ipv6_pool)
            .and_then(|(v4, v6)| errors.record_from(AgentNetworkPool::new(v4, v6)));
        let state_dir = match &self.state_dir {
            Some(path) => Ok(path.clone()),
            None => errors.record_from(default_agent_vm_state_dir()),
        };
        // Only the vm arm runs a broker VM, so `broker_image` is meaningful only
        // there. Ignore it entirely for host placement (as documented), so a
        // stray/empty value on a host config can't reject startup and
        // `broker_image()` stays `Some` exactly when placement is `Vm`.
        let broker_image = match self.broker_placement {
            BrokerPlacement::Vm => errors.record_from(
                self.broker_image
                    .as_ref()
                    .map(|image| ContainerImage::new(image.clone()))
                    .transpose(),
            ),
            BrokerPlacement::Host => Ok(None),
        };
        let image = errors.record_from(ContainerImage::new(self.image.clone()));
        let resources = errors.record_from(AgentVmResources::new(self.cpus, self.memory_mib));

        let (pool, state_dir, broker_image, image, resources) = errors.unpack(all_recorded!(
            pool,
            state_dir,
            broker_image,
            image,
            resources,
        ))?;
        AgentVmLifecycleRuntimeConfig::new(
            pool,
            self.subnet_index_min,
            self.subnet_index_max,
            AgentVmSessionStateStore::new(state_dir),
            self.ipv6_mode,
            self.broker_placement,
            image,
            broker_image,
            resources,
            AgentVmToolPaths::new(
                self.container.clone(),
                self.pf_helper.clone(),
                self.sudo.clone(),
            ),
        )
        .map_err(|err| Errors::single(err.into()))
    }
}

/// Checked HTTP settings and the directories the broker will need. Call
/// [`Self::materialize`] after any other configuration checks have passed.
#[derive(Debug)]
pub struct VmHttpPlan {
    runtime: VmHttpRuntimeConfig,
    work_root: PathBuf,
    /// Directories to prepare once the work root is private.
    roots: Vec<RootPlan>,
}

/// One directory [`VmHttpPlan::materialize`] must create and prove writable.
#[derive(Debug)]
struct RootPlan {
    kind: WritableRoot,
    path: PathBuf,
}

impl VmHttpPlan {
    /// Prepare the private work directory first. If it passes, create the remaining
    /// directories and report all failures to write to them together. Directories
    /// already created may remain after an error.
    pub fn materialize(self) -> Result<VmHttpRuntimeConfig, Errors<AgentVmHttpConfigError>> {
        let mut errors = Accumulator::new();
        // Creating a subdirectory first could leave a new work root at the process
        // default mode, often `0755`. Git clones require a private root.
        let work_root_ready = errors.record(ensure_vm_http_work_root_private(&self.work_root));
        // Even an explicit path could lie under the work root via a symlink, a
        // case-insensitive name or `..`. It may not exist yet, so we cannot
        // canonicalise it. If the work root failed, skip every directory to avoid
        // writing inside a rejected root.
        for root in self.roots {
            let _ = work_root_ready
                .and_then(|()| errors.record(prepare_writable_root(root.kind, root.path)));
        }
        errors.finish().map(|()| self.runtime)
    }
}

impl AgentVmHttpConfig {
    /// Return the configured work directory or derive the default from the
    /// environment.
    pub fn work_root_or_default(&self) -> Result<PathBuf, AgentVmHttpConfigError> {
        Ok(default_paths::VM_HTTP_WORK_ROOT.or_resolve(self.work_root.clone())?)
    }

    /// Check the `vm_http` section and prepare its directories. If you have other
    /// settings to validate, call [`Self::check`] first and wait until all sections
    /// pass before calling [`VmHttpPlan::materialize`].
    pub fn to_runtime_config(&self) -> Result<VmHttpRuntimeConfig, Errors<AgentVmHttpConfigError>> {
        self.check()?.materialize()
    }

    /// Check the HTTP settings without creating directories. If a prewarmed Nix
    /// cache exists, verify that the broker can read it.
    ///
    /// Report independent errors together. For example, an invalid work directory
    /// does not hide an invalid staging path supplied explicitly.
    pub fn check(&self) -> Result<VmHttpPlan, Errors<AgentVmHttpConfigError>> {
        let mut errors = Accumulator::new();

        // Run independent checks first so one typo cannot hide another.
        let broker_port_range = errors.record_from(BrokerPortRange::new(
            self.broker_port_min,
            self.broker_port_max,
        ));
        let token_env = errors.record_from(GitSecretEnvVar::new(self.token_env.clone()));
        let clone_base_url = errors.record_from(GitCloneBaseUrl::parse(&self.git_clone_base_url));
        let trusted_public_keys = errors.record_from(NixTrustedPublicKeys::from_strings(
            self.nix_cache_trusted_public_keys.clone(),
        ));
        let git_push_body_limits = errors.record_from(VmGitPushBodyLimits::new(
            self.git_push_max_body_bytes,
            self.git_push_max_metadata_bytes,
            self.git_push_max_bundle_bytes,
        ));
        let claude_proxy = errors.record(
            self.claude_proxy
                .as_ref()
                .map(AgentVmHttpClaudeProxyConfig::to_runtime_config)
                .transpose(),
        );
        let openai_proxy = errors.record(
            self.openai_proxy
                .as_ref()
                .map(AgentVmHttpOpenAiProxyConfig::to_runtime_config)
                .transpose(),
        );
        // The nix-cache URL and its size limits are checked here, separately
        // from the trusted-key list, so a malformed key cannot hide a malformed
        // URL; the keys are attached below once both have parsed.
        let nix_cache = errors.record_from(VmHttpNixCacheConfig::new(
            &self.nix_cache_url,
            self.nix_cache_max_metadata_bytes,
            self.nix_cache_max_nar_bytes,
        ));
        // Resolve the default here so a missing base directory joins the error
        // report. Reject relative paths before creating anything under the daemon's
        // working directory.
        let resolved_work_root = errors.record(self.work_root_or_default());
        let work_root = resolved_work_root
            .as_ref()
            .map_err(|failed| *failed)
            .and_then(|root| errors.record(check_work_root(root)));
        let nix_prewarm_cache_dir = errors.record(
            self.nix_prewarm_cache_dir
                .clone()
                .map(validate_nix_prewarm_cache_dir)
                .transpose(),
        );
        let mirror_cache_dir = errors.record(
            self.flake_mirror_cache_dir
                .clone()
                .map(validate_flake_mirror_cache_dir)
                .transpose(),
        );
        // An explicitly configured root's shape is independent of the work
        // root, so it is checked even when the work root is broken. A *derived*
        // root only inherits the work root's fate: reporting it too would just
        // echo the same mistake back twice.
        let git_push_staging_root = checked_root(
            &mut errors,
            WritableRoot::GitPushStaging,
            self.git_push_staging_root.as_deref(),
            "git-push-staging",
            work_root,
        );
        // The broker-local flake-input archive lives under work_root by default,
        // alongside the agent-run and git-push roots. Wiring it as the nix-cache
        // local cache makes the endpoint serve archived inputs local-first; an
        // empty directory (nothing provisioned yet) is byte-identical to
        // upstream-only serving.
        let flake_input_cache_dir = checked_root(
            &mut errors,
            WritableRoot::FlakeInputCache,
            self.flake_input_cache_dir.as_deref(),
            "flake-input-cache",
            work_root,
        );
        // Provisioning is switched on by `flake_mirror_cache_dir`, so its knobs
        // are checked whenever the operator has asked for it — keyed off the
        // field's *presence*, not off whether its path passed, so a bad mirror
        // path does not hide bad bounds.
        let provision_requested = self.flake_mirror_cache_dir.is_some();
        let flake_provision_bounds = provision_requested
            .then(|| {
                errors.record_from(FlakeProvisionBounds::new(
                    self.flake_provision_max_input_count,
                    self.flake_provision_max_total_bytes,
                    Duration::from_secs(self.flake_provision_timeout_secs),
                ))
            })
            .transpose();
        let flake_materialize_scratch_dir = provision_requested
            .then(|| match &self.flake_materialize_scratch_dir {
                Some(path) => errors.record(validate_flake_materialize_scratch_dir(path.clone())),
                None => work_root.map(|root| root.join("flake-materialize")),
            })
            .transpose();

        // Composites, each built from checks that have already passed. Both
        // are pure, so they belong above the checkpoint.
        let credential = token_env.and_then(|token_env| {
            errors.record_from(GitCredentialBoundary::new(
                self.askpass_program.clone(),
                token_env,
            ))
        });
        let git_clone = all_recorded!(credential, clone_base_url, work_root).and_then(
            |(credential, clone_base_url, work_root)| {
                errors.record_from(VmHttpGitCloneConfig::new_with_clone_base_url(
                    self.git_program.clone(),
                    clone_base_url,
                    credential,
                    work_root.to_path_buf(),
                    Duration::from_secs(self.clone_timeout_secs),
                    self.max_bundle_bytes,
                ))
            },
        );

        let (
            work_root,
            broker_port_range,
            git_clone,
            nix_cache,
            trusted_public_keys,
            claude_proxy,
            openai_proxy,
            git_push_staging_root,
            git_push_body_limits,
            flake_input_cache_dir,
            mirror_cache_dir,
            nix_prewarm_cache_dir,
            flake_provision_bounds,
            flake_materialize_scratch_dir,
        ) = errors.unpack(all_recorded!(
            work_root,
            broker_port_range,
            git_clone,
            nix_cache,
            trusted_public_keys,
            claude_proxy,
            openai_proxy,
            git_push_staging_root,
            git_push_body_limits,
            flake_input_cache_dir,
            mirror_cache_dir,
            nix_prewarm_cache_dir,
            flake_provision_bounds,
            flake_materialize_scratch_dir,
        ))?;

        // Everything below is assembly: every value is already validated, so
        // there is nothing left that can fail.

        // When configured, retain each clone's bare mirror for later
        // flake-input provisioning; the cache creates its (owner-only) directory
        // on first insert. `None` keeps the discard-after-bundle behaviour. The
        // same cache backs the flake-provision endpoint below, so clone +
        // provision share one fetch.
        let mirror_cache = mirror_cache_dir.map(MirrorCache::new);
        // The eviction bounds only matter when the cache is enabled; pair them
        // with the cache so the clone handler runs a bounded pass after retain.
        let mirror_gc_bounds = mirror_cache.as_ref().map(|_| {
            MirrorCacheBounds::new(
                self.flake_mirror_cache_max_entries,
                self.flake_mirror_cache_max_bytes,
            )
        });
        let git_clone = git_clone
            .with_mirror_cache(mirror_cache.clone())
            .with_mirror_gc_bounds(mirror_gc_bounds);
        // Flake-input provisioning re-derives a checkout from a retained mirror,
        // so it is enabled exactly when the mirror cache is. It archives the
        // committed, locked inputs into the very same shared CA cache the
        // nix-cache endpoint serves local-first, so the guest realises them
        // through the substituter it already trusts.
        let flake_provision = match (
            mirror_cache,
            flake_materialize_scratch_dir,
            flake_provision_bounds,
        ) {
            (Some(mirror_cache), Some(scratch_root), Some(bounds)) => {
                let provision = MirrorFlakeProvisionConfig::new(
                    self.git_program.clone(),
                    self.nix_program.clone(),
                    scratch_root,
                    flake_input_cache_dir.clone(),
                    bounds,
                    Duration::from_secs(self.clone_timeout_secs),
                );
                Some(VmHttpFlakeProvisionConfig::new(provision, mirror_cache))
            }
            // The scratch dir and bounds are computed exactly when the mirror
            // cache dir is configured, so the mixed cases cannot arise.
            _ => None,
        };
        // Local archives served local-first, in order: a durable, operator-
        // managed pre-warmed closure cache (when configured) ahead of the
        // auto-provisioned flake-input cache. The pre-warm dir is read-only to
        // the broker — the egress builder writes it out of band — so it is not
        // created here; an absent/empty dir simply serves nothing. Trust for its
        // signed paths rides the existing `nix_cache_trusted_public_keys`
        // (the same list the guest verifies against), so no separate key.
        let mut local_cache_dirs = Vec::new();
        if let Some(prewarm) = &nix_prewarm_cache_dir {
            local_cache_dirs.push(prewarm.clone());
        }
        local_cache_dirs.push(flake_input_cache_dir.clone());
        let nix_cache = nix_cache
            .with_trusted_public_keys(trusted_public_keys)
            .with_local_cache_dirs(local_cache_dirs);
        let runtime = VmHttpRuntimeConfig::new(
            self.bind_addr,
            broker_port_range,
            git_clone,
            nix_cache,
            git_push_staging_root.clone(),
            git_push_body_limits,
        )
        .with_claude_proxy(claude_proxy)
        .with_openai_proxy(openai_proxy)
        .with_flake_provision(flake_provision)
        .with_nix_prewarm_cache_dir(nix_prewarm_cache_dir);
        // The directories are named but not yet created; `materialize` does
        // that, once every section the caller cares about has been checked.
        // Order matters: the work root is prepared first (see
        // `VmHttpPlan::materialize`), then these in turn.
        let roots = vec![
            RootPlan {
                kind: WritableRoot::GitPushStaging,
                path: git_push_staging_root,
            },
            RootPlan {
                kind: WritableRoot::FlakeInputCache,
                path: flake_input_cache_dir,
            },
        ];
        Ok(VmHttpPlan {
            runtime,
            work_root: work_root.to_path_buf(),
            roots,
        })
    }
}

/// Shape-check one writable root: the explicitly configured path when the
/// operator named one, otherwise `<work_root>/<default_subdir>`.
///
/// Kept as a helper because the roots differ only in their kind, their
/// field, and their default subdirectory — and because the configured/derived
/// distinction is the subtle part, worth stating once. A configured path
/// stands on its own, so it is checked even when the work root is broken; a
/// derived one inherits the work root's fate, and reporting it too would echo
/// the same mistake back to the operator twice.
fn checked_root(
    errors: &mut Accumulator<AgentVmHttpConfigError>,
    kind: WritableRoot,
    configured: Option<&Path>,
    default_subdir: &str,
    work_root: Result<&Path, accumulate::Failed>,
) -> Result<PathBuf, accumulate::Failed> {
    match configured {
        Some(path) => errors.record(check_writable_root(kind, path.to_path_buf())),
        None => work_root.map(|root| root.join(default_subdir)),
    }
}

/// Shape-check the configured work root before anything creates it: the
/// same two checks [`VmHttpGitCloneConfig::new_with_clone_base_url`] performs,
/// hoisted so they run before the directory-creating code below rather than
/// after it.
fn check_work_root(path: &Path) -> Result<&Path, AgentVmHttpConfigError> {
    require_absolute("work_root", path)?;
    Ok(path)
}

impl AgentVmHttpClaudeProxyConfig {
    fn to_runtime_config(&self) -> Result<VmHttpClaudeProxyConfig, AgentVmHttpConfigError> {
        Ok(VmHttpClaudeProxyConfig::new_with_anthropic_version(
            &self.upstream_base_url,
            self.auth_secret.clone(),
            self.auth_kind,
            &self.anthropic_version,
            Duration::from_secs(self.timeout_secs),
            self.max_request_bytes,
            self.max_response_bytes,
        )?)
    }
}

impl AgentVmHttpOpenAiProxyConfig {
    fn to_runtime_config(&self) -> Result<VmHttpOpenAiProxyConfig, AgentVmHttpConfigError> {
        Ok(VmHttpOpenAiProxyConfig::new(
            &self.upstream_base_url,
            self.auth_secret.clone(),
            self.auth_kind,
            Duration::from_secs(self.timeout_secs),
            self.max_request_bytes,
            self.max_response_bytes,
        )?)
    }
}

fn ensure_vm_http_work_root_private(path: &Path) -> Result<(), AgentVmHttpConfigError> {
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt};

    match std::fs::symlink_metadata(path) {
        Ok(metadata) => return validate_existing_work_root(path, &metadata),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(source) => {
            return Err(AgentVmHttpConfigError::WorkRootCreate {
                path: path.to_path_buf(),
                source,
            });
        }
    }
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent).map_err(|source| {
            AgentVmHttpConfigError::WorkRootCreate {
                path: parent.to_path_buf(),
                source,
            }
        })?;
    }
    let mut builder = std::fs::DirBuilder::new();
    builder.mode(0o700);
    match builder.create(path) {
        Ok(()) => {}
        Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {
            // TOCTOU: the directory appeared between our existence check and
            // the create. Validate it the same way as any pre-existing dir
            // rather than fail; the alternative invents a phantom startup
            // error whenever two daemons race on the default path.
            let metadata = std::fs::symlink_metadata(path).map_err(|source| {
                AgentVmHttpConfigError::WorkRootCreate {
                    path: path.to_path_buf(),
                    source,
                }
            })?;
            return validate_existing_work_root(path, &metadata);
        }
        Err(source) => {
            return Err(AgentVmHttpConfigError::WorkRootCreate {
                path: path.to_path_buf(),
                source,
            });
        }
    }
    // mode(0o700) is the requested mode; the process umask still applies, so
    // set the final mode explicitly to keep the result reliably private.
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700)).map_err(|source| {
        AgentVmHttpConfigError::WorkRootCreate {
            path: path.to_path_buf(),
            source,
        }
    })
}

fn validate_existing_work_root(
    path: &Path,
    metadata: &std::fs::Metadata,
) -> Result<(), AgentVmHttpConfigError> {
    use std::os::unix::fs::PermissionsExt;

    // Mirror `prepare_git_work_root` so an existing dir with loose permissions
    // fails fast at startup rather than letting the daemon boot and then
    // rejecting every clone request at runtime.
    if !metadata.is_dir() {
        return Err(AgentVmHttpConfigError::WorkRootNotDirectory {
            path: path.to_path_buf(),
        });
    }
    let mode = metadata.permissions().mode();
    if mode & 0o077 != 0 {
        return Err(AgentVmHttpConfigError::WorkRootInsecure {
            path: path.to_path_buf(),
            mode: mode & 0o777,
        });
    }
    Ok(())
}

/// Directory the HTTP broker needs to create and write to. Use its kind to choose a
/// probe filename and name the relevant setting in errors.
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
enum WritableRoot {
    GitPushStaging,
    FlakeInputCache,
}

impl WritableRoot {
    /// A distinct probe filename per root so two roots that happen to be
    /// configured to the same directory cannot collide on `create_new`.
    fn probe_prefix(self) -> &'static str {
        match self {
            Self::GitPushStaging => ".writ-git-push-staging-probe",
            Self::FlakeInputCache => ".writ-flake-input-cache-probe",
        }
    }

    /// Name the configuration setting when reporting an invalid path.
    fn field(self) -> &'static str {
        match self {
            Self::GitPushStaging => "git push staging root",
            Self::FlakeInputCache => "flake input cache dir",
        }
    }

    fn fault(self, path: PathBuf, fault: RootPreparationFault) -> AgentVmHttpConfigError {
        match (self, fault) {
            (Self::GitPushStaging, RootPreparationFault::Create(source)) => {
                AgentVmHttpConfigError::GitPushStagingRootCreate { path, source }
            }
            (Self::GitPushStaging, RootPreparationFault::Probe(source)) => {
                AgentVmHttpConfigError::GitPushStagingRootProbe { path, source }
            }
            (Self::FlakeInputCache, RootPreparationFault::Create(source)) => {
                AgentVmHttpConfigError::FlakeInputCacheDirCreate { path, source }
            }
            (Self::FlakeInputCache, RootPreparationFault::Probe(source)) => {
                AgentVmHttpConfigError::FlakeInputCacheDirProbe { path, source }
            }
        }
    }
}

/// Which step of preparing a root failed, before it is named in any particular
/// config section's vocabulary. Exists so the shared preparation steps can be
/// written once for roots that report through different error types.
enum RootPreparationFault {
    Create(std::io::Error),
    Probe(std::io::Error),
}

/// Check write access in an existing directory with a temporary file. Use a
/// distinct `probe_prefix` for each setting in case two point to the same
/// directory.
fn probe_writable(path: &Path, probe_prefix: &str) -> Result<(), std::io::Error> {
    let probe = path.join(format!(
        "{}-{}-{}",
        probe_prefix,
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    ));
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&probe)
        .and_then(|mut file| {
            use std::io::Write as _;
            file.write_all(b"probe")?;
            file.sync_all()
        })?;
    std::fs::remove_file(&probe)
}

/// Check that the path is absolute. Defer directory creation and the write check to
/// [`prepare_writable_root`].
fn check_writable_root(
    kind: WritableRoot,
    path: PathBuf,
) -> Result<PathBuf, AgentVmHttpConfigError> {
    require_absolute(kind.field(), &path)?;
    Ok(path)
}

/// Create the directory if needed, then check write access. Pass a path that has
/// passed [`check_writable_root`].
fn prepare_writable_root(
    kind: WritableRoot,
    path: PathBuf,
) -> Result<PathBuf, AgentVmHttpConfigError> {
    std::fs::create_dir_all(&path)
        .map_err(|source| kind.fault(path.clone(), RootPreparationFault::Create(source)))?;
    probe_writable(&path, kind.probe_prefix())
        .map_err(|source| kind.fault(path.clone(), RootPreparationFault::Probe(source)))?;
    Ok(path)
}

/// Require an absolute path. [`MirrorCache`] creates the private directory when it
/// stores the first mirror.
fn validate_flake_mirror_cache_dir(path: PathBuf) -> Result<PathBuf, AgentVmHttpConfigError> {
    require_absolute("flake mirror cache dir", &path)?;
    Ok(path)
}

/// Allow a missing cache directory so the operator can configure it before filling
/// it. If present, the broker must be able to list the directory and open entries
/// by name. This check only reads the filesystem.
fn validate_nix_prewarm_cache_dir(path: PathBuf) -> Result<PathBuf, AgentVmHttpConfigError> {
    require_absolute("nix pre-warm cache dir", &path)?;
    // The broker lists metadata to decide whether to serve `nix-cache-info`
    // locally. Without read access it might try to reach an unavailable upstream
    // before the guest even asks for a package.
    match std::fs::read_dir(&path) {
        // Absent: tolerated, so the path can be set before the builder fills it.
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(path),
        // A file (`ENOTDIR`) or an unreadable dir (`EACCES`): unusable.
        Err(source) => {
            return Err(AgentVmHttpConfigError::NixPrewarmCacheDirUnusable { path, source });
        }
        Ok(_) => {}
    }
    // Looking up a named child tests search permission. A missing child is fine
    // because the lookup still reached the directory. Without this permission the
    // broker could list metadata but fail to serve it.
    let probe = path.join(".writ-prewarm-cache-search-probe");
    match std::fs::symlink_metadata(&probe) {
        Ok(_) => Ok(path),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(path),
        Err(source) => Err(AgentVmHttpConfigError::NixPrewarmCacheDirUnusable { path, source }),
    }
}

/// Require an absolute scratch directory because Git starts in `/`. The broker
/// creates it with owner-only access at first use.
fn validate_flake_materialize_scratch_dir(
    path: PathBuf,
) -> Result<PathBuf, AgentVmHttpConfigError> {
    require_absolute("flake materialize scratch dir", &path)?;
    Ok(path)
}

fn default_git_push_max_body_bytes() -> ByteSize {
    // 65 MiB: headroom over the bundle limit for metadata + framing overhead.
    ByteSize::mib(65)
}

fn default_git_push_max_metadata_bytes() -> ByteSize {
    ByteSize::kib(16)
}

fn default_git_push_max_bundle_bytes() -> ByteSize {
    ByteSize::mib(64)
}

fn default_claude_anthropic_version() -> String {
    DEFAULT_CLAUDE_ANTHROPIC_VERSION.into()
}

fn default_keyring_service() -> String {
    "writ".into()
}

fn default_container_program() -> PathBuf {
    PathBuf::from("container")
}

fn default_sudo_program() -> PathBuf {
    PathBuf::from("sudo")
}

fn default_vm_git_token_env() -> String {
    "WRIT_GIT_TOKEN".into()
}

fn default_git_clone_base_url() -> String {
    DEFAULT_GIT_CLONE_BASE_URL.into()
}

fn default_vm_http_bind_addr() -> Ipv4Addr {
    // The runtime config rejects any non-wildcard bind, so this is the only
    // value that survives validation; expressing it as a default lets callers
    // omit the field entirely instead of repeating the lone valid choice.
    Ipv4Addr::UNSPECIFIED
}

fn default_vm_http_git_program() -> PathBuf {
    PathBuf::from("git")
}
fn default_vm_http_nix_program() -> PathBuf {
    PathBuf::from("nix")
}
fn default_flake_provision_max_input_count() -> usize {
    256
}
fn default_flake_provision_max_total_bytes() -> ByteSize {
    ByteSize::gib(2)
}
fn default_flake_provision_timeout_secs() -> u64 {
    600
}
fn default_flake_mirror_cache_max_entries() -> usize {
    64
}
fn default_flake_mirror_cache_max_bytes() -> ByteSize {
    ByteSize::gib(10)
}

/// Crate-visible so the promote-config wiring test can assert against
/// the real default rather than a copy of it: this value is a *network*
/// budget, and the point of that test is that it never reaches a
/// deadline on a local pipe read.
pub(crate) fn default_clone_timeout_secs() -> u64 {
    300
}

fn default_max_bundle_bytes() -> ByteSize {
    ByteSize::mib(64)
}

fn default_nix_cache_url() -> String {
    "https://cache.nixos.org".into()
}

/// Default trusted public keys for the Nix substituter. Matches the
/// `cache.nixos.org-1` key Nix itself ships, so a config that takes the default
/// [`default_nix_cache_url`] can still verify the signed narinfos served from
/// it. The guest wrapper writes this list verbatim into `trusted-public-keys`,
/// which overrides Nix's built-in list — so an empty default would silently
/// reject every signed path from the public cache.
fn default_nix_cache_trusted_public_keys() -> Vec<String> {
    vec!["cache.nixos.org-1:6NCHdD59X431o0gWypbMrAURkbJ16ZPMQFGspcDShjY=".into()]
}

fn default_nix_cache_max_metadata_bytes() -> ByteSize {
    ByteSize::mib(1)
}

fn default_nix_cache_max_nar_bytes() -> ByteSize {
    ByteSize::mib(512)
}

/// Default agent-VM working directory. Sits under `$XDG_STATE_HOME/writ/`
/// alongside `agent-vm-sessions`.
pub fn default_vm_http_work_root() -> Result<PathBuf, BaseDirError> {
    default_paths::VM_HTTP_WORK_ROOT.resolve()
}

/// Parse an IPv4 or IPv6 network and name the offending setting if parsing fails.
fn parse_cidr_config<T: std::str::FromStr<Err = CidrParseError>>(
    field: &'static str,
    raw: &str,
) -> Result<T, AgentVmDaemonConfigError> {
    raw.parse::<T>()
        .map_err(|err| AgentVmDaemonConfigError::InvalidCidr {
            field,
            value: raw.to_string(),
            message: err.to_string(),
        })
}

impl DaemonConfig {
    /// Return the configured store or use files at [`default_secret_store_path`].
    pub fn secret_store_or_default(&self) -> Result<SecretStoreConfig, BaseDirError> {
        match self.secret_store.clone() {
            Some(configured) => Ok(configured),
            // Only the *file* backend has a path to derive; a keyring store
            // has none, which is why this is not an `or_resolve`.
            None => Ok(SecretStoreConfig::File {
                path: default_secret_store_path()?,
            }),
        }
    }
}

/// Default directory for secrets stored in files.
pub fn default_secret_store_path() -> Result<PathBuf, BaseDirError> {
    default_paths::SECRET_STORE.resolve()
}

/// Default location for saved agent output. Audit records refer to these logs even
/// after the VM and its temporary files are gone.
pub fn default_agent_run_log_root() -> Result<PathBuf, BaseDirError> {
    default_paths::AGENT_RUN_LOG_ROOT.resolve()
}

#[cfg(test)]
mod tests;
