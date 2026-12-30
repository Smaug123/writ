//! Prepare a separate broker VM for one session. The agent and broker share
//! an internal network. Only the broker also joins a network with outbound
//! access, so it can reach GitHub, model providers and Nix caches on the
//! agent’s behalf.
//!
//! [`materialize_broker_vm_session`] prepares the files the broker needs and
//! returns a [`BrokerVmPlan`]. The host chooses the port in advance. The
//! runtime assigns the address, which
//! [`launch_broker_vm`](crate::broker_vm_runner::launch_broker_vm) discovers
//! after startup.
//!
//! The daemon currently refuses new sessions with this placement because it
//! can’t guarantee IPv6 isolation between the two guests.

use std::collections::BTreeSet;
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};

use crate::agent_vm_lifecycle::{AgentVmResources, ContainerImage, ProcessInvocation};
use crate::broker_session::{BrokerSessionSpec, GuestAbsPath};
use crate::config::DaemonConfig;
use crate::core::{AgentKind, BrokerPort, Ipv4Cidr, SessionId};
use crate::secret::{FileSecretStore, SecretError, SecretKey, SecretStore};
use crate::vm_http::{VmHttpBearerToken, VmHttpOpenAiProxyAuthKind};

mod plan;

/// Shared directory for the configuration, session description and bearer
/// token. The broker writes its ready file and log here.
pub const BROKER_VM_SESSION_DIR: &str = "/writ/session";
/// The broker’s read-only copy of the secrets needed for this session.
pub const BROKER_VM_SECRETS_DIR: &str = "/writ/secrets";
/// The broker’s writable mount of the host audit directory. The database
/// keeps its original filename. Dedicate the directory to SQLite and its
/// journal files because the broker can also write any other files kept
/// there. See [`crate::config::ensure_audit_dir_is_dedicated`].
pub const BROKER_VM_AUDIT_DIR: &str = "/writ/audit";
/// Temporary space inside the VM for clones, bundles and the local Nix cache.
pub const BROKER_VM_WORK_ROOT: &str = "/tmp/writ-broker-work";
/// Read-only mount for the host’s prebuilt Nix development environment, when
/// available.
pub const BROKER_VM_PREWARM_DIR: &str = "/writ/prewarm";

// The host’s executables aren’t mounted. The broker image supplies these
// paths.
/// Git executable in the broker image for clones and bundles.
pub const BROKER_VM_GIT_PROGRAM: &str = "/bin/git";
/// Nix executable in the broker image.
pub const BROKER_VM_NIX_PROGRAM: &str = "/bin/nix";
/// Git’s credential helper inside the broker image.
pub const BROKER_VM_ASKPASS_PROGRAM: &str = "/bin/writ-git-askpass";
/// Environment variable the broker’s Git helper reads.
pub const BROKER_VM_GIT_TOKEN_ENV: &str = "WRIT_GIT_TOKEN";

const SESSION_SPEC_FILE: &str = "session-spec.json";
const BEARER_TOKEN_FILE: &str = "bearer-token";
const CONFIG_FILE: &str = "config.json";
const READY_FILE: &str = "ready";
/// Name of the JSON log file under [`BROKER_VM_SESSION_DIR`].
pub const BROKER_VM_LOG_FILE: &str = "broker.log.jsonl";

/// How many recent lines to request when diagnosing a failed launch.
const BROKER_LOG_TAIL_LINES: u32 = 200;

/// Temporary directories where the broker needs write access.
const BROKER_VM_TMPFS_MOUNTS: &[&str] = &["/tmp", "/run", "/var/tmp"];

// Apple’s runtime uses the first attached network for the default route, so
// we attach the outbound network first. Also try to remove any default route
// on the internal network. Only `ip` and shell builtins are available here,
// and a missing route shouldn’t prevent the broker from starting.
const BROKER_VM_ROUTE_FIX_SCRIPT: &str = concat!(
    "internal_cidr=\"$1\"\n",
    "shift\n",
    "internal_if=\"\"\n",
    "while read -r subnet kw dev _rest; do\n",
    "  [ \"$kw\" = dev ] || continue\n",
    "  [ \"$subnet\" = \"$internal_cidr\" ] || continue\n",
    "  internal_if=\"$dev\"\n",
    "  break\n",
    "done <<EOF\n",
    "$(ip -o -4 route show scope link 2>/dev/null || true)\n",
    "EOF\n",
    "if [ -n \"$internal_if\" ]; then\n",
    "  while ip route del default dev \"$internal_if\" 2>/dev/null; do :; done\n",
    "fi\n",
    "exec \"$@\"",
);

/// Names for a session’s broker VM and its outbound network. The agent’s plan
/// supplies the shared internal network name.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BrokerVmNames {
    vm: String,
    egress_network: String,
}

impl BrokerVmNames {
    /// Derive both names from the session ID so cleanup can reconstruct them.
    pub fn for_session(session_id: SessionId) -> Self {
        Self {
            vm: format!("writ-broker-vm-{session_id}"),
            egress_network: format!("writ-broker-egress-{session_id}"),
        }
    }

    /// The container name of this broker.
    pub fn vm(&self) -> &str {
        &self.vm
    }

    /// The network that gives the broker outbound access.
    pub fn egress_network(&self) -> &str {
        &self.egress_network
    }
}

/// A directory on the host mounted inside the broker VM.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BrokerVmMount {
    source: PathBuf,
    target: String,
    readonly: bool,
}

impl BrokerVmMount {
    /// Render the `--mount` value (`type=virtiofs,source=…,target=…[,readonly]`).
    fn to_mount_arg(&self) -> String {
        let mut arg = format!(
            "type=virtiofs,source={},target={}",
            self.source.display(),
            self.target
        );
        if self.readonly {
            arg.push_str(",readonly");
        }
        arg
    }
}

/// The settings and commands for launching one broker VM. Building the plan
/// runs no commands.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BrokerVmPlan {
    names: BrokerVmNames,
    image: ContainerImage,
    /// The internal network shared with the agent.
    internal_network: String,
    /// The subnet used to identify the internal network interface.
    internal_cidr: Ipv4Cidr,
    resources: AgentVmResources,
    container_tool: PathBuf,
    mounts: Vec<BrokerVmMount>,
}

/// Build the cleanup commands in order. First remove the broker VM, then its
/// outbound network, then the shared internal network. Stop the agent before
/// removing the shared network. The caller checks which resources still exist
/// before running the commands.
pub fn broker_vm_removal_invocations(
    container_tool: &Path,
    names: &BrokerVmNames,
    internal_network: &str,
) -> Vec<ProcessInvocation> {
    vec![
        ProcessInvocation::new(
            container_tool.to_path_buf(),
            ["rm".to_string(), "-f".to_string(), names.vm().to_string()],
        ),
        ProcessInvocation::new(
            container_tool.to_path_buf(),
            [
                "network".to_string(),
                "rm".to_string(),
                names.egress_network().to_string(),
            ],
        ),
        ProcessInvocation::new(
            container_tool.to_path_buf(),
            [
                "network".to_string(),
                "rm".to_string(),
                internal_network.to_string(),
            ],
        ),
    ]
}

/// Host directories for the files one session needs. Cleanup removes the
/// session directory, including copied secrets. Keep the durable audit
/// database elsewhere.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BrokerVmSessionPaths {
    session_dir: PathBuf,
}

impl BrokerVmSessionPaths {
    /// Use `<root>/<session_id>` for this session.
    pub fn new(root: &Path, session_id: SessionId) -> Self {
        Self {
            session_dir: root.join(session_id.to_string()),
        }
    }

    /// The host directory to remove when the session ends.
    pub fn session_dir(&self) -> &Path {
        &self.session_dir
    }

    /// The writable directory for session files, including the ready file and
    /// log.
    pub fn staging_dir(&self) -> PathBuf {
        self.session_dir.join("session")
    }

    /// The directory mounted read-only in the broker VM for this session’s
    /// secrets.
    pub fn secrets_dir(&self) -> PathBuf {
        self.session_dir.join("secrets")
    }
}

/// Build the URL the agent uses to contact the broker on their shared
/// network.
pub fn broker_url(broker_ipv4: Ipv4Addr, broker_port: BrokerPort) -> String {
    format!("http://{broker_ipv4}:{}/", broker_port.get())
}

/// Why the host configuration couldn’t be adapted to run in a VM.
#[derive(Debug, thiserror::Error)]
pub enum BrokerConfigError {
    #[error("host config is not valid JSON: {0}")]
    Json(serde_json::Error),
    #[error("host config top level is not a JSON object")]
    NotObject,
    #[error("host config has no agent_vm.vm_http section to derive the broker vm_http config from")]
    MissingVmHttp,
    #[error("derived broker config could not be serialised: {0}")]
    Serialize(serde_json::Error),
}

// Remove paths that exist only on the host. In the VM, Nix scratch and input
// caches default to the temporary work directory. Git push staging stays
// disabled.
const BROKER_DROPPED_VM_HTTP_KEYS: &[&str] = &[
    "flake_input_cache_dir",
    "flake_materialize_scratch_dir",
    "git_push_staging_root",
];

// The broker VM doesn’t run agents or have access to their host log
// directory.
const BROKER_DROPPED_TOP_LEVEL_KEYS: &[&str] = &["agent_run_log_root"];

/// Build the daemon configuration the broker reads inside its VM. Keep the
/// host’s GitHub Apps, policy and proxy settings, use guest paths for files
/// and executables and restrict the broker to the requested port.
///
/// Supply the effective `host_audit_db` path after applying defaults and any
/// `--audit-db` override. The broker must open the same database where the
/// host recorded the session.
pub fn broker_config_json(
    host_config_json: &str,
    broker_port: BrokerPort,
    work_root: &str,
    host_audit_db: &Path,
) -> Result<String, BrokerConfigError> {
    let mut config: serde_json::Value =
        serde_json::from_str(host_config_json).map_err(BrokerConfigError::Json)?;
    let obj = config.as_object_mut().ok_or(BrokerConfigError::NotObject)?;

    // The broker opens the host's audit DB through the mounted audit directory,
    // keeping the host's filename so it is the *same* SQLite file (a sibling
    // would miss the open session row). The directory is mounted by the executor.
    let audit_basename = host_audit_db
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("audit.db");

    // Secrets and audit move to their mounted guest locations.
    obj.insert(
        "secret_store".to_string(),
        serde_json::json!({ "type": "file", "path": BROKER_VM_SECRETS_DIR }),
    );
    obj.insert(
        "audit_db".to_string(),
        serde_json::Value::String(format!("{BROKER_VM_AUDIT_DIR}/{audit_basename}")),
    );

    let vm_http = obj
        .get_mut("agent_vm")
        .and_then(|agent_vm| agent_vm.get_mut("vm_http"))
        .and_then(serde_json::Value::as_object_mut)
        .ok_or(BrokerConfigError::MissingVmHttp)?;
    vm_http.insert(
        "work_root".to_string(),
        serde_json::Value::String(work_root.to_string()),
    );
    // The session file must name exactly this port to pass the broker’s range
    // check.
    vm_http.insert(
        "broker_port_min".to_string(),
        serde_json::json!(broker_port.get()),
    );
    vm_http.insert(
        "broker_port_max".to_string(),
        serde_json::json!(broker_port.get()),
    );
    // Executable paths must point into the broker image.
    vm_http.insert(
        "git_program".to_string(),
        serde_json::Value::String(BROKER_VM_GIT_PROGRAM.to_string()),
    );
    vm_http.insert(
        "nix_program".to_string(),
        serde_json::Value::String(BROKER_VM_NIX_PROGRAM.to_string()),
    );
    vm_http.insert(
        "askpass_program".to_string(),
        serde_json::Value::String(BROKER_VM_ASKPASS_PROGRAM.to_string()),
    );
    // The helper in the image reads a fixed variable even if the host uses a
    // different one.
    vm_http.insert(
        "token_env".to_string(),
        serde_json::Value::String(BROKER_VM_GIT_TOKEN_ENV.to_string()),
    );
    // The agent depends on the broker for flake inputs. Enable the mirror
    // inside the VM even if the host has no local mirror configured.
    vm_http.insert(
        "flake_mirror_cache_dir".to_string(),
        serde_json::Value::String(format!("{work_root}/flake-mirror")),
    );
    // Use the read-only mount only if the host configured an archive. A
    // configured directory that hasn’t been populated yet counts as an empty
    // cache.
    match vm_http.get("nix_prewarm_cache_dir") {
        Some(value) if value.is_string() => {
            vm_http.insert(
                "nix_prewarm_cache_dir".to_string(),
                serde_json::Value::String(BROKER_VM_PREWARM_DIR.to_string()),
            );
        }
        _ => {
            vm_http.remove("nix_prewarm_cache_dir");
        }
    }
    for key in BROKER_DROPPED_VM_HTTP_KEYS {
        vm_http.remove(*key);
    }

    let obj = config.as_object_mut().ok_or(BrokerConfigError::NotObject)?;
    for key in BROKER_DROPPED_TOP_LEVEL_KEYS {
        obj.remove(*key);
    }

    serde_json::to_string_pretty(&config).map_err(BrokerConfigError::Serialize)
}

/// Why the broker’s temporary secret store couldn’t be prepared.
#[derive(Debug, thiserror::Error)]
pub enum BrokerSecretExportError {
    #[error("cannot reset the ephemeral broker secret store at {path}: {source}")]
    ResetDir {
        path: String,
        #[source]
        source: std::io::Error,
    },
    #[error("cannot open the ephemeral broker secret store at {path}: {source}")]
    Open {
        path: String,
        #[source]
        source: SecretError,
    },
    #[error("cannot read secret {key:?} from the host secret store: {source}")]
    HostRead {
        key: String,
        #[source]
        source: SecretError,
    },
    #[error("the host secret store has no value for {0:?}, which the broker needs")]
    Missing(String),
    #[error("cannot write secret {key:?} to the ephemeral broker secret store: {source}")]
    Write {
        key: String,
        #[source]
        source: SecretError,
    },
}

/// Why the selected authentication method can’t be used in a broker VM.
#[derive(Debug, thiserror::Error, Eq, PartialEq)]
pub enum BrokerSecretSelectionError {
    #[error(
        "the OpenAI proxy uses chatgpt_oauth, which refreshes its token by writing back to the \
         secret store; a broker VM mounts secrets read-only and the export is ephemeral, so the \
         refresh would be lost. Use authorization_bearer, or run broker_placement = host."
    )]
    ChatgptOauthUnsupported,
}

/// Choose the secret keys for this session’s agent. Include its configured
/// GitHub App key and proxy credentials. The signing key and other agents’
/// credentials stay on the host.
///
/// The VM’s copy is read-only. A Codex session using `chatgpt_oauth` would
/// need to save refreshed tokens, so that configuration is rejected.
pub fn broker_secret_keys(
    config: &DaemonConfig,
    agent_kind: AgentKind,
) -> Result<Vec<SecretKey>, BrokerSecretSelectionError> {
    let mut keys = Vec::new();
    let mut seen = BTreeSet::new();
    let mut push = |key: &SecretKey, keys: &mut Vec<SecretKey>| {
        if seen.insert(key.as_str().to_string()) {
            keys.push(key.clone());
        }
    };
    // Only the app for this session's agent_kind can ever mint.
    if let Some(app) = config.github_apps.agent_apps().get(&agent_kind) {
        push(&app.private_key_secret, &mut keys);
    }
    // Each agent talks to exactly one upstream, hence one proxy.
    if let Some(agent_vm) = &config.agent_vm {
        let vm_http = &agent_vm.vm_http;
        match agent_kind {
            AgentKind::Claude => {
                if let Some(claude) = &vm_http.claude_proxy {
                    push(&claude.auth_secret, &mut keys);
                }
            }
            AgentKind::Codex => {
                if let Some(openai) = &vm_http.openai_proxy {
                    if openai.auth_kind == VmHttpOpenAiProxyAuthKind::ChatgptOauth {
                        return Err(BrokerSecretSelectionError::ChatgptOauthUnsupported);
                    }
                    push(&openai.auth_secret, &mut keys);
                }
            }
        }
    }
    Ok(keys)
}

/// Replace `dest_dir` with a temporary file store containing just `keys` from
/// the host store. Use a dedicated directory because any existing contents
/// will be removed.
///
/// A missing key or failed write aborts the export. Cleanup on failure is
/// best effort. Only mount the directory after success.
pub fn export_broker_secrets(
    host_store: &dyn SecretStore,
    keys: &[SecretKey],
    dest_dir: &Path,
) -> Result<(), BrokerSecretExportError> {
    if dest_dir.exists() {
        std::fs::remove_dir_all(dest_dir).map_err(|source| BrokerSecretExportError::ResetDir {
            path: dest_dir.display().to_string(),
            source,
        })?;
    }
    let result = write_broker_secret_store(host_store, keys, dest_dir);
    if result.is_err() {
        // Best-effort: don't leave a partial store behind for the executor to
        // mount (it aborts on this error, but a later retry also re-clears).
        let _ = std::fs::remove_dir_all(dest_dir);
    }
    result
}

fn write_broker_secret_store(
    host_store: &dyn SecretStore,
    keys: &[SecretKey],
    dest_dir: &Path,
) -> Result<(), BrokerSecretExportError> {
    let dest = FileSecretStore::create_or_open(dest_dir.to_path_buf()).map_err(|source| {
        BrokerSecretExportError::Open {
            path: dest_dir.display().to_string(),
            source,
        }
    })?;
    for key in keys {
        let value = host_store
            .get(key)
            .map_err(|source| BrokerSecretExportError::HostRead {
                key: key.as_str().to_string(),
                source,
            })?
            .ok_or_else(|| BrokerSecretExportError::Missing(key.as_str().to_string()))?;
        dest.put(key, &value)
            .map_err(|source| BrokerSecretExportError::Write {
                key: key.as_str().to_string(),
                source,
            })?;
    }
    Ok(())
}

/// Why the broker’s address couldn’t be read from the runtime’s inspection
/// report.
#[derive(Debug, thiserror::Error, Eq, PartialEq)]
pub enum BrokerInspectError {
    #[error("container inspect output is not valid JSON: {0}")]
    Json(String),
    #[error("container inspect output is empty or not a JSON array of containers")]
    NoContainer,
    #[error(
        "container inspect output has no running attachment for network {0:?} \
         (is the broker VM running and attached to the internal network?)"
    )]
    NetworkNotFound(String),
    #[error("network {network:?} attachment is missing an ipv4Address")]
    MissingAddress { network: String },
    #[error("network {network:?} ipv4Address {value:?} is not a valid IPv4 address: {message}")]
    InvalidAddress {
        network: String,
        value: String,
        message: String,
    },
}

/// What the host can tell about a broker VM while waiting for it to become
/// ready.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BrokerVmState {
    /// The VM is running. The broker may still be starting.
    Running,
    /// The VM stopped, exited or failed. The string is the state reported by
    /// the runtime.
    Terminal(String),
    /// The response is missing, malformed or inconclusive. Keep waiting up to
    /// the deadline.
    Unknown,
}

/// Read the first container’s state from `container inspect` JSON. Only a
/// definite exit lets the caller stop waiting early.
pub fn parse_broker_state(inspect_json: &str) -> BrokerVmState {
    let Ok(value) = serde_json::from_str::<serde_json::Value>(inspect_json) else {
        return BrokerVmState::Unknown;
    };
    let state = value
        .as_array()
        .and_then(|containers| containers.first())
        .and_then(|container| container.get("status"))
        .and_then(|status| status.get("state"))
        .and_then(serde_json::Value::as_str);
    match state {
        Some("running") => BrokerVmState::Running,
        Some(terminal @ ("stopped" | "exited" | "failed")) => {
            BrokerVmState::Terminal(terminal.to_string())
        }
        _ => BrokerVmState::Unknown,
    }
}

/// Find the IPv4 address the runtime assigned to the first container on
/// `network_name`. A container that hasn’t started yet may have no reported
/// networks.
pub fn parse_broker_ipv4_on_network(
    inspect_json: &str,
    network_name: &str,
) -> Result<Ipv4Addr, BrokerInspectError> {
    let value: serde_json::Value =
        serde_json::from_str(inspect_json).map_err(|e| BrokerInspectError::Json(e.to_string()))?;
    let container = value
        .as_array()
        .and_then(|containers| containers.first())
        .ok_or(BrokerInspectError::NoContainer)?;
    let attachment = container
        .get("status")
        .and_then(|status| status.get("networks"))
        .and_then(|networks| networks.as_array())
        .into_iter()
        .flatten()
        .find(|attachment| {
            attachment
                .get("network")
                .and_then(serde_json::Value::as_str)
                == Some(network_name)
        })
        .ok_or_else(|| BrokerInspectError::NetworkNotFound(network_name.to_string()))?;
    let raw = attachment
        .get("ipv4Address")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| BrokerInspectError::MissingAddress {
            network: network_name.to_string(),
        })?;
    let addr = raw.split_once('/').map(|(addr, _)| addr).unwrap_or(raw);
    addr.parse::<Ipv4Addr>()
        .map_err(|e| BrokerInspectError::InvalidAddress {
            network: network_name.to_string(),
            value: raw.to_string(),
            message: e.to_string(),
        })
}

/// Write the session description and bearer token into `staging_dir`. The
/// directory has mode `0700` and the two files have mode `0600`. On a retry
/// this also removes the old ready file so the host waits for the new broker.
pub fn write_session_material(
    staging_dir: &Path,
    spec: &BrokerSessionSpec,
    bearer: &VmHttpBearerToken,
) -> std::io::Result<()> {
    writ_core::private_fs::ensure_dir_0700(staging_dir)?;
    // Clear a stale readiness marker from a prior attempt before launch.
    match std::fs::remove_file(staging_dir.join(READY_FILE)) {
        Ok(()) => {}
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => return Err(err),
    }
    writ_core::private_fs::write_0600(
        &staging_dir.join(SESSION_SPEC_FILE),
        spec.to_json().as_bytes(),
    )?;
    writ_core::private_fs::write_0600(
        &staging_dir.join(BEARER_TOKEN_FILE),
        bearer.as_str().as_bytes(),
    )?;
    Ok(())
}

/// The session, VM settings and host paths for
/// [`materialize_broker_vm_session`]. Pass the bearer token and secret store
/// separately.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BrokerVmSessionRequest {
    /// The open session this broker serves.
    pub session_id: SessionId,
    /// Which agent’s GitHub App and proxy credentials to supply.
    pub agent_kind: AgentKind,
    /// The image containing `writd`, Git, Nix and the Git credential helper.
    pub image: ContainerImage,
    /// The host’s Apple `container` executable.
    pub container_tool: PathBuf,
    /// The internal network the agent and broker share.
    pub internal_network: String,
    /// The shared network’s IPv4 subnet.
    pub agent_subnet: Ipv4Cidr,
    /// The address the broker listens on inside the VM.
    pub bind_addr: Ipv4Addr,
    /// The only port the broker is allowed to bind.
    pub broker_port: BrokerPort,
    /// CPU and memory allocated to the broker.
    pub resources: AgentVmResources,
    /// The host audit database path after applying defaults and overrides.
    pub host_audit_db: PathBuf,
    /// Writable host directory for temporary session files.
    pub staging_dir: PathBuf,
    /// Temporary copy of this session’s secrets on the host, mounted
    /// read-only.
    pub secrets_dir: PathBuf,
    /// Dedicated host audit directory, mounted read-write and kept after
    /// cleanup.
    pub audit_dir: PathBuf,
}

/// Why writ couldn’t prepare a broker VM session.
#[derive(Debug, thiserror::Error)]
pub enum BrokerVmSessionError {
    #[error("the host config is not valid JSON: {0}")]
    HostConfigParse(serde_json::Error),
    #[error("selecting the broker's secrets failed: {0}")]
    SecretSelection(#[from] BrokerSecretSelectionError),
    #[error("deriving the broker config failed: {0}")]
    Config(#[from] BrokerConfigError),
    #[error("writing broker session material under {dir} failed: {source}")]
    Material {
        dir: String,
        #[source]
        source: std::io::Error,
    },
    #[error("exporting the broker's secrets failed: {0}")]
    SecretExport(#[from] BrokerSecretExportError),
}

/// Write the broker configuration, session description and bearer token on
/// the host.
fn write_broker_staging(
    staging_dir: &Path,
    spec: &BrokerSessionSpec,
    bearer: &VmHttpBearerToken,
    config_json: &str,
) -> std::io::Result<()> {
    write_session_material(staging_dir, spec, bearer)?;
    writ_core::private_fs::write_0600(&staging_dir.join(CONFIG_FILE), config_json.as_bytes())
}

/// Try to clear a path left by a previous attempt, whether it’s a directory
/// or a file.
fn remove_path_all(path: &Path) {
    if std::fs::remove_dir_all(path).is_err() {
        let _ = std::fs::remove_file(path);
    }
}

/// Write the files the broker VM needs and return its launch plan. To execute
/// the plan, call
/// [`launch_broker_vm`](crate::broker_vm_runner::launch_broker_vm).
///
/// Use dedicated staging and secrets directories for each session. A retry
/// replaces the secret store and clears stale readiness information. Any
/// failure triggers best-effort removal of both directories, even if
/// validation failed before any files were written. The shared audit
/// directory is left alone.
pub fn materialize_broker_vm_session(
    request: &BrokerVmSessionRequest,
    host_config_json: &str,
    bearer: &VmHttpBearerToken,
    host_store: &dyn SecretStore,
) -> Result<BrokerVmPlan, BrokerVmSessionError> {
    let outcome =
        materialize_broker_vm_session_inner(request, host_config_json, bearer, host_store);
    if outcome.is_err() {
        // A retry may still have files from the previous attempt, even if
        // this attempt failed during validation.
        remove_path_all(&request.secrets_dir);
        remove_path_all(&request.staging_dir);
    }
    outcome
}

/// Where the broker publishes its ready file inside the guest.
fn broker_guest_ready_file() -> GuestAbsPath {
    GuestAbsPath::new(format!("{BROKER_VM_SESSION_DIR}/{READY_FILE}"))
        .expect("broker guest ready-file path is absolute")
}

/// Where the broker writes logs for the host to read.
fn broker_guest_log_file() -> GuestAbsPath {
    GuestAbsPath::new(format!("{BROKER_VM_SESSION_DIR}/{BROKER_VM_LOG_FILE}"))
        .expect("broker guest log-file path is absolute")
}

fn materialize_broker_vm_session_inner(
    request: &BrokerVmSessionRequest,
    host_config_json: &str,
    bearer: &VmHttpBearerToken,
    host_store: &dyn SecretStore,
) -> Result<BrokerVmPlan, BrokerVmSessionError> {
    // Parse the host config once for secret selection; `broker_config_json`
    // reparses the raw text so every operator setting survives the rewrite
    // untyped. Both reject the same malformed input, so this is fail-closed.
    let config: DaemonConfig =
        serde_json::from_str(host_config_json).map_err(BrokerVmSessionError::HostConfigParse)?;
    // Select (and validate) the secrets before touching disk: an unsupported
    // session fails with nothing materialised.
    let keys = broker_secret_keys(&config, request.agent_kind)?;
    let config_json = broker_config_json(
        host_config_json,
        request.broker_port,
        BROKER_VM_WORK_ROOT,
        &request.host_audit_db,
    )?;

    // Secrets first (self-cleaning on failure), then staging.
    export_broker_secrets(host_store, &keys, &request.secrets_dir)?;
    let spec = BrokerSessionSpec::new(
        request.session_id,
        request.agent_subnet,
        request.bind_addr,
        request.broker_port,
        broker_guest_ready_file(),
        broker_guest_log_file(),
    );
    write_broker_staging(&request.staging_dir, &spec, bearer, &config_json).map_err(|source| {
        BrokerVmSessionError::Material {
            dir: request.staging_dir.display().to_string(),
            source,
        }
    })?;

    // Mount the host's pre-warm cache dir (if configured) read-only into the
    // broker VM; `broker_config_json` above re-pointed the broker's
    // `nix_prewarm_cache_dir` at the matching guest target. Read from the same
    // typed config `broker_config_json` rewrote.
    //
    // Only mount a dir that actually exists: `validate_nix_prewarm_cache_dir`
    // deliberately tolerates a configured-but-absent path (so an operator can set
    // it before the builder fills it), and virtiofs would fail `container run` on
    // a missing source. Skipping the mount for an absent dir leaves the broker's
    // /writ/prewarm unmounted, so its own validator tolerates the `NotFound` and
    // serves an empty pre-warm cache — exactly what host placement does for the
    // same configured-but-absent state.
    let host_prewarm_dir = config
        .agent_vm
        .as_ref()
        .and_then(|agent_vm| agent_vm.vm_http.nix_prewarm_cache_dir.clone())
        .filter(|dir| dir.is_dir());

    Ok(BrokerVmPlan::new(
        request.session_id,
        request.image.clone(),
        request.internal_network.clone(),
        request.agent_subnet,
        request.resources,
        request.container_tool.clone(),
        request.staging_dir.clone(),
        request.secrets_dir.clone(),
        request.audit_dir.clone(),
    )
    .with_prewarm_cache_mount(host_prewarm_dir))
}

#[cfg(test)]
mod tests;
