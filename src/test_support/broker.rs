//! Run a local test broker with a mock GitHub App and a temporary Unix socket.

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Arc;

use crate::audit::AuditLog;
use crate::config::AgentRunLogRoot;
use crate::core::{AgentKind, RepoRef, TtlSeconds};
use crate::github::{GitHubAppConfig, GitHubAppRegistryConfig, GitHubMinter};
use crate::policy::PolicyConfig;
use crate::secret::{SecretKey, SecretStore};
use crate::server::{
    BrokerState, RunAgentSpawnConfig, prepare_broker_listener, serve_broker_with_agent_vm,
};
use crate::vm_git_mirror_cache::MirrorPins;

use super::{InMemorySecretStore, RSA_TEST_1_PEM, required_tool};

/// The secret-store key every test registry stores its GitHub App key under.
pub const GITHUB_APP_SECRET: &str = "gh-app-pk";

/// Register a test App for `agent` and put the test key in `secrets`. The App uses
/// `api_base` for requests on behalf of `installation_owner`.
pub fn github_app(
    secrets: &InMemorySecretStore,
    agent: AgentKind,
    api_base: &str,
    installation_owner: &str,
) -> BTreeMap<AgentKind, GitHubAppConfig> {
    let pk = SecretKey::new(GITHUB_APP_SECRET).unwrap();
    secrets.put(&pk, RSA_TEST_1_PEM).unwrap();
    let mut apps = BTreeMap::new();
    apps.insert(
        agent,
        GitHubAppConfig {
            app_id: 42,
            installation_id: 999,
            installation_owner: installation_owner.into(),
            private_key_secret: pk,
            api_base: api_base.into(),
        },
    );
    apps
}

/// A [`BrokerState`] with every optional subsystem off: an in-memory audit
/// log, the given registry and secrets, an empty write allowlist with a one
/// hour default TTL, and no staging, notes repo, signing key, run-agent spawn
/// or promote runtime. Tests set the fields they need and wrap it in an `Arc`.
pub fn broker_state<S: SecretStore>(
    secrets: S,
    apps: BTreeMap<AgentKind, GitHubAppConfig>,
) -> BrokerState<S> {
    BrokerState {
        audit: Arc::new(AuditLog::open_in_memory().unwrap()),
        minter: GitHubMinter::new_registry(GitHubAppRegistryConfig::new(apps).unwrap()),
        secrets,
        policy: PolicyConfig {
            writable_repos: Vec::<RepoRef>::new(),
            default_ttl: TtlSeconds::new(3600).unwrap(),
        },
        staging_store: None,
        notes_repo: None,
        signing_key: None,
        commit_publisher: None,
        run_agent_spawn: None,
        agent_run_slots: Default::default(),
        promote_runtime: None,
        git_data_http: std::sync::OnceLock::new(),
        mirror_pins: MirrorPins::new(),
        chatgpt_oauth_authority: Default::default(),
    }
}

/// [`broker_state`] with the usual single Claude App ([`github_app`]) in a
/// fresh in-memory store: the state most tests start from.
pub fn claude_broker_state(
    api_base: &str,
    installation_owner: &str,
) -> BrokerState<InMemorySecretStore> {
    let secrets = InMemorySecretStore::default();
    let apps = github_app(&secrets, AgentKind::Claude, api_base, installation_owner);
    broker_state(secrets, apps)
}

/// Run `cat` as the agent so its output echoes the prompt. The broker creates the
/// log directory under `tmp/agent-runs`.
pub fn cat_run_agent_spawn(tmp: &Path) -> RunAgentSpawnConfig {
    RunAgentSpawnConfig {
        command: required_tool("cat"),
        args: Vec::new(),
        agent_kind: AgentKind::Claude,
        log_root: AgentRunLogRoot::check(tmp.join("agent-runs"))
            .expect("a tempdir-rooted log path is absolute"),
        timeout: None,
    }
}

/// A broker listening on a private temporary Unix socket. Dropping it aborts the
/// listener and removes the temporary directory.
pub struct SpawnedBroker {
    pub socket_path: std::path::PathBuf,
    task: tokio::task::JoinHandle<()>,
    _socket_dir: tempfile::TempDir,
}

impl SpawnedBroker {
    /// Serve the supplied broker state without a VM daemon.
    pub async fn start<S: SecretStore + Send + Sync + 'static>(state: Arc<BrokerState<S>>) -> Self {
        use std::os::unix::fs::PermissionsExt;
        let socket_dir = tempfile::tempdir().unwrap();
        std::fs::set_permissions(socket_dir.path(), std::fs::Permissions::from_mode(0o700))
            .unwrap();
        let socket_path = socket_dir.path().join("writ.sock");
        let listener = prepare_broker_listener(&socket_path).await.unwrap();
        let task = tokio::spawn(async move {
            let _ = serve_broker_with_agent_vm(listener, state, None).await;
        });
        Self {
            socket_path,
            task,
            _socket_dir: socket_dir,
        }
    }

    /// Stop the listener and wait for it to exit.
    pub async fn stop(mut self) {
        self.task.abort();
        let _ = (&mut self.task).await;
    }
}

impl Drop for SpawnedBroker {
    fn drop(&mut self) {
        self.task.abort();
    }
}
