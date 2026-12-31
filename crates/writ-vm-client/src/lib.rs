//! Use the host's broker to check out a repository, propose a push, or report an
//! agent run from inside the VM.
//!
//! The daemon gives the guest a broker URL and session token in `WRIT_BROKER_URL`
//! and `WRIT_BROKER_TOKEN`. GitHub credentials stay on the host. Pass the two
//! values to [`VmClientConfig::new`] and call [`verify_broker_contract`] once
//! before starting work.
//!
//! For example, you can choose a bundle size limit and inspect the default clone
//! destination before contacting the broker.
//!
//! ```
//! use std::path::Path;
//! use writ_vm_client::{VmClientConfig, VmGitCloneCommand};
//!
//! let config = VmClientConfig::new("http://broker.test/session", "example-token")?
//!     .with_max_bundle_bytes(16 * 1024 * 1024)?;
//! assert_eq!(config.broker_url().as_str(), "http://broker.test/session/");
//!
//! let repo = "owner/project".parse().unwrap();
//! let clone = VmGitCloneCommand::new(repo, None, None, "git")?;
//! assert_eq!(clone.destination(), Path::new("project"));
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```
//!
//! The client makes HTTP requests asynchronously. Local Git and Nix commands
//! block the calling thread.

use std::ffi::OsString;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus, Stdio};
use std::time::Duration;

use reqwest::Url;

use writ_agent_run::{
    AgentPrompt, AgentRunCapture, AgentRunId, AgentRunStreamCapture, AgentRunStreamUpload,
    VmAgentRunConfigResponse, VmAgentRunOutcomeUpload, vm_agent_run_abandon_path,
    vm_agent_run_config_path, vm_agent_run_outcome_path,
};
use writ_core::bearer::is_bearer_token_byte;
use writ_core::git_env::apply_git_config_denials;
use writ_core::process_spawn;
use writ_vm_git::{
    DEFAULT_DEVSHELL_ATTR, DEFAULT_WORKSPACE_BRANCH, GIT_BUNDLE_CONTENT_TYPE,
    GIT_PUSH_BUNDLE_CONTENT_TYPE, GitBranchName, GitCloneRef, GitCloneRepo, GitObjectId,
    GuestContract, VM_FLAKE_PROVISION_PATH, VM_GIT_CLONE_PATH, VM_GIT_PUSH_PATH, VM_HTTP_API_NAME,
    VM_HTTP_BROKER_HEADER, VM_HTTP_CONTRACT_HEADER, VM_HTTP_CONTRACT_VERSION, VM_SESSION_PATH,
    VmFlakeProvisionErrorResponse, VmFlakeProvisionRequest, VmFlakeProvisionResponse,
    VmGitCloneErrorResponse, VmGitCloneRequest, VmGitPushErrorResponse, VmGitPushMetadata,
    VmGitPushRequest, VmGitPushStagedReceipt, WorkspaceWarmMode, default_workspace_destination,
    encode_vm_git_push_request_body, nix_develop_command_args, nix_print_dev_env_command_args,
    nix_substituters_override_args,
};

// The daemon and the guest need to agree on the variable names. Both get them
// from writ-vm-git.
pub use writ_vm_git::{VM_BROKER_TOKEN_ENV, VM_BROKER_URL_ENV, VM_NIX_PREWARM_URL_ENV};

/// The client accepts Git bundles up to 512 MiB each by default.
pub const DEFAULT_VM_CLIENT_MAX_BUNDLE_BYTES: u64 = 512 * 1024 * 1024;

/// Which broker to contact, how to authenticate, and how large a Git bundle to
/// accept.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VmClientConfig {
    broker_url: Url,
    bearer_token: VmBrokerToken,
    max_bundle_bytes: u64,
    /// See [`ATTEMPT_TIMEOUT`].
    attempt_timeout: Duration,
}

/// A session token for the host broker. `Debug` hides the token.
#[derive(Clone, Eq, PartialEq)]
pub struct VmBrokerToken(String);

/// What [`clone_from_broker`] should check out and where to put it.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VmGitCloneCommand {
    request: VmGitCloneRequest,
    destination: PathBuf,
    git_program: PathBuf,
}

/// A proposed update to a remote branch. Pass it to [`push_to_broker`] to request
/// approval.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VmGitPushCommand {
    repo: GitCloneRepo,
    branch: GitBranchName,
    new_head: GitObjectId,
    expected_remote_head: Option<GitObjectId>,
    workdir: PathBuf,
    git_program: PathBuf,
}

/// Where [`init_workspace_from_broker`] should check out `main` and which Nix
/// dependencies to prepare.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VmWorkspaceInitCommand {
    repo: GitCloneRepo,
    destination: PathBuf,
    warm: WorkspaceWarmMode,
    git_program: PathBuf,
    nix_program: PathBuf,
    prewarm_substituter_url: Option<String>,
}

/// The Git operation that failed while cloning or setting up a workspace.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum VmGitCloneStep {
    Clone,
    Init,
    Fetch,
    /// Check out a single ref with a detached `HEAD`.
    Checkout,
    RemoteAdd,
    /// Create the local workspace branch from the remote branch.
    CheckoutBranch,
    SetUpstream,
    Status,
    /// Find the commit whose locked flake inputs the broker should cache.
    ResolveHead,
}

/// The Git operation that failed while preparing a push.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum VmGitPushStep {
    /// Read the local branch tip.
    RevParse,
    BundleCreate,
    /// Check the branch tip recorded in the finished bundle.
    BundleListHeads,
}

/// The Nix operation that failed while preparing a workspace.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum VmWorkspaceWarmStep {
    /// Read the flake metadata and fetch its inputs.
    FlakeMetadata,
    /// Prepare the default development shell.
    DevShell,
}

/// Identifies the command that failed to start or exited unsuccessfully.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum Step {
    Clone(VmGitCloneStep),
    Push(VmGitPushStep),
    Warm(VmWorkspaceWarmStep),
}

impl std::fmt::Display for Step {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Step::Clone(step) => write!(f, "{step} git command"),
            Step::Push(step) => write!(f, "{step} git command"),
            Step::Warm(step) => write!(f, "{step} command"),
        }
    }
}

/// Why the client could not construct a [`VmGitCloneCommand`].
#[derive(Debug, thiserror::Error)]
pub enum VmGitCloneCommandError {
    #[error("destination path must not be empty")]
    EmptyDestination,
}

/// Why the client could not construct a [`VmGitPushCommand`].
#[derive(Debug, thiserror::Error)]
pub enum VmGitPushCommandError {
    #[error("workdir path must not be empty")]
    EmptyWorkdir,
}

/// Why the client could not construct a [`VmWorkspaceInitCommand`].
#[derive(Debug, thiserror::Error, Eq, PartialEq)]
pub enum VmWorkspaceInitCommandError {
    #[error("workspace destination path must not be empty")]
    EmptyDestination,
    #[error("pre-warm substituter URL must be http or https: {0:?}")]
    UnsupportedPrewarmSubstituterUrl(String),
}

/// A missing or invalid setting for the guest client.
#[derive(Debug, thiserror::Error)]
pub enum VmClientConfigError {
    #[error("missing required VM broker environment variable {0}")]
    MissingEnv(&'static str),
    #[error("VM broker URL must not contain a query or fragment: {0}")]
    BrokerUrlHasQueryOrFragment(String),
    #[error("VM broker URL must use http or https, got scheme {scheme:?}: {raw}")]
    UnsupportedBrokerUrlScheme { raw: String, scheme: String },
    #[error("invalid VM broker URL {raw:?}: {parse_error}")]
    InvalidBrokerUrl { raw: String, parse_error: String },
    #[error("VM broker token must not be empty")]
    EmptyToken,
    #[error("VM broker token contains a byte that is not valid in an HTTP bearer token")]
    InvalidToken,
    #[error("maximum Git bundle size must be greater than zero")]
    EmptyMaxBundleBytes,
}

/// A failure when contacting the broker or running a local command.
#[derive(Debug, thiserror::Error)]
pub enum VmClientError {
    #[error("VM broker request failed: {0}")]
    Request(#[from] reqwest::Error),
    #[error("VM broker returned HTTP {status}: {message}")]
    BrokerHttp { status: u16, message: String },
    #[error("the reply did not come from the VM broker")]
    UnexpectedReply,
    #[error("VM broker returned content type {actual:?}, expected {expected}")]
    UnexpectedContentType {
        actual: Option<String>,
        expected: &'static str,
    },
    /// The bundle exceeds the client limit. This applies to both downloads and
    /// proposed pushes.
    #[error(
        "VM broker returned a {bytes}-byte Git bundle, exceeding the {max_bundle_bytes}-byte limit"
    )]
    BundleTooLarge { bytes: u64, max_bundle_bytes: u64 },
    #[error(
        "the guest and the broker disagree on the VM HTTP contract: this guest speaks version \
         {guest}, the broker speaks {broker}. {}",
        writ_vm_git::contract_mismatch_remedy(GuestContract::Version(*guest), *broker)
    )]
    ContractMismatch { guest: u32, broker: u32 },
    #[error("destination path already exists: {0:?}")]
    DestinationAlreadyExists(PathBuf),
    #[error("{operation} {path:?}: {source}")]
    Io {
        operation: &'static str,
        path: PathBuf,
        source: std::io::Error,
    },
    #[error("{step} could not be spawned: {source}")]
    Spawn { step: Step, source: std::io::Error },
    #[error("{step} failed with status {status}: {stderr}")]
    Failed {
        step: Step,
        status: ExitStatus,
        stderr: String,
    },
    #[error("workspace checkout is dirty after bootstrap: {status}")]
    WorkspaceDirty { status: String },
    /// The guest tried to report a status that only the broker may assign. For
    /// example, only the broker can say that it enforced a timeout.
    #[error("cannot report this run to the broker: {0}")]
    UnreportableStatus(#[from] writ_agent_run::GuestCannotReportStatus),
    /// The local branch tip differs from the proposed commit.
    #[error("local branch {branch} resolves to {actual} but the push asserts new_head {expected}")]
    BranchHeadMismatch {
        branch: String,
        expected: String,
        actual: String,
    },
    #[error("git bundle create produced an empty bundle for branch {branch}")]
    BundleEmpty { branch: String },
    /// The bundle names a different commit for the proposed branch. The branch
    /// may have moved while Git was making the bundle.
    #[error(
        "git bundle for branch {branch} advertises {actual} for {ref_name} but the push asserts new_head {expected}; the branch may have moved during push preparation"
    )]
    BundleHeadMismatch {
        branch: String,
        ref_name: String,
        expected: String,
        actual: String,
    },
    #[error("git bundle for branch {branch} did not advertise {ref_name} in its ref list")]
    BundleMissingBranch { branch: String, ref_name: String },
    #[error("VM broker returned a malformed Git push receipt: {0}")]
    BrokerInvalidReceipt(String),
}

struct TempBundle {
    path: PathBuf,
}

impl VmClientConfig {
    /// Set up a session without contacting the broker. Supply an HTTP or HTTPS
    /// base URL without a query or fragment and a nonempty bearer token.
    pub fn new(
        broker_url: impl Into<String>,
        bearer_token: impl Into<String>,
    ) -> Result<Self, VmClientConfigError> {
        let raw_url = broker_url.into();
        let bearer_token = VmBrokerToken::new(bearer_token)?;
        let broker_url = parse_broker_url(&raw_url)?;
        Ok(Self {
            broker_url,
            bearer_token,
            max_bundle_bytes: DEFAULT_VM_CLIENT_MAX_BUNDLE_BYTES,
            attempt_timeout: ATTEMPT_TIMEOUT,
        })
    }

    /// The base URL with a trailing slash so endpoint paths preserve any prefix.
    pub fn broker_url(&self) -> &Url {
        &self.broker_url
    }

    /// The token the client sends with each request.
    pub fn bearer_token(&self) -> &VmBrokerToken {
        &self.bearer_token
    }

    /// The largest Git bundle the client will download or send, in bytes.
    pub fn max_bundle_bytes(&self) -> u64 {
        self.max_bundle_bytes
    }

    /// Set the size limit for each Git bundle, in bytes. Zero is invalid.
    pub fn with_max_bundle_bytes(
        mut self,
        max_bundle_bytes: u64,
    ) -> Result<Self, VmClientConfigError> {
        if max_bundle_bytes == 0 {
            return Err(VmClientConfigError::EmptyMaxBundleBytes);
        }
        self.max_bundle_bytes = max_bundle_bytes;
        Ok(self)
    }

    fn endpoint(&self, path: &str) -> Url {
        let relative = path.strip_prefix('/').unwrap_or(path);
        self.broker_url
            .join(relative)
            .expect("validated broker URL must join relative VM HTTP paths")
    }

    fn request(&self, method: reqwest::Method, path: &str) -> reqwest::RequestBuilder {
        // The broker checks the contract version on its own routes. Set it here
        // with the bearer token so every endpoint includes both headers.
        reqwest::Client::new()
            .request(method, self.endpoint(path))
            .bearer_auth(self.bearer_token().as_str())
            .header(VM_HTTP_CONTRACT_HEADER, VM_HTTP_CONTRACT_VERSION)
    }

    fn get(&self, path: &str) -> reqwest::RequestBuilder {
        self.request(reqwest::Method::GET, path)
    }

    fn post(&self, path: &str) -> reqwest::RequestBuilder {
        self.request(reqwest::Method::POST, path)
    }
}

impl VmBrokerToken {
    /// Check that the token is nonempty and contains only characters allowed in
    /// an HTTP bearer token. Omit the `Bearer ` prefix.
    pub fn new(raw: impl Into<String>) -> Result<Self, VmClientConfigError> {
        let raw = raw.into();
        if raw.is_empty() {
            return Err(VmClientConfigError::EmptyToken);
        }
        if !raw.bytes().all(is_bearer_token_byte) {
            return Err(VmClientConfigError::InvalidToken);
        }
        Ok(Self(raw))
    }

    /// Expose the secret token. Keep this value out of logs.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Debug for VmBrokerToken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("VmBrokerToken(<redacted>)")
    }
}

impl VmGitCloneCommand {
    /// Choose a repository and optionally a single ref to check out. Omit
    /// `destination` to use the repository name in the current directory. An
    /// explicit path must be nonempty.
    pub fn new(
        repo: GitCloneRepo,
        git_ref: Option<GitCloneRef>,
        destination: Option<PathBuf>,
        git_program: impl Into<PathBuf>,
    ) -> Result<Self, VmGitCloneCommandError> {
        let destination = match destination {
            Some(path) => path,
            None => PathBuf::from(repo.as_repo_ref().name.clone()),
        };
        if destination.as_os_str().is_empty() {
            return Err(VmGitCloneCommandError::EmptyDestination);
        }
        Ok(Self {
            request: VmGitCloneRequest::new(repo, git_ref),
            destination,
            git_program: git_program.into(),
        })
    }

    /// The repository and optional ref the client asks the broker for.
    pub fn request(&self) -> &VmGitCloneRequest {
        &self.request
    }

    /// Where Git will put the checkout.
    pub fn destination(&self) -> &Path {
        &self.destination
    }

    /// The Git executable to run in the guest.
    pub fn git_program(&self) -> &Path {
        &self.git_program
    }
}

impl VmGitPushCommand {
    /// Propose that `branch` point to `new_head`. Supply the expected remote tip
    /// as `expected_remote_head`, or `None` to propose a new branch.
    ///
    /// The working directory path must be nonempty. [`push_to_broker`] checks the
    /// local branch tip when you submit the proposal.
    pub fn new(
        repo: GitCloneRepo,
        branch: GitBranchName,
        new_head: GitObjectId,
        expected_remote_head: Option<GitObjectId>,
        workdir: impl Into<PathBuf>,
        git_program: impl Into<PathBuf>,
    ) -> Result<Self, VmGitPushCommandError> {
        let workdir = workdir.into();
        if workdir.as_os_str().is_empty() {
            return Err(VmGitPushCommandError::EmptyWorkdir);
        }
        Ok(Self {
            repo,
            branch,
            new_head,
            expected_remote_head,
            workdir,
            git_program: git_program.into(),
        })
    }

    /// The remote repository to update.
    pub fn repo(&self) -> &GitCloneRepo {
        &self.repo
    }

    /// The branch name used both locally and on the remote.
    pub fn branch(&self) -> &GitBranchName {
        &self.branch
    }

    /// The commit the local branch must point to at push time.
    pub fn new_head(&self) -> &GitObjectId {
        &self.new_head
    }

    /// The tip the caller expects on the remote, or `None` for a new branch.
    pub fn expected_remote_head(&self) -> Option<&GitObjectId> {
        self.expected_remote_head.as_ref()
    }

    /// The local repository directory where Git will build the bundle.
    pub fn workdir(&self) -> &Path {
        &self.workdir
    }

    /// The Git executable to run in the guest.
    pub fn git_program(&self) -> &Path {
        &self.git_program
    }
}

impl VmWorkspaceInitCommand {
    /// Plan a checkout of `main`. For example, `owner/project` defaults to
    /// `/workspace/project`. To choose another destination, supply a nonempty
    /// absolute path.
    ///
    /// For `DevShell`, pass the cache URL from [`VM_NIX_PREWARM_URL_ENV`] if the
    /// daemon supplied one. It must start with `http://` or `https://`. Otherwise
    /// Nix uses the session’s default cache.
    pub fn new(
        repo: GitCloneRepo,
        destination: Option<PathBuf>,
        warm: WorkspaceWarmMode,
        git_program: impl Into<PathBuf>,
        nix_program: impl Into<PathBuf>,
        prewarm_substituter_url: Option<String>,
    ) -> Result<Self, VmWorkspaceInitCommandError> {
        let destination = match destination {
            Some(path) => path,
            None => default_workspace_destination(&repo),
        };
        if destination.as_os_str().is_empty() {
            return Err(VmWorkspaceInitCommandError::EmptyDestination);
        }
        if let Some(url) = &prewarm_substituter_url
            && !(url.starts_with("http://") || url.starts_with("https://"))
        {
            return Err(VmWorkspaceInitCommandError::UnsupportedPrewarmSubstituterUrl(url.clone()));
        }
        Ok(Self {
            repo,
            destination,
            warm,
            git_program: git_program.into(),
            nix_program: nix_program.into(),
            prewarm_substituter_url,
        })
    }

    /// The repository to check out.
    pub fn repo(&self) -> &GitCloneRepo {
        &self.repo
    }

    /// The path the workspace will occupy.
    pub fn destination(&self) -> &Path {
        &self.destination
    }

    /// Which Nix dependencies to prepare after checkout.
    pub fn warm(&self) -> WorkspaceWarmMode {
        self.warm
    }

    /// The Git executable to run in the guest.
    pub fn git_program(&self) -> &Path {
        &self.git_program
    }

    /// The Nix executable to run if the workspace needs dependencies.
    pub fn nix_program(&self) -> &Path {
        &self.nix_program
    }

    /// The only cache Nix may use when preparing the development shell, if
    /// specified. A sources-only request always uses the session default.
    pub fn prewarm_substituter_url(&self) -> Option<&str> {
        self.prewarm_substituter_url.as_deref()
    }
}

/// Fetch the broker’s session JSON for inspection. Call
/// [`verify_broker_contract`] to check compatibility.
pub async fn get_session_json(config: &VmClientConfig) -> Result<serde_json::Value, VmClientError> {
    let response = config.get(VM_SESSION_PATH).send().await?;
    let response = require_success(response).await?;
    response
        .json::<serde_json::Value>()
        .await
        .map_err(VmClientError::from)
}

/// Check that the broker and the guest speak the same version of the HTTP
/// protocol. Call this once before doing any work. A mismatch returns
/// [`VmClientError::ContractMismatch`] with both versions and advice on which
/// side to update.
pub async fn verify_broker_contract(config: &VmClientConfig) -> Result<(), VmClientError> {
    let response = config.get(VM_SESSION_PATH).send().await?;
    let response = require_success(response).await?;
    // A host upgrade can leave an older image in the container store. Read only
    // the version so that extra fields from a newer broker cannot hide the
    // mismatch.
    let contract = response.json::<writ_vm_git::VmHttpContract>().await?;
    require_contract(contract.version)
}

/// Like [`verify_broker_contract`], but keep trying while the broker is away.
pub async fn wait_for_broker_contract(config: &VmClientConfig) -> Result<(), VmClientError> {
    until_answered(retry_delay, async || check_for_broker(config).await).await
}

/// Check once whether the right version of the broker is listening. Returns
/// [`VmClientError::UnexpectedReply`] if another program is using its port.
async fn check_for_broker(config: &VmClientConfig) -> Result<(), VmClientError> {
    let request = config.get(VM_SESSION_PATH).timeout(config.attempt_timeout);
    let mut response = request.send().await?;
    if !response.status().is_success() {
        return require_success(from_broker(response)?).await.map(drop);
    }
    // An older broker doesn't send the header, but we still want to say that the
    // versions differ. So recognise the broker by the content of its reply.
    // The broker's reply is short, but another program's might not be.
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await? {
        body.extend_from_slice(&chunk);
        if body.len() > MAX_SESSION_REPLY_BYTES {
            return Err(VmClientError::UnexpectedReply);
        }
    }
    let session: serde_json::Value = serde_json::from_slice(&body).unwrap_or_default();
    let version = session["version"].as_u64().and_then(|v| v.try_into().ok());
    match version {
        Some(version) if session["api"] == VM_HTTP_API_NAME => require_contract(version),
        _ => Err(VmClientError::UnexpectedReply),
    }
}

fn require_contract(broker: u32) -> Result<(), VmClientError> {
    match broker == VM_HTTP_CONTRACT_VERSION {
        true => Ok(()),
        false => Err(VmClientError::ContractMismatch {
            guest: VM_HTTP_CONTRACT_VERSION,
            broker,
        }),
    }
}

/// Far more than the broker needs to describe a session.
const MAX_SESSION_REPLY_BYTES: usize = 64 * 1024;

/// The longest pause between two attempts to reach the broker.
const MAX_RETRY_DELAY: Duration = Duration::from_secs(30);

/// How long one attempt may take. The connection can break without either side
/// noticing, for example if the host goes to sleep. The broker reads a request for
/// at most 30 seconds, so this leaves plenty of time for its reply.
const ATTEMPT_TIMEOUT: Duration = Duration::from_secs(120);

/// How long to wait before the next attempt, after this many have failed.
fn retry_delay(failed_attempts: u32) -> Duration {
    let doubled = 1u64.checked_shl(failed_attempts.saturating_sub(1));
    doubled.map_or(MAX_RETRY_DELAY, |seconds| {
        Duration::from_secs(seconds).min(MAX_RETRY_DELAY)
    })
}

/// Whether another attempt could go better. The broker may be restarting, so retry
/// unless its answer is about the request itself.
fn worth_retrying(error: &VmClientError) -> bool {
    match error {
        VmClientError::Request(error) => !error.is_builder(),
        // Another program can listen on the broker's port while writd is away.
        VmClientError::UnexpectedReply => true,
        // The request is malformed, has the wrong token, names an unknown run,
        // belongs to a closed session, or comes from the wrong version of writ-vm.
        VmClientError::BrokerHttp { status, .. } => !matches!(status, 400 | 401 | 404 | 410 | 426),
        _ => false,
    }
}

/// Repeat `attempt` until the broker gives an answer that won't change. There is no
/// limit on the number of attempts. By this point the VM has nothing else to do, and
/// somebody can always stop it from the host.
async fn until_answered<T>(
    delay: impl Fn(u32) -> Duration,
    mut attempt: impl AsyncFnMut() -> Result<T, VmClientError>,
) -> Result<T, VmClientError> {
    let mut failed_attempts = 0;
    loop {
        match attempt().await {
            Err(error) if worth_retrying(&error) => {
                failed_attempts += 1;
                let delay = delay(failed_attempts);
                // Carry on if this fails. `eprintln!` would panic, for example if the disk is
                // full, and the result would be lost.
                let _ = writeln!(
                    std::io::stderr(),
                    "{error}; trying again in {} seconds",
                    delay.as_secs()
                );
                tokio::time::sleep(delay).await;
            }
            answer => return answer,
        }
    }
}

/// Fetch the prompt and model name, in that order, for the specified run. Keep
/// trying while the broker is away.
///
/// The broker only hands these over once. If its reply gets lost, the next attempt
/// fails with a 404.
pub async fn fetch_agent_run_config(
    config: &VmClientConfig,
    run_id: AgentRunId,
) -> Result<(AgentPrompt, String), VmClientError> {
    until_answered(retry_delay, async || {
        let request = config.get(&vm_agent_run_config_path(run_id));
        let response = request.timeout(config.attempt_timeout).send().await?;
        let response = require_success(from_broker(response)?).await?;
        require_content_type(&response, "application/json")?;
        let run = response.json::<VmAgentRunConfigResponse>().await?;
        Ok(run.into_parts())
    })
    .await
}

/// Report a finished run, and keep trying while the broker is away. The host only
/// stops this VM once it has the result. Keep both capture files readable until the
/// upload completes.
///
/// For example, if a process wrote six bytes and the guest kept three, the upload
/// includes only those three bytes. The guest also reports the length and hash of
/// all six. The broker can verify only the bytes it receives.
pub async fn upload_agent_run_outcome(
    config: &VmClientConfig,
    capture: &AgentRunCapture,
) -> Result<(), VmClientError> {
    let upload = VmAgentRunOutcomeUpload {
        run_id: capture.run_id,
        status: capture.status.clone().try_into()?,
        exit_code: capture.exit_code,
        stdout: agent_run_stream_upload(&capture.stdout)?,
        stderr: agent_run_stream_upload(&capture.stderr)?,
    };
    send_outcome(config, &upload).await
}

/// Say that a run won't have an outcome, and why. The host then stops waiting for one
/// and stops the VM. This does nothing if the run already has an outcome. Keep trying
/// while the broker is away.
pub async fn abandon_agent_run(
    config: &VmClientConfig,
    run_id: AgentRunId,
    reason: &str,
) -> Result<(), VmClientError> {
    until_answered(retry_delay, async || {
        // The reason can include the end of a log.
        check_for_broker(config).await?;
        let request = config.post(&vm_agent_run_abandon_path(run_id));
        let response = request
            .timeout(config.attempt_timeout)
            .body(reason.to_string())
            .send()
            .await?;
        require_success(from_broker(response)?).await.map(drop)
    })
    .await
}

/// Send the same bytes each time. The broker ignores a repeat of a result that it
/// already has, so it doesn't matter if its reply gets lost.
async fn send_outcome(
    config: &VmClientConfig,
    upload: &VmAgentRunOutcomeUpload,
) -> Result<(), VmClientError> {
    until_answered(retry_delay, async || {
        // Don't send the agent's output to another program that is using the port.
        check_for_broker(config).await?;
        let request = config.post(&vm_agent_run_outcome_path(upload.run_id));
        let response = request
            .timeout(config.attempt_timeout)
            .json(upload)
            .send()
            .await?;
        require_success(from_broker(response)?).await.map(drop)
    })
    .await
}

/// Download a Git bundle and return the path to the checkout.
///
/// If you request a single ref, the destination must be absent and Git leaves
/// `HEAD` detached. With no ref, Git clones the temporary bundle. For a local
/// branch that tracks `origin/main`, use [`init_workspace_from_broker`].
pub async fn clone_from_broker(
    config: &VmClientConfig,
    command: &VmGitCloneCommand,
) -> Result<PathBuf, VmClientError> {
    let bundle = fetch_git_clone_bundle(config, command.request()).await?;
    clone_bundle_with_git(
        command.git_program(),
        command.request().git_ref(),
        command.destination(),
        &bundle,
    )?;
    Ok(command.destination().to_path_buf())
}

/// Stage a push with the broker and return its receipt. The remote branch still
/// needs approval before it can change.
///
/// The client refuses to send the bundle unless both the local branch and the
/// bundle name the proposed commit. If you supplied an expected remote tip, Git
/// omits objects reachable from that commit.
pub async fn push_to_broker(
    config: &VmClientConfig,
    command: &VmGitPushCommand,
) -> Result<VmGitPushStagedReceipt, VmClientError> {
    let bundle = produce_push_bundle(
        command.git_program(),
        command.branch(),
        command.new_head(),
        command.expected_remote_head(),
        command.workdir(),
        config.max_bundle_bytes(),
    )?;
    let metadata = VmGitPushMetadata::new(
        command.repo().clone(),
        command.branch().clone(),
        command.expected_remote_head().cloned(),
        command.new_head().clone(),
    );
    let request = VmGitPushRequest::new(metadata, bundle).map_err(|err| match err {
        writ_vm_git::VmGitPushRequestError::EmptyBundle => VmClientError::BundleEmpty {
            branch: command.branch().as_str().to_string(),
        },
    })?;
    let body = encode_vm_git_push_request_body(&request)
        .expect("encoded VmGitPushMetadata is always valid JSON");
    let response = config
        .post(VM_GIT_PUSH_PATH)
        .header(reqwest::header::CONTENT_TYPE, GIT_PUSH_BUNDLE_CONTENT_TYPE)
        .body(body)
        .send()
        .await?;
    let response = require_success(response).await?;
    let body = response.bytes().await?;
    serde_json::from_slice::<VmGitPushStagedReceipt>(&body)
        .map_err(|err| VmClientError::BrokerInvalidReceipt(err.to_string()))
}

/// Create a workspace and return its path. The destination must be absent. The
/// local `main` branch tracks `origin/main`, with `origin` set to the
/// repository’s GitHub URL.
///
/// After any requested Nix setup, the checkout must pass `git status --porcelain`
/// with no changes. An error can leave a partial workspace on disk.
pub async fn init_workspace_from_broker(
    config: &VmClientConfig,
    command: &VmWorkspaceInitCommand,
) -> Result<PathBuf, VmClientError> {
    // The command-line client has no other work while Git and Nix run, so it
    // waits for each process on this thread.
    let git_ref = GitCloneRef::new(format!("refs/heads/{DEFAULT_WORKSPACE_BRANCH}"))
        .expect("default workspace branch must be a valid branch ref");
    let request = VmGitCloneRequest::new(command.repo().clone(), Some(git_ref));
    let bundle = fetch_git_clone_bundle(config, &request).await?;
    init_workspace_from_bundle_with_git(
        command.git_program(),
        command.repo(),
        command.destination(),
        &bundle,
    )?;
    // The guest cannot fetch flake inputs directly from GitHub. Give the broker a
    // chance to cache them first. Even if that fails, Nix may already have
    // everything it needs.
    provision_flake_inputs_best_effort(config, command).await;
    warm_workspace(command)?;
    require_clean_workspace(command.git_program(), command.destination())?;
    Ok(command.destination().to_path_buf())
}

/// Why the broker could not confirm that it cached the flake inputs.
#[derive(Debug)]
enum FlakeProvisionError {
    /// The client could not complete the HTTP request.
    Request(reqwest::Error),
    /// The broker returned an error status. For example, a disabled endpoint
    /// returns `404`.
    Status { code: u16, message: Option<String> },
    /// The HTTP request succeeded, but the client could not read the result.
    Body(reqwest::Error),
}

impl std::fmt::Display for FlakeProvisionError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Request(err) => write!(f, "broker request failed: {err}"),
            Self::Status {
                code,
                message: Some(message),
            } => write!(f, "broker returned status {code}: {message}"),
            Self::Status {
                code,
                message: None,
            } => write!(f, "broker returned status {code}"),
            Self::Body(err) => write!(f, "broker response was not understood: {err}"),
        }
    }
}

/// If Nix will run, ask the broker to cache the inputs locked by the checked-out
/// commit. Report failures on stderr and let Nix try anyway.
async fn provision_flake_inputs_best_effort(
    config: &VmClientConfig,
    command: &VmWorkspaceInitCommand,
) {
    if command.warm() == WorkspaceWarmMode::None {
        return;
    }
    let rev = match resolve_head_object_id(command.git_program(), command.destination()) {
        Ok(rev) => rev,
        Err(message) => {
            eprintln!("writ-vm: skipping flake-input provisioning: {message}");
            return;
        }
    };
    let request = VmFlakeProvisionRequest::new(command.repo().clone(), rev);
    match post_flake_provision(config, &request).await {
        Ok(VmFlakeProvisionResponse::Provisioned {
            input_count,
            archived_path_count,
            ..
        }) => eprintln!(
            "writ-vm: provisioned {input_count} flake input(s) into the broker cache \
             ({archived_path_count} store path(s))"
        ),
        Ok(VmFlakeProvisionResponse::MirrorNotCached) => eprintln!(
            "writ-vm: flake inputs were not pre-provisioned (broker has no cached mirror); \
             an offline `nix develop` may fail to fetch them"
        ),
        Err(error) => {
            eprintln!("writ-vm: flake-input provisioning unavailable: {error}")
        }
    }
}

/// Read the commit ID at `destination`, or return a diagnostic for stderr.
fn resolve_head_object_id(git_program: &Path, destination: &Path) -> Result<GitObjectId, String> {
    let cwd = std::env::current_dir()
        .map_err(|source| format!("cannot read current directory: {source}"))?;
    let output = run_git_command_output(
        git_program,
        VmGitCloneStep::ResolveHead,
        vec![
            OsString::from("-C"),
            destination.as_os_str().to_os_string(),
            OsString::from("rev-parse"),
            OsString::from("--verify"),
            OsString::from("--end-of-options"),
            OsString::from("HEAD^{commit}"),
        ],
        &cwd,
    )
    .map_err(|err| err.to_string())?;
    let text = String::from_utf8_lossy(&output.stdout);
    GitObjectId::new(text.trim())
        .map_err(|err| format!("git rev-parse HEAD returned an invalid commit id: {err}"))
}

/// Ask the broker to cache the inputs. A missing repository mirror is a valid
/// reply.
async fn post_flake_provision(
    config: &VmClientConfig,
    request: &VmFlakeProvisionRequest,
) -> Result<VmFlakeProvisionResponse, FlakeProvisionError> {
    let response = config
        .post(VM_FLAKE_PROVISION_PATH)
        .json(request)
        .send()
        .await
        .map_err(FlakeProvisionError::Request)?;
    let status = response.status();
    if status.is_success() {
        return response
            .json::<VmFlakeProvisionResponse>()
            .await
            .map_err(FlakeProvisionError::Body);
    }
    // A disabled endpoint returns a plain-text 404. Keep the status even when
    // there is no JSON error message.
    let message = response
        .json::<VmFlakeProvisionErrorResponse>()
        .await
        .ok()
        .map(|err| err.message().to_string());
    Err(FlakeProvisionError::Status {
        code: status.as_u16(),
        message,
    })
}

async fn fetch_git_clone_bundle(
    config: &VmClientConfig,
    request: &VmGitCloneRequest,
) -> Result<Vec<u8>, VmClientError> {
    let response = config.post(VM_GIT_CLONE_PATH).json(request).send().await?;
    let response = require_success(response).await?;
    require_content_type(&response, GIT_BUNDLE_CONTENT_TYPE)?;
    read_bounded_bundle_body(response, config.max_bundle_bytes()).await
}

/// Read the saved part of one output stream and include it in the report.
fn agent_run_stream_upload(
    capture: &AgentRunStreamCapture,
) -> Result<AgentRunStreamUpload, VmClientError> {
    let retained = fs::read(&capture.path).map_err(|source| VmClientError::Io {
        operation: "read agent run stream",
        path: capture.path.clone(),
        source,
    })?;
    Ok(AgentRunStreamUpload {
        byte_len: capture.full_byte_len,
        sha256_hex: capture.full_sha256_hex.clone(),
        truncated: capture.truncated(),
        stopped_at_deadline: capture.stopped_at_deadline,
        // The file may have changed since capture. Hash the bytes we are actually
        // about to send.
        retained_sha256_hex: writ_agent_run::sha256_hex(&retained),
        retained_base64: base64_standard(&retained),
    })
}

fn base64_standard(input: &[u8]) -> String {
    use base64::Engine as _;
    base64::engine::general_purpose::STANDARD.encode(input)
}

fn clone_bundle_with_git(
    git_program: &Path,
    git_ref: Option<&GitCloneRef>,
    destination: &Path,
    bundle: &[u8],
) -> Result<(), VmClientError> {
    let cwd = std::env::current_dir().map_err(|source| VmClientError::Io {
        operation: "read current directory",
        path: PathBuf::from("."),
        source,
    })?;
    clone_bundle_with_git_from_cwd(git_program, git_ref, destination, bundle, &cwd)
}

fn clone_bundle_with_git_from_cwd(
    git_program: &Path,
    git_ref: Option<&GitCloneRef>,
    destination: &Path,
    bundle: &[u8],
    cwd: &Path,
) -> Result<(), VmClientError> {
    let temp = TempBundle::create_near(destination, bundle, cwd)?;
    match git_ref {
        Some(git_ref) => {
            checkout_ref_from_bundle(git_program, git_ref, destination, temp.path(), cwd)
        }
        None => clone_all_from_bundle(git_program, destination, temp.path(), cwd),
    }
}

fn init_workspace_from_bundle_with_git(
    git_program: &Path,
    repo: &GitCloneRepo,
    destination: &Path,
    bundle: &[u8],
) -> Result<(), VmClientError> {
    let cwd = std::env::current_dir().map_err(|source| VmClientError::Io {
        operation: "read current directory",
        path: PathBuf::from("."),
        source,
    })?;
    init_workspace_from_bundle_with_git_from_cwd(git_program, repo, destination, bundle, &cwd)
}

fn init_workspace_from_bundle_with_git_from_cwd(
    git_program: &Path,
    repo: &GitCloneRepo,
    destination: &Path,
    bundle: &[u8],
    cwd: &Path,
) -> Result<(), VmClientError> {
    reject_existing_destination(destination, cwd)?;
    create_destination_parent(destination, cwd)?;
    let temp = TempBundle::create_near(destination, bundle, cwd)?;
    run_git_command(
        git_program,
        VmGitCloneStep::Init,
        vec![
            OsString::from("init"),
            OsString::from("--"),
            destination.as_os_str().to_os_string(),
        ],
        cwd,
    )?;
    run_git_command(
        git_program,
        VmGitCloneStep::RemoteAdd,
        vec![
            OsString::from("-C"),
            destination.as_os_str().to_os_string(),
            OsString::from("remote"),
            OsString::from("add"),
            OsString::from("origin"),
            OsString::from(canonical_github_origin_url(repo)),
        ],
        cwd,
    )?;
    run_git_command(
        git_program,
        VmGitCloneStep::Fetch,
        vec![
            OsString::from("-C"),
            destination.as_os_str().to_os_string(),
            OsString::from("fetch"),
            OsString::from("--"),
            temp.path().as_os_str().to_os_string(),
            OsString::from(format!(
                "refs/heads/{branch}:refs/remotes/origin/{branch}",
                branch = DEFAULT_WORKSPACE_BRANCH
            )),
        ],
        cwd,
    )?;
    run_git_command(
        git_program,
        VmGitCloneStep::CheckoutBranch,
        vec![
            OsString::from("-C"),
            destination.as_os_str().to_os_string(),
            OsString::from("checkout"),
            OsString::from("-B"),
            OsString::from(DEFAULT_WORKSPACE_BRANCH),
            OsString::from(format!("refs/remotes/origin/{DEFAULT_WORKSPACE_BRANCH}")),
        ],
        cwd,
    )?;
    run_git_command(
        git_program,
        VmGitCloneStep::SetUpstream,
        vec![
            OsString::from("-C"),
            destination.as_os_str().to_os_string(),
            OsString::from("branch"),
            OsString::from("--set-upstream-to"),
            OsString::from(format!("origin/{DEFAULT_WORKSPACE_BRANCH}")),
            OsString::from(DEFAULT_WORKSPACE_BRANCH),
        ],
        cwd,
    )
}

fn clone_all_from_bundle(
    git_program: &Path,
    destination: &Path,
    bundle_path: &Path,
    cwd: &Path,
) -> Result<(), VmClientError> {
    let mut args = vec![OsString::from("clone")];
    args.push(OsString::from("--"));
    args.push(bundle_path.as_os_str().to_os_string());
    args.push(destination.as_os_str().to_os_string());
    run_git_command(git_program, VmGitCloneStep::Clone, args, cwd)
}

fn checkout_ref_from_bundle(
    git_program: &Path,
    git_ref: &GitCloneRef,
    destination: &Path,
    bundle_path: &Path,
    cwd: &Path,
) -> Result<(), VmClientError> {
    reject_existing_destination(destination, cwd)?;
    run_git_command(
        git_program,
        VmGitCloneStep::Init,
        vec![
            OsString::from("init"),
            OsString::from("--"),
            destination.as_os_str().to_os_string(),
        ],
        cwd,
    )?;
    run_git_command(
        git_program,
        VmGitCloneStep::Fetch,
        vec![
            OsString::from("-C"),
            destination.as_os_str().to_os_string(),
            OsString::from("fetch"),
            OsString::from("--"),
            bundle_path.as_os_str().to_os_string(),
            OsString::from(git_ref.as_str()),
        ],
        cwd,
    )?;
    run_git_command(
        git_program,
        VmGitCloneStep::Checkout,
        vec![
            OsString::from("-C"),
            destination.as_os_str().to_os_string(),
            OsString::from("checkout"),
            OsString::from("--detach"),
            OsString::from("FETCH_HEAD"),
        ],
        cwd,
    )
}

fn run_git_command(
    git_program: &Path,
    step: VmGitCloneStep,
    args: Vec<OsString>,
    cwd: &Path,
) -> Result<(), VmClientError> {
    run_step(
        &mut clone_git_command(git_program, args, cwd),
        Step::Clone(step),
        false,
    )
    .map(|_| ())
}

fn run_git_command_output(
    git_program: &Path,
    step: VmGitCloneStep,
    args: Vec<OsString>,
    cwd: &Path,
) -> Result<std::process::Output, VmClientError> {
    run_step(
        &mut clone_git_command(git_program, args, cwd),
        Step::Clone(step),
        true,
    )
}

/// Prepare a Git command for a clone or workspace check in `cwd`.
fn clone_git_command(git_program: &Path, args: Vec<OsString>, cwd: &Path) -> Command {
    let mut command = Command::new(git_program);
    // System and user Git config in the image could run code through a credential
    // helper or core.fsmonitor. The local bundle needs no credentials, so we can
    // leave HOME alone.
    apply_git_config_denials(&mut command);
    command
        .args(args)
        .current_dir(cwd)
        .env_remove(VM_BROKER_URL_ENV)
        .env_remove(VM_BROKER_TOKEN_ENV)
        .env("GIT_TERMINAL_PROMPT", "0");
    command
}

/// Run the command with stdin closed. Capture stderr and, if requested, stdout.
/// On failure, identify the step that failed.
fn run_step(
    command: &mut Command,
    step: Step,
    capture_stdout: bool,
) -> Result<std::process::Output, VmClientError> {
    command
        .stdin(Stdio::null())
        .stdout(if capture_stdout {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stderr(Stdio::piped());
    let output =
        process_spawn::output(command).map_err(|source| VmClientError::Spawn { step, source })?;
    if output.status.success() {
        return Ok(output);
    }
    Err(VmClientError::Failed {
        step,
        status: output.status,
        stderr: String::from_utf8_lossy(&output.stderr).trim().to_string(),
    })
}

fn produce_push_bundle(
    git_program: &Path,
    branch: &GitBranchName,
    new_head: &GitObjectId,
    expected_remote_head: Option<&GitObjectId>,
    workdir: &Path,
    max_bundle_bytes: u64,
) -> Result<Vec<u8>, VmClientError> {
    verify_local_branch_head(git_program, branch, new_head, workdir)?;
    let bundle_path = TempBundlePath::reserve()?;
    create_branch_bundle(
        git_program,
        branch,
        expected_remote_head,
        workdir,
        bundle_path.path(),
    )?;
    let metadata = fs::metadata(bundle_path.path()).map_err(|source| VmClientError::Io {
        operation: "stat git push bundle",
        path: bundle_path.path().to_path_buf(),
        source,
    })?;
    if metadata.len() > max_bundle_bytes {
        return Err(VmClientError::BundleTooLarge {
            bytes: metadata.len(),
            max_bundle_bytes,
        });
    }
    let bytes = fs::read(bundle_path.path()).map_err(|source| VmClientError::Io {
        operation: "read git push bundle",
        path: bundle_path.path().to_path_buf(),
        source,
    })?;
    if bytes.is_empty() {
        return Err(VmClientError::BundleEmpty {
            branch: branch.as_str().to_string(),
        });
    }
    verify_bundle_advertises_new_head(git_program, branch, new_head, bundle_path.path())?;
    Ok(bytes)
}

fn verify_local_branch_head(
    git_program: &Path,
    branch: &GitBranchName,
    new_head: &GitObjectId,
    workdir: &Path,
) -> Result<(), VmClientError> {
    let output = run_git_push_command_output(
        git_program,
        VmGitPushStep::RevParse,
        vec![
            OsString::from("-C"),
            workdir.as_os_str().to_os_string(),
            OsString::from("rev-parse"),
            OsString::from("--verify"),
            OsString::from(format!("{}^{{commit}}", branch.as_heads_ref())),
        ],
    )?;
    let actual = String::from_utf8_lossy(&output.stdout)
        .trim()
        .to_ascii_lowercase();
    if actual == new_head.as_str() {
        return Ok(());
    }
    Err(VmClientError::BranchHeadMismatch {
        branch: branch.as_str().to_string(),
        expected: new_head.as_str().to_string(),
        actual,
    })
}

fn create_branch_bundle(
    git_program: &Path,
    branch: &GitBranchName,
    expected_remote_head: Option<&GitObjectId>,
    workdir: &Path,
    bundle_path: &Path,
) -> Result<(), VmClientError> {
    let mut args = vec![
        OsString::from("-C"),
        workdir.as_os_str().to_os_string(),
        OsString::from("bundle"),
        OsString::from("create"),
        OsString::from(bundle_path),
        OsString::from(branch.as_heads_ref()),
    ];
    if let Some(expected) = expected_remote_head {
        args.push(OsString::from("--not"));
        args.push(OsString::from(expected.as_str()));
    }
    run_git_push_command(git_program, VmGitPushStep::BundleCreate, args)
}

/// Check that the bundle lists `new_head` as the tip of `branch`.
fn verify_bundle_advertises_new_head(
    git_program: &Path,
    branch: &GitBranchName,
    new_head: &GitObjectId,
    bundle_path: &Path,
) -> Result<(), VmClientError> {
    // Another process could have moved the branch between our local check and
    // `git bundle create`. Check the result before asking the broker to stage the
    // proposed commit.
    let output = run_git_push_command_output(
        git_program,
        VmGitPushStep::BundleListHeads,
        vec![
            OsString::from("bundle"),
            OsString::from("list-heads"),
            OsString::from(bundle_path),
        ],
    )?;
    let stdout = String::from_utf8_lossy(&output.stdout);
    let expected_ref = branch.as_heads_ref();
    for line in stdout.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Some((oid, ref_name)) = trimmed.split_once(char::is_whitespace) else {
            continue;
        };
        let ref_name = ref_name.trim();
        if ref_name != expected_ref {
            continue;
        }
        let oid = oid.trim().to_ascii_lowercase();
        if oid == new_head.as_str() {
            return Ok(());
        }
        return Err(VmClientError::BundleHeadMismatch {
            branch: branch.as_str().to_string(),
            ref_name: expected_ref,
            expected: new_head.as_str().to_string(),
            actual: oid,
        });
    }
    Err(VmClientError::BundleMissingBranch {
        branch: branch.as_str().to_string(),
        ref_name: expected_ref,
    })
}

fn run_git_push_command(
    git_program: &Path,
    step: VmGitPushStep,
    args: Vec<OsString>,
) -> Result<(), VmClientError> {
    run_step(
        &mut push_git_command(git_program, args),
        Step::Push(step),
        false,
    )
    .map(|_| ())
}

fn run_git_push_command_output(
    git_program: &Path,
    step: VmGitPushStep,
    args: Vec<OsString>,
) -> Result<std::process::Output, VmClientError> {
    run_step(
        &mut push_git_command(git_program, args),
        Step::Push(step),
        true,
    )
}

/// Prepare a Git command for a push, ignoring system and user Git config.
fn push_git_command(git_program: &Path, args: Vec<OsString>) -> Command {
    let mut command = Command::new(git_program);
    configure_push_git_env(&mut command);
    apply_git_config_denials(&mut command);
    command.args(args);
    command
}

/// Variables that can change which repository or objects Git uses.
const GIT_REPO_SELECTION_ENV: &[&str] = &[
    "GIT_DIR",
    "GIT_WORK_TREE",
    "GIT_INDEX_FILE",
    "GIT_OBJECT_DIRECTORY",
    "GIT_ALTERNATE_OBJECT_DIRECTORIES",
    "GIT_COMMON_DIR",
    "GIT_NAMESPACE",
    "GIT_CEILING_DIRECTORIES",
    "GIT_DISCOVERY_ACROSS_FILESYSTEM",
];

fn configure_push_git_env(command: &mut Command) {
    command
        .env_remove(VM_BROKER_URL_ENV)
        .env_remove(VM_BROKER_TOKEN_ENV)
        .env("GIT_TERMINAL_PROMPT", "0");
    // A wrapper might have set GIT_DIR, for example. Even with `git -C` we could
    // then bundle a different repository.
    for var in GIT_REPO_SELECTION_ENV {
        command.env_remove(var);
    }
}

/// Resolve a relative temporary directory against the current directory.
fn absolutize_temp_root(temp_root: PathBuf) -> Result<PathBuf, VmClientError> {
    if temp_root.is_absolute() {
        return Ok(temp_root);
    }
    let cwd = std::env::current_dir().map_err(|source| VmClientError::Io {
        operation: "resolve cwd for git push bundle directory",
        path: temp_root.clone(),
        source,
    })?;
    Ok(cwd.join(temp_root))
}

/// A private directory and a path inside it for a Git push bundle.
struct TempBundlePath {
    dir: PathBuf,
    file: PathBuf,
}

impl TempBundlePath {
    fn reserve() -> Result<Self, VmClientError> {
        use std::os::unix::fs::{DirBuilderExt, PermissionsExt};

        // TMPDIR may be relative. Git runs with `-C`, so a relative path would
        // point inside the chosen worktree.
        let temp_root = absolutize_temp_root(std::env::temp_dir())?;
        let dir = temp_root.join(format!(".writ-vm-push-{}", uuid::Uuid::new_v4()));
        let mut builder = fs::DirBuilder::new();
        // Keep the bundle private from the moment Git starts writing it, even
        // with a permissive umask.
        builder.mode(0o700);
        builder.create(&dir).map_err(|source| VmClientError::Io {
            operation: "create git push bundle directory",
            path: dir.clone(),
            source,
        })?;
        // The umask may have removed some of the owner’s permissions.
        if let Err(source) = fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)) {
            let _ = fs::remove_dir_all(&dir);
            return Err(VmClientError::Io {
                operation: "set git push bundle directory permissions",
                path: dir,
                source,
            });
        }
        let file = dir.join("push.bundle");
        Ok(Self { dir, file })
    }

    fn path(&self) -> &Path {
        &self.file
    }
}

impl Drop for TempBundlePath {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

impl std::fmt::Display for VmGitCloneStep {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Clone => f.write_str("git clone"),
            Self::Init => f.write_str("git init"),
            Self::Fetch => f.write_str("git fetch"),
            Self::Checkout => f.write_str("git checkout"),
            Self::RemoteAdd => f.write_str("git remote add"),
            Self::CheckoutBranch => f.write_str("git checkout branch"),
            Self::SetUpstream => f.write_str("git branch --set-upstream-to"),
            Self::Status => f.write_str("git status"),
            Self::ResolveHead => f.write_str("git rev-parse HEAD"),
        }
    }
}

impl std::fmt::Display for VmGitPushStep {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::RevParse => f.write_str("git rev-parse"),
            Self::BundleCreate => f.write_str("git bundle create"),
            Self::BundleListHeads => f.write_str("git bundle list-heads"),
        }
    }
}

impl std::fmt::Display for VmWorkspaceWarmStep {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::FlakeMetadata => f.write_str("nix flake metadata"),
            Self::DevShell => f.write_str("nix develop"),
        }
    }
}

fn parse_broker_url(raw: &str) -> Result<Url, VmClientConfigError> {
    let mut url = Url::parse(raw).map_err(|source| VmClientConfigError::InvalidBrokerUrl {
        raw: raw.to_string(),
        parse_error: source.to_string(),
    })?;
    if !matches!(url.scheme(), "http" | "https") {
        return Err(VmClientConfigError::UnsupportedBrokerUrlScheme {
            raw: raw.to_string(),
            scheme: url.scheme().to_string(),
        });
    }
    if url.query().is_some() || url.fragment().is_some() {
        return Err(VmClientConfigError::BrokerUrlHasQueryOrFragment(
            raw.to_string(),
        ));
    }
    if !url.path().ends_with('/') {
        let path = format!("{}/", url.path());
        url.set_path(&path);
    }
    Ok(url)
}

/// Check that a reply isn't from another program that is using the broker's port while
/// writd is away.
fn from_broker(response: reqwest::Response) -> Result<reqwest::Response, VmClientError> {
    match response.headers().contains_key(VM_HTTP_BROKER_HEADER) {
        true => Ok(response),
        false => Err(VmClientError::UnexpectedReply),
    }
}

async fn require_success(response: reqwest::Response) -> Result<reqwest::Response, VmClientError> {
    if response.status().is_success() {
        return Ok(response);
    }
    let status = response.status().as_u16();
    let body = response.bytes().await?;
    let message = broker_error_message(status, &body);
    Err(VmClientError::BrokerHttp { status, message })
}

fn broker_error_message(status: u16, body: &[u8]) -> String {
    if let Ok(error) = serde_json::from_slice::<VmGitCloneErrorResponse>(body) {
        return error.message().to_string();
    }
    if let Ok(error) = serde_json::from_slice::<VmGitPushErrorResponse>(body) {
        return error.message().to_string();
    }
    let message = String::from_utf8_lossy(body).trim().to_string();
    if message.is_empty() {
        format!("unexpected broker response status {status}")
    } else {
        message
    }
}

fn require_content_type(
    response: &reqwest::Response,
    expected: &'static str,
) -> Result<(), VmClientError> {
    let actual = response
        .headers()
        .get(reqwest::header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .map(str::to_string);
    if actual
        .as_deref()
        .is_some_and(|content_type| content_type.split(';').next() == Some(expected))
    {
        return Ok(());
    }
    Err(VmClientError::UnexpectedContentType { actual, expected })
}

async fn read_bounded_bundle_body(
    mut response: reqwest::Response,
    max_bundle_bytes: u64,
) -> Result<Vec<u8>, VmClientError> {
    if let Some(bytes) = response.content_length()
        && bytes > max_bundle_bytes
    {
        return Err(VmClientError::BundleTooLarge {
            bytes,
            max_bundle_bytes,
        });
    }

    let mut body = Vec::new();
    let mut bytes_read = 0u64;
    while let Some(chunk) = response.chunk().await? {
        let chunk_len = u64::try_from(chunk.len()).unwrap_or(u64::MAX);
        bytes_read = bytes_read.saturating_add(chunk_len);
        if bytes_read > max_bundle_bytes {
            return Err(VmClientError::BundleTooLarge {
                bytes: bytes_read,
                max_bundle_bytes,
            });
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

impl TempBundle {
    fn create_near(destination: &Path, bytes: &[u8], cwd: &Path) -> Result<Self, VmClientError> {
        let parent = destination
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let parent = if parent.is_absolute() {
            parent.to_path_buf()
        } else {
            cwd.join(parent)
        };
        let parent = fs::canonicalize(&parent).map_err(|source| VmClientError::Io {
            operation: "canonicalize temporary bundle parent",
            path: parent.to_path_buf(),
            source,
        })?;
        let path = parent.join(format!(".writ-vm-{}.bundle", uuid::Uuid::new_v4()));
        let mut options = fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options.open(&path).map_err(|source| VmClientError::Io {
            operation: "create temporary bundle",
            path: path.clone(),
            source,
        })?;
        file.write_all(bytes).map_err(|source| VmClientError::Io {
            operation: "write temporary bundle",
            path: path.clone(),
            source,
        })?;
        file.sync_all().map_err(|source| VmClientError::Io {
            operation: "sync temporary bundle",
            path: path.clone(),
            source,
        })?;
        Ok(Self { path })
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempBundle {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

fn reject_existing_destination(destination: &Path, cwd: &Path) -> Result<(), VmClientError> {
    let path = if destination.is_absolute() {
        destination.to_path_buf()
    } else {
        cwd.join(destination)
    };
    match fs::symlink_metadata(&path) {
        Ok(_) => Err(VmClientError::DestinationAlreadyExists(
            destination.to_path_buf(),
        )),
        Err(source) if source.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(source) => Err(VmClientError::Io {
            operation: "inspect checkout destination",
            path,
            source,
        }),
    }
}

fn create_destination_parent(destination: &Path, cwd: &Path) -> Result<(), VmClientError> {
    let Some(parent) = destination
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
    else {
        return Ok(());
    };
    let parent = if parent.is_absolute() {
        parent.to_path_buf()
    } else {
        cwd.join(parent)
    };
    fs::create_dir_all(&parent).map_err(|source| VmClientError::Io {
        operation: "create workspace parent directory",
        path: parent,
        source,
    })
}

fn canonical_github_origin_url(repo: &GitCloneRepo) -> String {
    let repo_ref = repo.as_repo_ref();
    format!(
        "https://github.com/{}/{}.git",
        repo_ref.owner, repo_ref.name
    )
}

fn warm_workspace(command: &VmWorkspaceInitCommand) -> Result<(), VmClientError> {
    match command.warm() {
        WorkspaceWarmMode::None => Ok(()),
        // For sources alone, Nix can use the session proxy.
        WorkspaceWarmMode::Sources => run_nix_flake_metadata(command, None),
        // If the daemon supplied a dedicated cache, use it for both the flake
        // inputs and the shell dependencies. Neither step may ask the proxy to
        // fetch missing paths upstream.
        WorkspaceWarmMode::DevShell => {
            let substituter_override = command.prewarm_substituter_url();
            run_nix_flake_metadata(command, substituter_override)?;
            prepare_nix_dev_shell(command, substituter_override)
        }
    }
}

/// Use `--option substituters <url>` to select a dedicated cache, or return no
/// arguments to keep the session default.
fn warm_substituter_override_args(substituter_override: Option<&str>) -> Vec<OsString> {
    substituter_override
        .map(|url| {
            nix_substituters_override_args(url)
                .into_iter()
                .map(OsString::from)
                .collect()
        })
        .unwrap_or_default()
}

fn run_nix_flake_metadata(
    command: &VmWorkspaceInitCommand,
    substituter_override: Option<&str>,
) -> Result<(), VmClientError> {
    let mut args = warm_substituter_override_args(substituter_override);
    args.extend([
        OsString::from("--option"),
        OsString::from("builders"),
        OsString::from(""),
        OsString::from("--option"),
        OsString::from("max-jobs"),
        OsString::from("0"),
        OsString::from("--option"),
        OsString::from("fallback"),
        OsString::from("false"),
        OsString::from("flake"),
        OsString::from("metadata"),
        OsString::from("--refresh"),
        OsString::from("--no-write-lock-file"),
    ]);
    run_nix_command(
        command.nix_program(),
        VmWorkspaceWarmStep::FlakeMetadata,
        args,
        command.destination(),
    )
}

fn prepare_nix_dev_shell(
    command: &VmWorkspaceInitCommand,
    substituter_override: Option<&str>,
) -> Result<(), VmClientError> {
    // `nix develop` also looks up nixpkgs#bashInteractive. The session proxy can
    // fetch it, but the dedicated cache only contains the prepared shell and its
    // dependencies. `print-dev-env` prepares that shell without requesting an
    // interactive shell.
    let mut args = warm_substituter_override_args(substituter_override);
    match substituter_override {
        Some(_) => {
            args.extend(
                nix_print_dev_env_command_args(DEFAULT_DEVSHELL_ATTR)
                    .into_iter()
                    .map(OsString::from),
            );
        }
        None => {
            args.extend(
                nix_develop_command_args(DEFAULT_DEVSHELL_ATTR)
                    .into_iter()
                    .map(OsString::from),
            );
            args.push(OsString::from("true"));
        }
    }
    run_nix_command(
        command.nix_program(),
        VmWorkspaceWarmStep::DevShell,
        args,
        command.destination(),
    )
}

fn run_nix_command(
    nix_program: &Path,
    step: VmWorkspaceWarmStep,
    args: Vec<OsString>,
    cwd: &Path,
) -> Result<(), VmClientError> {
    let mut command = Command::new(nix_program);
    command
        .args(args)
        .current_dir(cwd)
        .env_remove(VM_BROKER_URL_ENV)
        .env_remove(VM_BROKER_TOKEN_ENV);
    run_step(&mut command, Step::Warm(step), false).map(|_| ())
}

fn require_clean_workspace(git_program: &Path, destination: &Path) -> Result<(), VmClientError> {
    let output = run_git_command_output(
        git_program,
        VmGitCloneStep::Status,
        vec![
            OsString::from("-C"),
            destination.as_os_str().to_os_string(),
            OsString::from("status"),
            OsString::from("--porcelain=v1"),
        ],
        Path::new("/"),
    )?;
    let status = String::from_utf8_lossy(&output.stdout).trim().to_string();
    if status.is_empty() {
        Ok(())
    } else {
        Err(VmClientError::WorkspaceDirty { status })
    }
}

#[cfg(test)]
mod tests;
