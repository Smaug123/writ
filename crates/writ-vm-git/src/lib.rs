//! Messages that `writ-vm` and the broker exchange to clone a repository, prepare
//! a Nix environment or propose a Git push.
//!
//! Use [`VmGitCloneRequest`] to ask for a Git bundle. To send changes back, pair
//! [`VmGitPushMetadata`] with the bundle in a [`VmGitPushRequest`]. The broker
//! saves the proposal on the host. A [`VmGitPushStagedReceipt`] tells you what is
//! waiting for approval. The branch on GitHub hasn't changed yet.
//!
//! For example, suppose you cloned `main` at one commit and want to propose
//! another. Include the original commit so the reviewer knows which branch tip you
//! started from.
//!
//! ```
//! use writ_vm_git::{GitCloneRepo, GitObjectId, VmGitPushMetadata};
//!
//! let repo: GitCloneRepo = "octo/notes".parse().unwrap();
//! let original = "1".repeat(40).parse().unwrap();
//! let proposed: GitObjectId = "2".repeat(40).parse().unwrap();
//! let update = VmGitPushMetadata::new(
//!     repo.clone(), "main".parse().unwrap(), Some(original), proposed.clone(),
//! );
//! assert_eq!(update.branch().as_heads_ref(), "refs/heads/main");
//!
//! // For a new branch there is no previous tip.
//! let create = VmGitPushMetadata::new(
//!     repo, "topic".parse().unwrap(), None, proposed,
//! );
//! let metadata = serde_json::to_value(create).unwrap();
//! assert_eq!(metadata.get("expected_remote_head"), Some(&serde_json::Value::Null));
//! ```

use std::path::PathBuf;
use std::str::FromStr;

use serde::{Deserialize, Serialize};

use writ_core::byte_size::ByteSize;
use writ_core::core::{
    CapabilityRequest, GitHubAccess, GitHubRequest, RepoRef, RequestId, UnixMillis,
};

// Bump this when a change to routes, messages or authentication requires
// a new guest image. The route fingerprint test pins the version alongside
// the routes. Check BROKER_PROTOCOL_VERSION too if the broker VM must change.
/// The version of the HTTP API that this build of `writ-vm` expects. Compare it
/// with the broker's [`VmHttpContract::version`] before asking the broker to do
/// any work.
///
/// For example, upgrading `writd` can leave a guest image that still calls an old
/// endpoint. Use [`contract_mismatch_remedy`] to tell the operator which component
/// to update.
pub const VM_HTTP_CONTRACT_VERSION: u32 = 6;

/// Run this on the host to rebuild the image that contains `writ-vm`.
pub const GUEST_IMAGE_REBUILD_COMMAND: &str = "writ agent-vm build-image";

/// Run this on the host to rebuild the broker image when the broker runs in a VM.
pub const BROKER_IMAGE_REBUILD_COMMAND: &str = "writ agent-vm build-broker-image";

/// The part of `GET /v1/session` that the guest needs to check compatibility. You
/// can still read the version if a newer broker sends extra fields.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
pub struct VmHttpContract {
    /// The broker's value of [`VM_HTTP_CONTRACT_VERSION`].
    pub version: u32,
}

/// How the broker names its API in the reply to `GET /v1/session`.
pub const VM_HTTP_API_NAME: &str = "writ-vm-http";

/// Send [`VM_HTTP_CONTRACT_VERSION`] in this header on requests from `writ-vm`.
/// The broker can then reject an incompatible guest before acting on the request.
/// A matching version tells you nothing about the guest's identity.
pub const VM_HTTP_CONTRACT_HEADER: &str = "writ-contract-version";

/// The broker puts this header in every reply. While the broker is away, some other
/// program might be using its port, and `writ-vm` can tell the difference. The header
/// says nothing about the version, because the broker sends it before it has checked who
/// is asking.
pub const VM_HTTP_BROKER_HEADER: &str = "writ-broker";

/// The HTTP methods and paths that `writ-vm` calls directly. The broker requires a
/// matching version header for each one except `GET /v1/session`. A guest needs
/// that endpoint to find out which version the broker speaks.
///
/// Nix and the model clients make their own requests without this header. The
/// agent run paths below use a sample run ID.
pub const WRIT_VM_ORIGINATED_TARGETS: &[(&str, &str)] = &[
    // The guest tests exercise these paths with the same run ID. The broker
    // tests check that every route requiring a version appears here.
    ("GET", VM_SESSION_PATH),
    ("POST", VM_GIT_CLONE_PATH),
    ("POST", VM_GIT_PUSH_PATH),
    ("POST", VM_FLAKE_PROVISION_PATH),
    (
        "GET",
        "/v1/agent-runs/00000000-0000-0000-0000-000000000501/config",
    ),
    (
        "POST",
        "/v1/agent-runs/00000000-0000-0000-0000-000000000501/outcome",
    ),
    (
        "POST",
        "/v1/agent-runs/00000000-0000-0000-0000-000000000501/abandon",
    ),
];

/// What the guest sent in [`VM_HTTP_CONTRACT_HEADER`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum GuestContract {
    /// The single version number the guest supplied.
    Version(u32),
    /// The request had no version header.
    Absent,
    /// The guest sent multiple values or one that couldn't be read as a version.
    // Keep raw guest input out of replies and host logs.
    Malformed,
}

impl GuestContract {
    /// Pass every occurrence of the version header as raw bytes. Even two
    /// identical values give [`Self::Malformed`]. If you discard unreadable values
    /// first, a request with one valid and one unreadable header could appear
    /// valid.
    pub fn parse<'a>(values: impl IntoIterator<Item = &'a [u8]>) -> Self {
        let mut values = values.into_iter();
        let Some(first) = values.next() else {
            return Self::Absent;
        };
        if values.next().is_some() {
            return Self::Malformed;
        }
        match std::str::from_utf8(first).map(|value| value.trim().parse::<u32>()) {
            Ok(Ok(version)) => Self::Version(version),
            Ok(Err(_)) | Err(_) => Self::Malformed,
        }
    }
}

impl std::fmt::Display for GuestContract {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Version(version) => write!(f, "version {version}"),
            Self::Absent => f.write_str("no version (a guest older than this header)"),
            Self::Malformed => f.write_str("a malformed version"),
        }
    }
}

/// Explain how to fix a version mismatch. Call this only after detecting one.
///
/// For example, a guest on version 6 talking to a broker on version 5 needs an
/// updated broker. A missing or malformed header prompts a guest rebuild.
pub fn contract_mismatch_remedy(guest: GuestContract, broker: u32) -> String {
    let broker_is_older = match guest {
        GuestContract::Version(guest) => broker < guest,
        GuestContract::Absent | GuestContract::Malformed => false,
    };
    if broker_is_older {
        format!(
            "The broker is the older side: restart the `writd` daemon on the host from this \
             build (and, for `broker_placement = vm`, rebuild its image with `{BROKER_IMAGE_REBUILD_COMMAND}`).",
        )
    } else {
        format!(
            "The guest is the older side: rebuild its image with `{GUEST_IMAGE_REBUILD_COMMAND}`."
        )
    }
}

/// The broker routes Anthropic requests under this path. Both vendors serve
/// `/v1/models`, so the prefix tells the broker which one to ask.
pub const VM_ANTHROPIC_PROXY_PREFIX: &str = "/anthropic";
/// The broker routes OpenAI requests under this path.
pub const VM_OPENAI_PROXY_PREFIX: &str = "/openai";

/// The value to use for Claude Code's `ANTHROPIC_BASE_URL`. The client adds the
/// API version when it appends a path such as `/v1/messages`.
///
/// ```
/// use writ_vm_git::anthropic_proxy_base_url;
/// assert_eq!(anthropic_proxy_base_url("http://broker/"), "http://broker/anthropic");
/// ```
pub fn anthropic_proxy_base_url(broker_url: &str) -> String {
    join_broker_path(broker_url, VM_ANTHROPIC_PROXY_PREFIX)
}

/// The value to use for `model_providers.writ-broker.base_url` in Codex. It
/// includes `/v1` because Codex appends just `responses` or `models`.
///
/// ```
/// use writ_vm_git::openai_proxy_base_url;
/// assert_eq!(openai_proxy_base_url("http://broker"), "http://broker/openai/v1");
/// ```
pub fn openai_proxy_base_url(broker_url: &str) -> String {
    format!(
        "{}/v1",
        join_broker_path(broker_url, VM_OPENAI_PROXY_PREFIX)
    )
}

/// Append a path starting with `/`, allowing a trailing slash in the base URL.
fn join_broker_path(broker_url: &str, path: &str) -> String {
    format!("{}{}", broker_url.trim_end_matches('/'), path)
}

pub const VM_SESSION_PATH: &str = "/v1/session";
pub const VM_GIT_CLONE_PATH: &str = "/v1/git/clone";
pub const VM_GIT_PUSH_PATH: &str = "/v1/git/push";
pub const VM_FLAKE_PROVISION_PATH: &str = "/v1/nix/flake/provision";
pub const GIT_BUNDLE_CONTENT_TYPE: &str = "application/x-git-bundle";
pub const GIT_PUSH_BUNDLE_CONTENT_TYPE: &str = "application/vnd.writ.git-push-bundle";
pub const DEFAULT_WORKSPACE_ROOT: &str = "/workspace";
pub const DEFAULT_WORKSPACE_BRANCH: &str = "main";
pub const DEFAULT_DEVSHELL_ATTR: &str = ".#default";

/// Where the guest reads the broker's base URL from its environment.
pub const VM_BROKER_URL_ENV: &str = "WRIT_BROKER_URL";
/// Where the guest reads the bearer token for this broker session.
pub const VM_BROKER_TOKEN_ENV: &str = "WRIT_BROKER_TOKEN";
/// When set, use this cache as the only substituter while preparing the
/// development shell. The agent can use the session's usual cache afterwards.
pub const VM_NIX_PREWARM_URL_ENV: &str = "WRIT_NIX_PREWARM_URL";
const GIT_PUSH_METADATA_LENGTH_BYTES: usize = 8;
const GIT_OBJECT_ID_HEX_BYTES: usize = 40;

/// Some Nix setup hooks must build locally even when all their inputs are cached.
/// Allow one job at a time in the guest. Remote builders are disabled, and a
/// failed download from a cache still fails the command.
const GUEST_DEVSHELL_WARM_MAX_JOBS: &str = "1";

/// Arguments for running a command inside the flake's development shell. Pass a
/// shell such as `.#default` as `attr`. Append the program and its arguments after
/// the final `--command`. Nix leaves the lock file alone.
pub fn nix_develop_command_args(attr: &str) -> Vec<String> {
    vec![
        "--option".to_string(),
        "builders".to_string(),
        String::new(),
        "--option".to_string(),
        "max-jobs".to_string(),
        GUEST_DEVSHELL_WARM_MAX_JOBS.to_string(),
        "--option".to_string(),
        "fallback".to_string(),
        "false".to_string(),
        "develop".to_string(),
        "--no-write-lock-file".to_string(),
        attr.to_string(),
        "--command".to_string(),
    ]
}

/// Prepend these arguments to use just `substituter_url` for one Nix command. For
/// example, when preparing a shell from a signed cache, use the URL from
/// [`VM_NIX_PREWARM_URL_ENV`]. This leaves the agent's Nix configuration
/// unchanged.
pub fn nix_substituters_override_args(substituter_url: &str) -> Vec<String> {
    vec![
        "--option".to_string(),
        "substituters".to_string(),
        substituter_url.to_string(),
    ]
}

/// Arguments for preparing the development environment without starting a shell or
/// writing the lock file. Use these with [`nix_substituters_override_args`] when
/// the guest must use the cache prepared by the host.
pub fn nix_print_dev_env_command_args(attr: &str) -> Vec<String> {
    // Match the builder's print-dev-env invocation. Running nix develop here
    // can also request bashInteractive, which the signed cache may lack.
    vec![
        "--option".to_string(),
        "builders".to_string(),
        String::new(),
        "--option".to_string(),
        "max-jobs".to_string(),
        GUEST_DEVSHELL_WARM_MAX_JOBS.to_string(),
        "--option".to_string(),
        "fallback".to_string(),
        "false".to_string(),
        "print-dev-env".to_string(),
        "--no-write-lock-file".to_string(),
        attr.to_string(),
    ]
}

/// Ask the broker for a bundle containing one ref or all the repository's refs.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct VmGitCloneRequest {
    repo: GitCloneRepo,
    #[serde(rename = "ref", default, skip_serializing_if = "Option::is_none")]
    git_ref: Option<GitCloneRef>,
}

/// Ask the broker to prepare the inputs pinned in `flake.lock` at a specific
/// commit. Send the repository and commit ID. The broker reads the lock file from
/// its own mirror.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct VmFlakeProvisionRequest {
    repo: GitCloneRepo,
    rev: GitObjectId,
}

/// What the broker could prepare for this checkout. Both outcomes let the guest
/// continue setting up the workspace.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum VmFlakeProvisionResponse {
    /// The broker prepared the inputs. The counts describe the work it recorded
    /// for `request_id`.
    Provisioned {
        request_id: RequestId,
        input_count: u64,
        archived_path_count: u64,
        archived_bytes: u64,
    },
    /// The broker has no mirror for this commit. Continue without the cached
    /// inputs.
    MirrorNotCached,
}

/// Why the broker couldn't prepare the inputs. Use [`Self::error`] to decide what
/// to do and [`Self::message`] to explain it to the operator.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct VmFlakeProvisionErrorResponse {
    error: VmFlakeProvisionErrorCode,
    message: String,
}

/// Reasons the broker can reject a request to prepare flake inputs.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VmFlakeProvisionErrorCode {
    /// The request body was not a valid provision request.
    InvalidRequest,
    /// The session is not active (unknown or closed).
    Denied,
    /// The repository has no usable lock file, or an input is local, private or
    /// unpinned. The guest can still try preparing the shell itself.
    Unprovisionable,
    /// The broker failed to provision the inputs (a git, nix, or I/O failure
    /// on the host).
    ProvisionFailed,
}

impl VmFlakeProvisionRequest {
    pub fn new(repo: GitCloneRepo, rev: GitObjectId) -> Self {
        Self { repo, rev }
    }

    pub fn repo(&self) -> &GitCloneRepo {
        &self.repo
    }

    pub fn rev(&self) -> &GitObjectId {
        &self.rev
    }
}

impl VmFlakeProvisionErrorResponse {
    pub fn new(error: VmFlakeProvisionErrorCode, message: impl Into<String>) -> Self {
        Self {
            error,
            message: message.into(),
        }
    }

    pub fn error(&self) -> VmFlakeProvisionErrorCode {
        self.error
    }

    pub fn message(&self) -> &str {
        &self.message
    }
}

/// The repository, branch and commits proposed for a push.
///
/// Supply `expected_remote_head` even when creating a branch. In JSON, `null`
/// means the branch should be new. Omitting the field is an error. See the [crate
/// example](crate).
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VmGitPushMetadata {
    repo: GitCloneRepo,
    branch: GitBranchName,
    // Serde normally treats a missing Option as None. Only an explicit
    // null may request branch creation.
    #[serde(deserialize_with = "Option::deserialize")]
    expected_remote_head: Option<GitObjectId>,
    new_head: GitObjectId,
}

/// A proposed branch change and a nonempty Git bundle. Constructing a request
/// checks the bundle's length. The broker still has to verify its contents.
#[derive(Clone, Eq, PartialEq)]
pub struct VmGitPushRequest {
    metadata: VmGitPushMetadata,
    bundle: Vec<u8>,
}

/// A GitHub repository in `owner/name` form, such as `octo/notes`. Leave off the
/// URL and the `.git` suffix.
#[derive(Clone, Eq, Hash, PartialEq)]
pub struct GitCloneRepo(RepoRef);

writ_core::validated_string! {
    /// A ref to include in a clone, such as `refs/heads/main` or `refs/tags/v1`.
    /// Writ accepts ASCII names up to 255 bytes.
    pub struct GitCloneRef;
    error = GitCloneRefError;
    constructor = new;
    validate = validate_git_ref;
}

writ_core::validated_string! {
    /// The short name of a branch to update. For example, pass `topic/docs` and
    /// use [`Self::as_heads_ref`] to obtain `refs/heads/topic/docs`.
    pub struct GitBranchName;
    error = GitBranchNameError;
    constructor = new;
    validate = validate_git_branch_name;
}

writ_core::validated_string! {
    /// A Git object ID with exactly 40 hexadecimal digits. Uppercase and lowercase
    /// input produce the same lowercase ID.
    pub struct GitObjectId;
    error = GitObjectIdError;
    constructor = new;
    validate = validate_git_object_id;
    normalise = |raw: String| raw.to_ascii_lowercase();
}

/// Independent limits on the whole request body, its JSON metadata and its Git
/// bundle. The total includes the eight bytes that specify the metadata length.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct VmGitPushBodyLimits {
    max_body_bytes: ByteSize,
    max_metadata_bytes: ByteSize,
    max_bundle_bytes: ByteSize,
}

/// The broker's error code and explanation for a failed clone.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct VmGitCloneErrorResponse {
    error: VmGitCloneErrorCode,
    message: String,
}

/// The broker's error code and explanation when it couldn't stage a push.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct VmGitPushErrorResponse {
    error: VmGitPushErrorCode,
    message: String,
}

/// Confirmation that the host saved the proposed push for review. Use
/// [`Self::push_request_id`] to identify it during approval. [`Self::staged_at`]
/// records when the host saved it. Staging leaves the remote branch untouched.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VmGitPushStagedReceipt {
    repo: GitCloneRepo,
    branch: GitBranchName,
    // Require the same explicit field as VmGitPushMetadata.
    #[serde(deserialize_with = "Option::deserialize")]
    expected_remote_head: Option<GitObjectId>,
    new_head: GitObjectId,
    push_request_id: RequestId,
    staged_at: UnixMillis,
}

/// Which repository to check out in the guest and how much to prepare before
/// starting the agent.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct AgentVmWorkspaceBootstrap {
    pub repo: GitCloneRepo,
    /// The checkout directory in the guest. Leave this unset for
    /// [`default_workspace_destination`].
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub destination: Option<PathBuf>,
    #[serde(default)]
    pub warm: WorkspaceWarmMode,
}

/// How much Nix setup to do after cloning the workspace.
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WorkspaceWarmMode {
    /// Stop after cloning.
    None,
    /// Ask Nix to resolve the flake's inputs.
    Sources,
    /// Prepare the development shell. This is the default.
    #[default]
    DevShell,
}

impl WorkspaceWarmMode {
    /// Every mode, for tests that range over all of them.
    pub const ALL: [Self; 3] = [Self::None, Self::Sources, Self::DevShell];
}

/// The guest directory for this repository. For example, `octo/notes` becomes
/// `/workspace/notes`. Choose an explicit destination if two owners have
/// repositories with the same name.
pub fn default_workspace_destination(repo: &GitCloneRepo) -> PathBuf {
    PathBuf::from(DEFAULT_WORKSPACE_ROOT).join(&repo.as_repo_ref().name)
}

/// Which part of the clone request failed.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VmGitCloneErrorCode {
    InvalidRequest,
    Denied,
    CloneFailed,
}

/// Which part of staging the push failed.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VmGitPushErrorCode {
    InvalidRequest,
    Denied,
    ValidationFailed,
    PushFailed,
}

#[derive(Debug, thiserror::Error, Eq, PartialEq)]
pub enum GitCloneRepoError {
    #[error("expected 'owner/name', got '{0}'")]
    Malformed(String),
    #[error(
        "GitHub owner must be 1-39 ASCII letters, digits, or hyphens, and cannot start or end with hyphen: {0}"
    )]
    InvalidOwner(String),
    #[error(
        "GitHub repository name must be 1-100 ASCII letters, digits, dots, underscores, or hyphens: {0}"
    )]
    InvalidName(String),
}

#[derive(Debug, thiserror::Error, Eq, PartialEq)]
pub enum GitCloneRefError {
    #[error("Git ref must not be empty")]
    Empty,
    #[error("Git ref is too long; maximum is 255 bytes")]
    TooLong,
    #[error("Git ref must not start with '-'")]
    LeadingDash,
    #[error("Git ref must not start, end, or contain a double slash")]
    SlashPlacement,
    #[error("Git ref contains a forbidden sequence: {0}")]
    ForbiddenSequence(&'static str),
    #[error("Git ref contains a forbidden byte: {0:?}")]
    ForbiddenByte(char),
}

#[derive(Debug, thiserror::Error, Eq, PartialEq)]
pub enum GitBranchNameError {
    #[error("Git branch name must not be empty")]
    Empty,
    #[error("Git branch name is too long; maximum is 255 bytes")]
    TooLong,
    #[error("Git branch name must not be a full ref: {0}")]
    FullRef(String),
    #[error("Git branch name must not be HEAD")]
    Head,
    #[error("Git branch name must not start with '-'")]
    LeadingDash,
    #[error("Git branch name must not start, end, or contain a double slash")]
    SlashPlacement,
    #[error("Git branch name contains a forbidden sequence: {0}")]
    ForbiddenSequence(&'static str),
    #[error("Git branch name contains a forbidden byte: {0:?}")]
    ForbiddenByte(char),
}

#[derive(Debug, thiserror::Error, Eq, PartialEq)]
pub enum GitObjectIdError {
    #[error("Git object ID must be exactly 40 hexadecimal bytes, got {0}")]
    WrongLength(usize),
    #[error("Git object ID contains a non-hexadecimal byte: {0:?}")]
    NonHexByte(char),
}

#[derive(Debug, thiserror::Error, Eq, PartialEq)]
pub enum VmGitPushBodyLimitsError {
    #[error("maximum VM Git push body size must be greater than zero")]
    EmptyMaxBodyBytes,
    #[error("maximum VM Git push metadata size must be greater than zero")]
    EmptyMaxMetadataBytes,
    #[error("maximum VM Git push bundle size must be greater than zero")]
    EmptyMaxBundleBytes,
}

#[derive(Debug, thiserror::Error, Eq, PartialEq)]
pub enum VmGitPushRequestError {
    #[error("Git push bundle must not be empty")]
    EmptyBundle,
}

#[derive(Debug, thiserror::Error, Eq, PartialEq)]
pub enum VmGitPushBodyError {
    #[error("VM Git push body is too large: {bytes} bytes exceeds limit {max_body_bytes}")]
    BodyTooLarge {
        bytes: ByteSize,
        max_body_bytes: ByteSize,
    },
    #[error("VM Git push body is missing the 8-byte metadata length prefix")]
    MissingMetadataLength,
    #[error("VM Git push metadata length {metadata_bytes} exceeds body length {body_bytes}")]
    TruncatedMetadata {
        metadata_bytes: usize,
        body_bytes: usize,
    },
    #[error("VM Git push metadata is too large: {bytes} bytes exceeds limit {max_metadata_bytes}")]
    MetadataTooLarge {
        bytes: ByteSize,
        max_metadata_bytes: ByteSize,
    },
    #[error("VM Git push metadata length cannot fit in memory: {0}")]
    MetadataLengthOverflow(u64),
    #[error("invalid VM Git push metadata JSON: {0}")]
    InvalidMetadata(String),
    #[error("Git push bundle must not be empty")]
    EmptyBundle,
    #[error("Git push bundle is too large: {bytes} bytes exceeds limit {max_bundle_bytes}")]
    BundleTooLarge {
        bytes: ByteSize,
        max_bundle_bytes: ByteSize,
    },
}

impl VmGitCloneRequest {
    /// Pass `None` to include all refs. Pass `Some` with a ref such as
    /// `refs/heads/main` to request just that ref.
    pub fn new(repo: GitCloneRepo, git_ref: Option<GitCloneRef>) -> Self {
        Self { repo, git_ref }
    }

    pub fn repo(&self) -> &GitCloneRepo {
        &self.repo
    }

    pub fn git_ref(&self) -> Option<&GitCloneRef> {
        self.git_ref.as_ref()
    }
}

impl VmGitPushMetadata {
    /// Use `Some(current_tip)` for an update and `None` for a new branch.
    pub fn new(
        repo: GitCloneRepo,
        branch: GitBranchName,
        expected_remote_head: Option<GitObjectId>,
        new_head: GitObjectId,
    ) -> Self {
        Self {
            repo,
            branch,
            expected_remote_head,
            new_head,
        }
    }

    pub fn repo(&self) -> &GitCloneRepo {
        &self.repo
    }

    pub fn branch(&self) -> &GitBranchName {
        &self.branch
    }

    /// The current tip the guest expects, or `None` if it wants to create a
    /// branch.
    pub fn expected_remote_head(&self) -> Option<&GitObjectId> {
        self.expected_remote_head.as_ref()
    }

    /// The commit the guest proposes as the new branch tip.
    pub fn new_head(&self) -> &GitObjectId {
        &self.new_head
    }

    /// The GitHub contents permission the broker needs to write to this
    /// repository. The broker must still check whether the session can use it.
    pub fn authorization_request(&self) -> CapabilityRequest {
        CapabilityRequest::GitHub(GitHubRequest::Contents {
            access: GitHubAccess::Write,
            repo: self.repo.as_repo_ref().clone(),
        })
    }
}

impl VmGitPushRequest {
    /// Pair the proposal with its Git bundle. Returns
    /// [`VmGitPushRequestError::EmptyBundle`] if the byte vector is empty.
    pub fn new(
        metadata: VmGitPushMetadata,
        bundle: Vec<u8>,
    ) -> Result<Self, VmGitPushRequestError> {
        if bundle.is_empty() {
            return Err(VmGitPushRequestError::EmptyBundle);
        }
        Ok(Self { metadata, bundle })
    }

    pub fn metadata(&self) -> &VmGitPushMetadata {
        &self.metadata
    }

    pub fn bundle(&self) -> &[u8] {
        &self.bundle
    }

    pub fn into_parts(self) -> (VmGitPushMetadata, Vec<u8>) {
        (self.metadata, self.bundle)
    }
}

impl std::fmt::Debug for VmGitPushRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VmGitPushRequest")
            .field("metadata", &self.metadata)
            .field("bundle_bytes", &self.bundle.len())
            .finish()
    }
}

impl GitCloneRepo {
    pub fn new(repo: RepoRef) -> Result<Self, GitCloneRepoError> {
        validate_owner(&repo.owner)?;
        validate_repo_name(&repo.name)?;
        Ok(Self(repo))
    }

    pub fn as_repo_ref(&self) -> &RepoRef {
        &self.0
    }
}

impl std::fmt::Debug for GitCloneRepo {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_tuple("GitCloneRepo").field(&self.0).finish()
    }
}

impl std::fmt::Display for GitCloneRepo {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.0.fmt(f)
    }
}

impl FromStr for GitCloneRepo {
    type Err = GitCloneRepoError;

    fn from_str(raw: &str) -> Result<Self, Self::Err> {
        let repo: RepoRef = raw
            .parse()
            .map_err(|_| GitCloneRepoError::Malformed(raw.to_string()))?;
        Self::new(repo)
    }
}

impl Serialize for GitCloneRepo {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for GitCloneRepo {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        raw.parse().map_err(serde::de::Error::custom)
    }
}

impl GitBranchName {
    /// The full Git ref for this branch, including `refs/heads/`.
    pub fn as_heads_ref(&self) -> String {
        format!("refs/heads/{}", self.0)
    }
}

impl VmGitPushBodyLimits {
    /// Set the three byte limits. Each must be positive. A body can exceed the
    /// total limit even if each part fits its own limit.
    pub fn new(
        max_body_bytes: ByteSize,
        max_metadata_bytes: ByteSize,
        max_bundle_bytes: ByteSize,
    ) -> Result<Self, VmGitPushBodyLimitsError> {
        if max_body_bytes.is_zero() {
            return Err(VmGitPushBodyLimitsError::EmptyMaxBodyBytes);
        }
        if max_metadata_bytes.is_zero() {
            return Err(VmGitPushBodyLimitsError::EmptyMaxMetadataBytes);
        }
        if max_bundle_bytes.is_zero() {
            return Err(VmGitPushBodyLimitsError::EmptyMaxBundleBytes);
        }
        Ok(Self {
            max_body_bytes,
            max_metadata_bytes,
            max_bundle_bytes,
        })
    }

    pub fn max_body_bytes(&self) -> ByteSize {
        self.max_body_bytes
    }

    pub fn max_metadata_bytes(&self) -> ByteSize {
        self.max_metadata_bytes
    }

    pub fn max_bundle_bytes(&self) -> ByteSize {
        self.max_bundle_bytes
    }
}

impl VmGitCloneErrorResponse {
    pub fn new(error: VmGitCloneErrorCode, message: impl Into<String>) -> Self {
        Self {
            error,
            message: message.into(),
        }
    }

    pub fn error(&self) -> VmGitCloneErrorCode {
        self.error
    }

    pub fn message(&self) -> &str {
        &self.message
    }
}

impl VmGitPushErrorResponse {
    pub fn new(error: VmGitPushErrorCode, message: impl Into<String>) -> Self {
        Self {
            error,
            message: message.into(),
        }
    }

    pub fn error(&self) -> VmGitPushErrorCode {
        self.error
    }

    pub fn message(&self) -> &str {
        &self.message
    }
}

impl VmGitPushStagedReceipt {
    pub fn new(
        repo: GitCloneRepo,
        branch: GitBranchName,
        expected_remote_head: Option<GitObjectId>,
        new_head: GitObjectId,
        push_request_id: RequestId,
        staged_at: UnixMillis,
    ) -> Self {
        Self {
            repo,
            branch,
            expected_remote_head,
            new_head,
            push_request_id,
            staged_at,
        }
    }

    pub fn repo(&self) -> &GitCloneRepo {
        &self.repo
    }

    pub fn branch(&self) -> &GitBranchName {
        &self.branch
    }

    /// The current tip the guest expects, or `None` if it wants to create a
    /// branch.
    pub fn expected_remote_head(&self) -> Option<&GitObjectId> {
        self.expected_remote_head.as_ref()
    }

    /// The commit the guest proposes as the new branch tip.
    pub fn new_head(&self) -> &GitObjectId {
        &self.new_head
    }

    pub fn push_request_id(&self) -> RequestId {
        self.push_request_id
    }

    pub fn staged_at(&self) -> UnixMillis {
        self.staged_at
    }
}

/// Decode the body of a request to stage a push. Check the three size limits, the
/// JSON fields and the presence of a bundle. The caller must still check that the
/// Git objects support the proposed update.
///
/// See [`encode_vm_git_push_request_body`] for the byte layout.
pub fn parse_vm_git_push_request_body(
    body: &[u8],
    limits: VmGitPushBodyLimits,
) -> Result<VmGitPushRequest, VmGitPushBodyError> {
    if ByteSize::of(body.len()) > limits.max_body_bytes() {
        return Err(VmGitPushBodyError::BodyTooLarge {
            bytes: ByteSize::of(body.len()),
            max_body_bytes: limits.max_body_bytes(),
        });
    }
    if body.len() < GIT_PUSH_METADATA_LENGTH_BYTES {
        return Err(VmGitPushBodyError::MissingMetadataLength);
    }

    let metadata_len_bytes: [u8; GIT_PUSH_METADATA_LENGTH_BYTES] = body
        [..GIT_PUSH_METADATA_LENGTH_BYTES]
        .try_into()
        .expect("slice length checked above");
    let metadata_bytes_u64 = u64::from_be_bytes(metadata_len_bytes);
    let metadata_bytes = usize::try_from(metadata_bytes_u64)
        .map_err(|_| VmGitPushBodyError::MetadataLengthOverflow(metadata_bytes_u64))?;
    if ByteSize::of(metadata_bytes) > limits.max_metadata_bytes() {
        return Err(VmGitPushBodyError::MetadataTooLarge {
            bytes: ByteSize::of(metadata_bytes),
            max_metadata_bytes: limits.max_metadata_bytes(),
        });
    }

    let metadata_end = GIT_PUSH_METADATA_LENGTH_BYTES
        .checked_add(metadata_bytes)
        .ok_or(VmGitPushBodyError::MetadataLengthOverflow(
            metadata_bytes_u64,
        ))?;
    if metadata_end > body.len() {
        return Err(VmGitPushBodyError::TruncatedMetadata {
            metadata_bytes,
            body_bytes: body.len(),
        });
    }

    let metadata = serde_json::from_slice::<VmGitPushMetadata>(
        &body[GIT_PUSH_METADATA_LENGTH_BYTES..metadata_end],
    )
    .map_err(|err| VmGitPushBodyError::InvalidMetadata(err.to_string()))?;
    let bundle = body[metadata_end..].to_vec();
    if ByteSize::of(bundle.len()) > limits.max_bundle_bytes() {
        return Err(VmGitPushBodyError::BundleTooLarge {
            bytes: ByteSize::of(bundle.len()),
            max_bundle_bytes: limits.max_bundle_bytes(),
        });
    }
    VmGitPushRequest::new(metadata, bundle).map_err(|err| match err {
        VmGitPushRequestError::EmptyBundle => VmGitPushBodyError::EmptyBundle,
    })
}

/// Write the length of the JSON metadata as an eight-byte big-endian integer,
/// followed by the JSON and the raw Git bundle. The receiver applies its own
/// [`VmGitPushBodyLimits`].
pub fn encode_vm_git_push_request_body(
    request: &VmGitPushRequest,
) -> Result<Vec<u8>, serde_json::Error> {
    let metadata = serde_json::to_vec(request.metadata())?;
    let mut body = Vec::with_capacity(
        GIT_PUSH_METADATA_LENGTH_BYTES + metadata.len() + request.bundle().len(),
    );
    body.extend_from_slice(&(metadata.len() as u64).to_be_bytes());
    body.extend_from_slice(&metadata);
    body.extend_from_slice(request.bundle());
    Ok(body)
}

fn validate_owner(owner: &str) -> Result<(), GitCloneRepoError> {
    if owner.is_empty()
        || owner.len() > 39
        || owner.starts_with('-')
        || owner.ends_with('-')
        || !owner
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
    {
        return Err(GitCloneRepoError::InvalidOwner(owner.to_string()));
    }
    Ok(())
}

fn validate_repo_name(name: &str) -> Result<(), GitCloneRepoError> {
    if name.is_empty()
        || name.len() > 100
        || matches!(name, "." | "..")
        || name.ends_with(".git")
        || !name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
    {
        return Err(GitCloneRepoError::InvalidName(name.to_string()));
    }
    Ok(())
}

fn validate_git_ref(raw: &str) -> Result<(), GitCloneRefError> {
    if raw.is_empty() {
        return Err(GitCloneRefError::Empty);
    }
    if raw.len() > 255 {
        return Err(GitCloneRefError::TooLong);
    }
    if raw.starts_with('-') {
        return Err(GitCloneRefError::LeadingDash);
    }
    if raw.starts_with('/') || raw.ends_with('/') || raw.contains("//") {
        return Err(GitCloneRefError::SlashPlacement);
    }
    if raw.ends_with('.') {
        return Err(GitCloneRefError::ForbiddenSequence("."));
    }
    if raw == "@" {
        return Err(GitCloneRefError::ForbiddenSequence("@"));
    }
    for sequence in ["..", "@{"] {
        if raw.contains(sequence) {
            return Err(GitCloneRefError::ForbiddenSequence(sequence));
        }
    }
    for ch in raw.chars() {
        if ch.is_ascii_control()
            || ch.is_ascii_whitespace()
            || matches!(ch, '~' | '^' | ':' | '?' | '*' | '[' | '\\')
        {
            return Err(GitCloneRefError::ForbiddenByte(ch));
        }
        if !ch.is_ascii() {
            return Err(GitCloneRefError::ForbiddenByte(ch));
        }
    }
    for component in raw.split('/') {
        if component.starts_with('.') {
            return Err(GitCloneRefError::ForbiddenSequence("."));
        }
        if component.ends_with(".lock") {
            return Err(GitCloneRefError::ForbiddenSequence(".lock"));
        }
    }
    Ok(())
}

fn validate_git_branch_name(raw: &str) -> Result<(), GitBranchNameError> {
    if raw.is_empty() {
        return Err(GitBranchNameError::Empty);
    }
    if raw.len() > 255 {
        return Err(GitBranchNameError::TooLong);
    }
    if raw == "HEAD" {
        return Err(GitBranchNameError::Head);
    }
    if raw.starts_with("refs/") {
        return Err(GitBranchNameError::FullRef(raw.to_string()));
    }
    if raw.starts_with('-') {
        return Err(GitBranchNameError::LeadingDash);
    }
    if raw.starts_with('/') || raw.ends_with('/') || raw.contains("//") {
        return Err(GitBranchNameError::SlashPlacement);
    }
    if raw.ends_with('.') {
        return Err(GitBranchNameError::ForbiddenSequence("."));
    }
    if raw == "@" {
        return Err(GitBranchNameError::ForbiddenSequence("@"));
    }
    for sequence in ["..", "@{"] {
        if raw.contains(sequence) {
            return Err(GitBranchNameError::ForbiddenSequence(sequence));
        }
    }
    for ch in raw.chars() {
        if ch.is_ascii_control()
            || ch.is_ascii_whitespace()
            || matches!(ch, '~' | '^' | ':' | '?' | '*' | '[' | '\\')
        {
            return Err(GitBranchNameError::ForbiddenByte(ch));
        }
        if !ch.is_ascii() {
            return Err(GitBranchNameError::ForbiddenByte(ch));
        }
    }
    for component in raw.split('/') {
        if component.starts_with('.') || component.ends_with('.') {
            return Err(GitBranchNameError::ForbiddenSequence("."));
        }
        if component.ends_with(".lock") {
            return Err(GitBranchNameError::ForbiddenSequence(".lock"));
        }
    }
    Ok(())
}

fn validate_git_object_id(raw: &str) -> Result<(), GitObjectIdError> {
    if raw.len() != GIT_OBJECT_ID_HEX_BYTES {
        return Err(GitObjectIdError::WrongLength(raw.len()));
    }
    for ch in raw.chars() {
        if !ch.is_ascii_hexdigit() {
            return Err(GitObjectIdError::NonHexByte(ch));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests;
