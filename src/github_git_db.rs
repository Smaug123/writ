//! Recreate the objects in a staged push through GitHub’s Git Database API.
//!
//! Build one [`GitDataHttp`] when the broker starts. For each approval, give
//! [`GitDataClient::new`] this transport and a fresh installation token. The
//! client can create blobs, trees and commits without changing any branch.
//!
//! To publish a commit, check the current branch tip and call
//! [`GitDataClient::update_ref`]. The update must be a fast-forward. A signed
//! commit is eligible for publication only after GitHub confirms its signature.

use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;

use crate::core::RepoRef;
use crate::vm_git::{GitBranchName, GitObjectId};

/// The `GitDataClient` request methods (blob/tree/commit creation, ref
/// read/update) live here; the struct and its supporting types stay in this
/// module. Split out to keep `github_git_db.rs` readable.
mod client;

/// Time limits for connections, branch requests and object uploads. A branch
/// lookup has a small response, while an upload can include an entire file
/// encoded in Base64. The longer upload budget allows for slow links while still
/// limiting how long approval can wait.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct GitDataTimeouts {
    connect: Duration,
    small_call: Duration,
    total: Duration,
}

/// TCP/TLS handshake ceiling. Matches [`crate::github`]'s minter client.
const GIT_DATA_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// Wall-clock ceiling for a metadata request. Above this GitHub is
/// either degraded or the network has failed.
const GIT_DATA_SMALL_CALL_TIMEOUT: Duration = Duration::from_secs(30);
/// Whole-request ceiling. Deliberately much larger than `small_call`:
/// a single blob create can carry up to the staging repo's per-object
/// ceiling (256 MiB, base64-expanded), and a slow uplink must be able
/// to finish. It exists to bound the pathological case, not the slow
/// one.
const GIT_DATA_TOTAL_TIMEOUT: Duration = Duration::from_secs(300);

impl GitDataTimeouts {
    /// Allow 10 seconds to connect, 30 seconds for a branch request and five
    /// minutes for a full upload.
    pub const fn production() -> Self {
        Self {
            connect: GIT_DATA_CONNECT_TIMEOUT,
            small_call: GIT_DATA_SMALL_CALL_TIMEOUT,
            total: GIT_DATA_TOTAL_TIMEOUT,
        }
    }

    /// Choose positive limits. `total` must be at least as long as `small_call`.
    /// The connection limit applies to both types of request.
    pub const fn new(connect: Duration, small_call: Duration, total: Duration) -> Self {
        Self {
            connect,
            small_call,
            total,
        }
    }
}

/// Shared HTTP connection pool and timeouts for GitHub requests. Create one per
/// broker and give it to each [`GitDataClient`]. Installation tokens belong to
/// the clients, so a new approval can reuse the pool with a fresh token.
#[derive(Clone, Debug)]
pub struct GitDataHttp {
    http: reqwest::Client,
    /// Carried alongside the client because it is applied per-request
    /// rather than at build time; see [`GitDataTimeouts`].
    small_call: Duration,
}

#[cfg(test)]
thread_local! {
    /// Count transports built on this thread so parallel tests cannot affect the
    /// measurement.
    static TRANSPORTS_BUILT: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// How many [`GitDataHttp`]s the calling thread has built. Only meaningful
/// as a difference measured across the operation under test.
#[cfg(test)]
pub(crate) fn transports_built_on_this_thread() -> usize {
    TRANSPORTS_BUILT.with(std::cell::Cell::get)
}

impl GitDataHttp {
    /// Build a transport with the supplied limits. Reuse it across approvals to
    /// avoid repeatedly loading the system TLS roots.
    pub fn new(timeouts: GitDataTimeouts) -> Self {
        #[cfg(test)]
        TRANSPORTS_BUILT.with(|built| built.set(built.get() + 1));
        debug_assert!(
            !timeouts.connect.is_zero()
                && !timeouts.small_call.is_zero()
                && !timeouts.total.is_zero(),
            "a zero timeout fails every request immediately",
        );
        debug_assert!(
            timeouts.total >= timeouts.small_call,
            "a total timeout below the small-call bound makes `small_call` meaningless",
        );
        // A client-wide read timeout would also run while an upload waits for
        // response headers. Apply the shorter limit only to branch requests.
        let http = reqwest::Client::builder()
            .connect_timeout(timeouts.connect)
            .timeout(timeouts.total)
            .build()
            .expect("reqwest client constructs with timeouts set");
        Self {
            http,
            small_call: timeouts.small_call,
        }
    }

    /// Build a shared transport with [`GitDataTimeouts::production`].
    pub fn production() -> Self {
        Self::new(GitDataTimeouts::production())
    }
}

pub(crate) const ACCEPT_HEADER: &str = "application/vnd.github+json";
pub(crate) const API_VERSION_HEADER: &str = "2022-11-28";
/// GitHub's REST API rejects requests without a `User-Agent`. We set
/// it per-request rather than via `reqwest::ClientBuilder::user_agent`
/// so a caller that passes in a default-constructed `reqwest::Client`
/// still produces a working request — this is a protocol requirement,
/// not a client preference.
const USER_AGENT_HEADER: &str = "writ/0.1";

/// A GitHub client authenticated for one installation. Create a new client for
/// each approval using the broker’s shared [`GitDataHttp`].
pub struct GitDataClient {
    http: reqwest::Client,
    /// Per-request override applied to the fixed-size control calls
    /// (see [`GitDataTimeouts`]); the object uploads (`create_blob`,
    /// `create_tree`, `create_commit`) deliberately run without it,
    /// under the client-level `total` ceiling only.
    small_call: Duration,
    api_base: String,
    token: String,
}

impl std::fmt::Debug for GitDataClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GitDataClient")
            .field("api_base", &self.api_base)
            .field("token", &"<redacted>")
            .finish()
    }
}

/// Why a GitHub Git Database operation failed.
#[derive(Debug, thiserror::Error)]
pub enum GitDataError {
    /// The repository has more branches than writ can handle.
    #[error("the repository has more than {max} branches")]
    TooManyBranches { max: usize },
    /// Branches were created, moved or deleted each time we tried to list them.
    #[error("the repository's branches kept changing while writ was listing them; try again")]
    BranchesKeepChanging,
    #[error("GitHub Git Data request failed: {0}")]
    Http(#[from] reqwest::Error),
    #[error("GitHub Git Data API returned {status}: {body}")]
    ApiError {
        status: reqwest::StatusCode,
        body: String,
    },
    /// `GET /repos/{o}/{r}/git/ref/heads/{branch}` returned an
    /// object whose `type` is not `commit`. Branches in GitHub
    /// always point at commits; a non-commit object indicates either
    /// a misuse (caller passed a tag ref to a branch API) or a
    /// server-side anomaly. Either way the SHA can't be plugged into
    /// the per-commit walker's parent slot.
    #[error("ref {ref_name} resolved to object type {object_type:?} (expected 'commit')")]
    UnexpectedRefObjectType {
        ref_name: String,
        object_type: String,
    },
    /// GitHub created the signed commit but reported that verification failed. Do
    /// not publish this commit.
    #[error(
        "GitHub created signed commit {sha} but reported it as unverified (reason: {}); \
         refusing to publish an unverified commit",
        .reason.as_deref().unwrap_or("none given")
    )]
    UnverifiedSignedCommit {
        sha: GitObjectId,
        /// GitHub's own word for why, when it gave one. `None` means
        /// it reported the signature unverified without saying why.
        reason: Option<String>,
    },
    /// GitHub created the signed commit without reporting a verification result.
    /// The caller cannot treat it as verified.
    #[error(
        "GitHub's response for signed commit {sha} carried no `verification` object, so the \
         Verified guarantee cannot be confirmed; refusing to publish"
    )]
    MissingVerification { sha: GitObjectId },
}

/// One direct entry in a Git tree to create on GitHub.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TreeEntry {
    /// The entry’s name relative to this tree.
    pub path: String,
    /// The file mode and type of object referenced.
    pub kind: TreeEntryKind,
    /// The GitHub ID of the referenced object.
    pub sha: GitObjectId,
}

/// A Git tree entry’s kind determines both the mode and object type sent to
/// GitHub.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TreeEntryKind {
    /// Regular file: mode `100644`, type `blob`.
    Blob,
    /// Executable file: mode `100755`, type `blob`.
    Executable,
    /// Symbolic link: mode `120000`, type `blob`. The referenced
    /// blob's content is the link target.
    Symlink,
    /// Subtree: mode `040000`, type `tree`.
    Subtree,
    /// Submodule pointer: mode `160000`, type `commit`. The SHA
    /// names a commit in another repository.
    Submodule,
}

impl TreeEntryKind {
    /// Every kind, for tests that range over all of them.
    pub const ALL: [Self; 5] = [
        Self::Blob,
        Self::Executable,
        Self::Symlink,
        Self::Subtree,
        Self::Submodule,
    ];

    const fn mode(self) -> &'static str {
        match self {
            Self::Blob => "100644",
            Self::Executable => "100755",
            Self::Symlink => "120000",
            Self::Subtree => "040000",
            Self::Submodule => "160000",
        }
    }

    const fn object_type(self) -> &'static str {
        match self {
            Self::Blob | Self::Executable | Self::Symlink => "blob",
            Self::Subtree => "tree",
            Self::Submodule => "commit",
        }
    }
}

/// The name, email and date recorded for a Git author or committer.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CommitIdentity {
    name: String,
    email: String,
    /// RFC 3339 timestamp rounded towards the start of the second, preserving the
    /// original UTC offset.
    date_rfc3339: String,
}

/// Why the broker cannot represent the author's or committer's identity.
#[derive(Debug, thiserror::Error)]
pub enum CommitIdentityError {
    /// The date cannot be written as RFC 3339, for example because the UTC offset
    /// includes a fraction of a minute.
    #[error("commit identity date cannot be formatted as RFC 3339: {0}")]
    Rfc3339Format(#[from] time::error::Format),
}

impl CommitIdentity {
    /// Format the date for GitHub with its original UTC offset and whole-second
    /// precision. Return an error if RFC 3339 cannot represent it.
    pub fn new(
        name: impl Into<String>,
        email: impl Into<String>,
        date: time::OffsetDateTime,
    ) -> Result<Self, CommitIdentityError> {
        let date = date
            .replace_nanosecond(0)
            .expect("zero is always a valid nanosecond for OffsetDateTime");
        let date_rfc3339 = date.format(&time::format_description::well_known::Rfc3339)?;
        Ok(Self {
            name: name.into(),
            email: email.into(),
            date_rfc3339,
        })
    }

    /// The author’s or committer’s name.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// The email address recorded in the commit.
    pub fn email(&self) -> &str {
        &self.email
    }

    /// The RFC 3339 timestamp with its original offset and no fractional seconds.
    pub fn date_rfc3339(&self) -> &str {
        &self.date_rfc3339
    }
}

/// Contents of a commit to create with [`GitDataClient::create_commit`]. Prepare
/// the final message and identities before signing. A signature must cover
/// exactly the commit that GitHub builds from these fields.
#[derive(Clone, Debug)]
pub struct CommitRequest<'a> {
    /// Root tree of the new commit.
    pub tree: &'a GitObjectId,
    /// Parents in commit order. Use an empty slice for a root commit.
    pub parents: &'a [GitObjectId],
    /// Complete message, including any trailers.
    pub message: &'a str,
    /// Who wrote the change and when.
    pub author: &'a CommitIdentity,
    /// Who created this commit and when.
    pub committer: &'a CommitIdentity,
    /// Detached signature over the canonical commit, if supplied.
    pub signature: Option<&'a str>,
}

/// Percent-encode a ref-path segment for inclusion in a URL.
///
/// Preserves the unreserved set (RFC 3986 §2.3: ALPHA / DIGIT /
/// `-` / `.` / `_` / `~`) and `/` (so the caller can pass a
/// hierarchical ref like `feature/foo` as a single string), and
/// percent-encodes every other byte. Operates on the byte
/// representation so UTF-8 multi-byte sequences are encoded one
/// byte at a time, which is how RFC 3986 specifies the transform
/// for non-ASCII octets.
///
/// Git's branch-naming rules permit several URL-reserved bytes
/// (`#`, `%`, `(`, `)`, `+`, `=`, etc.); without encoding, a name
/// like `release#1` would silently turn into `release` plus a
/// fragment, and `100%` would either be rejected as a malformed
/// escape or turn into mojibake.
fn percent_encode_ref_segment(input: &str) -> String {
    use std::fmt::Write as _;
    let mut out = String::with_capacity(input.len());
    for byte in input.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' | b'/' => {
                out.push(byte as char);
            }
            _ => {
                write!(out, "%{byte:02X}").expect("write into String never fails");
            }
        }
    }
    out
}

fn identity_wire(identity: &CommitIdentity) -> CommitIdentityWire<'_> {
    CommitIdentityWire {
        name: &identity.name,
        email: &identity.email,
        date: &identity.date_rfc3339,
    }
}

/// How many times to list the branches before giving up, if they keep changing.
const MAX_BRANCH_LISTINGS: usize = 5;

/// The largest page that GitHub allows.
const BRANCHES_PER_PAGE: usize = 100;

/// The most branches that [`GitDataClient::list_branch_heads`] will list.
///
/// Approve passes each branch tip to `git fetch` as an argument of about 105
/// bytes. macOS limits the arguments to 1 MiB in total, and this many fit.
pub const MAX_LISTED_BRANCHES: usize = 9_000;

/// Where a branch is on GitHub, or that it doesn't exist.
///
/// Compare the state that an operator approved with the current one to find out
/// whether anything has changed. This works for new branches too, where the
/// expected state is [`Self::Absent`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum BranchState {
    At(GitObjectId),
    Absent,
}

impl std::fmt::Display for BranchState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::At(head) => write!(f, "at {head}"),
            Self::Absent => f.write_str("absent"),
        }
    }
}

#[derive(serde::Serialize)]
struct BlobCreateBody {
    content: String,
    encoding: &'static str,
}

#[derive(serde::Deserialize)]
struct BlobCreateResponse {
    sha: GitObjectId,
}

#[derive(serde::Serialize)]
struct TreeCreateBody<'a> {
    tree: Vec<TreeEntryWire<'a>>,
}

#[derive(serde::Serialize)]
struct TreeEntryWire<'a> {
    path: &'a str,
    mode: &'static str,
    #[serde(rename = "type")]
    object_type: &'static str,
    sha: &'a GitObjectId,
}

#[derive(serde::Deserialize)]
struct TreeCreateResponse {
    sha: GitObjectId,
}

#[derive(serde::Serialize)]
struct CommitCreateBody<'a> {
    message: &'a str,
    tree: &'a GitObjectId,
    parents: &'a [GitObjectId],
    author: CommitIdentityWire<'a>,
    committer: CommitIdentityWire<'a>,
    #[serde(skip_serializing_if = "Option::is_none")]
    signature: Option<&'a str>,
}

#[derive(serde::Serialize)]
struct CommitIdentityWire<'a> {
    name: &'a str,
    email: &'a str,
    date: &'a str,
}

/// `POST /repos/{o}/{r}/git/commits` response. `verification` is
/// GitHub's verdict on the `signature` we sent: the API creates the
/// commit either way and reports the outcome here, so a 2xx status
/// alone does not mean the signature verified.
///
/// The field is `Option` because a response that omits it is a
/// distinguishable failure mode we want to report as such, not a
/// deserialisation error — see [`GitDataError::MissingVerification`].
#[derive(serde::Deserialize)]
struct CommitCreateResponse {
    sha: GitObjectId,
    #[serde(default)]
    verification: Option<CommitVerification>,
}

/// The subset of GitHub's `verification` block we act on. `reason` is
/// the machine-readable string (`valid`, `unsigned`, `unknown_key`,
/// `bad_email`, …) that tells an operator *why* a signature failed to
/// verify; it is `Option` because only `verified` is load-bearing.
#[derive(serde::Deserialize)]
struct CommitVerification {
    verified: bool,
    #[serde(default)]
    reason: Option<String>,
}

/// `PATCH /repos/{owner}/{repo}/git/refs/heads/{branch}` body. The
/// `force` field is always serialised (rather than relying on
/// GitHub's documented `force=false` default) so the wire trace is
/// self-describing: an operator inspecting a captured request sees
/// the intent explicitly rather than having to know the default.
#[derive(serde::Serialize)]
struct UpdateRefBody<'a> {
    sha: &'a GitObjectId,
    force: bool,
}

/// The body of `POST /repos/{owner}/{repo}/git/refs`. It contains the full ref
/// name, without percent-encoding.
#[derive(serde::Serialize)]
struct CreateRefBody<'a> {
    #[serde(rename = "ref")]
    ref_name: &'a str,
    sha: &'a GitObjectId,
}

/// One entry in the response from `GET /repos/{owner}/{repo}/branches`.
#[derive(serde::Deserialize)]
struct GetRepoResponse {
    default_branch: String,
}

#[derive(serde::Deserialize)]
struct ListedBranch {
    name: String,
    commit: ListedBranchCommit,
}

#[derive(serde::Deserialize)]
struct ListedBranchCommit {
    sha: GitObjectId,
}

/// `GET /repos/{owner}/{repo}/git/ref/{ref}` response. The wire
/// shape names the inner object via the JSON key `object`, with the
/// JSON key `type` distinguishing commit / tag / etc. — `object_type`
/// is the Rust field name (Rust forbids `type` as an identifier here)
/// and serde renames it on deserialise.
#[derive(serde::Deserialize)]
struct GetRefResponse {
    object: GetRefObject,
}

#[derive(serde::Deserialize)]
struct GetRefObject {
    sha: GitObjectId,
    #[serde(rename = "type")]
    object_type: String,
}

#[cfg(test)]
mod tests;
