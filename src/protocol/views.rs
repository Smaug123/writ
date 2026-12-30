//! Details that accompany VM listings, push reviews and signed agent results on the
//! host socket.

use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::agent_run::AgentRunId;
use crate::agent_vm_lifecycle::{AgentVmSessionStateStatus, NetworkHealth};
use crate::audit::GitPushOutcomeResult;
use crate::core::{CapabilitySet, RequestId, SessionId, Sha256Hex, SshKeyFingerprint, UnixMillis};
use crate::vm_git::{GitBranchName, GitCloneRepo, GitObjectId, VmGitPushStagedReceipt};

/// A persisted daemon-managed agent VM session as reported by
/// [`super::ServerMessage::AgentVmSessions`].
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct AgentVmSessionInfo {
    pub session_id: SessionId,
    pub status: AgentVmSessionStateStatus,
    pub subnet_index: u16,
    pub vm_name: String,
    pub network_name: String,
    pub broker_urls: Vec<String>,
    /// Whether the daemon has a live runtime for this saved session.
    pub runtime_attached: bool,
    /// Whether the host sees a working connection to the broker. A detached session
    /// or a message without this field reports `Unknown`.
    #[serde(default = "NetworkHealth::unknown")]
    pub network_health: NetworkHealth,
}

/// The branch and commits involved in a push awaiting review. Request
/// [`super::ClientMessage::ShowStagedPush`] for its bundle size and audit history.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct StagedPushSummary {
    pub push_request_id: RequestId,
    pub repo: GitCloneRepo,
    pub branch: GitBranchName,
    /// Commit the agent expected to find on the remote branch. `None` means it
    /// expected to create the branch.
    pub expected_remote_head: Option<GitObjectId>,
    /// The agent's proposed branch tip, before the GitHub App replays the commits.
    pub new_head: GitObjectId,
    pub staged_at: UnixMillis,
}

impl StagedPushSummary {
    /// Build a listing entry from a staging receipt without reading the bundle.
    pub fn from_receipt(receipt: &VmGitPushStagedReceipt) -> Self {
        Self {
            push_request_id: receipt.push_request_id(),
            repo: receipt.repo().clone(),
            branch: receipt.branch().clone(),
            expected_remote_head: receipt.expected_remote_head().cloned(),
            new_head: receipt.new_head().clone(),
            staged_at: receipt.staged_at(),
        }
    }
}

/// What the audit log records about the initial staging request.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct StagedPushAuditView {
    pub session_id: SessionId,
    pub received_at: UnixMillis,
    /// `None` if the broker recorded a request without its outcome. For example, it
    /// might have crashed just after saving the staged files.
    pub result: Option<GitPushOutcomeResult>,
}

/// The staging receipt, bundle size and audit details for one push.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct StagedPushDetail {
    pub summary: StagedPushSummary,
    pub bundle_bytes: u64,
    pub audit: StagedPushAuditView,
}

/// Maximum UTF-8 byte length of an operator's [`RejectionReason`].
pub const MAX_REJECTION_REASON_BYTES: usize = 4096;

/// Why the broker cannot record the supplied reason.
#[derive(Clone, Debug, Eq, PartialEq, thiserror::Error)]
pub enum RejectionReasonError {
    #[error("rejection reason must not be empty")]
    Empty,
    #[error("rejection reason is {byte_len} bytes, exceeding the {max_bytes}-byte limit")]
    TooLong { byte_len: usize, max_bytes: usize },
}

/// An operator's explanation for rejecting a push. The broker copies the text into
/// the audit log verbatim.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RejectionReason(String);

impl RejectionReason {
    /// Require a nonempty reason of at most [`MAX_REJECTION_REASON_BYTES`] bytes.
    pub fn try_new(reason: impl Into<String>) -> Result<Self, RejectionReasonError> {
        let reason = reason.into();
        if reason.is_empty() {
            return Err(RejectionReasonError::Empty);
        }
        if reason.len() > MAX_REJECTION_REASON_BYTES {
            return Err(RejectionReasonError::TooLong {
                byte_len: reason.len(),
                max_bytes: MAX_REJECTION_REASON_BYTES,
            });
        }
        Ok(Self(reason))
    }

    /// The operator's original text, without trimming.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl Serialize for RejectionReason {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for RejectionReason {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        Self::try_new(raw).map_err(serde::de::Error::custom)
    }
}

/// What Writ signs after [`super::ClientMessage::RunAgent`] finishes. Use
/// [`Self::canonical_bytes`] to reproduce the bytes covered by the detached
/// signature in [`super::ServerMessage::RunAgentCompleted`].
///
/// Compare the prompt and output digests with the actual inputs and output
/// envelope. For example, a valid signature on one run cannot confirm that someone
/// supplied you with the right prompt for it.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
// An unrecognised field would disappear when rebuilding the signed bytes. Reject it
// during decoding.
#[serde(deny_unknown_fields)]
pub struct SignedRunMetadata {
    pub run_id: AgentRunId,
    /// Session under which this agent ran. Use it to find the corresponding audit
    /// record.
    pub session_id: SessionId,
    /// Digest of the prompt delivered to the agent.
    pub prompt_sha256: Sha256Hex,
    /// Digest of the encoded stdout, stderr and their truncation offsets. The
    /// signed metadata contains this digest.
    pub output_envelope_sha256: Sha256Hex,
    /// Every capability supplied for the run, in order.
    pub capabilities: Vec<CapabilitySet>,
    pub exit_code: i32,
    pub completed_at: UnixMillis,
    /// Fingerprint used to select a trusted verification key.
    pub signing_key_fingerprint: SshKeyFingerprint,
}

impl SignedRunMetadata {
    /// Return the exact bytes covered by the signature. A verifier in another
    /// language must emit compact UTF-8 JSON with keys in declaration order,
    /// integer numbers, JSON-escaped strings and the original capability order. The
    /// eight keys are `run_id`, `session_id`, `prompt_sha256`,
    /// `output_envelope_sha256`, `capabilities`, `exit_code`, `completed_at` and
    /// `signing_key_fingerprint`.
    pub fn canonical_bytes(&self) -> Vec<u8> {
        serde_json::to_vec(self)
            .expect("SignedRunMetadata serialises to JSON without IO; cannot fail")
    }
}

/// What the operator found when checking whether GitHub applied an uncertain branch
/// update. The JSON field `kind` selects the outcome.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum ReconcileOutcome {
    /// GitHub applied the update. Supply the observed branch tip and the reason to
    /// record with the approval.
    Applied {
        new_app_tip: GitObjectId,
        reason: String,
    },
    /// GitHub left the branch unchanged. Explain the finding so the broker can
    /// clear the attempt for rejection or retry.
    NotApplied { detail: String },
}
