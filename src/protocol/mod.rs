//! Talk to `writd` over its host Unix socket. Send one [`ClientMessage`] as a line
//! of JSON and read one [`ServerMessage`] in reply. [`framing`] handles the line
//! endings and read limit.
//!
//! On every connection, send [`ClientMessage::Hello`] first and wait for
//! [`ServerMessage::HelloAccepted`] before sending any other request. An older
//! daemon may reject `Hello` and keep reading. If you already sent a second line,
//! it could act on a request whose reply your client cannot understand.

use serde::{Deserialize, Serialize};

use crate::agent_run::{AgentPrompt, AgentRunId, CorrelationId, RunPurpose};
use crate::core::{
    AgentKind, CapabilityRequest, CapabilitySet, NotesRef, RequestId, SessionId, SshSignature,
    UnixMillis,
};
use crate::git_push_review::{Review, ReviewCode};
use crate::vm_git::{AgentVmWorkspaceBootstrap, GitObjectId};

pub mod framing;
mod views;
pub use views::{
    AgentVmSessionInfo, MAX_REJECTION_REASON_BYTES, ReconcileOutcome, RejectionReason,
    RejectionReasonError, SignedRunMetadata, StagedPushAuditView, StagedPushDetail,
    StagedPushSummary,
};

/// Protocol version to send in [`ClientMessage::Hello`]. The client and broker
/// must agree exactly. If an upgrade leaves an older daemon running, restart it
/// before retrying.
///
/// Change this version whenever the format or meaning of [`ClientMessage`] or
/// [`ServerMessage`] changes. This includes adding optional fields. For
/// example, an older daemon could accept the handshake and then refuse an
/// unfamiliar field on a `RunAgent` request because it rejects unknown keys.
///
/// The broker VM ready file and the guest HTTP interface have their own
/// versions,
/// [`BROKER_PROTOCOL_VERSION`](crate::broker_protocol::BROKER_PROTOCOL_VERSION)
/// and [`VM_HTTP_CONTRACT_VERSION`](writ_vm_git::VM_HTTP_CONTRACT_VERSION).
pub const HOST_PROTOCOL_VERSION: u32 = 2;

/// A request to the broker. The `type` field names the operation. The broker
/// rejects unknown fields, including misspellings such as `agentkind` for
/// `agent_kind`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum ClientMessage {
    /// Send [`HOST_PROTOCOL_VERSION`] as the first message on a new connection.
    /// Wait for [`ServerMessage::HelloAccepted`]. On [`ServerMessage::Error`], stop
    /// and close the connection.
    Hello { protocol_version: u32 },
    /// Begin a new session. The broker assigns a session ID, records it
    /// in the audit log, and returns [`ServerMessage::SessionOpened`].
    OpenSession {
        /// An optional label for the audit log, for example `fixing bug #123`.
        /// Policy ignores it.
        #[serde(skip_serializing_if = "Option::is_none", default)]
        label: Option<String>,
        /// Required by the broker to open a session and choose a GitHub App. A
        /// message without this field can be decoded, but the broker rejects it.
        #[serde(skip_serializing_if = "Option::is_none", default)]
        agent_kind: Option<AgentKind>,
        /// Model name for the audit log. Policy ignores it.
        #[serde(skip_serializing_if = "Option::is_none", default)]
        agent_model: Option<String>,
    },
    /// Close the session and record when it ended. An unknown session ID is a
    /// harmless no-op.
    CloseSession { session_id: SessionId },
    /// Request a credential for one operation. The broker checks the session and
    /// policy before asking the backend to issue a token.
    Request {
        session_id: SessionId,
        capability: CapabilityRequest,
    },
    /// Ask the daemon to start an isolated VM using Apple's `container` tool. The
    /// daemon assigns the session ID and broker endpoint.
    StartAgentVm {
        /// Human-readable description stored in the audit log.
        #[serde(skip_serializing_if = "Option::is_none", default)]
        label: Option<String>,
        /// The broker requires an agent kind to select credentials. Omitting it
        /// causes the request to fail.
        #[serde(skip_serializing_if = "Option::is_none", default)]
        agent_kind: Option<AgentKind>,
        /// Model identifier stored in the audit log.
        #[serde(skip_serializing_if = "Option::is_none", default)]
        agent_model: Option<String>,
        /// Optional checkout and preparation steps to finish before running the
        /// guest command.
        #[serde(skip_serializing_if = "Option::is_none", default)]
        workspace: Option<AgentVmWorkspaceBootstrap>,
        /// Command to run in the guest after startup checks pass.
        guest_command: Vec<String>,
    },
    /// Queue an agent run in a new VM. [`ServerMessage::AgentRunAccepted`] supplies
    /// the IDs you can use to track or stop it. Use [`Self::RunAgent`] when you
    /// need a synchronous reply with signed output.
    StartAgentRun {
        /// Human-readable description stored in the audit log.
        #[serde(skip_serializing_if = "Option::is_none", default)]
        label: Option<String>,
        /// Which agent to launch. The broker uses this to select the guest adapter
        /// and credentials.
        agent_kind: AgentKind,
        /// Model name to send to the guest and record in the audit log.
        agent_model: String,
        /// Checkout and preparation steps that must finish before the agent starts.
        workspace: AgentVmWorkspaceBootstrap,
        /// Text the broker delivers verbatim to the guest over the prompt channel.
        /// Keep it out of command arguments and saved VM state. Debug output
        /// redacts it.
        prompt: AgentPrompt,
        /// Optional ID linking this run to a larger task. The broker records it
        /// verbatim.
        #[serde(skip_serializing_if = "Option::is_none", default)]
        correlation_id: Option<CorrelationId>,
    },
    /// Cancel a queued run or stop its VM and close the audit session. A stop
    /// during startup can wait for the VM to finish starting.
    StopAgentVm { session_id: SessionId },
    /// List saved VM sessions. A session with no attached runtime may still need
    /// cleanup after a restart.
    // Use an empty struct here. Serde accepts extra fields on unit variants even
    // when the enum denies unknown fields.
    ListAgentVms {},
    /// List staged pushes for review. Omit `session_id` to see them all. With a
    /// session ID, only entries linked to that session in the audit log are
    /// returned. A session with no matching pushes yields an empty list.
    ListStagedPushes {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        session_id: Option<SessionId>,
    },
    /// Look up a staged push by request ID. A missing entry returns
    /// [`ServerMessage::UnknownStagedPush`].
    ShowStagedPush { request_id: RequestId },
    /// Ask for the commits and patches that a staged push would add to its
    /// branch. The reply is [`ServerMessage::StagedPushChanges`], or
    /// [`ServerMessage::UnknownStagedPush`] if there is no such push.
    ///
    /// This is separate from [`ClientMessage::ShowStagedPush`] because the
    /// broker has to ask GitHub which commits it already has. It gets a token
    /// for that, which is recorded in the audit log.
    ShowStagedPushChanges { request_id: RequestId },
    /// Reject a staged push. The broker records the decision and reason before
    /// deleting the staged files. A cleanup error can therefore leave the push
    /// rejected.
    ///
    /// For all push decisions, `operator` is the identity asserted by the local
    /// client. The CLI supplies `$USER`. The broker trusts access to the socket and
    /// does not authenticate this string.
    RejectStagedPush {
        request_id: RequestId,
        operator: String,
        reason: RejectionReason,
    },
    /// Approve a staged push. The broker signs and replays the commits as the
    /// GitHub App, updates the branch and records the decision.
    /// [`ServerMessage::StagedPushApproved`] gives the resulting commit ID.
    ///
    /// If GitHub may have received an update but the result is unknown, investigate
    /// before retrying. See [`Self::ReconcileStagedPush`].
    ///
    /// If `review` has a code from [`ServerMessage::StagedPushChanges`], this fails
    /// unless the push still contains the same commits.
    ApproveStagedPush {
        request_id: RequestId,
        operator: String,
        review: Review,
    },
    /// Report what an operator found on GitHub after an approval left the branch
    /// state uncertain. This applies when the broker could not confirm an update or
    /// found an unfinished update at startup. A live approval must finish first.
    ///
    /// [`ReconcileOutcome::Applied`] approves the push.
    /// [`ReconcileOutcome::NotApplied`] lets the operator reject it or try again.
    /// If there is nothing to settle, the broker returns
    /// [`ServerMessage::StagedPushNotReconcilable`].
    ReconcileStagedPush {
        request_id: RequestId,
        operator: String,
        outcome: ReconcileOutcome,
    },
    /// Ask whether the broker's audit log and saved output agree with a signed run
    /// note. Send the metadata and signature only. The broker reconstructs the
    /// output digest from its own files. This checks evidence that a signature
    /// alone cannot provide, such as whether this broker recorded the run.
    VerifyAgentRun {
        signed_metadata: SignedRunMetadata,
        signature: SshSignature,
    },
    /// Run an agent, save its signed output in Writ's notes repository and wait for
    /// [`ServerMessage::RunAgentCompleted`].
    ///
    /// For a host run, supply the ID of an open session for the configured agent
    /// and omit `workspace`. For a VM run, supply `workspace`, `agent_kind` and
    /// `agent_model` and omit `session_id`. The VM gets its own session. In both
    /// cases the signed metadata identifies the session that ran the agent.
    RunAgent {
        /// The prompt to deliver verbatim to the agent. The audit record contains a
        /// summary.
        prompt: AgentPrompt,
        /// Permissions requested for this run. The signed metadata includes the
        /// complete list. Write access requires a VM workspace.
        capabilities: Vec<CapabilitySet>,
        /// A short label for the audit log, such as `review:plan-abc`. The broker
        /// checks its format but makes no policy decisions based on it.
        purpose: RunPurpose,
        /// The Git notes reference in Writ's repository where the broker should
        /// save the signed output.
        output_ref: NotesRef,
        /// Required for a host run. Omit for a VM run.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        session_id: Option<SessionId>,
        /// Supply a checkout to run in a VM, with the checkout destination as the
        /// working directory. Host runs have no managed checkout and cannot request
        /// `WorkspaceWrite`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        workspace: Option<AgentVmWorkspaceBootstrap>,
        /// Required for a VM run. For a host run, any supplied kind must match the
        /// agent configured on the daemon.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        agent_kind: Option<AgentKind>,
        /// Model name to send to the guest in the run configuration. Required for a
        /// VM run and ignored for a host run.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        agent_model: Option<String>,
    },
}

/// A reply from the broker to a host client.
#[derive(Clone, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ServerMessage {
    /// The broker accepted the version declared in [`ClientMessage::Hello`]. Check
    /// the echoed version before sending requests.
    HelloAccepted { protocol_version: u32 },
    /// The session is open. Use the returned ID in subsequent requests.
    SessionOpened { session_id: SessionId },
    /// Acknowledges [`ClientMessage::CloseSession`].
    SessionClosed,
    /// The broker issued a credential and recorded the grant. `expires_at` is the
    /// expiry reported by the backend in milliseconds since the Unix epoch.
    TokenGranted {
        token: String,
        expires_at: UnixMillis,
    },
    /// Policy refused the request. Show `reason` to the caller.
    Denied { reason: String },
    /// The VM is running. `broker_url` is the address the guest can use. The broker
    /// supplies the bearer token directly to the guest.
    AgentVmStarted {
        session_id: SessionId,
        broker_url: String,
    },
    /// The broker accepted the run and assigned its IDs. You can use `session_id`
    /// to stop it even while it waits for a slot. The VM starts only after the
    /// broker sends this reply.
    ///
    /// While queued, the run lives only in the daemon's memory. An audit lookup can
    /// find nothing until work starts. If the daemon restarts first, the queued run
    /// is lost and the IDs will never appear in the log.
    AgentRunAccepted {
        session_id: SessionId,
        run_id: AgentRunId,
    },
    /// Acknowledges [`ClientMessage::StopAgentVm`].
    AgentVmStopped,
    /// Reports persisted daemon-managed agent VM sessions.
    AgentVmSessions { sessions: Vec<AgentVmSessionInfo> },
    /// The audit log has no record of this session ID.
    UnknownSession { session_id: SessionId },
    /// The session has closed. Open a new session before requesting another
    /// credential.
    ClosedSession { session_id: SessionId },
    /// Pushes available for review. Sort by `staged_at` if you need them in time
    /// order.
    StagedPushes { pushes: Vec<StagedPushSummary> },
    /// Details of a staged push, including the size of the bundle and the
    /// associated audit record.
    StagedPush { push: StagedPushDetail },
    /// The commits that a staged push adds to its branch. For a new branch, these
    /// are the ones that aren't on the default branch.
    StagedPushChanges {
        request_id: RequestId,
        /// The commits in the format of `git log --patch`. The guest wrote this
        /// text and it can contain anything, including terminal control codes.
        /// Clients must make it safe before displaying it.
        ///
        /// It is encoded as base64, because files don't have to be valid UTF-8.
        #[serde(with = "base64_bytes")]
        log: Vec<u8>,
        /// Which of the commits are already on another branch on GitHub.
        already_published: Vec<GitObjectId>,
        /// Send this back in [`ClientMessage::ApproveStagedPush`].
        code: ReviewCode,
    },
    /// The broker found no staging entry with this request ID.
    UnknownStagedPush { request_id: RequestId },
    /// The broker recorded the rejection and removed the staged files.
    StagedPushRejected { request_id: RequestId },
    /// The push already has an operator decision on file.
    StagedPushAlreadyResolved { request_id: RequestId },
    /// The broker updated the branch on GitHub and recorded the approval.
    /// `new_app_tip` identifies the final commit signed by the GitHub App. Use it
    /// to attach a note to the published commit.
    StagedPushApproved {
        request_id: RequestId,
        new_app_tip: GitObjectId,
    },
    /// The broker recorded the operator's findings. An applied update counts as
    /// approval. If the update never took effect, the operator can reject the push
    /// or retry approval.
    StagedPushReconciled { request_id: RequestId },
    /// No approval attempt can be reconciled right now. For example, an approval
    /// may still be running. Show `reason` to the operator.
    StagedPushNotReconcilable {
        request_id: RequestId,
        reason: String,
    },
    /// The agent finished. `output_oid` identifies the output envelope blob saved
    /// in Writ's notes repository. To verify the detached signature, use
    /// [`SignedRunMetadata::canonical_bytes`] and the trusted key identified by
    /// `signing_key_fingerprint`.
    RunAgentCompleted {
        output_oid: GitObjectId,
        signed_metadata: SignedRunMetadata,
        signature: SshSignature,
    },
    /// How the signed run note compares with the broker's own records. Check the
    /// verdict even when the request succeeded. The broker might have no record of
    /// this run.
    AgentRunProvenance {
        verdict: crate::run_provenance::RunProvenanceVerdict,
    },
    /// The broker could not process the request. Show `message` to the caller and
    /// avoid automatic retries. For example, an audit failure may occur after an
    /// external action succeeded.
    Error { message: String },
}

impl std::fmt::Debug for ServerMessage {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::HelloAccepted { protocol_version } => f
                .debug_struct("HelloAccepted")
                .field("protocol_version", protocol_version)
                .finish(),
            Self::SessionOpened { session_id } => f
                .debug_struct("SessionOpened")
                .field("session_id", session_id)
                .finish(),
            Self::SessionClosed => write!(f, "SessionClosed"),
            // Token is a live credential; redact it in debug output so a
            // stray `dbg!` or tracing span doesn't spray it into logs.
            Self::TokenGranted { expires_at, .. } => f
                .debug_struct("TokenGranted")
                .field("token", &"<redacted>")
                .field("expires_at", expires_at)
                .finish(),
            Self::Denied { reason } => f.debug_struct("Denied").field("reason", reason).finish(),
            Self::AgentVmStarted {
                session_id,
                broker_url,
            } => f
                .debug_struct("AgentVmStarted")
                .field("session_id", session_id)
                .field("broker_url", broker_url)
                .finish(),
            Self::AgentRunAccepted { session_id, run_id } => f
                .debug_struct("AgentRunAccepted")
                .field("session_id", session_id)
                .field("run_id", run_id)
                .finish(),
            Self::AgentVmStopped => write!(f, "AgentVmStopped"),
            Self::AgentVmSessions { sessions } => f
                .debug_struct("AgentVmSessions")
                .field("sessions", sessions)
                .finish(),
            Self::UnknownSession { session_id } => f
                .debug_struct("UnknownSession")
                .field("session_id", session_id)
                .finish(),
            Self::ClosedSession { session_id } => f
                .debug_struct("ClosedSession")
                .field("session_id", session_id)
                .finish(),
            Self::StagedPushes { pushes } => f
                .debug_struct("StagedPushes")
                .field("pushes", pushes)
                .finish(),
            // The log can be up to a megabyte, so only print its length.
            Self::StagedPushChanges {
                request_id,
                log,
                already_published,
                code,
            } => f
                .debug_struct("StagedPushChanges")
                .field("request_id", request_id)
                .field("log_bytes", &log.len())
                .field("already_published", already_published)
                .field("code", code)
                .finish(),
            Self::StagedPush { push } => f.debug_struct("StagedPush").field("push", push).finish(),
            Self::UnknownStagedPush { request_id } => f
                .debug_struct("UnknownStagedPush")
                .field("request_id", request_id)
                .finish(),
            Self::StagedPushRejected { request_id } => f
                .debug_struct("StagedPushRejected")
                .field("request_id", request_id)
                .finish(),
            Self::StagedPushAlreadyResolved { request_id } => f
                .debug_struct("StagedPushAlreadyResolved")
                .field("request_id", request_id)
                .finish(),
            Self::StagedPushApproved {
                request_id,
                new_app_tip,
            } => f
                .debug_struct("StagedPushApproved")
                .field("request_id", request_id)
                .field("new_app_tip", new_app_tip)
                .finish(),
            Self::StagedPushReconciled { request_id } => f
                .debug_struct("StagedPushReconciled")
                .field("request_id", request_id)
                .finish(),
            Self::StagedPushNotReconcilable { request_id, reason } => f
                .debug_struct("StagedPushNotReconcilable")
                .field("request_id", request_id)
                .field("reason", reason)
                .finish(),
            Self::RunAgentCompleted {
                output_oid,
                signed_metadata,
                signature,
            } => f
                .debug_struct("RunAgentCompleted")
                .field("output_oid", output_oid)
                .field("signed_metadata", signed_metadata)
                .field("signature", signature)
                .finish(),
            Self::AgentRunProvenance { verdict } => f
                .debug_struct("AgentRunProvenance")
                .field("verdict", verdict)
                .finish(),
            Self::Error { message } => f.debug_struct("Error").field("message", message).finish(),
        }
    }
}

/// Encode bytes as a base64 string in JSON.
mod base64_bytes {
    use base64::Engine as _;
    use base64::engine::general_purpose::STANDARD;
    use serde::Deserialize as _;

    pub fn serialize<S: serde::Serializer>(bytes: &[u8], to: S) -> Result<S::Ok, S::Error> {
        to.serialize_str(&STANDARD.encode(bytes))
    }

    pub fn deserialize<'de, D: serde::Deserializer<'de>>(from: D) -> Result<Vec<u8>, D::Error> {
        let text = String::deserialize(from)?;
        STANDARD.decode(text).map_err(serde::de::Error::custom)
    }
}

#[cfg(test)]
mod tests;
