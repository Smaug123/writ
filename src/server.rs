//! Serve the broker on its host Unix socket. Each connection completes the version
//! handshake, then sends one request and reads one reply at a time. Other
//! connections can make progress independently.
//!
//! [`dispatch_message_with_agent_vm`] returns both the reply and any work that must
//! wait until it has been sent. For example, the client needs the session ID to
//! stop a queued run, so the broker writes the acceptance before beginning VM
//! startup.

use std::io;
use std::os::unix::fs::{FileTypeExt, PermissionsExt};
use std::path::Path;
use std::sync::{Arc, OnceLock};

use tokio::io::BufReader;
use tokio::net::{UnixListener, UnixStream};

use crate::agent_run::{AgentPrompt, AgentRunId, sha256_hex};
use crate::agent_vm_daemon::AgentVmDaemon;
use crate::audit::{
    AUDIT_WRITE_FAILURE_TARGET, AuditError, AuditLog, GitPushOutcomeResult, GitPushResolution,
    GitPushResolutionRecord, HostMintAuditTable, HostMintOutcome, PreMintRecord, PromoteMintAudit,
    ReconciliationTarget, RejectBlocker,
};
use crate::commit_publisher::{CommitPublisher, PublishAs};
use crate::core::{
    ApproveAttemptId, CapabilityRequest, GITHUB_INSTALLATION_TOKEN_MAX_SECONDS, GitHubAccess,
    GitHubRequest, RequestId, SessionId, SessionRecord, TtlSeconds, UnixMillis,
};
use crate::core::{NotesRef, Sha256Hex};
use crate::git_push_approve::{RunApproveError, StagedBundle, describe_push, prepare_approve};
use crate::git_push_promote::{CommitError, PromoteRuntimeConfig};
use crate::git_push_review::Review;
use crate::git_push_staging::{GitPushStagingStore, StagedEntry, StagingError};
use crate::git_push_trailers::{TrailerSource, co_authors};
use crate::github::GitHubMinter;
use crate::github_git_db::{BranchState, GitDataHttp};
use crate::notes_repo::NotesRepo;
use crate::openai_chatgpt_auth::ChatgptOauthAuthority;
use crate::policy::{self, Decision, PolicyConfig};
use crate::protocol::framing::{MAX_LINE_BYTES, read_line_bounded, write_frame};
use crate::protocol::{
    ClientMessage, ReconcileOutcome, RejectionReason, ServerMessage, StagedPushAuditView,
    StagedPushDetail, StagedPushSummary,
};
use crate::secret::SecretStore;
use crate::signing::WritSigningKey;
use crate::vm_git_bundle::GitSecretValue;
use crate::vm_git_mirror_cache::MirrorPins;

// List and inspect staged pushes, record operator decisions and reconcile uncertain
// updates.
mod staged_push;

// Check the protocol version once per connection before dispatching requests.
mod handshake;
pub use handshake::answer_host_handshake;

// Run an agent on the host or in a VM and save its signed output.
mod run_agent;
pub use run_agent::{
    AgentRunQueueFull, AgentRunSlots, AgentRunSlotsError, DEFAULT_MAX_CONCURRENT_AGENT_RUNS,
    DEFAULT_MAX_PENDING_AGENT_RUNS,
};
pub(crate) use run_agent::{AgentRunQueuePlace, AgentRunSlot, ExistingAgentRun};

/// The command the daemon runs on the host for [`ClientMessage::RunAgent`]. The
/// operator configures one command at startup. Clients supply the prompt, which the
/// agent reads from standard input.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RunAgentSpawnConfig {
    pub command: std::path::PathBuf,
    pub args: Vec<String>,
    /// The runtime this command starts. The session's agent kind must match.
    pub agent_kind: crate::core::AgentKind,
    /// Where to save stdout and stderr so a reviewer can check the recorded result.
    pub log_root: crate::config::AgentRunLogRoot,
    /// Time allowed for a host run. If `run_agent.spawn_timeout_secs` is absent,
    /// the daemon imposes no deadline.
    pub timeout: Option<crate::agent_run::AgentRunTimeout>,
}

/// Services and settings shared by all connections to the broker. Share this state
/// in an `Arc` so sessions use the same log, run limits and credential providers.
/// Optional services determine which requests this broker can handle.
pub struct BrokerState<S: SecretStore> {
    pub audit: Arc<AuditLog>,
    pub minter: GitHubMinter,
    pub secrets: S,
    pub policy: PolicyConfig,
    /// Storage for pushes awaiting review. Reviewing a push requires VM HTTP
    /// staging to be configured.
    pub staging_store: Option<Arc<GitPushStagingStore>>,
    /// Repository where Writ stores signed agent output.
    pub notes_repo: Option<Arc<NotesRepo>>,
    /// Key for signing the recorded results of [`ClientMessage::RunAgent`].
    pub signing_key: Option<WritSigningKey>,
    /// The committer and signing key to use for approved pushes, from the
    /// `git_push_publish` section of the configuration. If this is `None`,
    /// writd refuses to approve pushes.
    pub commit_publisher: Option<Arc<CommitPublisher>>,
    /// Command used for host runs. A daemon that only runs agents in VMs can omit
    /// it.
    pub run_agent_spawn: Option<RunAgentSpawnConfig>,
    /// Limits shared by queued and running agents across host and VM requests.
    pub agent_run_slots: run_agent::AgentRunSlots,
    /// Git, credential and timeout settings used to publish an approved push.
    pub promote_runtime: Option<Arc<PromoteRuntimeConfig>>,
    /// The shared connection to GitHub's Git Data API. Use
    /// [`Self::git_data_http()`] to initialise it on demand.
    pub git_data_http: OnceLock<GitDataHttp>,
    /// Mirrors currently in use by a local clone. Eviction skips these entries
    /// across all sessions.
    pub mirror_pins: MirrorPins,
    /// The shared manager for ChatGPT sign-ins. Sessions share its current tokens
    /// and any pending save so two sessions cannot independently refresh the same
    /// token.
    pub chatgpt_oauth_authority: std::sync::Mutex<Option<Arc<ChatgptOauthAuthority>>>,
}

impl<S: SecretStore> BrokerState<S> {
    /// Return the shared Git Data client transport, creating it on first use.
    pub fn git_data_http(&self) -> &GitDataHttp {
        // A broker that never approves a push need not load the system TLS roots.
        self.git_data_http.get_or_init(GitDataHttp::production)
    }
}

#[derive(Clone, Eq, PartialEq)]
pub(crate) enum CapabilityOutcome {
    Granted {
        token: String,
        expires_at: UnixMillis,
    },
    Denied {
        reason: String,
    },
    UnknownSession {
        session_id: SessionId,
    },
    ClosedSession {
        session_id: SessionId,
    },
    Error {
        message: String,
    },
}

impl std::fmt::Debug for CapabilityOutcome {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Granted { expires_at, .. } => f
                .debug_struct("Granted")
                .field("token", &"<redacted>")
                .field("expires_at", expires_at)
                .finish(),
            Self::Denied { reason } => f.debug_struct("Denied").field("reason", reason).finish(),
            Self::UnknownSession { session_id } => f
                .debug_struct("UnknownSession")
                .field("session_id", session_id)
                .finish(),
            Self::ClosedSession { session_id } => f
                .debug_struct("ClosedSession")
                .field("session_id", session_id)
                .finish(),
            Self::Error { message } => f.debug_struct("Error").field("message", message).finish(),
        }
    }
}

/// A broker reply and any work that must wait until it has been sent.
///
/// Write [`Self::reply()`] to the client. If the write succeeds, call
/// [`Self::begin_deferred_work`]. If it fails, drop this value. For an accepted
/// run, dropping it releases the queue place and registration without starting a
/// VM.
#[must_use]
pub struct Dispatched<S: SecretStore> {
    reply: ServerMessage,
    after_reply: Option<AfterReply<S>>,
}

// Keep the accepted run here until the socket write succeeds.
enum AfterReply<S: SecretStore> {
    /// Start the agent run identified in the reply.
    StartAcceptedAgentRun {
        agent_vm: Arc<AgentVmDaemon>,
        state: Arc<BrokerState<S>>,
        accepted: crate::agent_vm_daemon::AcceptedAgentRun,
    },
}

impl<S: SecretStore + Send + Sync + 'static> Dispatched<S> {
    fn reply_only(reply: ServerMessage) -> Self {
        Self {
            reply,
            after_reply: None,
        }
    }

    /// Borrow the message to send before starting any deferred work.
    pub fn reply(&self) -> &ServerMessage {
        &self.reply
    }

    /// Does this reply promise work that the test still needs to start?
    #[cfg(test)]
    pub(crate) fn owes_deferred_work(&self) -> bool {
        self.after_reply.is_some()
    }

    /// Start any work promised by the reply. Call this only after writing the
    /// entire reply successfully. An accepted run starts in a background task, so
    /// later failures are logged against its session and run IDs.
    pub fn begin_deferred_work(self) {
        match self.after_reply {
            None => {}
            Some(AfterReply::StartAcceptedAgentRun {
                agent_vm,
                state,
                accepted,
            }) => {
                let session_id = accepted.session_id();
                let run_id = accepted.run_id();
                tokio::spawn(async move {
                    // Nobody is waiting for this result, so log any error here.
                    // If the audit session had been opened, it is also closed,
                    // without a result for the run.
                    match agent_vm
                        .complete_agent_run_session(Arc::clone(&state), accepted)
                        .await
                    {
                        Ok(_started) => {
                            stop_when_finished(&agent_vm, &state, session_id, run_id).await;
                        }
                        // Not a failure: somebody asked for this, and
                        // `stop_session` has already recorded that they did.
                        // Logging it as an error would make the one outcome an
                        // operator deliberately caused the loudest thing in the
                        // file.
                        Err(
                            crate::agent_vm_daemon::AgentVmDaemonError::AgentRunStoppedBeforeStart {
                                ..
                            },
                        ) => {}
                        Err(err) => {
                            tracing::error!(
                                session_id = %session_id,
                                run_id = %run_id,
                                error = %err,
                                "accepted agent run did not start",
                            );
                        }
                    }
                });
            }
        }
    }

    /// Take the reply and cancel any work that would have followed it. Use this
    /// only when the caller intends to discard that work, for example to inspect
    /// the reply in a test.
    pub fn into_reply_discarding_deferred_work(self) -> ServerMessage {
        self.reply
    }
}

/// Wait for a run to end, then stop its VM. Until then, the VM uses memory,
/// counts towards the limit on runs and has a token for the broker. The agent's
/// output and any staged push are already on the host, so nothing is lost.
///
/// A run also ends if somebody closes its session, because the agent can't use
/// the broker after that. If they closed it by stopping the VM, stopping it again
/// does nothing.
async fn stop_when_finished<S: SecretStore + Send + Sync + 'static>(
    agent_vm: &AgentVmDaemon,
    state: &Arc<BrokerState<S>>,
    session_id: SessionId,
    run_id: AgentRunId,
) {
    let stopped = match crate::agent_vm_daemon::wait_for_agent_run_end(
        &state.audit,
        session_id,
        run_id,
        run_agent::RUN_AGENT_VM_POLL_INTERVAL,
    )
    .await
    {
        Ok(()) => agent_vm
            .stop_session(state, session_id)
            .await
            .map_err(|err| match agent_vm.will_retry_stop(session_id) {
                true => format!("{err}; writd will keep trying to stop it"),
                false => format!("{err}; stop it with `writ agent-vm stop`"),
            }),
        Err(err) => Err(format!(
            "cannot tell whether the run has finished: {err}; stop it with `writ agent-vm stop`"
        )),
    };
    if let Err(error) = stopped {
        tracing::error!(
            session_id = %session_id,
            run_id = %run_id,
            error,
            "agent VM was not stopped after its run and may still hold broker authority",
        );
    }
}

/// Handle one request without an agent VM controller. Returns the complete reply.
/// Requests that require a VM controller fail in this mode.
pub async fn dispatch_message<S: SecretStore + Send + Sync + 'static>(
    msg: ClientMessage,
    state: &Arc<BrokerState<S>>,
) -> ServerMessage {
    let dispatched = dispatch_message_with_agent_vm(msg, state, None).await;
    debug_assert!(
        dispatched.after_reply.is_none(),
        "no message can defer work without an agent-VM runtime to defer it to"
    );
    dispatched.into_reply_discarding_deferred_work()
}

/// Handle one request after the version handshake. Pass the daemon's VM controller
/// to support VM operations. Send the reply before calling
/// [`Dispatched::begin_deferred_work`].
pub async fn dispatch_message_with_agent_vm<S: SecretStore + Send + Sync + 'static>(
    msg: ClientMessage,
    state: &Arc<BrokerState<S>>,
    agent_vm: Option<&Arc<AgentVmDaemon>>,
) -> Dispatched<S> {
    // Only StartAgentRun schedules work after the reply.
    let mut after_reply: Option<AfterReply<S>> = None;
    let reply = match msg {
        // Unreachable over the socket: `handshake::admit` answers `Hello`
        // itself and never returns `Dispatch` for it, because the handshake is
        // a property of the *connection* and this function has no connection to
        // speak of. An error rather than a panic, because `dispatch_message` is
        // `pub` and reachable from tests and from any future in-process caller;
        // the reply says where the message belongs instead of taking the
        // daemon down over a misrouted line.
        ClientMessage::Hello { .. } => ServerMessage::Error {
            message: "hello is answered by the connection handshake, not the dispatcher".into(),
        },
        ClientMessage::OpenSession {
            label,
            agent_kind,
            agent_model,
        } => {
            if agent_kind.is_none() {
                return Dispatched::reply_only(missing_agent_kind_for_registry_response());
            }
            let session_id = SessionId::new();
            let record = SessionRecord {
                session_id,
                label,
                agent_kind,
                agent_model,
                opened_at: UnixMillis::now(),
                closed_at: None,
            };
            match state.audit.open_session(&record) {
                Ok(()) => ServerMessage::SessionOpened { session_id },
                Err(e) => ServerMessage::Error {
                    message: e.to_string(),
                },
            }
        }

        ClientMessage::CloseSession { session_id } => {
            // An UPDATE that matches 0 rows (unknown session) is a no-op,
            // not an error. Idempotent close is fine for retry safety.
            match state.audit.close_session(session_id, UnixMillis::now()) {
                Ok(()) => ServerMessage::SessionClosed,
                Err(e) => ServerMessage::Error {
                    message: e.to_string(),
                },
            }
        }

        ClientMessage::Request {
            session_id,
            capability,
        } => dispatch_capability(session_id, capability, state).await,
        ClientMessage::StartAgentVm {
            label,
            agent_kind,
            agent_model,
            workspace,
            guest_command,
        } => {
            if agent_kind.is_none() {
                return Dispatched::reply_only(missing_agent_kind_for_registry_response());
            }
            match agent_vm {
                Some(agent_vm) => match agent_vm
                    .start_session(
                        Arc::clone(state),
                        label,
                        agent_kind,
                        agent_model,
                        workspace,
                        guest_command,
                    )
                    .await
                {
                    Ok(started) => ServerMessage::AgentVmStarted {
                        session_id: started.session_id(),
                        broker_url: started.broker_url().to_string(),
                    },
                    Err(err) => ServerMessage::Error {
                        message: err.to_string(),
                    },
                },
                None => ServerMessage::Error {
                    message: "agent VM runtime is not configured".into(),
                },
            }
        }
        ClientMessage::StartAgentRun {
            label,
            agent_kind,
            agent_model,
            workspace,
            prompt,
            correlation_id,
        } => match agent_vm {
            Some(agent_vm) => {
                debug_assert!(
                    prompt.byte_len()
                        <= u64::try_from(crate::agent_run::MAX_AGENT_PROMPT_BYTES)
                            .expect("agent prompt byte limit fits in u64"),
                    "AgentPrompt validates prompt size before dispatch"
                );
                // What this run's session may start as, decided here because
                // deciding it awaits five host probes and accepting
                // deliberately awaits nothing. A refusal answers before the
                // run has a name, which is where every refusable thing
                // belongs.
                // Accept and answer; the start is deferred to the socket loop,
                // which begins it only once this reply is out. The client that
                // sent this has its own deadline and writd never sees its EOF,
                // so anything writd starts before answering is something it may
                // fail to name — and an unnamed live VM is findable only by
                // listing. Deferring puts the naming first: writd starts nothing
                // until it has told someone what it would be called.
                //
                match agent_vm
                    .accept_agent_run_session(
                        state,
                        label,
                        agent_kind,
                        agent_model,
                        workspace,
                        prompt,
                        // `StartAgentRun` has no `purpose` field, and is not
                        // getting one speculatively: a run started this way is
                        // permanently `purpose: None` on the audit row, which
                        // is the truth about what the caller supplied.
                        crate::agent_vm_daemon::AgentRunTags {
                            correlation_id,
                            purpose: None,
                        },
                    )
                    .await
                {
                    Ok(accepted) => {
                        let session_id = accepted.session_id();
                        let run_id = accepted.run_id();
                        after_reply = Some(AfterReply::StartAcceptedAgentRun {
                            agent_vm: Arc::clone(agent_vm),
                            state: Arc::clone(state),
                            accepted,
                        });
                        ServerMessage::AgentRunAccepted { session_id, run_id }
                    }
                    Err(err) => ServerMessage::Error {
                        message: err.to_string(),
                    },
                }
            }
            None => ServerMessage::Error {
                message: "agent VM runtime is not configured".into(),
            },
        },
        ClientMessage::StopAgentVm { session_id } => match agent_vm {
            Some(agent_vm) => match agent_vm.stop_session(state, session_id).await {
                Ok(()) => ServerMessage::AgentVmStopped,
                Err(err) => ServerMessage::Error {
                    message: err.to_string(),
                },
            },
            None => ServerMessage::Error {
                message: "agent VM runtime is not configured".into(),
            },
        },
        ClientMessage::ListAgentVms {} => match agent_vm {
            Some(agent_vm) => match agent_vm.list_sessions().await {
                Ok(sessions) => ServerMessage::AgentVmSessions { sessions },
                Err(err) => ServerMessage::Error {
                    message: err.to_string(),
                },
            },
            None => ServerMessage::Error {
                message: "agent VM runtime is not configured".into(),
            },
        },
        ClientMessage::ListStagedPushes { session_id } => {
            staged_push::list_staged_pushes(state, session_id).await
        }
        ClientMessage::ShowStagedPushChanges { request_id } => {
            staged_push::show_staged_push_changes(state, request_id).await
        }
        ClientMessage::ShowStagedPush { request_id } => {
            staged_push::show_staged_push(state, request_id).await
        }
        ClientMessage::RejectStagedPush {
            request_id,
            operator,
            reason,
        } => staged_push::reject_staged_push(state, request_id, operator, reason).await,
        ClientMessage::ApproveStagedPush {
            request_id,
            operator,
            review,
        } => staged_push::approve_staged_push(state, request_id, operator, review).await,
        ClientMessage::ReconcileStagedPush {
            request_id,
            operator,
            outcome,
        } => staged_push::reconcile_staged_push(state, request_id, operator, outcome).await,
        ClientMessage::RunAgent {
            prompt,
            capabilities,
            purpose,
            output_ref,
            session_id,
            workspace,
            agent_kind,
            agent_model,
        } => {
            run_agent::run_agent(
                state,
                prompt,
                capabilities,
                purpose,
                output_ref,
                session_id,
                workspace,
                agent_kind,
                agent_model,
                agent_vm,
            )
            .await
        }
        ClientMessage::VerifyAgentRun {
            signed_metadata,
            signature,
        } => run_agent::verify_agent_run(state, &signed_metadata, &signature).await,
    };
    Dispatched { reply, after_reply }
}

// The signed envelope embeds the captured bytes. Cap each stream so encoding it
// cannot consume unbounded memory. The envelope marks a partial stream as
// truncated.
pub(crate) const MAX_RUN_AGENT_STREAM_BYTES: usize = 4 * 1024 * 1024;

fn missing_agent_kind_for_registry_response() -> ServerMessage {
    ServerMessage::Error {
        message: "agent kind is required; open the session with --agent claude or --agent codex"
            .into(),
    }
}

async fn dispatch_capability<S: SecretStore + Send + Sync>(
    session_id: SessionId,
    capability: CapabilityRequest,
    state: &Arc<BrokerState<S>>,
) -> ServerMessage {
    // The five `CapabilityOutcome` variants map 1:1 to wire variants;
    // we deliberately do *not* collapse `UnknownSession`/`ClosedSession`
    // into `Error` so clients can distinguish them by type tag rather
    // than by string-matching a free-form message.
    match request_capability(session_id, capability, state).await {
        CapabilityOutcome::Granted { token, expires_at } => {
            ServerMessage::TokenGranted { token, expires_at }
        }
        CapabilityOutcome::Denied { reason } => ServerMessage::Denied { reason },
        CapabilityOutcome::UnknownSession { session_id } => {
            ServerMessage::UnknownSession { session_id }
        }
        CapabilityOutcome::ClosedSession { session_id } => {
            ServerMessage::ClosedSession { session_id }
        }
        CapabilityOutcome::Error { message } => ServerMessage::Error { message },
    }
}

pub(crate) async fn request_capability<S: SecretStore + Send + Sync>(
    session_id: SessionId,
    capability: CapabilityRequest,
    state: &Arc<BrokerState<S>>,
) -> CapabilityOutcome {
    // Preflight the session for a readable client error. The
    // authoritative check runs inside `begin_effect`'s transaction
    // (and the `request_requires_open_session` trigger behind it) —
    // without that, a CloseSession racing this check would land before
    // the insert and we'd write against a closed session. This preflight
    // only exists so the common "session is gone" case returns a clean
    // message instead of leaking the generic audit-invariant string.
    let session = match state.audit.get_session(session_id) {
        Ok(None) => {
            return CapabilityOutcome::UnknownSession { session_id };
        }
        Ok(Some(s)) if s.closed_at.is_some() => {
            return CapabilityOutcome::ClosedSession { session_id };
        }
        Err(e) => {
            return CapabilityOutcome::Error {
                message: e.to_string(),
            };
        }
        Ok(Some(session)) => session,
    };

    let request_id = RequestId::new();
    let received_at = UnixMillis::now();
    let decision = policy::decide(&capability, &state.policy);
    let decision_record = decision.to_record();

    // Pre-record the request + decision *before* we await the backend
    // mint. If we recorded only on the way back out, a crash (or a
    // CloseSession that lands during the await and trips the
    // session-closed check) would leave the broker having minted a
    // credential with no audit trail — a direct violation of the
    // "every request/decision is append-only audited" invariant in
    // docs/design/broker.md. With pre-recording, the request row
    // commits before any network I/O; the outcome is appended once the
    // mint (or the denial) is decided.
    //
    // This is the mint's *driver*, in the sense `broker_effect` is the driver
    // for the VM-HTTP effects: it holds the `RecordedRequest` guard across
    // the mint and discharges it on every path out. It is a separate function
    // from that one because `broker_effect` is shaped around a
    // `VmHttpResponse` and is private to `vm_http`, while this answers on the
    // host socket; what the two share is the guard, which is the part that
    // carries the guarantee.
    let recorded = match state
        .audit
        .begin_effect::<HostMintAuditTable>(&PreMintRecord {
            request_id,
            session_id,
            received_at,
            request: &capability,
            decision: &decision_record,
        }) {
        Ok(recorded) => recorded,
        Err(e) => {
            return CapabilityOutcome::Error {
                message: format!("request could not be recorded: {e}"),
            };
        }
    };

    // The `Grant` carries the unforgeable authorization the minter needs;
    // `Deny` short-circuits before any mint.
    let authorization = match decision {
        Decision::Deny { reason } => {
            if let Err(e) = recorded.complete(&HostMintOutcome::Denied {
                request_id,
                denied_at: UnixMillis::now(),
                reason: &reason,
            }) {
                // Alert, but still answer the agent truthfully.
                //
                // This is deliberately *unlike* the grant arm below, and the
                // difference is what the invariant actually says: no
                // credential is delivered unrecorded. A denial delivers no
                // credential and performs no effect, so answering "denied"
                // with the outcome row missing conceals nothing — and the
                // decision itself is already durable, in `request.decision_json`,
                // committed above.
                //
                // What is left behind is a `request` row with no outcome,
                // which the boot-time unpaired-row scan flags. Telling the
                // agent `Error` instead would trade a true answer for a false
                // one and would not make the log any more complete.
                tracing::error!(
                    target: AUDIT_WRITE_FAILURE_TARGET,
                    kind = "broker_mint_denied",
                    request_id = %request_id,
                    error = %e,
                    "audit write failed: denial not recorded",
                );
            }
            return CapabilityOutcome::Denied { reason };
        }
        Decision::Grant(authorization) => authorization,
    };

    let mint_result = state
        .minter
        .mint_for_agent(&state.secrets, session.agent_kind, authorization)
        .await;

    match mint_result {
        Ok(minted) => {
            let expires_at = minted.expires_at();
            let (token, grant) = minted.into_grant_and_token(request_id, session_id);
            if let Err(e) = recorded.complete(&HostMintOutcome::Granted(&grant)) {
                // The audit log is the system of record. Delivering a token
                // that isn't recorded would violate the broker's core
                // invariant ("no unaudited grant"). The minted token is
                // wasted; it expires on its own without ever being used.
                // A transient disk issue will resolve on retry; a permanent
                // one (full disk, corrupt DB) must be fixed by the operator.
                tracing::error!(
                    target: AUDIT_WRITE_FAILURE_TARGET,
                    kind = "broker_grant",
                    jti = %grant.jti,
                    error = %e,
                    "audit write failed: minted credential not delivered",
                );
                return CapabilityOutcome::Error {
                    message: format!(
                        "credential was minted but could not be recorded; not delivering: {e}"
                    ),
                };
            }
            CapabilityOutcome::Granted { token, expires_at }
        }

        Err(e) => {
            // The audit row is the system of record and keeps the full
            // `Display` *and its source chain* (the `Display` itself caps
            // `ApiError.body` to 256 chars in `MintError`'s impl). The chain
            // matters: opaque outer Displays — notably reqwest's "error sending
            // request for url (...)" — hide the real DNS/TLS/connect cause in
            // their source. The agent only ever sees the bounded label form so
            // the protocol surface can't carry unbounded or sensitive backend
            // payloads — see `MintError::agent_message`.
            let audit_message = error_with_source_chain(&e);
            let agent_message = e.agent_message();
            if let Err(ae) = recorded.complete(&HostMintOutcome::Failed {
                request_id,
                failed_at: UnixMillis::now(),
                error: &audit_message,
            }) {
                return CapabilityOutcome::Error {
                    message: format!(
                        "mint failed and the failure could not be recorded: {ae} \
                         (original mint error: {agent_message})"
                    ),
                };
            }
            CapabilityOutcome::Error {
                message: agent_message,
            }
        }
    }
}

/// Format an error together with its full `source()` chain. Outer `Display`s often
/// hide the real cause in their source — notably `reqwest`'s "error sending request
/// for url (...)", whose DNS/TLS/connect detail lives only in the source chain — so
/// the audit log (the system of record for mint failures) and the nix-cache
/// upstream logs record the whole chain.
pub(crate) fn error_with_source_chain(error: &dyn std::error::Error) -> String {
    use std::fmt::Write as _;
    let mut message = error.to_string();
    let mut source = error.source();
    while let Some(cause) = source {
        let _ = write!(message, ": {cause}");
        source = cause.source();
    }
    message
}

// An idle connection holds a task and an open descriptor until the next read times
// out.
const IDLE_READ_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(60);

async fn handle_connection<S: SecretStore + Send + Sync + 'static>(
    stream: UnixStream,
    state: Arc<BrokerState<S>>,
    agent_vm: Option<Arc<AgentVmDaemon>>,
) -> io::Result<()> {
    let (reader, mut writer) = stream.into_split();
    let mut reader = BufReader::new(reader);
    let mut handshake = handshake::Handshake::default();
    loop {
        let read = tokio::time::timeout(
            IDLE_READ_TIMEOUT,
            read_line_bounded(&mut reader, MAX_LINE_BYTES),
        )
        .await;
        let bytes = match read {
            // Idle peer: close rather than hold the task open indefinitely.
            Err(_elapsed) => return Ok(()),
            Ok(Ok(Some(b))) => b,
            Ok(Ok(None)) => return Ok(()),
            Ok(Err(e)) if e.kind() == io::ErrorKind::InvalidData => {
                // Oversize line: send a structured error back so the CLI
                // surfaces something actionable, then close.
                let resp = ServerMessage::Error {
                    message: e.to_string(),
                };
                let _ = write_frame(&mut writer, &resp).await;
                return Ok(());
            }
            Ok(Err(e)) => return Err(e),
        };
        // An undecodable line is refused-and-closed before the handshake and
        // merely reported after it. The difference is not cosmetic: before the
        // handshake, "we could not read this" and "no version was declared" are
        // the same fact, and a connection whose version is unknown must not be
        // left open to try again.
        let message = match serde_json::from_slice::<ClientMessage>(&bytes) {
            Ok(message) => message,
            Err(e) => {
                let reply = ServerMessage::Error {
                    message: format!("invalid request: {e}"),
                };
                if handshake == handshake::Handshake::AwaitingHello {
                    write_frame(&mut writer, &reply).await?;
                    return Ok(());
                }
                write_frame(&mut writer, &reply).await?;
                continue;
            }
        };

        // The connection-level gate. `Dispatch` is the only arm that reaches
        // the dispatcher, so no request can be acted on before the peer has
        // said what protocol it speaks — which is the failure this exists for:
        // a daemon that acts, and then answers in a variant the caller cannot
        // parse.
        match handshake::admit(handshake, &message) {
            handshake::Admission::Accepted(reply) => {
                handshake = handshake::Handshake::Negotiated;
                write_frame(&mut writer, &reply).await?;
                continue;
            }
            handshake::Admission::Refused(reply) => {
                write_frame(&mut writer, &reply).await?;
                return Ok(());
            }
            handshake::Admission::Dispatch => {}
        }

        let dispatched = dispatch_message_with_agent_vm(message, &state, agent_vm.as_ref()).await;
        // Write first, then start. The `?` is what makes the ordering mean
        // something: a write that fails takes `dispatched` — and with it the
        // accepted run, its queue place and its registry entry — out of scope
        // unstarted. So a client that has already gone gets no VM booted in its
        // name, rather than one it will never hear about.
        write_frame(&mut writer, dispatched.reply()).await?;
        dispatched.begin_deferred_work();
    }
}

/// Bind the socket, retrying once if an existing socket appears stale.
async fn bind_socket(socket_path: &Path) -> io::Result<UnixListener> {
    // Let the kernel try the bind before we touch an existing entry. Probing and
    // unlinking are separate operations, so another daemon could still replace the
    // socket between them.
    match UnixListener::bind(socket_path) {
        Ok(l) => return Ok(l),
        Err(e) if e.kind() != io::ErrorKind::AddrInUse => return Err(e),
        Err(_) => {}
    }

    // AddrInUse: either a live daemon or a stale socket file. Probe.
    if UnixStream::connect(socket_path).await.is_ok() {
        return Err(io::Error::new(
            io::ErrorKind::AddrInUse,
            format!(
                "another writd is already running at {}; \
                 stop it before starting a new one",
                socket_path.display()
            ),
        ));
    }

    // Only remove the path if it's actually a socket. A regular file at
    // the configured socket path almost certainly means operator error;
    // silently clobbering it would be surprising and destructive.
    match std::fs::metadata(socket_path) {
        Ok(m) if !m.file_type().is_socket() => {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                format!(
                    "{} exists but is not a socket; refusing to remove it",
                    socket_path.display()
                ),
            ));
        }
        Ok(_) => std::fs::remove_file(socket_path)?,
        // Someone else cleaned up between probe and metadata — fine,
        // just proceed to rebind.
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }

    UnixListener::bind(socket_path)
}

/// Serve requests until a listener error occurs. Uses [`prepare_broker_listener`]
/// to bind the socket and starts one task per connection. Use [`run_with_agent_vm`]
/// if this broker also manages VMs.
pub async fn run<S: SecretStore + Send + Sync + 'static>(
    socket_path: &Path,
    state: Arc<BrokerState<S>>,
) -> io::Result<()> {
    run_with_agent_vm(socket_path, state, None).await
}

/// Bind the host socket and serve requests with an optional VM controller. To run
/// startup recovery between binding and serving, call [`prepare_broker_listener`]
/// and [`serve_broker_with_agent_vm`] separately.
pub async fn run_with_agent_vm<S: SecretStore + Send + Sync + 'static>(
    socket_path: &Path,
    state: Arc<BrokerState<S>>,
    agent_vm: Option<Arc<AgentVmDaemon>>,
) -> io::Result<()> {
    let listener = prepare_broker_listener(socket_path).await?;
    serve_broker_with_agent_vm(listener, state, agent_vm).await
}

/// Bind the host socket without accepting requests yet. Run startup recovery after
/// this succeeds and before passing the listener to [`serve_broker_with_agent_vm`].
///
/// Creates a missing parent directory with mode `0700`. Refuses a parent with group
/// or other access bits and a socket that already accepts connections. Choose a
/// trusted directory. The mode check does not verify ownership or permissions on
/// its ancestors.
pub async fn prepare_broker_listener(socket_path: &Path) -> io::Result<UnixListener> {
    if let Some(parent) = socket_path.parent() {
        if !parent.exists() {
            std::fs::create_dir_all(parent)?;
            std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700))?;
        }
        // The socket is the auth boundary: any process that can reach the
        // parent directory can connect and request credentials. Refuse if
        // the parent has group or world access bits, even if we didn't
        // create it — we don't silently chmod a directory we don't own.
        // Operators can fix with: chmod 700 <parent>.
        let mode = std::fs::metadata(parent)?.permissions().mode();
        if mode & 0o077 != 0 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!(
                    "socket parent {} has group/world access bits (mode {:04o}); \
                     refusing to bind: any local user could connect to the credential \
                     socket. Fix with: chmod 700 {}",
                    parent.display(),
                    mode & 0o777,
                    parent.display()
                ),
            ));
        }
    }

    bind_socket(socket_path).await
}

/// Accept connections on an already bound socket. Each connection gets its own
/// task. An error in one task is logged and other connections continue. A listener
/// error stops the server.
pub async fn serve_broker_with_agent_vm<S: SecretStore + Send + Sync + 'static>(
    listener: UnixListener,
    state: Arc<BrokerState<S>>,
    agent_vm: Option<Arc<AgentVmDaemon>>,
) -> io::Result<()> {
    loop {
        let (stream, _) = listener.accept().await?;
        let state = Arc::clone(&state);
        let agent_vm = agent_vm.clone();
        tokio::spawn(async move {
            if let Err(e) = handle_connection(stream, state, agent_vm).await {
                tracing::warn!(error = %e, "broker connection handler error");
            }
        });
    }
}

#[cfg(test)]
mod approve_crash_tests;
#[cfg(test)]
mod approve_rival_tests;
#[cfg(test)]
mod capability_tests;
#[cfg(test)]
mod reconcile_tests;
#[cfg(test)]
mod run_agent_tests;
#[cfg(test)]
mod session_tests;
#[cfg(test)]
mod staged_push_approve_tests;
#[cfg(test)]
mod staged_push_list_tests;
#[cfg(test)]
mod staged_push_reject_tests;
#[cfg(test)]
mod test_support;
#[cfg(test)]
mod transport_tests;
