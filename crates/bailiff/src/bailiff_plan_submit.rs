//! Ask writ to run a planner and save its proposal under a new plan ID. Use
//! that ID to request a [review](crate::bailiff_plan_review::submit_review).

use std::path::Path;

use thiserror::Error;
use tokio::task::JoinError;

use crate::bailiff_plan_note::PlanId;
use crate::bailiff_plan_read::SummarizePlanError;
use crate::bailiff_plan_state::IllegalTransition;

use crate::bailiff_plan_write::WriteStageNoteError;
use crate::bailiff_repo_guard::PlanGuardError;
use crate::bailiff_stage::{
    AgentStage, OpenPlanStageError, OwnedSession, OwnedSessionRunError, StageNoteSlot,
    StageNoteTarget, StageRunInputs, open_plan_stage, run_under_owned_session,
};
use writ::agent_run::{AgentPrompt, RunPurpose};
use writ::core::{AgentKind, CapabilitySet, NotesRef, SessionId};
use writ::notes_repo::NotesRepo;
use writ::run_verify::AllowedSigners;
use writ::vm_git::GitObjectId;
use writ::writ_client::{RunAgentCompleted, WritClient, WritClientError};

/// The planner’s instructions, permissions and session settings for
/// [`submit_plan`].
#[derive(Debug)]
pub struct SubmitPlanInputs {
    /// The instructions writ will give to the planner, unchanged.
    pub prompt: AgentPrompt,
    /// Permissions requested for the planner. The CLI requests only
    /// `WorkspaceRead` for the selected repository.
    pub capabilities: Vec<CapabilitySet>,
    /// A label that identifies the run in both writ’s audit log and bailiff’s
    /// note.
    pub purpose: RunPurpose,
    /// The Git notes ref where writ stores signed results. The CLI uses
    /// `refs/notes/writ/v1/agent-outputs`.
    pub writ_output_ref: NotesRef,
    /// An optional label for finding the session in writ’s audit log.
    pub session_label: Option<String>,
    /// The identity to supply when opening the session. Writ may require it
    /// when a GitHub App registry is configured.
    pub session_agent_kind: Option<AgentKind>,
    /// The model name to record on the session.
    pub session_agent_model: Option<String>,
    /// An unused ID for the proposal. Generate one with [`PlanId::new`].
    pub plan_id: PlanId,
}

/// The saved submission and the writ run that produced it.
#[derive(Clone, Debug)]
pub struct SubmitPlanOutcome {
    /// The ID to use for the rest of the plan’s history.
    pub plan_id: PlanId,
    /// The object in bailiff’s repository that the submission note is
    /// attached to.
    pub plan_note_oid: GitObjectId,
    /// The planner’s session in writ’s audit log. Later stages get their own
    /// sessions.
    pub planner_session_id: SessionId,
    /// The object ID of writ’s output, the signed metadata and the signature.
    pub run: RunAgentCompleted,
}

/// Run the planner and save a submission after verifying writ’s signed result
/// against `allowed_signers`. Supply writ’s bare repository as
/// `writ_repo_path` and a separate repository for bailiff’s plan notes.
///
/// If the plan ID is already in use, bailiff stops before opening a session.
/// If the only failure was closing the session, the submission has already
/// been saved.
pub async fn submit_plan(
    client: &WritClient,
    bailiff_repo: std::sync::Arc<NotesRepo>,
    writ_repo_path: &Path,
    allowed_signers: AllowedSigners,
    inputs: SubmitPlanInputs,
) -> Result<SubmitPlanOutcome, SubmitPlanError> {
    // Keep the plan locked while the agent runs so another submitter can’t
    // start a planner with the same ID.
    let plan_id = inputs.plan_id;
    let mut guard =
        open_plan_stage(bailiff_repo, plan_id, AgentStage::Submit.precondition()).await?;

    let stage = run_under_owned_session(
        client,
        &mut guard,
        OwnedSession {
            label: inputs.session_label,
            agent_kind: inputs.session_agent_kind,
            agent_model: inputs.session_agent_model,
        },
        StageNoteTarget {
            slot: StageNoteSlot::Submission,
            plan_id,
            writ_repo_path: writ_repo_path.to_path_buf(),
            allowed_signers,
        },
        StageRunInputs {
            prompt: inputs.prompt,
            capabilities: inputs.capabilities,
            purpose: inputs.purpose,
            writ_output_ref: inputs.writ_output_ref,
        },
    )
    .await?;

    Ok(SubmitPlanOutcome {
        plan_id,
        plan_note_oid: stage.note_oid,
        planner_session_id: stage.session_id,
        run: stage.run,
    })
}

impl From<OpenPlanStageError> for SubmitPlanError {
    fn from(source: OpenPlanStageError) -> Self {
        match source {
            OpenPlanStageError::PlanLock(source) => Self::PlanLock(source),
            OpenPlanStageError::ReadTaskFailed(source) => Self::ReadTaskFailed(source),
            OpenPlanStageError::ReadPlanState(source) => Self::ReadPlanState(source),
            OpenPlanStageError::IllegalTransition { plan_id, source } => {
                Self::IllegalTransition { plan_id, source }
            }
        }
    }
}

impl From<OwnedSessionRunError> for SubmitPlanError {
    fn from(source: OwnedSessionRunError) -> Self {
        match source {
            OwnedSessionRunError::OpenSession(source) => Self::OpenSession(source),
            OwnedSessionRunError::RunAgent { session_id, source } => {
                Self::RunAgent { session_id, source }
            }
            OwnedSessionRunError::SessionIdMismatch {
                session_id,
                returned_session_id,
            } => Self::SessionIdMismatch {
                session_id,
                returned_session_id,
            },
            OwnedSessionRunError::WriteNote { session_id, source } => {
                Self::WritePlanNote { session_id, source }
            }
            OwnedSessionRunError::WriteTaskFailed { session_id, source } => {
                Self::WriteTaskFailed { session_id, source }
            }
            OwnedSessionRunError::CloseSession { session_id, source } => {
                Self::CloseSession { session_id, source }
            }
        }
    }
}

/// Why the submission failed. If a session was opened, bailiff tries to close
/// it before returning the error.
#[derive(Debug, Error)]
pub enum SubmitPlanError {
    /// Bailiff couldn’t acquire the plan lock. A busy lock causes a wait.
    #[error("locking plan: {0}")]
    PlanLock(#[source] PlanGuardError),
    /// The task reading the plan panicked or was cancelled.
    #[error("plan-state read task failed: {0}")]
    ReadTaskFailed(#[source] JoinError),
    /// Bailiff couldn’t read the notes that determine the plan’s state.
    #[error("reading the plan's state failed: {0}")]
    ReadPlanState(#[source] SummarizePlanError),
    /// The ID already has a Git ref. Choose a new plan ID.
    #[error("plan {plan_id}: {source}")]
    IllegalTransition {
        plan_id: PlanId,
        #[source]
        source: IllegalTransition,
    },
    /// Writ couldn’t open a session.
    #[error("opening writ session failed: {0}")]
    OpenSession(#[source] WritClientError),
    /// Writ couldn’t complete the request to run the planner.
    #[error("RunAgent RPC failed (session {session_id}): {source}")]
    RunAgent {
        session_id: SessionId,
        #[source]
        source: WritClientError,
    },
    /// The planner ran, but bailiff couldn’t verify or save the submission.
    #[error("writing the bailiff-side plan note failed (session {session_id}): {source}")]
    WritePlanNote {
        session_id: SessionId,
        #[source]
        source: WriteStageNoteError,
    },
    /// The task writing the note panicked or was cancelled. Inspect the plan
    /// before trying again.
    #[error("plan-note write task failed (session {session_id}): {source}")]
    WriteTaskFailed {
        session_id: SessionId,
        #[source]
        source: JoinError,
    },
    /// Bailiff saved the submission but couldn’t close the planner’s session.
    #[error("closing writ session {session_id} after plan submit failed: {source}")]
    CloseSession {
        session_id: SessionId,
        #[source]
        source: WritClientError,
    },
    /// The signed result belongs to a different session. Bailiff refused to
    /// record it.
    #[error(
        "broker returned signed metadata bound to session {returned_session_id}, \
         expected {session_id}"
    )]
    SessionIdMismatch {
        /// The session bailiff opened.
        session_id: SessionId,
        /// The session in writ’s signed result.
        returned_session_id: SessionId,
    },
}

#[cfg(test)]
mod end_to_end_tests {
    //! Run a real writ broker and check the submission note and session
    //! history. Even when the supplied keys can’t verify writ’s signature,
    //! bailiff should close the session.
    use std::sync::Arc;
    use std::time::Duration;
    use writ::test_support::{
        InMemorySecretStore, SpawnedBroker, cat_run_agent_spawn, claude_broker_state,
    };

    use wiremock::MockServer;

    use super::*;
    use crate::bailiff_plan_note::{PlanNote, plan_notes_ref};
    use crate::bailiff_plan_state::{PlanStage, PlanState};
    use crate::bailiff_plan_write::{FetchVerifyError, WriteStageNoteError};
    use writ::core::{AgentKind, CapabilitySet, NotesRef, RepoRef};
    use writ::notes_repo::NotesRepo;
    use writ::run_verify::AllowedSigners;
    use writ::server::BrokerState;
    use writ::signing::WritSigningKey;
    use writ::writ_client::WritClient;

    use writ::test_support::ED25519_OTHER_PUB as OTHER_PUB;
    use writ::test_support::ED25519_SIGNING_PEM as SIGNING_PEM;
    use writ::test_support::ED25519_SIGNING_PUB as SIGNING_PUB;

    /// Start the broker used by this test.
    async fn spawn_broker(
        tmp: &tempfile::TempDir,
        signing_key: WritSigningKey,
    ) -> (
        Arc<BrokerState<InMemorySecretStore>>,
        std::path::PathBuf,
        SpawnedBroker,
    ) {
        let writ_repo = NotesRepo::init_or_open(tmp.path().join("writ-bare")).unwrap();
        let github_server = MockServer::start().await;
        let mut state = claude_broker_state(&github_server.uri(), "o");
        state.notes_repo = Some(Arc::new(writ_repo));
        state.signing_key = Some(signing_key);
        state.run_agent_spawn = Some(cat_run_agent_spawn(tmp.path()));
        let state = Arc::new(state);
        let broker_task = SpawnedBroker::start(Arc::clone(&state)).await;
        let socket_path = broker_task.socket_path.clone();
        (state, socket_path, broker_task)
    }

    // The planner is `cat`, so the instructions we submit become the plan
    // text.
    #[tokio::test]
    async fn submit_plan_round_trips_through_open_run_write_close() {
        let tmp = tempfile::tempdir().unwrap();
        let signing_key = WritSigningKey::from_openssh_pem(SIGNING_PEM).unwrap();
        let (state, socket_path, broker_task) = spawn_broker(&tmp, signing_key.clone()).await;

        let bailiff_repo = NotesRepo::init_or_open(tmp.path().join("bailiff-bare")).unwrap();
        let bailiff = Arc::new(bailiff_repo);
        let writ_repo_path = state.notes_repo.as_ref().unwrap().path().to_path_buf();
        let allowed = AllowedSigners::from_openssh_lines(SIGNING_PUB).unwrap();
        let plan_id = PlanId::new();
        let inputs = SubmitPlanInputs {
            prompt: AgentPrompt::try_new("noop\n").unwrap(),
            capabilities: vec![CapabilitySet::WorkspaceRead {
                repo: RepoRef {
                    owner: "smaug123".into(),
                    name: "writ".into(),
                },
            }],
            purpose: "plan-submit".parse().unwrap(),
            writ_output_ref: NotesRef::try_new("refs/notes/writ/v1/agent-outputs").unwrap(),
            session_label: Some("plan-submit:test".into()),
            session_agent_kind: Some(AgentKind::Claude),
            session_agent_model: Some("claude-test".into()),
            plan_id,
        };

        let client = WritClient::new(&socket_path);
        let outcome = tokio::time::timeout(
            Duration::from_secs(15),
            submit_plan(
                &client,
                Arc::clone(&bailiff),
                &writ_repo_path,
                allowed,
                inputs,
            ),
        )
        .await
        .expect("submit_plan must complete within 15s")
        .expect("submit_plan must succeed under the trusted-signer keyring");

        assert_eq!(outcome.plan_id, plan_id);

        // The result should identify the session we opened.
        assert_eq!(
            outcome.run.signed_metadata.session_id, outcome.planner_session_id,
            "signed metadata must bind the session id bailiff opened",
        );

        // Plan note decodes from bailiff's repo and references the
        // writ-side OID writ returned.
        let bailiff_for_read = Arc::clone(&bailiff);
        let plan_ref = plan_notes_ref(plan_id);
        let oid = outcome.plan_note_oid.clone();
        let body = tokio::task::spawn_blocking(move || {
            let bailiff = &*bailiff_for_read;
            bailiff.read_note(&plan_ref, &oid)
        })
        .await
        .unwrap()
        .expect("bailiff-side plan note must be readable at the returned OID");
        let note = PlanNote::from_canonical_bytes(&body).unwrap();
        assert_eq!(note.plan_id, plan_id);
        assert_eq!(note.purpose, "plan-submit");
        assert_eq!(note.writ_output_oid, outcome.run.output_oid);
        assert_eq!(note.signed_metadata, outcome.run.signed_metadata);
        assert_eq!(note.signature, outcome.run.signature);

        // Writ's audit log recorded the session bailiff opened and
        // shows it as closed — confirms `CloseSession` ran.
        let audit = Arc::clone(&state.audit);
        let session_id = outcome.planner_session_id;
        let session_row = tokio::task::spawn_blocking(move || audit.get_session(session_id))
            .await
            .unwrap()
            .expect("session row read must succeed")
            .expect("session must exist in audit log");
        assert!(
            session_row.closed_at.is_some(),
            "session must be closed after submit_plan returns"
        );

        broker_task.stop().await;
    }

    // Reject a duplicate before the planner can run again.
    #[tokio::test]
    async fn submit_plan_refuses_a_duplicate_plan_id_before_running_the_planner() {
        let tmp = tempfile::tempdir().unwrap();
        let signing_key = WritSigningKey::from_openssh_pem(SIGNING_PEM).unwrap();
        let (state, socket_path, broker_task) = spawn_broker(&tmp, signing_key.clone()).await;

        let bailiff_repo = NotesRepo::init_or_open(tmp.path().join("bailiff-bare")).unwrap();
        let bailiff = Arc::new(bailiff_repo);
        let writ_repo_path = state.notes_repo.as_ref().unwrap().path().to_path_buf();
        let allowed = AllowedSigners::from_openssh_lines(SIGNING_PUB).unwrap();
        let plan_id = PlanId::new();
        let inputs = || SubmitPlanInputs {
            prompt: AgentPrompt::try_new("noop\n").unwrap(),
            capabilities: vec![CapabilitySet::WorkspaceRead {
                repo: RepoRef {
                    owner: "smaug123".into(),
                    name: "writ".into(),
                },
            }],
            purpose: "plan-submit".parse().unwrap(),
            writ_output_ref: NotesRef::try_new("refs/notes/writ/v1/agent-outputs").unwrap(),
            session_label: None,
            session_agent_kind: Some(AgentKind::Claude),
            session_agent_model: None,
            plan_id,
        };

        let client = WritClient::new(&socket_path);
        let first = tokio::time::timeout(
            Duration::from_secs(15),
            submit_plan(
                &client,
                Arc::clone(&bailiff),
                &writ_repo_path,
                allowed.clone(),
                inputs(),
            ),
        )
        .await
        .expect("first submit_plan must return within 15s")
        .expect("first submit_plan must succeed");

        let err = tokio::time::timeout(
            Duration::from_secs(15),
            submit_plan(
                &client,
                Arc::clone(&bailiff),
                &writ_repo_path,
                allowed,
                inputs(),
            ),
        )
        .await
        .expect("second submit_plan must return within 15s")
        .expect_err("a duplicate plan id must be refused");

        match &err {
            SubmitPlanError::IllegalTransition {
                plan_id: found,
                source,
            } => {
                assert_eq!(*found, plan_id);
                assert_eq!(source.state, PlanState::Submitted);
                assert_eq!(source.stage, PlanStage::Submit);
            }
            other => panic!("expected IllegalTransition, got: {other:?}"),
        }

        // The first planner session is the only one, and it closed
        // cleanly. A pre-slice-1 binary would have opened a second.
        let first_session = first.planner_session_id;
        let audit = Arc::clone(&state.audit);
        let row = tokio::task::spawn_blocking(move || audit.get_session(first_session))
            .await
            .unwrap()
            .expect("session row read must succeed")
            .expect("first planner session must exist");
        assert!(row.closed_at.is_some());

        broker_task.stop().await;
    }

    // Use a different signing key to force a failure after the planner has
    // run.
    #[tokio::test]
    async fn submit_plan_closes_session_on_write_plan_note_failure() {
        let tmp = tempfile::tempdir().unwrap();
        let signing_key = WritSigningKey::from_openssh_pem(SIGNING_PEM).unwrap();
        let (state, socket_path, broker_task) = spawn_broker(&tmp, signing_key.clone()).await;

        let bailiff_repo = NotesRepo::init_or_open(tmp.path().join("bailiff-bare")).unwrap();
        let bailiff = Arc::new(bailiff_repo);
        let writ_repo_path = state.notes_repo.as_ref().unwrap().path().to_path_buf();
        // The other key is on the keyring — writ signs with the
        // primary key — so verification fails with `UnknownSigner`.
        let allowed = AllowedSigners::from_openssh_lines(OTHER_PUB).unwrap();
        let plan_id = PlanId::new();
        let inputs = SubmitPlanInputs {
            prompt: AgentPrompt::try_new("noop\n").unwrap(),
            capabilities: vec![CapabilitySet::WorkspaceRead {
                repo: RepoRef {
                    owner: "smaug123".into(),
                    name: "writ".into(),
                },
            }],
            purpose: "plan-submit".parse().unwrap(),
            writ_output_ref: NotesRef::try_new("refs/notes/writ/v1/agent-outputs").unwrap(),
            session_label: None,
            // A broker with a GitHub App registry needs an agent identity to
            // open a session.
            session_agent_kind: Some(AgentKind::Claude),
            session_agent_model: None,
            plan_id,
        };

        let client = WritClient::new(&socket_path);
        let err = tokio::time::timeout(
            Duration::from_secs(15),
            submit_plan(
                &client,
                Arc::clone(&bailiff),
                &writ_repo_path,
                allowed,
                inputs,
            ),
        )
        .await
        .expect("submit_plan must return within 15s")
        .expect_err("untrusted signer must surface as WritePlanNote(Verify(_))");

        // Use the session ID from the error to check the audit log.
        let session_id = match &err {
            SubmitPlanError::WritePlanNote {
                session_id,
                source: WriteStageNoteError::FetchVerify(FetchVerifyError::Verify(_)),
            } => *session_id,
            other => panic!("expected WritePlanNote{{Verify}}, got {other:?}"),
        };

        let audit = Arc::clone(&state.audit);
        let session_row = tokio::task::spawn_blocking(move || audit.get_session(session_id))
            .await
            .unwrap()
            .expect("session row read must succeed")
            .expect("session must exist in audit log");
        assert!(
            session_row.closed_at.is_some(),
            "submit_plan must close its session even when write_plan_note fails",
        );

        broker_task.stop().await;
    }
}

#[cfg(test)]
mod session_mismatch_tests {
    //! A real broker honours the session ID it receives. Script a broker that
    //! opens one session and returns the result of another. Bailiff should
    //! report both IDs and still close the session it opened.
    use std::path::PathBuf;
    use std::sync::Arc;
    use std::time::Duration;
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    use tokio::net::UnixListener;
    use tokio::sync::Mutex as AsyncMutex;
    use tokio::task::JoinHandle;

    use super::*;
    use writ::agent_run::AgentPrompt;
    use writ::core::{
        AgentKind, CapabilitySet, NotesRef, RepoRef, Sha256Hex, SshKeyFingerprint, SshSignature,
        UnixMillis,
    };
    use writ::notes_repo::NotesRepo;
    use writ::protocol::{ClientMessage, ServerMessage, SignedRunMetadata};
    use writ::run_verify::AllowedSigners;
    use writ::vm_git::GitObjectId;

    use writ::test_support::ED25519_SIGNING_PUB as SIGNING_PUB;

    /// Record one request per connection and return the next scripted reply.
    struct StubBroker {
        socket_path: PathBuf,
        requests: Arc<AsyncMutex<Vec<ClientMessage>>>,
        _task: JoinHandle<()>,
        _dir: tempfile::TempDir,
    }

    impl StubBroker {
        async fn start(replies: Vec<ServerMessage>) -> Self {
            use std::os::unix::fs::PermissionsExt;
            let dir = tempfile::tempdir().unwrap();
            std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
            let socket_path = dir.path().join("writ.sock");
            let listener = UnixListener::bind(&socket_path).unwrap();
            let requests = Arc::new(AsyncMutex::new(Vec::new()));
            let req_clone = Arc::clone(&requests);
            let mut replies = replies.into_iter();
            let task = tokio::spawn(async move {
                while let Ok((stream, _)) = listener.accept().await {
                    let Some(reply) = replies.next() else {
                        return;
                    };
                    let (reader, mut writer) = stream.into_split();
                    let mut reader = BufReader::new(reader);
                    // Complete the version handshake before recording the
                    // request.
                    if !writ::server::answer_host_handshake(&mut reader, &mut writer)
                        .await
                        .unwrap_or(false)
                    {
                        continue;
                    }
                    let mut lines = reader.lines();
                    if let Ok(Some(line)) = lines.next_line().await
                        && let Ok(msg) = serde_json::from_str::<ClientMessage>(&line)
                    {
                        req_clone.lock().await.push(msg);
                    }
                    let mut json = serde_json::to_string(&reply).unwrap();
                    json.push('\n');
                    let _ = writer.write_all(json.as_bytes()).await;
                    let _ = writer.shutdown().await;
                }
            });
            Self {
                socket_path,
                requests,
                _task: task,
                _dir: dir,
            }
        }

        async fn observed(&self) -> Vec<ClientMessage> {
            self.requests.lock().await.clone()
        }
    }

    fn sample_oid() -> GitObjectId {
        std::iter::repeat_n('a', 40)
            .collect::<String>()
            .parse()
            .unwrap()
    }

    fn sample_signed_metadata(session_id: SessionId) -> SignedRunMetadata {
        SignedRunMetadata {
            run_id: "f2f2f2f2-0000-0000-0000-000000000001".parse().unwrap(),
            session_id,
            prompt_sha256: Sha256Hex::try_new(std::iter::repeat_n('a', 64).collect::<String>())
                .unwrap(),
            output_envelope_sha256: Sha256Hex::try_new(
                std::iter::repeat_n('b', 64).collect::<String>(),
            )
            .unwrap(),
            capabilities: Vec::new(),
            exit_code: 0,
            completed_at: UnixMillis::from_millis(1_700_000_000_000),
            signing_key_fingerprint: SshKeyFingerprint::try_new(
                "SHA256:Wn0p0WC9F8bJ35rwTRsLP6w8b9ZsZh4HX0FYpC0Zg",
            )
            .unwrap(),
        }
    }

    fn sample_signature() -> SshSignature {
        SshSignature::try_new(
            "-----BEGIN SSH SIGNATURE-----\nU1NIU0lHAAAAAQ...\n-----END SSH SIGNATURE-----",
        )
        .unwrap()
    }

    // A mismatched result must still trigger cleanup.
    #[tokio::test]
    async fn submit_plan_rejects_mismatched_session_id_and_still_closes_session() {
        let opened_id = SessionId::new();
        let mismatched_id = SessionId::new();
        assert_ne!(opened_id, mismatched_id);

        let broker = StubBroker::start(vec![
            ServerMessage::SessionOpened {
                session_id: opened_id,
            },
            ServerMessage::RunAgentCompleted {
                output_oid: sample_oid(),
                signed_metadata: sample_signed_metadata(mismatched_id),
                signature: sample_signature(),
            },
            ServerMessage::SessionClosed,
        ])
        .await;

        // The session check runs before fetching the note or checking its
        // signature.
        let tmp = tempfile::tempdir().unwrap();
        let bailiff_repo = NotesRepo::init_or_open(tmp.path().join("bailiff-bare")).unwrap();
        let bailiff = Arc::new(bailiff_repo);
        let allowed = AllowedSigners::from_openssh_lines(SIGNING_PUB).unwrap();
        let writ_repo_path = tmp.path().join("writ-bare-never-read");

        let inputs = SubmitPlanInputs {
            prompt: AgentPrompt::try_new("noop\n").unwrap(),
            capabilities: vec![CapabilitySet::WorkspaceRead {
                repo: RepoRef {
                    owner: "smaug123".into(),
                    name: "writ".into(),
                },
            }],
            purpose: "plan-submit".parse().unwrap(),
            writ_output_ref: NotesRef::try_new("refs/notes/writ/v1/agent-outputs").unwrap(),
            session_label: None,
            session_agent_kind: Some(AgentKind::Claude),
            session_agent_model: None,
            plan_id: PlanId::new(),
        };

        let client = WritClient::new(&broker.socket_path);
        let err = tokio::time::timeout(
            Duration::from_secs(5),
            submit_plan(
                &client,
                Arc::clone(&bailiff),
                &writ_repo_path,
                allowed,
                inputs,
            ),
        )
        .await
        .expect("submit_plan must complete within 5s")
        .expect_err("mismatched session id must surface as SessionIdMismatch");

        match err {
            SubmitPlanError::SessionIdMismatch {
                session_id,
                returned_session_id,
            } => {
                assert_eq!(session_id, opened_id);
                assert_eq!(returned_session_id, mismatched_id);
            }
            other => panic!("expected SessionIdMismatch, got {other:?}"),
        }

        // The last request should close the original session.
        let seen = broker.observed().await;
        assert_eq!(seen.len(), 3, "expected three RPCs, got {seen:?}");
        assert!(
            matches!(seen[0], ClientMessage::OpenSession { .. }),
            "first RPC was not OpenSession: {:?}",
            seen[0],
        );
        match &seen[1] {
            ClientMessage::RunAgent { session_id, .. } => assert_eq!(
                *session_id,
                Some(opened_id),
                "RunAgent must thread the opened session id",
            ),
            other => panic!("expected RunAgent, got {other:?}"),
        }
        match &seen[2] {
            ClientMessage::CloseSession { session_id } => assert_eq!(*session_id, opened_id),
            other => panic!("expected CloseSession, got {other:?}"),
        }
    }
}
