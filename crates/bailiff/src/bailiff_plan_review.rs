//! Ask a reviewer to assess a submitted plan. The operator uses the review to
//! decide whether to accept the plan. Only the original plan and the
//! operator’s instructions go to an implementer.

use std::path::Path;
use std::sync::Arc;

use thiserror::Error;
use tokio::task::JoinError;

use crate::bailiff_plan_note::PlanId;
use crate::bailiff_plan_read::{ReadPlanBodyError, ReadPlanError, SummarizePlanError};
use crate::bailiff_plan_state::IllegalTransition;
use crate::bailiff_plan_write::WriteStageNoteError;
use crate::bailiff_repo_guard::PlanGuardError;
use crate::bailiff_stage::{
    ComposePlanPromptError, OpenPlanStageError, OwnedSession, OwnedSessionRunError, PlanBodyStage,
    StageNoteSlot, StageNoteTarget, StageRunInputs, compose_with_plan_body, open_plan_stage,
    run_under_owned_session,
};
use writ::agent_run::{AgentPrompt, AgentPromptError, RunPurpose};
use writ::core::{AgentKind, CapabilitySet, NotesRef, SessionId};
use writ::notes_repo::NotesRepo;
use writ::run_verify::AllowedSigners;
use writ::vm_git::GitObjectId;
use writ::writ_client::{RunAgentCompleted, WritClient, WritClientError};

/// The plan to review and the settings for a new reviewer session.
#[derive(Debug)]
pub struct SubmitReviewInputs {
    /// The ID returned by
    /// [`submit_plan`](crate::bailiff_plan_submit::submit_plan). Each plan
    /// can be reviewed once.
    pub plan_id: PlanId,
    /// What to ask the reviewer. Leave room in the prompt for the verified
    /// plan and its heading.
    pub reviewer_instructions: AgentPrompt,
    /// Permissions requested for the reviewer. The CLI requests only
    /// `WorkspaceRead` for the selected repository.
    pub capabilities: Vec<CapabilitySet>,
    /// A label that identifies the run in both writ’s audit log and bailiff’s
    /// note.
    pub purpose: RunPurpose,
    /// The Git notes ref for the planner’s signed result and this run’s
    /// result. Use the same ref you supplied at submission.
    pub writ_output_ref: NotesRef,
    /// An optional label for finding the session in writ’s audit log.
    pub session_label: Option<String>,
    /// The identity to supply when opening the session. Writ may require it
    /// when a GitHub App registry is configured.
    pub session_agent_kind: Option<AgentKind>,
    /// The model name to record on the session.
    pub session_agent_model: Option<String>,
}

/// The saved review and the writ run that produced it.
#[derive(Clone, Debug)]
pub struct SubmitReviewOutcome {
    /// The plan the reviewer assessed.
    pub plan_id: PlanId,
    /// The object in bailiff’s repository that the review note is attached
    /// to.
    pub review_note_oid: GitObjectId,
    /// The reviewer’s session in writ’s audit log.
    pub reviewer_session_id: SessionId,
    /// The object ID of writ’s output, the signed metadata and the signature.
    pub run: RunAgentCompleted,
}

/// Run a reviewer on a submitted plan and record the result. Bailiff fetches
/// the planner’s output from `writ_repo_path` and verifies it against
/// `allowed_signers` before opening the reviewer’s session. The reviewer sees
/// your instructions followed by a `Proposed plan` heading and the plan text.
///
/// Bailiff verifies the review before recording it. If only closing the
/// reviewer’s session fails, the review has already been saved.
pub async fn submit_review(
    client: &WritClient,
    bailiff_repo: Arc<NotesRepo>,
    writ_repo_path: &Path,
    allowed_signers: AllowedSigners,
    inputs: SubmitReviewInputs,
) -> Result<SubmitReviewOutcome, SubmitReviewError> {
    // Keep the guard through the write so two callers can’t both start a
    // review.
    let plan_id = inputs.plan_id;
    let mut guard = open_plan_stage(
        bailiff_repo,
        plan_id,
        PlanBodyStage::Review.stage().precondition(),
    )
    .await?;

    // A bad submission should fail before we open a session.
    let reviewer_prompt = compose_with_plan_body(
        &mut guard,
        writ_repo_path,
        &inputs.writ_output_ref,
        &allowed_signers,
        plan_id,
        inputs.reviewer_instructions,
        PlanBodyStage::Review,
    )
    .await?;

    let stage = run_under_owned_session(
        client,
        &mut guard,
        OwnedSession {
            label: inputs.session_label,
            agent_kind: inputs.session_agent_kind,
            agent_model: inputs.session_agent_model,
        },
        StageNoteTarget {
            slot: StageNoteSlot::Review,
            plan_id,
            writ_repo_path: writ_repo_path.to_path_buf(),
            allowed_signers,
        },
        StageRunInputs {
            prompt: reviewer_prompt,
            capabilities: inputs.capabilities,
            purpose: inputs.purpose,
            writ_output_ref: inputs.writ_output_ref,
        },
    )
    .await?;

    Ok(SubmitReviewOutcome {
        plan_id,
        review_note_oid: stage.note_oid,
        reviewer_session_id: stage.session_id,
        run: stage.run,
    })
}

impl From<OpenPlanStageError> for SubmitReviewError {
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

impl From<ComposePlanPromptError> for SubmitReviewError {
    fn from(source: ComposePlanPromptError) -> Self {
        match source {
            ComposePlanPromptError::ReadTaskFailed(source) => Self::ReadTaskFailed(source),
            ComposePlanPromptError::ReadPlanNote(source) => Self::ReadPlanNote(source),
            ComposePlanPromptError::ReadPlanEnvelope(source) => Self::ReadPlanEnvelope(source),
            ComposePlanPromptError::ComposePrompt(source) => Self::ComposeReviewerPrompt(source),
        }
    }
}

impl From<OwnedSessionRunError> for SubmitReviewError {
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
                Self::WriteReviewNote { session_id, source }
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

/// Why the review failed. If a session was opened, bailiff tries to close it
/// before returning the error.
#[derive(Debug, Error)]
pub enum SubmitReviewError {
    /// Bailiff couldn’t acquire the plan lock. A busy lock causes a wait.
    #[error("locking plan: {0}")]
    PlanLock(#[source] PlanGuardError),
    /// The task reading the plan panicked or was cancelled.
    #[error("plan-body read task failed: {0}")]
    ReadTaskFailed(#[source] JoinError),
    /// Bailiff couldn’t read the local submission.
    #[error("reading the plan submission note failed: {0}")]
    ReadPlanNote(#[source] ReadPlanError),
    /// Bailiff couldn’t read the notes that determine the plan’s state.
    #[error("reading the plan's state failed: {0}")]
    ReadPlanState(#[source] SummarizePlanError),
    /// A review requires a submitted plan with no previous review.
    #[error("plan {plan_id}: {source}")]
    IllegalTransition {
        plan_id: PlanId,
        #[source]
        source: IllegalTransition,
    },
    /// Bailiff couldn’t retrieve a complete, verified plan from writ.
    #[error("reading the planner envelope failed: {0}")]
    ReadPlanEnvelope(#[source] ReadPlanBodyError),
    /// The combined instructions and plan failed validation, for example
    /// because the prompt was too long.
    #[error("composing the reviewer prompt failed: {0}")]
    ComposeReviewerPrompt(#[source] AgentPromptError),
    /// Writ couldn’t open a session.
    #[error("opening writ session failed: {0}")]
    OpenSession(#[source] WritClientError),
    /// Writ couldn’t complete the request to run the reviewer.
    #[error("RunAgent RPC failed (session {session_id}): {source}")]
    RunAgent {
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
    /// The reviewer ran, but bailiff couldn’t verify or save the review.
    #[error("writing the bailiff-side review note failed (session {session_id}): {source}")]
    WriteReviewNote {
        session_id: SessionId,
        #[source]
        source: WriteStageNoteError,
    },
    /// The task writing the note panicked or was cancelled. Inspect the plan
    /// before trying again.
    #[error("review-note write task failed (session {session_id}): {source}")]
    WriteTaskFailed {
        session_id: SessionId,
        #[source]
        source: JoinError,
    },
    /// Bailiff saved the review but couldn’t close the reviewer’s session.
    #[error("closing writ session {session_id} after review submit failed: {source}")]
    CloseSession {
        session_id: SessionId,
        #[source]
        source: WritClientError,
    },
}

#[cfg(test)]
mod end_to_end_tests {
    //! Use a real writ broker to check the review note and the reviewer’s
    //! session.
    use std::sync::Arc;
    use std::time::Duration;
    use writ::test_support::{
        InMemorySecretStore, SpawnedBroker, cat_run_agent_spawn, claude_broker_state,
    };

    use wiremock::MockServer;

    use super::*;
    use crate::bailiff_decision::{Decider, Decision};
    use crate::bailiff_plan_note::{DecisionNote, ReviewNote, plan_notes_ref};
    use crate::bailiff_plan_state::{PlanStage, PlanState};
    use crate::bailiff_plan_submit::{SubmitPlanInputs, submit_plan};
    use crate::bailiff_plan_write::write_decision_note;
    use writ::core::UnixMillis;
    use writ::core::{AgentKind, CapabilitySet, NotesRef, RepoRef};
    use writ::notes_repo::NotesRepo;
    use writ::run_verify::AllowedSigners;
    use writ::server::BrokerState;
    use writ::signing::WritSigningKey;
    use writ::writ_client::WritClient;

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

    /// Submit a plan through writ so the reviewer has a signed plan to read.
    async fn record_acceptance(bailiff: &Arc<NotesRepo>, plan_id: PlanId) {
        let bailiff = Arc::clone(bailiff);
        let note = DecisionNote {
            plan_id,
            outcome: Decision::Accepted,
            decider: Decider::try_new("cli:test").unwrap(),
            decided_at: UnixMillis::from_millis(1_700_000_000_000),
        };
        tokio::task::spawn_blocking(move || {
            write_decision_note(&bailiff, &note)
                .expect("write_decision_note must succeed for the fixture");
        })
        .await
        .unwrap();
    }

    async fn record_submission(
        bailiff: &Arc<NotesRepo>,
        client: &WritClient,
        writ_repo_path: &Path,
        allowed: &AllowedSigners,
        plan_body: &str,
    ) -> PlanId {
        let plan_id = PlanId::new();
        let inputs = SubmitPlanInputs {
            prompt: AgentPrompt::try_new(plan_body).unwrap(),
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
        submit_plan(
            client,
            Arc::clone(bailiff),
            writ_repo_path,
            allowed.clone(),
            inputs,
        )
        .await
        .expect("submit_plan must succeed for the submission fixture");
        plan_id
    }

    // The stored note should point to the reviewer’s result and the session
    // should be closed.
    #[tokio::test]
    async fn submit_review_round_trips_through_open_run_write_close() {
        let tmp = tempfile::tempdir().unwrap();
        let signing_key = WritSigningKey::from_openssh_pem(SIGNING_PEM).unwrap();
        let (state, socket_path, broker_task) = spawn_broker(&tmp, signing_key.clone()).await;

        let bailiff_repo = NotesRepo::init_or_open(tmp.path().join("bailiff-bare")).unwrap();
        let bailiff = Arc::new(bailiff_repo);
        let writ_repo_path = state.notes_repo.as_ref().unwrap().path().to_path_buf();
        let allowed = AllowedSigners::from_openssh_lines(SIGNING_PUB).unwrap();
        let client = WritClient::new(&socket_path);

        // The planner is `cat`, so the instructions we submit become the plan
        // text.
        let plan_body = "# Plan\n\nReplace bar with baz.\n";
        let plan_id =
            record_submission(&bailiff, &client, &writ_repo_path, &allowed, plan_body).await;

        let inputs = SubmitReviewInputs {
            plan_id,
            reviewer_instructions: AgentPrompt::try_new("Evaluate the plan.").unwrap(),
            capabilities: vec![CapabilitySet::WorkspaceRead {
                repo: RepoRef {
                    owner: "smaug123".into(),
                    name: "writ".into(),
                },
            }],
            purpose: "plan-review".parse().unwrap(),
            writ_output_ref: NotesRef::try_new("refs/notes/writ/v1/agent-outputs").unwrap(),
            session_label: Some("plan-review:test".into()),
            session_agent_kind: Some(AgentKind::Claude),
            session_agent_model: Some("claude-test".into()),
        };

        let outcome = tokio::time::timeout(
            Duration::from_secs(15),
            submit_review(
                &client,
                Arc::clone(&bailiff),
                &writ_repo_path,
                allowed.clone(),
                inputs,
            ),
        )
        .await
        .expect("submit_review must complete within 15s")
        .expect("submit_review must succeed under the trusted-signer keyring");

        assert_eq!(outcome.plan_id, plan_id);
        assert_eq!(
            outcome.run.signed_metadata.session_id, outcome.reviewer_session_id,
            "signed metadata must bind the session id bailiff opened",
        );

        // Review note decodes from bailiff's repo and references the
        // writ-side OID writ returned for the reviewer run.
        let bailiff_for_read = Arc::clone(&bailiff);
        let plan_ref = plan_notes_ref(plan_id);
        let oid = outcome.review_note_oid.clone();
        let body = tokio::task::spawn_blocking(move || {
            let bailiff = &*bailiff_for_read;
            bailiff.read_note(&plan_ref, &oid)
        })
        .await
        .unwrap()
        .expect("bailiff-side review note must be readable at the returned OID");
        let note = ReviewNote::from_canonical_bytes(&body).unwrap();
        assert_eq!(note.plan_id, plan_id);
        assert_eq!(note.purpose, "plan-review");
        assert_eq!(note.writ_output_oid, outcome.run.output_oid);
        assert_eq!(note.signed_metadata, outcome.run.signed_metadata);
        assert_eq!(note.signature, outcome.run.signature);

        // Writ's audit log records the reviewer session as closed.
        let audit = Arc::clone(&state.audit);
        let session_id = outcome.reviewer_session_id;
        let session_row = tokio::task::spawn_blocking(move || audit.get_session(session_id))
            .await
            .unwrap()
            .expect("session row read must succeed")
            .expect("reviewer session must exist in audit log");
        assert!(
            session_row.closed_at.is_some(),
            "reviewer session must be closed after submit_review returns"
        );

        broker_task.stop().await;
    }

    // A decision rules out another review.
    #[tokio::test]
    async fn submit_review_refuses_a_decided_plan_before_opening_a_session() {
        let tmp = tempfile::tempdir().unwrap();
        let signing_key = WritSigningKey::from_openssh_pem(SIGNING_PEM).unwrap();
        let (state, socket_path, broker_task) = spawn_broker(&tmp, signing_key.clone()).await;

        let bailiff_repo = NotesRepo::init_or_open(tmp.path().join("bailiff-bare")).unwrap();
        let bailiff = Arc::new(bailiff_repo);
        let writ_repo_path = state.notes_repo.as_ref().unwrap().path().to_path_buf();
        let allowed = AllowedSigners::from_openssh_lines(SIGNING_PUB).unwrap();
        let client = WritClient::new(&socket_path);

        let plan_body = "# Plan\n\nReplace bar with baz.\n";
        let plan_id =
            record_submission(&bailiff, &client, &writ_repo_path, &allowed, plan_body).await;

        let inputs = || SubmitReviewInputs {
            plan_id,
            reviewer_instructions: AgentPrompt::try_new("Evaluate.").unwrap(),
            capabilities: vec![CapabilitySet::WorkspaceRead {
                repo: RepoRef {
                    owner: "smaug123".into(),
                    name: "writ".into(),
                },
            }],
            purpose: "plan-review".parse().unwrap(),
            writ_output_ref: NotesRef::try_new("refs/notes/writ/v1/agent-outputs").unwrap(),
            session_label: None,
            session_agent_kind: Some(AgentKind::Claude),
            session_agent_model: None,
        };

        tokio::time::timeout(
            Duration::from_secs(15),
            submit_review(
                &client,
                Arc::clone(&bailiff),
                &writ_repo_path,
                allowed.clone(),
                inputs(),
            ),
        )
        .await
        .expect("the first review must return within 15s")
        .expect("the first review must succeed");

        record_acceptance(&bailiff, plan_id).await;

        let err = tokio::time::timeout(
            Duration::from_secs(15),
            submit_review(
                &client,
                Arc::clone(&bailiff),
                &writ_repo_path,
                allowed,
                inputs(),
            ),
        )
        .await
        .expect("submit_review must return within 15s")
        .expect_err("a decided plan must not be reviewable again");

        match &err {
            SubmitReviewError::IllegalTransition {
                plan_id: found,
                source,
            } => {
                assert_eq!(*found, plan_id);
                assert_eq!(source.state, PlanState::Accepted);
                assert_eq!(source.stage, PlanStage::Review);
                // Must not recommend a later stage; the remedy is a
                // fresh plan.
                let msg = source.to_string();
                assert!(msg.contains("already past"), "{msg}");
                assert!(!msg.contains("first"), "{msg}");
            }
            other => panic!("expected IllegalTransition, got: {other:?}"),
        }

        broker_task.stop().await;
    }

    // An unused plan ID must fail before writ is contacted.
    #[tokio::test]
    async fn submit_review_returns_plan_submission_missing_without_opening_session() {
        let tmp = tempfile::tempdir().unwrap();
        let signing_key = WritSigningKey::from_openssh_pem(SIGNING_PEM).unwrap();
        let (state, socket_path, broker_task) = spawn_broker(&tmp, signing_key.clone()).await;

        let bailiff_repo = NotesRepo::init_or_open(tmp.path().join("bailiff-bare")).unwrap();
        let bailiff = Arc::new(bailiff_repo);
        let writ_repo_path = state.notes_repo.as_ref().unwrap().path().to_path_buf();
        let allowed = AllowedSigners::from_openssh_lines(SIGNING_PUB).unwrap();
        let client = WritClient::new(&socket_path);
        let plan_id = PlanId::new();

        let inputs = SubmitReviewInputs {
            plan_id,
            reviewer_instructions: AgentPrompt::try_new("Evaluate.").unwrap(),
            capabilities: vec![CapabilitySet::WorkspaceRead {
                repo: RepoRef {
                    owner: "smaug123".into(),
                    name: "writ".into(),
                },
            }],
            purpose: "plan-review".parse().unwrap(),
            writ_output_ref: NotesRef::try_new("refs/notes/writ/v1/agent-outputs").unwrap(),
            session_label: None,
            session_agent_kind: Some(AgentKind::Claude),
            session_agent_model: None,
        };
        let err = tokio::time::timeout(
            Duration::from_secs(15),
            submit_review(
                &client,
                Arc::clone(&bailiff),
                &writ_repo_path,
                allowed,
                inputs,
            ),
        )
        .await
        .expect("submit_review must return within 15s")
        .expect_err("missing submission must surface as IllegalTransition");

        match err {
            SubmitReviewError::IllegalTransition {
                plan_id: found,
                source,
            } => {
                assert_eq!(found, plan_id);
                assert_eq!(source.state, PlanState::Absent);
                assert_eq!(source.stage, PlanStage::Review);
            }
            other => panic!("expected IllegalTransition, got: {other:?}"),
        }

        broker_task.stop().await;
    }

    // A second review must stop before starting another agent. The first note
    // must still point to the original reviewer’s result.
    #[tokio::test]
    async fn submit_review_refuses_a_duplicate_before_opening_a_session() {
        let tmp = tempfile::tempdir().unwrap();
        let signing_key = WritSigningKey::from_openssh_pem(SIGNING_PEM).unwrap();
        let (state, socket_path, broker_task) = spawn_broker(&tmp, signing_key.clone()).await;

        let bailiff_repo = NotesRepo::init_or_open(tmp.path().join("bailiff-bare")).unwrap();
        let bailiff = Arc::new(bailiff_repo);
        let writ_repo_path = state.notes_repo.as_ref().unwrap().path().to_path_buf();
        let allowed = AllowedSigners::from_openssh_lines(SIGNING_PUB).unwrap();
        let client = WritClient::new(&socket_path);

        let plan_body = "# Plan\n\nReplace bar with baz.\n";
        let plan_id =
            record_submission(&bailiff, &client, &writ_repo_path, &allowed, plan_body).await;

        let inputs = || SubmitReviewInputs {
            plan_id,
            reviewer_instructions: AgentPrompt::try_new("Evaluate.").unwrap(),
            capabilities: vec![CapabilitySet::WorkspaceRead {
                repo: RepoRef {
                    owner: "smaug123".into(),
                    name: "writ".into(),
                },
            }],
            purpose: "plan-review".parse().unwrap(),
            writ_output_ref: NotesRef::try_new("refs/notes/writ/v1/agent-outputs").unwrap(),
            session_label: None,
            session_agent_kind: Some(AgentKind::Claude),
            session_agent_model: None,
        };

        let first = tokio::time::timeout(
            Duration::from_secs(15),
            submit_review(
                &client,
                Arc::clone(&bailiff),
                &writ_repo_path,
                allowed.clone(),
                inputs(),
            ),
        )
        .await
        .expect("first submit_review must return within 15s")
        .expect("first submit_review must succeed");

        let err = tokio::time::timeout(
            Duration::from_secs(15),
            submit_review(
                &client,
                Arc::clone(&bailiff),
                &writ_repo_path,
                allowed.clone(),
                inputs(),
            ),
        )
        .await
        .expect("second submit_review must return within 15s")
        .expect_err("second submit_review must reject the duplicate");

        match &err {
            SubmitReviewError::IllegalTransition {
                plan_id: found,
                source,
            } => {
                assert_eq!(*found, plan_id);
                assert_eq!(source.state, PlanState::Reviewed);
                assert_eq!(source.stage, PlanStage::Review);
            }
            other => panic!("expected IllegalTransition, got: {other:?}"),
        }

        // The original reviewer’s session should still be the one recorded.
        let first_session = first.reviewer_session_id;
        let audit = Arc::clone(&state.audit);
        let session_row = tokio::task::spawn_blocking(move || audit.get_session(first_session))
            .await
            .unwrap()
            .expect("session row read must succeed")
            .expect("first reviewer session must exist in audit log");
        assert!(
            session_row.closed_at.is_some(),
            "the first reviewer session must have closed cleanly",
        );

        // The first review note is untouched: the gate refused the
        // duplicate rather than overwriting.
        let bailiff_for_read = Arc::clone(&bailiff);
        let note_after = tokio::task::spawn_blocking(move || {
            let repo = &*bailiff_for_read;
            crate::bailiff_plan_read::read_review_note(repo, plan_id)
        })
        .await
        .unwrap()
        .expect("reading the review note must succeed")
        .expect("the first review note must still be present");
        assert_eq!(
            note_after.signed_metadata.session_id, first_session,
            "the surviving review note must be the first one",
        );

        broker_task.stop().await;
    }
}
