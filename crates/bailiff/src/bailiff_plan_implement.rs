//! Run an implementer on an accepted plan. Each call to [`submit_implement`]
//! starts a separate attempt once the plan and prompt pass their checks. For
//! example, you can give two implementers different instructions for the same
//! plan and [compare their outputs](crate::bailiff_plan_read::read_dossier).
//! Each agent can propose changes. Writ holds each push for an operator
//! to approve before updating the branch on GitHub.

use std::path::Path;
use std::sync::Arc;

use thiserror::Error;
use tokio::task::JoinError;

use crate::bailiff_plan_note::PlanId;
use crate::bailiff_plan_read::{
    ReadImplementError, ReadPlanBodyError, ReadPlanError, SummarizePlanError,
    read_implement_attempts,
};
use crate::bailiff_plan_state::IllegalTransition;
use crate::bailiff_plan_write::WriteStageNoteError;
use crate::bailiff_repo_guard::PlanGuardError;
use crate::bailiff_stage::{
    BrokerSession, BrokerSessionRunError, ComposePlanPromptError, OpenPlanStageError,
    PlanBodyStage, StageNoteSlot, StageNoteTarget, StageRunInputs, compose_with_plan_body,
    open_plan_stage, run_under_broker_session,
};
use writ::agent_run::{AgentPrompt, AgentPromptError, RunPurpose};
use writ::core::{AgentKind, CapabilitySet, NotesRef, SessionId};
use writ::notes_repo::NotesRepo;
use writ::run_verify::AllowedSigners;
use writ::vm_git::{AgentVmWorkspaceBootstrap, GitObjectId};
use writ::writ_client::{RunAgentCompleted, WritClient, WritClientError};

/// The plan, instructions and VM settings for one implementation attempt.
#[derive(Debug)]
pub struct SubmitImplementInputs {
    /// A plan the operator has accepted. It can be awaiting its first attempt
    /// or already have recorded attempts.
    pub plan_id: PlanId,
    /// The feature request. Leave room for the heading and verified plan that
    /// bailiff appends to it.
    pub feature_prompt: AgentPrompt,
    /// Permissions requested for this run. To let the agent submit pushes
    /// for review, include `WorkspaceWrite` for the repository in
    /// [`Self::workspace`].
    pub capabilities: Vec<CapabilitySet>,
    /// A label that identifies the run in both writ’s audit log and bailiff’s
    /// note.
    pub purpose: RunPurpose,
    /// The Git notes ref for the planner’s signed result and this run’s
    /// result. Use the same ref you supplied at submission.
    pub writ_output_ref: NotesRef,
    /// Writ uses this agent identity to choose a GitHub App when an
    /// operator approves a push.
    pub session_agent_kind: AgentKind,
    /// The model name to record on the session.
    pub session_agent_model: String,
    /// The checkout to prepare inside the VM. The CLI uses `--repo` for
    /// both the checkout and the `WorkspaceWrite` request.
    pub workspace: AgentVmWorkspaceBootstrap,
}

/// The saved implementation attempt and the writ run that produced it.
#[derive(Clone, Debug)]
pub struct SubmitImplementOutcome {
    /// The accepted plan the agent worked on.
    pub plan_id: PlanId,
    /// The object in bailiff’s repository that this attempt’s note is
    /// attached to.
    pub implement_note_oid: GitObjectId,
    /// The VM session writ created for this attempt. Use it to locate the run
    /// in writ’s audit log.
    pub implementer_session_id: SessionId,
    /// The object ID of writ’s output, the signed metadata and the signature.
    pub run: RunAgentCompleted,
}

/// Ask writ to run an implementer in a new VM session. Bailiff fetches the
/// planner’s result from `writ_repo_path`, verifies it against
/// `allowed_signers` and appends the plan to your instructions under an
/// `Approved plan` heading. The prompt excludes the review.
///
/// Bailiff records up to
/// [`ImplementAttempt::MAX`](crate::bailiff_plan_note::ImplementAttempt::MAX)
/// attempts per plan. If saving a result fails, Writ may already be holding
/// pushes from that run. Before trying again, check for pending pushes with
/// `writ promote list --session-id <session-id>`.
pub async fn submit_implement(
    client: &WritClient,
    bailiff_repo: Arc<NotesRepo>,
    writ_repo_path: &Path,
    allowed_signers: AllowedSigners,
    inputs: SubmitImplementInputs,
) -> Result<SubmitImplementOutcome, SubmitImplementError> {
    // Keep the plan lock until we’ve recorded the result. A second caller
    // must see that result when choosing an attempt number.
    let plan_id = inputs.plan_id;
    let mut guard = open_plan_stage(
        bailiff_repo,
        plan_id,
        PlanBodyStage::Implement.stage().precondition(),
    )
    .await?;

    // Check the plan before asking writ to start a VM.
    let implementer_prompt = compose_with_plan_body(
        &mut guard,
        writ_repo_path,
        &inputs.writ_output_ref,
        &allowed_signers,
        plan_id,
        inputs.feature_prompt,
        PlanBodyStage::Implement,
    )
    .await?;

    // A gap or a full set of attempts must stop the run before the agent can
    // push anything.
    let attempts = guard
        .run_blocking(move |repo| read_implement_attempts(repo, plan_id))
        .await
        .map_err(SubmitImplementError::ReadTaskFailed)?
        .map_err(SubmitImplementError::ReadImplementAttempts)?;
    let attempt = attempts
        .next_free
        .ok_or(SubmitImplementError::AttemptsExhausted { plan_id })?;

    // Writ creates and closes the session for a VM run. It rejects a request
    // that supplies both a checkout and an existing session ID.
    let stage = run_under_broker_session(
        client,
        &mut guard,
        BrokerSession {
            workspace: inputs.workspace,
            agent_kind: inputs.session_agent_kind,
            agent_model: inputs.session_agent_model,
        },
        StageNoteTarget {
            slot: StageNoteSlot::Implement(attempt),
            plan_id,
            writ_repo_path: writ_repo_path.to_path_buf(),
            allowed_signers,
        },
        StageRunInputs {
            prompt: implementer_prompt,
            capabilities: inputs.capabilities,
            purpose: inputs.purpose,
            writ_output_ref: inputs.writ_output_ref,
        },
    )
    .await?;

    Ok(SubmitImplementOutcome {
        plan_id,
        implement_note_oid: stage.note_oid,
        implementer_session_id: stage.session_id,
        run: stage.run,
    })
}

impl From<OpenPlanStageError> for SubmitImplementError {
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

impl From<ComposePlanPromptError> for SubmitImplementError {
    fn from(source: ComposePlanPromptError) -> Self {
        match source {
            ComposePlanPromptError::ReadTaskFailed(source) => Self::ReadTaskFailed(source),
            ComposePlanPromptError::ReadPlanNote(source) => Self::ReadPlanNote(source),
            ComposePlanPromptError::ReadPlanEnvelope(source) => Self::ReadPlanEnvelope(source),
            ComposePlanPromptError::ComposePrompt(source) => Self::ComposeImplementerPrompt(source),
        }
    }
}

impl From<BrokerSessionRunError> for SubmitImplementError {
    fn from(source: BrokerSessionRunError) -> Self {
        match source {
            BrokerSessionRunError::RunAgent(source) => Self::RunAgent(source),
            BrokerSessionRunError::WriteNote { session_id, source } => {
                Self::WriteImplementNote { session_id, source }
            }
            BrokerSessionRunError::WriteTaskFailed { session_id, source } => {
                Self::WriteTaskFailed { session_id, source }
            }
        }
    }
}

/// Why an implementation attempt failed. Once writ has returned a result, the
/// error includes its session ID so you can check what the agent did.
#[derive(Debug, Error)]
pub enum SubmitImplementError {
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
    /// The plan must be accepted before an implementer can work on it. A
    /// rejected plan needs a fresh submission.
    #[error("plan {plan_id}: {source}")]
    IllegalTransition {
        plan_id: PlanId,
        #[source]
        source: IllegalTransition,
    },
    /// Bailiff couldn’t read the recorded attempts or found a gap in the
    /// numbering.
    #[error("reading the plan's implementer attempts failed: {0}")]
    ReadImplementAttempts(#[source] ReadImplementError),
    /// The plan has reached its limit of recorded attempts. Submit a new plan
    /// to continue.
    #[error("plan {plan_id} has no free implementer attempt left")]
    AttemptsExhausted { plan_id: PlanId },
    /// Bailiff couldn’t retrieve a complete, verified plan from writ.
    #[error("reading the planner envelope failed: {0}")]
    ReadPlanEnvelope(#[source] ReadPlanBodyError),
    /// The combined feature request and plan failed validation, for example
    /// because the prompt was too long.
    #[error("composing the implementer prompt failed: {0}")]
    ComposeImplementerPrompt(#[source] AgentPromptError),
    /// Writ couldn’t complete the request. No session ID was returned.
    #[error("RunAgent RPC failed: {0}")]
    RunAgent(#[source] WritClientError),
    /// The implementer ran, but bailiff couldn’t verify or save the result.
    /// Use `session_id` to check for pushes awaiting approval.
    #[error("writing the bailiff-side implement note failed (session {session_id}): {source}")]
    WriteImplementNote {
        session_id: SessionId,
        #[source]
        source: WriteStageNoteError,
    },
    /// The task writing the note panicked or was cancelled. Inspect the plan
    /// before trying again.
    #[error("implement-note write task failed (session {session_id}): {source}")]
    WriteTaskFailed {
        session_id: SessionId,
        #[source]
        source: JoinError,
    },
}

#[cfg(test)]
mod end_to_end_tests {
    //! Exercise implementation through a real broker. Tests that need a VM
    //! are marked as ignored. The checks that reject a plan before running an
    //! agent can run without one.
    use std::sync::Arc;
    use std::time::Duration;
    use writ::test_support::{
        InMemorySecretStore, SpawnedBroker, cat_run_agent_spawn, claude_broker_state,
    };

    use wiremock::MockServer;

    use super::*;
    use crate::bailiff_decision::{Decider, Decision};
    use crate::bailiff_plan_note::ImplementAttempt;
    use crate::bailiff_plan_note::{DecisionNote, ImplementNote, plan_notes_ref};
    use crate::bailiff_plan_note::{ReviewNote, plan_review_seed_blob_bytes};
    use crate::bailiff_plan_read::read_plan_note;
    use crate::bailiff_plan_state::{PlanStage, PlanState};
    use crate::bailiff_plan_submit::{SubmitPlanInputs, submit_plan};
    use crate::bailiff_plan_write::write_decision_note;
    use writ::core::{AgentKind, CapabilitySet, NotesRef, RepoRef, UnixMillis};
    use writ::notes_repo::NotesRepo;
    use writ::run_verify::AllowedSigners;
    use writ::server::BrokerState;
    use writ::signing::WritSigningKey;
    use writ::writ_client::WritClient;

    use writ::test_support::ED25519_SIGNING_PEM as SIGNING_PEM;
    use writ::test_support::ED25519_SIGNING_PUB as SIGNING_PUB;

    fn writ_repo_ref() -> RepoRef {
        RepoRef {
            owner: "smaug123".into(),
            name: "writ".into(),
        }
    }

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

    /// Submit a plan and return the ID that identifies its notes.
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
                repo: writ_repo_ref(),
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

    /// Write a decision without running the CLI.
    async fn record_decision(bailiff: &Arc<NotesRepo>, plan_id: PlanId, outcome: Decision) {
        let bailiff = Arc::clone(bailiff);
        let note = DecisionNote {
            plan_id,
            outcome,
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

    // The decision requires a review. Only its presence matters when
    // preparing an implementer’s prompt, so we can write a sample note
    // directly.
    async fn record_review(bailiff: &Arc<NotesRepo>, plan_id: PlanId) {
        let bailiff = Arc::clone(bailiff);
        tokio::task::spawn_blocking(move || {
            let plan_note = read_plan_note(&bailiff, plan_id)
                .expect("reading the plan note must succeed for the fixture")
                .expect("record_review requires a submission note");
            let note = ReviewNote {
                plan_id,
                purpose: "plan-review".parse().unwrap(),
                writ_output_oid: plan_note.writ_output_oid.clone(),
                signed_metadata: plan_note.signed_metadata.clone(),
                signature: plan_note.signature.clone(),
            };
            bailiff
                .write_note(
                    &plan_notes_ref(plan_id),
                    &plan_review_seed_blob_bytes(plan_id),
                    &note.canonical_bytes(),
                )
                .expect("write_note must succeed for the review fixture");
        })
        .await
        .unwrap();
    }

    fn implement_inputs(plan_id: PlanId) -> SubmitImplementInputs {
        use writ::vm_git::{GitCloneRepo, WorkspaceWarmMode};
        SubmitImplementInputs {
            plan_id,
            feature_prompt: AgentPrompt::try_new("Rename foo to bar.").unwrap(),
            capabilities: vec![CapabilitySet::WorkspaceWrite {
                repo: writ_repo_ref(),
            }],
            purpose: "plan-implement".parse().unwrap(),
            writ_output_ref: NotesRef::try_new("refs/notes/writ/v1/agent-outputs").unwrap(),
            session_agent_kind: AgentKind::Claude,
            session_agent_model: "claude-test".into(),
            workspace: AgentVmWorkspaceBootstrap {
                repo: GitCloneRepo::new(writ_repo_ref()).unwrap(),
                destination: None,
                warm: WorkspaceWarmMode::DevShell,
            },
        }
    }

    // After acceptance, an implementation run should leave a note pointing to
    // writ’s result.
    #[tokio::test]
    #[ignore = "the implementer's WorkspaceWrite run carries a workspace bootstrap, which routes RunAgent to the VM arm; the in-process test broker has no VM to serve it"]
    async fn submit_implement_round_trips_through_open_run_write_close() {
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
        // `implement` is legal only from `accepted`, which under the
        // shipped order means both a review and a verdict.
        record_review(&bailiff, plan_id).await;
        record_decision(&bailiff, plan_id, Decision::Accepted).await;

        let outcome = tokio::time::timeout(
            Duration::from_secs(15),
            submit_implement(
                &client,
                Arc::clone(&bailiff),
                &writ_repo_path,
                allowed.clone(),
                implement_inputs(plan_id),
            ),
        )
        .await
        .expect("submit_implement must complete within 15s")
        .expect("submit_implement must succeed under the trusted-signer keyring");

        assert_eq!(outcome.plan_id, plan_id);
        assert_eq!(
            outcome.run.signed_metadata.session_id, outcome.implementer_session_id,
            "signed metadata must bind the session id bailiff opened",
        );

        // Implement note decodes from bailiff's repo and references
        // the writ-side OID writ returned for the implementer run.
        let bailiff_for_read = Arc::clone(&bailiff);
        let plan_ref = plan_notes_ref(plan_id);
        let oid = outcome.implement_note_oid.clone();
        let body = tokio::task::spawn_blocking(move || {
            let bailiff = &*bailiff_for_read;
            bailiff.read_note(&plan_ref, &oid)
        })
        .await
        .unwrap()
        .expect("bailiff-side implement note must be readable at the returned OID");
        let note = ImplementNote::from_canonical_bytes(&body).unwrap();
        assert_eq!(note.plan_id, plan_id);
        assert_eq!(note.purpose, "plan-implement");
        assert_eq!(note.writ_output_oid, outcome.run.output_oid);
        assert_eq!(note.signed_metadata, outcome.run.signed_metadata);
        assert_eq!(note.signature, outcome.run.signature);

        // Writ's audit log records the implementer session as closed.
        let audit = Arc::clone(&state.audit);
        let session_id = outcome.implementer_session_id;
        let session_row = tokio::task::spawn_blocking(move || audit.get_session(session_id))
            .await
            .unwrap()
            .expect("session row read must succeed")
            .expect("implementer session must exist in audit log");
        assert!(
            session_row.closed_at.is_some(),
            "implementer session must be closed after submit_implement returns"
        );

        broker_task.stop().await;
    }

    // An unused plan ID must fail before writ is contacted.
    #[tokio::test]
    async fn submit_implement_returns_plan_submission_missing_without_opening_session() {
        let tmp = tempfile::tempdir().unwrap();
        let signing_key = WritSigningKey::from_openssh_pem(SIGNING_PEM).unwrap();
        let (_state, socket_path, broker_task) = spawn_broker(&tmp, signing_key.clone()).await;

        let bailiff_repo = NotesRepo::init_or_open(tmp.path().join("bailiff-bare")).unwrap();
        let bailiff = Arc::new(bailiff_repo);
        let writ_repo_path = tmp.path().join("writ-bare");
        let allowed = AllowedSigners::from_openssh_lines(SIGNING_PUB).unwrap();
        let client = WritClient::new(&socket_path);
        let plan_id = PlanId::new();

        let err = tokio::time::timeout(
            Duration::from_secs(15),
            submit_implement(
                &client,
                Arc::clone(&bailiff),
                &writ_repo_path,
                allowed,
                implement_inputs(plan_id),
            ),
        )
        .await
        .expect("submit_implement must return within 15s")
        .expect_err("missing submission must surface as IllegalTransition");

        match err {
            SubmitImplementError::IllegalTransition {
                plan_id: found,
                source,
            } => {
                assert_eq!(found, plan_id);
                assert_eq!(source.state, PlanState::Absent);
                assert_eq!(source.stage, PlanStage::Implement);
            }
            other => panic!("expected IllegalTransition, got: {other:?}"),
        }

        broker_task.stop().await;
    }

    // A submission alone doesn’t authorise an implementation.
    #[tokio::test]
    async fn submit_implement_returns_plan_not_decided_when_no_decision_recorded() {
        let tmp = tempfile::tempdir().unwrap();
        let signing_key = WritSigningKey::from_openssh_pem(SIGNING_PEM).unwrap();
        let (_state, socket_path, broker_task) = spawn_broker(&tmp, signing_key.clone()).await;

        let bailiff_repo = NotesRepo::init_or_open(tmp.path().join("bailiff-bare")).unwrap();
        let bailiff = Arc::new(bailiff_repo);
        let writ_repo_path = tmp.path().join("writ-bare");
        let allowed = AllowedSigners::from_openssh_lines(SIGNING_PUB).unwrap();
        let client = WritClient::new(&socket_path);

        // Submit a plan but plant *no* decision.
        let plan_body = "# Plan\n\nDo a thing.\n";
        let plan_id =
            record_submission(&bailiff, &client, &writ_repo_path, &allowed, plan_body).await;

        let err = tokio::time::timeout(
            Duration::from_secs(15),
            submit_implement(
                &client,
                Arc::clone(&bailiff),
                &writ_repo_path,
                allowed,
                implement_inputs(plan_id),
            ),
        )
        .await
        .expect("submit_implement must return within 15s")
        .expect_err("undecided plan must surface as IllegalTransition");

        match err {
            SubmitImplementError::IllegalTransition {
                plan_id: found,
                source,
            } => {
                assert_eq!(found, plan_id);
                assert_eq!(source.state, PlanState::Submitted);
                assert_eq!(source.stage, PlanStage::Implement);
            }
            other => panic!("expected IllegalTransition, got: {other:?}"),
        }

        broker_task.stop().await;
    }

    // A rejected plan must never start an implementer.
    #[tokio::test]
    async fn submit_implement_returns_plan_rejected_when_decision_is_rejected() {
        let tmp = tempfile::tempdir().unwrap();
        let signing_key = WritSigningKey::from_openssh_pem(SIGNING_PEM).unwrap();
        let (_state, socket_path, broker_task) = spawn_broker(&tmp, signing_key.clone()).await;

        let bailiff_repo = NotesRepo::init_or_open(tmp.path().join("bailiff-bare")).unwrap();
        let bailiff = Arc::new(bailiff_repo);
        let writ_repo_path = tmp.path().join("writ-bare");
        let allowed = AllowedSigners::from_openssh_lines(SIGNING_PUB).unwrap();
        let client = WritClient::new(&socket_path);

        let plan_body = "# Plan\n\nDo a thing.\n";
        let plan_id =
            record_submission(&bailiff, &client, &writ_repo_path, &allowed, plan_body).await;
        // A verdict presupposes a review under the shipped order.
        record_review(&bailiff, plan_id).await;
        record_decision(&bailiff, plan_id, Decision::Rejected).await;

        let err = tokio::time::timeout(
            Duration::from_secs(15),
            submit_implement(
                &client,
                Arc::clone(&bailiff),
                &writ_repo_path,
                allowed,
                implement_inputs(plan_id),
            ),
        )
        .await
        .expect("submit_implement must return within 15s")
        .expect_err("rejected plan must surface as IllegalTransition");

        match err {
            SubmitImplementError::IllegalTransition {
                plan_id: found,
                source,
            } => {
                assert_eq!(found, plan_id);
                assert_eq!(source.state, PlanState::Rejected);
                assert_eq!(source.stage, PlanStage::Implement);
            }
            other => panic!("expected IllegalTransition, got: {other:?}"),
        }

        broker_task.stop().await;
    }

    // A review alone doesn’t authorise an implementation. This check runs
    // before any VM is needed.
    #[tokio::test]
    async fn submit_implement_refuses_an_undecided_plan_before_any_rpc() {
        let tmp = tempfile::tempdir().unwrap();
        let signing_key = WritSigningKey::from_openssh_pem(SIGNING_PEM).unwrap();
        let (state, socket_path, broker_task) = spawn_broker(&tmp, signing_key.clone()).await;

        let bailiff_repo = NotesRepo::init_or_open(tmp.path().join("bailiff-bare")).unwrap();
        let bailiff = Arc::new(bailiff_repo);
        let writ_repo_path = state.notes_repo.as_ref().unwrap().path().to_path_buf();
        let allowed = AllowedSigners::from_openssh_lines(SIGNING_PUB).unwrap();
        let client = WritClient::new(&socket_path);

        let plan_body = "# Plan\n\nDo a thing.\n";
        let plan_id =
            record_submission(&bailiff, &client, &writ_repo_path, &allowed, plan_body).await;
        record_review(&bailiff, plan_id).await;
        // Deliberately no `record_decision`.

        let err = tokio::time::timeout(
            Duration::from_secs(15),
            submit_implement(
                &client,
                Arc::clone(&bailiff),
                &writ_repo_path,
                allowed,
                implement_inputs(plan_id),
            ),
        )
        .await
        .expect("submit_implement must return within 15s")
        .expect_err("an undecided plan must not be implementable");

        match &err {
            SubmitImplementError::IllegalTransition {
                plan_id: found,
                source,
            } => {
                assert_eq!(*found, plan_id);
                assert_eq!(source.state, PlanState::Reviewed);
                assert_eq!(source.stage, PlanStage::Implement);
                assert!(
                    source
                        .to_string()
                        .contains("run `bailiff plan decide` first"),
                    "{source}",
                );
            }
            other => panic!("expected IllegalTransition, got: {other:?}"),
        }

        // No implement note was written, so the plan stays
        // implementable once it has actually been reviewed.
        let bailiff_for_read = Arc::clone(&bailiff);
        let implement_note = tokio::task::spawn_blocking(move || {
            let repo = &*bailiff_for_read;
            crate::bailiff_plan_read::read_implement_note(repo, plan_id, ImplementAttempt::FIRST)
        })
        .await
        .unwrap()
        .expect("reading the implement note must succeed");
        assert!(implement_note.is_none());

        broker_task.stop().await;
    }

    // The second call must record a new attempt without changing the first
    // note. The separate stage writer tests cover both notes without
    // requiring a VM.
    #[tokio::test]
    #[ignore = "the implementer's WorkspaceWrite run carries a workspace bootstrap, which routes RunAgent to the VM arm; the in-process test broker has no VM to serve it"]
    async fn submit_implement_repeat_call_starts_a_new_attempt() {
        let tmp = tempfile::tempdir().unwrap();
        let signing_key = WritSigningKey::from_openssh_pem(SIGNING_PEM).unwrap();
        let (state, socket_path, broker_task) = spawn_broker(&tmp, signing_key.clone()).await;

        let bailiff_repo = NotesRepo::init_or_open(tmp.path().join("bailiff-bare")).unwrap();
        let bailiff = Arc::new(bailiff_repo);
        let writ_repo_path = state.notes_repo.as_ref().unwrap().path().to_path_buf();
        let allowed = AllowedSigners::from_openssh_lines(SIGNING_PUB).unwrap();
        let client = WritClient::new(&socket_path);

        let plan_body = "# Plan\n\nDo a thing.\n";
        let plan_id =
            record_submission(&bailiff, &client, &writ_repo_path, &allowed, plan_body).await;
        // `implement` is legal only from `accepted`, which under the
        // shipped order means both a review and a verdict.
        record_review(&bailiff, plan_id).await;
        record_decision(&bailiff, plan_id, Decision::Accepted).await;

        let first = tokio::time::timeout(
            Duration::from_secs(15),
            submit_implement(
                &client,
                Arc::clone(&bailiff),
                &writ_repo_path,
                allowed.clone(),
                implement_inputs(plan_id),
            ),
        )
        .await
        .expect("first submit_implement must complete within 15s")
        .expect("first submit_implement must succeed");
        let first_session = first.implementer_session_id;
        let first_run_output_oid = first.run.output_oid.clone();

        let second = tokio::time::timeout(
            Duration::from_secs(15),
            submit_implement(
                &client,
                Arc::clone(&bailiff),
                &writ_repo_path,
                allowed,
                implement_inputs(plan_id),
            ),
        )
        .await
        .expect("second submit_implement must return within 15s")
        .expect("a repeat implement must start a new attempt, not be refused");

        assert_ne!(
            second.implement_note_oid, first.implement_note_oid,
            "the second attempt must attach at its own target",
        );

        // Witness 1: the first session is still closed and untouched.
        let audit_for_get = Arc::clone(&state.audit);
        let row = tokio::task::spawn_blocking(move || audit_for_get.get_session(first_session))
            .await
            .unwrap()
            .expect("audit read")
            .expect("first implementer session must exist");
        assert!(
            row.closed_at.is_some(),
            "first implementer session must remain closed",
        );

        // Read the first note again to catch an overwrite.
        let bailiff_for_read = Arc::clone(&bailiff);
        let plan_ref = plan_notes_ref(plan_id);
        let oid = first.implement_note_oid.clone();
        let body = tokio::task::spawn_blocking(move || {
            let bailiff = &*bailiff_for_read;
            bailiff.read_note(&plan_ref, &oid)
        })
        .await
        .unwrap()
        .expect("implement note must be readable");
        let note = ImplementNote::from_canonical_bytes(&body).unwrap();
        assert_eq!(note.writ_output_oid, first_run_output_oid);

        // Witness 3: the reader sees exactly two dense attempts.
        let bailiff_for_scan = Arc::clone(&bailiff);
        let attempts = tokio::task::spawn_blocking(move || {
            crate::bailiff_plan_read::read_implement_attempts(&bailiff_for_scan, plan_id)
        })
        .await
        .unwrap()
        .expect("the attempt scan must succeed");
        assert_eq!(
            attempts
                .notes
                .iter()
                .map(|(a, _)| a.index())
                .collect::<Vec<_>>(),
            vec![0, 1],
        );
        assert_eq!(attempts.next_free.map(|a| a.index()), Some(2));

        broker_task.stop().await;
    }

    // Three simultaneous calls should get three consecutive attempt numbers.
    // If two chose the same number, both agents could push changes before one
    // note write failed.
    #[tokio::test]
    #[ignore = "the implementer's WorkspaceWrite run carries a workspace bootstrap, which routes RunAgent to the VM arm; the in-process test broker has no VM to serve it"]
    async fn concurrent_submit_implement_serialises_into_distinct_attempts() {
        let tmp = tempfile::tempdir().unwrap();
        let signing_key = WritSigningKey::from_openssh_pem(SIGNING_PEM).unwrap();
        let (state, socket_path, broker_task) = spawn_broker(&tmp, signing_key.clone()).await;

        let bailiff_repo = NotesRepo::init_or_open(tmp.path().join("bailiff-bare")).unwrap();
        let bailiff = Arc::new(bailiff_repo);
        let writ_repo_path = state.notes_repo.as_ref().unwrap().path().to_path_buf();
        let allowed = AllowedSigners::from_openssh_lines(SIGNING_PUB).unwrap();
        let client = WritClient::new(&socket_path);

        let plan_body = "# Plan\n\nDo a thing.\n";
        let plan_id =
            record_submission(&bailiff, &client, &writ_repo_path, &allowed, plan_body).await;
        // `implement` is legal only from `accepted`, which under the
        // shipped order means both a review and a verdict.
        record_review(&bailiff, plan_id).await;
        record_decision(&bailiff, plan_id, Decision::Accepted).await;

        // Three callers exercise both acquiring the lock and waiting for it.
        let call = |label: &str| {
            let label = label.to_string();
            let client_ref = &client;
            let bailiff = Arc::clone(&bailiff);
            let writ_repo_path = writ_repo_path.clone();
            let allowed = allowed.clone();
            async move {
                tokio::time::timeout(
                    Duration::from_secs(30),
                    submit_implement(
                        client_ref,
                        bailiff,
                        &writ_repo_path,
                        allowed,
                        implement_inputs(plan_id),
                    ),
                )
                .await
                .unwrap_or_else(|_| panic!("submit_implement ({label}) must complete within 30s"))
            }
        };
        let (a, b, c) = tokio::join!(call("a"), call("b"), call("c"));
        let outcomes = [a, b, c];

        let successes: Vec<_> = outcomes.iter().filter_map(|r| r.as_ref().ok()).collect();
        let failures: Vec<_> = outcomes.iter().filter_map(|r| r.as_ref().err()).collect();
        // AlreadyRecorded would mean two callers chose the same number.
        for err in &failures {
            assert!(
                !matches!(err, SubmitImplementError::WriteImplementNote { .. }),
                "two callers picked the same attempt index, so the plan lock did not \
                 serialise them; got: {err:?}",
            );
        }
        assert_eq!(
            successes.len(),
            3,
            "every concurrent submit_implement must land its own attempt; outcomes = \
             {outcomes:?}",
        );

        // Three distinct notes, and the attempt sequence is dense —
        // serialisation is what makes both true at once.
        let mut oids: Vec<String> = successes
            .iter()
            .map(|o| o.implement_note_oid.to_string())
            .collect();
        oids.sort();
        oids.dedup();
        assert_eq!(oids.len(), 3, "each attempt must attach at its own target");

        let bailiff_for_scan = Arc::clone(&bailiff);
        let attempts = tokio::task::spawn_blocking(move || {
            crate::bailiff_plan_read::read_implement_attempts(&bailiff_for_scan, plan_id)
        })
        .await
        .unwrap()
        .expect("the attempt scan must succeed; a gap would mean a lost write");
        assert_eq!(
            attempts
                .notes
                .iter()
                .map(|(a, _)| a.index())
                .collect::<Vec<_>>(),
            vec![0, 1, 2],
        );

        // Every session should be closed after the calls return.
        let winner_session = successes[0].implementer_session_id;
        let audit = Arc::clone(&state.audit);
        let row = tokio::task::spawn_blocking(move || audit.get_session(winner_session))
            .await
            .unwrap()
            .expect("audit read must succeed")
            .expect("winner session must exist in audit log");
        assert!(
            row.closed_at.is_some(),
            "winner session must close after submit_implement returns",
        );

        broker_task.stop().await;
    }
}
