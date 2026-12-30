//! Shared steps for running a planner, reviewer or implementer through writ.
//!
//! Start with [`open_plan_stage`] to lock the plan and check the action is
//! allowed. Keep the guard until the result is recorded. For review and
//! implementation, [`compose_with_plan_body`] adds the verified plan to the
//! agent’s instructions.
//!
//! Bailiff opens and closes sessions for planners and reviewers with
//! [`run_under_owned_session`]. Implementers need a VM checkout, so
//! [`run_under_broker_session`] asks writ to manage the session. Both
//! functions verify the result before recording it.
//!
//! Recording the operator’s decision needs the same plan lock, but runs no
//! agent.

use std::path::Path;
use std::sync::Arc;

use thiserror::Error;
use tokio::task::JoinError;

use crate::bailiff_plan_note::{
    ImplementAttempt, PlanId, plan_implement_seed_blob_bytes, plan_review_seed_blob_bytes,
    plan_submission_seed_blob_bytes,
};
use crate::bailiff_plan_read::{
    ReadPlanBodyError, ReadPlanError, SummarizePlanError, read_plan_body_bytes, read_plan_note,
    summarize_plan,
};
use crate::bailiff_plan_state::{IllegalTransition, PlanStage, allows};
pub use crate::bailiff_plan_write::StageNoteTarget;
use crate::bailiff_plan_write::{WriteStageNoteError, write_stage_note};
use crate::bailiff_repo_guard::{PlanGuard, PlanGuardError};
use writ::agent_run::{AgentPrompt, AgentPromptError, RunPurpose};
use writ::core::{AgentKind, CapabilitySet, NotesRef, SessionId};
use writ::notes_repo::NotesRepo;
use writ::run_verify::AllowedSigners;
use writ::vm_git::{AgentVmWorkspaceBootstrap, GitObjectId};
use writ::writ_client::{RunAgentCompleted, RunAgentRequest, WritClient, WritClientError};

/// A stage that runs an agent. The operator’s decision is the only
/// [`PlanStage`] without an agent.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum AgentStage {
    /// Draft a plan.
    Submit,
    /// Assess the proposal before the operator decides.
    Review,
    /// Carry out the accepted plan.
    Implement,
}

impl AgentStage {
    /// All three stages that run agents.
    pub const ALL: [AgentStage; 3] = [
        AgentStage::Submit,
        AgentStage::Review,
        AgentStage::Implement,
    ];

    /// The action to check with [`open_plan_stage`] before running this
    /// agent.
    pub const fn precondition(self) -> PlanStage {
        match self {
            AgentStage::Submit => PlanStage::Submit,
            AgentStage::Review => PlanStage::Review,
            AgentStage::Implement => PlanStage::Implement,
        }
    }

    /// Where to record the first run of this stage. For subsequent
    /// implementation attempts, use the next free number from
    /// [`read_implement_attempts`](crate::bailiff_plan_read::read_implement_attempts).
    pub const fn first_slot(self) -> StageNoteSlot {
        match self {
            AgentStage::Submit => StageNoteSlot::Submission,
            AgentStage::Review => StageNoteSlot::Review,
            AgentStage::Implement => StageNoteSlot::Implement(ImplementAttempt::FIRST),
        }
    }
}

/// Which agent will receive the submitted plan as part of its prompt. The
/// heading tells the agent whether to assess the plan or carry it out.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum PlanBodyStage {
    /// Show the reviewer a proposed plan.
    Review,
    /// Show the implementer an approved plan.
    Implement,
}

/// Which note to write for a run. Submission and review each have one slot
/// per plan. Each implementation attempt has its own slot.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum StageNoteSlot {
    /// The planner’s submission.
    Submission,
    /// The review of that submission.
    Review,
    /// One numbered attempt to implement the plan.
    Implement(ImplementAttempt),
}

impl StageNoteSlot {
    /// The agent stage that writes to this slot.
    pub const fn stage(self) -> AgentStage {
        match self {
            StageNoteSlot::Submission => AgentStage::Submit,
            StageNoteSlot::Review => AgentStage::Review,
            StageNoteSlot::Implement(_) => AgentStage::Implement,
        }
    }

    /// Bytes to hash as a Git blob to find this slot’s note for `plan_id`.
    pub fn seed(self, plan_id: PlanId) -> Vec<u8> {
        match self {
            StageNoteSlot::Submission => plan_submission_seed_blob_bytes(plan_id),
            StageNoteSlot::Review => plan_review_seed_blob_bytes(plan_id),
            StageNoteSlot::Implement(attempt) => plan_implement_seed_blob_bytes(plan_id, attempt),
        }
    }
}

// Use the name of the note in error messages. For example, a duplicate submit
// command finds an existing submission.
impl std::fmt::Display for AgentStage {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let word = match self {
            AgentStage::Submit => "submission",
            AgentStage::Review => "review",
            AgentStage::Implement => "implement",
        };
        f.write_str(word)
    }
}

impl PlanBodyStage {
    /// Both stages that read a plan.
    pub const ALL: [PlanBodyStage; 2] = [PlanBodyStage::Review, PlanBodyStage::Implement];

    /// The Markdown heading and surrounding whitespace inserted between the
    /// agent’s instructions and the plan.
    pub const fn separator(self) -> &'static str {
        match self {
            PlanBodyStage::Review => "\n\n---\n\n# Proposed plan\n\n",
            PlanBodyStage::Implement => "\n\n---\n\n# Approved plan\n\n",
        }
    }

    /// The corresponding stage for running the agent.
    pub const fn stage(self) -> AgentStage {
        match self {
            PlanBodyStage::Review => AgentStage::Review,
            PlanBodyStage::Implement => AgentStage::Implement,
        }
    }
}

/// Append `body` to the instructions in `head` under the heading for `stage`.
/// Validate the combined prompt, including the heading, against writ’s
/// limits. To fetch and verify the plan first, use
/// [`compose_with_plan_body`].
pub fn splice_plan_body(
    head: &str,
    stage: PlanBodyStage,
    body: &str,
) -> Result<AgentPrompt, AgentPromptError> {
    let separator = stage.separator();
    let mut combined = String::with_capacity(head.len() + separator.len() + body.len());
    combined.push_str(head);
    combined.push_str(separator);
    combined.push_str(body);
    AgentPrompt::try_new(combined)
}

/// Lock the plan and check that `stage` can run in its current state. Keep
/// the returned guard through the note write. For implementation, also check
/// that another attempt is available before starting the agent.
///
/// This function contacts no agents. If a command has to wait for another run
/// to finish, it checks the plan’s state after that wait.
pub async fn open_plan_stage(
    bailiff_repo: Arc<NotesRepo>,
    plan_id: PlanId,
    stage: PlanStage,
) -> Result<PlanGuard, OpenPlanStageError> {
    let mut guard = PlanGuard::acquire(bailiff_repo, plan_id)
        .await
        .map_err(OpenPlanStageError::PlanLock)?;
    let state = guard
        .run_blocking(move |repo| summarize_plan(repo, plan_id).map(|s| s.state()))
        .await
        .map_err(OpenPlanStageError::ReadTaskFailed)?
        .map_err(OpenPlanStageError::ReadPlanState)?;
    allows(state, stage)
        .map_err(|source| OpenPlanStageError::IllegalTransition { plan_id, source })?;
    Ok(guard)
}

/// Why bailiff stopped before starting a stage.
#[derive(Debug, Error)]
pub enum OpenPlanStageError {
    /// Bailiff couldn’t take the plan lock.
    #[error("locking plan: {0}")]
    PlanLock(#[source] PlanGuardError),
    /// The task reading the plan state panicked or was cancelled.
    #[error("plan-state read task failed: {0}")]
    ReadTaskFailed(#[source] JoinError),
    /// Bailiff couldn’t read the notes that determine the plan’s state.
    #[error("reading the plan's state failed: {0}")]
    ReadPlanState(#[source] SummarizePlanError),
    /// The requested action can’t run in the current state.
    #[error("plan {plan_id}: {source}")]
    IllegalTransition {
        plan_id: PlanId,
        #[source]
        source: IllegalTransition,
    },
}

/// Append the verified planner output to `head` for a reviewer or
/// implementer. Pass the guard returned by [`open_plan_stage`] for this plan
/// and stage. An empty, truncated or unreadable plan can’t be used in a
/// prompt.
///
/// Call this before starting a session so a bad submission won’t start an
/// agent run.
pub async fn compose_with_plan_body(
    guard: &mut PlanGuard,
    writ_repo_path: &Path,
    writ_output_ref: &NotesRef,
    allowed_signers: &AllowedSigners,
    plan_id: PlanId,
    head: AgentPrompt,
    stage: PlanBodyStage,
) -> Result<AgentPrompt, ComposePlanPromptError> {
    let writ_repo_path = writ_repo_path.to_path_buf();
    let writ_output_ref = writ_output_ref.clone();
    let allowed_signers = allowed_signers.clone();
    let body = guard
        .run_blocking(move |repo| -> Result<String, ComposePlanPromptError> {
            // Both review and implementation require a submission. The plan
            // lock keeps it in place after the state check.
            let plan_note = read_plan_note(repo, plan_id)
                .map_err(ComposePlanPromptError::ReadPlanNote)?
                .expect("gate passed, so a submission note exists");
            read_plan_body_bytes(
                repo,
                &writ_repo_path,
                &writ_output_ref,
                &plan_note,
                &allowed_signers,
            )
            .map_err(ComposePlanPromptError::ReadPlanEnvelope)
        })
        .await
        .map_err(ComposePlanPromptError::ReadTaskFailed)??;

    splice_plan_body(head.as_str(), stage, &body).map_err(ComposePlanPromptError::ComposePrompt)
}

/// Why bailiff couldn’t prepare instructions for a reviewer or implementer.
#[derive(Debug, Error)]
pub enum ComposePlanPromptError {
    /// The task reading the plan panicked or was cancelled.
    #[error("plan-body read task failed: {0}")]
    ReadTaskFailed(#[source] JoinError),
    /// Bailiff couldn’t read the local submission.
    #[error("reading the plan submission note failed: {0}")]
    ReadPlanNote(#[source] ReadPlanError),
    /// Bailiff couldn’t retrieve a complete, verified plan from writ.
    #[error("reading the planner envelope failed: {0}")]
    ReadPlanEnvelope(#[source] ReadPlanBodyError),
    /// The combined prompt failed validation, for example because adding the
    /// plan took it over the size limit.
    #[error("composing the prompt failed: {0}")]
    ComposePrompt(#[source] AgentPromptError),
}

/// What writ needs to run an agent in either kind of session.
#[derive(Debug)]
pub struct StageRunInputs {
    /// The complete prompt, including the plan when the agent needs it.
    pub prompt: AgentPrompt,
    /// The permissions requested for this run.
    pub capabilities: Vec<CapabilitySet>,
    /// A label for the run in both writ’s audit log and bailiff’s note.
    pub purpose: RunPurpose,
    /// Where writ stores the signed result and bailiff will look for it.
    pub writ_output_ref: NotesRef,
}

/// Settings for a session that bailiff opens and closes.
#[derive(Clone, Debug)]
pub struct OwnedSession {
    /// An optional label for finding the session in writ’s audit log.
    pub label: Option<String>,
    /// The agent identity writ uses to select a GitHub App when issuing
    /// credentials.
    pub agent_kind: Option<AgentKind>,
    /// The model name to record for this session.
    pub agent_model: Option<String>,
}

/// Settings for a VM run. The broker opens and closes the session and
/// requires both the agent identity and the model name.
#[derive(Clone, Debug)]
pub struct BrokerSession {
    /// The checkout to prepare in the VM. For pushes, its repository must
    /// match the one covered by `WorkspaceWrite`.
    pub workspace: AgentVmWorkspaceBootstrap,
    /// Which agent to run.
    pub agent_kind: AgentKind,
    /// The model name to record on the session.
    pub agent_model: String,
}

/// A completed agent run with a verified result and a saved note.
#[derive(Clone, Debug)]
pub struct StageRun {
    /// The object the note is attached to in bailiff’s repository.
    pub note_oid: GitObjectId,
    /// The session writ used for this run.
    pub session_id: SessionId,
    /// The output object ID in writ’s repository, signed metadata and
    /// signature.
    pub run: RunAgentCompleted,
}

/// Build a request for a session bailiff already opened. The session
/// identifies the agent and model.
pub fn owned_run_agent_request(inputs: StageRunInputs, session_id: SessionId) -> RunAgentRequest {
    RunAgentRequest {
        prompt: inputs.prompt,
        capabilities: inputs.capabilities,
        purpose: inputs.purpose,
        output_ref: inputs.writ_output_ref,
        session_id: Some(session_id),
        workspace: None,
        agent_kind: None,
        agent_model: None,
    }
}

/// Build a request for a new VM session. Writ assigns the session ID and
/// returns it with the signed result.
pub fn broker_run_agent_request(inputs: StageRunInputs, session: BrokerSession) -> RunAgentRequest {
    RunAgentRequest {
        prompt: inputs.prompt,
        capabilities: inputs.capabilities,
        purpose: inputs.purpose,
        output_ref: inputs.writ_output_ref,
        session_id: None,
        workspace: Some(session.workspace),
        agent_kind: Some(session.agent_kind),
        agent_model: Some(session.agent_model),
    }
}

/// Open a writ session, run the agent, verify and record the result, then
/// close the session. Pass the guard for the plan specified by `note`.
///
/// If running the agent or writing the note fails, bailiff tries to close the
/// session and reports the original failure. If only closing fails, the note
/// has already been saved.
pub async fn run_under_owned_session(
    client: &WritClient,
    guard: &mut PlanGuard,
    session: OwnedSession,
    note: StageNoteTarget,
    inputs: StageRunInputs,
) -> Result<StageRun, OwnedSessionRunError> {
    // Keep the label and ref for the note write after the request consumes
    // the inputs.
    let purpose = inputs.purpose.to_string();
    let writ_output_ref = inputs.writ_output_ref.clone();

    let session_id = client
        .open_session(session.label, session.agent_kind, session.agent_model)
        .await
        .map_err(OwnedSessionRunError::OpenSession)?;

    // On each error path, try to close the session without masking the
    // original failure.
    let completed = match client
        .run_agent(owned_run_agent_request(inputs, session_id))
        .await
    {
        Ok(completed) => completed,
        Err(source) => {
            let _ = client.close_session(session_id).await;
            return Err(OwnedSessionRunError::RunAgent { session_id, source });
        }
    };

    // The result must belong to the session we opened. A valid signature for
    // another session wouldn’t establish that.
    if completed.signed_metadata.session_id != session_id {
        let returned_session_id = completed.signed_metadata.session_id;
        let _ = client.close_session(session_id).await;
        return Err(OwnedSessionRunError::SessionIdMismatch {
            session_id,
            returned_session_id,
        });
    }

    let completed_for_write = completed.clone();
    let write_outcome = guard
        .run_blocking(move |repo| {
            write_stage_note(repo, &note, &writ_output_ref, purpose, &completed_for_write)
        })
        .await;
    let note_oid = match write_outcome {
        Ok(Ok(written)) => written.target_oid,
        Ok(Err(source)) => {
            let _ = client.close_session(session_id).await;
            return Err(OwnedSessionRunError::WriteNote { session_id, source });
        }
        Err(source) => {
            let _ = client.close_session(session_id).await;
            return Err(OwnedSessionRunError::WriteTaskFailed { session_id, source });
        }
    };

    if let Err(source) = client.close_session(session_id).await {
        return Err(OwnedSessionRunError::CloseSession { session_id, source });
    }

    Ok(StageRun {
        note_oid,
        session_id,
        run: completed,
    })
}

/// Why a run failed in a session managed by bailiff. Once a session is open,
/// each error identifies it so you can find the run in writ’s audit log.
#[derive(Debug, Error)]
pub enum OwnedSessionRunError {
    /// Writ couldn’t open a session.
    #[error("opening writ session failed: {0}")]
    OpenSession(#[source] WritClientError),
    /// The request to run the agent failed.
    #[error("RunAgent RPC failed (session {session_id}): {source}")]
    RunAgent {
        session_id: SessionId,
        #[source]
        source: WritClientError,
    },
    /// The broker returned a result for a different session.
    #[error(
        "broker returned signed metadata bound to session {returned_session_id}, \
         expected {session_id}"
    )]
    SessionIdMismatch {
        /// The session bailiff opened.
        session_id: SessionId,
        /// The session in the signed metadata.
        returned_session_id: SessionId,
    },
    /// The agent ran, but bailiff couldn’t verify or record the result.
    #[error("writing the bailiff-side note failed (session {session_id}): {source}")]
    WriteNote {
        session_id: SessionId,
        #[source]
        source: WriteStageNoteError,
    },
    /// The task writing the note panicked or was cancelled. Check the plan’s
    /// history before trying again.
    #[error("note write task failed (session {session_id}): {source}")]
    WriteTaskFailed {
        session_id: SessionId,
        #[source]
        source: JoinError,
    },
    /// The note was saved, but closing the session failed.
    #[error("closing writ session {session_id} failed: {source}")]
    CloseSession {
        session_id: SessionId,
        #[source]
        source: WritClientError,
    },
}

/// Ask writ to run the agent in a new VM session, then verify and record its
/// result. Pass the guard for the plan specified by `note`. Writ manages the
/// session and supplies its ID with the signed result.
pub async fn run_under_broker_session(
    client: &WritClient,
    guard: &mut PlanGuard,
    session: BrokerSession,
    note: StageNoteTarget,
    inputs: StageRunInputs,
) -> Result<StageRun, BrokerSessionRunError> {
    let purpose = inputs.purpose.to_string();
    let writ_output_ref = inputs.writ_output_ref.clone();

    let completed = client
        .run_agent(broker_run_agent_request(inputs, session))
        .await
        .map_err(BrokerSessionRunError::RunAgent)?;
    let session_id = completed.signed_metadata.session_id;

    let completed_for_write = completed.clone();
    let note_oid = guard
        .run_blocking(move |repo| {
            write_stage_note(repo, &note, &writ_output_ref, purpose, &completed_for_write)
        })
        .await
        .map_err(|source| BrokerSessionRunError::WriteTaskFailed { session_id, source })?
        .map_err(|source| BrokerSessionRunError::WriteNote { session_id, source })?
        .target_oid;

    Ok(StageRun {
        note_oid,
        session_id,
        run: completed,
    })
}

/// Why a VM run failed. Writ supplies a session ID only once it returns a
/// result.
#[derive(Debug, Error)]
pub enum BrokerSessionRunError {
    /// The request failed before writ returned a result.
    #[error("RunAgent RPC failed: {0}")]
    RunAgent(#[source] WritClientError),
    /// The agent ran, but Bailiff couldn’t verify or record the result.
    /// Writ may still have pushes from this session awaiting approval.
    #[error("writing the bailiff-side note failed (session {session_id}): {source}")]
    WriteNote {
        session_id: SessionId,
        #[source]
        source: WriteStageNoteError,
    },
    /// The task writing the note panicked or was cancelled. Inspect the plan
    /// before starting another attempt.
    #[error("note write task failed (session {session_id}): {source}")]
    WriteTaskFailed {
        session_id: SessionId,
        #[source]
        source: JoinError,
    },
}

#[cfg(test)]
mod tests;
