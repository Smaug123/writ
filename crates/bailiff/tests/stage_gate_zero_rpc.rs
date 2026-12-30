//! Try each stage that runs an agent in every plan state. When the stage is
//! forbidden, bailiff must return `IllegalTransition` for the expected state
//! without contacting writ. Otherwise an unrelated failure, such as an
//! unreadable plan, could make the test pass.
//!
//! Also check that each allowed action reaches writ. A workflow that never
//! runs an agent would leave every trace empty.

use std::sync::Arc;

use bailiff::bailiff_decision::{Decider, Decision};
use bailiff::bailiff_plan_implement::{
    SubmitImplementError, SubmitImplementInputs, submit_implement,
};
use bailiff::bailiff_plan_note::{
    DecisionNote, ImplementAttempt, ImplementNote, PlanId, PlanNote, ReviewNote,
    plan_decision_seed_blob_bytes, plan_implement_seed_blob_bytes, plan_notes_ref,
    plan_review_seed_blob_bytes, plan_submission_seed_blob_bytes,
};
use bailiff::bailiff_plan_read::summarize_plan;
use bailiff::bailiff_plan_review::{SubmitReviewError, SubmitReviewInputs, submit_review};
use bailiff::bailiff_plan_state::{NotePresence, PlanState, allows};
use bailiff::bailiff_plan_submit::{SubmitPlanError, SubmitPlanInputs, submit_plan};
use bailiff::bailiff_stage::AgentStage;
use writ::agent_run::AgentPrompt;
use writ::core::{AgentKind, CapabilitySet, UnixMillis};
use writ::notes_repo::NotesRepo;
use writ::protocol::ClientMessage;
use writ::vm_git::{AgentVmWorkspaceBootstrap, GitCloneRepo, WorkspaceWarmMode};
use writ::writ_client::WritClient;

mod common;
use common::*;

/// Use a decision with no submission as an example of a corrupt history.
/// Every valid state has a unique set of notes.
fn presence_for(state: PlanState) -> NotePresence {
    state.presence().unwrap_or(NotePresence {
        ref_exists: true,
        submission: false,
        decision: Some(Decision::Accepted),
        review: false,
        implement: false,
    })
}

/// Write the notes for the requested state. The test reads them back to
/// distinguish a bad setup from a bad workflow decision.
fn plant(repo: &NotesRepo, writ: &WritSide, plan_id: PlanId, state: PlanState) {
    let presence = presence_for(state);
    let plan_ref = plan_notes_ref(plan_id);

    if presence.submission {
        let note = PlanNote {
            plan_id,
            purpose: "plan-submit".parse().unwrap(),
            writ_output_oid: writ.oid.clone(),
            signed_metadata: writ.metadata.clone(),
            signature: writ.signature.clone(),
        };
        repo.write_note(
            &plan_ref,
            &plan_submission_seed_blob_bytes(plan_id),
            &note.canonical_bytes(),
        )
        .unwrap();
    }
    if presence.review {
        let note = ReviewNote {
            plan_id,
            purpose: "plan-review".parse().unwrap(),
            writ_output_oid: writ.oid.clone(),
            signed_metadata: writ.metadata.clone(),
            signature: writ.signature.clone(),
        };
        repo.write_note(
            &plan_ref,
            &plan_review_seed_blob_bytes(plan_id),
            &note.canonical_bytes(),
        )
        .unwrap();
    }
    if let Some(outcome) = presence.decision {
        let note = DecisionNote {
            plan_id,
            outcome,
            decider: Decider::try_new("cli:test").unwrap(),
            decided_at: UnixMillis::from_millis(1_700_000_001_000),
        };
        repo.write_note(
            &plan_ref,
            &plan_decision_seed_blob_bytes(plan_id),
            &note.canonical_bytes(),
        )
        .unwrap();
    }
    if presence.implement {
        let note = ImplementNote {
            plan_id,
            purpose: "plan-implement".parse().unwrap(),
            writ_output_oid: writ.oid.clone(),
            signed_metadata: writ.metadata.clone(),
            signature: writ.signature.clone(),
        };
        repo.write_note(
            &plan_ref,
            &plan_implement_seed_blob_bytes(plan_id, ImplementAttempt::FIRST),
            &note.canonical_bytes(),
        )
        .unwrap();
    }

    let observed = summarize_plan(repo, plan_id).unwrap().state();
    assert_eq!(
        observed, state,
        "planting {state} produced a plan in state {observed}; the presence table and the \
         note writers disagree",
    );
}

/// What a driven workflow reported, reduced to the one distinction
/// this file cares about.
#[derive(Debug, PartialEq, Eq)]
enum Refusal {
    /// The gate refused, naming this state.
    IllegalTransition(PlanState),
    /// Anything else — including success. Carries the rendering so a
    /// failure message says what actually happened.
    Other(String),
}

async fn drive(
    stage: AgentStage,
    client: &WritClient,
    bailiff: Arc<NotesRepo>,
    writ: &WritSide,
    plan_id: PlanId,
) -> Refusal {
    match stage {
        AgentStage::Submit => {
            let inputs = SubmitPlanInputs {
                prompt: AgentPrompt::try_new("Draft a plan.").unwrap(),
                capabilities: vec![CapabilitySet::WorkspaceRead { repo: repo_ref() }],
                purpose: "plan-submit".parse().unwrap(),
                writ_output_ref: writ_output_ref(),
                session_label: None,
                session_agent_kind: Some(AgentKind::Claude),
                session_agent_model: None,
                plan_id,
            };
            match submit_plan(client, bailiff, &writ.repo_path, allowed_signers(), inputs).await {
                Err(SubmitPlanError::IllegalTransition { source, .. }) => {
                    Refusal::IllegalTransition(source.state)
                }
                other => Refusal::Other(format!("{other:?}")),
            }
        }
        AgentStage::Review => {
            let inputs = SubmitReviewInputs {
                plan_id,
                reviewer_instructions: AgentPrompt::try_new("Evaluate.").unwrap(),
                capabilities: vec![CapabilitySet::WorkspaceRead { repo: repo_ref() }],
                purpose: "plan-review".parse().unwrap(),
                writ_output_ref: writ_output_ref(),
                session_label: None,
                session_agent_kind: Some(AgentKind::Claude),
                session_agent_model: None,
            };
            match submit_review(client, bailiff, &writ.repo_path, allowed_signers(), inputs).await {
                Err(SubmitReviewError::IllegalTransition { source, .. }) => {
                    Refusal::IllegalTransition(source.state)
                }
                other => Refusal::Other(format!("{other:?}")),
            }
        }
        AgentStage::Implement => {
            let inputs = SubmitImplementInputs {
                plan_id,
                feature_prompt: AgentPrompt::try_new("Build it.").unwrap(),
                capabilities: vec![CapabilitySet::WorkspaceWrite { repo: repo_ref() }],
                purpose: "plan-implement".parse().unwrap(),
                writ_output_ref: writ_output_ref(),
                session_agent_kind: AgentKind::Claude,
                session_agent_model: "claude-test".into(),
                workspace: AgentVmWorkspaceBootstrap {
                    repo: GitCloneRepo::new(repo_ref()).unwrap(),
                    destination: None,
                    warm: WorkspaceWarmMode::None,
                },
            };
            match submit_implement(client, bailiff, &writ.repo_path, allowed_signers(), inputs)
                .await
            {
                Err(SubmitImplementError::IllegalTransition { source, .. }) => {
                    Refusal::IllegalTransition(source.state)
                }
                other => Refusal::Other(format!("{other:?}")),
            }
        }
    }
}

// Exercise all states with the same harness for permitted and forbidden
// actions.
#[tokio::test]
async fn a_forbidden_stage_emits_no_rpcs_and_an_allowed_one_emits_some() {
    let tmp = tempfile::tempdir().unwrap();
    let writ = build_writ_side(tmp.path());
    let bailiff = Arc::new(NotesRepo::init_or_open(tmp.path().join("bailiff-bare")).unwrap());

    let mut forbidden = 0usize;
    let mut permitted = 0usize;

    for &state in PlanState::ALL {
        for stage in AgentStage::ALL {
            // A fresh plan id per case, so one case's notes are not
            // another's starting state.
            let plan_id = PlanId::new();
            plant(&bailiff, &writ, plan_id, state);

            // Record the first request after the handshake, then hang up. No
            // replies are needed to test whether the client contacted writ.
            let broker = StubBroker::start(Vec::new()).await;
            let client = WritClient::new(&broker.socket_path);
            let outcome = drive(stage, &client, Arc::clone(&bailiff), &writ, plan_id).await;
            let observed = broker.observed().await;

            match allows(state, stage.precondition()) {
                Err(_) => {
                    forbidden += 1;
                    // Check the requests first. If bailiff started a
                    // forbidden run we want to report that even when it also
                    // returned the wrong error.
                    assert!(
                        observed.is_empty(),
                        "{stage:?} from {state} is forbidden but emitted {observed:?}",
                    );
                    assert_eq!(
                        outcome,
                        Refusal::IllegalTransition(state),
                        "{stage:?} from {state} emitted no RPC, but refused for the wrong \
                         reason — an unrelated pre-RPC failure looks identical on the wire",
                    );
                }
                Ok(()) => {
                    permitted += 1;
                    assert!(
                        !observed.is_empty(),
                        "{stage:?} from {state} is legal but emitted no writ RPC at all; the \
                         zero-RPC assertions above would pass vacuously against this",
                    );
                    // The version handshake happens before the actual
                    // request. Counting it could hide a missing request.
                    assert!(
                        !matches!(observed[0], ClientMessage::Hello { .. }),
                        "{stage:?} from {state} recorded the handshake as its RPC: {observed:?}",
                    );
                }
            }
        }
    }

    // Verify that every pair of stage and state was exercised.
    assert_eq!(
        forbidden + permitted,
        PlanState::ALL.len() * AgentStage::ALL.len()
    );
    // The four allowed cases are submission for an unused ID, review of a
    // submitted plan, and implementation of an accepted or already
    // implemented plan.
    assert_eq!(permitted, 4, "the permitted half of the grid changed");
    assert_eq!(forbidden, PlanState::ALL.len() * AgentStage::ALL.len() - 4);
}
