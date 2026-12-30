//! What [`crate::bailiff_plan_read`] returns for `bailiff plan list` and
//! `bailiff plan show`. A summary tells you how far the plan has progressed.
//! The full view also tells you which agent results you can verify.

use crate::bailiff_decision::{Decider, Decision};
use crate::bailiff_plan_note::{
    DecisionNote, ImplementAttempt, ImplementNote, PlanId, PlanNote, ReviewNote,
};
use crate::bailiff_plan_state::{NotePresence, PlanState, derive_state};
use writ::core::{SshSignature, UnixMillis};
use writ::protocol::SignedRunMetadata;
use writ::run_envelope::SignedRunEnvelope;
use writ::run_verify::VerifyError;
use writ::vm_git::GitObjectId;

/// One row of `bailiff plan list`. Each missing note leaves its fields empty.
/// Use [`Self::state`] to distinguish a new plan from a damaged history.
///
/// The summary uses the metadata recorded by bailiff. To check writ’s
/// signatures, request a [`PlanFullView`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BailiffPlanSummary {
    /// The plan these notes belong to.
    pub plan_id: PlanId,
    /// Whether the plan’s Git ref exists. Every plan returned by `list` has
    /// one.
    pub ref_exists: bool,
    /// The planner’s purpose and completion time, if recorded.
    pub submission: Option<SubmissionSummary>,
    /// The operator’s verdict, if recorded.
    pub decision: Option<DecisionSummary>,
    /// When the reviewer finished.
    pub reviewed_at: Option<UnixMillis>,
    /// When the first implementer finished. Later attempts leave this time
    /// unchanged.
    pub implemented_at: Option<UnixMillis>,
}

/// What `list` reports about the planner’s run.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SubmissionSummary {
    /// The label sent to writ for this run.
    pub purpose: String,
    /// When writ recorded the planner’s completion.
    pub submitted_at: UnixMillis,
}

/// The decision recorded by the operator.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DecisionSummary {
    /// Whether the operator accepted or rejected the plan.
    pub outcome: Decision,
    /// Who made the decision.
    pub decider: Decider,
    /// When the decision was recorded.
    pub decided_at: UnixMillis,
}

impl BailiffPlanSummary {
    /// Keep just the facts that determine the next allowed action.
    pub fn presence(&self) -> NotePresence {
        NotePresence {
            ref_exists: self.ref_exists,
            submission: self.submission.is_some(),
            decision: self.decision.as_ref().map(|d| d.outcome),
            review: self.reviewed_at.is_some(),
            implement: self.implemented_at.is_some(),
        }
    }

    /// How far the plan has progressed. An existing ref without a submission,
    /// for example, gives [`PlanState::Corrupt`].
    pub fn state(&self) -> PlanState {
        derive_state(&self.presence())
    }
}

/// The history returned by
/// [`read_full_plan`](crate::bailiff_plan_read::read_full_plan) for `bailiff
/// plan show`. Each section can be absent independently, so you can inspect
/// even a damaged history.
#[derive(Debug)]
pub struct PlanFullView {
    /// The plan you asked about.
    pub plan_id: PlanId,
    /// The planner’s submission and the result of checking it.
    pub plan: Option<VerifiedSection<PlanNote>>,
    /// The operator’s decision. Bailiff records it locally without a
    /// signature.
    pub decision: Option<DecisionNote>,
    /// The reviewer’s report and the result of checking it.
    pub review: Option<VerifiedSection<ReviewNote>>,
    /// Every recorded implementation attempt, starting at zero, in order.
    pub implement: Vec<(ImplementAttempt, VerifiedSection<ImplementNote>)>,
}

/// The result of checking one note against writ’s signed record of the agent
/// run (the envelope). Each section has its own result, so a damaged review
/// still lets you inspect the plan and its implementation attempts.
///
/// Only [`Self::Verified`] means you can trust the note’s copy of the signed
/// metadata and signature.
#[derive(Debug)]
pub enum VerifiedSection<T> {
    /// The envelope verifies and the note matches it.
    Verified {
        note: T,
        envelope: SignedRunEnvelope,
    },
    /// The envelope verifies, but the note has different metadata or a
    /// different signature. Compare both copies to see what changed.
    NoteEnvelopeMismatch {
        note: T,
        envelope: SignedRunEnvelope,
    },
    /// Bailiff’s local copy of writ’s notes has no envelope for this output.
    /// The copy may be out of date.
    WritEnvelopeMissing { note: T },
    /// The stored envelope couldn’t be decoded.
    EnvelopeMalformed { note: T, error: serde_json::Error },
    /// The envelope failed a check, such as matching the output digest,
    /// identifying an allowed signer or verifying the signature.
    SignatureFailure { note: T, error: VerifyError },
}

/// The fields shared by planner, reviewer and implementer notes. They let
/// `show` check and display each kind of run in the same way.
pub(crate) trait SignedBailiffNote {
    fn purpose(&self) -> &str;
    fn writ_output_oid(&self) -> &GitObjectId;
    fn signed_metadata(&self) -> &SignedRunMetadata;
    fn signature(&self) -> &SshSignature;
}

impl SignedBailiffNote for PlanNote {
    fn purpose(&self) -> &str {
        &self.purpose
    }
    fn writ_output_oid(&self) -> &GitObjectId {
        &self.writ_output_oid
    }
    fn signed_metadata(&self) -> &SignedRunMetadata {
        &self.signed_metadata
    }
    fn signature(&self) -> &SshSignature {
        &self.signature
    }
}

impl SignedBailiffNote for ReviewNote {
    fn purpose(&self) -> &str {
        &self.purpose
    }
    fn writ_output_oid(&self) -> &GitObjectId {
        &self.writ_output_oid
    }
    fn signed_metadata(&self) -> &SignedRunMetadata {
        &self.signed_metadata
    }
    fn signature(&self) -> &SshSignature {
        &self.signature
    }
}

impl SignedBailiffNote for ImplementNote {
    fn purpose(&self) -> &str {
        &self.purpose
    }
    fn writ_output_oid(&self) -> &GitObjectId {
        &self.writ_output_oid
    }
    fn signed_metadata(&self) -> &SignedRunMetadata {
        &self.signed_metadata
    }
    fn signature(&self) -> &SshSignature {
        &self.signature
    }
}
