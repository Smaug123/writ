//! Read the notes for a plan and check agent results against writ’s
//! signatures.
//!
//! Use [`list_plan_ids`] and [`summarize_plan`] to find plans and see how far
//! they’ve progressed. These functions read local notes without verifying
//! signatures. For example, `implemented_at` tells you when the first
//! implementer finished, even if you haven’t fetched that run’s output.
//!
//! Use [`read_full_plan`] to check the local records for one plan, or
//! [`read_dossier`] to fetch writ’s records and compare the agents’ output.
//! The individual note readers return `Ok(None)` for an absent note and an
//! error for one they can’t read or decode.

use std::path::Path;
use std::string::FromUtf8Error;

use thiserror::Error;

use crate::bailiff_plan_note::{
    BAILIFF_PLAN_NOTES_REF_PREFIX, DecisionNote, DecisionNoteParseError, ImplementAttempt,
    ImplementNote, ImplementNoteParseError, PlanId, PlanNote, PlanNoteParseError, ReviewNote,
    ReviewNoteParseError, plan_decision_seed_blob_bytes, plan_implement_seed_blob_bytes,
    plan_notes_ref, plan_review_seed_blob_bytes, plan_submission_seed_blob_bytes,
};
use crate::bailiff_plan_write::WRIT_V1_NOTES_REFSPEC;
use crate::bailiff_repo_guard::lock_repo_mutations;
use writ::core::NotesRef;
use writ::notes_repo::{NotesRepo, NotesRepoError};
use writ::protocol::SignedRunMetadata;
use writ::run_envelope::{OutputEnvelope, SignedRunEnvelope};
use writ::run_verify::{AllowedSigners, VerifyError, verify_run_envelope};
use writ::vm_git::GitObjectId;

use crate::bailiff_plan_view::{
    BailiffPlanSummary, DecisionSummary, PlanFullView, SignedBailiffNote, SubmissionSummary,
    VerifiedSection,
};

/// The local copy of the ref that holds writ’s signed agent results.
const WRIT_AGENT_OUTPUTS_REF: &str = "refs/notes/writ/v1/agent-outputs";

/// A Git note that names the plan it belongs to.
pub trait NoteBody: Sized + std::fmt::Debug {
    /// How to describe this kind of note in an error message.
    const NOUN: &'static str;
    /// Why the stored bytes couldn’t be decoded.
    type ParseError: std::error::Error + 'static;
    /// Decode a note from its stored JSON.
    fn from_canonical_bytes(bytes: &[u8]) -> Result<Self, Self::ParseError>;
    /// The plan ID in the note itself.
    fn plan_id(&self) -> PlanId;
}

macro_rules! note_body {
    ($Note:ident, $Err:ident, $noun:literal) => {
        impl NoteBody for $Note {
            const NOUN: &'static str = $noun;
            type ParseError = $Err;
            fn from_canonical_bytes(bytes: &[u8]) -> Result<Self, $Err> {
                $Note::from_canonical_bytes(bytes)
            }
            fn plan_id(&self) -> PlanId {
                self.plan_id
            }
        }
    };
}

note_body!(DecisionNote, DecisionNoteParseError, "decision");
note_body!(PlanNote, PlanNoteParseError, "plan submission");
note_body!(ReviewNote, ReviewNoteParseError, "review");
note_body!(ImplementNote, ImplementNoteParseError, "implement");

/// Read a note at the given seed and check it belongs to the requested plan.
fn read_note_at<N: NoteBody>(
    bailiff_repo: &NotesRepo,
    plan_id: PlanId,
    seed: &[u8],
) -> Result<Option<N>, ReadNoteError<N>> {
    let Some(body) = bailiff_repo
        .read_note_at_seed(&plan_notes_ref(plan_id), seed)
        .map_err(ReadNoteError::ReadNote)?
    else {
        return Ok(None);
    };
    let note = N::from_canonical_bytes(&body).map_err(ReadNoteError::Decode)?;
    // Someone copying notes during a repair could leave a valid note under
    // the wrong ref. Check the ID inside the note as well.
    if note.plan_id() != plan_id {
        return Err(ReadNoteError::PlanIdMismatch {
            requested: plan_id,
            found: note.plan_id(),
        });
    }
    Ok(Some(note))
}

/// Why bailiff couldn’t read a note. A missing note is a successful lookup
/// with no value.
#[derive(Debug, Error)]
pub enum ReadNoteError<N: NoteBody> {
    /// Git couldn’t read the note.
    #[error("reading the {noun} note from bailiff's repo failed: {0}", noun = N::NOUN)]
    ReadNote(#[source] NotesRepoError),
    /// The note was present but its contents were invalid.
    #[error("decoding the {noun} note body failed: {0}", noun = N::NOUN)]
    Decode(#[source] N::ParseError),
    /// The ref identifies one plan and the note identifies another.
    #[error(
        "{noun} note at plan {requested} carries embedded plan_id {found}; refusing to surface a cross-plan {noun}",
        noun = N::NOUN
    )]
    PlanIdMismatch { requested: PlanId, found: PlanId },
}

/// An error reading the operator’s decision.
pub type ReadDecisionError = ReadNoteError<DecisionNote>;
/// An error reading the reviewer’s note.
pub type ReadReviewError = ReadNoteError<ReviewNote>;
/// An error reading the planner’s submission.
pub type ReadPlanError = ReadNoteError<PlanNote>;

/// Read the operator’s decision, if recorded.
pub fn read_decision_note(
    bailiff_repo: &NotesRepo,
    plan_id: PlanId,
) -> Result<Option<DecisionNote>, ReadDecisionError> {
    read_note_at(
        bailiff_repo,
        plan_id,
        &plan_decision_seed_blob_bytes(plan_id),
    )
}

/// Read the local review note, if recorded, without checking writ’s
/// signature.
pub fn read_review_note(
    bailiff_repo: &NotesRepo,
    plan_id: PlanId,
) -> Result<Option<ReviewNote>, ReadReviewError> {
    read_note_at(bailiff_repo, plan_id, &plan_review_seed_blob_bytes(plan_id))
}

/// Read the local submission, if recorded, without checking writ’s signature.
pub fn read_plan_note(
    bailiff_repo: &NotesRepo,
    plan_id: PlanId,
) -> Result<Option<PlanNote>, ReadPlanError> {
    read_note_at(
        bailiff_repo,
        plan_id,
        &plan_submission_seed_blob_bytes(plan_id),
    )
}

/// Read a single implementation attempt without verifying the signature. To
/// check for gaps between attempts, use [`read_implement_attempts`].
pub fn read_implement_note(
    bailiff_repo: &NotesRepo,
    plan_id: PlanId,
    attempt: ImplementAttempt,
) -> Result<Option<ImplementNote>, ReadNoteError<ImplementNote>> {
    read_note_at(
        bailiff_repo,
        plan_id,
        &plan_implement_seed_blob_bytes(plan_id, attempt),
    )
}

/// Read the implementation attempts in order and find the next available
/// number. A gap is an error. For example, if attempts 0 and 2 exist but 1 is
/// missing, bailiff refuses to fill in the gap.
///
/// When choosing a number for a new run, hold the plan lock until you record
/// the result. Otherwise another writer might choose the same number.
pub fn read_implement_attempts(
    bailiff_repo: &NotesRepo,
    plan_id: PlanId,
) -> Result<ImplementAttempts, ReadImplementError> {
    let mut notes = Vec::new();
    let mut first_free: Option<ImplementAttempt> = None;
    // Check all allowed numbers, even past the first empty slot, so we can
    // detect gaps. The limit on attempts also bounds the number of Git
    // commands we run.
    for attempt in ImplementAttempt::first_n(ImplementAttempt::MAX) {
        match read_implement_note(bailiff_repo, plan_id, attempt)? {
            Some(note) => {
                if let Some(missing) = first_free {
                    return Err(ReadImplementError::NonDenseAttempts { plan_id, missing });
                }
                notes.push((attempt, note));
            }
            None => {
                if first_free.is_none() {
                    first_free = Some(attempt);
                }
            }
        }
    }
    Ok(ImplementAttempts {
        notes,
        next_free: first_free,
    })
}

/// The recorded implementation attempts and where the next one would go.
#[derive(Debug)]
pub struct ImplementAttempts {
    /// Notes in order, starting at attempt zero.
    pub notes: Vec<(ImplementAttempt, ImplementNote)>,
    /// The next free number, or `None` when the plan has reached its limit.
    pub next_free: Option<ImplementAttempt>,
}

/// Why bailiff couldn’t read a plan’s sequence of implementation attempts.
#[derive(Debug, Error)]
pub enum ReadImplementError {
    /// One of the notes couldn’t be read.
    #[error(transparent)]
    Note(#[from] ReadNoteError<ImplementNote>),
    /// A later attempt exists even though `missing` has no note.
    #[error(
        "plan {plan_id} has no implement attempt {missing} but has a later one; \
         the attempt sequence is not dense and cannot be extended safely"
    )]
    NonDenseAttempts {
        plan_id: PlanId,
        missing: ImplementAttempt,
    },
}

/// List plan IDs in Git’s lexicographic ref order. A plan with a missing
/// submission still appears, so [`summarize_plan`] can report the damaged
/// history. Returns an error if a ref uses an invalid or noncanonical plan
/// ID.
pub fn list_plan_ids(bailiff_repo: &NotesRepo) -> Result<Vec<PlanId>, ListPlanIdsError> {
    let refs = bailiff_repo
        .list_refs_under_prefix(BAILIFF_PLAN_NOTES_REF_PREFIX)
        .map_err(ListPlanIdsError::Read)?;
    let mut ids = Vec::with_capacity(refs.len());
    for r in refs {
        let tail = r
            .as_str()
            .strip_prefix(BAILIFF_PLAN_NOTES_REF_PREFIX)
            .expect("list_refs_under_prefix returned a ref outside the requested prefix");
        let id = tail
            .parse::<PlanId>()
            .map_err(|source| ListPlanIdsError::ParseRef {
                raw_ref: r.as_str().to_string(),
                tail: tail.to_string(),
                source,
            })?;
        // The UUID parser also accepts uppercase and unhyphenated forms.
        // Looking those IDs up with plan_notes_ref would query a different
        // Git ref.
        if tail != id.to_string() {
            return Err(ListPlanIdsError::NonCanonicalRef {
                raw_ref: r.as_str().to_string(),
                tail: tail.to_string(),
                canonical: id.to_string(),
            });
        }
        ids.push(id);
    }
    Ok(ids)
}

/// Why bailiff couldn’t list the plan IDs.
#[derive(Debug, Error)]
pub enum ListPlanIdsError {
    /// Git couldn’t list the plan refs.
    #[error("listing bailiff plan refs failed: {0}")]
    Read(#[source] NotesRepoError),
    /// The part after the plan ref prefix isn’t a UUID.
    #[error("plan ref {raw_ref:?} has non-UUID tail {tail:?}: {source}")]
    ParseRef {
        raw_ref: String,
        tail: String,
        source: uuid::Error,
    },
    /// The UUID is valid but the ref uses a different spelling from
    /// `canonical`.
    #[error(
        "plan ref {raw_ref:?} has non-canonical UUID tail {tail:?}; canonical form is {canonical:?}"
    )]
    NonCanonicalRef {
        raw_ref: String,
        tail: String,
        canonical: String,
    },
}

/// Read the local notes for one plan without checking signatures. For an
/// unused ID the summary has no ref and no notes. If the ref exists but the
/// submission is missing, [`BailiffPlanSummary::state`] reports a corrupt
/// history.
///
/// Only the first implementation attempt contributes to this summary. Use
/// [`read_full_plan`] to inspect every attempt.
pub fn summarize_plan(
    bailiff_repo: &NotesRepo,
    plan_id: PlanId,
) -> Result<BailiffPlanSummary, SummarizePlanError> {
    let ref_exists = plan_ref_exists(bailiff_repo, plan_id)?;
    let submission = read_plan_note(bailiff_repo, plan_id)?.map(|note| SubmissionSummary {
        purpose: note.purpose,
        submitted_at: note.signed_metadata.completed_at,
    });
    let decision = read_decision_note(bailiff_repo, plan_id)?.map(|note| DecisionSummary {
        outcome: note.outcome,
        decider: note.decider,
        decided_at: note.decided_at,
    });
    let reviewed_at =
        read_review_note(bailiff_repo, plan_id)?.map(|note| note.signed_metadata.completed_at);
    // Since attempts start at zero without gaps, this one read tells us
    // whether the plan has ever been implemented.
    let implemented_at = read_implement_note(bailiff_repo, plan_id, ImplementAttempt::FIRST)?
        .map(|note| note.signed_metadata.completed_at);
    Ok(BailiffPlanSummary {
        plan_id,
        ref_exists,
        submission,
        decision,
        reviewed_at,
        implemented_at,
    })
}

/// Whether the exact Git ref for this plan exists, even if it has no notes.
pub fn plan_ref_exists(
    bailiff_repo: &NotesRepo,
    plan_id: PlanId,
) -> Result<bool, SummarizePlanError> {
    let name = plan_notes_ref(plan_id);
    let refs = bailiff_repo
        .list_refs_under_prefix(name.as_str())
        .map_err(SummarizePlanError::RefExists)?;
    Ok(refs.iter().any(|r| r.as_str() == name.as_str()))
}

/// Which part of the plan couldn’t be read for the summary.
#[derive(Debug, Error)]
pub enum SummarizePlanError {
    /// Git couldn’t check whether the plan ref exists.
    #[error("checking whether the plan ref exists: {0}")]
    RefExists(#[source] NotesRepoError),
    /// The planner’s submission couldn’t be read.
    #[error("reading plan submission note: {0}")]
    ReadPlan(#[from] ReadPlanError),
    /// The decision couldn’t be read.
    #[error("reading decision note: {0}")]
    ReadDecision(#[from] ReadDecisionError),
    /// The review couldn’t be read.
    #[error("reading review note: {0}")]
    ReadReview(#[from] ReadReviewError),
    /// The first implementation attempt couldn’t be read.
    #[error("reading implement note: {0}")]
    ReadImplement(#[from] ReadNoteError<ImplementNote>),
}

/// Read writ’s signed result at `oid` from bailiff’s local copy. This decodes
/// the envelope without verifying its signature. `Ok(None)` means the local
/// copy has no such record, possibly because bailiff hasn’t fetched it yet.
pub fn read_writ_envelope_at_oid(
    bailiff_repo: &NotesRepo,
    oid: &GitObjectId,
) -> Result<Option<SignedRunEnvelope>, ReadWritEnvelopeError> {
    let writ_ref = NotesRef::try_new(WRIT_AGENT_OUTPUTS_REF)
        .expect("WRIT_AGENT_OUTPUTS_REF is a compile-time-valid notes ref");
    let Some(body) = bailiff_repo
        .read_note_if_present(&writ_ref, oid)
        .map_err(ReadWritEnvelopeError::Read)?
    else {
        return Ok(None);
    };
    let envelope = SignedRunEnvelope::from_bytes(&body).map_err(ReadWritEnvelopeError::Decode)?;
    Ok(Some(envelope))
}

/// Why bailiff couldn’t read a signed result from its local copy.
#[derive(Debug, Error)]
pub enum ReadWritEnvelopeError {
    /// Git couldn’t read the result.
    #[error("reading the writ output envelope note from bailiff's repo failed: {0}")]
    Read(#[source] NotesRepoError),
    /// The result couldn’t be decoded as a [`SignedRunEnvelope`].
    #[error("decoding the writ output envelope body failed: {0}")]
    Decode(#[source] serde_json::Error),
}

/// The outcome of checking writ’s record before comparing it with bailiff’s
/// copy.
enum EnvelopeVerification {
    Verified(SignedRunEnvelope),
    Missing,
    Malformed(serde_json::Error),
    Failed(VerifyError),
}

/// Verify the local result. Only Git errors stop the whole lookup. The other
/// failures belong to this section of `plan show`.
fn read_and_verify_envelope(
    bailiff_repo: &NotesRepo,
    oid: &GitObjectId,
    allowed: &AllowedSigners,
) -> Result<EnvelopeVerification, NotesRepoError> {
    match read_writ_envelope_at_oid(bailiff_repo, oid) {
        Ok(Some(envelope)) => match verify_run_envelope(&envelope, allowed) {
            Ok(()) => Ok(EnvelopeVerification::Verified(envelope)),
            Err(error) => Ok(EnvelopeVerification::Failed(error)),
        },
        Ok(None) => Ok(EnvelopeVerification::Missing),
        Err(ReadWritEnvelopeError::Read(error)) => Err(error),
        Err(ReadWritEnvelopeError::Decode(error)) => Ok(EnvelopeVerification::Malformed(error)),
    }
}

/// Compare the note with the verified envelope. A valid signature only covers
/// writ’s copy of the metadata.
fn compare_note_with_envelope<T: SignedBailiffNote>(
    verification: EnvelopeVerification,
    note: T,
) -> VerifiedSection<T> {
    match verification {
        EnvelopeVerification::Verified(envelope) => {
            if &envelope.metadata == note.signed_metadata()
                && &envelope.signature == note.signature()
            {
                VerifiedSection::Verified { note, envelope }
            } else {
                VerifiedSection::NoteEnvelopeMismatch { note, envelope }
            }
        }
        EnvelopeVerification::Missing => VerifiedSection::WritEnvelopeMissing { note },
        EnvelopeVerification::Malformed(error) => {
            VerifiedSection::EnvelopeMalformed { note, error }
        }
        EnvelopeVerification::Failed(error) => VerifiedSection::SignatureFailure { note, error },
    }
}

/// Read and verify the result for one note, leaving the section empty if the
/// note is absent.
fn read_and_verify_section<T: SignedBailiffNote>(
    bailiff_repo: &NotesRepo,
    note: Option<T>,
    allowed: &AllowedSigners,
) -> Result<Option<VerifiedSection<T>>, ReadFullPlanError> {
    let Some(note) = note else {
        return Ok(None);
    };
    let verification = read_and_verify_envelope(bailiff_repo, note.writ_output_oid(), allowed)
        .map_err(ReadFullPlanError::ReadEnvelope)?;
    Ok(Some(compare_note_with_envelope(verification, note)))
}

/// Read a plan’s history and check each agent’s signed result against
/// `allowed_signers` and the copy recorded in the note. This works offline
/// and uses only the records bailiff has already fetched. The operator’s
/// decision is unsigned.
///
/// A missing or invalid envelope affects only its [`VerifiedSection`]. For
/// example, you can still inspect each implementation attempt if the review’s
/// signature fails. Errors reading the repository or decoding bailiff’s own
/// notes stop the lookup.
pub fn read_full_plan(
    bailiff_repo: &NotesRepo,
    plan_id: PlanId,
    allowed_signers: &AllowedSigners,
) -> Result<PlanFullView, ReadFullPlanError> {
    let plan = read_and_verify_section(
        bailiff_repo,
        read_plan_note(bailiff_repo, plan_id)?,
        allowed_signers,
    )?;
    let decision = read_decision_note(bailiff_repo, plan_id)?;
    let review = read_and_verify_section(
        bailiff_repo,
        read_review_note(bailiff_repo, plan_id)?,
        allowed_signers,
    )?;
    let mut implement = Vec::new();
    for (attempt, note) in read_implement_attempts(bailiff_repo, plan_id)?.notes {
        let section = read_and_verify_section(bailiff_repo, Some(note), allowed_signers)?
            .expect("read_and_verify_section returns Some for a Some note");
        implement.push((attempt, section));
    }
    Ok(PlanFullView {
        plan_id,
        plan,
        decision,
        review,
        implement,
    })
}

/// Why bailiff couldn’t assemble the plan history. Check each
/// [`VerifiedSection`] separately for signature failures.
#[derive(Debug, Error)]
pub enum ReadFullPlanError {
    /// The submission couldn’t be read.
    #[error("reading plan submission note: {0}")]
    ReadPlan(#[from] ReadPlanError),
    /// The decision couldn’t be read.
    #[error("reading decision note: {0}")]
    ReadDecision(#[from] ReadDecisionError),
    /// The review couldn’t be read.
    #[error("reading review note: {0}")]
    ReadReview(#[from] ReadReviewError),
    /// An implementation note was unreadable or the sequence had a gap.
    #[error("reading implement note: {0}")]
    ReadImplement(#[from] ReadImplementError),
    /// Git failed while looking up a signed result.
    #[error("reading writ output envelope from bailiff's repo: {0}")]
    ReadEnvelope(#[source] NotesRepoError),
}

/// Fetch and verify a planner’s output for use in a prompt. Returns the
/// complete, nonempty UTF-8 text that the planner wrote to stdout.
pub(crate) fn read_plan_body_bytes(
    bailiff_repo: &NotesRepo,
    writ_repo_path: &Path,
    writ_notes_ref: &NotesRef,
    plan_note: &PlanNote,
    allowed_signers: &AllowedSigners,
) -> Result<String, ReadPlanBodyError> {
    let _lock = fetch_writ_mirror(bailiff_repo, writ_repo_path)?;
    let output = verify_note_output(bailiff_repo, writ_notes_ref, plan_note, allowed_signers)?;
    // A dossier can show a truncated plan with a warning. Putting that same
    // text in a prompt would ask an agent to work from an incomplete plan.
    if let Some(stdout_truncated_at) = output.stdout_truncated_at {
        return Err(ReadPlanBodyError::OutputTruncated {
            stdout_truncated_at,
        });
    }
    if output.stdout.is_empty() {
        return Err(ReadPlanBodyError::OutputEmpty);
    }
    String::from_utf8(output.stdout).map_err(ReadPlanBodyError::OutputNotUtf8)
}

/// Refresh bailiff’s copy of writ’s v1 notes. Keep the returned file open
/// until you’ve read all the results you need from this fetch.
pub(crate) fn fetch_writ_mirror(
    bailiff_repo: &NotesRepo,
    writ_repo_path: &Path,
) -> Result<std::fs::File, ReadVerifiedOutputError> {
    // Every plan shares this copy of writ’s refs. A lock on one plan alone
    // would let another plan’s fetch replace them while we read.
    let lock = lock_repo_mutations(bailiff_repo).map_err(ReadVerifiedOutputError::RepoLock)?;
    bailiff_repo
        .fetch_from_remote(writ_repo_path, &[WRIT_V1_NOTES_REFSPEC])
        .map_err(ReadVerifiedOutputError::Fetch)?;
    Ok(lock)
}

/// Check the note against writ’s signed record and decode the captured
/// output. Hold the lock from [`fetch_writ_mirror`] for the whole call. The
/// result can be empty, truncated or binary.
pub(crate) fn verify_note_output(
    bailiff_repo: &NotesRepo,
    writ_notes_ref: &NotesRef,
    note: &impl SignedBailiffNote,
    allowed_signers: &AllowedSigners,
) -> Result<OutputEnvelope, ReadVerifiedOutputError> {
    let body = bailiff_repo
        .read_note(writ_notes_ref, note.writ_output_oid())
        .map_err(ReadVerifiedOutputError::ReadEnvelope)?;
    let envelope =
        SignedRunEnvelope::from_bytes(&body).map_err(ReadVerifiedOutputError::DecodeEnvelope)?;
    // Both copies may have changed since the run. Check that they agree and
    // that the signature still covers the output before anyone uses it.
    if &envelope.metadata != note.signed_metadata() {
        return Err(ReadVerifiedOutputError::EnvelopeMetadataMismatch);
    }
    if &envelope.signature != note.signature() {
        return Err(ReadVerifiedOutputError::EnvelopeSignatureMismatch);
    }
    verify_run_envelope(&envelope, allowed_signers).map_err(ReadVerifiedOutputError::Verify)?;
    OutputEnvelope::from_bytes(&envelope.output).map_err(ReadVerifiedOutputError::DecodeOutput)
}

/// Why bailiff couldn’t retrieve and verify an agent’s output.
#[derive(Debug, Error)]
pub enum ReadVerifiedOutputError {
    /// Bailiff couldn’t lock the repository for a fetch.
    #[error("locking bailiff's repo for mutation failed: {0}")]
    RepoLock(#[source] crate::bailiff_repo_guard::PlanGuardError),
    /// Git couldn’t fetch writ’s records.
    #[error("fetching writ's notes ref failed: {0}")]
    Fetch(#[source] NotesRepoError),
    /// Git couldn’t read the note containing the signed result.
    #[error("reading the writ envelope note failed: {0}")]
    ReadEnvelope(#[source] NotesRepoError),
    /// The signed result couldn’t be decoded.
    #[error("decoding the writ envelope failed: {0}")]
    DecodeEnvelope(#[source] serde_json::Error),
    /// The metadata in bailiff’s note differs from writ’s copy.
    #[error(
        "the stored envelope's signed metadata differs from the metadata writ returned on the \
         wire"
    )]
    EnvelopeMetadataMismatch,
    /// The signature in bailiff’s note differs from writ’s copy.
    #[error("the stored envelope's signature differs from the signature writ returned on the wire")]
    EnvelopeSignatureMismatch,
    /// Writ’s record failed verification.
    #[error("re-verifying the envelope failed: {0}")]
    Verify(#[source] VerifyError),
    /// The signature checked out but the captured output couldn’t be decoded.
    #[error("decoding the output envelope failed: {0}")]
    DecodeOutput(#[source] serde_json::Error),
}

/// Fetch writ’s records and check the plan and all implementation attempts
/// against the same copy. Returns the planner’s output once and each
/// attempt’s output in order. You can request a dossier before the operator
/// has decided on a plan.
///
/// If one result fails verification, you get an error in place of its bytes
/// and can still inspect the others. Check the truncation markers before
/// treating any output as complete.
pub fn read_dossier(
    bailiff_repo: &NotesRepo,
    plan_id: PlanId,
    writ_repo_path: &Path,
    writ_notes_ref: &NotesRef,
    allowed_signers: &AllowedSigners,
) -> Result<PlanDossier, ReadDossierError> {
    let plan_note = read_plan_note(bailiff_repo, plan_id)?;
    let attempt_notes = read_implement_attempts(bailiff_repo, plan_id)?.notes;

    // A fetch between attempts could change the records we verify. Keep the
    // lock until we’ve checked the whole dossier.
    let _lock = fetch_writ_mirror(bailiff_repo, writ_repo_path)?;

    let plan_body = plan_note.as_ref().map(|note| {
        verify_note_output(bailiff_repo, writ_notes_ref, note, allowed_signers).map(|output| {
            DossierOutput {
                stdout: output.stdout,
                stdout_truncated_at: output.stdout_truncated_at,
            }
        })
    });

    let attempts = attempt_notes
        .into_iter()
        .map(|(attempt, note)| {
            let output = verify_note_output(bailiff_repo, writ_notes_ref, &note, allowed_signers)
                .map(|output| DossierOutput {
                    stdout: output.stdout,
                    stdout_truncated_at: output.stdout_truncated_at,
                });
            DossierAttempt {
                attempt,
                purpose: note.purpose.clone(),
                signed_metadata: note.signed_metadata.clone(),
                output,
            }
        })
        .collect();

    Ok(PlanDossier {
        plan_id,
        plan_body,
        attempts,
    })
}

/// The plan and its implementation attempts, ready for comparison.
#[derive(Debug)]
pub struct PlanDossier {
    /// The plan you asked about.
    pub plan_id: PlanId,
    /// The planner’s output, `None` if no submission was recorded, or
    /// `Some(Err(_))` if verification or decoding failed.
    pub plan_body: Option<Result<DossierOutput, ReadVerifiedOutputError>>,
    /// One entry per recorded attempt, starting at zero.
    pub attempts: Vec<DossierAttempt>,
}

/// An implementation attempt and the result of checking its output.
#[derive(Debug)]
pub struct DossierAttempt {
    /// The attempt number within this plan.
    pub attempt: ImplementAttempt,
    /// The label bailiff recorded for the run.
    pub purpose: String,
    /// Metadata copied from the local note. If [`Self::output`] is an error,
    /// treat this copy as unverified.
    pub signed_metadata: SignedRunMetadata,
    /// The verified output or the reason it couldn’t be recovered. An agent
    /// that printed nothing can still have a successful result.
    pub output: Result<DossierOutput, ReadVerifiedOutputError>,
}

/// The stdout writ captured from the planner or an implementer.
#[derive(Debug)]
pub struct DossierOutput {
    /// The captured bytes, which may contain binary data.
    pub stdout: Vec<u8>,
    /// The byte offset where writ stopped capturing output, or `None` for a
    /// complete stream.
    pub stdout_truncated_at: Option<u64>,
}

/// A failure affecting the whole dossier. Failures specific to one agent
/// appear alongside that agent’s result.
#[derive(Debug, Error)]
pub enum ReadDossierError {
    /// The submission note couldn’t be read.
    #[error("reading plan submission note: {0}")]
    ReadPlan(#[from] ReadPlanError),
    /// The implementation notes couldn’t be read in sequence.
    #[error("reading the plan's implementer attempts: {0}")]
    ReadAttempts(#[from] ReadImplementError),
    /// Bailiff couldn’t refresh its copy of writ’s records.
    #[error("fetching writ's notes ref: {0}")]
    Fetch(#[from] ReadVerifiedOutputError),
}

/// Why the planner’s output couldn’t be used in a reviewer’s or implementer’s
/// prompt.
#[derive(Debug, Error)]
pub enum ReadPlanBodyError {
    /// Bailiff couldn’t retrieve and verify the planner’s result.
    #[error(transparent)]
    VerifiedOutput(#[from] ReadVerifiedOutputError),
    /// Writ captured only a prefix of the plan.
    #[error("planner stdout was truncated at byte offset {stdout_truncated_at}")]
    OutputTruncated { stdout_truncated_at: u64 },
    /// The planner wrote nothing to stdout.
    #[error("planner stdout is empty")]
    OutputEmpty,
    /// The planner’s output wasn’t UTF-8.
    #[error("planner stdout is not valid UTF-8: {0}")]
    OutputNotUtf8(#[source] FromUtf8Error),
}

#[cfg(test)]
mod decision_tests;
#[cfg(test)]
mod dossier_tests;
#[cfg(test)]
mod full_plan_tests;
#[cfg(test)]
mod list_tests;
#[cfg(test)]
mod read_plan_body_tests;
#[cfg(test)]
mod stage_read_tests;
#[cfg(test)]
mod test_support;

/// Property-based spec for the decision-note round-trip — the
/// load-bearing contract these read helpers exist to provide: the
/// writer's seed-OID derivation and the reader's must agree for
/// *every* note, not just the handful of fixtures the example tests
/// in `decision_tests` pin. Decisions are the cheapest verb (no
/// envelope, no signing), so the round-trip exercises the seed/ref
/// machinery directly. Each case drives a real git repo in a tempdir,
/// so the proptest case count is deliberately low — git fork/exec
/// dominates the wall-clock (mirrors `bailiff_plan_write::spec`).
#[cfg(test)]
mod spec {
    use super::*;
    use crate::bailiff_decision::{Decider, Decision};
    use crate::bailiff_plan_write::write_decision_note;
    use proptest::prelude::*;
    use tempfile::TempDir;
    use writ::core::UnixMillis;

    fn arb_outcome() -> impl Strategy<Value = Decision> {
        prop_oneof![Just(Decision::Accepted), Just(Decision::Rejected)]
    }

    // `Decider::try_new` accepts any non-empty, NUL-free string up to
    // 256 bytes; this charset stays comfortably inside that bound.
    const ARB_DECIDER: &str = "[a-zA-Z0-9:_-]{1,32}";

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(16))]

        /// Writing an arbitrary decision and reading it back recovers a
        /// byte-for-byte equal note. Generalises the fixed-value
        /// round-trips in `decision_tests` to arbitrary outcome,
        /// decider, and timestamp: any drift between the writer's and
        /// reader's seed-OID derivation surfaces here.
        #[test]
        fn decision_note_round_trips(
            outcome in arb_outcome(),
            decider in ARB_DECIDER,
            decided_at_millis in any::<i64>(),
        ) {
            let tmp = TempDir::new().unwrap();
            let bailiff = NotesRepo::init_or_open(tmp.path().join("bailiff-bare")).unwrap();
            let plan_id = PlanId::new();
            let note = DecisionNote {
                plan_id,
                outcome,
                decider: Decider::try_new(decider).unwrap(),
                decided_at: UnixMillis::from_millis(decided_at_millis),
            };
            write_decision_note(&bailiff, &note).unwrap();
            let read_back = read_decision_note(&bailiff, plan_id).unwrap();
            prop_assert_eq!(read_back.as_ref(), Some(&note));
        }

        /// A decision written for one plan is invisible to another:
        /// reading a never-written plan returns `None` even when the
        /// repo already holds an unrelated decision. Pins that the
        /// seed-OID derivation binds the *queried* `plan_id`.
        #[test]
        fn decision_note_does_not_leak_across_plans(
            outcome in arb_outcome(),
            decider in ARB_DECIDER,
            decided_at_millis in any::<i64>(),
        ) {
            let tmp = TempDir::new().unwrap();
            let bailiff = NotesRepo::init_or_open(tmp.path().join("bailiff-bare")).unwrap();
            let written = PlanId::new();
            let other = PlanId::new();
            prop_assume!(written != other);
            let note = DecisionNote {
                plan_id: written,
                outcome,
                decider: Decider::try_new(decider).unwrap(),
                decided_at: UnixMillis::from_millis(decided_at_millis),
            };
            write_decision_note(&bailiff, &note).unwrap();
            prop_assert!(read_decision_note(&bailiff, other).unwrap().is_none());
        }
    }
}
