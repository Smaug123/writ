//! Record an operator’s decision or an agent’s verified result in bailiff’s
//! repository.
//!
//! These writers refuse to replace a note. The caller checks the order of
//! stages. Use [`open_plan_stage`](crate::bailiff_stage::open_plan_stage)
//! before starting work and keep the returned guard through the write. Both
//! writers run Git synchronously, so call them inside
//! [`PlanGuard::run_blocking`](crate::bailiff_repo_guard::PlanGuard::run_blocking)
//! in async code.

use std::path::Path;

use thiserror::Error;

use crate::bailiff_plan_note::{
    DecisionNote, ImplementNote, PlanId, PlanNote, ReviewNote, plan_decision_seed_blob_bytes,
    plan_notes_ref,
};
use crate::bailiff_repo_guard::lock_repo_mutations;
use crate::bailiff_stage::{AgentStage, StageNoteSlot};
use writ::core::NotesRef;
use writ::notes_repo::{CompactionOutcome, NotesRepo, NotesRepoError, WriteOutcome};
use writ::run_envelope::SignedRunEnvelope;
use writ::run_verify::{AllowedSigners, VerifyError, verify_run_envelope};
use writ::vm_git::GitObjectId;
use writ::writ_client::RunAgentCompleted;

// Mirror writ’s v1 refs under the same names, leaving bailiff’s own notes
// alone.
pub(crate) const WRIT_V1_NOTES_REFSPEC: &str = "+refs/notes/writ/v1/*:refs/notes/writ/v1/*";

/// Fetch writ’s signed result, match it against the reply from the broker and
/// verify its signature. The caller holds the repository lock.
fn fetch_and_verify(
    bailiff_repo: &NotesRepo,
    writ_repo_path: &Path,
    writ_notes_ref: &NotesRef,
    completed: &RunAgentCompleted,
    allowed_signers: &AllowedSigners,
) -> Result<SignedRunEnvelope, FetchVerifyError> {
    bailiff_repo
        .fetch_from_remote(writ_repo_path, &[WRIT_V1_NOTES_REFSPEC])
        .map_err(FetchVerifyError::Fetch)?;
    let body = bailiff_repo
        .read_note(writ_notes_ref, &completed.output_oid)
        .map_err(FetchVerifyError::ReadEnvelope)?;
    let envelope =
        SignedRunEnvelope::from_bytes(&body).map_err(FetchVerifyError::DecodeEnvelope)?;

    // A valid signature on a different result would still verify. Check that
    // Git and the broker gave us the same run.
    if envelope.metadata != completed.signed_metadata {
        return Err(FetchVerifyError::EnvelopeMetadataMismatch);
    }
    if envelope.signature != completed.signature {
        return Err(FetchVerifyError::EnvelopeSignatureMismatch);
    }

    verify_run_envelope(&envelope, allowed_signers).map_err(FetchVerifyError::Verify)?;
    Ok(envelope)
}

/// A note that bailiff has saved. If compaction failed, the note is still
/// recorded. Retrying the write would find the target occupied.
#[derive(Debug)]
pub struct NoteWritten {
    /// The Git object the note is attached to in bailiff’s repository.
    pub target_oid: GitObjectId,
    /// Whether Git packed any objects after the write, or why the check or
    /// compaction failed.
    pub compaction: Result<CompactionOutcome, NotesRepoError>,
}

/// Check whether the repository needs packing after a note write.
fn compact_after_note_write(bailiff_repo: &NotesRepo) -> Result<CompactionOutcome, NotesRepoError> {
    // Git’s automatic maintenance is disabled. This check counts loose
    // objects, so it won’t trigger solely because fetches have added many
    // packs.
    let outcome = bailiff_repo.compact_if_needed();
    match &outcome {
        Ok(done) => tracing::debug!(?done, "compacted bailiff's notes repo"),
        Err(err) => tracing::warn!(%err, "compacting bailiff's notes repo failed"),
    }
    outcome
}

/// Why the result from writ couldn’t be verified. Bailiff hasn’t written a
/// note for this run.
#[derive(Debug, Error)]
pub enum FetchVerifyError {
    /// Git couldn’t fetch writ’s notes. Check the path to writ’s repository.
    #[error("fetching writ's notes ref failed: {0}")]
    Fetch(#[source] NotesRepoError),
    /// Git couldn’t read the signed result at the object ID writ returned.
    #[error("reading the writ envelope note failed: {0}")]
    ReadEnvelope(#[source] NotesRepoError),
    /// The note couldn’t be decoded as a [`SignedRunEnvelope`].
    #[error("decoding the writ envelope failed: {0}")]
    DecodeEnvelope(#[source] serde_json::Error),
    /// The metadata in Git differs from the broker’s reply.
    #[error(
        "envelope metadata fetched from writ's repo does not match the metadata writ \
         returned in RunAgentCompleted"
    )]
    EnvelopeMetadataMismatch,
    /// The signature in Git differs from the broker’s reply.
    #[error(
        "envelope signature fetched from writ's repo does not match the signature writ \
         returned in RunAgentCompleted"
    )]
    EnvelopeSignatureMismatch,
    /// The output digest, signer or signature failed verification.
    #[error("verifying the fetched envelope failed: {0}")]
    Verify(#[source] VerifyError),
}

/// Record an unsigned decision in the plan’s history. A second decision for
/// the same plan returns [`WriteDecisionNoteError::DecisionAlreadyRecorded`],
/// even if the verdict is the same.
///
/// This function doesn’t check whether the plan exists or has been reviewed.
/// Check the decision is allowed under the plan lock before calling it.
pub fn write_decision_note(
    bailiff_repo: &NotesRepo,
    decision_note: &DecisionNote,
) -> Result<NoteWritten, WriteDecisionNoteError> {
    // Even without a fetch here, writing this note could race with another
    // plan’s fetch.
    let _repo_lock = lock_repo_mutations(bailiff_repo).map_err(WriteDecisionNoteError::RepoLock)?;
    let plan_id = decision_note.plan_id;
    let plan_ref = plan_notes_ref(plan_id);
    let seed = plan_decision_seed_blob_bytes(plan_id);
    let body = decision_note.canonical_bytes();
    match bailiff_repo
        .write_note_if_absent(&plan_ref, &seed, &body)
        .map_err(WriteDecisionNoteError::WriteDecisionNote)?
    {
        WriteOutcome::Written(target_oid) => Ok(NoteWritten {
            target_oid,
            compaction: compact_after_note_write(bailiff_repo),
        }),
        WriteOutcome::AlreadyPresent(target_oid) => {
            Err(WriteDecisionNoteError::DecisionAlreadyRecorded {
                plan_id,
                target_oid,
            })
        }
    }
}

/// Why bailiff couldn’t record the decision.
#[derive(Debug, Error)]
pub enum WriteDecisionNoteError {
    /// Bailiff couldn’t lock the repository.
    #[error("locking bailiff's repo for mutation failed: {0}")]
    RepoLock(#[source] crate::bailiff_repo_guard::PlanGuardError),
    /// The operator has already decided on this plan. The original note
    /// remains in place.
    #[error("decision already recorded for plan {plan_id} at target {target_oid}")]
    DecisionAlreadyRecorded {
        plan_id: PlanId,
        target_oid: GitObjectId,
    },
    /// Git failed while writing the decision.
    #[error("writing the decision note to bailiff's repo failed: {0}")]
    WriteDecisionNote(#[source] NotesRepoError),
}

/// Record an agent run in the slot specified by `target`. Bailiff fetches the
/// signed result from writ, checks that the signature and metadata match
/// `completed` and verifies the signature before writing.
///
/// The caller chooses a legal slot while holding the plan lock. A second
/// write to that slot returns [`WriteStageNoteError::AlreadyRecorded`]. For
/// example, two implementers on the same plan need distinct attempt numbers.
pub fn write_stage_note(
    bailiff_repo: &NotesRepo,
    target: &StageNoteTarget,
    writ_notes_ref: &NotesRef,
    purpose: String,
    completed: &RunAgentCompleted,
) -> Result<NoteWritten, WriteStageNoteError> {
    let StageNoteTarget {
        slot,
        plan_id,
        writ_repo_path,
        allowed_signers,
    } = target;
    let (slot, plan_id) = (*slot, *plan_id);
    let stage = slot.stage();
    // Keep the repository locked until the write finishes. A fetch from
    // another process could otherwise interfere with the Git update.
    let _repo_lock = lock_repo_mutations(bailiff_repo).map_err(WriteStageNoteError::RepoLock)?;
    let envelope = fetch_and_verify(
        bailiff_repo,
        writ_repo_path,
        writ_notes_ref,
        completed,
        allowed_signers,
    )?;

    let body = stage_note_body(stage, plan_id, purpose, completed, envelope);
    match bailiff_repo
        .write_note_if_absent(&plan_notes_ref(plan_id), &slot.seed(plan_id), &body)
        .map_err(|source| WriteStageNoteError::Write { stage, source })?
    {
        WriteOutcome::Written(target_oid) => Ok(NoteWritten {
            target_oid,
            compaction: compact_after_note_write(bailiff_repo),
        }),
        WriteOutcome::AlreadyPresent(target_oid) => Err(WriteStageNoteError::AlreadyRecorded {
            stage,
            plan_id,
            target_oid,
        }),
    }
}

/// Where to record an agent run and which writ records and keys to use for
/// verification.
#[derive(Clone, Debug)]
pub struct StageNoteTarget {
    /// Which submission, review or implementation attempt to record.
    pub slot: StageNoteSlot,
    /// The plan that owns the note.
    pub plan_id: PlanId,
    /// Writ’s bare Git repository, from which bailiff fetches the signed
    /// result.
    pub writ_repo_path: std::path::PathBuf,
    /// Keys trusted to sign writ’s results.
    pub allowed_signers: AllowedSigners,
}

/// Encode the note for this stage as compact JSON.
fn stage_note_body(
    stage: AgentStage,
    plan_id: PlanId,
    purpose: String,
    completed: &RunAgentCompleted,
    envelope: SignedRunEnvelope,
) -> Vec<u8> {
    let writ_output_oid = completed.output_oid.clone();
    let signed_metadata = envelope.metadata;
    let signature = envelope.signature;
    match stage {
        AgentStage::Submit => PlanNote {
            plan_id,
            purpose,
            writ_output_oid,
            signed_metadata,
            signature,
        }
        .canonical_bytes(),
        AgentStage::Review => ReviewNote {
            plan_id,
            purpose,
            writ_output_oid,
            signed_metadata,
            signature,
        }
        .canonical_bytes(),
        AgentStage::Implement => ImplementNote {
            plan_id,
            purpose,
            writ_output_oid,
            signed_metadata,
            signature,
        }
        .canonical_bytes(),
    }
}

/// Why bailiff couldn’t record an agent run.
#[derive(Debug, Error)]
pub enum WriteStageNoteError {
    /// Bailiff couldn’t lock the repository.
    #[error("locking bailiff's repo for mutation failed: {0}")]
    RepoLock(#[source] crate::bailiff_repo_guard::PlanGuardError),
    /// Bailiff couldn’t retrieve and verify the result.
    #[error(transparent)]
    FetchVerify(#[from] FetchVerifyError),
    /// The plan already has a note for this stage or attempt number. Its
    /// contents are unchanged.
    #[error("{stage} already recorded for plan {plan_id} at target {target_oid}")]
    AlreadyRecorded {
        stage: AgentStage,
        plan_id: PlanId,
        target_oid: GitObjectId,
    },
    /// Git failed while writing the note.
    #[error("writing the {stage} note to bailiff's repo failed: {source}")]
    Write {
        stage: AgentStage,
        #[source]
        source: NotesRepoError,
    },
}

#[cfg(test)]
mod decision_tests;
#[cfg(test)]
mod end_to_end_tests;
#[cfg(test)]
mod stage_tests;
#[cfg(test)]
mod test_support;

// Exercise each stage with arbitrary agent output. Each case runs Git in
// temporary repositories, so we keep the case count small.
#[cfg(test)]
mod spec {
    use super::test_support::{
        OTHER_PUB, SIGNING_PEM, SIGNING_PUB, bailiff_repo, signed_envelope, writ_notes_ref,
    };
    use super::*;
    use crate::bailiff_plan_note::{ImplementNote, PlanId, PlanNote, ReviewNote, plan_notes_ref};
    use proptest::prelude::*;
    use tempfile::TempDir;
    use writ::core::{CapabilitySet, RepoRef, SshSignature};
    use writ::signing::{WritSigningKey, WritVerifyingKey};

    fn arb_capabilities() -> impl Strategy<Value = Vec<CapabilitySet>> {
        let cap = ("[a-z0-9_-]{1,16}", "[a-z0-9_.-]{1,16}", any::<bool>()).prop_map(
            |(owner, name, writable)| {
                let repo = RepoRef { owner, name };
                if writable {
                    CapabilitySet::WorkspaceWrite { repo }
                } else {
                    CapabilitySet::WorkspaceRead { repo }
                }
            },
        );
        prop::collection::vec(cap, 0..3)
    }

    // Generate the inputs first. Each test signs its own payload.
    #[derive(Debug, Clone)]
    struct Payload {
        stdout: Vec<u8>,
        stderr: Vec<u8>,
        prompt: Vec<u8>,
        capabilities: Vec<CapabilitySet>,
        exit_code: i32,
        completed_at_millis: i64,
    }

    fn arb_payload() -> impl Strategy<Value = Payload> {
        (
            prop::collection::vec(any::<u8>(), 0..64),
            prop::collection::vec(any::<u8>(), 0..64),
            prop::collection::vec(any::<u8>(), 0..64),
            arb_capabilities(),
            any::<i32>(),
            any::<i64>(),
        )
            .prop_map(
                |(stdout, stderr, prompt, capabilities, exit_code, completed_at_millis)| Payload {
                    stdout,
                    stderr,
                    prompt,
                    capabilities,
                    exit_code,
                    completed_at_millis,
                },
            )
    }

    fn envelope_for(signing_key: &WritSigningKey, p: &Payload) -> SignedRunEnvelope {
        signed_envelope(
            signing_key,
            p.stdout.clone(),
            p.stderr.clone(),
            &p.prompt,
            p.capabilities.clone(),
            p.exit_code,
            p.completed_at_millis,
        )
    }

    /// Store the result in a temporary writ repository and return the
    /// matching broker reply.
    fn writ_repo_for(
        tmp: &TempDir,
        envelope: &SignedRunEnvelope,
    ) -> (NotesRepo, RunAgentCompleted) {
        let writ_repo = NotesRepo::init_or_open(tmp.path().join("writ-bare")).unwrap();
        let target = writ_repo
            .write_note(
                &writ_notes_ref(),
                envelope.metadata.run_id.to_string().as_bytes(),
                &envelope.to_bytes(),
            )
            .unwrap();
        let completed = RunAgentCompleted {
            output_oid: target,
            signed_metadata: envelope.metadata.clone(),
            signature: envelope.signature.clone(),
        };
        (writ_repo, completed)
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(24))]

        // Every stage should preserve the verified result in its own note
        // format.
        #[test]
        fn every_stage_round_trips_a_trusted_envelope(
            stage_index in 0usize..AgentStage::ALL.len(),
            payload in arb_payload(),
        ) {
            let stage = AgentStage::ALL[stage_index];
            let tmp = TempDir::new().unwrap();
            let signing_key = WritSigningKey::from_openssh_pem(SIGNING_PEM).unwrap();
            let envelope = envelope_for(&signing_key, &payload);
            let (writ_repo, completed) = writ_repo_for(&tmp, &envelope);
            let bailiff = bailiff_repo(&tmp);
            let allowed = AllowedSigners::from_openssh_lines(SIGNING_PUB).unwrap();
            let plan_id = PlanId::new();
            let purpose = "spec".to_string();

            let target = StageNoteTarget {
                slot: stage.first_slot(),
                plan_id,
                writ_repo_path: writ_repo.path().to_path_buf(),
                allowed_signers: allowed.clone(),
            };
            let returned_oid = write_stage_note(
                &bailiff, &target, &writ_notes_ref(), purpose.clone(), &completed,
            ).expect("a trusted-signer write must succeed").target_oid;

            prop_assert!(!stage.first_slot().seed(plan_id).is_empty());
            let body = bailiff
                .read_note(&plan_notes_ref(plan_id), &returned_oid)
                .expect("bailiff-side note must be readable at the returned OID");

            // Use each stage’s reader to check the bytes it expects.
            let (got_plan_id, got_purpose, got_oid, got_meta, got_sig) = match stage {
                AgentStage::Submit => {
                    let n = PlanNote::from_canonical_bytes(&body).expect("body must decode");
                    (n.plan_id, n.purpose, n.writ_output_oid, n.signed_metadata, n.signature)
                }
                AgentStage::Review => {
                    let n = ReviewNote::from_canonical_bytes(&body).expect("body must decode");
                    (n.plan_id, n.purpose, n.writ_output_oid, n.signed_metadata, n.signature)
                }
                AgentStage::Implement => {
                    let n = ImplementNote::from_canonical_bytes(&body).expect("body must decode");
                    (n.plan_id, n.purpose, n.writ_output_oid, n.signed_metadata, n.signature)
                }
            };
            prop_assert_eq!(got_plan_id, plan_id);
            prop_assert_eq!(got_purpose, purpose);
            prop_assert_eq!(got_oid, completed.output_oid.clone());
            prop_assert_eq!(got_meta, envelope.metadata.clone());
            prop_assert_eq!(got_sig, envelope.signature.clone());
        }

        // Check mismatched metadata, mismatched signatures and an untrusted
        // signer separately.
        #[test]
        fn fetch_verify_rejects_tampered_or_untrusted_envelopes(payload in arb_payload(), fault in 0u8..3) {
            let tmp = TempDir::new().unwrap();
            let signing_key = WritSigningKey::from_openssh_pem(SIGNING_PEM).unwrap();
            let envelope = envelope_for(&signing_key, &payload);
            let (writ_repo, mut completed) = writ_repo_for(&tmp, &envelope);
            let bailiff = bailiff_repo(&tmp);

            // fault 0: metadata tamper; 1: signature tamper; 2: untrusted signer.
            let allowed = if fault == 2 {
                let other = WritVerifyingKey::from_openssh(OTHER_PUB.trim()).unwrap();
                AllowedSigners::from_keys([other])
            } else {
                AllowedSigners::from_openssh_lines(SIGNING_PUB).unwrap()
            };
            if fault == 0 {
                completed.signed_metadata.exit_code = completed.signed_metadata.exit_code.wrapping_add(1);
            } else if fault == 1 {
                completed.signature = SshSignature::try_new(
                    "-----BEGIN SSH SIGNATURE-----\nU1NIU0lH-other-bytes\n-----END SSH SIGNATURE-----",
                )
                .unwrap();
            }

            let target = StageNoteTarget {
                slot: StageNoteSlot::Submission,
                plan_id: PlanId::new(),
                writ_repo_path: writ_repo.path().to_path_buf(),
                allowed_signers: allowed.clone(),
            };
            let err = write_stage_note(&bailiff, &target, &writ_notes_ref(), "spec".into(), &completed)
                .unwrap_err();
            match (fault, &err) {
                (0, WriteStageNoteError::FetchVerify(FetchVerifyError::EnvelopeMetadataMismatch)) => {}
                (1, WriteStageNoteError::FetchVerify(FetchVerifyError::EnvelopeSignatureMismatch)) => {}
                (2, WriteStageNoteError::FetchVerify(FetchVerifyError::Verify(VerifyError::UnknownSigner { .. }))) => {}
                _ => prop_assert!(false, "fault {fault} produced unexpected error: {err:?}"),
            }
        }
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(16))]

        // A duplicate write must identify the occupied slot.
        #[test]
        fn every_stage_write_is_idempotent_by_error(
            stage_index in 0usize..AgentStage::ALL.len(),
            payload in arb_payload(),
        ) {
            let stage = AgentStage::ALL[stage_index];
            let tmp = TempDir::new().unwrap();
            let signing_key = WritSigningKey::from_openssh_pem(SIGNING_PEM).unwrap();
            let envelope = envelope_for(&signing_key, &payload);
            let (writ_repo, completed) = writ_repo_for(&tmp, &envelope);
            let bailiff = bailiff_repo(&tmp);
            let allowed = AllowedSigners::from_openssh_lines(SIGNING_PUB).unwrap();
            let plan_id = PlanId::new();

            let target = StageNoteTarget {
                slot: stage.first_slot(),
                plan_id,
                writ_repo_path: writ_repo.path().to_path_buf(),
                allowed_signers: allowed.clone(),
            };
            let write = || write_stage_note(
                &bailiff, &target, &writ_notes_ref(), "spec".into(), &completed,
            );
            let first = write().expect("first write succeeds").target_oid;
            let err = write().unwrap_err();
            match err {
                WriteStageNoteError::AlreadyRecorded { stage: got, plan_id: pid, target_oid } => {
                    prop_assert_eq!(got, stage);
                    prop_assert_eq!(pid, plan_id);
                    prop_assert_eq!(target_oid, first);
                }
                other => prop_assert!(false, "{stage}: expected AlreadyRecorded, got {other:?}"),
            }
        }
    }
}
