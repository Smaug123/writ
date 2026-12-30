//! How bailiff stores a plan’s history in Git.
//!
//! Each plan has one [Git notes ref](plan_notes_ref). Git attaches a note to
//! an object, so bailiff gives the submission, review, decision and each
//! implementation attempt a distinct object. To find a note, hash its seed
//! bytes as a Git blob and look up the resulting object ID under the plan’s
//! ref. For example, the submission uses the plan ID by itself and the review
//! adds `::review`.
//!
//! A [`PlanNote`], [`ReviewNote`] or [`ImplementNote`] points to writ’s
//! signed record of an agent run. Writ signs the metadata, including a digest
//! of the output. Bailiff adds the plan ID, purpose and location of that
//! record. Those fields and the operator’s [`DecisionNote`] are unsigned.
//!
//! See [`crate::bailiff_plan_read`] to inspect a plan and
//! [`crate::bailiff_plan_write`] to record a result.

use std::fmt;

use serde::{Deserialize, Serialize};

use crate::bailiff_decision::{Decider, Decision};
use writ::core::{NotesRef, SshSignature, UnixMillis};
use writ::protocol::SignedRunMetadata;
use writ::vm_git::GitObjectId;

/// The prefix of every [`plan_notes_ref`]. Bailiff versions this namespace
/// independently of writ’s notes.
pub const BAILIFF_PLAN_NOTES_REF_PREFIX: &str = "refs/notes/bailiff/v1/plans/";

writ::uuid_id!(
    /// One plan’s UUID, shared by its submission, review, decision and all
    /// implementation attempts.
    PlanId
);

/// The ref holding all the notes for one plan. To see their targets in
/// bailiff’s repository, run `git notes --ref=<ref> list` with the returned
/// ref.
pub fn plan_notes_ref(plan_id: PlanId) -> NotesRef {
    NotesRef::try_new(format!("{BAILIFF_PLAN_NOTES_REF_PREFIX}{plan_id}"))
        .expect("static prefix + UUID display is always a valid NotesRef")
}

/// The bytes to hash to find the submission note. They’re the plan’s
/// lowercase, hyphenated UUID with no trailing newline.
pub fn plan_submission_seed_blob_bytes(plan_id: PlanId) -> Vec<u8> {
    plan_id.to_string().into_bytes()
}

/// The bytes to hash to find the decision note, `<plan_id>::decision`.
pub fn plan_decision_seed_blob_bytes(plan_id: PlanId) -> Vec<u8> {
    format!("{plan_id}::decision").into_bytes()
}

/// The bytes to hash to find the review note, `<plan_id>::review`.
pub fn plan_review_seed_blob_bytes(plan_id: PlanId) -> Vec<u8> {
    format!("{plan_id}::review").into_bytes()
}

/// The bytes to hash to find an implementation attempt. Attempt zero uses
/// `<plan_id>::implement`. Each later attempt includes its number, for
/// example `<plan_id>::implement::1` for the second attempt.
pub fn plan_implement_seed_blob_bytes(plan_id: PlanId, attempt: ImplementAttempt) -> Vec<u8> {
    // Changing the unnumbered form would leave existing notes unreachable.
    match attempt.index() {
        0 => format!("{plan_id}::implement").into_bytes(),
        n => format!("{plan_id}::implement::{n}").into_bytes(),
    }
}

/// An implementation attempt on one plan. Attempts start at zero and have no
/// gaps. For example, after attempts 0 and 1, the next run records attempt 2.
/// Finding attempt 0 is enough to tell whether a plan has been implemented.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct ImplementAttempt(u32);

impl ImplementAttempt {
    /// Attempt zero.
    pub const FIRST: Self = Self(0);

    /// Maximum number of attempts per plan. With a limit of 32, valid indices
    /// are 0 through 31.
    pub const MAX: u32 = 32;

    /// The next attempt, or `None` if this is the last one allowed.
    pub fn next(self) -> Option<Self> {
        (self.0 + 1 < Self::MAX).then_some(Self(self.0 + 1))
    }

    /// Zero-based position of this attempt.
    pub fn index(self) -> u32 {
        self.0
    }

    /// The first `count` attempts, starting at zero. Stops after
    /// [`Self::MAX`] attempts even if `count` is larger.
    pub fn first_n(count: u32) -> impl Iterator<Item = Self> {
        (0..count.min(Self::MAX)).map(Self)
    }
}

impl fmt::Display for ImplementAttempt {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

// These notes share a JSON format, but their Rust types keep them distinct.
// For example, a function that builds an implementer’s prompt from a PlanNote
// can’t accidentally be given the review instead.
macro_rules! stage_note {
    (
        $(#[$doc:meta])*
        $Note:ident,
        $Err:ident,
        $serialise_expect:literal,
        $parse_error:literal $(,)?
    ) => {
        $(#[$doc])*
        #[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
        #[serde(deny_unknown_fields)]
        pub struct $Note {
            /// The plan this run belongs to.
            pub plan_id: PlanId,
            /// The label bailiff supplied to writ for this run.
            pub purpose: String,
            /// The Git object ID under which writ stored the signed result.
            pub writ_output_oid: GitObjectId,
            /// A copy of the metadata writ signed, including the run ID and
            /// the digest of the output.
            pub signed_metadata: SignedRunMetadata,
            /// Writ’s signature over the canonical bytes of
            /// `signed_metadata`.
            pub signature: SshSignature,
        }

        impl $Note {
            /// Encode the note as compact JSON with fields in declaration
            /// order. These are the bytes bailiff stores in Git.
            pub fn canonical_bytes(&self) -> Vec<u8> {
                serde_json::to_vec(self).expect($serialise_expect)
            }

            /// Decode a Git note. Returns an error if the JSON is malformed,
            /// contains an unknown top-level field or has an invalid field
            /// value. This step doesn’t check the signature.
            pub fn from_canonical_bytes(bytes: &[u8]) -> Result<Self, $Err> {
                serde_json::from_slice(bytes).map_err($Err::Json)
            }
        }

        /// The stored note couldn’t be decoded.
        #[derive(Debug, thiserror::Error)]
        pub enum $Err {
            /// The JSON error, including any field validation failure.
            #[error($parse_error)]
            Json(#[source] serde_json::Error),
        }
    };
}

stage_note! {
    /// Bailiff’s record of the planner’s run. Use
    /// [`read_dossier`](crate::bailiff_plan_read::read_dossier) to retrieve
    /// and verify the plan itself.
    PlanNote,
    PlanNoteParseError,
    "PlanNote serialises to JSON without IO; cannot fail",
    "plan-note body is not valid canonical JSON: {0}",
}

/// The operator’s decision on a reviewed plan. Bailiff records one unsigned
/// decision per plan. If you change your mind, submit a new plan.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DecisionNote {
    /// The plan the operator reviewed.
    pub plan_id: PlanId,
    /// Whether the operator accepted or rejected the plan.
    pub outcome: Decision,
    /// Who made the decision.
    pub decider: Decider,
    /// When the decision was recorded, in milliseconds since the Unix epoch.
    pub decided_at: UnixMillis,
}

impl DecisionNote {
    /// Encode the decision as compact JSON with fields in declaration order.
    /// These are the bytes bailiff stores in Git.
    pub fn canonical_bytes(&self) -> Vec<u8> {
        serde_json::to_vec(self).expect("DecisionNote serialises to JSON without IO; cannot fail")
    }

    /// Decode a Git note. Returns an error if the JSON is malformed, contains
    /// an unknown top-level field or has an invalid field value.
    pub fn from_canonical_bytes(bytes: &[u8]) -> Result<Self, DecisionNoteParseError> {
        serde_json::from_slice(bytes).map_err(DecisionNoteParseError::Json)
    }
}

/// The stored decision couldn’t be decoded.
#[derive(Debug, thiserror::Error)]
pub enum DecisionNoteParseError {
    /// The JSON error, including any field validation failure.
    #[error("decision-note body is not valid canonical JSON: {0}")]
    Json(#[source] serde_json::Error),
}

stage_note! {
    /// Bailiff’s record of a reviewer’s run. The review text is in writ’s
    /// signed result. The operator uses the review to decide whether to
    /// accept the plan.
    ReviewNote,
    ReviewNoteParseError,
    "ReviewNote serialises to JSON without IO; cannot fail",
    "review-note body is not valid canonical JSON: {0}",
}

stage_note! {
    /// Bailiff’s record of one implementation attempt. This identifies the
    /// agent run and its output. Check Writ’s audit log to find out whether
    /// the agent proposed any pushes and whether an operator approved them.
    ImplementNote,
    ImplementNoteParseError,
    "ImplementNote serialises to JSON without IO; cannot fail",
    "implement-note body is not valid canonical JSON: {0}",
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;
    use writ::agent_run::AgentRunId;
    use writ::core::SessionId;
    use writ::core::{CapabilitySet, RepoRef, Sha256Hex, SshKeyFingerprint, UnixMillis};

    fn sample_repo() -> RepoRef {
        RepoRef {
            owner: "smaug123".into(),
            name: "writ".into(),
        }
    }

    fn sample_sha256(byte: char) -> Sha256Hex {
        Sha256Hex::try_new(byte.to_string().repeat(64)).unwrap()
    }

    fn sample_ssh_fingerprint() -> SshKeyFingerprint {
        SshKeyFingerprint::try_new(format!("SHA256:{}", "a".repeat(43))).unwrap()
    }

    fn sample_signature() -> SshSignature {
        SshSignature::try_new(
            "-----BEGIN SSH SIGNATURE-----\nU1NIU0lHAAAAAQ...\n-----END SSH SIGNATURE-----",
        )
        .unwrap()
    }

    fn sample_signed_metadata() -> SignedRunMetadata {
        SignedRunMetadata {
            run_id: AgentRunId::new(),
            session_id: SessionId::new(),
            prompt_sha256: sample_sha256('a'),
            output_envelope_sha256: sample_sha256('b'),
            capabilities: vec![CapabilitySet::WorkspaceRead {
                repo: sample_repo(),
            }],
            exit_code: 0,
            completed_at: UnixMillis::from_millis(1_700_000_000_000),
            signing_key_fingerprint: sample_ssh_fingerprint(),
        }
    }

    fn sample_output_oid() -> GitObjectId {
        GitObjectId::new("c".repeat(40)).unwrap()
    }

    fn sample_plan_note() -> PlanNote {
        PlanNote {
            plan_id: PlanId::new(),
            purpose: "plan-stage".into(),
            writ_output_oid: sample_output_oid(),
            signed_metadata: sample_signed_metadata(),
            signature: sample_signature(),
        }
    }

    /// `plan_notes_ref` produces a ref under the documented
    /// prefix with the plan id appended verbatim. Pin both pieces so
    /// a regression that drops the `v1` segment (or appends an
    /// unexpected suffix) is caught.
    #[test]
    fn plan_notes_ref_lives_under_bailiff_v1_plans_prefix() {
        let plan_id = PlanId::new();
        let r = plan_notes_ref(plan_id);
        assert!(
            r.as_str().starts_with(BAILIFF_PLAN_NOTES_REF_PREFIX),
            "ref `{}` does not start with `{}`",
            r.as_str(),
            BAILIFF_PLAN_NOTES_REF_PREFIX,
        );
        let tail = r
            .as_str()
            .strip_prefix(BAILIFF_PLAN_NOTES_REF_PREFIX)
            .unwrap();
        assert_eq!(tail, plan_id.to_string());
    }

    #[test]
    fn plan_notes_ref_is_unique_per_plan() {
        let a = PlanId::new();
        let b = PlanId::new();
        assert_ne!(a, b, "PlanId::new must not collide");
        assert_ne!(plan_notes_ref(a), plan_notes_ref(b));
    }

    // Readers have only the UUID to find the submission. Even a trailing
    // newline would change the target object.
    #[test]
    fn plan_submission_seed_blob_bytes_is_plan_id_string() {
        let plan_id = PlanId::new();
        let bytes = plan_submission_seed_blob_bytes(plan_id);
        assert_eq!(std::str::from_utf8(&bytes).unwrap(), plan_id.to_string());
    }

    #[test]
    fn plan_id_display_parse_round_trips() {
        let p = PlanId::new();
        let s = p.to_string();
        let back: PlanId = s.parse().unwrap();
        assert_eq!(p, back);
    }

    #[test]
    fn plan_note_canonical_bytes_round_trip_is_stable() {
        let note = sample_plan_note();
        let first = note.canonical_bytes();
        let parsed = PlanNote::from_canonical_bytes(&first).unwrap();
        let second = parsed.canonical_bytes();
        assert_eq!(first, second);
    }

    // A writer and reader can agree on the same wrong field order.
    #[test]
    fn plan_note_canonical_bytes_pin_field_order() {
        let note = sample_plan_note();
        let bytes = note.canonical_bytes();
        let s = std::str::from_utf8(&bytes).unwrap();
        // Check the outer fields here. The fixed example below also covers
        // the contents of nested fields.
        let positions: Vec<usize> = [
            "\"plan_id\":",
            "\"purpose\":",
            "\"writ_output_oid\":",
            "\"signed_metadata\":",
            "\"signature\":",
        ]
        .into_iter()
        .map(|key| s.find(key).unwrap_or_else(|| panic!("missing {key}: {s}")))
        .collect();
        assert!(
            positions.windows(2).all(|w| w[0] < w[1]),
            "field order regression — positions={positions:?}, actual: {s}",
        );
        assert!(s.starts_with('{'), "actual: {s}");
        assert!(s.ends_with('}'), "actual: {s}");
    }

    #[test]
    fn plan_note_canonical_bytes_distinguish_distinct_payloads() {
        let a = sample_plan_note();
        let mut b = sample_plan_note();
        b.purpose = "different".into();
        assert_ne!(a.canonical_bytes(), b.canonical_bytes());
    }

    // A reader that accepts unknown fields could silently discard information
    // when rewriting a note.
    #[test]
    fn plan_note_rejects_unknown_top_level_fields() {
        let note = sample_plan_note();
        let mut value: serde_json::Value = serde_json::to_value(&note).unwrap();
        value
            .as_object_mut()
            .unwrap()
            .insert("extra".into(), serde_json::Value::String("nope".into()));
        let s = serde_json::to_vec(&value).unwrap();
        let err = PlanNote::from_canonical_bytes(&s).unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.contains("extra") || msg.contains("unknown field"),
            "expected unknown-field error, got: {msg}"
        );
    }

    #[test]
    fn plan_id_serialises_as_bare_uuid_string() {
        let plan_id = PlanId::new();
        let j = serde_json::to_value(plan_id).unwrap();
        assert_eq!(j, serde_json::Value::String(plan_id.to_string()));
    }

    #[test]
    fn plan_note_json_roundtrips() {
        let note = sample_plan_note();
        let bytes = note.canonical_bytes();
        let back = PlanNote::from_canonical_bytes(&bytes).unwrap();
        assert_eq!(back, note);
    }

    // --- DecisionNote --------------------------------------------------------

    fn sample_decider() -> Decider {
        Decider::try_new("cli:alice").unwrap()
    }

    fn sample_decision_note() -> DecisionNote {
        DecisionNote {
            plan_id: PlanId::new(),
            outcome: Decision::Accepted,
            decider: sample_decider(),
            decided_at: UnixMillis::from_millis(1_700_000_000_456),
        }
    }

    // Using the same seed would attach the decision to the submission’s
    // target.
    #[test]
    fn submission_and_decision_seed_bytes_are_distinct_for_same_plan_id() {
        let plan_id = PlanId::new();
        let submission = plan_submission_seed_blob_bytes(plan_id);
        let decision = plan_decision_seed_blob_bytes(plan_id);
        assert_ne!(
            submission, decision,
            "submission and decision seed bytes collided for {plan_id}",
        );
    }

    // Readers use these exact bytes to find a decision.
    #[test]
    fn plan_decision_seed_blob_bytes_is_plan_id_with_decision_suffix() {
        let plan_id = PlanId::new();
        let bytes = plan_decision_seed_blob_bytes(plan_id);
        assert_eq!(
            std::str::from_utf8(&bytes).unwrap(),
            format!("{plan_id}::decision"),
        );
    }

    #[test]
    fn plan_decision_seed_blob_bytes_is_unique_per_plan() {
        let a = PlanId::new();
        let b = PlanId::new();
        assert_ne!(a, b, "PlanId::new must not collide");
        assert_ne!(
            plan_decision_seed_blob_bytes(a),
            plan_decision_seed_blob_bytes(b),
        );
    }

    #[test]
    fn decision_note_canonical_bytes_round_trip_is_stable() {
        let note = sample_decision_note();
        let first = note.canonical_bytes();
        let parsed = DecisionNote::from_canonical_bytes(&first).unwrap();
        let second = parsed.canonical_bytes();
        assert_eq!(first, second);
    }

    #[test]
    fn decision_note_canonical_bytes_pin_field_order() {
        let note = sample_decision_note();
        let bytes = note.canonical_bytes();
        let s = std::str::from_utf8(&bytes).unwrap();
        let positions: Vec<usize> = [
            "\"plan_id\":",
            "\"outcome\":",
            "\"decider\":",
            "\"decided_at\":",
        ]
        .into_iter()
        .map(|key| s.find(key).unwrap_or_else(|| panic!("missing {key}: {s}")))
        .collect();
        assert!(
            positions.windows(2).all(|w| w[0] < w[1]),
            "field order regression — positions={positions:?}, actual: {s}",
        );
        assert!(s.starts_with('{'), "actual: {s}");
        assert!(s.ends_with('}'), "actual: {s}");
    }

    #[test]
    fn decision_note_outcome_serialises_as_snake_case_string() {
        for d in [Decision::Accepted, Decision::Rejected] {
            let note = DecisionNote {
                outcome: d,
                ..sample_decision_note()
            };
            let bytes = note.canonical_bytes();
            let s = std::str::from_utf8(&bytes).unwrap();
            let expected = format!("\"outcome\":\"{}\"", d.as_str());
            assert!(
                s.contains(&expected),
                "expected wire to contain {expected:?}, got {s}",
            );
        }
    }

    #[test]
    fn decision_note_rejects_unknown_top_level_fields() {
        let note = sample_decision_note();
        let mut value: serde_json::Value = serde_json::to_value(&note).unwrap();
        value
            .as_object_mut()
            .unwrap()
            .insert("extra".into(), serde_json::Value::String("nope".into()));
        let s = serde_json::to_vec(&value).unwrap();
        let err = DecisionNote::from_canonical_bytes(&s).unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.contains("extra") || msg.contains("unknown field"),
            "expected unknown-field error, got: {msg}",
        );
    }

    #[test]
    fn decision_note_canonical_bytes_distinguish_distinct_payloads() {
        let a = sample_decision_note();
        let b = DecisionNote {
            outcome: Decision::Rejected,
            ..a.clone()
        };
        assert_ne!(a.canonical_bytes(), b.canonical_bytes());
    }

    #[test]
    fn decision_note_json_roundtrips() {
        let note = sample_decision_note();
        let bytes = note.canonical_bytes();
        let back = DecisionNote::from_canonical_bytes(&bytes).unwrap();
        assert_eq!(back, note);
    }

    // Reading a stored note must apply the same name checks as recording a
    // new decision.
    #[test]
    fn decision_note_rejects_invalid_decider_at_wire_boundary() {
        let plan_id = PlanId::new();
        let oversize = "x".repeat(crate::bailiff_decision::MAX_DECIDER_BYTES + 1);
        let body = serde_json::json!({
            "plan_id": plan_id,
            "outcome": "accepted",
            "decider": oversize,
            "decided_at": 1_700_000_000_456_i64,
        });
        let bytes = serde_json::to_vec(&body).unwrap();
        assert!(DecisionNote::from_canonical_bytes(&bytes).is_err());

        let empty = serde_json::json!({
            "plan_id": plan_id,
            "outcome": "accepted",
            "decider": "",
            "decided_at": 1_700_000_000_456_i64,
        });
        let bytes = serde_json::to_vec(&empty).unwrap();
        assert!(DecisionNote::from_canonical_bytes(&bytes).is_err());
    }

    // --- ReviewNote ----------------------------------------------------------

    fn sample_review_note() -> ReviewNote {
        ReviewNote {
            plan_id: PlanId::new(),
            purpose: "plan-review".into(),
            writ_output_oid: sample_output_oid(),
            signed_metadata: sample_signed_metadata(),
            signature: sample_signature(),
        }
    }

    #[test]
    fn submission_and_review_seed_bytes_are_distinct_for_same_plan_id() {
        let plan_id = PlanId::new();
        let submission = plan_submission_seed_blob_bytes(plan_id);
        let review = plan_review_seed_blob_bytes(plan_id);
        assert_ne!(
            submission, review,
            "submission and review seed bytes collided for {plan_id}",
        );
    }

    #[test]
    fn decision_and_review_seed_bytes_are_distinct_for_same_plan_id() {
        let plan_id = PlanId::new();
        let decision = plan_decision_seed_blob_bytes(plan_id);
        let review = plan_review_seed_blob_bytes(plan_id);
        assert_ne!(
            decision, review,
            "decision and review seed bytes collided for {plan_id}",
        );
    }

    #[test]
    fn plan_review_seed_blob_bytes_is_plan_id_with_review_suffix() {
        let plan_id = PlanId::new();
        let bytes = plan_review_seed_blob_bytes(plan_id);
        assert_eq!(
            std::str::from_utf8(&bytes).unwrap(),
            format!("{plan_id}::review"),
        );
    }

    #[test]
    fn plan_review_seed_blob_bytes_is_unique_per_plan() {
        let a = PlanId::new();
        let b = PlanId::new();
        assert_ne!(a, b, "PlanId::new must not collide");
        assert_ne!(
            plan_review_seed_blob_bytes(a),
            plan_review_seed_blob_bytes(b),
        );
    }

    #[test]
    fn review_note_canonical_bytes_round_trip_is_stable() {
        let note = sample_review_note();
        let first = note.canonical_bytes();
        let parsed = ReviewNote::from_canonical_bytes(&first).unwrap();
        let second = parsed.canonical_bytes();
        assert_eq!(first, second);
    }

    #[test]
    fn review_note_canonical_bytes_pin_field_order() {
        let note = sample_review_note();
        let bytes = note.canonical_bytes();
        let s = std::str::from_utf8(&bytes).unwrap();
        let positions: Vec<usize> = [
            "\"plan_id\":",
            "\"purpose\":",
            "\"writ_output_oid\":",
            "\"signed_metadata\":",
            "\"signature\":",
        ]
        .into_iter()
        .map(|key| s.find(key).unwrap_or_else(|| panic!("missing {key}: {s}")))
        .collect();
        assert!(
            positions.windows(2).all(|w| w[0] < w[1]),
            "field order regression — positions={positions:?}, actual: {s}",
        );
        assert!(s.starts_with('{'), "actual: {s}");
        assert!(s.ends_with('}'), "actual: {s}");
    }

    #[test]
    fn review_note_canonical_bytes_distinguish_distinct_payloads() {
        let a = sample_review_note();
        let mut b = sample_review_note();
        b.purpose = "different".into();
        assert_ne!(a.canonical_bytes(), b.canonical_bytes());
    }

    #[test]
    fn review_note_rejects_unknown_top_level_fields() {
        let note = sample_review_note();
        let mut value: serde_json::Value = serde_json::to_value(&note).unwrap();
        value
            .as_object_mut()
            .unwrap()
            .insert("extra".into(), serde_json::Value::String("nope".into()));
        let s = serde_json::to_vec(&value).unwrap();
        let err = ReviewNote::from_canonical_bytes(&s).unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.contains("extra") || msg.contains("unknown field"),
            "expected unknown-field error, got: {msg}",
        );
    }

    #[test]
    fn review_note_json_roundtrips() {
        let note = sample_review_note();
        let bytes = note.canonical_bytes();
        let back = ReviewNote::from_canonical_bytes(&bytes).unwrap();
        assert_eq!(back, note);
    }

    // The object the note is attached to tells us whether it records a
    // submission or a review. Their JSON formats are identical.
    #[test]
    fn review_note_and_plan_note_share_canonical_shape() {
        let plan_id = PlanId::new();
        let metadata = sample_signed_metadata();
        let signature = sample_signature();
        let oid = sample_output_oid();
        let plan = PlanNote {
            plan_id,
            purpose: "shared".into(),
            writ_output_oid: oid.clone(),
            signed_metadata: metadata.clone(),
            signature: signature.clone(),
        };
        let review = ReviewNote {
            plan_id,
            purpose: "shared".into(),
            writ_output_oid: oid,
            signed_metadata: metadata,
            signature,
        };
        assert_eq!(plan.canonical_bytes(), review.canonical_bytes());
    }

    // --- ImplementNote -------------------------------------------------------

    fn sample_implement_note() -> ImplementNote {
        ImplementNote {
            plan_id: PlanId::new(),
            purpose: "plan-implement".into(),
            writ_output_oid: sample_output_oid(),
            signed_metadata: sample_signed_metadata(),
            signature: sample_signature(),
        }
    }

    #[test]
    fn submission_and_implement_seed_bytes_are_distinct_for_same_plan_id() {
        let plan_id = PlanId::new();
        let submission = plan_submission_seed_blob_bytes(plan_id);
        let implement = plan_implement_seed_blob_bytes(plan_id, ImplementAttempt::FIRST);
        assert_ne!(
            submission, implement,
            "submission and implement seed bytes collided for {plan_id}",
        );
    }

    #[test]
    fn decision_and_implement_seed_bytes_are_distinct_for_same_plan_id() {
        let plan_id = PlanId::new();
        let decision = plan_decision_seed_blob_bytes(plan_id);
        let implement = plan_implement_seed_blob_bytes(plan_id, ImplementAttempt::FIRST);
        assert_ne!(
            decision, implement,
            "decision and implement seed bytes collided for {plan_id}",
        );
    }

    #[test]
    fn review_and_implement_seed_bytes_are_distinct_for_same_plan_id() {
        let plan_id = PlanId::new();
        let review = plan_review_seed_blob_bytes(plan_id);
        let implement = plan_implement_seed_blob_bytes(plan_id, ImplementAttempt::FIRST);
        assert_ne!(
            review, implement,
            "review and implement seed bytes collided for {plan_id}",
        );
    }

    #[test]
    fn plan_implement_seed_blob_bytes_is_plan_id_with_implement_suffix() {
        let plan_id = PlanId::new();
        let bytes = plan_implement_seed_blob_bytes(plan_id, ImplementAttempt::FIRST);
        assert_eq!(
            std::str::from_utf8(&bytes).unwrap(),
            format!("{plan_id}::implement"),
        );
    }

    #[test]
    fn plan_implement_seed_blob_bytes_is_unique_per_plan() {
        let a = PlanId::new();
        let b = PlanId::new();
        assert_ne!(a, b, "PlanId::new must not collide");
        assert_ne!(
            plan_implement_seed_blob_bytes(a, ImplementAttempt::FIRST),
            plan_implement_seed_blob_bytes(b, ImplementAttempt::FIRST),
        );
    }

    #[test]
    fn implement_note_canonical_bytes_round_trip_is_stable() {
        let note = sample_implement_note();
        let first = note.canonical_bytes();
        let parsed = ImplementNote::from_canonical_bytes(&first).unwrap();
        let second = parsed.canonical_bytes();
        assert_eq!(first, second);
    }

    #[test]
    fn implement_note_canonical_bytes_pin_field_order() {
        let note = sample_implement_note();
        let bytes = note.canonical_bytes();
        let s = std::str::from_utf8(&bytes).unwrap();
        let positions: Vec<usize> = [
            "\"plan_id\":",
            "\"purpose\":",
            "\"writ_output_oid\":",
            "\"signed_metadata\":",
            "\"signature\":",
        ]
        .into_iter()
        .map(|key| s.find(key).unwrap_or_else(|| panic!("missing {key}: {s}")))
        .collect();
        assert!(
            positions.windows(2).all(|w| w[0] < w[1]),
            "field order regression — positions={positions:?}, actual: {s}",
        );
        assert!(s.starts_with('{'), "actual: {s}");
        assert!(s.ends_with('}'), "actual: {s}");
    }

    #[test]
    fn implement_note_canonical_bytes_distinguish_distinct_payloads() {
        let a = sample_implement_note();
        let mut b = sample_implement_note();
        b.purpose = "different".into();
        assert_ne!(a.canonical_bytes(), b.canonical_bytes());
    }

    #[test]
    fn implement_note_rejects_unknown_top_level_fields() {
        let note = sample_implement_note();
        let mut value: serde_json::Value = serde_json::to_value(&note).unwrap();
        value
            .as_object_mut()
            .unwrap()
            .insert("extra".into(), serde_json::Value::String("nope".into()));
        let s = serde_json::to_vec(&value).unwrap();
        let err = ImplementNote::from_canonical_bytes(&s).unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.contains("extra") || msg.contains("unknown field"),
            "expected unknown-field error, got: {msg}",
        );
    }

    #[test]
    fn implement_note_json_roundtrips() {
        let note = sample_implement_note();
        let bytes = note.canonical_bytes();
        let back = ImplementNote::from_canonical_bytes(&bytes).unwrap();
        assert_eq!(back, note);
    }

    // An implementation note uses the same format as a submission or review.
    // The attempt number belongs to the seed.
    #[test]
    fn implement_note_shares_canonical_shape_with_plan_and_review() {
        let plan_id = PlanId::new();
        let metadata = sample_signed_metadata();
        let signature = sample_signature();
        let oid = sample_output_oid();
        let plan = PlanNote {
            plan_id,
            purpose: "shared".into(),
            writ_output_oid: oid.clone(),
            signed_metadata: metadata.clone(),
            signature: signature.clone(),
        };
        let review = ReviewNote {
            plan_id,
            purpose: "shared".into(),
            writ_output_oid: oid.clone(),
            signed_metadata: metadata.clone(),
            signature: signature.clone(),
        };
        let implement = ImplementNote {
            plan_id,
            purpose: "shared".into(),
            writ_output_oid: oid,
            signed_metadata: metadata,
            signature,
        };
        assert_eq!(plan.canonical_bytes(), implement.canonical_bytes());
        assert_eq!(review.canonical_bytes(), implement.canonical_bytes());
    }

    /// Keep every field fixed so serialisation always produces the same
    /// bytes.
    fn golden_fields() -> (PlanId, GitObjectId, SignedRunMetadata, SshSignature) {
        let plan_id = PlanId::from_uuid("11111111-2222-4333-8444-555555555555".parse().unwrap());
        let metadata = SignedRunMetadata {
            run_id: "6ba7b810-9dad-11d1-80b4-00c04fd430c8"
                .parse::<AgentRunId>()
                .unwrap(),
            session_id: "3f2504e0-4f89-41d3-9a0c-0305e82c3301"
                .parse::<SessionId>()
                .unwrap(),
            prompt_sha256: sample_sha256('a'),
            output_envelope_sha256: sample_sha256('b'),
            capabilities: vec![CapabilitySet::WorkspaceRead {
                repo: sample_repo(),
            }],
            exit_code: 0,
            completed_at: UnixMillis::from_millis(1_700_000_000_000),
            signing_key_fingerprint: sample_ssh_fingerprint(),
        };
        (plan_id, sample_output_oid(), metadata, sample_signature())
    }

    // A round trip can still succeed if the writer and reader both change.
    // Compare against fixed bytes to catch even changes to whitespace or the
    // names of nested fields.
    #[test]
    fn stage_note_canonical_bytes_are_the_checked_in_wire_form() {
        const GOLDEN: &str = "{\"plan_id\":\"11111111-2222-4333-8444-555555555555\",\"purpose\":\"plan-stage\",\"writ_output_oid\":\"cccccccccccccccccccccccccccccccccccccccc\",\"signed_metadata\":{\"run_id\":\"6ba7b810-9dad-11d1-80b4-00c04fd430c8\",\"session_id\":\"3f2504e0-4f89-41d3-9a0c-0305e82c3301\",\"prompt_sha256\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\",\"output_envelope_sha256\":\"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\",\"capabilities\":[{\"kind\":\"workspace_read\",\"repo\":\"smaug123/writ\"}],\"exit_code\":0,\"completed_at\":1700000000000,\"signing_key_fingerprint\":\"SHA256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"},\"signature\":\"-----BEGIN SSH SIGNATURE-----\\nU1NIU0lHAAAAAQ...\\n-----END SSH SIGNATURE-----\"}";
        let (plan_id, writ_output_oid, signed_metadata, signature) = golden_fields();
        let note = PlanNote {
            plan_id,
            purpose: "plan-stage".into(),
            writ_output_oid,
            signed_metadata,
            signature,
        };
        assert_eq!(String::from_utf8(note.canonical_bytes()).unwrap(), GOLDEN);
    }

    // Each stage must continue to use the same format for a given result.
    #[test]
    fn the_three_stage_notes_share_one_wire_form() {
        let (plan_id, oid, metadata, signature) = golden_fields();
        let plan = PlanNote {
            plan_id,
            purpose: "p".into(),
            writ_output_oid: oid.clone(),
            signed_metadata: metadata.clone(),
            signature: signature.clone(),
        };
        let review = ReviewNote {
            plan_id,
            purpose: "p".into(),
            writ_output_oid: oid.clone(),
            signed_metadata: metadata.clone(),
            signature: signature.clone(),
        };
        let implement = ImplementNote {
            plan_id,
            purpose: "p".into(),
            writ_output_oid: oid,
            signed_metadata: metadata,
            signature,
        };
        assert_eq!(plan.canonical_bytes(), review.canonical_bytes());
        assert_eq!(review.canonical_bytes(), implement.canonical_bytes());
    }

    fn arb_plan_id() -> impl Strategy<Value = PlanId> {
        any::<u128>().prop_map(|bits| PlanId::from_uuid(uuid::Uuid::from_u128(bits)))
    }

    proptest! {
        // An existing implementation note must still be found as attempt
        // zero. Calculate the unnumbered seed independently so a change to
        // the helper can’t change the expected bytes too.
        #[test]
        fn attempt_zero_keeps_the_pre_slice_4_seed(plan_id in arb_plan_id()) {
            fn unnumbered_seed(plan_id: PlanId) -> Vec<u8> {
                format!("{plan_id}::implement").into_bytes()
            }
            prop_assert_eq!(
                plan_implement_seed_blob_bytes(plan_id, ImplementAttempt::FIRST),
                unnumbered_seed(plan_id),
            );
        }

    // All notes for one plan share a ref, so every seed on that plan must be
    // distinct.
        #[test]
        fn every_seed_a_plan_can_produce_is_distinct(plan_id in arb_plan_id()) {
            let mut seeds = vec![
                plan_submission_seed_blob_bytes(plan_id),
                plan_decision_seed_blob_bytes(plan_id),
                plan_review_seed_blob_bytes(plan_id),
            ];
            seeds.extend(
                ImplementAttempt::first_n(32).map(|a| plan_implement_seed_blob_bytes(plan_id, a)),
            );
            let total = seeds.len();
            seeds.sort();
            seeds.dedup();
            prop_assert_eq!(total, seeds.len(), "two seeds for plan {} collide", plan_id);
        }
    }

    // A suffix should never allow one plan to reuse another plan’s seed.
    #[test]
    fn seeds_of_distinct_plans_never_collide() {
        let (a, b) = (PlanId::new(), PlanId::new());
        assert_ne!(a, b);
        for attempt in ImplementAttempt::first_n(8) {
            for other in ImplementAttempt::first_n(8) {
                assert_ne!(
                    plan_implement_seed_blob_bytes(a, attempt),
                    plan_implement_seed_blob_bytes(b, other),
                );
            }
        }
    }

    // The scan for a free attempt needs to stop even when every slot is
    // taken.
    #[test]
    fn attempts_are_bounded() {
        let mut attempt = ImplementAttempt::FIRST;
        let mut count = 1;
        while let Some(next) = attempt.next() {
            attempt = next;
            count += 1;
        }
        assert_eq!(count, ImplementAttempt::MAX);
        assert_eq!(attempt.index(), ImplementAttempt::MAX - 1);
    }
}
