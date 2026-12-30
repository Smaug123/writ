//! Check that plan identifiers and decisions survive serialisation and that
//! the submission and decision for a plan always have distinct Git targets.

use bailiff::bailiff_decision::{Decider, Decision, MAX_DECIDER_BYTES};
use bailiff::bailiff_plan_note::{
    DecisionNote, PlanId as BailiffPlanId, plan_decision_seed_blob_bytes,
    plan_submission_seed_blob_bytes,
};
use proptest::prelude::*;
use writ::core::UnixMillis;

fn arb_bailiff_decision() -> impl Strategy<Value = Decision> {
    prop_oneof![Just(Decision::Accepted), Just(Decision::Rejected)]
}

/// Generate printable ASCII names so each character counts as one byte
/// towards the size limit.
fn arb_decider() -> impl Strategy<Value = Decider> {
    let max_bytes = MAX_DECIDER_BYTES;
    (1usize..=max_bytes)
        .prop_flat_map(move |len| {
            proptest::collection::vec(0x20u8..=0x7eu8, len)
                .prop_map(|bytes| String::from_utf8(bytes).expect("ASCII bytes are valid UTF-8"))
        })
        .prop_map(|s| Decider::try_new(s).expect("strategy produces only valid Decider strings"))
}

fn arb_bailiff_plan_id() -> impl Strategy<Value = BailiffPlanId> {
    any::<u128>().prop_map(|n| BailiffPlanId::from_uuid(uuid::Uuid::from_u128(n)))
}

fn arb_unix_millis() -> impl Strategy<Value = UnixMillis> {
    any::<i64>().prop_map(UnixMillis::from_millis)
}

fn arb_decision_note() -> impl Strategy<Value = DecisionNote> {
    (
        arb_bailiff_plan_id(),
        arb_bailiff_decision(),
        arb_decider(),
        arb_unix_millis(),
    )
        .prop_map(|(plan_id, outcome, decider, decided_at)| DecisionNote {
            plan_id,
            outcome,
            decider,
            decided_at,
        })
}

proptest! {
    // Check JSON, Display and the parser agree on both verdicts.
    #[test]
    fn bailiff_decision_all_text_projections_agree(d in arb_bailiff_decision()) {
        prop_assert_eq!(d.as_str().parse::<Decision>().unwrap(), d);
        prop_assert_eq!(d.to_string(), d.as_str());
        let j = serde_json::to_string(&d).unwrap();
        prop_assert_eq!(&j, &format!("\"{}\"", d.as_str()));
        let back: Decision = serde_json::from_str(&j).unwrap();
        prop_assert_eq!(back, d);
    }

    // Store the name as a JSON string.
    #[test]
    fn bailiff_decider_roundtrips_through_json(d in arb_decider()) {
        let j = serde_json::to_string(&d).unwrap();
        let back: Decider = serde_json::from_str(&j).unwrap();
        prop_assert_eq!(back, d);
    }

    #[test]
    fn bailiff_decider_try_new_is_idempotent_on_valid_input(d in arb_decider()) {
        let again = Decider::try_new(d.as_str()).unwrap();
        prop_assert_eq!(again, d);
    }

    // Serialise each generated decision exactly as bailiff would store it in
    // Git.
    #[test]
    fn bailiff_decision_note_roundtrips_through_canonical_bytes(note in arb_decision_note()) {
        let bytes = note.canonical_bytes();
        let back = DecisionNote::from_canonical_bytes(&bytes).unwrap();
        prop_assert_eq!(back, note);
    }

    // A decision and submission share a ref, so their seeds must differ.
    #[test]
    fn bailiff_submission_and_decision_seeds_differ_for_every_plan_id(
        plan_id in arb_bailiff_plan_id(),
    ) {
        let submission = plan_submission_seed_blob_bytes(plan_id);
        let decision = plan_decision_seed_blob_bytes(plan_id);
        prop_assert_ne!(submission, decision);
    }
}
