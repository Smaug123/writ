//! Check the workflow rules against the histories they can produce. We start
//! with an unused ID, simulate each allowed action by writing a note, and
//! compare the results with all 48 possible combinations of notes and refs.

use std::collections::BTreeSet;

use super::*;

/// Each of the ref, submission, review and first attempt can be present or
/// absent. The decision can be missing, accepted or rejected.
fn all_presences() -> Vec<NotePresence> {
    let mut out = Vec::with_capacity(48);
    for ref_exists in [false, true] {
        for submission in [false, true] {
            for decision in [None, Some(Decision::Accepted), Some(Decision::Rejected)] {
                for review in [false, true] {
                    for implement in [false, true] {
                        out.push(NotePresence {
                            ref_exists,
                            submission,
                            decision,
                            review,
                            implement,
                        });
                    }
                }
            }
        }
    }
    out
}

/// Record the effect of one action without consulting the state we expect it
/// to produce.
fn write_note(p: NotePresence, stage: PlanStage, outcome: Decision) -> NotePresence {
    match stage {
        // Attaching the first note is what brings the ref into being.
        PlanStage::Submit => NotePresence {
            ref_exists: true,
            submission: true,
            ..p
        },
        PlanStage::Decide => NotePresence {
            decision: Some(outcome),
            ..p
        },
        PlanStage::Review => NotePresence { review: true, ..p },
        PlanStage::Implement => NotePresence {
            implement: true,
            ..p
        },
    }
}

/// Collect the histories we can reach by taking allowed actions. None should
/// lead to a corrupt state.
fn reachable_presences() -> BTreeSet<NotePresence> {
    let mut seen = BTreeSet::new();
    let mut frontier = vec![NotePresence::NONE];
    seen.insert(NotePresence::NONE);
    while let Some(current) = frontier.pop() {
        let state = derive_state(&current);
        for &stage in PlanStage::ALL {
            if !stage.legal_predecessors().contains(&state) {
                continue;
            }
            // A decision has two possible outcomes. Follow both.
            let outcomes: &[Decision] = match stage {
                PlanStage::Decide => &[Decision::Accepted, Decision::Rejected],
                _ => &[Decision::Accepted],
            };
            for &outcome in outcomes {
                let next = write_note(current, stage, outcome);
                assert_ne!(
                    derive_state(&next),
                    PlanState::Corrupt,
                    "stage {stage} is legal from {state} but produces a note set with no state: \
                     {next:?}",
                );
                if seen.insert(next) {
                    frontier.push(next);
                }
            }
        }
    }
    seen
}

// A corrupt history must be unreachable, and every other history must be
// reachable.
#[test]
fn reachable_presences_are_exactly_the_non_corrupt_states() {
    let reachable = reachable_presences();
    let non_corrupt: BTreeSet<NotePresence> = all_presences()
        .into_iter()
        .filter(|p| derive_state(p) != PlanState::Corrupt)
        .collect();
    assert_eq!(reachable, non_corrupt);
    // Pin the count so a future stage that widens the relation has to
    // come back here and say so.
    assert_eq!(reachable.len(), 6);
}

// Writing the next note should produce exactly the notes that the resulting
// state describes.
#[test]
fn presence_agrees_with_the_transition_relation() {
    for &state in PlanState::ALL {
        let Some(presence) = state.presence() else {
            assert_eq!(state, PlanState::Corrupt);
            continue;
        };
        // Inverse: `derive` recovers the state its presence came from.
        assert_eq!(
            derive_state(&presence),
            state,
            "presence of {state} derives elsewhere"
        );
        for &stage in PlanStage::ALL {
            if !stage.legal_predecessors().contains(&state) {
                continue;
            }
            for outcome in [Decision::Accepted, Decision::Rejected] {
                let next = derive_state(&write_note(presence, stage, outcome));
                assert!(
                    next.presence().is_some(),
                    "{stage} from {state} (outcome {outcome}) lands on {next}",
                );
            }
        }
    }
}

#[test]
fn derive_is_total_over_the_observation_space() {
    let produced: BTreeSet<PlanState> = all_presences().iter().map(derive_state).collect();
    let expected: BTreeSet<PlanState> = PlanState::ALL.iter().copied().collect();
    assert_eq!(
        produced, expected,
        "some state is unreachable by derivation"
    );
    assert_eq!(all_presences().len(), 48);
}

#[test]
fn allows_is_total_and_agrees_with_legal_predecessors() {
    for &state in PlanState::ALL {
        for &stage in PlanStage::ALL {
            let permitted = allows(state, stage).is_ok();
            assert_eq!(permitted, stage.legal_predecessors().contains(&state));
            if !permitted {
                let err = allows(state, stage).unwrap_err();
                assert_eq!(err, IllegalTransition { state, stage });
                // Every refusal explains itself: the message names the
                // blocked stage and is not a bare debug dump.
                let msg = err.to_string();
                assert!(msg.contains(stage.as_str()), "{msg}");
                assert!(msg.contains(state.as_str()), "{msg}");
            }
        }
    }
}

// Submission, review and decision can each happen only once.
#[test]
fn legal_stages_except_implement_never_repeat_from_the_state_they_produce() {
    for &state in PlanState::ALL {
        let Some(presence) = state.presence() else {
            continue;
        };
        for &stage in PlanStage::ALL {
            if !stage.legal_predecessors().contains(&state) {
                continue;
            }
            // An implementer can run again on the same plan.
            if stage == PlanStage::Implement {
                continue;
            }
            for outcome in [Decision::Accepted, Decision::Rejected] {
                let next = derive_state(&write_note(presence, stage, outcome));
                assert_ne!(next, state, "{stage} from {state} is a self-loop");
                assert!(
                    allows(next, stage).is_err(),
                    "{stage} is legal again from {next}, so the duplicate gate is not subsumed",
                );
            }
        }
    }
}

#[test]
fn corrupt_denies_every_stage() {
    for &stage in PlanStage::ALL {
        assert!(allows(PlanState::Corrupt, stage).is_err());
    }
    assert_eq!(PlanState::Corrupt.next_stage(), None);
    assert_eq!(PlanState::Corrupt.presence(), None);
}

/// Three refusals asserted directly rather than inferred from a
/// quantified property.
#[test]
fn decide_requires_a_review() {
    assert!(allows(PlanState::Absent, PlanStage::Decide).is_err());
    assert!(allows(PlanState::Submitted, PlanStage::Decide).is_err());
    assert!(allows(PlanState::Reviewed, PlanStage::Decide).is_ok());
}

#[test]
fn review_precedes_the_decision() {
    // Reviewer feedback is an input to the verdict, so review runs on
    // a plain submission and is not legal once a verdict exists.
    assert!(allows(PlanState::Submitted, PlanStage::Review).is_ok());
    assert!(allows(PlanState::Absent, PlanStage::Review).is_err());
    assert!(allows(PlanState::Accepted, PlanStage::Review).is_err());
    assert!(allows(PlanState::Rejected, PlanStage::Review).is_err());
}

#[test]
fn implement_requires_an_accepted_verdict() {
    assert!(allows(PlanState::Submitted, PlanStage::Implement).is_err());
    assert!(allows(PlanState::Reviewed, PlanStage::Implement).is_err());
    assert!(allows(PlanState::Rejected, PlanStage::Implement).is_err());
    assert!(allows(PlanState::Accepted, PlanStage::Implement).is_ok());
    // Legal from `Implemented` too: fan-out repeats this stage — see
    // `implement_is_the_one_repeatable_stage`.
    assert!(allows(PlanState::Implemented, PlanStage::Implement).is_ok());
}

// An accepted plan can have several attempts. No other stage can repeat.
#[test]
fn implement_is_the_one_repeatable_stage() {
    let repeatable: Vec<PlanStage> = PlanStage::ALL
        .iter()
        .copied()
        .filter(|stage| {
            stage
                .legal_predecessors()
                .iter()
                .any(|state| match state.presence() {
                    Some(presence) => {
                        derive_state(&write_note(presence, *stage, Decision::Accepted)) == *state
                    }
                    None => false,
                })
        })
        .collect();
    assert_eq!(repeatable, vec![PlanStage::Implement]);
    assert!(allows(PlanState::Implemented, PlanStage::Implement).is_ok());
    assert!(!PlanStage::Implement.already_passed_from(PlanState::Implemented));
}

// The CLI uses this order to suggest what to run next.
#[test]
fn next_stage_follows_the_chain_and_stops_at_terminals() {
    assert_eq!(PlanState::Absent.next_stage(), Some(PlanStage::Submit));
    assert_eq!(PlanState::Submitted.next_stage(), Some(PlanStage::Review));
    assert_eq!(PlanState::Reviewed.next_stage(), Some(PlanStage::Decide));
    assert_eq!(PlanState::Accepted.next_stage(), Some(PlanStage::Implement));
    assert_eq!(PlanState::Rejected.next_stage(), None);
    // Bailiff checks the attempt limit separately.
    assert_eq!(
        PlanState::Implemented.next_stage(),
        Some(PlanStage::Implement),
    );
}

// Scripts and error messages use these spellings.
#[test]
fn state_and_stage_strings_are_stable() {
    assert_eq!(PlanState::Absent.as_str(), "absent");
    assert_eq!(PlanState::Corrupt.as_str(), "corrupt");
    assert_eq!(PlanState::Submitted.as_str(), "submitted");
    assert_eq!(PlanState::Accepted.as_str(), "accepted");
    assert_eq!(PlanState::Rejected.as_str(), "rejected");
    assert_eq!(PlanState::Reviewed.as_str(), "reviewed");
    assert_eq!(PlanState::Implemented.as_str(), "implemented");
    assert_eq!(PlanState::Submitted.to_string(), "submitted");

    assert_eq!(PlanStage::Submit.as_str(), "submit");
    assert_eq!(PlanStage::Decide.as_str(), "decide");
    assert_eq!(PlanStage::Review.as_str(), "review");
    assert_eq!(PlanStage::Implement.as_str(), "implement");

    // Distinctness, so no two variants can be conflated in output.
    let states: BTreeSet<&str> = PlanState::ALL.iter().map(|s| s.as_str()).collect();
    assert_eq!(states.len(), PlanState::ALL.len());
    let stages: BTreeSet<&str> = PlanStage::ALL.iter().map(|s| s.as_str()).collect();
    assert_eq!(stages.len(), PlanStage::ALL.len());
}

// Check the actual advice given to the operator.
#[test]
fn illegal_transition_names_the_operators_next_step() {
    let err = allows(PlanState::Reviewed, PlanStage::Implement).unwrap_err();
    let msg = err.to_string();
    assert!(msg.contains("requires accepted"), "{msg}");
    assert!(msg.contains("run `bailiff plan decide` first"), "{msg}");

    let terminal = allows(PlanState::Rejected, PlanStage::Implement).unwrap_err();
    let msg = terminal.to_string();
    assert!(msg.contains("terminal"), "{msg}");

    let corrupt = allows(PlanState::Corrupt, PlanStage::Review).unwrap_err();
    let msg = corrupt.to_string();
    assert!(msg.contains("bailiff plan show"), "{msg}");
}

// If a review has already happened, a decision won’t make it possible to
// review the same plan again.
#[test]
fn repeating_a_passed_stage_recommends_a_fresh_plan_not_a_later_stage() {
    for (state, stage) in [
        (PlanState::Submitted, PlanStage::Submit),
        (PlanState::Accepted, PlanStage::Decide),
        (PlanState::Rejected, PlanStage::Decide),
        (PlanState::Reviewed, PlanStage::Review),
        (PlanState::Accepted, PlanStage::Review),
        (PlanState::Implemented, PlanStage::Review),
    ] {
        assert!(
            stage.already_passed_from(state),
            "{stage} from {state} is a repeat and must be recognised as one",
        );
        let msg = allows(state, stage).unwrap_err().to_string();
        assert!(msg.contains("already past"), "{msg}");
        assert!(msg.contains("submit a fresh plan"), "{msg}");
        assert!(
            !msg.contains("first"),
            "a repeated command must not recommend running another stage: {msg}",
        );
    }
}

// If a step is missing, name the command that can run now.
#[test]
fn a_not_yet_reachable_stage_still_names_the_next_command() {
    for (state, stage, expected) in [
        (PlanState::Absent, PlanStage::Decide, "bailiff plan submit"),
        (
            PlanState::Submitted,
            PlanStage::Implement,
            "bailiff plan review",
        ),
        (
            PlanState::Reviewed,
            PlanStage::Implement,
            "bailiff plan decide",
        ),
    ] {
        assert!(!stage.already_passed_from(state));
        let msg = allows(state, stage).unwrap_err().to_string();
        assert!(msg.contains(expected), "{msg}");
    }
}

// Check the rank comparison against the states each stage actually accepts.
#[test]
fn a_passed_stage_is_never_also_legal() {
    for &state in PlanState::ALL {
        for &stage in PlanStage::ALL {
            if stage.already_passed_from(state) {
                assert!(
                    allows(state, stage).is_err(),
                    "{stage} is both legal from {state} and marked already-passed",
                );
            }
        }
    }
}

// Accepted and rejected are two outcomes of the same step.
#[test]
fn rank_is_defined_for_every_state_on_the_progression() {
    assert_eq!(PlanState::Corrupt.rank(), None);
    for &state in PlanState::ALL {
        assert_eq!(
            state.rank().is_some(),
            state != PlanState::Corrupt,
            "{state}",
        );
    }
    // Every legal move strictly increases rank, which is what makes
    // "beyond every predecessor" mean "already passed".
    for &state in PlanState::ALL {
        for &stage in PlanStage::ALL {
            if !stage.legal_predecessors().contains(&state) {
                continue;
            }
            let Some(presence) = state.presence() else {
                continue;
            };
            for outcome in [Decision::Accepted, Decision::Rejected] {
                let next = derive_state(&write_note(presence, stage, outcome));
                // Another implementation attempt adds a note without changing
                // the state. Every other action must advance the plan.
                let is_the_one_self_loop = stage == PlanStage::Implement
                    && state == PlanState::Implemented
                    && next == PlanState::Implemented;
                if is_the_one_self_loop {
                    continue;
                }
                assert!(
                    next.rank() > state.rank(),
                    "{stage} from {state} lands on {next}, which does not advance rank",
                );
            }
        }
    }
}

// A Git ref with no recognised notes may be left over from an incomplete
// repair. Reusing its ID would hide the damage.
#[test]
fn an_existing_but_empty_ref_is_corrupt_not_absent() {
    let untouched = NotePresence::NONE;
    assert!(!untouched.ref_exists);
    assert_eq!(derive_state(&untouched), PlanState::Absent);
    assert!(allows(PlanState::Absent, PlanStage::Submit).is_ok());

    let empty_ref = NotePresence {
        ref_exists: true,
        ..NotePresence::NONE
    };
    assert_eq!(derive_state(&empty_ref), PlanState::Corrupt);
    for &stage in PlanStage::ALL {
        assert!(
            allows(PlanState::Corrupt, stage).is_err(),
            "an unexplained ref must not accept {stage}",
        );
    }
}

// Only an unused ID should let a planner start a new plan.
#[test]
fn only_absent_lacks_a_ref() {
    for &state in PlanState::ALL {
        let Some(presence) = state.presence() else {
            continue;
        };
        assert_eq!(
            presence.ref_exists,
            state != PlanState::Absent,
            "{state} disagrees with its ref existence",
        );
    }
}
