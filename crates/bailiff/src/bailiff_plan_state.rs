//! Which command can run next for a given plan?
//!
//! Use [`derive_state`] to find out how far the plan has progressed, then
//! [`allows`] to check a proposed action. For example, a review alone doesn’t
//! authorise an agent to implement a plan. The operator must accept it first.
//!
//! ```rust
//! use bailiff::bailiff_plan_state::{PlanStage, PlanState, allows};
//!
//! assert!(allows(PlanState::Reviewed, PlanStage::Implement).is_err());
//! assert!(allows(PlanState::Accepted, PlanStage::Implement).is_ok());
//! ```

use crate::bailiff_decision::Decision;

// Generate ALL alongside the enum so the tests and state checks visit every
// variant, including any we add later.
macro_rules! plan_enum {
    (
        $(#[$meta:meta])*
        $vis:vis enum $name:ident {
            $(
                $(#[$vmeta:meta])*
                $variant:ident => $wire:literal,
            )+
        }
    ) => {
        $(#[$meta])*
        #[derive(Copy, Clone, Debug, Eq, PartialEq, Hash, Ord, PartialOrd)]
        $vis enum $name {
            $(
                $(#[$vmeta])*
                $variant,
            )+
        }

        impl $name {
            /// All variants in declaration order.
            pub const ALL: &'static [Self] = &[ $( Self::$variant, )+ ];

            /// Stable lowercase spelling for CLI output and error text.
            pub fn as_str(self) -> &'static str {
                match self {
                    $( Self::$variant => $wire, )+
                }
            }
        }

        impl std::fmt::Display for $name {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str(self.as_str())
            }
        }
    };
}

/// The notes present for one plan and, if someone has decided on it, the
/// outcome. [`derive_state`] needs only this information.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash, Ord, PartialOrd)]
pub struct NotePresence {
    /// Whether the plan has a Git ref. An existing ref without a submission
    /// is a sign of corruption. An unused ID has no ref at all.
    pub ref_exists: bool,
    /// Whether a planner has submitted a plan.
    pub submission: bool,
    /// The operator’s verdict, if recorded.
    pub decision: Option<Decision>,
    /// Whether a reviewer has reported back.
    pub review: bool,
    /// Whether the plan has a first implementation attempt.
    pub implement: bool,
}

impl NotePresence {
    /// An unused plan ID, with no ref or notes.
    pub const NONE: Self = Self {
        ref_exists: false,
        submission: false,
        decision: None,
        review: false,
        implement: false,
    };
}

plan_enum! {
    /// How far a plan has progressed. After review, an operator can accept
    /// the plan or reject it. Only accepted plans can be implemented.
    pub enum PlanState {
        /// This ID is available for a new plan.
        Absent => "absent",
        /// The notes record an impossible history, such as a decision without
        /// a submission. Bailiff refuses to run any stage.
        Corrupt => "corrupt",
        /// A planner has submitted a plan for review.
        Submitted => "submitted",
        /// A reviewer has reported back. The operator can now decide.
        Reviewed => "reviewed",
        /// The operator accepted the plan. It’s ready for its first
        /// implementation attempt.
        Accepted => "accepted",
        /// The operator rejected the plan. To try again, submit a new plan.
        Rejected => "rejected",
        /// At least one implementer has run. Further attempts are allowed up
        /// to the per-plan limit.
        Implemented => "implemented",
    }
}

plan_enum! {
    /// An action that adds a note to a plan’s history.
    pub enum PlanStage {
        /// Ask a planner to draft a plan.
        Submit => "submit",
        /// Record the operator’s acceptance or rejection.
        Decide => "decide",
        /// Ask a reviewer to assess the submitted plan.
        Review => "review",
        /// Run an implementer on the accepted plan.
        Implement => "implement",
    }
}

impl PlanState {
    /// The notes you’d expect to find for a plan in this state. Returns
    /// `None` for [`PlanState::Corrupt`] because many combinations of notes
    /// can be inconsistent.
    pub const fn presence(self) -> Option<NotePresence> {
        const fn submitted_plan(
            decision: Option<Decision>,
            review: bool,
            implement: bool,
        ) -> Option<NotePresence> {
            Some(NotePresence {
                ref_exists: true,
                submission: true,
                decision,
                review,
                implement,
            })
        }
        match self {
            PlanState::Corrupt => None,
            PlanState::Absent => Some(NotePresence::NONE),
            PlanState::Submitted => submitted_plan(None, false, false),
            PlanState::Reviewed => submitted_plan(None, true, false),
            PlanState::Accepted => submitted_plan(Some(Decision::Accepted), true, false),
            PlanState::Rejected => submitted_plan(Some(Decision::Rejected), true, false),
            PlanState::Implemented => submitted_plan(Some(Decision::Accepted), true, true),
        }
    }

    /// How many distinct stages have run, starting at zero for an unused plan
    /// ID. Acceptance and rejection both count as a decision. Repeated
    /// implementation attempts count once. A corrupt history has no rank.
    pub const fn rank(self) -> Option<u8> {
        match self {
            PlanState::Corrupt => None,
            PlanState::Absent => Some(0),
            PlanState::Submitted => Some(1),
            PlanState::Reviewed => Some(2),
            PlanState::Accepted | PlanState::Rejected => Some(3),
            PlanState::Implemented => Some(4),
        }
    }

    /// The next action, or `None` if the plan was rejected or its history is
    /// corrupt. For an implemented plan this returns [`PlanStage::Implement`]
    /// again, without checking the attempt count.
    pub fn next_stage(self) -> Option<PlanStage> {
        PlanStage::ALL
            .iter()
            .copied()
            .find(|stage| stage.legal_predecessors().contains(&self))
    }
}

impl PlanStage {
    /// The states in which you can start this stage. Only
    /// [`PlanStage::Implement`] can run again after it finishes.
    pub const fn legal_predecessors(self) -> &'static [PlanState] {
        match self {
            PlanStage::Submit => &[PlanState::Absent],
            PlanStage::Review => &[PlanState::Submitted],
            PlanStage::Decide => &[PlanState::Reviewed],
            PlanStage::Implement => &[PlanState::Accepted, PlanState::Implemented],
        }
    }
}

impl PlanStage {
    /// Whether this plan has progressed too far to run the stage. For
    /// example, you can’t review a plan again after the operator accepts it.
    ///
    /// A `false` answer can also mean the stage is premature or the plan is
    /// corrupt. Use [`allows`] to check whether the stage can run now.
    pub fn already_passed_from(self, state: PlanState) -> bool {
        let Some(rank) = state.rank() else {
            return false;
        };
        self.legal_predecessors()
            .iter()
            .filter_map(|p| p.rank())
            .all(|pred| rank > pred)
    }
}

/// Read the plan’s state from its notes. If no sequence of actions could have
/// produced those notes, return [`PlanState::Corrupt`].
pub fn derive_state(presence: &NotePresence) -> PlanState {
    PlanState::ALL
        .iter()
        .copied()
        .find(|state| state.presence().as_ref() == Some(presence))
        .unwrap_or(PlanState::Corrupt)
}

/// Check whether `stage` can run in `state`. This checks the order of stages
/// only. The caller must still check the limit on implementation attempts.
pub fn allows(state: PlanState, stage: PlanStage) -> Result<(), IllegalTransition> {
    if stage.legal_predecessors().contains(&state) {
        Ok(())
    } else {
        Err(IllegalTransition { state, stage })
    }
}

/// The requested action can’t run in the plan’s current state. The error
/// message explains what the stage requires and what to do next.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct IllegalTransition {
    /// The state found when reading the plan’s notes.
    pub state: PlanState,
    /// The action the caller requested.
    pub stage: PlanStage,
}

impl std::fmt::Display for IllegalTransition {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let required = self
            .stage
            .legal_predecessors()
            .iter()
            .map(|s| s.as_str())
            .collect::<Vec<_>>()
            .join(" or ");
        write!(
            f,
            "plan is {}; `{}` requires {required}. ",
            self.state, self.stage,
        )?;
        match self.state {
            // An impossible history needs inspection before any further
            // action.
            PlanState::Corrupt => f.write_str(
                "this plan's note set is one no legal sequence of stages could have produced; \
                 inspect it with `bailiff plan show` before doing anything else",
            ),
            // Running the next stage can’t make a completed stage available
            // again.
            _ if self.stage.already_passed_from(self.state) => write!(
                f,
                "this plan is already past `{}`; bailiff does not re-run a stage — submit a \
                 fresh plan if you want a different outcome",
                self.stage,
            ),
            _ => match self.state.next_stage() {
                Some(next) => write!(f, "run `bailiff plan {next}` first"),
                None => write!(
                    f,
                    "`{}` is terminal for this plan; submit a fresh plan to change course",
                    self.state
                ),
            },
        }
    }
}

impl std::error::Error for IllegalTransition {}

#[cfg(test)]
mod tests;
