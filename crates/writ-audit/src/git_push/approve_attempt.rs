//! Decide which steps an attempt to approve a push can take.
//!
//! [`apply`] checks a proposed step against the current state and the credential
//! already issued for the attempt. The caller persists the result. SQLite
//! independently checks writes against the same rules.

use writ_core::core::UnixMillis;
use writ_vm_git::GitObjectId;

use super::{GitPushApproveAttemptOutcome, GitPushApproveAttemptState, PromoteMintAudit};

// Generate ALL and both conversions from the declaration so adding a variant
// updates all three together.
macro_rules! wire_name_enum {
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
        #[derive(Copy, Clone, Debug, Eq, PartialEq, Hash)]
        $vis enum $name {
            $(
                $(#[$vmeta])*
                $variant,
            )+
        }

        impl $name {
            /// Every value this column can hold, in declaration order.
            pub const ALL: &'static [Self] = &[ $( Self::$variant, )+ ];

            /// The spelling stored in the database.
            pub fn as_wire(self) -> &'static str {
                match self {
                    $( Self::$variant => $wire, )+
                }
            }

            /// Parse a stored name. Returns `None` for an unrecognised spelling.
            pub fn parse_wire(raw: &str) -> Option<Self> {
                match raw {
                    $( $wire => Some(Self::$variant), )+
                    _ => None,
                }
            }
        }
    };
}

wire_name_enum! {
    /// Name of an approval state in the audit log. Use
    /// [`GitPushApproveAttemptState`] when you also need the token details, outcome
    /// or completion time.
    pub enum ApproveAttemptStateName {
        Started => "started",
        Uncertain => "uncertain",
        Resolved => "resolved",
    }
}

wire_name_enum! {
    /// Name of the result of a finished approval. An unfinished attempt has no
    /// outcome. See [`GitPushApproveAttemptOutcome`] for the commit or failure
    /// details.
    pub enum ApproveAttemptOutcomeName {
        Succeeded => "succeeded",
        PrePatchFailure => "pre_patch_failure",
        PostPatchFailure => "post_patch_failure",
    }
}

impl GitPushApproveAttemptState {
    /// The `state` column value this state is stored as.
    pub fn name(&self) -> ApproveAttemptStateName {
        match self {
            Self::Started => ApproveAttemptStateName::Started,
            Self::Uncertain { .. } => ApproveAttemptStateName::Uncertain,
            Self::Resolved { .. } => ApproveAttemptStateName::Resolved,
        }
    }

    /// The `outcome` column value this state is stored as — `None` for
    /// the two non-terminal states, mirroring the column's NULL.
    pub fn outcome_name(&self) -> Option<ApproveAttemptOutcomeName> {
        match self {
            Self::Started | Self::Uncertain { .. } => None,
            Self::Resolved { outcome, .. } => Some(outcome.name()),
        }
    }
}

impl GitPushApproveAttemptOutcome {
    /// The `outcome` column value this outcome is stored as.
    pub fn name(&self) -> ApproveAttemptOutcomeName {
        match self {
            Self::Succeeded { .. } => ApproveAttemptOutcomeName::Succeeded,
            Self::PrePatchFailure { .. } => ApproveAttemptOutcomeName::PrePatchFailure,
            Self::PostPatchFailure { .. } => ApproveAttemptOutcomeName::PostPatchFailure,
        }
    }
}

/// What you need to decide whether an approval can proceed. A `Started` attempt can
/// already have a token in the ledger, so checking its state alone is insufficient.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ApproveAttempt {
    /// The current state of the attempt.
    pub state: GitPushApproveAttemptState,
    /// The token recorded separately when it was issued, if any. Only a `Started`
    /// attempt can add this record and it remains in the ledger after the attempt
    /// finishes.
    pub ledger_mint: Option<PromoteMintAudit>,
}

impl ApproveAttempt {
    /// Construct an attempt with the given state and no separate ledger record.
    pub fn new(state: GitPushApproveAttemptState) -> Self {
        Self {
            state,
            ledger_mint: None,
        }
    }
}

// SQLite identifies this trigger failure by its message. Keep the exact wording
// here so the writer can return a typed error. The migration test checks the two
// strings match.
pub(crate) const RESOLUTION_REFUSED_BY_ACTIVE_APPROVE: &str =
    "git push resolution refused: approve attempt is in-flight or quarantined";

/// The state and outcome of one attempt. Use these to check whether a push can be
/// rejected or whether the broker should inspect it at startup.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash)]
pub struct AttemptPosition {
    pub state: ApproveAttemptStateName,
    /// Present exactly when `state` is `Resolved`.
    pub outcome: Option<ApproveAttemptOutcomeName>,
}

impl AttemptPosition {
    /// List every valid combination of state and outcome.
    pub fn all() -> Vec<Self> {
        let mut out = Vec::new();
        for state in ApproveAttemptStateName::ALL {
            match state {
                ApproveAttemptStateName::Started | ApproveAttemptStateName::Uncertain => {
                    out.push(Self {
                        state: *state,
                        outcome: None,
                    });
                }
                ApproveAttemptStateName::Resolved => {
                    for outcome in ApproveAttemptOutcomeName::ALL {
                        out.push(Self {
                            state: *state,
                            outcome: Some(*outcome),
                        });
                    }
                }
            }
        }
        out
    }

    /// The stored outcome name, or an empty string for an unfinished attempt. SQL
    /// comparisons use the same spelling for a missing outcome.
    pub fn outcome_wire(self) -> &'static str {
        self.outcome.map(|o| o.as_wire()).unwrap_or("")
    }

    /// Check whether this attempt prevents the broker from recording an operator
    /// decision. An unfinished attempt or an unknown GitHub result blocks the
    /// decision. A successful attempt must allow the broker to record its own
    /// approval.
    pub fn blocks_resolution(self) -> bool {
        match (self.state, self.outcome) {
            (ApproveAttemptStateName::Started | ApproveAttemptStateName::Uncertain, _) => true,
            (
                ApproveAttemptStateName::Resolved,
                Some(ApproveAttemptOutcomeName::PostPatchFailure),
            ) => true,
            (ApproveAttemptStateName::Resolved, _) => false,
        }
    }

    /// Check whether this attempt is unfinished and would need attention after a
    /// broker restart.
    pub fn is_in_flight(self) -> bool {
        matches!(
            self.state,
            ApproveAttemptStateName::Started | ApproveAttemptStateName::Uncertain
        )
    }

    /// Check whether an operator could settle this attempt by checking GitHub. For
    /// `Uncertain`, the caller must also verify that the broker observed the
    /// attempt at startup.
    pub fn is_reconcilable(self) -> bool {
        matches!(
            (self.state, self.outcome),
            (ApproveAttemptStateName::Uncertain, _)
                | (
                    ApproveAttemptStateName::Resolved,
                    Some(ApproveAttemptOutcomeName::PostPatchFailure),
                )
        )
    }

    /// Return the reason this attempt prevents rejection, if any. An approved push
    /// cannot be rejected even though [`Self::blocks_resolution`] allows the broker
    /// to record the approval.
    pub fn reject_blocker(self) -> Option<RejectBlockerKind> {
        match (self.state, self.outcome) {
            (ApproveAttemptStateName::Started | ApproveAttemptStateName::Uncertain, _) => {
                Some(RejectBlockerKind::AttemptInFlight)
            }
            (ApproveAttemptStateName::Resolved, Some(outcome)) => match outcome {
                ApproveAttemptOutcomeName::Succeeded => Some(RejectBlockerKind::AlreadyApproved),
                ApproveAttemptOutcomeName::PostPatchFailure => {
                    Some(RejectBlockerKind::PostPatchUncertain)
                }
                ApproveAttemptOutcomeName::PrePatchFailure => None,
            },
            (ApproveAttemptStateName::Resolved, None) => None,
        }
    }
}

/// Why a push cannot be rejected. [`super::RejectBlocker`] also identifies the
/// attempt responsible.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum RejectBlockerKind {
    AttemptInFlight,
    AlreadyApproved,
    PostPatchUncertain,
}

impl GitPushApproveAttemptState {
    /// The position this state records in the row's two columns.
    pub fn position(&self) -> AttemptPosition {
        AttemptPosition {
            state: self.name(),
            outcome: self.outcome_name(),
        }
    }
}

/// Build a SQL condition that matches any of the given state and outcome pairs.
/// Supply trusted column names and bind the returned values in order, starting at
/// `first_param`. For example, use `3` if the query already binds `?1` and `?2`.
///
/// # Panics
///
/// Panics if `positions` is empty.
pub fn position_predicate_sql(
    positions: &[AttemptPosition],
    state_col: &str,
    outcome_col: &str,
    first_param: usize,
) -> (String, Vec<&'static str>) {
    assert!(
        !positions.is_empty(),
        "an empty position set would render `IN ()`, which SQLite rejects; \
         a predicate matching nothing should short-circuit in Rust instead",
    );
    let mut params: Vec<&'static str> = Vec::with_capacity(positions.len() * 2);
    let mut tuples: Vec<String> = Vec::with_capacity(positions.len());
    for (index, position) in positions.iter().enumerate() {
        let state_param = first_param + index * 2;
        let outcome_param = state_param + 1;
        tuples.push(format!("(?{state_param}, ?{outcome_param})"));
        params.push(position.state.as_wire());
        params.push(position.outcome_wire());
    }
    (
        format!(
            "({state_col}, coalesce({outcome_col}, '')) IN (VALUES {})",
            tuples.join(", ")
        ),
        params,
    )
}

/// One step in approving a push. Pass it to [`apply`] with the current attempt to
/// check the step and obtain the new state.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ApproveAttemptTransition {
    /// Record the token as soon as it is issued, before preparing and uploading Git
    /// objects.
    RecordMint { mint: PromoteMintAudit },
    /// After checking the remote branch, record which token the broker will use for
    /// the update. Commit this step before sending the PATCH.
    MarkUncertain { mint: PromoteMintAudit },
    /// Record GitHub's confirmation of the update. Requires an `Uncertain` attempt.
    ResolveSucceeded {
        new_app_tip: GitObjectId,
        completed_at: UnixMillis,
    },
    /// Record a failure before the broker sent the branch update. The attempt keeps
    /// any credential already recorded on the attempt or in the ledger.
    ResolvePrePatchFailure {
        detail: String,
        completed_at: UnixMillis,
    },
    /// Record a failure before the update and supply the token directly, for
    /// example if writing to the ledger failed. Requires a `Started` attempt. The
    /// token must match any existing ledger entry.
    CapturePrePatchFailure {
        detail: String,
        mint: PromoteMintAudit,
        completed_at: UnixMillis,
    },
    /// Record that the broker sent the update but could not determine the result.
    /// Requires an `Uncertain` attempt.
    ResolvePostPatchFailure {
        detail: String,
        completed_at: UnixMillis,
    },
}

impl ApproveAttemptTransition {
    /// Short name for diagnostics. The spelling can change between releases.
    pub fn label(&self) -> &'static str {
        match self {
            Self::RecordMint { .. } => "record-mint",
            Self::MarkUncertain { .. } => "mark-uncertain",
            Self::ResolveSucceeded { .. } => "resolve-succeeded",
            Self::ResolvePrePatchFailure { .. } => "resolve-pre-patch-failure",
            Self::CapturePrePatchFailure { .. } => "capture-pre-patch-failure",
            Self::ResolvePostPatchFailure { .. } => "resolve-post-patch-failure",
        }
    }
}

/// Why the broker refused a proposed step in an approval.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct IllegalApproveTransition {
    /// The state the attempt was actually in.
    pub from: ApproveAttemptStateName,
    /// [`ApproveAttemptTransition::label`] of the refused move.
    pub transition: &'static str,
    /// Why it is refused, in terms of the invariant being protected.
    pub because: &'static str,
}

impl std::fmt::Display for IllegalApproveTransition {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "illegal approve-attempt transition {} from '{}': {}",
            self.transition,
            self.from.as_wire(),
            self.because,
        )
    }
}

impl std::error::Error for IllegalApproveTransition {}

/// Check a proposed step and return the resulting attempt without writing to the
/// database. For example, a `Started` attempt can record a token, but it cannot
/// report success until the broker has marked it `Uncertain`.
///
/// Returns [`IllegalApproveTransition`] if the attempt cannot take this step or the
/// proposed token contradicts its recorded history.
pub fn apply(
    attempt: &ApproveAttempt,
    transition: &ApproveAttemptTransition,
) -> Result<ApproveAttempt, IllegalApproveTransition> {
    use ApproveAttemptTransition as T;
    use GitPushApproveAttemptState as S;

    let refuse = |because| {
        Err(IllegalApproveTransition {
            from: attempt.state.name(),
            transition: transition.label(),
            because,
        })
    };
    let ledger = attempt.ledger_mint;
    // A mint the caller supplies must agree with the ledger row if there
    // is one: the audit log answers "which credential did this attempt
    // burn?" exactly once. (`mint_matches_ledger` enforces the same.)
    let contradicts_ledger =
        |supplied: PromoteMintAudit| ledger.is_some_and(|recorded| recorded != supplied);
    let resolved = |outcome, mint, completed_at| {
        Ok(ApproveAttempt {
            state: S::Resolved {
                outcome,
                mint,
                completed_at,
            },
            ledger_mint: ledger,
        })
    };

    match (&attempt.state, transition) {
        // The ledger write. Append-only and `started`-only, so the second
        // one is refused rather than overwriting the first.
        (S::Started, T::RecordMint { mint }) => {
            if ledger.is_some() {
                return refuse("the attempt has already recorded a mint");
            }
            Ok(ApproveAttempt {
                state: S::Started,
                ledger_mint: Some(*mint),
            })
        }
        (S::Uncertain { .. }, T::RecordMint { .. }) => {
            refuse("the mint ledger is only written while the attempt is 'started'")
        }

        // Started → Uncertain: the row takes on the mint of the PATCH
        // that is about to be issued.
        (S::Started, T::MarkUncertain { mint }) => {
            if contradicts_ledger(*mint) {
                return refuse("the mint ledger already records a different credential");
            }
            Ok(ApproveAttempt {
                state: S::Uncertain { mint: *mint },
                ledger_mint: ledger,
            })
        }

        // Started → Resolved(PrePatchFailure): the two pre-PATCH resolve
        // paths, differing only in where the recorded mint comes from.
        (
            S::Started,
            T::ResolvePrePatchFailure {
                detail,
                completed_at,
            },
        ) => resolved(
            GitPushApproveAttemptOutcome::PrePatchFailure {
                detail: detail.clone(),
            },
            ledger,
            *completed_at,
        ),
        (
            S::Started,
            T::CapturePrePatchFailure {
                detail,
                mint,
                completed_at,
            },
        ) => {
            if contradicts_ledger(*mint) {
                return refuse("the mint ledger already records a different credential");
            }
            resolved(
                GitPushApproveAttemptOutcome::PrePatchFailure {
                    detail: detail.clone(),
                },
                Some(*mint),
                *completed_at,
            )
        }

        // Uncertain → Resolved(any). The mint is carried forward verbatim
        // in every case: the audit log's promise is "this approval used
        // credential X", and the mint-immutability trigger holds us to it.
        (
            S::Uncertain { mint },
            T::ResolveSucceeded {
                new_app_tip,
                completed_at,
            },
        ) => resolved(
            GitPushApproveAttemptOutcome::Succeeded {
                new_app_tip: new_app_tip.clone(),
            },
            Some(*mint),
            *completed_at,
        ),
        (
            S::Uncertain { mint },
            T::ResolvePrePatchFailure {
                detail,
                completed_at,
            },
        ) => resolved(
            GitPushApproveAttemptOutcome::PrePatchFailure {
                detail: detail.clone(),
            },
            Some(*mint),
            *completed_at,
        ),
        (
            S::Uncertain { mint },
            T::ResolvePostPatchFailure {
                detail,
                completed_at,
            },
        ) => resolved(
            GitPushApproveAttemptOutcome::PostPatchFailure {
                detail: detail.clone(),
            },
            Some(*mint),
            *completed_at,
        ),

        // Everything else. Spelled out rather than collapsed into a
        // wildcard so each refusal can say which invariant it protects,
        // and so a new transition or state has to be considered here.
        (S::Started, T::ResolveSucceeded { .. } | T::ResolvePostPatchFailure { .. }) => {
            refuse("no PATCH can have been issued before the attempt is 'uncertain'")
        }
        (S::Uncertain { .. }, T::MarkUncertain { .. }) => {
            refuse("the attempt is already 'uncertain'")
        }
        (S::Uncertain { .. }, T::CapturePrePatchFailure { .. }) => {
            refuse("an 'uncertain' attempt already carries its mint")
        }
        (S::Resolved { .. }, _) => refuse("'resolved' is terminal"),
    }
}

#[cfg(test)]
mod tests;
