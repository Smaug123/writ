//! Follow a VM's push from the initial request through staging and operator review.
//! The result of staging and the decision to update the remote branch are separate
//! records.

use rusqlite::{OptionalExtension, Row, params};

use super::{AuditError, AuditLog};
use writ_agent_run::CorrelationId;
use writ_core::core::{ApproveAttemptId, Jti, RequestId, SessionId, UnixMillis};
use writ_vm_git::{GitBranchName, GitCloneRepo, GitObjectId};

// Rules for advancing an approval and matching the state stored in SQLite.
mod approve_attempt;

// Read and write push records, including approval attempts and reconciliation.
mod dao;

pub use approve_attempt::{
    ApproveAttempt, ApproveAttemptOutcomeName, ApproveAttemptStateName, ApproveAttemptTransition,
    AttemptPosition, IllegalApproveTransition, RejectBlockerKind,
    apply as apply_approve_transition, position_predicate_sql,
};

/// The audit table used to record the initial request and its staging result.
pub use dao::GitPushAuditTable;

/// The branch update a VM asked the broker to stage for review.
#[derive(Debug)]
pub struct GitPushRequestRecord {
    pub push_request_id: RequestId,
    pub session_id: SessionId,
    pub received_at: UnixMillis,
    pub repo: GitCloneRepo,
    pub branch: GitBranchName,
    /// Commit the agent expects to find on the remote branch. Use `None` to request
    /// a new branch. If the branch appears before approval, the broker refuses to
    /// overwrite it.
    pub expected_remote_head: Option<GitObjectId>,
    /// Commit the agent proposes as the new branch tip.
    pub new_head: GitObjectId,
    /// Optional ID linking the push to the agent run that requested it.
    pub correlation_id: Option<CorrelationId>,
}

/// How the broker handled the VM's push request. A staged push still needs an
/// operator's decision.
#[derive(Copy, Clone, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GitPushOutcomeResult {
    /// The broker refused the request.
    Denied,
    /// The proposed update failed validation.
    ValidationFailed,
    /// The broker saved the update for review.
    Staged,
}

/// The staging result for a single push. Record the operator's later decision
/// separately with [`GitPushResolutionRecord`].
#[derive(Debug)]
pub struct GitPushOutcomeRecord<'a> {
    pub push_request_id: RequestId,
    pub completed_at: UnixMillis,
    pub result: GitPushOutcomeResult,
    pub github_status: Option<u16>,
    /// A nonempty explanation of the result.
    pub message: &'a str,
}

/// Which GitHub App installation token the broker issued for an approval, and when
/// it was valid. A reviewer can trace that token even if the session ended before
/// the operator approved the push.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct PromoteMintAudit {
    pub jti: Jti,
    pub github_app_id: u64,
    pub issued_at: UnixMillis,
    pub expires_at: UnixMillis,
}

/// The operator's decision on a staged push. An approval identifies the token used
/// to update the branch.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum GitPushResolution {
    Rejected,
    Approved(PromoteMintAudit),
}

/// A decision to record for a staged push. Include both the operator's identity and
/// the reason for the decision.
#[derive(Debug)]
pub struct GitPushResolutionRecord<'a> {
    pub push_request_id: RequestId,
    pub decided_at: UnixMillis,
    pub decision: GitPushResolution,
    pub operator: &'a str,
    pub reason: &'a str,
}

/// An operator's decision as read back from the audit log.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GitPushResolutionEntry {
    pub decided_at: UnixMillis,
    pub decision: GitPushResolution,
    pub operator: String,
    pub reason: String,
}

/// A push request with its staging result and any subsequent operator decision.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GitPushAuditEntry {
    pub push_request_id: RequestId,
    pub session_id: SessionId,
    pub received_at: UnixMillis,
    pub repo: GitCloneRepo,
    pub branch: GitBranchName,
    /// Expected remote branch tip. `None` means the agent requested a new branch.
    pub expected_remote_head: Option<GitObjectId>,
    pub new_head: GitObjectId,
    /// Correlation id recorded against the originating push request.
    /// `None` when the request was untagged.
    pub correlation_id: Option<CorrelationId>,
    /// When staging finished. Absent if no staging result was recorded.
    pub completed_at: Option<UnixMillis>,
    pub result: Option<GitPushOutcomeResult>,
    pub github_status: Option<u16>,
    pub message: Option<String>,
    /// The decision on a staged push, if an operator has made one.
    pub resolution: Option<GitPushResolutionEntry>,
}

/// How one attempt to approve a push ended. A failed attempt can leave the push
/// awaiting another decision.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum GitPushApproveAttemptOutcome {
    /// GitHub confirmed the branch reached `new_app_tip`, or an operator verified
    /// the update during reconciliation.
    Succeeded { new_app_tip: GitObjectId },
    /// This attempt left the branch unchanged. The broker failed before sending the
    /// update, or an operator verified that GitHub did not apply it. The push can
    /// be retried or rejected.
    PrePatchFailure { detail: String },
    /// The broker sent the update but could not confirm its effect. For example,
    /// GitHub might have applied it just before the connection dropped. An operator
    /// must check the remote branch before the push can be resolved.
    PostPatchFailure { detail: String },
}

/// Progress of an attempt to approve a staged push. An attempt starts in `Started`.
/// Before asking GitHub to update the branch, the broker records `Uncertain`. An
/// earlier failure can go straight from `Started` to `Resolved`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum GitPushApproveAttemptState {
    /// The broker began approval and has yet to send the branch update. It may
    /// already have issued a credential.
    Started,
    /// GitHub may have received the branch update. The broker has recorded the
    /// token for the update and must refuse rejection for now.
    Uncertain { mint: PromoteMintAudit },
    /// This attempt has ended. The record includes any token details the broker
    /// captured. A failure after sending the update can still require
    /// investigation.
    Resolved {
        outcome: GitPushApproveAttemptOutcome,
        mint: Option<PromoteMintAudit>,
        completed_at: UnixMillis,
    },
}

/// Proof that [`AuditLog::mark_attempt_uncertain`] committed the warning that
/// GitHub might receive a branch update. Pass this value to the code that sends the
/// PATCH for the same attempt. It cannot be copied or cloned.
#[derive(Debug, Eq, PartialEq)]
pub struct UncertainAttempt {
    attempt_id: ApproveAttemptId,
}

impl UncertainAttempt {
    /// Which approval this proof covers.
    pub fn attempt_id(&self) -> ApproveAttemptId {
        self.attempt_id
    }

    /// Construct proof for a test that exercises the GitHub update without a
    /// database.
    #[cfg(any(test, feature = "test-support"))]
    pub fn for_test(attempt_id: ApproveAttemptId) -> Self {
        Self { attempt_id }
    }
}

/// One operator's attempt to approve a push, including its current state.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GitPushApproveAttemptEntry {
    pub attempt_id: ApproveAttemptId,
    pub push_request_id: RequestId,
    pub operator: String,
    pub started_at: UnixMillis,
    pub state: GitPushApproveAttemptState,
}

/// Whether an operator can settle an uncertain push by checking GitHub.
/// [`AuditLog::classify_reconciliation_target`] identifies the attempt to
/// reconcile, if there is one.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ReconciliationTarget {
    /// An operator can record what happened to this attempt. It either ended with
    /// an unknown result or was still uncertain when the broker restarted.
    Eligible { attempt_id: ApproveAttemptId },
    /// Nobody has tried to approve this push.
    NoAttempts,
    /// An approval may still be running. Wait for it to finish or for startup
    /// recovery to identify an interrupted attempt.
    AttemptInFlight,
    /// Every relevant attempt succeeded or left the branch unchanged.
    NothingToReconcile,
}

/// Why [`AuditLog::reject_blocker_for_push`] says that a staged push cannot be
/// rejected.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum RejectBlocker {
    /// An approval is still open. Wait for it to finish or for the broker to
    /// recover it at startup.
    AttemptInFlight { attempt_id: ApproveAttemptId },
    /// The push has already been approved.
    AlreadyApproved { attempt_id: ApproveAttemptId },
    /// The branch may have changed. An operator must check GitHub and record the
    /// result.
    PostPatchUncertain { attempt_id: ApproveAttemptId },
}

// Keep the request even when its result or the operator's decision is missing. Both
// the single-push and session queries use this column order.
const GIT_PUSH_AUDIT_ENTRY_SELECT_SQL: &str = "
    SELECT
        r.push_request_id,
        r.session_id,
        r.received_at,
        r.repo,
        r.branch,
        r.expected_remote_head,
        r.new_head AS request_new_head,
        r.correlation_id,
        o.completed_at,
        o.result,
        o.github_status,
        o.message,
        res.decided_at,
        res.decision,
        res.operator,
        res.reason,
        res.mint_jti,
        res.mint_github_app_id,
        res.mint_issued_at,
        res.mint_expires_at
    FROM git_push_request r
    LEFT JOIN git_push_outcome o ON o.push_request_id = r.push_request_id
    LEFT JOIN git_push_resolution res ON res.push_request_id = r.push_request_id
";

// Check eligibility and copy the original token from the same transaction snapshot.
struct ReconciliationPredecessor {
    /// ID of the push being reconciled.
    push_request_id: String,
    // Both eligible states require all four token fields. Verify them again in
    // require_mint when reading the row.
    mint_jti: Option<String>,
    mint_app: Option<i64>,
    mint_iat: Option<i64>,
    mint_exp: Option<i64>,
}

struct PredecessorMintColumns<'a> {
    jti: &'a str,
    github_app_id: i64,
    issued_at: i64,
    expires_at: i64,
}

impl ReconciliationPredecessor {
    /// Borrow the four token fields, reporting an error if any is missing.
    fn require_mint(&self) -> Result<PredecessorMintColumns<'_>, AuditError> {
        let (Some(jti), Some(github_app_id), Some(issued_at), Some(expires_at)) = (
            self.mint_jti.as_deref(),
            self.mint_app,
            self.mint_iat,
            self.mint_exp,
        ) else {
            return Err(AuditError::Invariant(
                "reconciliation predecessor missing mint context",
            ));
        };
        Ok(PredecessorMintColumns {
            jti,
            github_app_id,
            issued_at,
            expires_at,
        })
    }
}

/// Load the attempt that a reconciliation would supersede. Check eligibility in
/// this transaction so the caller gets a specific error if someone has already
/// reconciled it.
fn load_reconciliation_predecessor(
    tx: &rusqlite::Transaction<'_>,
    supersedes: ApproveAttemptId,
) -> Result<ReconciliationPredecessor, AuditError> {
    let row = tx
        .query_row(
            "SELECT state, outcome, push_request_id,
                    mint_jti, mint_github_app_id, mint_issued_at, mint_expires_at
               FROM git_push_approve_attempt
              WHERE attempt_id = ?1",
            params![supersedes.as_uuid().to_string()],
            |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, Option<String>>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, Option<String>>(3)?,
                    row.get::<_, Option<i64>>(4)?,
                    row.get::<_, Option<i64>>(5)?,
                    row.get::<_, Option<i64>>(6)?,
                ))
            },
        )
        .optional()?;
    let Some((state, outcome, push_request_id, mint_jti, mint_app, mint_iat, mint_exp)) = row
    else {
        return Err(AuditError::Invariant(
            "reconciliation predecessor does not exist",
        ));
    };
    let state = ApproveAttemptStateName::parse_wire(&state).ok_or(AuditError::Invariant(
        "approve attempt row: state value is invalid",
    ))?;
    let outcome_name = match outcome.as_deref() {
        None => None,
        Some(raw) => Some(ApproveAttemptOutcomeName::parse_wire(raw).ok_or(
            AuditError::Invariant("approve attempt row: outcome value is invalid"),
        )?),
    };
    let position = AttemptPosition {
        state,
        outcome: outcome_name,
    };
    if !position.is_reconcilable() {
        return Err(AuditError::Invariant(
            "reconciliation predecessor is not in an eligible state",
        ));
    }
    let already_superseded: Option<i64> = tx
        .query_row(
            "SELECT 1 FROM git_push_approve_attempt
              WHERE supersedes_attempt_id = ?1",
            params![supersedes.as_uuid().to_string()],
            |row| row.get(0),
        )
        .optional()?;
    if already_superseded.is_some() {
        return Err(AuditError::Invariant(
            "reconciliation predecessor has already been superseded",
        ));
    }
    // An uncertain attempt could belong to a worker waiting for GitHub. Only a
    // startup observation proves that the previous broker stopped. A worker that
    // recorded PostPatchFailure has already finished, so that case can be
    // reconciled immediately.
    if position.state == ApproveAttemptStateName::Uncertain {
        let observed: Option<i64> = tx
            .query_row(
                "SELECT 1 FROM git_push_approve_attempt_boot_observed
                  WHERE attempt_id = ?1",
                params![supersedes.as_uuid().to_string()],
                |row| row.get(0),
            )
            .optional()?;
        if observed.is_none() {
            return Err(AuditError::Invariant(
                "reconciliation of uncertain predecessor requires boot-observed marker",
            ));
        }
    }
    Ok(ReconciliationPredecessor {
        push_request_id,
        mint_jti,
        mint_app,
        mint_iat,
        mint_exp,
    })
}

impl GitPushOutcomeResult {
    /// Name of the staging result in the audit log.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Denied => "denied",
            Self::ValidationFailed => "validation_failed",
            Self::Staged => "staged",
        }
    }

    fn from_str(raw: &str) -> Result<Self, AuditError> {
        match raw {
            "denied" => Ok(Self::Denied),
            "validation_failed" => Ok(Self::ValidationFailed),
            "staged" => Ok(Self::Staged),
            _ => Err(AuditError::Invariant(
                "Git push audit outcome result is invalid",
            )),
        }
    }
}

impl GitPushResolution {
    /// Name of the operator's decision in the audit log, without the token details.
    pub fn kind_str(self) -> &'static str {
        match self {
            Self::Rejected => "rejected",
            Self::Approved(_) => "approved",
        }
    }

    /// Reconstruct a decision. Every approval must identify a token and every
    /// rejection must omit all four token fields.
    fn from_row_parts(
        decision: &str,
        mint_jti: Option<String>,
        mint_github_app_id: Option<i64>,
        mint_issued_at: Option<i64>,
        mint_expires_at: Option<i64>,
    ) -> Result<Self, AuditError> {
        match decision {
            "rejected" => match (
                mint_jti,
                mint_github_app_id,
                mint_issued_at,
                mint_expires_at,
            ) {
                (None, None, None, None) => Ok(Self::Rejected),
                _ => Err(AuditError::Invariant(
                    "Git push audit row: rejected resolution carries mint context",
                )),
            },
            "approved" => {
                let jti_str = mint_jti.ok_or(AuditError::Invariant(
                    "Git push audit row: approved resolution missing mint jti",
                ))?;
                let jti = uuid::Uuid::parse_str(&jti_str)
                    .map(Jti::from_uuid)
                    .map_err(|_| {
                        AuditError::Invariant("Git push audit row: mint jti is not a uuid")
                    })?;
                let github_app_id_i64 = mint_github_app_id.ok_or(AuditError::Invariant(
                    "Git push audit row: approved resolution missing mint github_app_id",
                ))?;
                let github_app_id = u64::try_from(github_app_id_i64).map_err(|_| {
                    AuditError::Invariant("Git push audit row: mint github_app_id is negative")
                })?;
                let issued_at =
                    mint_issued_at
                        .map(UnixMillis::from_millis)
                        .ok_or(AuditError::Invariant(
                            "Git push audit row: approved resolution missing mint issued_at",
                        ))?;
                let expires_at =
                    mint_expires_at
                        .map(UnixMillis::from_millis)
                        .ok_or(AuditError::Invariant(
                            "Git push audit row: approved resolution missing mint expires_at",
                        ))?;
                Ok(Self::Approved(PromoteMintAudit {
                    jti,
                    github_app_id,
                    issued_at,
                    expires_at,
                }))
            }
            _ => Err(AuditError::Invariant(
                "Git push audit resolution decision is invalid",
            )),
        }
    }
}

fn git_push_audit_entry_from_row(
    row: &Row<'_>,
) -> rusqlite::Result<Result<GitPushAuditEntry, AuditError>> {
    let push_request_id_str: String = row.get("push_request_id")?;
    let session_id_str: String = row.get("session_id")?;
    let received_at: i64 = row.get("received_at")?;
    let repo_str: String = row.get("repo")?;
    let branch_str: String = row.get("branch")?;
    let expected_remote_head_str: Option<String> = row.get("expected_remote_head")?;
    let new_head_str: String = row.get("request_new_head")?;
    let correlation_id_raw: Option<String> = row.get("correlation_id")?;
    let completed_at: Option<i64> = row.get("completed_at")?;
    let result_str: Option<String> = row.get("result")?;
    let github_status: Option<i64> = row.get("github_status")?;
    let message: Option<String> = row.get("message")?;
    let resolution_decided_at: Option<i64> = row.get("decided_at")?;
    let resolution_decision: Option<String> = row.get("decision")?;
    let resolution_operator: Option<String> = row.get("operator")?;
    let resolution_reason: Option<String> = row.get("reason")?;
    let resolution_mint_jti: Option<String> = row.get("mint_jti")?;
    let resolution_mint_github_app_id: Option<i64> = row.get("mint_github_app_id")?;
    let resolution_mint_issued_at: Option<i64> = row.get("mint_issued_at")?;
    let resolution_mint_expires_at: Option<i64> = row.get("mint_expires_at")?;

    let parse = || -> Result<GitPushAuditEntry, AuditError> {
        let push_request_id = uuid::Uuid::parse_str(&push_request_id_str)
            .map_err(|_| AuditError::Invariant("Git push audit row: request id not a uuid"))?;
        let session_id = uuid::Uuid::parse_str(&session_id_str)
            .map_err(|_| AuditError::Invariant("Git push audit row: session id not a uuid"))?;
        let repo = repo_str
            .parse::<GitCloneRepo>()
            .map_err(|_| AuditError::Invariant("Git push audit row: repo is invalid"))?;
        let branch = branch_str
            .parse::<GitBranchName>()
            .map_err(|_| AuditError::Invariant("Git push audit row: branch is invalid"))?;
        let expected_remote_head = expected_remote_head_str
            .map(|s| s.parse::<GitObjectId>())
            .transpose()
            .map_err(|_| {
                AuditError::Invariant("Git push audit row: expected remote head is invalid")
            })?;
        let new_head = new_head_str
            .parse::<GitObjectId>()
            .map_err(|_| AuditError::Invariant("Git push audit row: new head is invalid"))?;
        let correlation_id = correlation_id_raw
            .map(CorrelationId::try_new)
            .transpose()
            .map_err(|_| AuditError::Invariant("Git push audit row: correlation_id is invalid"))?;

        let (completed_at, result, message) = match (completed_at, result_str, message) {
            (None, None, None) => (None, None, None),
            (Some(completed_at), Some(result), Some(message)) if !message.is_empty() => (
                Some(UnixMillis::from_millis(completed_at)),
                Some(GitPushOutcomeResult::from_str(&result)?),
                Some(message),
            ),
            _ => {
                return Err(AuditError::Invariant(
                    "Git push audit row: incomplete outcome",
                ));
            }
        };
        let github_status = github_status
            .map(|value| {
                let status = u16::try_from(value).map_err(|_| {
                    AuditError::Invariant("Git push audit row: GitHub status out of range")
                })?;
                if !(100..=599).contains(&status) {
                    return Err(AuditError::Invariant(
                        "Git push audit row: GitHub status outside HTTP range",
                    ));
                }
                Ok(status)
            })
            .transpose()?;

        // The first four resolution columns are `NOT NULL`, so they
        // are either all present (joined row matched) or all absent
        // (no resolution recorded). Any partial state is corruption.
        // The mint columns are nullable and validated against the
        // decision kind by `GitPushResolution::from_row_parts`.
        let resolution = match (
            resolution_decided_at,
            resolution_decision,
            resolution_operator,
            resolution_reason,
        ) {
            (None, None, None, None) => None,
            (Some(decided_at), Some(decision), Some(operator), Some(reason)) => {
                let decision = GitPushResolution::from_row_parts(
                    &decision,
                    resolution_mint_jti,
                    resolution_mint_github_app_id,
                    resolution_mint_issued_at,
                    resolution_mint_expires_at,
                )?;
                Some(GitPushResolutionEntry {
                    decided_at: UnixMillis::from_millis(decided_at),
                    decision,
                    operator,
                    reason,
                })
            }
            _ => {
                return Err(AuditError::Invariant(
                    "Git push audit row: incomplete resolution",
                ));
            }
        };

        Ok(GitPushAuditEntry {
            push_request_id: RequestId::from_uuid(push_request_id),
            session_id: SessionId::from_uuid(session_id),
            received_at: UnixMillis::from_millis(received_at),
            repo,
            branch,
            expected_remote_head,
            new_head,
            correlation_id,
            completed_at,
            result,
            github_status,
            message,
            resolution,
        })
    };
    Ok(parse())
}

fn git_push_approve_attempt_from_row(
    row: &Row<'_>,
) -> rusqlite::Result<Result<GitPushApproveAttemptEntry, AuditError>> {
    let attempt_id_str: String = row.get("attempt_id")?;
    let push_request_id_str: String = row.get("push_request_id")?;
    let operator: String = row.get("operator")?;
    let started_at: i64 = row.get("started_at")?;
    let state_str: String = row.get("state")?;
    let outcome_str: Option<String> = row.get("outcome")?;
    let completed_at: Option<i64> = row.get("completed_at")?;
    let new_app_tip_str: Option<String> = row.get("new_app_tip")?;
    let failure_detail: Option<String> = row.get("failure_detail")?;
    let mint_jti_str: Option<String> = row.get("mint_jti")?;
    let mint_github_app_id: Option<i64> = row.get("mint_github_app_id")?;
    let mint_issued_at: Option<i64> = row.get("mint_issued_at")?;
    let mint_expires_at: Option<i64> = row.get("mint_expires_at")?;

    let parse = || -> Result<GitPushApproveAttemptEntry, AuditError> {
        let attempt_id = uuid::Uuid::parse_str(&attempt_id_str)
            .map(ApproveAttemptId::from_uuid)
            .map_err(|_| AuditError::Invariant("approve attempt row: attempt id is not a uuid"))?;
        let push_request_id = uuid::Uuid::parse_str(&push_request_id_str)
            .map(RequestId::from_uuid)
            .map_err(|_| AuditError::Invariant("approve attempt row: request id is not a uuid"))?;
        let started_at = UnixMillis::from_millis(started_at);

        // Mint context is all-or-nothing per the schema CHECK; reconstruct
        // a single Option<PromoteMintAudit> here so the rest of the parse
        // can treat it as one value.
        let mint = match (
            mint_jti_str,
            mint_github_app_id,
            mint_issued_at,
            mint_expires_at,
        ) {
            (None, None, None, None) => None,
            (Some(jti_str), Some(app_id), Some(issued_at), Some(expires_at)) => {
                let jti = uuid::Uuid::parse_str(&jti_str)
                    .map(Jti::from_uuid)
                    .map_err(|_| {
                        AuditError::Invariant("approve attempt row: mint jti is not a uuid")
                    })?;
                let github_app_id = u64::try_from(app_id).map_err(|_| {
                    AuditError::Invariant("approve attempt row: mint github_app_id is negative")
                })?;
                Some(PromoteMintAudit {
                    jti,
                    github_app_id,
                    issued_at: UnixMillis::from_millis(issued_at),
                    expires_at: UnixMillis::from_millis(expires_at),
                })
            }
            _ => {
                return Err(AuditError::Invariant(
                    "approve attempt row: mint context is partially populated",
                ));
            }
        };

        let state_name = ApproveAttemptStateName::parse_wire(&state_str).ok_or(
            AuditError::Invariant("approve attempt row: state value is invalid"),
        )?;
        let state = match state_name {
            ApproveAttemptStateName::Started => {
                if outcome_str.is_some()
                    || completed_at.is_some()
                    || new_app_tip_str.is_some()
                    || failure_detail.is_some()
                    || mint.is_some()
                {
                    return Err(AuditError::Invariant(
                        "approve attempt row: 'started' state must not carry terminal fields",
                    ));
                }
                GitPushApproveAttemptState::Started
            }
            ApproveAttemptStateName::Uncertain => {
                let mint = mint.ok_or(AuditError::Invariant(
                    "approve attempt row: 'uncertain' state requires mint context",
                ))?;
                if outcome_str.is_some()
                    || completed_at.is_some()
                    || new_app_tip_str.is_some()
                    || failure_detail.is_some()
                {
                    return Err(AuditError::Invariant(
                        "approve attempt row: 'uncertain' state must not carry terminal fields",
                    ));
                }
                GitPushApproveAttemptState::Uncertain { mint }
            }
            ApproveAttemptStateName::Resolved => {
                let outcome_str = outcome_str.ok_or(AuditError::Invariant(
                    "approve attempt row: 'resolved' state requires an outcome",
                ))?;
                let completed_at = completed_at.ok_or(AuditError::Invariant(
                    "approve attempt row: 'resolved' state requires completed_at",
                ))?;
                let outcome_name = ApproveAttemptOutcomeName::parse_wire(&outcome_str).ok_or(
                    AuditError::Invariant("approve attempt row: outcome value is invalid"),
                )?;
                let outcome = match outcome_name {
                    ApproveAttemptOutcomeName::Succeeded => {
                        let new_app_tip_str = new_app_tip_str.ok_or(AuditError::Invariant(
                            "approve attempt row: 'succeeded' outcome requires new_app_tip",
                        ))?;
                        let new_app_tip = new_app_tip_str.parse::<GitObjectId>().map_err(|_| {
                            AuditError::Invariant("approve attempt row: new_app_tip is invalid")
                        })?;
                        if failure_detail.is_some() {
                            return Err(AuditError::Invariant(
                                "approve attempt row: 'succeeded' outcome must not carry failure_detail",
                            ));
                        }
                        GitPushApproveAttemptOutcome::Succeeded { new_app_tip }
                    }
                    ApproveAttemptOutcomeName::PrePatchFailure => {
                        let detail = failure_detail.ok_or(AuditError::Invariant(
                            "approve attempt row: failure outcome requires failure_detail",
                        ))?;
                        if new_app_tip_str.is_some() {
                            return Err(AuditError::Invariant(
                                "approve attempt row: failure outcome must not carry new_app_tip",
                            ));
                        }
                        GitPushApproveAttemptOutcome::PrePatchFailure { detail }
                    }
                    ApproveAttemptOutcomeName::PostPatchFailure => {
                        let detail = failure_detail.ok_or(AuditError::Invariant(
                            "approve attempt row: failure outcome requires failure_detail",
                        ))?;
                        if new_app_tip_str.is_some() {
                            return Err(AuditError::Invariant(
                                "approve attempt row: failure outcome must not carry new_app_tip",
                            ));
                        }
                        GitPushApproveAttemptOutcome::PostPatchFailure { detail }
                    }
                };
                GitPushApproveAttemptState::Resolved {
                    outcome,
                    mint,
                    completed_at: UnixMillis::from_millis(completed_at),
                }
            }
        };

        Ok(GitPushApproveAttemptEntry {
            attempt_id,
            push_request_id,
            operator,
            started_at,
            state,
        })
    };
    Ok(parse())
}

#[cfg(test)]
mod approve_attempt_tests;
#[cfg(test)]
mod reconciliation_tests;
#[cfg(test)]
mod reject_blocker_tests;
#[cfg(test)]
mod request_outcome_tests;
#[cfg(test)]
mod resolution_tests;
#[cfg(test)]
mod test_support;

/// Property spec living next to the production code: it states the
/// state-machine contract over *arbitrary* legal call sequences, where
/// the sibling `approve_attempt_tests` pin individual transitions.
#[cfg(test)]
mod spec {
    use super::test_support::*;
    use super::*;
    use proptest::prelude::*;

    /// Property test: any sequence of legal DAO calls leaves the
    /// attempt in a state that the row parser can round-trip.
    ///
    /// We model "any legal sequence" as one of six scripts. Each script
    /// drives the attempt to a state explicitly, exercising every arrow
    /// of the state machine. The invariant: round-tripping the row
    /// through `approve_attempts_for_push` produces a state value that
    /// equals the one we expect.
    #[derive(Clone, Debug)]
    enum AttemptScript {
        Started,
        StartedToPrePatchFailure,
        Uncertain,
        UncertainToSucceeded,
        UncertainToPrePatchFailure,
        UncertainToPostPatchFailure,
    }

    fn attempt_script_strategy() -> impl Strategy<Value = AttemptScript> {
        prop_oneof![
            Just(AttemptScript::Started),
            Just(AttemptScript::StartedToPrePatchFailure),
            Just(AttemptScript::Uncertain),
            Just(AttemptScript::UncertainToSucceeded),
            Just(AttemptScript::UncertainToPrePatchFailure),
            Just(AttemptScript::UncertainToPostPatchFailure),
        ]
    }

    proptest! {
        #[test]
        fn approve_attempt_state_machine_roundtrips_through_dao(
            script in attempt_script_strategy(),
        ) {
            let log = AuditLog::open_in_memory().unwrap();
            let push_request_id = RequestId::new();
            let _session = open_with_staged_request(&log, push_request_id);
            let attempt_id = ApproveAttemptId::new();
            let started_at = UnixMillis::from_millis(1_700_000_200);
            log.start_approve_attempt(attempt_id, push_request_id, "alice", started_at)
                .unwrap();

            let mint = sample_promote_mint_audit();
            let new_app_tip = git_oid('a');
            let expected_state = match script {
                AttemptScript::Started => GitPushApproveAttemptState::Started,
                AttemptScript::StartedToPrePatchFailure => {
                    log.complete_attempt_pre_patch_failure(
                        attempt_id,
                        "no go",
                        UnixMillis::from_millis(1_700_000_210),
                    )
                    .unwrap();
                    GitPushApproveAttemptState::Resolved {
                        outcome: GitPushApproveAttemptOutcome::PrePatchFailure {
                            detail: "no go".into(),
                        },
                        mint: None,
                        completed_at: UnixMillis::from_millis(1_700_000_210),
                    }
                }
                AttemptScript::Uncertain => {
                    log.mark_attempt_uncertain(attempt_id, mint).unwrap();
                    GitPushApproveAttemptState::Uncertain { mint }
                }
                AttemptScript::UncertainToSucceeded => {
                    log.mark_attempt_uncertain(attempt_id, mint).unwrap();
                    log.complete_attempt_succeeded(
                        attempt_id,
                        &new_app_tip,
                        "alice",
                        "looks good",
                        UnixMillis::from_millis(1_700_000_220),
                    )
                    .unwrap();
                    GitPushApproveAttemptState::Resolved {
                        outcome: GitPushApproveAttemptOutcome::Succeeded {
                            new_app_tip: new_app_tip.clone(),
                        },
                        mint: Some(mint),
                        completed_at: UnixMillis::from_millis(1_700_000_220),
                    }
                }
                AttemptScript::UncertainToPrePatchFailure => {
                    log.mark_attempt_uncertain(attempt_id, mint).unwrap();
                    log.complete_attempt_pre_patch_failure(
                        attempt_id,
                        "aborted",
                        UnixMillis::from_millis(1_700_000_220),
                    )
                    .unwrap();
                    GitPushApproveAttemptState::Resolved {
                        outcome: GitPushApproveAttemptOutcome::PrePatchFailure {
                            detail: "aborted".into(),
                        },
                        mint: Some(mint),
                        completed_at: UnixMillis::from_millis(1_700_000_220),
                    }
                }
                AttemptScript::UncertainToPostPatchFailure => {
                    log.mark_attempt_uncertain(attempt_id, mint).unwrap();
                    log.complete_attempt_post_patch_failure(
                        attempt_id,
                        "transport drop",
                        UnixMillis::from_millis(1_700_000_220),
                    )
                    .unwrap();
                    GitPushApproveAttemptState::Resolved {
                        outcome: GitPushApproveAttemptOutcome::PostPatchFailure {
                            detail: "transport drop".into(),
                        },
                        mint: Some(mint),
                        completed_at: UnixMillis::from_millis(1_700_000_220),
                    }
                }
            };

            let attempts = log.approve_attempts_for_push(push_request_id).unwrap();
            prop_assert_eq!(attempts.len(), 1);
            prop_assert_eq!(&attempts[0].state, &expected_state);
            prop_assert_eq!(attempts[0].attempt_id, attempt_id);
            prop_assert_eq!(attempts[0].started_at, started_at);
        }
    }
}
