//! Read and write the original push, the operator's decision and the attempts to
//! update the branch on GitHub.

use super::*;
use rusqlite::Connection;

/// Translate a refusal from the active-approval trigger into a specific error the
/// reject handler can recognise.
fn classify_resolution_insert(err: rusqlite::Error) -> AuditError {
    if let rusqlite::Error::SqliteFailure(code, _) = &err
        && matches!(code.code, rusqlite::ErrorCode::ConstraintViolation)
        && err
            .to_string()
            .contains(approve_attempt::RESOLUTION_REFUSED_BY_ACTIVE_APPROVE)
    {
        return AuditError::ResolutionRefusedByActiveApprove;
    }
    AuditError::Sqlite(err)
}

/// Build a SQL condition for the attempts that
/// [`AttemptPosition::blocks_resolution`] would select.
fn blocking_positions_sql(
    state_col: &str,
    outcome_col: &str,
    first_param: usize,
) -> (String, Vec<&'static str>) {
    let positions: Vec<_> = AttemptPosition::all()
        .into_iter()
        .filter(|p| p.blocks_resolution())
        .collect();
    position_predicate_sql(&positions, state_col, outcome_col, first_param)
}

/// Build a SQL condition for unfinished attempts to inspect at startup.
fn in_flight_positions_sql(
    state_col: &str,
    outcome_col: &str,
    first_param: usize,
) -> (String, Vec<&'static str>) {
    let positions: Vec<_> = AttemptPosition::all()
        .into_iter()
        .filter(|p| p.is_in_flight())
        .collect();
    position_predicate_sql(&positions, state_col, outcome_col, first_param)
}

/// Read the attempt, its token ledger entry and the push ID in the same transaction
/// that will update the attempt.
fn load_attempt(
    tx: &rusqlite::Transaction<'_>,
    attempt_id: ApproveAttemptId,
) -> Result<(ApproveAttempt, String), AuditError> {
    let entry = tx
        .query_row(
            "SELECT attempt_id, push_request_id, operator, started_at,
                    state, outcome, completed_at,
                    new_app_tip, failure_detail,
                    mint_jti, mint_github_app_id, mint_issued_at, mint_expires_at
               FROM git_push_approve_attempt
              WHERE attempt_id = ?1",
            params![attempt_id.as_uuid().to_string()],
            git_push_approve_attempt_from_row,
        )
        .optional()?;
    let Some(entry) = entry else {
        return Err(AuditError::Invariant("approve attempt does not exist"));
    };
    let entry = entry?;
    let ledger_mint = read_attempt_ledger_mint(tx, attempt_id)?;
    Ok((
        ApproveAttempt {
            state: entry.state,
            ledger_mint,
        },
        entry.push_request_id.as_uuid().to_string(),
    ))
}

/// Write all mutable columns from the state returned by [`approve_attempt::apply`].
fn write_attempt_state(
    tx: &rusqlite::Transaction<'_>,
    attempt_id: ApproveAttemptId,
    state: &GitPushApproveAttemptState,
) -> Result<(), AuditError> {
    let (new_app_tip, failure_detail) = match state {
        GitPushApproveAttemptState::Started | GitPushApproveAttemptState::Uncertain { .. } => {
            (None, None)
        }
        GitPushApproveAttemptState::Resolved { outcome, .. } => match outcome {
            GitPushApproveAttemptOutcome::Succeeded { new_app_tip } => {
                (Some(new_app_tip.as_str().to_string()), None)
            }
            GitPushApproveAttemptOutcome::PrePatchFailure { detail }
            | GitPushApproveAttemptOutcome::PostPatchFailure { detail } => {
                (None, Some(detail.clone()))
            }
        },
    };
    let completed_at = match state {
        GitPushApproveAttemptState::Resolved { completed_at, .. } => Some(completed_at.as_millis()),
        _ => None,
    };
    let mint = match state {
        GitPushApproveAttemptState::Started => None,
        GitPushApproveAttemptState::Uncertain { mint } => Some(*mint),
        GitPushApproveAttemptState::Resolved { mint, .. } => *mint,
    };
    let github_app_id = match mint {
        None => None,
        Some(mint) => Some(i64::try_from(mint.github_app_id).map_err(|_| {
            AuditError::Invariant("approve attempt mint github_app_id exceeds SQLite integer")
        })?),
    };
    tx.execute(
        "UPDATE git_push_approve_attempt
            SET state = ?2,
                outcome = ?3,
                completed_at = ?4,
                new_app_tip = ?5,
                failure_detail = ?6,
                mint_jti = ?7,
                mint_github_app_id = ?8,
                mint_issued_at = ?9,
                mint_expires_at = ?10
          WHERE attempt_id = ?1",
        params![
            attempt_id.as_uuid().to_string(),
            state.name().as_wire(),
            state.outcome_name().map(|o| o.as_wire()),
            completed_at,
            new_app_tip,
            failure_detail,
            mint.map(|m| m.jti.as_uuid().to_string()),
            github_app_id,
            mint.map(|m| m.issued_at.as_millis()),
            mint.map(|m| m.expires_at.as_millis()),
        ],
    )?;
    Ok(())
}

/// Return the token recorded in the ledger for this attempt, if any.
fn read_attempt_ledger_mint(
    conn: &rusqlite::Connection,
    attempt_id: ApproveAttemptId,
) -> Result<Option<PromoteMintAudit>, AuditError> {
    let row = conn
        .query_row(
            "SELECT mint_jti, mint_github_app_id, mint_issued_at, mint_expires_at
               FROM git_push_approve_attempt_mint
              WHERE attempt_id = ?1",
            params![attempt_id.as_uuid().to_string()],
            |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, i64>(1)?,
                    row.get::<_, i64>(2)?,
                    row.get::<_, i64>(3)?,
                ))
            },
        )
        .optional()?;
    let Some((jti_str, app_id, issued_at, expires_at)) = row else {
        return Ok(None);
    };
    let jti = uuid::Uuid::parse_str(&jti_str)
        .map(Jti::from_uuid)
        .map_err(|_| AuditError::Invariant("attempt mint ledger: jti is not a uuid"))?;
    let github_app_id = u64::try_from(app_id)
        .map_err(|_| AuditError::Invariant("attempt mint ledger: github_app_id is negative"))?;
    Ok(Some(PromoteMintAudit {
        jti,
        github_app_id,
        issued_at: UnixMillis::from_millis(issued_at),
        expires_at: UnixMillis::from_millis(expires_at),
    }))
}

/// Check the step and save the new state of the attempt in one transaction. Use
/// [`AuditLog::record_attempt_mint`] for changes to the token ledger.
fn transition_attempt(
    tx: &rusqlite::Transaction<'_>,
    attempt_id: ApproveAttemptId,
    transition: &ApproveAttemptTransition,
) -> Result<GitPushApproveAttemptState, AuditError> {
    let (current, _) = load_attempt(tx, attempt_id)?;
    let next = approve_attempt::apply(&current, transition)?;
    // A ledger entry has its own timestamp. This writer only updates the attempt,
    // so accepting a ledger change here would lose it.
    if next.ledger_mint != current.ledger_mint {
        return Err(AuditError::Invariant(
            "approve attempt: ledger writes must go through record_attempt_mint",
        ));
    }
    write_attempt_state(tx, attempt_id, &next.state)?;
    Ok(next.state)
}

/// Store the parsed request after the caller checks the session.
fn insert_git_push_request_row(
    conn: &Connection,
    r: &GitPushRequestRecord,
) -> Result<(), AuditError> {
    conn.execute(
        "INSERT INTO git_push_request (
             push_request_id,
             session_id,
             received_at,
             repo,
             branch,
             expected_remote_head,
             new_head,
             correlation_id
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
        params![
            r.push_request_id.as_uuid().to_string(),
            r.session_id.as_uuid().to_string(),
            r.received_at.as_millis(),
            r.repo.to_string(),
            r.branch.as_str(),
            r.expected_remote_head.as_ref().map(GitObjectId::as_str),
            r.new_head.as_str(),
            r.correlation_id.as_ref().map(CorrelationId::as_str),
        ],
    )?;
    Ok(())
}

/// Check the message and GitHub status before writing the staging result.
fn insert_git_push_outcome_row(
    conn: &Connection,
    r: &GitPushOutcomeRecord<'_>,
) -> Result<(), AuditError> {
    if r.message.is_empty() {
        return Err(AuditError::Invariant(
            "git push outcome message must not be empty",
        ));
    }
    if let Some(status) = r.github_status
        && !(100..=599).contains(&status)
    {
        return Err(AuditError::Invariant(
            "git push outcome GitHub status must be 100..599",
        ));
    }
    conn.execute(
        "INSERT INTO git_push_outcome (
             push_request_id,
             completed_at,
             result,
             github_status,
             message
         ) VALUES (?1, ?2, ?3, ?4, ?5)",
        params![
            r.push_request_id.as_uuid().to_string(),
            r.completed_at.as_millis(),
            r.result.as_str(),
            r.github_status.map(i64::from),
            r.message,
        ],
    )?;
    Ok(())
}

/// Record a VM's push request and how staging ended. If an I/O error leaves the
/// staging result unknown, [`abandon`](crate::RecordedRequest::abandon) the request
/// for investigation at startup. The broker records later attempts to approve the
/// push separately.
pub struct GitPushAuditTable;

impl crate::effect_table::sealed::Sealed for GitPushAuditTable {}
impl crate::effect_table::AbandonableEffect for GitPushAuditTable {}
impl crate::effect_table::EffectAuditTable for GitPushAuditTable {
    // `GitPushRequestRecord` owns its fields, so the request row carries no
    // borrow; only the outcome row borrows (`message: &'a str`).
    type RequestRow<'a> = GitPushRequestRecord;
    type OutcomeRow<'a> = GitPushOutcomeRecord<'a>;
    type Key = RequestId;
    const REQUEST_TABLE: &'static str = "git_push_request";
    const OUTCOME_TABLE: &'static str = "git_push_outcome";
    const LABEL: &'static str = "Git push";

    fn insert_request(conn: &Connection, row: &Self::RequestRow<'_>) -> Result<(), AuditError> {
        insert_git_push_request_row(conn, row)
    }
    fn insert_outcome(conn: &Connection, row: &Self::OutcomeRow<'_>) -> Result<(), AuditError> {
        insert_git_push_outcome_row(conn, row)
    }
    fn session_id(row: &Self::RequestRow<'_>) -> SessionId {
        row.session_id
    }
    fn request_key(row: &Self::RequestRow<'_>) -> RequestId {
        row.push_request_id
    }
    fn outcome_key(row: &Self::OutcomeRow<'_>) -> RequestId {
        row.push_request_id
    }
}

impl AuditLog {
    /// Record a VM's push request in an open session before issuing a credential,
    /// fetching from a remote or pushing.
    pub fn record_git_push_request(&self, r: &GitPushRequestRecord) -> Result<(), AuditError> {
        self.with_conn_mut(|c| {
            let tx = c.transaction()?;
            crate::validation::check_session_open(&tx, r.session_id)?;
            insert_git_push_request_row(&tx, r)?;
            tx.commit()?;
            Ok(())
        })
    }

    /// Record the result of staging, even if the originating session has since
    /// closed. Use [`Self::start_approve_attempt`] for an operator's later attempt
    /// to update the branch.
    pub fn record_git_push_outcome(&self, r: &GitPushOutcomeRecord<'_>) -> Result<(), AuditError> {
        self.with_conn_mut(|c| insert_git_push_outcome_row(c, r))
    }

    /// Record the operator's decision on a staged push. Supply a nonempty operator
    /// name and reason. The log accepts only one decision per push and refuses a
    /// decision while an approval is in progress or needs reconciliation.
    ///
    /// To record a successful approval and its decision together, use
    /// [`Self::complete_attempt_succeeded`].
    pub fn record_git_push_resolution(
        &self,
        r: &GitPushResolutionRecord<'_>,
    ) -> Result<(), AuditError> {
        if r.operator.is_empty() {
            return Err(AuditError::Invariant(
                "git push resolution operator must not be empty",
            ));
        }
        if r.reason.is_empty() {
            return Err(AuditError::Invariant(
                "git push resolution reason must not be empty",
            ));
        }

        let (mint_jti, mint_github_app_id, mint_issued_at, mint_expires_at) = match r.decision {
            GitPushResolution::Rejected => (None, None, None, None),
            GitPushResolution::Approved(audit) => {
                let github_app_id = i64::try_from(audit.github_app_id).map_err(|_| {
                    AuditError::Invariant(
                        "git push resolution mint github_app_id exceeds SQLite integer",
                    )
                })?;
                (
                    Some(audit.jti.as_uuid().to_string()),
                    Some(github_app_id),
                    Some(audit.issued_at.as_millis()),
                    Some(audit.expires_at.as_millis()),
                )
            }
        };

        self.with_conn_mut(|c| {
            c.execute(
                "INSERT INTO git_push_resolution (
                     push_request_id,
                     decided_at,
                     decision,
                     operator,
                     reason,
                     mint_jti,
                     mint_github_app_id,
                     mint_issued_at,
                     mint_expires_at
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
                params![
                    r.push_request_id.as_uuid().to_string(),
                    r.decided_at.as_millis(),
                    r.decision.kind_str(),
                    r.operator,
                    r.reason,
                    mint_jti,
                    mint_github_app_id,
                    mint_issued_at,
                    mint_expires_at,
                ],
            )
            .map_err(classify_resolution_insert)?;
            Ok(())
        })
    }

    /// Look up a push by request ID, including its staging result and any operator
    /// decision. Returns `None` if there is no such request.
    pub fn get_git_push(
        &self,
        push_request_id: RequestId,
    ) -> Result<Option<GitPushAuditEntry>, AuditError> {
        self.with_conn(|c| {
            let mut stmt = c.prepare(&format!(
                "{GIT_PUSH_AUDIT_ENTRY_SELECT_SQL} WHERE r.push_request_id = ?1"
            ))?;
            let row = stmt
                .query_row(
                    params![push_request_id.as_uuid().to_string()],
                    git_push_audit_entry_from_row,
                )
                .optional()?;
            row.transpose()
        })
    }

    /// List all push requests for this session in arrival order. This includes
    /// requests that failed validation, were denied or have no result yet.
    pub fn list_git_pushes_for_session(
        &self,
        id: SessionId,
    ) -> Result<Vec<GitPushAuditEntry>, AuditError> {
        self.with_conn(|c| {
            let mut stmt = c.prepare(&format!(
                "{GIT_PUSH_AUDIT_ENTRY_SELECT_SQL}
                 WHERE r.session_id = ?1
                 ORDER BY r.received_at ASC, r.rowid ASC"
            ))?;
            let rows = stmt
                .query_map(
                    params![id.as_uuid().to_string()],
                    git_push_audit_entry_from_row,
                )?
                .collect::<Result<Vec<_>, _>>()?;
            rows.into_iter().collect::<Result<Vec<_>, _>>()
        })
    }

    /// Start an approval for a staged push. Supply a fresh attempt ID and a
    /// nonempty operator name. The broker refuses if the push already has a
    /// decision, another approval is running or the result of a previous update is
    /// still unknown.
    pub fn start_approve_attempt(
        &self,
        attempt_id: ApproveAttemptId,
        push_request_id: RequestId,
        operator: &str,
        started_at: UnixMillis,
    ) -> Result<(), AuditError> {
        if operator.is_empty() {
            return Err(AuditError::Invariant(
                "approve attempt operator must not be empty",
            ));
        }
        self.with_conn_mut(|c| {
            let tx = c.transaction()?;
            let staged: Option<i64> = tx
                .query_row(
                    "SELECT 1 FROM git_push_outcome
                     WHERE push_request_id = ?1 AND result = 'staged'",
                    params![push_request_id.as_uuid().to_string()],
                    |row| row.get(0),
                )
                .optional()?;
            if staged.is_none() {
                return Err(AuditError::Invariant(
                    "approve attempt requires staged outcome",
                ));
            }
            // Check here because waiting for the final decision to fail could let
            // us change a branch after an operator rejected the push.
            let resolution: Option<i64> = tx
                .query_row(
                    "SELECT 1 FROM git_push_resolution
                     WHERE push_request_id = ?1",
                    params![push_request_id.as_uuid().to_string()],
                    |row| row.get(0),
                )
                .optional()?;
            if resolution.is_some() {
                return Err(AuditError::Invariant(
                    "approve attempt refused: push already has a resolution",
                ));
            }
            // Avoid racing an active PATCH or repeating an update GitHub may have
            // applied. Ignore attempts superseded by reconciliation so the operator
            // can retry after confirming that GitHub left the branch unchanged.
            let (blocking_clause, blocking_params) =
                blocking_positions_sql("a.state", "a.outcome", 2);
            let blocker: Option<i64> = tx
                .query_row(
                    &format!(
                        "SELECT 1 FROM git_push_approve_attempt a
                          WHERE a.push_request_id = ?1
                            AND {blocking_clause}
                            AND NOT EXISTS (
                                SELECT 1 FROM git_push_approve_attempt b
                                WHERE b.supersedes_attempt_id = a.attempt_id
                            )
                          LIMIT 1"
                    ),
                    rusqlite::params_from_iter(
                        std::iter::once(push_request_id.as_uuid().to_string())
                            .chain(blocking_params.into_iter().map(str::to_string)),
                    ),
                    |row| row.get(0),
                )
                .optional()?;
            if blocker.is_some() {
                return Err(AuditError::Invariant(
                    "approve attempt refused: prior attempt is in-flight or quarantined",
                ));
            }

            tx.execute(
                "INSERT INTO git_push_approve_attempt (
                     attempt_id, push_request_id, operator, started_at,
                     state, outcome, completed_at, new_app_tip, failure_detail,
                     mint_jti, mint_github_app_id, mint_issued_at, mint_expires_at
                 ) VALUES (?1, ?2, ?3, ?4, ?5,
                           NULL, NULL, NULL, NULL,
                           NULL, NULL, NULL, NULL)",
                params![
                    attempt_id.as_uuid().to_string(),
                    push_request_id.as_uuid().to_string(),
                    operator,
                    started_at.as_millis(),
                    ApproveAttemptStateName::Started.as_wire(),
                ],
            )?;
            tx.commit()?;
            Ok(())
        })
    }

    /// Record which installation token GitHub issued for this attempt. Call this
    /// immediately after receiving it, before preparing or uploading Git objects.
    /// If the broker crashes during that work, startup recovery can still identify
    /// the token.
    ///
    /// An attempt must be in `Started` and can record only one token.
    pub fn record_attempt_mint(
        &self,
        attempt_id: ApproveAttemptId,
        mint: PromoteMintAudit,
        recorded_at: UnixMillis,
    ) -> Result<(), AuditError> {
        let github_app_id = i64::try_from(mint.github_app_id).map_err(|_| {
            AuditError::Invariant("approve attempt mint github_app_id exceeds SQLite integer")
        })?;
        self.with_conn_mut(|c| {
            let tx = c.transaction()?;
            // The machine owns the legality question — "only a `started`
            // attempt that has not already minted may record one" — and
            // the ledger row's own INSERT is written here because it is
            // append-only and carries a `recorded_at` the machine has no
            // use for.
            let (current, _) = load_attempt(&tx, attempt_id)?;
            approve_attempt::apply(&current, &ApproveAttemptTransition::RecordMint { mint })?;
            tx.execute(
                "INSERT INTO git_push_approve_attempt_mint (
                     attempt_id, mint_jti, mint_github_app_id,
                     mint_issued_at, mint_expires_at, recorded_at
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                params![
                    attempt_id.as_uuid().to_string(),
                    mint.jti.as_uuid().to_string(),
                    github_app_id,
                    mint.issued_at.as_millis(),
                    mint.expires_at.as_millis(),
                    recorded_at.as_millis(),
                ],
            )?;
            tx.commit()?;
            Ok(())
        })
    }

    /// Look up the token saved by [`Self::record_attempt_mint`]. This can identify
    /// the credential used by an interrupted attempt even while its state is
    /// `Started`.
    pub fn attempt_recorded_mint(
        &self,
        attempt_id: ApproveAttemptId,
    ) -> Result<Option<PromoteMintAudit>, AuditError> {
        self.with_conn(|c| read_attempt_ledger_mint(c, attempt_id))
    }

    /// Mark a `Started` attempt as `Uncertain` immediately before sending the
    /// branch update to GitHub. Pass the returned [`UncertainAttempt`] to the code
    /// that sends the PATCH. Once this succeeds, the broker must refuse rejection
    /// until the result is known.
    pub fn mark_attempt_uncertain(
        &self,
        attempt_id: ApproveAttemptId,
        mint: PromoteMintAudit,
    ) -> Result<UncertainAttempt, AuditError> {
        self.with_conn_mut(|c| {
            let tx = c.transaction()?;
            transition_attempt(
                &tx,
                attempt_id,
                &ApproveAttemptTransition::MarkUncertain { mint },
            )?;
            tx.commit()?;
            Ok(UncertainAttempt { attempt_id })
        })
    }

    /// Record that GitHub confirmed the branch update. This finishes an `Uncertain`
    /// attempt and approves the push in one transaction. Both records identify the
    /// token used for the update.
    pub fn complete_attempt_succeeded(
        &self,
        attempt_id: ApproveAttemptId,
        new_app_tip: &GitObjectId,
        operator: &str,
        reason: &str,
        completed_at: UnixMillis,
    ) -> Result<(), AuditError> {
        if operator.is_empty() {
            return Err(AuditError::Invariant(
                "approve resolution operator must not be empty",
            ));
        }
        if reason.is_empty() {
            return Err(AuditError::Invariant(
                "approve resolution reason must not be empty",
            ));
        }

        self.with_conn_mut(|c| {
            let tx = c.transaction()?;
            // Read, decide, and write inside one transaction so the
            // resolution row is derived from the same mint context the
            // attempt records.
            let (current, push_request_id) = load_attempt(&tx, attempt_id)?;
            let resolved = approve_attempt::apply(
                &current,
                &ApproveAttemptTransition::ResolveSucceeded {
                    new_app_tip: new_app_tip.clone(),
                    completed_at,
                },
            )?
            .state;
            write_attempt_state(&tx, attempt_id, &resolved)?;

            // `apply` carries the `Uncertain` row's mint onto the
            // resolved state, so the resolution row and the attempt row
            // cannot name different credentials.
            let GitPushApproveAttemptState::Resolved {
                mint: Some(mint), ..
            } = &resolved
            else {
                return Err(AuditError::Invariant(
                    "approve attempt 'uncertain' row is missing mint context",
                ));
            };
            let github_app_id = i64::try_from(mint.github_app_id).map_err(|_| {
                AuditError::Invariant("approve attempt mint github_app_id exceeds SQLite integer")
            })?;

            tx.execute(
                "INSERT INTO git_push_resolution (
                     push_request_id, decided_at, decision, operator, reason,
                     mint_jti, mint_github_app_id, mint_issued_at, mint_expires_at
                 ) VALUES (?1, ?2, 'approved', ?3, ?4, ?5, ?6, ?7, ?8)",
                params![
                    push_request_id,
                    completed_at.as_millis(),
                    operator,
                    reason,
                    mint.jti.as_uuid().to_string(),
                    github_app_id,
                    mint.issued_at.as_millis(),
                    mint.expires_at.as_millis(),
                ],
            )?;

            tx.commit()?;
            Ok(())
        })
    }

    /// Record a failure before sending the branch update to GitHub. The attempt
    /// must be `Started` or `Uncertain`. The result keeps the token details already
    /// recorded on the attempt or in the ledger.
    ///
    /// If a token was issued but the ledger write failed, use
    /// [`Self::complete_attempt_pre_patch_failure_capturing_mint`].
    pub fn complete_attempt_pre_patch_failure(
        &self,
        attempt_id: ApproveAttemptId,
        detail: &str,
        completed_at: UnixMillis,
    ) -> Result<(), AuditError> {
        self.resolve_attempt_failure(
            attempt_id,
            detail,
            ApproveAttemptTransition::ResolvePrePatchFailure {
                detail: detail.to_string(),
                completed_at,
            },
        )
    }

    /// Finish a `Started` attempt that failed after issuing a token but before
    /// updating GitHub. Supply the token details when the ledger may be missing
    /// them. If the token is already in the ledger, the supplied details must
    /// match.
    ///
    /// For an `Uncertain` attempt use [`Self::complete_attempt_pre_patch_failure`]
    /// if the PATCH was never sent.
    pub fn complete_attempt_pre_patch_failure_capturing_mint(
        &self,
        attempt_id: ApproveAttemptId,
        mint: PromoteMintAudit,
        detail: &str,
        completed_at: UnixMillis,
    ) -> Result<(), AuditError> {
        self.resolve_attempt_failure(
            attempt_id,
            detail,
            ApproveAttemptTransition::CapturePrePatchFailure {
                detail: detail.to_string(),
                mint,
                completed_at,
            },
        )
    }

    /// Finish an `Uncertain` attempt when the broker sent the branch update but
    /// cannot tell whether GitHub applied it. The push needs operator review before
    /// it can be rejected or retried.
    pub fn complete_attempt_post_patch_failure(
        &self,
        attempt_id: ApproveAttemptId,
        detail: &str,
        completed_at: UnixMillis,
    ) -> Result<(), AuditError> {
        self.resolve_attempt_failure(
            attempt_id,
            detail,
            ApproveAttemptTransition::ResolvePostPatchFailure {
                detail: detail.to_string(),
                completed_at,
            },
        )
    }

    /// Record that an `Uncertain` attempt was still open at startup. This tells the
    /// operator that the previous broker is no longer working on it, so manual
    /// reconciliation can proceed. Repeated calls preserve the first observation
    /// time.
    pub fn mark_attempt_boot_observed(
        &self,
        attempt_id: ApproveAttemptId,
        observed_at: UnixMillis,
    ) -> Result<(), AuditError> {
        self.with_conn_mut(|c| {
            c.execute(
                "INSERT OR IGNORE INTO git_push_approve_attempt_boot_observed
                     (attempt_id, observed_at)
                 VALUES (?1, ?2)",
                params![attempt_id.as_uuid().to_string(), observed_at.as_millis()],
            )?;
            Ok(())
        })
    }

    /// Record that an operator checked GitHub and confirmed the update took effect.
    /// Supply a new attempt ID and the ID identified by
    /// [`Self::classify_reconciliation_target`].
    ///
    /// The new attempt supersedes the earlier one and approves the push in the same
    /// transaction. Both records identify the original token. The call fails if the
    /// earlier attempt is ineligible or has already been superseded.
    pub fn record_reconciliation_attempt_applied(
        &self,
        attempt_id: ApproveAttemptId,
        supersedes: ApproveAttemptId,
        new_app_tip: &GitObjectId,
        operator: &str,
        reason: &str,
        completed_at: UnixMillis,
    ) -> Result<(), AuditError> {
        if operator.is_empty() {
            return Err(AuditError::Invariant(
                "reconciliation attempt operator must not be empty",
            ));
        }
        if reason.is_empty() {
            return Err(AuditError::Invariant(
                "reconciliation attempt reason must not be empty",
            ));
        }

        self.with_conn_mut(|c| {
            let tx = c.transaction()?;
            let predecessor = load_reconciliation_predecessor(&tx, supersedes)?;
            let mint = predecessor.require_mint()?;

            tx.execute(
                "INSERT INTO git_push_approve_attempt (
                     attempt_id, push_request_id, operator, started_at,
                     state, outcome, completed_at, new_app_tip, failure_detail,
                     mint_jti, mint_github_app_id, mint_issued_at, mint_expires_at,
                     supersedes_attempt_id
                 ) VALUES (?1, ?2, ?3, ?4, ?11, ?12, ?4,
                           ?5, NULL,
                           ?6, ?7, ?8, ?9,
                           ?10)",
                params![
                    attempt_id.as_uuid().to_string(),
                    predecessor.push_request_id,
                    operator,
                    completed_at.as_millis(),
                    new_app_tip.as_str(),
                    mint.jti,
                    mint.github_app_id,
                    mint.issued_at,
                    mint.expires_at,
                    supersedes.as_uuid().to_string(),
                    ApproveAttemptStateName::Resolved.as_wire(),
                    ApproveAttemptOutcomeName::Succeeded.as_wire(),
                ],
            )?;

            tx.execute(
                "INSERT INTO git_push_resolution (
                     push_request_id, decided_at, decision, operator, reason,
                     mint_jti, mint_github_app_id, mint_issued_at, mint_expires_at
                 ) VALUES (?1, ?2, 'approved', ?3, ?4, ?5, ?6, ?7, ?8)",
                params![
                    predecessor.push_request_id,
                    completed_at.as_millis(),
                    operator,
                    reason,
                    mint.jti,
                    mint.github_app_id,
                    mint.issued_at,
                    mint.expires_at,
                ],
            )?;

            tx.commit()?;
            Ok(())
        })
    }

    /// Record that an operator checked GitHub and confirmed the update had no
    /// effect. A new attempt supersedes the earlier one and retains its token
    /// details. The staged push remains undecided, so the operator can retry or
    /// reject it.
    ///
    /// Use [`Self::classify_reconciliation_target`] to find the attempt to
    /// supersede.
    pub fn record_reconciliation_attempt_not_applied(
        &self,
        attempt_id: ApproveAttemptId,
        supersedes: ApproveAttemptId,
        operator: &str,
        detail: &str,
        completed_at: UnixMillis,
    ) -> Result<(), AuditError> {
        if operator.is_empty() {
            return Err(AuditError::Invariant(
                "reconciliation attempt operator must not be empty",
            ));
        }
        if detail.is_empty() {
            return Err(AuditError::Invariant(
                "reconciliation attempt failure detail must not be empty",
            ));
        }

        self.with_conn_mut(|c| {
            let tx = c.transaction()?;
            let predecessor = load_reconciliation_predecessor(&tx, supersedes)?;
            let mint = predecessor.require_mint()?;

            tx.execute(
                "INSERT INTO git_push_approve_attempt (
                     attempt_id, push_request_id, operator, started_at,
                     state, outcome, completed_at, new_app_tip, failure_detail,
                     mint_jti, mint_github_app_id, mint_issued_at, mint_expires_at,
                     supersedes_attempt_id
                 ) VALUES (?1, ?2, ?3, ?4, ?11, ?12, ?4,
                           NULL, ?5,
                           ?6, ?7, ?8, ?9,
                           ?10)",
                params![
                    attempt_id.as_uuid().to_string(),
                    predecessor.push_request_id,
                    operator,
                    completed_at.as_millis(),
                    detail,
                    mint.jti,
                    mint.github_app_id,
                    mint.issued_at,
                    mint.expires_at,
                    supersedes.as_uuid().to_string(),
                    ApproveAttemptStateName::Resolved.as_wire(),
                    ApproveAttemptOutcomeName::PrePatchFailure.as_wire(),
                ],
            )?;

            tx.commit()?;
            Ok(())
        })
    }

    /// Require an explanation of the failure and record it with the new state.
    fn resolve_attempt_failure(
        &self,
        attempt_id: ApproveAttemptId,
        detail: &str,
        transition: ApproveAttemptTransition,
    ) -> Result<(), AuditError> {
        if detail.is_empty() {
            return Err(AuditError::Invariant(
                "approve attempt failure detail must not be empty",
            ));
        }
        // SQLite CHECK forbids `failure_detail = ''` but a caller-supplied
        // string with whitespace-only content would pass; we keep the
        // strict empty-string check at the DAO boundary as a thin
        // sanity net. The `not empty` guard is intentionally tight; the
        // schema allows any non-empty string.

        self.with_conn_mut(|c| {
            let tx = c.transaction()?;
            transition_attempt(&tx, attempt_id, &transition)?;
            tx.commit()?;
            Ok(())
        })
    }

    /// List every attempt to approve this push, oldest first. Ties are ordered by
    /// attempt ID. This includes attempts superseded by reconciliation.
    pub fn approve_attempts_for_push(
        &self,
        push_request_id: RequestId,
    ) -> Result<Vec<GitPushApproveAttemptEntry>, AuditError> {
        self.with_conn(|c| {
            let mut stmt = c.prepare(
                "SELECT attempt_id, push_request_id, operator, started_at,
                        state, outcome, completed_at,
                        new_app_tip, failure_detail,
                        mint_jti, mint_github_app_id, mint_issued_at, mint_expires_at
                   FROM git_push_approve_attempt
                  WHERE push_request_id = ?1
                  ORDER BY started_at ASC, attempt_id ASC",
            )?;
            let rows = stmt
                .query_map(
                    params![push_request_id.as_uuid().to_string()],
                    git_push_approve_attempt_from_row,
                )?
                .collect::<Result<Vec<_>, _>>()?;
            rows.into_iter().collect::<Result<Vec<_>, _>>()
        })
    }

    /// Find the oldest approval that prevents rejection, ignoring attempts
    /// superseded by reconciliation. Returns `None` if no approval blocks
    /// rejection.
    pub fn reject_blocker_for_push(
        &self,
        push_request_id: RequestId,
    ) -> Result<Option<RejectBlocker>, AuditError> {
        let attempts = self.approve_attempts_for_push(push_request_id)?;
        let superseded_ids = self.superseded_attempt_ids_for_push(push_request_id)?;
        Ok(attempts.into_iter().find_map(|attempt| {
            if superseded_ids.contains(&attempt.attempt_id) {
                return None;
            }
            let attempt_id = attempt.attempt_id;
            attempt
                .state
                .position()
                .reject_blocker()
                .map(|kind| match kind {
                    RejectBlockerKind::AttemptInFlight => {
                        RejectBlocker::AttemptInFlight { attempt_id }
                    }
                    RejectBlockerKind::AlreadyApproved => {
                        RejectBlocker::AlreadyApproved { attempt_id }
                    }
                    RejectBlockerKind::PostPatchUncertain => {
                        RejectBlocker::PostPatchUncertain { attempt_id }
                    }
                })
        }))
    }

    /// Find the attempts for this push that an operator has already reconciled.
    fn superseded_attempt_ids_for_push(
        &self,
        push_request_id: RequestId,
    ) -> Result<std::collections::HashSet<ApproveAttemptId>, AuditError> {
        self.with_conn(|c| {
            let mut stmt = c.prepare(
                "SELECT supersedes_attempt_id
                   FROM git_push_approve_attempt
                  WHERE push_request_id = ?1
                    AND supersedes_attempt_id IS NOT NULL",
            )?;
            let mut out = std::collections::HashSet::new();
            let mut rows = stmt.query(params![push_request_id.as_uuid().to_string()])?;
            while let Some(row) = rows.next()? {
                let raw: String = row.get(0)?;
                let id = uuid::Uuid::parse_str(&raw)
                    .map(ApproveAttemptId::from_uuid)
                    .map_err(|_| {
                        AuditError::Invariant("approve attempt row: supersedes id is not a uuid")
                    })?;
                out.insert(id);
            }
            Ok(out)
        })
    }

    /// Find the oldest attempt an operator can reconcile, skipping attempts that
    /// have already been superseded. If none qualifies, explain whether an approval
    /// may still be running, no one tried to approve the push or every relevant
    /// outcome is known.
    pub fn classify_reconciliation_target(
        &self,
        push_request_id: RequestId,
    ) -> Result<ReconciliationTarget, AuditError> {
        let attempts = self.approve_attempts_for_push(push_request_id)?;
        if attempts.is_empty() {
            return Ok(ReconciliationTarget::NoAttempts);
        }
        let superseded = self.superseded_attempt_ids_for_push(push_request_id)?;
        let boot_observed = self.boot_observed_attempt_ids_for_push(push_request_id)?;

        // First non-superseded eligible attempt wins (started_at ASC).
        let mut in_flight = false;
        let mut eligible: Option<ApproveAttemptId> = None;

        for attempt in attempts {
            if superseded.contains(&attempt.attempt_id) {
                continue;
            }
            let position = attempt.state.position();
            // An `Uncertain` predecessor is only reconcilable once boot
            // reconcile has marked it — proof the worker that wrote it is
            // gone. That is a fact about the *row*, not about its
            // position, so it stays here rather than in the predicate.
            let awaiting_boot_marker = position.state == ApproveAttemptStateName::Uncertain
                && !boot_observed.contains(&attempt.attempt_id);
            if position.is_reconcilable() && !awaiting_boot_marker {
                if eligible.is_none() {
                    eligible = Some(attempt.attempt_id);
                }
            } else if position.is_in_flight() {
                in_flight = true;
            }
        }

        if let Some(attempt_id) = eligible {
            return Ok(ReconciliationTarget::Eligible { attempt_id });
        }
        if in_flight {
            return Ok(ReconciliationTarget::AttemptInFlight);
        }
        Ok(ReconciliationTarget::NothingToReconcile)
    }

    /// Find attempts for this push that the broker observed at startup.
    fn boot_observed_attempt_ids_for_push(
        &self,
        push_request_id: RequestId,
    ) -> Result<std::collections::HashSet<ApproveAttemptId>, AuditError> {
        self.with_conn(|c| {
            let mut stmt = c.prepare(
                "SELECT bo.attempt_id
                   FROM git_push_approve_attempt_boot_observed bo
                   JOIN git_push_approve_attempt a
                     ON a.attempt_id = bo.attempt_id
                  WHERE a.push_request_id = ?1",
            )?;
            let mut out = std::collections::HashSet::new();
            let mut rows = stmt.query(params![push_request_id.as_uuid().to_string()])?;
            while let Some(row) = rows.next()? {
                let raw: String = row.get(0)?;
                let id = uuid::Uuid::parse_str(&raw)
                    .map(ApproveAttemptId::from_uuid)
                    .map_err(|_| {
                        AuditError::Invariant("boot-observed row: attempt_id is not a uuid")
                    })?;
                out.insert(id);
            }
            Ok(out)
        })
    }

    /// List unfinished approvals for startup recovery, oldest first, breaking ties
    /// by attempt ID. Skip attempts that an operator has already reconciled.
    ///
    /// A `Started` attempt stopped before sending the update. For an `Uncertain`
    /// attempt, record that it survived a restart with
    /// [`Self::mark_attempt_boot_observed`] so an operator can investigate.
    pub fn list_blocking_approve_attempts(
        &self,
    ) -> Result<Vec<GitPushApproveAttemptEntry>, AuditError> {
        let (in_flight_clause, in_flight_params) =
            in_flight_positions_sql("a.state", "a.outcome", 1);
        self.with_conn(|c| {
            let mut stmt = c.prepare(&format!(
                "SELECT a.attempt_id, a.push_request_id, a.operator, a.started_at,
                        a.state, a.outcome, a.completed_at,
                        a.new_app_tip, a.failure_detail,
                        a.mint_jti, a.mint_github_app_id, a.mint_issued_at, a.mint_expires_at
                   FROM git_push_approve_attempt a
                  WHERE {in_flight_clause}
                    AND NOT EXISTS (
                        SELECT 1 FROM git_push_approve_attempt b
                        WHERE b.supersedes_attempt_id = a.attempt_id
                    )
                  ORDER BY a.started_at ASC, a.attempt_id ASC"
            ))?;
            let rows = stmt
                .query_map(
                    rusqlite::params_from_iter(in_flight_params.iter()),
                    git_push_approve_attempt_from_row,
                )?
                .collect::<Result<Vec<_>, _>>()?;
            rows.into_iter().collect::<Result<Vec<_>, _>>()
        })
    }
}
