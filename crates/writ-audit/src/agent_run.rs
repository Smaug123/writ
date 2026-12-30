//! Record how a VM's workspace should be prepared, which agent runs the session
//! requested and how they finished.

use rusqlite::{Connection, OptionalExtension, Row, params};

use super::session::SqlAgentKind;
use super::validation::{
    bool_to_sql_i64, labeled_invariant, path_to_sql_text, u64_to_sql_i64,
    validate_agent_run_stream_path_text, validate_stream_summary,
};
use super::{AuditError, AuditLog};
use std::collections::HashMap;
use std::num::NonZeroUsize;
use writ_agent_run::{
    AgentPromptSummary, AgentRunId, AgentRunOutcome, AgentRunStreamSummary, AgentRunTerminalStatus,
    CorrelationId, RunPurpose,
};
use writ_core::core::{AgentKind, SessionId, SessionRecord, Sha256Hex, UnixMillis};

// Two requests can share a millisecond. Single-session and batch queries may use
// different SQLite plans, so they need the same tie-breaker. The UUID chooses a
// consistent winner without implying which request arrived first.
const LATEST_RUN_ORDER: &str = "requested_at DESC, run_id DESC";

// Keep each IN clause below SQLite's parameter limit, even on older builds with a
// limit of 999.
const SESSION_LOOKUP_CHUNK: usize = 256;

/// The audit details available for one VM in a list of sessions.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct SessionRunSummary {
    /// `None` if the daemon knows the VM but the log has no session for it.
    pub session: Option<SessionRecord>,
    /// `None` if no run has been requested for the session.
    pub latest_run_id: Option<AgentRunId>,
}

/// How the caller asked the broker to prepare the workspace when the session
/// started. The record describes the plan, which may still be in progress.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AgentVmWorkspaceBootstrapAuditRecord {
    pub session_id: SessionId,
    pub requested_at: UnixMillis,
    pub repo: String,
    /// Where to put the repository in the VM.
    pub destination: String,
    pub branch: String,
    /// How much to prepare up front. Accepted values are `none`, `sources` and
    /// `devshell`.
    pub warm: String,
}

/// An agent launch request. The log keeps a summary of the prompt so a reviewer can
/// identify it without storing the full text.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AgentRunAuditRecord {
    pub run_id: AgentRunId,
    pub session_id: SessionId,
    pub requested_at: UnixMillis,
    pub agent_kind: AgentKind,
    pub prompt: AgentPromptSummary,
    /// Optional ID the caller uses to link this run to related work, such as a
    /// push.
    pub correlation_id: Option<CorrelationId>,
    /// What the caller asked the agent to do. `RunAgent` always supplies this
    /// label. `StartAgentRun` has no such field, and records from before migration
    /// 8 also have `None`.
    pub purpose: Option<RunPurpose>,
}

/// When an agent finished, its exit status and summaries of its output streams.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AgentRunOutcomeAuditRecord {
    pub completed_at: UnixMillis,
    pub outcome: AgentRunOutcome,
}

/// Check the redacted preview. The insert also checks that the prompt length fits
/// in SQLite.
fn validate_agent_run_request(r: &AgentRunAuditRecord) -> Result<(), AuditError> {
    if r.prompt.redacted_preview.is_empty() {
        return Err(AuditError::Invariant(
            "agent run prompt redacted preview must not be empty",
        ));
    }
    Ok(())
}

/// Store a launch request after validating the prompt and checking the session.
fn insert_agent_run_request_row(
    conn: &Connection,
    r: &AgentRunAuditRecord,
) -> Result<(), AuditError> {
    conn.execute(
        "INSERT INTO agent_run (
             run_id,
             session_id,
             requested_at,
             agent_kind,
             prompt_bytes,
             prompt_sha256,
             prompt_redacted_preview,
             correlation_id,
             purpose
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
        params![
            r.run_id.as_uuid().to_string(),
            r.session_id.as_uuid().to_string(),
            r.requested_at.as_millis(),
            r.agent_kind.as_str(),
            u64_to_sql_i64(r.prompt.byte_len, "agent run prompt bytes")?,
            r.prompt.sha256_hex.as_str(),
            &r.prompt.redacted_preview,
            r.correlation_id.as_ref().map(CorrelationId::as_str),
            r.purpose.as_ref().map(RunPurpose::as_str),
        ],
    )?;
    Ok(())
}

/// Check both stream summaries before recording the outcome.
fn insert_agent_run_outcome_row(
    conn: &Connection,
    r: &AgentRunOutcomeAuditRecord,
) -> Result<(), AuditError> {
    validate_stream_summary(&r.outcome.stdout, "stdout")?;
    validate_stream_summary(&r.outcome.stderr, "stderr")?;
    conn.execute(
        "INSERT INTO agent_run_outcome (
             run_id,
             completed_at,
             status,
             exit_code,
             stdout_path,
             stdout_bytes,
             stdout_sha256,
             stdout_truncated,
             stdout_stopped_at_deadline,
             stderr_path,
             stderr_bytes,
             stderr_sha256,
             stderr_truncated,
             stderr_stopped_at_deadline
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14)",
        params![
            r.outcome.run_id.as_uuid().to_string(),
            r.completed_at.as_millis(),
            agent_run_status_str(&r.outcome.status),
            r.outcome.exit_code,
            path_to_sql_text(&r.outcome.stdout.path, "stdout path")?,
            u64_to_sql_i64(r.outcome.stdout.byte_len, "stdout bytes")?,
            r.outcome.stdout.sha256_hex.as_str(),
            bool_to_sql_i64(r.outcome.stdout.truncated),
            bool_to_sql_i64(r.outcome.stdout.stopped_at_deadline),
            path_to_sql_text(&r.outcome.stderr.path, "stderr path")?,
            u64_to_sql_i64(r.outcome.stderr.byte_len, "stderr bytes")?,
            r.outcome.stderr.sha256_hex.as_str(),
            bool_to_sql_i64(r.outcome.stderr.truncated),
            bool_to_sql_i64(r.outcome.stderr.stopped_at_deadline),
        ],
    )?;
    Ok(())
}

/// Match a guest's report to the agent launch that produced it.
///
/// At launch, call [`AuditLog::record_agent_run`]. When the guest uploads its
/// result, call `resume_effect::<AgentRunAuditTable>` with the same run ID and
/// finish the returned guard with an [`AgentRunOutcomeAuditRecord`].
pub struct AgentRunAuditTable;

impl crate::effect_table::sealed::Sealed for AgentRunAuditTable {}
impl crate::effect_table::EffectAuditTable for AgentRunAuditTable {
    // Both records own their fields, so neither row borrows.
    type RequestRow<'a> = AgentRunAuditRecord;
    type OutcomeRow<'a> = AgentRunOutcomeAuditRecord;
    type Key = AgentRunId;
    const REQUEST_TABLE: &'static str = "agent_run";
    const OUTCOME_TABLE: &'static str = "agent_run_outcome";
    const LABEL: &'static str = "Agent run";

    fn insert_request(conn: &Connection, row: &Self::RequestRow<'_>) -> Result<(), AuditError> {
        validate_agent_run_request(row)?;
        insert_agent_run_request_row(conn, row)
    }
    fn insert_outcome(conn: &Connection, row: &Self::OutcomeRow<'_>) -> Result<(), AuditError> {
        insert_agent_run_outcome_row(conn, row)
    }
    fn session_id(row: &Self::RequestRow<'_>) -> SessionId {
        row.session_id
    }
    fn request_key(row: &Self::RequestRow<'_>) -> AgentRunId {
        row.run_id
    }
    // The outcome record carries its run id nested in the `AgentRunOutcome`.
    fn outcome_key(row: &Self::OutcomeRow<'_>) -> AgentRunId {
        row.outcome.run_id
    }
}

impl crate::effect_table::OutcomeOnlyEffect for AgentRunAuditTable {
    fn request_row_exists(conn: &Connection, key: &AgentRunId) -> Result<bool, AuditError> {
        let found: Option<i64> = conn
            .query_row(
                "SELECT 1 FROM agent_run WHERE run_id = ?1",
                params![key.as_uuid().to_string()],
                |row| row.get(0),
            )
            .optional()?;
        Ok(found.is_some())
    }

    fn outcome_row_exists(conn: &Connection, key: &AgentRunId) -> Result<bool, AuditError> {
        let found: Option<i64> = conn
            .query_row(
                "SELECT 1 FROM agent_run_outcome WHERE run_id = ?1",
                params![key.as_uuid().to_string()],
                |row| row.get(0),
            )
            .optional()?;
        Ok(found.is_some())
    }

    /// The run id's UUID text. Injective, as `claim_token` requires.
    fn claim_token(key: &AgentRunId) -> String {
        key.as_uuid().to_string()
    }
}

// A failure to save a log file says nothing about how the agent finished. Each run
// can have only one outcome. Leave it open after a failed upload so the guest can
// retry.
impl crate::effect_table::AbandonableEffect for AgentRunAuditTable {}

impl AuditLog {
    /// Record the requested workspace setup once for an open session. The
    /// repository, destination and branch must all be nonempty.
    pub fn record_agent_vm_workspace_bootstrap(
        &self,
        r: &AgentVmWorkspaceBootstrapAuditRecord,
    ) -> Result<(), AuditError> {
        if r.repo.is_empty() {
            return Err(AuditError::Invariant(
                "agent VM workspace repo must not be empty",
            ));
        }
        if r.destination.is_empty() {
            return Err(AuditError::Invariant(
                "agent VM workspace destination must not be empty",
            ));
        }
        if r.branch.is_empty() {
            return Err(AuditError::Invariant(
                "agent VM workspace branch must not be empty",
            ));
        }
        if !matches!(r.warm.as_str(), "none" | "sources" | "devshell") {
            return Err(AuditError::Invariant(
                "agent VM workspace warm mode is invalid",
            ));
        }

        self.with_conn_mut(|c| {
            let tx = c.transaction()?;
            crate::validation::check_session_open(&tx, r.session_id)?;

            tx.execute(
                "INSERT INTO agent_vm_workspace_bootstrap (
                     session_id,
                     requested_at,
                     repo,
                     destination,
                     branch,
                     warm
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                params![
                    r.session_id.as_uuid().to_string(),
                    r.requested_at.as_millis(),
                    &r.repo,
                    &r.destination,
                    &r.branch,
                    &r.warm,
                ],
            )?;
            tx.commit()?;
            Ok(())
        })
    }

    /// Return the workspace setup requested for this session, if any.
    pub fn get_agent_vm_workspace_bootstrap(
        &self,
        id: SessionId,
    ) -> Result<Option<AgentVmWorkspaceBootstrapAuditRecord>, AuditError> {
        self.with_conn(|c| {
            c.query_row(
                "SELECT session_id, requested_at, repo, destination, branch, warm
                 FROM agent_vm_workspace_bootstrap
                 WHERE session_id = ?1",
                params![id.as_uuid().to_string()],
                agent_vm_workspace_bootstrap_from_row,
            )
            .optional()
            .map_err(AuditError::from)
        })
    }

    /// Record a new run in an open session. Supply a nonempty redacted preview of
    /// the prompt. The guest can report its result later, even after the session
    /// closes.
    pub fn record_agent_run(&self, r: &AgentRunAuditRecord) -> Result<(), AuditError> {
        validate_agent_run_request(r)?;
        self.with_conn_mut(|c| {
            let tx = c.transaction()?;
            crate::validation::check_session_open(&tx, r.session_id)?;
            insert_agent_run_request_row(&tx, r)?;
            tx.commit()?;
            Ok(())
        })
    }

    /// Append a result to a recorded run, even if its session has closed. A second
    /// result for the same run is an error. For concurrent guest uploads, claim the
    /// run first with [`Self::resume_effect`] and complete the guard instead.
    pub fn record_agent_run_outcome(
        &self,
        r: &AgentRunOutcomeAuditRecord,
    ) -> Result<(), AuditError> {
        self.with_conn_mut(|c| insert_agent_run_outcome_row(c, r))
    }

    /// Look up the launch request by run ID. Returns `None` for an unknown run.
    pub fn get_agent_run(
        &self,
        run_id: AgentRunId,
    ) -> Result<Option<AgentRunAuditRecord>, AuditError> {
        self.with_conn(|c| {
            let row = c
                .query_row(
                    "SELECT run_id, session_id, requested_at, agent_kind, prompt_bytes,
                            prompt_sha256, prompt_redacted_preview, correlation_id,
                            purpose
                     FROM agent_run
                     WHERE run_id = ?1",
                    params![run_id.as_uuid().to_string()],
                    agent_run_from_row,
                )
                .optional()?;
            row.transpose()
        })
    }

    /// Return the recorded result. `None` can mean the run is unknown or the guest
    /// has yet to report its result.
    pub fn get_agent_run_outcome(
        &self,
        run_id: AgentRunId,
    ) -> Result<Option<AgentRunOutcomeAuditRecord>, AuditError> {
        self.with_conn(|c| {
            let row = c
                .query_row(
                    "SELECT run_id, completed_at, status, exit_code,
                            stdout_path, stdout_bytes, stdout_sha256, stdout_truncated,
                            stdout_stopped_at_deadline,
                            stderr_path, stderr_bytes, stderr_sha256, stderr_truncated,
                            stderr_stopped_at_deadline
                     FROM agent_run_outcome
                     WHERE run_id = ?1",
                    params![run_id.as_uuid().to_string()],
                    agent_run_outcome_from_row,
                )
                .optional()?;
            row.transpose()
        })
    }

    /// Return the most recently requested run for a session. This can be `None`,
    /// for example when a caller starts a VM without launching an agent. If two
    /// requests have the same timestamp, the run ID breaks the tie consistently.
    pub fn agent_run_for_session(
        &self,
        session_id: SessionId,
    ) -> Result<Option<AgentRunAuditRecord>, AuditError> {
        self.with_conn(|c| {
            let row = c
                .query_row(
                    &format!(
                        "SELECT run_id, session_id, requested_at, agent_kind, prompt_bytes,
                                prompt_sha256, prompt_redacted_preview, correlation_id,
                                purpose
                         FROM agent_run
                         WHERE session_id = ?1
                         ORDER BY {LATEST_RUN_ORDER}
                         LIMIT 1"
                    ),
                    params![session_id.as_uuid().to_string()],
                    agent_run_from_row,
                )
                .optional()?;
            row.transpose()
        })
    }

    /// Look up the session and latest run ID for each distinct ID in `ids`. For
    /// example, the UI can look up all the VMs in one listing together.
    ///
    /// The result includes unknown IDs with both fields set to `None`. A known
    /// session may also have no runs. The choice of latest run matches
    /// [`Self::agent_run_for_session`].
    pub fn sessions_with_latest_run(
        &self,
        ids: &[SessionId],
    ) -> Result<HashMap<SessionId, SessionRunSummary>, AuditError> {
        let chunk = NonZeroUsize::new(SESSION_LOOKUP_CHUNK).expect("chunk size is a nonzero const");
        self.sessions_with_latest_run_chunked(ids, chunk)
    }

    // Let tests exercise multiple batches without creating hundreds of sessions.
    fn sessions_with_latest_run_chunked(
        &self,
        ids: &[SessionId],
        chunk: NonZeroUsize,
    ) -> Result<HashMap<SessionId, SessionRunSummary>, AuditError> {
        // Seeded with every id up front. The queries below only *fill
        // in* what they find, so an id with no session row and no run
        // still gets its (None, None) entry without a second pass.
        let mut out: HashMap<SessionId, SessionRunSummary> = ids
            .iter()
            .map(|id| (*id, SessionRunSummary::default()))
            .collect();
        if out.is_empty() {
            return Ok(out);
        }

        self.with_conn(|c| {
            for window in ids.chunks(chunk.get()) {
                let placeholders = std::iter::repeat_n("?", window.len())
                    .collect::<Vec<_>>()
                    .join(", ");
                let params: Vec<String> =
                    window.iter().map(|id| id.as_uuid().to_string()).collect();
                let params: Vec<&dyn rusqlite::ToSql> =
                    params.iter().map(|s| s as &dyn rusqlite::ToSql).collect();

                let mut stmt = c.prepare(&format!(
                    "SELECT session_id, label, agent_kind, agent_model, opened_at, closed_at
                     FROM session WHERE session_id IN ({placeholders})"
                ))?;
                for row in stmt.query_map(params.as_slice(), super::session::session_from_row)? {
                    let record = row?;
                    let id = record.session_id;
                    out.entry(id).or_default().session = Some(record);
                }

                // `ROW_NUMBER()` rather than `GROUP BY … HAVING MAX(…)`:
                // the bare-column form leaves the tiebreak to SQLite,
                // which is exactly the non-determinism `LATEST_RUN_ORDER`
                // exists to remove, and would let this disagree with the
                // per-session lookups it must match.
                let mut stmt = c.prepare(&format!(
                    "SELECT session_id, run_id FROM (
                         SELECT session_id, run_id,
                                ROW_NUMBER() OVER (
                                    PARTITION BY session_id
                                    ORDER BY {LATEST_RUN_ORDER}
                                ) AS rn
                         FROM agent_run WHERE session_id IN ({placeholders})
                     ) WHERE rn = 1"
                ))?;
                for row in stmt.query_map(params.as_slice(), |row| {
                    Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
                })? {
                    let (session_raw, run_raw) = row?;
                    let session_id = uuid::Uuid::parse_str(&session_raw)
                        .map(SessionId::from_uuid)
                        .map_err(|_| {
                            AuditError::Invariant("agent run row: session_id not a uuid")
                        })?;
                    let run_id = uuid::Uuid::parse_str(&run_raw)
                        .map(AgentRunId::from_uuid)
                        .map_err(|_| AuditError::Invariant("agent run row: run_id not a uuid"))?;
                    out.entry(session_id).or_default().latest_run_id = Some(run_id);
                }
            }
            Ok(())
        })?;

        Ok(out)
    }
}

fn agent_vm_workspace_bootstrap_from_row(
    row: &Row<'_>,
) -> rusqlite::Result<AgentVmWorkspaceBootstrapAuditRecord> {
    let session_id: uuid::Uuid = row.get::<_, String>(0)?.parse().map_err(|e| {
        rusqlite::Error::FromSqlConversionFailure(0, rusqlite::types::Type::Text, Box::new(e))
    })?;
    Ok(AgentVmWorkspaceBootstrapAuditRecord {
        session_id: SessionId::from_uuid(session_id),
        requested_at: UnixMillis::from_millis(row.get(1)?),
        repo: row.get(2)?,
        destination: row.get(3)?,
        branch: row.get(4)?,
        warm: row.get(5)?,
    })
}

fn agent_run_from_row(row: &Row<'_>) -> rusqlite::Result<Result<AgentRunAuditRecord, AuditError>> {
    let run_id_str: String = row.get(0)?;
    let session_id_str: String = row.get(1)?;
    let requested_at: i64 = row.get(2)?;
    let agent_kind: SqlAgentKind = row.get(3)?;
    let prompt_bytes: i64 = row.get(4)?;
    let prompt_sha256: String = row.get(5)?;
    let prompt_redacted_preview: String = row.get(6)?;
    let correlation_id_raw: Option<String> = row.get(7)?;
    let purpose_raw: Option<String> = row.get(8)?;

    let parse = || -> Result<AgentRunAuditRecord, AuditError> {
        let run_id = uuid::Uuid::parse_str(&run_id_str)
            .map_err(|_| AuditError::Invariant("agent run row: run_id not a uuid"))?;
        let session_id = uuid::Uuid::parse_str(&session_id_str)
            .map_err(|_| AuditError::Invariant("agent run row: session_id not a uuid"))?;
        let prompt_bytes = u64::try_from(prompt_bytes)
            .map_err(|_| AuditError::Invariant("agent run prompt bytes is negative"))?;
        let prompt_sha256 = sha256_from_sql(prompt_sha256, "agent run prompt sha256")?;
        if prompt_redacted_preview.is_empty() {
            return Err(AuditError::Invariant(
                "agent run prompt redacted preview is empty",
            ));
        }
        let correlation_id = correlation_id_raw
            .map(CorrelationId::try_new)
            .transpose()
            .map_err(|_| AuditError::Invariant("agent run row: correlation_id is invalid"))?;
        let purpose = purpose_raw
            .map(RunPurpose::try_new)
            .transpose()
            .map_err(|_| AuditError::Invariant("agent run row: purpose is invalid"))?;
        Ok(AgentRunAuditRecord {
            run_id: AgentRunId::from_uuid(run_id),
            session_id: SessionId::from_uuid(session_id),
            requested_at: UnixMillis::from_millis(requested_at),
            agent_kind: agent_kind.into_inner(),
            prompt: AgentPromptSummary {
                byte_len: prompt_bytes,
                sha256_hex: prompt_sha256,
                redacted_preview: prompt_redacted_preview,
            },
            correlation_id,
            purpose,
        })
    };
    Ok(parse())
}

fn agent_run_outcome_from_row(
    row: &Row<'_>,
) -> rusqlite::Result<Result<AgentRunOutcomeAuditRecord, AuditError>> {
    let run_id_str: String = row.get(0)?;
    let completed_at: i64 = row.get(1)?;
    let status: String = row.get(2)?;
    let exit_code: i32 = row.get(3)?;
    let stdout_path: String = row.get(4)?;
    let stdout_bytes: i64 = row.get(5)?;
    let stdout_sha256: String = row.get(6)?;
    let stdout_truncated: i64 = row.get(7)?;
    let stdout_stopped_at_deadline: i64 = row.get(8)?;
    let stderr_path: String = row.get(9)?;
    let stderr_bytes: i64 = row.get(10)?;
    let stderr_sha256: String = row.get(11)?;
    let stderr_truncated: i64 = row.get(12)?;
    let stderr_stopped_at_deadline: i64 = row.get(13)?;

    let parse = || -> Result<AgentRunOutcomeAuditRecord, AuditError> {
        let run_id = uuid::Uuid::parse_str(&run_id_str)
            .map_err(|_| AuditError::Invariant("agent run outcome row: run_id not a uuid"))?;
        let run_id = AgentRunId::from_uuid(run_id);
        let status = agent_run_status_from_str(&status)?;
        let stdout = agent_run_stream_from_sql(
            stdout_path,
            stdout_bytes,
            stdout_sha256,
            stdout_truncated,
            stdout_stopped_at_deadline,
            "stdout",
        )?;
        let stderr = agent_run_stream_from_sql(
            stderr_path,
            stderr_bytes,
            stderr_sha256,
            stderr_truncated,
            stderr_stopped_at_deadline,
            "stderr",
        )?;
        Ok(AgentRunOutcomeAuditRecord {
            completed_at: UnixMillis::from_millis(completed_at),
            outcome: AgentRunOutcome {
                run_id,
                status,
                exit_code,
                stdout,
                stderr,
            },
        })
    };
    Ok(parse())
}

fn agent_run_stream_from_sql(
    path: String,
    byte_len: i64,
    sha256_hex: String,
    truncated: i64,
    stopped_at_deadline: i64,
    label: &'static str,
) -> Result<AgentRunStreamSummary, AuditError> {
    validate_agent_run_stream_path_text(&path, label)?;
    let byte_len = u64::try_from(byte_len)
        .map_err(|_| labeled_invariant(label, "agent run stream bytes is negative"))?;
    let sha256_hex = sha256_from_sql(sha256_hex, label)?;
    let truncated = agent_run_stream_flag_from_sql(truncated, label, "truncated")?;
    let stopped_at_deadline =
        agent_run_stream_flag_from_sql(stopped_at_deadline, label, "stopped_at_deadline")?;
    Ok(AgentRunStreamSummary {
        path: path.into(),
        byte_len,
        sha256_hex,
        truncated,
        stopped_at_deadline,
    })
}

fn sha256_from_sql(text: String, label: &'static str) -> Result<Sha256Hex, AuditError> {
    Sha256Hex::try_new(text).map_err(|_| labeled_invariant(label, "sha256 hex digest is invalid"))
}

/// Read a boolean stored as 0 or 1. Any other value violates the column's `CHECK`
/// constraint.
fn agent_run_stream_flag_from_sql(
    raw: i64,
    label: &'static str,
    flag: &'static str,
) -> Result<bool, AuditError> {
    match raw {
        0 => Ok(false),
        1 => Ok(true),
        _ => Err(labeled_invariant(
            label,
            match flag {
                "truncated" => "agent run stream truncated flag is invalid",
                _ => "agent run stream stopped_at_deadline flag is invalid",
            },
        )),
    }
}

fn agent_run_status_str(status: &AgentRunTerminalStatus) -> &'static str {
    match status {
        AgentRunTerminalStatus::Succeeded => "succeeded",
        AgentRunTerminalStatus::Failed => "failed",
        AgentRunTerminalStatus::TimedOut => "timed_out",
    }
}

fn agent_run_status_from_str(raw: &str) -> Result<AgentRunTerminalStatus, AuditError> {
    match raw {
        "succeeded" => Ok(AgentRunTerminalStatus::Succeeded),
        "failed" => Ok(AgentRunTerminalStatus::Failed),
        "timed_out" => Ok(AgentRunTerminalStatus::TimedOut),
        _ => Err(AuditError::Invariant("agent run status is invalid")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::sample_session;
    use proptest::prelude::*;
    use rusqlite::params;
    use writ_core::core::{AgentKind, SessionRecord};

    #[test]
    fn agent_vm_workspace_bootstrap_roundtrips() {
        let log = AuditLog::open_in_memory().unwrap();
        let s = sample_session();
        log.open_session(&s).unwrap();
        let record = AgentVmWorkspaceBootstrapAuditRecord {
            session_id: s.session_id,
            requested_at: UnixMillis::from_millis(1_700_000_100),
            repo: "owner/repo".into(),
            destination: "/workspace/repo".into(),
            branch: "main".into(),
            warm: "devshell".into(),
        };

        log.record_agent_vm_workspace_bootstrap(&record).unwrap();

        assert_eq!(
            log.get_agent_vm_workspace_bootstrap(s.session_id)
                .unwrap()
                .unwrap(),
            record
        );
    }

    #[test]
    fn agent_vm_workspace_bootstrap_requires_open_session() {
        let log = AuditLog::open_in_memory().unwrap();
        let s = sample_session();
        let record = AgentVmWorkspaceBootstrapAuditRecord {
            session_id: s.session_id,
            requested_at: UnixMillis::from_millis(1_700_000_100),
            repo: "owner/repo".into(),
            destination: "/workspace/repo".into(),
            branch: "main".into(),
            warm: "none".into(),
        };

        let err = log
            .record_agent_vm_workspace_bootstrap(&record)
            .unwrap_err();
        assert!(matches!(err, AuditError::SessionNotFound { .. }));

        log.open_session(&s).unwrap();
        log.close_session(s.session_id, UnixMillis::from_millis(1_700_000_200))
            .unwrap();
        let err = log
            .record_agent_vm_workspace_bootstrap(&record)
            .unwrap_err();
        assert!(matches!(err, AuditError::SessionClosed { .. }));
    }

    #[test]
    fn agent_run_and_outcome_roundtrip_without_raw_prompt_or_streams_in_audit() {
        let log = AuditLog::open_in_memory().unwrap();
        let s = sample_session();
        log.open_session(&s).unwrap();
        let prompt = writ_agent_run::AgentPrompt::new("SECRET prompt body");
        let run_id = AgentRunId::new();
        let record = AgentRunAuditRecord {
            run_id,
            session_id: s.session_id,
            requested_at: UnixMillis::from_millis(1_700_000_100),
            agent_kind: AgentKind::Claude,
            prompt: prompt.summary(),
            correlation_id: None,
            purpose: None,
        };

        log.record_agent_run(&record).unwrap();

        let entry = log.get_agent_run(run_id).unwrap().unwrap();
        assert_eq!(entry.run_id, run_id);
        assert_eq!(entry.session_id, s.session_id);
        assert_eq!(entry.agent_kind, AgentKind::Claude);
        assert_eq!(entry.prompt.byte_len, prompt.byte_len());
        assert_eq!(entry.prompt.redacted_preview, "<redacted>");
        assert!(entry.correlation_id.is_none());
        let debug = format!("{entry:?}");
        assert!(!debug.contains(prompt.as_str()), "{debug}");

        let outcome = AgentRunOutcome {
            run_id,
            status: AgentRunTerminalStatus::Failed,
            exit_code: 7,
            stdout: AgentRunStreamSummary {
                path: "/private/writ/runs/stdout.log".into(),
                byte_len: 12,
                sha256_hex: writ_agent_run::sha256_hex(b"stdout bytes"),
                truncated: false,
                stopped_at_deadline: false,
            },
            stderr: AgentRunStreamSummary {
                path: "/private/writ/runs/stderr.log".into(),
                byte_len: 4096,
                sha256_hex: writ_agent_run::sha256_hex(b"stderr bytes"),
                truncated: true,
                stopped_at_deadline: false,
            },
        };
        let outcome_record = AgentRunOutcomeAuditRecord {
            completed_at: UnixMillis::from_millis(1_700_000_200),
            outcome: outcome.clone(),
        };

        log.record_agent_run_outcome(&outcome_record).unwrap();

        let entry = log.get_agent_run_outcome(run_id).unwrap().unwrap();
        assert_eq!(entry.outcome.run_id, run_id);
        assert_eq!(entry.outcome, outcome);
    }

    #[test]
    fn agent_run_requires_open_session_but_outcome_can_land_after_close() {
        let log = AuditLog::open_in_memory().unwrap();
        let s = sample_session();
        let run_id = AgentRunId::new();
        let record = AgentRunAuditRecord {
            run_id,
            session_id: s.session_id,
            requested_at: UnixMillis::from_millis(1_700_000_100),
            agent_kind: AgentKind::Codex,
            prompt: writ_agent_run::AgentPrompt::new("prompt").summary(),
            correlation_id: None,
            purpose: None,
        };

        let err = log.record_agent_run(&record).unwrap_err();
        assert!(matches!(err, AuditError::SessionNotFound { .. }));

        log.open_session(&s).unwrap();
        log.record_agent_run(&record).unwrap();
        log.close_session(s.session_id, UnixMillis::from_millis(1_700_000_150))
            .unwrap();

        let outcome = AgentRunOutcome {
            run_id,
            status: AgentRunTerminalStatus::Succeeded,
            exit_code: 0,
            stdout: AgentRunStreamSummary {
                path: "/private/writ/runs/stdout.log".into(),
                byte_len: 0,
                sha256_hex: writ_agent_run::sha256_hex(b""),
                truncated: false,
                stopped_at_deadline: false,
            },
            stderr: AgentRunStreamSummary {
                path: "/private/writ/runs/stderr.log".into(),
                byte_len: 0,
                sha256_hex: writ_agent_run::sha256_hex(b""),
                truncated: false,
                stopped_at_deadline: false,
            },
        };

        log.record_agent_run_outcome(&AgentRunOutcomeAuditRecord {
            completed_at: UnixMillis::from_millis(1_700_000_200),
            outcome,
        })
        .unwrap();

        let closed_run = AgentRunAuditRecord {
            run_id: AgentRunId::new(),
            ..record
        };
        let err = log.record_agent_run(&closed_run).unwrap_err();
        assert!(matches!(err, AuditError::SessionClosed { .. }));
    }

    #[test]
    fn agent_run_validation_errors_name_the_failed_field() {
        let log = AuditLog::open_in_memory().unwrap();
        let s = sample_session();
        log.open_session(&s).unwrap();

        let err = log
            .record_agent_run_outcome(&AgentRunOutcomeAuditRecord {
                completed_at: UnixMillis::from_millis(1_700_000_200),
                outcome: AgentRunOutcome {
                    run_id: AgentRunId::new(),
                    status: AgentRunTerminalStatus::Succeeded,
                    exit_code: 0,
                    stdout: AgentRunStreamSummary {
                        path: "relative/stdout.log".into(),
                        byte_len: 0,
                        sha256_hex: writ_agent_run::sha256_hex(b""),
                        truncated: false,
                        stopped_at_deadline: false,
                    },
                    stderr: AgentRunStreamSummary {
                        path: "/private/writ/runs/stderr.log".into(),
                        byte_len: 0,
                        sha256_hex: writ_agent_run::sha256_hex(b""),
                        truncated: false,
                        stopped_at_deadline: false,
                    },
                },
            })
            .unwrap_err();

        assert!(matches!(
            err,
            AuditError::LabeledInvariant {
                label: "stdout",
                message: "agent run stream path must be absolute",
            }
        ));
    }

    #[test]
    fn agent_run_roundtrips_with_correlation_id() {
        let log = AuditLog::open_in_memory().unwrap();
        let s = sample_session();
        log.open_session(&s).unwrap();
        let run_id = AgentRunId::new();
        let correlation = CorrelationId::try_new("feature-42_xyz").unwrap();
        let record = AgentRunAuditRecord {
            run_id,
            session_id: s.session_id,
            requested_at: UnixMillis::from_millis(1_700_000_100),
            agent_kind: AgentKind::Claude,
            prompt: writ_agent_run::AgentPrompt::new("prompt").summary(),
            correlation_id: Some(correlation.clone()),
            purpose: None,
        };

        log.record_agent_run(&record).unwrap();
        let entry = log.get_agent_run(run_id).unwrap().unwrap();
        assert_eq!(entry.correlation_id, Some(correlation));
    }

    /// A pre-migration-14 row (NULL correlation_id) round-trips as
    /// `None`; reading back an old row must not surface a parse error.
    #[test]
    fn agent_run_correlation_id_null_surfaces_as_none() {
        let log = AuditLog::open_in_memory().unwrap();
        let s = sample_session();
        log.open_session(&s).unwrap();
        let run_id = AgentRunId::new();
        log.record_agent_run(&AgentRunAuditRecord {
            run_id,
            session_id: s.session_id,
            requested_at: UnixMillis::from_millis(1_700_000_100),
            agent_kind: AgentKind::Claude,
            prompt: writ_agent_run::AgentPrompt::new("prompt").summary(),
            correlation_id: None,
            purpose: None,
        })
        .unwrap();
        let entry = log.get_agent_run(run_id).unwrap().unwrap();
        assert!(entry.correlation_id.is_none());
    }

    // Insert directly so the Rust parser cannot hide a gap in the database
    // constraint.
    #[test]
    fn agent_run_correlation_id_check_constraint_rejects_invalid_bytes() {
        let log = AuditLog::open_in_memory().unwrap();
        let s = sample_session();
        log.open_session(&s).unwrap();
        let run_id = AgentRunId::new();
        let err = log
            .with_conn_mut(|c| {
                c.execute(
                    "INSERT INTO agent_run (
                         run_id, session_id, requested_at, agent_kind,
                         prompt_bytes, prompt_sha256, prompt_redacted_preview,
                         correlation_id
                     ) VALUES (?1, ?2, ?3, 'claude', 1, ?4, '<redacted>', ?5)",
                    params![
                        run_id.as_uuid().to_string(),
                        s.session_id.as_uuid().to_string(),
                        1_700_000_100i64,
                        writ_agent_run::sha256_hex(b"x").as_str(),
                        "bad space",
                    ],
                )
                .map_err(AuditError::from)
            })
            .unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("CHECK"), "got: {msg}");

        let too_long = "a".repeat(65);
        let err_len = log
            .with_conn_mut(|c| {
                c.execute(
                    "INSERT INTO agent_run (
                         run_id, session_id, requested_at, agent_kind,
                         prompt_bytes, prompt_sha256, prompt_redacted_preview,
                         correlation_id
                     ) VALUES (?1, ?2, ?3, 'claude', 1, ?4, '<redacted>', ?5)",
                    params![
                        AgentRunId::new().as_uuid().to_string(),
                        s.session_id.as_uuid().to_string(),
                        1_700_000_101i64,
                        writ_agent_run::sha256_hex(b"y").as_str(),
                        too_long,
                    ],
                )
                .map_err(AuditError::from)
            })
            .unwrap_err();
        let msg_len = err_len.to_string();
        assert!(msg_len.contains("CHECK"), "got: {msg_len}");
    }

    // A purpose can contain punctuation and spaces, for example `review:plan-abc`.
    #[test]
    fn agent_run_roundtrips_with_purpose() {
        let log = AuditLog::open_in_memory().unwrap();
        let s = sample_session();
        log.open_session(&s).unwrap();

        for raw in ["plan-submit", "review:plan-abc", "review of plan #3"] {
            let run_id = AgentRunId::new();
            let purpose = RunPurpose::try_new(raw).unwrap();
            log.record_agent_run(&AgentRunAuditRecord {
                run_id,
                session_id: s.session_id,
                requested_at: UnixMillis::from_millis(1_700_000_100),
                agent_kind: AgentKind::Claude,
                prompt: writ_agent_run::AgentPrompt::new("prompt").summary(),
                correlation_id: None,
                purpose: Some(purpose.clone()),
            })
            .unwrap();

            let entry = log.get_agent_run(run_id).unwrap().unwrap();
            assert_eq!(entry.purpose, Some(purpose));
            assert_eq!(
                entry.purpose.as_ref().map(RunPurpose::as_str),
                Some(raw),
                "the audit row must store the caller's bytes unchanged",
            );
        }
    }

    // StartAgentRun has no purpose field. Older rows also have NULL here.
    #[test]
    fn agent_run_purpose_null_surfaces_as_none() {
        let log = AuditLog::open_in_memory().unwrap();
        let s = sample_session();
        log.open_session(&s).unwrap();
        let run_id = AgentRunId::new();
        log.record_agent_run(&AgentRunAuditRecord {
            run_id,
            session_id: s.session_id,
            requested_at: UnixMillis::from_millis(1_700_000_100),
            agent_kind: AgentKind::Claude,
            prompt: writ_agent_run::AgentPrompt::new("prompt").summary(),
            correlation_id: None,
            purpose: None,
        })
        .unwrap();
        assert!(
            log.get_agent_run(run_id)
                .unwrap()
                .unwrap()
                .purpose
                .is_none()
        );
    }

    // Insert directly to check that SQLite rejects the same inputs as RunPurpose.
    // SQLite's length() and GLOB stop at a NUL in text. Comparing the byte length
    // of the BLOB with the length of the text catches the hidden suffix.
    #[test]
    fn agent_run_purpose_check_constraint_mirrors_the_parser() {
        let log = AuditLog::open_in_memory().unwrap();
        let s = sample_session();
        log.open_session(&s).unwrap();

        let insert_raw = |value: &str| -> Result<(), AuditError> {
            log.with_conn_mut(|c| {
                c.execute(
                    "INSERT INTO agent_run (
                         run_id, session_id, requested_at, agent_kind,
                         prompt_bytes, prompt_sha256, prompt_redacted_preview,
                         correlation_id, purpose
                     ) VALUES (?1, ?2, ?3, 'claude', 1, ?4, '<redacted>', NULL, ?5)",
                    params![
                        AgentRunId::new().as_uuid().to_string(),
                        s.session_id.as_uuid().to_string(),
                        1_700_000_100i64,
                        writ_agent_run::sha256_hex(b"x").as_str(),
                        value,
                    ],
                )
                .map(|_| ())
                .map_err(AuditError::from)
            })
        };

        for bad in [
            "",                   // empty
            &"a".repeat(129),     // one over the cap
            "two\nlines",         // control character
            "tab\tseparated",     // control character
            "del\x7f",            // DEL is not printable
            "plan-\u{0430}",      // non-ASCII homoglyph
            "plan\u{200b}review", // zero-width space
            " leading",           // surrounding space
            "trailing ",          // surrounding space
            "nul\0byte",          // NUL: length() and GLOB are blind to it
        ] {
            let err = insert_raw(bad).expect_err(&format!("expected the CHECK to reject {bad:?}"));
            assert!(err.to_string().contains("CHECK"), "for {bad:?} got: {err}");
        }

        // ...and the values the parser accepts are accepted here too, so
        // the mirror is not merely strict in one direction.
        for ok in ["plan-submit", "review:plan-abc", "review of plan #3", "~"] {
            insert_raw(ok).unwrap_or_else(|e| panic!("expected {ok:?} to be accepted, got {e}"));
        }
    }

    /// `agent_run_for_session` returns the latest run on a session and
    /// `None` when the session has no run.
    #[test]
    fn agent_run_for_session_returns_latest_run_or_none() {
        let log = AuditLog::open_in_memory().unwrap();
        let session = sample_session();
        log.open_session(&session).unwrap();

        // No run yet — returns None.
        assert!(
            log.agent_run_for_session(session.session_id)
                .unwrap()
                .is_none(),
        );

        // After recording two runs on the same session, the later
        // `requested_at` wins regardless of insertion order (defensive
        // against a future N>1 case).
        let earlier_run_id = AgentRunId::new();
        let later_run_id = AgentRunId::new();
        log.record_agent_run(&AgentRunAuditRecord {
            run_id: later_run_id,
            session_id: session.session_id,
            requested_at: UnixMillis::from_millis(1_700_000_200),
            agent_kind: AgentKind::Claude,
            prompt: writ_agent_run::AgentPrompt::new("review the plan").summary(),
            correlation_id: None,
            purpose: None,
        })
        .unwrap();
        log.record_agent_run(&AgentRunAuditRecord {
            run_id: earlier_run_id,
            session_id: session.session_id,
            requested_at: UnixMillis::from_millis(1_700_000_100),
            agent_kind: AgentKind::Claude,
            prompt: writ_agent_run::AgentPrompt::new("plan this").summary(),
            correlation_id: None,
            purpose: None,
        })
        .unwrap();

        let resolved = log
            .agent_run_for_session(session.session_id)
            .unwrap()
            .unwrap();
        assert_eq!(resolved.run_id, later_run_id);

        // A session that is unknown to the audit log resolves to None.
        let other = SessionId::new();
        assert!(log.agent_run_for_session(other).unwrap().is_none());
    }

    // Give all runs in a session the same timestamp to exercise the run ID
    // tie-breaker.
    #[derive(Clone, Debug)]
    struct SessionPlan {
        opened: bool,
        runs: usize,
    }

    fn session_plan() -> impl Strategy<Value = SessionPlan> {
        (any::<bool>(), 0usize..=3).prop_map(|(opened, runs)| SessionPlan {
            // A session with no row cannot own runs: `record_agent_run`
            // enforces the foreign key.
            runs: if opened { runs } else { 0 },
            opened,
        })
    }

    /// Seed a log from the plans and return the ids in plan order,
    /// including the ids of sessions that were never opened.
    fn seed_sessions(log: &AuditLog, plans: &[SessionPlan]) -> Vec<SessionId> {
        plans
            .iter()
            .map(|plan| {
                let session = SessionRecord {
                    session_id: SessionId::new(),
                    ..sample_session()
                };
                let id = session.session_id;
                if plan.opened {
                    log.open_session(&session).unwrap();
                    for _ in 0..plan.runs {
                        log.record_agent_run(&AgentRunAuditRecord {
                            run_id: AgentRunId::new(),
                            session_id: id,
                            // Identical for every run in the session:
                            // the whole point is to force the tie.
                            requested_at: UnixMillis::from_millis(1_700_000_050),
                            agent_kind: AgentKind::Claude,
                            prompt: writ_agent_run::AgentPrompt::new("p").summary(),
                            correlation_id: None,
                            purpose: None,
                        })
                        .unwrap();
                    }
                }
                id
            })
            .collect()
    }

    proptest! {
        // Use single-session lookups as the reference for the VM list. Small chunk
        // sizes exercise multiple queries even with a few VMs.
        #[test]
        fn the_batched_lookup_agrees_with_the_per_session_reference(
            plans in proptest::collection::vec(session_plan(), 0..8),
            chunk in 1usize..=8,
        ) {
            let log = AuditLog::open_in_memory().unwrap();
            let ids = seed_sessions(&log, &plans);

            let batched = log
                .sessions_with_latest_run_chunked(&ids, NonZeroUsize::new(chunk).unwrap())
                .unwrap();

            // An entry per id asked about, so callers never have to tell
            // "absent from the map" from "nothing recorded".
            prop_assert_eq!(batched.len(), ids.len());

            for id in &ids {
                let got = batched.get(id).expect("an entry for every id");
                prop_assert_eq!(&got.session, &log.get_session(*id).unwrap());
                prop_assert_eq!(
                    &got.latest_run_id,
                    &log.agent_run_for_session(*id).unwrap().map(|run| run.run_id)
                );
            }
        }

    }

    // The daemon may list the same session more than once.
    #[test]
    fn a_repeated_id_yields_one_consistent_entry() {
        let log = AuditLog::open_in_memory().unwrap();
        let ids = seed_sessions(
            &log,
            &[SessionPlan {
                opened: true,
                runs: 1,
            }],
        );
        let id = ids[0];

        let batched = log.sessions_with_latest_run(&[id, id, id]).unwrap();
        assert_eq!(batched.len(), 1);
        assert_eq!(
            batched[&id].latest_run_id,
            log.agent_run_for_session(id).unwrap().map(|run| run.run_id)
        );
    }

    // Skip the query when the list of sessions is empty.
    #[test]
    fn an_empty_request_is_not_a_query() {
        let log = AuditLog::open_in_memory().unwrap();
        assert!(log.sessions_with_latest_run(&[]).unwrap().is_empty());
    }
}
