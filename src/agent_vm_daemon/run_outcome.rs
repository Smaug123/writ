//! Wait for an agent to report its result through
//! `/v1/agent-runs/<id>/outcome`. The broker writes the result to the audit
//! log, which lets `RunAgent` read it without contacting the guest.

use crate::agent_run::AgentRunId;
use crate::audit::AgentRunAuditTable;
use crate::core::SessionId;

/// Why the daemon stopped waiting for a result.
#[derive(Debug, thiserror::Error)]
pub enum WaitForAgentRunOutcomeError {
    #[error("agent run {run_id} did not complete within {timeout:?}")]
    /// The request reached its deadline before a result appeared.
    Timeout {
        run_id: AgentRunId,
        timeout: std::time::Duration,
    },
    /// Somebody closed the run's session, or the guest gave up on the run. The daemon's
    /// log has the guest's reason.
    #[error("agent run {run_id} ended without a result; see writd's log")]
    NoResult { run_id: AgentRunId },
    #[error("audit lookup failed: {0}")]
    Audit(#[from] crate::audit::AuditError),
}

/// Poll the audit log for `run_id` until a result appears, its session closes, a lookup
/// fails or `timeout` elapses. A timeout leaves the VM running.
///
/// A zero timeout checks once. A zero `poll_interval` polls continuously.
/// Otherwise each pause lasts at most `poll_interval` or the time left before
/// the deadline, whichever is shorter.
pub async fn wait_for_agent_run_outcome(
    audit: &crate::audit::AuditLog,
    run_id: AgentRunId,
    timeout: std::time::Duration,
    poll_interval: std::time::Duration,
) -> Result<crate::audit::AgentRunOutcomeAuditRecord, WaitForAgentRunOutcomeError> {
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        // Check these before looking for a result, so that we can't miss one that is
        // recorded in between. The broker may still be saving a result when somebody
        // stops the VM.
        let is_closed = match audit.get_agent_run(run_id)? {
            Some(run) => audit
                .get_session(run.session_id)?
                .is_some_and(|session| session.closed_at.is_some()),
            None => false,
        };
        let is_being_saved = audit.is_recording_outcome::<AgentRunAuditTable>(&run_id);
        if let Some(record) = audit.get_agent_run_outcome(run_id)? {
            return Ok(record);
        }
        if is_closed && !is_being_saved {
            return Err(WaitForAgentRunOutcomeError::NoResult { run_id });
        }
        let now = tokio::time::Instant::now();
        if now >= deadline {
            return Err(WaitForAgentRunOutcomeError::Timeout { run_id, timeout });
        }
        let remaining = deadline.saturating_duration_since(now);
        tokio::time::sleep(poll_interval.min(remaining)).await;
    }
}

/// Wait until the guest reports a result for `run_id` or somebody closes its
/// session. There is no time limit, because a run can legitimately take hours.
/// If it's stuck, the operator can stop it.
pub(crate) async fn wait_for_agent_run_end(
    audit: &crate::audit::AuditLog,
    session_id: SessionId,
    run_id: AgentRunId,
    poll_interval: std::time::Duration,
) -> Result<(), crate::audit::AuditError> {
    while audit.get_agent_run_outcome(run_id)?.is_none()
        && audit
            .get_session(session_id)?
            .is_some_and(|session| session.closed_at.is_none())
    {
        tokio::time::sleep(poll_interval).await;
    }
    Ok(())
}
