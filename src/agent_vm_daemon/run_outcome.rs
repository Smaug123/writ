//! Wait for an agent to report its result through
//! `/v1/agent-runs/<id>/outcome`. The broker writes the result to the audit
//! log, which lets `RunAgent` read it without contacting the guest.

use crate::agent_run::AgentRunId;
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
    #[error("audit lookup failed: {0}")]
    Audit(#[from] crate::audit::AuditError),
}

/// Poll the audit log for `run_id` until a result appears, a lookup fails or
/// `timeout` elapses. A timeout leaves the VM running.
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
        if let Some(record) = audit.get_agent_run_outcome(run_id)? {
            return Ok(record);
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
