//! Look up an agent run by ID, even after its VM session closes.
//!
//! `GET /v1/agent-runs/{run_id}` reports the hashes recorded when the run
//! finished. To compare them with the files currently on disk, see
//! [`crate::run_provenance`].

use crate::agent_run::{
    AgentPromptSummary, AgentRunId, AgentRunStreamSummary, AgentRunTerminalStatus, CorrelationId,
    RunPurpose,
};
use crate::core::{AgentKind, SessionId, UnixMillis};
use serde::Serialize;

use super::{UiHttpErrorTag, UiHttpResponse, UiHttpService};

/// The request and any recorded result. The JSON includes every field, with `null`
/// for missing values.
#[derive(Serialize)]
pub struct AgentRunDetailResponse {
    pub run_id: AgentRunId,
    pub session_id: SessionId,
    pub requested_at: UnixMillis,
    pub agent_kind: AgentKind,
    /// Absent for older records and for requests made with `StartAgentRun`, which
    /// takes no purpose.
    pub purpose: Option<RunPurpose>,
    pub correlation_id: Option<CorrelationId>,
    pub prompt: AgentPromptSummary,
    /// `None` if the run is still in progress or the daemon stopped before
    /// recording a result.
    pub outcome: Option<AgentRunOutcomeView>,
}

/// The exit status and output summaries for the run named in the enclosing
/// response.
#[derive(Serialize)]
pub struct AgentRunOutcomeView {
    pub completed_at: UnixMillis,
    pub status: AgentRunTerminalStatus,
    pub exit_code: i32,
    pub stdout: AgentRunStreamSummary,
    pub stderr: AgentRunStreamSummary,
}

pub(super) fn detail(service: &UiHttpService, run_id_str: &str) -> UiHttpResponse {
    let Ok(run_id) = run_id_str.parse::<AgentRunId>() else {
        return UiHttpResponse::error_with_run_id(
            UiHttpErrorTag::MalformedRunId,
            run_id_str.to_string(),
        );
    };

    let request = match service.audit().get_agent_run(run_id) {
        Ok(Some(r)) => r,
        Ok(None) => {
            return UiHttpResponse::error_with_run_id(
                UiHttpErrorTag::UnknownRun,
                run_id.to_string(),
            );
        }
        Err(err) => return UiHttpResponse::error_internal(err.to_string()),
    };

    // Read the outcome *after* the request row, so the pair can only
    // ever be stale in the direction that reads as "still running".
    // The other order could observe an outcome written between the two
    // reads while missing the request row entirely, and report a
    // finished run as unknown.
    let outcome = match service.audit().get_agent_run_outcome(run_id) {
        Ok(o) => o,
        Err(err) => return UiHttpResponse::error_internal(err.to_string()),
    };

    UiHttpResponse::json(
        200,
        &AgentRunDetailResponse {
            run_id: request.run_id,
            session_id: request.session_id,
            requested_at: request.requested_at,
            agent_kind: request.agent_kind,
            purpose: request.purpose,
            correlation_id: request.correlation_id,
            prompt: request.prompt,
            outcome: outcome.map(|o| AgentRunOutcomeView {
                completed_at: o.completed_at,
                status: o.outcome.status,
                exit_code: o.outcome.exit_code,
                stdout: o.outcome.stdout,
                stderr: o.outcome.stderr,
            }),
        },
    )
}

#[cfg(test)]
mod tests;
