//! Parse command-line values and return error messages suitable for `clap`.

use crate::agent_run::CorrelationId;
use crate::core::AgentKind;

/// Parse the agent name supplied with `--agent`.
pub fn parse_agent_kind(raw: &str) -> Result<AgentKind, String> {
    raw.parse::<AgentKind>().map_err(|err| err.to_string())
}

/// Check the identifier a caller uses to match a run to its own records.
pub fn parse_correlation_id(raw: &str) -> Result<CorrelationId, String> {
    CorrelationId::try_new(raw).map_err(|err| err.to_string())
}
