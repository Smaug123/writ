use std::str::FromStr;

use super::{SessionId, UnixMillis};
use serde::{Deserialize, Serialize};

/// Which runtime the client selected for this session. The broker uses this choice
/// when selecting a GitHub App. The socket or VM boundary must establish the
/// caller's identity separately.
#[derive(Copy, Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AgentKind {
    // Adding a runtime also requires an audit migration because SQLite lists the
    // accepted names in a CHECK constraint.
    Claude,
    Codex,
}

/// The broker's record of an agent conversation. The label and model describe the
/// session for reviewers and have no effect on policy.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct SessionRecord {
    /// ID assigned by the broker when the session opened.
    pub session_id: SessionId,
    pub label: Option<String>,
    /// Runtime selected at session open, if supplied.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_kind: Option<AgentKind>,
    /// Free-form model name reported by the client.
    pub agent_model: Option<String>,
    pub opened_at: UnixMillis,
    /// When the broker stopped accepting new requests, or `None` for an open
    /// session.
    pub closed_at: Option<UnixMillis>,
}

impl AgentKind {
    /// Lowercase name used in messages and audit records.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Claude => "claude",
            Self::Codex => "codex",
        }
    }
}

impl std::fmt::Display for AgentKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// The supplied name did not match a supported runtime.
#[derive(Debug, thiserror::Error, Eq, PartialEq)]
#[error("unknown agent kind {0:?}; expected claude or codex")]
pub struct AgentKindParseError(String);

impl FromStr for AgentKind {
    type Err = AgentKindParseError;

    fn from_str(raw: &str) -> Result<Self, Self::Err> {
        match raw {
            "claude" => Ok(Self::Claude),
            "codex" => Ok(Self::Codex),
            _ => Err(AgentKindParseError(raw.to_string())),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn session_roundtrips_when_open() {
        let s = SessionRecord {
            session_id: SessionId::new(),
            label: Some("fixing bug 123".into()),
            agent_kind: Some(AgentKind::Claude),
            agent_model: Some("claude-opus-4-7".into()),
            opened_at: UnixMillis::from_millis(1_700_000_000),
            closed_at: None,
        };
        let j = serde_json::to_string(&s).unwrap();
        let back: SessionRecord = serde_json::from_str(&j).unwrap();
        assert_eq!(back, s);
    }

    #[test]
    fn session_roundtrips_when_closed() {
        let s = SessionRecord {
            session_id: SessionId::new(),
            label: None,
            agent_kind: None,
            agent_model: None,
            opened_at: UnixMillis::from_millis(1_700_000_000),
            closed_at: Some(UnixMillis::from_millis(1_700_001_000)),
        };
        let j = serde_json::to_string(&s).unwrap();
        let back: SessionRecord = serde_json::from_str(&j).unwrap();
        assert_eq!(back, s);
    }

    #[test]
    fn agent_kind_roundtrips_as_stable_string() {
        assert_eq!(
            serde_json::to_string(&AgentKind::Claude).unwrap(),
            r#""claude""#
        );
        assert_eq!("codex".parse::<AgentKind>().unwrap(), AgentKind::Codex);
        assert!("gpt".parse::<AgentKind>().is_err());
    }
}
