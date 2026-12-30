//! Whether a VM can reach the broker.

use serde::{Deserialize, Serialize};

/// The host's assessment of the VM's connection to the broker. `writ agent-vm list`
/// shows this status, and the audit log records changes to it.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NetworkHealth {
    Reachable,
    Unreachable,
    /// The host has no assessment yet, or the record omitted the field.
    Unknown,
}

impl NetworkHealth {
    /// Lowercase name stored in the audit log.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Reachable => "reachable",
            Self::Unreachable => "unreachable",
            Self::Unknown => "unknown",
        }
    }

    /// Use `Unknown` when reading a message or record with no health field.
    pub fn unknown() -> Self {
        Self::Unknown
    }
}
