//! The decision on a reviewed plan and the name of whoever made it. Both go
//! in a [`DecisionNote`](crate::bailiff_plan_note::DecisionNote).

use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Deserializer, Serialize, Serializer};

/// Maximum length of a [`Decider`] in UTF-8 bytes.
pub const MAX_DECIDER_BYTES: usize = 256;

/// The operator’s verdict on a reviewed plan.
#[derive(Copy, Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Decision {
    /// The plan is ready for implementation.
    Accepted,
    /// This plan is closed. To try again, submit a new plan.
    Rejected,
}

impl Decision {
    /// The spelling used in Git notes and by the CLI, either `accepted` or
    /// `rejected`.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Accepted => "accepted",
            Self::Rejected => "rejected",
        }
    }
}

impl fmt::Display for Decision {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// The text didn’t match either spelling of a [`Decision`].
#[derive(Debug, thiserror::Error, Eq, PartialEq)]
#[error("unknown decision {0:?}; expected accepted or rejected")]
pub struct DecisionParseError(String);

impl FromStr for Decision {
    type Err = DecisionParseError;
    fn from_str(raw: &str) -> Result<Self, Self::Err> {
        match raw {
            "accepted" => Ok(Self::Accepted),
            "rejected" => Ok(Self::Rejected),
            _ => Err(DecisionParseError(raw.to_string())),
        }
    }
}

/// Why a name couldn’t be recorded as the [`Decider`].
#[derive(Clone, Debug, Eq, PartialEq, thiserror::Error)]
pub enum DeciderError {
    /// No name was supplied.
    #[error("decider must not be empty")]
    Empty,
    /// The name exceeds [`MAX_DECIDER_BYTES`] bytes.
    #[error("decider is {byte_len} bytes, exceeding the {max_bytes}-byte limit")]
    TooLong { byte_len: usize, max_bytes: usize },
    /// The name contains a NUL byte.
    #[error("decider contains an embedded NUL byte")]
    EmbeddedNul,
}

/// Who made the decision. For example, when Alice runs `bailiff plan decide`
/// with `USER=alice`, the CLI records `cli:alice` by default. Bailiff stores
/// the supplied name verbatim.
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub struct Decider(String);

impl Decider {
    /// Check that a name is nonempty, fits in [`MAX_DECIDER_BYTES`] bytes and
    /// contains no NUL.
    pub fn try_new(decider: impl Into<String>) -> Result<Self, DeciderError> {
        let decider = decider.into();
        if decider.is_empty() {
            return Err(DeciderError::Empty);
        }
        if decider.len() > MAX_DECIDER_BYTES {
            return Err(DeciderError::TooLong {
                byte_len: decider.len(),
                max_bytes: MAX_DECIDER_BYTES,
            });
        }
        // Programs that read the note may treat a NUL as the end of the name.
        if decider.as_bytes().contains(&0) {
            return Err(DeciderError::EmbeddedNul);
        }
        Ok(Self(decider))
    }

    /// The name as it appears in the note.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for Decider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl Serialize for Decider {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for Decider {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        Self::try_new(raw).map_err(serde::de::Error::custom)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // --- Decision enum -------------------------------------------------------

    // A decision must have the same spelling in JSON and on the command line.
    #[test]
    fn decision_text_projections_agree_for_every_variant() {
        for d in [Decision::Accepted, Decision::Rejected] {
            let s = d.as_str();
            assert_eq!(d.to_string(), s, "Display disagrees with as_str");
            let json = serde_json::to_string(&d).unwrap();
            assert_eq!(
                json,
                format!("\"{s}\""),
                "serde serialises differently from as_str"
            );
            let parsed: Decision = s.parse().unwrap();
            assert_eq!(parsed, d, "FromStr does not invert as_str");
        }
    }

    // Even if the parser and writer change together, existing notes must
    // still be readable.
    #[test]
    fn decision_wire_form_is_pinned() {
        assert_eq!(Decision::Accepted.as_str(), "accepted");
        assert_eq!(Decision::Rejected.as_str(), "rejected");
    }

    // Writ’s `rejected_restart` would suggest a rejected plan starts again.
    #[test]
    fn decision_from_str_rejects_unknown_and_legacy_spellings() {
        for bad in [
            "",
            "ACCEPTED",
            "rejected_restart",
            "Rejected",
            "accept",
            "reject",
        ] {
            assert!(
                bad.parse::<Decision>().is_err(),
                "FromStr should have rejected {bad:?}"
            );
        }
    }

    #[test]
    fn decision_round_trips_through_json() {
        for d in [Decision::Accepted, Decision::Rejected] {
            let bytes = serde_json::to_vec(&d).unwrap();
            let back: Decision = serde_json::from_slice(&bytes).unwrap();
            assert_eq!(back, d);
        }
    }

    #[test]
    fn decision_json_rejects_unknown_variant() {
        assert!(serde_json::from_str::<Decision>("\"rejected_restart\"").is_err());
        assert!(serde_json::from_str::<Decision>("\"accept\"").is_err());
    }

    // --- Decider newtype -----------------------------------------------------

    #[test]
    fn decider_accepts_typical_attribution_strings() {
        for ok in [
            "cli:alice",
            "cli:unknown",
            "agent:6f7c3e1f-1c5e-4b1d-9b6c-1f1c2b3d4e5f",
            "a",
            &"x".repeat(MAX_DECIDER_BYTES),
        ] {
            let parsed = Decider::try_new(ok)
                .unwrap_or_else(|e| panic!("expected {ok:?} to parse, got {e}"));
            assert_eq!(parsed.as_str(), ok);
        }
    }

    #[test]
    fn decider_rejects_empty_too_long_and_embedded_nul() {
        assert!(matches!(Decider::try_new(""), Err(DeciderError::Empty)));
        let oversize = "x".repeat(MAX_DECIDER_BYTES + 1);
        assert!(matches!(
            Decider::try_new(&oversize),
            Err(DeciderError::TooLong { .. })
        ));
        assert!(matches!(
            Decider::try_new("cli:al\0ce"),
            Err(DeciderError::EmbeddedNul)
        ));
    }

    #[test]
    fn decider_serializes_as_plain_string() {
        let d = Decider::try_new("cli:alice").unwrap();
        let json = serde_json::to_string(&d).unwrap();
        assert_eq!(json, "\"cli:alice\"");
        let back: Decider = serde_json::from_str(&json).unwrap();
        assert_eq!(back, d);
    }

    // Deserialising a name must check the same rules as constructing one.
    #[test]
    fn decider_deserialization_runs_validation() {
        assert!(serde_json::from_str::<Decider>("\"\"").is_err());
        let oversize = format!("\"{}\"", "x".repeat(MAX_DECIDER_BYTES + 1));
        assert!(serde_json::from_str::<Decider>(&oversize).is_err());
        assert!(serde_json::from_str::<Decider>("\"cli:al\\u0000ce\"").is_err());
    }

    #[test]
    fn decider_display_matches_as_str() {
        let d = Decider::try_new("cli:alice").unwrap();
        assert_eq!(format!("{d}"), d.as_str());
    }
}
