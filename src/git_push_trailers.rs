//! Add Git trailers to commits the broker recreates on GitHub. A trailer can
//! identify the operator for the entire push, name the original commit in the
//! guest’s bundle, or credit a model that worked on the change.

use crate::core::{ModelId, ModelVendor};

/// How to fill in one trailer for each recreated commit.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum TrailerSource {
    /// Repeat the same key and value for every commit.
    Fixed {
        key: TrailerKey,
        value: TrailerValue,
    },
    /// Use the current commit’s original ID as the value.
    OriginalCommitSha { key: TrailerKey },
}

/// A `Co-Authored-By: <model> <noreply address>` trailer for a model that
/// worked on the change.
///
/// Claude Code writes names like `Claude Opus 5.6`, so we do the same.
/// Otherwise a commit where the agent had already added a trailer would credit
/// the model twice. If we don't recognise a name, use it unchanged.
fn co_authored_by(vendor: ModelVendor, model: &ModelId) -> TrailerSource {
    let (name, email) = match vendor {
        ModelVendor::Anthropic => (
            claude_display_name(model.as_str()).unwrap_or_else(|| model.to_string()),
            "noreply@anthropic.com",
        ),
        ModelVendor::OpenAi => (model.to_string(), "noreply@openai.com"),
    };
    TrailerSource::Fixed {
        key: TrailerKey::new("Co-Authored-By").expect("a literal trailer key"),
        value: TrailerValue::new(format!("{name} <{email}>"))
            .expect("a model id holds no control byte"),
    }
}

/// A trailer for each model, in the same order. Two model names can refer to the
/// same model, such as `claude-haiku-5-5` with and without a release date. Only
/// credit it once.
pub fn co_authors(models: &[(ModelVendor, ModelId)]) -> Vec<TrailerSource> {
    let mut trailers = Vec::new();
    for (vendor, model) in models {
        let trailer = co_authored_by(*vendor, model);
        if !trailers.contains(&trailer) {
            trailers.push(trailer);
        }
    }
    trailers
}

/// Turn `claude-opus-5-6` into `Claude Opus 5.6`. The name can end with a
/// release date. This also handles older names such as
/// `claude-3-5-sonnet-20241022`.
fn claude_display_name(id: &str) -> Option<String> {
    let mut parts: Vec<&str> = id.strip_prefix("claude-")?.split('-').collect();
    let digits = |part: &str| !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit());
    if parts
        .last()
        .is_some_and(|part| part.len() == 8 && digits(part))
    {
        parts.pop();
    }
    let (version, family): (Vec<&str>, Vec<&str>) = parts.into_iter().partition(|p| digits(p));
    let [family] = family[..] else { return None };
    let mut letters = family.chars();
    let first = letters.next()?;
    if !family.bytes().all(|b| b.is_ascii_lowercase())
        || !(1..=2).contains(&version.len())
        || version.iter().any(|part| part.len() > 2)
    {
        return None;
    }
    Some(format!(
        "Claude {}{} {}",
        first.to_ascii_uppercase(),
        letters.as_str(),
        version.join(".")
    ))
}

/// The key before the colon in a Git trailer, such as `Co-authored-by`.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub struct TrailerKey(String);

/// The text after the trailer key. Spaces at either end are preserved.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub struct TrailerValue(String);

/// Why a trailer key was rejected.
#[derive(Debug, thiserror::Error, Eq, PartialEq)]
pub enum TrailerKeyError {
    #[error("trailer key must not be empty")]
    Empty,
    #[error("trailer key must start with an ASCII letter: {0:?}")]
    InvalidStart(String),
    #[error(
        "trailer key must contain only ASCII letters, digits, or '-' after the first byte: {0:?}"
    )]
    InvalidByte(String),
}

/// Why a trailer value was rejected.
#[derive(Debug, thiserror::Error, Eq, PartialEq)]
pub enum TrailerValueError {
    #[error("trailer value must not be empty")]
    Empty,
    #[error("trailer value must not contain '\\n', '\\r', or '\\0'")]
    ContainsControlByte,
}

impl TrailerSource {
    /// The trailer key, common to both variants.
    pub fn key(&self) -> &TrailerKey {
        match self {
            TrailerSource::Fixed { key, .. } | TrailerSource::OriginalCommitSha { key } => key,
        }
    }
}

impl TrailerKey {
    /// Require an ASCII letter followed by any number of ASCII letters, digits or
    /// hyphens.
    pub fn new(raw: impl Into<String>) -> Result<Self, TrailerKeyError> {
        let raw = raw.into();
        if raw.is_empty() {
            return Err(TrailerKeyError::Empty);
        }
        let mut bytes = raw.bytes();
        // Cannot panic: emptiness ruled out above.
        let first = bytes.next().expect("non-empty");
        if !first.is_ascii_alphabetic() {
            return Err(TrailerKeyError::InvalidStart(raw));
        }
        for byte in bytes {
            if !is_trailer_key_byte(byte) {
                return Err(TrailerKeyError::InvalidByte(raw));
            }
        }
        Ok(Self(raw))
    }

    /// The key without a colon.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TrailerValue {
    /// Accept a nonempty value without newlines, carriage returns or NULs.
    pub fn new(raw: impl Into<String>) -> Result<Self, TrailerValueError> {
        let raw = raw.into();
        if raw.is_empty() {
            return Err(TrailerValueError::Empty);
        }
        if raw.bytes().any(|b| matches!(b, b'\n' | b'\r' | b'\0')) {
            return Err(TrailerValueError::ContainsControlByte);
        }
        Ok(Self(raw))
    }

    /// The value with its original spacing.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Display for TrailerKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.0.fmt(f)
    }
}

impl std::fmt::Display for TrailerValue {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.0.fmt(f)
    }
}

fn is_trailer_key_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'-'
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    #[test]
    fn a_model_with_two_names_is_credited_once() {
        let models = [
            "claude-haiku-5-5-20261001",
            "claude-opus-5-6",
            "claude-haiku-5-5",
        ]
        .map(|id| (ModelVendor::Anthropic, ModelId::try_new(id).unwrap()));
        assert_eq!(co_authors(&models), co_authors(&models[..2]));
        assert_eq!(co_authors(&models).len(), 2);
    }

    #[test]
    fn co_authored_by_names_models_as_people_know_them() {
        let trailer =
            |vendor, id: &str| match co_authored_by(vendor, &ModelId::try_new(id).unwrap()) {
                TrailerSource::Fixed { key, value } => format!("{key}: {value}"),
                other => panic!("{other:?}"),
            };
        for (id, name) in [
            ("claude-opus-5-6", "Claude Opus 5.6"),
            ("claude-haiku-5-5-20261001", "Claude Haiku 5.5"),
            ("claude-sonnet-4-20250514", "Claude Sonnet 4"),
            ("claude-3-5-sonnet-20241022", "Claude Sonnet 3.5"),
            // Leave a name unchanged if we don't recognise its format.
            ("claude-opus-latest", "claude-opus-latest"),
            ("claude-opus-5-6-1", "claude-opus-5-6-1"),
            ("claude-", "claude-"),
            ("claude-5", "claude-5"),
            ("opus", "opus"),
        ] {
            assert_eq!(
                trailer(ModelVendor::Anthropic, id),
                format!("Co-Authored-By: {name} <noreply@anthropic.com>"),
            );
        }
        assert_eq!(
            trailer(ModelVendor::OpenAi, "gpt-6-astra"),
            "Co-Authored-By: gpt-6-astra <noreply@openai.com>",
        );
    }

    proptest! {
        /// Any model name that we can store also works in a trailer, and stays
        /// on one line.
        #[test]
        fn co_authored_by_is_total(id in "(claude-)?[A-Za-z0-9._:/@-]{1,40}") {
            for vendor in [ModelVendor::Anthropic, ModelVendor::OpenAi] {
                let TrailerSource::Fixed { value, .. } =
                    co_authored_by(vendor, &ModelId::try_new(id.clone()).unwrap())
                else {
                    panic!("a co-author is the same on every commit");
                };
                prop_assert_eq!(value.as_str().matches(" <").count(), 1);
                prop_assert!(value.as_str().ends_with('>'));
            }
        }
    }

    #[test]
    fn trailer_source_exposes_its_key() {
        let fixed = TrailerSource::Fixed {
            key: TrailerKey::new("X-Writ-Session").unwrap(),
            value: TrailerValue::new("abc-123").unwrap(),
        };
        let derived = TrailerSource::OriginalCommitSha {
            key: TrailerKey::new("X-Writ-Source-Commit").unwrap(),
        };
        assert_eq!(fixed.key().as_str(), "X-Writ-Session");
        assert_eq!(derived.key().as_str(), "X-Writ-Source-Commit");
    }

    #[test]
    fn trailer_key_accepts_conventional_shapes() {
        for raw in [
            "Co-authored-by",
            "Signed-off-by",
            "X-Writ-Session",
            "K9",
            "a",
        ] {
            let key = TrailerKey::new(raw).expect(raw);
            assert_eq!(key.as_str(), raw);
        }
    }

    #[test]
    fn trailer_key_rejects_empty() {
        assert_eq!(TrailerKey::new(""), Err(TrailerKeyError::Empty));
    }

    #[test]
    fn trailer_key_rejects_leading_digit_or_dash() {
        let leading_digit = TrailerKey::new("9-foo").unwrap_err();
        assert!(matches!(leading_digit, TrailerKeyError::InvalidStart(_)));
        let leading_dash = TrailerKey::new("-foo").unwrap_err();
        assert!(matches!(leading_dash, TrailerKeyError::InvalidStart(_)));
    }

    #[test]
    fn trailer_key_rejects_colon_space_and_other_bytes() {
        for raw in ["foo:", "foo bar", "foo_bar", "føø", "foo\n"] {
            let err = TrailerKey::new(raw).unwrap_err();
            assert!(
                matches!(err, TrailerKeyError::InvalidByte(_)),
                "expected InvalidByte for {raw:?}, got {err:?}"
            );
        }
    }

    #[test]
    fn trailer_value_accepts_utf8_and_preserves_whitespace() {
        let value = TrailerValue::new("  Octocat <octocat@example.com>  ").unwrap();
        assert_eq!(value.as_str(), "  Octocat <octocat@example.com>  ");
        let utf8 = TrailerValue::new("Ångström <a@example.com>").unwrap();
        assert_eq!(utf8.as_str(), "Ångström <a@example.com>");
    }

    #[test]
    fn trailer_value_rejects_empty() {
        assert_eq!(TrailerValue::new(""), Err(TrailerValueError::Empty));
    }

    #[test]
    fn trailer_value_rejects_control_bytes() {
        for raw in ["line\nfeed", "carriage\rreturn", "nul\0byte"] {
            assert_eq!(
                TrailerValue::new(raw),
                Err(TrailerValueError::ContainsControlByte),
                "{raw:?} should be rejected",
            );
        }
    }

    fn valid_key_strategy() -> impl Strategy<Value = String> {
        // Pin a small finite generator: 1 leading ASCII letter, 0..=15
        // body bytes from the alnum+dash alphabet. Keeps shrinking
        // tractable without ceding coverage of the validation rule.
        let leading = "[A-Za-z]";
        let body = "[A-Za-z0-9-]{0,15}";
        (leading, body).prop_map(|(a, b)| format!("{a}{b}"))
    }

    fn valid_value_strategy() -> impl Strategy<Value = String> {
        // Reject the three control bytes; otherwise accept arbitrary
        // non-empty unicode. `prop_filter_map` keeps the constraint
        // visible at the strategy site.
        ".{1,32}".prop_filter_map("contains control bytes", |s| {
            if s.bytes().any(|b| matches!(b, b'\n' | b'\r' | b'\0')) {
                None
            } else {
                Some(s)
            }
        })
    }

    proptest! {
        #[test]
        fn trailer_key_round_trips_for_valid_alphabet(raw in valid_key_strategy()) {
            let key = TrailerKey::new(raw.clone()).expect("strategy produces valid keys");
            prop_assert_eq!(key.as_str(), raw);
        }

        #[test]
        fn trailer_value_round_trips_for_valid_inputs(raw in valid_value_strategy()) {
            let value = TrailerValue::new(raw.clone()).expect("strategy produces valid values");
            prop_assert_eq!(value.as_str(), raw);
        }

        #[test]
        fn trailer_value_always_rejects_control_bytes(
            prefix in ".{0,8}",
            ctrl in prop::sample::select(vec!['\n', '\r', '\0']),
            suffix in ".{0,8}",
        ) {
            let raw = format!("{prefix}{ctrl}{suffix}");
            prop_assert_eq!(
                TrailerValue::new(raw),
                Err(TrailerValueError::ContainsControlByte),
            );
        }
    }
}
