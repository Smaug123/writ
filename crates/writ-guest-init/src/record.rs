//! Read and write the single line PID 1 sends the host before starting a
//! workload.
//!
//! The host watches the container log for [`RECORD_PREFIX`]. When the initializer
//! has dropped its privileges and can receive the release signal, it writes
//! [`GuestInitRecord::SecurityReady`]. If a step fails, it writes
//! [`GuestInitRecord::HandoffFailed`] and exits without starting the workload.
//!
//! Readiness has one fixed spelling per protocol version, independent of the
//! workload’s arguments. The host checks that version before releasing the guest.
//! Parsing a record alone does not check compatibility.
//!
//! ```
//! use writ_guest_init::record::{GuestInitRecord, ISOLATION_ABI_VERSION, SECURITY_READY_LINE};
//!
//! let record = GuestInitRecord::parse(SECURITY_READY_LINE)?;
//! assert_eq!(record, GuestInitRecord::SecurityReady { abi: ISOLATION_ABI_VERSION });
//! # Ok::<(), writ_guest_init::record::RecordParseError>(())
//! ```

/// The first word of each initializer record in the container log.
pub const RECORD_PREFIX: &str = "writ-agent-vm-guest-init";

/// The version the host expects in both the ready record and the image’s
/// [`ISOLATION_ABI_LABEL`]. Change it when the protocol changes.
pub const ISOLATION_ABI_VERSION: u32 = parse_abi_version_file(ISOLATION_ABI_VERSION_FILE);

/// The OCI label that declares which isolation protocol an image supports. Any
/// image can set this label. The host checks the manifest digest separately to
/// identify the image.
pub const ISOLATION_ABI_LABEL: &str = trim_one_newline(ISOLATION_ABI_LABEL_FILE);

// Nix reads the same file to set the image label, so the version on the image
// matches the version the initializer prints.
const ISOLATION_ABI_VERSION_FILE: &str = include_str!("../isolation-abi-version");

// Share the label name with the Nix build so the host can find it in `container
// inspect`.
const ISOLATION_ABI_LABEL_FILE: &str = include_str!("../isolation-abi-label");

/// Require one nonempty line of printable ASCII at compile time and strip its
/// trailing newline.
const fn trim_one_newline(text: &str) -> &str {
    let bytes = text.as_bytes();
    assert!(
        !bytes.is_empty() && bytes[bytes.len() - 1] == b'\n',
        "isolation-abi-label must end in exactly one newline"
    );
    let len = bytes.len() - 1;
    assert!(len > 0, "isolation-abi-label is empty");
    let mut i = 0;
    while i < len {
        let b = bytes[i];
        assert!(
            b > 0x20 && b < 0x7f,
            "isolation-abi-label must be one line of printable, space-free ASCII"
        );
        i += 1;
    }
    // Each byte is ASCII, so this split falls on a UTF-8 boundary.
    let (head, _) = text.split_at(len);
    head
}

/// Read decimal digits and one trailing newline at compile time. Reject leading
/// zeroes.
const fn parse_abi_version_file(text: &str) -> u32 {
    let bytes = text.as_bytes();
    assert!(
        !bytes.is_empty() && bytes[bytes.len() - 1] == b'\n',
        "isolation-abi-version must end in exactly one newline"
    );
    let digits = bytes.len() - 1;
    assert!(digits > 0, "isolation-abi-version is empty");
    assert!(
        digits == 1 || bytes[0] != b'0',
        "isolation-abi-version has a leading zero"
    );
    let mut value: u32 = 0;
    let mut i = 0;
    while i < digits {
        let b = bytes[i];
        assert!(b.is_ascii_digit(), "isolation-abi-version is not decimal");
        value = match value.checked_mul(10) {
            Some(v) => v,
            None => panic!("isolation-abi-version overflows u32"),
        };
        value = match value.checked_add((b - b'0') as u32) {
            Some(v) => v,
            None => panic!("isolation-abi-version overflows u32"),
        };
        i += 1;
    }
    value
}

/// The maximum length of a failure reason in UTF-8 bytes.
pub const MAX_MESSAGE_BYTES: usize = 400;

/// Maximum size of either record in bytes, excluding the line terminator.
pub const MAX_RECORD_BYTES: usize = 512;

/// The reason a handoff failed. Use [`BoundedMessage::new`] to fit a diagnostic
/// onto one log line. Use [`BoundedMessage::parse`] to check text received from
/// the guest without changing it.
#[derive(Clone, Debug, Eq, PartialEq, Hash, PartialOrd, Ord)]
pub struct BoundedMessage(String);

/// Why a received failure message was rejected.
#[derive(Clone, Debug, Eq, PartialEq, thiserror::Error)]
pub enum BoundedMessageError {
    #[error("message is {len} bytes, over the {MAX_MESSAGE_BYTES}-byte bound")]
    TooLong { len: usize },
    /// `position` counts characters from zero.
    #[error("message contains a control byte at position {position}")]
    ControlByte { position: usize },
}

impl BoundedMessage {
    /// Replace control characters with spaces and keep as many whole characters
    /// as fit in [`MAX_MESSAGE_BYTES`] bytes.
    pub fn new(text: &str) -> Self {
        let sanitized: String = text
            .chars()
            .map(|c| if c.is_control() { ' ' } else { c })
            .collect();
        let mut end = 0;
        for (index, c) in sanitized.char_indices() {
            let next = index + c.len_utf8();
            if next > MAX_MESSAGE_BYTES {
                break;
            }
            end = next;
        }
        Self(sanitized[..end].to_string())
    }

    /// Reject text that exceeds [`MAX_MESSAGE_BYTES`] bytes or contains a control
    /// character.
    pub fn parse(text: &str) -> Result<Self, BoundedMessageError> {
        if text.len() > MAX_MESSAGE_BYTES {
            return Err(BoundedMessageError::TooLong { len: text.len() });
        }
        if let Some(position) = text.chars().position(|c| c.is_control()) {
            return Err(BoundedMessageError::ControlByte { position });
        }
        Ok(Self(text.to_string()))
    }

    /// The exact message to include after `reason=`.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// A record the initializer writes to stdout.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum GuestInitRecord {
    /// PID 1 has given up its privileges and is ready for release. `abi`
    /// identifies the isolation protocol it implements.
    SecurityReady { abi: u32 },
    /// Setup failed. The initializer will exit without starting the workload.
    HandoffFailed {
        /// Zero-based step in the plan. A failure to block the release signal
        /// before the first step also reports zero.
        step_index: usize,
        /// A diagnostic suitable for a single log line.
        message: BoundedMessage,
    },
}

/// The tag word that follows the prefix for [`GuestInitRecord::SecurityReady`].
const TAG_SECURITY_READY: &str = "security-ready";
/// The tag word that follows the prefix for [`GuestInitRecord::HandoffFailed`].
const TAG_HANDOFF_FAILED: &str = "handoff-failed";

/// Why a line is not a [`GuestInitRecord`].
#[derive(Clone, Debug, Eq, PartialEq, thiserror::Error)]
pub enum RecordParseError {
    #[error("input contains a newline; a record is a single line")]
    ContainsNewline,
    #[error("input is {len} bytes, over the {MAX_RECORD_BYTES}-byte bound")]
    TooLong { len: usize },
    #[error("line does not begin with the record prefix {RECORD_PREFIX:?}")]
    MissingPrefix,
    #[error("line has a prefix but no record tag")]
    MissingTag,
    #[error("unknown record tag {0:?}")]
    UnknownTag(String),
    #[error("field {field} is missing")]
    MissingField { field: &'static str },
    #[error("field {field} value {value:?} is not {kind}")]
    BadField {
        field: &'static str,
        value: String,
        kind: &'static str,
    },
    #[error("the {tag} record has trailing data: {rest:?}")]
    TrailingData { tag: &'static str, rest: String },
    #[error("the failure reason is not a bounded message: {0}")]
    BadReason(#[from] BoundedMessageError),
}

impl GuestInitRecord {
    /// The record as one line, without a trailing newline. Always at most
    /// [`MAX_RECORD_BYTES`] bytes.
    pub fn render(&self) -> String {
        match self {
            Self::SecurityReady { abi } => {
                format!("{RECORD_PREFIX} {TAG_SECURITY_READY} abi={abi}")
            }
            Self::HandoffFailed {
                step_index,
                message,
            } => {
                format!(
                    "{RECORD_PREFIX} {TAG_HANDOFF_FAILED} step={step_index} reason={}",
                    message.as_str()
                )
            }
        }
    }

    /// Parse one record without its trailing newline. Reject unknown tags,
    /// missing or malformed fields and lines longer than [`MAX_RECORD_BYTES`]. A
    /// ready record ends after the version. In a failure record, everything after
    /// `reason=` belongs to the diagnostic, including spaces.
    pub fn parse(line: &str) -> Result<Self, RecordParseError> {
        if line.contains('\n') {
            return Err(RecordParseError::ContainsNewline);
        }
        if line.len() > MAX_RECORD_BYTES {
            return Err(RecordParseError::TooLong { len: line.len() });
        }
        let rest = line
            .strip_prefix(RECORD_PREFIX)
            .ok_or(RecordParseError::MissingPrefix)?;
        let rest = rest
            .strip_prefix(' ')
            .ok_or(RecordParseError::MissingPrefix)?;
        let (tag, body) = match rest.split_once(' ') {
            Some((tag, body)) => (tag, body),
            None => (rest, ""),
        };
        match tag {
            TAG_SECURITY_READY => {
                let abi_token = body
                    .strip_prefix("abi=")
                    .ok_or(RecordParseError::MissingField { field: "abi" })?;
                let (abi_value, trailing) = match abi_token.split_once(' ') {
                    Some((value, trailing)) => (value, Some(trailing)),
                    None => (abi_token, None),
                };
                let abi = abi_value
                    .parse::<u32>()
                    .map_err(|_| RecordParseError::BadField {
                        field: "abi",
                        value: abi_value.to_string(),
                        kind: "a u32",
                    })?;
                if let Some(trailing) = trailing {
                    return Err(RecordParseError::TrailingData {
                        tag: TAG_SECURITY_READY,
                        rest: trailing.to_string(),
                    });
                }
                Ok(Self::SecurityReady { abi })
            }
            TAG_HANDOFF_FAILED => {
                let after_step = body
                    .strip_prefix("step=")
                    .ok_or(RecordParseError::MissingField { field: "step" })?;
                let (step_value, after_step) = after_step
                    .split_once(' ')
                    .ok_or(RecordParseError::MissingField { field: "reason" })?;
                let step_index =
                    step_value
                        .parse::<usize>()
                        .map_err(|_| RecordParseError::BadField {
                            field: "step",
                            value: step_value.to_string(),
                            kind: "a usize",
                        })?;
                let reason = after_step
                    .strip_prefix("reason=")
                    .ok_or(RecordParseError::MissingField { field: "reason" })?;
                let message = BoundedMessage::parse(reason)?;
                Ok(Self::HandoffFailed {
                    step_index,
                    message,
                })
            }
            "" => Err(RecordParseError::MissingTag),
            other => Err(RecordParseError::UnknownTag(other.to_string())),
        }
    }
}

/// The ready line for [`ISOLATION_ABI_VERSION`], without a trailing newline.
pub const SECURITY_READY_LINE: &str = "writ-agent-vm-guest-init security-ready abi=1";

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    /// Check the initializer’s output against the literal line the host expects.
    #[test]
    fn the_ready_line_is_the_spelled_out_constant() {
        let record = GuestInitRecord::SecurityReady {
            abi: ISOLATION_ABI_VERSION,
        };
        assert_eq!(render_bounded(&record), SECURITY_READY_LINE);
        assert_eq!(GuestInitRecord::parse(SECURITY_READY_LINE), Ok(record));
        assert_eq!(ISOLATION_ABI_VERSION, 1);
    }

    #[test]
    fn the_version_file_is_the_canonical_spelling_of_the_constant() {
        // The image builder trims the final newline and uses the rest as the
        // label value. Check the exact decimal spelling.
        assert_eq!(
            ISOLATION_ABI_VERSION_FILE,
            format!("{ISOLATION_ABI_VERSION}\n")
        );
    }

    /// Render a record and check that it fits within the host’s read limit.
    fn render_bounded(record: &GuestInitRecord) -> String {
        let line = record.render();
        assert!(
            line.len() <= MAX_RECORD_BYTES,
            "record renders to {} bytes, over the {MAX_RECORD_BYTES} bound: {line:?}",
            line.len()
        );
        assert!(!line.contains('\n'), "a record is a single line: {line:?}");
        line
    }

    fn arb_message() -> impl Strategy<Value = BoundedMessage> {
        // Include control characters and messages much longer than the limit.
        prop_oneof![
            any::<String>(),
            "[\\x00-\\x7f]{0,600}",
            "reason=.* step= abi=".prop_map(|s| s.repeat(30)),
        ]
        .prop_map(|s| BoundedMessage::new(&s))
    }

    fn arb_record() -> impl Strategy<Value = GuestInitRecord> {
        prop_oneof![
            any::<u32>().prop_map(|abi| GuestInitRecord::SecurityReady { abi }),
            (any::<usize>(), arb_message()).prop_map(|(step_index, message)| {
                GuestInitRecord::HandoffFailed {
                    step_index,
                    message,
                }
            }),
        ]
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(2000))]

        /// `new` always produces valid UTF-8 within the byte limit and without
        /// control characters.
        #[test]
        fn new_bounds_and_flattens_any_input(raw in any::<String>()) {
            let message = BoundedMessage::new(&raw);
            prop_assert!(message.as_str().len() <= MAX_MESSAGE_BYTES);
            prop_assert!(message.as_str().chars().all(|c| !c.is_control()));
            // The host must accept any message the initializer can send.
            prop_assert_eq!(BoundedMessage::parse(message.as_str()), Ok(message));
        }

        /// `new` preserves messages the parser already accepts.
        #[test]
        fn new_preserves_an_already_valid_message(
            text in "[ -~]{0,400}",
        ) {
            let message = BoundedMessage::new(&text);
            prop_assert_eq!(message.as_str(), &text);
        }

        /// Parsing a rendered record should recover the same value.
        #[test]
        fn render_then_parse_is_identity(record in arb_record()) {
            let line = render_bounded(&record);
            prop_assert_eq!(GuestInitRecord::parse(&line), Ok(record));
        }

        /// For a given protocol version the ready line must be identical for
        /// every workload command.
        #[test]
        fn the_ready_record_is_independent_of_the_wrapped_argv(
            _argv in proptest::collection::vec(any::<String>(), 0..8),
        ) {
            let record = GuestInitRecord::SecurityReady { abi: ISOLATION_ABI_VERSION };
            prop_assert_eq!(record.render(), SECURITY_READY_LINE);
        }

        /// Parsing arbitrary text must never panic. Every accepted record should
        /// survive rendering and parsing again.
        #[test]
        fn arbitrary_text_never_panics_and_round_trips_when_it_parses(line in ".*") {
            if let Ok(record) = GuestInitRecord::parse(&line) {
                prop_assert_eq!(GuestInitRecord::parse(&record.render()), Ok(record));
            }
        }
    }

    /// Check which error the parser reports for each malformed line.
    #[test]
    fn every_rejection_is_specific() {
        use RecordParseError::*;
        let cases: &[(&str, RecordParseError)] = &[
            ("nope", MissingPrefix),
            ("writ-agent-vm-guest-init", MissingPrefix),
            ("writ-agent-vm-guest-init ", MissingTag),
            (
                "writ-agent-vm-guest-init mystery x=1",
                UnknownTag("mystery".to_string()),
            ),
            (
                "writ-agent-vm-guest-init security-ready",
                MissingField { field: "abi" },
            ),
            (
                "writ-agent-vm-guest-init security-ready abi=x",
                BadField {
                    field: "abi",
                    value: "x".to_string(),
                    kind: "a u32",
                },
            ),
            (
                "writ-agent-vm-guest-init security-ready abi=1 extra",
                TrailingData {
                    tag: TAG_SECURITY_READY,
                    rest: "extra".to_string(),
                },
            ),
            (
                "writ-agent-vm-guest-init handoff-failed reason=x",
                MissingField { field: "step" },
            ),
            (
                "writ-agent-vm-guest-init handoff-failed step=2",
                MissingField { field: "reason" },
            ),
            (
                "writ-agent-vm-guest-init handoff-failed step=two reason=x",
                BadField {
                    field: "step",
                    value: "two".to_string(),
                    kind: "a usize",
                },
            ),
            ("line one\nline two", ContainsNewline),
        ];
        for (line, expected) in cases {
            assert_eq!(
                GuestInitRecord::parse(line),
                Err(expected.clone()),
                "{line:?}"
            );
        }
    }

    /// Spaces and `=` in a failure reason belong to the message.
    #[test]
    fn a_failure_reason_may_contain_spaces_and_equals() {
        let record = GuestInitRecord::HandoffFailed {
            step_index: 7,
            message: BoundedMessage::new(
                "chown /run/writ-agent-vm: Operation not permitted (os error 1)",
            ),
        };
        let line = render_bounded(&record);
        assert_eq!(GuestInitRecord::parse(&line), Ok(record));
    }

    /// Check the size limit before parsing the fields.
    #[test]
    fn an_over_long_line_is_rejected() {
        let line = format!(
            "{RECORD_PREFIX} {TAG_HANDOFF_FAILED} step=0 reason={}",
            "x".repeat(MAX_RECORD_BYTES)
        );
        assert!(line.len() > MAX_RECORD_BYTES);
        assert_eq!(
            GuestInitRecord::parse(&line),
            Err(RecordParseError::TooLong { len: line.len() })
        );
    }

    /// A ready line never parses as a failure and vice versa.
    #[test]
    fn the_two_records_are_distinguishable() {
        let ready = GuestInitRecord::SecurityReady { abi: 1 }.render();
        let failed = GuestInitRecord::HandoffFailed {
            step_index: 0,
            message: BoundedMessage::new("boom"),
        }
        .render();
        assert!(matches!(
            GuestInitRecord::parse(&ready),
            Ok(GuestInitRecord::SecurityReady { .. })
        ));
        assert!(matches!(
            GuestInitRecord::parse(&failed),
            Ok(GuestInitRecord::HandoffFailed { .. })
        ));
    }
}
