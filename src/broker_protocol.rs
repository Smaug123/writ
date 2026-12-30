//! How the host checks that a broker VM can serve its requests.
//!
//! Once `writd broker` is listening, it publishes a [`BrokerReadyDoc`] with
//! its protocol version and port. The host checks both. If the versions
//! differ, rebuild the broker image alongside the host. A broker that exits
//! before writing the file is detected separately by
//! [`crate::broker_vm_runner`].

use serde::{Deserialize, Serialize};

/// The protocol version the host expects and the broker image reports.
///
/// Bump this when a change requires rebuilding the broker image. This
/// includes the `writd broker` arguments, session and ready files, the
/// configuration the broker reads and the HTTP routes and responses it serves
/// to the guest. For example, a change to
/// [`crate::vm_git::VM_HTTP_CONTRACT_VERSION`] affects what the broker
/// reports to the agent.
pub const BROKER_PROTOCOL_VERSION: u32 = 7;

/// Version assigned to a ready file containing only a port. No current broker
/// uses version zero, so the host can diagnose a stale image.
pub const LEGACY_PROTOCOL_VERSION: u32 = 0;

/// What a running broker publishes for the host. Readers tolerate extra
/// fields so they can report a version mismatch even when a newer broker has
/// added information.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BrokerReadyDoc {
    /// The [`BROKER_PROTOCOL_VERSION`] built into the broker.
    pub protocol_version: u32,
    /// The port the broker bound. It must match the host’s request.
    pub broker_port: u16,
    /// Optional build name for diagnostics. Use `protocol_version` to check
    /// compatibility.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub writd_build: Option<String>,
}

/// Why the host couldn’t read the broker’s readiness message.
#[derive(Debug, thiserror::Error)]
pub enum BrokerReadyDocError {
    #[error("broker ready file is empty")]
    Empty,
    #[error("broker ready file is neither the versioned JSON document nor a legacy bare port: {0}")]
    Malformed(String),
}

impl BrokerReadyDoc {
    /// Build a ready document for this binary and the port it bound.
    pub fn current(broker_port: u16) -> Self {
        Self {
            protocol_version: BROKER_PROTOCOL_VERSION,
            broker_port,
            writd_build: Some(concat!("writd ", env!("CARGO_PKG_VERSION")).to_string()),
        }
    }

    /// Encode one line of JSON including the final newline.
    pub fn to_ready_file(&self) -> String {
        // A plain struct of a u32, u16, and optional string never fails to
        // serialise.
        format!(
            "{}\n",
            serde_json::to_string(self).expect("BrokerReadyDoc serialises")
        )
    }

    /// Read a JSON document or a bare port number. A bare port gets
    /// [`LEGACY_PROTOCOL_VERSION`]. Callers still need to check the version
    /// and port.
    pub fn parse(contents: &str) -> Result<Self, BrokerReadyDocError> {
        let trimmed = contents.trim();
        if trimmed.is_empty() {
            return Err(BrokerReadyDocError::Empty);
        }
        if let Ok(doc) = serde_json::from_str::<BrokerReadyDoc>(trimmed) {
            return Ok(doc);
        }
        if let Ok(port) = trimmed.parse::<u16>() {
            return Ok(Self {
                protocol_version: LEGACY_PROTOCOL_VERSION,
                broker_port: port,
                writd_build: None,
            });
        }
        Err(BrokerReadyDocError::Malformed(
            trimmed.chars().take(200).collect(),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    #[test]
    fn current_stamps_the_compiled_version() {
        let doc = BrokerReadyDoc::current(18085);
        assert_eq!(doc.protocol_version, BROKER_PROTOCOL_VERSION);
        assert_eq!(doc.broker_port, 18085);
        assert!(doc.writd_build.is_some());
    }

    #[test]
    fn legacy_bare_port_parses_as_version_zero() {
        // The exact form a pre-handshake broker wrote: "<port>\n".
        let doc = BrokerReadyDoc::parse("18085\n").unwrap();
        assert_eq!(doc.protocol_version, LEGACY_PROTOCOL_VERSION);
        assert_eq!(doc.broker_port, 18085);
        assert_eq!(doc.writd_build, None);
        // ...and 0 always mismatches a real version, so the gate fires.
        assert_ne!(doc.protocol_version, BROKER_PROTOCOL_VERSION);
    }

    #[test]
    fn empty_and_garbage_are_rejected() {
        assert!(matches!(
            BrokerReadyDoc::parse("   \n"),
            Err(BrokerReadyDocError::Empty)
        ));
        assert!(matches!(
            BrokerReadyDoc::parse("not a port and not json"),
            Err(BrokerReadyDocError::Malformed(_))
        ));
    }

    #[test]
    fn unknown_fields_are_tolerated_and_version_recovered() {
        // A newer broker's doc with an extra field must still yield the version so
        // the host can report the mismatch (not fail to parse).
        let doc =
            BrokerReadyDoc::parse(r#"{"protocol_version":7,"broker_port":18085,"future":true}"#)
                .unwrap();
        assert_eq!(doc.protocol_version, 7);
        assert_eq!(doc.broker_port, 18085);
    }

    proptest! {
        /// The on-disk form round-trips: parsing what the broker writes yields the
        /// same document.
        #[test]
        fn ready_doc_round_trips(
            protocol_version in any::<u32>(),
            broker_port in any::<u16>(),
            writd_build in proptest::option::of(".*"),
        ) {
            let doc = BrokerReadyDoc { protocol_version, broker_port, writd_build };
            let parsed = BrokerReadyDoc::parse(&doc.to_ready_file()).unwrap();
            prop_assert_eq!(parsed, doc);
        }

        /// Any bare u16 is read as a legacy (version-0) doc carrying that port.
        #[test]
        fn bare_port_is_legacy(port in any::<u16>()) {
            let doc = BrokerReadyDoc::parse(&format!("{port}\n")).unwrap();
            prop_assert_eq!(doc.protocol_version, LEGACY_PROTOCOL_VERSION);
            prop_assert_eq!(doc.broker_port, port);
        }
    }
}
