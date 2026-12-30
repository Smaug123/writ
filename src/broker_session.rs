//! The host writes two files for each `writd broker` process. A
//! [`BrokerSessionSpec`] tells the broker which session to serve and where to
//! listen. A separate file supplies the bearer token. These readers check
//! both files before the broker starts serving.

use std::net::Ipv4Addr;
use std::path::Path;

use crate::core::{BrokerPort, CidrParseError, Ipv4Cidr, SessionId};
use crate::vm_http::{VmHttpBearerToken, VmHttpConfigError};

/// An absolute path inside the broker VM, for example
/// `/writ/session/broker.log.jsonl`. The host can check its spelling, but
/// only the guest can resolve it.
#[derive(Debug, Clone, Eq, PartialEq)]
pub struct GuestAbsPath(String);

/// Why the path can’t be used inside the broker VM.
#[derive(Debug, thiserror::Error)]
pub enum GuestAbsPathError {
    #[error("guest path is empty")]
    Empty,
    #[error("guest path {0:?} is not absolute (must start with '/')")]
    NotAbsolute(String),
    #[error("guest path {0:?} contains an interior NUL byte")]
    InteriorNul(String),
}

impl GuestAbsPath {
    /// Require a path starting with `/` and containing no NUL bytes.
    pub fn new(raw: impl Into<String>) -> Result<Self, GuestAbsPathError> {
        let raw = raw.into();
        if raw.is_empty() {
            return Err(GuestAbsPathError::Empty);
        }
        if !raw.starts_with('/') {
            return Err(GuestAbsPathError::NotAbsolute(raw));
        }
        if raw.contains('\0') {
            return Err(GuestAbsPathError::InteriorNul(raw));
        }
        Ok(Self(raw))
    }

    /// The guest path as written in the session file.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Borrow the path for use inside the guest.
    pub fn as_path(&self) -> &Path {
        Path::new(&self.0)
    }
}

/// The settings the host supplies for one broker session. The broker checks
/// the port against its own configuration before it listens.
#[derive(Debug, Clone, Eq, PartialEq)]
pub struct BrokerSessionSpec {
    /// The session the host already opened in the audit database.
    pub session_id: SessionId,
    /// The subnet the agent VM connects from.
    pub agent_ipv4_cidr: Ipv4Cidr,
    /// The IPv4 address the broker should listen on.
    pub bind_addr: Ipv4Addr,
    /// The fixed port for this session. Parsing rejects zero.
    pub broker_port: u16,
    /// Where the broker publishes a [ready
    /// file](crate::broker_protocol::BrokerReadyDoc) once it is serving. The
    /// host watches the same file through the shared mount.
    pub ready_file: GuestAbsPath,
    /// Where the broker writes JSON log entries for the host to forward.
    pub log_file: GuestAbsPath,
}

/// The session file format this broker reads and writes. Change this together
/// with the schema and [`crate::broker_protocol::BROKER_PROTOCOL_VERSION`].
pub const SUPPORTED_SESSION_SPEC_VERSION: u32 = 2;

#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct RawBrokerSessionSpec {
    version: u32,
    session_id: String,
    agent_ipv4_cidr: String,
    bind_addr: String,
    broker_port: u16,
    ready_file: String,
    log_file: String,
}

// Read just the version first. A newer host may send extra fields, and the
// operator should see a version mismatch before we try to interpret those
// fields.
#[derive(serde::Deserialize)]
struct SessionSpecVersion {
    version: u32,
}

#[derive(Debug, thiserror::Error)]
pub enum BrokerSessionSpecError {
    #[error("cannot read session spec {path}: {source}")]
    Read {
        path: String,
        #[source]
        source: std::io::Error,
    },
    #[error("session spec is not valid JSON: {0}")]
    Json(serde_json::Error),
    #[error(
        "unsupported session spec version {0}: this broker speaks a different \
         session-spec schema; rebuild the broker image"
    )]
    UnsupportedVersion(u32),
    #[error("session spec session_id is invalid: {0}")]
    SessionId(String),
    #[error("session spec agent_ipv4_cidr {raw:?} is invalid: {source}")]
    Cidr {
        raw: String,
        #[source]
        source: CidrParseError,
    },
    #[error("session spec bind_addr {0:?} is not a valid IPv4 address")]
    BindAddr(String),
    #[error("session spec broker_port must be non-zero")]
    ZeroPort,
    #[error("session spec {field} is not a valid guest path: {source}")]
    GuestPath {
        field: &'static str,
        #[source]
        source: GuestAbsPathError,
    },
}

impl BrokerSessionSpec {
    /// Build a session description on the host. Supply the paths as they will
    /// appear inside the VM.
    pub fn new(
        session_id: SessionId,
        agent_ipv4_cidr: Ipv4Cidr,
        bind_addr: Ipv4Addr,
        broker_port: BrokerPort,
        ready_file: GuestAbsPath,
        log_file: GuestAbsPath,
    ) -> Self {
        Self {
            session_id,
            agent_ipv4_cidr,
            bind_addr,
            broker_port: broker_port.get(),
            ready_file,
            log_file,
        }
    }

    /// Encode the session for [`Self::parse_json`] using the current schema.
    pub fn to_json(&self) -> String {
        let raw = RawBrokerSessionSpec {
            version: SUPPORTED_SESSION_SPEC_VERSION,
            session_id: self.session_id.to_string(),
            agent_ipv4_cidr: self.agent_ipv4_cidr.to_string(),
            bind_addr: self.bind_addr.to_string(),
            broker_port: self.broker_port,
            ready_file: self.ready_file.as_str().to_string(),
            log_file: self.log_file.as_str().to_string(),
        };
        serde_json::to_string(&raw).expect("a broker session spec always serialises")
    }

    /// Decode the settings, rejecting an unsupported version, unknown fields
    /// or invalid values.
    pub fn parse_json(raw: &str) -> Result<Self, BrokerSessionSpecError> {
        // Check for an incompatible host before enforcing this version’s
        // field names.
        let SessionSpecVersion { version } =
            serde_json::from_str(raw).map_err(BrokerSessionSpecError::Json)?;
        if version != SUPPORTED_SESSION_SPEC_VERSION {
            return Err(BrokerSessionSpecError::UnsupportedVersion(version));
        }
        let raw: RawBrokerSessionSpec =
            serde_json::from_str(raw).map_err(BrokerSessionSpecError::Json)?;
        let session_id = raw
            .session_id
            .parse::<SessionId>()
            .map_err(|e| BrokerSessionSpecError::SessionId(e.to_string()))?;
        let agent_ipv4_cidr = raw.agent_ipv4_cidr.parse::<Ipv4Cidr>().map_err(|source| {
            BrokerSessionSpecError::Cidr {
                raw: raw.agent_ipv4_cidr.clone(),
                source,
            }
        })?;
        let bind_addr = raw
            .bind_addr
            .parse::<Ipv4Addr>()
            .map_err(|_| BrokerSessionSpecError::BindAddr(raw.bind_addr.clone()))?;
        if raw.broker_port == 0 {
            return Err(BrokerSessionSpecError::ZeroPort);
        }
        let ready_file = GuestAbsPath::new(raw.ready_file).map_err(|source| {
            BrokerSessionSpecError::GuestPath {
                field: "ready_file",
                source,
            }
        })?;
        let log_file = GuestAbsPath::new(raw.log_file).map_err(|source| {
            BrokerSessionSpecError::GuestPath {
                field: "log_file",
                source,
            }
        })?;
        Ok(Self {
            session_id,
            agent_ipv4_cidr,
            bind_addr,
            broker_port: raw.broker_port,
            ready_file,
            log_file,
        })
    }

    /// Read and validate a UTF-8 JSON session file.
    pub fn read_file(path: &Path) -> Result<Self, BrokerSessionSpecError> {
        let raw = std::fs::read_to_string(path).map_err(|source| BrokerSessionSpecError::Read {
            path: path.display().to_string(),
            source,
        })?;
        Self::parse_json(&raw)
    }
}

/// Why the broker couldn’t read the token for this session.
#[derive(Debug, thiserror::Error)]
pub enum BearerTokenFileError {
    #[error("cannot read bearer token file {path}: {source}")]
    Read {
        path: String,
        #[source]
        source: std::io::Error,
    },
    #[error("bearer token file {0} is empty")]
    Empty(String),
    #[error(
        "bearer token file {0} must be a single line with no interior whitespace \
         (the token is per-session runtime material, not a config field)"
    )]
    Malformed(String),
    #[error("bearer token file {path} contains an invalid token: {source}")]
    Invalid {
        path: String,
        #[source]
        source: VmHttpConfigError,
    },
}

/// Read a single bearer token from `path`. The file may end with LF, CRLF or
/// CR. An empty token, extra line or any other whitespace is an error.
pub fn read_bearer_token_file(path: &Path) -> Result<VmHttpBearerToken, BearerTokenFileError> {
    let raw = std::fs::read_to_string(path).map_err(|source| BearerTokenFileError::Read {
        path: path.display().to_string(),
        source,
    })?;
    let token = raw.strip_suffix('\n').unwrap_or(&raw);
    let token = token.strip_suffix('\r').unwrap_or(token);
    if token.is_empty() {
        return Err(BearerTokenFileError::Empty(path.display().to_string()));
    }
    if token.chars().any(char::is_whitespace) {
        return Err(BearerTokenFileError::Malformed(path.display().to_string()));
    }
    VmHttpBearerToken::new(token).map_err(|source| BearerTokenFileError::Invalid {
        path: path.display().to_string(),
        source,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    fn valid_spec_json(overrides: &str) -> String {
        format!(
            r#"{{"version":2,"session_id":"51b8fd0f-6c10-454c-b0e6-7df1d60e2e6d",
                 "agent_ipv4_cidr":"192.168.252.0/24","bind_addr":"0.0.0.0",
                 "broker_port":18080,"ready_file":"/writ/session/ready",
                 "log_file":"/writ/session/broker.log.jsonl"{overrides}}}"#
        )
    }

    #[test]
    fn parses_a_valid_session_spec() {
        let spec = BrokerSessionSpec::parse_json(&valid_spec_json("")).unwrap();
        assert_eq!(
            spec.session_id,
            "51b8fd0f-6c10-454c-b0e6-7df1d60e2e6d"
                .parse::<SessionId>()
                .unwrap()
        );
        assert_eq!(
            spec.agent_ipv4_cidr,
            Ipv4Cidr::new(Ipv4Addr::new(192, 168, 252, 0), 24).unwrap()
        );
        assert_eq!(spec.bind_addr, Ipv4Addr::UNSPECIFIED);
        assert_eq!(spec.broker_port, 18080);
        assert_eq!(spec.ready_file.as_str(), "/writ/session/ready");
        assert_eq!(spec.log_file.as_str(), "/writ/session/broker.log.jsonl");
    }

    #[test]
    fn spec_round_trips_through_json() {
        let spec = BrokerSessionSpec::new(
            "51b8fd0f-6c10-454c-b0e6-7df1d60e2e6d"
                .parse::<SessionId>()
                .unwrap(),
            Ipv4Cidr::new(Ipv4Addr::new(192, 168, 252, 0), 24).unwrap(),
            Ipv4Addr::UNSPECIFIED,
            BrokerPort::new(18080).unwrap(),
            GuestAbsPath::new("/writ/session/ready").unwrap(),
            GuestAbsPath::new("/writ/session/broker.log.jsonl").unwrap(),
        );
        let parsed = BrokerSessionSpec::parse_json(&spec.to_json()).unwrap();
        assert_eq!(parsed, spec);
    }

    #[test]
    fn rejects_unsupported_version() {
        // 3 is above the supported version, so the version gate fires before the
        // body is even parsed (the doc omits the v2 path fields on purpose).
        let json = r#"{"version":3,"session_id":"51b8fd0f-6c10-454c-b0e6-7df1d60e2e6d","agent_ipv4_cidr":"192.168.252.0/24","bind_addr":"0.0.0.0","broker_port":18080}"#;
        assert!(matches!(
            BrokerSessionSpec::parse_json(json),
            Err(BrokerSessionSpecError::UnsupportedVersion(3))
        ));
    }

    #[test]
    fn rejects_unknown_fields() {
        // A fully valid v2 spec plus one stray field: within a supported version,
        // an unknown field is still a hard error (host-typo detection).
        let json = valid_spec_json(r#","surprise":true"#);
        assert!(matches!(
            BrokerSessionSpec::parse_json(&json),
            Err(BrokerSessionSpecError::Json(_))
        ));
    }

    #[test]
    fn newer_version_with_added_field_reports_unsupported_version_not_unknown_field() {
        // A future broker will add fields to the spec alongside a version bump. An
        // older broker reading that spec must report a clean version mismatch (the
        // host turns it into "rebuild the image"), NOT an opaque unknown-field JSON
        // error — so the version gate has to run *before* the strict body parse.
        let json = r#"{"version":3,"session_id":"51b8fd0f-6c10-454c-b0e6-7df1d60e2e6d","agent_ipv4_cidr":"192.168.252.0/24","bind_addr":"0.0.0.0","broker_port":18080,"future_field":"whatever"}"#;
        assert!(
            matches!(
                BrokerSessionSpec::parse_json(json),
                Err(BrokerSessionSpecError::UnsupportedVersion(3))
            ),
            "got {:?}",
            BrokerSessionSpec::parse_json(json)
        );
    }

    #[test]
    fn rejects_missing_guest_path_fields() {
        // A v2 doc that omits a required guest-path field is a hard error (the
        // strict body parse catches the missing field within the supported version).
        let no_ready = r#"{"version":2,"session_id":"51b8fd0f-6c10-454c-b0e6-7df1d60e2e6d","agent_ipv4_cidr":"192.168.252.0/24","bind_addr":"0.0.0.0","broker_port":18080,"log_file":"/writ/session/broker.log.jsonl"}"#;
        assert!(matches!(
            BrokerSessionSpec::parse_json(no_ready),
            Err(BrokerSessionSpecError::Json(_))
        ));
    }

    #[test]
    fn rejects_non_absolute_guest_path() {
        // A syntactically fine but relative guest path is rejected as a typed
        // GuestPath error naming the field.
        let json = valid_spec_json("").replace("/writ/session/ready", "relative/ready");
        assert!(matches!(
            BrokerSessionSpec::parse_json(&json),
            Err(BrokerSessionSpecError::GuestPath {
                field: "ready_file",
                ..
            })
        ));
    }

    #[test]
    fn guest_abs_path_rejects_empty_and_relative() {
        assert!(matches!(
            GuestAbsPath::new(""),
            Err(GuestAbsPathError::Empty)
        ));
        assert!(matches!(
            GuestAbsPath::new("relative/path"),
            Err(GuestAbsPathError::NotAbsolute(_))
        ));
        assert!(matches!(
            GuestAbsPath::new("/has/\0/nul"),
            Err(GuestAbsPathError::InteriorNul(_))
        ));
        assert_eq!(GuestAbsPath::new("/ok").unwrap().as_str(), "/ok");
    }

    proptest! {
        /// Any version other than the supported one is refused as a clean version
        /// mismatch — regardless of whatever else the document carries, including
        /// fields a future schema might add — because the version gate precedes the
        /// strict body parse. It is never a `Json` body error.
        #[test]
        fn any_other_version_is_unsupported_not_a_body_error(
            version in any::<u32>()
                .prop_filter("not the supported version", |v| *v != SUPPORTED_SESSION_SPEC_VERSION),
            include_extra in any::<bool>(),
        ) {
            let extra = if include_extra { r#","future_field":{"nested":[1,2,3]}"# } else { "" };
            let json = format!(
                r#"{{"version":{version},"session_id":"51b8fd0f-6c10-454c-b0e6-7df1d60e2e6d","agent_ipv4_cidr":"192.168.252.0/24","bind_addr":"0.0.0.0","broker_port":18080{extra}}}"#
            );
            prop_assert!(
                matches!(
                    BrokerSessionSpec::parse_json(&json),
                    Err(BrokerSessionSpecError::UnsupportedVersion(v)) if v == version
                ),
                "version {version} (extra={include_extra}) -> {:?}",
                BrokerSessionSpec::parse_json(&json)
            );
        }
    }

    #[test]
    fn rejects_bad_session_id() {
        // Corrupt exactly one field of an otherwise-valid v2 spec so the version
        // gate passes and the body validation is what rejects it.
        let json =
            valid_spec_json("").replace("51b8fd0f-6c10-454c-b0e6-7df1d60e2e6d", "not-a-uuid");
        assert!(matches!(
            BrokerSessionSpec::parse_json(&json),
            Err(BrokerSessionSpecError::SessionId(_))
        ));
    }

    #[test]
    fn rejects_bad_cidr() {
        for cidr in [
            "192.168.252.0",
            "192.168.252.0/33",
            "192.168.252.5/24",
            "nope/24",
        ] {
            let json = valid_spec_json("").replace("192.168.252.0/24", cidr);
            assert!(
                matches!(
                    BrokerSessionSpec::parse_json(&json),
                    Err(BrokerSessionSpecError::Cidr { .. })
                ),
                "cidr {cidr:?} should be rejected"
            );
        }
    }

    #[test]
    fn rejects_bad_bind_addr_and_zero_port() {
        let bad_addr =
            valid_spec_json("").replace(r#""bind_addr":"0.0.0.0""#, r#""bind_addr":"not-an-ip""#);
        assert!(matches!(
            BrokerSessionSpec::parse_json(&bad_addr),
            Err(BrokerSessionSpecError::BindAddr(_))
        ));
        let zero_port = valid_spec_json("").replace(r#""broker_port":18080"#, r#""broker_port":0"#);
        assert!(matches!(
            BrokerSessionSpec::parse_json(&zero_port),
            Err(BrokerSessionSpecError::ZeroPort)
        ));
    }

    fn write_token(contents: &str) -> tempfile::NamedTempFile {
        use std::io::Write as _;
        let mut f = tempfile::NamedTempFile::new().unwrap();
        f.write_all(contents.as_bytes()).unwrap();
        f.flush().unwrap();
        f
    }

    #[test]
    fn reads_token_stripping_one_trailing_newline() {
        for contents in ["writ-vm-abc123", "writ-vm-abc123\n", "writ-vm-abc123\r\n"] {
            let f = write_token(contents);
            let token = read_bearer_token_file(f.path()).unwrap();
            assert_eq!(token.as_str(), "writ-vm-abc123", "contents {contents:?}");
        }
    }

    #[test]
    fn rejects_empty_token_file() {
        for contents in ["", "\n"] {
            let f = write_token(contents);
            assert!(
                matches!(
                    read_bearer_token_file(f.path()),
                    Err(BearerTokenFileError::Empty(_))
                ),
                "contents {contents:?} should be empty"
            );
        }
    }

    #[test]
    fn rejects_token_with_interior_whitespace_or_extra_lines() {
        for contents in [
            "writ-vm abc",
            "writ-vm-abc\nmore",
            "writ-vm-abc\n\n",
            "writ-vm-abc\textra",
        ] {
            let f = write_token(contents);
            assert!(
                matches!(
                    read_bearer_token_file(f.path()),
                    Err(BearerTokenFileError::Malformed(_))
                ),
                "contents {contents:?} should be malformed"
            );
        }
    }

    #[test]
    fn rejects_token_with_invalid_bytes() {
        // A control byte that survives the whitespace check but is not a valid
        // bearer-token byte must be rejected by VmHttpBearerToken::new.
        let f = write_token("writ-vm-\u{007f}");
        assert!(matches!(
            read_bearer_token_file(f.path()),
            Err(BearerTokenFileError::Invalid { .. })
        ));
    }
}
