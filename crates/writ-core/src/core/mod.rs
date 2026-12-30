//! The data shared by Writ's agents, broker and audit log. A [`SessionRecord`]
//! identifies the conversation. When the agent sends a [`CapabilityRequest`], the
//! policy engine produces a [`PolicyDecision`]. A [`CredentialGrant`] records any
//! credential the broker actually issues.

mod agent_vm;
mod capability_set;
mod decision;
mod grant;
mod model;
mod network_health;
mod notes_ref;
mod pf_counters;
#[cfg(test)]
mod pf_packet_model;
mod pf_readback;
mod request;
mod session;
mod sha256_hex;
mod signing;

pub use agent_vm::{
    AgentFirewallNetwork, AgentNetwork, AgentNetworkPool, AgentVmConfigError, BrokerPort,
    BrokerPortRange, BrokerPorts, CidrParseError, IPV4_IFACE_DENY_LABEL, IPV6_IFACE_DENY_LABEL,
    IpFamily, Ipv4Cidr, Ipv6Cidr, PfAllowRule, PfAnchorName, PfCidr, PfDenyRule, PfHost,
    PfInterface, PfInterfaceDenyRule, PfRule, PfRuleset, render_pf, session_attached_pf_ruleset,
    session_firewall_pf_ruleset, session_pf_ruleset,
};
pub use capability_set::CapabilitySet;
pub use decision::{
    GITHUB_INSTALLATION_TOKEN_MAX_SECONDS, GitHubGrantedScope, GitHubPermissions, GrantedScope,
    MetadataAccess, PolicyDecision, TtlError, TtlSeconds,
};
pub use grant::CredentialGrant;
pub use model::{MAX_MODEL_ID_BYTES, ModelId, ModelIdError, ModelVendor};
pub use network_health::NetworkHealth;
pub use notes_ref::{NotesRef, NotesRefError};
pub use pf_counters::{
    PfCounterDelta, PfCounterDeltaError, PfCounterKey, PfCounterSnapshot, PfCounters,
    PfCountersParseError, parse_pf_verbose_readback,
};
pub use pf_readback::{
    PfReadbackParseError, PfReadbackRule, is_valid_label, parse_pf_readback, render_pf_readback,
};
pub use request::{CapabilityRequest, GitHubRequest};
pub use session::{AgentKind, SessionRecord};
pub use sha256_hex::{Sha256Hex, Sha256HexError};
pub use signing::{SshKeyFingerprint, SshKeyFingerprintError, SshSignature, SshSignatureError};

use serde::{Deserialize, Serialize};

// --- Nominal IDs ------------------------------------------------------

/// Define a distinct ID type backed by a UUID. A session ID and a request ID share
/// the same format, but a function that expects one cannot receive the other. The
/// generated type supports parsing, display and serialisation.
///
/// ```ignore
/// writ_core::uuid_id!(
///     /// Docs for the id.
///     PlanId
/// );
/// ```
#[macro_export]
macro_rules! uuid_id {
    ($(#[$meta:meta])* $name:ident) => {
        $(#[$meta])*
        #[derive(Copy, Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
        pub struct $name($crate::__uuid::Uuid);

        impl $name {
            // A `Default` impl would silently mint a fresh random UUID,
            // which is a surprising meaning of "default value". Keep
            // generation explicit.
            /// Generate a fresh random ID.
            #[allow(clippy::new_without_default)]
            pub fn new() -> Self {
                Self($crate::__uuid::Uuid::new_v4())
            }
            /// Wrap an existing UUID without changing its value.
            pub fn from_uuid(u: $crate::__uuid::Uuid) -> Self {
                Self(u)
            }
            /// Return the underlying UUID.
            pub fn as_uuid(self) -> $crate::__uuid::Uuid {
                self.0
            }
        }

        impl ::std::fmt::Display for $name {
            fn fmt(&self, f: &mut ::std::fmt::Formatter<'_>) -> ::std::fmt::Result {
                ::std::fmt::Display::fmt(&self.0, f)
            }
        }

        impl ::std::str::FromStr for $name {
            type Err = $crate::__uuid::Error;
            fn from_str(s: &str) -> Result<Self, Self::Err> {
                Ok(Self($crate::__uuid::Uuid::parse_str(s)?))
            }
        }

        impl $crate::__serde::Serialize for $name {
            fn serialize<S: $crate::__serde::Serializer>(
                &self,
                serializer: S,
            ) -> Result<S::Ok, S::Error> {
                $crate::__serde::Serialize::serialize(&self.0, serializer)
            }
        }

        impl<'de> $crate::__serde::Deserialize<'de> for $name {
            fn deserialize<D: $crate::__serde::Deserializer<'de>>(
                deserializer: D,
            ) -> Result<Self, D::Error> {
                $crate::__serde::Deserialize::deserialize(deserializer).map(Self)
            }
        }
    };
}

uuid_id!(
    /// Broker-issued identity for one agent conversation.
    SessionId
);
uuid_id!(
    /// Identifies one capability request from an agent.
    RequestId
);
uuid_id!(
    /// Identifies a credential grant. Use this to link an observed action to the
    /// credential the broker issued.
    Jti
);
uuid_id!(
    /// Identifies one attempt to approve a staged push. A retry gets a fresh
    /// attempt ID while the original push keeps its request ID.
    ApproveAttemptId
);

// --- Timestamp --------------------------------------------------------

/// Milliseconds since the Unix epoch in UTC. Two events can share a timestamp, so
/// use a separate tie-breaker when their order matters.
#[derive(Copy, Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(transparent)]
pub struct UnixMillis(i64);

impl UnixMillis {
    /// Read the current UTC time to millisecond precision.
    pub fn now() -> Self {
        // `unix_timestamp_nanos` is i128; dividing by 1_000_000 lands us in
        // i64 millisecond space for any plausible calendar date.
        let nanos = time::OffsetDateTime::now_utc().unix_timestamp_nanos();
        Self((nanos / 1_000_000) as i64)
    }
    /// Construct a timestamp from milliseconds since the Unix epoch.
    pub fn from_millis(v: i64) -> Self {
        Self(v)
    }
    /// Return milliseconds since the Unix epoch.
    pub fn as_millis(self) -> i64 {
        self.0
    }
    /// Convert whole seconds since the Unix epoch to milliseconds. Values outside
    /// the representable range saturate at the nearest limit.
    pub fn from_seconds(s: i64) -> Self {
        Self(s.saturating_mul(1000))
    }
    /// Round down to whole Unix seconds. For example, one millisecond before the
    /// epoch becomes `-1`.
    pub fn as_seconds_floor(self) -> i64 {
        self.0.div_euclid(1000)
    }
}

impl std::fmt::Display for UnixMillis {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.0.fmt(f)
    }
}

// --- RepoRef ----------------------------------------------------------

/// A GitHub repository written as `owner/name`. Parsing and serialisation preserve
/// the spelling of both parts.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub struct RepoRef {
    pub owner: String,
    pub name: String,
}

impl RepoRef {
    /// Compare repositories as GitHub does, ignoring ASCII case in the owner and
    /// name. For example, `WoofWare/writ` matches `woofware/Writ`. Use `==` to
    /// check the exact spelling.
    pub fn matches(&self, other: &Self) -> bool {
        self.canonicalise() == other.canonicalise()
    }

    /// Return a lowercase key for comparisons or lookups. For example, canonicalise
    /// both the configured allowlist and the repository returned by GitHub before
    /// looking for a match.
    pub fn canonicalise(&self) -> CanonicalRepoRef {
        CanonicalRepoRef {
            owner: self.owner.to_ascii_lowercase(),
            name: self.name.to_ascii_lowercase(),
        }
    }
}

/// A repository key from [`RepoRef::canonicalise`]. Comparing or hashing these keys
/// ignores differences in ASCII case while leaving the original [`RepoRef`]
/// unchanged.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub struct CanonicalRepoRef {
    owner: String,
    name: String,
}

impl std::fmt::Display for CanonicalRepoRef {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}/{}", self.owner, self.name)
    }
}

impl std::fmt::Display for RepoRef {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}/{}", self.owner, self.name)
    }
}

/// A repository name needs one slash with a nonempty owner and name on either side.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum RepoRefParseError {
    #[error("expected 'owner/name', got '{0}'")]
    Malformed(String),
}

impl std::str::FromStr for RepoRef {
    type Err = RepoRefParseError;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let (owner, name) = s
            .split_once('/')
            .ok_or_else(|| RepoRefParseError::Malformed(s.to_string()))?;
        if owner.is_empty() || name.is_empty() || name.contains('/') {
            return Err(RepoRefParseError::Malformed(s.to_string()));
        }
        Ok(Self {
            owner: owner.to_string(),
            name: name.to_string(),
        })
    }
}

impl Serialize for RepoRef {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for RepoRef {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let s = String::deserialize(d)?;
        s.parse().map_err(serde::de::Error::custom)
    }
}

// --- GitHubAccess -----------------------------------------------------

/// Access level for a GitHub App permission.
#[derive(Copy, Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GitHubAccess {
    Read,
    Write,
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::str::FromStr;

    #[test]
    fn repo_ref_parses_well_formed() {
        let r: RepoRef = "smaug123/writ".parse().unwrap();
        assert_eq!(r.owner, "smaug123");
        assert_eq!(r.name, "writ");
        assert_eq!(r.to_string(), "smaug123/writ");
    }

    #[test]
    fn repo_ref_rejects_malformed() {
        for bad in ["no-slash", "/name", "owner/", "a/b/c", "", "/"] {
            assert!(
                RepoRef::from_str(bad).is_err(),
                "expected parse failure for {bad:?}"
            );
        }
    }

    #[test]
    fn repo_ref_serde_is_bare_string() {
        let r = RepoRef {
            owner: "o".into(),
            name: "n".into(),
        };
        let j = serde_json::to_string(&r).unwrap();
        assert_eq!(j, r#""o/n""#);
        let back: RepoRef = serde_json::from_str(&j).unwrap();
        assert_eq!(back, r);
    }

    #[test]
    fn matches_is_case_insensitive_but_eq_is_not() {
        let a = RepoRef {
            owner: "Smaug123".into(),
            name: "Writ".into(),
        };
        let b = RepoRef {
            owner: "smaug123".into(),
            name: "writ".into(),
        };
        assert!(a.matches(&b));
        assert!(b.matches(&a));
        assert_ne!(
            a, b,
            "PartialEq must stay exact so callers asserting exact preservation still work"
        );
        assert_eq!(
            a.canonicalise(),
            b.canonicalise(),
            "canonical projections must collapse case"
        );
    }

    #[test]
    fn matches_rejects_different_owner_or_name() {
        let r = RepoRef {
            owner: "o".into(),
            name: "n".into(),
        };
        assert!(!r.matches(&RepoRef {
            owner: "o".into(),
            name: "m".into(),
        }));
        assert!(!r.matches(&RepoRef {
            owner: "p".into(),
            name: "n".into(),
        }));
    }

    #[test]
    fn canonical_repo_ref_lowercases_and_displays() {
        let r = RepoRef {
            owner: "Smaug123".into(),
            name: "Writ".into(),
        };
        let c = r.canonicalise();
        assert_eq!(c.to_string(), "smaug123/writ");
    }

    #[test]
    fn canonical_repo_ref_hash_is_case_insensitive() {
        use std::collections::HashSet;
        let mut set = HashSet::new();
        set.insert(
            RepoRef {
                owner: "Smaug123".into(),
                name: "Writ".into(),
            }
            .canonicalise(),
        );
        // A differently-cased `RepoRef` must canonicalise to the same key.
        assert!(
            set.contains(
                &RepoRef {
                    owner: "smaug123".into(),
                    name: "writ".into(),
                }
                .canonicalise()
            )
        );
    }

    #[test]
    fn ids_are_freshly_unique() {
        let a = SessionId::new();
        let b = SessionId::new();
        assert_ne!(a, b);
    }

    proptest::proptest! {
        /// The shape every `uuid_id!` type shares, checked on one of them:
        /// `Display` is the canonical hyphenated form, which `FromStr`
        /// and `Deserialize` both accept, and the wire form is that bare
        /// string.
        #[test]
        fn uuid_id_roundtrips_through_string_and_wire(raw in proptest::prelude::any::<u128>()) {
            let id = SessionId::from_uuid(uuid::Uuid::from_u128(raw));
            let text = id.to_string();
            proptest::prop_assert_eq!(&text, &id.as_uuid().hyphenated().to_string());
            proptest::prop_assert_eq!(text.parse::<SessionId>().unwrap(), id);
            let wire = serde_json::to_string(&id).unwrap();
            proptest::prop_assert_eq!(&wire, &format!("{text:?}"));
            proptest::prop_assert_eq!(serde_json::from_str::<SessionId>(&wire).unwrap(), id);
            proptest::prop_assert_eq!(format!("{id:?}"), format!("SessionId({text})"));
        }
    }

    #[test]
    fn unix_millis_serialises_as_integer() {
        let t = UnixMillis::from_millis(1_700_000_000_123);
        assert_eq!(serde_json::to_string(&t).unwrap(), "1700000000123");
    }

    #[test]
    fn unix_millis_seconds_conversion_is_exact_at_boundaries() {
        let t = UnixMillis::from_seconds(1_700_000_000);
        assert_eq!(t.as_millis(), 1_700_000_000_000);
        assert_eq!(t.as_seconds_floor(), 1_700_000_000);
    }

    #[test]
    fn unix_millis_seconds_floor_truncates_towards_minus_infinity() {
        // Negative timestamps are unusual but possible; `div_euclid`
        // guarantees we round toward minus infinity so a pre-epoch ms
        // value doesn't silently round the wrong way.
        assert_eq!(UnixMillis::from_millis(1_500).as_seconds_floor(), 1);
        assert_eq!(UnixMillis::from_millis(-1).as_seconds_floor(), -1);
        assert_eq!(UnixMillis::from_millis(-1_000).as_seconds_floor(), -1);
    }

    #[test]
    fn github_access_serialises_snake_case() {
        assert_eq!(
            serde_json::to_string(&GitHubAccess::Read).unwrap(),
            r#""read""#
        );
        assert_eq!(
            serde_json::to_string(&GitHubAccess::Write).unwrap(),
            r#""write""#
        );
    }
}
