use super::{GitHubAccess, RepoRef};
use serde::{Deserialize, Serialize};

/// GitHub grants read access to repository metadata. The corresponding request is
/// [`super::GitHubRequest::Metadata`].
#[derive(Copy, Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MetadataAccess {
    Read,
}

/// What policy permits for one request. Even after a grant decision, issuing the
/// credential can still fail.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "result")]
pub enum PolicyDecision {
    /// Allow the broker to issue a credential with these permissions and maximum
    /// lifetime.
    Grant {
        scope: GrantedScope,
        ttl: TtlSeconds,
    },
    /// Refuse the request and tell the agent why.
    Deny { reason: String },
}

/// Maximum lifetime of a grant in seconds, from 1 to 3,600 inclusive. Configuration
/// values must satisfy the same bounds.
///
/// The broker checks the backend's expiry against this limit with a small allowance
/// for clock skew. To find when a credential actually expires, use the grant's
/// `expires_at` field.
#[derive(Copy, Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(try_from = "i64", into = "i64")]
pub struct TtlSeconds(i64);

impl TryFrom<i64> for TtlSeconds {
    type Error = TtlError;
    fn try_from(v: i64) -> Result<Self, Self::Error> {
        Self::new(v)
    }
}

impl From<TtlSeconds> for i64 {
    fn from(t: TtlSeconds) -> Self {
        t.0
    }
}

/// Maximum TTL for a GitHub App installation token.
pub const GITHUB_INSTALLATION_TOKEN_MAX_SECONDS: i64 = 3600;

impl TtlSeconds {
    /// Check the requested lifetime against
    /// [`GITHUB_INSTALLATION_TOKEN_MAX_SECONDS`]. Zero and negative values are
    /// errors.
    pub fn new(seconds: i64) -> Result<Self, TtlError> {
        if seconds <= 0 {
            return Err(TtlError::NonPositive(seconds));
        }
        if seconds > GITHUB_INSTALLATION_TOKEN_MAX_SECONDS {
            return Err(TtlError::TooLong {
                got: seconds,
                max: GITHUB_INSTALLATION_TOKEN_MAX_SECONDS,
            });
        }
        Ok(Self(seconds))
    }
    /// Return the lifetime in whole seconds.
    pub fn as_i64(self) -> i64 {
        self.0
    }
}

/// Why a requested credential lifetime is outside the permitted range.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum TtlError {
    #[error("TTL must be positive, got {0}")]
    NonPositive(i64),
    #[error("TTL must not exceed {max} seconds, got {got}")]
    TooLong { got: i64, max: i64 },
}

/// The actions a credential permits and the backend where they apply.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "backend", content = "scope")]
pub enum GrantedScope {
    // `rename_all = "snake_case"` would turn `GitHub` into `git_hub`, which is
    // surprising for a wire format. Name it explicitly.
    #[serde(rename = "github")]
    GitHub(GitHubGrantedScope),
}

/// The repository and permissions covered by a GitHub grant.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct GitHubGrantedScope {
    pub repository: RepoRef,
    pub permissions: GitHubPermissions,
}

/// GitHub App permissions the broker understands. An omitted field requests no
/// access for that resource. Unknown permission names cause deserialisation to
/// fail.
#[derive(Clone, Debug, Eq, PartialEq, Default, Serialize, Deserialize)]
// The broker compares GitHub's response with the requested permissions. Silently
// discarding an unknown permission could make a more powerful token look like an
// exact match.
#[serde(deny_unknown_fields)]
pub struct GitHubPermissions {
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub contents: Option<GitHubAccess>,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub issues: Option<GitHubAccess>,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub pull_requests: Option<GitHubAccess>,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub metadata: Option<MetadataAccess>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ttl_rejects_non_positive() {
        assert!(matches!(TtlSeconds::new(0), Err(TtlError::NonPositive(0))));
        assert!(matches!(
            TtlSeconds::new(-1),
            Err(TtlError::NonPositive(-1))
        ));
    }

    #[test]
    fn ttl_rejects_too_long() {
        assert!(matches!(
            TtlSeconds::new(GITHUB_INSTALLATION_TOKEN_MAX_SECONDS + 1),
            Err(TtlError::TooLong { .. })
        ));
    }

    #[test]
    fn ttl_accepts_boundary_values() {
        assert!(TtlSeconds::new(1).is_ok());
        assert!(TtlSeconds::new(GITHUB_INSTALLATION_TOKEN_MAX_SECONDS).is_ok());
    }

    #[test]
    fn grant_roundtrips() {
        let d = PolicyDecision::Grant {
            scope: GrantedScope::GitHub(GitHubGrantedScope {
                repository: RepoRef {
                    owner: "a".into(),
                    name: "b".into(),
                },
                permissions: GitHubPermissions {
                    contents: Some(GitHubAccess::Write),
                    metadata: Some(MetadataAccess::Read),
                    ..Default::default()
                },
            }),
            ttl: TtlSeconds::new(300).unwrap(),
        };
        let j = serde_json::to_string(&d).unwrap();
        let back: PolicyDecision = serde_json::from_str(&j).unwrap();
        assert_eq!(back, d);
    }

    #[test]
    fn deny_roundtrips() {
        let d = PolicyDecision::Deny {
            reason: "not on allowlist".into(),
        };
        let j = serde_json::to_string(&d).unwrap();
        let back: PolicyDecision = serde_json::from_str(&j).unwrap();
        assert_eq!(back, d);
    }

    #[test]
    fn empty_permissions_omit_null_fields() {
        let p = GitHubPermissions::default();
        let j = serde_json::to_string(&p).unwrap();
        assert_eq!(j, "{}");
    }

    #[test]
    fn ttl_deserialise_rejects_out_of_range() {
        assert!(serde_json::from_str::<TtlSeconds>("0").is_err());
        assert!(serde_json::from_str::<TtlSeconds>("-10").is_err());
        assert!(
            serde_json::from_str::<TtlSeconds>(&format!(
                "{}",
                GITHUB_INSTALLATION_TOKEN_MAX_SECONDS + 1
            ))
            .is_err()
        );
    }

    #[test]
    fn ttl_deserialise_accepts_valid() {
        let t: TtlSeconds = serde_json::from_str("300").unwrap();
        assert_eq!(t.as_i64(), 300);
    }

    /// Pin the GitHub variant's wire name on the grant side too. Matches
    /// the request side; inconsistency here would bite at the audit log
    /// and any external replay tooling.
    #[test]
    fn granted_scope_github_variant_serialises_as_literal_github() {
        let s = GrantedScope::GitHub(GitHubGrantedScope {
            repository: RepoRef {
                owner: "a".into(),
                name: "b".into(),
            },
            permissions: GitHubPermissions::default(),
        });
        let v: serde_json::Value = serde_json::to_value(&s).unwrap();
        assert_eq!(v["backend"], serde_json::Value::String("github".into()));
    }

    #[test]
    fn metadata_access_serialises_snake_case() {
        assert_eq!(
            serde_json::to_string(&MetadataAccess::Read).unwrap(),
            r#""read""#
        );
    }

    #[test]
    fn metadata_permissions_reject_write_on_deserialise() {
        assert!(serde_json::from_str::<GitHubPermissions>(r#"{"metadata":"write"}"#).is_err());
    }
}
