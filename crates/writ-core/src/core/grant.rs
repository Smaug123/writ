use super::decision::GrantedScope;
use super::{Jti, RequestId, SessionId, UnixMillis};
use serde::{Deserialize, Serialize};

/// A record of a credential the broker issued. Use `jti` to look up the grant and
/// `request_id` to find the original request. This record contains no token text.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct CredentialGrant {
    pub jti: Jti,
    pub request_id: RequestId,
    pub session_id: SessionId,
    /// ID of the GitHub App that issued the credential. New records must supply it.
    /// Earlier audit records may omit it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub github_app_id: Option<u64>,
    /// Permissions the credential carries.
    pub scope: GrantedScope,
    pub issued_at: UnixMillis,
    /// Expiry reported by the backend. This can be earlier than the policy limit.
    pub expires_at: UnixMillis,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::{
        GitHubAccess, GitHubGrantedScope, GitHubPermissions, MetadataAccess, RepoRef,
    };

    #[test]
    fn grant_roundtrips() {
        let g = CredentialGrant {
            jti: Jti::new(),
            request_id: RequestId::new(),
            session_id: SessionId::new(),
            github_app_id: Some(42),
            scope: GrantedScope::GitHub(GitHubGrantedScope {
                repository: RepoRef {
                    owner: "o".into(),
                    name: "n".into(),
                },
                permissions: GitHubPermissions {
                    contents: Some(GitHubAccess::Read),
                    metadata: Some(MetadataAccess::Read),
                    ..Default::default()
                },
            }),
            issued_at: UnixMillis::from_millis(1_700_000_000),
            expires_at: UnixMillis::from_millis(1_700_000_300),
        };
        let j = serde_json::to_string(&g).unwrap();
        let back: CredentialGrant = serde_json::from_str(&j).unwrap();
        assert_eq!(back, g);
    }
}
