//! Decide whether the broker may request a GitHub credential for an agent.
//!
//! [`decide`] allows reads and metadata requests. Writes also require a matching
//! entry in [`PolicyConfig::writable_repos`]. GitHub enforces which repositories
//! the App installation can access when the broker asks it for the token.

use serde::{Deserialize, Serialize};

use crate::core::{
    CapabilityRequest, GitHubAccess, GitHubGrantedScope, GitHubPermissions, GitHubRequest,
    GrantedScope, MetadataAccess, PolicyDecision, RepoRef, TtlSeconds,
};

/// Which repositories agents may write to and how long their credentials may last.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyConfig {
    /// Allow writes to these repositories. Matching ignores ASCII case. Omitting
    /// the list disables writes.
    #[serde(default)]
    pub writable_repos: Vec<RepoRef>,

    /// Maximum token lifetime. The broker checks the expiry GitHub returns. A
    /// shorter setting may cause issuance to fail because GitHub normally issues
    /// installation tokens for about an hour.
    pub default_ttl: TtlSeconds,
}

/// Permission from [`decide`] to ask [`crate::github::GitHubMinter`] for a
/// credential. The repository and permissions are fixed by the decision. A staged
/// push must pass the same write check as any other request.
#[derive(Debug)]
pub struct AuthorizedMint {
    scope: GitHubGrantedScope,
    ttl: TtlSeconds,
}

impl AuthorizedMint {
    /// The scope the policy engine authorised.
    pub fn scope(&self) -> &GitHubGrantedScope {
        &self.scope
    }

    /// Maximum lifetime the minter will accept, subject to its clock skew
    /// allowance.
    pub fn ttl(&self) -> TtlSeconds {
        self.ttl
    }

    /// Change the accepted lifetime while keeping the repository and permissions
    /// fixed. For example, push approval uses the GitHub installation token limit.
    #[must_use]
    pub fn with_ttl(self, ttl: TtlSeconds) -> Self {
        Self { ttl, ..self }
    }

    /// Build a permission directly for tests of the token issuer.
    #[cfg(test)]
    pub(crate) fn for_test(scope: GitHubGrantedScope, ttl: TtlSeconds) -> Self {
        Self { scope, ttl }
    }
}

/// The result of [`decide`]. A grant lets the broker request a credential. A denial
/// explains why it must refuse. Use [`Decision::to_record`] for the audit log.
#[derive(Debug)]
pub enum Decision {
    Grant(AuthorizedMint),
    Deny { reason: String },
}

impl Decision {
    /// The serialisable record of this decision, for the audit log.
    pub fn to_record(&self) -> PolicyDecision {
        match self {
            Decision::Grant(auth) => PolicyDecision::Grant {
                scope: GrantedScope::GitHub(auth.scope.clone()),
                ttl: auth.ttl,
            },
            Decision::Deny { reason } => PolicyDecision::Deny {
                reason: reason.clone(),
            },
        }
    }
}

/// Check one request against the configured policy without contacting GitHub or
/// issuing a credential.
pub fn decide(request: &CapabilityRequest, policy: &PolicyConfig) -> Decision {
    match request {
        CapabilityRequest::GitHub(r) => decide_github(r, policy),
    }
}

fn decide_github(r: &GitHubRequest, policy: &PolicyConfig) -> Decision {
    if is_write(r) {
        let repo = r.repo();
        // Case-insensitive match so a config entry like `Smaug123/Writ`
        // still authorises a request for `smaug123/writ` — GitHub itself
        // resolves those to the same repository, and the mint boundary
        // already compares case-insensitively. A case-sensitive check
        // here would deny writes the rest of the system would then
        // happily perform against differently-cased config.
        if !policy.writable_repos.iter().any(|w| w.matches(repo)) {
            return Decision::Deny {
                reason: format!("write access to {repo} is not on the writable-repos allowlist"),
            };
        }
    }
    Decision::Grant(AuthorizedMint {
        scope: GitHubGrantedScope {
            repository: r.repo().clone(),
            permissions: permissions_for_request(r),
        },
        ttl: policy.default_ttl,
    })
}

// Match every resource explicitly. A default read classification could allow a new
// write operation to skip the repository check.
fn is_write(r: &GitHubRequest) -> bool {
    match r {
        GitHubRequest::Contents { access, .. }
        | GitHubRequest::Issues { access, .. }
        | GitHubRequest::PullRequests { access, .. } => matches!(access, GitHubAccess::Write),
        GitHubRequest::Metadata { .. } => false,
    }
}

/// The GitHub App permission set a mint step should carry for one request.
/// `metadata: read` is always included because GitHub requires it on every
/// installation token.
fn permissions_for_request(r: &GitHubRequest) -> GitHubPermissions {
    let mut p = GitHubPermissions {
        metadata: Some(MetadataAccess::Read),
        ..Default::default()
    };
    match r {
        GitHubRequest::Metadata { .. } => {}
        GitHubRequest::Contents { access, .. } => p.contents = Some(*access),
        GitHubRequest::Issues { access, .. } => p.issues = Some(*access),
        GitHubRequest::PullRequests { access, .. } => p.pull_requests = Some(*access),
    }
    p
}

#[cfg(test)]
mod tests {
    use super::*;

    fn repo(owner: &str, name: &str) -> RepoRef {
        RepoRef {
            owner: owner.into(),
            name: name.into(),
        }
    }

    fn policy_with(writable: Vec<RepoRef>) -> PolicyConfig {
        PolicyConfig {
            writable_repos: writable,
            default_ttl: TtlSeconds::new(300).unwrap(),
        }
    }

    fn expect_grant(d: Decision) -> GitHubGrantedScope {
        match d {
            Decision::Grant(auth) => auth.scope().clone(),
            other => panic!("expected Grant, got {other:?}"),
        }
    }

    #[test]
    fn read_on_any_repo_is_granted() {
        let policy = policy_with(vec![]);
        let req = CapabilityRequest::GitHub(GitHubRequest::Contents {
            access: GitHubAccess::Read,
            repo: repo("anyone", "anywhere"),
        });
        let scope = expect_grant(decide(&req, &policy));
        assert_eq!(scope.permissions.contents, Some(GitHubAccess::Read));
        assert_eq!(scope.permissions.metadata, Some(MetadataAccess::Read));
        assert_eq!(scope.permissions.issues, None);
        assert_eq!(scope.permissions.pull_requests, None);
    }

    #[test]
    fn write_on_allowlisted_repo_is_granted() {
        let r = repo("smaug123", "writ");
        let policy = policy_with(vec![r.clone()]);
        let req = CapabilityRequest::GitHub(GitHubRequest::Contents {
            access: GitHubAccess::Write,
            repo: r.clone(),
        });
        let scope = expect_grant(decide(&req, &policy));
        assert_eq!(scope.repository, r);
        assert_eq!(scope.permissions.contents, Some(GitHubAccess::Write));
    }

    #[test]
    fn write_on_other_repo_is_denied() {
        let policy = policy_with(vec![repo("smaug123", "writ")]);
        let req = CapabilityRequest::GitHub(GitHubRequest::Contents {
            access: GitHubAccess::Write,
            repo: repo("someone-else", "thing"),
        });
        match decide(&req, &policy) {
            Decision::Deny { reason } => {
                assert!(reason.contains("someone-else/thing"), "got: {reason}");
            }
            other => panic!("expected Deny, got {other:?}"),
        }
    }

    #[test]
    fn writable_repos_match_is_case_insensitive() {
        // Config typed `Smaug123/Writ` must still authorise a request
        // for `smaug123/writ`; GitHub resolves those to the same repo
        // and a case-sensitive check here would deny writes the rest
        // of the stack would then perform anyway.
        let policy = policy_with(vec![repo("Smaug123", "Writ")]);
        let req = CapabilityRequest::GitHub(GitHubRequest::Contents {
            access: GitHubAccess::Write,
            repo: repo("smaug123", "writ"),
        });
        let scope = expect_grant(decide(&req, &policy));
        assert_eq!(scope.repository, repo("smaug123", "writ"));
    }

    #[test]
    fn metadata_request_is_always_granted() {
        let policy = policy_with(vec![]);
        let req = CapabilityRequest::GitHub(GitHubRequest::Metadata {
            repo: repo("any", "repo"),
        });
        let scope = expect_grant(decide(&req, &policy));
        assert_eq!(scope.permissions.metadata, Some(MetadataAccess::Read));
        assert_eq!(scope.permissions.contents, None);
    }

    #[test]
    fn issues_and_pr_writes_respect_allowlist() {
        let r = repo("o", "n");
        let policy = policy_with(vec![r.clone()]);
        for req in [
            CapabilityRequest::GitHub(GitHubRequest::Issues {
                access: GitHubAccess::Write,
                repo: r.clone(),
            }),
            CapabilityRequest::GitHub(GitHubRequest::PullRequests {
                access: GitHubAccess::Write,
                repo: r.clone(),
            }),
        ] {
            assert!(
                matches!(decide(&req, &policy), Decision::Grant(_)),
                "write on allowlisted repo should be granted: {req:?}"
            );
        }

        let disallowed = repo("other", "repo");
        for req in [
            CapabilityRequest::GitHub(GitHubRequest::Issues {
                access: GitHubAccess::Write,
                repo: disallowed.clone(),
            }),
            CapabilityRequest::GitHub(GitHubRequest::PullRequests {
                access: GitHubAccess::Write,
                repo: disallowed.clone(),
            }),
        ] {
            assert!(
                matches!(decide(&req, &policy), Decision::Deny { .. }),
                "write on non-allowlisted repo should be denied: {req:?}"
            );
        }
    }

    #[test]
    fn granted_scope_only_has_the_one_requested_permission() {
        let r = repo("o", "n");
        let policy = policy_with(vec![r.clone()]);
        let req = CapabilityRequest::GitHub(GitHubRequest::Issues {
            access: GitHubAccess::Write,
            repo: r.clone(),
        });
        let scope = expect_grant(decide(&req, &policy));
        assert_eq!(scope.permissions.issues, Some(GitHubAccess::Write));
        assert_eq!(scope.permissions.contents, None);
        assert_eq!(scope.permissions.pull_requests, None);
        assert_eq!(scope.permissions.metadata, Some(MetadataAccess::Read));
    }

    #[test]
    fn grant_ttl_equals_policy_default() {
        let policy = PolicyConfig {
            writable_repos: vec![],
            default_ttl: TtlSeconds::new(1200).unwrap(),
        };
        let req = CapabilityRequest::GitHub(GitHubRequest::Metadata {
            repo: repo("any", "repo"),
        });
        match decide(&req, &policy) {
            Decision::Grant(auth) => assert_eq!(auth.ttl(), policy.default_ttl),
            other => panic!("expected Grant, got {other:?}"),
        }
    }

    #[test]
    fn policy_config_parses_from_json() {
        let json = r#"{
            "default_ttl": 300,
            "writable_repos": ["smaug123/writ"]
        }"#;
        let c: PolicyConfig = serde_json::from_str(json).unwrap();
        assert_eq!(c.default_ttl.as_i64(), 300);
        assert_eq!(c.writable_repos.len(), 1);
    }

    #[test]
    fn policy_config_rejects_out_of_range_ttl() {
        let json = r#"{"default_ttl": 99999, "writable_repos": []}"#;
        assert!(serde_json::from_str::<PolicyConfig>(json).is_err());
    }

    /// A typo on `writable_repos` (e.g. `writableRepos`) would otherwise
    /// silently default the allowlist to empty — fail-closed in this case,
    /// but still wrong-by-stealth. Reject at load time instead.
    #[test]
    fn policy_config_rejects_unknown_field() {
        let json = r#"{
            "default_ttl": 300,
            "writableRepos": ["smaug123/writ"]
        }"#;
        let err = serde_json::from_str::<PolicyConfig>(json).unwrap_err();
        assert!(
            err.to_string().contains("writableRepos"),
            "error should mention the unknown field, got: {err}"
        );
    }

    // --- Property-based ---------------------------------------------------

    proptest::proptest! {
        /// Oracle test: for every pair of (allowlist entry, request repo),
        /// `decide` must agree with `RepoRef::matches` — which is the
        /// ground-truth definition of GitHub's case-insensitive identity.
        /// Using `[a-zA-Z]` patterns ensures that `matches` and `==` can
        /// diverge (pure lowercase patterns never produce that divergence).
        #[test]
        fn policy_write_decision_matches_case_insensitive_allowlist_oracle(
            al_owner in "[a-zA-Z][a-zA-Z0-9-]{0,19}",
            al_name  in "[a-zA-Z][a-zA-Z0-9_-]{0,19}",
            rq_owner in "[a-zA-Z][a-zA-Z0-9-]{0,19}",
            rq_name  in "[a-zA-Z][a-zA-Z0-9_-]{0,19}",
        ) {
            let allowlist_entry = repo(&al_owner, &al_name);
            let request_repo    = repo(&rq_owner, &rq_name);
            let expected_grant  = allowlist_entry.matches(&request_repo);

            let policy = policy_with(vec![allowlist_entry.clone()]);
            let req = CapabilityRequest::GitHub(GitHubRequest::Contents {
                access: GitHubAccess::Write,
                repo: request_repo.clone(),
            });

            if expected_grant {
                let scope = expect_grant(decide(&req, &policy));
                // Granted scope carries the request's exact casing.
                proptest::prop_assert_eq!(&scope.repository, &request_repo);
                // And matches the allowlist entry under GitHub semantics.
                proptest::prop_assert!(scope.repository.matches(&allowlist_entry));
            } else {
                proptest::prop_assert!(
                    matches!(decide(&req, &policy), Decision::Deny { .. }),
                    "write on non-matching repo must be denied"
                );
            }
        }
    }
}
