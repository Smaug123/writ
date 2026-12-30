//! Publish a staged Git push in two steps.
//!
//! [`prepare_fast_forward_plan`] uploads the objects for the proposed commits.
//! The branch still points to its previous commit unless another writer moved it.
//! The broker can now record that the next step might update the branch.
//!
//! [`commit_prepared_promotion`] checks the branch again and sends an update only
//! if needed. An error during that update can leave the outcome unknown. See
//! [`CommitError`] before deciding whether to retry.

use std::path::{Path, PathBuf};
use std::time::Duration;

use crate::core::RepoRef;
use crate::git_push_trailers::TrailerSource;
use crate::git_push_walker::{FastForwardPlan, GitObjectSource, ReplayError, replay_commits};
use crate::github_git_db::{GitDataClient, GitDataError};
use crate::signing::WritSigningKey;
use crate::vm_git::{GitBranchName, GitObjectId};
use crate::vm_git_bundle::{GitCloneBaseUrl, GitCredentialBoundary};

/// Default time limit for each object read and for closing the Git batch reader.
pub const DEFAULT_CAT_FILE_TIMEOUT: Duration = Duration::from_secs(30);

/// Git executable, repository location, credentials and time limits used to
/// publish an approved push.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PromoteRuntimeConfig {
    git_program: PathBuf,
    clone_base_url: GitCloneBaseUrl,
    credential: GitCredentialBoundary,
    work_root: PathBuf,
    step_timeout: Duration,
    cat_file_timeout: Duration,
}

/// Why the settings for publishing a push were rejected.
#[derive(Debug, thiserror::Error, Eq, PartialEq)]
pub enum PromoteRuntimeConfigError {
    #[error("git_program path must not be empty")]
    EmptyGitProgram,
    #[error("work_root path must not be empty")]
    EmptyWorkRoot,
    #[error("work_root must be absolute: {0}")]
    RelativeWorkRoot(PathBuf),
    #[error("step_timeout must be nonzero")]
    ZeroStepTimeout,
    #[error("cat_file_timeout must be nonzero")]
    ZeroCatFileTimeout,
}

impl PromoteRuntimeConfig {
    /// Configure the Git commands for promotion. Supply a nonempty executable
    /// path, an absolute working directory root and a nonzero timeout for each
    /// command. The batch reader has a separate [`DEFAULT_CAT_FILE_TIMEOUT`].
    pub fn new(
        git_program: impl Into<PathBuf>,
        clone_base_url: GitCloneBaseUrl,
        credential: GitCredentialBoundary,
        work_root: impl Into<PathBuf>,
        step_timeout: Duration,
    ) -> Result<Self, PromoteRuntimeConfigError> {
        let git_program = git_program.into();
        let work_root = work_root.into();
        if git_program.as_os_str().is_empty() {
            return Err(PromoteRuntimeConfigError::EmptyGitProgram);
        }
        if work_root.as_os_str().is_empty() {
            return Err(PromoteRuntimeConfigError::EmptyWorkRoot);
        }
        if !work_root.is_absolute() {
            return Err(PromoteRuntimeConfigError::RelativeWorkRoot(work_root));
        }
        if step_timeout.is_zero() {
            return Err(PromoteRuntimeConfigError::ZeroStepTimeout);
        }
        Ok(Self {
            git_program,
            clone_base_url,
            credential,
            work_root,
            step_timeout,
            cat_file_timeout: DEFAULT_CAT_FILE_TIMEOUT,
        })
    }

    /// Change the time limit for one batch read or shutdown. Zero is invalid.
    pub fn with_cat_file_timeout(
        mut self,
        cat_file_timeout: Duration,
    ) -> Result<Self, PromoteRuntimeConfigError> {
        if cat_file_timeout.is_zero() {
            return Err(PromoteRuntimeConfigError::ZeroCatFileTimeout);
        }
        self.cat_file_timeout = cat_file_timeout;
        Ok(self)
    }

    /// The Git executable used on the host.
    pub fn git_program(&self) -> &Path {
        &self.git_program
    }

    /// Base URL used to fetch the expected remote history.
    pub fn clone_base_url(&self) -> &GitCloneBaseUrl {
        &self.clone_base_url
    }

    /// How Git obtains credentials for the fetch.
    pub fn credential(&self) -> &GitCredentialBoundary {
        &self.credential
    }

    /// Absolute directory under which each approval attempt gets a temporary
    /// repository.
    pub fn work_root(&self) -> &Path {
        &self.work_root
    }

    /// Time limit for one Git command, such as `fetch` or `rev-list`.
    pub fn step_timeout(&self) -> Duration {
        self.step_timeout
    }

    /// Time limit for one request to `git cat-file --batch` or for closing the
    /// reader. Each new object gets its own timeout.
    pub fn cat_file_timeout(&self) -> Duration {
        self.cat_file_timeout
    }
}

/// What GitHub confirmed after the final branch check.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ExecuteOutcome {
    /// The branch was already at `tip`. Writ checked it without uploading objects
    /// or moving the branch.
    Noop { tip: GitObjectId },
    /// GitHub advanced the branch to the final commit recreated by the App.
    Advanced { new_app_tip: GitObjectId },
}

/// What remains after [`prepare_fast_forward_plan`]. Only [`Self::RefUpdate`]
/// requires a branch update. Both variants need a final check against GitHub.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum PreparedPromotion {
    /// Check that GitHub still reports `tip` before recording approval.
    Noop { tip: GitObjectId },
    /// The new objects are ready. Check for `expected_remote_head` again before
    /// requesting an update to `new_app_tip`.
    RefUpdate {
        new_app_tip: GitObjectId,
        expected_remote_head: GitObjectId,
    },
}

/// GitHub did not confirm the attempted branch update. The caller must account
/// for the possibility that the branch moved.
#[derive(Debug, thiserror::Error)]
#[error("ref update against GitHub failed: {0}")]
pub struct UpdateRefError(#[source] pub GitDataError);

/// Failure during publication. A final lookup or comparison failure happens
/// before a branch update is attempted. Only [`Self::UpdateRef`] leaves the
/// result uncertain.
#[derive(Debug, thiserror::Error)]
pub enum CommitError {
    /// The last-second `GET /git/ref/heads/<branch>` failed. No ref
    /// update was issued.
    #[error("final branch head lookup before publish failed: {0}")]
    FinalLeaseLookup(GitDataError),
    /// The branch changed since the push was staged. This attempt did not send an
    /// update.
    #[error(
        "branch head on GitHub is {actual}, but the staged push was authorised against \
         expected_remote_head {expected} — branch moved after prepare; publish refused"
    )]
    FinalLeaseMoved {
        expected: GitObjectId,
        actual: GitObjectId,
    },
    /// The PATCH was issued and did not confirm. See [`UpdateRefError`].
    #[error(transparent)]
    UpdateRef(#[from] UpdateRefError),
}

/// A failure while preparing a push. Some objects may have been uploaded, but the
/// branch has not been updated by this attempt.
#[derive(Debug, thiserror::Error)]
pub enum ExecuteError {
    /// `GET /git/ref/heads/<branch>` (the pre-walk lease check)
    /// returned non-2xx. No upload was attempted, no ref was
    /// updated — the staged push remains in place and can be
    /// retried once the GitHub-side cause is resolved.
    #[error("branch head lookup against GitHub failed: {0}")]
    LeaseLookup(GitDataError),
    /// The branch differs from the tip in the receipt. Check the new history
    /// before trying again. No objects were uploaded.
    #[error(
        "branch head on GitHub is {actual}, but the staged push was authorised against \
         expected_remote_head {expected} — branch moved between staging and promotion"
    )]
    ExpectedHeadMoved {
        expected: GitObjectId,
        actual: GitObjectId,
    },
    /// One of the per-commit walker steps failed (object source
    /// missing the requested SHA, GitHub Git Data create-blob/tree/
    /// commit returned non-2xx, or the walker found an unmapped
    /// parent — a structural bug in the planner output, never
    /// expected with a plan produced by
    /// [`crate::git_push_walker::plan_fast_forward_via_rev_list`]).
    #[error("replay walk failed: {0}")]
    Replay(#[from] ReplayError),
    /// The objects were uploaded but the branch could not be checked again.
    /// `uploaded_tip` identifies the last commit GitHub created.
    #[error("post-replay branch head lookup against GitHub failed: {source}")]
    LeaseRecheckFailed {
        uploaded_tip: GitObjectId,
        #[source]
        source: GitDataError,
    },
    /// The branch moved during the upload. The uploaded objects remain on GitHub
    /// without a branch update from this attempt.
    #[error(
        "branch head on GitHub moved during replay: now {actual}, expected {expected} — \
         walker uploaded {uploaded_tip} but the ref was not advanced"
    )]
    ExpectedHeadMovedAfterReplay {
        expected: GitObjectId,
        actual: GitObjectId,
        uploaded_tip: GitObjectId,
    },
}

/// Prepare the commits in `plan` without changing the branch. For a replay, check
/// the remote tip against `expected_remote_head` both before and after the
/// upload. Include the supplied trailers and sign each new commit if
/// `signing_key` is present.
///
/// If the staged and expected tips match, this step makes no requests.
/// [`commit_prepared_promotion`] still checks the remote branch.
// The caller already holds the repository, its expected tip, object source and
// replay settings separately.
#[allow(clippy::too_many_arguments)]
pub async fn prepare_fast_forward_plan<S: GitObjectSource>(
    client: &GitDataClient,
    repo: &RepoRef,
    branch: &GitBranchName,
    expected_remote_head: &GitObjectId,
    source: &S,
    plan: FastForwardPlan,
    trailers: &[TrailerSource],
    signing_key: Option<&WritSigningKey>,
) -> Result<PreparedPromotion, ExecuteError> {
    match plan {
        FastForwardPlan::AlreadyAtExpected { tip } => Ok(PreparedPromotion::Noop { tip }),
        FastForwardPlan::Replay { commits, seed } => {
            // A fast-forward check alone would allow a push after someone rewound
            // the branch to an older ancestor. Compare against the exact commit
            // in the receipt.
            let actual_head = client
                .get_branch_head(repo, branch)
                .await
                .map_err(ExecuteError::LeaseLookup)?;
            if &actual_head != expected_remote_head {
                return Err(ExecuteError::ExpectedHeadMoved {
                    expected: expected_remote_head.clone(),
                    actual: actual_head,
                });
            }
            let (new_app_tip, _final_map) =
                replay_commits(client, repo, source, &commits, seed, trailers, signing_key).await?;
            let actual_head_after =
                client
                    .get_branch_head(repo, branch)
                    .await
                    .map_err(|source| ExecuteError::LeaseRecheckFailed {
                        uploaded_tip: new_app_tip.clone(),
                        source,
                    })?;
            if &actual_head_after != expected_remote_head {
                return Err(ExecuteError::ExpectedHeadMovedAfterReplay {
                    expected: expected_remote_head.clone(),
                    actual: actual_head_after,
                    uploaded_tip: new_app_tip,
                });
            }
            Ok(PreparedPromotion::RefUpdate {
                new_app_tip,
                expected_remote_head: expected_remote_head.clone(),
            })
        }
    }
}

/// Check the branch against the expected tip and publish any prepared update. For
/// an unchanged tip, confirm it with GitHub and return [`ExecuteOutcome::Noop`].
///
/// GitHub checks for a fast-forward but the lookup and update are separate
/// requests. A concurrent rewind to an older ancestor between them can still
/// allow an update based on stale history. If the update itself fails, treat
/// [`CommitError::UpdateRef`] as an unknown outcome.
pub async fn commit_prepared_promotion(
    client: &GitDataClient,
    repo: &RepoRef,
    branch: &GitBranchName,
    prepared: PreparedPromotion,
) -> Result<ExecuteOutcome, CommitError> {
    match prepared {
        PreparedPromotion::Noop { tip } => {
            // A noop issues no ref update, but recording it as approved
            // is still a *claim* that the branch is at `tip` (== the
            // `expected_remote_head` the receipt was staged against —
            // the planner guarantees that equality for the
            // `AlreadyAtExpected` arm). Verify the lease before the
            // caller writes that claim: if a rival moved the branch
            // after staging, refuse rather than record a branch state
            // that never held. Provably no-mutation — the same
            // pre-PATCH refusal shape the RefUpdate arm gives, so the
            // caller resolves it identically (retryable, no quarantine).
            let actual = client
                .get_branch_head(repo, branch)
                .await
                .map_err(CommitError::FinalLeaseLookup)?;
            if actual != tip {
                return Err(CommitError::FinalLeaseMoved {
                    expected: tip,
                    actual,
                });
            }
            Ok(ExecuteOutcome::Noop { tip })
        }
        PreparedPromotion::RefUpdate {
            new_app_tip,
            expected_remote_head,
        } => {
            let actual = client
                .get_branch_head(repo, branch)
                .await
                .map_err(CommitError::FinalLeaseLookup)?;
            if actual != expected_remote_head {
                return Err(CommitError::FinalLeaseMoved {
                    expected: expected_remote_head,
                    actual,
                });
            }
            client
                .update_ref(repo, branch, &new_app_tip)
                .await
                .map_err(UpdateRefError)?;
            Ok(ExecuteOutcome::Advanced { new_app_tip })
        }
    }
}

#[cfg(test)]
mod tests {

    use serde_json::json;
    use wiremock::matchers::{body_json, method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    use super::*;
    use crate::git_push_walker::test_fixture::InMemoryGitObjectSource;
    use crate::git_push_walker::{ShaMap, StagingCommit, StagingTree};
    use crate::github_git_db::GitDataHttp;

    use crate::test_support::{sample_identity, sample_object_id, sample_repo};

    fn client_against(server: &MockServer, token: &str) -> GitDataClient {
        GitDataClient::new(&GitDataHttp::production(), server.uri(), token.to_string())
    }

    /// Either half of the pipeline can fail, and the tests below care
    /// which. Production never needs this union: the broker handles the
    /// two halves at different points in its audit ceremony, so each
    /// call site sees exactly one of these error types.
    #[derive(Debug, thiserror::Error)]
    enum PromoteError {
        #[error(transparent)]
        Prepare(#[from] ExecuteError),
        #[error(transparent)]
        Commit(#[from] CommitError),
    }

    /// Run both halves back to back. Production drives them separately
    /// (recording the attempt `Uncertain` in between); for tests of the
    /// GitHub-facing behaviour the seam is irrelevant, so they exercise
    /// the pipeline end to end through this.
    #[allow(clippy::too_many_arguments)]
    async fn execute_fast_forward_plan<S: GitObjectSource>(
        client: &GitDataClient,
        repo: &RepoRef,
        branch: &GitBranchName,
        expected_remote_head: &GitObjectId,
        source: &S,
        plan: FastForwardPlan,
        trailers: &[TrailerSource],
        signing_key: Option<&WritSigningKey>,
    ) -> Result<ExecuteOutcome, PromoteError> {
        let prepared = prepare_fast_forward_plan(
            client,
            repo,
            branch,
            expected_remote_head,
            source,
            plan,
            trailers,
            signing_key,
        )
        .await?;
        Ok(commit_prepared_promotion(client, repo, branch, prepared).await?)
    }

    fn ref_response_body(sha: &GitObjectId) -> serde_json::Value {
        json!({
            "ref": "refs/heads/main",
            "object": { "sha": sha.as_str(), "type": "commit" },
        })
    }

    fn sample_credential() -> GitCredentialBoundary {
        use crate::vm_git_bundle::GitSecretEnvVar;
        GitCredentialBoundary::new(
            PathBuf::from("/usr/local/bin/fake-askpass"),
            GitSecretEnvVar::new("WRIT_GIT_TOKEN").unwrap(),
        )
        .unwrap()
    }

    #[test]
    fn promote_runtime_config_rejects_empty_git_program() {
        let err = PromoteRuntimeConfig::new(
            PathBuf::new(),
            GitCloneBaseUrl::github(),
            sample_credential(),
            PathBuf::from("/tmp/promote"),
            Duration::from_secs(30),
        )
        .expect_err("empty git program must be rejected");
        assert_eq!(err, PromoteRuntimeConfigError::EmptyGitProgram);
    }

    #[test]
    fn promote_runtime_config_rejects_empty_work_root() {
        let err = PromoteRuntimeConfig::new(
            PathBuf::from("/usr/bin/git"),
            GitCloneBaseUrl::github(),
            sample_credential(),
            PathBuf::new(),
            Duration::from_secs(30),
        )
        .expect_err("empty work root must be rejected");
        assert_eq!(err, PromoteRuntimeConfigError::EmptyWorkRoot);
    }

    #[test]
    fn promote_runtime_config_rejects_relative_work_root() {
        let err = PromoteRuntimeConfig::new(
            PathBuf::from("/usr/bin/git"),
            GitCloneBaseUrl::github(),
            sample_credential(),
            PathBuf::from("relative/promote"),
            Duration::from_secs(30),
        )
        .expect_err("relative work root must be rejected");
        assert_eq!(
            err,
            PromoteRuntimeConfigError::RelativeWorkRoot(PathBuf::from("relative/promote")),
        );
    }

    #[test]
    fn promote_runtime_config_rejects_zero_step_timeout() {
        let err = PromoteRuntimeConfig::new(
            PathBuf::from("/usr/bin/git"),
            GitCloneBaseUrl::github(),
            sample_credential(),
            PathBuf::from("/tmp/promote"),
            Duration::ZERO,
        )
        .expect_err("zero timeout must be rejected");
        assert_eq!(err, PromoteRuntimeConfigError::ZeroStepTimeout);
    }

    #[test]
    fn promote_runtime_config_rejects_zero_cat_file_timeout() {
        let err = PromoteRuntimeConfig::new(
            PathBuf::from("/usr/bin/git"),
            GitCloneBaseUrl::github(),
            sample_credential(),
            PathBuf::from("/tmp/promote"),
            Duration::from_secs(30),
        )
        .expect("valid promote runtime config")
        .with_cat_file_timeout(Duration::ZERO)
        .expect_err("zero cat-file timeout must be rejected");
        assert_eq!(err, PromoteRuntimeConfigError::ZeroCatFileTimeout);
    }

    /// The two durations are independent by construction: overriding one
    /// must not disturb the other, in either direction. This is the
    /// property the wedged-traversal test relies on to set a tight read
    /// deadline without putting the real `git` subprocesses it also runs
    /// into a race.
    #[test]
    fn the_cat_file_timeout_defaults_and_overrides_independently_of_the_step_timeout() {
        let base = PromoteRuntimeConfig::new(
            PathBuf::from("/usr/bin/git"),
            GitCloneBaseUrl::github(),
            sample_credential(),
            PathBuf::from("/tmp/promote"),
            Duration::from_secs(300),
        )
        .expect("valid promote runtime config");
        assert_eq!(base.step_timeout(), Duration::from_secs(300));
        assert_eq!(base.cat_file_timeout(), DEFAULT_CAT_FILE_TIMEOUT);

        let tightened = base
            .clone()
            .with_cat_file_timeout(Duration::from_millis(500))
            .expect("nonzero cat-file timeout");
        assert_eq!(tightened.cat_file_timeout(), Duration::from_millis(500));
        assert_eq!(
            tightened.step_timeout(),
            base.step_timeout(),
            "shrinking the cat-file deadline must not shrink the step ceiling",
        );
    }

    #[test]
    fn promote_runtime_config_round_trips_valid_inputs() {
        let cfg = PromoteRuntimeConfig::new(
            PathBuf::from("/usr/bin/git"),
            GitCloneBaseUrl::github(),
            sample_credential(),
            PathBuf::from("/tmp/promote"),
            Duration::from_secs(60),
        )
        .expect("valid promote runtime config");
        assert_eq!(cfg.git_program(), Path::new("/usr/bin/git"));
        assert_eq!(cfg.work_root(), Path::new("/tmp/promote"));
        assert_eq!(cfg.step_timeout(), Duration::from_secs(60));
        assert_eq!(cfg.cat_file_timeout(), DEFAULT_CAT_FILE_TIMEOUT);
        assert_eq!(cfg.clone_base_url(), &GitCloneBaseUrl::github());
        let _credential: &GitCredentialBoundary = cfg.credential();
    }

    /// An unchanged branch needs no upload or update. Committing it still checks
    /// the current tip.
    #[tokio::test]
    async fn execute_noop_verifies_lease_then_returns_noop() {
        let server = MockServer::start().await;
        let tip = sample_object_id('a');
        Mock::given(method("GET"))
            .and(path("/repos/owner/name/git/ref/heads/main"))
            .respond_with(ResponseTemplate::new(200).set_body_json(ref_response_body(&tip)))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("PATCH"))
            .respond_with(ResponseTemplate::new(500))
            .expect(0)
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(500))
            .expect(0)
            .mount(&server)
            .await;

        let client = client_against(&server, "ghs_fake_token");
        let branch = GitBranchName::new("main").unwrap();
        let source = InMemoryGitObjectSource::new();

        let outcome = execute_fast_forward_plan(
            &client,
            &sample_repo(),
            &branch,
            // AlreadyAtExpected implies bundle_tip == expected_remote_head.
            &tip,
            &source,
            FastForwardPlan::AlreadyAtExpected { tip: tip.clone() },
            &[],
            None,
        )
        .await
        .expect("noop must succeed when the branch is still at tip");

        assert_eq!(outcome, ExecuteOutcome::Noop { tip });
    }

    /// The commit half's final lease recheck: the prepare half saw the
    /// expected head, but by the time `commit_prepared_promotion` runs
    /// the branch has moved (rewound). The PATCH must not be sent —
    /// `expect(0)` on the PATCH mock is the assertion — and the error
    /// must be the provably-pre-PATCH `FinalLeaseMoved` variant.
    #[tokio::test]
    async fn commit_refuses_when_branch_moved_between_prepare_and_publish() {
        let server = MockServer::start().await;
        let expected = sample_object_id('a');
        let rewound = sample_object_id('9');
        Mock::given(method("GET"))
            .and(path("/repos/owner/name/git/ref/heads/main"))
            .respond_with(ResponseTemplate::new(200).set_body_json(ref_response_body(&rewound)))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("PATCH"))
            .respond_with(ResponseTemplate::new(200))
            .expect(0)
            .mount(&server)
            .await;

        let client = client_against(&server, "ghs_fake_token");
        let branch = GitBranchName::new("main").unwrap();
        let err = commit_prepared_promotion(
            &client,
            &sample_repo(),
            &branch,
            PreparedPromotion::RefUpdate {
                new_app_tip: sample_object_id('e'),
                expected_remote_head: expected.clone(),
            },
        )
        .await
        .expect_err("a moved branch must refuse to publish");

        match err {
            CommitError::FinalLeaseMoved {
                expected: e,
                actual,
            } => {
                assert_eq!(e, expected);
                assert_eq!(actual, rewound);
            }
            other => panic!("expected FinalLeaseMoved, got {other:?}"),
        }
    }

    /// A failing final lease lookup is equally pre-PATCH: no ref
    /// update may be issued when the branch position cannot be
    /// re-verified.
    #[tokio::test]
    async fn commit_refuses_when_final_lease_lookup_fails() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/repos/owner/name/git/ref/heads/main"))
            .respond_with(ResponseTemplate::new(500).set_body_string("wobble"))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("PATCH"))
            .respond_with(ResponseTemplate::new(200))
            .expect(0)
            .mount(&server)
            .await;

        let client = client_against(&server, "ghs_fake_token");
        let branch = GitBranchName::new("main").unwrap();
        let err = commit_prepared_promotion(
            &client,
            &sample_repo(),
            &branch,
            PreparedPromotion::RefUpdate {
                new_app_tip: sample_object_id('e'),
                expected_remote_head: sample_object_id('a'),
            },
        )
        .await
        .expect_err("an unverifiable branch position must refuse to publish");

        assert!(
            matches!(err, CommitError::FinalLeaseLookup(_)),
            "expected FinalLeaseLookup, got {err:?}",
        );
    }

    /// The branch might move even if preparation found no work. Check it before
    /// recording approval.
    #[tokio::test]
    async fn commit_noop_refuses_when_branch_moved_away_from_tip() {
        let server = MockServer::start().await;
        let tip = sample_object_id('a');
        let moved = sample_object_id('9');
        Mock::given(method("GET"))
            .and(path("/repos/owner/name/git/ref/heads/main"))
            .respond_with(ResponseTemplate::new(200).set_body_json(ref_response_body(&moved)))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("PATCH"))
            .respond_with(ResponseTemplate::new(200))
            .expect(0)
            .mount(&server)
            .await;

        let client = client_against(&server, "ghs_fake_token");
        let branch = GitBranchName::new("main").unwrap();
        let err = commit_prepared_promotion(
            &client,
            &sample_repo(),
            &branch,
            PreparedPromotion::Noop { tip: tip.clone() },
        )
        .await
        .expect_err("a moved branch must refuse to record the noop as approved");

        match err {
            CommitError::FinalLeaseMoved { expected, actual } => {
                assert_eq!(expected, tip);
                assert_eq!(actual, moved);
            }
            other => panic!("expected FinalLeaseMoved, got {other:?}"),
        }
    }

    /// The noop's lease GET can itself fail; like the RefUpdate arm's
    /// final lookup, an unverifiable branch position must refuse to
    /// record the approval rather than assume the branch is at `tip`.
    #[tokio::test]
    async fn commit_noop_refuses_when_lease_lookup_fails() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/repos/owner/name/git/ref/heads/main"))
            .respond_with(ResponseTemplate::new(503).set_body_string("wobble"))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("PATCH"))
            .respond_with(ResponseTemplate::new(200))
            .expect(0)
            .mount(&server)
            .await;

        let client = client_against(&server, "ghs_fake_token");
        let branch = GitBranchName::new("main").unwrap();
        let err = commit_prepared_promotion(
            &client,
            &sample_repo(),
            &branch,
            PreparedPromotion::Noop {
                tip: sample_object_id('a'),
            },
        )
        .await
        .expect_err("an unverifiable branch position must refuse the noop resolution");

        assert!(
            matches!(err, CommitError::FinalLeaseLookup(_)),
            "expected FinalLeaseLookup, got {err:?}",
        );
    }

    /// A successful replay checks the branch before upload, after upload and just
    /// before the update.
    #[tokio::test]
    async fn execute_walks_replay_plan_then_calls_update_ref() {
        let server = MockServer::start().await;
        let expected = sample_object_id('a');
        let empty_tree_app = sample_object_id('d');
        let c1_app = sample_object_id('e');
        let c2_app = sample_object_id('f');

        Mock::given(method("GET"))
            .and(path("/repos/owner/name/git/ref/heads/main"))
            .respond_with(ResponseTemplate::new(200).set_body_json(ref_response_body(&expected)))
            .expect(3)
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/repos/owner/name/git/trees"))
            .and(body_json(json!({ "tree": [] })))
            .respond_with(ResponseTemplate::new(201).set_body_json(json!({
                "sha": empty_tree_app.as_str(),
            })))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/repos/owner/name/git/commits"))
            .respond_with(ResponseTemplate::new(201).set_body_json(json!({
                "sha": c1_app.as_str(),
            })))
            .up_to_n_times(1)
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/repos/owner/name/git/commits"))
            .respond_with(ResponseTemplate::new(201).set_body_json(json!({
                "sha": c2_app.as_str(),
            })))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("PATCH"))
            .and(path("/repos/owner/name/git/refs/heads/main"))
            .and(body_json(json!({
                "sha": c2_app.as_str(),
                "force": false,
            })))
            .respond_with(ResponseTemplate::new(200).set_body_json(ref_response_body(&c2_app)))
            .expect(1)
            .mount(&server)
            .await;

        let c1 = sample_object_id('b');
        let c2 = sample_object_id('c');
        let empty_tree_bundle = sample_object_id('1');
        let mut source = InMemoryGitObjectSource::new();
        source.insert_tree(empty_tree_bundle.clone(), StagingTree { entries: vec![] });
        source.insert_commit(
            c1.clone(),
            StagingCommit {
                tree: empty_tree_bundle.clone(),
                parents: vec![expected.clone()],
                author: sample_identity("Alice"),
                committer: sample_identity("Bot"),
                message: "new c1\n".to_string(),
            },
        );
        source.insert_commit(
            c2.clone(),
            StagingCommit {
                tree: empty_tree_bundle,
                parents: vec![c1.clone()],
                author: sample_identity("Alice"),
                committer: sample_identity("Bot"),
                message: "new c2\n".to_string(),
            },
        );
        let mut seed = ShaMap::new();
        seed.seed_commit_identity(expected.clone());

        let client = client_against(&server, "ghs_fake_token");
        let branch = GitBranchName::new("main").unwrap();
        let outcome = execute_fast_forward_plan(
            &client,
            &sample_repo(),
            &branch,
            &expected,
            &source,
            FastForwardPlan::Replay {
                commits: vec![c1, c2],
                seed,
            },
            &[],
            None,
        )
        .await
        .expect("replay path ok");

        assert_eq!(
            outcome,
            ExecuteOutcome::Advanced {
                new_app_tip: c2_app
            }
        );
    }

    /// Lease miss: GET returns a SHA other than `expected_remote_head`.
    /// The orchestrator must refuse before uploading anything, because
    /// the branch tip has moved away from the planner's baseline and
    /// the bundle's history is no longer guaranteed to fast-forward
    /// the new tip. Asserted by mounting strict-zero counters on the
    /// upload (POST) and ref-update (PATCH) endpoints.
    #[tokio::test]
    async fn execute_surfaces_lease_mismatch_without_walking_or_calling_update_ref() {
        let server = MockServer::start().await;
        let expected = sample_object_id('a');
        let actual = sample_object_id('2');

        Mock::given(method("GET"))
            .and(path("/repos/owner/name/git/ref/heads/main"))
            .respond_with(ResponseTemplate::new(200).set_body_json(ref_response_body(&actual)))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(500))
            .expect(0)
            .mount(&server)
            .await;
        Mock::given(method("PATCH"))
            .respond_with(ResponseTemplate::new(500))
            .expect(0)
            .mount(&server)
            .await;

        let c1 = sample_object_id('b');
        let empty_tree_bundle = sample_object_id('1');
        let mut source = InMemoryGitObjectSource::new();
        source.insert_tree(empty_tree_bundle.clone(), StagingTree { entries: vec![] });
        source.insert_commit(
            c1.clone(),
            StagingCommit {
                tree: empty_tree_bundle,
                parents: vec![expected.clone()],
                author: sample_identity("Alice"),
                committer: sample_identity("Bot"),
                message: "new c1\n".to_string(),
            },
        );
        let mut seed = ShaMap::new();
        seed.seed_commit_identity(expected.clone());

        let client = client_against(&server, "ghs_fake_token");
        let branch = GitBranchName::new("main").unwrap();
        let err = execute_fast_forward_plan(
            &client,
            &sample_repo(),
            &branch,
            &expected,
            &source,
            FastForwardPlan::Replay {
                commits: vec![c1],
                seed,
            },
            &[],
            None,
        )
        .await
        .expect_err("stale lease must be rejected");
        match err {
            PromoteError::Prepare(ExecuteError::ExpectedHeadMoved {
                expected: e,
                actual: a,
            }) => {
                assert_eq!(e, expected);
                assert_eq!(a, actual);
            }
            other => panic!("expected ExpectedHeadMoved, got {other:?}"),
        }
    }

    /// Lease lookup itself fails (GitHub returns 5xx on the GET). No
    /// upload attempted, no ref update issued — the caller can retry
    /// once GitHub recovers. Failure must surface as `LeaseLookup`,
    /// not `Replay`, so retry logic can distinguish "couldn't even
    /// check the lease" from "walker failed mid-stream".
    #[tokio::test]
    async fn execute_surfaces_lease_lookup_failure_without_walking() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/repos/owner/name/git/ref/heads/main"))
            .respond_with(ResponseTemplate::new(503))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(500))
            .expect(0)
            .mount(&server)
            .await;
        Mock::given(method("PATCH"))
            .respond_with(ResponseTemplate::new(500))
            .expect(0)
            .mount(&server)
            .await;

        let expected = sample_object_id('a');
        let c1 = sample_object_id('b');
        let empty_tree_bundle = sample_object_id('1');
        let mut source = InMemoryGitObjectSource::new();
        source.insert_tree(empty_tree_bundle.clone(), StagingTree { entries: vec![] });
        source.insert_commit(
            c1.clone(),
            StagingCommit {
                tree: empty_tree_bundle,
                parents: vec![expected.clone()],
                author: sample_identity("Alice"),
                committer: sample_identity("Bot"),
                message: "new c1\n".to_string(),
            },
        );
        let mut seed = ShaMap::new();
        seed.seed_commit_identity(expected.clone());

        let client = client_against(&server, "ghs_fake_token");
        let branch = GitBranchName::new("main").unwrap();
        let err = execute_fast_forward_plan(
            &client,
            &sample_repo(),
            &branch,
            &expected,
            &source,
            FastForwardPlan::Replay {
                commits: vec![c1],
                seed,
            },
            &[],
            None,
        )
        .await
        .expect_err("lease lookup failure must surface");
        assert!(
            matches!(err, PromoteError::Prepare(ExecuteError::LeaseLookup(_))),
            "expected LeaseLookup, got {err:?}"
        );
    }

    /// If the branch moves while the objects are uploading, the second lookup
    /// must prevent publication.
    #[tokio::test]
    async fn execute_rechecks_lease_after_replay_and_refuses_if_branch_moved() {
        let server = MockServer::start().await;
        let expected = sample_object_id('a');
        let moved = sample_object_id('2');
        let empty_tree_app = sample_object_id('d');
        let c1_app = sample_object_id('e');

        Mock::given(method("GET"))
            .and(path("/repos/owner/name/git/ref/heads/main"))
            .respond_with(ResponseTemplate::new(200).set_body_json(ref_response_body(&expected)))
            .up_to_n_times(1)
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/repos/owner/name/git/ref/heads/main"))
            .respond_with(ResponseTemplate::new(200).set_body_json(ref_response_body(&moved)))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/repos/owner/name/git/trees"))
            .respond_with(ResponseTemplate::new(201).set_body_json(json!({
                "sha": empty_tree_app.as_str(),
            })))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/repos/owner/name/git/commits"))
            .respond_with(ResponseTemplate::new(201).set_body_json(json!({
                "sha": c1_app.as_str(),
            })))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("PATCH"))
            .respond_with(ResponseTemplate::new(500))
            .expect(0)
            .mount(&server)
            .await;

        let c1 = sample_object_id('b');
        let empty_tree_bundle = sample_object_id('1');
        let mut source = InMemoryGitObjectSource::new();
        source.insert_tree(empty_tree_bundle.clone(), StagingTree { entries: vec![] });
        source.insert_commit(
            c1.clone(),
            StagingCommit {
                tree: empty_tree_bundle,
                parents: vec![expected.clone()],
                author: sample_identity("Alice"),
                committer: sample_identity("Bot"),
                message: "new c1\n".to_string(),
            },
        );
        let mut seed = ShaMap::new();
        seed.seed_commit_identity(expected.clone());

        let client = client_against(&server, "ghs_fake_token");
        let branch = GitBranchName::new("main").unwrap();
        let err = execute_fast_forward_plan(
            &client,
            &sample_repo(),
            &branch,
            &expected,
            &source,
            FastForwardPlan::Replay {
                commits: vec![c1],
                seed,
            },
            &[],
            None,
        )
        .await
        .expect_err("post-replay lease miss must be rejected");
        match err {
            PromoteError::Prepare(ExecuteError::ExpectedHeadMovedAfterReplay {
                expected: e,
                actual: a,
                uploaded_tip,
            }) => {
                assert_eq!(e, expected);
                assert_eq!(a, moved);
                assert_eq!(uploaded_tip, c1_app);
            }
            other => panic!("expected ExpectedHeadMovedAfterReplay, got {other:?}"),
        }
    }

    /// Post-replay GET returns 5xx. The walker has already uploaded
    /// the commits — they're on GitHub as unreferenced objects — but
    /// we can't verify the lease, so the PATCH must not fire. Failure
    /// surfaces as `LeaseRecheckFailed` carrying the `uploaded_tip`,
    /// so the caller (or a follow-up retry) knows which commits are
    /// already on GitHub.
    #[tokio::test]
    async fn execute_surfaces_post_replay_lease_failure_without_calling_update_ref() {
        let server = MockServer::start().await;
        let expected = sample_object_id('a');
        let empty_tree_app = sample_object_id('d');
        let c1_app = sample_object_id('e');

        Mock::given(method("GET"))
            .and(path("/repos/owner/name/git/ref/heads/main"))
            .respond_with(ResponseTemplate::new(200).set_body_json(ref_response_body(&expected)))
            .up_to_n_times(1)
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/repos/owner/name/git/ref/heads/main"))
            .respond_with(ResponseTemplate::new(503))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/repos/owner/name/git/trees"))
            .respond_with(ResponseTemplate::new(201).set_body_json(json!({
                "sha": empty_tree_app.as_str(),
            })))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/repos/owner/name/git/commits"))
            .respond_with(ResponseTemplate::new(201).set_body_json(json!({
                "sha": c1_app.as_str(),
            })))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("PATCH"))
            .respond_with(ResponseTemplate::new(500))
            .expect(0)
            .mount(&server)
            .await;

        let c1 = sample_object_id('b');
        let empty_tree_bundle = sample_object_id('1');
        let mut source = InMemoryGitObjectSource::new();
        source.insert_tree(empty_tree_bundle.clone(), StagingTree { entries: vec![] });
        source.insert_commit(
            c1.clone(),
            StagingCommit {
                tree: empty_tree_bundle,
                parents: vec![expected.clone()],
                author: sample_identity("Alice"),
                committer: sample_identity("Bot"),
                message: "new c1\n".to_string(),
            },
        );
        let mut seed = ShaMap::new();
        seed.seed_commit_identity(expected.clone());

        let client = client_against(&server, "ghs_fake_token");
        let branch = GitBranchName::new("main").unwrap();
        let err = execute_fast_forward_plan(
            &client,
            &sample_repo(),
            &branch,
            &expected,
            &source,
            FastForwardPlan::Replay {
                commits: vec![c1],
                seed,
            },
            &[],
            None,
        )
        .await
        .expect_err("post-replay lookup failure must surface");
        match err {
            PromoteError::Prepare(ExecuteError::LeaseRecheckFailed {
                uploaded_tip,
                source: _,
            }) => {
                assert_eq!(uploaded_tip, c1_app);
            }
            other => panic!("expected LeaseRecheckFailed, got {other:?}"),
        }
    }

    /// The walker's first GitHub call is a tree create. If it fails,
    /// the replay error must surface and no update_ref must be
    /// attempted: at that point no commits exist on the App side, so
    /// pointing the branch anywhere would either no-op (sha unchanged)
    /// or worse, point at a partial chain. The mock fails the tree
    /// POST and asserts the PATCH never fires. The lease GET succeeds
    /// — the failure is downstream of the lease check.
    #[tokio::test]
    async fn execute_surfaces_replay_failure_without_calling_update_ref() {
        let server = MockServer::start().await;
        let expected = sample_object_id('a');
        Mock::given(method("GET"))
            .and(path("/repos/owner/name/git/ref/heads/main"))
            .respond_with(ResponseTemplate::new(200).set_body_json(ref_response_body(&expected)))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/repos/owner/name/git/trees"))
            .respond_with(ResponseTemplate::new(500))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("PATCH"))
            .respond_with(ResponseTemplate::new(500))
            .expect(0)
            .mount(&server)
            .await;

        let c1 = sample_object_id('b');
        let empty_tree_bundle = sample_object_id('1');
        let mut source = InMemoryGitObjectSource::new();
        source.insert_tree(empty_tree_bundle.clone(), StagingTree { entries: vec![] });
        source.insert_commit(
            c1.clone(),
            StagingCommit {
                tree: empty_tree_bundle,
                parents: vec![expected.clone()],
                author: sample_identity("Alice"),
                committer: sample_identity("Bot"),
                message: "new c1\n".to_string(),
            },
        );
        let mut seed = ShaMap::new();
        seed.seed_commit_identity(expected.clone());

        let client = client_against(&server, "ghs_fake_token");
        let branch = GitBranchName::new("main").unwrap();
        let err = execute_fast_forward_plan(
            &client,
            &sample_repo(),
            &branch,
            &expected,
            &source,
            FastForwardPlan::Replay {
                commits: vec![c1],
                seed,
            },
            &[],
            None,
        )
        .await
        .expect_err("replay must surface walker error");
        assert!(
            matches!(err, PromoteError::Prepare(ExecuteError::Replay(_))),
            "expected Replay, got {err:?}"
        );
    }

    /// Symmetric failure: the walker succeeds (all uploads return
    /// 201) but the final ref update returns 422. This is GitHub's
    /// documented "not a fast forward" reply — it can happen if the
    /// branch on GitHub raced and advanced underneath us between
    /// when the planner read it and when we patched it. The error
    /// must surface as `UpdateRef`, not `Replay`, so a caller that
    /// wants to retry knows the commits are already on GitHub.
    #[tokio::test]
    async fn execute_surfaces_update_ref_failure_after_successful_replay() {
        let server = MockServer::start().await;
        let expected = sample_object_id('a');
        let empty_tree_app = sample_object_id('d');
        let c1_app = sample_object_id('e');

        Mock::given(method("GET"))
            .and(path("/repos/owner/name/git/ref/heads/main"))
            .respond_with(ResponseTemplate::new(200).set_body_json(ref_response_body(&expected)))
            .expect(3)
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/repos/owner/name/git/trees"))
            .respond_with(ResponseTemplate::new(201).set_body_json(json!({
                "sha": empty_tree_app.as_str(),
            })))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/repos/owner/name/git/commits"))
            .respond_with(ResponseTemplate::new(201).set_body_json(json!({
                "sha": c1_app.as_str(),
            })))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("PATCH"))
            .and(path("/repos/owner/name/git/refs/heads/main"))
            .respond_with(
                ResponseTemplate::new(422)
                    .set_body_json(json!({"message": "Update is not a fast forward"})),
            )
            .expect(1)
            .mount(&server)
            .await;

        let c1 = sample_object_id('b');
        let empty_tree_bundle = sample_object_id('1');
        let mut source = InMemoryGitObjectSource::new();
        source.insert_tree(empty_tree_bundle.clone(), StagingTree { entries: vec![] });
        source.insert_commit(
            c1.clone(),
            StagingCommit {
                tree: empty_tree_bundle,
                parents: vec![expected.clone()],
                author: sample_identity("Alice"),
                committer: sample_identity("Bot"),
                message: "new c1\n".to_string(),
            },
        );
        let mut seed = ShaMap::new();
        seed.seed_commit_identity(expected.clone());

        let client = client_against(&server, "ghs_fake_token");
        let branch = GitBranchName::new("main").unwrap();
        let err = execute_fast_forward_plan(
            &client,
            &sample_repo(),
            &branch,
            &expected,
            &source,
            FastForwardPlan::Replay {
                commits: vec![c1],
                seed,
            },
            &[],
            None,
        )
        .await
        .expect_err("update_ref failure must surface");
        match err {
            PromoteError::Commit(CommitError::UpdateRef(UpdateRefError(
                GitDataError::ApiError { status, .. },
            ))) => {
                assert_eq!(status.as_u16(), 422);
            }
            other => panic!("expected a commit-half UpdateRef ApiError 422, got {other:?}"),
        }
    }

    /// `signing_key: Some(&key)` reaches the walker: the recorded
    /// create_commit body carries an SSHSIG signature that verifies
    /// under the `"git"` namespace against canonical bytes assembled
    /// from the same wire fields. The walker's own tests already
    /// cover the canonical-bytes ↔ signature relationship; this test
    /// pins the *plumbing* — that `execute_fast_forward_plan`
    /// forwards the key through without dropping or substituting it.
    #[tokio::test]
    async fn execute_threads_signing_key_to_walker_and_published_commit_is_signed() {
        use crate::git_commit_sign::{CommitSigningInput, canonical_commit_bytes};
        use crate::signing::{GIT_SSHSIG_NAMESPACE, WritSigningKey};
        use ssh_key::SshSig;

        use crate::test_support::ED25519_SIGNING_PEM as PRIVATE_PEM;
        use crate::test_support::ED25519_SIGNING_PUB as PUBLIC_OPENSSH;

        let server = MockServer::start().await;
        let expected = sample_object_id('a');
        let empty_tree_app = sample_object_id('d');
        let c1_app = sample_object_id('e');

        Mock::given(method("GET"))
            .and(path("/repos/owner/name/git/ref/heads/main"))
            .respond_with(ResponseTemplate::new(200).set_body_json(ref_response_body(&expected)))
            .expect(3)
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/repos/owner/name/git/trees"))
            .respond_with(ResponseTemplate::new(201).set_body_json(json!({
                "sha": empty_tree_app.as_str(),
            })))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/repos/owner/name/git/commits"))
            .respond_with(ResponseTemplate::new(201).set_body_json(json!({
                "sha": c1_app.as_str(),
                // This test drives the signing path, so a faithful
                // GitHub response carries the affirmative verification
                // verdict `create_commit` now requires before it will
                // hand the SHA on to publication.
                "verification": { "verified": true, "reason": "valid" },
            })))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("PATCH"))
            .and(path("/repos/owner/name/git/refs/heads/main"))
            .respond_with(ResponseTemplate::new(200).set_body_json(ref_response_body(&c1_app)))
            .expect(1)
            .mount(&server)
            .await;

        let c1 = sample_object_id('b');
        let empty_tree_bundle = sample_object_id('1');
        let author = sample_identity("Alice");
        let committer = sample_identity("Bot");
        let message = "signed commit\n";

        let mut source = InMemoryGitObjectSource::new();
        source.insert_tree(empty_tree_bundle.clone(), StagingTree { entries: vec![] });
        source.insert_commit(
            c1.clone(),
            StagingCommit {
                tree: empty_tree_bundle,
                parents: vec![expected.clone()],
                author: author.clone(),
                committer: committer.clone(),
                message: message.to_string(),
            },
        );
        let mut seed = ShaMap::new();
        seed.seed_commit_identity(expected.clone());

        let key =
            WritSigningKey::from_openssh_pem(PRIVATE_PEM).expect("fixture private key parses");
        let client = client_against(&server, "ghs_fake_token");
        let branch = GitBranchName::new("main").unwrap();
        execute_fast_forward_plan(
            &client,
            &sample_repo(),
            &branch,
            &expected,
            &source,
            FastForwardPlan::Replay {
                commits: vec![c1.clone()],
                seed,
            },
            &[],
            Some(&key),
        )
        .await
        .expect("replay path ok");

        // Pull the commit POST out of the captured requests and pin
        // the signature.
        let received = server.received_requests().await.expect("recording enabled");
        let commit_post = received
            .iter()
            .find(|r| {
                r.method == reqwest::Method::POST && r.url.path() == "/repos/owner/name/git/commits"
            })
            .expect("create_commit was issued");
        let body: serde_json::Value =
            serde_json::from_slice(&commit_post.body).expect("commit body is JSON");
        let armored = body["signature"]
            .as_str()
            .expect("signing key was threaded so body has a string signature field");
        let parsed: SshSig = armored.parse().expect("SSHSIG armor parses");

        let canonical = canonical_commit_bytes(&CommitSigningInput {
            tree: &empty_tree_app,
            parents: std::slice::from_ref(&expected),
            author: &author,
            committer: &committer,
            message,
        })
        .expect("canonicalise");
        let pubk =
            ssh_key::PublicKey::from_openssh(PUBLIC_OPENSSH).expect("fixture public key parses");
        pubk.verify(GIT_SSHSIG_NAMESPACE, &canonical, &parsed)
            .expect("execute forwarded the signing key — signature verifies");
    }

    /// The end-to-end guarantee: when GitHub declines to verify a
    /// signature we sent, the branch is **not** published. The `.expect(0)`
    /// on the PATCH mock is the load-bearing assertion — before the fix
    /// this path swallowed the verdict, fast-forwarded `refs/heads/main`
    /// onto an unverified commit, and recorded the push as a success.
    #[tokio::test]
    async fn execute_refuses_to_publish_branch_when_github_reports_commit_unverified() {
        use crate::signing::WritSigningKey;

        use crate::test_support::ED25519_SIGNING_PEM as PRIVATE_PEM;

        let server = MockServer::start().await;
        let expected = sample_object_id('a');
        let empty_tree_app = sample_object_id('d');
        let c1_app = sample_object_id('e');

        Mock::given(method("GET"))
            .and(path("/repos/owner/name/git/ref/heads/main"))
            .respond_with(ResponseTemplate::new(200).set_body_json(ref_response_body(&expected)))
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/repos/owner/name/git/trees"))
            .respond_with(ResponseTemplate::new(201).set_body_json(json!({
                "sha": empty_tree_app.as_str(),
            })))
            .expect(1)
            .mount(&server)
            .await;
        // GitHub created the commit — 201 — but refused the signature.
        Mock::given(method("POST"))
            .and(path("/repos/owner/name/git/commits"))
            .respond_with(ResponseTemplate::new(201).set_body_json(json!({
                "sha": c1_app.as_str(),
                "verification": { "verified": false, "reason": "unknown_key" },
            })))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("PATCH"))
            .and(path("/repos/owner/name/git/refs/heads/main"))
            .respond_with(ResponseTemplate::new(200).set_body_json(ref_response_body(&c1_app)))
            .expect(0)
            .mount(&server)
            .await;

        let c1 = sample_object_id('b');
        let empty_tree_bundle = sample_object_id('1');
        let mut source = InMemoryGitObjectSource::new();
        source.insert_tree(empty_tree_bundle.clone(), StagingTree { entries: vec![] });
        source.insert_commit(
            c1.clone(),
            StagingCommit {
                tree: empty_tree_bundle,
                parents: vec![expected.clone()],
                author: sample_identity("Alice"),
                committer: sample_identity("Bot"),
                message: "signed commit\n".to_string(),
            },
        );
        let mut seed = ShaMap::new();
        seed.seed_commit_identity(expected.clone());

        let key =
            WritSigningKey::from_openssh_pem(PRIVATE_PEM).expect("fixture private key parses");
        let client = client_against(&server, "ghs_fake_token");
        let branch = GitBranchName::new("main").unwrap();
        let err = execute_fast_forward_plan(
            &client,
            &sample_repo(),
            &branch,
            &expected,
            &source,
            FastForwardPlan::Replay {
                commits: vec![c1.clone()],
                seed,
            },
            &[],
            Some(&key),
        )
        .await
        .expect_err("an unverified commit must abort the promote, not publish");
        assert!(
            matches!(
                err,
                PromoteError::Prepare(ExecuteError::Replay(ReplayError::GitDb(
                    GitDataError::UnverifiedSignedCommit { .. }
                )))
            ),
            "the failure must name the unverified commit so an operator can act on it: {err:?}",
        );
    }
}
