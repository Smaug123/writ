//! Prepare an approved push and publish it on GitHub.
//!
//! The caller checks the operator’s authority, reads the staged bundle and
//! supplies a GitHub installation token. [`prepare_approve`] can upload objects
//! but cannot move the branch. If it fails, the caller can record a failed
//! attempt without wondering whether the branch moved.
//!
//! Before calling [`PreparedApprove::commit`], record the attempt as `Uncertain`
//! in the audit log. This gives crash recovery a way to recognise an update that
//! may have reached GitHub. The caller records the final result and handles the
//! staged files.

use std::collections::HashSet;
use std::ffi::OsString;
use std::path::PathBuf;

use crate::audit::UncertainAttempt;
use crate::clean_git::{
    self, CleanGitEnv, CleanGitError, CleanGitInvocation, SMALL_STDOUT_CAP, clean_git_config_env,
};
use crate::commit_publisher::PublishAs;
use crate::core::{ApproveAttemptId, RepoRef, RequestId};
use crate::git_push_objects_cat_file::{CatFileObjectSource, OpenError};
use crate::git_push_promote::{
    CommitError, ExecuteError, ExecuteOutcome, PreparedPromotion, PromoteRuntimeConfig,
    PromotionPlan, commit_prepared_promotion, prepare_promotion,
};
use crate::git_push_review::{Review, ReviewCode};
use crate::git_push_trailers::TrailerSource;
use crate::git_push_walker::{
    BranchCreationPlan, FastForwardPlanError, REV_LIST_STDOUT_BYTE_CAP,
    list_new_commits_via_rev_list, plan_branch_creation_via_rev_list,
    plan_fast_forward_via_rev_list,
};
use crate::github_git_db::{BranchState, GitDataClient, GitDataError, GitDataHttp};
use crate::vm_git::{GitBranchName, GitCloneRepo, GitObjectId};
use crate::vm_git_bundle::GitSecretValue;

/// Per-object size ceiling fed to [`CatFileObjectSource`] when reading
/// staging-repo objects during the walker upload. 256 MiB, matching the
/// walker integration tests and the vm-push staging max object size;
/// module-private rather than a [`PromoteRuntimeConfig`] field because
/// nothing needs to configure it.
const STAGING_REPO_MAX_OBJECT_BYTES: u64 = 256 << 20;

/// The staging repository keeps each commit it fetches under a ref named after
/// the commit ID. We don't use the branch names, because two names that differ
/// only in case would overwrite each other on a Mac.
const REPLAY_BASE_REF_PREFIX: &str = "refs/writ/base/";

/// The staging repository uses this ref for the tip of the staged bundle, once Git
/// has checked it.
const CHECKED_TIP_REF: &str = "refs/writ/checked";

/// How the staging repository handles objects that are pushed to it.
const STAGING_RECEIVE_CONFIG: [(&str, &str); 2] = [
    // Check objects before accepting them. This refuses files that could attack
    // people who check them out, such as disguised forms of `.git` or a malicious
    // `.gitmodules`.
    ("receive.fsckObjects", "true"),
    // Don't start a clean-up process that carries on after the push.
    ("receive.autogc", "false"),
];

/// The branch tip confirmed by GitHub after approval, including a push that
/// needed no update.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RunApproveOutcome {
    new_app_tip: GitObjectId,
}

impl RunApproveOutcome {
    /// The branch tip GitHub confirmed at approval time.
    pub fn new_app_tip(&self) -> &GitObjectId {
        &self.new_app_tip
    }
}

/// Which step of [`prepare_approve`] failed. No branch update was attempted.
#[derive(Debug, thiserror::Error)]
pub enum RunApproveError {
    #[error(transparent)]
    ReplayBase(#[from] ReplayBaseError),
    #[error("staging repo preparation failed: {0}")]
    Prepare(#[from] PrepareStagingError),
    #[error("`git cat-file -t` against the staged bundle tip failed: {0}")]
    ResolveBundleTip(String),
    /// The advertised object must itself be a commit. A tag pointing to a commit
    /// is insufficient.
    #[error("bundle tip {sha} is not a commit object (actual type: {actual_type})")]
    BundleTipNotACommit {
        sha: GitObjectId,
        actual_type: String,
    },
    #[error(
        "the commits in this push don't match the ones that you reviewed. Either a branch \
         on GitHub has changed since then, or the review code is for another push. Nothing \
         was published. Run `writ promote show` again to see the current commits"
    )]
    NotAsReviewed,
    #[error("could not list the push's changes: {0}")]
    ChangesLog(#[source] CleanGitError),
    #[error("fast-forward planning against the staging repo failed: {0}")]
    Plan(#[from] FastForwardPlanError),
    #[error("could not open `git cat-file --batch` against the staging repo: {0}")]
    OpenObjectSource(#[from] OpenError),
    #[error("prepare_promotion failed: {0}")]
    Execute(#[from] ExecuteError),
}

/// Why a branch can't be created on GitHub. These are all found before fetching
/// or uploading anything.
#[derive(Debug, thiserror::Error)]
pub enum ReplayBaseError {
    /// We couldn't find out which branch is the default.
    #[error("could not look up the repository's default branch: {0}")]
    DefaultBranch(#[source] GitDataError),
    /// We couldn't list the branches that are already on GitHub.
    #[error("could not list the repository's branches: {0}")]
    ListBranches(#[source] GitDataError),
    /// Git can't have both a branch called `x` and one called `x/y`, so GitHub
    /// would reject the new branch. Finding this out now avoids an uncertain
    /// result that an operator has to investigate.
    #[error("branch {branch} cannot be created while branch {existing:?} exists on GitHub")]
    NameConflict {
        branch: GitBranchName,
        existing: String,
    },
    /// GitHub doesn't allow a branch name that looks like a commit ID.
    #[error("GitHub does not allow a branch named like a commit id: {branch}")]
    NameReserved { branch: GitBranchName },
}

/// Why the temporary repository could not be built. The Git errors distinguish
/// initialisation, fetching the commits that GitHub already has and unpacking
/// the bundle.
#[derive(Debug, thiserror::Error)]
pub enum PrepareStagingError {
    #[error("approve staging dir already exists: {0}")]
    StagingDirExists(PathBuf),
    #[error("could not create approve staging dir {path}: {source}")]
    AllocateStagingDir {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("could not write bundle to staging dir at {path}: {source}")]
    WriteBundleFile {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("`git init --bare` against staging dir failed: {0}")]
    GitInit(#[source] CleanGitError),
    #[error("`git fetch` of prerequisite commit into staging dir failed: {0}")]
    GitFetch(#[source] CleanGitError),
    #[error("could not create a repository to unpack the staged bundle in: {0}")]
    CreateQuarantine(#[source] std::io::Error),
    #[error("`git bundle unbundle` of staged push bundle failed: {0}")]
    GitUnbundle(#[source] CleanGitError),
    /// Git found a problem with the objects in the bundle, or couldn't check them.
    #[error("Git did not accept the contents of the staged bundle: {0}")]
    GitCheck(#[source] CleanGitError),
    /// The bundle doesn't contain the commit and branch named in its receipt.
    /// `advertised` is what Git found in the bundle for that branch. It is
    /// empty if the bundle doesn't have the branch.
    #[error(
        "staged bundle does not advertise {tip} as refs/heads/{branch}, as its receipt says; \
         for that branch it advertises {advertised:?}"
    )]
    BundleTipNotAdvertised {
        branch: GitBranchName,
        tip: GitObjectId,
        advertised: String,
    },
}

/// A push ready for the final branch check and, if needed, an update. Obtain this
/// from [`prepare_approve`]. No branch has moved as a result of preparing the
/// push.
#[derive(Debug)]
pub struct PreparedApprove {
    client: GitDataClient,
    repo: RepoRef,
    branch: GitBranchName,
    attempt_id: ApproveAttemptId,
    prepared: PreparedPromotion,
    /// If the operator reviewed a new branch, this is the default branch that we
    /// compared it with. It must stay the same until we publish.
    reviewed_against: Option<DefaultBranch>,
}

impl PreparedApprove {
    /// Check that the remote branch is still in the expected state, then
    /// publish. This updates the branch, or creates it if the push was for a
    /// new branch. If the branch already points to the staged commit, only the
    /// check is needed.
    ///
    /// A failed check leaves the branch untouched by this attempt. On
    /// [`CommitError::UpdateRef`], the branch may have moved. Reconcile the
    /// outcome before retrying.
    ///
    /// # Panics
    ///
    /// Panics if `authority` belongs to a different approval attempt.
    pub async fn commit(
        self,
        authority: &UncertainAttempt,
    ) -> Result<RunApproveOutcome, CommitError> {
        assert_eq!(
            authority.attempt_id(),
            self.attempt_id,
            "PATCH authorised by the wrong attempt's Uncertain row",
        );
        // Uploading can take a while. If somebody has removed a commit from the
        // default branch in the meantime, the operator might not have seen it.
        if let Some(DefaultBranch { name, head }) = &self.reviewed_against {
            let lookup_failed = CommitError::FinalLeaseLookup;
            let (client, repo) = (&self.client, &self.repo);
            let default = client.default_branch(repo).await.map_err(lookup_failed)?;
            let state = client.branch_state(repo, name).await;
            let state = state.map_err(lookup_failed)?;
            if default != name.as_str() || state != BranchState::At(head.clone()) {
                return Err(CommitError::DefaultBranchChanged {
                    reviewed_against: name.clone(),
                });
            }
        }
        let outcome =
            commit_prepared_promotion(&self.client, &self.repo, &self.branch, self.prepared)
                .await?;
        let new_app_tip = match outcome {
            ExecuteOutcome::Noop { tip } => tip,
            ExecuteOutcome::Advanced { new_app_tip } | ExecuteOutcome::Created { new_app_tip } => {
                new_app_tip
            }
        };
        Ok(RunApproveOutcome { new_app_tip })
    }
}

/// Prepare a staged bundle for publication using this attempt’s token.
/// `publish_as` is the committer and signing key for the new commits. `lease`
/// says what the branch must look like on GitHub: at a particular commit, or
/// absent. The bundle must build on that commit. For a new branch, it must
/// build on a commit that is already on GitHub. Return a [`PreparedApprove`]
/// for the caller to commit after recording the attempt as `Uncertain`.
///
/// The temporary repository is cleaned up separately on success. Cleanup errors
/// are logged and do not change the result.
#[allow(clippy::too_many_arguments)]
pub async fn prepare_approve(
    runtime: &PromoteRuntimeConfig,
    git_data: &GitDataHttp,
    api_base: &str,
    token: &GitSecretValue,
    repo: &GitCloneRepo,
    branch: &GitBranchName,
    lease: &BranchState,
    bundle_tip: &GitObjectId,
    bundle_bytes: &[u8],
    push: RequestId,
    review: &Review,
    publish_as: PublishAs<'_>,
    trailers: &[TrailerSource],
    attempt_id: ApproveAttemptId,
) -> Result<PreparedApprove, RunApproveError> {
    // Reuse the broker’s connection pool and HTTP deadlines. Only the
    // installation token belongs to this approval.
    let client = GitDataClient::new(git_data, api_base, token.as_str());

    let base = replay_base(&client, repo.as_repo_ref(), branch, lease).await?;
    let bundle = StagedBundle {
        branch,
        tip: bundle_tip,
        bytes: bundle_bytes,
    };
    let staging = prepare_staging_repo(runtime, attempt_id, base, repo, token, &bundle).await?;

    let result = prepare_approve_with_staging_repo(
        &staging,
        runtime,
        client,
        repo.as_repo_ref(),
        branch,
        bundle_tip,
        push,
        review,
        publish_as,
        trailers,
        attempt_id,
    )
    .await;

    let staging_path = staging.path().to_path_buf();
    match &result {
        Ok(_) => {
            // A large staging repository can take time to delete. The final check
            // and update need no files, and each attempt has a unique directory,
            // so cleanup can run concurrently.
            tokio::spawn(async move {
                if let Err(err) = tokio::fs::remove_dir_all(&staging_path).await {
                    tracing::warn!(
                        error = %err,
                        staging_dir = %staging_path.display(),
                        "approve staging dir cleanup failed; leaving for manual sweep",
                    );
                }
            });
        }
        Err(_) => {
            // No PATCH is coming, so there is no window to protect;
            // clean up before returning.
            if let Err(err) = tokio::fs::remove_dir_all(&staging_path).await {
                tracing::warn!(
                    error = %err,
                    staging_dir = %staging_path.display(),
                    "approve staging dir cleanup failed; leaving for manual sweep",
                );
            }
        }
    }

    result
}

/// Maximum size of the log that [`describe_push`] returns. We send it as a
/// single line of JSON, and the socket limits how long a line can be.
pub const MAX_CHANGES_LOG_BYTES: usize = 1 << 20;

/// What an operator needs to see before approving a push.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PushChanges {
    /// The commits that the push adds to the branch, with their patches, in the
    /// format of `git log --patch`.
    pub log: Vec<u8>,
    /// Which of those commits GitHub already has on another branch. Approving
    /// the push doesn't change them.
    pub already_published: Vec<GitObjectId>,
    /// Approve needs this, to check that the commits are still the same.
    pub code: ReviewCode,
}

/// List the commits that this push adds to its branch. This builds the same
/// temporary repository as [`prepare_approve`] and lists the commits in the same
/// way. Nothing is uploaded, so `token` only needs read access.
///
/// This fails if the branch has moved, but approve can still refuse the push for
/// other reasons, such as the policy.
#[allow(clippy::too_many_arguments)]
pub async fn describe_push(
    runtime: &PromoteRuntimeConfig,
    git_data: &GitDataHttp,
    api_base: &str,
    token: &GitSecretValue,
    repo: &GitCloneRepo,
    lease: &BranchState,
    bundle: &StagedBundle<'_>,
    push: RequestId,
) -> Result<PushChanges, RunApproveError> {
    let client = GitDataClient::new(git_data, api_base, token.as_str());
    let check_branch = async || {
        let actual = client
            .branch_state(repo.as_repo_ref(), bundle.branch)
            .await
            .map_err(ExecuteError::LeaseLookup)?;
        if actual == *lease {
            return Ok(());
        }
        Err(RunApproveError::Execute(ExecuteError::ExpectedHeadMoved {
            expected: lease.clone(),
            actual,
        }))
    };
    check_branch().await?;
    let base = replay_base(&client, repo.as_repo_ref(), bundle.branch, lease).await?;
    // This isn't an approval attempt, but it needs its own directory too, so
    // make up an ID.
    let staging =
        prepare_staging_repo(runtime, ApproveAttemptId::new(), base, repo, token, bundle).await?;
    let changes = async {
        verify_bundle_tip_is_commit(runtime, staging.path(), bundle.tip).await?;
        let plan = plan_promotion(runtime, &staging, bundle.tip).await?;
        let commits = commits_to_review(runtime, &staging, bundle.tip).await?;
        let log = clean_git::run_clean_git_capture_stdout(
            &build_changes_log_invocation(
                runtime,
                staging.path(),
                bundle.tip,
                staging.base.reviewed_heads(),
            ),
            runtime.step_timeout(),
            MAX_CHANGES_LOG_BYTES,
            None,
        )
        .await
        .map_err(RunApproveError::ChangesLog)?;
        let code = ReviewCode::new(push, &commits);
        Ok::<_, RunApproveError>(PushChanges {
            log,
            already_published: already_published(commits, &plan),
            code,
        })
    }
    .await;
    if let Err(err) = tokio::fs::remove_dir_all(staging.path()).await {
        tracing::warn!(
            error = %err,
            staging_dir = %staging.path().display(),
            "staging dir cleanup failed; leaving for manual sweep",
        );
    }
    // Fetching can take a while, so make sure that the branch is still the same.
    let changes = changes?;
    check_branch().await?;
    Ok(changes)
}

/// Prepare the push using a repository that already contains the expected commit
/// and the unpacked bundle. The caller manages the repository’s lifetime and
/// supplies a client authenticated for this attempt.
#[allow(clippy::too_many_arguments)]
pub async fn prepare_approve_with_staging_repo(
    staging: &StagingRepo,
    runtime: &PromoteRuntimeConfig,
    client: GitDataClient,
    repo: &RepoRef,
    branch: &GitBranchName,
    bundle_tip: &GitObjectId,
    push: RequestId,
    review: &Review,
    publish_as: PublishAs<'_>,
    trailers: &[TrailerSource],
    attempt_id: ApproveAttemptId,
) -> Result<PreparedApprove, RunApproveError> {
    // Check the literal type first. rev-list would follow an annotated tag to its
    // target and replay a different object from the one in the receipt.
    verify_bundle_tip_is_commit(runtime, staging.path(), bundle_tip).await?;

    let plan = plan_promotion(runtime, staging, bundle_tip).await?;

    // Check this before uploading anything. Once a commit is on GitHub, people
    // who can read the repository can look it up by its ID, even if no branch
    // contains it.
    match review {
        Review::Reviewed(code) => {
            let commits = commits_to_review(runtime, staging, bundle_tip).await?;
            if ReviewCode::new(push, &commits) != *code {
                return Err(RunApproveError::NotAsReviewed);
            }
        }
        Review::Skipped => {}
    }

    // `cat_file_timeout` — *not* `step_timeout` — becomes the source's
    // per-object read deadline: the traversal reads a *local* object DB
    // over a pipe to an already-running child, so it wants a tight wedge
    // detector, whereas a step timeout has to cover a whole subprocess
    // including a network `fetch`. This is where the fix for the
    // unbounded `read_object_raw` pipe awaits lives — per object, so the
    // walker's GitHub uploads (bounded separately by `GitDataTimeouts`,
    // and deliberately allowed to run slower) are never folded into it.
    let source = CatFileObjectSource::open(
        staging.path(),
        runtime.git_program(),
        STAGING_REPO_MAX_OBJECT_BYTES,
        runtime.cat_file_timeout(),
    )
    .await?;

    // There is no time limit for the whole upload, because a large push can
    // legitimately take a long time. Instead, each read from Git and each
    // request to GitHub has its own limit.
    let prepared = prepare_promotion(
        &client,
        repo,
        branch,
        &source,
        plan,
        trailers,
        Some(publish_as),
    )
    .await;
    // Unconditional: on the error paths the walker may still have
    // uploaded objects before failing, and GitHub-side durable state
    // is exactly what a crash boundary marks.
    crate::crash_point::point("prepare::objects_uploaded").await;

    // `close()` reaps the `git cat-file --batch` child even on error
    // paths above; ignore its result because it only signals stderr
    // chatter at this point, and the orchestrator's success/failure is
    // fully captured by `prepared`. Unlike the per-object reads, `close`
    // polls `waitid` for the leader's exit in a loop that never returns
    // for a wedged child, so it needs its own external deadline. On
    // elapse the dropped `close()` future runs its internal
    // `PgidCleanupGuard`, which SIGKILLs the process group (see
    // `cat_file_source_close_cancellation_kills_process_group`).
    // `cat_file_timeout` again: reaping a child that has been told to
    // finish is the same class of local interaction as reading one
    // object from it, and a step-sized ceiling here would leave a
    // wedged child unreaped for minutes.
    if tokio::time::timeout(runtime.cat_file_timeout(), source.close())
        .await
        .is_err()
    {
        tracing::warn!(
            cat_file_timeout = ?runtime.cat_file_timeout(),
            "`git cat-file --batch` did not exit within the cat-file timeout; \
             SIGKILLed its process group via the cancellation guard",
        );
    }

    Ok(PreparedApprove {
        client,
        repo: repo.clone(),
        branch: branch.clone(),
        attempt_id,
        prepared: prepared?,
        reviewed_against: match (review, &staging.base) {
            (Review::Reviewed(_), ReplayBase::PublishedHeads { default, .. }) => default.clone(),
            _ => None,
        },
    })
}

/// A staged bundle, with the commit and branch that its receipt says it
/// contains. An operator reviews the receipt but the guest sent the bundle, so
/// [`prepare_staging_repo`] checks that they agree.
#[derive(Clone, Copy, Debug)]
pub struct StagedBundle<'a> {
    pub branch: &'a GitBranchName,
    pub tip: &'a GitObjectId,
    pub bytes: &'a [u8],
}

/// The commits that GitHub already has, so that we don't upload them again. We
/// get these from GitHub's API. [`prepare_staging_repo`] then fetches them with
/// their full history.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ReplayBase {
    /// The push updates an existing branch, which is at this commit.
    ExpectedHead(GitObjectId),
    /// The push creates a branch.
    PublishedHeads {
        /// The tip of every branch on GitHub, without duplicates. This is empty
        /// if the repository has no branches.
        heads: Vec<GitObjectId>,
        /// The default branch, or `None` if it doesn't exist.
        default: Option<DefaultBranch>,
    },
}

/// The repository's default branch and the commit it was at when we looked.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DefaultBranch {
    pub name: GitBranchName,
    pub head: GitObjectId,
}

impl ReplayBase {
    fn heads(&self) -> &[GitObjectId] {
        match self {
            Self::ExpectedHead(head) => std::slice::from_ref(head),
            Self::PublishedHeads { heads, .. } => heads,
        }
    }

    /// The operator doesn't need to see commits that these can reach.
    ///
    /// For a new branch, this is only the default branch. If a commit is on some
    /// other branch, the new branch would keep it on GitHub even if somebody
    /// deletes the other one, so the operator has to see it.
    fn reviewed_heads(&self) -> &[GitObjectId] {
        match self {
            Self::ExpectedHead(head) => std::slice::from_ref(head),
            Self::PublishedHeads { default, .. } => default
                .as_ref()
                .map(|default| std::slice::from_ref(&default.head))
                .unwrap_or_default(),
        }
    }
}

/// Temporary bare repository for one approval attempt, along with the commits
/// that were fetched into it. Dropping the handle leaves the directory on disk.
/// The caller arranges cleanup.
#[derive(Debug)]
pub struct StagingRepo {
    path: PathBuf,
    base: ReplayBase,
}

impl StagingRepo {
    /// The path to the bare repository.
    pub fn path(&self) -> &std::path::Path {
        &self.path
    }

    /// Wrap a caller-prepared bare repo path. Only used by tests of
    /// `prepare_approve_with_staging_repo`; production code goes through
    /// [`prepare_staging_repo`].
    #[cfg(test)]
    pub(crate) fn from_path_for_test(path: PathBuf, base: ReplayBase) -> Self {
        Self { path, base }
    }
}

/// Build a bare repository at `<work_root>/approve/<attempt_id>` with the
/// history that GitHub already has and the contents of the bundle. Fail if that
/// directory already exists. Use a fresh attempt ID on retry so a directory
/// left by a crash cannot block the next attempt.
pub async fn prepare_staging_repo(
    runtime: &PromoteRuntimeConfig,
    attempt_id: ApproveAttemptId,
    base: ReplayBase,
    repo: &GitCloneRepo,
    token: &GitSecretValue,
    bundle: &StagedBundle<'_>,
) -> Result<StagingRepo, PrepareStagingError> {
    let staging_dir = staging_dir_for(runtime, attempt_id);
    if let Some(parent) = staging_dir.parent() {
        // Parent is *shared* across approve requests so we must
        // tolerate AlreadyExists (it persists once any first approve
        // has run). `<work_root>` itself is owned by the broker's
        // config layer (config.rs creates it at 0700) so we only need
        // to materialise the single `<work_root>/approve` level here;
        // a missing `<work_root>` is a config error and surfaces as
        // NotFound rather than being silently filled in at the
        // default umask.
        ensure_private_dir(parent).await.map_err(|source| {
            PrepareStagingError::AllocateStagingDir {
                path: parent.to_path_buf(),
                source,
            }
        })?;
    }
    // The per-attempt staging dir, in contrast, MUST be allocated
    // exclusively by this call. `create_exclusive_private_dir` does
    // a single atomic `mkdir(path, 0700)` and returns AlreadyExists
    // as a hard error; this collapses the prior `try_exists` +
    // `create_private_dir` pair (which had a TOCTOU window between
    // the existence check and the mkdir, and was vulnerable to two
    // concurrent approves both winning the existence check and then
    // racing on `staged.bundle` / `remove_dir_all`). The dedicated
    // `StagingDirExists` variant lets the handler surface "duplicate
    // concurrent approve" distinctly from generic mkdir failures.
    create_exclusive_private_dir(&staging_dir)
        .await
        .map_err(|source| match source.kind() {
            std::io::ErrorKind::AlreadyExists => {
                PrepareStagingError::StagingDirExists(staging_dir.clone())
            }
            _ => PrepareStagingError::AllocateStagingDir {
                path: staging_dir.clone(),
                source,
            },
        })?;
    crate::crash_point::point("prepare::staging_dir_created").await;

    // We have created the directory, so remove it if anything below fails. The
    // caller only cleans up if this function succeeds.
    match run_prepare_steps(runtime, &staging_dir, &base, repo, token, bundle).await {
        Ok(()) => Ok(StagingRepo {
            path: staging_dir,
            base,
        }),
        Err(err) => {
            if let Err(cleanup) = tokio::fs::remove_dir_all(&staging_dir).await {
                tracing::warn!(
                    error = %cleanup,
                    staging_dir = %staging_dir.display(),
                    "approve staging dir cleanup after prepare failure failed; leaving for manual sweep",
                );
            }
            Err(err)
        }
    }
}

async fn run_prepare_steps(
    runtime: &PromoteRuntimeConfig,
    staging_dir: &std::path::Path,
    base: &ReplayBase,
    repo: &GitCloneRepo,
    token: &GitSecretValue,
    bundle: &StagedBundle<'_>,
) -> Result<(), PrepareStagingError> {
    let bundle_path = staging_dir.join("staged.bundle");
    write_private_file(&bundle_path, bundle.bytes)
        .await
        .map_err(|source| PrepareStagingError::WriteBundleFile {
            path: bundle_path.clone(),
            source,
        })?;
    crate::crash_point::point("prepare::bundle_written").await;

    let init = build_init_bare_invocation(runtime, staging_dir);
    clean_git::run_clean_git(&init, runtime.step_timeout(), None)
        .await
        .map_err(PrepareStagingError::GitInit)?;
    crate::crash_point::point("prepare::repo_initialised").await;

    // If the repository has no branches there is nothing to fetch. Skip the
    // command, because `git fetch` without any refs would ask for `HEAD` and
    // fail.
    if !base.heads().is_empty() {
        let fetch = build_fetch_prereq_invocation(runtime, staging_dir, repo, base.heads());
        clean_git::run_clean_git(&fetch, runtime.step_timeout(), Some(token.as_str()))
            .await
            .map_err(PrepareStagingError::GitFetch)?;
    }
    crate::crash_point::point("prepare::prereq_fetched").await;

    unpack_bundle(runtime, staging_dir, &bundle_path, bundle).await
}

/// Copy the objects in the bundle to the staging repository, after Git has checked
/// them.
///
/// Unpack the bundle into a repository of its own first, so that nothing from the
/// guest is in the staging repository until then. A bundle for an existing branch
/// builds on commits that aren't in it, so let this repository read them from the
/// staging one.
async fn unpack_bundle(
    runtime: &PromoteRuntimeConfig,
    staging_dir: &std::path::Path,
    bundle_path: &std::path::Path,
    bundle: &StagedBundle<'_>,
) -> Result<(), PrepareStagingError> {
    let quarantine = staging_dir.join("quarantine.git");
    create_exclusive_private_dir(&quarantine)
        .await
        .map_err(PrepareStagingError::CreateQuarantine)?;
    let init = build_init_bare_invocation(runtime, &quarantine);
    clean_git::run_clean_git(&init, runtime.step_timeout(), None)
        .await
        .map_err(PrepareStagingError::GitInit)?;
    write_private_file(
        &quarantine.join("objects/info/alternates"),
        b"../../objects\n",
    )
    .await
    .map_err(PrepareStagingError::CreateQuarantine)?;

    let unbundle = build_unbundle_invocation(runtime, &quarantine, bundle_path, bundle.branch);
    let advertised = clean_git::run_clean_git_capture_stdout(
        &unbundle,
        runtime.step_timeout(),
        SMALL_STDOUT_CAP,
        None,
    )
    .await
    .map_err(PrepareStagingError::GitUnbundle)?;
    crate::crash_point::point("prepare::unbundled").await;
    // Git prints one line for the branch we asked about. Without this check, a
    // receipt could name a commit that we fetched from GitHub, and we would
    // accept it whatever the bundle contained.
    if advertised != format!("{} {}\n", bundle.tip, bundle.branch.as_heads_ref()).as_bytes() {
        return Err(PrepareStagingError::BundleTipNotAdvertised {
            branch: bundle.branch.clone(),
            tip: bundle.tip.clone(),
            advertised: String::from_utf8_lossy(&advertised).into_owned(),
        });
    }

    // Git doesn't pass on our environment when it pushes to a local repository, so
    // these have to be in the repository's own config.
    for (key, value) in STAGING_RECEIVE_CONFIG {
        let config = build_config_invocation(runtime, staging_dir, key, value);
        clean_git::run_clean_git(&config, runtime.step_timeout(), None)
            .await
            .map_err(PrepareStagingError::GitInit)?;
    }
    let push = build_push_quarantined_invocation(runtime, &quarantine, staging_dir, bundle.tip);
    clean_git::run_clean_git(&push, runtime.step_timeout(), None)
        .await
        .map_err(PrepareStagingError::GitCheck)?;
    crate::crash_point::point("prepare::bundle_checked").await;

    Ok(())
}

pub(crate) fn staging_dir_for(
    runtime: &PromoteRuntimeConfig,
    attempt_id: ApproveAttemptId,
) -> PathBuf {
    runtime
        .work_root()
        .join("approve")
        .join(attempt_id.to_string())
}

/// [`create_dir_0700`](writ_core::private_fs::create_dir_0700) off the
/// runtime thread. For a directory this attempt must own exclusively: a
/// duplicate concurrent caller is refused, not joined onto the same path.
async fn create_exclusive_private_dir(path: &std::path::Path) -> std::io::Result<()> {
    let path = path.to_path_buf();
    blocking_io(move || writ_core::private_fs::create_dir_0700(&path)).await
}

/// [`ensure_dir_0700`](writ_core::private_fs::ensure_dir_0700) off the
/// runtime thread. For a shared directory such as `<work_root>/approve` that
/// any approve may lazily materialise.
async fn ensure_private_dir(path: &std::path::Path) -> std::io::Result<()> {
    let path = path.to_path_buf();
    blocking_io(move || writ_core::private_fs::ensure_dir_0700(&path)).await
}

/// [`write_new_0600`](writ_core::private_fs::write_new_0600) off the runtime
/// thread: refuses to clobber an existing file, and is durable on return.
async fn write_private_file(path: &std::path::Path, body: &[u8]) -> std::io::Result<()> {
    let path = path.to_path_buf();
    let body = body.to_vec();
    blocking_io(move || writ_core::private_fs::write_new_0600(&path, &body)).await
}

/// Run a filesystem operation on the blocking pool, folding a lost worker
/// into the I/O error the caller already handles.
async fn blocking_io(
    op: impl FnOnce() -> std::io::Result<()> + Send + 'static,
) -> std::io::Result<()> {
    tokio::task::spawn_blocking(op)
        .await
        .map_err(|join| std::io::Error::other(format!("filesystem worker task failed: {join}")))?
}

/// `git -C <staging_dir> init --bare --quiet`.
///
/// No secret needed; the hardened env keeps `core.fsmonitor`, custom
/// templates, and credential helpers from running.
pub(crate) fn build_init_bare_invocation(
    runtime: &PromoteRuntimeConfig,
    staging_dir: &std::path::Path,
) -> CleanGitInvocation {
    CleanGitInvocation::new(
        runtime.git_program().to_path_buf(),
        [
            OsString::from("-C"),
            staging_dir.as_os_str().to_os_string(),
            OsString::from("init"),
            OsString::from("--bare"),
            OsString::from("--quiet"),
        ],
        clean_git_config_env(),
        Vec::new(),
    )
}

/// `git -C <staging_dir> -c credential.helper= -c credential.useHttpPath=true \
///       fetch --no-tags --quiet -- <url> <head>:refs/writ/base/<head>...`.
///
/// Fetch each commit by its ID and store it under [`REPLAY_BASE_REF_PREFIX`].
/// The planner needs a ref for each one, because it builds an index of the
/// commits that refs can reach.
///
/// Clear `credential.helper` so that Git asks the askpass program for the
/// token, as in
/// [`crate::vm_git_bundle::GitCloneBundlePlan::clone_mirror_command`]. The
/// program reads it from the environment variable
/// [`crate::vm_git_bundle::GitCredentialBoundary::token_env`].
/// `GIT_TERMINAL_PROMPT=0` stops Git from waiting for someone to type a
/// password.
///
/// `--no-tags` avoids fetching tags that we never use.
pub(crate) fn build_fetch_prereq_invocation(
    runtime: &PromoteRuntimeConfig,
    staging_dir: &std::path::Path,
    repo: &GitCloneRepo,
    heads: &[GitObjectId],
) -> CleanGitInvocation {
    let refspecs: Vec<String> = heads
        .iter()
        .map(|head| format!("{head}:{REPLAY_BASE_REF_PREFIX}{head}"))
        .collect();
    let url = runtime.clone_base_url().repo_url(repo);
    let credential = runtime.credential();
    let mut args = vec![
        OsString::from("-C"),
        staging_dir.as_os_str().to_os_string(),
        OsString::from("-c"),
        OsString::from("credential.helper="),
        OsString::from("-c"),
        OsString::from("credential.useHttpPath=true"),
        OsString::from("fetch"),
        OsString::from("--no-tags"),
        OsString::from("--quiet"),
        OsString::from("--"),
        OsString::from(url),
    ];
    args.extend(refspecs.iter().map(OsString::from));
    let mut env = clean_git_config_env();
    env.push(CleanGitEnv::new("GIT_TERMINAL_PROMPT", "0"));
    env.push(CleanGitEnv::new(
        "GIT_ASKPASS",
        credential.askpass_program().display().to_string(),
    ));
    CleanGitInvocation::new(
        runtime.git_program().to_path_buf(),
        args,
        env,
        vec![credential.token_env().as_str().to_string()],
    )
}

/// Find the commits to publish, up to `bundle_tip`.
async fn plan_promotion(
    runtime: &PromoteRuntimeConfig,
    staging: &StagingRepo,
    bundle_tip: &GitObjectId,
) -> Result<PromotionPlan, FastForwardPlanError> {
    Ok(match &staging.base {
        ReplayBase::ExpectedHead(expected_remote_head) => PromotionPlan::FastForward {
            expected_remote_head: expected_remote_head.clone(),
            plan: plan_fast_forward_via_rev_list(
                bundle_tip,
                expected_remote_head,
                staging.path(),
                runtime.git_program(),
                runtime.step_timeout(),
                REV_LIST_STDOUT_BYTE_CAP,
            )
            .await?,
        },
        ReplayBase::PublishedHeads { heads, .. } => PromotionPlan::CreateBranch(
            plan_branch_creation_via_rev_list(
                bundle_tip,
                heads,
                staging.path(),
                runtime.git_program(),
                runtime.step_timeout(),
                REV_LIST_STDOUT_BYTE_CAP,
            )
            .await?,
        ),
    })
}

/// List the commits that the operator must see before approving the push. They
/// include every commit that approving it would upload.
async fn commits_to_review(
    runtime: &PromoteRuntimeConfig,
    staging: &StagingRepo,
    bundle_tip: &GitObjectId,
) -> Result<Vec<GitObjectId>, FastForwardPlanError> {
    list_new_commits_via_rev_list(
        bundle_tip,
        staging.base.reviewed_heads(),
        staging.path(),
        runtime.git_program(),
        runtime.step_timeout(),
        REV_LIST_STDOUT_BYTE_CAP,
    )
    .await
}

/// Remove the commits that `plan` uploads, which leaves the ones that GitHub
/// already has.
fn already_published(mut commits: Vec<GitObjectId>, plan: &PromotionPlan) -> Vec<GitObjectId> {
    let uploaded: HashSet<&GitObjectId> = match plan {
        // The operator only sees commits that aren't on the branch yet, and all
        // of those are uploaded.
        PromotionPlan::FastForward { .. } => return Vec::new(),
        PromotionPlan::CreateBranch(BranchCreationPlan::AlreadyPublished { .. }) => HashSet::new(),
        PromotionPlan::CreateBranch(BranchCreationPlan::Replay { commits, .. }) => {
            commits.iter().collect()
        }
    };
    commits.retain(|commit| !uploaded.contains(commit));
    commits
}

/// Find the commits that GitHub already has.
async fn replay_base(
    client: &GitDataClient,
    repo: &RepoRef,
    branch: &GitBranchName,
    lease: &BranchState,
) -> Result<ReplayBase, ReplayBaseError> {
    match lease {
        BranchState::At(head) => Ok(ReplayBase::ExpectedHead(head.clone())),
        BranchState::Absent => published_heads(client, repo, branch).await,
    }
}

/// List the tip of every branch on GitHub, and find the default one. First check
/// that `branch` could be created there.
///
/// This uses the same API that will create the branch. The staging repository
/// fetches from a URL that is configured separately, and that server might have
/// different branches.
///
/// This doesn't complain if `branch` itself exists. The later checks that the
/// branch is still absent will catch that.
async fn published_heads(
    client: &GitDataClient,
    repo: &RepoRef,
    branch: &GitBranchName,
) -> Result<ReplayBase, ReplayBaseError> {
    let default_branch = client
        .default_branch(repo)
        .await
        .map_err(ReplayBaseError::DefaultBranch)?;
    let branches = client
        .list_branch_heads(repo)
        .await
        .map_err(ReplayBaseError::ListBranches)?;
    check_creatable(branch, branches.iter().map(|(name, _)| name.as_str()))?;
    // If we can't find the default branch, or can't represent its name, then the
    // operator sees every commit in the push.
    let default = branches
        .iter()
        .find(|(name, _)| *name == default_branch)
        .and_then(|(name, head)| {
            Some(DefaultBranch {
                name: GitBranchName::new(name).ok()?,
                head: head.clone(),
            })
        });
    let mut heads: Vec<GitObjectId> = branches.into_iter().map(|(_, head)| head).collect();
    heads.sort_by(|a, b| a.as_str().cmp(b.as_str()));
    heads.dedup();
    Ok(ReplayBase::PublishedHeads { heads, default })
}

/// Check that `branch` could exist on GitHub alongside the branches in
/// `existing`.
fn check_creatable<'a>(
    branch: &GitBranchName,
    existing: impl IntoIterator<Item = &'a str>,
) -> Result<(), ReplayBaseError> {
    let name = branch.as_str();
    if name.len() == 40 && name.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(ReplayBaseError::NameReserved {
            branch: branch.clone(),
        });
    }
    match existing
        .into_iter()
        .find(|other| is_ref_directory_of(other, name) || is_ref_directory_of(name, other))
    {
        None => Ok(()),
        Some(other) => Err(ReplayBaseError::NameConflict {
            branch: branch.clone(),
            existing: other.to_string(),
        }),
    }
}

/// Does a branch called `inner` need `outer` to be a directory? For example,
/// `a/b` needs `a` to be one.
fn is_ref_directory_of(outer: &str, inner: &str) -> bool {
    inner
        .strip_prefix(outer)
        .is_some_and(|rest| rest.starts_with('/'))
}

/// Build the `git -C <staging_dir> log --patch ... <tip> --not
/// <reviewed_heads>...` invocation. It prints the same commits that
/// [`commits_to_review`] lists, oldest first.
///
/// The other options make sure that the reader sees everything. They turn off
/// external diff tools and anything else that could change the output, and print
/// full file names. Git normally prints no patch for merges. We print one for each
/// parent, because comparing with only one of them can hide changes. For example, a
/// merge of `main` can keep the agent's version of every file and undo what `main`
/// had changed.
///
/// Leave out the committer, because approving the push replaces it.
pub(crate) fn build_changes_log_invocation(
    runtime: &PromoteRuntimeConfig,
    staging_dir: &std::path::Path,
    tip: &GitObjectId,
    reviewed_heads: &[GitObjectId],
) -> CleanGitInvocation {
    let mut args = vec![
        OsString::from("-C"),
        staging_dir.as_os_str().to_os_string(),
        OsString::from("log"),
    ];
    args.extend(
        [
            "--reverse",
            "--topo-order",
            "--format=medium",
            "--no-color",
            "--no-decorate",
            "--no-mailmap",
            "--no-notes",
            "--no-ext-diff",
            "--no-textconv",
            "--no-renames",
            "--diff-merges=separate",
            "--stat=1000",
            "--patch",
            tip.as_str(),
            "--not",
        ]
        .map(OsString::from),
    );
    args.extend(reviewed_heads.iter().map(|head| head.as_str().into()));
    CleanGitInvocation::new(
        runtime.git_program().to_path_buf(),
        args,
        clean_git_config_env(),
        Vec::new(),
    )
}

/// `git -C <staging_dir> cat-file -t <bundle_tip>`.
///
/// Asserts that `bundle_tip` resolves to a commit object — `cat-file
/// -t` returns the object's literal type (no peeling), so an
/// annotated-tag SHA shows up as `"tag"` rather than passing through
/// as `"commit"` like `rev-parse --verify <sha>^{commit}` would.
/// Enforces the post-unbundle commit-type invariant on the bundle tip.
pub(crate) fn build_resolve_bundle_tip_invocation(
    runtime: &PromoteRuntimeConfig,
    staging_dir: &std::path::Path,
    bundle_tip: &GitObjectId,
) -> CleanGitInvocation {
    CleanGitInvocation::new(
        runtime.git_program().to_path_buf(),
        [
            OsString::from("-C"),
            staging_dir.as_os_str().to_os_string(),
            OsString::from("cat-file"),
            OsString::from("-t"),
            OsString::from(bundle_tip.as_str()),
        ],
        clean_git_config_env(),
        Vec::new(),
    )
}

/// Run `cat-file -t <bundle_tip>` against the staging repo and reject
/// anything other than a `commit` object. See
/// [`build_resolve_bundle_tip_invocation`] for the motivation.
async fn verify_bundle_tip_is_commit(
    runtime: &PromoteRuntimeConfig,
    staging_dir: &std::path::Path,
    bundle_tip: &GitObjectId,
) -> Result<(), RunApproveError> {
    let invocation = build_resolve_bundle_tip_invocation(runtime, staging_dir, bundle_tip);
    let stdout = clean_git::run_clean_git_capture_stdout(
        &invocation,
        runtime.step_timeout(),
        SMALL_STDOUT_CAP,
        None,
    )
    .await
    .map_err(|e| RunApproveError::ResolveBundleTip(e.to_string()))?;
    let text = std::str::from_utf8(&stdout).unwrap_or("<non-utf8>");
    let actual = text.trim_end();
    if actual == "commit" {
        Ok(())
    } else {
        Err(RunApproveError::BundleTipNotACommit {
            sha: bundle_tip.clone(),
            actual_type: actual.to_string(),
        })
    }
}

/// `git -C <staging_dir> bundle unbundle <bundle_path> refs/heads/<branch>`.
///
/// This unpacks all the objects in the bundle but doesn't create any refs. It
/// prints the commit ID and name of the given branch, or nothing if the bundle
/// doesn't contain that branch.
///
/// `git bundle unbundle` has no `--quiet` option. It only prints progress if
/// asked, so anything on stderr is a real error.
pub(crate) fn build_unbundle_invocation(
    runtime: &PromoteRuntimeConfig,
    staging_dir: &std::path::Path,
    bundle_path: &std::path::Path,
    branch: &GitBranchName,
) -> CleanGitInvocation {
    CleanGitInvocation::new(
        runtime.git_program().to_path_buf(),
        [
            OsString::from("-C"),
            staging_dir.as_os_str().to_os_string(),
            OsString::from("bundle"),
            OsString::from("unbundle"),
            bundle_path.as_os_str().to_os_string(),
            OsString::from(branch.as_heads_ref()),
        ],
        clean_git_config_env(),
        Vec::new(),
    )
}

/// Build the `git -C <repo> config <key> <value>` invocation.
pub(crate) fn build_config_invocation(
    runtime: &PromoteRuntimeConfig,
    repo: &std::path::Path,
    key: &str,
    value: &str,
) -> CleanGitInvocation {
    CleanGitInvocation::new(
        runtime.git_program().to_path_buf(),
        [
            OsString::from("-C"),
            repo.as_os_str().to_os_string(),
            OsString::from("config"),
            OsString::from(key),
            OsString::from(value),
        ],
        clean_git_config_env(),
        Vec::new(),
    )
}

/// Build the `git -C <quarantine> push <staging_dir> <tip>:refs/writ/checked`
/// invocation. The staging repository checks the objects as it receives them,
/// because of [`STAGING_RECEIVE_CONFIG`].
///
/// Git leaves out the commits that the staging repository's refs can reach, so a
/// mistake in an old commit on GitHub doesn't normally matter. It can still send
/// some of them if their dates are far out of order. If one of those has a mistake,
/// Git refuses the push.
///
/// `git fetch` would send old commits more often, because it stops asking about
/// refs once it finds one in common. Fetching straight from the bundle is no good
/// either, because older versions of Git don't check bundles.
pub(crate) fn build_push_quarantined_invocation(
    runtime: &PromoteRuntimeConfig,
    quarantine: &std::path::Path,
    staging_dir: &std::path::Path,
    tip: &GitObjectId,
) -> CleanGitInvocation {
    CleanGitInvocation::new(
        runtime.git_program().to_path_buf(),
        [
            OsString::from("-C"),
            quarantine.as_os_str().to_os_string(),
            OsString::from("push"),
            OsString::from("--quiet"),
            OsString::from("--"),
            staging_dir.as_os_str().to_os_string(),
            OsString::from(format!("{tip}:{CHECKED_TIP_REF}")),
        ],
        clean_git_config_env(),
        Vec::new(),
    )
}

#[cfg(test)]
mod tests;
