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

use std::ffi::OsString;
use std::path::PathBuf;

use crate::audit::UncertainAttempt;
use crate::clean_git::{
    self, CleanGitEnv, CleanGitError, CleanGitInvocation, SMALL_STDOUT_CAP, clean_git_config_env,
};
use crate::core::{ApproveAttemptId, RepoRef};
use crate::git_push_objects_cat_file::{CatFileObjectSource, OpenError};
use crate::git_push_promote::{
    CommitError, ExecuteError, ExecuteOutcome, PreparedPromotion, PromoteRuntimeConfig,
    commit_prepared_promotion, prepare_fast_forward_plan,
};
use crate::git_push_trailers::TrailerSource;
use crate::git_push_walker::{
    FastForwardPlanError, REV_LIST_STDOUT_BYTE_CAP, plan_fast_forward_via_rev_list,
};
use crate::github_git_db::{GitDataClient, GitDataHttp};
use crate::signing::WritSigningKey;
use crate::vm_git::{GitBranchName, GitCloneRepo, GitObjectId};
use crate::vm_git_bundle::GitSecretValue;

/// Per-object size ceiling fed to [`CatFileObjectSource`] when reading
/// staging-repo objects during the walker upload. 256 MiB, matching the
/// walker integration tests and the vm-push staging max object size;
/// module-private rather than a [`PromoteRuntimeConfig`] field because
/// nothing needs to configure it.
const STAGING_REPO_MAX_OBJECT_BYTES: u64 = 256 << 20;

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
    #[error("fast-forward planning against the staging repo failed: {0}")]
    Plan(#[from] FastForwardPlanError),
    #[error("could not open `git cat-file --batch` against the staging repo: {0}")]
    OpenObjectSource(#[from] OpenError),
    #[error("prepare_fast_forward_plan failed: {0}")]
    Execute(#[from] ExecuteError),
}

/// Why the temporary repository could not be built. The Git errors distinguish
/// initialisation, fetching the expected commit and unpacking the bundle.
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
    #[error("`git bundle unbundle` of staged push bundle failed: {0}")]
    GitUnbundle(#[source] CleanGitError),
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
}

impl PreparedApprove {
    /// Check that the remote branch still points to the expected commit. If new
    /// commits are ready, ask GitHub to advance the branch. Even a push with no
    /// new commits must pass the final check.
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
        let outcome =
            commit_prepared_promotion(&self.client, &self.repo, &self.branch, self.prepared)
                .await?;
        let new_app_tip = match outcome {
            ExecuteOutcome::Noop { tip } => tip,
            ExecuteOutcome::Advanced { new_app_tip } => new_app_tip,
        };
        Ok(RunApproveOutcome { new_app_tip })
    }
}

/// Prepare a staged bundle for publication using this attempt’s token and signing
/// key. The bundle must advance the expected remote commit or name that same
/// commit. Return a [`PreparedApprove`] for the caller to commit after recording
/// the attempt as `Uncertain`.
///
/// The temporary repository is cleaned up separately on success. Cleanup errors
/// are logged and do not change the result.
// The approval handler already has the runtime settings, credentials, staged push
// and audit ID separately.
#[allow(clippy::too_many_arguments)]
pub async fn prepare_approve(
    runtime: &PromoteRuntimeConfig,
    git_data: &GitDataHttp,
    api_base: &str,
    token: &GitSecretValue,
    repo: &GitCloneRepo,
    branch: &GitBranchName,
    expected_remote_head: &GitObjectId,
    bundle_tip: &GitObjectId,
    bundle_bytes: &[u8],
    signing_key: &WritSigningKey,
    trailers: &[TrailerSource],
    attempt_id: ApproveAttemptId,
) -> Result<PreparedApprove, RunApproveError> {
    let staging = prepare_staging_repo(
        runtime,
        attempt_id,
        expected_remote_head,
        repo,
        token,
        bundle_bytes,
    )
    .await?;

    // Reuse the broker’s connection pool and HTTP deadlines. Only the
    // installation token belongs to this approval.
    let client = GitDataClient::new(git_data, api_base, token.as_str());

    let result = prepare_approve_with_staging_repo(
        &staging,
        runtime,
        client,
        repo.as_repo_ref(),
        branch,
        expected_remote_head,
        bundle_tip,
        signing_key,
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
    expected_remote_head: &GitObjectId,
    bundle_tip: &GitObjectId,
    signing_key: &WritSigningKey,
    trailers: &[TrailerSource],
    attempt_id: ApproveAttemptId,
) -> Result<PreparedApprove, RunApproveError> {
    // Check the literal type first. rev-list would follow an annotated tag to its
    // target and replay a different object from the one in the receipt.
    verify_bundle_tip_is_commit(runtime, staging.path(), bundle_tip).await?;

    let plan = plan_fast_forward_via_rev_list(
        bundle_tip,
        expected_remote_head,
        staging.path(),
        runtime.git_program(),
        runtime.step_timeout(),
        REV_LIST_STDOUT_BYTE_CAP,
    )
    .await?;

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

    // The cat-file traversal below is bounded from *inside* the object
    // source: each `read_object_raw` runs under the per-object
    // `read_timeout` wired above, and a wedged read fails as
    // `ExecuteError::Replay` — through this normal error return, so it
    // still crosses the `prepare::objects_uploaded` crash boundary. The
    // GitHub calls keep their own `GitDataTimeouts` budgets. Nothing
    // here needs a whole-traversal deadline, which would wrongly fail a
    // legitimate multi-object replay whose serial uploads outlast one
    // step.
    let prepared = prepare_fast_forward_plan(
        &client,
        repo,
        branch,
        expected_remote_head,
        &source,
        plan,
        trailers,
        Some(signing_key),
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
    })
}

/// Temporary bare repository for one approval attempt. Dropping the handle leaves
/// the directory on disk. The caller arranges cleanup.
#[derive(Debug)]
pub struct StagingRepo {
    path: PathBuf,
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
    pub(crate) fn from_path_for_test(path: PathBuf) -> Self {
        Self { path }
    }
}

/// Build a bare repository at `<work_root>/approve/<attempt_id>` with the
/// expected remote history and the contents of the bundle. Fail if that directory
/// already exists. Use a fresh attempt ID on retry so a directory left by a crash
/// cannot block the next attempt.
pub async fn prepare_staging_repo(
    runtime: &PromoteRuntimeConfig,
    attempt_id: ApproveAttemptId,
    expected_remote_head: &GitObjectId,
    repo: &GitCloneRepo,
    token: &GitSecretValue,
    bundle_bytes: &[u8],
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

    // Past this point we own `staging_dir` on disk; any failure must
    // clean it up so the next retry can re-mkdir without tripping the
    // refuse-if-exists guard at the top. `run_approve`'s own cleanup
    // only fires when prepare *succeeds* and produces a `StagingRepo`.
    match run_prepare_steps(
        runtime,
        &staging_dir,
        expected_remote_head,
        repo,
        token,
        bundle_bytes,
    )
    .await
    {
        Ok(()) => Ok(StagingRepo { path: staging_dir }),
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
    expected_remote_head: &GitObjectId,
    repo: &GitCloneRepo,
    token: &GitSecretValue,
    bundle_bytes: &[u8],
) -> Result<(), PrepareStagingError> {
    let bundle_path = staging_dir.join("staged.bundle");
    write_private_file(&bundle_path, bundle_bytes)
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

    let fetch = build_fetch_prereq_invocation(runtime, staging_dir, repo, expected_remote_head);
    clean_git::run_clean_git(&fetch, runtime.step_timeout(), Some(token.as_str()))
        .await
        .map_err(PrepareStagingError::GitFetch)?;
    crate::crash_point::point("prepare::prereq_fetched").await;

    let unbundle = build_unbundle_invocation(runtime, staging_dir, &bundle_path);
    clean_git::run_clean_git(&unbundle, runtime.step_timeout(), None)
        .await
        .map_err(PrepareStagingError::GitUnbundle)?;
    crate::crash_point::point("prepare::unbundled").await;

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
///       fetch --no-tags --quiet <url> <expected_remote_head>`.
///
/// Credential injection mirrors
/// [`crate::vm_git_bundle::GitCloneBundlePlan::clone_mirror_command`]:
/// `credential.helper=` is forced empty so git falls back to
/// `GIT_ASKPASS`, the askpass program reads the token from the env
/// var named by [`crate::vm_git_bundle::GitCredentialBoundary::token_env`],
/// and `GIT_TERMINAL_PROMPT=0` suppresses the interactive fallback.
/// `--no-tags` keeps the fetch from inflating the staging repo with
/// upstream tag refs we never look at, and `--quiet` keeps stderr off
/// the failure path when the fetch succeeds.
pub(crate) fn build_fetch_prereq_invocation(
    runtime: &PromoteRuntimeConfig,
    staging_dir: &std::path::Path,
    repo: &GitCloneRepo,
    expected_remote_head: &GitObjectId,
) -> CleanGitInvocation {
    let url = runtime.clone_base_url().repo_url(repo);
    let credential = runtime.credential();
    let args = [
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
        OsString::from(expected_remote_head.as_str()),
    ];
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

/// `git -C <staging_dir> bundle unbundle <bundle_path>`.
///
/// `unbundle` writes loose objects (or a pack, depending on version)
/// into the bare repo's object database. No ref is created; the
/// planner runs `rev-list` directly against the SHA the bundle named,
/// which is reachable via the unpacked objects.
///
/// `git bundle unbundle` does not accept `--quiet` — its sole option
/// is `--progress`, which we leave off so progress chatter stays off
/// stderr by default and we still see real errors when they fire.
pub(crate) fn build_unbundle_invocation(
    runtime: &PromoteRuntimeConfig,
    staging_dir: &std::path::Path,
    bundle_path: &std::path::Path,
) -> CleanGitInvocation {
    CleanGitInvocation::new(
        runtime.git_program().to_path_buf(),
        [
            OsString::from("-C"),
            staging_dir.as_os_str().to_os_string(),
            OsString::from("bundle"),
            OsString::from("unbundle"),
            bundle_path.as_os_str().to_os_string(),
        ],
        clean_git_config_env(),
        Vec::new(),
    )
}

#[cfg(test)]
mod tests;
