//! Find new commits in a guest’s Git bundle and recreate them on GitHub.
//!
//! Start with [`plan_fast_forward_via_rev_list`]. For example, suppose the
//! branch points at commit A and a bundle adds B followed by C. The plan lists
//! B, then C. The [`ShaMap`] already knows A because both repositories use the
//! same ID for it.
//!
//! For a push that creates a branch, use [`plan_branch_creation_via_rev_list`]
//! instead. It lists the commits that aren't on any of GitHub's branches.
//!
//! [`replay_commits`] reads the bundle’s objects from a [`GitObjectSource`]. It
//! uploads the files and trees, then recreates B with the requested trailers,
//! committer and signature. Those changes can give B a different ID. When
//! recreating C, the walker uses the new ID of B as its parent.
//!
//! Replay returns the new tip and the ID mappings. The caller still needs to
//! update the branch. A signing or verification failure stops the replay before
//! that update.

use std::collections::{HashMap, HashSet};
use std::ffi::OsString;
use std::ops::Range;
use std::path::Path;
use std::time::Duration;

use crate::clean_git::{
    self, CleanGitError, CleanGitInvocation, SMALL_STDOUT_CAP, clean_git_config_env,
};
use crate::commit_publisher::PublishAs;
use crate::core::{RepoRef, SshSignature};
use crate::git_commit_sign::{CommitSignError, CommitSigningInput, sign_commit_for_github};
use crate::git_push_trailers::TrailerSource;
use crate::github_git_db::{
    CommitIdentity, CommitRequest, GitDataClient, GitDataError, TreeEntry, TreeEntryKind,
};
use crate::vm_git::{GitObjectId, GitObjectIdError};

/// How many of the commits that a push builds on to pass to Git when we list its
/// files. The guest controls how many there are, and a command line has a limited
/// length. Leaving some out only means that we might upload more than necessary.
const MAX_BOUNDARY_ARGS: usize = 1000;

/// Maximum output the broker accepts from `git rev-list --boundary`. The guest
/// controls the history, so reject an oversized listing before trying to use a
/// partial list of parents.
pub(crate) const REV_LIST_STDOUT_BYTE_CAP: usize = 16 * 1024 * 1024;

/// A commit as read from the staging repository, before replay changes its ID.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StagingCommit {
    /// Root tree of the committed files.
    pub tree: GitObjectId,
    /// Parent commits in Git’s original order. The first parent of a merge stays
    /// first during replay.
    pub parents: Vec<GitObjectId>,
    /// Author recorded in the bundle.
    pub author: CommitIdentity,
    /// Committer recorded in the bundle.
    pub committer: CommitIdentity,
    /// Original message before adding any replay trailers.
    pub message: String,
}

/// A directory in the staged Git tree.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StagingTree {
    /// Files and subdirectories in Git tree order.
    pub entries: Vec<StagingTreeEntry>,
}

/// One entry in a [`StagingTree`]. Its kind determines both the file mode and the
/// Git object type.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StagingTreeEntry {
    /// Name within the containing directory.
    pub path: String,
    /// How Git represents this entry, including executable and symlink modes.
    pub kind: TreeEntryKind,
    /// ID of the object named by this entry.
    pub sha: GitObjectId,
}

/// Read objects by their IDs in the staging repository. The walker uses this
/// interface for both local Git and in-memory test repositories.
pub trait GitObjectSource {
    /// Read a commit and preserve its parent order.
    fn read_commit(
        &self,
        sha: &GitObjectId,
    ) -> impl Future<Output = Result<StagingCommit, GitObjectSourceError>>;

    /// Read one directory’s entries.
    fn read_tree(
        &self,
        sha: &GitObjectId,
    ) -> impl Future<Output = Result<StagingTree, GitObjectSourceError>>;

    /// Read the exact bytes of a file or symlink target.
    fn read_blob(
        &self,
        sha: &GitObjectId,
    ) -> impl Future<Output = Result<Vec<u8>, GitObjectSourceError>>;
}

/// Why an object could not be read from the staging repository.
#[derive(Debug, thiserror::Error)]
pub enum GitObjectSourceError {
    #[error("object {sha} not found in staging repo")]
    NotFound { sha: GitObjectId },
    #[error("object {sha} is malformed: {reason}")]
    Malformed { sha: GitObjectId, reason: String },
    #[error(
        "object {sha} reports size {size} bytes which exceeds the configured per-object limit of {max} bytes"
    )]
    ObjectTooLarge {
        sha: GitObjectId,
        size: u64,
        max: u64,
    },
    #[error("git object source has been poisoned by an earlier failure and is no longer usable")]
    Poisoned,
    /// Reading object `sha` did not complete within the per-object
    /// deadline — the signature of a `git cat-file --batch` child that
    /// wedged mid-response (its pipe reads are otherwise unbounded).
    /// The source has been poisoned and its process group SIGKILLed;
    /// like every other variant this is surfaced before any ref-moving
    /// call, so the caller can treat it as retryable.
    #[error("reading object {sha} timed out after {timeout:?}")]
    ReadTimedOut { sha: GitObjectId, timeout: Duration },
    #[error("object access failed: {source}")]
    Io {
        #[source]
        source: std::io::Error,
    },
}

/// Look up the GitHub object ID for each original bundle ID. Replaying a commit
/// can change its ID, so subsequent commits need this mapping when naming their
/// parents.
///
/// Files and directories keep the same ID on GitHub, because the ID is a hash
/// of the contents. The planner lists the ones that GitHub might not have. All
/// the others map to themselves and don't need uploading.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ShaMap {
    blobs: HashMap<GitObjectId, GitObjectId>,
    trees: HashMap<GitObjectId, GitObjectId>,
    commits: HashMap<GitObjectId, GitObjectId>,
    /// Files and directories that GitHub might not have. It has everything else
    /// in the bundle. If this is `None`, we don't know what GitHub has, so
    /// upload everything.
    unpublished: Option<HashSet<GitObjectId>>,
}

impl ShaMap {
    /// Start with no known objects.
    pub fn new() -> Self {
        Self::default()
    }

    /// Record a commit already on GitHub with the same ID. For example,
    /// initialise the map with the expected branch tip.
    pub fn seed_commit_identity(&mut self, sha: GitObjectId) {
        self.commits.insert(sha.clone(), sha);
    }

    /// Record that GitHub has every file and directory in the bundle except for
    /// the ones in `unpublished`. If `unpublished` includes something that
    /// GitHub does have, we upload it unnecessarily. If something is missing
    /// from it, GitHub will reject the directory that uses it.
    fn seed_published_except(&mut self, unpublished: HashSet<GitObjectId>) {
        self.unpublished = Some(unpublished);
    }

    fn is_published(&self, bundle: &GitObjectId) -> bool {
        self.unpublished
            .as_ref()
            .is_some_and(|unpublished| !unpublished.contains(bundle))
    }

    /// Look up the GitHub ID of a blob, or `None` if it still needs uploading.
    pub fn blob<'a>(&'a self, bundle: &'a GitObjectId) -> Option<&'a GitObjectId> {
        self.blobs
            .get(bundle)
            .or_else(|| self.is_published(bundle).then_some(bundle))
    }

    /// Look up the GitHub ID of a tree, or `None` if it still needs uploading.
    pub fn tree<'a>(&'a self, bundle: &'a GitObjectId) -> Option<&'a GitObjectId> {
        self.trees
            .get(bundle)
            .or_else(|| self.is_published(bundle).then_some(bundle))
    }

    /// Look up the App-side SHA for a commit (either seeded or
    /// uploaded during walk).
    pub fn commit(&self, bundle: &GitObjectId) -> Option<&GitObjectId> {
        self.commits.get(bundle)
    }

    /// Number of known commits, including those already on GitHub before replay.
    pub fn commit_count(&self) -> usize {
        self.commits.len()
    }

    /// Number of blobs uploaded. This doesn't count the ones that GitHub
    /// already had.
    pub fn blob_count(&self) -> usize {
        self.blobs.len()
    }

    /// Number of trees uploaded. This doesn't count the ones that GitHub
    /// already had.
    pub fn tree_count(&self) -> usize {
        self.trees.len()
    }
}

/// Why a commit could not be recreated on GitHub.
#[derive(Debug, thiserror::Error)]
pub enum ReplayError {
    #[error("read from staging repo failed: {0}")]
    Source(#[from] GitObjectSourceError),
    #[error("GitHub Git Data request failed: {0}")]
    GitDb(#[from] GitDataError),
    #[error(
        "bundle commit {bundle_sha} names parent {parent_sha} which has no App-side mapping \
         (not in the seed map, not earlier in the topo-sorted commit list)"
    )]
    UnmappedParent {
        bundle_sha: GitObjectId,
        parent_sha: GitObjectId,
    },
    /// Signing failed for the staged commit identified by `bundle_sha`.
    #[error("signing replayed commit {bundle_sha} failed: {source}")]
    Sign {
        bundle_sha: GitObjectId,
        #[source]
        source: CommitSignError,
    },
}

/// Recreate a nonempty sequence of commits on GitHub. Supply the commits
/// reachable from the bundle tip in parent-first order. Each parent must occur
/// earlier in the list or already have an entry in `seed`. Files and
/// directories that `seed` says are on GitHub aren't uploaded again.
///
/// Append the supplied trailers to each message. If `publish_as` is present,
/// use its committer and key for every commit, and require GitHub to confirm
/// the signature. Otherwise, keep the original committer and upload unsigned
/// commits. Only tests do that.
///
/// Return the GitHub ID of the last commit, and the IDs of all the objects that
/// we uploaded. The caller decides when to update the branch.
pub async fn replay_commits<S: GitObjectSource>(
    client: &GitDataClient,
    repo: &RepoRef,
    source: &S,
    commits: &[GitObjectId],
    seed: ShaMap,
    trailers: &[TrailerSource],
    publish_as: Option<PublishAs<'_>>,
) -> Result<(GitObjectId, ShaMap), ReplayError> {
    let mut map = seed;
    let mut last_app_sha: Option<GitObjectId> = None;
    for bundle_sha in commits {
        let app_sha = replay_one_commit(
            client, repo, source, &mut map, bundle_sha, trailers, publish_as,
        )
        .await?;
        last_app_sha = Some(app_sha);
    }
    let final_sha = last_app_sha.expect(
        "replay_commits pre-condition: commits is non-empty; \
         the caller produced this list from rev-list and must not call us with an empty list",
    );
    // This only described the files in `commits`, so it would be wrong for others.
    map.unpublished = None;
    Ok((final_sha, map))
}

/// Upload one commit with its files and trees. Reuse known objects and require an
/// existing mapping for each parent.
async fn replay_one_commit<S: GitObjectSource>(
    client: &GitDataClient,
    repo: &RepoRef,
    source: &S,
    map: &mut ShaMap,
    bundle_sha: &GitObjectId,
    trailers: &[TrailerSource],
    publish_as: Option<PublishAs<'_>>,
) -> Result<GitObjectId, ReplayError> {
    if let Some(existing) = map.commit(bundle_sha) {
        return Ok(existing.clone());
    }
    let commit = source.read_commit(bundle_sha).await?;
    upload_tree_closure(client, repo, source, map, &commit.tree).await?;
    let root_app_sha = map
        .tree(&commit.tree)
        .cloned()
        .expect("tree closure upload guarantees root tree is mapped");

    let mut parents = Vec::with_capacity(commit.parents.len());
    for parent in &commit.parents {
        let app_parent =
            map.commit(parent)
                .cloned()
                .ok_or_else(|| ReplayError::UnmappedParent {
                    bundle_sha: bundle_sha.clone(),
                    parent_sha: parent.clone(),
                })?;
        parents.push(app_parent);
    }

    let message = render_message(&commit.message, trailers, bundle_sha);
    let committer = publish_as.map_or(&commit.committer, |publish_as| publish_as.committer);
    let signature: Option<SshSignature> = match publish_as {
        Some(PublishAs { signing_key, .. }) => {
            let input = CommitSigningInput {
                tree: &root_app_sha,
                parents: &parents,
                author: &commit.author,
                committer,
                message: &message,
            };
            Some(
                sign_commit_for_github(signing_key, &input).map_err(|source| {
                    ReplayError::Sign {
                        bundle_sha: bundle_sha.clone(),
                        source,
                    }
                })?,
            )
        }
        None => None,
    };
    let request = CommitRequest {
        tree: &root_app_sha,
        parents: &parents,
        message: &message,
        author: &commit.author,
        committer,
        signature: signature.as_ref().map(SshSignature::as_str),
    };
    let new_sha = client.create_commit(repo, &request).await?;
    map.commits.insert(bundle_sha.clone(), new_sha.clone());
    Ok(new_sha)
}

/// Upload the tree at `root`, including all nested trees and blobs. Visit
/// children first so each parent can use the GitHub IDs of its entries.
async fn upload_tree_closure<S: GitObjectSource>(
    client: &GitDataClient,
    repo: &RepoRef,
    source: &S,
    map: &mut ShaMap,
    root: &GitObjectId,
) -> Result<(), ReplayError> {
    enum Phase {
        Enter,
        Exit(StagingTree),
    }

    let mut stack: Vec<(GitObjectId, Phase)> = vec![(root.clone(), Phase::Enter)];
    while let Some((sha, phase)) = stack.pop() {
        match phase {
            Phase::Enter => {
                if map.tree(&sha).is_some() {
                    continue;
                }
                let tree = source.read_tree(&sha).await?;
                // Exit must run *after* every child has been
                // processed. Push exit first so children pushed
                // after it pop first.
                stack.push((sha, Phase::Exit(tree.clone())));
                for entry in &tree.entries {
                    if matches!(entry.kind, TreeEntryKind::Subtree)
                        && map.tree(&entry.sha).is_none()
                    {
                        stack.push((entry.sha.clone(), Phase::Enter));
                    }
                }
            }
            Phase::Exit(tree) => {
                if map.tree(&sha).is_some() {
                    // Pushed twice (cycle through a shared subtree
                    // visited from two paths). Already uploaded by
                    // the time we popped this Exit; nothing more
                    // to do.
                    continue;
                }
                let mut wire_entries = Vec::with_capacity(tree.entries.len());
                for entry in tree.entries {
                    let app_sha = match entry.kind {
                        TreeEntryKind::Blob
                        | TreeEntryKind::Executable
                        | TreeEntryKind::Symlink => {
                            ensure_blob_uploaded(client, repo, source, map, &entry.sha).await?
                        }
                        TreeEntryKind::Subtree => map
                            .tree(&entry.sha)
                            .cloned()
                            .expect("DFS contract: subtree was uploaded before its parent Exit"),
                        TreeEntryKind::Submodule => {
                            // Submodule entries name a commit in a
                            // *different* repository. We don't have
                            // that object in our staging repo and
                            // we won't be creating it on GitHub
                            // either — the SHA is plumbed through
                            // verbatim, which is what the
                            // submodule consumer expects.
                            entry.sha.clone()
                        }
                    };
                    wire_entries.push(TreeEntry {
                        path: entry.path,
                        kind: entry.kind,
                        sha: app_sha,
                    });
                }
                let new_sha = client.create_tree(repo, &wire_entries).await?;
                map.trees.insert(sha, new_sha);
            }
        }
    }
    Ok(())
}

async fn ensure_blob_uploaded<S: GitObjectSource>(
    client: &GitDataClient,
    repo: &RepoRef,
    source: &S,
    map: &mut ShaMap,
    bundle_sha: &GitObjectId,
) -> Result<GitObjectId, ReplayError> {
    if let Some(existing) = map.blob(bundle_sha) {
        return Ok(existing.clone());
    }
    let content = source.read_blob(bundle_sha).await?;
    let new_sha = client.create_blob(repo, &content).await?;
    map.blobs.insert(bundle_sha.clone(), new_sha.clone());
    Ok(new_sha)
}

/// What is needed to advance a branch to the bundle’s tip.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum FastForwardPlan {
    /// Recreate these commits in order. The seed map contains their
    /// already-published parents, including the expected remote tip and any older
    /// ancestors named by merges.
    Replay {
        commits: Vec<GitObjectId>,
        seed: ShaMap,
    },
    /// The proposed tip is the expected remote tip. Verify the branch still
    /// points there before recording approval.
    AlreadyAtExpected { tip: GitObjectId },
}

/// Why Git could not establish a fast-forward from the expected remote tip.
#[derive(Debug, thiserror::Error)]
pub enum FastForwardPlanError {
    /// The `git rev-list` subprocess itself failed (unknown SHA,
    /// missing staging repo, IO error, exit-status non-zero).
    #[error("`git rev-list` failed: {0}")]
    Git(#[from] CleanGitError),
    #[error(
        "`git rev-list --boundary` emitted a line that does not parse as a commit SHA: \
         {line:?} ({reason})"
    )]
    InvalidRevListOutput { line: String, reason: String },
    /// The bundle would rewind the remote branch or replace some of its history.
    /// For example, both tips might descend from A while neither descends from
    /// the other.
    #[error(
        "bundle history is not a fast-forward of expected_remote_head {expected_remote_head}: \
         {expected_remote_head} is not an ancestor of {bundle_tip}"
    )]
    DivergedHistory {
        expected_remote_head: String,
        bundle_tip: String,
    },
    /// The new branch has no commits in common with GitHub. This also happens
    /// if GitHub has no branches. Uploading it would copy a whole unrelated
    /// repository.
    #[error(
        "bundle tip {bundle_tip} shares no history with any branch on GitHub; \
         refusing to create a branch from unrelated history"
    )]
    UnrelatedHistory { bundle_tip: String },
    /// Git stops traversing history at shallow commits. Fetch the complete
    /// ancestry of the commits on GitHub before trying again.
    #[error(
        "staging repo at {staging_repo} is shallow: `git rev-list --boundary` cannot \
         traverse past the shallow boundary so we cannot tell which bundle commits are \
         new versus already on expected_remote_head. Fetch `expected_remote_head` with \
         full ancestry (no `--depth`) — or `git fetch --unshallow` — before calling \
         the planner"
    )]
    ShallowStagingRepo { staging_repo: String },
    /// `git rev-list` printed more than `cap` bytes, so the broker stopped
    /// reading and killed it. It prints one ID per line. The guest controls how
    /// many there are, so without a limit it could use up the broker's memory.
    #[error(
        "`git rev-list` output exceeded the {cap}-byte cap; the bundle describes \
         too many commits or objects to replay and the walk was refused"
    )]
    RevListOutputTooLarge { cap: usize },
}

/// Plan how to replay a bundle that descends from `expected_remote_head`.
/// Supply a bare staging repository containing both commits and their full
/// history, and the path to the host’s Git executable. `expected_remote_head`
/// must be reachable from a ref in that repository.
///
/// If the tips match, return [`FastForwardPlan::AlreadyAtExpected`]. A rewind,
/// a fork from an older ancestor or an unrelated history returns
/// [`FastForwardPlanError::DivergedHistory`].
///
/// Each Git command has its own `step_timeout`. The listing of commits must fit
/// in `stdout_byte_cap` bytes or the planner rejects it.
pub async fn plan_fast_forward_via_rev_list(
    bundle_tip: &GitObjectId,
    expected_remote_head: &GitObjectId,
    staging_repo: &Path,
    git_program: &Path,
    step_timeout: Duration,
    stdout_byte_cap: usize,
) -> Result<FastForwardPlan, FastForwardPlanError> {
    let walk = RevListWalk {
        bundle_tip,
        baselines: std::slice::from_ref(expected_remote_head),
        staging_repo,
        git_program,
        step_timeout,
        stdout_byte_cap,
    };
    let (commits, boundaries) = walk.new_commits().await?;

    let diverged = || FastForwardPlanError::DivergedHistory {
        expected_remote_head: expected_remote_head.as_str().to_string(),
        bundle_tip: bundle_tip.as_str().to_string(),
    };

    if commits.is_empty() {
        // Excluding all commits reachable from the expected tip produces an empty
        // list for both an unchanged tip and a rewind. Compare the IDs to
        // distinguish them.
        if bundle_tip == expected_remote_head {
            return Ok(FastForwardPlan::AlreadyAtExpected {
                tip: bundle_tip.clone(),
            });
        }
        return Err(diverged());
    }
    // For the walk to be a true fast-forward, `expected_remote_head`
    // itself must be one of the boundaries — i.e. it's reachable
    // from `bundle_tip`. A non-empty boundary list that does *not*
    // contain `expected_remote_head` means the bundle forked from
    // some older common ancestor (which rev-list reports as the
    // boundary) and is therefore divergent.
    if !boundaries.iter().any(|b| b == expected_remote_head) {
        return Err(diverged());
    }

    Ok(FastForwardPlan::Replay {
        commits,
        seed: walk.seed(boundaries).await?,
    })
}

/// What to upload before creating a branch.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum BranchCreationPlan {
    /// Upload `commits`, then create the branch. The fields mean the same as in
    /// [`FastForwardPlan::Replay`].
    Replay {
        commits: Vec<GitObjectId>,
        seed: ShaMap,
    },
    /// GitHub already has `tip`, so there is nothing to upload. The branch
    /// still has to be created.
    AlreadyPublished { tip: GitObjectId },
}

/// Plan a push that creates a branch. Find the commits that `bundle_tip` can
/// reach and none of `published_heads` can. Those need uploading, and the rest
/// keep their IDs.
///
/// `published_heads` must be the branch tips that the broker itself read from
/// GitHub. Don't use anything that the guest says about where its branch
/// started. The staging repository must contain their full history, and a ref
/// for each one.
///
/// Return [`FastForwardPlanError::UnrelatedHistory`] if the bundle has no
/// commits in common with GitHub. The other arguments are the same as for
/// [`plan_fast_forward_via_rev_list`].
pub async fn plan_branch_creation_via_rev_list(
    bundle_tip: &GitObjectId,
    published_heads: &[GitObjectId],
    staging_repo: &Path,
    git_program: &Path,
    step_timeout: Duration,
    stdout_byte_cap: usize,
) -> Result<BranchCreationPlan, FastForwardPlanError> {
    let walk = RevListWalk {
        bundle_tip,
        baselines: published_heads,
        staging_repo,
        git_program,
        step_timeout,
        stdout_byte_cap,
    };
    let (commits, boundaries) = walk.new_commits().await?;
    if commits.is_empty() {
        return Ok(BranchCreationPlan::AlreadyPublished {
            tip: bundle_tip.clone(),
        });
    }
    if boundaries.is_empty() {
        return Err(FastForwardPlanError::UnrelatedHistory {
            bundle_tip: bundle_tip.as_str().to_string(),
        });
    }
    Ok(BranchCreationPlan::Replay {
        commits,
        seed: walk.seed(boundaries).await?,
    })
}

/// List the commits that `bundle_tip` can reach and none of `baselines` can,
/// parents first. The arguments have the same requirements as for
/// [`plan_branch_creation_via_rev_list`], but `baselines` can be empty.
pub async fn list_new_commits_via_rev_list(
    bundle_tip: &GitObjectId,
    baselines: &[GitObjectId],
    staging_repo: &Path,
    git_program: &Path,
    step_timeout: Duration,
    stdout_byte_cap: usize,
) -> Result<Vec<GitObjectId>, FastForwardPlanError> {
    let walk = RevListWalk {
        bundle_tip,
        baselines,
        staging_repo,
        git_program,
        step_timeout,
        stdout_byte_cap,
    };
    Ok(walk.new_commits().await?.0)
}

/// Ask Git what `bundle_tip` can reach that none of the baselines can. Both
/// planners use this.
struct RevListWalk<'a> {
    bundle_tip: &'a GitObjectId,
    baselines: &'a [GitObjectId],
    staging_repo: &'a Path,
    git_program: &'a Path,
    step_timeout: Duration,
    stdout_byte_cap: usize,
}

impl RevListWalk<'_> {
    /// List the new commits, parents first. Also return the commits just
    /// outside that list, which are the parents that GitHub already has.
    ///
    /// Each baseline must be reachable from a ref in `staging_repo`, so that it
    /// is included in the commit graph. Otherwise the result can depend on
    /// commit dates.
    async fn new_commits(
        &self,
    ) -> Result<(Vec<GitObjectId>, Vec<GitObjectId>), FastForwardPlanError> {
        let shallow_stdout = clean_git::run_clean_git_capture_stdout(
            &build_is_shallow_invocation(self.staging_repo, self.git_program),
            self.step_timeout,
            SMALL_STDOUT_CAP,
            None,
        )
        .await?;
        if parse_is_shallow_output(&shallow_stdout)? {
            return Err(FastForwardPlanError::ShallowStagingRepo {
                staging_repo: self.staging_repo.display().to_string(),
            });
        }

        // Without a commit graph, Git uses commit dates to decide when to stop
        // searching. If the dates are out of order, it can stop too early and
        // list commits that GitHub already has. The commit graph gives it a
        // reliable order.
        clean_git::run_clean_git(
            &build_commit_graph_invocation(self.staging_repo, self.git_program),
            self.step_timeout,
            None,
        )
        .await?;

        self.rev_list(&build_rev_list_boundary_invocation(
            self.staging_repo,
            self.git_program,
            self.bundle_tip,
            self.baselines,
        ))
        .await
    }

    /// Work out what the walker doesn't need to upload: the commits in
    /// `boundaries`, and every file and directory that Git doesn't list as new.
    ///
    /// Git can list a file as new when an old version of the repository on
    /// GitHub had it. We then upload it again, which is harmless. It never
    /// leaves out a file that GitHub doesn't have.
    async fn seed(&self, boundaries: Vec<GitObjectId>) -> Result<ShaMap, FastForwardPlanError> {
        // If a branch on GitHub has moved on since the guest started from it,
        // Git doesn't look at the files in the commit where the guest started.
        // Name those commits too, so that we don't upload their files again.
        let published: Vec<GitObjectId> = self
            .baselines
            .iter()
            .chain(boundaries.iter().take(MAX_BOUNDARY_ARGS))
            .cloned()
            .collect();
        let (unpublished, _) = self
            .rev_list(&build_rev_list_objects_invocation(
                self.staging_repo,
                self.git_program,
                self.bundle_tip,
                &published,
            ))
            .await?;
        let mut seed = ShaMap::new();
        for boundary in boundaries {
            seed.seed_commit_identity(boundary);
        }
        seed.seed_published_except(unpublished.into_iter().collect());
        Ok(seed)
    }

    /// Run `git rev-list`. Fail if it prints more than `stdout_byte_cap` bytes.
    async fn rev_list(
        &self,
        invocation: &CleanGitInvocation,
    ) -> Result<(Vec<GitObjectId>, Vec<GitObjectId>), FastForwardPlanError> {
        let stdout = match clean_git::run_clean_git_capture_stdout(
            invocation,
            self.step_timeout,
            self.stdout_byte_cap,
            None,
        )
        .await
        {
            Ok(stdout) => stdout,
            Err(CleanGitError::StdoutCapExceeded { cap }) => {
                return Err(FastForwardPlanError::RevListOutputTooLarge { cap });
            }
            Err(err) => return Err(err.into()),
        };
        parse_rev_list_boundary_output(&stdout)
    }
}

/// Build the `git -C <staging> rev-parse --is-shallow-repository`
/// invocation: prints `true`/`false` on stdout depending on whether
/// `.git/shallow` exists. Used as the planner's pre-flight check.
///
/// Cheap: no object reads, just a stat on `.git/shallow`.
fn build_is_shallow_invocation(staging_repo: &Path, git_program: &Path) -> CleanGitInvocation {
    CleanGitInvocation::new(
        git_program.to_path_buf(),
        [
            OsString::from("-C"),
            staging_repo.as_os_str().to_os_string(),
            OsString::from("rev-parse"),
            OsString::from("--is-shallow-repository"),
        ],
        clean_git_config_env(),
        Vec::new(),
    )
}

/// Parse `rev-parse --is-shallow-repository` output. Git prints
/// `true` or `false` followed by a newline; anything else is treated
/// as malformed and surfaced via `InvalidRevListOutput` so a future
/// Git change cannot silently regress the precondition.
fn parse_is_shallow_output(stdout: &[u8]) -> Result<bool, FastForwardPlanError> {
    let text =
        std::str::from_utf8(stdout).map_err(|err| FastForwardPlanError::InvalidRevListOutput {
            line: format!("<non-utf8 stdout, {} bytes>", stdout.len()),
            reason: err.to_string(),
        })?;
    match text.trim() {
        "true" => Ok(true),
        "false" => Ok(false),
        other => Err(FastForwardPlanError::InvalidRevListOutput {
            line: other.to_string(),
            reason: "`git rev-parse --is-shallow-repository` must print `true` or `false`"
                .to_string(),
        }),
    }
}

/// Build the `git -C <staging> commit-graph write --reachable` invocation,
/// which indexes every commit that a ref can reach.
fn build_commit_graph_invocation(staging_repo: &Path, git_program: &Path) -> CleanGitInvocation {
    CleanGitInvocation::new(
        git_program.to_path_buf(),
        [
            OsString::from("-C"),
            staging_repo.as_os_str().to_os_string(),
            OsString::from("commit-graph"),
            OsString::from("write"),
            OsString::from("--reachable"),
            OsString::from("--no-progress"),
        ],
        clean_git_config_env(),
        Vec::new(),
    )
}

/// Build the `git -C <staging> rev-list --objects <bundle_tip> --not
/// <baselines>...` invocation. `--no-object-names` leaves out the file paths,
/// which the guest chooses and we don't need.
fn build_rev_list_objects_invocation(
    staging_repo: &Path,
    git_program: &Path,
    bundle_tip: &GitObjectId,
    baselines: &[GitObjectId],
) -> CleanGitInvocation {
    let mut args = vec![
        OsString::from("-C"),
        staging_repo.as_os_str().to_os_string(),
        OsString::from("rev-list"),
        OsString::from("--topo-order"),
        OsString::from("--objects"),
        OsString::from("--no-object-names"),
        OsString::from(bundle_tip.as_str()),
        OsString::from("--not"),
    ];
    args.extend(
        baselines
            .iter()
            .map(|baseline| OsString::from(baseline.as_str())),
    );
    CleanGitInvocation::new(
        git_program.to_path_buf(),
        args,
        clean_git_config_env(),
        Vec::new(),
    )
}

/// Build the `git -C <staging> rev-list --topo-order --reverse --boundary
/// ^<baseline>... <bundle_tip>` invocation. This is a separate function so that
/// tests can check the arguments without running Git.
fn build_rev_list_boundary_invocation(
    staging_repo: &Path,
    git_program: &Path,
    bundle_tip: &GitObjectId,
    baselines: &[GitObjectId],
) -> CleanGitInvocation {
    let mut args = vec![
        OsString::from("-C"),
        staging_repo.as_os_str().to_os_string(),
        OsString::from("rev-list"),
        OsString::from("--topo-order"),
        OsString::from("--reverse"),
        OsString::from("--boundary"),
    ];
    args.extend(
        baselines
            .iter()
            .map(|baseline| OsString::from(format!("^{}", baseline.as_str()))),
    );
    args.push(OsString::from(bundle_tip.as_str()));
    CleanGitInvocation::new(
        git_program.to_path_buf(),
        args,
        clean_git_config_env(),
        Vec::new(),
    )
}

/// Separate the new commits from the boundary commits that Git marks with a
/// leading hyphen. Preserve the order of new commits.
fn parse_rev_list_boundary_output(
    stdout: &[u8],
) -> Result<(Vec<GitObjectId>, Vec<GitObjectId>), FastForwardPlanError> {
    let text =
        std::str::from_utf8(stdout).map_err(|err| FastForwardPlanError::InvalidRevListOutput {
            line: format!("<non-utf8 stdout, {} bytes>", stdout.len()),
            reason: err.to_string(),
        })?;

    let mut commits: Vec<GitObjectId> = Vec::new();
    let mut boundaries: Vec<GitObjectId> = Vec::new();
    for line in text.lines() {
        if line.is_empty() {
            continue;
        }
        let (is_boundary, sha_str) = match line.strip_prefix('-') {
            Some(rest) => (true, rest),
            None => (false, line),
        };
        let sha = GitObjectId::new(sha_str.to_string()).map_err(|err| match err {
            GitObjectIdError::WrongLength(_) | GitObjectIdError::NonHexByte(_) => {
                FastForwardPlanError::InvalidRevListOutput {
                    line: line.to_string(),
                    reason: err.to_string(),
                }
            }
        })?;
        if is_boundary {
            boundaries.push(sha);
        } else {
            commits.push(sha);
        }
    }
    Ok((commits, boundaries))
}

/// Append trailers to the message, except for any that it already has. Extend
/// an existing trailer paragraph when possible. Otherwise separate the new
/// block from the message with a blank line.
fn render_message(
    original: &str,
    trailers: &[TrailerSource],
    bundle_commit_sha: &GitObjectId,
) -> String {
    let block = trailer_block(original);
    let existing = block.clone().map_or("", |block| &original[block]);
    let mut new_block = String::new();
    for source in trailers {
        let line = render_trailer_line(source, bundle_commit_sha);
        if !has_trailer(existing, &line) {
            new_block.push_str(&line);
            new_block.push('\n');
        }
    }
    if new_block.is_empty() {
        return original.to_string();
    }

    let trim_end = |text: &str| text.trim_end_matches(GIT_WHITESPACE).to_string();
    match block {
        // Add to the existing trailers.
        Some(block) => {
            let before = original[..block.end].trim_end_matches('\n');
            let after = trim_end(&original[block.end..]);
            if after.is_empty() {
                format!("{before}\n{new_block}")
            } else {
                format!("{before}\n{new_block}{after}\n")
            }
        }
        // Start a new paragraph. If the message is empty there is no subject, and
        // Git won't recognise the trailers.
        None if original.trim_end_matches('\n').is_empty() => new_block,
        None => format!("{}\n\n{new_block}", trim_end(original)),
    }
}

fn render_trailer_line(source: &TrailerSource, bundle_commit_sha: &GitObjectId) -> String {
    match source {
        TrailerSource::Fixed { key, value } => format!("{}: {}", key.as_str(), value.as_str()),
        TrailerSource::OriginalCommitSha { key } => {
            format!("{}: {}", key.as_str(), bundle_commit_sha.as_str())
        }
    }
}

/// The characters that Git counts as white space.
const GIT_WHITESPACE: [char; 4] = [' ', '\t', '\n', '\r'];

/// Find the trailers at the end of a message, using the same rules as Git. If we
/// disagreed with Git, adding a trailer could hide the ones that are already
/// there.
///
/// The trailers must be in the last paragraph, and not in the first one, which is
/// the subject. Every line must be a trailer or the continuation of one. Git also
/// accepts some other lines if the paragraph contains `Signed-off-by` or a note
/// from `git cherry-pick`.
///
/// The guest controls the message, which can be very long, so don't build a list
/// of its lines.
fn trailer_block(message: &str) -> Option<Range<usize>> {
    let is_blank = |line: &str| line.chars().all(|c| GIT_WHITESPACE.contains(&c));
    let text = &message[..end_of_text(message)];
    let mut after_subject = 0;
    for line in text.split_inclusive('\n') {
        if !line.starts_with('#') && is_blank(line) {
            break;
        }
        after_subject += line.len();
    }

    let (mut trailers, mut others, mut continuations) = (0, 0, 0);
    let mut written_by_git = false;
    let mut end = None;
    let mut start = text.len();
    // Work backwards from the end of the text to the blank line before the last
    // paragraph.
    for line in text[after_subject..].split_inclusive('\n').rev() {
        let line_end = start;
        start -= line.len();
        if line.starts_with('#') {
            others += continuations;
            continuations = 0;
            continue;
        }
        if is_blank(line) {
            let Some(end) = end else { continue };
            others += continuations;
            let found = if written_by_git {
                trailers * 3 >= others
            } else {
                trailers > 0 && others == 0
            };
            return found.then_some(line_end..end);
        }
        end.get_or_insert(line_end);
        if line.starts_with("Signed-off-by: ") || line.starts_with("(cherry picked from commit ") {
            written_by_git = true;
            trailers += 1;
            continuations = 0;
        } else if line.starts_with(GIT_WHITESPACE) {
            continuations += 1;
        } else if split_trailer(line).is_some() {
            trailers += 1;
            continuations = 0;
        } else {
            others += 1 + continuations;
            continuations = 0;
        }
    }
    None
}

/// Where the message ends, leaving out the parts that Git ignores when it looks
/// for trailers: blank lines, comments, and the list of conflicts that old
/// versions of Git added after a merge.
fn end_of_text(message: &str) -> usize {
    let mut ignored_from = None;
    let mut in_conflicts = false;
    let mut start = 0;
    for line in message.split_inclusive('\n') {
        if line.starts_with('#') || line == "\n" {
            ignored_from.get_or_insert(start);
        } else if line.trim_end_matches('\n') == "Conflicts:" {
            in_conflicts = true;
            ignored_from.get_or_insert(start);
        } else if !(in_conflicts && line.starts_with('\t')) {
            in_conflicts = false;
            ignored_from = None;
        }
        start += line.len();
    }
    ignored_from.unwrap_or(message.len())
}

/// Split a trailer into its name and value. As in Git, there can be spaces before
/// the colon.
fn split_trailer(line: &str) -> Option<(&str, &str)> {
    let (key, value) = line.split_once(':')?;
    let key = key.trim_end_matches([' ', '\t']);
    let valid = |byte: u8| byte.is_ascii_alphanumeric() || byte == b'-';
    (!key.is_empty() && key.bytes().all(valid)).then_some((key, value.trim()))
}

/// Do the message's existing trailers include this one? The agent may have added
/// it. Git ignores case in trailer names, so we do too.
fn has_trailer(existing: &str, line: &str) -> bool {
    let wanted = split_trailer(line).expect("we rendered this trailer");
    let is_wanted = |trailer: &str| {
        split_trailer(trailer)
            .is_some_and(|(key, value)| key.eq_ignore_ascii_case(wanted.0) && value == wanted.1)
    };
    // Join each trailer with the lines that continue it.
    let mut trailer = String::new();
    for line in existing.lines() {
        if !line.starts_with(GIT_WHITESPACE) {
            if is_wanted(&trailer) {
                return true;
            }
            trailer.clear();
            trailer.push_str(line);
        } else if !trailer.is_empty() {
            trailer.truncate(trailer.trim_end().len());
            trailer.push(' ');
            trailer.push_str(line.trim());
        }
    }
    is_wanted(&trailer)
}

// Helpers visible to tests that want to assert against the
// trailer-detection contract without round-tripping through the
// full walker.
#[cfg(test)]
pub(crate) fn message_ends_with_trailer_block(message: &str) -> bool {
    trailer_block(message).is_some()
}

#[cfg(test)]
pub(crate) fn render_replay_message(
    original: &str,
    trailers: &[TrailerSource],
    bundle_commit_sha: &GitObjectId,
) -> String {
    render_message(original, trailers, bundle_commit_sha)
}

#[cfg(test)]
mod branch_creation_plan_tests;
#[cfg(test)]
mod fast_forward_plan_tests;
#[cfg(test)]
mod render_message_tests;
#[cfg(test)]
mod signing_tests;
#[cfg(test)]
pub(crate) mod test_fixture;
#[cfg(test)]
mod test_support;
#[cfg(test)]
mod walker_tests;

/// Property spec living next to the production code: it states the
/// rendering and disjoint-history contracts over *arbitrary* inputs,
/// where the sibling `*_tests` modules pin individual examples.
#[cfg(test)]
mod spec {
    use super::test_support::*;
    use super::*;
    use crate::git_push_trailers::{TrailerKey, TrailerValue};
    use proptest::prelude::*;

    /// Strategy for one well-formed [`TrailerSource`]. Keys and
    /// values follow the validation rules in [`TrailerKey::new`] and
    /// [`TrailerValue::new`]; the `prop_oneof` covers both shapes the
    /// production type admits.
    fn arb_trailer_source() -> impl Strategy<Value = TrailerSource> {
        let key = "[A-Za-z][A-Za-z0-9-]{0,15}"
            .prop_map(|raw| TrailerKey::new(raw).expect("strategy produces valid keys"));
        let value = ".{1,32}".prop_filter_map("contains control bytes", |s| {
            if s.bytes().any(|b| matches!(b, b'\n' | b'\r' | b'\0')) {
                None
            } else {
                Some(TrailerValue::new(s).expect("strategy produces valid values"))
            }
        });
        prop_oneof![
            (key.clone(), value).prop_map(|(key, value)| TrailerSource::Fixed { key, value }),
            key.prop_map(|key| TrailerSource::OriginalCommitSha { key }),
        ]
    }

    /// Strategy for an arbitrary commit message. `(?s)` makes `.`
    /// match newlines so the generator can reach the multi-paragraph
    /// cases the trailer-block detection depends on.
    fn arb_message() -> impl Strategy<Value = String> {
        "(?s).{0,200}"
    }

    proptest! {
        /// Without any trailers, [`render_message`] is the identity
        /// on its input. The walker must never mutate a commit
        /// message that it has nothing to append to it.
        #[test]
        fn render_message_with_no_trailers_returns_original(original in arb_message()) {
            let sha = sample_object_id('a');
            prop_assert_eq!(render_replay_message(&original, &[], &sha), original);
        }

        /// When at least one trailer is appended, the rendered
        /// trailer lines appear at the tail of the output in the
        /// same order they were supplied — and the output always
        /// ends with exactly one newline.
        #[test]
        fn render_message_emits_trailers_in_order_at_the_tail(
            original in arb_message(),
            trailers in proptest::collection::vec(arb_trailer_source(), 1..=5),
        ) {
            let sha = sample_object_id('b');
            let out = render_replay_message(&original, &trailers, &sha);
            let trimmed = out.trim_end_matches('\n');
            let lines: Vec<&str> = trimmed.lines().collect();
            let n = trailers.len();
            prop_assert!(lines.len() >= n, "rendered {out:?} too short for {n} trailers");
            let tail = &lines[lines.len() - n..];
            for (idx, source) in trailers.iter().enumerate() {
                let expected = match source {
                    TrailerSource::Fixed { key, value } => {
                        format!("{}: {}", key.as_str(), value.as_str())
                    }
                    TrailerSource::OriginalCommitSha { key } => {
                        format!("{}: {}", key.as_str(), sha.as_str())
                    }
                };
                prop_assert_eq!(tail[idx], &expected, "tail line {} mismatch", idx);
            }
            prop_assert!(out.ends_with('\n'), "rendered {out:?} must end with one newline");
            prop_assert!(
                !out.ends_with("\n\n"),
                "rendered {out:?} must not end with multiple newlines",
            );
        }

        /// When the original message has any non-newline content and
        /// we appended at least one trailer, the rendered output is
        /// recognised by [`trailer_block`]. That is the
        /// precondition `git interpret-trailers --parse` needs in
        /// order to pick the appended trailers up at all — failing
        /// it would silently strip the replay provenance trailer.
        #[test]
        fn render_message_output_ends_with_trailer_block_when_original_nonempty(
            original in arb_message().prop_filter(
                "non-newline content required",
                |s| !s.trim_end_matches('\n').is_empty(),
            ),
            trailers in proptest::collection::vec(arb_trailer_source(), 1..=5),
        ) {
            let sha = sample_object_id('c');
            let out = render_replay_message(&original, &trailers, &sha);
            prop_assert!(
                message_ends_with_trailer_block(&out),
                "rendered {out:?} must end with a trailer block",
            );
        }
    }

    proptest! {
        // Real-git tests are slow (subprocess per commit); a small
        // case count covers the chain-length combinatorics without
        // blowing out CI wall time.
        #![proptest_config(ProptestConfig::with_cases(6))]

        /// Any two arbitrary chains with no shared ancestor produce
        /// [`FastForwardPlanError::DivergedHistory`]; the planner
        /// never silently accepts a bundle whose history shares
        /// nothing with `expected_remote_head`, regardless of either
        /// chain's depth.
        #[test]
        fn rev_list_plan_rejects_any_disjoint_history(
            upstream_chain_len in 1u32..=4,
            bundle_chain_len in 1u32..=4,
        ) {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            let (_dir, repo, git) = init_test_repo();
            let mut upstream_tip = commit_empty(&git, &repo, "upstream 0");
            for i in 1..upstream_chain_len {
                upstream_tip = commit_empty(&git, &repo, &format!("upstream {i}"));
            }
            run_git(&git, &repo, &["checkout", "--quiet", "--orphan", "orphan"]);
            let mut bundle_tip = commit_empty(&git, &repo, "orphan 0");
            for i in 1..bundle_chain_len {
                bundle_tip = commit_empty(&git, &repo, &format!("orphan {i}"));
            }
            let result = rt.block_on(plan_fast_forward_via_rev_list(
                &bundle_tip,
                &upstream_tip,
                &repo,
                &git,
                TEST_GIT_TIMEOUT,
                REV_LIST_STDOUT_BYTE_CAP,
            ));
            match result {
                Err(FastForwardPlanError::DivergedHistory {
                    expected_remote_head,
                    bundle_tip: bt,
                }) => {
                    prop_assert_eq!(expected_remote_head, upstream_tip.as_str());
                    prop_assert_eq!(bt, bundle_tip.as_str());
                }
                other => prop_assert!(false, "expected DivergedHistory, got {:?}", other),
            }
        }
    }
}
