//! Supply Git objects in memory for replay and promotion tests.

use super::*;

/// A [`GitObjectSource`] populated by the test. Insert the commits, trees and
/// blobs needed by [`super::replay_commits`].
#[derive(Clone, Debug, Default)]
pub(crate) struct InMemoryGitObjectSource {
    commits: HashMap<GitObjectId, StagingCommit>,
    trees: HashMap<GitObjectId, StagingTree>,
    blobs: HashMap<GitObjectId, Vec<u8>>,
}

impl InMemoryGitObjectSource {
    /// Start with no objects.
    pub(crate) fn new() -> Self {
        Self::default()
    }

    /// Supply a commit to return for this ID.
    pub(crate) fn insert_commit(&mut self, sha: GitObjectId, commit: StagingCommit) {
        self.commits.insert(sha, commit);
    }

    /// Supply a tree to return for this ID.
    pub(crate) fn insert_tree(&mut self, sha: GitObjectId, tree: StagingTree) {
        self.trees.insert(sha, tree);
    }

    /// Supply the file contents to return for this blob ID.
    pub(crate) fn insert_blob(&mut self, sha: GitObjectId, content: Vec<u8>) {
        self.blobs.insert(sha, content);
    }
}

impl GitObjectSource for InMemoryGitObjectSource {
    async fn read_commit(&self, sha: &GitObjectId) -> Result<StagingCommit, GitObjectSourceError> {
        self.commits
            .get(sha)
            .cloned()
            .ok_or_else(|| GitObjectSourceError::NotFound { sha: sha.clone() })
    }

    async fn read_tree(&self, sha: &GitObjectId) -> Result<StagingTree, GitObjectSourceError> {
        self.trees
            .get(sha)
            .cloned()
            .ok_or_else(|| GitObjectSourceError::NotFound { sha: sha.clone() })
    }

    async fn read_blob(&self, sha: &GitObjectId) -> Result<Vec<u8>, GitObjectSourceError> {
        self.blobs
            .get(sha)
            .cloned()
            .ok_or_else(|| GitObjectSourceError::NotFound { sha: sha.clone() })
    }
}
