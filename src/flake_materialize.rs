//! Check a flake out of the broker's bare Git mirror so Nix can read it.
//!
//! A bare mirror stores commits but has no working directory.
//! [`materialize_flake_tree`] creates a temporary checkout at the requested
//! commit. Once it returns, the broker can evict the mirror even while Nix is
//! reading the checkout.

use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::time::Duration;

use crate::clean_git::{CleanGitInvocation, clean_git_config_env, run_clean_git};
use crate::vm_git_mirror_cache::GitCommitSha;

/// Why Git could not check out the requested commit or the broker could not
/// prepare its directory.
#[derive(Debug, thiserror::Error)]
pub enum MaterializeError {
    #[error("{which} path must be absolute: {path:?}")]
    RelativePath { which: &'static str, path: PathBuf },
    #[error("could not create flake materialisation scratch dir {path:?}: {source}")]
    Scratch {
        path: PathBuf,
        source: std::io::Error,
    },
    #[error("git clone --local of the mirror failed: {0}")]
    Clone(String),
    #[error("git checkout of {rev} failed: {message}")]
    Checkout { rev: String, message: String },
}

/// A temporary checkout independent of the original mirror. Keep it alive while
/// Nix uses the directory. Dropping it attempts to remove the checkout.
#[derive(Debug)]
pub struct MaterializedFlake {
    path: PathBuf,
}

impl MaterializedFlake {
    /// The repository root to pass to `nix flake archive`.
    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for MaterializedFlake {
    fn drop(&mut self) {
        // Best-effort: a local clone registers nothing in the mirror, so
        // removing the directory is the whole teardown. Errors are ignored so
        // cleanup never panics during unwinding.
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

/// Check out `rev` from the bare mirror in `mirror_dir` under `scratch_root`.
/// Supply absolute paths for both directories and keep the mirror available until
/// this call returns. The broker creates a private scratch directory because the
/// checkout may contain private files.
pub async fn materialize_flake_tree(
    git_program: &Path,
    mirror_dir: &Path,
    rev: &GitCommitSha,
    scratch_root: &Path,
    timeout: Duration,
) -> Result<MaterializedFlake, MaterializeError> {
    // Git runs from the filesystem root. A relative path could make Git write to
    // one directory and the cleanup code remove another.
    for (which, path) in [("mirror_dir", mirror_dir), ("scratch_root", scratch_root)] {
        if !path.is_absolute() {
            return Err(MaterializeError::RelativePath {
                which,
                path: path.to_path_buf(),
            });
        }
    }
    writ_core::private_fs::create_dir_all_0700(scratch_root).map_err(|source| {
        MaterializeError::Scratch {
            path: scratch_root.to_path_buf(),
            source,
        }
    })?;
    // Allocate the destination ourselves so it cannot escape `scratch_root`.
    let dest = scratch_root.join(format!("flake-{}", uuid::Uuid::new_v4().simple()));

    // A linked worktree still needs the mirror's object store. A local clone
    // hardlinks or copies the objects, so Nix can keep reading after the broker
    // evicts the mirror. Check out only the requested commit.
    let clone = CleanGitInvocation::new(
        git_program.to_path_buf(),
        vec![
            OsString::from("clone"),
            OsString::from("--local"),
            OsString::from("--no-checkout"),
            OsString::from("--quiet"),
            OsString::from("--"),
            mirror_dir.as_os_str().to_os_string(),
            dest.as_os_str().to_os_string(),
        ],
        clean_git_config_env(),
        Vec::new(),
    );
    if let Err(err) = run_clean_git(&clone, timeout, None).await {
        let _ = std::fs::remove_dir_all(&dest);
        return Err(MaterializeError::Clone(err.to_string()));
    }

    let checkout = CleanGitInvocation::new(
        git_program.to_path_buf(),
        vec![
            OsString::from("-C"),
            dest.as_os_str().to_os_string(),
            OsString::from("checkout"),
            OsString::from("--detach"),
            OsString::from(rev.as_str()),
        ],
        clean_git_config_env(),
        Vec::new(),
    );
    if let Err(err) = run_clean_git(&checkout, timeout, None).await {
        let _ = std::fs::remove_dir_all(&dest);
        return Err(MaterializeError::Checkout {
            rev: rev.as_str().to_string(),
            message: err.to_string(),
        });
    }

    Ok(MaterializedFlake { path: dest })
}

#[cfg(test)]
mod tests {

    use super::*;
    use crate::test_support::required_tool;

    fn git(program: &Path, args: &[&str], cwd: &Path) {
        crate::flake_fixtures::git(program, args, cwd)
    }

    fn git_stdout(program: &Path, args: &[&str], cwd: &Path) -> String {
        crate::flake_fixtures::git_stdout(program, args, cwd)
    }

    /// Build a bare mirror of a repo carrying a flake at a known commit, and
    /// return `(mirror_dir, rev)`.
    fn fixture_mirror(git_program: &Path, root: &Path) -> (PathBuf, GitCommitSha) {
        let repo = root.join("repo");
        std::fs::create_dir_all(&repo).unwrap();
        git(git_program, &["init", "-q", "-b", "main"], &repo);
        std::fs::write(repo.join("flake.nix"), b"{ outputs = _: {}; }").unwrap();
        std::fs::write(repo.join("flake.lock"), b"{\"version\":7}").unwrap();
        git(git_program, &["add", "."], &repo);
        git(git_program, &["commit", "-qm", "flake"], &repo);
        let rev = GitCommitSha::parse(&git_stdout(git_program, &["rev-parse", "HEAD"], &repo))
            .expect("rev-parse must yield a commit hash");

        let mirror = root.join("mirror.git");
        git(
            git_program,
            &[
                "clone",
                "-q",
                "--mirror",
                repo.to_str().unwrap(),
                mirror.to_str().unwrap(),
            ],
            root,
        );
        (mirror, rev)
    }

    #[tokio::test]
    async fn materialize_checks_out_the_flake_then_cleans_up_on_drop() {
        let git_program = required_tool("git");
        let tmp = tempfile::tempdir().unwrap();
        let (mirror, rev) = fixture_mirror(&git_program, tmp.path());
        let scratch = tmp.path().join("scratch");

        let worktree_path = {
            let materialized = materialize_flake_tree(
                &git_program,
                &mirror,
                &rev,
                &scratch,
                Duration::from_secs(30),
            )
            .await
            .unwrap();

            assert_eq!(
                std::fs::read(materialized.path().join("flake.nix")).unwrap(),
                b"{ outputs = _: {}; }"
            );
            assert_eq!(
                std::fs::read(materialized.path().join("flake.lock")).unwrap(),
                b"{\"version\":7}"
            );
            materialized.path().to_path_buf()
        };

        assert!(
            !worktree_path.exists(),
            "the checkout should be cleaned up on drop"
        );
    }

    #[tokio::test]
    async fn materialized_tree_survives_mirror_deletion() {
        let git_program = required_tool("git");
        let tmp = tempfile::tempdir().unwrap();
        let (mirror, rev) = fixture_mirror(&git_program, tmp.path());
        let scratch = tmp.path().join("scratch");
        let materialized = materialize_flake_tree(
            &git_program,
            &mirror,
            &rev,
            &scratch,
            Duration::from_secs(30),
        )
        .await
        .unwrap();

        // Remove the source mirror entirely: a self-contained clone must keep
        // working, which is what nix flake archive needs.
        std::fs::remove_dir_all(&mirror).unwrap();

        assert_eq!(
            std::fs::read(materialized.path().join("flake.nix")).unwrap(),
            b"{ outputs = _: {}; }"
        );
        let head = git_stdout(
            &git_program,
            &[
                "-C",
                materialized.path().to_str().unwrap(),
                "rev-parse",
                "HEAD",
            ],
            tmp.path(),
        );
        assert_eq!(
            head,
            rev.as_str(),
            "the clone resolves the commit on its own"
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn materialize_creates_an_owner_only_scratch_root() {
        use std::os::unix::fs::PermissionsExt;
        let git_program = required_tool("git");
        let tmp = tempfile::tempdir().unwrap();
        let (mirror, rev) = fixture_mirror(&git_program, tmp.path());
        let scratch = tmp.path().join("nested/scratch");

        let _materialized = materialize_flake_tree(
            &git_program,
            &mirror,
            &rev,
            &scratch,
            Duration::from_secs(30),
        )
        .await
        .unwrap();

        let mode = std::fs::metadata(&scratch).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o700, "scratch root must be owner-only");
    }

    #[tokio::test]
    async fn materialize_rejects_a_relative_scratch_root() {
        let git_program = required_tool("git");
        let tmp = tempfile::tempdir().unwrap();
        let (mirror, rev) = fixture_mirror(&git_program, tmp.path());

        let result = materialize_flake_tree(
            &git_program,
            &mirror,
            &rev,
            Path::new("relative/scratch"),
            Duration::from_secs(30),
        )
        .await;

        assert!(matches!(
            result,
            Err(MaterializeError::RelativePath {
                which: "scratch_root",
                ..
            })
        ));
    }

    #[tokio::test]
    async fn materialize_fails_for_an_unknown_rev() {
        let git_program = required_tool("git");
        let tmp = tempfile::tempdir().unwrap();
        let (mirror, _rev) = fixture_mirror(&git_program, tmp.path());
        let scratch = tmp.path().join("scratch");
        let missing = GitCommitSha::parse(&"a".repeat(40)).unwrap();

        let result = materialize_flake_tree(
            &git_program,
            &mirror,
            &missing,
            &scratch,
            Duration::from_secs(30),
        )
        .await;

        assert!(matches!(result, Err(MaterializeError::Checkout { .. })));
    }
}
