//! Populate the guest's Nix cache from a commit the broker already cloned.
//!
//! [`admit_flake_provision_from_cached_mirror`] checks the lock locally. If it
//! accepts the request, record the attempt before
//! [`AdmittedMirrorFlakeProvision::run`] can make network requests. The caller
//! also records the outcome.

use std::path::PathBuf;
use std::time::Duration;

use crate::core::RepoRef;
use crate::flake_lock::FlakeProvisionBounds;
use crate::flake_materialize::{MaterializeError, MaterializedFlake, materialize_flake_tree};
use crate::flake_provision::{
    AdmittedFlakeProvision, FlakeProvisionError, PerformedFlakeProvision, admit_flake_provision,
};
use crate::vm_git_mirror_cache::{GitCommitSha, MirrorCache, MirrorCacheKey, MirrorPins};

/// Host programs, directories and limits shared by requests to cache flake
/// inputs.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MirrorFlakeProvisionConfig {
    git_program: PathBuf,
    nix_program: PathBuf,
    /// Where Git creates temporary checkouts, accessible only to the owner.
    materialize_scratch_root: PathBuf,
    /// The shared directory the Nix cache endpoint checks before going upstream.
    cache_dir: PathBuf,
    bounds: FlakeProvisionBounds,
    /// Timeout for each Git command. Nix has its own timeout in `bounds`.
    git_timeout: Duration,
}

impl MirrorFlakeProvisionConfig {
    /// Use the same `cache_dir` as the broker's Nix cache endpoint. Supply
    /// absolute paths for the scratch and cache directories.
    pub fn new(
        git_program: impl Into<PathBuf>,
        nix_program: impl Into<PathBuf>,
        materialize_scratch_root: impl Into<PathBuf>,
        cache_dir: impl Into<PathBuf>,
        bounds: FlakeProvisionBounds,
        git_timeout: Duration,
    ) -> Self {
        Self {
            git_program: git_program.into(),
            nix_program: nix_program.into(),
            materialize_scratch_root: materialize_scratch_root.into(),
            cache_dir: cache_dir.into(),
            bounds,
            git_timeout,
        }
    }
}

/// Whether the broker has a checkout ready for Nix.
/// The result of pre-flighting a provision-from-mirror.
#[derive(Debug)]
pub enum MirrorFlakeProvisionAdmission {
    /// The committed lock passed the broker's checks. Record the request before
    /// running it.
    Admitted(AdmittedMirrorFlakeProvision),
    /// The cache has no mirror for this repository and commit. The broker did not
    /// fetch anything.
    MirrorNotCached,
}

/// A checked request and the temporary checkout Nix will read.
#[derive(Debug)]
pub struct AdmittedMirrorFlakeProvision {
    /// Held for its `Drop`: removes the materialised checkout.
    _tree: MaterializedFlake,
    admitted: AdmittedFlakeProvision,
}

impl AdmittedMirrorFlakeProvision {
    /// The request details to include in the audit log.
    pub fn admitted(&self) -> &AdmittedFlakeProvision {
        &self.admitted
    }

    /// Archive the inputs and release the temporary checkout. Record the returned
    /// outcome even if the archive failed.
    pub async fn run(self) -> PerformedFlakeProvision {
        self.admitted.run().await
        // `self._tree` drops here, removing the materialised checkout.
    }
}

/// The broker could not check out the commit or prepare the archive.
#[derive(Debug, thiserror::Error)]
pub enum MirrorFlakeProvisionError {
    #[error(transparent)]
    Materialize(#[from] MaterializeError),
    #[error(transparent)]
    Provision(#[from] FlakeProvisionError),
}

/// Check out `rev` of `repo` from the cache and check its committed `flake.lock`.
/// A missing mirror gives [`MirrorFlakeProvisionAdmission::MirrorNotCached`].
/// This call never fetches the repository or its inputs.
///
/// Use the same `pins` as the clone handler so it cannot evict the mirror during
/// checkout.
pub async fn admit_flake_provision_from_cached_mirror(
    config: &MirrorFlakeProvisionConfig,
    cache: &MirrorCache,
    pins: &MirrorPins,
    repo: &RepoRef,
    rev: &GitCommitSha,
) -> Result<MirrorFlakeProvisionAdmission, MirrorFlakeProvisionError> {
    let key = MirrorCacheKey::new(repo, rev);
    let tree = {
        // A concurrent eviction skips a pinned entry. If eviction already claimed
        // the mirror, the lookup misses. Release the pin after cloning because
        // Nix reads a standalone checkout.
        let _pin = pins.pin(key.slug());
        let Some(mirror) = cache.get(&key) else {
            return Ok(MirrorFlakeProvisionAdmission::MirrorNotCached);
        };
        materialize_flake_tree(
            &config.git_program,
            &mirror,
            rev,
            &config.materialize_scratch_root,
            config.git_timeout,
        )
        .await?
    };
    let admitted = admit_flake_provision(
        &config.nix_program,
        tree.path(),
        &config.cache_dir,
        config.bounds,
    )
    .await?;
    Ok(MirrorFlakeProvisionAdmission::Admitted(
        AdmittedMirrorFlakeProvision {
            _tree: tree,
            admitted,
        },
    ))
}

#[cfg(test)]
mod tests {
    use std::path::Path;
    use writ_core::byte_size::ByteSize;

    use super::*;
    use crate::flake_fixtures::{fake_nix_archiving, no_input_flake_mirror};
    use crate::test_support::{find_in_path, required_tool};

    fn bounds() -> FlakeProvisionBounds {
        FlakeProvisionBounds::new(64, ByteSize::gib(1), Duration::from_secs(120)).unwrap()
    }

    fn config(
        git_program: PathBuf,
        nix_program: PathBuf,
        tmp: &Path,
    ) -> MirrorFlakeProvisionConfig {
        MirrorFlakeProvisionConfig::new(
            git_program,
            nix_program,
            tmp.join("materialize"),
            tmp.join("flake-input-cache"),
            bounds(),
            Duration::from_secs(120),
        )
    }

    fn repo() -> RepoRef {
        RepoRef {
            owner: "o".into(),
            name: "n".into(),
        }
    }

    #[tokio::test]
    async fn returns_not_cached_when_no_mirror_is_retained() {
        // No mirror is ever inserted, so the cache miss short-circuits before
        // any git/nix work — this path needs neither tool.
        let tmp = tempfile::tempdir().unwrap();
        let cache = MirrorCache::new(tmp.path().join("cache"));
        let cfg = config(PathBuf::from("git"), PathBuf::from("nix"), tmp.path());
        let rev = GitCommitSha::parse(&"a".repeat(40)).unwrap();

        let admission = admit_flake_provision_from_cached_mirror(
            &cfg,
            &cache,
            &MirrorPins::new(),
            &repo(),
            &rev,
        )
        .await
        .unwrap();

        assert!(matches!(
            admission,
            MirrorFlakeProvisionAdmission::MirrorNotCached
        ));
    }

    /// The admission describes what the run will do — the fields the caller's
    /// audit request row is built from — before any `nix` runs.
    #[tokio::test]
    async fn admission_describes_the_run_it_has_not_yet_performed() {
        let git_program = required_tool("git");
        let tmp = tempfile::tempdir().unwrap();
        let (mirror_src, rev) = no_input_flake_mirror(&git_program, tmp.path());
        let cache = MirrorCache::new(tmp.path().join("cache"));
        cache
            .insert(&MirrorCacheKey::new(&repo(), &rev), &mirror_src)
            .unwrap();
        let cfg = config(git_program, fake_nix_archiving(tmp.path()), tmp.path());

        let admission = admit_flake_provision_from_cached_mirror(
            &cfg,
            &cache,
            &MirrorPins::new(),
            &repo(),
            &rev,
        )
        .await
        .unwrap();

        let MirrorFlakeProvisionAdmission::Admitted(admitted) = admission else {
            panic!("the mirror was just cached");
        };
        let plan = admitted.admitted();
        assert_eq!(plan.input_count(), 0, "the fixture lock declares no inputs");
        assert_eq!(plan.cache_dir(), tmp.path().join("flake-input-cache"));
        assert!(
            plan.flake_dir().starts_with(tmp.path().join("materialize")),
            "the run reads the materialised checkout, got {}",
            plan.flake_dir().display()
        );
        // The materialised checkout exists while the admission is held, and is
        // removed when the run finishes with it.
        let flake_dir = plan.flake_dir().to_path_buf();
        assert!(flake_dir.is_dir());
        let performed = admitted.run().await;
        assert!(performed.into_result().is_ok());
        assert!(
            !flake_dir.exists(),
            "the throwaway checkout must be cleaned up"
        );
    }

    #[tokio::test]
    async fn provisions_the_inputs_of_a_cached_no_input_flake() {
        let git_program = required_tool("git");
        // `nix` is not one of the tools the dev shell promises, so it stays a
        // skip rather than a failure.
        let Some(nix_program) = find_in_path("nix") else {
            eprintln!("skipping: nix must be on PATH");
            return;
        };
        let tmp = tempfile::tempdir().unwrap();
        let (mirror_src, rev) = no_input_flake_mirror(&git_program, tmp.path());

        // Retain the bare mirror under its (repo, rev) key, as a clone would.
        let cache = MirrorCache::new(tmp.path().join("cache"));
        cache
            .insert(&MirrorCacheKey::new(&repo(), &rev), &mirror_src)
            .unwrap();

        let cfg = config(git_program, nix_program, tmp.path());

        let admission = admit_flake_provision_from_cached_mirror(
            &cfg,
            &cache,
            &MirrorPins::new(),
            &repo(),
            &rev,
        )
        .await
        .unwrap();

        let MirrorFlakeProvisionAdmission::Admitted(admitted) = admission else {
            panic!("the mirror was just cached");
        };
        let report = admitted
            .run()
            .await
            .into_result()
            .expect("provisioning a cached no-input flake should succeed");
        assert_eq!(report.input_count(), 0);
        assert!(
            report.archived_path_count() >= 1,
            "the flake's own source path should be archived, got {}",
            report.archived_path_count()
        );
    }
}
