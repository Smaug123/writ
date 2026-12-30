//! Fetch the inputs in a repository's committed `flake.lock` on behalf of a guest
//! that cannot reach the network.
//!
//! First call [`admit_flake_provision`] to check the lock without fetching
//! anything. Record an accepted request in the audit log, call
//! [`AdmittedFlakeProvision::run`] and record its outcome. The caller owns both
//! audit writes.
//!
//! # Requirements for the host
//!
//! Run the broker as a user outside Nix's `trusted-users`, without system
//! credentials, on a host whose network destinations the broker may reach. A
//! fresh home directory and a restricted environment keep the operator's personal
//! credentials out of the fetch. Three limits remain.
//!
//! * The Nix daemon can ignore client attempts to clear `access-tokens` in
//!   `/etc/nix/nix.conf`.
//! * Nix uses the host's store. For example, if the store already contains a
//!   private source tree named by the lock, Nix may archive it without contacting
//!   the private repository.
//! * The broker checks literal addresses in the lock. A permitted domain could
//!   still resolve to an internal address. Nix can connect before it checks the
//!   content hash, and this module does not filter outgoing connections.

use std::path::{Path, PathBuf};
use std::process::{ExitStatus, Stdio};
use std::time::Duration;
use writ_core::byte_size::ByteSize;

use tokio::process::Command;

use crate::audit::FlakeProvisionResult;
use crate::core::RequestId;
use crate::flake_lock::{
    FlakeLock, FlakeLockError, FlakeProvisionBounds, FlakeProvisionPlan, FlakeProvisionPlanError,
};
use crate::process_supervisor::{self, StderrMode, StdoutMode, SupervisedOutcome};

const FLAKE_LOCK_FILE: &str = "flake.lock";

/// Statistics for one successful archive, including entries that were already in
/// the shared cache.
/// What a successful provisioning landed in the cache.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FlakeProvisionReport {
    request_id: RequestId,
    input_count: usize,
    archived_path_count: u64,
    archived_bytes: ByteSize,
}

impl FlakeProvisionReport {
    /// ID shared by this report and both audit entries.
    pub fn request_id(&self) -> RequestId {
        self.request_id
    }

    /// Number of non-root inputs in the committed lock.
    pub fn input_count(&self) -> usize {
        self.input_count
    }

    /// Number of store paths in this archive.
    pub fn archived_path_count(&self) -> u64 {
        self.archived_path_count
    }

    /// Total size of this run's staged files, including cache metadata.
    pub fn archived_bytes(&self) -> ByteSize {
        self.archived_bytes
    }
}

/// Why the broker could not prepare, create or publish the archive.
#[derive(Debug, thiserror::Error)]
pub enum FlakeProvisionError {
    #[error("could not read flake lock {path}: {source}")]
    ReadLock {
        path: PathBuf,
        source: std::io::Error,
    },
    #[error(transparent)]
    ParseLock(FlakeLockError),
    #[error(transparent)]
    Plan(FlakeProvisionPlanError),
    #[error("could not resolve nix program: {0}")]
    ResolveNix(String),
    #[error("could not create provisioning scratch: {source}")]
    Scratch { source: std::io::Error },
    #[error("could not publish provisioning cache to {path}: {source}")]
    PublishCache {
        path: PathBuf,
        source: std::io::Error,
    },
    #[error("nix flake archive could not be run: {0}")]
    Supervise(String),
    #[error("nix flake archive timed out after {timeout:?}")]
    TimedOut { timeout: Duration },
    #[error("nix flake archive failed with {status}")]
    NixFailed { status: ExitStatus },
    #[error("could not scan provisioning cache {path}: {source}")]
    ScanCache {
        path: PathBuf,
        source: std::io::Error,
    },
    #[error(
        "archived {archived_bytes} bytes exceeds the configured maximum {max_total_bytes}; \
         the over-budget cache is not provisioned (fail-closed)"
    )]
    OverBudget {
        archived_bytes: ByteSize,
        max_total_bytes: ByteSize,
    },
}

/// A request ready to record in the audit log. The broker has checked the lock
/// and found the Nix executable. [`Self::run`] starts the fetch.
#[derive(Debug)]
pub struct AdmittedFlakeProvision {
    request_id: RequestId,
    /// The resolved, canonicalised `nix` binary.
    program: PathBuf,
    plan: FlakeProvisionPlan,
}

impl AdmittedFlakeProvision {
    /// ID to use for both audit entries.
    pub fn request_id(&self) -> RequestId {
        self.request_id
    }

    /// The checkout Nix will read.
    pub fn flake_dir(&self) -> &Path {
        self.plan.flake_dir()
    }

    /// The shared binary cache that will receive the archive.
    pub fn cache_dir(&self) -> &Path {
        self.plan.cache_dir()
    }

    /// Number of non-root inputs in the committed lock.
    pub fn input_count(&self) -> usize {
        self.plan.input_count()
    }
}

/// The outcome to record after running an accepted request.
#[derive(Debug)]
pub enum PerformedFlakeProvision {
    /// Nix finished and the broker published the archive.
    Provisioned(FlakeProvisionReport),
    /// The request failed. Use `message` in the audit log and `error` to report
    /// the problem to the caller.
    Failed {
        /// What the broker observed, such as the exit status of `nix flake
        /// archive`.
        message: String,
        error: FlakeProvisionError,
    },
}

impl PerformedFlakeProvision {
    /// The archive statistics or failure message for the audit log.
    pub fn audit_result(&self) -> FlakeProvisionResult<'_> {
        match self {
            Self::Provisioned(report) => FlakeProvisionResult::Success {
                archived_path_count: report.archived_path_count,
                archived_bytes: report.archived_bytes.get(),
            },
            Self::Failed { message, .. } => FlakeProvisionResult::Failure { error: message },
        }
    }

    /// Extract the result for tests that do not examine the audit message.
    #[cfg(test)]
    pub fn into_result(self) -> Result<FlakeProvisionReport, FlakeProvisionError> {
        match self {
            Self::Provisioned(report) => Ok(report),
            Self::Failed { error, .. } => Err(error),
        }
    }

    fn failed(message: String, error: FlakeProvisionError) -> Self {
        Self::Failed { message, error }
    }
}

/// Check the lock in `flake_dir` against the broker's limits and source policy,
/// then locate Nix. Both `flake_dir` and `cache_dir` must be absolute.
///
/// A refusal here needs no audit entry because no fetch has begun. On success,
/// record the returned request before calling [`AdmittedFlakeProvision::run`].
pub async fn admit_flake_provision(
    nix_program: &Path,
    flake_dir: &Path,
    cache_dir: &Path,
    bounds: FlakeProvisionBounds,
) -> Result<AdmittedFlakeProvision, FlakeProvisionError> {
    let lock_path = flake_dir.join(FLAKE_LOCK_FILE);
    let lock_bytes =
        tokio::fs::read(&lock_path)
            .await
            .map_err(|source| FlakeProvisionError::ReadLock {
                path: lock_path.clone(),
                source,
            })?;
    let lock = FlakeLock::parse(&lock_bytes).map_err(FlakeProvisionError::ParseLock)?;
    let plan = FlakeProvisionPlan::new(
        nix_program.to_path_buf(),
        flake_dir.to_path_buf(),
        cache_dir.to_path_buf(),
        bounds,
        &lock,
    )
    .map_err(FlakeProvisionError::Plan)?;

    // Still pre-fetch: a missing `nix` is a host misconfiguration, not an
    // attempted egress, so it is refused here rather than recorded as a failure.
    let program = process_supervisor::resolve_program(plan.nix_program(), "nix_program")
        .await
        .map_err(|err| FlakeProvisionError::ResolveNix(err.to_string()))?;

    Ok(AdmittedFlakeProvision {
        request_id: RequestId::new(),
        program,
        plan,
    })
}

impl AdmittedFlakeProvision {
    /// Run `nix flake archive` and add its entries to the shared cache if the
    /// archive fits the byte limit. Record
    /// [`PerformedFlakeProvision::audit_result`] on success or failure. A failure
    /// during publication may leave some entries in the cache.
    pub async fn run(self) -> PerformedFlakeProvision {
        let AdmittedFlakeProvision {
            request_id,
            program,
            plan,
        } = self;
        let bounds = plan.bounds();
        let cache_dir = plan.cache_dir().to_path_buf();

        // Give each run a fresh home so Nix and Git cannot read the user's
        // credentials. Stage the archive separately so guests cannot see it
        // before Nix succeeds and we check its size.
        let home_dir = match create_home_dir(request_id) {
            Ok(home_dir) => home_dir,
            Err(source) => {
                return PerformedFlakeProvision::failed(
                    format!("could not create provisioning scratch: {source}"),
                    FlakeProvisionError::Scratch { source },
                );
            }
        };
        let staging = match create_staging(&cache_dir, request_id) {
            Ok(staging) => staging,
            Err(source) => {
                cleanup_home_dir(&home_dir);
                return PerformedFlakeProvision::failed(
                    format!("could not create provisioning staging: {source}"),
                    FlakeProvisionError::Scratch { source },
                );
            }
        };
        // Remove the staging cache on *every* exit path below — including a
        // panic — so a failed run never leaks the (possibly disk-filling)
        // unpublished archive. On success the merge has already copied the
        // entries out before this drops.
        let _staging_cleanup = StagingCleanup(staging.clone());

        let mut command = Command::new(program);
        apply_nix_env(&mut command, &home_dir);
        command.args(nix_isolation_args());
        command.args(plan.nix_archive_args(&staging));
        command.stdin(Stdio::null());
        // Run from `/` so that for a `git+https` input, the `git` nix invokes
        // does not discover a repo-local `.git/config` (an `url.*.insteadOf` /
        // `credential.helper`) by walking up from the broker's cwd — the
        // `GIT_CONFIG_*` env only blocks system/global config, not repo-local.
        command.current_dir("/");
        // The supervisor sets stdout, stderr, and the process group, bounds the
        // wall-clock, and SIGKILLs the group on exit or timeout. nix's stderr is
        // discarded (`StderrMode::Discard`): a hostile flake can spew unbounded
        // diagnostics during evaluation, so we never retain them. Failures
        // report the exit status; an operator can re-run for detail.
        let outcome = process_supervisor::run_supervised(
            &mut command,
            bounds.timeout(),
            StdoutMode::Discard,
            StderrMode::Discard,
        )
        .await;

        cleanup_home_dir(&home_dir);

        let outcome = match outcome {
            Ok(outcome) => outcome,
            Err(err) => {
                // Spawn/wait/kill failure: report the attempt as a failure.
                return PerformedFlakeProvision::failed(
                    format!("nix flake archive could not be run: {err}"),
                    FlakeProvisionError::Supervise(err.to_string()),
                );
            }
        };

        match outcome {
            SupervisedOutcome::StdoutCapExceeded { cap } => {
                // Unreachable under StdoutMode::Discard (stdout is never
                // captured, so the cap is never evaluated), but fail closed
                // rather than panic if the supervisor contract ever changes
                // underneath us.
                let message =
                    format!("nix flake archive stdout exceeded the {cap}-byte capture cap");
                PerformedFlakeProvision::failed(
                    message.clone(),
                    FlakeProvisionError::Supervise(message),
                )
            }
            SupervisedOutcome::TimedOut => PerformedFlakeProvision::failed(
                format!("nix flake archive timed out after {:?}", bounds.timeout()),
                FlakeProvisionError::TimedOut {
                    timeout: bounds.timeout(),
                },
            ),
            SupervisedOutcome::Exited { status, .. } if !status.success() => {
                PerformedFlakeProvision::failed(
                    format!("nix flake archive exited with {status}"),
                    FlakeProvisionError::NixFailed { status },
                )
            }
            SupervisedOutcome::Exited { .. } => {
                let scan_dir = staging.clone();
                let scan = tokio::task::spawn_blocking(move || scan_cache(&scan_dir))
                    .await
                    .expect("cache scan task panicked");
                let (archived_path_count, archived_bytes) = match scan {
                    Ok(metrics) => metrics,
                    Err(source) => {
                        return PerformedFlakeProvision::failed(
                            format!("could not scan provisioning cache: {source}"),
                            FlakeProvisionError::ScanCache {
                                path: staging,
                                source,
                            },
                        );
                    }
                };

                if archived_bytes > bounds.max_total_bytes() {
                    return PerformedFlakeProvision::failed(
                        format!(
                            "archived {archived_bytes} bytes exceeds the configured maximum {}",
                            bounds.max_total_bytes()
                        ),
                        FlakeProvisionError::OverBudget {
                            archived_bytes,
                            max_total_bytes: bounds.max_total_bytes(),
                        },
                    );
                }

                // Publish first. The caller can then record success knowing that
                // the entries are available to guests.
                if let Err(source) = merge_into_cache(&staging, &cache_dir, request_id) {
                    return PerformedFlakeProvision::failed(
                        format!("could not publish provisioning cache: {source}"),
                        FlakeProvisionError::PublishCache {
                            path: cache_dir,
                            source,
                        },
                    );
                }
                PerformedFlakeProvision::Provisioned(FlakeProvisionReport {
                    request_id,
                    input_count: plan.input_count(),
                    archived_path_count,
                    archived_bytes,
                })
            }
        }
    }
}

/// Options to pass before `flake archive` to limit which credentials and
/// configuration Nix can use.
fn nix_isolation_args() -> [&'static str; 9] {
    [
        // Trusted clients can override host credentials. A multi-user daemon may
        // ignore these settings, so the fresh home and cleared environment still
        // matter.
        "--option",
        "access-tokens",
        "",
        "--option",
        "netrc-file",
        "/dev/null",
        // Ignore the repository's `nixConfig` even when the host accepts it by
        // default. A flake could otherwise name its own substituters.
        "--option",
        "accept-flake-config",
        "false",
    ]
}

/// Run `nix` credential-free: clear the inherited environment and pass through
/// only the non-credential plumbing it needs, with a fresh `HOME` so the host's
/// user-level `nix.conf` / `~/.netrc` / git credential helpers do not apply to
/// the fetch. (A system-level `/etc/nix/nix.conf` `access-tokens` on a host
/// where the broker is not a trusted nix user is the one residual the client
/// cannot override — documented in the module header.)
fn apply_nix_env(command: &mut Command, home_dir: &Path) {
    command.env_clear();
    for key in [
        "PATH",
        "NIX_REMOTE",
        "NIX_SSL_CERT_FILE",
        "SSL_CERT_FILE",
        "TMPDIR",
    ] {
        if let Some(value) = std::env::var_os(key) {
            command.env(key, value);
        }
    }
    // A per-run `HOME` instead of `/dev/null`: nix needs a writable home, so this
    // cannot use the full `CLEAN_GIT_CONFIG_ENV` recipe. It gets the whole config
    // *denial* set from the shared constant, so a variable added there is not
    // silently missing here.
    command.env("HOME", home_dir);
    writ_core::git_env::apply_git_config_denials_async(command);
    command.env("GIT_TERMINAL_PROMPT", "0");
}

/// Create the per-run fresh `HOME` directory (named by the unpredictable
/// request id under the temp dir) that isolates nix from the host's user-level
/// config/credentials.
fn create_home_dir(request_id: RequestId) -> std::io::Result<PathBuf> {
    let home_dir = std::env::temp_dir().join(format!(
        "writ-flake-provision-{}-home",
        request_id.as_uuid()
    ));
    std::fs::create_dir(&home_dir)?;
    Ok(home_dir)
}

fn cleanup_home_dir(home_dir: &Path) {
    let _ = std::fs::remove_dir_all(home_dir);
}

/// Create the per-run staging cache as a same-filesystem sibling of `cache_dir`
/// (so the merge's per-entry renames stay on one filesystem), named by the
/// unpredictable request id. nix archives here, never into `cache_dir` directly.
fn create_staging(cache_dir: &Path, request_id: RequestId) -> std::io::Result<PathBuf> {
    let parent = cache_dir.parent().ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "cache directory has no parent",
        )
    })?;
    std::fs::create_dir_all(parent)?;
    let staging = parent.join(format!(".writ-flake-stage-{}", request_id.as_uuid()));
    std::fs::create_dir(&staging)?;
    Ok(staging)
}

/// Add missing entries to the shared cache. If publication fails, leave any
/// completed entries in place. Another request could already depend on them.
fn merge_into_cache(
    staging: &Path,
    cache_dir: &Path,
    request_id: RequestId,
) -> std::io::Result<()> {
    std::fs::create_dir_all(cache_dir)?;

    // Collect every file (creating directories as we go), then publish them
    // NAR-payloads-first so a narinfo can never reference a missing NAR.
    let mut files: Vec<PathBuf> = Vec::new();
    let mut stack = vec![staging.to_path_buf()];
    while let Some(dir) = stack.pop() {
        for entry in std::fs::read_dir(&dir)? {
            let entry = entry?;
            let source = entry.path();
            let file_type = entry.file_type()?;
            if file_type.is_dir() {
                let relative = source
                    .strip_prefix(staging)
                    .expect("entry is under the staging root");
                std::fs::create_dir_all(cache_dir.join(relative))?;
                stack.push(source);
            } else if file_type.is_file() {
                files.push(source);
            }
            // A nix file cache has no symlinks; anything else is skipped.
        }
    }
    let is_narinfo = |path: &Path| path.extension().is_some_and(|ext| ext == "narinfo");
    files.sort_by_key(|path| is_narinfo(path));

    for source in files {
        let relative = source
            .strip_prefix(staging)
            .expect("entry is under the staging root");
        let destination = cache_dir.join(relative);
        if destination.try_exists()? {
            continue;
        }
        let parent = destination
            .parent()
            .expect("a cache entry under cache_dir has a parent");
        std::fs::create_dir_all(parent)?;
        let file_name = destination
            .file_name()
            .expect("a cache entry has a file name")
            .to_string_lossy();
        // Copy beside the destination and rename atomically. A reader must never
        // see a half-written file, even if the copy fails.
        let temp = parent.join(format!(".writ-tmp-{}-{file_name}", request_id.as_uuid()));
        if let Err(err) = std::fs::copy(&source, &temp) {
            let _ = std::fs::remove_file(&temp);
            return Err(err);
        }
        if let Err(err) = std::fs::rename(&temp, &destination) {
            let _ = std::fs::remove_file(&temp);
            return Err(err);
        }
    }
    Ok(())
}

/// Best-effort removal of an unpublished staging cache after a failed run.
fn clean_staging(staging: &Path) {
    match std::fs::remove_dir_all(staging) {
        Ok(()) => {}
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => tracing::warn!(
            staging = %staging.display(),
            error = %err,
            "could not remove provisioning staging cache after a failed run",
        ),
    }
}

/// Drop guard that removes the staging cache on *every* function exit — normal
/// return, early `?`, or panic — so a failed run never leaks the unpublished
/// (possibly disk-filling) archive. On success the merge has already copied the
/// entries out before this drops.
struct StagingCleanup(PathBuf);

impl Drop for StagingCleanup {
    fn drop(&mut self) {
        clean_staging(&self.0);
    }
}

/// Recursively sum the regular-file bytes under `dir` and count `*.narinfo`
/// files (= store paths archived into the cache).
fn scan_cache(dir: &Path) -> std::io::Result<(u64, ByteSize)> {
    let mut narinfo_count = 0u64;
    let mut total_bytes = 0u64;
    let mut stack = vec![dir.to_path_buf()];
    while let Some(current) = stack.pop() {
        for entry in std::fs::read_dir(&current)? {
            let entry = entry?;
            let file_type = entry.file_type()?;
            if file_type.is_dir() {
                stack.push(entry.path());
            } else if file_type.is_file() {
                total_bytes = total_bytes.saturating_add(entry.metadata()?.len());
                if entry.path().extension().is_some_and(|ext| ext == "narinfo") {
                    narinfo_count += 1;
                }
            }
        }
    }
    Ok((narinfo_count, ByteSize::from_bytes(total_bytes)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::flake_fixtures::fake_nix_failing;
    use crate::test_support::find_in_path;

    /// The audit outcome a performed run describes, as the DAO would see it.
    /// Every run must describe exactly one, and it must agree with the ordinary
    /// result — that agreement is what lets the shell record the pair without
    /// re-deriving anything.
    fn audit_outcome(performed: &PerformedFlakeProvision) -> (bool, String) {
        match performed.audit_result() {
            FlakeProvisionResult::Success { .. } => (true, String::new()),
            FlakeProvisionResult::Failure { error } => (false, error.to_string()),
        }
    }

    fn bounds(max_total_bytes: ByteSize) -> FlakeProvisionBounds {
        FlakeProvisionBounds::new(64, max_total_bytes, Duration::from_secs(120)).unwrap()
    }

    #[test]
    fn isolation_args_disable_tokens_netrc_and_flake_config_before_subcommand() {
        // Pins the isolation global flags and that they precede `flake archive`
        // (nix global options must come before the subcommand).
        assert_eq!(
            nix_isolation_args(),
            [
                "--option",
                "access-tokens",
                "",
                "--option",
                "netrc-file",
                "/dev/null",
                "--option",
                "accept-flake-config",
                "false"
            ]
        );
    }

    /// A no-input flake: the only network-free fixture, since the classifier
    /// (correctly) rejects local `path`/`file://` inputs. `nix flake archive`
    /// still copies the flake's own source path into the cache.
    fn write_no_input_flake(dir: &Path) {
        std::fs::write(
            dir.join("flake.nix"),
            "{\n  description = \"fk1b fixture\";\n  outputs = { self }: { ok = true; };\n}\n",
        )
        .unwrap();
        std::fs::write(
            dir.join("flake.lock"),
            r#"{"nodes":{"root":{}},"root":"root","version":7}"#,
        )
        .unwrap();
    }

    /// Admitting and running is one step in the tests that only care about the
    /// run: the split exists for the *caller* to record the attempt between the
    /// two halves.
    async fn admit_and_run(
        nix: &Path,
        flake_dir: &Path,
        cache_dir: &Path,
        bounds: FlakeProvisionBounds,
    ) -> Result<PerformedFlakeProvision, FlakeProvisionError> {
        Ok(admit_flake_provision(nix, flake_dir, cache_dir, bounds)
            .await?
            .run()
            .await)
    }

    #[tokio::test]
    async fn provisions_a_no_input_flake_and_describes_a_success_outcome() {
        let Some(nix) = find_in_path("nix") else {
            eprintln!("skipping: nix not found on PATH");
            return;
        };
        let flake = tempfile::tempdir().unwrap();
        let cache = tempfile::tempdir().unwrap();
        write_no_input_flake(flake.path());

        let performed = admit_and_run(&nix, flake.path(), cache.path(), bounds(ByteSize::gib(1)))
            .await
            .expect("a no-input flake is admissible");

        let (is_success, _) = audit_outcome(&performed);
        assert!(is_success, "got: {performed:?}");
        let report = performed
            .into_result()
            .expect("provisioning a no-input flake should succeed");
        assert_eq!(report.input_count(), 0);
        assert!(
            report.archived_path_count() >= 1,
            "the flake's own source path should be archived, got {}",
            report.archived_path_count()
        );
        assert!(report.archived_bytes() > ByteSize::from_bytes(0));

        // The cache really holds narinfos.
        let (narinfos, _) = scan_cache(cache.path()).unwrap();
        assert_eq!(narinfos, report.archived_path_count());
    }

    #[tokio::test]
    async fn over_budget_archive_fails_closed_and_describes_a_failure_outcome() {
        let Some(nix) = find_in_path("nix") else {
            eprintln!("skipping: nix not found on PATH");
            return;
        };
        let flake = tempfile::tempdir().unwrap();
        let cache = tempfile::tempdir().unwrap();
        write_no_input_flake(flake.path());

        // A 1-byte cap is exceeded by any real archive.
        let performed = admit_and_run(
            &nix,
            flake.path(),
            cache.path(),
            bounds(ByteSize::from_bytes(1)),
        )
        .await
        .expect("the lock is admissible; the budget is what fails");

        let (is_success, error) = audit_outcome(&performed);
        assert!(!is_success, "a 1-byte budget must fail closed");
        assert!(
            error.contains("exceeds the configured maximum"),
            "got: {error}"
        );

        // The over-budget archive must be removed, not left substitutable.
        let remaining = if cache.path().exists() {
            scan_cache(cache.path())
                .map(|(narinfos, _)| narinfos)
                .unwrap_or(0)
        } else {
            0
        };
        assert_eq!(remaining, 0, "over-budget cache must be cleaned");

        assert!(
            matches!(
                performed.into_result(),
                Err(FlakeProvisionError::OverBudget { .. })
            ),
            "the caller-facing error must agree with the audit outcome"
        );
    }

    /// A run that fails still describes a truthful outcome, so the caller always
    /// has a row to complete its audit pair with — no nix needed to prove it.
    #[tokio::test]
    async fn a_failed_run_describes_the_failure_it_is_recorded_under() {
        let flake = tempfile::tempdir().unwrap();
        let cache = tempfile::tempdir().unwrap();
        write_no_input_flake(flake.path());
        let nix = fake_nix_failing(flake.path(), 3);

        let performed = admit_and_run(&nix, flake.path(), cache.path(), bounds(ByteSize::gib(1)))
            .await
            .expect("a no-input flake is admissible");

        let (is_success, error) = audit_outcome(&performed);
        assert!(!is_success);
        assert!(
            error.contains("nix flake archive exited with"),
            "got: {error}"
        );
        assert!(matches!(
            performed.into_result(),
            Err(FlakeProvisionError::NixFailed { .. })
        ));
    }

    #[tokio::test]
    async fn reprovisioning_merges_into_a_shared_cache_preserving_other_entries() {
        let Some(nix) = find_in_path("nix") else {
            eprintln!("skipping: nix not found on PATH");
            return;
        };
        let flake = tempfile::tempdir().unwrap();
        // A cache *subdir* of the tempdir, so the staging sibling lands in this
        // test's private tempdir rather than the shared system temp.
        let cache = tempfile::tempdir().unwrap();
        let cache_dir = cache.path().join("cache");
        write_no_input_flake(flake.path());

        admit_and_run(&nix, flake.path(), &cache_dir, bounds(ByteSize::gib(1)))
            .await
            .expect("a no-input flake is admissible")
            .into_result()
            .expect("first provisioning should succeed");

        // Seed a foreign content-addressed entry, as if another repo had been
        // provisioned into this shared cache.
        let foreign = cache_dir.join("ffffffffffffffffffffffffffffffff.narinfo");
        std::fs::write(&foreign, b"StorePath: /nix/store/x\n").unwrap();

        // Reprovision: a union merge must add this flake's entries without
        // dropping the foreign one.
        admit_and_run(&nix, flake.path(), &cache_dir, bounds(ByteSize::gib(1)))
            .await
            .expect("a no-input flake is admissible")
            .into_result()
            .expect("reprovisioning into a shared cache should succeed");

        assert!(
            foreign.exists(),
            "merge must preserve other repos' cache entries"
        );
        let (narinfos, _) = scan_cache(&cache_dir).unwrap();
        assert!(
            narinfos >= 2,
            "cache should hold the foreign entry plus this flake's, got {narinfos}"
        );

        // No `.writ-flake-stage-*` leftovers beside the cache.
        let leftovers = std::fs::read_dir(cache.path())
            .unwrap()
            .filter_map(Result::ok)
            .filter(|entry| {
                entry
                    .file_name()
                    .to_string_lossy()
                    .starts_with(".writ-flake-")
            })
            .count();
        assert_eq!(leftovers, 0, "no staging dirs should be left behind");
    }

    /// A missing lock is refused at admission, so the caller never gets an
    /// `AdmittedFlakeProvision` — and therefore has nothing to record.
    #[tokio::test]
    async fn missing_lock_is_refused_before_admission() {
        // No nix needed: pre-flight refusal.
        let flake = tempfile::tempdir().unwrap();
        let cache = tempfile::tempdir().unwrap();
        // flake dir exists but has no flake.lock

        let err = admit_flake_provision(
            Path::new("nix"),
            flake.path(),
            cache.path(),
            bounds(ByteSize::gib(1)),
        )
        .await
        .expect_err("a missing lock must be refused");
        assert!(
            matches!(err, FlakeProvisionError::ReadLock { .. }),
            "got: {err:?}"
        );
    }

    #[tokio::test]
    async fn non_provisionable_lock_is_refused_before_admission() {
        // An ssh input is rejected by the functional core; no admission, no nix.
        let flake = tempfile::tempdir().unwrap();
        let cache = tempfile::tempdir().unwrap();
        std::fs::write(
            flake.path().join("flake.nix"),
            "{ outputs = { self, dep }: { }; }\n",
        )
        .unwrap();
        std::fs::write(
            flake.path().join("flake.lock"),
            crate::flake_fixtures::SSH_INPUT_LOCK,
        )
        .unwrap();

        let err = admit_flake_provision(
            Path::new("nix"),
            flake.path(),
            cache.path(),
            bounds(ByteSize::gib(1)),
        )
        .await
        .expect_err("an ssh input must be refused");
        assert!(matches!(err, FlakeProvisionError::Plan(_)), "got: {err:?}");
    }
}
