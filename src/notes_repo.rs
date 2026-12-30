//! Store and retrieve Git notes in a bare repository owned by one service.
//!
//! Writ attaches a signed record to each agent run. Bailiff fetches those notes
//! into its own repository and adds notes for its plans. A note is addressed by
//! its ref and a target object ID. For example, a writer can use the run ID as
//! the seed for that target. A reader with the same seed can then call
//! [`NotesRepo::read_note_at_seed`] without maintaining a separate index.
//!
//! The repository preserves the note bytes exactly. Callers verify signatures.
//! Use [`NotesRepo::open`] to check an existing repository or
//! [`NotesRepo::init_or_open`] to create one on first use. These checks catch
//! mistakes and damaged repositories. The host filesystem and repository owner
//! must be trusted.
//!
//! Within a process, all handles for the same canonical path serialise writes,
//! fetches and compaction. Reads run without that lock. Arrange for a single
//! writer across processes, since concurrent `git notes add` commands can lose
//! updates.
//!
//! Git runs with a time limit and bounded output. Background maintenance is
//! disabled. Call [`NotesRepo::compact_if_needed`] after a successful write to
//! keep the repository packed.

use std::collections::HashMap;
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus};
use std::sync::{Mutex, MutexGuard, OnceLock};
use std::time::{Duration, SystemTime};

use self::compaction::{CompactionDecision, CompactionThreshold, ObjectCounts};
use crate::core::{NotesRef, NotesRefError};
use crate::process_supervisor::{self, StderrMode, StdoutMode, SupervisedOutcome, SupervisorError};
use crate::vm_git::{GitObjectId, GitObjectIdError};

/// Time limit for ordinary Git commands. Even a local fetch can hang on a stalled
/// filesystem. The repack has its own limit.
const NOTES_GIT_TIMEOUT: Duration = Duration::from_secs(120);

/// Reject output larger than 64 MiB. A partial `for-each-ref` listing could look
/// like a complete list with some notes missing.
const NOTES_GIT_STDOUT_CAP: usize = 64 * 1024 * 1024;

/// Maximum number of entries to inspect in `objects/pack`. Stop with an error on
/// a larger directory. Reporting an artificially high pack count would trigger a
/// full repack of a possibly damaged repository.
///
/// This limits memory and iteration. A stalled filesystem can still block
/// `read_dir` while we hold the write lock.
const MAX_PACK_DIR_ENTRIES: usize = 250_000;

/// Bound on retained stderr, re-exported from the supervisor so the tests assert
/// against the same number the drain actually enforces.
#[cfg(test)]
use crate::process_supervisor::STDERR_CAPTURE_TAIL_CAP as NOTES_GIT_STDERR_TAIL_CAP;

/// Maximum attempts for commands safe to repeat after a suspected startup
/// SIGKILL. The supervisor cannot tell whether a killed child already changed the
/// repository.
const BORN_DEAD_RETRY_ATTEMPTS: usize = 3;

/// Run `git gc` under Git’s `gc.pid` lock. `--force` would override that lock and
/// `git maintenance` does not honour it. Avoid `--aggressive` because the write
/// lock stays held for the entire repack.
///
/// The repository’s local config still applies, so set two options explicitly.
/// Bare repositories normally lack reflogs. A two-week prune grace period
/// protects objects written by another process before its ref update, even if
/// `gc.pruneExpire` is set to `now`. With `--cruft` Git also packs young
/// unreachable objects, including our seed blobs, even if the repository disables
/// cruft packs.
const GC_ARGV: [&str; 4] = ["gc", "--quiet", GC_PRUNE_GRACE, "--cruft"];

/// Allow the repack ten minutes. It rewrites packs for the entire history even
/// when only a few recent objects triggered it. An incremental `git repack -d`
/// would leave unreachable seed blobs loose. Adding `--cruft` to include them
/// also restores the full repack cost.
const COMPACTION_GIT_TIMEOUT: Duration = Duration::from_secs(10 * 60);

/// Delay the next attempt for an hour after a failure or an ineffective repack.
/// Otherwise every note write could have to wait out a ten-minute timeout.
const COMPACTION_RETRY_BACKOFF: Duration = Duration::from_secs(60 * 60);

/// Keep Git’s default two-week grace period even when repository settings
/// override the default.
const GC_PRUNE_GRACE: &str = "--prune=2.weeks.ago";

/// Whether to repeat this command if the supervisor observes a possible startup
/// failure. On macOS an exited but unreaped child can look just like one killed
/// before it started. Choose `Retry` only if repeating a completed command is
/// safe.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
enum OnBornDead {
    /// Re-run, up to [`BORN_DEAD_RETRY_ATTEMPTS`].
    ///
    /// Only for an invocation whose replay is harmless *on its own merits* —
    /// either idempotent, or one git refuses outright the second time so a
    /// double-apply is impossible. The justification belongs at the call site,
    /// because it is a fact about that argv and not about this module.
    Retry,
    /// Report [`NotesRepoError::GitKilledBeforeCompletion`] instead of re-running.
    ///
    /// For an invocation that could double-apply. Unused today — every invocation
    /// below is replay-safe — but the variant is what makes `Retry` a claim
    /// rather than a default, and gives the next mutating command somewhere
    /// correct to land.
    #[expect(dead_code, reason = "the safe choice for a future mutating invocation")]
    Fail,
}

/// Deadline and maximum stdout size for one supervised Git command.
#[derive(Copy, Clone, Debug)]
struct GitLimits {
    timeout: Duration,
    stdout_cap: usize,
}

impl GitLimits {
    const fn production() -> Self {
        Self {
            timeout: NOTES_GIT_TIMEOUT,
            stdout_cap: NOTES_GIT_STDOUT_CAP,
        }
    }

    /// The bounds for the repack in [`NotesRepo::compact_if_needed`].
    ///
    /// Same output cap — `gc --quiet` prints nothing on success — and a longer
    /// deadline, for the reason [`COMPACTION_GIT_TIMEOUT`] gives.
    const fn compaction() -> Self {
        Self {
            timeout: COMPACTION_GIT_TIMEOUT,
            stdout_cap: NOTES_GIT_STDOUT_CAP,
        }
    }
}

/// The parent’s `PATH` captured when the repository opens. Tests can supply a
/// value without changing the process environment.
#[derive(Clone, Debug)]
pub(crate) struct InheritedEnv {
    path: Option<OsString>,
}

impl InheritedEnv {
    /// Capture the current process's `PATH`.
    pub(crate) fn from_process() -> Self {
        Self {
            path: std::env::var_os("PATH"),
        }
    }
}

/// Result of [`NotesRepo::write_note_if_absent`]. Either variant gives the target
/// ID to pass to [`NotesRepo::read_note`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum WriteOutcome {
    /// This call attached the note.
    Written(GitObjectId),
    /// The existing note remains unchanged. Its contents may differ from the
    /// supplied body.
    AlreadyPresent(GitObjectId),
}

/// What [`NotesRepo::compact_if_needed`] did after a note write.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum CompactionOutcome {
    /// Both counts fell below their thresholds, so Git did no packing.
    Skipped { counts: ObjectCounts },
    /// A recent attempt failed or made no progress. Wait `retry_in` before trying
    /// again. This call skipped even the measurements.
    Deferred { retry_in: Duration },
    /// Git finished repacking. Compare `before` and `after` to see whether each
    /// count that triggered the repack actually decreased.
    Compacted {
        before: ObjectCounts,
        after: ObjectCounts,
        trigger: compaction::CompactionTrigger,
    },
}

/// A validated bare repository for storing Git notes. Handles for the same
/// canonical path share a write lock within this process.
#[derive(Debug)]
pub struct NotesRepo {
    canonical_path: PathBuf,
    inherited_env: InheritedEnv,
}

impl NotesRepo {
    /// Open an existing bare SHA-1 repository. Require `HEAD`, the `objects` and
    /// `refs` directories, and `core.bare=true`. Reject a linked worktree with a
    /// `commondir` file.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, NotesRepoError> {
        Self::open_with_env(path.as_ref(), InheritedEnv::from_process())
    }

    fn open_with_env(path: &Path, inherited_env: InheritedEnv) -> Result<Self, NotesRepoError> {
        let canonical_path =
            path.canonicalize()
                .map_err(|source| NotesRepoError::Canonicalize {
                    path: path.to_path_buf(),
                    source,
                })?;
        validate_bare_layout(&canonical_path, &inherited_env)?;
        Ok(Self {
            canonical_path,
            inherited_env,
        })
    }

    /// Create a bare repository if `path` is missing or empty. For an existing
    /// nonempty directory, call [`Self::open`] without reinitialising it.
    pub fn init_or_open(path: impl AsRef<Path>) -> Result<Self, NotesRepoError> {
        let path = path.as_ref();
        let inherited_env = InheritedEnv::from_process();
        // Running git init --bare on an existing worktree could change core.bare
        // and break that checkout.
        let needs_init = match std::fs::read_dir(path) {
            Ok(mut entries) => entries.next().is_none(),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                std::fs::create_dir_all(path).map_err(|source| NotesRepoError::CreateDir {
                    path: path.to_path_buf(),
                    source,
                })?;
                true
            }
            Err(source) => {
                return Err(NotesRepoError::Io {
                    path: path.to_path_buf(),
                    source,
                });
            }
        };
        if needs_init {
            // `--object-format=sha1` is load-bearing: a host with
            // `init.defaultObjectFormat = sha256` (global config) or
            // `GIT_DEFAULT_HASH=sha256` (env) would otherwise produce
            // a SHA-256 repo that `open` rejects with
            // `UnsupportedObjectFormat`, leaving an unusable
            // directory on disk. Forcing the format keeps the wire-
            // level 40-hex `GitObjectId` invariant intact regardless
            // of the operator's global git setup.
            run_git(
                path,
                ["init", "--bare", "--quiet", "--object-format=sha1"],
                None,
                CaptureOutput::Discard,
                &inherited_env,
                // `git init` on an existing repo re-initialises it: same refs,
                // same objects, same config. Replay reaches the same state.
                OnBornDead::Retry,
            )?;
        }
        Self::open_with_env(path, inherited_env)
    }

    /// Canonical on-disk path the handle resolved to.
    pub fn path(&self) -> &Path {
        &self.canonical_path
    }

    /// Store the nonempty `body` byte for byte under `notes_ref`. Use a unique
    /// `seed` for each note, such as a run ID. The returned object ID identifies
    /// the seed and can be passed to [`Self::read_note`].
    ///
    /// An existing note at that target is an error. Use
    /// [`Self::write_note_if_absent`] if a retry should accept an existing note.
    pub fn write_note(
        &self,
        notes_ref: &NotesRef,
        seed: &[u8],
        body: &[u8],
    ) -> Result<GitObjectId, NotesRepoError> {
        // `git notes add -C <oid>` against Git's empty-blob OID
        // (`e69de29bb2d1d6434b8b29ae775ad8c2e48c5391`) succeeds without
        // attaching a note, so `write_note` would return a target OID
        // that `read_note` cannot read back. Rejecting empty bodies up
        // front turns the silent gap into a typed error at the only
        // writer.
        if body.is_empty() {
            return Err(NotesRepoError::EmptyBody);
        }
        let _guard = lock_notes_write(&self.canonical_path);
        let target_oid = hash_object_stdin(
            &self.canonical_path,
            seed,
            &self.inherited_env,
            HashWrite::Persist,
        )?;
        // Write the body as a blob first and reference it via `-C
        // <oid>`. `git notes add -F file` runs the body through
        // `stripspace` (strip trailing whitespace per line, collapse
        // blank lines) which corrupts arbitrary bytes — the envelope
        // is binary in general, so we have to bypass stripspace.
        // `-C <existing_blob_oid>` reuses the object verbatim and is
        // the documented escape hatch.
        let body_oid = hash_object_stdin(
            &self.canonical_path,
            body,
            &self.inherited_env,
            HashWrite::Persist,
        )?;
        self.notes_add(notes_ref, &body_oid, &target_oid)?;
        Ok(target_oid)
    }

    /// Attach a previously stored blob to a target. Git refuses to overwrite an
    /// existing note.
    fn notes_add(
        &self,
        notes_ref: &NotesRef,
        body_oid: &GitObjectId,
        target_oid: &GitObjectId,
    ) -> Result<(), NotesRepoError> {
        // Using -C preserves the original blob bytes, including whitespace and a
        // missing final newline. Retrying cannot overwrite a successful first
        // write because we omit --force.
        run_git(
            &self.canonical_path,
            [
                "-c",
                "user.name=bailiff",
                "-c",
                "user.email=bailiff@localhost",
                "notes",
                &format!("--ref={}", notes_ref.as_str()),
                "add",
                "-C",
                body_oid.as_str(),
                target_oid.as_str(),
            ],
            None,
            CaptureOutput::Discard,
            &self.inherited_env,
            OnBornDead::Retry,
        )
        .map(|_| ())
    }

    /// Attach a nonempty `body` only if this ref and seed have no note. Return
    /// [`WriteOutcome::AlreadyPresent`] for any existing note without comparing
    /// bodies.
    ///
    /// The check and write share a lock within this process. Another process can
    /// still win a race between them, in which case Git may report a write
    /// failure.
    pub fn write_note_if_absent(
        &self,
        notes_ref: &NotesRef,
        seed: &[u8],
        body: &[u8],
    ) -> Result<WriteOutcome, NotesRepoError> {
        if body.is_empty() {
            return Err(NotesRepoError::EmptyBody);
        }
        let _guard = lock_notes_write(&self.canonical_path);
        let target_oid = hash_object_stdin(
            &self.canonical_path,
            seed,
            &self.inherited_env,
            HashWrite::Persist,
        )?;
        if self.read_note_if_present(notes_ref, &target_oid)?.is_some() {
            return Ok(WriteOutcome::AlreadyPresent(target_oid));
        }
        let body_oid = hash_object_stdin(
            &self.canonical_path,
            body,
            &self.inherited_env,
            HashWrite::Persist,
        )?;
        self.notes_add(notes_ref, &body_oid, &target_oid)?;
        Ok(WriteOutcome::Written(target_oid))
    }

    /// Fetch the selected refs from a local repository without adding a named
    /// remote or following tags. Supply a UTF-8 path and at least one Git refspec
    /// in `source:destination` form, optionally prefixed by `+` to force the
    /// update.
    ///
    /// For example, Bailiff copies `refs/notes/writ/v1/*` under the same names.
    /// It can then read Writ’s notes with their original target IDs.
    pub fn fetch_from_remote(
        &self,
        source: impl AsRef<Path>,
        refspecs: &[&str],
    ) -> Result<(), NotesRepoError> {
        let source = source.as_ref();
        if refspecs.is_empty() {
            return Err(NotesRepoError::EmptyRefspecs);
        }
        let source_str = source
            .to_str()
            .ok_or_else(|| NotesRepoError::SourcePathNonUtf8 {
                path: source.to_path_buf(),
            })?;
        let _guard = lock_notes_write(&self.canonical_path);
        let mut args: Vec<&str> = vec!["fetch", "--no-tags", source_str];
        args.extend(refspecs.iter().copied());
        run_git(
            &self.canonical_path,
            args,
            None,
            CaptureOutput::Discard,
            &self.inherited_env,
            // A fetch of the same refspecs converges: it writes the same refs to
            // the same object ids, so a second run is a no-op.
            OnBornDead::Retry,
        )?;
        Ok(())
    }

    /// After a note write, check whether loose objects or pack files have reached
    /// [`CompactionThreshold::GIT_DEFAULT`]. If either has, run `git gc`
    /// synchronously and report both counts before and after the repack.
    ///
    /// This holds the repository’s write lock while measuring and repacking. The
    /// repack can take up to ten minutes. A failed attempt, or one that leaves a
    /// triggering count unchanged or higher, delays further attempts for an hour.
    /// A housekeeping failure leaves the preceding note write intact.
    ///
    /// Git can eventually prune an unreachable seed blob. A note remains readable
    /// because the notes tree uses the target ID as a key and retains the note
    /// body itself.
    pub fn compact_if_needed(&self) -> Result<CompactionOutcome, NotesRepoError> {
        self.compact_if_needed_with(CompactionThreshold::GIT_DEFAULT)
    }

    /// Measure loose objects with `git count-objects -v` and count eligible local
    /// packs separately. Take the same measurements before and after compaction.
    fn count_objects(&self) -> Result<ObjectCounts, NotesRepoError> {
        let stdout = run_git(
            &self.canonical_path,
            ["count-objects", "-v"],
            None,
            CaptureOutput::Capture,
            &self.inherited_env,
            // Read-only: it counts files and prints. Nothing to double-apply.
            OnBornDead::Retry,
        )?;
        let text = String::from_utf8(stdout)
            .map_err(|source| NotesRepoError::CountObjectsNonUtf8 { source })?;
        let loose_objects = compaction::parse_count_objects_verbose(&text)
            .map_err(|source| NotesRepoError::CountObjectsParse { source })?;
        Ok(ObjectCounts {
            loose_objects,
            packs: self.count_packs_towards_the_limit()?,
        })
    }

    /// Count indexed local packs that Git may consolidate. Git’s `packs:` total
    /// also includes packs protected by a `.keep` file.
    fn count_packs_towards_the_limit(&self) -> Result<compaction::PackCount, NotesRepoError> {
        self.count_packs_towards_the_limit_capped(MAX_PACK_DIR_ENTRIES)
    }

    /// [`Self::count_packs_towards_the_limit`] under a caller-chosen entry cap.
    ///
    /// Only tests want anything but [`MAX_PACK_DIR_ENTRIES`], and they want it
    /// for one reason: a cap whose only test is "we never reach it" is a cap
    /// nothing has exercised. The same shape, and the same reason, as
    /// `compact_if_needed_with_limits`.
    fn count_packs_towards_the_limit_capped(
        &self,
        max_entries: usize,
    ) -> Result<compaction::PackCount, NotesRepoError> {
        let pack_dir = self.canonical_path.join("objects").join("pack");
        let entries = match std::fs::read_dir(&pack_dir) {
            Ok(entries) => entries,
            Err(source) if source.kind() == std::io::ErrorKind::NotFound => {
                return Ok(compaction::PackCount::new(0));
            }
            Err(source) => {
                return Err(NotesRepoError::ReadPackDir {
                    path: pack_dir,
                    source,
                });
            }
        };
        let mut names = Vec::new();
        for entry in entries {
            let entry = entry.map_err(|source| NotesRepoError::ReadPackDir {
                path: pack_dir.clone(),
                source,
            })?;
            if names.len() >= max_entries {
                return Err(NotesRepoError::PackDirTooLarge {
                    path: pack_dir,
                    limit: max_entries,
                });
            }
            // A non-UTF-8 name cannot be one git wrote (pack names are hex plus
            // a known suffix), so it cannot be a pack or a keep marker and
            // skipping it changes no count. Counted against the cap anyway: the
            // cap bounds the *walk*, and a directory full of unreadable names
            // costs the same to walk as one full of readable ones.
            if let Some(name) = entry.file_name().to_str() {
                names.push(name.to_string());
            } else {
                names.push(String::new());
            }
        }
        Ok(compaction::count_packs_towards_the_limit(
            names.iter().map(String::as_str),
        ))
    }

    /// [`Self::compact_if_needed`] at a caller-chosen threshold. Only tests want
    /// anything other than [`CompactionThreshold::GIT_DEFAULT`]: one policy for
    /// every production caller is what stops the threshold drifting per call
    /// site, which is the same reason the git env recipe lives in one place.
    fn compact_if_needed_with(
        &self,
        threshold: CompactionThreshold,
    ) -> Result<CompactionOutcome, NotesRepoError> {
        self.compact_if_needed_with_limits(threshold, GitLimits::compaction())
    }

    /// [`Self::compact_if_needed_with`] under caller-chosen bounds on the repack.
    ///
    /// Only tests want anything other than [`GitLimits::compaction`], and they
    /// want it for one reason: the motivating failure is a repack killed at its
    /// deadline, which cannot otherwise be provoked without waiting that deadline
    /// out.
    fn compact_if_needed_with_limits(
        &self,
        threshold: CompactionThreshold,
        limits: GitLimits,
    ) -> Result<CompactionOutcome, NotesRepoError> {
        let mut state = lock_notes_write(&self.canonical_path);

        // Read once, under the lock, so the decision and the state it is recorded
        // against cannot disagree.
        let now = SystemTime::now();

        // Before any git runs, not after measuring: `count-objects` is itself an
        // invocation that can be the thing failing (a slow or damaged object
        // directory can hold it to the deadline), and a gate consulted after it
        // would leave exactly that cost on every request.
        if let Some(retry_in) = state.compaction_retry_in(&self.canonical_path, now) {
            return Ok(CompactionOutcome::Deferred { retry_in });
        }

        let outcome = self.attempt_compaction(threshold, limits);

        // The only place the gate is written. Deliberately not at the exits of
        // the attempt above: this rule has three failure paths to cover — the
        // measurement, the repack, and the measurement *after* the repack — and
        // writing it at each of them missed one twice. `attempt_compaction`
        // cannot record anything, because it is not given the state to record it
        // in, so there is no exit left that can forget.
        match &outcome {
            // Ran, and moved nothing. Worse than failing, because nothing else
            // here would stop the next request repacking again.
            Ok(CompactionOutcome::Compacted { before, after, .. })
                if !compaction::made_progress(*before, *after, threshold) =>
            {
                state.hold_off_compaction(&self.canonical_path, now);
            }
            // Cleared rather than left to expire: a repo that is packing
            // successfully must go on packing at whatever rate its loose-object
            // count demands.
            Ok(_) => state.allow_compaction(&self.canonical_path),
            Err(_) => state.hold_off_compaction(&self.canonical_path, now),
        }

        outcome
    }

    /// One compaction attempt: measure, decide, repack, measure again.
    ///
    /// Takes no lock and holds no state — [`Self::compact_if_needed_with`] has
    /// both, and interprets whatever this returns. That split is what makes the
    /// retry gate hard to get wrong: every `?` below is an exit this function
    /// could otherwise have had to remember to record.
    fn attempt_compaction(
        &self,
        threshold: CompactionThreshold,
        limits: GitLimits,
    ) -> Result<CompactionOutcome, NotesRepoError> {
        // Deliberately *not* under `limits`: the longer deadline is for the
        // repack, whose legitimate cost grows with total history. Counting loose
        // objects is a walk of the 256 fanout directories and has no such growth,
        // so widening its bound would only slow down the discovery that the
        // object directory is wedged.
        let counts = self.count_objects()?;

        match compaction::decide(counts, threshold) {
            CompactionDecision::Skip { counts } => Ok(CompactionOutcome::Skipped { counts }),
            CompactionDecision::Compact { counts, trigger } => {
                run_git_with_limits(
                    &self.canonical_path,
                    GC_ARGV,
                    None,
                    CaptureOutput::Discard,
                    &self.inherited_env,
                    limits,
                    // Convergent, and the one invocation here where that needs
                    // saying carefully. A `gc` killed partway leaves the repo
                    // consistent — it writes a new pack and only then unlinks the
                    // objects it copied — so a replay re-does work rather than
                    // double-applying anything. It cannot even collide with the
                    // child it is replacing: that child is dead, so the `gc.pid`
                    // it left behind names a pid that no longer exists and git
                    // treats the lock as stale.
                    OnBornDead::Retry,
                )?;

                // A `gc` can succeed and achieve nothing, so completion is
                // measured rather than assumed. Costs one `count-objects` against
                // a repo that was just packed; the caller decides what an
                // unmoved count means.
                let after = self.count_objects()?;
                Ok(CompactionOutcome::Compacted {
                    before: counts,
                    after,
                    trigger,
                })
            }
        }
    }

    /// Return the exact bytes of the note, including any trailing whitespace. A
    /// missing note is an error. The caller must verify any signature.
    pub fn read_note(
        &self,
        notes_ref: &NotesRef,
        target_oid: &GitObjectId,
    ) -> Result<Vec<u8>, NotesRepoError> {
        // `git notes show` writes the note blob verbatim
        // (`fwrite(buf, 1, size, stdout)` — no implicit trailing
        // newline), and our `write_note` references the body via
        // `-C <blob_oid>` so no stripspace runs on the input side
        // either. The round-trip is byte-exact.
        run_git(
            &self.canonical_path,
            [
                "notes",
                &format!("--ref={}", notes_ref.as_str()),
                "show",
                target_oid.as_str(),
            ],
            None,
            CaptureOutput::Capture,
            &self.inherited_env,
            // Read-only: nothing to double-apply.
            OnBornDead::Retry,
        )
    }

    /// Return the same bytes as [`Self::read_note`], or `Ok(None)` if the ref or
    /// note is absent. Other Git failures remain errors.
    pub fn read_note_if_present(
        &self,
        notes_ref: &NotesRef,
        target_oid: &GitObjectId,
    ) -> Result<Option<Vec<u8>>, NotesRepoError> {
        // Git reports the same diagnostic for both ways a note can be missing. An
        // unsuccessful exit alone might also mean a permissions error.
        match self.read_note(notes_ref, target_oid) {
            Ok(body) => Ok(Some(body)),
            Err(NotesRepoError::GitFailed { stderr, .. })
                if stderr.contains("no note found for object") =>
            {
                Ok(None)
            }
            Err(err) => Err(err),
        }
    }

    /// Look up a note using the same `seed` bytes the writer supplied. Return
    /// `Ok(None)` when no note exists. This lookup also works on a read-only
    /// repository.
    pub fn read_note_at_seed(
        &self,
        notes_ref: &NotesRef,
        seed: &[u8],
    ) -> Result<Option<Vec<u8>>, NotesRepoError> {
        // `HashWrite::Dry`: probing for an undecided plan must not
        // pollute the repo with an unreachable seed blob, and must
        // not fail if the repo is read-only. The OID is identical
        // either way; only the persistence side effect differs.
        let target_oid = hash_object_stdin(
            &self.canonical_path,
            seed,
            &self.inherited_env,
            HashWrite::Dry,
        )?;
        self.read_note_if_present(notes_ref, &target_oid)
    }

    /// List matching refs in Git’s lexicographic order. Include the trailing
    /// slash to restrict the search to one directory. For example,
    /// `refs/notes/foo/` excludes `refs/notes/foo2`.
    ///
    /// No matches returns an empty vector. An invalid ref reported by Git is an
    /// error, since dropping it could hide a damaged repository.
    pub fn list_refs_under_prefix(&self, prefix: &str) -> Result<Vec<NotesRef>, NotesRepoError> {
        let (stdout, stderr) = run_git_capturing_stderr(
            &self.canonical_path,
            ["for-each-ref", "--format=%(refname)", prefix],
            None,
            CaptureOutput::Capture,
            &self.inherited_env,
            // Read-only: nothing to double-apply.
            OnBornDead::Retry,
        )?;
        // `git for-each-ref --format=%(refname)` drops a row from
        // stdout (no `<missing>` placeholder) while writing a
        // warning to stderr and exiting 0 whenever it can't
        // enumerate a ref. The known shapes today are:
        //
        //   - `warning: ignoring ref with broken name <name>`
        //     — refname fails check-ref-format (e.g. ASCII
        //     whitespace, control char, `..` traversal).
        //   - `warning: ignoring broken ref <name>`
        //     — refname is fine but the ref's contents won't
        //     parse as a git object name.
        //
        // Without inspecting stderr the helper would return the
        // surviving rows and silently mask the broken one — which
        // is exactly the corruption-to-missing-row data loss this
        // primitive must surface. `for-each-ref` is documented as
        // silent on success, so we treat any non-empty stderr as
        // a corruption signal uniformly. That way today's known
        // shapes and any future-version shape both surface as the
        // same `ForEachRefStderr` error rather than silently
        // regressing on the property.
        let stderr_text = String::from_utf8_lossy(&stderr);
        let stderr_trimmed = stderr_text.trim();
        if !stderr_trimmed.is_empty() {
            return Err(NotesRepoError::ForEachRefStderr {
                stderr: stderr_trimmed.to_string(),
            });
        }
        let text = String::from_utf8(stdout)
            .map_err(|source| NotesRepoError::ForEachRefNonUtf8 { source })?;
        let mut refs = Vec::new();
        for line in text.lines() {
            if line.is_empty() {
                continue;
            }
            let nref = NotesRef::try_new(line).map_err(|source| {
                NotesRepoError::ForEachRefRefnameInvalid {
                    raw: line.to_string(),
                    source,
                }
            })?;
            refs.push(nref);
        }
        Ok(refs)
    }
}

fn validate_bare_layout(path: &Path, env: &InheritedEnv) -> Result<(), NotesRepoError> {
    let head = path.join("HEAD");
    if !head.is_file() {
        return Err(NotesRepoError::MissingHead {
            path: path.to_path_buf(),
        });
    }
    let objects = path.join("objects");
    if !is_dir(&objects) {
        return Err(NotesRepoError::MissingObjectsDir { path: objects });
    }
    let refs = path.join("refs");
    if !is_dir(&refs) {
        return Err(NotesRepoError::MissingRefsDir { path: refs });
    }
    // `commondir` at the top level of a worktree points at the shared
    // dir of the parent repo; in a healthy standalone bare repo it
    // does not exist. `symlink_metadata` (lstat) detects the file
    // without following a symlink so a worktree pointing into the
    // repo cannot smuggle itself in as a bare layout.
    let commondir = path.join("commondir");
    match std::fs::symlink_metadata(&commondir) {
        Ok(_) => {
            return Err(NotesRepoError::Worktree { path: commondir });
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(source) => {
            return Err(NotesRepoError::Io {
                path: commondir,
                source,
            });
        }
    }
    match git_config_get_bool(path, "core.bare", env)? {
        Some(true) => {}
        other => return Err(NotesRepoError::NotBare { value: other }),
    }
    if let Some(fmt) = git_config_get(path, "extensions.objectformat", env)?
        && fmt != "sha1"
    {
        return Err(NotesRepoError::UnsupportedObjectFormat { value: fmt });
    }
    Ok(())
}

fn is_dir(p: &Path) -> bool {
    std::fs::metadata(p).map(|m| m.is_dir()).unwrap_or(false)
}

#[derive(Copy, Clone, Eq, PartialEq)]
enum CaptureOutput {
    Discard,
    Capture,
}

/// Build a `Command` that runs `git` against `repo` with all host
/// configuration neutralised.
///
/// `env_clear` strips every inherited env var — `GIT_DIR`,
/// `GIT_WORK_TREE`, `GIT_OBJECT_DIRECTORY`, `GIT_DEFAULT_HASH`, and
/// the config-source overrides — so a hostile or just unusual parent
/// can never redirect or reconfigure the child. We then re-apply the
/// shared hardened recipe (`writ_core::git_env`) plus `PATH` so the
/// git binary itself remains discoverable.
///
/// `--git-dir=<repo>` is load-bearing alongside the env scrub:
/// implicit `-C <bare-repo>` discovery fails on hosts hardened
/// with `safe.bareRepository=explicit`, so we point git at the
/// repo by absolute path and never rely on directory walking.
/// This also makes `git init` write to exactly `<repo>` regardless
/// of how the operator's defaults would otherwise steer it.
fn prepare_git_command(repo: &Path, env: &InheritedEnv) -> Command {
    let mut command = Command::new("git");
    command.env_clear();
    if let Some(path) = env.path.as_ref() {
        command.env("PATH", path);
    }
    // Via the shared applier, not the constant: the recipe includes a *removal*
    // (`GIT_CONFIG`, which `git config` honours as `--file`) that a name/value
    // loop cannot express. `env_clear` above already covers it, but this module
    // runs `git config --local --get` to validate the repo, so the belt and
    // braces are cheap and the applier keeps the recipe whole in one place.
    writ_core::git_env::apply_clean_git_config(&mut command);
    let mut git_dir_arg = OsString::from("--git-dir=");
    git_dir_arg.push(repo);
    command.arg(git_dir_arg);
    command
}

fn run_git<'a, I>(
    repo: &Path,
    args: I,
    stdin_input: Option<&[u8]>,
    capture: CaptureOutput,
    env: &InheritedEnv,
    on_born_dead: OnBornDead,
) -> Result<Vec<u8>, NotesRepoError>
where
    I: IntoIterator<Item = &'a str>,
{
    run_git_capturing_stderr(repo, args, stdin_input, capture, env, on_born_dead)
        .map(|(stdout, _stderr)| stdout)
}

/// [`run_git`] under caller-chosen bounds.
///
/// One production caller — the repack in [`NotesRepo::compact_if_needed`], which
/// is the only command here whose legitimate cost grows with the repo's total
/// history. Everything else takes [`GitLimits::production`].
fn run_git_with_limits<'a, I>(
    repo: &Path,
    args: I,
    stdin_input: Option<&[u8]>,
    capture: CaptureOutput,
    env: &InheritedEnv,
    limits: GitLimits,
    on_born_dead: OnBornDead,
) -> Result<Vec<u8>, NotesRepoError>
where
    I: IntoIterator<Item = &'a str>,
{
    run_git_capturing_stderr_with_limits(
        repo,
        args,
        stdin_input,
        capture,
        env,
        limits,
        on_born_dead,
    )
    .map(|(stdout, _stderr)| stdout)
}

/// Variant of [`run_git`] that hands the caller both stdout and the
/// captured stderr on success. Most callers never need stderr on the
/// happy path — git prints to it only on warnings — but a few do.
/// `git for-each-ref` emits `warning: ignoring ref with broken name`
/// to stderr while exiting 0 when it encounters a loose ref whose
/// name fails `check-ref-format` (e.g. an operator hand-planted a
/// refname containing ASCII whitespace). That warning is a corruption
/// signal we have to surface; discarding stderr on success would let
/// it masquerade as "no rows here", so this helper exposes the bytes
/// and the caller decides.
///
/// Every invocation is supervised: stdin, stdout, and stderr are driven by one
/// non-blocking event loop, the whole call is bounded by
/// [`NOTES_GIT_TIMEOUT`], both captures are byte-capped, and the child's process
/// group is SIGKILLed on the way out so no helper it forked can outlive it or
/// hold a captured pipe open. Concurrent drains are what keep a child that
/// floods one stream from deadlocking against the other: `git for-each-ref` over
/// a heavily corrupted ref namespace emits one warning per broken ref and easily
/// exceeds the platform pipe-buffer size (64 KiB on Linux).
fn run_git_capturing_stderr<'a, I>(
    repo: &Path,
    args: I,
    stdin_input: Option<&[u8]>,
    capture: CaptureOutput,
    env: &InheritedEnv,
    on_born_dead: OnBornDead,
) -> Result<(Vec<u8>, Vec<u8>), NotesRepoError>
where
    I: IntoIterator<Item = &'a str>,
{
    run_git_capturing_stderr_with_limits(
        repo,
        args,
        stdin_input,
        capture,
        env,
        GitLimits::production(),
        on_born_dead,
    )
}

fn run_git_capturing_stderr_with_limits<'a, I>(
    repo: &Path,
    args: I,
    stdin_input: Option<&[u8]>,
    capture: CaptureOutput,
    env: &InheritedEnv,
    limits: GitLimits,
    on_born_dead: OnBornDead,
) -> Result<(Vec<u8>, Vec<u8>), NotesRepoError>
where
    I: IntoIterator<Item = &'a str>,
{
    let args: Vec<&str> = args.into_iter().collect();
    let mut command = prepare_git_command(repo, env);
    command.args(&args);
    let stdout_mode = match capture {
        CaptureOutput::Discard => StdoutMode::Discard,
        CaptureOutput::Capture => StdoutMode::Capture {
            byte_cap: limits.stdout_cap,
        },
    };

    let owned_args = || -> Vec<String> { args.iter().map(|s| (*s).to_string()).collect() };
    let (status, stdout, stderr) = supervised_git(
        &mut command,
        limits,
        stdin_input,
        stdout_mode,
        owned_args,
        on_born_dead,
    )?;
    if !status.success() {
        return Err(NotesRepoError::GitFailed {
            args: owned_args(),
            status,
            stderr: String::from_utf8_lossy(&stderr).into_owned(),
        });
    }
    Ok((stdout, stderr))
}

/// Supervise Git with the supplied retry policy. Return its exit status so
/// callers can interpret it. For example, `git config` uses exit code 1 for an
/// unset key.
fn supervised_git(
    command: &mut Command,
    limits: GitLimits,
    stdin_input: Option<&[u8]>,
    stdout_mode: StdoutMode,
    args: impl Fn() -> Vec<String>,
    on_born_dead: OnBornDead,
) -> Result<(ExitStatus, Vec<u8>, Vec<u8>), NotesRepoError> {
    supervised_git_probed(
        command,
        limits,
        stdin_input,
        stdout_mode,
        args,
        on_born_dead,
        process_supervisor::pid_absent_when_probed,
    )
}

/// [`supervised_git`] with an injectable born-dead probe.
///
/// A genuinely born-dead child cannot be forged on demand — the kernel decides —
/// so a test that wants to drive the retry supplies its own probe. Explicit
/// argument rather than hidden indirection; [`supervised_git`] is the only
/// production caller.
fn supervised_git_probed(
    command: &mut Command,
    limits: GitLimits,
    stdin_input: Option<&[u8]>,
    stdout_mode: StdoutMode,
    args: impl Fn() -> Vec<String>,
    on_born_dead: OnBornDead,
    mut probe: impl FnMut(u32) -> bool,
) -> Result<(ExitStatus, Vec<u8>, Vec<u8>), NotesRepoError> {
    for attempt in 0..BORN_DEAD_RETRY_ATTEMPTS {
        let outcome = process_supervisor::run_supervised_blocking_probed(
            command,
            limits.timeout,
            stdin_input,
            stdout_mode,
            StderrMode::Capture,
            &mut probe,
        )
        .map_err(|source| supervisor_error_to_notes_error(source, args()))?;

        return match outcome {
            SupervisedOutcome::Exited {
                status,
                stdout,
                stderr,
                born_dead_signature,
            } => {
                if born_dead_signature {
                    match on_born_dead {
                        OnBornDead::Retry if attempt + 1 < BORN_DEAD_RETRY_ATTEMPTS => continue,
                        OnBornDead::Retry => {}
                        // We cannot tell whether this child took effect, so we
                        // decline to guess in either direction: not a silent
                        // replay, and not a success either.
                        OnBornDead::Fail => {
                            return Err(NotesRepoError::GitKilledBeforeCompletion { args: args() });
                        }
                    }
                }
                Ok((status, stdout, stderr))
            }
            SupervisedOutcome::TimedOut => Err(NotesRepoError::GitTimedOut {
                args: args(),
                timeout: limits.timeout,
            }),
            SupervisedOutcome::StdoutCapExceeded { cap } => {
                Err(NotesRepoError::GitStdoutCapExceeded { args: args(), cap })
            }
        };
    }
    unreachable!("the final attempt returns rather than continuing")
}

/// Map a supervisor failure onto this module's error type. The distinction the
/// callers care about is spawn-vs-everything-else: a refused spawn means git
/// never ran (so the repo is untouched), whereas the rest happened mid-flight.
fn supervisor_error_to_notes_error(err: SupervisorError, args: Vec<String>) -> NotesRepoError {
    match err {
        SupervisorError::Spawn(source) => NotesRepoError::GitSpawn { source },
        SupervisorError::Wait(source) => NotesRepoError::GitWait { source },
        // Preserve the pre-supervisor error shapes for these two, because callers
        // (and tests) distinguish them: a partial stdin delivery was
        // `GitStdinWrite`, and a failed output read was `GitWait`. Both mean the
        // command's data is incomplete, which must never look like success —
        // `hash-object --stdin` returning the id of a truncated body would
        // silently corrupt what the note attests.
        SupervisorError::StdinWrite { source, .. } => NotesRepoError::GitStdinWrite { source },
        SupervisorError::CaptureRead(source) => NotesRepoError::GitWait { source },
        other => NotesRepoError::GitSupervision {
            args,
            detail: other.to_string(),
        },
    }
}

fn git_config_get_bool(
    repo: &Path,
    key: &str,
    env: &InheritedEnv,
) -> Result<Option<bool>, NotesRepoError> {
    // `--local` is load-bearing: without it, `git config --get`
    // also reads `~/.gitconfig` and the system config, so a global
    // `core.bare = true` would let any directory with HEAD/objects/
    // refs pass validation, and a global `extensions.objectformat =
    // sha256` would reject a valid SHA-1 repo. The layout checks
    // are about the on-disk repo only.
    let output = run_git_config(repo, ["--local", "--bool", "--get", key], env)?;
    let Some(raw) = output else { return Ok(None) };
    let trimmed = raw.trim();
    match trimmed {
        "true" => Ok(Some(true)),
        "false" => Ok(Some(false)),
        other => Err(NotesRepoError::ConfigBoolUnparseable {
            key: key.to_string(),
            got: other.to_string(),
        }),
    }
}

fn git_config_get(
    repo: &Path,
    key: &str,
    env: &InheritedEnv,
) -> Result<Option<String>, NotesRepoError> {
    let output = run_git_config(repo, ["--local", "--get", key], env)?;
    Ok(output.map(|s| s.trim().to_string()))
}

fn run_git_config<'a>(
    repo: &Path,
    config_args: impl IntoIterator<Item = &'a str>,
    env: &InheritedEnv,
) -> Result<Option<String>, NotesRepoError> {
    // Supervised like every other git call here. This is the one command whose
    // *non-zero* exit is not necessarily an error (exit 1 means "key unset"), so
    // it cannot share `run_git_capturing_stderr`'s success check — but it gets
    // the identical timeout, caps, and process-group kill rather than its own
    // weaker discipline.
    let mut command = prepare_git_command(repo, env);
    command.arg("config");
    for arg in config_args {
        command.arg(arg);
    }
    let args = || vec!["config".to_string()];
    let limits = GitLimits::production();
    let (status, stdout, stderr) = supervised_git(
        &mut command,
        limits,
        None,
        StdoutMode::Capture {
            byte_cap: limits.stdout_cap,
        },
        args,
        // `config --get` only reads.
        OnBornDead::Retry,
    )?;

    if status.success() {
        let s =
            String::from_utf8(stdout).map_err(|source| NotesRepoError::ConfigNonUtf8 { source })?;
        Ok(Some(s))
    } else if status.code() == Some(1) {
        // Per `git config(1)`, exit code 1 means the key is not set.
        // Any other non-zero exit is an actual error.
        Ok(None)
    } else {
        Err(NotesRepoError::GitFailed {
            args: args(),
            status,
            stderr: String::from_utf8_lossy(&stderr).into_owned(),
        })
    }
}

/// Whether `hash_object_stdin` persists the resulting blob in the
/// object database (`git hash-object -w`) or just returns the OID
/// without writing it. The OID is identical either way; only the
/// side effect of materialising the blob differs.
///
/// Write callers need [`Self::Persist`] because the body blob the
/// note attaches to via `notes add -C <blob_oid>` must be
/// resolvable at the time of the attach. Read callers — which only
/// need the OID to look up the notes-tree entry — use [`Self::Dry`]
/// so probing for an absent note does not pollute the repo with
/// unreachable seed blobs, and so the operation works against a
/// read-only mirror.
#[derive(Copy, Clone, Eq, PartialEq)]
enum HashWrite {
    Persist,
    Dry,
}

fn hash_object_stdin(
    repo: &Path,
    bytes: &[u8],
    env: &InheritedEnv,
    write: HashWrite,
) -> Result<GitObjectId, NotesRepoError> {
    let args: &[&str] = match write {
        HashWrite::Persist => &["hash-object", "-w", "--stdin"],
        HashWrite::Dry => &["hash-object", "--stdin"],
    };
    let stdout = run_git(
        repo,
        args.iter().copied(),
        Some(bytes),
        CaptureOutput::Capture,
        env,
        // Content-addressed: `hash-object -w` on the same bytes writes the same
        // object at the same id, so a replay is idempotent by construction.
        OnBornDead::Retry,
    )?;
    let s =
        String::from_utf8(stdout).map_err(|source| NotesRepoError::HashObjectNonUtf8 { source })?;
    let trimmed = s.trim();
    GitObjectId::new(trimmed).map_err(|source| NotesRepoError::HashObjectParse {
        raw: trimmed.to_string(),
        source,
    })
}

/// The compaction retry gate's deadline, in the repo it applies to.
///
/// A plain file of decimal milliseconds since the Unix epoch. In a bare repo
/// git ignores names it does not know, and the leading dot keeps it out of the
/// way of anything listing the layout.
const COMPACTION_RETRY_FILE: &str = ".writ-compaction-retry-after";

/// State accessed only while holding the repository’s write lock. Persist the
/// retry time in the repository so it survives daemon restarts and separate
/// Bailiff invocations.
#[derive(Debug)]
struct NotesRepoState;

impl NotesRepoState {
    /// Return the remaining delay, if any. Missing or unreadable state allows
    /// another attempt. Ignore times more than one backoff interval ahead, since
    /// the system clock may have moved.
    fn compaction_retry_in(&self, repo: &Path, now: SystemTime) -> Option<Duration> {
        let raw = std::fs::read_to_string(repo.join(COMPACTION_RETRY_FILE)).ok()?;
        let millis: u64 = raw.trim().parse().ok()?;
        let until = SystemTime::UNIX_EPOCH.checked_add(Duration::from_millis(millis))?;
        let remaining = until.duration_since(now).ok()?;
        (remaining <= COMPACTION_RETRY_BACKOFF).then_some(remaining)
    }

    /// Close the gate for `COMPACTION_RETRY_BACKOFF` from `now`.
    ///
    /// Best-effort: a repo whose gate cannot be written is one where compaction
    /// will simply be attempted again, which is the behaviour writ had before
    /// the gate existed. Failing the caller's operation — whose note is already
    /// durable — over housekeeping bookkeeping would be the wrong trade.
    fn hold_off_compaction(&mut self, repo: &Path, now: SystemTime) {
        let until = now + COMPACTION_RETRY_BACKOFF;
        let Ok(since_epoch) = until.duration_since(SystemTime::UNIX_EPOCH) else {
            return;
        };
        if let Err(err) = std::fs::write(
            repo.join(COMPACTION_RETRY_FILE),
            since_epoch.as_millis().to_string(),
        ) {
            tracing::warn!(%err, "could not record the compaction retry gate");
        }
    }

    /// Open the gate. Absence is the open state, so removal is the whole job.
    fn allow_compaction(&mut self, repo: &Path) {
        match std::fs::remove_file(repo.join(COMPACTION_RETRY_FILE)) {
            Ok(()) => {}
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(err) => tracing::warn!(%err, "could not clear the compaction retry gate"),
        }
    }
}

fn lock_notes_write(canonical_path: &Path) -> MutexGuard<'static, NotesRepoState> {
    static REGISTRY: OnceLock<Mutex<HashMap<PathBuf, &'static Mutex<NotesRepoState>>>> =
        OnceLock::new();
    let registry = REGISTRY.get_or_init(|| Mutex::new(HashMap::new()));
    let mutex_ref: &'static Mutex<NotesRepoState> = {
        let mut guard = registry
            .lock()
            .expect("notes-write registry mutex poisoned");
        if let Some(m) = guard.get(canonical_path) {
            m
        } else {
            // Leaking a `Box<Mutex<_>>` once per distinct repo
            // gives every handle a `'static` reference to share.
            // The number of distinct repos in a single process is
            // bounded by deployment shape (one per daemon today,
            // perhaps a handful in tests) so the leak is negligible.
            let leaked: &'static Mutex<NotesRepoState> =
                Box::leak(Box::new(Mutex::new(NotesRepoState)));
            guard.insert(canonical_path.to_path_buf(), leaked);
            leaked
        }
    };
    // A poisoned per-repo mutex means a previous note-write call
    // panicked while holding the lock — there is no recovery story
    // beyond letting the panic propagate, so unwrap rather than
    // silently re-acquiring a poisoned guard.
    mutex_ref
        .lock()
        .expect("per-repo notes-write mutex poisoned")
}

/// Why a repository could not be opened, read, updated or compacted.
#[derive(Debug, thiserror::Error)]
pub enum NotesRepoError {
    #[error("cannot canonicalise repo path {path:?}: {source}")]
    Canonicalize {
        path: PathBuf,
        source: std::io::Error,
    },
    #[error("cannot create repo directory {path:?}: {source}")]
    CreateDir {
        path: PathBuf,
        source: std::io::Error,
    },
    #[error("repo missing HEAD file at {path:?}")]
    MissingHead { path: PathBuf },
    #[error("repo missing objects directory at {path:?}")]
    MissingObjectsDir { path: PathBuf },
    #[error("repo missing refs directory at {path:?}")]
    MissingRefsDir { path: PathBuf },
    #[error("worktree marker {path:?} present; NotesRepo requires a standalone bare repo")]
    Worktree { path: PathBuf },
    #[error("repo has core.bare={value:?}, expected core.bare=true")]
    NotBare { value: Option<bool> },
    #[error("repo has extensions.objectformat={value:?}; NotesRepo only supports sha1")]
    UnsupportedObjectFormat { value: String },
    #[error("git config --bool --get {key} returned non-bool {got:?}")]
    ConfigBoolUnparseable { key: String, got: String },
    #[error("git config output is not valid UTF-8: {source}")]
    ConfigNonUtf8 { source: std::string::FromUtf8Error },
    #[error("git hash-object output is not valid UTF-8: {source}")]
    HashObjectNonUtf8 { source: std::string::FromUtf8Error },
    #[error("git count-objects output is not valid UTF-8: {source}")]
    CountObjectsNonUtf8 { source: std::string::FromUtf8Error },
    #[error("git count-objects -v output could not be read: {source}")]
    CountObjectsParse {
        #[source]
        source: compaction::CountObjectsParseError,
    },
    /// The pack directory could not be listed. An error rather than "assume
    /// zero packs": zero reads as "nothing to compact", which would disable half
    /// the policy silently. (A *missing* directory is not this — git creates it
    /// lazily, so absent means genuinely no packs.)
    #[error("pack directory {path} could not be read: {source}")]
    ReadPackDir {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    /// The pack directory holds more entries than the module's scan cap.
    /// Refusing beats guessing: a saturated count would read as "far over the
    /// pack threshold" and provoke a full `gc` on a directory that needs an
    /// operator, while the error closes the retry gate and leaves the repo
    /// exactly as compaction found it.
    #[error(
        "pack directory {path} holds more than {limit} entries; it needs an operator, not a gc"
    )]
    PackDirTooLarge { path: PathBuf, limit: usize },
    #[error("git hash-object produced unparseable OID {raw:?}: {source}")]
    HashObjectParse {
        raw: String,
        source: GitObjectIdError,
    },
    #[error("filesystem error at {path:?}: {source}")]
    Io {
        path: PathBuf,
        source: std::io::Error,
    },
    #[error("note body must be non-empty")]
    EmptyBody,
    #[error("fetch refspec list must be non-empty")]
    EmptyRefspecs,
    #[error("fetch source path {path:?} is not valid UTF-8")]
    SourcePathNonUtf8 { path: PathBuf },
    #[error("git command could not be spawned: {source}")]
    GitSpawn { source: std::io::Error },
    #[error("git command stdin write failed: {source}")]
    GitStdinWrite { source: std::io::Error },
    #[error("git command wait/drain failed: {source}")]
    GitWait { source: std::io::Error },
    #[error("git {args:?} exited with {status}: {stderr}")]
    GitFailed {
        args: Vec<String>,
        status: ExitStatus,
        stderr: String,
    },
    #[error("git {args:?} did not finish within {timeout:?}; its process group was killed")]
    GitTimedOut {
        args: Vec<String>,
        timeout: Duration,
    },
    #[error(
        "git {args:?} was killed before it could report an outcome, and whether it took effect is unknown; not replaying it"
    )]
    GitKilledBeforeCompletion { args: Vec<String> },
    #[error(
        "git {args:?} wrote more than the {cap}-byte stdout capture cap; its process group was killed and the output discarded"
    )]
    GitStdoutCapExceeded { args: Vec<String>, cap: usize },
    #[error("git {args:?} could not be supervised: {detail}")]
    GitSupervision { args: Vec<String>, detail: String },
    #[error("git for-each-ref output is not valid UTF-8: {source}")]
    ForEachRefNonUtf8 { source: std::string::FromUtf8Error },
    #[error("git for-each-ref returned refname {raw:?} that fails validation: {source}")]
    ForEachRefRefnameInvalid { raw: String, source: NotesRefError },
    #[error("git for-each-ref wrote to stderr (corruption signal): {stderr}")]
    ForEachRefStderr { stderr: String },
}

pub mod compaction;

#[cfg(test)]
mod tests;
