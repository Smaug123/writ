//! Keep two commands from acting on the same plan at once.
//!
//! For example, suppose two processes try to implement one plan. Both could
//! read the same history and choose the same attempt number. Both agents
//! could then submit pushes for review, but Bailiff could only record one
//! result. Hold a [`PlanGuard`] from the first check of the plan’s state
//! until you’ve written the note.
//! The second command then sees the first attempt when it chooses a number.
//!
//! Agents working on different plans can run at the same time. The Git
//! operations that update their shared repository take a separate, shorter
//! lock. Whenever you need both locks, take the plan lock first.

use std::fs::File;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use tokio::task::JoinError;

use writ::notes_repo::NotesRepo;

use crate::bailiff_plan_note::PlanId;

/// Directory for bailiff’s lockfiles inside its bare Git repository.
const LOCK_DIR: &str = "bailiff-locks";

/// Exclusive access to a plan across tasks and processes.
///
/// Keep the guard while you run the agent and use [`Self::run_blocking`] for
/// Git operations. Drop the guard when you’ve recorded the result.
pub struct PlanGuard {
    // The file holds the lock. During run_blocking the task owns the file.
    // After a successful join we put it back here.
    lockfile: Option<File>,
    repo: Arc<NotesRepo>,
}

impl PlanGuard {
    /// Wait for exclusive access to `plan_id`. Contention causes a wait
    /// without a timeout. Returns an error if the lockfile can’t be opened or
    /// locked, or if the worker task fails.
    pub async fn acquire(repo: Arc<NotesRepo>, plan_id: PlanId) -> Result<Self, PlanGuardError> {
        let repo_path = repo.path().to_path_buf();
        let mut backoff = POLL_INITIAL;
        let mut announced = false;
        loop {
            let path = repo_path.clone();
            // If waiters blocked workers until the lock became available, the
            // holder could run out of workers to write its note and release
            // the lock. Try once, then wait on a timer.
            let attempt =
                tokio::task::spawn_blocking(move || try_acquire_plan_lockfile(&path, plan_id))
                    .await
                    .map_err(|source| PlanGuardError::LockTaskFailed { plan_id, source })??;
            if let Some(lockfile) = attempt {
                return Ok(Self {
                    lockfile: Some(lockfile),
                    repo,
                });
            }
            if !announced {
                // An agent run can take minutes. Explain the delay once.
                tracing::warn!(
                    %plan_id,
                    "waiting for another bailiff workflow to release this plan",
                );
                announced = true;
            }
            tokio::time::sleep(backoff).await;
            backoff = (backoff * 2).min(POLL_MAX);
        }
    }

    /// Run `work` on a blocking thread while holding the plan lock. If the
    /// calling future is cancelled during the work, the lock stays held until
    /// the worker finishes.
    ///
    /// Discard this guard if the call is cancelled or returns a
    /// [`JoinError`].
    ///
    /// # Panics
    ///
    /// Calling this method again after losing the lock panics.
    pub async fn run_blocking<F, R>(&mut self, work: F) -> Result<R, JoinError>
    where
        F: FnOnce(&NotesRepo) -> R + Send + 'static,
        R: Send + 'static,
    {
        // Cancelling an async caller doesn’t stop a running blocking task.
        // Transfer the file to that task so it keeps the lock for as long as
        // it uses the repository.
        let lockfile = self
            .lockfile
            .take()
            .expect("PlanGuard invariant: the lockfile is Some outside run_blocking");
        let repo = Arc::clone(&self.repo);
        let (lockfile, result) = tokio::task::spawn_blocking(move || {
            let r = work(&repo);
            (lockfile, r)
        })
        .await?;
        self.lockfile = Some(lockfile);
        Ok(result)
    }
}

// Keep the first retry quick and cap the delay after a long agent run.
const POLL_INITIAL: std::time::Duration = std::time::Duration::from_millis(20);
const POLL_MAX: std::time::Duration = std::time::Duration::from_millis(500);

/// Try to lock one plan. `Ok(None)` means another command holds the lock.
fn try_acquire_plan_lockfile(
    repo_path: &Path,
    plan_id: PlanId,
) -> Result<Option<File>, PlanGuardError> {
    let dir = repo_path.join(LOCK_DIR);
    std::fs::create_dir_all(&dir).map_err(|source| PlanGuardError::OpenLockfile {
        path: dir.clone(),
        source,
    })?;
    let path = dir.join(format!("{plan_id}.lock"));
    let file = std::fs::OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(false)
        .open(&path)
        .map_err(|source| PlanGuardError::OpenLockfile {
            path: path.clone(),
            source,
        })?;
    match file.try_lock() {
        Ok(()) => Ok(Some(file)),
        Err(std::fs::TryLockError::WouldBlock) => Ok(None),
        Err(std::fs::TryLockError::Error(source)) => {
            Err(PlanGuardError::OpenLockfile { path, source })
        }
    }
}

// Plan lockfiles start with a UUID, so this name can’t collide with one.
const REPO_MUTATION_LOCK: &str = "_repo-mutation.lock";

/// Wait for exclusive access to the repository on a blocking thread. If you
/// also need a plan lock, take it first. Keep this lock across the fetch,
/// reads and note write, and release it before running an agent.
pub(crate) fn lock_repo_mutations(repo: &NotesRepo) -> Result<File, PlanGuardError> {
    // A fetch for one plan can interfere with a note write for another. The
    // mutex inside NotesRepo only protects writers in one process.
    let dir = repo.path().join(LOCK_DIR);
    std::fs::create_dir_all(&dir).map_err(|source| PlanGuardError::OpenLockfile {
        path: dir.clone(),
        source,
    })?;
    let path = dir.join(REPO_MUTATION_LOCK);
    let file = std::fs::OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(false)
        .open(&path)
        .map_err(|source| PlanGuardError::OpenLockfile {
            path: path.clone(),
            source,
        })?;
    // The holder needs only a few Git commands to finish, all on the same
    // worker. It’s safe to wait on this thread.
    file.lock()
        .map_err(|source| PlanGuardError::OpenLockfile { path, source })?;
    Ok(file)
}

/// Why bailiff couldn’t take a lock.
#[derive(Debug, thiserror::Error)]
pub enum PlanGuardError {
    /// The task trying to lock the plan failed or was cancelled.
    #[error("the lock task for plan {plan_id} failed: {source}")]
    LockTaskFailed {
        plan_id: PlanId,
        #[source]
        source: JoinError,
    },
    /// The filesystem couldn’t create the directory, open the file or take
    /// the lock.
    #[error("acquiring the plan lockfile at {}: {source}", .path.display())]
    OpenLockfile {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
}

#[cfg(test)]
mod tests;
