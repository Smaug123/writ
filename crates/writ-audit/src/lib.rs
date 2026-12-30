//! Record broker activity in SQLite and inspect what happened during a session.
//!
//! Start with [`AuditLog::open`] and register each session with
//! [`AuditLog::open_session`]. Before doing something on a caller's behalf, such as
//! minting a credential, call [`AuditLog::begin_effect`] to record the request. Use
//! the returned guard's [`complete`](RecordedRequest::complete) method to record
//! the outcome. A request with no outcome tells a reviewer where the record stops.
//! The broker may already have performed the action.
//!
//! [`AuditLog::close_session`] prevents further requests for that session. An
//! operation that began before the session closed can still report its outcome
//! afterwards. For example, when checking which credentials the broker issued,
//! consult the grants even if you know the session's closing time.
//!
//! The `request` and `grant_log` tables are append-only. The log keeps the original
//! JSON for requests, decisions, scopes and mint failures so a reviewer can read
//! the records even if the broker's types change.

use std::path::Path;
use std::sync::Mutex;

use rusqlite::{Connection, OpenFlags};
use thiserror::Error;
use writ_core::core::SessionId;

mod agent_run;
mod agent_vm_network_health;
mod claude_proxy;
// Tests that each request has the expected outcome, including after a simulated
// crash.
#[cfg(any(test, feature = "test-support"))]
mod effect_audit_oracle;
mod effect_scan;
mod effect_table;
mod flake_provision;
mod git_push;
mod grant;
mod nix_cache;
mod openai_proxy;
mod proxy_table;
mod schema;
mod session;
#[cfg(test)]
mod test_support;
mod validation;

pub use agent_run::{
    AgentRunAuditRecord, AgentRunAuditTable, AgentRunOutcomeAuditRecord,
    AgentVmWorkspaceBootstrapAuditRecord, SessionRunSummary,
};
pub use agent_vm_network_health::AgentVmNetworkHealthEventRecord;
pub use claude_proxy::{
    ClaudeProxyAuditDecision, ClaudeProxyAuditRoute, ClaudeProxyAuditTable,
    ClaudeProxyOutcomeRecord, ClaudeProxyRequestRecord,
};
pub use effect_scan::{EFFECT_AUDIT_PAIRS, EffectAuditPair, UnpairedEffectRows};
/// Allow a test to simulate a crash between a request and its outcome.
#[cfg(any(test, feature = "test-support"))]
pub use effect_table::expect_guard_interruptions;
pub use effect_table::{
    AbandonableEffect, EffectAuditTable, OutcomeOnlyEffect, RecordedRequest, ResumeEffectError,
};
pub use flake_provision::{
    FlakeProvisionAuditEntry, FlakeProvisionAuditOutcome, FlakeProvisionAuditTable,
    FlakeProvisionOutcomeRecord, FlakeProvisionRequestRecord, FlakeProvisionResult,
};
pub use git_push::{
    ApproveAttempt, ApproveAttemptOutcomeName, ApproveAttemptStateName, ApproveAttemptTransition,
    AttemptPosition, GitPushApproveAttemptEntry, GitPushApproveAttemptOutcome,
    GitPushApproveAttemptState, GitPushAuditEntry, GitPushAuditTable, GitPushOutcomeRecord,
    GitPushOutcomeResult, GitPushRequestRecord, GitPushResolution, GitPushResolutionEntry,
    GitPushResolutionRecord, IllegalApproveTransition, PromoteMintAudit, ReconciliationTarget,
    RejectBlocker, RejectBlockerKind, UncertainAttempt, apply_approve_transition,
    position_predicate_sql,
};
pub use grant::{
    HostMintAuditTable, HostMintOutcome, MintDenialRecord, MintFailureRecord, PreMintRecord,
};
pub use nix_cache::{
    NixCacheAuditDecision, NixCacheAuditEntry, NixCacheAuditRoute, NixCacheOutcomeRecord,
    NixCacheRequestRecord,
};
pub use openai_proxy::{
    OpenAiProxyAuditDecision, OpenAiProxyAuditRoute, OpenAiProxyAuditTable,
    OpenAiProxyOutcomeRecord, OpenAiProxyRequestRecord,
};
pub use proxy_table::{ProxyAuditDecision, ProxyOutcomeRecord, ProxyRequestRecord};

/// Alert on this `tracing` target when the broker cannot read or write an audit
/// record or save a file that the record refers to. To see these errors, set
/// `RUST_LOG=writ.audit_write_failure=error`.
///
/// Check `kind` for the operation that failed (for example, `claude_proxy_outcome`)
/// and `error` for the cause. Events include the available identifiers, such as
/// `jti`, `request_id`, `session_id` or `run_id`. For HTTP requests from a VM, the
/// effect handler reports `audit_key`, the value that links the request to its
/// outcome.
pub const AUDIT_WRITE_FAILURE_TARGET: &str = "writ.audit_write_failure";

/// Why the log could not be opened, read or updated.
#[derive(Debug, Error)]
pub enum AuditError {
    #[error("sqlite error: {0}")]
    Sqlite(#[from] rusqlite::Error),

    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),

    #[error("internal lock poisoned")]
    Poisoned,

    /// The record or its relationship to another record violates an audit rule. The
    /// message identifies the rule.
    #[error("invariant violated: {0}")]
    Invariant(&'static str),

    /// The session was never opened. The broker responds to a VM request for an
    /// unknown session with HTTP 401.
    #[error("session {session_id} does not exist")]
    SessionNotFound { session_id: SessionId },

    /// The session has closed. The broker responds to a new VM request for that
    /// session with HTTP 410.
    #[error("session {session_id} is closed")]
    SessionClosed { session_id: SessionId },

    /// An approval is still running or needs reconciliation, so the broker cannot
    /// resolve the push. See [`AttemptPosition::blocks_resolution`].
    #[error("git push resolution refused: an approve attempt is in flight or quarantined")]
    ResolutionRefusedByActiveApprove,

    /// The requested step is invalid for the approval's current state. The error
    /// identifies both the state and the step.
    #[error("{0}")]
    IllegalApproveTransition(#[from] git_push::IllegalApproveTransition),

    /// A field failed validation. `label` names the column or stream, and `message`
    /// explains the failure.
    #[error("invariant violated: {label}: {message}")]
    LabeledInvariant {
        label: &'static str,
        message: &'static str,
    },

    /// The database uses a newer schema than this broker supports. Upgrade the
    /// broker before opening the log.
    #[error(
        "audit DB schema version {found} is newer than this binary supports (max {supported}); \
         upgrade the broker"
    )]
    SchemaTooNew { found: i32, supported: i32 },

    /// The database and broker give different names to migration `version`. Opening
    /// the log could skip a required migration. For a disposable pre-v1 database,
    /// starting with an empty log lets [`AuditLog::open`] build the expected
    /// schema.
    #[error(
        "audit DB schema history is incompatible with this binary: \
         version {version} on disk is {found_name:?} but this binary expects {expected_name:?}; \
         pre-v1 resolution is to drop the audit DB and let it re-init"
    )]
    SchemaHistoryMismatch {
        version: i32,
        found_name: String,
        expected_name: &'static str,
    },
}

/// One connection to the broker's audit log. Share the log in an `Arc` to record
/// requests and their outcomes with [`Self::begin_effect`].
pub struct AuditLog {
    conn: Mutex<Connection>,
    // A resumed guard claims its key on this log. A second log may use the same
    // key.
    effect_claims: effect_table::EffectClaims,
}

impl std::fmt::Debug for AuditLog {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AuditLog").finish_non_exhaustive()
    }
}

impl AuditLog {
    /// Open or create a database at `path` and apply any outstanding migrations in
    /// order. A newer schema or an incompatible migration history prevents opening
    /// the log.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, AuditError> {
        let mut conn = Connection::open(path)?;
        Self::init(&mut conn)?;
        Ok(Self {
            conn: Mutex::new(conn),
            effect_claims: effect_table::EffectClaims::default(),
        })
    }

    /// Open the log as [`Self::open`] does, but refuse a symlink at the database
    /// file itself. Use this when a guest can replace files in the audit directory.
    /// The parent directory must be trusted and may contain symlinks.
    pub fn open_no_follow(path: impl AsRef<Path>) -> Result<Self, AuditError> {
        let path = path.as_ref();
        // SQLite checks every component for symlinks. Resolve only the trusted
        // parent so paths through macOS's /var work. Leave the file for SQLite to
        // check during open, since the guest could swap it after a separate check.
        let resolved = match (path.parent(), path.file_name()) {
            (Some(parent), Some(name)) => match parent.canonicalize() {
                Ok(real_parent) => real_parent.join(name),
                Err(_) => path.to_path_buf(),
            },
            _ => path.to_path_buf(),
        };
        let flags = OpenFlags::default() | OpenFlags::SQLITE_OPEN_NOFOLLOW;
        let mut conn = Connection::open_with_flags(resolved, flags)?;
        Self::init(&mut conn)?;
        Ok(Self {
            conn: Mutex::new(conn),
            effect_claims: effect_table::EffectClaims::default(),
        })
    }

    /// Create an empty log for a test. Dropping the log discards all its records.
    pub fn open_in_memory() -> Result<Self, AuditError> {
        let mut conn = Connection::open_in_memory()?;
        Self::init(&mut conn)?;
        Ok(Self {
            conn: Mutex::new(conn),
            effect_claims: effect_table::EffectClaims::default(),
        })
    }

    fn init(conn: &mut Connection) -> Result<(), AuditError> {
        // Enable foreign keys on each connection before starting a transaction.
        // Otherwise SQLite accepts requests and grants whose parent rows are
        // missing.
        conn.execute_batch("PRAGMA foreign_keys = ON;")?;
        schema::migrate(conn)
    }

    pub(crate) fn with_conn<R>(
        &self,
        f: impl FnOnce(&Connection) -> Result<R, AuditError>,
    ) -> Result<R, AuditError> {
        let guard = self.conn.lock().map_err(|_| AuditError::Poisoned)?;
        f(&guard)
    }

    pub(crate) fn with_conn_mut<R>(
        &self,
        f: impl FnOnce(&mut Connection) -> Result<R, AuditError>,
    ) -> Result<R, AuditError> {
        let mut guard = self.conn.lock().map_err(|_| AuditError::Poisoned)?;
        f(&mut guard)
    }
}

#[cfg(test)]
mod open_no_follow_tests {
    use super::AuditLog;

    #[test]
    fn open_no_follow_creates_and_opens_a_regular_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("audit.db");
        AuditLog::open_no_follow(&path).expect("a plain regular DB path opens");
        // Re-opening the now-existing regular file also succeeds.
        AuditLog::open_no_follow(&path).expect("re-opening a regular DB file succeeds");
    }

    #[cfg(unix)]
    #[test]
    fn open_no_follow_rejects_a_symlinked_db_path() {
        use std::os::unix::fs::symlink;
        let dir = tempfile::tempdir().unwrap();
        // A real DB the symlink points at, then a symlink planted at audit.db.
        let target = dir.path().join("elsewhere.db");
        AuditLog::open(&target).expect("seed a real target DB");
        let link = dir.path().join("audit.db");
        symlink(&target, &link).unwrap();
        // NOFOLLOW must refuse to follow the link (atomically, in the open).
        AuditLog::open_no_follow(&link).expect_err("a symlinked DB path must be refused");
        // The plain follow-through open would have succeeded (sanity check).
        AuditLog::open(&link).expect("the following open follows the symlink");
    }
}
