//! Record what the broker is about to do and how it turned out.
//!
//! When a request could grant authority, commit the request with
//! [`AuditLog::begin_effect`] before acting. Record the result with
//! [`RecordedRequest::complete`]. A crash between the two writes leaves evidence of
//! the attempt.
//!
//! When no authority is at stake, [`AuditLog::record_effect_coalesced`] can save
//! both rows together. For example, the broker can reject an unsupported proxy
//! route locally and record the request and response in one transaction.
use std::marker::PhantomData;
use std::sync::Arc;

use rusqlite::Connection;

use super::validation::check_session_open;
use super::{AuditError, AuditLog};
use writ_core::core::SessionId;

// Only implementations in this crate may run SQL on the guard's connection.
// Exposing Sealed outside the crate would let other writers bypass the append-only
// API.
pub(crate) mod sealed {
    pub trait Sealed {}
}

/// The records and shared key for one kind of broker operation. Choose the
/// corresponding table when calling [`AuditLog::begin_effect`]. For example,
/// [`crate::HostMintAuditTable`] matches a request for a credential with the grant,
/// denial or mint failure that followed.
///
/// Only this crate can define new tables. The log checks that the session is open
/// when it records the request and that the outcome belongs to the same request.
#[allow(private_bounds)]
pub trait EffectAuditTable: sealed::Sealed + 'static {
    /// Details available before the broker acts. Fields may borrow from the
    /// request.
    type RequestRow<'a>;
    /// Details available when the broker finishes. Fields may borrow from the
    /// result.
    type OutcomeRow<'a>;
    /// The ID common to both records, such as a request ID or an agent run ID.
    type Key: Clone + Eq + Send + 'static;

    /// Name of the table that records requests.
    const REQUEST_TABLE: &'static str;
    /// Name of the table or view used to look up outcomes.
    const OUTCOME_TABLE: &'static str;
    /// Name of the operation in diagnostics.
    const LABEL: &'static str;

    /// Validate and insert the request after the log has checked the session in the
    /// same transaction.
    fn insert_request(conn: &Connection, row: &Self::RequestRow<'_>) -> Result<(), AuditError>;
    /// Validate and insert the outcome in the current transaction.
    fn insert_outcome(conn: &Connection, row: &Self::OutcomeRow<'_>) -> Result<(), AuditError>;
    /// Which session must still be open when the request is recorded?
    fn session_id(row: &Self::RequestRow<'_>) -> SessionId;
    /// Return the ID the log will keep in the guard.
    fn request_key(row: &Self::RequestRow<'_>) -> Self::Key;
    /// Return the ID that must match the guard when recording this outcome.
    fn outcome_key(row: &Self::OutcomeRow<'_>) -> Self::Key;
}

/// An operation that might have to leave its request open for later investigation.
///
/// Use [`RecordedRequest::abandon`] only if none of the possible outcomes describes
/// what happened. For example, an I/O error while staging a push can leave its
/// status unknown. A proxy always has an HTTP status to record, so trying to
/// abandon a proxy request fails to compile.
///
/// ```compile_fail,E0599
/// fn cannot_abandon_a_proxy(
///     guard: writ_audit::RecordedRequest<writ_audit::ClaudeProxyAuditTable>,
/// ) {
///     guard.abandon();
/// }
/// ```
pub trait AbandonableEffect: EffectAuditTable {}

/// An operation whose result arrives separately from its request.
///
/// For example, the broker records an agent run when it launches the agent. When
/// the guest reports the result, call [`AuditLog::resume_effect`] with the run ID
/// to finish that record.
///
/// A proxy handles the request and response together and must begin a fresh
/// request. Trying to resume a proxy request fails to compile.
///
/// ```compile_fail,E0277
/// # use std::sync::Arc;
/// fn cannot_resume_a_proxy(
///     audit: &Arc<writ_audit::AuditLog>,
///     request_id: writ_core::core::RequestId,
/// ) {
///     let _ = audit.resume_effect::<writ_audit::ClaudeProxyAuditTable>(request_id);
/// }
/// ```
pub trait OutcomeOnlyEffect: EffectAuditTable {
    /// Check whether the broker has recorded a request with this ID.
    fn request_row_exists(conn: &Connection, key: &Self::Key) -> Result<bool, AuditError>;

    /// Check whether the broker has already recorded the result.
    fn outcome_row_exists(conn: &Connection, key: &Self::Key) -> Result<bool, AuditError>;

    /// Identify this key while a caller holds it. Distinct keys in the same table
    /// must produce distinct strings or one request could block another.
    fn claim_token(key: &Self::Key) -> String;
}

/// Why [`AuditLog::resume_effect`] could not return a guard for the requested ID.
#[derive(Debug)]
pub enum ResumeEffectError {
    /// The log has no request with this ID.
    NotBegun,
    /// The log already has an outcome for this ID. Do not repeat the operation.
    AlreadyCompleted,
    /// Another caller holds a guard for this ID on the same log. Let that caller
    /// finish before trying again.
    AlreadyClaimed,
    /// The log could not check the request or outcome.
    Audit(AuditError),
}

impl std::fmt::Display for ResumeEffectError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotBegun => f.write_str("no request row exists for this effect"),
            Self::AlreadyCompleted => f.write_str("this effect's outcome is already recorded"),
            Self::AlreadyClaimed => {
                f.write_str("another outcome for this effect is already in flight")
            }
            Self::Audit(err) => write!(f, "{err}"),
        }
    }
}

impl std::error::Error for ResumeEffectError {}

// Keys currently held by resumed guards on this log. Including the table label lets
// two tables use the same ID independently.
#[derive(Debug, Default)]
pub(crate) struct EffectClaims {
    held: std::sync::Mutex<std::collections::HashSet<(&'static str, String)>>,
}

impl EffectClaims {
    /// Claim the key if it is free. Returns `true` when the caller gets the claim.
    fn claim(&self, label: &'static str, token: String) -> bool {
        self.held
            .lock()
            .expect("effect claim lock should not be poisoned")
            .insert((label, token))
    }

    fn is_held(&self, label: &'static str, token: String) -> bool {
        self.held
            .lock()
            .expect("effect claim lock should not be poisoned")
            .contains(&(label, token))
    }

    fn release(&self, label: &'static str, token: &str) {
        self.held
            .lock()
            .expect("effect claim lock should not be poisoned")
            .remove(&(label, token.to_string()));
    }
}

/// A request that the broker has committed and still needs to finish.
///
/// Obtain a guard from [`AuditLog::begin_effect`] or [`AuditLog::resume_effect`].
/// Call [`Self::complete`] with the outcome, even if the operation failed. Only
/// some operations allow [`Self::abandon`].
///
/// Dropping an unfinished guard leaves the request in the log with no outcome. In
/// debug builds this also panics unless the thread is already unwinding or a test
/// is simulating an interruption.
#[must_use = "a begun effect must be completed (or explicitly abandoned), or it is unaudited"]
pub struct RecordedRequest<T: EffectAuditTable> {
    audit: Arc<AuditLog>,
    key: T::Key,
    // An explicit attempt to complete the guard counts even if the write fails.
    discharged: bool,
    // Only resumed guards hold a claim. Drop releases it on every exit path.
    claim: Option<String>,
    _table: PhantomData<fn() -> T>,
}

impl<T: EffectAuditTable> std::fmt::Debug for RecordedRequest<T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Deliberately omits the key so the impl needs no `Key: Debug` bound.
        f.debug_struct("RecordedRequest")
            .field("table", &T::LABEL)
            .field("discharged", &self.discharged)
            .finish_non_exhaustive()
    }
}

impl<T: EffectAuditTable> RecordedRequest<T> {
    /// The ID to put in the outcome for this request.
    pub fn key(&self) -> &T::Key {
        &self.key
    }

    /// Record the result for this request. The outcome must carry [`Self::key`]. An
    /// error consumes the guard and leaves the original request in the log.
    pub fn complete(mut self, outcome: &T::OutcomeRow<'_>) -> Result<(), AuditError> {
        // Report a failed write to the caller once. Drop should only flag a missing
        // attempt.
        self.discharged = true;
        // A foreign key would also accept the ID of a different request in this
        // table.
        if T::outcome_key(outcome) != self.key {
            return Err(AuditError::Invariant(
                "outcome key does not match the guard's request",
            ));
        }
        self.audit.record_effect_outcome::<T>(outcome)
    }
}

impl<T: AbandonableEffect> RecordedRequest<T> {
    /// Leave this request without an outcome so it can be investigated or retried.
    /// Use [`Self::complete`] whenever the outcome is known.
    ///
    /// For example, a host I/O error during staging can leave a push in an unknown
    /// state. Abandoning it lets [`AuditLog::scan_unpaired_effect_rows`] flag the
    /// request at startup. For an agent run, abandoning a rejected upload lets the
    /// guest try again.
    pub fn abandon(mut self) {
        self.discharged = true;
    }
}

// A crash test aborts a handler while it still holds a guard. Record these drops so
// the test can check which operations it interrupted.
#[cfg(any(test, feature = "test-support"))]
mod interruption {
    use std::cell::RefCell;

    thread_local! {
        static SINK: RefCell<Option<Vec<&'static str>>> = const { RefCell::new(None) };
    }

    /// Record `label` and return `true` if this thread is simulating an
    /// interruption.
    pub(super) fn note(label: &'static str) -> bool {
        SINK.with(|cell| match cell.borrow_mut().as_mut() {
            Some(sink) => {
                sink.push(label);
                true
            }
            None => false,
        })
    }

    /// Run `f` and collect the table labels of guards dropped unfinished on this
    /// thread. The result includes both the return value of `f` and the labels.
    /// Normal checks resume when `f` returns or panics.
    ///
    /// # Panics
    ///
    /// Panics if another call to this function is active on the same thread.
    pub fn expect_guard_interruptions<R>(f: impl FnOnce() -> R) -> (R, Vec<&'static str>) {
        struct ClearOnExit;
        impl Drop for ClearOnExit {
            fn drop(&mut self) {
                SINK.with(|cell| *cell.borrow_mut() = None);
            }
        }

        SINK.with(|cell| {
            assert!(
                cell.borrow().is_none(),
                "guard-interruption scopes must not nest",
            );
            *cell.borrow_mut() = Some(Vec::new());
        });
        let _clear = ClearOnExit;
        let result = f();
        let recorded = SINK.with(|cell| cell.borrow_mut().take().unwrap_or_default());
        (result, recorded)
    }
}

#[cfg(any(test, feature = "test-support"))]
pub use interruption::expect_guard_interruptions;

impl<T: EffectAuditTable> Drop for RecordedRequest<T> {
    fn drop(&mut self) {
        // A rejected upload can be retried only once the previous guard releases
        // its key. Release it even when the handler panics.
        if let Some(token) = self.claim.take() {
            self.audit.effect_claims.release(T::LABEL, &token);
        }
        if self.discharged {
            return;
        }
        // In crash tests the missing outcome is deliberate. Leave the request as
        // evidence of the interrupted operation.
        #[cfg(any(test, feature = "test-support"))]
        if interruption::note(T::LABEL) {
            return;
        }
        // A second panic during unwinding would abort the process and hide the
        // first failure. The broker reports audit errors through
        // AUDIT_WRITE_FAILURE_TARGET.
        if !std::thread::panicking() {
            debug_assert!(
                false,
                "RecordedRequest<{}> dropped without discharge",
                T::LABEL,
            );
        }
    }
}

impl AuditLog {
    /// Record the request before doing any work on the caller's behalf. This
    /// requires an open session. If this returns an error, do not perform the
    /// operation.
    ///
    /// On success, the request is committed. Use [`RecordedRequest::complete`] to
    /// record the result, even if the session closes while the operation runs.
    pub fn begin_effect<T: EffectAuditTable>(
        self: &Arc<Self>,
        row: &T::RequestRow<'_>,
    ) -> Result<RecordedRequest<T>, AuditError> {
        let key = T::request_key(row);
        self.record_effect_request::<T>(row)?;
        Ok(RecordedRequest {
            audit: Arc::clone(self),
            key,
            discharged: false,
            claim: None,
            _table: PhantomData,
        })
    }

    /// Check the session and insert the request in one transaction so a concurrent
    /// close cannot get between the two steps.
    fn record_effect_request<T: EffectAuditTable>(
        &self,
        row: &T::RequestRow<'_>,
    ) -> Result<(), AuditError> {
        self.with_conn_mut(|c| {
            let tx = c.transaction()?;
            check_session_open(&tx, T::session_id(row))?;
            T::insert_request(&tx, row)?;
            tx.commit()?;
            Ok(())
        })
    }

    /// Whether somebody is recording an outcome for `key` right now, after calling
    /// [`Self::resume_effect`]. If this returns `false`, any outcome that was being
    /// recorded has been committed.
    pub fn is_recording_outcome<T: OutcomeOnlyEffect>(&self, key: &T::Key) -> bool {
        self.effect_claims.is_held(T::LABEL, T::claim_token(key))
    }

    /// Obtain a guard to finish a request that the broker has already recorded. For
    /// example, when a guest posts a result to `/v1/agent-runs/{id}/outcome`,
    /// resume the request made at launch using the run ID.
    ///
    /// The request must exist and have no outcome. While you hold this guard, other
    /// calls to resume the same key on this log return
    /// [`ResumeEffectError::AlreadyClaimed`]. Share one `Arc<AuditLog>` between
    /// handlers to get this protection. The guard releases the key when dropped.
    ///
    /// Use [`Self::begin_effect`] for a new request.
    pub fn resume_effect<T: OutcomeOnlyEffect>(
        self: &Arc<Self>,
        key: T::Key,
    ) -> Result<RecordedRequest<T>, ResumeEffectError> {
        let token = T::claim_token(&key);
        if !self.effect_claims.claim(T::LABEL, token.clone()) {
            return Err(ResumeEffectError::AlreadyClaimed);
        }
        // Check both rows while holding the claim. Otherwise another caller could
        // finish between the check and the claim, and we might repeat the work
        // before discovering the duplicate outcome. On failure release the claim
        // here. On success the guard takes it.
        let refusal = match self.with_conn(|c| {
            Ok((
                T::request_row_exists(c, &key)?,
                T::outcome_row_exists(c, &key)?,
            ))
        }) {
            Err(err) => Some(ResumeEffectError::Audit(err)),
            Ok((false, _)) => Some(ResumeEffectError::NotBegun),
            Ok((_, true)) => Some(ResumeEffectError::AlreadyCompleted),
            Ok((true, false)) => None,
        };
        if let Some(err) = refusal {
            self.effect_claims.release(T::LABEL, &token);
            return Err(err);
        }
        Ok(RecordedRequest {
            audit: Arc::clone(self),
            key,
            discharged: false,
            claim: Some(token),
            _table: PhantomData,
        })
    }

    /// Write the outcome after the guard has checked its key.
    pub(crate) fn record_effect_outcome<T: EffectAuditTable>(
        &self,
        outcome: &T::OutcomeRow<'_>,
    ) -> Result<(), AuditError> {
        self.with_conn_mut(|c| {
            let tx = c.transaction()?;
            T::insert_outcome(&tx, outcome)?;
            tx.commit()?;
            Ok(())
        })
    }

    /// Record a request and its outcome together. Both rows must have the same key
    /// and the session must still be open. If either check or write fails, neither
    /// row is committed.
    ///
    /// Use this for operations that grant no authority, such as serving a Nix cache
    /// entry or refusing a proxy request locally. A session could close during a
    /// cache fetch, in which case the log will have no record of that read. The
    /// caller must refuse the response and report the audit error.
    ///
    /// For operations such as minting a credential, call [`Self::begin_effect`]
    /// before acting so the log retains the request even if the outcome write
    /// fails.
    pub fn record_effect_coalesced<T: EffectAuditTable>(
        &self,
        request: &T::RequestRow<'_>,
        outcome: &T::OutcomeRow<'_>,
    ) -> Result<(), AuditError> {
        // A foreign key alone could attach this outcome to an older request.
        if T::request_key(request) != T::outcome_key(outcome) {
            return Err(AuditError::Invariant(
                "coalesced audit rows must share a key",
            ));
        }
        // One transaction saves a second fsync. On a VM's virtiofs mount each fsync
        // requires a round trip to the host.
        self.with_conn_mut(|c| {
            let tx = c.transaction()?;
            check_session_open(&tx, T::session_id(request))?;
            T::insert_request(&tx, request)?;
            T::insert_outcome(&tx, outcome)?;
            tx.commit()?;
            Ok(())
        })
    }
}

// Tests insert one row at a time to check validation and simulate crashes between
// the two writes.
#[cfg(test)]
impl AuditLog {
    pub(crate) fn seed_effect_request<T: EffectAuditTable>(
        &self,
        row: &T::RequestRow<'_>,
    ) -> Result<(), AuditError> {
        self.record_effect_request::<T>(row)
    }

    pub(crate) fn seed_effect_outcome<T: EffectAuditTable>(
        &self,
        row: &T::OutcomeRow<'_>,
    ) -> Result<(), AuditError> {
        self.record_effect_outcome::<T>(row)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::sample_session;
    use rusqlite::params;
    use writ_core::core::{RequestId, SessionRecord, UnixMillis};

    // A scratch effect table with a bespoke column shape (deliberately unlike the
    // proxy tables) that exercises the generic guard without any production
    // migration: a request row of (key, session, note) and an outcome of
    // (key, status).
    struct ScratchTable;

    #[derive(Clone, Debug, Eq, PartialEq)]
    struct ScratchRequest {
        key: RequestId,
        session_id: SessionId,
        note: String,
    }

    #[derive(Clone, Debug, Eq, PartialEq)]
    struct ScratchOutcome {
        key: RequestId,
        status: i64,
    }

    impl sealed::Sealed for ScratchTable {}
    impl EffectAuditTable for ScratchTable {
        type RequestRow<'a> = ScratchRequest;
        type OutcomeRow<'a> = ScratchOutcome;
        type Key = RequestId;
        const REQUEST_TABLE: &'static str = "scratch_request";
        const OUTCOME_TABLE: &'static str = "scratch_outcome";
        const LABEL: &'static str = "Scratch";

        fn insert_request(conn: &Connection, row: &ScratchRequest) -> Result<(), AuditError> {
            if row.note.is_empty() {
                return Err(AuditError::Invariant("scratch note must not be empty"));
            }
            conn.execute(
                "INSERT INTO scratch_request (key, session_id, note) VALUES (?1, ?2, ?3)",
                params![
                    row.key.as_uuid().to_string(),
                    row.session_id.as_uuid().to_string(),
                    row.note,
                ],
            )?;
            Ok(())
        }

        fn insert_outcome(conn: &Connection, row: &ScratchOutcome) -> Result<(), AuditError> {
            conn.execute(
                "INSERT INTO scratch_outcome (key, status) VALUES (?1, ?2)",
                params![row.key.as_uuid().to_string(), row.status],
            )?;
            Ok(())
        }

        fn session_id(row: &ScratchRequest) -> SessionId {
            row.session_id
        }
        fn request_key(row: &ScratchRequest) -> RequestId {
            row.key
        }
        fn outcome_key(row: &ScratchOutcome) -> RequestId {
            row.key
        }
    }

    // The scratch table opts into abandonment so the `abandon` test below can
    // exercise the gated method; the real production opt-in is git-push.
    impl AbandonableEffect for ScratchTable {}

    // ...and into the outcome-only shape, so the resume/claim tests below have a
    // table to drive; the real production opt-in is agent-runs.
    impl OutcomeOnlyEffect for ScratchTable {
        fn request_row_exists(conn: &Connection, key: &RequestId) -> Result<bool, AuditError> {
            let found: Option<i64> = rusqlite::OptionalExtension::optional(conn.query_row(
                "SELECT 1 FROM scratch_request WHERE key = ?1",
                params![key.as_uuid().to_string()],
                |row| row.get(0),
            ))?;
            Ok(found.is_some())
        }

        fn outcome_row_exists(conn: &Connection, key: &RequestId) -> Result<bool, AuditError> {
            let found: Option<i64> = rusqlite::OptionalExtension::optional(conn.query_row(
                "SELECT 1 FROM scratch_outcome WHERE key = ?1",
                params![key.as_uuid().to_string()],
                |row| row.get(0),
            ))?;
            Ok(found.is_some())
        }

        fn claim_token(key: &RequestId) -> String {
            key.as_uuid().to_string()
        }
    }

    /// Seed a request row with no outcome — what an agent run looks like between
    /// launch and outcome upload.
    fn seed_request_row(log: &Arc<AuditLog>, session_id: SessionId) -> RequestId {
        let key = RequestId::new();
        log.begin_effect::<ScratchTable>(&ScratchRequest {
            key,
            session_id,
            note: "launched".into(),
        })
        .unwrap()
        .abandon();
        key
    }

    fn install_scratch_tables(log: &AuditLog) {
        log.with_conn_mut(|c| {
            c.execute_batch(
                r#"
CREATE TABLE scratch_request (
    key        TEXT PRIMARY KEY,
    session_id TEXT NOT NULL REFERENCES session(session_id),
    note       TEXT NOT NULL
);
CREATE TABLE scratch_outcome (
    key    TEXT PRIMARY KEY REFERENCES scratch_request(key),
    status INTEGER NOT NULL
);
"#,
            )?;
            Ok(())
        })
        .unwrap();
    }

    fn dump_request(log: &AuditLog) -> Vec<(String, String, String)> {
        log.with_conn(|c| {
            let mut stmt =
                c.prepare("SELECT key, session_id, note FROM scratch_request ORDER BY rowid")?;
            let rows = stmt
                .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?
                .collect::<Result<Vec<_>, _>>()?;
            Ok(rows)
        })
        .unwrap()
    }

    fn dump_outcome(log: &AuditLog) -> Vec<(String, i64)> {
        log.with_conn(|c| {
            let mut stmt = c.prepare("SELECT key, status FROM scratch_outcome ORDER BY rowid")?;
            let rows = stmt
                .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?
                .collect::<Result<Vec<_>, _>>()?;
            Ok(rows)
        })
        .unwrap()
    }

    fn open_log() -> (Arc<AuditLog>, SessionRecord) {
        let log = Arc::new(AuditLog::open_in_memory().unwrap());
        install_scratch_tables(&log);
        let s = sample_session();
        log.open_session(&s).unwrap();
        (log, s)
    }

    #[test]
    fn begin_then_complete_writes_the_pair() {
        let (log, s) = open_log();
        let key = RequestId::new();
        let guard = log
            .begin_effect::<ScratchTable>(&ScratchRequest {
                key,
                session_id: s.session_id,
                note: "hello".into(),
            })
            .unwrap();
        assert_eq!(guard.key(), &key);
        // Request row is durable before the outcome.
        assert_eq!(dump_request(&log).len(), 1);
        assert!(dump_outcome(&log).is_empty());

        guard
            .complete(&ScratchOutcome { key, status: 200 })
            .unwrap();
        assert_eq!(dump_outcome(&log), vec![(key.as_uuid().to_string(), 200)]);
    }

    // An agent run already has a request when the outcome arrives.
    #[test]
    fn resume_completes_the_pair_without_reinserting_the_request_row() {
        let (log, s) = open_log();
        let key = seed_request_row(&log, s.session_id);
        assert_eq!(dump_request(&log).len(), 1);

        let guard = log.resume_effect::<ScratchTable>(key).unwrap();
        assert_eq!(guard.key(), &key);
        guard
            .complete(&ScratchOutcome { key, status: 200 })
            .unwrap();

        assert_eq!(
            dump_request(&log).len(),
            1,
            "resuming must not insert a second request row"
        );
        assert_eq!(dump_outcome(&log), vec![(key.as_uuid().to_string(), 200)]);
    }

    // An outcome needs a matching request.
    #[test]
    fn resume_refuses_a_key_with_no_request_row() {
        let (log, _s) = open_log();

        let err = log
            .resume_effect::<ScratchTable>(RequestId::new())
            .unwrap_err();

        assert!(matches!(err, ResumeEffectError::NotBegun), "got: {err:?}");
        assert!(dump_request(&log).is_empty());
        assert!(dump_outcome(&log).is_empty());
    }

    // Only the current guard may finish this request.
    #[test]
    fn resume_claims_the_key_for_the_lifetime_of_the_guard() {
        let (log, s) = open_log();
        let key = seed_request_row(&log, s.session_id);

        let first = log.resume_effect::<ScratchTable>(key).unwrap();
        let contended = log.resume_effect::<ScratchTable>(key).unwrap_err();
        assert!(
            matches!(contended, ResumeEffectError::AlreadyClaimed),
            "got: {contended:?}"
        );

        // A *different* key is unaffected: the claim is per key, not a lock on
        // the table.
        let other = seed_request_row(&log, s.session_id);
        log.resume_effect::<ScratchTable>(other).unwrap().abandon();

        // Abandoning the holder frees the key...
        first.abandon();
        let second = log.resume_effect::<ScratchTable>(key).unwrap();
        // ...as does simply dropping it (a bug, or an interruption).
        let (_, interrupted) = expect_guard_interruptions(move || drop(second));
        assert_eq!(interrupted, vec!["Scratch"]);

        // ...as does completing it — though a completed pair is then refused for
        // a different reason (below).
        log.resume_effect::<ScratchTable>(key)
            .unwrap()
            .complete(&ScratchOutcome { key, status: 200 })
            .unwrap();
        assert!(matches!(
            log.resume_effect::<ScratchTable>(key),
            Err(ResumeEffectError::AlreadyCompleted)
        ));
    }

    // A second attempt must stop before repeating the work. Check twice to catch a
    // refusal that forgets to release its claim.
    #[test]
    fn resume_refuses_a_pair_that_is_already_complete() {
        let (log, s) = open_log();
        let key = seed_request_row(&log, s.session_id);
        log.resume_effect::<ScratchTable>(key)
            .unwrap()
            .complete(&ScratchOutcome { key, status: 200 })
            .unwrap();

        for _ in 0..2 {
            let err = log.resume_effect::<ScratchTable>(key).unwrap_err();
            assert!(
                matches!(err, ResumeEffectError::AlreadyCompleted),
                "got: {err:?}"
            );
        }
        // Exactly one outcome, from the one guard that was ever issued.
        assert_eq!(dump_outcome(&log), vec![(key.as_uuid().to_string(), 200)]);
    }

    // A caller may have tried to resume a request before it was recorded.
    #[test]
    fn a_refused_resume_does_not_hold_the_claim() {
        let (log, s) = open_log();
        let absent = RequestId::new();
        assert!(matches!(
            log.resume_effect::<ScratchTable>(absent),
            Err(ResumeEffectError::NotBegun)
        ));

        // The same key, once its request row exists, is claimable — the failed
        // attempt left nothing behind.
        log.begin_effect::<ScratchTable>(&ScratchRequest {
            key: absent,
            session_id: s.session_id,
            note: "launched".into(),
        })
        .unwrap()
        .abandon();
        log.resume_effect::<ScratchTable>(absent).unwrap().abandon();
    }

    // Two logs can use the same ID independently.
    #[test]
    fn claims_do_not_leak_between_audit_logs() {
        let (first_log, first_session) = open_log();
        let (second_log, second_session) = open_log();
        let key = seed_request_row(&first_log, first_session.session_id);
        let held = first_log.resume_effect::<ScratchTable>(key).unwrap();

        // The same key in a different log — the claim must not be global.
        second_log
            .begin_effect::<ScratchTable>(&ScratchRequest {
                key,
                session_id: second_session.session_id,
                note: "launched".into(),
            })
            .unwrap()
            .abandon();
        second_log
            .resume_effect::<ScratchTable>(key)
            .expect("a claim in another log must not block this one")
            .abandon();

        held.abandon();
    }

    #[test]
    fn begin_rejects_closed_and_missing_session() {
        let (log, s) = open_log();
        log.close_session(s.session_id, UnixMillis::from_millis(1_700_000_050))
            .unwrap();
        let closed = log
            .begin_effect::<ScratchTable>(&ScratchRequest {
                key: RequestId::new(),
                session_id: s.session_id,
                note: "x".into(),
            })
            .unwrap_err();
        assert!(matches!(closed, AuditError::SessionClosed { .. }));

        let missing = log
            .begin_effect::<ScratchTable>(&ScratchRequest {
                key: RequestId::new(),
                session_id: SessionId::new(),
                note: "x".into(),
            })
            .unwrap_err();
        assert!(matches!(missing, AuditError::SessionNotFound { .. }));
        assert!(dump_request(&log).is_empty());
    }

    #[test]
    fn complete_rejects_an_outcome_for_a_different_request() {
        let (log, s) = open_log();
        let key = RequestId::new();
        let guard = log
            .begin_effect::<ScratchTable>(&ScratchRequest {
                key,
                session_id: s.session_id,
                note: "hello".into(),
            })
            .unwrap();
        // An outcome keyed to some *other* request must be refused, and no outcome
        // row written.
        let err = guard
            .complete(&ScratchOutcome {
                key: RequestId::new(),
                status: 200,
            })
            .unwrap_err();
        assert!(matches!(
            err,
            AuditError::Invariant("outcome key does not match the guard's request")
        ));
        assert!(dump_outcome(&log).is_empty());
    }

    #[test]
    fn coalesced_writes_both_and_rejects_key_mismatch_and_closed_session() {
        let (log, s) = open_log();
        let key = RequestId::new();
        log.record_effect_coalesced::<ScratchTable>(
            &ScratchRequest {
                key,
                session_id: s.session_id,
                note: "hi".into(),
            },
            &ScratchOutcome { key, status: 204 },
        )
        .unwrap();
        assert_eq!(dump_request(&log).len(), 1);
        assert_eq!(dump_outcome(&log), vec![(key.as_uuid().to_string(), 204)]);

        // Mismatched keys: nothing written.
        let mismatch = log
            .record_effect_coalesced::<ScratchTable>(
                &ScratchRequest {
                    key: RequestId::new(),
                    session_id: s.session_id,
                    note: "hi".into(),
                },
                &ScratchOutcome {
                    key: RequestId::new(),
                    status: 204,
                },
            )
            .unwrap_err();
        assert!(matches!(
            mismatch,
            AuditError::Invariant("coalesced audit rows must share a key")
        ));
        assert_eq!(
            dump_request(&log).len(),
            1,
            "no new request row on mismatch"
        );

        // Closed session: refused, nothing written.
        log.close_session(s.session_id, UnixMillis::from_millis(1_700_000_060))
            .unwrap();
        let key2 = RequestId::new();
        let closed = log
            .record_effect_coalesced::<ScratchTable>(
                &ScratchRequest {
                    key: key2,
                    session_id: s.session_id,
                    note: "hi".into(),
                },
                &ScratchOutcome {
                    key: key2,
                    status: 204,
                },
            )
            .unwrap_err();
        assert!(matches!(closed, AuditError::SessionClosed { .. }));
        assert_eq!(
            dump_request(&log).len(),
            1,
            "no request row for closed session"
        );
    }

    // `abandon` is the deliberate counterpart to the panicking bare drop below: it
    // discharges the guard *without* an outcome (no panic, no fabricated row),
    // leaving the request row dangling for the boot-time scan to flag. This must
    // hold in debug *and* release — abandoning is intentional, never a bug.
    #[test]
    fn abandon_leaves_the_request_dangling_without_an_outcome_or_panic() {
        let (log, s) = open_log();
        let key = RequestId::new();
        let guard = log
            .begin_effect::<ScratchTable>(&ScratchRequest {
                key,
                session_id: s.session_id,
                note: "hello".into(),
            })
            .unwrap();
        assert_eq!(dump_request(&log).len(), 1);

        // Discharge with no outcome. Unlike the bare drop below this must NOT
        // panic (even with debug assertions on): the caller asserts the dangling
        // row is intentional.
        guard.abandon();

        assert_eq!(
            dump_request(&log).len(),
            1,
            "the request row is left in place"
        );
        assert!(
            dump_outcome(&log).is_empty(),
            "abandon writes no outcome row"
        );
        // The dangling row is exactly what the boot-time unpaired-row scan flags.
        assert_eq!(
            log.count_unpaired_effect_request_rows("scratch_request", "scratch_outcome", "key")
                .unwrap(),
            1,
        );
    }

    // A guard dropped without discharge fails fast via the `Drop` `debug_assert`.
    // That assert is compiled out under `--release`, so this test only applies —
    // and only runs — with debug assertions on; otherwise `#[should_panic]` would
    // itself fail because nothing panicked.
    #[cfg(debug_assertions)]
    #[test]
    #[should_panic(expected = "dropped without discharge")]
    fn dropping_a_guard_without_discharge_panics_in_debug() {
        let (log, s) = open_log();
        let guard = log
            .begin_effect::<ScratchTable>(&ScratchRequest {
                key: RequestId::new(),
                session_id: s.session_id,
                note: "hello".into(),
            })
            .unwrap();
        drop(guard); // no complete()
    }
}
