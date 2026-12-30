//! The Claude, OpenAI and Nix cache proxies all record what a VM asked for, whether
//! the broker allowed it and the HTTP response it returned. Each proxy supplies its
//! own routes and table names.

#[cfg(any(test, feature = "test-support"))]
use rusqlite::OptionalExtension;
use rusqlite::{Connection, params};

use super::validation::{check_session_open, labeled_invariant};
use super::{AuditError, AuditLog};
use writ_core::core::{ModelId, ModelVendor, RequestId, SessionId, UnixMillis};

/// Convert a proxy's routes to and from the names in the audit log.
pub trait ProxyAuditRoute: Copy + 'static {
    /// Return the spelling accepted by the table's `CHECK` constraint.
    fn as_str(self) -> &'static str;

    /// Read a stored route name. Treat `None` as an invalid record when reading
    /// production data.
    fn from_str(raw: &str) -> Option<Self>;
}

/// The tables, route type and diagnostic label for one proxy.
pub trait ProxyAuditTable: 'static {
    type Route: ProxyAuditRoute;
    /// The request table. Use a fixed name because the writer includes it directly
    /// in SQL.
    const REQUEST_TABLE: &'static str;
    /// `*_outcome` table name. Same constraint as [`Self::REQUEST_TABLE`].
    const OUTCOME_TABLE: &'static str;
    /// Name to include in validation errors, for example `Claude proxy`.
    const LABEL: &'static str;
    /// The vendor that this proxy connects to, if it's a model API. The request
    /// tables for model APIs have a `model` column.
    const VENDOR: Option<ModelVendor>;
}

/// Whether the broker let the request through. The HTTP status records what
/// happened afterwards.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ProxyAuditDecision {
    /// The broker allowed the request. The upstream service may still fail.
    Allow,
    /// The broker refused to forward the request for the given reason.
    Deny { reason: String },
}

/// What the VM asked the proxy to do. Each proxy has its own route type `R`.
#[derive(Debug)]
pub struct ProxyRequestRecord<'a, R> {
    pub request_id: RequestId,
    pub session_id: SessionId,
    pub received_at: UnixMillis,
    pub method: &'a str,
    /// The HTTP request target, for example `/v1/messages`.
    pub target: &'a str,
    /// How the proxy classified the target, including unsupported routes.
    pub route: R,
    pub decision: &'a ProxyAuditDecision,
    /// The model that the request asked for, if any.
    pub model: Option<&'a ModelId>,
}

/// What the proxy reported to the VM and what it received from the upstream
/// service. A local refusal can have an HTTP status without any upstream response.
#[derive(Debug)]
pub struct ProxyOutcomeRecord<'a> {
    /// Use the same ID as the corresponding [`ProxyRequestRecord`].
    pub request_id: RequestId,
    pub completed_at: UnixMillis,
    /// Status the proxy returned to the VM.
    pub http_status: u16,
    /// Address of the upstream request, if recorded.
    pub upstream_url: Option<&'a str>,
    /// Status returned by the upstream service, if it sent a response.
    pub upstream_status: Option<u16>,
    pub response_bytes: u64,
    /// Explanation of a failure. Use `None` when there is no error message.
    pub error: Option<&'a str>,
}

/// Check the request fields before inserting them.
fn validate_proxy_request<T: ProxyAuditTable>(
    r: &ProxyRequestRecord<'_, T::Route>,
) -> Result<(), AuditError> {
    if r.method.is_empty() {
        return Err(labeled_invariant(T::LABEL, "method must not be empty"));
    }
    if r.target.is_empty() {
        return Err(labeled_invariant(T::LABEL, "target must not be empty"));
    }
    if let ProxyAuditDecision::Deny { reason } = r.decision
        && reason.is_empty()
    {
        return Err(labeled_invariant(
            T::LABEL,
            "denial reason must not be empty",
        ));
    }
    if r.model.is_some() && T::VENDOR.is_none() {
        return Err(labeled_invariant(T::LABEL, "this proxy reaches no models"));
    }
    Ok(())
}

/// Check status codes, error text and response size before inserting the outcome.
fn validate_proxy_outcome<T: ProxyAuditTable>(
    r: &ProxyOutcomeRecord<'_>,
) -> Result<(), AuditError> {
    if !(100..=599).contains(&r.http_status) {
        return Err(labeled_invariant(T::LABEL, "HTTP status must be 100..599"));
    }
    if let Some(status) = r.upstream_status
        && !(100..=599).contains(&status)
    {
        return Err(labeled_invariant(
            T::LABEL,
            "upstream status must be 100..599",
        ));
    }
    if let Some(error) = r.error
        && error.is_empty()
    {
        return Err(labeled_invariant(
            T::LABEL,
            "error must not be empty when present",
        ));
    }
    if r.response_bytes > i64::MAX as u64 {
        return Err(labeled_invariant(
            T::LABEL,
            "response bytes exceeds SQLite integer range",
        ));
    }
    Ok(())
}

/// Insert one request row into this connection/transaction. Assumes
/// [`validate_proxy_request`] passed and [`check_session_open`] ran.
fn insert_proxy_request_row<T: ProxyAuditTable>(
    conn: &Connection,
    r: &ProxyRequestRecord<'_, T::Route>,
) -> Result<(), AuditError> {
    // The table name is a compile-time constant from this crate and never comes
    // from user input. Only include the model column if the table has one.
    let (model_column, model_value) = match T::VENDOR {
        Some(_) => (", model", ", ?9"),
        None => ("", ""),
    };
    let sql = format!(
        "INSERT INTO {table} (
             request_id,
             session_id,
             received_at,
             method,
             target,
             route,
             decision,
             deny_reason
             {model_column}
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8 {model_value})",
        table = T::REQUEST_TABLE,
    );
    let (decision, deny_reason) = match r.decision {
        ProxyAuditDecision::Allow => ("allow", None),
        ProxyAuditDecision::Deny { reason } => ("deny", Some(reason.as_str())),
    };
    let request_id = r.request_id.as_uuid().to_string();
    let session_id = r.session_id.as_uuid().to_string();
    let received_at = r.received_at.as_millis();
    let route = r.route.as_str();
    let model = r.model.map(ModelId::as_str);
    let mut params: Vec<&dyn rusqlite::ToSql> = vec![
        &request_id,
        &session_id,
        &received_at,
        &r.method,
        &r.target,
        &route,
        &decision,
        &deny_reason,
    ];
    if T::VENDOR.is_some() {
        params.push(&model);
    }
    conn.execute(&sql, params.as_slice())?;
    Ok(())
}

/// Insert one outcome row into this connection/transaction. Assumes
/// [`validate_proxy_outcome`] passed.
fn insert_proxy_outcome_row<T: ProxyAuditTable>(
    conn: &Connection,
    r: &ProxyOutcomeRecord<'_>,
) -> Result<(), AuditError> {
    // See the table-name interpolation note on `insert_proxy_request_row`.
    let sql = format!(
        "INSERT INTO {table} (
             request_id,
             completed_at,
             http_status,
             upstream_url,
             upstream_status,
             response_bytes,
             error
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
        table = T::OUTCOME_TABLE,
    );
    conn.execute(
        &sql,
        params![
            r.request_id.as_uuid().to_string(),
            r.completed_at.as_millis(),
            i64::from(r.http_status),
            r.upstream_url,
            r.upstream_status.map(i64::from),
            r.response_bytes as i64,
            r.error,
        ],
    )?;
    Ok(())
}

// Implement the common request and outcome writes separately for each proxy. A
// blanket implementation could overlap with the specialised writers for Git pushes
// and flake provisioning.
macro_rules! impl_effect_table_for_proxy {
    ($marker:ty) => {
        impl crate::effect_table::sealed::Sealed for $marker {}
        impl crate::effect_table::EffectAuditTable for $marker {
            type RequestRow<'a> = ProxyRequestRecord<'a, <$marker as ProxyAuditTable>::Route>;
            type OutcomeRow<'a> = ProxyOutcomeRecord<'a>;
            type Key = RequestId;
            const REQUEST_TABLE: &'static str = <$marker as ProxyAuditTable>::REQUEST_TABLE;
            const OUTCOME_TABLE: &'static str = <$marker as ProxyAuditTable>::OUTCOME_TABLE;
            const LABEL: &'static str = <$marker as ProxyAuditTable>::LABEL;

            fn insert_request(
                conn: &Connection,
                row: &Self::RequestRow<'_>,
            ) -> Result<(), AuditError> {
                validate_proxy_request::<$marker>(row)?;
                insert_proxy_request_row::<$marker>(conn, row)
            }
            fn insert_outcome(
                conn: &Connection,
                row: &Self::OutcomeRow<'_>,
            ) -> Result<(), AuditError> {
                validate_proxy_outcome::<$marker>(row)?;
                insert_proxy_outcome_row::<$marker>(conn, row)
            }
            fn session_id(row: &Self::RequestRow<'_>) -> SessionId {
                row.session_id
            }
            fn request_key(row: &Self::RequestRow<'_>) -> RequestId {
                row.request_id
            }
            fn outcome_key(row: &Self::OutcomeRow<'_>) -> RequestId {
                row.request_id
            }
        }
    };
}

impl_effect_table_for_proxy!(crate::claude_proxy::ClaudeProxyAuditTable);
impl_effect_table_for_proxy!(crate::openai_proxy::OpenAiProxyAuditTable);
impl_effect_table_for_proxy!(crate::nix_cache::NixCacheAuditTable);

impl AuditLog {
    /// Check that the session is open before starting work. For example, call this
    /// before fetching a cache entry if you plan to record the request and result
    /// together afterwards. A session can close during the fetch, so the write
    /// checks again.
    pub fn require_session_open(&self, session_id: SessionId) -> Result<(), AuditError> {
        self.with_conn(|c| check_session_open(c, session_id))
    }

    /// List the models that had answered this session's requests by `until`, in
    /// the order they were first used.
    ///
    /// Only count requests that generate output, and only if we received a
    /// complete response with a successful status. Leave out requests that failed
    /// and those that only counted tokens.
    ///
    /// We don't look inside the response, so this includes a model that reported
    /// an error partway through its answer.
    pub fn models_answering_session(
        &self,
        session_id: SessionId,
        until: UnixMillis,
    ) -> Result<Vec<(ModelVendor, ModelId)>, AuditError> {
        let answered = |table: &str, outcomes: &str, route: &str| {
            format!(
                "SELECT r.model AS model, r.received_at AS at, r.rowid AS n
                 FROM {table} r JOIN {outcomes} o ON o.request_id = r.request_id
                 WHERE r.session_id = ?1 AND r.route = '{route}' AND r.model IS NOT NULL
                   AND o.completed_at <= ?2 AND o.error IS NULL
                   AND o.upstream_status BETWEEN 200 AND 299
                   AND o.http_status BETWEEN 200 AND 299"
            )
        };
        let mut uses: Vec<(i64, ModelVendor, ModelId)> = Vec::new();
        self.with_conn(|c| {
            for (vendor, sql) in [
                (
                    ModelVendor::Anthropic,
                    answered("claude_proxy_request", "claude_proxy_outcome", "messages"),
                ),
                (
                    ModelVendor::OpenAi,
                    answered("openai_proxy_request", "openai_proxy_outcome", "responses"),
                ),
            ] {
                let mut stmt = c.prepare(&format!(
                    "SELECT model, MIN(at) FROM ({sql}) GROUP BY model ORDER BY MIN(at), MIN(n)"
                ))?;
                let rows = stmt.query_map(
                    params![session_id.as_uuid().to_string(), until.as_millis()],
                    |row| Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)?)),
                )?;
                for row in rows {
                    let (model, at) = row?;
                    let model = ModelId::try_new(model)
                        .map_err(|_| AuditError::Invariant("recorded model id does not parse"))?;
                    uses.push((at, vendor, model));
                }
            }
            Ok(())
        })?;
        uses.sort_by_key(|(at, _, _)| *at);
        Ok(uses
            .into_iter()
            .map(|(_, vendor, model)| (vendor, model))
            .collect())
    }
}

#[cfg(any(test, feature = "test-support"))]
impl AuditLog {
    /// Return the status, byte count and error for this test request.
    pub(crate) fn proxy_outcome_for_test<T: ProxyAuditTable>(
        &self,
        request_id: RequestId,
    ) -> Result<Option<(u16, u64, Option<String>)>, AuditError> {
        let sql = format!(
            "SELECT http_status, response_bytes, error
             FROM {table}
             WHERE request_id = ?1",
            table = T::OUTCOME_TABLE,
        );
        self.with_conn(|c| {
            c.query_row(&sql, params![request_id.as_uuid().to_string()], |row| {
                let http_status: i64 = row.get(0)?;
                let response_bytes: i64 = row.get(1)?;
                let error: Option<String> = row.get(2)?;
                Ok((http_status as u16, response_bytes as u64, error))
            })
            .optional()
            .map_err(AuditError::from)
        })
    }

    /// List routes, decisions and response statuses in request order. Unexpected
    /// routes or decisions in a test fixture cause a panic.
    #[allow(clippy::type_complexity)]
    pub(crate) fn list_proxy_requests_for_session_for_test<T: ProxyAuditTable>(
        &self,
        id: SessionId,
    ) -> Result<Vec<(T::Route, ProxyAuditDecision, Option<u16>)>, AuditError> {
        let sql = format!(
            "SELECT r.route, r.decision, r.deny_reason, o.http_status
             FROM {request_table} r
             LEFT JOIN {outcome_table} o ON o.request_id = r.request_id
             WHERE r.session_id = ?1
             ORDER BY r.received_at ASC, r.rowid ASC",
            request_table = T::REQUEST_TABLE,
            outcome_table = T::OUTCOME_TABLE,
        );
        self.with_conn(|c| {
            let mut stmt = c.prepare(&sql)?;
            let rows = stmt
                .query_map(params![id.as_uuid().to_string()], |row| {
                    let route: String = row.get(0)?;
                    let decision: String = row.get(1)?;
                    let deny_reason: Option<String> = row.get(2)?;
                    let http_status: Option<i64> = row.get(3)?;
                    Ok((route, decision, deny_reason, http_status))
                })?
                .collect::<Result<Vec<_>, _>>()?;
            Ok(rows
                .into_iter()
                .map(|(route, decision, deny_reason, http_status)| {
                    let route = T::Route::from_str(&route)
                        .unwrap_or_else(|| panic!("unknown {} audit route {route:?}", T::LABEL));
                    let decision = match (decision.as_str(), deny_reason) {
                        ("allow", _) => ProxyAuditDecision::Allow,
                        ("deny", Some(reason)) => ProxyAuditDecision::Deny { reason },
                        (other, deny_reason) => panic!(
                            "unexpected {} audit decision row: decision={other:?} deny_reason={deny_reason:?}",
                            T::LABEL
                        ),
                    };
                    (route, decision, http_status.map(|status| status as u16))
                })
                .collect())
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::sample_session;
    use proptest::prelude::*;

    /// Tiny scratch backend used to exercise the generic DAO without
    /// pulling in any production migration.
    #[derive(Copy, Clone, Debug, Eq, PartialEq)]
    enum TestRoute {
        A,
        B,
    }

    impl TestRoute {
        const ALL: [Self; 2] = [Self::A, Self::B];
    }

    impl ProxyAuditRoute for TestRoute {
        fn as_str(self) -> &'static str {
            match self {
                Self::A => "a",
                Self::B => "b",
            }
        }
        fn from_str(raw: &str) -> Option<Self> {
            match raw {
                "a" => Some(Self::A),
                "b" => Some(Self::B),
                _ => None,
            }
        }
    }

    struct TestTable;

    impl ProxyAuditTable for TestTable {
        type Route = TestRoute;
        const REQUEST_TABLE: &'static str = "test_proxy_request";
        const OUTCOME_TABLE: &'static str = "test_proxy_outcome";
        const LABEL: &'static str = "Test proxy";
        const VENDOR: Option<ModelVendor> = None;
    }

    // The scratch table also flows through the generic guard, so the tests below
    // exercise `begin_effect`/`complete`/`record_effect_coalesced` on it.
    impl_effect_table_for_proxy!(TestTable);

    /// Install scratch tables matching the same shape the real
    /// per-backend migrations create, so the generic DAO can exercise
    /// the same INSERT path.
    fn install_test_tables(log: &AuditLog) {
        log.with_conn_mut(|c| {
            c.execute_batch(
                r#"
CREATE TABLE test_proxy_request (
    request_id  TEXT PRIMARY KEY,
    session_id  TEXT NOT NULL REFERENCES session(session_id),
    received_at INTEGER NOT NULL,
    method      TEXT NOT NULL CHECK (method != ''),
    target      TEXT NOT NULL CHECK (target != ''),
    route       TEXT NOT NULL CHECK (route IN ('a', 'b')),
    decision    TEXT NOT NULL CHECK (decision IN ('allow', 'deny')),
    deny_reason TEXT,
    CHECK (
        (decision = 'allow' AND deny_reason IS NULL)
        OR (decision = 'deny' AND deny_reason IS NOT NULL AND deny_reason != '')
    )
);

CREATE TABLE test_proxy_outcome (
    request_id      TEXT PRIMARY KEY REFERENCES test_proxy_request(request_id),
    completed_at    INTEGER NOT NULL,
    http_status     INTEGER NOT NULL CHECK (http_status BETWEEN 100 AND 599),
    upstream_url    TEXT,
    upstream_status INTEGER CHECK (upstream_status BETWEEN 100 AND 599),
    response_bytes  INTEGER NOT NULL CHECK (response_bytes >= 0),
    error           TEXT CHECK (error IS NULL OR error != '')
);

CREATE TRIGGER test_proxy_request_requires_open_session
BEFORE INSERT ON test_proxy_request
WHEN EXISTS (
    SELECT 1 FROM session
    WHERE session_id = NEW.session_id AND closed_at IS NOT NULL
)
BEGIN
    SELECT RAISE(ABORT, 'session is closed');
END;
"#,
            )?;
            Ok(())
        })
        .unwrap();
    }

    fn sample_outcome(request_id: RequestId) -> ProxyOutcomeRecord<'static> {
        ProxyOutcomeRecord {
            request_id,
            completed_at: UnixMillis::from_millis(1_700_000_500),
            http_status: 200,
            upstream_url: Some("https://example.test/x"),
            upstream_status: Some(200),
            response_bytes: 16,
            error: None,
        }
    }

    #[allow(clippy::type_complexity)]
    fn dump_request_rows(
        log: &AuditLog,
    ) -> Vec<(
        String,
        String,
        i64,
        String,
        String,
        String,
        String,
        Option<String>,
    )> {
        log.with_conn(|c| {
            let mut stmt = c.prepare(
                "SELECT request_id, session_id, received_at, method, target, route, decision, \
                 deny_reason FROM test_proxy_request ORDER BY rowid",
            )?;
            let rows = stmt
                .query_map([], |r| {
                    Ok((
                        r.get(0)?,
                        r.get(1)?,
                        r.get(2)?,
                        r.get(3)?,
                        r.get(4)?,
                        r.get(5)?,
                        r.get(6)?,
                        r.get(7)?,
                    ))
                })?
                .collect::<Result<Vec<_>, _>>()?;
            Ok(rows)
        })
        .unwrap()
    }

    #[allow(clippy::type_complexity)]
    fn dump_outcome_rows(
        log: &AuditLog,
    ) -> Vec<(
        String,
        i64,
        i64,
        Option<String>,
        Option<i64>,
        i64,
        Option<String>,
    )> {
        log.with_conn(|c| {
            let mut stmt = c.prepare(
                "SELECT request_id, completed_at, http_status, upstream_url, upstream_status, \
                 response_bytes, error FROM test_proxy_outcome ORDER BY rowid",
            )?;
            let rows = stmt
                .query_map([], |r| {
                    Ok((
                        r.get(0)?,
                        r.get(1)?,
                        r.get(2)?,
                        r.get(3)?,
                        r.get(4)?,
                        r.get(5)?,
                        r.get(6)?,
                    ))
                })?
                .collect::<Result<Vec<_>, _>>()?;
            Ok(rows)
        })
        .unwrap()
    }

    // Combining the writes must preserve the session check.
    #[test]
    fn request_and_outcome_rejects_closed_session_without_writing() {
        let log = AuditLog::open_in_memory().unwrap();
        install_test_tables(&log);
        let s = sample_session();
        log.open_session(&s).unwrap();
        log.close_session(s.session_id, UnixMillis::from_millis(1_700_000_050))
            .unwrap();
        let request_id = RequestId::new();

        let err = log
            .record_effect_coalesced::<TestTable>(
                &ProxyRequestRecord {
                    request_id,
                    session_id: s.session_id,
                    received_at: UnixMillis::from_millis(1_700_000_100),
                    method: "POST",
                    target: "/x",
                    route: TestRoute::A,
                    decision: &ProxyAuditDecision::Allow,
                    model: None,
                },
                &sample_outcome(request_id),
            )
            .unwrap_err();
        assert!(
            matches!(err, AuditError::SessionClosed { .. }),
            "got: {err:?}"
        );
        assert!(
            dump_request_rows(&log).is_empty(),
            "no request row on reject"
        );
        assert!(
            dump_outcome_rows(&log).is_empty(),
            "no outcome row on reject"
        );
    }

    // An outcome for another request must leave both tables unchanged.
    #[test]
    fn request_and_outcome_rejects_mismatched_request_ids_without_writing() {
        let log = AuditLog::open_in_memory().unwrap();
        install_test_tables(&log);
        let s = sample_session();
        log.open_session(&s).unwrap();
        let request_id = RequestId::new();
        let other_id = RequestId::new();

        let err = log
            .record_effect_coalesced::<TestTable>(
                &ProxyRequestRecord {
                    request_id,
                    session_id: s.session_id,
                    received_at: UnixMillis::from_millis(1_700_000_100),
                    method: "POST",
                    target: "/x",
                    route: TestRoute::A,
                    decision: &ProxyAuditDecision::Allow,
                    model: None,
                },
                &sample_outcome(other_id),
            )
            .unwrap_err();
        assert!(
            matches!(
                err,
                AuditError::Invariant("coalesced audit rows must share a key")
            ),
            "got: {err:?}"
        );
        assert!(dump_request_rows(&log).is_empty());
        assert!(dump_outcome_rows(&log).is_empty());
    }

    #[test]
    fn request_then_outcome_roundtrip() {
        let log = AuditLog::open_in_memory().unwrap();
        install_test_tables(&log);
        let s = sample_session();
        log.open_session(&s).unwrap();
        let request_id = RequestId::new();

        log.seed_effect_request::<TestTable>(&ProxyRequestRecord {
            request_id,
            session_id: s.session_id,
            received_at: UnixMillis::from_millis(1_700_000_400),
            method: "POST",
            target: "/x",
            route: TestRoute::A,
            decision: &ProxyAuditDecision::Allow,
            model: None,
        })
        .unwrap();
        log.seed_effect_outcome::<TestTable>(&sample_outcome(request_id))
            .unwrap();

        let entries = log
            .list_proxy_requests_for_session_for_test::<TestTable>(s.session_id)
            .unwrap();
        assert_eq!(
            entries,
            vec![(TestRoute::A, ProxyAuditDecision::Allow, Some(200))]
        );
        assert_eq!(
            log.proxy_outcome_for_test::<TestTable>(request_id).unwrap(),
            Some((200, 16, None))
        );
    }

    #[test]
    fn request_rejects_empty_method_target_and_deny_reason() {
        let log = AuditLog::open_in_memory().unwrap();
        install_test_tables(&log);
        let s = sample_session();
        log.open_session(&s).unwrap();

        let empty_method = log
            .seed_effect_request::<TestTable>(&ProxyRequestRecord {
                request_id: RequestId::new(),
                session_id: s.session_id,
                received_at: UnixMillis::from_millis(1_700_000_100),
                method: "",
                target: "/x",
                route: TestRoute::A,
                decision: &ProxyAuditDecision::Allow,
                model: None,
            })
            .unwrap_err();
        assert!(
            matches!(
                empty_method,
                AuditError::LabeledInvariant {
                    label: "Test proxy",
                    message: "method must not be empty"
                }
            ),
            "got: {empty_method:?}"
        );

        let empty_target = log
            .seed_effect_request::<TestTable>(&ProxyRequestRecord {
                request_id: RequestId::new(),
                session_id: s.session_id,
                received_at: UnixMillis::from_millis(1_700_000_100),
                method: "POST",
                target: "",
                route: TestRoute::A,
                decision: &ProxyAuditDecision::Allow,
                model: None,
            })
            .unwrap_err();
        assert!(
            matches!(
                empty_target,
                AuditError::LabeledInvariant {
                    label: "Test proxy",
                    message: "target must not be empty"
                }
            ),
            "got: {empty_target:?}"
        );

        let empty_deny_reason = log
            .seed_effect_request::<TestTable>(&ProxyRequestRecord {
                request_id: RequestId::new(),
                session_id: s.session_id,
                received_at: UnixMillis::from_millis(1_700_000_100),
                method: "POST",
                target: "/x",
                route: TestRoute::A,
                decision: &ProxyAuditDecision::Deny {
                    reason: String::new(),
                },
                model: None,
            })
            .unwrap_err();
        assert!(
            matches!(
                empty_deny_reason,
                AuditError::LabeledInvariant {
                    label: "Test proxy",
                    message: "denial reason must not be empty"
                }
            ),
            "got: {empty_deny_reason:?}"
        );
    }

    #[test]
    fn outcome_rejects_out_of_range_status() {
        let log = AuditLog::open_in_memory().unwrap();
        install_test_tables(&log);
        let s = sample_session();
        log.open_session(&s).unwrap();
        let request_id = RequestId::new();
        log.seed_effect_request::<TestTable>(&ProxyRequestRecord {
            request_id,
            session_id: s.session_id,
            received_at: UnixMillis::from_millis(1_700_000_100),
            method: "POST",
            target: "/x",
            route: TestRoute::A,
            decision: &ProxyAuditDecision::Allow,
            model: None,
        })
        .unwrap();

        let bad_status = log
            .seed_effect_outcome::<TestTable>(&ProxyOutcomeRecord {
                request_id,
                completed_at: UnixMillis::from_millis(1_700_000_500),
                http_status: 99,
                upstream_url: None,
                upstream_status: None,
                response_bytes: 0,
                error: None,
            })
            .unwrap_err();
        assert!(
            matches!(
                bad_status,
                AuditError::LabeledInvariant {
                    label: "Test proxy",
                    message: "HTTP status must be 100..599"
                }
            ),
            "got: {bad_status:?}"
        );

        let bad_upstream = log
            .seed_effect_outcome::<TestTable>(&ProxyOutcomeRecord {
                request_id,
                completed_at: UnixMillis::from_millis(1_700_000_500),
                http_status: 502,
                upstream_url: None,
                upstream_status: Some(600),
                response_bytes: 0,
                error: None,
            })
            .unwrap_err();
        assert!(
            matches!(
                bad_upstream,
                AuditError::LabeledInvariant {
                    label: "Test proxy",
                    message: "upstream status must be 100..599"
                }
            ),
            "got: {bad_upstream:?}"
        );
    }

    #[test]
    fn outcome_rejects_empty_error_and_oversize_bytes() {
        let log = AuditLog::open_in_memory().unwrap();
        install_test_tables(&log);
        let s = sample_session();
        log.open_session(&s).unwrap();
        let request_id = RequestId::new();
        log.seed_effect_request::<TestTable>(&ProxyRequestRecord {
            request_id,
            session_id: s.session_id,
            received_at: UnixMillis::from_millis(1_700_000_100),
            method: "POST",
            target: "/x",
            route: TestRoute::A,
            decision: &ProxyAuditDecision::Allow,
            model: None,
        })
        .unwrap();

        let empty_err = log
            .seed_effect_outcome::<TestTable>(&ProxyOutcomeRecord {
                request_id,
                completed_at: UnixMillis::from_millis(1_700_000_500),
                http_status: 502,
                upstream_url: None,
                upstream_status: None,
                response_bytes: 0,
                error: Some(""),
            })
            .unwrap_err();
        assert!(
            matches!(
                empty_err,
                AuditError::LabeledInvariant {
                    label: "Test proxy",
                    message: "error must not be empty when present"
                }
            ),
            "got: {empty_err:?}"
        );

        let too_big = log
            .seed_effect_outcome::<TestTable>(&ProxyOutcomeRecord {
                request_id,
                completed_at: UnixMillis::from_millis(1_700_000_500),
                http_status: 200,
                upstream_url: None,
                upstream_status: None,
                response_bytes: u64::MAX,
                error: None,
            })
            .unwrap_err();
        assert!(
            matches!(
                too_big,
                AuditError::LabeledInvariant {
                    label: "Test proxy",
                    message: "response bytes exceeds SQLite integer range"
                }
            ),
            "got: {too_big:?}"
        );
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(64))]

        /// For any valid request+outcome pair, the values read back via
        /// the generic SELECT helpers match what was written. Exercises
        /// the shared INSERT/SELECT path against arbitrary string and
        /// numeric payloads, so any divergence between the writer and
        /// reader shows up as a roundtrip mismatch.
        #[test]
        fn proxy_request_outcome_roundtrip_preserves_all_fields(
            // Excludes NUL because SQLite TEXT columns can't carry it
            // (rusqlite would round-trip it as BLOB) — anything else,
            // including SQL meta-characters, is fair game and goes
            // through parameterised queries.
            method in "[\\x01-\\x7e]{1,16}",
            target in "/[\\x01-\\x7e&&[^\\x00]]{0,80}",
            route in proptest::sample::select(TestRoute::ALL.to_vec()),
            deny_reason in proptest::option::of("[\\x01-\\x7e]{1,80}"),
            http_status in 100u16..=599,
            upstream_status in proptest::option::of(100u16..=599),
            upstream_url in proptest::option::of("[\\x01-\\x7e]{1,80}"),
            response_bytes in 0u64..=(i64::MAX as u64),
            error in proptest::option::of("[\\x01-\\x7e]{1,80}"),
        ) {
            let log = AuditLog::open_in_memory().unwrap();
            install_test_tables(&log);
            let s = sample_session();
            log.open_session(&s).unwrap();
            let request_id = RequestId::new();

            let decision = match &deny_reason {
                None => ProxyAuditDecision::Allow,
                Some(reason) => ProxyAuditDecision::Deny { reason: reason.clone() },
            };

            log.seed_effect_request::<TestTable>(&ProxyRequestRecord {
                request_id,
                session_id: s.session_id,
                received_at: UnixMillis::from_millis(1_700_000_400),
                method: &method,
                target: &target,
                route,
                decision: &decision,
                model: None,
            })
            .unwrap();

            log.seed_effect_outcome::<TestTable>(&ProxyOutcomeRecord {
                request_id,
                completed_at: UnixMillis::from_millis(1_700_000_500),
                http_status,
                upstream_url: upstream_url.as_deref(),
                upstream_status,
                response_bytes,
                error: error.as_deref(),
            })
            .unwrap();

            let outcome = log.proxy_outcome_for_test::<TestTable>(request_id).unwrap();
            prop_assert_eq!(outcome, Some((http_status, response_bytes, error)));

            let entries = log
                .list_proxy_requests_for_session_for_test::<TestTable>(s.session_id)
                .unwrap();
            prop_assert_eq!(entries, vec![(route, decision, Some(http_status))]);
        }
    }
}
