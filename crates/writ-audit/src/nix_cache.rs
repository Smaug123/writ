//! Record which Nix cache entries a VM requested and the responses it received.

use rusqlite::{Row, params};

use super::proxy_table::{
    ProxyAuditDecision, ProxyAuditRoute, ProxyAuditTable, ProxyOutcomeRecord, ProxyRequestRecord,
};
use super::validation::u16_from_sql_status;
use super::{AuditError, AuditLog};
use writ_core::core::ModelVendor;
use writ_core::core::{RequestId, SessionId, UnixMillis};

/// Which part of the Nix binary cache the VM tried to read.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum NixCacheAuditRoute {
    /// Information about the cache itself.
    CacheInfo,
    /// Metadata for a store path.
    NarInfo,
    /// The archive containing the store path's contents.
    Nar,
    /// The request matched no supported cache route.
    Unsupported,
}

impl ProxyAuditRoute for NixCacheAuditRoute {
    fn as_str(self) -> &'static str {
        match self {
            Self::CacheInfo => "cache_info",
            Self::NarInfo => "narinfo",
            Self::Nar => "nar",
            Self::Unsupported => "unsupported",
        }
    }

    fn from_str(raw: &str) -> Option<Self> {
        Some(match raw {
            "cache_info" => Self::CacheInfo,
            "narinfo" => Self::NarInfo,
            "nar" => Self::Nar,
            "unsupported" => Self::Unsupported,
            _ => return None,
        })
    }
}

/// The tables used to record a VM's Nix cache reads.
pub(super) struct NixCacheAuditTable;

impl ProxyAuditTable for NixCacheAuditTable {
    type Route = NixCacheAuditRoute;
    const REQUEST_TABLE: &'static str = "nix_cache_request";
    const OUTCOME_TABLE: &'static str = "nix_cache_outcome";
    const LABEL: &'static str = "Nix cache";
    const VENDOR: Option<ModelVendor> = None;
}

/// Whether the broker allowed this cache request.
pub type NixCacheAuditDecision = ProxyAuditDecision;
/// The cache request and the broker's decision.
pub type NixCacheRequestRecord<'a> = ProxyRequestRecord<'a, NixCacheAuditRoute>;
/// The cache response and any upstream status or error.
pub type NixCacheOutcomeRecord<'a> = ProxyOutcomeRecord<'a>;

/// A cache request and its recorded result. If `completed_at` is `None`, there is
/// no outcome in the log and all the response fields are absent.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NixCacheAuditEntry {
    pub request_id: RequestId,
    pub session_id: SessionId,
    pub received_at: UnixMillis,
    pub method: String,
    pub target: String,
    pub route: NixCacheAuditRoute,
    pub decision: NixCacheAuditDecision,
    pub completed_at: Option<UnixMillis>,
    /// HTTP status returned to the VM.
    pub http_status: Option<u16>,
    pub upstream_url: Option<String>,
    /// HTTP status from the upstream cache, if it sent a response.
    pub upstream_status: Option<u16>,
    pub response_bytes: Option<u64>,
    pub error: Option<String>,
}

impl AuditLog {
    /// Save a cache request and its outcome in one transaction. The IDs must match
    /// and the session must still be open. If the session closed during the fetch,
    /// neither row is saved. See [`Self::record_effect_coalesced`].
    pub fn record_nix_cache_request_and_outcome(
        &self,
        request: &NixCacheRequestRecord<'_>,
        outcome: &NixCacheOutcomeRecord<'_>,
    ) -> Result<(), AuditError> {
        self.record_effect_coalesced::<NixCacheAuditTable>(request, outcome)
    }

    /// List cache requests for this session in the order received, including
    /// requests with no recorded outcome.
    pub fn list_nix_cache_requests_for_session(
        &self,
        id: SessionId,
    ) -> Result<Vec<NixCacheAuditEntry>, AuditError> {
        self.with_conn(|c| {
            let mut stmt = c.prepare(
                "SELECT
                     r.request_id,
                     r.session_id,
                     r.received_at,
                     r.method,
                     r.target,
                     r.route,
                     r.decision,
                     r.deny_reason,
                     o.completed_at,
                     o.http_status,
                     o.upstream_url,
                     o.upstream_status,
                     o.response_bytes,
                     o.error
                 FROM nix_cache_request r
                 LEFT JOIN nix_cache_outcome o ON o.request_id = r.request_id
                 WHERE r.session_id = ?1
                 ORDER BY r.received_at ASC, r.rowid ASC",
            )?;
            let rows = stmt
                .query_map(
                    params![id.as_uuid().to_string()],
                    nix_cache_audit_entry_from_row,
                )?
                .collect::<Result<Vec<_>, _>>()?;
            rows.into_iter().collect::<Result<Vec<_>, _>>()
        })
    }
}

fn nix_cache_audit_entry_from_row(
    row: &Row<'_>,
) -> rusqlite::Result<Result<NixCacheAuditEntry, AuditError>> {
    let request_id_str: String = row.get(0)?;
    let session_id_str: String = row.get(1)?;
    let received_at: i64 = row.get(2)?;
    let method: String = row.get(3)?;
    let target: String = row.get(4)?;
    let route: String = row.get(5)?;
    let decision: String = row.get(6)?;
    let deny_reason: Option<String> = row.get(7)?;
    let completed_at: Option<i64> = row.get(8)?;
    let http_status: Option<i64> = row.get(9)?;
    let upstream_url: Option<String> = row.get(10)?;
    let upstream_status: Option<i64> = row.get(11)?;
    let response_bytes: Option<i64> = row.get(12)?;
    let error: Option<String> = row.get(13)?;

    let parse = || -> Result<NixCacheAuditEntry, AuditError> {
        let request_id = uuid::Uuid::parse_str(&request_id_str)
            .map_err(|_| AuditError::Invariant("Nix cache audit row: request_id not a uuid"))?;
        let session_id = uuid::Uuid::parse_str(&session_id_str)
            .map_err(|_| AuditError::Invariant("Nix cache audit row: session_id not a uuid"))?;
        let decision = match (decision.as_str(), deny_reason) {
            ("allow", None) => NixCacheAuditDecision::Allow,
            ("deny", Some(reason)) if !reason.is_empty() => NixCacheAuditDecision::Deny { reason },
            ("deny", _) => {
                return Err(AuditError::Invariant(
                    "Nix cache audit deny row lacks reason",
                ));
            }
            ("allow", Some(_)) => {
                return Err(AuditError::Invariant(
                    "Nix cache audit allow row has deny reason",
                ));
            }
            _ => {
                return Err(AuditError::Invariant("Nix cache audit decision is invalid"));
            }
        };
        let http_status = http_status.map(u16_from_sql_status).transpose()?;
        let upstream_status = upstream_status.map(u16_from_sql_status).transpose()?;
        let response_bytes = response_bytes
            .map(|value| {
                u64::try_from(value).map_err(|_| {
                    AuditError::Invariant("Nix cache audit response bytes is negative")
                })
            })
            .transpose()?;
        let route = NixCacheAuditRoute::from_str(&route)
            .ok_or(AuditError::Invariant("Nix cache audit route is invalid"))?;
        Ok(NixCacheAuditEntry {
            request_id: RequestId::from_uuid(request_id),
            session_id: SessionId::from_uuid(session_id),
            received_at: UnixMillis::from_millis(received_at),
            method,
            target,
            route,
            decision,
            completed_at: completed_at.map(UnixMillis::from_millis),
            http_status,
            upstream_url,
            upstream_status,
            response_bytes,
            error,
        })
    };
    Ok(parse())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::sample_session;

    fn record_nix_cache_request(
        log: &AuditLog,
        request_id: RequestId,
        session_id: SessionId,
        decision: &NixCacheAuditDecision,
        route: NixCacheAuditRoute,
    ) -> Result<(), AuditError> {
        log.seed_effect_request::<NixCacheAuditTable>(&NixCacheRequestRecord {
            request_id,
            session_id,
            received_at: UnixMillis::from_millis(1_700_000_100),
            method: "GET",
            target: "/v1/nix/cache/nix-cache-info",
            route,
            decision,
            model: None,
        })
    }

    #[test]
    fn nix_cache_request_then_outcome_roundtrips() {
        let log = AuditLog::open_in_memory().unwrap();
        let s = sample_session();
        log.open_session(&s).unwrap();
        let request_id = RequestId::new();

        record_nix_cache_request(
            &log,
            request_id,
            s.session_id,
            &NixCacheAuditDecision::Allow,
            NixCacheAuditRoute::CacheInfo,
        )
        .unwrap();
        log.seed_effect_outcome::<NixCacheAuditTable>(&NixCacheOutcomeRecord {
            request_id,
            completed_at: UnixMillis::from_millis(1_700_000_120),
            http_status: 200,
            upstream_url: Some("https://cache.example.test/nix-cache-info"),
            upstream_status: Some(200),
            response_bytes: 48,
            error: None,
        })
        .unwrap();

        let entries = log
            .list_nix_cache_requests_for_session(s.session_id)
            .unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].request_id, request_id);
        assert_eq!(entries[0].session_id, s.session_id);
        assert_eq!(entries[0].method, "GET");
        assert_eq!(entries[0].target, "/v1/nix/cache/nix-cache-info");
        assert_eq!(entries[0].route, NixCacheAuditRoute::CacheInfo);
        assert_eq!(entries[0].decision, NixCacheAuditDecision::Allow);
        assert_eq!(
            entries[0].completed_at,
            Some(UnixMillis::from_millis(1_700_000_120))
        );
        assert_eq!(entries[0].http_status, Some(200));
        assert_eq!(
            entries[0].upstream_url.as_deref(),
            Some("https://cache.example.test/nix-cache-info")
        );
        assert_eq!(entries[0].upstream_status, Some(200));
        assert_eq!(entries[0].response_bytes, Some(48));
        assert_eq!(entries[0].error, None);
    }

    #[test]
    fn nix_cache_deny_request_roundtrips_without_upstream() {
        let log = AuditLog::open_in_memory().unwrap();
        let s = sample_session();
        log.open_session(&s).unwrap();
        let request_id = RequestId::new();
        let decision = NixCacheAuditDecision::Deny {
            reason: "missing credentials".into(),
        };

        record_nix_cache_request(
            &log,
            request_id,
            s.session_id,
            &decision,
            NixCacheAuditRoute::Unsupported,
        )
        .unwrap();
        log.seed_effect_outcome::<NixCacheAuditTable>(&NixCacheOutcomeRecord {
            request_id,
            completed_at: UnixMillis::from_millis(1_700_000_101),
            http_status: 401,
            upstream_url: None,
            upstream_status: None,
            response_bytes: 25,
            error: None,
        })
        .unwrap();

        let entries = log
            .list_nix_cache_requests_for_session(s.session_id)
            .unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].decision, decision);
        assert_eq!(entries[0].route, NixCacheAuditRoute::Unsupported);
        assert_eq!(entries[0].http_status, Some(401));
        assert_eq!(entries[0].upstream_url, None);
        assert_eq!(entries[0].upstream_status, None);
    }

    #[test]
    fn nix_cache_nar_request_route_roundtrips() {
        let log = AuditLog::open_in_memory().unwrap();
        let s = sample_session();
        log.open_session(&s).unwrap();
        let request_id = RequestId::new();

        record_nix_cache_request(
            &log,
            request_id,
            s.session_id,
            &NixCacheAuditDecision::Allow,
            NixCacheAuditRoute::Nar,
        )
        .unwrap();
        log.seed_effect_outcome::<NixCacheAuditTable>(&NixCacheOutcomeRecord {
            request_id,
            completed_at: UnixMillis::from_millis(1_700_000_130),
            http_status: 200,
            upstream_url: Some("https://cache.example.test/nar/proof.nar.xz"),
            upstream_status: Some(200),
            response_bytes: 8192,
            error: None,
        })
        .unwrap();

        let entries = log
            .list_nix_cache_requests_for_session(s.session_id)
            .unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].route, NixCacheAuditRoute::Nar);
        assert_eq!(entries[0].http_status, Some(200));
        assert_eq!(entries[0].response_bytes, Some(8192));
    }

    #[test]
    fn nix_cache_outcome_without_request_is_rejected() {
        let log = AuditLog::open_in_memory().unwrap();
        let err = log
            .seed_effect_outcome::<NixCacheAuditTable>(&NixCacheOutcomeRecord {
                request_id: RequestId::new(),
                completed_at: UnixMillis::from_millis(1),
                http_status: 502,
                upstream_url: Some("https://cache.example.test/nix-cache-info"),
                upstream_status: None,
                response_bytes: 0,
                error: Some("upstream request failed"),
            })
            .unwrap_err();
        let AuditError::Sqlite(e) = err else {
            panic!("expected sqlite FK error, got: {err:?}");
        };
        assert!(
            e.to_string().to_lowercase().contains("foreign key"),
            "expected FK violation, got: {e}"
        );
    }
}
