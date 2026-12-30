//! Check the records a handler actually wrote. After exercising the handler, check
//! that it recorded an outcome and that every request has a matching outcome.

use crate::AuditLog;

impl AuditLog {
    /// Check that every request has an outcome with the same key. Use trusted table
    /// and column names because the query includes them directly in SQL.
    ///
    /// An empty table also passes. Use [`Self::table_row_count_for_test`] before
    /// and after the call under test to check that it recorded an outcome.
    ///
    /// # Panics
    ///
    /// Panics if the query fails or any request has no matching outcome.
    pub fn assert_effect_audit_pairs_complete(
        &self,
        request_table: &str,
        outcome_table: &str,
        join_column: &str,
    ) {
        let unpaired = self.unpaired_effect_request_rows(request_table, outcome_table, join_column);
        assert!(
            unpaired == 0,
            "audit-pair invariant violated: {unpaired} row(s) in `{request_table}` have no \
             matching `{outcome_table}` row on `{join_column}` — an effect was performed \
             without recording its outcome",
        );
    }

    /// Count requests with no outcome under the same key. Like
    /// [`Self::count_unpaired_effect_request_rows`], this requires trusted names. A
    /// query failure causes a panic.
    pub fn unpaired_effect_request_rows(
        &self,
        request_table: &str,
        outcome_table: &str,
        join_column: &str,
    ) -> u64 {
        self.count_unpaired_effect_request_rows(request_table, outcome_table, join_column)
            .expect("audit-pair oracle count query")
    }

    /// Count the rows in a trusted audit table. For example, compare counts before
    /// and after calling a handler to check that it wrote a record. Panics if the
    /// query fails.
    pub fn table_row_count_for_test(&self, table: &str) -> u64 {
        let sql = format!("SELECT COUNT(*) FROM {table}");
        self.with_conn(|c| {
            let count: i64 = c.query_row(&sql, [], |row| row.get(0))?;
            Ok(count as u64)
        })
        .expect("audit table row-count query")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::sample_session;
    use writ_core::core::{RequestId, UnixMillis};

    use crate::claude_proxy::{
        ClaudeProxyAuditDecision, ClaudeProxyAuditRoute, ClaudeProxyAuditTable,
        ClaudeProxyOutcomeRecord, ClaudeProxyRequestRecord,
    };

    const REQ: &str = "claude_proxy_request";
    const OUT: &str = "claude_proxy_outcome";
    const KEY: &str = "request_id";

    fn record_request(
        log: &AuditLog,
        session_id: writ_core::core::SessionId,
        request_id: RequestId,
    ) {
        log.seed_effect_request::<ClaudeProxyAuditTable>(&ClaudeProxyRequestRecord {
            request_id,
            session_id,
            received_at: UnixMillis::from_millis(1_700_000_200),
            method: "POST",
            target: "/v1/messages",
            route: ClaudeProxyAuditRoute::Messages,
            decision: &ClaudeProxyAuditDecision::Allow,
            model: None,
        })
        .unwrap();
    }

    fn record_outcome(log: &AuditLog, request_id: RequestId) {
        log.seed_effect_outcome::<ClaudeProxyAuditTable>(&ClaudeProxyOutcomeRecord {
            request_id,
            completed_at: UnixMillis::from_millis(1_700_000_240),
            http_status: 200,
            upstream_url: Some("https://api.anthropic.com/v1/messages"),
            upstream_status: Some(200),
            response_bytes: 128,
            error: None,
        })
        .unwrap();
    }

    // A completed request has a matching outcome.
    #[test]
    fn complete_pair_satisfies_the_oracle() {
        let log = AuditLog::open_in_memory().unwrap();
        let s = sample_session();
        log.open_session(&s).unwrap();
        let request_id = RequestId::new();

        let before = log.table_row_count_for_test(OUT);
        record_request(&log, s.session_id, request_id);
        record_outcome(&log, request_id);

        // Non-vacuity: the drive actually recorded an outcome.
        assert_eq!(log.table_row_count_for_test(OUT), before + 1);
        assert_eq!(log.unpaired_effect_request_rows(REQ, OUT, KEY), 0);
        log.assert_effect_audit_pairs_complete(REQ, OUT, KEY);
    }

    // Simulate a handler that never recorded its result.
    #[test]
    fn missing_outcome_is_detected_as_unpaired() {
        let log = AuditLog::open_in_memory().unwrap();
        let s = sample_session();
        log.open_session(&s).unwrap();

        record_request(&log, s.session_id, RequestId::new());
        // Deliberately skip the outcome — this is the un-audited effect.

        assert_eq!(log.unpaired_effect_request_rows(REQ, OUT, KEY), 1);
    }

    // Check that a missing outcome also fails the assertion used in handler tests.
    #[test]
    #[should_panic(expected = "audit-pair invariant violated")]
    fn oracle_panics_on_unaudited_effect() {
        let log = AuditLog::open_in_memory().unwrap();
        let s = sample_session();
        log.open_session(&s).unwrap();

        record_request(&log, s.session_id, RequestId::new());
        // No outcome recorded.
        log.assert_effect_audit_pairs_complete(REQ, OUT, KEY);
    }

    // A single missing outcome must be visible even among completed requests.
    #[test]
    fn detects_a_single_unpaired_row_among_complete_pairs() {
        let log = AuditLog::open_in_memory().unwrap();
        let s = sample_session();
        log.open_session(&s).unwrap();

        for _ in 0..2 {
            let id = RequestId::new();
            record_request(&log, s.session_id, id);
            record_outcome(&log, id);
        }
        assert_eq!(log.unpaired_effect_request_rows(REQ, OUT, KEY), 0);

        record_request(&log, s.session_id, RequestId::new());
        assert_eq!(log.unpaired_effect_request_rows(REQ, OUT, KEY), 1);
    }
}
