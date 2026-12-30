//! Find requests the broker may have been handling when it stopped.
//!
//! For example, the broker might commit a credential request and then crash before
//! recording the result. [`AuditLog::scan_unpaired_effect_rows`] counts requests
//! like this at startup. A missing outcome calls for investigation because the
//! broker may have issued the credential before it crashed.

use crate::{AuditError, AuditLog};

/// Where to look for the request and outcome of one kind of broker operation.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct EffectAuditPair {
    /// Name used in the diagnostic for this operation.
    pub label: &'static str,
    /// Table that records requests.
    pub request_table: &'static str,
    /// Table or view that records outcomes.
    pub outcome_table: &'static str,
    /// Column that links a request to its outcome.
    pub join_column: &'static str,
}

/// Operations expected to have a recorded outcome by the next broker startup.
///
/// A credential request counts as complete if it has a grant, a denial or a mint
/// failure. The `mint_outcome` view includes all three.
///
/// Agent runs can still be in progress at startup. A guest might also need to retry
/// an outcome upload, so the broker checks those runs separately.
pub const EFFECT_AUDIT_PAIRS: &[EffectAuditPair] = &[
    EffectAuditPair {
        label: "Host mint",
        request_table: "request",
        outcome_table: "mint_outcome",
        join_column: "request_id",
    },
    EffectAuditPair {
        label: "Claude proxy",
        request_table: "claude_proxy_request",
        outcome_table: "claude_proxy_outcome",
        join_column: "request_id",
    },
    EffectAuditPair {
        label: "OpenAI proxy",
        request_table: "openai_proxy_request",
        outcome_table: "openai_proxy_outcome",
        join_column: "request_id",
    },
    EffectAuditPair {
        label: "Nix cache",
        request_table: "nix_cache_request",
        outcome_table: "nix_cache_outcome",
        join_column: "request_id",
    },
    EffectAuditPair {
        label: "Flake provision",
        request_table: "flake_provision_request",
        outcome_table: "flake_provision_outcome",
        join_column: "request_id",
    },
    EffectAuditPair {
        label: "Git push",
        request_table: "git_push_request",
        outcome_table: "git_push_outcome",
        join_column: "push_request_id",
    },
];

/// One kind of operation with at least one missing outcome.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct UnpairedEffectRows {
    /// Diagnostic label from the pair's [`EffectAuditPair::label`].
    pub label: &'static str,
    /// Table containing the requests whose outcomes are missing.
    pub request_table: &'static str,
    /// How many request rows have no matching outcome row.
    pub count: u64,
}

impl AuditLog {
    /// Count requests with no outcome under the same key. Use the table and column
    /// names from [`EFFECT_AUDIT_PAIRS`]. The names go directly into SQL and must
    /// come from a trusted source.
    pub fn count_unpaired_effect_request_rows(
        &self,
        request_table: &str,
        outcome_table: &str,
        join_column: &str,
    ) -> Result<u64, AuditError> {
        let sql = format!(
            "SELECT COUNT(*) FROM {request_table} r
             LEFT JOIN {outcome_table} o ON o.{join_column} = r.{join_column}
             WHERE o.{join_column} IS NULL",
        );
        self.with_conn(|c| {
            let count: i64 = c.query_row(&sql, [], |row| row.get(0))?;
            Ok(count as u64)
        })
    }

    /// Check [`EFFECT_AUDIT_PAIRS`] and return a count for each table with missing
    /// outcomes. This leaves the records untouched.
    ///
    /// Run this at startup before accepting requests. During normal operation, a
    /// request may simply be waiting for the broker to finish.
    pub fn scan_unpaired_effect_rows(&self) -> Result<Vec<UnpairedEffectRows>, AuditError> {
        let mut findings = Vec::new();
        for pair in EFFECT_AUDIT_PAIRS {
            let count = self.count_unpaired_effect_request_rows(
                pair.request_table,
                pair.outcome_table,
                pair.join_column,
            )?;
            if count > 0 {
                findings.push(UnpairedEffectRows {
                    label: pair.label,
                    request_table: pair.request_table,
                    count,
                });
            }
        }
        Ok(findings)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::claude_proxy::{
        ClaudeProxyAuditDecision, ClaudeProxyAuditRoute, ClaudeProxyAuditTable,
        ClaudeProxyOutcomeRecord, ClaudeProxyRequestRecord,
    };
    use crate::test_support::sample_session;
    use std::collections::BTreeSet;
    use writ_core::core::{RequestId, SessionId, UnixMillis};

    fn record_request(log: &AuditLog, session_id: SessionId, request_id: RequestId) {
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

    #[test]
    fn count_is_zero_for_a_complete_pair_and_one_for_a_dangling_request() {
        let log = AuditLog::open_in_memory().unwrap();
        let s = sample_session();
        log.open_session(&s).unwrap();

        let paired = RequestId::new();
        record_request(&log, s.session_id, paired);
        record_outcome(&log, paired);
        assert_eq!(
            log.count_unpaired_effect_request_rows(
                "claude_proxy_request",
                "claude_proxy_outcome",
                "request_id",
            )
            .unwrap(),
            0,
        );

        // A request row with no outcome — the dangling effect the scan exists to
        // catch.
        record_request(&log, s.session_id, RequestId::new());
        assert_eq!(
            log.count_unpaired_effect_request_rows(
                "claude_proxy_request",
                "claude_proxy_outcome",
                "request_id",
            )
            .unwrap(),
            1,
        );
    }

    #[test]
    fn scan_reports_only_tables_with_dangling_rows() {
        let log = AuditLog::open_in_memory().unwrap();
        let s = sample_session();
        log.open_session(&s).unwrap();

        // All paired: nothing to report.
        let paired = RequestId::new();
        record_request(&log, s.session_id, paired);
        record_outcome(&log, paired);
        assert!(log.scan_unpaired_effect_rows().unwrap().is_empty());

        // One dangling Claude-proxy request: reported once, keyed to that table.
        record_request(&log, s.session_id, RequestId::new());
        let findings = log.scan_unpaired_effect_rows().unwrap();
        assert_eq!(
            findings,
            vec![UnpairedEffectRows {
                label: "Claude proxy",
                request_table: "claude_proxy_request",
                count: 1,
            }],
        );
    }

    // Host mints use a view over three outcome tables and a request table named
    // simply `request`. List exceptions to the naming rule here so the test still
    // checks them.
    const NON_CONVENTIONAL_PAIRS: &[(&str, &str)] = &[("request", "mint_outcome")];

    // Check both directions so the startup scan follows additions, removals and
    // renames. The request table for a long-lived agent run is called `agent_run`,
    // so the `*_request` rule skips it.
    #[test]
    fn effect_audit_pairs_match_the_schema() {
        let log = AuditLog::open_in_memory().unwrap();
        // Views count: `mint_outcome` is the mint's outcome side, and a scan
        // that only knew about tables would report it as missing from the
        // schema.
        let relation_names: BTreeSet<String> = log
            .with_conn(|c| {
                let mut stmt =
                    c.prepare("SELECT name FROM sqlite_master WHERE type IN ('table', 'view')")?;
                let names = stmt
                    .query_map([], |row| row.get::<_, String>(0))?
                    .collect::<Result<BTreeSet<_>, _>>()?;
                Ok(names)
            })
            .unwrap();

        // The schema's `(request, outcome)` pairs, by the `<x>_request` +
        // `<x>_outcome` naming convention.
        let schema_pairs: BTreeSet<&str> = relation_names
            .iter()
            .filter_map(|name| name.strip_suffix("_request"))
            .filter(|stem| relation_names.contains(&format!("{stem}_outcome")))
            .collect();

        // Split the listed pairs by whether they follow the convention. The
        // non-conventional ones are compared against their own list, so neither
        // side of the check can be quietly widened by the other.
        let (conventional, exceptional): (Vec<&EffectAuditPair>, Vec<&EffectAuditPair>) =
            EFFECT_AUDIT_PAIRS
                .iter()
                .partition(|pair| pair.request_table.ends_with("_request"));

        let listed_stems: BTreeSet<&str> = conventional
            .iter()
            .map(|pair| {
                pair.request_table
                    .strip_suffix("_request")
                    .expect("partitioned on this suffix")
            })
            .collect();

        assert_eq!(
            listed_stems, schema_pairs,
            "EFFECT_AUDIT_PAIRS is out of step with the schema's request/outcome table pairs",
        );

        let listed_exceptions: BTreeSet<(&str, &str)> = exceptional
            .iter()
            .map(|pair| (pair.request_table, pair.outcome_table))
            .collect();
        assert_eq!(
            listed_exceptions,
            NON_CONVENTIONAL_PAIRS.iter().copied().collect(),
            "a pair that does not follow the `<x>_request` / `<x>_outcome` naming must be \
             listed in NON_CONVENTIONAL_PAIRS, so that the convention check above is known \
             to cover everything else",
        );

        // Every listed pair's relations and join column really exist.
        for pair in EFFECT_AUDIT_PAIRS {
            for table in [pair.request_table, pair.outcome_table] {
                assert!(
                    relation_names.contains(table),
                    "{} names a table or view {table:?} that is not in the schema",
                    pair.label,
                );
            }
            let has_join_column = log
                .with_conn(|c| {
                    let sql = format!(
                        "SELECT COUNT(*) FROM pragma_table_info('{}') WHERE name = ?1",
                        pair.request_table
                    );
                    let count: i64 = c.query_row(&sql, [pair.join_column], |row| row.get(0))?;
                    Ok(count)
                })
                .unwrap();
            assert_eq!(
                has_join_column, 1,
                "{}: join column {:?} is not in {:?}",
                pair.label, pair.join_column, pair.request_table,
            );
        }
    }
}
