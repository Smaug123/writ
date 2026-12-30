//! Record requests to the Claude proxy and the responses it returned.

use super::AuditLog;
use super::proxy_table::{
    ProxyAuditDecision, ProxyAuditRoute, ProxyAuditTable, ProxyOutcomeRecord, ProxyRequestRecord,
};
use writ_core::core::ModelVendor;
// Only tests read back individual proxy outcomes here.
#[cfg(any(test, feature = "test-support"))]
use super::AuditError;

/// Which Claude endpoint the VM asked the proxy to use.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum ClaudeProxyAuditRoute {
    Messages,
    CountTokens,
    Models,
    /// The proxy recognises no route for this request.
    Unsupported,
}

impl ProxyAuditRoute for ClaudeProxyAuditRoute {
    fn as_str(self) -> &'static str {
        match self {
            Self::Messages => "messages",
            Self::CountTokens => "count_tokens",
            Self::Models => "models",
            Self::Unsupported => "unsupported",
        }
    }

    fn from_str(raw: &str) -> Option<Self> {
        Some(match raw {
            "messages" => Self::Messages,
            "count_tokens" => Self::CountTokens,
            "models" => Self::Models,
            "unsupported" => Self::Unsupported,
            _ => return None,
        })
    }
}

/// Use this table with [`crate::AuditLog::begin_effect`] before forwarding a
/// request to Claude.
pub struct ClaudeProxyAuditTable;

impl ProxyAuditTable for ClaudeProxyAuditTable {
    type Route = ClaudeProxyAuditRoute;
    const REQUEST_TABLE: &'static str = "claude_proxy_request";
    const OUTCOME_TABLE: &'static str = "claude_proxy_outcome";
    const LABEL: &'static str = "Claude proxy";
    const VENDOR: Option<ModelVendor> = Some(ModelVendor::Anthropic);
}

/// Whether the broker allowed this Claude request.
pub type ClaudeProxyAuditDecision = ProxyAuditDecision;
/// What the VM sent to the Claude proxy and how the broker classified it.
pub type ClaudeProxyRequestRecord<'a> = ProxyRequestRecord<'a, ClaudeProxyAuditRoute>;
/// The Claude proxy's response, including any error from the upstream service.
pub type ClaudeProxyOutcomeRecord<'a> = ProxyOutcomeRecord<'a>;

impl AuditLog {
    #[cfg(any(test, feature = "test-support"))]
    /// Look up the HTTP status, response size and error for a test request.
    pub fn claude_proxy_outcome_for_test(
        &self,
        request_id: writ_core::core::RequestId,
    ) -> Result<Option<(u16, u64, Option<String>)>, AuditError> {
        self.proxy_outcome_for_test::<ClaudeProxyAuditTable>(request_id)
    }

    #[cfg(any(test, feature = "test-support"))]
    /// List routes, decisions and response statuses for a test session, oldest
    /// request first.
    pub fn list_claude_proxy_requests_for_session_for_test(
        &self,
        id: writ_core::core::SessionId,
    ) -> Result<Vec<(ClaudeProxyAuditRoute, ClaudeProxyAuditDecision, Option<u16>)>, AuditError>
    {
        self.list_proxy_requests_for_session_for_test::<ClaudeProxyAuditTable>(id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::sample_session;
    use rusqlite::params;
    use writ_core::core::{RequestId, UnixMillis};

    #[test]
    fn claude_proxy_request_then_outcome_roundtrips() {
        let log = AuditLog::open_in_memory().unwrap();
        let s = sample_session();
        log.open_session(&s).unwrap();
        let request_id = RequestId::new();

        log.seed_effect_request::<ClaudeProxyAuditTable>(&ClaudeProxyRequestRecord {
            request_id,
            session_id: s.session_id,
            received_at: UnixMillis::from_millis(1_700_000_200),
            method: "POST",
            target: "/v1/messages",
            route: ClaudeProxyAuditRoute::Messages,
            decision: &ClaudeProxyAuditDecision::Allow,
            model: None,
        })
        .unwrap();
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

        let entry = log
            .with_conn(|c| {
                Ok(c.query_row(
                    "SELECT r.method, r.target, r.route, r.decision,
                            o.http_status, o.upstream_url, o.upstream_status, o.response_bytes
                     FROM claude_proxy_request r
                     JOIN claude_proxy_outcome o USING (request_id)
                     WHERE r.request_id = ?1",
                    params![request_id.as_uuid().to_string()],
                    |row| {
                        Ok((
                            row.get::<_, String>(0)?,
                            row.get::<_, String>(1)?,
                            row.get::<_, String>(2)?,
                            row.get::<_, String>(3)?,
                            row.get::<_, i64>(4)?,
                            row.get::<_, String>(5)?,
                            row.get::<_, i64>(6)?,
                            row.get::<_, i64>(7)?,
                        ))
                    },
                )?)
            })
            .unwrap();
        assert_eq!(
            entry,
            (
                "POST".into(),
                "/v1/messages".into(),
                "messages".into(),
                "allow".into(),
                200,
                "https://api.anthropic.com/v1/messages".into(),
                200,
                128,
            )
        );
    }

    use crate::openai_proxy::{
        OpenAiProxyAuditRoute, OpenAiProxyAuditTable, OpenAiProxyRequestRecord,
    };
    use proptest::prelude::*;
    use writ_core::core::{ModelId, SessionId};

    /// A proxied request, and what happened to it.
    #[derive(Clone, Debug)]
    struct Call {
        vendor: ModelVendor,
        asks_for_output: bool,
        model: usize,
        /// The second it arrived.
        at: i64,
        /// `None` if there was no response.
        outcome: Option<Outcome>,
    }

    #[derive(Clone, Debug)]
    struct Outcome {
        /// How many seconds the response took.
        took: i64,
        upstream_status: u16,
        /// What the guest got, which is an error if we couldn't read the whole
        /// response.
        http_status: u16,
        error: Option<&'static str>,
    }

    const MODELS: [&str; 3] = ["model-a", "model-b", "vendor/model.c:1@x"];

    fn arb_outcome() -> impl Strategy<Value = Outcome> {
        let upstream_status =
            prop_oneof![4 => Just(200u16), 1 => prop::sample::select(vec![199, 201, 300, 429])];
        let http_status = prop_oneof![4 => Just(None), 1 => Just(Some(502u16))];
        let error = prop_oneof![4 => Just(None), 1 => Just(Some("transfer failed"))];
        (0i64..5, upstream_status, http_status, error).prop_map(
            |(took, upstream_status, http_status, error)| Outcome {
                took,
                upstream_status,
                http_status: http_status.unwrap_or(upstream_status),
                error,
            },
        )
    }

    fn arb_call() -> impl Strategy<Value = Call> {
        (
            prop_oneof![Just(ModelVendor::Anthropic), Just(ModelVendor::OpenAi)],
            any::<bool>(),
            0..MODELS.len(),
            1i64..20,
            prop_oneof![8 => arb_outcome().prop_map(Some), 1 => Just(None)],
        )
            .prop_map(|(vendor, asks_for_output, model, at, outcome)| Call {
                vendor,
                asks_for_output,
                model,
                at,
                outcome,
            })
    }

    fn record(log: &AuditLog, session_id: SessionId, call: &Call) {
        let second = |at: i64| UnixMillis::from_millis(1_700_000_000_000 + at * 1000);
        let model = ModelId::try_new(MODELS[call.model]).unwrap();
        let request_id = RequestId::new();
        let received_at = second(call.at);
        let outcome = call.outcome.as_ref().map(|outcome| ProxyOutcomeRecord {
            request_id,
            completed_at: second(call.at + outcome.took),
            http_status: outcome.http_status,
            upstream_url: Some("https://example.test"),
            upstream_status: Some(outcome.upstream_status),
            response_bytes: 1,
            error: outcome.error,
        });
        match call.vendor {
            ModelVendor::Anthropic => {
                log.seed_effect_request::<ClaudeProxyAuditTable>(&ClaudeProxyRequestRecord {
                    request_id,
                    session_id,
                    received_at,
                    method: "POST",
                    target: "/x",
                    route: if call.asks_for_output {
                        ClaudeProxyAuditRoute::Messages
                    } else {
                        ClaudeProxyAuditRoute::CountTokens
                    },
                    decision: &ClaudeProxyAuditDecision::Allow,
                    model: Some(&model),
                })
                .unwrap();
                if let Some(outcome) = outcome {
                    log.seed_effect_outcome::<ClaudeProxyAuditTable>(&outcome)
                        .unwrap();
                }
            }
            ModelVendor::OpenAi => {
                log.seed_effect_request::<OpenAiProxyAuditTable>(&OpenAiProxyRequestRecord {
                    request_id,
                    session_id,
                    received_at,
                    method: "POST",
                    target: "/x",
                    route: if call.asks_for_output {
                        OpenAiProxyAuditRoute::Responses
                    } else {
                        OpenAiProxyAuditRoute::ResponseCancel
                    },
                    decision: &ProxyAuditDecision::Allow,
                    model: Some(&model),
                })
                .unwrap();
                if let Some(outcome) = outcome {
                    log.seed_effect_outcome::<OpenAiProxyAuditTable>(&outcome)
                        .unwrap();
                }
            }
        }
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(64))]

        /// We list each model that successfully answered one of this session's
        /// requests before the cutoff, once each, in the order they were first used. Models used by
        /// other sessions aren't included.
        #[test]
        fn models_answering_session_matches_a_scan_of_the_calls(
            calls in prop::collection::vec((arb_call(), any::<bool>()), 0..12),
            until in 0i64..26,
        ) {
            let log = AuditLog::open_in_memory().unwrap();
            let (ours, theirs) = (sample_session(), sample_session());
            log.open_session(&ours).unwrap();
            log.open_session(&theirs).unwrap();
            for (call, is_ours) in &calls {
                let session = if *is_ours { &ours } else { &theirs };
                record(&log, session.session_id, call);
            }

            let mut first_use = std::collections::BTreeMap::new();
            for (call, is_ours) in &calls {
                let answered = call.outcome.as_ref().is_some_and(|outcome| {
                    (200..300).contains(&outcome.upstream_status)
                        && (200..300).contains(&outcome.http_status)
                        && outcome.error.is_none()
                        && call.at + outcome.took <= until
                });
                if *is_ours && call.asks_for_output && answered {
                    let first = first_use
                        .entry((call.vendor, MODELS[call.model]))
                        .or_insert(call.at);
                    *first = (*first).min(call.at);
                }
            }

            let cutoff = UnixMillis::from_millis(1_700_000_000_000 + until * 1000);
            let got = log.models_answering_session(ours.session_id, cutoff).unwrap();
            let times: Vec<i64> = got
                .iter()
                .map(|(vendor, model)| first_use[&(*vendor, model.as_str())])
                .collect();
            prop_assert!(times.is_sorted(), "{got:?} at {times:?}");
            let got: std::collections::BTreeSet<_> =
                got.iter().map(|(vendor, model)| (*vendor, model.as_str())).collect();
            prop_assert_eq!(got.len(), times.len(), "each model once");
            prop_assert_eq!(got, first_use.into_keys().collect());
        }

        /// The database accepts exactly the same model names as `ModelId`, so
        /// we can read back anything that was stored.
        #[test]
        fn the_model_column_admits_exactly_model_ids(
            raw in prop_oneof![
                "[A-Za-z0-9._:/@-]{0,130}",
                "[ -~]{0,12}",
                ".{0,6}",
                "a[\\x00\\]\\[^é]b",
            ],
        ) {
            let log = AuditLog::open_in_memory().unwrap();
            let s = sample_session();
            log.open_session(&s).unwrap();
            for table in ["claude_proxy_request", "openai_proxy_request"] {
                let accepted = log.with_conn(|c| {
                    Ok(c.execute(
                        &format!(
                            "INSERT INTO {table} (request_id, session_id, received_at, method, \
                             target, route, decision, model) \
                             VALUES (?1, ?2, 1, 'POST', '/x', 'models', 'allow', ?3)"
                        ),
                        rusqlite::params![
                            RequestId::new().as_uuid().to_string(),
                            s.session_id.as_uuid().to_string(),
                            raw
                        ],
                    )
                    .is_ok())
                })
                .unwrap();
                prop_assert_eq!(accepted, ModelId::try_new(raw.clone()).is_ok(), "{:?}", raw);
            }
        }
    }
}
