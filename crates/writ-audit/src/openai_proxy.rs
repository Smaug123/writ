//! Record requests to the OpenAI proxy and the responses it returned.

use super::AuditLog;
use super::proxy_table::{
    ProxyAuditDecision, ProxyAuditRoute, ProxyAuditTable, ProxyOutcomeRecord, ProxyRequestRecord,
};
use writ_core::core::ModelVendor;
// Only tests read back individual proxy outcomes here.
#[cfg(any(test, feature = "test-support"))]
use super::AuditError;

/// Which OpenAI endpoint the VM asked the proxy to use.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum OpenAiProxyAuditRoute {
    Responses,
    ResponseCancel,
    Models,
    /// The proxy recognises no route for this request.
    Unsupported,
}

impl ProxyAuditRoute for OpenAiProxyAuditRoute {
    fn as_str(self) -> &'static str {
        match self {
            Self::Responses => "responses",
            Self::ResponseCancel => "response_cancel",
            Self::Models => "models",
            Self::Unsupported => "unsupported",
        }
    }

    fn from_str(raw: &str) -> Option<Self> {
        Some(match raw {
            "responses" => Self::Responses,
            "response_cancel" => Self::ResponseCancel,
            "models" => Self::Models,
            "unsupported" => Self::Unsupported,
            _ => return None,
        })
    }
}

/// Use this table with [`crate::AuditLog::begin_effect`] before forwarding a
/// request to OpenAI.
pub struct OpenAiProxyAuditTable;

impl ProxyAuditTable for OpenAiProxyAuditTable {
    type Route = OpenAiProxyAuditRoute;
    const REQUEST_TABLE: &'static str = "openai_proxy_request";
    const OUTCOME_TABLE: &'static str = "openai_proxy_outcome";
    const LABEL: &'static str = "OpenAI proxy";
    const VENDOR: Option<ModelVendor> = Some(ModelVendor::OpenAi);
}

/// Whether the broker allowed this OpenAI request.
pub type OpenAiProxyAuditDecision = ProxyAuditDecision;
/// What the VM sent to the OpenAI proxy and how the broker classified it.
pub type OpenAiProxyRequestRecord<'a> = ProxyRequestRecord<'a, OpenAiProxyAuditRoute>;
/// The OpenAI proxy's response, including any error from the upstream service.
pub type OpenAiProxyOutcomeRecord<'a> = ProxyOutcomeRecord<'a>;

impl AuditLog {
    #[cfg(test)]
    /// Look up the HTTP status, response size and error for a test request.
    pub(crate) fn openai_proxy_outcome_for_test(
        &self,
        request_id: writ_core::core::RequestId,
    ) -> Result<Option<(u16, u64, Option<String>)>, AuditError> {
        self.proxy_outcome_for_test::<OpenAiProxyAuditTable>(request_id)
    }

    #[cfg(any(test, feature = "test-support"))]
    /// List routes, decisions and response statuses for a test session, oldest
    /// request first.
    pub fn list_openai_proxy_requests_for_session_for_test(
        &self,
        id: writ_core::core::SessionId,
    ) -> Result<Vec<(OpenAiProxyAuditRoute, OpenAiProxyAuditDecision, Option<u16>)>, AuditError>
    {
        self.list_proxy_requests_for_session_for_test::<OpenAiProxyAuditTable>(id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::sample_session;
    use writ_core::core::{RequestId, UnixMillis};

    #[test]
    fn openai_proxy_request_then_outcome_roundtrips() {
        let log = AuditLog::open_in_memory().unwrap();
        let s = sample_session();
        log.open_session(&s).unwrap();
        let request_id = RequestId::new();

        log.seed_effect_request::<OpenAiProxyAuditTable>(&OpenAiProxyRequestRecord {
            request_id,
            session_id: s.session_id,
            received_at: UnixMillis::from_millis(1_700_000_300),
            method: "POST",
            target: "/v1/responses",
            route: OpenAiProxyAuditRoute::Responses,
            decision: &OpenAiProxyAuditDecision::Allow,
            model: None,
        })
        .unwrap();
        log.seed_effect_outcome::<OpenAiProxyAuditTable>(&OpenAiProxyOutcomeRecord {
            request_id,
            completed_at: UnixMillis::from_millis(1_700_000_340),
            http_status: 200,
            upstream_url: Some("https://api.openai.com/v1/responses"),
            upstream_status: Some(200),
            response_bytes: 256,
            error: None,
        })
        .unwrap();

        let entries = log
            .list_openai_proxy_requests_for_session_for_test(s.session_id)
            .unwrap();
        assert_eq!(
            entries,
            vec![(
                OpenAiProxyAuditRoute::Responses,
                OpenAiProxyAuditDecision::Allow,
                Some(200),
            )]
        );
        assert_eq!(
            log.openai_proxy_outcome_for_test(request_id).unwrap(),
            Some((200, 256, None))
        );
    }
}
