//! Relay a guest's requests to a model provider using the broker's credentials.
//!
//! [`ProxyBackend`] defines the routes, allowed headers and authentication for
//! each provider. The shared proxy checks the request, records it and sends it
//! upstream. For a buffered response the broker knows the outcome before
//! replying. For a stream it can record the final byte count only when the
//! response ends.

use std::borrow::Cow;
use std::future::Future;
use std::marker::PhantomData;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use writ_core::byte_size::ByteSize;

use bytes::Bytes;
use futures_util::Stream;
use http_body_util::BodyExt as _;
use http_body_util::combinators::UnsyncBoxBody;
use hyper::body::{Body as HyperBody, Frame};

use crate::audit::{
    AUDIT_WRITE_FAILURE_TARGET, AuditLog, EffectAuditTable, ProxyAuditDecision, ProxyOutcomeRecord,
    ProxyRequestRecord, RecordedRequest,
};
use crate::core::{ModelId, RequestId, SessionId, UnixMillis};
use crate::openai_chatgpt_auth::ChatgptUpstreamHeaders;
use crate::secret::SecretStore;
use crate::server::BrokerState;
use crate::upstream_base_url::UpstreamBaseUrl;

use super::broker_effect::{BrokeredEffect, EffectCompletion};
use super::{
    VmHttpDispatch, VmHttpHeader, VmHttpRequest, VmHttpResponse, VmHttpResponseHeader,
    VmHttpSession, VmHttpStatus,
};

const ANTHROPIC_OAUTH_BETA_HEADER_VALUE: &str = "oauth-2025-04-20";

/// Credentials and headers the broker will use for one upstream request.
pub(super) enum UpstreamAuth {
    /// `x-api-key: <secret>`. Used by Claude with a static Anthropic API key.
    XApiKey(String),
    /// A static bearer token, such as an OpenAI API key.
    Bearer(String),
    /// An Anthropic OAuth token sent with the OAuth beta header.
    AnthropicOauth(String),
    /// A ChatGPT access token with the account ID and, where applicable, the
    /// FedRAMP header.
    ChatgptOauth(ChatgptUpstreamHeaders),
}

impl UpstreamAuth {
    /// Add the provider's authentication headers to a single request.
    pub(super) fn apply_to(self, builder: reqwest::RequestBuilder) -> reqwest::RequestBuilder {
        match self {
            UpstreamAuth::XApiKey(secret) => builder.header("x-api-key", secret),
            UpstreamAuth::Bearer(secret) => builder.bearer_auth(secret),
            UpstreamAuth::AnthropicOauth(secret) => builder
                .bearer_auth(secret)
                .header("anthropic-beta", ANTHROPIC_OAUTH_BETA_HEADER_VALUE),
            UpstreamAuth::ChatgptOauth(headers) => {
                let mut builder = builder.bearer_auth(headers.access_token);
                if let Some(account_id) = headers.account_id {
                    builder = builder.header("ChatGPT-Account-ID", account_id);
                }
                if headers.is_fedramp_account {
                    builder = builder.header("X-OpenAI-Fedramp", "true");
                }
                builder
            }
        }
    }
}

/// Return only the path. The guest cannot add upstream options through a query
/// string.
pub(super) fn proxy_target_path(target: &str) -> &str {
    target
        .split_once('?')
        .map(|(path, _)| path)
        .unwrap_or(target)
}

/// Bytes accepted in path-segment identifiers (model IDs, response IDs).
pub(super) fn is_proxy_id_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.')
}

/// The identifier that follows `prefix` in `path`, if the remainder is a
/// non-empty run of [`is_proxy_id_byte`] bytes.
pub(super) fn id_after_prefix<'a>(path: &'a str, prefix: &str) -> Option<&'a str> {
    let suffix = path.strip_prefix(prefix)?;
    if suffix.is_empty() || !suffix.bytes().all(is_proxy_id_byte) {
        return None;
    }
    Some(suffix)
}

/// Find a header in `table` ignoring case and return the spelling from the table.
pub(super) fn canonical_header_name(raw: &str, table: &[&'static str]) -> Option<&'static str> {
    table
        .iter()
        .copied()
        .find(|name| name.eq_ignore_ascii_case(raw))
}

/// Both providers accept `Content-Type`, `Accept` and `User-Agent` from the
/// guest. A provider must opt in to any other header.
pub(super) fn common_forward_header_name(raw: &str) -> Option<reqwest::header::HeaderName> {
    if raw.eq_ignore_ascii_case("content-type") {
        return Some(reqwest::header::CONTENT_TYPE);
    }
    if raw.eq_ignore_ascii_case("accept") {
        return Some(reqwest::header::ACCEPT);
    }
    if raw.eq_ignore_ascii_case("user-agent") {
        return Some(reqwest::header::USER_AGENT);
    }
    None
}

/// Build a 502 response for a credential failure before contacting the provider.
/// The guest sees `body` and the audit log records `label`.
pub(super) fn auth_failure(body: &'static str, label: &'static str) -> ProxyFetch {
    let response = VmHttpResponse::text(VmHttpStatus::BadGateway, body);
    ProxyFetch {
        response_bytes: response.body.len() as u64,
        response,
        upstream_url: None,
        upstream_status: None,
        error: Some(label),
    }
}

/// Keep permitted headers in request order. Reject a duplicate even if the names
/// differ in case, since the values could disagree.
pub(super) fn forward_allowlisted<B: ProxyBackend>(
    headers: &[VmHttpHeader],
    auth_kind: B::AuthKind,
) -> Result<Vec<ProxyForwardHeader>, &'static str> {
    let mut forwarded: Vec<ProxyForwardHeader> = Vec::new();
    for header in headers {
        let Some(name) = B::forward_header_name(&header.name, auth_kind) else {
            continue;
        };
        if forwarded.iter().any(|seen| seen.name == name) {
            return Err("duplicate forwarded header");
        }
        let value = reqwest::header::HeaderValue::from_str(&header.value)
            .map_err(|_| "invalid forwarded header value")?;
        forwarded.push(ProxyForwardHeader { name, value });
    }
    Ok(forwarded)
}

/// Find the model named in a request body.
///
/// Reject the request if it contains `model` twice. JSON parsers disagree about
/// which one to use, so we might record a different model from the one that the
/// vendor uses.
fn requested_model(body: &[u8]) -> Result<ModelId, &'static str> {
    #[derive(serde::Deserialize)]
    struct NamesModel {
        model: ModelId,
    }
    /// On its own, `NamesModel` would also accept the array `["a"]`.
    struct Object;
    impl<'de> serde::de::Visitor<'de> for Object {
        type Value = NamesModel;
        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("a JSON object")
        }
        fn visit_map<A: serde::de::MapAccess<'de>>(self, map: A) -> Result<NamesModel, A::Error> {
            serde::Deserialize::deserialize(serde::de::value::MapAccessDeserializer::new(map))
        }
    }

    let mut json = serde_json::Deserializer::from_slice(body);
    serde::Deserializer::deserialize_map(&mut json, Object)
        .and_then(|NamesModel { model }| json.end().map(|()| model))
        .map_err(|_| "request body must be a JSON object naming exactly one valid model")
}

/// Stream only when the request is a JSON object with `"stream": true` at the top
/// level. Invalid JSON or a missing field selects a buffered reply.
pub(super) fn proxy_request_wants_streaming(body: &[u8]) -> bool {
    serde_json::from_slice::<serde_json::Value>(body)
        .ok()
        .and_then(|value| value.get("stream").and_then(serde_json::Value::as_bool))
        .unwrap_or(false)
}

/// Return the content type to send to the guest, defaulting to `application/json`
/// for missing or unrecognised types.
pub(super) fn proxy_response_content_type(response: &reqwest::Response) -> &'static str {
    let Some(content_type) = response
        .headers()
        .get(reqwest::header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
    else {
        return "application/json";
    };
    match content_type.split(';').next().map(str::trim) {
        Some(media_type) if media_type.eq_ignore_ascii_case("application/json") => {
            "application/json"
        }
        Some(media_type) if media_type.eq_ignore_ascii_case("application/problem+json") => {
            "application/problem+json"
        }
        Some(media_type) if media_type.eq_ignore_ascii_case("text/event-stream") => {
            "text/event-stream"
        }
        Some(media_type) if media_type.eq_ignore_ascii_case("text/plain") => {
            "text/plain; charset=utf-8"
        }
        Some(media_type) if media_type.eq_ignore_ascii_case("application/octet-stream") => {
            "application/octet-stream"
        }
        _ => "application/json",
    }
}

/// Why the proxy stopped reading a buffered response and how many bytes it had
/// accepted at that point.
#[derive(Debug, thiserror::Error)]
pub(super) enum ProxyUpstreamBodyError {
    #[error("upstream response body read failed after {bytes_read} bytes: {source}")]
    Request {
        source: reqwest::Error,
        bytes_read: u64,
    },
    #[error("upstream response exceeds {max} bytes after {bytes_read} bytes")]
    ResponseTooLarge { max: u64, bytes_read: u64 },
}

impl ProxyUpstreamBodyError {
    /// The failure description for the audit log.
    pub(super) fn audit_error_label(&self) -> &'static str {
        match self {
            Self::Request { .. } => "upstream body read failed",
            Self::ResponseTooLarge { .. } => "upstream response too large",
        }
    }

    /// Bytes accepted before this failure.
    pub(super) fn bytes_read(&self) -> u64 {
        match self {
            Self::Request { bytes_read, .. } | Self::ResponseTooLarge { bytes_read, .. } => {
                *bytes_read
            }
        }
    }
}

/// Buffer at most `max` bytes. Stop when a chunk would exceed the limit.
pub(super) async fn read_upstream_body_bounded(
    mut response: reqwest::Response,
    max: ByteSize,
) -> Result<Vec<u8>, ProxyUpstreamBodyError> {
    let mut body = Vec::new();
    loop {
        let chunk = match response.chunk().await {
            Ok(Some(chunk)) => chunk,
            Ok(None) => break,
            Err(source) => {
                return Err(ProxyUpstreamBodyError::Request {
                    source,
                    bytes_read: body.len() as u64,
                });
            }
        };
        let chunk_len = u64::try_from(chunk.len()).expect("HTTP chunk length fits in u64");
        let new_len = (body.len() as u64)
            .checked_add(chunk_len)
            .expect("HTTP response byte count overflowed before configured bound check");
        if ByteSize::from_bytes(new_len) > max {
            return Err(ProxyUpstreamBodyError::ResponseTooLarge {
                max: max.get(),
                bytes_read: new_len,
            });
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

/// Identify the provider in streaming diagnostics.
pub(super) trait ProxyAudit: 'static {
    /// Human-readable backend label for diagnostic logging.
    const DISPLAY_NAME: &'static str;
}

/// Settings both providers use to build HTTP requests and bound replies.
pub(super) trait ProxyBackendConfig: Clone + Send + Sync + 'static {
    /// Base URL for this provider's API paths.
    fn upstream_base_url(&self) -> &UpstreamBaseUrl;
    /// Timeout used for connecting and for each read.
    fn timeout(&self) -> std::time::Duration;
    /// Maximum body size for both buffered and streaming responses.
    fn max_response_bytes(&self) -> ByteSize;
}

/// Rules for sending a guest request to one provider. The provider selects its
/// routes, credentials, allowed headers and audit tables. [`VmHttpProxyService`]
/// handles the HTTP exchange.
pub(super) trait ProxyBackend: ProxyAudit + Sized {
    /// Route to record in this provider's audit table.
    type Route: Copy + Send + 'static;
    /// How the broker uses the stored credential.
    type AuthKind: Copy;
    /// Connection settings and options specific to the provider.
    type Config: ProxyBackendConfig;
    /// State shared by requests, such as the ChatGPT token refresh service.
    type Extras: Clone + Send + Sync + 'static;

    /// Tables for requests to this provider and their outcomes.
    type AuditTable: for<'a> EffectAuditTable<
            RequestRow<'a> = ProxyRequestRecord<'a, Self::Route>,
            OutcomeRow<'a> = ProxyOutcomeRecord<'a>,
            Key = RequestId,
        >;

    /// What to tell the guest if a request to the provider fails.
    const UPSTREAM_FAIL_BODY: &'static str;
    /// Why the broker refused a recognised but unsupported route.
    const UNSUPPORTED_ROUTE_REASON: &'static str;
    /// Log label when the request cannot be recorded.
    const REQUEST_AUDIT_KIND: &'static str;
    /// Log label when a buffered outcome cannot be recorded.
    const OUTCOME_AUDIT_KIND: &'static str;
    /// Log label when recording a stream's outcome fails after the broker has
    /// already sent the response headers.
    const STREAMING_OUTCOME_AUDIT_KIND: &'static str;
    /// Log label when the single transaction recording a local response fails.
    /// Neither audit row was committed.
    const LOCAL_RESPONSE_AUDIT_KIND: &'static str;

    /// Return the route to audit or `None` for a target outside this proxy.
    fn classify_proxy_target(target: &str) -> Option<Self::Route>;

    /// Does the target belong to this proxy, including requests it will refuse?
    fn is_proxy_target(target: &str) -> bool {
        Self::classify_proxy_target(target).is_some()
    }

    /// Should the broker refuse this route before contacting the provider?
    fn route_is_unsupported(route: Self::Route) -> bool;

    /// Do requests on this route use a model? If so, the body must name one.
    fn route_names_model(route: Self::Route) -> bool;

    /// Which HTTP method to use when forwarding a supported request.
    fn route_method(route: Self::Route) -> reqwest::Method;

    /// Return the header name to send upstream, or `None` to drop it. Some names,
    /// such as `anthropic-beta`, depend on the authentication method.
    fn forward_header_name(
        raw: &str,
        auth_kind: Self::AuthKind,
    ) -> Option<reqwest::header::HeaderName>;

    /// Return the header name to send to the guest, or `None` to drop it.
    fn response_header_name(raw: &str) -> Option<&'static str>;

    /// The path to join to the provider's base URL, or `None` if this proxy
    /// cannot forward the target.
    fn relative_upstream_path(target: &str, config: &Self::Config) -> Option<Cow<'static, str>>;

    /// Select permitted guest headers and add any supplied by the broker, such as
    /// `anthropic-version`.
    fn forward_headers(
        request_headers: &[VmHttpHeader],
        config: &Self::Config,
    ) -> Result<Vec<ProxyForwardHeader>, &'static str>;

    /// Prepare the provider's shared state. For example, ChatGPT sessions share
    /// the broker's token refresh service. An error prevents the proxy from
    /// starting.
    fn build_extras<S>(
        broker_state: &Arc<BrokerState<S>>,
        config: &Self::Config,
    ) -> Result<Self::Extras, reqwest::Error>
    where
        S: SecretStore + Send + Sync + 'static;

    /// Get the credentials for one upstream request or return the failure
    /// response for the guest.
    fn resolve_upstream_auth<S>(
        config: &Self::Config,
        extras: &Self::Extras,
        secret_store: &S,
    ) -> impl Future<Output = Result<UpstreamAuth, Box<ProxyFetch>>> + Send
    where
        S: SecretStore + Send + Sync + ?Sized;

    /// Wrap the stream in this provider's response variant.
    fn into_vm_http_dispatch(stream: ProxyStream<Self>) -> VmHttpDispatch;
}

/// Routes, credentials and audit records for Anthropic.
pub(super) struct ClaudeBackend;

impl ProxyAudit for ClaudeBackend {
    const DISPLAY_NAME: &'static str = "Claude";
}

/// Routes, credentials and audit records for OpenAI.
pub(super) struct OpenAiBackend;

impl ProxyAudit for OpenAiBackend {
    const DISPLAY_NAME: &'static str = "OpenAI";
}

/// What the broker has observed so far while relaying a stream.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub(super) enum ProxyStreamState {
    Streaming,
    UpstreamEnded,
    UpstreamError,
    OverMax,
}

/// A response whose outcome is still open. Dropping the body records how the
/// stream ended and how many bytes the broker read.
pub(super) struct ProxyStreamBody<B: ProxyBackend> {
    pub(super) inner: Pin<Box<dyn Stream<Item = reqwest::Result<Bytes>> + Send>>,
    /// The request guard, consumed once when the body is dropped.
    pub(super) guard: Option<RecordedRequest<B::AuditTable>>,
    pub(super) request_id: RequestId,
    pub(super) upstream_url: String,
    pub(super) upstream_status: u16,
    pub(super) max_response_bytes: ByteSize,
    pub(super) response_bytes: u64,
    pub(super) state: ProxyStreamState,
}

impl<B: ProxyBackend> HyperBody for ProxyStreamBody<B> {
    type Data = Bytes;
    type Error = std::io::Error;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, std::io::Error>>> {
        let me = self.get_mut();
        if me.state != ProxyStreamState::Streaming {
            return Poll::Ready(None);
        }
        match me.inner.as_mut().poll_next(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(None) => {
                me.state = ProxyStreamState::UpstreamEnded;
                Poll::Ready(None)
            }
            Poll::Ready(Some(Err(err))) => {
                tracing::warn!(
                    proxy = B::DISPLAY_NAME,
                    error = %err,
                    "vm http proxy streaming body read failed",
                );
                me.state = ProxyStreamState::UpstreamError;
                // The HTTP status has already gone to the guest. Abort the body
                // so hyper omits the final chunk. A clean end would tell the
                // guest that this partial reply was complete.
                Poll::Ready(Some(Err(std::io::Error::other(
                    "upstream body read failed",
                ))))
            }
            Poll::Ready(Some(Ok(chunk))) => {
                let chunk_len = u64::try_from(chunk.len()).expect("HTTP chunk length fits in u64");
                let new_len = me
                    .response_bytes
                    .checked_add(chunk_len)
                    .expect("HTTP response byte count overflowed before configured bound check");
                if ByteSize::from_bytes(new_len) > me.max_response_bytes {
                    me.response_bytes = new_len;
                    me.state = ProxyStreamState::OverMax;
                    // As for a read error, signal an incomplete reply.
                    return Poll::Ready(Some(Err(std::io::Error::other(
                        "upstream response too large",
                    ))));
                }
                me.response_bytes = new_len;
                Poll::Ready(Some(Ok(Frame::data(chunk))))
            }
        }
    }

    fn is_end_stream(&self) -> bool {
        self.state != ProxyStreamState::Streaming
    }
}

impl<B: ProxyBackend> Drop for ProxyStreamBody<B> {
    fn drop(&mut self) {
        let Some(guard) = self.guard.take() else {
            return;
        };
        let error = match self.state {
            ProxyStreamState::Streaming => Some("guest response write failed"),
            ProxyStreamState::UpstreamEnded => None,
            ProxyStreamState::UpstreamError => Some("upstream body read failed"),
            ProxyStreamState::OverMax => Some("upstream response too large"),
        };
        // The guest already has the response headers, so we cannot change the
        // status on failure. Log the error and leave the unmatched request for
        // startup recovery.
        if let Err(err) = guard.complete(&ProxyOutcomeRecord {
            request_id: self.request_id,
            completed_at: UnixMillis::now(),
            http_status: self.upstream_status,
            upstream_url: Some(self.upstream_url.as_str()),
            upstream_status: Some(self.upstream_status),
            response_bytes: self.response_bytes,
            error,
        }) {
            tracing::error!(
                target: AUDIT_WRITE_FAILURE_TARGET,
                kind = B::STREAMING_OUTCOME_AUDIT_KIND,
                request_id = %self.request_id,
                error = %err,
                "audit write failed",
            );
        }
    }
}

/// One header selected for the upstream request.
pub(super) struct ProxyForwardHeader {
    pub(super) name: reqwest::header::HeaderName,
    pub(super) value: reqwest::header::HeaderValue,
}

/// A buffered response and the information needed to record its outcome.
#[derive(Debug)]
pub(super) struct ProxyFetch {
    pub(super) response: VmHttpResponse,
    pub(super) upstream_url: Option<String>,
    pub(super) upstream_status: Option<u16>,
    pub(super) response_bytes: u64,
    pub(super) error: Option<&'static str>,
}

/// An open upstream response waiting for the request's audit guard.
pub(super) struct PendingProxyStream<B: ProxyBackend> {
    pub(super) request_id: RequestId,
    pub(super) response: reqwest::Response,
    pub(super) upstream_url: String,
    pub(super) upstream_status: u16,
    pub(super) content_type: &'static str,
    pub(super) headers: Vec<VmHttpResponseHeader>,
    pub(super) max_response_bytes: ByteSize,
    pub(super) _backend: PhantomData<fn() -> B>,
}

impl<B: ProxyBackend> PendingProxyStream<B> {
    /// Attach the audit guard before handing the stream to the dispatcher.
    pub(super) fn into_stream(self, guard: RecordedRequest<B::AuditTable>) -> ProxyStream<B> {
        ProxyStream {
            pending: self,
            guard,
        }
    }
}

/// An upstream response ready to relay. It carries the audit guard until the
/// stream ends.
pub(crate) struct ProxyStream<B: ProxyBackend> {
    pending: PendingProxyStream<B>,
    guard: RecordedRequest<B::AuditTable>,
}

impl<B: ProxyBackend> ProxyStream<B> {
    /// The ID shared by this request and its eventual outcome.
    #[cfg(test)]
    pub(super) fn request_id(&self) -> RequestId {
        self.pending.request_id
    }

    /// Status available to the request log before the body has finished.
    pub(super) fn upstream_status(&self) -> u16 {
        self.pending.upstream_status
    }

    /// Build an HTTP response that records its outcome when the body is dropped.
    pub(super) fn into_hyper_response(
        self,
    ) -> http::Response<UnsyncBoxBody<Bytes, std::io::Error>> {
        let pending = self.pending;
        let body = ProxyStreamBody::<B> {
            inner: Box::pin(pending.response.bytes_stream()),
            guard: Some(self.guard),
            request_id: pending.request_id,
            upstream_url: pending.upstream_url,
            upstream_status: pending.upstream_status,
            max_response_bytes: pending.max_response_bytes,
            response_bytes: 0,
            state: ProxyStreamState::Streaming,
        };
        let mut builder = http::Response::builder()
            .status(pending.upstream_status)
            .header(http::header::CONTENT_TYPE, pending.content_type)
            .header(http::header::CONNECTION, "close");
        for header in pending.headers {
            builder = builder.header(header.name, header.value);
        }
        builder
            .body(body.boxed_unsync())
            .expect("ProxyStream always builds a valid hyper response")
    }
}

/// Send requests to provider `B` using credentials from store `S`. Both buffered
/// and streamed responses obey the configured size limit.
pub(super) struct VmHttpProxyService<B: ProxyBackend, S: SecretStore + Send + Sync + 'static> {
    pub(super) broker_state: Arc<BrokerState<S>>,
    pub(super) config: B::Config,
    client: reqwest::Client,
    extras: B::Extras,
    _backend: PhantomData<fn() -> B>,
}

impl<B: ProxyBackend, S: SecretStore + Send + Sync + 'static> VmHttpProxyService<B, S> {
    /// Prepare the client and any provider-specific state. The client never
    /// follows upstream redirects.
    pub(super) fn new(
        broker_state: Arc<BrokerState<S>>,
        config: B::Config,
    ) -> Result<Self, reqwest::Error> {
        // A cross-origin redirect could take an `x-api-key` header to another
        // server. Reqwest removes standard sensitive headers such as
        // `Authorization` but cannot recognise every provider's credentials.
        let client = reqwest::Client::builder()
            .connect_timeout(config.timeout())
            .read_timeout(config.timeout())
            .redirect(reqwest::redirect::Policy::none())
            .build()?;
        let extras = B::build_extras(&broker_state, &config)?;
        Ok(Self {
            broker_state,
            config,
            client,
            extras,
            _backend: PhantomData,
        })
    }

    /// Where the broker records requests and outcomes for this proxy.
    pub(super) fn audit(&self) -> &Arc<AuditLog> {
        &self.broker_state.audit
    }

    fn upstream_url(&self, target: &str) -> Option<reqwest::Url> {
        let relative = B::relative_upstream_path(target, &self.config)?;
        Some(
            self.config
                .upstream_base_url()
                .as_url()
                .join(&relative)
                .expect("proxy backend route paths are URL-safe relative paths"),
        )
    }

    async fn upstream_request_builder(
        &self,
        request: &VmHttpRequest,
        body: Vec<u8>,
        headers: Vec<ProxyForwardHeader>,
    ) -> Result<(String, reqwest::RequestBuilder), Box<ProxyFetch>> {
        let Some(route) = B::classify_proxy_target(&request.target) else {
            let response = VmHttpResponse::text(VmHttpStatus::NotFound, "not found");
            return Err(Box::new(ProxyFetch {
                response_bytes: response.body.len() as u64,
                response,
                upstream_url: None,
                upstream_status: None,
                error: None,
            }));
        };
        let Some(url) = self.upstream_url(&request.target) else {
            let response = VmHttpResponse::text(VmHttpStatus::NotFound, "not found");
            return Err(Box::new(ProxyFetch {
                response_bytes: response.body.len() as u64,
                response,
                upstream_url: None,
                upstream_status: None,
                error: None,
            }));
        };
        let upstream_url = url.to_string();
        let upstream_auth =
            B::resolve_upstream_auth(&self.config, &self.extras, &self.broker_state.secrets)
                .await
                .map_err(|mut fetch| {
                    fetch.upstream_url = Some(upstream_url.clone());
                    fetch
                })?;

        let mut builder = self.client.request(B::route_method(route), url);
        if !body.is_empty() {
            builder = builder.body(body);
        }
        for header in headers {
            builder = builder.header(header.name, header.value);
        }
        builder = upstream_auth.apply_to(builder);
        Ok((upstream_url, builder))
    }

    async fn fetch(
        &self,
        request: &VmHttpRequest,
        body: Vec<u8>,
        headers: Vec<ProxyForwardHeader>,
    ) -> ProxyFetch {
        let (upstream_url, builder) =
            match self.upstream_request_builder(request, body, headers).await {
                Ok(parts) => parts,
                Err(fetch) => return *fetch,
            };

        let response = match builder.send().await {
            Ok(response) => response,
            Err(err) => {
                tracing::warn!(
                    proxy = B::DISPLAY_NAME,
                    upstream_url = %upstream_url,
                    error = %err,
                    "vm http proxy upstream request failed",
                );
                let response =
                    VmHttpResponse::text(VmHttpStatus::BadGateway, B::UPSTREAM_FAIL_BODY);
                return ProxyFetch {
                    response_bytes: response.body.len() as u64,
                    response,
                    upstream_url: Some(upstream_url),
                    upstream_status: None,
                    error: Some("upstream request failed"),
                };
            }
        };

        let upstream_status = response.status();
        let content_type = proxy_response_content_type(&response);
        let response_headers = collect_response_headers::<B>(response.headers());
        let body =
            match read_upstream_body_bounded(response, self.config.max_response_bytes()).await {
                Ok(body) => body,
                Err(err) => {
                    tracing::warn!(
                        proxy = B::DISPLAY_NAME,
                        upstream_url = %upstream_url,
                        upstream_status = upstream_status.as_u16(),
                        error = %err,
                        "vm http proxy upstream body read failed",
                    );
                    let response =
                        VmHttpResponse::text(VmHttpStatus::BadGateway, B::UPSTREAM_FAIL_BODY);
                    return ProxyFetch {
                        response_bytes: err.bytes_read(),
                        response,
                        upstream_url: Some(upstream_url),
                        upstream_status: Some(upstream_status.as_u16()),
                        error: Some(err.audit_error_label()),
                    };
                }
            };
        let response_bytes = body.len() as u64;
        ProxyFetch {
            response: VmHttpResponse {
                status: VmHttpStatus::Upstream(upstream_status.as_u16()),
                content_type,
                body,
                content_length: None,
                www_authenticate: None,
                headers: response_headers,
            },
            upstream_url: Some(upstream_url),
            upstream_status: Some(upstream_status.as_u16()),
            response_bytes,
            error: None,
        }
    }

    async fn fetch_stream(
        &self,
        request_id: RequestId,
        request: &VmHttpRequest,
        body: Vec<u8>,
        headers: Vec<ProxyForwardHeader>,
    ) -> Result<PendingProxyStream<B>, ProxyFetch> {
        let (upstream_url, builder) = self
            .upstream_request_builder(request, body, headers)
            .await
            .map_err(|fetch| *fetch)?;
        let response = match builder.send().await {
            Ok(response) => response,
            Err(err) => {
                tracing::warn!(
                    proxy = B::DISPLAY_NAME,
                    request_id = %request_id,
                    upstream_url = %upstream_url,
                    error = %err,
                    "vm http proxy upstream request failed",
                );
                let response =
                    VmHttpResponse::text(VmHttpStatus::BadGateway, B::UPSTREAM_FAIL_BODY);
                return Err(ProxyFetch {
                    response_bytes: response.body.len() as u64,
                    response,
                    upstream_url: Some(upstream_url),
                    upstream_status: None,
                    error: Some("upstream request failed"),
                });
            }
        };
        let upstream_status = response.status().as_u16();
        let content_type = proxy_response_content_type(&response);
        let headers = collect_response_headers::<B>(response.headers());
        Ok(PendingProxyStream {
            request_id,
            response,
            upstream_url,
            upstream_status,
            content_type,
            headers,
            max_response_bytes: self.config.max_response_bytes(),
            _backend: PhantomData,
        })
    }
}

impl<B: ProxyBackend, S: SecretStore + Send + Sync + 'static> Clone for VmHttpProxyService<B, S> {
    fn clone(&self) -> Self {
        Self {
            broker_state: Arc::clone(&self.broker_state),
            config: self.config.clone(),
            client: self.client.clone(),
            extras: self.extras.clone(),
            _backend: PhantomData,
        }
    }
}

fn collect_response_headers<B: ProxyBackend>(
    headers: &reqwest::header::HeaderMap,
) -> Vec<VmHttpResponseHeader> {
    let mut out = Vec::new();
    for (name, value) in headers {
        let Some(forward_name) = B::response_header_name(name.as_str()) else {
            continue;
        };
        let Ok(value) = value.to_str() else {
            continue;
        };
        out.push(VmHttpResponseHeader {
            name: forward_name,
            value: value.to_string(),
        });
    }
    out
}

/// Whether to call the provider or return a refusal locally.
enum ProxyPlan {
    /// Proceed to fetch upstream with these validated forward headers.
    Fetch { headers: Vec<ProxyForwardHeader> },
    /// Record a refusal without contacting the provider.
    Deny {
        response: VmHttpResponse,
        error: Option<&'static str>,
    },
}

/// A request ready for auditing, including the decision to forward or refuse it.
/// The broker records the request before making any upstream call.
pub(super) struct ProxyEffect<'a, B: ProxyBackend, S: SecretStore + Send + Sync + 'static> {
    service: &'a VmHttpProxyService<B, S>,
    request: &'a VmHttpRequest,
    body: Vec<u8>,
    session_id: SessionId,
    request_id: RequestId,
    received_at: UnixMillis,
    route: B::Route,
    /// The decision corresponding to `plan` for the request row.
    decision: ProxyAuditDecision,
    /// The model that the request asked for, if the route uses one.
    model: Option<ModelId>,
    plan: ProxyPlan,
}

/// Details of the result to keep until the broker writes the outcome row.
pub(super) struct ProxyOutcome {
    request_id: RequestId,
    http_status: u16,
    upstream_url: Option<String>,
    upstream_status: Option<u16>,
    response_bytes: u64,
    error: Option<&'static str>,
}

impl ProxyOutcome {
    /// The outcome for a locally-produced denial response (no upstream call).
    fn local(
        request_id: RequestId,
        response: &VmHttpResponse,
        error: Option<&'static str>,
    ) -> Self {
        Self {
            request_id,
            http_status: response.status.code(),
            upstream_url: None,
            upstream_status: None,
            response_bytes: response.body.len() as u64,
            error,
        }
    }

    /// Separate the response for the guest from the details for the audit log.
    fn from_fetch(request_id: RequestId, fetch: ProxyFetch) -> (Self, VmHttpResponse) {
        let ProxyFetch {
            response,
            upstream_url,
            upstream_status,
            response_bytes,
            error,
        } = fetch;
        let outcome = Self {
            request_id,
            http_status: response.status.code(),
            upstream_url,
            upstream_status,
            response_bytes,
            error,
        };
        (outcome, response)
    }

    fn to_record(&self) -> ProxyOutcomeRecord<'_> {
        ProxyOutcomeRecord {
            request_id: self.request_id,
            completed_at: UnixMillis::now(),
            http_status: self.http_status,
            upstream_url: self.upstream_url.as_deref(),
            upstream_status: self.upstream_status,
            response_bytes: self.response_bytes,
            error: self.error,
        }
    }
}

impl<'a, B, S> ProxyEffect<'a, B, S>
where
    B: ProxyBackend,
    S: SecretStore + Send + Sync + 'static,
{
    /// Decide whether to forward a request by checking the route, method,
    /// headers and model name.
    ///
    /// # Panics
    ///
    /// Panics if the target does not belong to provider `B`.
    pub(super) fn classify(
        service: &'a VmHttpProxyService<B, S>,
        session: &VmHttpSession,
        request: &'a VmHttpRequest,
        body: Vec<u8>,
    ) -> Self {
        let route = B::classify_proxy_target(&request.target)
            .expect("caller only routes classified proxy targets");
        let mut model = None;
        let (decision, plan) = if B::route_is_unsupported(route) {
            (
                deny_decision(B::UNSUPPORTED_ROUTE_REASON),
                ProxyPlan::Deny {
                    response: VmHttpResponse::text(VmHttpStatus::NotFound, "not found"),
                    error: None,
                },
            )
        } else if request.method != B::route_method(route).as_str() {
            (
                deny_decision("method not allowed"),
                ProxyPlan::Deny {
                    response: VmHttpResponse::text(
                        VmHttpStatus::MethodNotAllowed,
                        "method not allowed",
                    ),
                    error: None,
                },
            )
        } else {
            let checked =
                B::forward_headers(&request.headers, &service.config).and_then(|headers| {
                    if B::route_names_model(route) {
                        model = Some(requested_model(&body)?);
                    }
                    Ok(headers)
                });
            match checked {
                Ok(headers) => (ProxyAuditDecision::Allow, ProxyPlan::Fetch { headers }),
                Err(reason) => (
                    deny_decision(reason),
                    ProxyPlan::Deny {
                        response: VmHttpResponse::text(VmHttpStatus::BadRequest, reason),
                        error: Some(reason),
                    },
                ),
            }
        };
        Self {
            service,
            request,
            body,
            session_id: session.session_id(),
            request_id: RequestId::new(),
            received_at: UnixMillis::now(),
            route,
            decision,
            model,
            plan,
        }
    }
}

impl<'a, B, S> BrokeredEffect for ProxyEffect<'a, B, S>
where
    B: ProxyBackend,
    S: SecretStore + Send + Sync + 'static,
{
    type Table = B::AuditTable;
    type Outcome = ProxyOutcome;
    const REQUEST_AUDIT_KIND: &'static str = B::REQUEST_AUDIT_KIND;
    const OUTCOME_AUDIT_KIND: &'static str = B::OUTCOME_AUDIT_KIND;

    fn audit_key(&self) -> impl std::fmt::Display + '_ {
        self.request_id
    }

    fn request_row(&self) -> ProxyRequestRecord<'_, B::Route> {
        ProxyRequestRecord {
            request_id: self.request_id,
            session_id: self.session_id,
            received_at: self.received_at,
            method: &self.request.method,
            target: &self.request.target,
            route: self.route,
            decision: &self.decision,
            model: self.model.as_ref(),
        }
    }

    async fn perform(self) -> EffectCompletion<Self> {
        let ProxyEffect {
            service,
            request,
            body,
            request_id,
            plan,
            ..
        } = self;
        let headers = match plan {
            ProxyPlan::Deny { response, error } => {
                return EffectCompletion::Buffered {
                    outcome: ProxyOutcome::local(request_id, &response, error),
                    response,
                };
            }
            ProxyPlan::Fetch { headers } => headers,
        };

        if proxy_request_wants_streaming(&body) {
            match service
                .fetch_stream(request_id, request, body, headers)
                .await
            {
                // Hand the guard into the streaming body via `into_stream`; the
                // outcome row is completed from the body's `Drop`.
                Ok(pending) => EffectCompletion::Streaming(Box::new(move |guard| {
                    B::into_vm_http_dispatch(pending.into_stream(guard))
                })),
                Err(fetch) => {
                    let (outcome, response) = ProxyOutcome::from_fetch(request_id, fetch);
                    EffectCompletion::Buffered { outcome, response }
                }
            }
        } else {
            let fetch = service.fetch(request, body, headers).await;
            let (outcome, response) = ProxyOutcome::from_fetch(request_id, fetch);
            EffectCompletion::Buffered { outcome, response }
        }
    }

    fn outcome_row(outcome: &ProxyOutcome) -> ProxyOutcomeRecord<'_> {
        outcome.to_record()
    }
}

fn deny_decision(reason: &str) -> ProxyAuditDecision {
    ProxyAuditDecision::Deny {
        reason: reason.to_string(),
    }
}

/// Record a local response, such as an authentication refusal, and return it. Use
/// this only if no upstream call was made. Record the request before any
/// operation that does contact the provider.
pub(super) fn record_proxy_local_response<B, S>(
    service: &VmHttpProxyService<B, S>,
    session: &VmHttpSession,
    request: &VmHttpRequest,
    route: B::Route,
    decision: ProxyAuditDecision,
    response: VmHttpResponse,
    error: Option<&'static str>,
) -> VmHttpResponse
where
    B: ProxyBackend,
    S: SecretStore + Send + Sync + 'static,
{
    let request_id = RequestId::new();
    // Commit both rows together. A lone request would suggest at startup that the
    // proxy might have contacted the provider.
    if let Err(err) = service
        .broker_state
        .audit
        .record_effect_coalesced::<B::AuditTable>(
            &ProxyRequestRecord {
                request_id,
                session_id: session.session_id(),
                received_at: UnixMillis::now(),
                method: &request.method,
                target: &request.target,
                route,
                decision: &decision,
                model: None,
            },
            &ProxyOutcomeRecord {
                request_id,
                completed_at: UnixMillis::now(),
                http_status: response.status.code(),
                upstream_url: None,
                upstream_status: None,
                response_bytes: response.body.len() as u64,
                error,
            },
        )
    {
        tracing::error!(
            target: AUDIT_WRITE_FAILURE_TARGET,
            kind = B::LOCAL_RESPONSE_AUDIT_KIND,
            request_id = %request_id,
            error = %err,
            "audit write failed",
        );
        // Fail closed: an unrecorded denial is still an unaudited answer.
        return VmHttpResponse::text(VmHttpStatus::InternalServerError, "audit write failed");
    }
    response
}

#[cfg(test)]
mod shared_helper_tests {
    use super::*;
    use proptest::prelude::*;

    /// A header name that is allowlisted by every backend, one that is not,
    /// or one that only Claude's OAuth path admits, in any letter case.
    fn header_name() -> impl Strategy<Value = String> {
        prop_oneof![
            Just("content-type"),
            Just("accept"),
            Just("user-agent"),
            Just("authorization"),
            Just("cookie"),
            Just("anthropic-beta"),
            Just("openai-organization"),
        ]
        .prop_flat_map(|name| {
            prop::collection::vec(any::<bool>(), name.len()).prop_map(move |upper| {
                name.chars()
                    .zip(upper)
                    .map(|(c, up)| if up { c.to_ascii_uppercase() } else { c })
                    .collect()
            })
        })
    }

    fn headers() -> impl Strategy<Value = Vec<VmHttpHeader>> {
        prop::collection::vec(
            (header_name(), "[ -~]{0,12}").prop_map(|(name, value)| VmHttpHeader { name, value }),
            0..6,
        )
    }

    #[test]
    fn requested_model_reads_exactly_one_model() {
        let ok = |body: &str| requested_model(body.as_bytes()).map(|m| m.as_str().to_string());
        assert_eq!(
            ok(r#"{"model":"claude-opus-5-6","max_tokens":1}"#).unwrap(),
            "claude-opus-5-6"
        );
        // A nested `model` field doesn't count.
        assert_eq!(
            ok(r#"{"metadata":{"model":"x"},"model":"y"}"#).unwrap(),
            "y"
        );
        for body in [
            "",
            "not json",
            "[]",
            r#"["a"]"#,
            "{}",
            r#"{"model":null}"#,
            r#"{"model":7}"#,
            r#"{"model":""}"#,
            r#"{"model":"a b"}"#,
            r#"{"model":"a\nCo-Authored-By: x"}"#,
            r#"{"model":"a","model":"b"}"#,
            r#"{"model":"a","\u006dodel":"b"}"#,
            r#"{"model":"a"} {"model":"b"}"#,
        ] {
            ok(body).expect_err(body);
        }
    }

    const CANONICAL_TABLE: &[&str] = &["Retry-After", "X-Request-Id", "Openai-Version"];

    proptest! {
        /// The forwarded list is exactly the allowlisted input headers in
        /// order, each at most once, with a duplicate refused rather than
        /// merged; a backend's allowlist decides membership, nothing else.
        #[test]
        fn forward_allowlisted_keeps_exactly_the_allowlist_once_each(headers in headers()) {
            let allowed: Vec<reqwest::header::HeaderName> = headers
                .iter()
                .filter_map(|h| {
                    super::OpenAiBackend::forward_header_name(
                        &h.name,
                        super::super::openai_proxy::VmHttpOpenAiProxyAuthKind::AuthorizationBearer,
                    )
                })
                .collect();
            let has_duplicate = allowed
                .iter()
                .enumerate()
                .any(|(i, name)| allowed[..i].contains(name));
            let result = forward_allowlisted::<super::OpenAiBackend>(
                &headers,
                super::super::openai_proxy::VmHttpOpenAiProxyAuthKind::AuthorizationBearer,
            );
            if has_duplicate {
                prop_assert_eq!(result.err(), Some("duplicate forwarded header"));
            } else {
                let forwarded = result.unwrap();
                let names: Vec<_> = forwarded.iter().map(|h| h.name.clone()).collect();
                prop_assert_eq!(names, allowed);
            }
        }

        /// A canonical table entry is found under any letter case and comes
        /// back in its canonical spelling; anything else is dropped.
        #[test]
        fn canonical_header_name_is_case_insensitive_over_its_table(
            canonical in prop::sample::select(CANONICAL_TABLE),
            upper in prop::collection::vec(any::<bool>(), 24),
            other in "[a-z-]{1,16}",
        ) {
            let spelled: String = canonical
                .chars()
                .zip(upper)
                .map(|(c, up)| if up { c.to_ascii_uppercase() } else { c.to_ascii_lowercase() })
                .collect();
            prop_assert_eq!(canonical_header_name(&spelled, CANONICAL_TABLE), Some(canonical));
            prop_assume!(!CANONICAL_TABLE.iter().any(|t| t.eq_ignore_ascii_case(&other)));
            prop_assert_eq!(canonical_header_name(&other, CANONICAL_TABLE), None);
        }
    }
}
