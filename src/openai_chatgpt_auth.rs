//! Manage the ChatGPT login used by the OpenAI proxy. The broker reads a Codex
//! `auth.json` bundle from its secret store and shares one
//! [`ChatgptOauthAuthority`] across sessions.
//!
//! Call [`ChatgptOauthAuthority::current_headers`] for each upstream request. It
//! picks up a replacement or deleted login, refreshes a token close to expiry and
//! returns the account details to send with the request. A sign-in error requires
//! the operator to supply a new login. A temporary refresh failure leaves the
//! existing bundle intact.

use std::sync::Arc;

use base64::Engine as _;
use serde::{Deserialize, Serialize};
use tokio::sync::Mutex;

use crate::secret::{SecretError, SecretKey, SecretStore};

/// Codex's first-party OAuth client id. Required by the refresh flow.
pub const CHATGPT_OAUTH_CLIENT_ID: &str = "app_EMoamEEZ73f0CkXaXp7hrann";

/// Production refresh-token endpoint.
pub const CHATGPT_OAUTH_REFRESH_URL: &str = "https://auth.openai.com/oauth/token";

/// Refresh the access token when it has this many seconds or less left.
pub const CHATGPT_OAUTH_REFRESH_LEEWAY_SECONDS: i64 = 60;

/// Login data in the format Codex writes to `auth.json`. Debug output hides the API
/// key and token strings. The serialised JSON contains the credentials and belongs
/// in the secret store.
#[derive(Clone, Default, Eq, PartialEq, Deserialize, Serialize)]
pub struct ChatgptAuthBundle {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth_mode: Option<String>,
    #[serde(
        rename = "OPENAI_API_KEY",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub openai_api_key: Option<String>,
    /// Credentials from a ChatGPT login. Required when using the OAuth proxy.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tokens: Option<ChatgptTokens>,
    /// Time of the last refresh, recorded in RFC 3339 format.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_refresh: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_identity: Option<String>,
}

impl std::fmt::Debug for ChatgptAuthBundle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ChatgptAuthBundle")
            .field("auth_mode", &self.auth_mode)
            .field(
                "openai_api_key",
                &self.openai_api_key.as_ref().map(|_| "<redacted>"),
            )
            .field("tokens", &self.tokens)
            .field("last_refresh", &self.last_refresh)
            .field("agent_identity", &self.agent_identity)
            .finish()
    }
}

/// Tokens from a ChatGPT login. Debug output redacts all three credential strings.
#[derive(Clone, Eq, PartialEq, Deserialize, Serialize)]
pub struct ChatgptTokens {
    /// Identity token containing the current account and FedRAMP claims.
    pub id_token: String,
    /// Credential used for upstream requests.
    pub access_token: String,
    /// Credential used to renew access. A successful refresh can replace it.
    pub refresh_token: String,
    /// Fallback account ID when the identity token omits the account claim.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub account_id: Option<String>,
}

impl std::fmt::Debug for ChatgptTokens {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ChatgptTokens")
            .field("id_token", &"<redacted>")
            .field("access_token", &"<redacted>")
            .field("refresh_token", &"<redacted>")
            .field("account_id", &self.account_id)
            .finish()
    }
}

/// Account information read from the ChatGPT identity token.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ChatgptIdTokenInfo {
    pub chatgpt_account_id: Option<String>,
    pub chatgpt_account_is_fedramp: bool,
}

/// Values the proxy needs for the next OpenAI Responses request. Treat the access
/// token as a secret.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ChatgptUpstreamHeaders {
    pub access_token: String,
    pub account_id: Option<String>,
    pub is_fedramp_account: bool,
}

/// Why the broker could not read the token payload.
#[derive(Debug, thiserror::Error, Eq, PartialEq)]
pub enum JwtPayloadError {
    #[error("JWT must have header.payload.signature with non-empty parts")]
    InvalidFormat,
    #[error("JWT payload is not valid base64url")]
    InvalidBase64,
    #[error("JWT payload is not valid JSON")]
    InvalidJson,
}

/// Decode a JWT payload into `T` without checking the signature. Use this only to
/// read claims from a trusted login bundle. Successful decoding does not establish
/// the caller's identity.
pub fn decode_jwt_payload<T>(jwt: &str) -> Result<T, JwtPayloadError>
where
    T: serde::de::DeserializeOwned,
{
    let mut parts = jwt.split('.');
    let payload = match (parts.next(), parts.next(), parts.next()) {
        (Some(h), Some(p), Some(s)) if !h.is_empty() && !p.is_empty() && !s.is_empty() => p,
        _ => return Err(JwtPayloadError::InvalidFormat),
    };
    let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(payload)
        .map_err(|_| JwtPayloadError::InvalidBase64)?;
    serde_json::from_slice(&bytes).map_err(|_| JwtPayloadError::InvalidJson)
}

#[derive(Deserialize)]
struct ExpClaim {
    #[serde(default)]
    exp: Option<i64>,
}

/// Read the expiry as Unix seconds. Returns `None` for a missing claim and an error
/// for an unreadable payload.
pub fn parse_jwt_expiration(jwt: &str) -> Result<Option<i64>, JwtPayloadError> {
    let claim: ExpClaim = decode_jwt_payload(jwt)?;
    Ok(claim.exp)
}

#[derive(Deserialize)]
struct ChatgptIdClaims {
    #[serde(rename = "https://api.openai.com/auth", default)]
    auth: Option<ChatgptIdAuthClaims>,
}

#[derive(Deserialize, Default)]
struct ChatgptIdAuthClaims {
    #[serde(default)]
    chatgpt_account_id: Option<String>,
    #[serde(default)]
    chatgpt_account_is_fedramp: bool,
}

/// Extract the account ID and FedRAMP flag from the identity token. If omitted, the
/// ID defaults to `None` and the flag to `false`.
pub fn parse_chatgpt_id_token_info(jwt: &str) -> Result<ChatgptIdTokenInfo, JwtPayloadError> {
    let claims: ChatgptIdClaims = decode_jwt_payload(jwt)?;
    let auth = claims.auth.unwrap_or_default();
    Ok(ChatgptIdTokenInfo {
        chatgpt_account_id: auth.chatgpt_account_id,
        chatgpt_account_is_fedramp: auth.chatgpt_account_is_fedramp,
    })
}

/// Whether to refresh an access token before the next request.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum RefreshDecision {
    /// The expiry is missing or unreadable. Request a fresh token.
    UnparsableJwt,
    /// The token has expired or will expire within the configured margin.
    Stale,
    /// More than the configured margin remains before expiry.
    Fresh,
}

/// Compare the token's expiry with `now_unix_seconds` plus `leeway_seconds`. For
/// example, with a 60-second margin a token that expires in exactly one minute
/// needs refreshing.
pub fn refresh_decision(
    access_token_jwt: &str,
    now_unix_seconds: i64,
    leeway_seconds: i64,
) -> RefreshDecision {
    let exp = match parse_jwt_expiration(access_token_jwt) {
        Ok(Some(exp)) => exp,
        Ok(None) => return RefreshDecision::UnparsableJwt,
        Err(_) => return RefreshDecision::UnparsableJwt,
    };
    if now_unix_seconds + leeway_seconds >= exp {
        RefreshDecision::Stale
    } else {
        RefreshDecision::Fresh
    }
}

/// JSON fields sent to the token refresh endpoint.
#[derive(Serialize)]
pub struct ChatgptRefreshRequestBody<'a> {
    pub client_id: &'a str,
    pub grant_type: &'static str,
    pub refresh_token: &'a str,
}

/// Replacement credentials from a successful refresh. The service may omit values
/// that did not change.
#[derive(Clone, Debug, Default, Deserialize, PartialEq, Eq)]
pub struct ChatgptRefreshResponseBody {
    #[serde(default)]
    pub id_token: Option<String>,
    #[serde(default)]
    pub access_token: Option<String>,
    #[serde(default)]
    pub refresh_token: Option<String>,
}

/// What the proxy should do after a refresh attempt.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum RefreshOutcomeKind {
    /// The service accepted the refresh.
    Success,
    /// The operator needs to sign in again.
    LoginRequired,
    /// The refresh failed temporarily. Keep the saved bundle for another attempt.
    Transient,
}

/// Classify a failed HTTP refresh. A 401 requires a new login. Treat every other
/// failure status as temporary.
pub fn classify_refresh_failure_status(status: u16) -> RefreshOutcomeKind {
    if status == 401 {
        // The body decides; this conservatively flags as permanent.
        // Use [`classify_refresh_failure_body`] to refine when the body
        // is available.
        RefreshOutcomeKind::LoginRequired
    } else {
        RefreshOutcomeKind::Transient
    }
}

/// Classify the body of a 401 response. Even an unfamiliar error code requires a
/// new login.
pub fn classify_refresh_failure_body(body: &str) -> RefreshOutcomeKind {
    // We deliberately accept any 401 as permanent. Codex's classifier
    // exposes finer-grained reasons but they all map to "user must
    // re-login" from our perspective. Distinguishing them adds no
    // operational value.
    let _ = body;
    RefreshOutcomeKind::LoginRequired
}

/// Update an existing login with the returned tokens and timestamp. Preserve
/// omitted tokens. Returns an error if the bundle has no token set to update.
pub fn apply_refresh_response(
    bundle: &mut ChatgptAuthBundle,
    response: &ChatgptRefreshResponseBody,
    now_rfc3339: String,
) -> Result<(), &'static str> {
    let Some(tokens) = bundle.tokens.as_mut() else {
        return Err("bundle is missing tokens; refresh would create them out of thin air");
    };
    if let Some(id_token) = &response.id_token {
        tokens.id_token = id_token.clone();
    }
    if let Some(access_token) = &response.access_token {
        tokens.access_token = access_token.clone();
    }
    if let Some(refresh_token) = &response.refresh_token {
        tokens.refresh_token = refresh_token.clone();
    }
    bundle.last_refresh = Some(now_rfc3339);
    Ok(())
}

/// Why the proxy could not obtain credentials for this request.
#[derive(Debug, thiserror::Error)]
pub enum ChatgptOauthError {
    /// The proxy needs a new login, for example because the saved bundle was
    /// deleted or the refresh service returned 401.
    #[error("ChatGPT auth bundle is missing; operator must run `writ secret put` again")]
    LoginRequired,
    /// A temporary failure prevented refresh. Keep the current login.
    #[error("ChatGPT auth refresh transiently failed: {0}")]
    RefreshTransient(String),
    /// Secret store I/O failed.
    #[error("secret store I/O failed: {0}")]
    SecretStore(#[from] SecretError),
    /// The stored login could not be decoded or lacked required fields.
    #[error("ChatGPT auth bundle is malformed: {0}")]
    BundleMalformed(String),
}

impl ChatgptOauthError {
    /// Stable label for audit `error` field.
    pub fn audit_error_label(&self) -> &'static str {
        match self {
            ChatgptOauthError::LoginRequired => "chatgpt_oauth_login_required",
            ChatgptOauthError::RefreshTransient(_) => "chatgpt_oauth_refresh_transient",
            ChatgptOauthError::SecretStore(_) => "upstream auth load failed",
            ChatgptOauthError::BundleMalformed(_) => "chatgpt_oauth_login_required",
        }
    }
}

/// Settings shared across all sessions using the broker's ChatGPT login. Supply the
/// secret store separately to [`ChatgptOauthAuthority::current_headers`].
pub struct ChatgptOauthAuthorityConfig {
    /// Key holding the Codex login bundle.
    pub secret_key: SecretKey,
    pub refresh_url: reqwest::Url,
    /// Client for refresh requests. It must refuse redirects to avoid forwarding
    /// credentials to another endpoint.
    pub http_client: reqwest::Client,
    pub clock: Arc<dyn ChatgptOauthClock>,
    /// How many seconds before expiry to request fresh credentials.
    pub leeway_seconds: i64,
}

/// Build a refresh client that returns redirects to the caller as unsuccessful
/// responses.
pub(crate) fn build_refresh_http_client(
    timeout: std::time::Duration,
) -> Result<reqwest::Client, reqwest::Error> {
    reqwest::Client::builder()
        .connect_timeout(timeout)
        .read_timeout(timeout)
        // A 307 or 308 redirect would forward the original body, including the
        // refresh token, to the new destination.
        .redirect(reqwest::redirect::Policy::none())
        .build()
}

/// Clock used to compare expiry times and timestamp a successful refresh.
pub trait ChatgptOauthClock: Send + Sync {
    fn now_unix_seconds(&self) -> i64;
    fn now_rfc3339(&self) -> String;
}

/// Production clock: wall-clock UTC.
pub struct SystemClock;

impl ChatgptOauthClock for SystemClock {
    fn now_unix_seconds(&self) -> i64 {
        time::OffsetDateTime::now_utc().unix_timestamp()
    }

    fn now_rfc3339(&self) -> String {
        time::OffsetDateTime::now_utc()
            .format(&time::format_description::well_known::Rfc3339)
            .unwrap_or_default()
    }
}

/// Share one instance per broker. It serialises refreshes across sessions so a
/// second request can use the replacement token without trying to refresh the same
/// login twice.
pub struct ChatgptOauthAuthority {
    config: ChatgptOauthAuthorityConfig,
    state: Mutex<ChatgptOauthState>,
}

// A single `ChatgptOauthState` lives behind the authority's mutex, and the
// authority is one broker-wide instance — so the `Cold`/`Loaded` size
// asymmetry the lint warns about wastes nothing, and boxing would only add
// indirection on the hot path under the lock.
//
// `Debug` is hand-rolled (not derived): `durable_raw` holds the raw
// `auth.json` blob — live access/refresh/id tokens and possibly
// `OPENAI_API_KEY` — so a derived `{state:?}` would leak credentials that
// `ChatgptAuthBundle`'s own redacting `Debug` is careful to hide.
#[allow(clippy::large_enum_variant)]
enum ChatgptOauthState {
    /// We have not yet attempted to load the bundle from the secret store.
    Cold,
    /// The active login, the last JSON read from or written to the store, and
    /// whether a successful refresh still needs saving.
    Loaded {
        bundle: ChatgptAuthBundle,
        durable_raw: String,
        needs_persist: bool,
    },
}

impl std::fmt::Debug for ChatgptOauthState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ChatgptOauthState::Cold => f.write_str("Cold"),
            ChatgptOauthState::Loaded {
                bundle,
                needs_persist,
                ..
            } => f
                .debug_struct("Loaded")
                // `bundle` uses `ChatgptAuthBundle`'s redacting `Debug`.
                .field("bundle", bundle)
                .field("durable_raw", &"<redacted>")
                .field("needs_persist", needs_persist)
                .finish(),
        }
    }
}

impl ChatgptOauthAuthority {
    /// Create the shared manager. The first request loads the login from the store.
    pub fn new(config: ChatgptOauthAuthorityConfig) -> Self {
        Self {
            config,
            state: Mutex::new(ChatgptOauthState::Cold),
        }
    }

    /// Return credentials for the next request, refreshing the login if necessary.
    /// Each call checks for changes in the secret store, so replacing or deleting
    /// the login takes effect without a daemon restart.
    ///
    /// If a refresh succeeds but saving it fails, this call returns
    /// [`ChatgptOauthError::SecretStore`]. The broker keeps the new tokens in
    /// memory because the previous refresh token may already be unusable. Later
    /// calls retry the save and can use the cached credentials while they remain
    /// valid. Restarting before a successful save may require a new login.
    pub async fn current_headers<S: SecretStore + ?Sized>(
        &self,
        secret_store: &S,
    ) -> Result<ChatgptUpstreamHeaders, ChatgptOauthError> {
        let mut state = self.state.lock().await;
        // Reconcile the shared, long-lived cache with the durable store so an
        // out-of-band rotation is adopted and a deletion revokes access.
        let current_raw = secret_store.get(&self.config.secret_key)?;
        self.reconcile_with_store(&mut state, current_raw)?;

        // If an earlier refresh left the cache ahead of durable storage,
        // flush it now — before any refresh below, which could itself fail
        // transiently and otherwise leave the spent refresh token durable.
        // A still-failing write must not fail this request (the cached token
        // is valid), but an out-of-band change observed here is adopted now
        // rather than deferred — a deletion surfaces login-required.
        self.retry_pending_persist(secret_store, &mut state)?;

        // Judge freshness *after* the flush: `put` is synchronous and
        // unbounded, so a barely-fresh token could cross into expiry while
        // the flush blocks. Reading `now` here keeps the decision honest.
        let bundle = match &*state {
            ChatgptOauthState::Loaded { bundle, .. } => bundle,
            ChatgptOauthState::Cold => unreachable!("loaded above"),
        };
        let tokens = bundle
            .tokens
            .as_ref()
            .ok_or_else(|| ChatgptOauthError::BundleMalformed("missing tokens".into()))?;
        let decision = refresh_decision(
            &tokens.access_token,
            self.config.clock.now_unix_seconds(),
            self.config.leeway_seconds,
        );
        if decision != RefreshDecision::Fresh {
            self.refresh(secret_store, &mut state).await?;
        }

        let bundle = match &*state {
            ChatgptOauthState::Loaded { bundle, .. } => bundle,
            ChatgptOauthState::Cold => unreachable!("loaded above"),
        };
        let tokens = bundle.tokens.as_ref().ok_or_else(|| {
            ChatgptOauthError::BundleMalformed("missing tokens after refresh".into())
        })?;
        let id_info = parse_chatgpt_id_token_info(&tokens.id_token)
            .map_err(|err| ChatgptOauthError::BundleMalformed(format!("id_token: {err}")))?;
        // The id_token's `chatgpt_account_id` claim is the source of
        // truth post-refresh. `tokens.account_id` is a legacy field
        // that codex writes once at login and never updates; if the
        // user rotates workspaces, only the id_token reflects it. Fall
        // back to the legacy field only when the id_token has no claim.
        let account_id = id_info
            .chatgpt_account_id
            .clone()
            .or_else(|| tokens.account_id.clone());
        Ok(ChatgptUpstreamHeaders {
            access_token: tokens.access_token.clone(),
            account_id,
            is_fedramp_account: id_info.chatgpt_account_is_fedramp,
        })
    }

    /// Reconcile the cached state with the store's current raw value.
    ///
    /// * `None` — the secret is absent (never seeded, deleted out-of-band as
    ///   a revocation, or removed by a prior permanent failure). Drop any
    ///   cache, *including a pending persist*, so we never recreate a revoked
    ///   secret, and surface `LoginRequired`.
    /// * `Some(raw)` equal to the cached `durable_raw` — the store is
    ///   unchanged since we synced; keep the cache (which may be legitimately
    ///   ahead via `needs_persist`).
    /// * `Some(raw)` equal to a *pending* cached bundle's serialization — our
    ///   own write landed observably but its durability could not be confirmed
    ///   (e.g. the file backend renamed the temp file but the parent-directory
    ///   fsync failed, so `put` returned an error). This is not an out-of-band
    ///   change: keep it pending and re-point `durable_raw` at it so the retry
    ///   re-writes to confirm durability rather than trusting the unconfirmed
    ///   bytes.
    /// * `Some(raw)` differing (cold start, or an out-of-band rotation) —
    ///   parse and adopt it as the authoritative bundle, discarding any stale
    ///   cache and its pending persist.
    fn reconcile_with_store(
        &self,
        state: &mut ChatgptOauthState,
        current_raw: Option<String>,
    ) -> Result<(), ChatgptOauthError> {
        let Some(raw) = current_raw else {
            *state = ChatgptOauthState::Cold;
            return Err(ChatgptOauthError::LoginRequired);
        };
        if let ChatgptOauthState::Loaded {
            bundle,
            durable_raw,
            needs_persist,
        } = state
        {
            if *durable_raw == raw {
                // Store unchanged since we synced; keep the cache as-is.
                return Ok(());
            }
            // A pending write may have landed observably without being
            // confirmed durable. If the store now holds exactly our pending
            // bundle, this is our own unconfirmed write — not an out-of-band
            // change — so keep it pending and re-point `durable_raw` at it,
            // letting the retry re-write to confirm durability.
            if *needs_persist && serde_json::to_string(&*bundle).is_ok_and(|s| s == raw) {
                *durable_raw = raw;
                return Ok(());
            }
        }
        // Cold, or a genuine out-of-band change: adopt the store's value.
        let bundle = parse_bundle(&raw)?;
        *state = ChatgptOauthState::Loaded {
            bundle,
            durable_raw: raw,
            needs_persist: false,
        };
        Ok(())
    }

    async fn refresh<S: SecretStore + ?Sized>(
        &self,
        secret_store: &S,
        state: &mut ChatgptOauthState,
    ) -> Result<(), ChatgptOauthError> {
        let ChatgptOauthState::Loaded { bundle, .. } = state else {
            unreachable!("refresh requires Loaded state");
        };
        let refresh_token = bundle
            .tokens
            .as_ref()
            .ok_or_else(|| ChatgptOauthError::BundleMalformed("missing tokens".into()))?
            .refresh_token
            .clone();
        let body = ChatgptRefreshRequestBody {
            client_id: CHATGPT_OAUTH_CLIENT_ID,
            grant_type: "refresh_token",
            refresh_token: &refresh_token,
        };
        let response = self
            .config
            .http_client
            .post(self.config.refresh_url.clone())
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .json(&body)
            .send()
            .await
            .map_err(|err| ChatgptOauthError::RefreshTransient(err.to_string()))?;
        let status = response.status().as_u16();
        if !response.status().is_success() {
            let raw_body = response.text().await.unwrap_or_default();
            return self.handle_refresh_failure(secret_store, state, status, &raw_body);
        }
        let parsed: ChatgptRefreshResponseBody = response
            .json()
            .await
            .map_err(|err| ChatgptOauthError::RefreshTransient(err.to_string()))?;
        let now = self.config.clock.now_rfc3339();

        // Mutate the cache with the rotated tokens *before* persisting. The
        // upstream has invalidated the old refresh token, so the new token
        // is now the only usable credential — we must not lose it, even if
        // the durable write below fails.
        {
            let ChatgptOauthState::Loaded { bundle, .. } = state else {
                unreachable!("refresh requires Loaded state");
            };
            apply_refresh_response(bundle, &parsed, now)
                .map_err(|err| ChatgptOauthError::BundleMalformed(err.to_string()))?;
        }
        // Persist, guarding against an operator rotating/revoking the secret
        // during the network round-trip above.
        let outcome = {
            let ChatgptOauthState::Loaded {
                bundle,
                durable_raw,
                ..
            } = &*state
            else {
                unreachable!("refresh requires Loaded state");
            };
            persist_if_unchanged(secret_store, &self.config.secret_key, bundle, durable_raw)
        };
        match outcome {
            Ok(PersistOutcome::Written(serialized)) => {
                // Durable storage now holds exactly these bytes; record them
                // so the next reconcile does not mistake our own write for an
                // out-of-band change.
                let ChatgptOauthState::Loaded {
                    durable_raw,
                    needs_persist,
                    ..
                } = state
                else {
                    unreachable!("refresh requires Loaded state");
                };
                *durable_raw = serialized;
                *needs_persist = false;
                Ok(())
            }
            Ok(PersistOutcome::Diverged(_observed)) => {
                // The operator changed the secret out-of-band while we
                // refreshed. Their action wins: drop our freshly rotated
                // bundle rather than clobber (or resurrect) their change, and
                // fail closed. We deliberately do *not* adopt-and-serve the
                // observed value here: `current_headers` already made its
                // freshness decision before calling us, so serving a replaced
                // bundle now would bypass that check and could ship a stale or
                // unparsable token. The next call reconciles from a clean
                // state — adopting a replacement (with a fresh freshness
                // check) or surfacing login-required on a deletion.
                *state = ChatgptOauthState::Cold;
                Err(ChatgptOauthError::LoginRequired)
            }
            Err(err) => {
                // The cache holds the freshly rotated tokens; flag it as
                // ahead of durable storage so a later call retries the
                // write, and surface the failure now.
                let ChatgptOauthState::Loaded { needs_persist, .. } = state else {
                    unreachable!("refresh requires Loaded state");
                };
                *needs_persist = true;
                Err(err)
            }
        }
    }

    /// Retry saving a refreshed login. Keep using valid cached credentials on a
    /// write failure, but honour a replacement or deletion discovered in the store
    /// immediately.
    fn retry_pending_persist<S: SecretStore + ?Sized>(
        &self,
        secret_store: &S,
        state: &mut ChatgptOauthState,
    ) -> Result<(), ChatgptOauthError> {
        let outcome = {
            let ChatgptOauthState::Loaded {
                bundle,
                durable_raw,
                needs_persist,
            } = &*state
            else {
                return Ok(());
            };
            if !*needs_persist {
                return Ok(());
            }
            persist_if_unchanged(secret_store, &self.config.secret_key, bundle, durable_raw)
        };
        match outcome {
            Ok(PersistOutcome::Written(serialized)) => {
                let ChatgptOauthState::Loaded {
                    durable_raw,
                    needs_persist,
                    ..
                } = state
                else {
                    unreachable!("was Loaded above");
                };
                *durable_raw = serialized;
                *needs_persist = false;
                Ok(())
            }
            Ok(PersistOutcome::Diverged(observed)) => {
                // We observed an out-of-band change while flushing; adopt it
                // now instead of serving the stale cache this call.
                tracing::warn!("chatgpt oauth durable secret changed out-of-band; reconciling",);
                self.reconcile_with_store(state, observed)
            }
            Err(err) => {
                tracing::warn!(
                    error = %err,
                    "chatgpt oauth durable persist still failing; serving valid cached token",
                );
                Ok(())
            }
        }
    }

    fn handle_refresh_failure<S: SecretStore + ?Sized>(
        &self,
        secret_store: &S,
        state: &mut ChatgptOauthState,
        status: u16,
        body: &str,
    ) -> Result<(), ChatgptOauthError> {
        let kind = match classify_refresh_failure_status(status) {
            RefreshOutcomeKind::Success => unreachable!("non-success status"),
            RefreshOutcomeKind::LoginRequired => classify_refresh_failure_body(body),
            RefreshOutcomeKind::Transient => RefreshOutcomeKind::Transient,
        };
        match kind {
            RefreshOutcomeKind::Success => unreachable!("non-success branch"),
            RefreshOutcomeKind::LoginRequired => {
                // The refresh token is permanently dead, so delete the bundle
                // and force re-login — but only if the store still holds the
                // very bundle we tried to refresh. If an operator replaced it
                // out-of-band during the round-trip, upstream's 401 is about
                // the *old* token; deleting would erase the operator's new
                // credential. Guard the delete against `durable_raw` (same
                // optimistic check as the write path), and always reset to
                // `Cold` so the next call reconciles from the store.
                let durable_raw = match &*state {
                    ChatgptOauthState::Loaded { durable_raw, .. } => durable_raw.clone(),
                    ChatgptOauthState::Cold => String::new(),
                };
                if secret_store.get(&self.config.secret_key)?.as_deref()
                    == Some(durable_raw.as_str())
                {
                    secret_store.delete(&self.config.secret_key)?;
                }
                *state = ChatgptOauthState::Cold;
                Err(ChatgptOauthError::LoginRequired)
            }
            RefreshOutcomeKind::Transient => Err(ChatgptOauthError::RefreshTransient(format!(
                "refresh status {status}: {}",
                truncate_for_log(body)
            ))),
        }
    }
}

/// Outcome of a guarded persist. `Written` carries the exact bytes stored so
/// the caller can record them as the durable fingerprint; `Diverged` means
/// the store no longer held the value we expected to replace (so nothing was
/// written) and carries the value we *did* observe, so the caller can adopt
/// the operator's change without a second read.
enum PersistOutcome {
    Written(String),
    Diverged(Option<String>),
}

/// Write the refreshed login only if the stored JSON still matches
/// `expected_durable`. Return the current contents on a mismatch so the caller can
/// adopt the operator's change.
fn persist_if_unchanged<S: SecretStore + ?Sized>(
    secret_store: &S,
    secret_key: &SecretKey,
    bundle: &ChatgptAuthBundle,
    expected_durable: &str,
) -> Result<PersistOutcome, ChatgptOauthError> {
    let observed = secret_store.get(secret_key)?;
    match &observed {
        // Recheck after the network round trip to avoid overwriting a login changed
        // during refresh. The store has no atomic compare-and-set, so a change
        // between this read and the write can still be lost.
        Some(current) if current == expected_durable => {
            let serialized = serde_json::to_string(bundle).map_err(|_| {
                ChatgptOauthError::BundleMalformed("failed to serialize refreshed bundle".into())
            })?;
            secret_store.put(secret_key, &serialized)?;
            Ok(PersistOutcome::Written(serialized))
        }
        _ => Ok(PersistOutcome::Diverged(observed)),
    }
}

/// Parse and validate a raw secret-store bundle. The caller performs the
/// `get` itself so the raw bytes can double as the reconciliation
/// fingerprint (`durable_raw`).
fn parse_bundle(raw: &str) -> Result<ChatgptAuthBundle, ChatgptOauthError> {
    let bundle: ChatgptAuthBundle = serde_json::from_str(raw).map_err(|err| {
        // serde_json's Display includes the offending input fragment for some
        // failures (e.g. "unknown variant `<value>`"), and the bundle holds
        // tokens — surface only the position so logs cannot leak fragments.
        ChatgptOauthError::BundleMalformed(format!(
            "invalid JSON at line {} column {}",
            err.line(),
            err.column()
        ))
    })?;
    if bundle.tokens.is_none() {
        return Err(ChatgptOauthError::BundleMalformed("missing tokens".into()));
    }
    Ok(bundle)
}

fn truncate_for_log(body: &str) -> String {
    const CAP: usize = 256;
    if body.chars().count() <= CAP {
        body.to_string()
    } else {
        let head: String = body.chars().take(CAP).collect();
        format!("{head}…")
    }
}

#[cfg(test)]
#[path = "openai_chatgpt_auth/tests.rs"]
mod tests;
