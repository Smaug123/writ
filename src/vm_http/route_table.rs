//! Choose a handler for a guest request and determine which checks apply.
//!
//! Resolve the target once. Authentication, the request body limit, version
//! checks, auditing and dispatch all use the resulting [`VmHttpRoute`]. For
//! example, both model APIs serve `/v1/models`. The vendor prefix selects the
//! proxy and therefore also selects the audit table for a rejected token.
//!
//! The route also identifies who records the request and outcome. Most operations
//! have their own audit records. Git clone uses the host's record of issuing a
//! credential. Each [`PlainRoute`] explains why it needs no audit entry.

use crate::agent_run::AgentRunId;
use crate::secret::SecretStore;
use writ_core::byte_size::ByteSize;

use super::agent_runs::{
    parse_agent_run_abandon_target, parse_agent_run_config_target, parse_agent_run_outcome_target,
};
use super::flake_provision::is_flake_provision_target;
use super::git_clone::is_git_clone_target;
use super::git_push::is_git_push_target;
use super::nix_cache::is_nix_cache_target;
use super::nix_cache::record_nix_cache_local_response;
use super::proxy_common::ProxyBackend;
use super::proxy_common::record_proxy_local_response;
use super::{ClaudeBackend, OpenAiBackend};
use super::{
    MAX_VM_HTTP_AGENT_RUN_OUTCOME_BODY_BYTES, MAX_VM_HTTP_BODY_BYTES, VmHttpAuthError,
    VmHttpAuthScheme, VmHttpDispatch, VmHttpRequest, VmHttpResponse, VmHttpServices, VmHttpSession,
    vm_http_auth_error_reason,
};
use crate::audit::{NixCacheAuditDecision, ProxyAuditDecision};

/// Declare the route variants and the list of names used by coverage tests
/// together.
macro_rules! route_enum {
    (
        $(#[$enum_meta:meta])*
        $vis:vis enum $enum_name:ident {
            $( $(#[$variant_meta:meta])* $variant:ident $(($payload:ty))? ),* $(,)?
        }
    ) => {
        $(#[$enum_meta])*
        $vis enum $enum_name {
            $( $(#[$variant_meta])* $variant $(($payload))? ),*
        }

        // Tests use the names to report an uncovered route.
        #[cfg(test)]
        impl $enum_name {
            /// Names of all variants the route tests must exercise.
            pub(super) const ALL_NAMES: &'static [&'static str] = &[$(stringify!($variant)),*];

            /// This route's variant name.
            pub(super) fn name(&self) -> &'static str {
                match self {
                    $( Self::$variant { .. } => stringify!($variant) ),*
                }
            }
        }
    };
}

/// How a guest request is handled, resolved once from its target.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum VmHttpRoute {
    /// The guest-facing service records the request and its outcome.
    Brokered(BrokeredRoute),
    /// The host records the request and the result of issuing a credential.
    HostMinted(HostMintedRoute),
    /// No audit entry is needed for the reason given on each variant.
    Plain(PlainRoute),
}

route_enum! {
    /// A route whose guest-facing service records both the request and the
    /// outcome.
    #[derive(Clone, Debug, Eq, PartialEq)]
    pub(crate) enum BrokeredRoute {
        /// `/anthropic/v1/messages`, `/anthropic/v1/messages/count_tokens`,
        /// `/anthropic/v1/models/*`.
        ClaudeProxy,
        /// `/openai/v1/responses`, `/openai/v1/responses/{id}/cancel` and
        /// `/openai/v1/models/*`.
        OpenAiProxy,
        /// `/v1/nix/cache/*` and `/v1/nix/prewarm/*`. A cache request grants no
        /// authority, so the broker can write both records in one commit.
        NixCache,
        /// `POST /v1/git/push` — stages a bundle for review.
        GitPush,
        /// `POST /v1/nix/flake/provision`.
        FlakeProvision,
        /// `POST /v1/agent-runs/{id}/outcome` finishes the audit entry opened at
        /// launch.
        AgentRunOutcome(AgentRunId),
    }
}

route_enum! {
    /// A route that gets a credential through `server::request_capability`. The
    /// host records the request and outcome there for both HTTP and Unix socket
    /// callers. The HTTP handler must avoid recording the same request a second
    /// time.
    #[derive(Clone, Debug, Eq, PartialEq)]
    pub(crate) enum HostMintedRoute {
        /// `POST /v1/git/clone` uses a short-lived `contents:read` token and
        /// gives the guest a bundle. The audit entry covers issuing the token.
        GitClone,
    }
}

route_enum! {
    /// Routes that need no audit entry. Each variant must say why.
    #[derive(Clone, Debug, Eq, PartialEq)]
    pub(crate) enum PlainRoute {
        /// `GET /v1/session` reports the guest's own session ID and protocol
        /// version.
        Session,
        /// `GET /v1/agent-runs/{id}/config` delivers the prompt and model once
        /// from memory. The run already has an audit entry that the guest
        /// finishes by uploading its outcome.
        AgentRunConfig(AgentRunId),
        /// `POST /v1/agent-runs/{id}/abandon` closes the guest's own session, which
        /// the audit log records. It does nothing if the run already has an outcome.
        AgentRunAbandon(AgentRunId),
        /// No route matched: answered `404`/`405` without touching any service.
        Unmatched,
    }
}

/// Whether the route requires [`writ_vm_git::VM_HTTP_CONTRACT_HEADER`]. Requests
/// from `writ-vm` can declare a protocol version. Other clients, such as Nix, do
/// not know about Writ headers.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum ContractCheck {
    /// Require the guest to declare the broker's version.
    Required,
    /// Skip the version check for the stated reason.
    Exempt(ContractExemption),
}

/// Why the broker can handle a request without checking its version.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum ContractExemption {
    /// A guest must be able to read the broker's version at `GET /v1/session` to
    /// diagnose a mismatch. Readiness probes also use this endpoint.
    Handshake,
    /// Claude Code, Codex and Nix send their own protocol headers.
    ThirdPartyClient,
    /// An unknown target reaches no service. Return the routing error directly.
    NoEffect,
}

impl ContractCheck {
    /// The value that identifies this version policy in the contract fingerprint.
    #[cfg(test)]
    pub(crate) fn label(self) -> &'static str {
        match self {
            Self::Required => "required",
            Self::Exempt(ContractExemption::Handshake) => "exempt:handshake",
            Self::Exempt(ContractExemption::ThirdPartyClient) => "exempt:third-party",
            Self::Exempt(ContractExemption::NoEffect) => "exempt:no-effect",
        }
    }
}

impl VmHttpRoute {
    /// The handler's variant name for the contract fingerprint, excluding
    /// request-specific values such as run IDs.
    #[cfg(test)]
    pub(crate) fn identity(&self) -> &'static str {
        match self {
            Self::Brokered(route) => route.name(),
            Self::HostMinted(route) => route.name(),
            Self::Plain(route) => route.name(),
        }
    }

    /// Choose a route from the target. Handlers check the method because their
    /// refusal codes differ. For example, a write to the Nix cache gets 405,
    /// while a non-POST to the push endpoint gets 404.
    pub(crate) fn resolve(request: &VmHttpRequest) -> Self {
        let target = request.target.as_str();
        // Order mirrors the dispatcher's original if-chain. The prefixes are
        // disjoint, but preserving the order keeps that an observation rather
        // than a dependency.
        if is_nix_cache_target(target) {
            return Self::Brokered(BrokeredRoute::NixCache);
        }
        if ClaudeBackend::is_proxy_target(target) {
            return Self::Brokered(BrokeredRoute::ClaudeProxy);
        }
        if OpenAiBackend::is_proxy_target(target) {
            return Self::Brokered(BrokeredRoute::OpenAiProxy);
        }
        if is_git_clone_target(target) {
            return Self::HostMinted(HostMintedRoute::GitClone);
        }
        if is_git_push_target(target) {
            return Self::Brokered(BrokeredRoute::GitPush);
        }
        if is_flake_provision_target(target) {
            return Self::Brokered(BrokeredRoute::FlakeProvision);
        }
        if let Some(run_id) = parse_agent_run_config_target(target) {
            return Self::Plain(PlainRoute::AgentRunConfig(run_id));
        }
        if let Some(run_id) = parse_agent_run_outcome_target(target) {
            return Self::Brokered(BrokeredRoute::AgentRunOutcome(run_id));
        }
        if let Some(run_id) = parse_agent_run_abandon_target(target) {
            return Self::Plain(PlainRoute::AgentRunAbandon(run_id));
        }
        if target == SESSION_PATH {
            return Self::Plain(PlainRoute::Session);
        }
        Self::Plain(PlainRoute::Unmatched)
    }

    /// Whether the guest must declare its version, or why an exemption applies.
    pub(crate) fn contract_check(&self) -> ContractCheck {
        use ContractExemption::{Handshake, NoEffect, ThirdPartyClient};
        match self {
            Self::Brokered(
                BrokeredRoute::GitPush
                | BrokeredRoute::FlakeProvision
                | BrokeredRoute::AgentRunOutcome(_),
            )
            | Self::HostMinted(HostMintedRoute::GitClone)
            | Self::Plain(PlainRoute::AgentRunConfig(_) | PlainRoute::AgentRunAbandon(_)) => {
                ContractCheck::Required
            }
            Self::Brokered(BrokeredRoute::ClaudeProxy) => ContractCheck::Exempt(ThirdPartyClient),
            Self::Brokered(BrokeredRoute::OpenAiProxy) => ContractCheck::Exempt(ThirdPartyClient),
            Self::Brokered(BrokeredRoute::NixCache) => ContractCheck::Exempt(ThirdPartyClient),
            Self::Plain(PlainRoute::Session) => ContractCheck::Exempt(Handshake),
            Self::Plain(PlainRoute::Unmatched) => ContractCheck::Exempt(NoEffect),
        }
    }

    /// Nix authenticates with HTTP Basic. Other clients send the session bearer
    /// token.
    pub(super) fn auth_scheme(&self) -> VmHttpAuthScheme {
        match self {
            Self::Brokered(BrokeredRoute::NixCache) => VmHttpAuthScheme::Basic,
            _ => VmHttpAuthScheme::Bearer,
        }
    }

    /// Maximum bytes to read from the request. Return `None` when the route needs
    /// no body or the service is disabled.
    pub(super) fn body_limit<S: SecretStore + Send + Sync + 'static>(
        &self,
        request: &VmHttpRequest,
        services: &VmHttpServices<S>,
    ) -> Option<ByteSize> {
        match self {
            // The cache serves reads; it never reads a request body.
            Self::Brokered(BrokeredRoute::NixCache) => None,
            Self::Brokered(BrokeredRoute::ClaudeProxy) => services
                .claude_proxy
                .as_ref()
                .map(|service| ByteSize::of(service.config.max_request_bytes())),
            Self::Brokered(BrokeredRoute::OpenAiProxy) => services
                .openai_proxy
                .as_ref()
                .map(|service| ByteSize::of(service.config.max_request_bytes())),
            Self::Brokered(BrokeredRoute::GitPush) => (request.method == "POST")
                .then(|| {
                    services
                        .git_push
                        .as_ref()
                        .map(|service| service.body_limits().max_body_bytes())
                })
                .flatten(),
            Self::Brokered(BrokeredRoute::FlakeProvision) => (request.method == "POST"
                && services.flake_provision.is_some())
            .then_some(MAX_VM_HTTP_BODY_BYTES),
            Self::Brokered(BrokeredRoute::AgentRunOutcome(_)) => (request.method == "POST"
                && services.agent_runs.is_some())
            .then_some(MAX_VM_HTTP_AGENT_RUN_OUTCOME_BODY_BYTES),
            Self::HostMinted(HostMintedRoute::GitClone) => (request.method == "POST"
                && services.git_clone.is_some())
            .then_some(MAX_VM_HTTP_BODY_BYTES),
            Self::Plain(PlainRoute::AgentRunAbandon(_)) => (request.method == "POST"
                && services.agent_runs.is_some())
            .then_some(MAX_VM_HTTP_BODY_BYTES),
            // Neither reads a body.
            Self::Plain(PlainRoute::Session | PlainRoute::AgentRunConfig(_)) => None,
            // Nothing to read a body for. An unknown target is answered without
            // reading the body it declares: buffering a request nobody will
            // serve — a stale guest's model call, say — would be pure waste.
            Self::Plain(PlainRoute::Unmatched) => None,
        }
    }
}

impl VmHttpRoute {
    /// Record an authentication refusal in the route's audit table when it
    /// supports denials. Return the response directly for other routes, including
    /// every [`PlainRoute`].
    pub(super) fn record_auth_denial<S: SecretStore + Send + Sync + 'static>(
        &self,
        services: &VmHttpServices<S>,
        session: &VmHttpSession,
        request: &VmHttpRequest,
        err: VmHttpAuthError,
        response: VmHttpResponse,
    ) -> VmHttpDispatch {
        let reason = || vm_http_auth_error_reason(err).to_string();
        match self {
            Self::Brokered(BrokeredRoute::NixCache) => record_nix_cache_local_response(
                services.nix_cache.as_ref(),
                session,
                request,
                NixCacheAuditDecision::Deny { reason: reason() },
                response,
                None,
            )
            .into(),
            Self::Brokered(BrokeredRoute::ClaudeProxy) => {
                match (
                    ClaudeBackend::classify_proxy_target(&request.target),
                    services.claude_proxy.as_ref(),
                ) {
                    (Some(route), Some(service)) => {
                        record_proxy_local_response::<ClaudeBackend, _>(
                            service,
                            session,
                            request,
                            route,
                            ProxyAuditDecision::Deny { reason: reason() },
                            response,
                            None,
                        )
                        .into()
                    }
                    // The proxy is not configured (or, defensively, the target
                    // no longer classifies): there is no table to record into.
                    _ => response.into(),
                }
            }
            Self::Brokered(BrokeredRoute::OpenAiProxy) => {
                match (
                    OpenAiBackend::classify_proxy_target(&request.target),
                    services.openai_proxy.as_ref(),
                ) {
                    (Some(route), Some(service)) => {
                        record_proxy_local_response::<OpenAiBackend, _>(
                            service,
                            session,
                            request,
                            route,
                            ProxyAuditDecision::Deny { reason: reason() },
                            response,
                            None,
                        )
                        .into()
                    }
                    _ => response.into(),
                }
            }
            // Git-push, flake provisioning, and agent-run outcomes have no
            // denial variant in their outcome tables — an unauthenticated
            // request never reached the effect, and their rows describe effects,
            // not attempts to authenticate.
            Self::Brokered(
                BrokeredRoute::GitPush
                | BrokeredRoute::FlakeProvision
                | BrokeredRoute::AgentRunOutcome(_),
            ) => response.into(),
            // The mint's `mint_denied` row records a *policy* denial, which is a
            // decision about an authenticated request. An unauthenticated one
            // never reaches the mint, so it has no request row to pair against —
            // recording it here would mean inventing one, and `mint_denied`
            // would stop meaning "policy said no".
            Self::HostMinted(HostMintedRoute::GitClone) => response.into(),
            Self::Plain(_) => response.into(),
        }
    }
}

/// The `GET /v1/session` path, matched by [`VmHttpRoute::resolve`] and served by
/// the session endpoint.
pub(super) const SESSION_PATH: &str = "/v1/session";

#[cfg(test)]
pub(crate) mod tests {
    use std::collections::BTreeSet;
    use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};

    use proptest::prelude::*;

    use super::*;

    fn request(method: &str, target: &str) -> VmHttpRequest {
        VmHttpRequest::new(
            method,
            target,
            None,
            SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 12345)),
        )
    }

    /// The route each documented endpoint must reach. A wrong route can change
    /// the authentication scheme, body limit and audit policy together.
    pub(crate) const ENDPOINT_MAP: &[(&str, &str, &str)] = &[
        ("GET", "/v1/session", "Session"),
        ("GET", "/v1/nix/cache/nix-cache-info", "NixCache"),
        ("GET", "/v1/nix/cache/abc.narinfo", "NixCache"),
        ("GET", "/v1/nix/prewarm/nix-cache-info", "NixCache"),
        ("POST", "/anthropic/v1/messages", "ClaudeProxy"),
        ("POST", "/anthropic/v1/messages/count_tokens", "ClaudeProxy"),
        ("GET", "/anthropic/v1/models", "ClaudeProxy"),
        ("GET", "/anthropic/v1/models/claude-opus-4-1", "ClaudeProxy"),
        ("POST", "/openai/v1/responses", "OpenAiProxy"),
        (
            "POST",
            "/openai/v1/responses/resp_123/cancel",
            "OpenAiProxy",
        ),
        ("GET", "/openai/v1/models", "OpenAiProxy"),
        ("GET", "/openai/v1/models/gpt-5", "OpenAiProxy"),
        ("POST", "/v1/git/clone", "GitClone"),
        ("POST", "/v1/git/push", "GitPush"),
        ("POST", "/v1/nix/flake/provision", "FlakeProvision"),
        (
            "GET",
            "/v1/agent-runs/00000000-0000-0000-0000-000000000001/config",
            "AgentRunConfig",
        ),
        (
            "POST",
            "/v1/agent-runs/00000000-0000-0000-0000-000000000001/outcome",
            "AgentRunOutcome",
        ),
        (
            "POST",
            "/v1/agent-runs/00000000-0000-0000-0000-000000000001/abandon",
            "AgentRunAbandon",
        ),
    ];

    #[test]
    fn every_documented_endpoint_resolves_to_its_route() {
        for (method, target, expected) in ENDPOINT_MAP {
            let route = VmHttpRoute::resolve(&request(method, target));
            assert_eq!(
                &route.identity(),
                expected,
                "{method} {target} resolved to {route:?}"
            );
        }
    }

    /// The endpoint map must exercise *every* route, audited and plain alike.
    /// Because `ALL_NAMES` is generated from the enum definition, a new route
    /// fails here until it is documented above — and, for an audited one, until
    /// the audit-pair drive test in `vm_http::tests` covers it too.
    #[test]
    fn the_endpoint_map_covers_every_route() {
        let documented: BTreeSet<&str> = ENDPOINT_MAP.iter().map(|(_, _, name)| *name).collect();
        let mut expected: BTreeSet<&str> = BrokeredRoute::ALL_NAMES.iter().copied().collect();
        expected.extend(HostMintedRoute::ALL_NAMES.iter().copied());
        expected.extend(PlainRoute::ALL_NAMES.iter().copied());
        // `Unmatched` is the fallthrough, covered by its own test below rather
        // than by a documented endpoint.
        expected.remove("Unmatched");

        assert_eq!(
            documented, expected,
            "the endpoint map and the route table have drifted",
        );
    }

    /// Each vendor's models routes reach *its own* backend. Before the
    /// namespaces this was impossible: `/v1/models` is a real endpoint of both
    /// APIs, so the backend classified first (Claude) swallowed the other's —
    /// answering `404` from the wrong proxy and recording the attempt against
    /// the wrong vendor's audit table.
    #[test]
    fn each_vendors_models_routes_reach_its_own_backend() {
        for target in [
            "/anthropic/v1/models",
            "/anthropic/v1/models/claude-opus-4-1",
        ] {
            assert_eq!(
                VmHttpRoute::resolve(&request("GET", target)),
                VmHttpRoute::Brokered(BrokeredRoute::ClaudeProxy),
                "{target}",
            );
        }
        for target in ["/openai/v1/models", "/openai/v1/models/gpt-5"] {
            assert_eq!(
                VmHttpRoute::resolve(&request("GET", target)),
                VmHttpRoute::Brokered(BrokeredRoute::OpenAiProxy),
                "{target}",
            );
        }
    }

    /// Model paths without a vendor prefix must behave like other unknown
    /// targets. Guests too old to use vendor prefixes lack a contract declaration
    /// and cannot start an agent.
    #[test]
    fn the_pre_split_proxy_paths_are_all_retired() {
        for target in [
            "/v1/messages",
            "/v1/messages/count_tokens",
            "/v1/responses",
            "/v1/responses/resp_123/cancel",
            "/v1/models",
            "/v1/models/gpt-5",
            // Query strings must not smuggle a legacy path past the check.
            "/v1/models?limit=1",
        ] {
            assert_eq!(
                VmHttpRoute::resolve(&request("GET", target)),
                VmHttpRoute::Plain(PlainRoute::Unmatched),
                "{target}",
            );
        }
    }

    /// After the split, `/v1/*` belongs solely to writ's own API. Nothing there
    /// may resolve to a vendor proxy — the collision that started this was two
    /// vendor APIs sharing one namespace, and writ's own API shares it too.
    #[test]
    fn writs_own_v1_api_is_never_a_proxy_route() {
        for target in [
            "/v1/session",
            "/v1/git/clone",
            "/v1/git/push",
            "/v1/nix/cache/nix-cache-info",
            "/v1/nix/flake/provision",
            "/v1/agent-runs/00000000-0000-0000-0000-000000000001/config",
            "/v1/agent-runs/00000000-0000-0000-0000-000000000001/outcome",
        ] {
            let route = VmHttpRoute::resolve(&request("GET", target));
            assert!(
                !matches!(
                    route,
                    VmHttpRoute::Brokered(BrokeredRoute::ClaudeProxy | BrokeredRoute::OpenAiProxy)
                ),
                "{target} resolved to a model proxy: {route:?}",
            );
        }
    }

    /// **What the guest declares on, and what the broker demands, must agree.**
    ///
    /// Not an equality — `GET /v1/session` is writ-vm-originated and exempt,
    /// because gating the endpoint a guest reads the broker's version out of
    /// makes a skew undiagnosable. Two implications instead, and each catches a
    /// different way this can go wrong.
    #[test]
    fn the_header_is_demanded_of_exactly_the_routes_the_guest_declares_on() {
        // (1) Nothing `writ-vm` originates may be exempted for a reason that
        // belongs to somebody else's client. `Handshake` is the one exemption a
        // route of ours may claim, and it is named, not inferred.
        let mut originated: BTreeSet<&str> = BTreeSet::new();
        for (method, target) in writ_vm_git::WRIT_VM_ORIGINATED_TARGETS {
            let route = VmHttpRoute::resolve(&request(method, target));
            assert!(
                matches!(
                    route.contract_check(),
                    ContractCheck::Required | ContractCheck::Exempt(ContractExemption::Handshake)
                ),
                "`{method} {target}` is originated by writ-vm but is {:?}: a route of ours may \
                 only be exempt as the handshake",
                route.contract_check(),
            );
            originated.insert(route.identity());
        }

        // (2) The broker may not demand a declaration on a route the guest never
        // declares on — that would refuse legitimate traffic, in the VM, where
        // it is least diagnosable.
        for (method, target, _) in ENDPOINT_MAP {
            let route = VmHttpRoute::resolve(&request(method, target));
            if route.contract_check() == ContractCheck::Required {
                assert!(
                    originated.contains(route.identity()),
                    "`{method} {target}` demands the contract header, but `{}` is not in \
                     WRIT_VM_ORIGINATED_TARGETS — no guest sends one there",
                    route.identity(),
                );
            }
        }
    }

    /// A guest without a compatible version declaration must stop before it runs
    /// an agent. Workspace setup requests a clone first, and agent startup
    /// requests the run configuration first. Both routes must require the version
    /// even if third-party model clients cannot send it.
    #[test]
    fn a_guest_cannot_launch_an_agent_without_declaring_its_contract() {
        for (method, target) in [
            ("POST", writ_vm_git::VM_GIT_CLONE_PATH),
            (
                "GET",
                "/v1/agent-runs/00000000-0000-0000-0000-000000000001/config",
            ),
        ] {
            let route = VmHttpRoute::resolve(&request(method, target));
            assert_eq!(
                route.contract_check(),
                ContractCheck::Required,
                "`{method} {target}` gates every agent launch: a guest that reaches an agent \
                 process without declaring its contract version can request a retired \
                 model-proxy path, which is now an ordinary 404",
            );
        }
    }

    /// Path segments the two vendor APIs and writ's own API are built from, so
    /// the generator searches the space where a collision would actually live
    /// rather than random noise.
    fn target_strategy() -> impl Strategy<Value = String> {
        let segment = prop::sample::select(vec![
            "v1",
            "anthropic",
            "openai",
            "messages",
            "count_tokens",
            "responses",
            "models",
            "cancel",
            "session",
            "git",
            "clone",
            "push",
            "nix",
            "cache",
            "flake",
            "provision",
            "agent-runs",
            "gpt-5",
            "claude-opus-4-1",
            "resp_123",
        ]);
        prop::collection::vec(segment, 1..5).prop_map(|segments| format!("/{}", segments.join("/")))
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(512))]

        /// A target must belong to at most one proxy. Both providers expose
        /// `/v1/models`. Without distinct prefixes, the first matching handler
        /// could answer for the wrong provider and record the request in the
        /// wrong audit table.
        #[test]
        fn no_target_is_claimed_by_both_proxy_backends(target in target_strategy()) {
            let claude = ClaudeBackend::classify_proxy_target(&target).is_some();
            let openai = OpenAiBackend::classify_proxy_target(&target).is_some();
            prop_assert!(
                !(claude && openai),
                "`{target}` is claimed by both proxy backends: whichever is classified first \
                 shadows the other, and the loser's requests are answered and audited by the \
                 wrong vendor's proxy",
            );
        }
    }

    /// Build the URL as the guest SDK does by adding each API path to its
    /// configured base URL. The host must route it to the matching provider.
    #[test]
    fn the_guests_configured_base_urls_route_to_their_own_vendor() {
        const BROKER: &str = "http://192.168.252.1:49152/";

        // Claude Code appends `/v1/...` to ANTHROPIC_BASE_URL.
        let anthropic = writ_vm_git::anthropic_proxy_base_url(BROKER);
        for suffix in ["/v1/messages", "/v1/messages/count_tokens", "/v1/models"] {
            let target = path_of(&format!("{anthropic}{suffix}"));
            assert_eq!(
                VmHttpRoute::resolve(&request("POST", &target)),
                VmHttpRoute::Brokered(BrokeredRoute::ClaudeProxy),
                "{target}",
            );
        }

        // codex's base_url already carries `/v1`; it appends bare names.
        let openai = writ_vm_git::openai_proxy_base_url(BROKER);
        for suffix in ["/responses", "/models"] {
            let target = path_of(&format!("{openai}{suffix}"));
            assert_eq!(
                VmHttpRoute::resolve(&request("POST", &target)),
                VmHttpRoute::Brokered(BrokeredRoute::OpenAiProxy),
                "{target}",
            );
        }
    }

    /// The path a guest actually puts on the wire for an absolute URL.
    fn path_of(url: &str) -> String {
        reqwest::Url::parse(url)
            .expect("the guest's base URL joins to a valid URL")
            .path()
            .to_string()
    }

    #[test]
    fn an_unknown_target_is_unmatched() {
        assert_eq!(
            VmHttpRoute::resolve(&request("GET", "/v1/not-a-route")),
            VmHttpRoute::Plain(PlainRoute::Unmatched),
        );
        // A near-miss on an audited prefix must not be absorbed by it.
        assert_eq!(
            VmHttpRoute::resolve(&request("POST", "/v1/git/pushed")),
            VmHttpRoute::Plain(PlainRoute::Unmatched),
        );
    }

    /// Resolution is a pure function of the target, so the classification cannot
    /// differ between the auth, body-limit, and dispatch stages of one request.
    #[test]
    fn resolution_does_not_depend_on_the_method() {
        for (_, target, _) in ENDPOINT_MAP {
            let get = VmHttpRoute::resolve(&request("GET", target));
            for method in ["POST", "PUT", "DELETE", "HEAD"] {
                assert_eq!(
                    VmHttpRoute::resolve(&request(method, target)),
                    get,
                    "{method} {target}",
                );
            }
        }
    }

    /// Only the nix cache speaks Basic; everything else takes the session bearer
    /// token. Pinned because the scheme now comes from the resolved route rather
    /// than a separate target test.
    #[test]
    fn only_the_nix_cache_uses_basic_auth() {
        for (method, target, _) in ENDPOINT_MAP {
            let route = VmHttpRoute::resolve(&request(method, target));
            let expected = if matches!(route, VmHttpRoute::Brokered(BrokeredRoute::NixCache)) {
                VmHttpAuthScheme::Basic
            } else {
                VmHttpAuthScheme::Bearer
            };
            assert_eq!(route.auth_scheme(), expected, "{target}");
        }
    }
}
