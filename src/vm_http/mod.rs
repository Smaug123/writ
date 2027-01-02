//! Serve one guest VM's requests to the broker over HTTP.
//!
//! The broker checks the source subnet and session token before handling a
//! request. Guests can use operations such as Git clone and Nix cache downloads.
//! The host controls the session over a separate Unix socket.
//!
//! Generate a token with [`VmHttpBearerToken::generate`], then call
//! [`prepare_vm_http_session_with_agent_runs`] to reserve a port. Install the packet
//! filter rules and configure the guest with the matching port and token before
//! calling [`PreparedVmHttpSession::spawn`].

mod agent_runs;
mod broker_effect;
mod claude_proxy;
mod flake_provision;
mod git_clone;
mod git_push;
mod nix_cache;
mod openai_proxy;
mod proxy_common;
pub(crate) mod route_table;

pub use agent_runs::VmHttpAgentRunService;
use agent_runs::{
    route_agent_run_abandon_request, route_agent_run_config_request,
    route_agent_run_outcome_request,
};
use broker_effect::broker_effect;
use claude_proxy::VmHttpClaudeProxyService;
pub use claude_proxy::{
    DEFAULT_CLAUDE_ANTHROPIC_VERSION, VmHttpClaudeProxyAuthKind, VmHttpClaudeProxyConfig,
    VmHttpClaudeProxyConfigError,
};
use flake_provision::route_flake_provision_request;
pub use flake_provision::{VmHttpFlakeProvisionConfig, VmHttpFlakeProvisionService};
use git_clone::route_git_clone_request;
pub use git_clone::{VmHttpGitCloneConfig, VmHttpGitCloneService};
pub use git_push::VmHttpGitPushService;
use git_push::route_git_push_request;
use nix_cache::route_nix_cache_request;
#[cfg(test)]
use nix_cache::route_nix_cache_request_without_upstream;
pub use nix_cache::{
    VM_NIX_BASIC_LOGIN, VM_NIX_CACHE_PATH_PREFIX, VM_NIX_PREWARM_PATH_PREFIX, VmHttpNixCacheConfig,
    VmHttpNixCacheConfigError, VmHttpNixCacheService,
};
use openai_proxy::VmHttpOpenAiProxyService;
pub use openai_proxy::{
    VmHttpOpenAiProxyAuthKind, VmHttpOpenAiProxyConfig, VmHttpOpenAiProxyConfigError,
};
use proxy_common::{ClaudeBackend, OpenAiBackend, ProxyEffect, ProxyStream};
use route_table::{BrokeredRoute, ContractCheck, HostMintedRoute, PlainRoute, VmHttpRoute};
use writ_core::byte_size::ByteSize;

use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use bytes::Bytes;
use http_body_util::{BodyExt, Empty, Full, Limited, combinators::UnsyncBoxBody};
use hyper::body::{Body as HyperBody, Incoming};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::{TokioIo, TokioTimer};
use serde::Serialize;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use tokio::task::JoinSet;
use tracing::Instrument;

use crate::bearer::is_bearer_token_byte;
use crate::core::{BrokerPort, BrokerPortRange, Ipv4Cidr, SessionId, Sha256Hex};
use crate::secret::SecretStore;
use crate::server::BrokerState;
use crate::vm_git::{
    GuestContract, VM_HTTP_API_NAME, VM_HTTP_BROKER_HEADER, VM_HTTP_CONTRACT_HEADER,
    VM_HTTP_CONTRACT_VERSION, VmGitPushBodyLimits,
};

const MAX_VM_HTTP_BODY_BYTES: ByteSize = ByteSize::kib(64);
const MAX_VM_HTTP_AGENT_RUN_OUTCOME_BODY_BYTES: ByteSize = ByteSize::mib(4);
const VM_HTTP_READ_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);
const EPHEMERAL_BIND_ATTEMPTS: usize = 32;
const MAX_VM_HTTP_CONNECTIONS: usize = 256;

/// Which session owns the endpoint, which source addresses may use it and how the
/// guest authenticates.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VmHttpSession {
    session_id: SessionId,
    source_ipv4: Ipv4Cidr,
    token_hash: VmHttpTokenHash,
}

/// The secret that one guest sends with every request. `Debug` redacts it.
#[derive(Clone, Eq, PartialEq)]
pub struct VmHttpBearerToken(String);

/// The SHA-256 hash of a guest's token. The broker only ever has to check a token,
/// so this is all it keeps. Generated tokens have 244 random bits, so nobody can
/// find one from its hash by guessing.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VmHttpTokenHash(Sha256Hex);

/// A TCP listener holding the broker port open before the server starts accepting
/// requests.
#[derive(Debug)]
pub struct BoundVmHttpListener {
    listener: TcpListener,
    broker_port: BrokerPort,
}

/// The request details used to choose a route and authenticate a guest before
/// reading the body.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VmHttpRequest {
    method: String,
    target: String,
    authorization: Option<String>,
    content_length: Option<usize>,
    /// The contract version declared in the headers, if any.
    contract: GuestContract,
    headers: Vec<VmHttpHeader>,
    peer_addr: SocketAddr,
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct VmHttpHeader {
    name: String,
    value: String,
}

/// Where the broker listens and which Git, Nix and model services it offers to a
/// guest.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VmHttpRuntimeConfig {
    bind_addr: Ipv4Addr,
    broker_port_range: BrokerPortRange,
    git_clone: VmHttpGitCloneConfig,
    nix_cache: VmHttpNixCacheConfig,
    claude_proxy: Option<VmHttpClaudeProxyConfig>,
    openai_proxy: Option<VmHttpOpenAiProxyConfig>,
    git_push_staging_root: PathBuf,
    git_push_body_limits: VmGitPushBodyLimits,
    /// Provisioning needs a retained mirror from which to check out the flake.
    flake_provision: Option<VmHttpFlakeProvisionConfig>,
    /// The cache service sees only a list of directories. Keep the role of this
    /// directory here so the daemon knows when to advertise the local-only
    /// `/v1/nix/prewarm` route to the guest.
    nix_prewarm_cache_dir: Option<PathBuf>,
}

/// A bound listener and its services. No request is handled until
/// [`Self::spawn`].
pub struct PreparedVmHttpSession<S: SecretStore + Send + Sync + 'static> {
    listener: BoundVmHttpListener,
    session: VmHttpSession,
    git_clone: VmHttpGitCloneService<S>,
    nix_cache: VmHttpNixCacheService<S>,
    proxies: VmHttpProxies<S>,
    agent_runs: Option<VmHttpAgentRunService<S>>,
    git_push: Option<VmHttpGitPushService<S>>,
    flake_provision: Option<VmHttpFlakeProvisionService<S>>,
}

/// The model services enabled for this session.
pub(in crate::vm_http) struct VmHttpProxies<S: SecretStore + Send + Sync + 'static> {
    pub(in crate::vm_http) claude: Option<VmHttpClaudeProxyService<S>>,
    pub(in crate::vm_http) openai: Option<VmHttpOpenAiProxyService<S>>,
}

impl<S: SecretStore + Send + Sync + 'static> Clone for VmHttpProxies<S> {
    fn clone(&self) -> Self {
        Self {
            claude: self.claude.clone(),
            openai: self.openai.clone(),
        }
    }
}

struct VmHttpServices<S: SecretStore + Send + Sync + 'static> {
    git_clone: Option<VmHttpGitCloneService<S>>,
    nix_cache: Option<VmHttpNixCacheService<S>>,
    claude_proxy: Option<VmHttpClaudeProxyService<S>>,
    openai_proxy: Option<VmHttpOpenAiProxyService<S>>,
    agent_runs: Option<VmHttpAgentRunService<S>>,
    git_push: Option<VmHttpGitPushService<S>>,
    flake_provision: Option<VmHttpFlakeProvisionService<S>>,
}

/// Owns the server task. Call [`Self::shutdown`] to wait for it to exit and
/// observe errors. Dropping the handle aborts the task.
pub struct RunningVmHttpSession {
    broker_port: BrokerPort,
    shutdown: watch::Sender<bool>,
    task: Option<tokio::task::JoinHandle<std::io::Result<()>>>,
}

/// Evidence that the broker has started on a particular port.
///
/// A locked guest tries to reach the broker as soon as it is released. Obtain
/// this value from [`RunningVmHttpSession::listening`] so the launcher can check
/// the port against the guest's start plan before release.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct BrokerListening {
    broker_port: BrokerPort,
}

impl BrokerListening {
    /// Let a test exercise the locked guest's startup without running a server.
    #[cfg(test)]
    pub(crate) fn claimed_for_test(broker_port: BrokerPort) -> Self {
        Self { broker_port }
    }

    /// The port to compare with the one advertised to the guest.
    pub fn broker_port(&self) -> BrokerPort {
        self.broker_port
    }
}

/// Whether the request passed the session's source and credential checks.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum VmHttpAuthorization {
    Allow,
    Deny(VmHttpAuthError),
}

/// Why the request failed authentication.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum VmHttpAuthError {
    MissingCredentials,
    WrongCredentials,
    SourceOutsideSessionSubnet,
}

/// Why a supplied session token cannot be used.
#[derive(Debug, thiserror::Error, Eq, PartialEq)]
pub enum VmHttpConfigError {
    #[error("VM HTTP bearer token must not be empty")]
    EmptyBearerToken,
    #[error("VM HTTP bearer token must contain only unreserved ASCII token characters")]
    InvalidBearerToken,
}

/// Why the broker could not reserve a listener.
#[derive(Debug, thiserror::Error)]
pub enum VmHttpBindError {
    #[error("cannot bind VM HTTP listener: {0}")]
    Io(#[from] std::io::Error),
    #[error("could not bind a VM HTTP port in allowed range {min}-{max} after {attempts} attempts")]
    NoAllowedPort { attempts: usize, min: u16, max: u16 },
}

/// Why the broker could not prepare the listener or its HTTP clients.
#[derive(Debug, thiserror::Error)]
pub enum VmHttpRuntimeError {
    #[error(transparent)]
    Bind(#[from] VmHttpBindError),
    #[error("cannot construct Claude proxy HTTP client: {0}")]
    ClaudeProxyClient(reqwest::Error),
    #[error("cannot construct OpenAI proxy HTTP client: {0}")]
    OpenAiProxyClient(reqwest::Error),
}

/// An error reported while waiting for the broker task to finish.
#[derive(Debug, thiserror::Error)]
pub enum VmHttpRuntimeShutdownError {
    #[error("VM HTTP task join failed: {0}")]
    Join(#[from] tokio::task::JoinError),
    #[error("VM HTTP server failed: {0}")]
    Server(#[from] std::io::Error),
}

#[derive(Debug, thiserror::Error, Eq, PartialEq)]
enum VmHttpParseError {
    #[error("duplicate Authorization header")]
    DuplicateAuthorization,
    #[error("duplicate Content-Length header")]
    DuplicateContentLength,
    #[error("invalid Content-Length header")]
    InvalidContentLength,
}

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub(super) enum VmHttpStatus {
    Ok,
    BadRequest,
    Unauthorized,
    Forbidden,
    NotFound,
    MethodNotAllowed,
    /// The body didn't arrive in full. The guest can try again.
    RequestTimeout,
    Conflict,
    Gone,
    UpgradeRequired,
    UnprocessableContent,
    BadGateway,
    InternalServerError,
    Upstream(u16),
}

#[derive(Debug, Eq, PartialEq)]
struct VmHttpResponse {
    status: VmHttpStatus,
    content_type: &'static str,
    body: Vec<u8>,
    content_length: Option<u64>,
    www_authenticate: Option<&'static str>,
    headers: Vec<VmHttpResponseHeader>,
}

#[derive(Debug, Eq, PartialEq)]
struct VmHttpResponseHeader {
    name: &'static str,
    value: String,
}

#[derive(Serialize)]
struct SessionResponse {
    session_id: SessionId,
    api: &'static str,
    version: u32,
}

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
enum VmHttpAuthScheme {
    Bearer,
    Basic,
}

enum VmHttpDispatch {
    Buffered(VmHttpResponse),
    ClaudeProxyStream(ProxyStream<ClaudeBackend>),
    OpenAiProxyStream(ProxyStream<OpenAiBackend>),
}

impl VmHttpSession {
    /// Associate a session with its guest's subnet and the hash of its token.
    pub fn new(session_id: SessionId, source_ipv4: Ipv4Cidr, token_hash: VmHttpTokenHash) -> Self {
        Self {
            session_id,
            source_ipv4,
            token_hash,
        }
    }

    /// Session to which the broker attributes requests.
    pub fn session_id(&self) -> SessionId {
        self.session_id
    }

    /// IPv4 subnet from which requests may arrive.
    pub fn source_ipv4(&self) -> Ipv4Cidr {
        self.source_ipv4
    }
}

impl VmHttpTokenHash {
    fn of(token: &str) -> Self {
        Self(crate::agent_run::sha256_hex(token.as_bytes()))
    }

    /// Whether `token` is the one that was hashed.
    fn matches(&self, token: &str) -> bool {
        use subtle::ConstantTimeEq as _;
        let presented = Self::of(token);
        let (expected, presented) = (self.0.as_str(), presented.0.as_str());
        expected.as_bytes().ct_eq(presented.as_bytes()).into()
    }
}

impl VmHttpBearerToken {
    /// Create a fresh random token for one guest session.
    pub fn generate() -> Self {
        Self(format!(
            "writ-vm-{}{}",
            uuid::Uuid::new_v4().simple(),
            uuid::Uuid::new_v4().simple()
        ))
    }

    /// Check a supplied token. It must contain at least one character and use
    /// only ASCII letters, digits, `-`, `.`, `_` and `~`.
    pub fn new(raw: impl Into<String>) -> Result<Self, VmHttpConfigError> {
        let raw = raw.into();
        if raw.is_empty() {
            return Err(VmHttpConfigError::EmptyBearerToken);
        }
        if !raw.bytes().all(is_bearer_token_byte) {
            return Err(VmHttpConfigError::InvalidBearerToken);
        }
        Ok(Self(raw))
    }

    /// The unredacted token, without the `Bearer ` prefix.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// What the broker needs to recognise this token.
    pub fn hash(&self) -> VmHttpTokenHash {
        VmHttpTokenHash::of(&self.0)
    }
}

impl std::fmt::Debug for VmHttpBearerToken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("VmHttpBearerToken(<redacted>)")
    }
}

impl BoundVmHttpListener {
    /// The reserved port to include in the packet filter rules.
    pub fn broker_port(&self) -> BrokerPort {
        self.broker_port
    }

    /// The listener's local address and port as reported by the OS.
    pub fn local_addr(&self) -> std::io::Result<SocketAddr> {
        self.listener.local_addr()
    }

    /// Take ownership of the bound TCP socket.
    pub fn into_listener(self) -> TcpListener {
        self.listener
    }
}

impl VmHttpRequest {
    /// Assemble a request without a body length or contract declaration. Pass the
    /// full `Authorization` header value, including the scheme, and the address
    /// of the connecting peer.
    pub fn new(
        method: impl Into<String>,
        target: impl Into<String>,
        authorization: Option<String>,
        peer_addr: SocketAddr,
    ) -> Self {
        Self {
            method: method.into(),
            target: target.into(),
            authorization,
            content_length: None,
            // A request assembled in memory declares nothing. The production
            // path parses a declaration out of the wire in `from_hyper_parts`;
            // a test that needs one says so with `declaring`.
            contract: GuestContract::Absent,
            headers: Vec::new(),
            peer_addr,
        }
    }

    /// The remote end of the TCP connection.
    pub fn peer_addr(&self) -> SocketAddr {
        self.peer_addr
    }
}

impl<S: SecretStore + Send + Sync + 'static> VmHttpServices<S> {
    /// No service routed: the accept loop alone, for tests of the transport.
    #[cfg(test)]
    fn none() -> Self {
        Self {
            git_clone: None,
            nix_cache: None,
            claude_proxy: None,
            openai_proxy: None,
            agent_runs: None,
            git_push: None,
            flake_provision: None,
        }
    }

    fn with_git(
        git_clone: VmHttpGitCloneService<S>,
        nix_cache: VmHttpNixCacheService<S>,
        proxies: VmHttpProxies<S>,
        agent_runs: Option<VmHttpAgentRunService<S>>,
        git_push: Option<VmHttpGitPushService<S>>,
        flake_provision: Option<VmHttpFlakeProvisionService<S>>,
    ) -> Self {
        Self {
            git_clone: Some(git_clone),
            nix_cache: Some(nix_cache),
            claude_proxy: proxies.claude,
            openai_proxy: proxies.openai,
            agent_runs,
            git_push,
            flake_provision,
        }
    }
}

impl<S: SecretStore + Send + Sync + 'static> Clone for VmHttpServices<S> {
    fn clone(&self) -> Self {
        Self {
            git_clone: self.git_clone.clone(),
            nix_cache: self.nix_cache.clone(),
            claude_proxy: self.claude_proxy.clone(),
            openai_proxy: self.openai_proxy.clone(),
            agent_runs: self.agent_runs.clone(),
            git_push: self.git_push.clone(),
            flake_provision: self.flake_provision.clone(),
        }
    }
}

impl VmHttpRuntimeConfig {
    /// Configure the listener and Git and Nix services. Both model proxies and
    /// flake provisioning start disabled.
    pub fn new(
        bind_addr: Ipv4Addr,
        broker_port_range: BrokerPortRange,
        git_clone: VmHttpGitCloneConfig,
        nix_cache: VmHttpNixCacheConfig,
        git_push_staging_root: impl Into<PathBuf>,
        git_push_body_limits: VmGitPushBodyLimits,
    ) -> Self {
        Self {
            bind_addr,
            broker_port_range,
            git_clone,
            nix_cache,
            claude_proxy: None,
            openai_proxy: None,
            git_push_staging_root: git_push_staging_root.into(),
            git_push_body_limits,
            flake_provision: None,
            nix_prewarm_cache_dir: None,
        }
    }

    /// Enable the Claude proxy with the given config. `None` (the default)
    /// leaves the Anthropic endpoints unrouted.
    pub fn with_claude_proxy(mut self, claude_proxy: Option<VmHttpClaudeProxyConfig>) -> Self {
        self.claude_proxy = claude_proxy;
        self
    }

    /// Enable the OpenAI proxy with the given config. `None` (the default)
    /// leaves the OpenAI endpoints unrouted.
    pub fn with_openai_proxy(mut self, openai_proxy: Option<VmHttpOpenAiProxyConfig>) -> Self {
        self.openai_proxy = openai_proxy;
        self
    }

    /// Enable flake-input provisioning with the given config. `None` (the
    /// default) leaves the `/v1/nix/flake/provision` endpoint disabled.
    pub fn with_flake_provision(
        mut self,
        flake_provision: Option<VmHttpFlakeProvisionConfig>,
    ) -> Self {
        self.flake_provision = flake_provision;
        self
    }

    /// Settings for `/v1/nix/flake/provision`, if enabled.
    pub fn flake_provision(&self) -> Option<&VmHttpFlakeProvisionConfig> {
        self.flake_provision.as_ref()
    }

    /// Tell the daemon which directory contains packages prepared for the guest.
    /// Put it first in the Nix cache configuration as well. This method alone
    /// does not change where the cache service looks.
    pub fn with_nix_prewarm_cache_dir(mut self, dir: Option<PathBuf>) -> Self {
        self.nix_prewarm_cache_dir = dir;
        self
    }

    /// Directory of packages prepared for the guest, if configured.
    pub fn nix_prewarm_cache_dir(&self) -> Option<&Path> {
        self.nix_prewarm_cache_dir.as_deref()
    }

    /// Host address on which to listen for guest requests.
    pub fn bind_addr(&self) -> Ipv4Addr {
        self.bind_addr
    }

    /// Ports available when preparing a listener for a new session.
    pub fn broker_port_range(&self) -> BrokerPortRange {
        self.broker_port_range
    }

    /// Settings used to clone repositories for guests.
    pub fn git_clone(&self) -> &VmHttpGitCloneConfig {
        &self.git_clone
    }

    /// Cache sources and limits used for Nix requests.
    pub fn nix_cache(&self) -> &VmHttpNixCacheConfig {
        &self.nix_cache
    }

    /// Settings for forwarding requests to Anthropic, if enabled.
    pub fn claude_proxy(&self) -> Option<&VmHttpClaudeProxyConfig> {
        self.claude_proxy.as_ref()
    }

    /// Settings for forwarding requests to OpenAI, if enabled.
    pub fn openai_proxy(&self) -> Option<&VmHttpOpenAiProxyConfig> {
        self.openai_proxy.as_ref()
    }

    /// Directory where pushes wait for approval.
    pub fn git_push_staging_root(&self) -> &Path {
        &self.git_push_staging_root
    }

    /// Size limits for incoming Git push requests.
    pub fn git_push_body_limits(&self) -> VmGitPushBodyLimits {
        self.git_push_body_limits
    }
}

impl<S: SecretStore + Send + Sync + 'static> PreparedVmHttpSession<S> {
    /// The reserved port to include in the guest configuration and packet filter
    /// rules.
    pub fn broker_port(&self) -> BrokerPort {
        self.listener.broker_port()
    }

    /// The session whose requests this listener will accept.
    pub fn session(&self) -> &VmHttpSession {
        &self.session
    }

    /// The bound address and port before starting the server task.
    pub fn local_addr(&self) -> std::io::Result<SocketAddr> {
        self.listener.local_addr()
    }

    /// Start accepting guest requests. First install the packet filter rules for
    /// [`Self::broker_port`] and put the guest's token in the VM start plan.
    pub fn spawn(self) -> RunningVmHttpSession {
        let broker_port = self.listener.broker_port();
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let task = tokio::spawn(run_vm_http_with_services_until_shutdown(
            self.listener.into_listener(),
            self.session,
            self.git_clone,
            self.nix_cache,
            self.proxies,
            self.agent_runs,
            self.git_push,
            self.flake_provision,
            shutdown_rx,
        ));
        RunningVmHttpSession {
            broker_port,
            shutdown: shutdown_tx,
            task: Some(task),
        }
    }
}

impl RunningVmHttpSession {
    /// The port reserved for this session.
    pub fn broker_port(&self) -> BrokerPort {
        self.broker_port
    }

    /// Obtain the evidence needed to release a locked guest. This does not probe
    /// the server.
    pub fn listening(&self) -> BrokerListening {
        BrokerListening {
            broker_port: self.broker_port,
        }
    }

    /// Signal shutdown and wait for the server task, returning any failure.
    pub async fn shutdown(mut self) -> Result<(), VmHttpRuntimeShutdownError> {
        let _ = self.shutdown.send(true);
        if let Some(task) = self.task.take() {
            task.await??;
        }
        Ok(())
    }
}

impl Drop for RunningVmHttpSession {
    fn drop(&mut self) {
        let _ = self.shutdown.send(true);
        if let Some(task) = &self.task {
            task.abort();
        }
    }
}

/// Reserve a free port in `allowed_ports`. The broker first tries ports assigned
/// by the OS, then searches the range itself.
pub async fn bind_ephemeral_vm_http_listener(
    bind_addr: Ipv4Addr,
    allowed_ports: BrokerPortRange,
) -> Result<BoundVmHttpListener, VmHttpBindError> {
    bind_unreserved_vm_http_listener(bind_addr, allowed_ports, &BTreeSet::new()).await
}

/// Like [`bind_ephemeral_vm_http_listener`], but avoid `reserved_ports`. Another VM's
/// firewall rules might still let it reach one of those, even though nothing is listening
/// there.
pub async fn bind_unreserved_vm_http_listener(
    bind_addr: Ipv4Addr,
    allowed_ports: BrokerPortRange,
    reserved_ports: &BTreeSet<BrokerPort>,
) -> Result<BoundVmHttpListener, VmHttpBindError> {
    let min = allowed_ports.min().get();
    let max = allowed_ports.max().get();
    let mut attempts = 0;

    for _ in 0..EPHEMERAL_BIND_ATTEMPTS {
        attempts += 1;
        let listener = TcpListener::bind(SocketAddr::new(IpAddr::V4(bind_addr), 0)).await?;
        let port = listener.local_addr()?.port();
        let Ok(broker_port) = BrokerPort::new(port) else {
            continue;
        };
        if allowed_ports.contains(broker_port) && !reserved_ports.contains(&broker_port) {
            return Ok(BoundVmHttpListener {
                listener,
                broker_port,
            });
        }
    }

    let width = u32::from(max) - u32::from(min) + 1;
    let start = (uuid::Uuid::new_v4().as_u128() % u128::from(width)) as u32;
    for offset in 0..width {
        let port = min + ((start + offset) % width) as u16;
        let broker_port =
            BrokerPort::new(port).expect("ports inside a BrokerPortRange are broker ports");
        if reserved_ports.contains(&broker_port) {
            continue;
        }
        attempts += 1;
        match TcpListener::bind(SocketAddr::new(IpAddr::V4(bind_addr), port)).await {
            Ok(listener) => {
                return Ok(BoundVmHttpListener {
                    listener,
                    broker_port,
                });
            }
            Err(err) if err.kind() == std::io::ErrorKind::AddrInUse => {}
            Err(err) => return Err(VmHttpBindError::Io(err)),
        }
    }

    Err(VmHttpBindError::NoAllowedPort { attempts, min, max })
}

/// Reserve a specific broker port. For example, when the broker runs in its own
/// VM the launcher may need to tell the guest which port to use before the broker
/// starts.
pub async fn bind_vm_http_listener(
    bind_addr: Ipv4Addr,
    port: BrokerPort,
) -> Result<BoundVmHttpListener, VmHttpBindError> {
    let listener = TcpListener::bind(SocketAddr::new(IpAddr::V4(bind_addr), port.get())).await?;
    Ok(BoundVmHttpListener {
        listener,
        broker_port: port,
    })
}

/// Reserve a port in the configured range and prepare the services. Pass `None` to
/// disable agent runs or Git pushes. The port is never one of `reserved_ports`.
///
/// Use the port and the guest's token to configure the firewall and guest before
/// calling [`PreparedVmHttpSession::spawn`].
#[allow(clippy::too_many_arguments)]
pub async fn prepare_vm_http_session_with_agent_runs<S: SecretStore + Send + Sync + 'static>(
    state: Arc<BrokerState<S>>,
    config: &VmHttpRuntimeConfig,
    session_id: SessionId,
    source_ipv4: Ipv4Cidr,
    token_hash: VmHttpTokenHash,
    reserved_ports: &BTreeSet<BrokerPort>,
    agent_runs: Option<VmHttpAgentRunService<S>>,
    git_push: Option<VmHttpGitPushService<S>>,
) -> Result<PreparedVmHttpSession<S>, VmHttpRuntimeError> {
    let listener = bind_unreserved_vm_http_listener(
        config.bind_addr,
        config.broker_port_range,
        reserved_ports,
    )
    .await?;
    prepare_vm_http_session_on_listener(
        state,
        config,
        session_id,
        source_ipv4,
        token_hash,
        listener,
        agent_runs,
        git_push,
    )
}

/// Prepare the services on a listener the caller has already bound. Use this when
/// the launcher has selected both the port and token in advance, for example when
/// starting the broker and agent in separate VMs.
///
/// Call [`PreparedVmHttpSession::spawn`] to start serving requests.
#[allow(clippy::too_many_arguments)]
pub fn prepare_vm_http_session_on_listener<S: SecretStore + Send + Sync + 'static>(
    state: Arc<BrokerState<S>>,
    config: &VmHttpRuntimeConfig,
    session_id: SessionId,
    source_ipv4: Ipv4Cidr,
    token_hash: VmHttpTokenHash,
    listener: BoundVmHttpListener,
    agent_runs: Option<VmHttpAgentRunService<S>>,
    git_push: Option<VmHttpGitPushService<S>>,
) -> Result<PreparedVmHttpSession<S>, VmHttpRuntimeError> {
    let session = VmHttpSession::new(session_id, source_ipv4, token_hash);
    let git_clone = VmHttpGitCloneService::new(Arc::clone(&state), config.git_clone.clone());
    let nix_cache = VmHttpNixCacheService::new(Arc::clone(&state), config.nix_cache.clone());
    let claude_proxy = config
        .claude_proxy
        .clone()
        .map(|config| VmHttpClaudeProxyService::new(Arc::clone(&state), config))
        .transpose()
        .map_err(VmHttpRuntimeError::ClaudeProxyClient)?;
    let openai_proxy = config
        .openai_proxy
        .clone()
        .map(|config| VmHttpOpenAiProxyService::new(Arc::clone(&state), config))
        .transpose()
        .map_err(VmHttpRuntimeError::OpenAiProxyClient)?;
    let flake_provision = config
        .flake_provision
        .clone()
        .map(|config| VmHttpFlakeProvisionService::new(Arc::clone(&state), config));
    Ok(PreparedVmHttpSession {
        listener,
        session,
        git_clone,
        nix_cache,
        proxies: VmHttpProxies {
            claude: claude_proxy,
            openai: openai_proxy,
        },
        agent_runs,
        git_push,
        flake_provision,
    })
}

#[allow(clippy::too_many_arguments)]
pub(in crate::vm_http) async fn run_vm_http_with_services_until_shutdown<
    S: SecretStore + Send + Sync + 'static,
>(
    listener: TcpListener,
    session: VmHttpSession,
    git_clone: VmHttpGitCloneService<S>,
    nix_cache: VmHttpNixCacheService<S>,
    proxies: VmHttpProxies<S>,
    agent_runs: Option<VmHttpAgentRunService<S>>,
    git_push: Option<VmHttpGitPushService<S>>,
    flake_provision: Option<VmHttpFlakeProvisionService<S>>,
    shutdown: watch::Receiver<bool>,
) -> std::io::Result<()> {
    run_vm_http_runtime_until_shutdown(
        listener,
        session,
        VmHttpServices::with_git(
            git_clone,
            nix_cache,
            proxies,
            agent_runs,
            git_push,
            flake_provision,
        ),
        shutdown,
    )
    .await
}

async fn run_vm_http_runtime_until_shutdown<S: SecretStore + Send + Sync + 'static>(
    listener: TcpListener,
    session: VmHttpSession,
    services: VmHttpServices<S>,
    mut shutdown: watch::Receiver<bool>,
) -> std::io::Result<()> {
    let mut handlers = JoinSet::new();

    loop {
        if *shutdown.borrow() {
            break;
        }

        tokio::select! {
            biased;

            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow() {
                    break;
                }
            }

            // Poll completed handlers before accepting another connection so
            // a ready accept stream cannot accumulate completed JoinSet tasks.
            Some(result) = handlers.join_next(), if !handlers.is_empty() => {
                report_vm_http_handler_result(result);
            }

            accepted = listener.accept(), if handlers.len() < MAX_VM_HTTP_CONNECTIONS => {
                let (stream, peer_addr) = accepted?;
                let session = session.clone();
                let services = services.clone();
                handlers.spawn(async move {
                    handle_vm_http_connection(stream, peer_addr, session, services).await
                });
            }
        }
    }

    while let Some(result) = handlers.join_next().await {
        report_vm_http_handler_result(result);
    }

    Ok(())
}

/// Check the peer's IPv4 address against the session subnet, then check the
/// route's credentials. Nix uses HTTP Basic with [`VM_NIX_BASIC_LOGIN`] and the
/// token as its password. Other routes expect a bearer token.
///
/// An allowed request still needs the handler's permission for the requested
/// operation.
pub fn authorize_vm_http_request(
    session: &VmHttpSession,
    request: &VmHttpRequest,
) -> VmHttpAuthorization {
    authorize_vm_http_request_with_scheme(
        session,
        request,
        VmHttpRoute::resolve(request).auth_scheme(),
    )
}

fn authorize_vm_http_request_with_scheme(
    session: &VmHttpSession,
    request: &VmHttpRequest,
    scheme: VmHttpAuthScheme,
) -> VmHttpAuthorization {
    let IpAddr::V4(source) = request.peer_addr.ip() else {
        return VmHttpAuthorization::Deny(VmHttpAuthError::SourceOutsideSessionSubnet);
    };
    if !session.source_ipv4.contains_addr(source) {
        return VmHttpAuthorization::Deny(VmHttpAuthError::SourceOutsideSessionSubnet);
    }
    let Some(header) = request.authorization.as_deref() else {
        return VmHttpAuthorization::Deny(VmHttpAuthError::MissingCredentials);
    };
    match scheme {
        VmHttpAuthScheme::Bearer => authorize_bearer_header(session, header),
        VmHttpAuthScheme::Basic => authorize_basic_header(session, header),
    }
}

fn authorize_bearer_header(session: &VmHttpSession, header: &str) -> VmHttpAuthorization {
    let Some(token) = header.strip_prefix("Bearer ") else {
        return VmHttpAuthorization::Deny(VmHttpAuthError::WrongCredentials);
    };
    if session.token_hash.matches(token) {
        VmHttpAuthorization::Allow
    } else {
        VmHttpAuthorization::Deny(VmHttpAuthError::WrongCredentials)
    }
}

fn authorize_basic_header(session: &VmHttpSession, header: &str) -> VmHttpAuthorization {
    match basic_password(header) {
        Some(token) if session.token_hash.matches(&token) => VmHttpAuthorization::Allow,
        _ => VmHttpAuthorization::Deny(VmHttpAuthError::WrongCredentials),
    }
}

/// The password that Nix sent, if the login is [`VM_NIX_BASIC_LOGIN`].
fn basic_password(header: &str) -> Option<String> {
    use base64::Engine as _;
    let encoded = header.strip_prefix("Basic ")?;
    let credentials = base64::engine::general_purpose::STANDARD
        .decode(encoded)
        .ok()?;
    let credentials = String::from_utf8(credentials).ok()?;
    let password = credentials
        .strip_prefix(VM_NIX_BASIC_LOGIN)?
        .strip_prefix(':')?;
    Some(password.to_string())
}

async fn handle_vm_http_connection<S: SecretStore + Send + Sync + 'static>(
    stream: TcpStream,
    peer_addr: SocketAddr,
    session: VmHttpSession,
    services: VmHttpServices<S>,
) -> std::io::Result<()> {
    let span = tracing::info_span!(
        "vm_http.connection",
        session_id = %session.session_id(),
        peer = %peer_addr,
    );
    handle_vm_http_connection_with_read_timeout(
        stream,
        peer_addr,
        session,
        services,
        VM_HTTP_READ_TIMEOUT,
    )
    .instrument(span)
    .await
}

async fn handle_vm_http_connection_with_read_timeout<S, T>(
    stream: T,
    peer_addr: SocketAddr,
    session: VmHttpSession,
    services: VmHttpServices<S>,
    read_timeout: std::time::Duration,
) -> std::io::Result<()>
where
    S: SecretStore + Send + Sync + 'static,
    T: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let session = Arc::new(session);
    let services = Arc::new(services);
    let result = http1::Builder::new()
        .keep_alive(false)
        .timer(TokioTimer::new())
        .header_read_timeout(read_timeout)
        .serve_connection(
            TokioIo::new(stream),
            service_fn(move |req: http::Request<Incoming>| {
                let session = Arc::clone(&session);
                let services = (*services).clone();
                async move {
                    Ok::<_, std::convert::Infallible>(
                        serve_vm_http_request(&session, peer_addr, req, services, read_timeout)
                            .await,
                    )
                }
            }),
        )
        .await;
    if let Err(err) = result {
        // Hyper's connection-level errors (peer closed, parse failure,
        // header-read timeout) match the previous behaviour of swallowing
        // bad-input from the peer rather than surfacing them as I/O errors.
        tracing::warn!(error = %err, "vm http connection ended with hyper error");
    }
    Ok(())
}

#[cfg(test)]
fn dispatch_vm_http_head(
    session: &VmHttpSession,
    peer_addr: SocketAddr,
    method: &str,
    target: &str,
    authorization: Option<&str>,
) -> VmHttpResponse {
    let mut request = VmHttpRequest::new(
        method,
        target,
        authorization.map(|s| s.to_string()),
        peer_addr,
    );
    if let Some(value) = authorization {
        request.headers.push(VmHttpHeader {
            name: "Authorization".into(),
            value: value.to_string(),
        });
    }
    let route = VmHttpRoute::resolve(&request);
    let auth_scheme = route.auth_scheme();
    match authorize_vm_http_request_with_scheme(session, &request, auth_scheme) {
        VmHttpAuthorization::Allow
            if matches!(route, VmHttpRoute::Brokered(BrokeredRoute::NixCache)) =>
        {
            route_nix_cache_request_without_upstream(&request)
        }
        VmHttpAuthorization::Allow => route_session_endpoint(session, &request),
        VmHttpAuthorization::Deny(err) => auth_error_response(auth_scheme, err),
    }
}

/// Resolve and dispatch in one step. The production path resolves *before*
/// authentication (see [`serve_vm_http_request`]), so the two are separate
/// there; tests that only exercise the authenticated dispatch use this.
#[cfg(test)]
async fn resolve_and_route_authenticated_vm_http_request<S>(
    session: &VmHttpSession,
    request: &VmHttpRequest,
    body: Vec<u8>,
    services: VmHttpServices<S>,
) -> VmHttpDispatch
where
    S: SecretStore + Send + Sync + 'static,
{
    let route = VmHttpRoute::resolve(request);
    route_authenticated_vm_http_request(&route, session, request, body, services).await
}

#[cfg(test)]
pub(super) struct DispatchedTestResponse {
    pub(super) status: VmHttpStatus,
    pub(super) content_type: String,
    pub(super) body: Vec<u8>,
    pub(super) headers: http::HeaderMap,
}

#[cfg(test)]
impl DispatchedTestResponse {
    pub(super) async fn from_hyper_response(
        response: http::Response<UnsyncBoxBody<Bytes, std::io::Error>>,
    ) -> Self {
        let (parts, body) = response.into_parts();
        let body = body
            .collect()
            .await
            .expect("test response body collects without I/O error")
            .to_bytes()
            .to_vec();
        let content_type = parts
            .headers
            .get(http::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_string();
        Self {
            status: VmHttpStatus::from_code(parts.status.as_u16()),
            content_type,
            body,
            headers: parts.headers,
        }
    }

    /// Collects a response whose body may abort mid-stream, returning the
    /// terminal body result separately from the head. Status and headers are
    /// captured before the body is polled, so they reflect the committed
    /// response head even when the body then errors — this is exactly the
    /// case a streaming proxy hits when the upstream fails or overflows after
    /// the 200 has already been sent.
    pub(super) async fn from_hyper_response_allow_body_error(
        response: http::Response<UnsyncBoxBody<Bytes, std::io::Error>>,
    ) -> (http::response::Parts, Result<Vec<u8>, std::io::Error>) {
        let (parts, body) = response.into_parts();
        let body = body.collect().await.map(|buf| buf.to_bytes().to_vec());
        (parts, body)
    }
}

#[cfg(test)]
#[allow(clippy::too_many_arguments)]
async fn dispatch_vm_http_head_and_body<S>(
    session: &VmHttpSession,
    peer_addr: SocketAddr,
    method: &str,
    target: &str,
    headers: &[(&str, &str)],
    body: Vec<u8>,
    services: VmHttpServices<S>,
    read_timeout: std::time::Duration,
) -> DispatchedTestResponse
where
    S: SecretStore + Send + Sync + 'static,
{
    let mut builder = http::Request::builder().method(method).uri(target);
    for (name, value) in headers {
        builder = builder.header(*name, *value);
    }
    let request = builder
        .body(http_body_util::Full::new(Bytes::from(body)))
        .expect("test request builds with valid method/uri/headers");
    let response = serve_vm_http_request(session, peer_addr, request, services, read_timeout).await;
    DispatchedTestResponse::from_hyper_response(response).await
}

async fn serve_vm_http_request<S, B>(
    session: &VmHttpSession,
    peer_addr: SocketAddr,
    request: http::Request<B>,
    services: VmHttpServices<S>,
    read_timeout: std::time::Duration,
) -> http::Response<UnsyncBoxBody<Bytes, std::io::Error>>
where
    S: SecretStore + Send + Sync + 'static,
    B: HyperBody<Data = Bytes> + Send + 'static,
    B::Error: std::error::Error + Send + Sync + 'static,
{
    let (parts, body) = request.into_parts();
    let request = match VmHttpRequest::from_hyper_parts(&parts, peer_addr) {
        Ok(request) => request,
        Err(err) => {
            let response = VmHttpResponse::text(VmHttpStatus::BadRequest, err.to_string());
            log_vm_http_request(session, "?", "?", response.status.code());
            return response.into_hyper_response();
        }
    };
    // Classify once, before authentication: the same route decides the auth
    // scheme, the body limit, how a denial is recorded, and who handles the
    // request, so the four cannot disagree about what the target is.
    let route = VmHttpRoute::resolve(&request);
    let auth_scheme = route.auth_scheme();
    let dispatch: VmHttpDispatch =
        match authorize_vm_http_request_with_scheme(session, &request, auth_scheme) {
            VmHttpAuthorization::Allow => {
                // Before the body read, and so before anything is done for this
                // request: a guest whose contract differs from ours must not
                // reach an effect, and buffering up to the push limit for a
                // request we have already decided to refuse is work we should
                // not do. (After authentication, so an unauthenticated peer
                // learns nothing about broker versions.)
                if let Some(response) = refuse_contract_mismatch(&route, &request, session) {
                    log_vm_http_request(
                        session,
                        &request.method,
                        &request.target,
                        response.status.code(),
                    );
                    return response.into_hyper_response();
                }
                let body_bytes = match route.body_limit(&request, &services) {
                    None => Vec::new(),
                    Some(max) => {
                        match read_request_body_with_limit(body, max, read_timeout).await {
                            Ok(bytes) => bytes,
                            Err(response) => {
                                log_vm_http_request(
                                    session,
                                    &request.method,
                                    &request.target,
                                    response.status.code(),
                                );
                                return response.into_hyper_response();
                            }
                        }
                    }
                };
                route_authenticated_vm_http_request(&route, session, &request, body_bytes, services)
                    .await
            }
            VmHttpAuthorization::Deny(err) => {
                let response = auth_error_response(auth_scheme, err);
                route.record_auth_denial(&services, session, &request, err, response)
            }
        };
    log_vm_http_request(
        session,
        &request.method,
        &request.target,
        dispatch.status_code(),
    );
    dispatch.into_hyper_response()
}

async fn read_request_body_with_limit<B>(
    body: B,
    max: ByteSize,
    read_timeout: std::time::Duration,
) -> Result<Vec<u8>, VmHttpResponse>
where
    B: HyperBody<Data = Bytes> + Send + 'static,
    B::Error: std::error::Error + Send + Sync + 'static,
{
    // The one place a configured cap has to become a `usize`, because that is
    // what the body reader counts in. A cap this platform cannot address is a
    // limit it cannot enforce by buffering, so refuse rather than clamp to
    // something the operator did not ask for. Unreachable on a 64-bit host,
    // which is every host writ builds for.
    let Some(max_bytes) = max.to_usize() else {
        return Err(VmHttpResponse::text(
            VmHttpStatus::InternalServerError,
            "configured request body limit exceeds this platform's addressable size",
        ));
    };
    let limited = Limited::new(body, max_bytes);
    match tokio::time::timeout(read_timeout, limited.collect()).await {
        Err(_) => Err(VmHttpResponse::text(
            VmHttpStatus::RequestTimeout,
            "incomplete request body",
        )),
        Ok(Ok(collected)) => Ok(collected.to_bytes().to_vec()),
        Ok(Err(err)) => {
            // `Limited::collect` returns boxed errors; the downcast lets us
            // distinguish between a max-byte cap from the inner body's I/O
            // failure so the response can carry an accurate diagnostic.
            if err.is::<http_body_util::LengthLimitError>() {
                Err(VmHttpResponse::text(
                    VmHttpStatus::BadRequest,
                    format!("HTTP request body exceeds {max}-byte limit"),
                ))
            } else {
                Err(VmHttpResponse::text(
                    VmHttpStatus::RequestTimeout,
                    "incomplete request body",
                ))
            }
        }
    }
}

fn log_vm_http_request(session: &VmHttpSession, method: &str, target: &str, status: u16) {
    tracing::info!(
        session_id = %session.session_id(),
        method,
        target,
        status,
        "vm http request",
    );
}

/// Return a refusal if a required version is missing or incompatible. Return
/// `None` for a match or an exempt route.
fn refuse_contract_mismatch(
    route: &VmHttpRoute,
    request: &VmHttpRequest,
    session: &VmHttpSession,
) -> Option<VmHttpResponse> {
    // The guest can claim any version. This catches mismatched builds. Each
    // handler still has to check its inputs and permissions.
    match route.contract_check() {
        ContractCheck::Exempt(_) => None,
        ContractCheck::Required => {
            let declared = request.contract;
            if declared == GuestContract::Version(VM_HTTP_CONTRACT_VERSION) {
                return None;
            }
            // On the host's log as well as in the response: the guest's stderr
            // is inside a VM, and the daemon log is where an operator already
            // is — a stale guest may have no way to surface the body at all.
            tracing::warn!(
                session_id = %session.session_id(),
                target = %request.target,
                declared = %declared,
                broker = VM_HTTP_CONTRACT_VERSION,
                "refusing a guest request that declares a different VM HTTP contract",
            );
            Some(VmHttpResponse::text(
                VmHttpStatus::UpgradeRequired,
                format!(
                    "this broker speaks VM HTTP contract version {VM_HTTP_CONTRACT_VERSION}; \
                     the guest declared {declared}. {}",
                    crate::vm_git::contract_mismatch_remedy(declared, VM_HTTP_CONTRACT_VERSION),
                ),
            ))
        }
    }
}

fn auth_error_response(scheme: VmHttpAuthScheme, err: VmHttpAuthError) -> VmHttpResponse {
    match err {
        VmHttpAuthError::SourceOutsideSessionSubnet => {
            VmHttpResponse::text(VmHttpStatus::Forbidden, "source outside session subnet")
        }
        VmHttpAuthError::MissingCredentials => match scheme {
            VmHttpAuthScheme::Bearer => {
                VmHttpResponse::unauthorized("Bearer", "missing bearer token")
            }
            VmHttpAuthScheme::Basic => VmHttpResponse::unauthorized(
                "Basic realm=\"writ-nix-cache\"",
                "missing basic credentials",
            ),
        },
        VmHttpAuthError::WrongCredentials => match scheme {
            VmHttpAuthScheme::Bearer => {
                VmHttpResponse::unauthorized("Bearer", "invalid bearer token")
            }
            VmHttpAuthScheme::Basic => VmHttpResponse::unauthorized(
                "Basic realm=\"writ-nix-cache\"",
                "invalid basic credentials",
            ),
        },
    }
}

/// Dispatch an authenticated request. Each brokered operation records both a
/// request and an outcome.
async fn route_authenticated_vm_http_request<S>(
    route: &VmHttpRoute,
    session: &VmHttpSession,
    request: &VmHttpRequest,
    body: Vec<u8>,
    services: VmHttpServices<S>,
) -> VmHttpDispatch
where
    S: SecretStore + Send + Sync + 'static,
{
    // Match every route explicitly so adding a route also requires deciding which
    // handler owns the audit entries.
    match route {
        VmHttpRoute::Brokered(BrokeredRoute::NixCache) => {
            // The cache serve grants nothing, so its pair is written in one
            // commit by the handler's `record_effect_coalesced` rather than
            // through the two-phase driver.
            route_nix_cache_request(session, request, services.nix_cache).await
        }
        VmHttpRoute::Brokered(BrokeredRoute::ClaudeProxy) => {
            let Some(service) = services.claude_proxy else {
                return not_found();
            };
            let effect =
                ProxyEffect::<ClaudeBackend, _>::classify(&service, session, request, body);
            broker_effect(service.audit(), effect).await
        }
        VmHttpRoute::Brokered(BrokeredRoute::OpenAiProxy) => {
            let Some(service) = services.openai_proxy else {
                return not_found();
            };
            let effect =
                ProxyEffect::<OpenAiBackend, _>::classify(&service, session, request, body);
            broker_effect(service.audit(), effect).await
        }
        VmHttpRoute::Brokered(BrokeredRoute::GitPush) => {
            let Some(service) = services.git_push else {
                return not_found();
            };
            route_git_push_request(session, request, body, service).await
        }
        VmHttpRoute::Brokered(BrokeredRoute::FlakeProvision) => {
            let Some(service) = services.flake_provision else {
                return not_found();
            };
            route_flake_provision_request(session, request, body, service).await
        }
        VmHttpRoute::Brokered(BrokeredRoute::AgentRunOutcome(run_id)) => {
            let Some(service) = services.agent_runs else {
                return not_found();
            };
            if request.method != "POST" {
                return method_not_allowed();
            }
            route_agent_run_outcome_request(*run_id, session.session_id(), &body, &service).await
        }
        VmHttpRoute::HostMinted(HostMintedRoute::GitClone) => {
            let Some(service) = services.git_clone else {
                return not_found();
            };
            route_git_clone_request(session, request, body, service)
                .await
                .into()
        }
        VmHttpRoute::Plain(PlainRoute::AgentRunConfig(run_id)) => {
            let Some(service) = services.agent_runs else {
                return not_found();
            };
            if request.method != "GET" {
                return method_not_allowed();
            }
            route_agent_run_config_request(*run_id, &service).into()
        }
        VmHttpRoute::Plain(PlainRoute::AgentRunAbandon(run_id)) => {
            let Some(service) = services.agent_runs else {
                return not_found();
            };
            if request.method != "POST" {
                return method_not_allowed();
            }
            route_agent_run_abandon_request(*run_id, session.session_id(), &body, &service).into()
        }
        VmHttpRoute::Plain(PlainRoute::Session | PlainRoute::Unmatched) => {
            route_session_endpoint(session, request).into()
        }
    }
}

fn not_found() -> VmHttpDispatch {
    VmHttpResponse::text(VmHttpStatus::NotFound, "not found").into()
}

fn method_not_allowed() -> VmHttpDispatch {
    VmHttpResponse::text(VmHttpStatus::MethodNotAllowed, "method not allowed").into()
}

fn vm_http_auth_error_reason(err: VmHttpAuthError) -> &'static str {
    match err {
        VmHttpAuthError::MissingCredentials => "missing credentials",
        VmHttpAuthError::WrongCredentials => "wrong credentials",
        VmHttpAuthError::SourceOutsideSessionSubnet => "source outside session subnet",
    }
}

fn route_session_endpoint(session: &VmHttpSession, request: &VmHttpRequest) -> VmHttpResponse {
    match (request.method.as_str(), request.target.as_str()) {
        ("GET", "/v1/session") => VmHttpResponse::json(
            VmHttpStatus::Ok,
            &SessionResponse {
                session_id: session.session_id,
                api: VM_HTTP_API_NAME,
                // Sourced from the constant the guest compares against, so the
                // reported version cannot drift from the compiled contract.
                version: VM_HTTP_CONTRACT_VERSION,
            },
        ),
        ("GET", _) => VmHttpResponse::text(VmHttpStatus::NotFound, "not found"),
        (_, "/v1/session") => {
            VmHttpResponse::text(VmHttpStatus::MethodNotAllowed, "method not allowed")
        }
        _ => VmHttpResponse::text(VmHttpStatus::NotFound, "not found"),
    }
}

impl VmHttpRequest {
    fn from_hyper_parts(
        parts: &http::request::Parts,
        peer_addr: SocketAddr,
    ) -> Result<Self, VmHttpParseError> {
        let method = parts.method.as_str().to_string();
        let target = parts
            .uri
            .path_and_query()
            .map(|pq| pq.as_str().to_string())
            .unwrap_or_else(|| "/".to_string());

        let authorization = single_header_value(
            &parts.headers,
            http::header::AUTHORIZATION,
            VmHttpParseError::DuplicateAuthorization,
        )?;
        let content_length = single_header_value(
            &parts.headers,
            http::header::CONTENT_LENGTH,
            VmHttpParseError::DuplicateContentLength,
        )?
        .map(|s| parse_content_length(&s))
        .transpose()?;

        let contract = GuestContract::parse(
            parts
                .headers
                .get_all(VM_HTTP_CONTRACT_HEADER)
                .into_iter()
                .map(http::HeaderValue::as_bytes),
        );

        let headers = parts
            .headers
            .iter()
            .filter_map(|(name, value)| {
                let value = std::str::from_utf8(value.as_bytes()).ok()?.to_string();
                Some(VmHttpHeader {
                    name: name.as_str().to_string(),
                    value,
                })
            })
            .collect();

        Ok(VmHttpRequest {
            method,
            target,
            authorization,
            content_length,
            contract,
            headers,
            peer_addr,
        })
    }
}

fn single_header_value(
    headers: &http::HeaderMap,
    name: http::header::HeaderName,
    duplicate_err: VmHttpParseError,
) -> Result<Option<String>, VmHttpParseError> {
    let mut iter = headers.get_all(name).into_iter();
    let first = iter.next();
    if iter.next().is_some() {
        return Err(duplicate_err);
    }
    Ok(first.and_then(|v| std::str::from_utf8(v.as_bytes()).ok().map(str::to_string)))
}

fn parse_content_length(value: &str) -> Result<usize, VmHttpParseError> {
    // RFC 7230 §3.3.2 requires `1*DIGIT`, so reject empty values and any sign
    // prefix that `usize::from_str` would otherwise accept (e.g. "+5").
    if value.is_empty() || value.starts_with('+') || value.starts_with('-') {
        return Err(VmHttpParseError::InvalidContentLength);
    }
    value
        .parse::<usize>()
        .map_err(|_| VmHttpParseError::InvalidContentLength)
}

impl VmHttpResponse {
    fn json<T: Serialize>(status: VmHttpStatus, value: &T) -> Self {
        Self {
            status,
            content_type: "application/json",
            body: serde_json::to_vec(value).expect("VM HTTP response always serializes"),
            content_length: None,
            www_authenticate: None,
            headers: Vec::new(),
        }
    }

    fn text(status: VmHttpStatus, body: impl Into<String>) -> Self {
        Self {
            status,
            content_type: "text/plain; charset=utf-8",
            body: body.into().into_bytes(),
            content_length: None,
            www_authenticate: None,
            headers: Vec::new(),
        }
    }

    fn unauthorized(challenge: &'static str, body: impl Into<String>) -> Self {
        Self {
            status: VmHttpStatus::Unauthorized,
            content_type: "text/plain; charset=utf-8",
            body: body.into().into_bytes(),
            content_length: None,
            www_authenticate: Some(challenge),
            headers: Vec::new(),
        }
    }

    fn with_content_length(mut self, content_length: Option<u64>) -> Self {
        self.content_length = content_length;
        self
    }

    fn into_hyper_response(self) -> http::Response<UnsyncBoxBody<Bytes, std::io::Error>> {
        let mut builder = http::Response::builder()
            .status(self.status.code())
            .header(http::header::CONTENT_TYPE, self.content_type)
            .header(http::header::CONNECTION, "close")
            .header(VM_HTTP_BROKER_HEADER, "writd");
        if let Some(content_length) = self.content_length {
            builder = builder.header(http::header::CONTENT_LENGTH, content_length);
        }
        if let Some(challenge) = self.www_authenticate {
            builder = builder.header(http::header::WWW_AUTHENTICATE, challenge);
        }
        for header in self.headers {
            builder = builder.header(header.name, header.value);
        }
        let body: UnsyncBoxBody<Bytes, std::io::Error> = if self.body.is_empty() {
            Empty::<Bytes>::new()
                .map_err(|never| match never {})
                .boxed_unsync()
        } else {
            Full::new(Bytes::from(self.body))
                .map_err(|never| match never {})
                .boxed_unsync()
        };
        builder
            .body(body)
            .expect("VmHttpResponse always builds a valid hyper response")
    }
}

impl From<VmHttpResponse> for VmHttpDispatch {
    fn from(response: VmHttpResponse) -> Self {
        Self::Buffered(response)
    }
}

impl VmHttpDispatch {
    fn into_hyper_response(self) -> http::Response<UnsyncBoxBody<Bytes, std::io::Error>> {
        match self {
            Self::Buffered(response) => response.into_hyper_response(),
            Self::ClaudeProxyStream(stream) => stream.into_hyper_response(),
            Self::OpenAiProxyStream(stream) => stream.into_hyper_response(),
        }
    }

    fn status_code(&self) -> u16 {
        match self {
            Self::Buffered(response) => response.status.code(),
            Self::ClaudeProxyStream(stream) => stream.upstream_status(),
            Self::OpenAiProxyStream(stream) => stream.upstream_status(),
        }
    }

    #[cfg(test)]
    fn into_buffered(self) -> VmHttpResponse {
        match self {
            Self::Buffered(response) => response,
            Self::ClaudeProxyStream(_) | Self::OpenAiProxyStream(_) => {
                panic!("expected buffered VM HTTP response")
            }
        }
    }
}

impl VmHttpStatus {
    fn code(self) -> u16 {
        match self {
            Self::Ok => 200,
            Self::BadRequest => 400,
            Self::Unauthorized => 401,
            Self::Forbidden => 403,
            Self::NotFound => 404,
            Self::MethodNotAllowed => 405,
            Self::RequestTimeout => 408,
            Self::Conflict => 409,
            Self::Gone => 410,
            Self::UpgradeRequired => 426,
            Self::UnprocessableContent => 422,
            Self::BadGateway => 502,
            Self::InternalServerError => 500,
            Self::Upstream(code) => code,
        }
    }

    #[cfg(test)]
    fn from_code(code: u16) -> Self {
        match code {
            200 => Self::Ok,
            400 => Self::BadRequest,
            401 => Self::Unauthorized,
            403 => Self::Forbidden,
            404 => Self::NotFound,
            405 => Self::MethodNotAllowed,
            408 => Self::RequestTimeout,
            409 => Self::Conflict,
            410 => Self::Gone,
            422 => Self::UnprocessableContent,
            426 => Self::UpgradeRequired,
            500 => Self::InternalServerError,
            502 => Self::BadGateway,
            other => Self::Upstream(other),
        }
    }
}

fn report_vm_http_handler_result(result: Result<std::io::Result<()>, tokio::task::JoinError>) {
    match result {
        Ok(Ok(())) => {}
        Ok(Err(err)) => tracing::warn!(error = %err, "vm http connection error"),
        Err(err) => tracing::error!(error = %err, "vm http connection task failed"),
    }
}

#[cfg(test)]
mod tests;
