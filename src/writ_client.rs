//! Run an agent through the local `writd` daemon.
//!
//! Create a [`WritClient`] with the path to the daemon's Unix socket. You can
//! reuse it across calls. For a host run, open a session for the configured agent,
//! pass its ID to [`WritClient::run_agent`] and close the session afterwards. For
//! a VM run, supply a workspace, agent kind and model. The broker opens the VM
//! session for you.
//!
//! See [`WritClientError`] to distinguish a rejected request from a lost
//! connection.

use std::io;
use std::path::{Path, PathBuf};

use thiserror::Error;
use tokio::io::{AsyncBufRead, AsyncWriteExt, BufReader};
use tokio::net::UnixStream;

use crate::agent_run::AgentPrompt;
use crate::core::{AgentKind, CapabilitySet, NotesRef, SessionId, SshSignature};
use crate::protocol::framing::{MAX_LINE_BYTES, encode_frame, read_line_bounded};
use crate::protocol::{ClientMessage, HOST_PROTOCOL_VERSION, ServerMessage, SignedRunMetadata};
use crate::vm_git::{AgentVmWorkspaceBootstrap, GitObjectId};

/// The object the broker wrote for a completed run and the signed record you can
/// use to verify it.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RunAgentCompleted {
    pub output_oid: GitObjectId,
    pub signed_metadata: SignedRunMetadata,
    pub signature: SshSignature,
}

/// Choose what to run and where to store the result. Pass this to
/// [`WritClient::run_agent`].
#[derive(Clone, Debug)]
pub struct RunAgentRequest {
    /// The prompt the broker passes to the agent.
    pub prompt: AgentPrompt,
    /// The permissions to include in the signed record. Write access requires a
    /// VM.
    pub capabilities: Vec<CapabilitySet>,
    /// A short label for finding this run in the audit log.
    pub purpose: crate::agent_run::RunPurpose,
    /// Where the broker should save the signed output in Writ's Git notes
    /// repository.
    pub output_ref: NotesRef,
    /// For a host run, you must pass the ID of an open session for the configured
    /// agent. Leave this unset for a VM run.
    pub session_id: Option<SessionId>,
    /// Supply a workspace to run the agent in a new VM. You must do this for a run
    /// that needs `WorkspaceWrite`. Otherwise, `None` runs the agent on the host.
    pub workspace: Option<AgentVmWorkspaceBootstrap>,
    /// Required for a VM run. For a host run, omit this or name the same agent as
    /// the host configuration.
    pub agent_kind: Option<AgentKind>,
    /// Model name to pass to the guest. Required for VM runs and ignored on the
    /// host.
    pub agent_model: Option<String>,
}

/// Why a call to `writd` failed. If the connection failed while reading a reply,
/// the daemon may already have acted on the request.
#[derive(Debug, Error)]
pub enum WritClientError {
    #[error("cannot connect to writ at {}: {source}", path.display())]
    Connect {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
    /// The request cannot be encoded as JSON. For example, a workspace path on
    /// Unix can contain bytes that are invalid UTF-8.
    #[error("encoding request to writ as JSON failed: {source}")]
    Serialize {
        #[source]
        source: serde_json::Error,
    },
    #[error("writing request to writ failed: {source}")]
    Write {
        #[source]
        source: io::Error,
    },
    #[error("reading reply from writ failed: {source}")]
    ReadFraming {
        #[source]
        source: io::Error,
    },
    #[error("writ closed the connection before replying")]
    ReadEof,
    #[error("decoding writ reply as JSON failed: {source}")]
    ReadDecode {
        #[source]
        source: serde_json::Error,
    },
    /// The broker rejected the request.
    #[error("writ refused the request: {message}")]
    WritError { message: String },
    /// The broker has no record of this session ID.
    #[error("writ does not know session {session_id}")]
    UnknownSession { session_id: SessionId },
    /// The session has already closed. Open another session for a new run.
    #[error("writ session {session_id} is already closed")]
    ClosedSession { session_id: SessionId },
    /// The broker did not accept the protocol version. The client sent no
    /// application request. Check that the client and daemon versions match.
    #[error("writ and writd disagree about the host protocol: {message}")]
    ProtocolRefused { message: String },
    /// The broker sent a reply that does not answer this request.
    #[error("writ replied with an unexpected message: {summary}")]
    UnexpectedMessage { summary: String },
}

/// A reusable client for `writd`. Each call opens its own Unix socket connection.
pub struct WritClient {
    socket_path: PathBuf,
}

impl WritClient {
    /// Use this socket for future calls. Creating the client does not contact the
    /// daemon.
    pub fn new(socket_path: impl Into<PathBuf>) -> Self {
        Self {
            socket_path: socket_path.into(),
        }
    }

    /// The socket path this client uses.
    pub fn socket_path(&self) -> &Path {
        &self.socket_path
    }

    /// Wait for the broker to finish the run and store the result.
    ///
    /// Dropping the future stops you waiting for a reply. The broker can still
    /// finish a run it has accepted.
    pub async fn run_agent(
        &self,
        req: RunAgentRequest,
    ) -> Result<RunAgentCompleted, WritClientError> {
        let reply = self
            .roundtrip(ClientMessage::RunAgent {
                prompt: req.prompt,
                capabilities: req.capabilities,
                purpose: req.purpose,
                output_ref: req.output_ref,
                session_id: req.session_id,
                workspace: req.workspace,
                agent_kind: req.agent_kind,
                agent_model: req.agent_model,
            })
            .await?;
        match reply {
            ServerMessage::RunAgentCompleted {
                output_oid,
                signed_metadata,
                signature,
            } => Ok(RunAgentCompleted {
                output_oid,
                signed_metadata,
                signature,
            }),
            ServerMessage::Error { message } => Err(WritClientError::WritError { message }),
            ServerMessage::UnknownSession { session_id } => {
                Err(WritClientError::UnknownSession { session_id })
            }
            ServerMessage::ClosedSession { session_id } => {
                Err(WritClientError::ClosedSession { session_id })
            }
            other => Err(WritClientError::UnexpectedMessage {
                summary: format!("{other:?}"),
            }),
        }
    }

    /// Open a session and return its ID. Supply an agent kind so the broker can
    /// select a GitHub App. Use the label and model to identify the session in the
    /// audit log.
    pub async fn open_session(
        &self,
        label: Option<String>,
        agent_kind: Option<AgentKind>,
        agent_model: Option<String>,
    ) -> Result<SessionId, WritClientError> {
        let reply = self
            .roundtrip(ClientMessage::OpenSession {
                label,
                agent_kind,
                agent_model,
            })
            .await?;
        match reply {
            ServerMessage::SessionOpened { session_id } => Ok(session_id),
            ServerMessage::Error { message } => Err(WritClientError::WritError { message }),
            other => Err(WritClientError::UnexpectedMessage {
                summary: format!("{other:?}"),
            }),
        }
    }

    /// Stop the session accepting new requests. Closing a session leaves the audit
    /// records and previously issued tokens intact.
    pub async fn close_session(&self, session_id: SessionId) -> Result<(), WritClientError> {
        let reply = self
            .roundtrip(ClientMessage::CloseSession { session_id })
            .await?;
        match reply {
            ServerMessage::SessionClosed => Ok(()),
            ServerMessage::Error { message } => Err(WritClientError::WritError { message }),
            other => Err(WritClientError::UnexpectedMessage {
                summary: format!("{other:?}"),
            }),
        }
    }

    /// Check the protocol version, send one request and read one reply.
    async fn roundtrip(&self, msg: ClientMessage) -> Result<ServerMessage, WritClientError> {
        let stream =
            UnixStream::connect(&self.socket_path)
                .await
                .map_err(|e| WritClientError::Connect {
                    path: self.socket_path.clone(),
                    source: e,
                })?;
        let (reader, mut writer) = stream.into_split();
        let mut reader = BufReader::new(reader);

        // Wait for acceptance before sending the request. A daemon that doesn't
        // recognise Hello can report an error and keep reading the socket.
        // Sending both messages together would let it act on the request.
        let hello = ClientMessage::Hello {
            protocol_version: HOST_PROTOCOL_VERSION,
        };
        match write_then_read(&mut writer, &mut reader, &hello).await? {
            ServerMessage::HelloAccepted { protocol_version }
                if protocol_version == HOST_PROTOCOL_VERSION => {}
            // Older daemons also return Error when they can't parse Hello.
            ServerMessage::Error { message } => {
                return Err(WritClientError::ProtocolRefused { message });
            }
            other => {
                return Err(WritClientError::ProtocolRefused {
                    message: format!(
                        "writd answered the version handshake with {other:?} instead of \
                         accepting version {HOST_PROTOCOL_VERSION}"
                    ),
                });
            }
        }

        write_then_read(&mut writer, &mut reader, &msg).await
    }
}

/// Write one framed [`ClientMessage`] and read the one framed
/// [`ServerMessage`] that answers it.
async fn write_then_read<W, R>(
    writer: &mut W,
    reader: &mut R,
    msg: &ClientMessage,
) -> Result<ServerMessage, WritClientError>
where
    W: tokio::io::AsyncWrite + Unpin,
    R: AsyncBufRead + Unpin,
{
    let json = encode_frame(msg).map_err(|source| WritClientError::Serialize { source })?;
    writer
        .write_all(json.as_bytes())
        .await
        .map_err(|e| WritClientError::Write { source: e })?;
    writer
        .flush()
        .await
        .map_err(|e| WritClientError::Write { source: e })?;

    let bytes = read_line_bounded(reader, MAX_LINE_BYTES)
        .await
        .map_err(|e| WritClientError::ReadFraming { source: e })?
        .ok_or(WritClientError::ReadEof)?;
    serde_json::from_slice(&bytes).map_err(|e| WritClientError::ReadDecode { source: e })
}

#[cfg(test)]
mod tests {
    //! Unit tests use [`UnixStream::pair`] to stand in for a real
    //! writ broker. They cover the framing contract end-to-end on a
    //! socket but stop short of exercising writ's spawner — that's
    //! the integration test's job. The split is deliberate: framing
    //! bugs surface here as fast unit failures, and the slower
    //! integration test only has to assert the end-to-end story.
    use std::path::PathBuf;
    use std::sync::Arc;
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    use tokio::net::UnixListener;
    use tokio::sync::Mutex;
    use tokio::task::JoinHandle;

    use super::*;
    use crate::agent_run::AgentPrompt;
    use crate::core::{
        AgentKind, NotesRef, RepoRef, SessionId, Sha256Hex, SshKeyFingerprint, UnixMillis,
    };
    use crate::protocol::framing::write_frame;
    use crate::protocol::{ClientMessage, SignedRunMetadata};
    use crate::vm_git::{AgentVmWorkspaceBootstrap, GitCloneRepo, WorkspaceWarmMode};

    fn sample_request() -> RunAgentRequest {
        RunAgentRequest {
            prompt: AgentPrompt::new("noop"),
            capabilities: vec![],
            purpose: "test".parse().unwrap(),
            output_ref: NotesRef::try_new("refs/notes/writ/agent-outputs").unwrap(),
            session_id: None,
            workspace: None,
            agent_kind: None,
            agent_model: None,
        }
    }

    fn sample_workspace_bootstrap() -> AgentVmWorkspaceBootstrap {
        AgentVmWorkspaceBootstrap {
            repo: GitCloneRepo::new(RepoRef {
                owner: "smaug123".into(),
                name: "writ".into(),
            })
            .unwrap(),
            destination: Some(std::path::PathBuf::from("/workspace/writ")),
            warm: WorkspaceWarmMode::DevShell,
        }
    }

    use crate::test_support::{sample_object_id, sample_signature};

    fn sample_session_id() -> SessionId {
        "00000000-0000-0000-0000-000000000001".parse().unwrap()
    }

    fn sample_signed_metadata() -> SignedRunMetadata {
        SignedRunMetadata {
            run_id: "f2f2f2f2-0000-0000-0000-000000000001".parse().unwrap(),
            session_id: sample_session_id(),
            prompt_sha256: Sha256Hex::try_new(std::iter::repeat_n('a', 64).collect::<String>())
                .unwrap(),
            output_envelope_sha256: Sha256Hex::try_new(
                std::iter::repeat_n('b', 64).collect::<String>(),
            )
            .unwrap(),
            capabilities: vec![],
            exit_code: 0,
            completed_at: UnixMillis::from_millis(1_700_000_000_000),
            signing_key_fingerprint: SshKeyFingerprint::try_new(
                "SHA256:Wn0p0WC9F8bJ35rwTRsLP6w8b9ZsZh4HX0FYpC0Zg",
            )
            .unwrap(),
        }
    }

    /// One-shot test broker bound to a tempdir socket. Holds a queue
    /// of replies; each accepted connection reads one line, decodes
    /// it, records it, then writes the next queued reply. The
    /// `JoinHandle` is kept so tests can await termination after
    /// closing the socket.
    struct StubBroker {
        socket_path: PathBuf,
        requests: Arc<Mutex<Vec<ClientMessage>>>,
        _task: JoinHandle<()>,
        _dir: tempfile::TempDir,
    }

    impl StubBroker {
        async fn start(reply: ServerMessage) -> Self {
            Self::start_with_replies(vec![reply]).await
        }

        async fn start_with_replies(replies: Vec<ServerMessage>) -> Self {
            let dir = tempfile::tempdir().unwrap();
            let socket_path = dir.path().join("writ.sock");
            let listener = UnixListener::bind(&socket_path).unwrap();
            let requests = Arc::new(Mutex::new(Vec::new()));
            let req_clone = Arc::clone(&requests);
            let mut replies = replies.into_iter();
            let task = tokio::spawn(async move {
                while let Ok((stream, _)) = listener.accept().await {
                    let Some(reply) = replies.next() else {
                        return;
                    };
                    let (reader, mut writer) = stream.into_split();
                    let mut reader = BufReader::new(reader);
                    // The daemon's own handshake rule, not a second copy of it.
                    if !crate::server::answer_host_handshake(&mut reader, &mut writer)
                        .await
                        .unwrap_or(false)
                    {
                        continue;
                    }
                    let mut lines = reader.lines();
                    if let Ok(Some(line)) = lines.next_line().await
                        && let Ok(msg) = serde_json::from_str::<ClientMessage>(&line)
                    {
                        req_clone.lock().await.push(msg);
                    }
                    let _ = write_frame(&mut writer, &reply).await;
                    let _ = writer.shutdown().await;
                }
            });
            Self {
                socket_path,
                requests,
                _task: task,
                _dir: dir,
            }
        }

        async fn observed_requests(&self) -> Vec<ClientMessage> {
            self.requests.lock().await.clone()
        }
    }

    /// A stub that behaves like a **daemon too old to know `Hello`**: it
    /// answers every line it cannot decode with `Error` and *keeps reading*,
    /// exactly as `handle_connection` did before the handshake existed. It
    /// records every line it receives, decodable or not.
    ///
    /// This is the fixture for the one guarantee the server-side tests cannot
    /// give, because it is a property of the *client*: that the request is not
    /// pipelined behind the `Hello`. A pipelined request would be read and
    /// acted on by precisely this daemon.
    struct PreHandshakeBroker {
        socket_path: PathBuf,
        lines: Arc<Mutex<Vec<String>>>,
        _task: JoinHandle<()>,
        _dir: tempfile::TempDir,
    }

    impl PreHandshakeBroker {
        async fn start() -> Self {
            let dir = tempfile::tempdir().unwrap();
            let socket_path = dir.path().join("writ.sock");
            let listener = UnixListener::bind(&socket_path).unwrap();
            let lines = Arc::new(Mutex::new(Vec::new()));
            let seen = Arc::clone(&lines);
            let task = tokio::spawn(async move {
                while let Ok((stream, _)) = listener.accept().await {
                    let (reader, mut writer) = stream.into_split();
                    let mut reader = BufReader::new(reader).lines();
                    while let Ok(Some(line)) = reader.next_line().await {
                        seen.lock().await.push(line.clone());
                        // What a pre-handshake daemon does with an unknown
                        // `type` tag: reply `Error`, then loop for the next
                        // line. Never close.
                        let reply = ServerMessage::Error {
                            message: "invalid request: unknown variant `hello`".into(),
                        };
                        if write_frame(&mut writer, &reply).await.is_err() {
                            break;
                        }
                    }
                }
            });
            Self {
                socket_path,
                lines,
                _task: task,
                _dir: dir,
            }
        }
    }

    /// **An old daemon is never sent the request.**
    ///
    /// The handshake's server half stops an old *client*; this is the other
    /// direction, and it is the client's job. A pre-handshake daemon reads
    /// lines in order and acts on each, so a client that wrote its request
    /// alongside the `Hello` would have that request dispatched by the very
    /// daemon that just failed the handshake — the exact failure the handshake
    /// exists to prevent, arrived at through the fix for it.
    ///
    /// The assertion is on what the daemon *received*: exactly one line, the
    /// `Hello`. Remove the early return in `roundtrip` and this sees two.
    #[tokio::test]
    async fn an_old_daemon_is_refused_before_the_request_is_written() {
        let broker = PreHandshakeBroker::start().await;
        let client = WritClient::new(&broker.socket_path);

        let err = client.run_agent(sample_request()).await.unwrap_err();
        assert!(
            matches!(err, WritClientError::ProtocolRefused { .. }),
            "got: {err:?}",
        );

        let seen = broker.lines.lock().await.clone();
        assert_eq!(
            seen.len(),
            1,
            "the request must not be pipelined behind the handshake: {seen:?}",
        );
        let sent: ClientMessage = serde_json::from_str(&seen[0]).unwrap();
        assert_eq!(
            sent,
            ClientMessage::Hello {
                protocol_version: HOST_PROTOCOL_VERSION,
            },
        );
    }

    /// Happy path: client sends `RunAgent`, broker replies
    /// `RunAgentCompleted`, client decodes the structured reply.
    #[tokio::test]
    async fn run_agent_round_trips_completed_reply() {
        let oid = sample_object_id('a');
        let meta = sample_signed_metadata();
        let sig = sample_signature();
        let broker = StubBroker::start(ServerMessage::RunAgentCompleted {
            output_oid: oid.clone(),
            signed_metadata: meta.clone(),
            signature: sig.clone(),
        })
        .await;

        let client = WritClient::new(&broker.socket_path);
        let got = client.run_agent(sample_request()).await.unwrap();
        assert_eq!(got.output_oid, oid);
        assert_eq!(got.signed_metadata, meta);
        assert_eq!(got.signature, sig);

        // The broker actually saw a `RunAgent` framed on one line.
        let seen = broker.observed_requests().await;
        assert_eq!(seen.len(), 1);
        assert!(matches!(seen[0], ClientMessage::RunAgent { .. }));
    }

    /// The request fields make it onto the wire verbatim — purpose
    /// in particular round-trips byte-for-byte so audit reconciliation
    /// downstream can rely on writ never reinterpreting it.
    #[tokio::test]
    async fn run_agent_serializes_request_fields_verbatim() {
        let broker = StubBroker::start(ServerMessage::RunAgentCompleted {
            output_oid: sample_object_id('a'),
            signed_metadata: sample_signed_metadata(),
            signature: sample_signature(),
        })
        .await;

        let mut req = sample_request();
        req.purpose = "plan-stage:abc123".parse().unwrap();
        let client = WritClient::new(&broker.socket_path);
        client.run_agent(req.clone()).await.unwrap();

        let seen = broker.observed_requests().await;
        match &seen[0] {
            ClientMessage::RunAgent {
                purpose,
                output_ref,
                ..
            } => {
                assert_eq!(purpose.as_str(), "plan-stage:abc123");
                assert_eq!(output_ref, &req.output_ref);
            }
            other => panic!("expected RunAgent, got {other:?}"),
        }
    }

    /// Workspace bootstrap on the `RunAgentRequest` lands on the wire
    /// under the `workspace` field of `ClientMessage::RunAgent`, and
    /// the paired `agent_kind` / `agent_model` ride along verbatim.
    /// bailiff's `submit_implement` sets these so the broker
    /// dispatches into the per-run VM arm; a regression
    /// that drops any of the three on the floor would surface here as
    /// a `None` on the captured wire message instead of being noticed
    /// only when the VM dispatch arm rejects the request.
    #[tokio::test]
    async fn run_agent_serializes_workspace_and_agent_identity_verbatim() {
        let broker = StubBroker::start(ServerMessage::RunAgentCompleted {
            output_oid: sample_object_id('a'),
            signed_metadata: sample_signed_metadata(),
            signature: sample_signature(),
        })
        .await;

        let workspace = sample_workspace_bootstrap();
        let mut req = sample_request();
        req.workspace = Some(workspace.clone());
        req.agent_kind = Some(AgentKind::Claude);
        req.agent_model = Some("claude-opus-4-7".into());

        let client = WritClient::new(&broker.socket_path);
        client.run_agent(req).await.unwrap();

        let seen = broker.observed_requests().await;
        match &seen[0] {
            ClientMessage::RunAgent {
                workspace: wire_workspace,
                agent_kind: wire_kind,
                agent_model: wire_model,
                ..
            } => {
                assert_eq!(wire_workspace.as_ref(), Some(&workspace));
                assert_eq!(*wire_kind, Some(AgentKind::Claude));
                assert_eq!(wire_model.as_deref(), Some("claude-opus-4-7"));
            }
            other => panic!("expected RunAgent, got {other:?}"),
        }
    }

    /// A `RunAgentRequest` whose workspace `destination` carries
    /// non-UTF-8 bytes (legal `PathBuf` content on Unix) must come back
    /// as a typed `WritClientError::Serialize`, not a panic from the
    /// `serde_json::to_string` call inside `roundtrip`. The bailiff CLI
    /// validates its `--workspace-destination` flag before constructing
    /// a `RunAgentRequest`, but `WritClient` is a public API and any
    /// other consumer that hands in a non-UTF-8 path must observe an
    /// error variant they can react to without parsing prose.
    #[tokio::test]
    #[cfg(unix)]
    async fn run_agent_returns_serialize_error_for_non_utf8_workspace_destination() {
        use std::ffi::OsString;
        use std::os::unix::ffi::OsStringExt;

        // The broker is wired up but should never actually see a line:
        // the client should fail before writing. `start` is enough — the
        // broker queues one reply that simply goes unused.
        let broker = StubBroker::start(ServerMessage::RunAgentCompleted {
            output_oid: sample_object_id('a'),
            signed_metadata: sample_signed_metadata(),
            signature: sample_signature(),
        })
        .await;

        let bad_destination = PathBuf::from(OsString::from_vec(vec![0xff, 0xfe, 0xfd]));
        let workspace = AgentVmWorkspaceBootstrap {
            repo: GitCloneRepo::new(RepoRef {
                owner: "smaug123".into(),
                name: "writ".into(),
            })
            .unwrap(),
            destination: Some(bad_destination),
            warm: WorkspaceWarmMode::DevShell,
        };

        let mut req = sample_request();
        req.workspace = Some(workspace);
        req.agent_kind = Some(AgentKind::Claude);
        req.agent_model = Some("claude-opus-4-7".into());

        let client = WritClient::new(&broker.socket_path);
        let err = client.run_agent(req).await.unwrap_err();
        assert!(
            matches!(err, WritClientError::Serialize { .. }),
            "expected Serialize, got {err:?}",
        );

        // And the broker must not have received any framed request:
        // `serde_json::to_string` failed before the write hit the wire,
        // so the stub's accept loop sees no line.
        assert!(
            broker.observed_requests().await.is_empty(),
            "client must fail before writing when serialization refuses the message",
        );
    }

    /// A structured `ServerMessage::Error` becomes
    /// `WritClientError::WritError`, not a parse failure: the
    /// message round-trips so callers can surface it.
    #[tokio::test]
    async fn run_agent_surfaces_writ_error_reply() {
        let broker = StubBroker::start(ServerMessage::Error {
            message: "policy denied: missing capability".to_string(),
        })
        .await;
        let client = WritClient::new(&broker.socket_path);
        let err = client.run_agent(sample_request()).await.unwrap_err();
        match err {
            WritClientError::WritError { message } => {
                assert_eq!(message, "policy denied: missing capability")
            }
            other => panic!("expected WritError, got {other:?}"),
        }
    }

    /// A structurally-valid `ServerMessage` that isn't the legal
    /// answer to `RunAgent` becomes `UnexpectedMessage`, distinct
    /// from both decode errors and `WritError`. Callers can react
    /// to "writ violated the protocol" without parsing prose.
    #[tokio::test]
    async fn run_agent_rejects_unexpected_reply_variant() {
        let broker = StubBroker::start(ServerMessage::SessionClosed).await;
        let client = WritClient::new(&broker.socket_path);
        let err = client.run_agent(sample_request()).await.unwrap_err();
        assert!(
            matches!(err, WritClientError::UnexpectedMessage { .. }),
            "expected UnexpectedMessage, got {err:?}"
        );
    }

    /// `UnknownSession` is a typed failure mode, not a protocol bug:
    /// the broker speaks it when a caller-supplied `session_id` doesn't
    /// match any audit row. The client surfaces the id so cleanup can
    /// dispatch on the variant rather than parse prose.
    #[tokio::test]
    async fn run_agent_surfaces_unknown_session_reply() {
        let stale = sample_session_id();
        let broker = StubBroker::start(ServerMessage::UnknownSession { session_id: stale }).await;
        let client = WritClient::new(&broker.socket_path);
        let mut req = sample_request();
        req.session_id = Some(stale);
        let err = client.run_agent(req).await.unwrap_err();
        match err {
            WritClientError::UnknownSession { session_id } => assert_eq!(session_id, stale),
            other => panic!("expected UnknownSession, got {other:?}"),
        }
    }

    /// `ClosedSession` is the racier sibling of `UnknownSession`: a
    /// session that existed at one point but has already been closed.
    /// Same routing — distinct typed variant, id round-trips.
    #[tokio::test]
    async fn run_agent_surfaces_closed_session_reply() {
        let stale = sample_session_id();
        let broker = StubBroker::start(ServerMessage::ClosedSession { session_id: stale }).await;
        let client = WritClient::new(&broker.socket_path);
        let mut req = sample_request();
        req.session_id = Some(stale);
        let err = client.run_agent(req).await.unwrap_err();
        match err {
            WritClientError::ClosedSession { session_id } => assert_eq!(session_id, stale),
            other => panic!("expected ClosedSession, got {other:?}"),
        }
    }

    /// `open_session` returns the broker-minted id and frames an
    /// `OpenSession` message verbatim (label, agent kind, model all
    /// land in the request).
    #[tokio::test]
    async fn open_session_round_trips_session_opened_reply() {
        let session_id = sample_session_id();
        let broker = StubBroker::start(ServerMessage::SessionOpened { session_id }).await;
        let client = WritClient::new(&broker.socket_path);
        let got = client
            .open_session(
                Some("plan-submit:abc".into()),
                Some(AgentKind::Claude),
                Some("claude-test".into()),
            )
            .await
            .unwrap();
        assert_eq!(got, session_id);

        let seen = broker.observed_requests().await;
        match &seen[0] {
            ClientMessage::OpenSession {
                label,
                agent_kind,
                agent_model,
            } => {
                assert_eq!(label.as_deref(), Some("plan-submit:abc"));
                assert_eq!(*agent_kind, Some(AgentKind::Claude));
                assert_eq!(agent_model.as_deref(), Some("claude-test"));
            }
            other => panic!("expected OpenSession, got {other:?}"),
        }
    }

    /// A broker `Error` reply to `OpenSession` becomes `WritError`,
    /// not a parse failure: bailiff's `submit_plan` can surface the
    /// reason without string-matching.
    #[tokio::test]
    async fn open_session_surfaces_writ_error_reply() {
        let broker = StubBroker::start(ServerMessage::Error {
            message: "audit insert failed".into(),
        })
        .await;
        let client = WritClient::new(&broker.socket_path);
        let err = client.open_session(None, None, None).await.unwrap_err();
        match err {
            WritClientError::WritError { message } => assert_eq!(message, "audit insert failed"),
            other => panic!("expected WritError, got {other:?}"),
        }
    }

    /// Any reply that isn't `SessionOpened` (or `Error`) is a
    /// protocol bug — distinct from `WritError` so the caller can
    /// react without parsing prose.
    #[tokio::test]
    async fn open_session_rejects_unexpected_reply_variant() {
        let broker = StubBroker::start(ServerMessage::SessionClosed).await;
        let client = WritClient::new(&broker.socket_path);
        let err = client.open_session(None, None, None).await.unwrap_err();
        assert!(
            matches!(err, WritClientError::UnexpectedMessage { .. }),
            "expected UnexpectedMessage, got {err:?}"
        );
    }

    /// `close_session` returns `Ok(())` on `SessionClosed` and
    /// frames the request with the supplied id.
    #[tokio::test]
    async fn close_session_round_trips_session_closed_reply() {
        let session_id = sample_session_id();
        let broker = StubBroker::start(ServerMessage::SessionClosed).await;
        let client = WritClient::new(&broker.socket_path);
        client.close_session(session_id).await.unwrap();

        let seen = broker.observed_requests().await;
        match &seen[0] {
            ClientMessage::CloseSession {
                session_id: seen_id,
            } => assert_eq!(*seen_id, session_id),
            other => panic!("expected CloseSession, got {other:?}"),
        }
    }

    /// `close_session` distinguishes a structured broker error
    /// ("unknown session") from "writ said something else" — the
    /// caller drives the cleanup retry off the variant, not a string
    /// match.
    #[tokio::test]
    async fn close_session_surfaces_writ_error_reply() {
        let broker = StubBroker::start(ServerMessage::Error {
            message: "session not found".into(),
        })
        .await;
        let client = WritClient::new(&broker.socket_path);
        let err = client.close_session(sample_session_id()).await.unwrap_err();
        assert!(
            matches!(err, WritClientError::WritError { .. }),
            "expected WritError, got {err:?}"
        );
    }

    /// No listener at the configured path is `Connect`, not a panic
    /// or a generic IO error — operators see the path they tried.
    #[tokio::test]
    async fn run_agent_reports_connect_failure_with_path() {
        let dir = tempfile::tempdir().unwrap();
        let missing = dir.path().join("nope.sock");
        let client = WritClient::new(&missing);
        let err = client.run_agent(sample_request()).await.unwrap_err();
        match err {
            WritClientError::Connect { path, .. } => assert_eq!(path, missing),
            other => panic!("expected Connect, got {other:?}"),
        }
    }

    /// Broker accepts the connection, reads the request, then closes
    /// without writing a reply: client distinguishes this from a
    /// transport failure. The stub *must* drain the request line before
    /// dropping — on Linux, dropping with unread data in the receive
    /// queue triggers an RST instead of a clean FIN, which would surface
    /// as `ReadFraming(ConnectionReset)` rather than `ReadEof`.
    #[tokio::test]
    async fn run_agent_reports_eof_when_broker_closes_silently() {
        let dir = tempfile::tempdir().unwrap();
        let socket_path = dir.path().join("writ.sock");
        let listener = UnixListener::bind(&socket_path).unwrap();
        let _task = tokio::spawn(async move {
            if let Ok((stream, _)) = listener.accept().await {
                let (reader, _writer) = stream.into_split();
                let mut lines = BufReader::new(reader).lines();
                let _ = lines.next_line().await;
            }
        });

        let client = WritClient::new(&socket_path);
        let err = client.run_agent(sample_request()).await.unwrap_err();
        assert!(
            matches!(err, WritClientError::ReadEof),
            "expected ReadEof, got {err:?}"
        );
    }

    /// Broker writes bytes that aren't a `ServerMessage`: surfaces as
    /// `ReadDecode`, not `UnexpectedMessage` (which is reserved for
    /// structurally-valid-but-wrong-variant replies).
    #[tokio::test]
    async fn run_agent_reports_decode_failure_on_garbage_reply() {
        let dir = tempfile::tempdir().unwrap();
        let socket_path = dir.path().join("writ.sock");
        let listener = UnixListener::bind(&socket_path).unwrap();
        let _task = tokio::spawn(async move {
            if let Ok((stream, _)) = listener.accept().await {
                let (_r, mut w) = stream.into_split();
                let _ = w.write_all(b"not json at all\n").await;
                let _ = w.shutdown().await;
            }
        });

        let client = WritClient::new(&socket_path);
        let err = client.run_agent(sample_request()).await.unwrap_err();
        assert!(
            matches!(err, WritClientError::ReadDecode { .. }),
            "expected ReadDecode, got {err:?}"
        );
    }

    /// A reply longer than `MAX_LINE_BYTES` without a newline trips
    /// the bounded read — bailiff doesn't OOM if writ misbehaves.
    #[tokio::test]
    async fn run_agent_caps_oversize_reply() {
        let dir = tempfile::tempdir().unwrap();
        let socket_path = dir.path().join("writ.sock");
        let listener = UnixListener::bind(&socket_path).unwrap();
        let _task = tokio::spawn(async move {
            if let Ok((stream, _)) = listener.accept().await {
                let (_r, mut w) = stream.into_split();
                let big = vec![b'x'; MAX_LINE_BYTES + 1024];
                let _ = w.write_all(&big).await;
                let _ = w.shutdown().await;
            }
        });

        let client = WritClient::new(&socket_path);
        let err = client.run_agent(sample_request()).await.unwrap_err();
        assert!(
            matches!(err, WritClientError::ReadFraming { .. }),
            "expected ReadFraming, got {err:?}"
        );
    }
}

#[cfg(test)]
mod end_to_end_tests {
    //! The headline contract test: bailiff sends `RunAgent` over
    //! the writ Unix socket; writ runs the (no-op) child, signs the
    //! envelope, writes it as a Git note in writ's bare repo, and
    //! returns `RunAgentCompleted`. Bailiff then fetches writ's notes
    //! ref into its own bare repo and verifies the signature.
    //!
    //! Every hop is exercised against the real binaries and real
    //! crypto — no mocked socket, no mocked spawner, no mocked git.
    //! The only mock is the GitHub installation-token endpoint, which
    //! `RunAgent` never touches but which `BrokerState` requires a
    //! non-empty registry for.
    use std::sync::Arc;
    use std::time::Duration;

    use tokio::sync::Mutex as AsyncMutex;
    use wiremock::MockServer;

    use super::*;
    use crate::agent_run::{AgentPrompt, sha256_hex};
    use crate::core::{AgentKind, CapabilitySet, NotesRef, RepoRef};
    use crate::notes_repo::NotesRepo;
    use crate::run_envelope::SignedRunEnvelope;
    use crate::run_verify::{AllowedSigners, verify_run_envelope};
    use crate::signing::WritSigningKey;
    use crate::test_support::{SpawnedBroker, cat_run_agent_spawn, claude_broker_state};

    use crate::test_support::ED25519_SIGNING_PEM as SIGNING_PEM;
    use crate::test_support::ED25519_SIGNING_PUB as SIGNING_PUB;

    /// End-to-end socket round-trip.
    ///
    /// What this exercises that the unit tests above and the slice-B5
    /// round-trip (`src/run_verify.rs`) don't:
    /// - `WritClient::run_agent` over a real Unix socket against
    ///   `serve_broker_with_agent_vm`'s real accept loop.
    /// - Full `dispatch_message` `RunAgent` path: spawn `/bin/cat` as
    ///   the noop agent, capture stdout, sign metadata, persist note.
    /// - `NotesRepo::fetch_from_remote` pulling writ's notes ref into
    ///   a separate bailiff-side bare repo via the real `git fetch`.
    /// - `verify_run_envelope` against an `AllowedSigners` parsed from
    ///   the published OpenSSH public key, completing the trust chain.
    ///
    /// A regression anywhere in this chain — protocol framing, JSON
    /// serialisation, spawn config, signing namespace, notes write,
    /// fetch refspec, digest binding, sshsig verification — fails this
    /// test rather than getting caught by a downstream consumer.
    #[tokio::test]
    async fn run_agent_round_trips_over_socket_against_real_broker() {
        // --- Broker bring-up (writ side) ----------------------------
        let tmp = tempfile::tempdir().unwrap();
        let writ_repo = NotesRepo::init_or_open(tmp.path().join("writ-bare")).unwrap();
        let bailiff_repo = NotesRepo::init_or_open(tmp.path().join("bailiff-bare")).unwrap();
        let signing_key = WritSigningKey::from_openssh_pem(SIGNING_PEM).unwrap();
        let github_server = MockServer::start().await;
        let mut state = claude_broker_state(&github_server.uri(), "o");
        state.notes_repo = Some(Arc::new(writ_repo));
        state.signing_key = Some(signing_key.clone());
        state.run_agent_spawn = Some(cat_run_agent_spawn(tmp.path()));
        let state = Arc::new(state);
        let broker_task = SpawnedBroker::start(Arc::clone(&state)).await;
        let socket_path = broker_task.socket_path.clone();

        // --- Client request (bailiff side) --------------------------
        let prompt_text = "noop\n";
        let output_ref = NotesRef::try_new("refs/notes/writ/v1/agent-outputs").unwrap();
        let client = WritClient::new(&socket_path);
        // The host-spawn arm records the run against the caller's session, so
        // the client opens one first — the same thing bailiff's stage runner
        // does before every host-spawn stage.
        let session_id = client
            .open_session(None, Some(AgentKind::Claude), None)
            .await
            .expect("open session");
        let completed = tokio::time::timeout(
            Duration::from_secs(15),
            client.run_agent(RunAgentRequest {
                prompt: AgentPrompt::new(prompt_text),
                capabilities: vec![CapabilitySet::WorkspaceRead {
                    repo: RepoRef {
                        owner: "smaug123".into(),
                        name: "writ".into(),
                    },
                }],
                purpose: "round-trip-test".parse().unwrap(),
                output_ref: output_ref.clone(),
                session_id: Some(session_id),
                workspace: None,
                agent_kind: None,
                agent_model: None,
            }),
        )
        .await
        .expect("round-trip must complete within 15s")
        .expect("RunAgent must succeed");

        // The reply carries writ's signing-key fingerprint and the
        // child's exit status (0 for `cat` reading EOF).
        assert_eq!(
            completed.signed_metadata.signing_key_fingerprint,
            signing_key.fingerprint()
        );
        assert_eq!(completed.signed_metadata.exit_code, 0);
        assert_eq!(
            completed.signed_metadata.prompt_sha256,
            sha256_hex(prompt_text.as_bytes())
        );

        // --- Cross-daemon note transfer (bailiff fetch) -------------
        // Bailiff doesn't open writ's repo directly; it fetches the
        // notes ref into its own bare repo. Using the real `git
        // fetch` from `NotesRepo::fetch_from_remote` here exercises
        // the same code path bailiff will run in production.
        let writ_repo_path = state.notes_repo.as_ref().unwrap().path().to_path_buf();
        let output_oid = completed.output_oid.clone();
        let body = {
            let bailiff = Arc::new(AsyncMutex::new(bailiff_repo));
            let bailiff_clone = Arc::clone(&bailiff);
            let writ_repo_path_clone = writ_repo_path.clone();
            let output_ref_clone = output_ref.clone();
            let oid_clone = output_oid.clone();
            // `NotesRepo` operations are blocking (they shell out to
            // git); wrap in `spawn_blocking` so we don't stall the
            // tokio runtime. A short async lock keeps the
            // single-writer invariant on bailiff's repo.
            tokio::task::spawn_blocking(move || {
                let bailiff = bailiff_clone.blocking_lock();
                bailiff
                    .fetch_from_remote(
                        &writ_repo_path_clone,
                        &["+refs/notes/writ/v1/*:refs/notes/writ/v1/*"],
                    )
                    .expect("bailiff must fetch writ's notes ref");
                bailiff
                    .read_note(&output_ref_clone, &oid_clone)
                    .expect("bailiff must read the fetched note")
            })
            .await
            .unwrap()
        };

        // --- Verification (bailiff side) ----------------------------
        // The verifier sees only the bytes that survived the round
        // trip — none of the in-memory `completed` values. If any hop
        // (envelope encoding, note storage, git fetch) had silently
        // mangled the payload, the digest binding inside the envelope
        // would catch it.
        let envelope = SignedRunEnvelope::from_bytes(&body).unwrap();
        let allowed = AllowedSigners::from_openssh_lines(SIGNING_PUB).unwrap();
        verify_run_envelope(&envelope, &allowed)
            .expect("fetched envelope must verify under writ's published key");

        // And the verified envelope's metadata is byte-identical to
        // what writ returned on the wire — the wire shape and the
        // persisted shape agree.
        assert_eq!(envelope.metadata, completed.signed_metadata);
        assert_eq!(envelope.signature, completed.signature);

        broker_task.stop().await;
    }

    /// A prompt at the high end of the `MAX_AGENT_PROMPT_BYTES`
    /// ceiling — and dominated by ASCII control characters, so
    /// `serde_json` expands every byte to a 6-character `\u00XX`
    /// escape — fits through the framing layer without being
    /// clipped by `read_line_bounded`. Pins the cross-end agreement
    /// that `MAX_LINE_BYTES` accommodates the *worst-case* serialized
    /// size of a wire-valid `AgentPrompt`, not just the raw byte
    /// length, so a prompt that the prompt validator accepts is
    /// always a frame the broker accepts.
    #[tokio::test]
    async fn run_agent_carries_large_prompt_through_framing() {
        let tmp = tempfile::tempdir().unwrap();
        let writ_repo = NotesRepo::init_or_open(tmp.path().join("writ-bare")).unwrap();
        let signing_key = WritSigningKey::from_openssh_pem(SIGNING_PEM).unwrap();
        let github_server = MockServer::start().await;
        let mut state = claude_broker_state(&github_server.uri(), "o");
        state.notes_repo = Some(Arc::new(writ_repo));
        state.signing_key = Some(signing_key.clone());
        state.run_agent_spawn = Some(cat_run_agent_spawn(tmp.path()));
        let state = Arc::new(state);
        let broker_task = SpawnedBroker::start(Arc::clone(&state)).await;
        let socket_path = broker_task.socket_path.clone();

        // 1 MiB minus a small margin (control char `\u{0001}` is one
        // byte raw, but the prompt validator counts raw bytes; the
        // margin protects against any future tightening of the
        // ceiling). Every byte is `\u{0001}`, which serde_json
        // escapes as the 6-character literal \u0001 — exactly the 6:1
        // worst-case expansion the cap is sized for.
        let big = "\u{0001}".repeat(crate::agent_run::MAX_AGENT_PROMPT_BYTES - 4096);
        let prompt = AgentPrompt::new(&big);
        let output_ref = NotesRef::try_new("refs/notes/writ/v1/agent-outputs").unwrap();
        let client = WritClient::new(&socket_path);
        let session_id = client
            .open_session(None, Some(AgentKind::Claude), None)
            .await
            .expect("open session");
        let completed = tokio::time::timeout(
            Duration::from_secs(30),
            client.run_agent(RunAgentRequest {
                prompt,
                capabilities: vec![CapabilitySet::WorkspaceRead {
                    repo: RepoRef {
                        owner: "smaug123".into(),
                        name: "writ".into(),
                    },
                }],
                purpose: "large-prompt".parse().unwrap(),
                output_ref,
                session_id: Some(session_id),
                workspace: None,
                agent_kind: None,
                agent_model: None,
            }),
        )
        .await
        .expect("large-prompt round-trip must complete within 30s")
        .expect("large-prompt RunAgent must succeed");
        assert_eq!(completed.signed_metadata.exit_code, 0);
        assert_eq!(
            completed.signed_metadata.prompt_sha256,
            sha256_hex(big.as_bytes())
        );

        broker_task.stop().await;
    }
}
