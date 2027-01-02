//! Run an agent on the host or in a dedicated VM. All runs share [`AgentRunSlots`].
//! Both forms of [`ClientMessage::RunAgent`] sign the result and save it in Writ's
//! notes repository.

use super::*;
use std::num::NonZeroUsize;

// Start the timeout after VM startup, when we begin waiting for the guest's result.
const RUN_AGENT_VM_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30 * 60);
/// How often to check the audit log for the result that the guest uploads.
pub(super) const RUN_AGENT_VM_POLL_INTERVAL: std::time::Duration =
    std::time::Duration::from_millis(500);

/// Maximum number of host and VM runs that can execute together by default.
pub const DEFAULT_MAX_CONCURRENT_AGENT_RUNS: NonZeroUsize = NonZeroUsize::new(2).unwrap();

/// Extra runs the daemon accepts by default once all execution slots are busy.
pub const DEFAULT_MAX_PENDING_AGENT_RUNS: NonZeroUsize = NonZeroUsize::new(64).unwrap();

/// Limits shared by every way of starting an agent on this broker.
///
/// With a limit of two and a queue limit of three, at most two runs execute
/// together. The broker can hold five runs in total. A sixth request fails
/// immediately with [`AgentRunQueueFull`]. Accepted runs wait for an execution slot
/// without a timeout.
///
/// The execution slot lasts until the host run ends or the VM session is removed. A
/// reply accepting a VM run can arrive before the run takes its slot.
#[derive(Clone, Debug)]
pub struct AgentRunSlots {
    // Count admitted runs in one operation and keep counting them while they
    // execute. Counting waiters separately would let a caller race the move from
    // the queue into a slot.
    admitted: Arc<tokio::sync::Semaphore>,
    // Taking this permit also requires holding an admission for the same run.
    slots: Arc<tokio::sync::Semaphore>,
    limit: NonZeroUsize,
    queue_limit: NonZeroUsize,
}

impl AgentRunSlots {
    /// Allow up to `limit` runs to execute and `limit + queue_limit` runs in total.
    /// Returns [`AgentRunSlotsError`] if either value or their sum exceeds the
    /// semaphore's capacity.
    pub fn new(limit: NonZeroUsize, queue_limit: NonZeroUsize) -> Result<Self, AgentRunSlotsError> {
        // Check the fields separately so the error names the setting to change.
        for (field, value) in [
            ("max_concurrent_agent_runs", limit),
            ("max_pending_agent_runs", queue_limit),
        ] {
            if value.get() > tokio::sync::Semaphore::MAX_PERMITS {
                return Err(AgentRunSlotsError::AboveMaxPermits {
                    field,
                    limit: value,
                    max: tokio::sync::Semaphore::MAX_PERMITS,
                });
            }
        }
        let admitted = limit
            .get()
            .checked_add(queue_limit.get())
            .filter(|total| *total <= tokio::sync::Semaphore::MAX_PERMITS)
            .ok_or(AgentRunSlotsError::TotalAboveMaxPermits {
                limit,
                queue_limit,
                max: tokio::sync::Semaphore::MAX_PERMITS,
            })?;
        Ok(Self {
            admitted: Arc::new(tokio::sync::Semaphore::new(admitted)),
            slots: Arc::new(tokio::sync::Semaphore::new(limit.get())),
            limit,
            queue_limit,
        })
    }

    /// Maximum number of runs executing at once.
    pub fn limit(&self) -> NonZeroUsize {
        self.limit
    }

    /// How many additional runs the broker can accept beyond its execution limit.
    pub fn queue_limit(&self) -> NonZeroUsize {
        self.queue_limit
    }

    /// How many execution slots are currently free. An accepted run may already be
    /// waiting for one. This is a snapshot for reporting and cannot reserve
    /// capacity.
    pub fn available(&self) -> usize {
        self.slots.available_permits()
    }

    /// How many more runs the broker could accept at this instant, accounting for
    /// both queued and executing runs.
    pub fn admission_available(&self) -> usize {
        self.admitted.available_permits()
    }

    /// Reserve a place for a validated run. If the broker already holds `limit +
    /// queue_limit` runs, return [`AgentRunQueueFull`] immediately.
    pub(crate) fn enqueue(&self) -> Result<AgentRunQueuePlace, AgentRunQueueFull> {
        match Arc::clone(&self.admitted).try_acquire_owned() {
            Ok(admission) => Ok(AgentRunQueuePlace {
                admission,
                slots: Arc::clone(&self.slots),
            }),
            Err(tokio::sync::TryAcquireError::NoPermits) => Err(AgentRunQueueFull {
                limit: self.limit,
                queue_limit: self.queue_limit,
            }),
            // Owned by `BrokerState` and never closed, exactly like `slots`.
            Err(tokio::sync::TryAcquireError::Closed) => {
                unreachable!("the agent-run admission semaphore is never closed")
            }
        }
    }
}

impl AgentRunSlots {
    /// Count a run that is already going, such as one whose VM couldn't be stopped. Unlike
    /// a new run, it can't be refused or made to wait, so there may be more runs than the
    /// limits allow. No new run is accepted or started until enough of them have ended.
    pub(crate) fn count_existing_run(&self) -> ExistingAgentRun {
        ExistingAgentRun {
            _slot: hold_permit(&self.slots),
            _admission: hold_permit(&self.admitted),
        }
    }
}

/// Hold one permit until the returned sender is dropped. If none is free, take the next
/// one that is.
fn hold_permit(
    semaphore: &Arc<tokio::sync::Semaphore>,
) -> tokio::sync::oneshot::Sender<std::convert::Infallible> {
    use futures_util::FutureExt as _;
    let (release, mut released) = tokio::sync::oneshot::channel();
    let mut permit = Box::pin(Arc::clone(semaphore).acquire_owned());
    // The semaphore serves callers in the order in which they first asked, so ask now and
    // not when the task below gets to run. Without `unconstrained`, Tokio might put this off
    // because the current task has been busy for too long.
    let ready = tokio::task::unconstrained(permit.as_mut()).now_or_never();
    tokio::spawn(async move {
        let permit = match ready {
            Some(permit) => permit,
            None => tokio::select! {
                permit = permit => permit,
                _ = &mut released => return,
            },
        };
        let _ = released.await;
        drop(permit);
    });
    release
}

/// Counts an existing run towards the limits until it is dropped.
#[derive(Debug)]
pub(crate) struct ExistingAgentRun {
    _slot: tokio::sync::oneshot::Sender<std::convert::Infallible>,
    _admission: tokio::sync::oneshot::Sender<std::convert::Infallible>,
}

impl Default for AgentRunSlots {
    fn default() -> Self {
        Self::new(
            DEFAULT_MAX_CONCURRENT_AGENT_RUNS,
            DEFAULT_MAX_PENDING_AGENT_RUNS,
        )
        .expect("the built-in defaults are far below the semaphore's ceiling")
    }
}

/// A place reserved for one run. Wait for an execution slot or drop the place to
/// return capacity to the broker.
#[derive(Debug)]
pub(crate) struct AgentRunQueuePlace {
    // Move the admission into the slot when execution begins so it lasts until the
    // run ends.
    admission: tokio::sync::OwnedSemaphorePermit,
    slots: Arc<tokio::sync::Semaphore>,
}

impl AgentRunQueuePlace {
    /// Wait as long as necessary for an execution slot. Cancelling this wait
    /// releases the reserved place.
    pub(crate) async fn wait_for_slot(self) -> AgentRunSlot {
        let slot = Arc::clone(&self.slots)
            .acquire_owned()
            .await
            // The semaphore is owned by `BrokerState` and never closed;
            // `acquire_owned` fails only on a closed semaphore.
            .expect("the agent-run semaphore is never closed");
        AgentRunSlot {
            _slot: slot,
            _admission: self.admission,
        }
    }
}

/// A configured run limit or the combined total exceeds what the broker can
/// represent.
#[derive(Debug, thiserror::Error, Eq, PartialEq)]
pub enum AgentRunSlotsError {
    #[error(
        "{field} is {limit}, above the maximum this daemon can \
         represent ({max}); a limit that large is not a bound in any case"
    )]
    AboveMaxPermits {
        field: &'static str,
        limit: NonZeroUsize,
        max: usize,
    },
    #[error(
        "max_concurrent_agent_runs ({limit}) and max_pending_agent_runs \
         ({queue_limit}) together exceed the maximum this daemon can represent \
         ({max}); writd bounds the two as one admission count, so it is their \
         sum that has to fit"
    )]
    TotalAboveMaxPermits {
        limit: NonZeroUsize,
        queue_limit: NonZeroUsize,
        max: usize,
    },
}

/// The broker reached its limit for queued and executing runs. It did not start or
/// record this run. Try again later.
#[derive(Debug, thiserror::Error, Eq, PartialEq, Clone, Copy)]
#[error(
    "writd will not queue this agent run: it is already running up to {limit} \
     and holding {queue_limit} more waiting, which is the configured maximum \
     (max_concurrent_agent_runs = {limit}, max_pending_agent_runs = \
     {queue_limit}). Nothing was started and nothing was recorded — this request \
     failed outright, so retry it later rather than waiting on it."
)]
pub struct AgentRunQueueFull {
    limit: NonZeroUsize,
    queue_limit: NonZeroUsize,
}

/// Keep this value for the entire run. Dropping it releases both the execution slot
/// and the reserved place. For a VM, store it with the running session because the
/// request handler can return before the VM stops.
#[derive(Debug)]
pub(crate) struct AgentRunSlot {
    _slot: tokio::sync::OwnedSemaphorePermit,
    _admission: tokio::sync::OwnedSemaphorePermit,
}

fn run_agent_not_configured(component: &str) -> ServerMessage {
    ServerMessage::Error {
        message: format!(
            "RunAgent dispatch is not configured: {component} is unset; \
             writd needs notes_repo + signing_key + run_agent_spawn to serve RunAgent"
        ),
    }
}

/// Handle a synchronous agent request. A workspace selects a dedicated VM.
/// Otherwise start the configured host command in the caller's open session. Both
/// paths record the purpose, sign the result with the requested capabilities and
/// store the output under `output_ref` in Writ's own repository.
#[allow(clippy::too_many_arguments)]
pub(super) async fn run_agent<S: SecretStore + Send + Sync + 'static>(
    state: &Arc<BrokerState<S>>,
    prompt: AgentPrompt,
    capabilities: Vec<crate::core::CapabilitySet>,
    purpose: crate::agent_run::RunPurpose,
    output_ref: NotesRef,
    request_session_id: Option<SessionId>,
    workspace: Option<crate::vm_git::AgentVmWorkspaceBootstrap>,
    agent_kind: Option<crate::core::AgentKind>,
    agent_model: Option<String>,
    agent_vm: Option<&Arc<crate::agent_vm_daemon::AgentVmDaemon>>,
) -> ServerMessage {
    // VM1 invariant: a `WorkspaceWrite` capability is only meaningful
    // when the request also carries a workspace bootstrap, because the
    // host-spawn path has no cwd for the agent to mutate. Reject the
    // lie before any state work happens — an unconfigured broker still
    // fails here rather than masking the gate with a not-configured
    // message. When `workspace` is `Some`, route to the per-run VM
    // dispatch; the host-spawn path below is for read-only or
    // prompt-only runs that have no checkout to operate on.
    let needs_workspace = capabilities
        .iter()
        .any(|c| matches!(c, crate::core::CapabilitySet::WorkspaceWrite { .. }));
    match (needs_workspace, workspace) {
        (true, None) => {
            return ServerMessage::Error {
                message: "RunAgent: WorkspaceWrite capability requires a workspace bootstrap"
                    .into(),
            };
        }
        (_, Some(ws)) => {
            return run_agent_in_vm(
                state,
                agent_vm,
                prompt,
                capabilities,
                purpose,
                output_ref,
                request_session_id,
                ws,
                agent_kind,
                agent_model,
            )
            .await;
        }
        (false, None) => {}
    }

    let Some(notes_repo) = state.notes_repo.clone() else {
        return run_agent_not_configured("notes_repo");
    };
    let Some(signing_key) = state.signing_key.clone() else {
        return run_agent_not_configured("signing_key");
    };
    let Some(spawn_config) = state.run_agent_spawn.clone() else {
        return run_agent_not_configured("run_agent_spawn");
    };

    // The host-spawn arm requires an open audit session, because the run it
    // is about to perform must be recorded and an `agent_run` row's
    // `session_id` is a foreign key onto `session`; an envelope stamped with
    // a session that was never opened would claim a session no verifier
    // could resolve. Reject unknown / already-closed sessions before we
    // spawn, for the same reason.
    let Some(session_id) = request_session_id else {
        return ServerMessage::Error {
            message: "RunAgent: host-spawn dispatch requires session_id; \
                      open a session first so the run can be recorded against it"
                .into(),
        };
    };
    let session = match state.audit.get_session(session_id) {
        Ok(Some(session)) if session.closed_at.is_none() => session,
        Ok(Some(_)) => return ServerMessage::ClosedSession { session_id },
        Ok(None) => return ServerMessage::UnknownSession { session_id },
        Err(err) => {
            return ServerMessage::Error {
                message: format!("RunAgent: read session {session_id}: {err}"),
            };
        }
    };
    // Agent identity for the row is the *configured* one: this arm spawns one
    // binary, and the operator who chose it is the only party who knows what
    // it is. The session's kind and the request's are both declarations by a
    // caller that cannot see the daemon's configuration, so neither can stand
    // in — taking the row's value from the session would let writd record
    // "Codex ran" while spawning Claude, and bailiff's `--agent` defaults to
    // claude whether or not that is what writd spawns.
    //
    // They must still *agree*, because the session's kind is not inert: it
    // routes credential mints to a GitHub App. A session claiming an identity
    // the daemon cannot run is a caller working from a false picture, so
    // refuse it here rather than let it mint as one agent and run as another.
    let Some(session_agent_kind) = session.agent_kind else {
        return missing_agent_kind_for_registry_response();
    };
    let spawn_agent_kind = spawn_config.agent_kind;
    if session_agent_kind != spawn_agent_kind {
        return ServerMessage::Error {
            message: format!(
                "RunAgent: session {session_id} was opened for {session_agent_kind}, \
                 but this daemon's host-spawn agent is {spawn_agent_kind}; \
                 open the session with the agent writd is configured to run",
            ),
        };
    }
    if let Some(requested) = agent_kind
        && requested != spawn_agent_kind
    {
        return ServerMessage::Error {
            message: format!(
                "RunAgent: agent_kind {requested} is not this daemon's host-spawn \
                 agent ({spawn_agent_kind})",
            ),
        };
    }

    let run_id = AgentRunId::new();

    // Built before the queue, not after it. `AgentProcessPlan::new` rejects a
    // spawn command this daemon cannot run — a configuration error whose answer
    // does not depend on capacity — and a request whose fate is already decided
    // should not wait behind other people's agents to hear it. That wait has no
    // bound on this path, and the runs ahead of it may be VM sessions that only
    // a human ends.
    let plan = match crate::agent_run::AgentProcessPlan::new(
        run_id,
        spawn_config.command.clone(),
        spawn_config.args.iter().map(std::ffi::OsString::from),
    ) {
        // The capture cap matches the envelope cap so the file on disk is
        // exactly what the envelope carries — see
        // `crate::agent_run_envelope`'s note on the two stacking caps.
        Ok(plan) => {
            let plan = plan.with_max_stream_capture_bytes(MAX_RUN_AGENT_STREAM_BYTES as u64);
            // Absent by default, and absent means the run is genuinely
            // unbounded — see `RunAgentDaemonConfig::spawn_timeout_secs`.
            match spawn_config.timeout {
                Some(timeout) => plan.with_timeout(timeout),
                None => plan,
            }
        }
        // No audit row to abandon: nothing has been recorded yet, which is the
        // other half of why this belongs before the queue.
        Err(err) => {
            return ServerMessage::Error {
                message: format!(
                    "RunAgent: agent command {}: {err}",
                    spawn_config.command.display()
                ),
            };
        }
    };

    // Every precondition is settled, so from here the run is going to happen and
    // the only question is when — unless writd is holding as many runs as it
    // will, in which case the answer is that it will not happen, delivered now.
    // This caller can afford to be told: it is holding a connection open, so an
    // error reaches it, where a place in an unbounded queue would not.
    let place = match state.agent_run_slots.enqueue() {
        Ok(place) => place,
        Err(full) => {
            return ServerMessage::Error {
                message: format!("RunAgent: {full}"),
            };
        }
    };

    // Wait for a slot before the audit row rather than after: a row recorded now
    // would claim a run that has not started, and `requested_at` would date the
    // request rather than the run.
    //
    // Unbounded, and that is still right with a queue bound in front of it: a
    // host run ends by itself, so the queue this caller joined drains without
    // anyone intervening. What the bound changed is whether it could be joined,
    // not how long a place in it is worth waiting on.
    //
    // Held until this function returns, which is when the child has exited and
    // its note is written.
    let _slot = place.wait_for_slot().await;

    // The session was open when this request arrived. That wait has no bound, so
    // by now another connection may have closed it — and the caller deserves to
    // hear *that*, not a generic error. `begin_effect` below does refuse a closed
    // session, but it refuses it as an opaque audit failure, so a client that
    // waited minutes would lose the typed `ClosedSession` it could have acted on.
    match state.audit.get_session(session_id) {
        Ok(Some(session)) if session.closed_at.is_none() => {}
        Ok(Some(_)) => return ServerMessage::ClosedSession { session_id },
        Ok(None) => return ServerMessage::UnknownSession { session_id },
        Err(err) => {
            return ServerMessage::Error {
                message: format!("RunAgent: re-read session {session_id}: {err}"),
            };
        }
    }

    let prompt_summary = prompt.summary();
    let prompt_sha256 = prompt_summary.sha256_hex.clone();

    // Two-phase, request row first: the row commits before the child starts,
    // so a run interrupted by a crash is visible as an unpaired request rather
    // than as nothing at all. The VM arm records its row at launch for the
    // same reason. Every path below either `complete`s the guard with a
    // truthful outcome or `abandon`s it.
    let recorded = match state
        .audit
        .begin_effect::<crate::audit::AgentRunAuditTable>(&crate::audit::AgentRunAuditRecord {
            run_id,
            session_id,
            requested_at: UnixMillis::now(),
            agent_kind: spawn_agent_kind,
            prompt: prompt_summary,
            correlation_id: None,
            purpose: Some(purpose),
        }) {
        Ok(recorded) => recorded,
        Err(err) => {
            return ServerMessage::Error {
                message: format!("RunAgent: record agent run: {err}"),
            };
        }
    };

    // `run_agent_process` is blocking (it spawns, writes the prompt, and joins
    // two capture threads), so it goes to the blocking pool rather than
    // stalling this reactor thread for the length of an agent run.
    //
    // **What one in-flight host run costs**, since agent runs are long and
    // this arm has no timeout of its own (`RUN_AGENT_VM_TIMEOUT` bounds only
    // the VM arm): one thread from tokio's blocking pool — 512 by default,
    // shared with every other `spawn_blocking` in the daemon, including the
    // notes write below — plus the two OS threads the helper uses for the
    // captures, plus the child, all for the run's full duration. So N
    // concurrent host runs hold N of those 512 and 2N OS threads, and a hung
    // agent holds its share until the daemon restarts.
    //
    // N is bounded by the `agent_run_slots` place taken above: past the
    // limit, a caller is told "too many in flight" on the wire rather than
    // queued without bound.
    let log_root = spawn_config.log_root.as_path().to_path_buf();
    let captured = tokio::task::spawn_blocking(move || {
        crate::agent_run::run_agent_process(&plan, &prompt, &log_root)
    })
    .await;
    let capture = match captured {
        Ok(Ok(capture)) => capture,
        // The agent itself is already killed and reaped by the runner's guard;
        // any process it forked is not, here or on the success path (see
        // `ChildGuard`). The run did not reach a terminal status we can
        // describe, so there is no truthful outcome to record: fabricating one
        // would consume the run
        // id's only outcome slot with a lie. Leave the request row unpaired,
        // which is what an unfinished run looks like. Note that the generic
        // boot scan does *not* range over `agent_run` (an unpaired row there
        // is indistinguishable from a run still in flight, so it would
        // false-positive on every live run) — resolving these belongs to the
        // agent-run lifecycle.
        Ok(Err(err)) => {
            recorded.abandon();
            return ServerMessage::Error {
                message: format!(
                    "RunAgent: run agent {}: {err}",
                    spawn_config.command.display()
                ),
            };
        }
        Err(err) => {
            recorded.abandon();
            return ServerMessage::Error {
                message: format!("RunAgent: agent run task failed: {err}"),
            };
        }
    };

    let outcome = crate::audit::AgentRunOutcomeAuditRecord {
        completed_at: UnixMillis::now(),
        outcome: capture.to_outcome(),
    };
    // Record the outcome before signing: the row is writ's record of what
    // happened, the note is an artefact derived from it. A note signed
    // against an outcome the log never accepted would be the one ordering
    // that leaves the two disagreeing.
    if let Err(err) = recorded.complete(&outcome) {
        return ServerMessage::Error {
            message: format!("RunAgent: record agent run outcome: {err}"),
        };
    }

    sign_and_store_run(
        &notes_repo,
        &signing_key,
        &outcome,
        session_id,
        prompt_sha256,
        capabilities,
        output_ref,
    )
    .await
}

/// Build and sign the finished run's metadata, save its output envelope as a Git
/// note and return the blob ID and detached signature.
async fn sign_and_store_run(
    notes_repo: &Arc<crate::notes_repo::NotesRepo>,
    signing_key: &crate::signing::WritSigningKey,
    outcome: &crate::audit::AgentRunOutcomeAuditRecord,
    session_id: SessionId,
    prompt_sha256: Sha256Hex,
    capabilities: Vec<crate::core::CapabilitySet>,
    output_ref: NotesRef,
) -> ServerMessage {
    let materialised = match crate::agent_run_envelope::materialize_signed_run_envelope(
        outcome,
        session_id,
        prompt_sha256,
        capabilities,
        signing_key,
    )
    .await
    {
        Ok(materialised) => materialised,
        Err(err) => {
            return ServerMessage::Error {
                message: format!("RunAgent: materialise signed envelope: {err}"),
            };
        }
    };

    // Seed the note's target OID with the run id bytes so each run gets
    // a distinct attachment object. The seed carries no payload — the
    // signed envelope itself lives in the note body, per the slice-B
    // durability decision (envelope in body, not a separate blob).
    let run_id_seed = outcome.outcome.run_id.to_string().into_bytes();
    let envelope_bytes = materialised.envelope_bytes;
    let metadata = materialised.envelope.metadata;
    let signature = materialised.envelope.signature;

    // Write the note, then give the repo the chance to pack itself. Both happen
    // on the one blocking-pool thread: the compaction takes the same per-repo
    // mutex the write just released, so running it here rather than in a second
    // `spawn_blocking` costs no extra pool slot and cannot interleave with
    // another writer of this repo in this process.
    //
    // Compaction is deliberately *after* the write and reported separately.
    // Writ suppresses git's background auto-maintenance in the repos it owns, so
    // this is the only thing that ever packs them; but by the time it runs the
    // envelope is already durable, and a housekeeping failure must not turn a
    // completed agent run into an error response the caller cannot act on.
    let write_result = {
        let notes_repo = Arc::clone(notes_repo);
        tokio::task::spawn_blocking(move || {
            let oid = notes_repo.write_note(&output_ref, &run_id_seed, &envelope_bytes)?;
            Ok::<_, crate::notes_repo::NotesRepoError>((oid, notes_repo.compact_if_needed()))
        })
        .await
    };
    let (output_oid, compaction) = match write_result {
        Ok(Ok(pair)) => pair,
        Ok(Err(err)) => {
            return ServerMessage::Error {
                message: format!("RunAgent: write signed-run note: {err}"),
            };
        }
        Err(err) => {
            return ServerMessage::Error {
                message: format!("RunAgent: notes-write task failed: {err}"),
            };
        }
    };
    match compaction {
        Ok(crate::notes_repo::CompactionOutcome::Skipped { .. }) => {}
        Ok(crate::notes_repo::CompactionOutcome::Compacted {
            before,
            after,
            trigger,
        }) => {
            // Both readings, because "gc succeeded" and "gc helped" are
            // different claims and only the pair distinguishes them — and the
            // trigger, because which axis fired is the difference between a repo
            // that writes a lot and one that fetches a lot.
            tracing::info!(
                trigger = %trigger,
                loose_objects_before = before.loose_objects.get(),
                loose_objects_after = after.loose_objects.get(),
                packs_before = before.packs.get(),
                packs_after = after.packs.get(),
                "compacted writ's notes repo"
            );
        }
        // A pause an operator should be able to see, because the repo may want
        // packing and is not getting it. Logged every time rather than once, so
        // the condition is visible for as long as it lasts.
        Ok(crate::notes_repo::CompactionOutcome::Deferred { retry_in }) => {
            tracing::info!(
                retry_in_secs = retry_in.as_secs(),
                "deferred compaction of writ's notes repo after a recent failure"
            );
        }
        // Worth an operator's attention rather than silence: this is the only
        // thing that packs the repo, so a failure that persists means the loose
        // objects grow without bound.
        Err(err) => {
            tracing::warn!(
                error = %err,
                "could not compact writ's notes repo; loose objects will keep accumulating"
            );
        }
    }

    ServerMessage::RunAgentCompleted {
        output_oid,
        signed_metadata: metadata,
        signature,
    }
}

/// Run the agent in a VM with its own audit session. The caller must supply a
/// workspace, agent kind and model, and omit the session ID. After startup, wait
/// for the guest to report its result and stop the VM even if waiting or signing
/// fails.
#[allow(clippy::too_many_arguments)]
async fn run_agent_in_vm<S: SecretStore + Send + Sync + 'static>(
    state: &Arc<BrokerState<S>>,
    agent_vm: Option<&Arc<crate::agent_vm_daemon::AgentVmDaemon>>,
    prompt: AgentPrompt,
    capabilities: Vec<crate::core::CapabilitySet>,
    purpose: crate::agent_run::RunPurpose,
    output_ref: NotesRef,
    request_session_id: Option<SessionId>,
    workspace: crate::vm_git::AgentVmWorkspaceBootstrap,
    agent_kind: Option<crate::core::AgentKind>,
    agent_model: Option<String>,
) -> ServerMessage {
    if request_session_id.is_some() {
        return ServerMessage::Error {
            message: "RunAgent: VM mode mints its own audit session; \
                      caller must not supply session_id alongside a workspace bootstrap"
                .into(),
        };
    }

    let Some(agent_vm) = agent_vm else {
        return ServerMessage::Error {
            message: "RunAgent: agent VM runtime is not configured; \
                      the broker config needs an agent_vm.vm_http section"
                .into(),
        };
    };
    let Some(agent_kind) = agent_kind else {
        return ServerMessage::Error {
            message: "RunAgent: VM mode requires agent_kind".into(),
        };
    };
    let Some(agent_model) = agent_model else {
        return ServerMessage::Error {
            message: "RunAgent: VM mode requires agent_model".into(),
        };
    };

    let Some(notes_repo) = state.notes_repo.clone() else {
        return run_agent_not_configured("notes_repo");
    };
    let Some(signing_key) = state.signing_key.clone() else {
        return run_agent_not_configured("signing_key");
    };

    // No slot is taken here, deliberately. Every VM run — this arm's and
    // `StartAgentRun`'s — goes through `start_agent_run_session`, which acquires
    // one and hands it to the running session, so the slot is released when the
    // VM is torn down rather than when a request handler returns. That matters
    // because `StartAgentRun` answers as soon as the VM is up and the session
    // outlives its request entirely.
    //
    // Acquiring again here would be worse than redundant: this arm would hold
    // two slots for one run, and at the default limit of two a single request
    // would exhaust the bound and then wait forever for the slot it is itself
    // blocking.
    let prompt_bytes = prompt.as_bytes().to_vec();
    let prompt_sha256 = sha256_hex(&prompt_bytes);

    let started = match agent_vm
        .start_agent_run_session(
            Arc::clone(state),
            None,
            agent_kind,
            agent_model,
            workspace,
            prompt,
            // The VM arm carries no correlation id: `RunAgent` has no such
            // field. The two tags come from different RPCs, which is what
            // `AgentRunTags` makes explicit at each call site.
            crate::agent_vm_daemon::AgentRunTags {
                correlation_id: None,
                purpose: Some(purpose),
            },
        )
        .await
    {
        Ok(s) => s,
        Err(err) => {
            // Start failed: the lifecycle never registered a managed
            // VM (the `Err` arm of `start_agent_run_session` already
            // closes the audit session on failure), so there's
            // nothing to tear down here.
            return ServerMessage::Error {
                message: format!("RunAgent: start agent VM run: {err}"),
            };
        }
    };

    let session_id = started.session_id();
    let run_id = started.run_id();

    // After `start_agent_run_session` returns Ok, the VM is live with
    // an open audit session and broker token. Every return path below
    // must funnel through `stop_session` so a completed (or
    // timed-out) run can't leave a guest holding broker authority
    // until daemon restart. This is the trust-boundary invariant the
    // VM design rests on: a finished run is no longer authorised.
    let response = run_agent_in_vm_after_start(
        &state.audit,
        &notes_repo,
        &signing_key,
        session_id,
        run_id,
        prompt_sha256,
        capabilities,
        output_ref,
    )
    .await;

    if let Err(err) = agent_vm.stop_session(state, session_id).await {
        tracing::error!(
            session_id = %session_id,
            run_id = %run_id,
            error = %err,
            "stop agent VM session after RunAgent dispatch failed",
        );
        // A successful envelope is moot if the guest is still
        // authorised: the trust boundary says "a finished RunAgent
        // returns a guest with no live broker authority." Surface the
        // cleanup failure as an Error so the caller can't read
        // `RunAgentCompleted` as a clean shutdown — the signed note
        // is still on disk for the operator to retrieve via audit,
        // but the wire response no longer asserts a fully-torn-down
        // run. Operator action is required: daemon reconcile (or
        // restart) will clean up the dangling session/state.
        return ServerMessage::Error {
            message: format!(
                "RunAgent: stop agent VM session {session_id} (run {run_id}) failed: {err}; \
                 the managed VM may still hold broker authority — operator action required",
            ),
        };
    }

    response
}

/// Wait for the guest's recorded outcome, then sign and store it. A timeout leaves
/// the launch without an outcome because the broker cannot tell how the guest
/// finished.
#[allow(clippy::too_many_arguments)]
async fn run_agent_in_vm_after_start(
    audit: &crate::audit::AuditLog,
    notes_repo: &Arc<crate::notes_repo::NotesRepo>,
    signing_key: &crate::signing::WritSigningKey,
    session_id: SessionId,
    run_id: AgentRunId,
    prompt_sha256: Sha256Hex,
    capabilities: Vec<crate::core::CapabilitySet>,
    output_ref: NotesRef,
) -> ServerMessage {
    let outcome = match crate::agent_vm_daemon::wait_for_agent_run_outcome(
        audit,
        run_id,
        RUN_AGENT_VM_TIMEOUT,
        RUN_AGENT_VM_POLL_INTERVAL,
    )
    .await
    {
        Ok(o) => o,
        Err(err) => {
            return ServerMessage::Error {
                message: format!("RunAgent: wait for agent VM outcome: {err}"),
            };
        }
    };

    sign_and_store_run(
        notes_repo,
        signing_key,
        &outcome,
        session_id,
        prompt_sha256,
        capabilities,
        output_ref,
    )
    .await
}

/// Check the signed run note against this broker's audit log and output files.
pub(super) async fn verify_agent_run<S: SecretStore + Send + Sync + 'static>(
    state: &Arc<BrokerState<S>>,
    signed_metadata: &crate::protocol::SignedRunMetadata,
    signature: &crate::core::SshSignature,
) -> ServerMessage {
    let Some(signing_key) = state.signing_key.clone() else {
        return run_agent_not_configured("signing_key");
    };
    let verdict = match check_signature_is_ours(&signing_key, signed_metadata, signature) {
        Ok(()) => audited_verdict(state, signed_metadata, &signing_key).await,
        Err(verdict) => Ok(verdict),
    };
    match verdict {
        Ok(verdict) => ServerMessage::AgentRunProvenance { verdict },
        Err(message) => ServerMessage::Error { message },
    }
}

/// Check that this daemon signed the note before comparing it with the audit log.
fn check_signature_is_ours(
    signing_key: &crate::signing::WritSigningKey,
    signed_metadata: &crate::protocol::SignedRunMetadata,
    signature: &crate::core::SshSignature,
) -> Result<(), crate::run_provenance::RunProvenanceVerdict> {
    use crate::run_provenance::RunProvenanceVerdict;

    let ours = signing_key.fingerprint();
    if signed_metadata.signing_key_fingerprint != ours {
        return Err(RunProvenanceVerdict::NotOurs {
            fingerprint: signed_metadata.signing_key_fingerprint.clone(),
        });
    }
    signing_key
        .verifying_key()
        .verify(&signed_metadata.canonical_bytes(), signature)
        .map_err(|_| RunProvenanceVerdict::SignatureInvalid)
}

/// Compare the signed metadata and output digest with the recorded run and saved
/// streams.
async fn audited_verdict<S: SecretStore + Send + Sync + 'static>(
    state: &Arc<BrokerState<S>>,
    signed_metadata: &crate::protocol::SignedRunMetadata,
    signing_key: &crate::signing::WritSigningKey,
) -> Result<crate::run_provenance::RunProvenanceVerdict, String> {
    use crate::run_provenance::{AuditedRun, RunProvenanceVerdict, cross_check};

    let run_id = signed_metadata.run_id;
    let request = state
        .audit
        .get_agent_run(run_id)
        .map_err(|err| format!("VerifyAgentRun: read agent run {run_id}: {err}"))?;
    let Some(request) = request else {
        return Ok(RunProvenanceVerdict::UnknownRun { run_id });
    };
    let outcome = state
        .audit
        .get_agent_run_outcome(run_id)
        .map_err(|err| format!("VerifyAgentRun: read agent run outcome {run_id}: {err}"))?;
    let Some(outcome) = outcome else {
        return Ok(RunProvenanceVerdict::OutcomePending { run_id });
    };

    // Rebuild the envelope from writ's own files to get the digest to compare
    // against. `capabilities` and `prompt_sha256` are echoed from the note
    // here because the materialiser needs them to build metadata it will not
    // be asked for — only `output_envelope_sha256` is read back out, and that
    // comes from the files.
    let materialised = crate::agent_run_envelope::materialize_signed_run_envelope(
        &outcome,
        request.session_id,
        signed_metadata.prompt_sha256.clone(),
        signed_metadata.capabilities.clone(),
        signing_key,
    )
    .await
    .map_err(|err| format!("VerifyAgentRun: re-derive output envelope for {run_id}: {err}"))?;

    let audited = AuditedRun {
        request,
        outcome,
        output_envelope_sha256: materialised.envelope.metadata.output_envelope_sha256,
    };
    Ok(RunProvenanceVerdict::Checked {
        run_id,
        findings: cross_check(signed_metadata, &audited),
    })
}
