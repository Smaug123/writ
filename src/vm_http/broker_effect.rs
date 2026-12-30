//! Record a guest's request before doing work on its behalf, then record the
//! result.
//!
//! For example, the broker records a Git push before writing the bundle to disk.
//! If it crashes during the write, startup recovery can find the request without
//! an outcome and look for a saved bundle.
//!
//! [`broker_effect`] controls the order of these steps. Each [`BrokeredEffect`]
//! supplies the work and its audit records. Some requests span more than one HTTP
//! call. An agent's outcome upload resumes the request recorded when the agent
//! started. A model response can stream, so its audit entry stays open while the
//! guest reads it.

use std::sync::Arc;

use super::{VmHttpDispatch, VmHttpResponse, VmHttpStatus};
use crate::audit::{
    AUDIT_WRITE_FAILURE_TARGET, AuditError, AuditLog, EffectAuditTable, RecordedRequest,
};

/// Build the endpoint's response for an unknown session (401) or a closed one
/// (410). Return `None` for other errors so the caller can report an audit
/// failure.
pub(super) fn closed_session_response(
    err: &AuditError,
    respond: impl Fn(VmHttpStatus, &'static str) -> VmHttpResponse,
) -> Option<VmHttpResponse> {
    match err {
        AuditError::SessionNotFound { .. } => {
            Some(respond(VmHttpStatus::Unauthorized, "session is not active"))
        }
        AuditError::SessionClosed { .. } => Some(respond(VmHttpStatus::Gone, "session is closed")),
        _ => None,
    }
}

/// An operation that [`broker_effect`] runs under an audit guard. Implement
/// [`Self::perform`] to do the work once the request is on record.
#[allow(async_fn_in_trait)]
pub(in crate::vm_http) trait BrokeredEffect: Sized {
    /// Where to record the request and outcome.
    type Table: EffectAuditTable;
    /// The result that owns the data for [`Self::outcome_row`]. For example, a
    /// proxy may need the upstream URL after the request finishes.
    type Outcome;

    /// Log label for a failure to record the request.
    const REQUEST_AUDIT_KIND: &'static str;
    /// Log label for a failure to record the outcome.
    const OUTCOME_AUDIT_KIND: &'static str;

    /// The key operators can use to find both audit rows after an error. For
    /// example, an agent run uses its run ID.
    fn audit_key(&self) -> impl std::fmt::Display + '_;

    /// Describe the request and whether the broker allowed it.
    fn request_row(&self) -> <Self::Table as EffectAuditTable>::RequestRow<'_>;

    /// Perform the operation or return the refusal. Tell the driver when it can
    /// finish the audit entry.
    async fn perform(self) -> EffectCompletion<Self>;

    /// Build a row that borrows any data it needs from the outcome.
    fn outcome_row(outcome: &Self::Outcome) -> <Self::Table as EffectAuditTable>::OutcomeRow<'_>;

    /// Supply the response for an expected refusal, such as a closed session.
    /// Returning `None` tells the driver to log the error as an audit failure and
    /// return HTTP 500.
    fn begin_error_response(_err: &AuditError) -> Option<VmHttpResponse> {
        None
    }

    /// Obtain the guard for this request. By default this writes a new request
    /// row. An agent outcome upload overrides this to resume the row recorded at
    /// launch.
    fn acquire(
        &self,
        audit: &Arc<AuditLog>,
    ) -> Result<RecordedRequest<Self::Table>, AcquireFailure> {
        // Only an implementation whose table supports `resume_effect` can resume
        // a row. Keeping that choice here lets the driver handle both cases with
        // the same guard.
        audit
            .begin_effect::<Self::Table>(&self.request_row())
            .map_err(|err| match Self::begin_error_response(&err) {
                Some(response) => AcquireFailure::Answered(response),
                None => AcquireFailure::Audit(err),
            })
    }

    /// Build the HTTP 500 response for an audit failure. Override this if the
    /// endpoint promises a particular error format, such as the Git push JSON
    /// response.
    fn audit_write_failure_response() -> VmHttpResponse {
        VmHttpResponse::text(VmHttpStatus::InternalServerError, "audit write failed")
    }
}

/// Why [`BrokeredEffect::acquire`] could not provide an audit guard.
pub(in crate::vm_http) enum AcquireFailure {
    /// Return this response directly. For example, another upload may already be
    /// recording the same outcome.
    Answered(VmHttpResponse),
    /// Log the audit error and return the endpoint's HTTP 500 response.
    Audit(AuditError),
}

/// How to finish the request after [`BrokeredEffect::perform`] returns.
pub(in crate::vm_http) enum EffectCompletion<E: BrokeredEffect> {
    /// Record the outcome now and return the response.
    Buffered {
        outcome: E::Outcome,
        response: VmHttpResponse,
    },
    /// Give the response body the guard. The broker can record the outcome only
    /// once the stream ends or the guest disconnects.
    Streaming(GuardDischarge<E::Table>),
    /// Leave the request for startup recovery. For example, a disk error during a
    /// push may leave the broker unable to say whether the bundle was staged.
    /// Only a table implementing `AbandonableEffect` can use the guard's
    /// `abandon` method.
    Abandoned(GuardDischarge<E::Table>),
}

/// Take the guard and return a guest response. The closure can transfer the guard
/// to a stream or leave the request for recovery. Its creator supplies any
/// required table-specific trait bounds.
pub(in crate::vm_http) type GuardDischarge<T> =
    Box<dyn FnOnce(RecordedRequest<T>) -> VmHttpDispatch + Send>;

/// Record or resume the request before running the operation. Finish the audit
/// entry now, transfer it to the response stream, or leave it for startup
/// recovery as specified by [`EffectCompletion`].
pub(in crate::vm_http) async fn broker_effect<E: BrokeredEffect>(
    audit: &Arc<AuditLog>,
    effect: E,
) -> VmHttpDispatch {
    let recorded = match effect.acquire(audit) {
        Ok(recorded) => recorded,
        // An *expected* acquisition failure (a closed session, an unbegun or
        // already-claimed effect) is a domain client error the effect maps
        // itself; anything else is an audit-write 500 with the failure logged.
        Err(AcquireFailure::Answered(response)) => return response.into(),
        Err(AcquireFailure::Audit(err)) => {
            return audit_write_500(
                E::REQUEST_AUDIT_KIND,
                &effect.audit_key(),
                err,
                E::audit_write_failure_response(),
            );
        }
    };
    // Durable boundary: the request row is committed. A crash from here — through
    // the effect and its outcome write — leaves a dangling request row the boot
    // sweep reconciles. (Inert in production; only a test `CrashPlan` acts on it.)
    crate::crash_point::point("broker_effect::request_recorded").await;
    // Rendered before `perform` consumes the effect; only the outcome-write
    // failure path below reads it.
    let audit_key = effect.audit_key().to_string();
    match effect.perform().await {
        EffectCompletion::Buffered { outcome, response } => {
            if let Err(err) = recorded.complete(&E::outcome_row(&outcome)) {
                return audit_write_500(
                    E::OUTCOME_AUDIT_KIND,
                    &audit_key,
                    err,
                    E::audit_write_failure_response(),
                );
            }
            // Durable boundary: the outcome row is committed; the pair is complete.
            crate::crash_point::point("broker_effect::outcome_recorded").await;
            response.into()
        }
        // Both discharge the guard (into the stream body, or by abandoning it) and
        // return the dispatch — the guard never escapes the driver un-discharged.
        EffectCompletion::Streaming(discharge) | EffectCompletion::Abandoned(discharge) => {
            discharge(recorded)
        }
    }
}

/// Emit the [`AUDIT_WRITE_FAILURE_TARGET`] event (centralized) and return the
/// effect's audit-failure `response`. Fail-closed: an audit-write failure never
/// lets the guest-facing effect succeed silently.
fn audit_write_500(
    kind: &'static str,
    audit_key: &dyn std::fmt::Display,
    err: AuditError,
    response: VmHttpResponse,
) -> VmHttpDispatch {
    tracing::error!(
        target: AUDIT_WRITE_FAILURE_TARGET,
        kind,
        audit_key = %audit_key,
        error = %err,
        "audit write failed",
    );
    response.into()
}
