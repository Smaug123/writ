//! Compare a signed record of an agent run with the broker's audit log.
//!
//! For example, you might fetch a Git note with a valid signature and want to know
//! whether the broker still has the same output on disk. First check the output in
//! your copy with [`check_output_digest`](crate::run_verify::check_output_digest).
//! The daemon can then verify the signed metadata, rebuild the output from its
//! files and compare the two records with [`cross_check`].
//!
//! Agreement catches discrepancies such as a replaced stream file. It assumes you
//! trust the host account that controls both the database and the signing key.

use crate::agent_run::AgentRunId;
use crate::audit::{AgentRunAuditRecord, AgentRunOutcomeAuditRecord};
use crate::core::{SessionId, Sha256Hex, UnixMillis};
use crate::protocol::SignedRunMetadata;
use serde::{Deserialize, Serialize};

/// The recorded request and outcome, with the output digest recomputed from the
/// files named by the outcome.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AuditedRun {
    pub request: AgentRunAuditRecord,
    pub outcome: AgentRunOutcomeAuditRecord,
    pub output_envelope_sha256: Sha256Hex,
}

/// One difference between the signed record and the audit log. Each finding gives
/// both values.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "finding", rename_all = "snake_case")]
pub enum RunProvenanceFinding {
    /// The note claims a different audit session than the row records. The
    /// session is the authority window the run happened inside, so this is the
    /// difference between "authorised then" and "authorised at all".
    SessionMismatch {
        signed: SessionId,
        audited: SessionId,
    },
    /// The note claims a different prompt than the run was given. The row
    /// stores only the hash — the prompt itself is never persisted — so this
    /// compares hashes.
    PromptMismatch {
        signed: Sha256Hex,
        audited: Sha256Hex,
    },
    ExitCodeMismatch {
        signed: i32,
        audited: i32,
    },
    /// The note and the row disagree about when the run finished.
    CompletedAtMismatch {
        signed: UnixMillis,
        audited: UnixMillis,
    },
    /// The note's output digest does not match one re-derived from the stream
    /// files the outcome row names — so the note describes output writ no
    /// longer has, or never had.
    OutputEnvelopeMismatch {
        signed: Sha256Hex,
        audited: Sha256Hex,
    },
}

/// Whether the daemon could verify a signed record and compare it with a completed
/// run.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "verdict", rename_all = "snake_case")]
pub enum RunProvenanceVerdict {
    /// The note names a different signing key. Check which daemon you contacted.
    NotOurs {
        fingerprint: crate::core::SshKeyFingerprint,
    },
    /// The note names this daemon’s key, but the signature fails verification.
    SignatureInvalid,
    /// The signature is valid, but the audit log has no request with this run ID.
    UnknownRun { run_id: AgentRunId },
    /// The log contains the request but no outcome. The run may still be in
    /// progress or may have ended without reporting a result.
    OutcomePending { run_id: AgentRunId },
    /// The daemon compared both records. An empty list of findings means they
    /// agree.
    Checked {
        run_id: AgentRunId,
        findings: Vec<RunProvenanceFinding>,
    },
}

impl RunProvenanceVerdict {
    /// True only when the comparison finished and found no differences.
    pub fn is_corroborated(&self) -> bool {
        matches!(self, Self::Checked { findings, .. } if findings.is_empty())
    }
}

/// Compare the verified metadata with the audit record for the same run. Returns
/// all differences in field order.
///
/// The comparison covers the session, prompt digest, exit code, completion time
/// and output digest. It assumes the caller has already matched the run ID and
/// verified the signature.
pub fn cross_check(signed: &SignedRunMetadata, audited: &AuditedRun) -> Vec<RunProvenanceFinding> {
    // Only compare values that exist on both sides. The audit record
    // lacks the capabilities and key fingerprint. Only the audit record
    // has the caller's purpose.
    let mut findings = Vec::new();
    if signed.session_id != audited.request.session_id {
        findings.push(RunProvenanceFinding::SessionMismatch {
            signed: signed.session_id,
            audited: audited.request.session_id,
        });
    }
    if signed.prompt_sha256 != audited.request.prompt.sha256_hex {
        findings.push(RunProvenanceFinding::PromptMismatch {
            signed: signed.prompt_sha256.clone(),
            audited: audited.request.prompt.sha256_hex.clone(),
        });
    }
    if signed.exit_code != audited.outcome.outcome.exit_code {
        findings.push(RunProvenanceFinding::ExitCodeMismatch {
            signed: signed.exit_code,
            audited: audited.outcome.outcome.exit_code,
        });
    }
    if signed.completed_at != audited.outcome.completed_at {
        findings.push(RunProvenanceFinding::CompletedAtMismatch {
            signed: signed.completed_at,
            audited: audited.outcome.completed_at,
        });
    }
    if signed.output_envelope_sha256 != audited.output_envelope_sha256 {
        findings.push(RunProvenanceFinding::OutputEnvelopeMismatch {
            signed: signed.output_envelope_sha256.clone(),
            audited: audited.output_envelope_sha256.clone(),
        });
    }
    findings
}

#[cfg(test)]
mod tests;
