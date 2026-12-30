//! Write the output of `bailiff plan list`, `show` and `dossier`. The caller
//! supplies the plan data and any verification results.
//!
//! Scalar values occupy one `key=value` line each. An unquoted `<none>` means
//! the value is absent. A literal `<none>` appears as `"<none>"`. Text
//! containing a backslash, double quote, newline or carriage return is
//! double-quoted, with those characters escaped as `\\`, `\"`, `\n` and `\r`.
//! The dossier also contains raw bytes.

use std::io::Write;

use crate::bailiff_plan_note::{DecisionNote, ImplementNote};
use crate::bailiff_plan_read::PlanDossier;
use crate::bailiff_plan_view::{
    BailiffPlanSummary, PlanFullView, SignedBailiffNote, VerifiedSection,
};
use writ::protocol::SignedRunMetadata;

/// Write a summary for each plan, with a blank line between plans. An empty
/// list produces the single line `no plans`.
///
/// Each block gives the plan ID, state, submission purpose, decision and the
/// time of each stage in milliseconds since the Unix epoch. For plans with
/// several implementation attempts, `implemented_at` is the time the first
/// one finished.
pub fn write_bailiff_plan_list(
    out: &mut dyn Write,
    plans: &[BailiffPlanSummary],
) -> std::io::Result<()> {
    if plans.is_empty() {
        writeln!(out, "no plans")?;
        return Ok(());
    }
    for (index, plan) in plans.iter().enumerate() {
        if index > 0 {
            writeln!(out)?;
        }
        writeln!(out, "plan_id={}", plan.plan_id)?;
        writeln!(out, "state={}", plan.state())?;
        match &plan.submission {
            Some(s) => {
                write!(out, "purpose=")?;
                write_inline_value(out, &s.purpose)?;
                writeln!(out, "submitted_at={}", s.submitted_at.as_millis())?;
            }
            None => {
                writeln!(out, "purpose=<none>")?;
                writeln!(out, "submitted_at=<none>")?;
            }
        }
        match &plan.decision {
            Some(d) => {
                writeln!(out, "decision_outcome={}", d.outcome)?;
                write!(out, "decision_decider=")?;
                write_inline_value(out, d.decider.as_str())?;
                writeln!(out, "decided_at={}", d.decided_at.as_millis())?;
            }
            None => {
                writeln!(out, "decision_outcome=<none>")?;
                writeln!(out, "decision_decider=<none>")?;
                writeln!(out, "decided_at=<none>")?;
            }
        }
        match plan.reviewed_at {
            Some(t) => writeln!(out, "reviewed_at={}", t.as_millis())?,
            None => writeln!(out, "reviewed_at=<none>")?,
        }
        match plan.implemented_at {
            Some(t) => writeln!(out, "implemented_at={}", t.as_millis())?,
            None => writeln!(out, "implemented_at=<none>")?,
        }
    }
    Ok(())
}

/// Write the plan body once, followed by the output of each implementation
/// attempt. Pass the result of
/// [`read_dossier`](crate::bailiff_plan_read::read_dossier). If verification
/// failed for a section, this writes the error and omits that section’s raw
/// bytes.
///
/// Read `plan_body_bytes=<n>` and `stdout_bytes=<n>` as byte counts. For
/// example, after the line `stdout_bytes=12`, read exactly 12 bytes and then
/// one newline. The 12 bytes can include newlines, apparent headers or
/// invalid UTF-8.
///
/// Write to a file or a parser. The output may contain terminal control
/// sequences that rewrite earlier lines, even when the signature verifies.
pub fn write_bailiff_plan_dossier(
    out: &mut dyn Write,
    dossier: &PlanDossier,
) -> std::io::Result<()> {
    writeln!(out, "plan_id={}", dossier.plan_id)?;
    writeln!(out)?;
    writeln!(out, "-- plan --")?;
    match &dossier.plan_body {
        None => writeln!(out, "verification=<none>")?,
        Some(Err(e)) => {
            writeln!(out, "verification=failed")?;
            write!(out, "error=")?;
            write_inline_value(out, &e.to_string())?;
        }
        Some(Ok(body)) => {
            writeln!(out, "verification=verified")?;
            // A signed prefix of a plan can look complete. Show where writ
            // stopped capturing it.
            match body.stdout_truncated_at {
                Some(at) => writeln!(out, "plan_body_truncated_at={at}")?,
                None => writeln!(out, "plan_body_truncated_at=<none>")?,
            }
            write_length_prefixed(out, "plan_body_bytes", &body.stdout)?;
        }
    }

    writeln!(out)?;
    writeln!(out, "attempts={}", dossier.attempts.len())?;
    for entry in &dossier.attempts {
        writeln!(out)?;
        writeln!(out, "-- attempt {} --", entry.attempt)?;
        write!(out, "purpose=")?;
        write_inline_value(out, &entry.purpose)?;
        writeln!(out, "run_id={}", entry.signed_metadata.run_id)?;
        writeln!(out, "session_id={}", entry.signed_metadata.session_id)?;
        writeln!(out, "exit_code={}", entry.signed_metadata.exit_code)?;
        writeln!(
            out,
            "completed_at={}",
            entry.signed_metadata.completed_at.as_millis()
        )?;
        match &entry.output {
            Err(e) => {
                writeln!(out, "verification=failed")?;
                write!(out, "error=")?;
                write_inline_value(out, &e.to_string())?;
            }
            Ok(output) => {
                writeln!(out, "verification=verified")?;
                match output.stdout_truncated_at {
                    Some(at) => writeln!(out, "stdout_truncated_at={at}")?,
                    None => writeln!(out, "stdout_truncated_at=<none>")?,
                }
                write_length_prefixed(out, "stdout_bytes", &output.stdout)?;
            }
        }
    }
    Ok(())
}

/// Write the byte count, payload and a final newline. Only the payload counts
/// towards the length.
fn write_length_prefixed(out: &mut dyn Write, key: &str, bytes: &[u8]) -> std::io::Result<()> {
    writeln!(out, "{key}={}", bytes.len())?;
    out.write_all(bytes)?;
    writeln!(out)
}

/// Finish a `key=` line. Quote values that could start a new line, look like
/// an absent value or be mistaken for escaped text.
fn write_inline_value(out: &mut dyn Write, value: &str) -> std::io::Result<()> {
    let needs_quoting = value == "<none>"
        || value
            .bytes()
            .any(|b| matches!(b, b'\n' | b'\r' | b'\\' | b'"'));
    if !needs_quoting {
        return writeln!(out, "{value}");
    }
    out.write_all(b"\"")?;
    for ch in value.chars() {
        match ch {
            '\\' => out.write_all(b"\\\\")?,
            '"' => out.write_all(b"\\\"")?,
            '\n' => out.write_all(b"\\n")?,
            '\r' => out.write_all(b"\\r")?,
            c => write!(out, "{c}")?,
        }
    }
    writeln!(out, "\"")
}

/// Write the plan ID and sections for the submission, decision, review and
/// each implementation attempt, in that order. A missing note produces
/// `verification=<none>`, or `outcome=<none>` for a missing decision.
///
/// Check `verification` before relying on a section’s metadata. If writ’s
/// signed result disagrees with the note, the unprefixed metadata comes from
/// writ and the `note_` fields come from bailiff. If writ’s record is
/// missing, malformed or fails verification, the metadata comes from the note
/// alone.
pub fn write_bailiff_plan_show(out: &mut dyn Write, view: &PlanFullView) -> std::io::Result<()> {
    writeln!(out, "plan_id={}", view.plan_id)?;
    writeln!(out)?;
    writeln!(out, "-- plan --")?;
    write_signed_section(out, view.plan.as_ref())?;
    writeln!(out)?;
    writeln!(out, "-- decision --")?;
    write_decision_section(out, view.decision.as_ref())?;
    writeln!(out)?;
    writeln!(out, "-- review --")?;
    write_signed_section(out, view.review.as_ref())?;
    // Keep a section for implementation even if the plan has no attempts yet.
    if view.implement.is_empty() {
        writeln!(out)?;
        writeln!(out, "-- implement --")?;
        write_signed_section::<ImplementNote>(out, None)?;
    }
    for (attempt, section) in &view.implement {
        writeln!(out)?;
        writeln!(out, "-- implement attempt={attempt} --")?;
        write_signed_section(out, Some(section))?;
    }
    Ok(())
}

/// Write the verification result and metadata for one agent run.
fn write_signed_section<T: SignedBailiffNote>(
    out: &mut dyn Write,
    section: Option<&VerifiedSection<T>>,
) -> std::io::Result<()> {
    let Some(section) = section else {
        return writeln!(out, "verification=<none>");
    };
    match section {
        VerifiedSection::Verified { note, envelope } => {
            writeln!(out, "verification=verified")?;
            write_signed_note_common(out, note)?;
            write_envelope_metadata(out, &envelope.metadata, "")?;
        }
        VerifiedSection::NoteEnvelopeMismatch { note, envelope } => {
            writeln!(out, "verification=note_envelope_mismatch")?;
            write_signed_note_common(out, note)?;
            write_envelope_metadata(out, &envelope.metadata, "")?;
            write_envelope_metadata(out, note.signed_metadata(), "note_")?;
            // Two copies can have identical metadata but different
            // signatures. Show the digests so that difference is visible
            // without printing both signatures in full.
            writeln!(
                out,
                "signature_sha256={}",
                writ::agent_run::sha256_hex(envelope.signature.as_str().as_bytes())
            )?;
            writeln!(
                out,
                "note_signature_sha256={}",
                writ::agent_run::sha256_hex(note.signature().as_str().as_bytes())
            )?;
        }
        VerifiedSection::WritEnvelopeMissing { note } => {
            writeln!(out, "verification=writ_envelope_missing")?;
            write_signed_note_common(out, note)?;
            write_envelope_metadata(out, note.signed_metadata(), "")?;
        }
        VerifiedSection::EnvelopeMalformed { note, error } => {
            writeln!(out, "verification=envelope_malformed")?;
            write_signed_note_common(out, note)?;
            write_envelope_metadata(out, note.signed_metadata(), "")?;
            write!(out, "envelope_error=")?;
            write_inline_value(out, &error.to_string())?;
        }
        VerifiedSection::SignatureFailure { note, error } => {
            writeln!(out, "verification=signature_failure")?;
            write_signed_note_common(out, note)?;
            write_envelope_metadata(out, note.signed_metadata(), "")?;
            write!(out, "verify_error=")?;
            write_inline_value(out, &error.to_string())?;
        }
    }
    Ok(())
}

/// Write the purpose and object ID recorded by bailiff.
fn write_signed_note_common<T: SignedBailiffNote>(
    out: &mut dyn Write,
    note: &T,
) -> std::io::Result<()> {
    write!(out, "purpose=")?;
    write_inline_value(out, note.purpose())?;
    writeln!(out, "writ_output_oid={}", note.writ_output_oid().as_str())?;
    Ok(())
}

/// Write one run’s metadata, prefixing each key so a reader can compare two
/// copies in the same section.
fn write_envelope_metadata(
    out: &mut dyn Write,
    metadata: &SignedRunMetadata,
    prefix: &str,
) -> std::io::Result<()> {
    writeln!(out, "{prefix}run_id={}", metadata.run_id)?;
    writeln!(out, "{prefix}session_id={}", metadata.session_id)?;
    writeln!(
        out,
        "{prefix}prompt_sha256={}",
        metadata.prompt_sha256.as_str()
    )?;
    writeln!(
        out,
        "{prefix}output_envelope_sha256={}",
        metadata.output_envelope_sha256.as_str()
    )?;
    writeln!(out, "{prefix}exit_code={}", metadata.exit_code)?;
    writeln!(
        out,
        "{prefix}completed_at={}",
        metadata.completed_at.as_millis()
    )?;
    writeln!(
        out,
        "{prefix}signing_key_fingerprint={}",
        metadata.signing_key_fingerprint.as_str()
    )?;
    for capability in &metadata.capabilities {
        write!(out, "{prefix}capability=")?;
        // A repository name from a stored note can contain a newline. Quote
        // it to prevent it from starting another field.
        write_inline_value(out, &capability_inline(capability))?;
    }
    Ok(())
}

/// Format a permission as `<kind>:<owner>/<name>`.
fn capability_inline(capability: &writ::core::CapabilitySet) -> String {
    use writ::core::CapabilitySet;
    match capability {
        CapabilitySet::WorkspaceRead { repo } => format!("workspace_read:{repo}"),
        CapabilitySet::WorkspaceWrite { repo } => format!("workspace_write:{repo}"),
    }
}

/// Write the decision, who made it and when, or `outcome=<none>` if no
/// decision was recorded.
fn write_decision_section(
    out: &mut dyn Write,
    decision: Option<&DecisionNote>,
) -> std::io::Result<()> {
    let Some(decision) = decision else {
        return writeln!(out, "outcome=<none>");
    };
    writeln!(out, "outcome={}", decision.outcome)?;
    write!(out, "decider=")?;
    write_inline_value(out, decision.decider.as_str())?;
    writeln!(out, "decided_at={}", decision.decided_at.as_millis())?;
    Ok(())
}

#[cfg(test)]
mod dossier_format_tests {
    // Agents control their own output. Check that readers can recover its
    // exact bytes and that failed attempts contribute no raw output.

    use super::*;
    use crate::bailiff_plan_note::{ImplementAttempt, PlanId};
    use crate::bailiff_plan_read::{
        DossierAttempt, DossierOutput, PlanDossier, ReadVerifiedOutputError,
    };
    use proptest::prelude::*;
    use writ::agent_run::AgentRunId;
    use writ::core::{SessionId, Sha256Hex, SshKeyFingerprint, UnixMillis};

    // Read as a consumer would, independently of the writer.
    fn parse_length_prefixed<'a>(rendered: &'a [u8], key: &str) -> Option<&'a [u8]> {
        let needle = format!("\n{key}=");
        let at = rendered
            .windows(needle.len())
            .position(|w| w == needle.as_bytes())?;
        let after_key = at + needle.len();
        let nl = rendered[after_key..].iter().position(|b| *b == b'\n')? + after_key;
        let len: usize = std::str::from_utf8(&rendered[after_key..nl])
            .ok()?
            .parse()
            .ok()?;
        let start = nl + 1;
        Some(&rendered[start..start + len])
    }

    fn sample_metadata() -> SignedRunMetadata {
        SignedRunMetadata {
            run_id: "6ba7b810-9dad-11d1-80b4-00c04fd430c8"
                .parse::<AgentRunId>()
                .unwrap(),
            session_id: "3f2504e0-4f89-41d3-9a0c-0305e82c3301"
                .parse::<SessionId>()
                .unwrap(),
            prompt_sha256: Sha256Hex::try_new("a".repeat(64)).unwrap(),
            output_envelope_sha256: Sha256Hex::try_new("b".repeat(64)).unwrap(),
            capabilities: Vec::new(),
            exit_code: 0,
            completed_at: UnixMillis::from_millis(1_700_000_000_000),
            signing_key_fingerprint: SshKeyFingerprint::try_new(format!(
                "SHA256:{}",
                "a".repeat(43)
            ))
            .unwrap(),
        }
    }

    fn render(dossier: &PlanDossier) -> Vec<u8> {
        let mut out = Vec::new();
        write_bailiff_plan_dossier(&mut out, dossier).unwrap();
        out
    }

    // A verification failure should be visible without revealing any of that
    // attempt’s stdout.
    #[test]
    fn a_failed_attempt_emits_no_stdout_block() {
        let dossier = PlanDossier {
            plan_id: PlanId::new(),
            plan_body: Some(Err(ReadVerifiedOutputError::EnvelopeSignatureMismatch)),
            attempts: vec![DossierAttempt {
                attempt: ImplementAttempt::FIRST,
                purpose: "attempt-0".into(),
                signed_metadata: sample_metadata(),
                output: Err(ReadVerifiedOutputError::EnvelopeMetadataMismatch),
            }],
        };
        let rendered = String::from_utf8(render(&dossier)).unwrap();
        assert!(rendered.contains("verification=failed"));
        assert!(
            !rendered.contains("stdout_bytes"),
            "a failed attempt must not emit an output block:\n{rendered}",
        );
        assert!(
            !rendered.contains("plan_body_bytes"),
            "a failed plan body must not emit an output block:\n{rendered}",
        );
    }

    #[test]
    fn a_verified_attempt_emits_its_bytes_verbatim() {
        let dossier = PlanDossier {
            plan_id: PlanId::new(),
            plan_body: Some(Ok(DossierOutput {
                stdout: b"# Plan\n".to_vec(),
                stdout_truncated_at: None,
            })),
            attempts: vec![DossierAttempt {
                attempt: ImplementAttempt::FIRST,
                purpose: "attempt-0".into(),
                signed_metadata: sample_metadata(),
                output: Ok(DossierOutput {
                    stdout: b"line one\nline two\n".to_vec(),
                    stdout_truncated_at: None,
                }),
            }],
        };
        let rendered = render(&dossier);
        assert_eq!(
            parse_length_prefixed(&rendered, "stdout_bytes").unwrap(),
            b"line one\nline two\n",
        );
        assert_eq!(
            parse_length_prefixed(&rendered, "plan_body_bytes").unwrap(),
            b"# Plan\n",
        );
    }

    proptest! {
        // Even arbitrary binary output can contain lines that look like
        // headers. Only the byte count tells us where the block ends.
        #[test]
        fn a_length_prefixed_payload_round_trips(
            payload in prop::collection::vec(any::<u8>(), 0..512),
        ) {
            let mut out = Vec::new();
            // A leading line so the parser's `\n` anchor is present
            // exactly as it is in real output.
            writeln!(&mut out, "verification=verified").unwrap();
            write_length_prefixed(&mut out, "stdout_bytes", &payload).unwrap();
            let recovered =
                parse_length_prefixed(&out, "stdout_bytes").expect("the block must parse");
            prop_assert_eq!(recovered, payload.as_slice());
        }

        // A payload might end in a newline of its own. There must be one more
        // after it.
        #[test]
        fn a_payload_is_always_followed_by_a_newline(
            payload in prop::collection::vec(any::<u8>(), 0..256),
        ) {
            let mut out = Vec::new();
            write_length_prefixed(&mut out, "k", &payload).unwrap();
            prop_assert_eq!(*out.last().unwrap(), b'\n');
            prop_assert_eq!(
                out.len(),
                format!("k={}\n", payload.len()).len() + payload.len() + 1,
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use writ::core::UnixMillis;

    #[test]
    fn bailiff_plan_list_empty_prints_no_plans_marker() {
        let mut out = Vec::new();
        write_bailiff_plan_list(&mut out, &[]).unwrap();
        assert_eq!(String::from_utf8(out).unwrap(), "no plans\n");
    }

    #[test]
    fn bailiff_plan_list_renders_full_fidelity_implemented_row() {
        use crate::bailiff_decision::{Decider, Decision};
        use crate::bailiff_plan_note::PlanId;
        use crate::bailiff_plan_view::{BailiffPlanSummary, DecisionSummary, SubmissionSummary};

        let plan_id = PlanId::from_uuid("01234567-89ab-4cde-8123-456789abcdef".parse().unwrap());
        let summary = BailiffPlanSummary {
            plan_id,
            ref_exists: true,
            submission: Some(SubmissionSummary {
                purpose: "fix-oauth-drift".into(),
                submitted_at: UnixMillis::from_millis(1_700_000_000_000),
            }),
            decision: Some(DecisionSummary {
                outcome: Decision::Accepted,
                decider: Decider::try_new("cli:alice").unwrap(),
                decided_at: UnixMillis::from_millis(1_700_000_001_000),
            }),
            reviewed_at: Some(UnixMillis::from_millis(1_700_000_002_000)),
            implemented_at: Some(UnixMillis::from_millis(1_700_000_003_000)),
        };
        let mut out = Vec::new();
        write_bailiff_plan_list(&mut out, &[summary]).unwrap();
        assert_eq!(
            String::from_utf8(out).unwrap(),
            concat!(
                "plan_id=01234567-89ab-4cde-8123-456789abcdef\n",
                "state=implemented\n",
                "purpose=fix-oauth-drift\n",
                "submitted_at=1700000000000\n",
                "decision_outcome=accepted\n",
                "decision_decider=cli:alice\n",
                "decided_at=1700000001000\n",
                "reviewed_at=1700000002000\n",
                "implemented_at=1700000003000\n",
            ),
        );
    }

    #[test]
    fn bailiff_plan_list_renders_none_markers_for_unset_fields() {
        use crate::bailiff_plan_note::PlanId;
        use crate::bailiff_plan_view::{BailiffPlanSummary, SubmissionSummary};

        let plan_id = PlanId::from_uuid("aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee".parse().unwrap());
        let summary = BailiffPlanSummary {
            plan_id,
            ref_exists: true,
            submission: Some(SubmissionSummary {
                purpose: "p".into(),
                submitted_at: UnixMillis::from_millis(1),
            }),
            decision: None,
            reviewed_at: None,
            implemented_at: None,
        };
        let mut out = Vec::new();
        write_bailiff_plan_list(&mut out, &[summary]).unwrap();
        assert_eq!(
            String::from_utf8(out).unwrap(),
            concat!(
                "plan_id=aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee\n",
                "state=submitted\n",
                "purpose=p\n",
                "submitted_at=1\n",
                "decision_outcome=<none>\n",
                "decision_decider=<none>\n",
                "decided_at=<none>\n",
                "reviewed_at=<none>\n",
                "implemented_at=<none>\n",
            ),
        );
    }

    #[test]
    fn bailiff_plan_list_separates_multiple_plans_with_blank_line() {
        use crate::bailiff_plan_note::PlanId;
        use crate::bailiff_plan_view::{BailiffPlanSummary, SubmissionSummary};

        let p1 = BailiffPlanSummary {
            plan_id: PlanId::from_uuid("11111111-1111-4111-8111-111111111111".parse().unwrap()),
            ref_exists: true,
            submission: Some(SubmissionSummary {
                purpose: "first".into(),
                submitted_at: UnixMillis::from_millis(1),
            }),
            decision: None,
            reviewed_at: None,
            implemented_at: None,
        };
        let p2 = BailiffPlanSummary {
            plan_id: PlanId::from_uuid("22222222-2222-4222-8222-222222222222".parse().unwrap()),
            ref_exists: true,
            submission: Some(SubmissionSummary {
                purpose: "second".into(),
                submitted_at: UnixMillis::from_millis(2),
            }),
            decision: None,
            reviewed_at: None,
            implemented_at: None,
        };
        let mut out = Vec::new();
        write_bailiff_plan_list(&mut out, &[p1, p2]).unwrap();
        let rendered = String::from_utf8(out).unwrap();
        // Exactly one blank line between the two `plan_id=` blocks.
        let count = rendered.matches("\n\n").count();
        assert_eq!(
            count, 1,
            "expected one blank-line separator, got: {rendered}"
        );
        assert!(rendered.starts_with("plan_id=11111111-"));
        assert!(rendered.contains("\nplan_id=22222222-"));
    }

    // Even if someone edits the stored purpose to include a newline, we must
    // still emit just one line per key.
    #[test]
    fn bailiff_plan_list_quotes_purpose_and_decider_with_injection_characters() {
        use crate::bailiff_decision::{Decider, Decision};
        use crate::bailiff_plan_note::PlanId;
        use crate::bailiff_plan_view::{BailiffPlanSummary, DecisionSummary, SubmissionSummary};

        let summary = BailiffPlanSummary {
            plan_id: PlanId::from_uuid("33333333-3333-4333-8333-333333333333".parse().unwrap()),
            ref_exists: true,
            submission: Some(SubmissionSummary {
                purpose: "line1\nplan_id=forged\nline3".into(),
                submitted_at: UnixMillis::from_millis(10),
            }),
            decision: Some(DecisionSummary {
                outcome: Decision::Accepted,
                decider: Decider::try_new("<none>").unwrap(),
                decided_at: UnixMillis::from_millis(20),
            }),
            reviewed_at: None,
            implemented_at: None,
        };
        let mut out = Vec::new();
        write_bailiff_plan_list(&mut out, &[summary]).unwrap();
        let rendered = String::from_utf8(out).unwrap();
        // The forged-newline purpose round-trips as one quoted line.
        assert!(
            rendered.contains("\npurpose=\"line1\\nplan_id=forged\\nline3\"\n"),
            "expected escaped purpose, got: {rendered}"
        );
        // The literal-`<none>` decider is distinguishable from absence
        // because the quoted form starts with `"`.
        assert!(
            rendered.contains("\ndecision_decider=\"<none>\"\n"),
            "expected quoted decider, got: {rendered}"
        );
        // Sanity: exactly one line *starts* with `plan_id=`. The
        // forged `plan_id=forged` substring survives inside the
        // quoted purpose value, but it is no longer at the start of
        // a line, so the framing is unambiguous to a consumer that
        // tokenises by `\n` first.
        let plan_id_line_count = rendered
            .lines()
            .filter(|line| line.starts_with("plan_id="))
            .count();
        assert_eq!(plan_id_line_count, 1, "got: {rendered}");
    }

    #[test]
    fn bailiff_plan_list_escapes_backslash_quote_and_carriage_return() {
        use crate::bailiff_plan_note::PlanId;
        use crate::bailiff_plan_view::{BailiffPlanSummary, SubmissionSummary};

        let summary = BailiffPlanSummary {
            plan_id: PlanId::from_uuid("44444444-4444-4444-8444-444444444444".parse().unwrap()),
            ref_exists: true,
            submission: Some(SubmissionSummary {
                purpose: "a\\b\"c\rd".into(),
                submitted_at: UnixMillis::from_millis(1),
            }),
            decision: None,
            reviewed_at: None,
            implemented_at: None,
        };
        let mut out = Vec::new();
        write_bailiff_plan_list(&mut out, &[summary]).unwrap();
        let rendered = String::from_utf8(out).unwrap();
        assert!(
            rendered.contains("\npurpose=\"a\\\\b\\\"c\\rd\"\n"),
            "expected escapes for backslash, quote, and CR; got: {rendered}"
        );
    }

    // A missing submission mustn’t hide the other notes.
    #[test]
    fn bailiff_plan_list_renders_corrupt_state_when_submission_missing() {
        use crate::bailiff_decision::{Decider, Decision};
        use crate::bailiff_plan_note::PlanId;
        use crate::bailiff_plan_view::{BailiffPlanSummary, DecisionSummary};

        let summary = BailiffPlanSummary {
            plan_id: PlanId::from_uuid("ccccdddd-eeee-4fff-8000-111111111111".parse().unwrap()),
            ref_exists: true,
            submission: None,
            decision: Some(DecisionSummary {
                outcome: Decision::Rejected,
                decider: Decider::try_new("cli:bob").unwrap(),
                decided_at: UnixMillis::from_millis(5),
            }),
            reviewed_at: None,
            implemented_at: None,
        };
        let mut out = Vec::new();
        write_bailiff_plan_list(&mut out, &[summary]).unwrap();
        let rendered = String::from_utf8(out).unwrap();
        assert!(rendered.contains("\nstate=corrupt\n"));
        assert!(rendered.contains("\npurpose=<none>\n"));
        assert!(rendered.contains("\nsubmitted_at=<none>\n"));
        assert!(rendered.contains("\ndecision_outcome=rejected\n"));
    }

    // --- bailiff plan show formatter -----------------------------------

    mod show_tests {
        use super::*;
        use crate::bailiff_decision::{Decider, Decision};
        use crate::bailiff_plan_note::{
            DecisionNote, ImplementAttempt, PlanId, PlanNote, ReviewNote,
        };
        use crate::bailiff_plan_view::{PlanFullView, VerifiedSection};
        use writ::core::{
            CapabilitySet, RepoRef, Sha256Hex, SshKeyFingerprint, SshSignature, UnixMillis,
        };
        use writ::protocol::SignedRunMetadata;
        use writ::run_envelope::SignedRunEnvelope;
        use writ::run_verify::VerifyError;
        use writ::vm_git::GitObjectId;

        const PLAN_ID_HEX: &str = "01234567-89ab-4cde-8123-456789abcdef";
        const WRIT_OUTPUT_OID: &str = "1111111111111111111111111111111111111111";
        const RUN_ID: &str = "22222222-2222-4222-8222-222222222222";
        const SESSION_ID: &str = "33333333-3333-4333-8333-333333333333";
        const FINGERPRINT: &str = "SHA256:nP9o8AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

        fn sample_metadata() -> SignedRunMetadata {
            SignedRunMetadata {
                run_id: RUN_ID.parse().unwrap(),
                session_id: SESSION_ID.parse().unwrap(),
                prompt_sha256: Sha256Hex::try_new("a".repeat(64)).unwrap(),
                output_envelope_sha256: Sha256Hex::try_new("b".repeat(64)).unwrap(),
                capabilities: vec![CapabilitySet::WorkspaceRead {
                    repo: RepoRef {
                        owner: "smaug123".into(),
                        name: "writ".into(),
                    },
                }],
                exit_code: 0,
                completed_at: UnixMillis::from_millis(1_700_000_000_000),
                signing_key_fingerprint: SshKeyFingerprint::try_new(FINGERPRINT.to_string())
                    .unwrap(),
            }
        }

        fn sample_signature() -> SshSignature {
            SshSignature::try_new(
                "-----BEGIN SSH SIGNATURE-----\nsomebase64==\n-----END SSH SIGNATURE-----"
                    .to_string(),
            )
            .unwrap()
        }

        fn sample_envelope() -> SignedRunEnvelope {
            // Output bytes don't need to match the digest in
            // `sample_metadata`'s `output_envelope_sha256` — the show
            // formatter does not re-verify; it only projects fields
            // through to text. The verification status is what the
            // `VerifiedSection` variant carries.
            SignedRunEnvelope {
                metadata: sample_metadata(),
                signature: sample_signature(),
                output: b"agent stdout bytes".to_vec(),
            }
        }

        fn sample_plan_note() -> PlanNote {
            PlanNote {
                plan_id: PlanId::from_uuid(PLAN_ID_HEX.parse().unwrap()),
                purpose: "plan-submit".into(),
                writ_output_oid: GitObjectId::new(WRIT_OUTPUT_OID.to_string()).unwrap(),
                signed_metadata: sample_metadata(),
                signature: sample_signature(),
            }
        }

        fn sample_review_note() -> ReviewNote {
            ReviewNote {
                plan_id: PlanId::from_uuid(PLAN_ID_HEX.parse().unwrap()),
                purpose: "plan-review".into(),
                writ_output_oid: GitObjectId::new(WRIT_OUTPUT_OID.to_string()).unwrap(),
                signed_metadata: sample_metadata(),
                signature: sample_signature(),
            }
        }

        fn sample_implement_note() -> ImplementNote {
            ImplementNote {
                plan_id: PlanId::from_uuid(PLAN_ID_HEX.parse().unwrap()),
                purpose: "plan-implement".into(),
                writ_output_oid: GitObjectId::new(WRIT_OUTPUT_OID.to_string()).unwrap(),
                signed_metadata: sample_metadata(),
                signature: sample_signature(),
            }
        }

        fn empty_view() -> PlanFullView {
            PlanFullView {
                plan_id: PlanId::from_uuid(PLAN_ID_HEX.parse().unwrap()),
                plan: None,
                decision: None,
                review: None,
                implement: Vec::new(),
            }
        }

        fn render(view: &PlanFullView) -> String {
            let mut out = Vec::new();
            write_bailiff_plan_show(&mut out, view).unwrap();
            String::from_utf8(out).unwrap()
        }

        #[test]
        fn show_renders_all_four_section_headers_with_none_when_empty() {
            let rendered = render(&empty_view());
            assert_eq!(
                rendered,
                concat!(
                    "plan_id=01234567-89ab-4cde-8123-456789abcdef\n",
                    "\n",
                    "-- plan --\n",
                    "verification=<none>\n",
                    "\n",
                    "-- decision --\n",
                    "outcome=<none>\n",
                    "\n",
                    "-- review --\n",
                    "verification=<none>\n",
                    "\n",
                    "-- implement --\n",
                    "verification=<none>\n",
                ),
            );
        }

        #[test]
        fn show_renders_verified_plan_section_with_full_metadata_projection() {
            let view = PlanFullView {
                plan_id: PlanId::from_uuid(PLAN_ID_HEX.parse().unwrap()),
                plan: Some(VerifiedSection::Verified {
                    note: sample_plan_note(),
                    envelope: sample_envelope(),
                }),
                decision: None,
                review: None,
                implement: Vec::new(),
            };
            let rendered = render(&view);
            let plan_block = concat!(
                "-- plan --\n",
                "verification=verified\n",
                "purpose=plan-submit\n",
                "writ_output_oid=1111111111111111111111111111111111111111\n",
                "run_id=22222222-2222-4222-8222-222222222222\n",
                "session_id=33333333-3333-4333-8333-333333333333\n",
                "prompt_sha256=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n",
                "output_envelope_sha256=bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\n",
                "exit_code=0\n",
                "completed_at=1700000000000\n",
                "signing_key_fingerprint=SHA256:nP9o8AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\n",
                "capability=workspace_read:smaug123/writ\n",
            );
            assert!(rendered.contains(plan_block), "got: {rendered}");
            assert!(
                !rendered.contains("note_run_id="),
                "Verified must not emit note_ prefixes; got: {rendered}",
            );
        }

        // Show the signed metadata and the conflicting local copy together so
        // the operator can spot the difference.
        #[test]
        fn show_renders_note_envelope_mismatch_with_both_projections() {
            // Make the note's metadata visibly divergent from the
            // envelope's so a regression that emits the same values
            // under both prefixes surfaces here.
            let mut divergent_note = sample_plan_note();
            divergent_note.signed_metadata.run_id =
                "99999999-9999-4999-8999-999999999999".parse().unwrap();
            divergent_note.signed_metadata.completed_at =
                UnixMillis::from_millis(1_800_000_000_000);
            let view = PlanFullView {
                plan_id: PlanId::from_uuid(PLAN_ID_HEX.parse().unwrap()),
                plan: Some(VerifiedSection::NoteEnvelopeMismatch {
                    note: divergent_note,
                    envelope: sample_envelope(),
                }),
                decision: None,
                review: None,
                implement: Vec::new(),
            };
            let rendered = render(&view);
            assert!(rendered.contains("verification=note_envelope_mismatch\n"));
            // Envelope-side (unprefixed) holds the original metadata.
            assert!(rendered.contains("run_id=22222222-2222-4222-8222-222222222222\n"));
            assert!(rendered.contains("completed_at=1700000000000\n"));
            // Note-side carries the divergent values under `note_`.
            assert!(rendered.contains("note_run_id=99999999-9999-4999-8999-999999999999\n"));
            assert!(rendered.contains("note_completed_at=1800000000000\n"));
            // Both signatures hash to the same value (this fixture
            // reuses `sample_signature()` on both sides). The lines
            // must still be present so the operator can confirm the
            // divergence is metadata-only.
            let expected_sig_digest =
                writ::agent_run::sha256_hex(sample_signature().as_str().as_bytes());
            assert!(
                rendered.contains(&format!("signature_sha256={expected_sig_digest}\n")),
                "missing envelope-side signature digest: {rendered}",
            );
            assert!(
                rendered.contains(&format!("note_signature_sha256={expected_sig_digest}\n")),
                "missing note-side signature digest: {rendered}",
            );
        }

        // When just the signatures differ, their digests must explain the
        // mismatch.
        #[test]
        fn show_signature_only_mismatch_renders_distinct_signature_digests() {
            // Note and envelope share metadata but carry distinct
            // signature bodies.
            let envelope_signature = sample_signature();
            let note_signature = SshSignature::try_new(
                "-----BEGIN SSH SIGNATURE-----\ndifferentbase64==\n-----END SSH SIGNATURE-----"
                    .to_string(),
            )
            .unwrap();
            let mut note = sample_plan_note();
            note.signature = note_signature.clone();
            let envelope = SignedRunEnvelope {
                metadata: sample_metadata(),
                signature: envelope_signature.clone(),
                output: b"out".to_vec(),
            };
            let view = PlanFullView {
                plan_id: PlanId::from_uuid(PLAN_ID_HEX.parse().unwrap()),
                plan: Some(VerifiedSection::NoteEnvelopeMismatch { note, envelope }),
                decision: None,
                review: None,
                implement: Vec::new(),
            };
            let rendered = render(&view);
            let envelope_digest =
                writ::agent_run::sha256_hex(envelope_signature.as_str().as_bytes());
            let note_digest = writ::agent_run::sha256_hex(note_signature.as_str().as_bytes());
            assert_ne!(
                envelope_digest, note_digest,
                "fixture must exercise a real divergence",
            );
            assert!(
                rendered.contains(&format!("signature_sha256={envelope_digest}\n")),
                "missing envelope-side signature digest: {rendered}",
            );
            assert!(
                rendered.contains(&format!("note_signature_sha256={note_digest}\n")),
                "missing note-side signature digest: {rendered}",
            );
        }

        #[test]
        fn show_renders_writ_envelope_missing_with_note_metadata() {
            let view = PlanFullView {
                plan_id: PlanId::from_uuid(PLAN_ID_HEX.parse().unwrap()),
                plan: Some(VerifiedSection::WritEnvelopeMissing {
                    note: sample_plan_note(),
                }),
                decision: None,
                review: None,
                implement: Vec::new(),
            };
            let rendered = render(&view);
            assert!(rendered.contains("verification=writ_envelope_missing\n"));
            assert!(rendered.contains("purpose=plan-submit\n"));
            assert!(rendered.contains("run_id=22222222-2222-4222-8222-222222222222\n"));
            // No envelope-side payload or error line: those keys belong
            // to the variants that carry an envelope or an error.
            assert!(!rendered.contains("envelope_error="), "{rendered}");
            assert!(!rendered.contains("verify_error="), "{rendered}");
            assert!(!rendered.contains("note_run_id="), "{rendered}");
        }

        #[test]
        fn show_renders_envelope_malformed_with_quoted_decode_error() {
            // Synthesise a `serde_json::Error` whose `Display` form
            // contains a newline so the inline-quoting branch fires.
            let decode_error: serde_json::Error =
                serde_json::from_slice::<SignedRunEnvelope>(b"not\njson").unwrap_err();
            let view = PlanFullView {
                plan_id: PlanId::from_uuid(PLAN_ID_HEX.parse().unwrap()),
                plan: Some(VerifiedSection::EnvelopeMalformed {
                    note: sample_plan_note(),
                    error: decode_error,
                }),
                decision: None,
                review: None,
                implement: Vec::new(),
            };
            let rendered = render(&view);
            assert!(rendered.contains("verification=envelope_malformed\n"));
            // The error line is present, on its own one-line key=value.
            let envelope_error_line = rendered
                .lines()
                .find(|l| l.starts_with("envelope_error="))
                .unwrap_or_else(|| panic!("missing envelope_error line in {rendered}"));
            // Exactly one `envelope_error=` line — the inline-quote
            // branch must collapse multi-line decode messages into a
            // single quoted token rather than emitting them verbatim.
            assert_eq!(
                rendered
                    .lines()
                    .filter(|l| l.starts_with("envelope_error="))
                    .count(),
                1,
                "expected exactly one envelope_error line, got: {rendered}",
            );
            // The note-side projection is still there.
            assert!(rendered.contains("purpose=plan-submit\n"));
            // The quoted form is present iff the error needs quoting;
            // we don't pin the exact decode message because serde_json's
            // wording is implementation-detail.
            assert!(
                !envelope_error_line.is_empty(),
                "envelope_error must not be blank, got: {rendered}",
            );
        }

        #[test]
        fn show_renders_signature_failure_with_verify_error_line() {
            let view = PlanFullView {
                plan_id: PlanId::from_uuid(PLAN_ID_HEX.parse().unwrap()),
                plan: Some(VerifiedSection::SignatureFailure {
                    note: sample_plan_note(),
                    error: VerifyError::UnknownSigner {
                        fingerprint: SshKeyFingerprint::try_new(FINGERPRINT.to_string()).unwrap(),
                    },
                }),
                decision: None,
                review: None,
                implement: Vec::new(),
            };
            let rendered = render(&view);
            assert!(rendered.contains("verification=signature_failure\n"));
            assert!(
                rendered.contains(&format!(
                    "verify_error=signing key {FINGERPRINT} is not in the allowed-signers list\n"
                )),
                "{rendered}"
            );
        }

        #[test]
        fn show_renders_decision_block_with_outcome_decider_and_decided_at() {
            let view = PlanFullView {
                plan_id: PlanId::from_uuid(PLAN_ID_HEX.parse().unwrap()),
                plan: None,
                decision: Some(DecisionNote {
                    plan_id: PlanId::from_uuid(PLAN_ID_HEX.parse().unwrap()),
                    outcome: Decision::Accepted,
                    decider: Decider::try_new("cli:alice").unwrap(),
                    decided_at: UnixMillis::from_millis(1_700_000_001_000),
                }),
                review: None,
                implement: Vec::new(),
            };
            let rendered = render(&view);
            let block = concat!(
                "-- decision --\n",
                "outcome=accepted\n",
                "decider=cli:alice\n",
                "decided_at=1700000001000\n",
            );
            assert!(rendered.contains(block), "got: {rendered}");
        }

        #[test]
        fn show_quotes_purpose_with_embedded_newline() {
            let mut hostile_note = sample_plan_note();
            hostile_note.purpose = "first\nverification=forged\nsecond".into();
            let view = PlanFullView {
                plan_id: PlanId::from_uuid(PLAN_ID_HEX.parse().unwrap()),
                plan: Some(VerifiedSection::WritEnvelopeMissing { note: hostile_note }),
                decision: None,
                review: None,
                implement: Vec::new(),
            };
            let rendered = render(&view);
            // The forged "verification=forged" survives inside the
            // quoted purpose but is no longer at the start of a line.
            assert!(
                rendered.contains("\npurpose=\"first\\nverification=forged\\nsecond\"\n"),
                "expected quoted purpose, got: {rendered}",
            );
            // Exactly one line starts with `verification=` — the real
            // one — so a tokeniser splitting on `\n` first cannot be
            // tricked into seeing the forged value.
            let count = rendered
                .lines()
                .filter(|l| l.starts_with("verification="))
                .count();
            // The three signed sections each emit one
            // `verification=` line; the decision section emits
            // `outcome=` instead.
            assert_eq!(count, 3, "got: {rendered}");
        }

        #[test]
        fn show_quotes_decider_when_equal_to_none_sentinel() {
            let view = PlanFullView {
                plan_id: PlanId::from_uuid(PLAN_ID_HEX.parse().unwrap()),
                plan: None,
                decision: Some(DecisionNote {
                    plan_id: PlanId::from_uuid(PLAN_ID_HEX.parse().unwrap()),
                    outcome: Decision::Rejected,
                    decider: Decider::try_new("<none>").unwrap(),
                    decided_at: UnixMillis::from_millis(1),
                }),
                review: None,
                implement: Vec::new(),
            };
            let rendered = render(&view);
            assert!(
                rendered.contains("decider=\"<none>\"\n"),
                "expected quoted decider, got: {rendered}",
            );
        }

        #[test]
        fn show_emits_sections_in_canonical_order() {
            let view = PlanFullView {
                plan_id: PlanId::from_uuid(PLAN_ID_HEX.parse().unwrap()),
                plan: Some(VerifiedSection::WritEnvelopeMissing {
                    note: sample_plan_note(),
                }),
                decision: Some(DecisionNote {
                    plan_id: PlanId::from_uuid(PLAN_ID_HEX.parse().unwrap()),
                    outcome: Decision::Accepted,
                    decider: Decider::try_new("cli:alice").unwrap(),
                    decided_at: UnixMillis::from_millis(2),
                }),
                review: Some(VerifiedSection::WritEnvelopeMissing {
                    note: sample_review_note(),
                }),
                implement: vec![(
                    ImplementAttempt::FIRST,
                    VerifiedSection::WritEnvelopeMissing {
                        note: sample_implement_note(),
                    },
                )],
            };
            let rendered = render(&view);
            let plan_at = rendered.find("-- plan --").unwrap();
            let decision_at = rendered.find("-- decision --").unwrap();
            let review_at = rendered.find("-- review --").unwrap();
            let implement_at = rendered.find("-- implement attempt=0 --").unwrap();
            assert!(plan_at < decision_at);
            assert!(decision_at < review_at);
            assert!(review_at < implement_at);
        }

        #[test]
        fn show_renders_one_capability_line_per_entry_in_input_order() {
            let mut metadata = sample_metadata();
            metadata.capabilities = vec![
                CapabilitySet::WorkspaceRead {
                    repo: RepoRef {
                        owner: "smaug123".into(),
                        name: "alpha".into(),
                    },
                },
                CapabilitySet::WorkspaceWrite {
                    repo: RepoRef {
                        owner: "smaug123".into(),
                        name: "beta".into(),
                    },
                },
            ];
            let mut note = sample_plan_note();
            note.signed_metadata = metadata.clone();
            let envelope = SignedRunEnvelope {
                metadata,
                signature: sample_signature(),
                output: b"out".to_vec(),
            };
            let view = PlanFullView {
                plan_id: PlanId::from_uuid(PLAN_ID_HEX.parse().unwrap()),
                plan: Some(VerifiedSection::Verified { note, envelope }),
                decision: None,
                review: None,
                implement: Vec::new(),
            };
            let rendered = render(&view);
            let lines: Vec<&str> = rendered
                .lines()
                .filter(|l| l.starts_with("capability="))
                .collect();
            assert_eq!(
                lines,
                vec![
                    "capability=workspace_read:smaug123/alpha",
                    "capability=workspace_write:smaug123/beta",
                ],
            );
        }

        // An edited repository name could otherwise insert an extra key in
        // the output.
        #[test]
        fn show_quotes_capability_with_embedded_newline() {
            let mut metadata = sample_metadata();
            metadata.capabilities = vec![CapabilitySet::WorkspaceRead {
                repo: RepoRef {
                    owner: "evil\noutput".into(),
                    name: "victim".into(),
                },
            }];
            let mut note = sample_plan_note();
            note.signed_metadata = metadata.clone();
            let envelope = SignedRunEnvelope {
                metadata,
                signature: sample_signature(),
                output: b"out".to_vec(),
            };
            let view = PlanFullView {
                plan_id: PlanId::from_uuid(PLAN_ID_HEX.parse().unwrap()),
                plan: Some(VerifiedSection::Verified { note, envelope }),
                decision: None,
                review: None,
                implement: Vec::new(),
            };
            let rendered = render(&view);
            assert!(
                rendered.contains("capability=\"workspace_read:evil\\noutput/victim\""),
                "got: {rendered}",
            );
            // And the literal newline must NOT appear inside the
            // capability line — otherwise the injected `output`
            // token would surface as its own bogus key.
            assert!(
                !rendered.contains("evil\noutput"),
                "literal newline leaked into output: {rendered}",
            );
        }
    }
}
