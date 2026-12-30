//! Build the signed record of a completed agent run from its audit entry and saved
//! output. Host and VM runs use the same format.

use std::path::PathBuf;

use crate::core::{SessionId, Sha256Hex};

/// Why the broker could not read, check or sign the recorded output.
#[derive(Debug, thiserror::Error)]
pub enum MaterializeRunEnvelopeError {
    #[error("read {stream} log file {}: {source}", path.display())]
    StreamRead {
        stream: &'static str,
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error(
        "{stream} log file {} no longer matches the outcome row describing it \
         (row: {recorded_byte_len} bytes, {recorded_sha256}; file: {found_byte_len} bytes, {found_sha256})",
        path.display()
    )]
    StreamChanged {
        stream: &'static str,
        path: PathBuf,
        recorded_byte_len: u64,
        recorded_sha256: Sha256Hex,
        found_byte_len: u64,
        found_sha256: Sha256Hex,
    },
    #[error(
        "{stream} log file {} is not a regular file; refusing to read it",
        path.display()
    )]
    StreamNotRegularFile { stream: &'static str, path: PathBuf },
    #[error("sign canonical metadata: {0}")]
    Sign(#[source] crate::signing::WritSigningKeyError),
}

/// The signed record and its encoded Git note. Use the record for the reply and
/// write `envelope_bytes` to the notes repository.
#[derive(Debug)]
pub struct MaterializedRunEnvelope {
    pub envelope: crate::run_envelope::SignedRunEnvelope,
    pub envelope_bytes: Vec<u8>,
}

/// Check the saved stdout and stderr against the outcome, then sign the metadata
/// for the run. Supply the session ID, prompt digest and capabilities for the same
/// request.
///
/// Each file must be a regular file with the recorded length and digest. The note
/// keeps at most 4 MiB per stream. A truncation marker tells readers if either
/// capture or encoding shortened the output.
///
/// This returns the note for the caller to store. It does not update the audit log
/// or write to Git.
pub async fn materialize_signed_run_envelope(
    outcome: &crate::audit::AgentRunOutcomeAuditRecord,
    session_id: SessionId,
    prompt_sha256: crate::core::Sha256Hex,
    capabilities: Vec<crate::core::CapabilitySet>,
    signing_key: &crate::signing::WritSigningKey,
) -> Result<MaterializedRunEnvelope, MaterializeRunEnvelopeError> {
    use crate::protocol::SignedRunMetadata;
    use crate::run_envelope::{OutputEnvelope, SignedRunEnvelope};

    let (stdout_bytes, stdout_host_truncated_at) = read_stream_capped_from_disk(
        "stdout",
        &outcome.outcome.stdout,
        crate::server::MAX_RUN_AGENT_STREAM_BYTES,
    )
    .await?;
    let (stderr_bytes, stderr_host_truncated_at) = read_stream_capped_from_disk(
        "stderr",
        &outcome.outcome.stderr,
        crate::server::MAX_RUN_AGENT_STREAM_BYTES,
    )
    .await?;
    // Two truncation layers stack: the *capture* cap decided what landed on
    // disk in the first place (1 MiB per stream by default inside a guest,
    // per `DEFAULT_AGENT_RUN_STREAM_CAPTURE_BYTES`; 4 MiB on the host arm),
    // and the envelope cap (`MAX_RUN_AGENT_STREAM_BYTES`, 4 MiB) re-bounds
    // what we read back off disk. The file is at most the retained prefix, so
    // whenever the capture already truncated, the file *is* that prefix and
    // the read-back cap does not fire — `host_truncated_at` is `None` even
    // though the stream was longer. Without consulting
    // `outcome.outcome.<stream>.truncated` the envelope would then be signed
    // as if the prefix were the whole stream and a verifier would see no
    // marker: certain on the host arm (where the two caps are equal, so the
    // read-back cap *never* fires) and common on the VM arm. Fall back to the
    // recorded flag when the read-back cap didn't trigger; `byte_len` is the
    // retained prefix length when truncated, which is the correct cap point.
    //
    // A capture stopped at the run's deadline sets the marker for the same
    // reason, and it is a *third* layer rather than a variant of the capture
    // cap. The envelope asks one question — "are these bytes the whole stream,
    // or a prefix of it?" — and both endings answer "a prefix". Only the audit
    // row needs to keep *why* apart, which is what its two flags are for; a
    // verifier holding an envelope needs to know not to read the absence of
    // more bytes as the agent having stopped writing.
    //
    // Without this, the case is exactly the one the comment above describes and
    // worse: a stream cut at the deadline before ever reaching either cap has
    // `truncated == false` and a file shorter than the read-back cap, so
    // *neither* existing source fires and the envelope would be signed as the
    // complete output of a run whose output writ merely stopped listening to.
    let prefix_at = |summary: &crate::agent_run::AgentRunStreamSummary| {
        (summary.truncated || summary.stopped_at_deadline).then_some(summary.byte_len)
    };
    let stdout_truncated_at =
        stdout_host_truncated_at.or_else(|| prefix_at(&outcome.outcome.stdout));
    let stderr_truncated_at =
        stderr_host_truncated_at.or_else(|| prefix_at(&outcome.outcome.stderr));

    let output_envelope = OutputEnvelope {
        stdout: stdout_bytes,
        stderr: stderr_bytes,
        stdout_truncated_at,
        stderr_truncated_at,
    };
    let output_envelope_bytes = output_envelope.to_bytes();
    let output_envelope_sha256 = crate::agent_run::sha256_hex(&output_envelope_bytes);

    let metadata = SignedRunMetadata {
        run_id: outcome.outcome.run_id,
        session_id,
        prompt_sha256,
        output_envelope_sha256,
        capabilities,
        exit_code: outcome.outcome.exit_code,
        completed_at: outcome.completed_at,
        signing_key_fingerprint: signing_key.fingerprint(),
    };
    let canonical = metadata.canonical_bytes();
    let signature = signing_key
        .sign(&canonical)
        .map_err(MaterializeRunEnvelopeError::Sign)?;

    let envelope = SignedRunEnvelope {
        metadata,
        signature,
        output: output_envelope_bytes,
    };
    let envelope_bytes = envelope.to_bytes();
    Ok(MaterializedRunEnvelope {
        envelope,
        envelope_bytes,
    })
}

enum OpenRegularFileError {
    Io(std::io::Error),
    NotRegular,
}

/// Open the saved stream. Reject a symlink or any file that is not a regular file.
async fn open_regular_file(
    path: &std::path::Path,
) -> Result<tokio::fs::File, OpenRegularFileError> {
    // A process may have replaced the log with a named pipe. Opening a
    // pipe normally waits for a writer before we can even check its type.
    // Inspect the open descriptor so the check applies to the file we read.
    let file = tokio::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK | libc::O_NOFOLLOW)
        .open(path)
        .await
        .map_err(OpenRegularFileError::Io)?;
    let metadata = file.metadata().await.map_err(OpenRegularFileError::Io)?;
    if !metadata.is_file() {
        return Err(OpenRegularFileError::NotRegular);
    }
    Ok(file)
}

/// One stream file, read back for the envelope.
///
/// `retained` is what gets signed; the `file_*` pair describes the whole file
/// and is what the outcome row is checked against. They differ exactly when
/// the file ran past the read cap — and the row describes the file, so the
/// check has to be against the file, not against the prefix.
struct StreamReadback {
    /// The bytes the envelope will carry: the file, or its first `cap` bytes.
    retained: Vec<u8>,
    /// `Some(cap)` iff the file ran past the cap, so `retained` is a prefix.
    capped_at: Option<u64>,
    /// Length of the whole file, capped or not.
    file_byte_len: u64,
    /// SHA-256 of the whole file, directly comparable with the outcome row's
    /// `sha256_hex` (which also describes the file).
    file_sha256_hex: Sha256Hex,
}

async fn read_stream_capped_from_disk(
    stream: &'static str,
    summary: &crate::agent_run::AgentRunStreamSummary,
    cap: usize,
) -> Result<(Vec<u8>, Option<u64>), MaterializeRunEnvelopeError> {
    let path = summary.path.as_path();
    let read_error = |source| MaterializeRunEnvelopeError::StreamRead {
        stream,
        path: path.to_path_buf(),
        source,
    };
    let file = open_regular_file(path).await.map_err(|err| match err {
        OpenRegularFileError::Io(source) => read_error(source),
        OpenRegularFileError::NotRegular => MaterializeRunEnvelopeError::StreamNotRegularFile {
            stream,
            path: path.to_path_buf(),
        },
    })?;
    let readback = read_capped_and_hashed(file, cap, summary.byte_len)
        .await
        .map_err(read_error)?;
    check_matches_summary(stream, summary, &readback)?;
    Ok((readback.retained, readback.capped_at))
}

/// Keep at most `cap` bytes and hash what we read. Stop after the first byte
/// beyond the recorded length.
async fn read_capped_and_hashed<R>(
    mut reader: R,
    cap: usize,
    expected_byte_len: u64,
) -> std::io::Result<StreamReadback>
where
    R: tokio::io::AsyncRead + Unpin,
{
    use tokio::io::AsyncReadExt;
    // A file can grow while we read it. One extra byte proves the length
    // changed, even if a writer never stops appending. Within that limit
    // we still need to hash bytes beyond the prefix kept in the note.
    let mut retained: Vec<u8> = Vec::new();
    let mut tmp = vec![0u8; 16 * 1024];
    let mut capped_at: Option<u64> = None;
    let mut file_byte_len: u64 = 0;
    let mut digest = crate::agent_run::Sha256Stream::new();
    loop {
        let n = reader.read(&mut tmp).await?;
        if n == 0 {
            return Ok(StreamReadback {
                retained,
                capped_at,
                file_byte_len,
                file_sha256_hex: digest.finish_hex(),
            });
        }
        let chunk = &tmp[..n];
        digest.update(chunk);
        file_byte_len = file_byte_len.saturating_add(n as u64);
        let room = cap.saturating_sub(retained.len());
        let outgrew_its_row = file_byte_len > expected_byte_len;
        if room == 0 {
            // Already filled exactly to the cap; more bytes prove it overran.
            capped_at = Some(cap as u64);
        } else if n <= room {
            retained.extend_from_slice(chunk);
        } else {
            retained.extend_from_slice(&chunk[..room]);
            capped_at = Some(cap as u64);
        }
        if outgrew_its_row {
            // The file is already longer than the row claims, so the check
            // refuses whatever else is in it. Returning a digest of a prefix is
            // safe precisely because it cannot be mistaken for a match: the
            // length disagrees on its own.
            return Ok(StreamReadback {
                retained,
                capped_at,
                file_byte_len,
                file_sha256_hex: digest.finish_hex(),
            });
        }
    }
}

/// Fail if the saved file has a different length or hash from the one recorded at
/// capture time.
fn check_matches_summary(
    stream: &'static str,
    summary: &crate::agent_run::AgentRunStreamSummary,
    readback: &StreamReadback,
) -> Result<(), MaterializeRunEnvelopeError> {
    // A change beyond the retained prefix still invalidates the file.
    if readback.file_byte_len == summary.byte_len && readback.file_sha256_hex == summary.sha256_hex
    {
        return Ok(());
    }
    Err(MaterializeRunEnvelopeError::StreamChanged {
        stream,
        path: summary.path.clone(),
        recorded_byte_len: summary.byte_len,
        recorded_sha256: summary.sha256_hex.clone(),
        found_byte_len: readback.file_byte_len,
        found_sha256: readback.file_sha256_hex.clone(),
    })
}

#[cfg(test)]
mod tests;
