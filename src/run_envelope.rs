//! Read and write the Git note that records an agent run. Each note contains the
//! captured output, the metadata describing the run and a signature over that
//! metadata.
//!
//! Decode the note with [`SignedRunEnvelope::from_bytes`]. Use
//! [`verify_run_envelope`](crate::run_verify::verify_run_envelope) to check the
//! output and signature against your trusted keys. Then decode
//! [`SignedRunEnvelope::output`] with [`OutputEnvelope::from_bytes`] to read
//! stdout and stderr separately.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::core::SshSignature;
use crate::protocol::SignedRunMetadata;

/// The bytes retained from each stream. A truncation marker gives the byte offset
/// where the retained prefix ends.
///
/// ```
/// use writ::run_envelope::OutputEnvelope;
///
/// let captured = OutputEnvelope {
///     stdout: b"abc".to_vec(),
///     stderr: vec![0xff],
///     stdout_truncated_at: Some(3),
///     stderr_truncated_at: None,
/// };
/// let bytes = captured.to_bytes();
/// assert_eq!(OutputEnvelope::from_bytes(&bytes)?, captured);
/// # Ok::<(), serde_json::Error>(())
/// ```
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OutputEnvelope {
    /// The bytes retained from standard output.
    #[serde(with = "base64_bytes")]
    pub stdout: Vec<u8>,
    /// The bytes retained from standard error.
    #[serde(with = "base64_bytes")]
    pub stderr: Vec<u8>,
    /// Where the retained stdout prefix ends, or `None` if the stream was kept in
    /// full.
    pub stdout_truncated_at: Option<u64>,
    /// Where the retained stderr prefix ends, or `None` if the stream was kept in
    /// full.
    pub stderr_truncated_at: Option<u64>,
}

impl OutputEnvelope {
    /// Encode both streams as compact JSON with base64 for the raw bytes. The
    /// broker hashes these bytes for the signed metadata.
    pub fn to_bytes(&self) -> Vec<u8> {
        serde_json::to_vec(self).expect("OutputEnvelope serialises to JSON without IO; cannot fail")
    }

    /// Decode the captured streams and their truncation markers.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, serde_json::Error> {
        serde_json::from_slice(bytes)
    }
}

/// One complete Git note. With a trusted public key you can verify it offline.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedRunEnvelope {
    pub metadata: SignedRunMetadata,
    pub signature: SshSignature,
    /// The encoded [`OutputEnvelope`]. The signed metadata includes a digest of
    /// these exact bytes.
    #[serde(with = "base64_bytes")]
    pub output: Vec<u8>,
}

impl SignedRunEnvelope {
    /// Encode the complete note as JSON.
    pub fn to_bytes(&self) -> Vec<u8> {
        serde_json::to_vec(self)
            .expect("SignedRunEnvelope serialises to JSON without IO; cannot fail")
    }

    /// Parse a note without verifying its contents or signature.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, serde_json::Error> {
        serde_json::from_slice(bytes)
    }
}

mod base64_bytes {
    use super::*;

    pub fn serialize<S: Serializer>(bytes: &[u8], serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&BASE64_STANDARD.encode(bytes))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Vec<u8>, D::Error> {
        let s = String::deserialize(deserializer)?;
        BASE64_STANDARD.decode(s).map_err(serde::de::Error::custom)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::{CapabilitySet, RepoRef, Sha256Hex, SshKeyFingerprint, UnixMillis};

    fn sample_metadata() -> SignedRunMetadata {
        SignedRunMetadata {
            run_id: "f2f2f2f2-0000-0000-0000-000000000001".parse().unwrap(),
            session_id: "00000000-0000-0000-0000-000000000001".parse().unwrap(),
            prompt_sha256: Sha256Hex::try_new(std::iter::repeat_n('a', 64).collect::<String>())
                .unwrap(),
            output_envelope_sha256: Sha256Hex::try_new(
                std::iter::repeat_n('b', 64).collect::<String>(),
            )
            .unwrap(),
            capabilities: vec![CapabilitySet::WorkspaceRead {
                repo: RepoRef {
                    owner: "o".into(),
                    name: "n".into(),
                },
            }],
            exit_code: 0,
            completed_at: UnixMillis::from_millis(1_700_000_000_000),
            signing_key_fingerprint: SshKeyFingerprint::try_new(
                "SHA256:Wn0p0WC9F8bJ35rwTRsLP6w8b9ZsZh4HX0FYpC0Zg",
            )
            .unwrap(),
        }
    }

    use crate::test_support::sample_signature;

    #[test]
    fn round_trip_through_to_bytes_preserves_fields() {
        let env = SignedRunEnvelope {
            metadata: sample_metadata(),
            signature: sample_signature(),
            output: b"hello\nworld\n".to_vec(),
        };
        let bytes = env.to_bytes();
        let back = SignedRunEnvelope::from_bytes(&bytes).unwrap();
        assert_eq!(back, env);
    }

    /// Arbitrary binary bytes — including embedded NULs and high-byte
    /// non-UTF-8 — must survive an encode/decode round-trip byte-exact.
    /// The output channel from a noop child can legitimately produce
    /// any byte sequence, and a verifier re-hashes those exact bytes
    /// to check `output_envelope_sha256`.
    #[test]
    fn round_trip_preserves_arbitrary_binary_output() {
        let output: Vec<u8> = (0u8..=255).collect();
        let env = SignedRunEnvelope {
            metadata: sample_metadata(),
            signature: sample_signature(),
            output: output.clone(),
        };
        let back = SignedRunEnvelope::from_bytes(&env.to_bytes()).unwrap();
        assert_eq!(back.output, output);
    }

    /// Empty output is legal — a `true`-like child produces zero bytes,
    /// and the metadata's `output_envelope_sha256` still binds it via
    /// the well-defined SHA-256 of the empty string.
    #[test]
    fn round_trip_accepts_empty_output() {
        let env = SignedRunEnvelope {
            metadata: sample_metadata(),
            signature: sample_signature(),
            output: Vec::new(),
        };
        let back = SignedRunEnvelope::from_bytes(&env.to_bytes()).unwrap();
        assert_eq!(back.output, Vec::<u8>::new());
    }

    /// `deny_unknown_fields` catches a wire-level extra key at decode
    /// time. The envelope's three fields are a closed set; a silently
    /// accepted extra would let a producer attach unverified data that
    /// no verifier rules on.
    #[test]
    fn rejects_unknown_top_level_field() {
        let env = SignedRunEnvelope {
            metadata: sample_metadata(),
            signature: sample_signature(),
            output: b"hi".to_vec(),
        };
        let mut value: serde_json::Value = serde_json::to_value(&env).unwrap();
        value
            .as_object_mut()
            .unwrap()
            .insert("extra".into(), serde_json::Value::Bool(true));
        let bytes = serde_json::to_vec(&value).unwrap();
        let err = SignedRunEnvelope::from_bytes(&bytes).unwrap_err();
        assert!(
            err.to_string().contains("extra") || err.to_string().contains("unknown field"),
            "expected unknown-field error, got: {err}",
        );
    }

    /// A non-base64 `output` field must be a hard decode error, not a
    /// silent treatment as empty bytes — otherwise a corrupted wrapper
    /// could pass the `output_envelope_sha256` check trivially for a
    /// metadata whose digest happens to be `sha256("")`.
    #[test]
    fn rejects_non_base64_output() {
        let mut value = serde_json::to_value(SignedRunEnvelope {
            metadata: sample_metadata(),
            signature: sample_signature(),
            output: b"ok".to_vec(),
        })
        .unwrap();
        value["output"] = serde_json::Value::String("not base64!!!".into());
        let bytes = serde_json::to_vec(&value).unwrap();
        let err = SignedRunEnvelope::from_bytes(&bytes).unwrap_err();
        // base64 errors carry their own messages — just confirm we
        // fail rather than silently producing an empty-output envelope.
        assert!(!err.to_string().is_empty());
    }

    /// Pin the wire-level key names and field order so a future
    /// serde-rename or struct-field reorder is a visible diff in this
    /// test rather than a silent break of every existing note in
    /// writ's repo. Inspecting the JSON string directly is necessary
    /// because `serde_json::Value` stores keys in a `BTreeMap` and
    /// re-sorts them alphabetically.
    #[test]
    fn pins_top_level_keys() {
        let env = SignedRunEnvelope {
            metadata: sample_metadata(),
            signature: sample_signature(),
            output: b"x".to_vec(),
        };
        let json = String::from_utf8(env.to_bytes()).unwrap();
        let metadata_at = json.find("\"metadata\"").unwrap();
        let signature_at = json.find("\"signature\"").unwrap();
        let output_at = json.find("\"output\"").unwrap();
        assert!(
            metadata_at < signature_at && signature_at < output_at,
            "expected metadata < signature < output in {json}",
        );
    }

    /// Round-trip stdout + stderr through the framed envelope. Each
    /// stream must survive byte-exact and the truncation markers must
    /// be preserved verbatim — verifiers use the exact bytes to
    /// re-derive `output_envelope_sha256`, so any silent mutation here
    /// would surface as a signature-vs-content mismatch.
    #[test]
    fn output_envelope_round_trips_both_streams() {
        let env = OutputEnvelope {
            stdout: b"hello\n".to_vec(),
            stderr: b"oops\n".to_vec(),
            stdout_truncated_at: None,
            stderr_truncated_at: None,
        };
        let back = OutputEnvelope::from_bytes(&env.to_bytes()).unwrap();
        assert_eq!(back, env);
    }

    /// Arbitrary binary bytes on either stream — including embedded
    /// NULs and the full 0..=255 range — must survive a round-trip
    /// byte-exact. The agent's output channels are opaque to writ,
    /// so any byte pattern is legitimate.
    #[test]
    fn output_envelope_round_trips_binary() {
        let stdout: Vec<u8> = (0u8..=255).collect();
        let mut stderr: Vec<u8> = (0u8..=255).rev().collect();
        stderr.push(0);
        stderr.push(255);
        let env = OutputEnvelope {
            stdout: stdout.clone(),
            stderr: stderr.clone(),
            stdout_truncated_at: None,
            stderr_truncated_at: None,
        };
        let back = OutputEnvelope::from_bytes(&env.to_bytes()).unwrap();
        assert_eq!(back.stdout, stdout);
        assert_eq!(back.stderr, stderr);
    }

    /// Per-stream truncation markers must survive verbatim. The cap
    /// offset is what a verifier needs to know to decide whether to
    /// trust the partial capture, so any mismatch between the producer
    /// and consumer view of "where we stopped" is a correctness bug.
    #[test]
    fn output_envelope_round_trips_truncation_offsets() {
        let env = OutputEnvelope {
            stdout: vec![b'a'; 1024],
            stderr: vec![b'b'; 512],
            stdout_truncated_at: Some(1024),
            stderr_truncated_at: Some(512),
        };
        let back = OutputEnvelope::from_bytes(&env.to_bytes()).unwrap();
        assert_eq!(back, env);
    }

    /// `deny_unknown_fields` on the inner envelope catches a
    /// wire-level extra key at decode time, the same as the outer
    /// envelope. The four fields are a closed set bound by
    /// `output_envelope_sha256`; a silently accepted extra would let a
    /// producer attach unverified data that no verifier rules on.
    #[test]
    fn output_envelope_rejects_unknown_field() {
        let env = OutputEnvelope {
            stdout: b"o".to_vec(),
            stderr: b"e".to_vec(),
            stdout_truncated_at: None,
            stderr_truncated_at: None,
        };
        let mut value: serde_json::Value = serde_json::to_value(&env).unwrap();
        value
            .as_object_mut()
            .unwrap()
            .insert("extra".into(), serde_json::Value::Bool(true));
        let bytes = serde_json::to_vec(&value).unwrap();
        let err = OutputEnvelope::from_bytes(&bytes).unwrap_err();
        assert!(
            err.to_string().contains("extra") || err.to_string().contains("unknown field"),
            "expected unknown-field error, got: {err}",
        );
    }

    /// Pin the wire-level field names and order of `OutputEnvelope`.
    /// The bytes from [`OutputEnvelope::to_bytes`] are what
    /// `output_envelope_sha256` digests, so any rename or reorder
    /// would silently invalidate every existing signed note. Field
    /// order is taken from the struct declaration — same idiom as the
    /// outer envelope pin above.
    #[test]
    fn output_envelope_pins_field_order() {
        let env = OutputEnvelope {
            stdout: b"o".to_vec(),
            stderr: b"e".to_vec(),
            stdout_truncated_at: Some(1),
            stderr_truncated_at: Some(2),
        };
        let json = String::from_utf8(env.to_bytes()).unwrap();
        let stdout_at = json.find("\"stdout\"").unwrap();
        let stderr_at = json.find("\"stderr\"").unwrap();
        let stdout_trunc_at = json.find("\"stdout_truncated_at\"").unwrap();
        let stderr_trunc_at = json.find("\"stderr_truncated_at\"").unwrap();
        assert!(
            stdout_at < stderr_at
                && stderr_at < stdout_trunc_at
                && stdout_trunc_at < stderr_trunc_at,
            "expected stdout < stderr < stdout_truncated_at < stderr_truncated_at in {json}",
        );
    }
}
