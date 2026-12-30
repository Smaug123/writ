//! Verify a signed record of an agent run offline.
//!
//! Load the keys you trust into [`AllowedSigners`] and pass a decoded note to
//! [`verify_run_envelope`]. The verifier checks the captured output against the
//! digest in the metadata, looks up the named key and checks the metadata
//! signature under `writ.run-agent`.
//!
//! To compare the note with the daemon's records as well, see
//! [`crate::run_provenance`].

use std::collections::BTreeMap;

use crate::agent_run::sha256_hex;
use crate::core::{Sha256Hex, SshKeyFingerprint};
use crate::run_envelope::SignedRunEnvelope;
use crate::signing::{self, WritSigningKeyError, WritVerifyingKey};

/// Public keys you trust to sign run records, indexed by fingerprint.
#[derive(Debug, Clone, Default)]
pub struct AllowedSigners {
    by_fingerprint: BTreeMap<SshKeyFingerprint, WritVerifyingKey>,
}

impl AllowedSigners {
    /// Create a keyring that trusts no signers.
    pub fn empty() -> Self {
        Self::default()
    }

    /// Build a keyring from public keys. For repeated fingerprints the last key
    /// wins.
    pub fn from_keys(keys: impl IntoIterator<Item = WritVerifyingKey>) -> Self {
        let by_fingerprint = keys
            .into_iter()
            .map(|key| (key.fingerprint(), key))
            .collect();
        Self { by_fingerprint }
    }

    /// Read one public key per line. Use a bare OpenSSH public key or an
    /// allowed-signers entry with principals and optional key options. Empty lines
    /// and lines starting with `#` after trimming whitespace are ignored.
    ///
    /// Every listed key is trusted by fingerprint. Principal names and key options
    /// do not restrict that trust. An invalid key or repeated fingerprint returns
    /// an error with the line number.
    pub fn from_openssh_lines(s: &str) -> Result<Self, AllowedSignersParseError> {
        let mut by_fingerprint: BTreeMap<SshKeyFingerprint, WritVerifyingKey> = BTreeMap::new();
        let mut first_line_of: BTreeMap<SshKeyFingerprint, usize> = BTreeMap::new();
        for (idx, line) in s.lines().enumerate() {
            let line_number = idx + 1;
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            let key = parse_allowed_signers_line(trimmed).map_err(|source| {
                AllowedSignersParseError::InvalidKeyLine {
                    line_number,
                    source,
                }
            })?;
            let fingerprint = key.fingerprint();
            if let Some(&first) = first_line_of.get(&fingerprint) {
                return Err(AllowedSignersParseError::DuplicateFingerprint {
                    fingerprint,
                    first_line: first,
                    second_line: line_number,
                });
            }
            first_line_of.insert(fingerprint.clone(), line_number);
            by_fingerprint.insert(fingerprint, key);
        }
        Ok(Self { by_fingerprint })
    }

    /// Return the verifying key registered for `fingerprint`, if any.
    pub fn lookup(&self, fingerprint: &SshKeyFingerprint) -> Option<&WritVerifyingKey> {
        self.by_fingerprint.get(fingerprint)
    }

    /// List the trusted fingerprints in sorted order.
    pub fn fingerprints(&self) -> impl Iterator<Item = &SshKeyFingerprint> {
        self.by_fingerprint.keys()
    }

    /// Total number of registered keys.
    pub fn len(&self) -> usize {
        self.by_fingerprint.len()
    }

    /// Equivalent to `self.len() == 0`. Convenient at call sites that
    /// want to short-circuit before attempting a verification.
    pub fn is_empty(&self) -> bool {
        self.by_fingerprint.is_empty()
    }
}

/// Read the public key from one nonempty line. If no key parses, return the last
/// parse error.
fn parse_allowed_signers_line(line: &str) -> Result<WritVerifyingKey, WritSigningKeyError> {
    // Options before the key may contain quoted spaces. Try the suffix at
    // each word boundary so the OpenSSH parser decides where the key starts.
    let mut suffix = line;
    let mut last_error: Option<WritSigningKeyError> = None;
    loop {
        suffix = suffix.trim_start();
        if suffix.is_empty() {
            break;
        }
        match WritVerifyingKey::from_openssh(suffix) {
            Ok(key) => return Ok(key),
            Err(e) => last_error = Some(e),
        }
        let token_end = suffix.find(char::is_whitespace).unwrap_or(suffix.len());
        suffix = &suffix[token_end..];
    }
    // Every non-blank line goes through at least one parse attempt
    // before we get here (the caller filters blanks), so `last_error`
    // is always populated.
    Err(last_error.expect("non-blank line should yield at least one parse error"))
}

/// An invalid entry or repeated fingerprint, with line numbers for locating it.
#[derive(Debug, thiserror::Error)]
pub enum AllowedSignersParseError {
    #[error("line {line_number}: not a valid OpenSSH public key: {source}")]
    InvalidKeyLine {
        line_number: usize,
        #[source]
        source: WritSigningKeyError,
    },
    #[error(
        "line {second_line}: key fingerprint {fingerprint} duplicates a key first seen on line \
         {first_line}"
    )]
    DuplicateFingerprint {
        fingerprint: SshKeyFingerprint,
        first_line: usize,
        second_line: usize,
    },
}

/// The first check that failed while verifying a signed run record.
#[derive(Debug, thiserror::Error)]
pub enum VerifyError {
    /// The output bytes do not match the digest in the metadata.
    #[error(
        "output digest mismatch: metadata claims {expected}, recomputed from envelope.output as \
         {actual}"
    )]
    OutputDigestMismatch {
        expected: Sha256Hex,
        actual: Sha256Hex,
    },
    /// The note names a key that is missing from [`AllowedSigners`].
    #[error("signing key {fingerprint} is not in the allowed-signers list")]
    UnknownSigner { fingerprint: SshKeyFingerprint },
    /// The SSHSIG signature failed verification against the
    /// canonical metadata bytes under the resolved key. The wrapped
    /// error preserves the specific crypto-level cause.
    #[error("signature verification failed: {0}")]
    SignatureInvalid(#[from] signing::VerifyError),
}

/// Check the output bytes against the digest in the metadata. This check requires
/// no keys and does not verify the signature.
///
/// Run this before sending just the metadata and signature to the daemon. For
/// example, if someone replaced the output in your copy of a note, the daemon
/// could still confirm the original metadata from its own files.
pub fn check_output_digest(envelope: &SignedRunEnvelope) -> Result<(), VerifyError> {
    let actual = sha256_hex(&envelope.output);
    if actual != envelope.metadata.output_envelope_sha256 {
        return Err(VerifyError::OutputDigestMismatch {
            expected: envelope.metadata.output_envelope_sha256.clone(),
            actual,
        });
    }
    Ok(())
}

/// Check the output digest, the signer's fingerprint and the signature, in that
/// order. On success, use [`crate::run_envelope::OutputEnvelope::from_bytes`] to
/// decode the verified bytes.
pub fn verify_run_envelope(
    envelope: &SignedRunEnvelope,
    allowed: &AllowedSigners,
) -> Result<(), VerifyError> {
    check_output_digest(envelope)?;

    let fingerprint = &envelope.metadata.signing_key_fingerprint;
    let Some(key) = allowed.lookup(fingerprint) else {
        return Err(VerifyError::UnknownSigner {
            fingerprint: fingerprint.clone(),
        });
    };

    key.verify(&envelope.metadata.canonical_bytes(), &envelope.signature)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::agent_run::AgentRunId;
    use crate::core::{CapabilitySet, RepoRef, SessionId, UnixMillis};
    use crate::protocol::SignedRunMetadata;
    use crate::run_envelope::{OutputEnvelope, SignedRunEnvelope};
    use crate::signing::WritSigningKey;

    use crate::test_support::ED25519_OTHER_PUB as OTHER_PUB;
    use crate::test_support::ED25519_SIGNING_PEM as SIGNING_PEM;
    use crate::test_support::ED25519_SIGNING_PUB as SIGNING_PUB;

    /// Build a freshly-signed envelope under `signing_key`. The output
    /// envelope is empty and the metadata fields are filled with stable
    /// fixtures so a metadata-tamper test can mutate any one of them.
    fn freshly_signed(signing_key: &WritSigningKey) -> SignedRunEnvelope {
        let output = OutputEnvelope {
            stdout: Vec::new(),
            stderr: Vec::new(),
            stdout_truncated_at: None,
            stderr_truncated_at: None,
        };
        let output_bytes = output.to_bytes();
        let output_sha = sha256_hex(&output_bytes);
        let prompt_sha = sha256_hex(b"prompt");
        let metadata = SignedRunMetadata {
            run_id: AgentRunId::new(),
            session_id: SessionId::new(),
            prompt_sha256: prompt_sha,
            output_envelope_sha256: output_sha,
            capabilities: vec![CapabilitySet::WorkspaceRead {
                repo: RepoRef {
                    owner: "smaug123".into(),
                    name: "writ".into(),
                },
            }],
            exit_code: 0,
            completed_at: UnixMillis::from_millis(1_700_000_000_000),
            signing_key_fingerprint: signing_key.fingerprint(),
        };
        let signature = signing_key.sign(&metadata.canonical_bytes()).unwrap();
        SignedRunEnvelope {
            metadata,
            signature,
            output: output_bytes,
        }
    }

    /// Happy path: a freshly minted envelope verifies under an
    /// allowed-signers list containing exactly its signing key. This
    /// is the contract bailiff relies on, exercised end-to-end
    /// through the real crypto.
    #[test]
    fn verify_accepts_freshly_signed_envelope() {
        let signing_key = WritSigningKey::from_openssh_pem(SIGNING_PEM).unwrap();
        let envelope = freshly_signed(&signing_key);
        let allowed = AllowedSigners::from_keys([signing_key.verifying_key()]);
        verify_run_envelope(&envelope, &allowed).expect("happy path must verify");
    }

    /// Output tampering surfaces as a digest mismatch, not as a
    /// signature failure. The signature in isolation would still
    /// verify (we didn't touch metadata bytes), so re-hashing the
    /// output bytes is what catches the swap.
    #[test]
    fn verify_rejects_tampered_output() {
        let signing_key = WritSigningKey::from_openssh_pem(SIGNING_PEM).unwrap();
        let mut envelope = freshly_signed(&signing_key);
        // Flip a byte — but only after the build, so the metadata
        // digest still pins the *pre-tamper* bytes.
        envelope.output.push(0xFF);
        let allowed = AllowedSigners::from_keys([signing_key.verifying_key()]);
        match verify_run_envelope(&envelope, &allowed) {
            Err(VerifyError::OutputDigestMismatch { .. }) => {}
            other => panic!("expected OutputDigestMismatch, got {other:?}"),
        }
    }

    /// Metadata tampering breaks signature verification: changing
    /// any field of `SignedRunMetadata` changes `canonical_bytes`,
    /// and the signature was over the original bytes. The output
    /// digest is recomputed before the signature check, so an
    /// adversary who edits metadata must also rebuild the envelope
    /// output to match — which they can't do without the signing key.
    #[test]
    fn verify_rejects_tampered_metadata() {
        let signing_key = WritSigningKey::from_openssh_pem(SIGNING_PEM).unwrap();
        let mut envelope = freshly_signed(&signing_key);
        envelope.metadata.exit_code = envelope.metadata.exit_code.wrapping_add(1);
        let allowed = AllowedSigners::from_keys([signing_key.verifying_key()]);
        match verify_run_envelope(&envelope, &allowed) {
            Err(VerifyError::SignatureInvalid(_)) => {}
            other => panic!("expected SignatureInvalid, got {other:?}"),
        }
    }

    /// A fingerprint not in the keyring rejects before the signature
    /// is even consulted. Important for "we don't trust this signer"
    /// to be a distinct outcome from "the signer's signature is bad."
    #[test]
    fn verify_rejects_unknown_signer() {
        let signing_key = WritSigningKey::from_openssh_pem(SIGNING_PEM).unwrap();
        let envelope = freshly_signed(&signing_key);
        let allowed = AllowedSigners::empty();
        match verify_run_envelope(&envelope, &allowed) {
            Err(VerifyError::UnknownSigner { fingerprint }) => {
                assert_eq!(fingerprint, signing_key.fingerprint());
            }
            other => panic!("expected UnknownSigner, got {other:?}"),
        }
    }

    /// A keyring containing *only* an unrelated key still rejects.
    /// Tests that lookup is keyed strictly on fingerprint, not on
    /// "any key in the keyring will do."
    #[test]
    fn verify_rejects_when_keyring_only_holds_other_keys() {
        let signing_key = WritSigningKey::from_openssh_pem(SIGNING_PEM).unwrap();
        let envelope = freshly_signed(&signing_key);
        let other = WritVerifyingKey::from_openssh(OTHER_PUB.trim()).unwrap();
        let allowed = AllowedSigners::from_keys([other]);
        match verify_run_envelope(&envelope, &allowed) {
            Err(VerifyError::UnknownSigner { fingerprint }) => {
                assert_eq!(fingerprint, signing_key.fingerprint());
            }
            other => panic!("expected UnknownSigner, got {other:?}"),
        }
    }

    /// Parser round-trip: a single canonical OpenSSH public key
    /// parses, and the resulting keyring resolves to a working
    /// verifier. Exercises the happy path of `from_openssh_lines`.
    #[test]
    fn allowed_signers_parses_single_key() {
        let allowed = AllowedSigners::from_openssh_lines(SIGNING_PUB).unwrap();
        assert_eq!(allowed.len(), 1);
        let signing_key = WritSigningKey::from_openssh_pem(SIGNING_PEM).unwrap();
        let envelope = freshly_signed(&signing_key);
        verify_run_envelope(&envelope, &allowed).expect("parsed keyring must verify");
    }

    /// Blank lines and `#` comments are skipped (not parse errors).
    /// The minimal allowed-signers format would be useless without
    /// header comments — operators want to label keys.
    #[test]
    fn allowed_signers_skips_blanks_and_comments() {
        let mut source = String::new();
        source.push_str("# writ signing keys, owned by patrick\n");
        source.push('\n');
        source.push_str("   # indented comment\n");
        source.push_str(SIGNING_PUB.trim());
        source.push('\n');
        let allowed = AllowedSigners::from_openssh_lines(&source).unwrap();
        assert_eq!(allowed.len(), 1);
    }

    /// Two valid OpenSSH keys with distinct fingerprints both land
    /// in the keyring. Insertion order doesn't matter (BTreeMap),
    /// but both must be reachable by their respective fingerprints.
    #[test]
    fn allowed_signers_loads_multiple_keys() {
        let mut source = String::new();
        source.push_str(SIGNING_PUB.trim());
        source.push('\n');
        source.push_str(OTHER_PUB.trim());
        source.push('\n');
        let allowed = AllowedSigners::from_openssh_lines(&source).unwrap();
        assert_eq!(allowed.len(), 2);

        let primary = WritVerifyingKey::from_openssh(SIGNING_PUB.trim()).unwrap();
        let other = WritVerifyingKey::from_openssh(OTHER_PUB.trim()).unwrap();
        assert!(allowed.lookup(&primary.fingerprint()).is_some());
        assert!(allowed.lookup(&other.fingerprint()).is_some());
    }

    /// A duplicate of an already-registered fingerprint is a hard
    /// parse error — silently overwriting would make "which key did
    /// I trust" ambiguous, which is precisely the question
    /// allowed-signers exists to answer.
    #[test]
    fn allowed_signers_rejects_duplicate_fingerprints() {
        let mut source = String::new();
        source.push_str(SIGNING_PUB.trim());
        source.push('\n');
        source.push_str(SIGNING_PUB.trim());
        source.push('\n');
        match AllowedSigners::from_openssh_lines(&source) {
            Err(AllowedSignersParseError::DuplicateFingerprint {
                first_line,
                second_line,
                ..
            }) => {
                assert_eq!(first_line, 1);
                assert_eq!(second_line, 2);
            }
            other => panic!("expected DuplicateFingerprint, got {other:?}"),
        }
    }

    /// Git's canonical allowed-signers form has the principals field
    /// as the first whitespace-separated token: `* ssh-ed25519 …`.
    /// This is what `ssh-keygen -Y verify` reads, so accepting it
    /// is the load-bearing interop property.
    #[test]
    fn allowed_signers_parses_line_with_star_principal() {
        let line = format!("* {}", SIGNING_PUB.trim());
        let allowed = AllowedSigners::from_openssh_lines(&line).unwrap();
        assert_eq!(allowed.len(), 1);
        let signing_key = WritSigningKey::from_openssh_pem(SIGNING_PEM).unwrap();
        let envelope = freshly_signed(&signing_key);
        verify_run_envelope(&envelope, &allowed)
            .expect("entry with `*` principal must produce a usable keyring");
    }

    /// A named principal (instead of the `*` wildcard) must parse the
    /// same way: bailiff doesn't interpret principal identifiers in
    /// v1, but the entry must still produce a usable keyring.
    #[test]
    fn allowed_signers_parses_line_with_named_principal() {
        let line = format!("writ-host-1 {}", SIGNING_PUB.trim());
        let allowed = AllowedSigners::from_openssh_lines(&line).unwrap();
        assert_eq!(allowed.len(), 1);
    }

    /// Pre-keytype options like `cert-authority` and `namespaces="…"`
    /// must be tolerated even though bailiff does not interpret them
    /// in v1. The parser walks token-by-token until the keytype, so
    /// any number of options can sit between principals and keytype.
    #[test]
    fn allowed_signers_parses_line_with_options() {
        let line = format!(
            "* cert-authority namespaces=\"writ.run-agent\" {}",
            SIGNING_PUB.trim()
        );
        let allowed = AllowedSigners::from_openssh_lines(&line).unwrap();
        assert_eq!(allowed.len(), 1);
    }

    /// A complete `ssh-keygen -Y verify`-shaped file with a header
    /// comment, a `*`-principal entry, and a named-principal entry
    /// parses cleanly with both keys retrievable by fingerprint. This
    /// is the realistic deployment-config shape.
    #[test]
    fn allowed_signers_parses_realistic_allowed_signers_file() {
        let source = format!(
            "# writ allowed signers\n\
             * {primary}\n\
             writ-host-2 {other}\n",
            primary = SIGNING_PUB.trim(),
            other = OTHER_PUB.trim(),
        );
        let allowed = AllowedSigners::from_openssh_lines(&source).unwrap();
        assert_eq!(allowed.len(), 2);
        let primary = WritVerifyingKey::from_openssh(SIGNING_PUB.trim()).unwrap();
        let other = WritVerifyingKey::from_openssh(OTHER_PUB.trim()).unwrap();
        assert!(allowed.lookup(&primary.fingerprint()).is_some());
        assert!(allowed.lookup(&other.fingerprint()).is_some());
    }

    /// A malformed key line names *which* line failed so the operator
    /// can fix their source file without bisecting.
    #[test]
    fn allowed_signers_reports_line_of_malformed_key() {
        let mut source = String::new();
        source.push_str("# header\n");
        source.push_str(SIGNING_PUB.trim());
        source.push('\n');
        source.push_str("this is not a key\n");
        match AllowedSigners::from_openssh_lines(&source) {
            Err(AllowedSignersParseError::InvalidKeyLine { line_number, .. }) => {
                assert_eq!(line_number, 3);
            }
            other => panic!("expected InvalidKeyLine, got {other:?}"),
        }
    }

    /// End-to-end round-trip: writ writes a signed envelope
    /// as a Git note in its own bare repo, bailiff fetches the writ
    /// notes ref into its own bare repo, and the verifier confirms
    /// the round-tripped envelope under an allowed-signers list
    /// parsed from writ's published public key.
    ///
    /// Every hop in the chain — note write, git fetch, byte-exact note
    /// read, sshsig verification — is exercised against the real git
    /// binary and the real crypto, with no mocks. A regression in any
    /// one component (envelope encoding, notes-write stripspace,
    /// fetch refspec handling, sha256 binding, sshsig namespace)
    /// fails this test.
    #[test]
    fn round_trip_writ_writes_bailiff_fetches_and_verifies() {
        use crate::core::NotesRef;
        use crate::notes_repo::NotesRepo;
        use tempfile::TempDir;

        let tmp = TempDir::new().unwrap();
        let writ_repo = NotesRepo::init_or_open(tmp.path().join("writ-bare")).unwrap();
        let bailiff_repo = NotesRepo::init_or_open(tmp.path().join("bailiff-bare")).unwrap();
        let notes_ref = NotesRef::try_new("refs/notes/writ/v1/agent-outputs").unwrap();

        let signing_key = WritSigningKey::from_openssh_pem(SIGNING_PEM).unwrap();
        let envelope = freshly_signed(&signing_key);
        let envelope_bytes = envelope.to_bytes();

        // writ side: persist the envelope as a note keyed on the run id.
        let target_oid = writ_repo
            .write_note(
                &notes_ref,
                envelope.metadata.run_id.to_string().as_bytes(),
                &envelope_bytes,
            )
            .unwrap();

        // bailiff side: fetch writ's notes ref into our own repo, then read.
        bailiff_repo
            .fetch_from_remote(
                writ_repo.path(),
                &["+refs/notes/writ/v1/*:refs/notes/writ/v1/*"],
            )
            .unwrap();
        let fetched_bytes = bailiff_repo.read_note(&notes_ref, &target_oid).unwrap();
        assert_eq!(
            fetched_bytes, envelope_bytes,
            "fetched note must be byte-identical to the written envelope"
        );

        // Verify under an allowed-signers list parsed from the
        // OpenSSH-line form writ would publish to bailiff's
        // allowed-signers file.
        let allowed = AllowedSigners::from_openssh_lines(SIGNING_PUB).unwrap();
        let decoded = SignedRunEnvelope::from_bytes(&fetched_bytes).unwrap();
        verify_run_envelope(&decoded, &allowed)
            .expect("round-tripped envelope must verify under writ's published key");
    }
}
