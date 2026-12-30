//! Sign run records and Git commits with an OpenSSH Ed25519 key.
//!
//! Use [`ensure_signing_key`] at startup or [`load_signing_key`] if the key must
//! already exist. Give verifiers the public key returned by
//! [`WritSigningKey::verifying_key`].
//!
//! The two operations use different SSH signature namespaces.
//! [`WritSigningKey::sign`] and [`WritVerifyingKey::verify`] use `writ.run-agent`
//! for run metadata. [`WritSigningKey::sign_commit`] uses `git` for commit
//! signatures.

use ssh_key::rand_core::OsRng;
use ssh_key::{Algorithm, HashAlg, LineEnding, PrivateKey, PublicKey, SshSig};

use crate::core::{SshKeyFingerprint, SshSignature, SshSignatureError};
use crate::secret::{SecretError, SecretKey, SecretStore};

/// SSHSIG namespace bound into every writ-produced signature. Distinct
/// from `git` so a writ signature cannot impersonate a Git commit
/// signature minted with the same key.
pub const WRIT_SSHSIG_NAMESPACE: &str = "writ.run-agent";

/// SSHSIG namespace used when signing Git commit objects for upload
/// to GitHub via `POST /git/commits`'s `signature` field.
///
/// `"git"` is the namespace `git commit -S` (with
/// `gpg.format=ssh`) and `git verify-commit` use; matching it is
/// what lets a commit signature produced by
/// [`WritSigningKey::sign_commit`] verify under the standard
/// `ssh-keygen -Y verify` workflow and under GitHub's
/// Verified-commit checks. SSHSIG mixes the namespace into the
/// hashed prefix, so a `WRIT_SSHSIG_NAMESPACE`-bound signature
/// cannot pass off as a commit signature, or vice versa.
pub const GIT_SSHSIG_NAMESPACE: &str = "git";

/// A private signing key for the broker. Keep the stored copy in the configured
/// secret store.
#[derive(Debug, Clone)]
pub struct WritSigningKey {
    inner: PrivateKey,
}

impl WritSigningKey {
    /// Parse an OpenSSH-armored private key (`-----BEGIN OPENSSH
    /// PRIVATE KEY-----`…). The key must be unencrypted — writ does
    /// not currently prompt for passphrases — and must use an
    /// algorithm enabled in the `ssh-key` Cargo feature set
    /// (Ed25519 today). RSA, ECDSA, DSA keys parse on the wire but
    /// cannot sign without their respective `ssh-key` features
    /// turned on; we reject them here so the misconfiguration shows
    /// up at boot rather than on the first run-agent call.
    pub fn from_openssh_pem(pem: &str) -> Result<Self, WritSigningKeyError> {
        let inner = PrivateKey::from_openssh(pem).map_err(WritSigningKeyError::ParseOpenSsh)?;
        if inner.is_encrypted() {
            return Err(WritSigningKeyError::Encrypted);
        }
        let alg = inner.algorithm();
        if !matches!(alg, ssh_key::Algorithm::Ed25519) {
            return Err(WritSigningKeyError::UnsupportedAlgorithm {
                algorithm: alg.as_str().to_string(),
            });
        }
        Ok(Self { inner })
    }

    /// SHA-256 fingerprint of the corresponding public key, in the
    /// canonical `SHA256:<base64>` form `ssh-keygen -lf` emits.
    pub fn fingerprint(&self) -> SshKeyFingerprint {
        fingerprint_of(self.inner.public_key())
    }

    /// The public key that verifiers can use to check this signer’s signatures.
    pub fn verifying_key(&self) -> WritVerifyingKey {
        WritVerifyingKey {
            inner: self.inner.public_key().clone(),
        }
    }

    /// Sign `msg` in the `writ.run-agent` namespace and return the detached SSH
    /// signature.
    pub fn sign(&self, msg: &[u8]) -> Result<SshSignature, WritSigningKeyError> {
        self.sign_with_namespace(WRIT_SSHSIG_NAMESPACE, msg)
    }

    /// Sign the bytes returned by
    /// [`crate::git_commit_sign::canonical_commit_bytes`] in the `git` namespace.
    /// For a GitHub request, see
    /// [`crate::git_commit_sign::sign_commit_for_github`].
    pub fn sign_commit(
        &self,
        canonical_commit_bytes: &[u8],
    ) -> Result<SshSignature, WritSigningKeyError> {
        self.sign_with_namespace(GIT_SSHSIG_NAMESPACE, canonical_commit_bytes)
    }

    fn sign_with_namespace(
        &self,
        namespace: &str,
        msg: &[u8],
    ) -> Result<SshSignature, WritSigningKeyError> {
        let sig = self
            .inner
            .sign(namespace, HashAlg::Sha256, msg)
            .map_err(WritSigningKeyError::Sign)?;
        let pem = sig
            .to_pem(LineEnding::LF)
            .map_err(WritSigningKeyError::Encode)?;
        SshSignature::try_new(pem).map_err(WritSigningKeyError::Newtype)
    }
}

/// Generate a fresh Ed25519 keypair via OS randomness and return both
/// the in-memory signer and its OpenSSH-armored PEM serialisation. The
/// PEM is what gets written to the `SecretStore`; it is held in
/// `Zeroizing` storage so its bytes are scrubbed when dropped at the
/// end of the surrounding function.
fn generate_keypair() -> Result<(WritSigningKey, impl AsRef<str>), WritSigningKeyError> {
    let inner = PrivateKey::random(&mut OsRng, Algorithm::Ed25519)
        .map_err(WritSigningKeyError::Generate)?;
    let pem = inner
        .to_openssh(LineEnding::LF)
        .map_err(WritSigningKeyError::Serialize)?;
    Ok((WritSigningKey { inner }, pem))
}

/// Load the existing key. If a missing key should trigger first-time setup, use
/// [`ensure_signing_key`].
pub fn load_signing_key(
    store: &dyn SecretStore,
    key: &SecretKey,
) -> Result<WritSigningKey, SigningKeyStoreError> {
    match store.get(key)? {
        None => Err(SigningKeyStoreError::NotFound {
            key: key.as_str().to_string(),
        }),
        Some(pem) => Ok(WritSigningKey::from_openssh_pem(&pem)?),
    }
}

/// Load the existing key, or generate and store an Ed25519 key if the store has
/// none. An unreadable key returns an error.
///
/// Run first-time setup once at a time. Two daemons starting with an empty store
/// can generate different keys and overwrite one another.
pub fn ensure_signing_key(
    store: &dyn SecretStore,
    key: &SecretKey,
) -> Result<EnsureOutcome, SigningKeyStoreError> {
    if let Some(pem) = store.get(key)? {
        return Ok(EnsureOutcome::Loaded(WritSigningKey::from_openssh_pem(
            &pem,
        )?));
    }
    // The store has no atomic create-if-absent operation. See
    // https://github.com/Smaug123/writ/issues/101.
    let (signer, pem) = generate_keypair()?;
    store.put(key, pem.as_ref())?;
    Ok(EnsureOutcome::Generated(signer))
}

/// Whether the daemon loaded an existing key or created one to share with
/// verifiers for the first time.
#[derive(Debug)]
pub enum EnsureOutcome {
    /// The key was already in the store and was loaded as-is.
    Loaded(WritSigningKey),
    /// The store had no value at this key; a new Ed25519 keypair was
    /// generated and written back.
    Generated(WritSigningKey),
}

impl EnsureOutcome {
    /// Borrow the signer.
    pub fn signing_key(&self) -> &WritSigningKey {
        match self {
            EnsureOutcome::Loaded(k) | EnsureOutcome::Generated(k) => k,
        }
    }

    /// Take ownership of the signer.
    pub fn into_signing_key(self) -> WritSigningKey {
        match self {
            EnsureOutcome::Loaded(k) | EnsureOutcome::Generated(k) => k,
        }
    }

    /// True if this call created a new key.
    pub fn was_generated(&self) -> bool {
        matches!(self, EnsureOutcome::Generated(_))
    }
}

/// The public half of a writ signing keypair. Used to verify
/// signatures and to publish the fingerprint a bailiff allowed-signers
/// file must list.
#[derive(Debug, Clone)]
pub struct WritVerifyingKey {
    inner: PublicKey,
}

impl WritVerifyingKey {
    /// Parse a one-line OpenSSH public key (`ssh-ed25519 AAAA…
    /// comment`) — the same shape `~/.ssh/id_ed25519.pub` holds.
    pub fn from_openssh(s: &str) -> Result<Self, WritSigningKeyError> {
        let inner = PublicKey::from_openssh(s).map_err(WritSigningKeyError::ParseOpenSsh)?;
        Ok(Self { inner })
    }

    /// Format the public key as a single line you can paste into an
    /// allowed-signers file.
    pub fn to_openssh(&self) -> Result<String, WritSigningKeyError> {
        self.inner
            .to_openssh()
            .map_err(WritSigningKeyError::Serialize)
    }

    /// SHA-256 fingerprint in the canonical `SHA256:<base64>` form.
    pub fn fingerprint(&self) -> SshKeyFingerprint {
        fingerprint_of(&self.inner)
    }

    /// Verify a writ-namespaced signature over `msg`. Fails if the
    /// signature is malformed, was minted under a different
    /// namespace, was signed by a different key, or no longer
    /// matches the message.
    pub fn verify(&self, msg: &[u8], signature: &SshSignature) -> Result<(), VerifyError> {
        let parsed: SshSig = signature.as_str().parse().map_err(VerifyError::ParseSig)?;
        self.inner
            .verify(WRIT_SSHSIG_NAMESPACE, msg, &parsed)
            .map_err(VerifyError::Verify)
    }
}

fn fingerprint_of(pk: &PublicKey) -> SshKeyFingerprint {
    let fp = pk.fingerprint(HashAlg::Sha256).to_string();
    // ssh-key's `Fingerprint::Display` always produces `SHA256:<base64>` for
    // `HashAlg::Sha256` — round-tripping it through our newtype is a
    // belt-and-braces parse to catch any future grammar drift.
    SshKeyFingerprint::try_new(fp).expect("ssh-key Fingerprint Display violates SHA256: grammar")
}

#[derive(Debug, thiserror::Error)]
pub enum WritSigningKeyError {
    #[error("OpenSSH key parse failed: {0}")]
    ParseOpenSsh(ssh_key::Error),
    #[error("private key is passphrase-encrypted; writ does not support encrypted keys")]
    Encrypted,
    #[error(
        "private key uses algorithm {algorithm:?}, which is not enabled in this build of writ \
         (only Ed25519 is supported today)"
    )]
    UnsupportedAlgorithm { algorithm: String },
    #[error("Ed25519 keypair generation failed: {0}")]
    Generate(ssh_key::Error),
    #[error("OpenSSH PEM serialisation of fresh keypair failed: {0}")]
    Serialize(ssh_key::Error),
    #[error("SSHSIG sign failed: {0}")]
    Sign(ssh_key::Error),
    #[error("SSHSIG PEM encoding failed: {0}")]
    Encode(ssh_key::Error),
    #[error("ssh-key produced an SSHSIG that fails our wire validation: {0}")]
    Newtype(SshSignatureError),
}

#[derive(Debug, thiserror::Error)]
pub enum SigningKeyStoreError {
    #[error("secret store error: {0}")]
    Secret(#[from] SecretError),
    #[error("no writ signing key stored under {key:?}")]
    NotFound { key: String },
    #[error(transparent)]
    SigningKey(#[from] WritSigningKeyError),
}

#[derive(Debug, thiserror::Error)]
pub enum VerifyError {
    #[error("signature is not parseable SSHSIG armor: {0}")]
    ParseSig(ssh_key::Error),
    #[error("signature does not verify against this key: {0}")]
    Verify(ssh_key::Error),
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::InMemorySecretStore;

    fn store_key() -> SecretKey {
        SecretKey::new("writ-signing-key").unwrap()
    }

    /// Real OpenSSH-format Ed25519 private key, AES256-CTR-encrypted under
    /// the passphrase "passphrase". Used solely to exercise the encrypted
    /// branch in `from_openssh_pem`; never used for any signing.
    use crate::test_support::ED25519_ENCRYPTED_PEM as ENCRYPTED_PRIVATE_PEM;
    use crate::test_support::ED25519_OTHER_PEM as OTHER_PRIVATE_PEM;
    use crate::test_support::ED25519_OTHER_PUB as OTHER_PUBLIC_OPENSSH;
    use crate::test_support::ED25519_SIGNING_PEM as PRIVATE_PEM;
    use crate::test_support::ED25519_SIGNING_PUB as PUBLIC_OPENSSH;
    /// Real OpenSSH-format RSA private key, used solely to exercise the
    /// unsupported-algorithm branch in `from_openssh_pem`. Until the
    /// `rsa` Cargo feature is enabled on `ssh-key`, this key cannot
    /// produce signatures — so loading it must fail at construction
    /// rather than only when `sign()` is first called.
    use crate::test_support::RSA_LOAD_ONLY_PEM as RSA_PRIVATE_PEM;

    /// SHA-256 fingerprint produced by `ssh-keygen -lf` on the fixture
    /// public key. Pinning this in a test catches accidental
    /// algorithm or encoding drift in the fingerprint pipeline.
    const FIXTURE_FINGERPRINT: &str = "SHA256:cjW0LvEIdJwlkUZvl+qouk+FFuVjcIwHHzJAxLN7508";
    const OTHER_FIXTURE_FINGERPRINT: &str = "SHA256:nVDHkSCkoWuiyZvifyzGib3yXEA+tTexTY/CFjUTOMw";

    fn load() -> WritSigningKey {
        WritSigningKey::from_openssh_pem(PRIVATE_PEM).expect("fixture private key parses")
    }

    fn load_pub() -> WritVerifyingKey {
        WritVerifyingKey::from_openssh(PUBLIC_OPENSSH).expect("fixture public key parses")
    }

    #[test]
    fn fixture_private_key_parses() {
        let _ = load();
    }

    #[test]
    fn fingerprint_pins_to_ssh_keygen_output() {
        let key = load();
        assert_eq!(key.fingerprint().as_str(), FIXTURE_FINGERPRINT);
    }

    #[test]
    fn public_and_private_fingerprints_agree() {
        let priv_fp = load().fingerprint();
        let pub_fp = load_pub().fingerprint();
        assert_eq!(priv_fp, pub_fp);
        let derived_pub_fp = load().verifying_key().fingerprint();
        assert_eq!(derived_pub_fp, pub_fp);
    }

    #[test]
    fn sign_then_verify_round_trips() {
        let key = load();
        let pubk = load_pub();
        let msg = b"the canonical bytes writ would sign go here";
        let sig = key.sign(msg).unwrap();
        pubk.verify(msg, &sig).unwrap();
    }

    /// Verification must reject a signature once a single message
    /// byte changes — the property writ's signature is meant to give
    /// bailiff.
    #[test]
    fn tampering_with_message_invalidates_signature() {
        let key = load();
        let pubk = load_pub();
        let msg = b"original bytes";
        let sig = key.sign(msg).unwrap();
        let tampered = b"original Bytes"; // single-bit flip
        let err = pubk
            .verify(tampered, &sig)
            .expect_err("tampered msg verifies");
        assert!(matches!(err, VerifyError::Verify(_)), "got: {err:?}");
    }

    /// A signature minted by one key must not verify under a
    /// different key — the property that makes the fingerprint
    /// gate meaningful.
    #[test]
    fn signature_from_other_key_is_rejected() {
        let other = WritSigningKey::from_openssh_pem(OTHER_PRIVATE_PEM).unwrap();
        let pubk = load_pub();
        let msg = b"signed by the wrong key";
        let sig = other.sign(msg).unwrap();
        let err = pubk
            .verify(msg, &sig)
            .expect_err("wrong-key sig verifies under right key");
        assert!(matches!(err, VerifyError::Verify(_)), "got: {err:?}");
    }

    #[test]
    fn other_fixture_fingerprint_matches() {
        let other = WritSigningKey::from_openssh_pem(OTHER_PRIVATE_PEM).unwrap();
        assert_eq!(other.fingerprint().as_str(), OTHER_FIXTURE_FINGERPRINT);
    }

    #[test]
    fn signature_passes_wire_newtype_grammar() {
        let key = load();
        let sig = key.sign(b"x").unwrap();
        assert!(sig.as_str().starts_with("-----BEGIN SSH SIGNATURE-----"));
        assert!(
            sig.as_str()
                .trim_end()
                .ends_with("-----END SSH SIGNATURE-----")
        );
    }

    /// An SSHSIG minted under a different namespace must fail
    /// verification — the property that prevents cross-purpose
    /// replay (e.g. a writ-signed blob being passed off as a Git
    /// commit signature, or vice versa).
    #[test]
    fn cross_namespace_signature_is_rejected() {
        let priv_key = PrivateKey::from_openssh(PRIVATE_PEM).unwrap();
        let msg = b"namespace-pinned message";
        // Sign under "git" (Git's commit-signing namespace), then ask
        // the writ-namespaced verifier to accept it.
        let foreign_sig = priv_key.sign("git", HashAlg::Sha256, msg).unwrap();
        let foreign_pem = foreign_sig.to_pem(LineEnding::LF).unwrap();
        let wire_sig = SshSignature::try_new(foreign_pem).unwrap();

        let pubk = load_pub();
        let err = pubk
            .verify(msg, &wire_sig)
            .expect_err("foreign-namespace sig verified under writ namespace");
        assert!(matches!(err, VerifyError::Verify(_)), "got: {err:?}");
    }

    /// Passphrase-encrypted OpenSSH private keys must be rejected
    /// explicitly rather than smuggled in as a generic parse failure,
    /// so the operator sees an actionable "decrypt the key before
    /// putting it in the SecretStore" message.
    #[test]
    fn encrypted_private_key_is_rejected() {
        match WritSigningKey::from_openssh_pem(ENCRYPTED_PRIVATE_PEM) {
            Err(WritSigningKeyError::Encrypted) => {}
            other => panic!("expected Encrypted, got {other:?}"),
        }
    }

    /// The two `.key.pub` fixtures must parse and have fingerprints
    /// distinct from each other — guards against accidentally
    /// committing two copies of the same key.
    #[test]
    fn other_public_openssh_fixture_parses_and_differs() {
        let primary = WritVerifyingKey::from_openssh(PUBLIC_OPENSSH).unwrap();
        let other = WritVerifyingKey::from_openssh(OTHER_PUBLIC_OPENSSH).unwrap();
        assert_ne!(primary.fingerprint(), other.fingerprint());
    }

    #[test]
    fn parse_failure_surfaces_as_typed_error() {
        let err = WritSigningKey::from_openssh_pem("not a key").unwrap_err();
        assert!(
            matches!(err, WritSigningKeyError::ParseOpenSsh(_)),
            "got: {err:?}"
        );
    }

    /// An OpenSSH-format key whose algorithm is not enabled in the
    /// `ssh-key` Cargo feature set (today: anything other than
    /// Ed25519, e.g. RSA) parses on the wire but cannot sign. Reject
    /// at load time so a misconfigured key surfaces at boot, not on
    /// the first run-agent call.
    #[test]
    fn rsa_private_key_is_rejected_at_load_time() {
        let err = WritSigningKey::from_openssh_pem(RSA_PRIVATE_PEM).unwrap_err();
        match err {
            WritSigningKeyError::UnsupportedAlgorithm { ref algorithm } => {
                assert!(
                    algorithm.contains("rsa") || algorithm.contains("RSA"),
                    "algorithm label should mention RSA, got {algorithm:?}"
                );
            }
            other => panic!("expected UnsupportedAlgorithm, got {other:?}"),
        }
    }

    /// Distinct messages must yield distinct signatures (Ed25519 is
    /// deterministic, so the signature is a function of message
    /// bytes + namespace + key; same key + different message ⇒
    /// different signature is the basic correctness property).
    #[test]
    fn distinct_messages_produce_distinct_signatures() {
        let key = load();
        let a = key.sign(b"alpha").unwrap();
        let b = key.sign(b"beta").unwrap();
        assert_ne!(a.as_str(), b.as_str());
    }

    /// Generation produces a parseable Ed25519 key whose fingerprint
    /// is the SHA-256 `SHA256:` form. Different invocations produce
    /// different keys (OS randomness, not a constant).
    #[test]
    fn generate_produces_fresh_parseable_ed25519_key() {
        let (signer_a, pem_a) = generate_keypair().unwrap();
        let (signer_b, _pem_b) = generate_keypair().unwrap();

        // Fingerprint shape: SHA256:<base64>, length 64+7+1ish, must
        // parse via our wire newtype.
        let fp_a = signer_a.fingerprint();
        assert!(fp_a.as_str().starts_with("SHA256:"));

        // Two generates of an Ed25519 key from OS randomness must
        // (with overwhelming probability) produce different
        // fingerprints.
        assert_ne!(signer_a.fingerprint(), signer_b.fingerprint());

        // PEM round-trips: re-parse should yield an Ed25519 key with
        // the same fingerprint as the originally-generated signer.
        let reparsed = WritSigningKey::from_openssh_pem(pem_a.as_ref()).unwrap();
        assert_eq!(reparsed.fingerprint(), signer_a.fingerprint());
    }

    /// `load_signing_key` against a store with no value at the key
    /// must surface `NotFound`, not e.g. a parse error on an empty
    /// string.
    #[test]
    fn load_signing_key_reports_not_found_on_empty_store() {
        let store = InMemorySecretStore::default();
        let key = store_key();
        match load_signing_key(&store, &key) {
            Err(SigningKeyStoreError::NotFound { key: k }) => {
                assert_eq!(k, "writ-signing-key");
            }
            other => panic!("expected NotFound, got {other:?}"),
        }
    }

    /// `load_signing_key` returns the signer that was previously
    /// written under the same key, preserving its fingerprint
    /// across the store round-trip.
    #[test]
    fn load_signing_key_round_trips_through_store() {
        let store = InMemorySecretStore::default();
        let key = store_key();
        store.put(&key, PRIVATE_PEM).unwrap();

        let loaded = load_signing_key(&store, &key).unwrap();
        assert_eq!(loaded.fingerprint(), load().fingerprint());
    }

    /// First `ensure_signing_key` call against an empty store must
    /// generate (operator bootstrap), write the new PEM into the
    /// store, and return a freshly-tagged outcome.
    #[test]
    fn ensure_signing_key_generates_on_empty_store() {
        let store = InMemorySecretStore::default();
        let key = store_key();
        let outcome = ensure_signing_key(&store, &key).unwrap();
        assert!(
            outcome.was_generated(),
            "fresh store should produce Generated, got {outcome:?}"
        );
        // After generate, the store now has a value parseable as the
        // same signing key.
        let stored = store
            .get(&key)
            .unwrap()
            .expect("ensure should have populated the store");
        let reparsed = WritSigningKey::from_openssh_pem(&stored).unwrap();
        assert_eq!(reparsed.fingerprint(), outcome.signing_key().fingerprint());
    }

    /// `ensure_signing_key` is idempotent: a second call returns the
    /// same key material via the `Loaded` arm. Critical for the
    /// daemon startup path, which calls ensure on every boot.
    #[test]
    fn ensure_signing_key_is_idempotent_across_calls() {
        let store = InMemorySecretStore::default();
        let key = store_key();

        let first = ensure_signing_key(&store, &key).unwrap();
        assert!(first.was_generated(), "first call should generate");
        let first_fp = first.signing_key().fingerprint();

        let second = ensure_signing_key(&store, &key).unwrap();
        assert!(
            !second.was_generated(),
            "second call must load, not regenerate; got {second:?}"
        );
        assert_eq!(second.signing_key().fingerprint(), first_fp);
    }

    /// A signer obtained by `ensure_signing_key` is fully usable end
    /// to end: signing under the generated key must verify against
    /// its own `verifying_key`, just like a fixture-loaded signer.
    #[test]
    fn generated_signing_key_signs_and_verifies() {
        let store = InMemorySecretStore::default();
        let key = store_key();
        let signer = ensure_signing_key(&store, &key).unwrap().into_signing_key();

        let msg = b"signed by a freshly-generated key";
        let sig = signer.sign(msg).unwrap();
        signer.verifying_key().verify(msg, &sig).unwrap();
    }

    /// If the store already contains material under the signing-key
    /// slot but it's not a supported signing key, the
    /// load-or-generate path must surface the typed parse error
    /// rather than silently regenerating over the operator's
    /// material.
    #[test]
    fn ensure_signing_key_propagates_unsupported_stored_material() {
        use crate::test_support::RSA_LOAD_ONLY_PEM as RSA_PRIVATE_PEM;
        let store = InMemorySecretStore::default();
        let key = store_key();
        store.put(&key, RSA_PRIVATE_PEM).unwrap();

        match ensure_signing_key(&store, &key) {
            Err(SigningKeyStoreError::SigningKey(WritSigningKeyError::UnsupportedAlgorithm {
                algorithm,
            })) => {
                assert!(
                    algorithm.contains("rsa") || algorithm.contains("RSA"),
                    "algorithm label should mention RSA, got {algorithm:?}"
                );
            }
            other => panic!("expected UnsupportedAlgorithm, got {other:?}"),
        }
    }

    /// Distinct `SecretStore` keys are independent: writing under one
    /// must not be visible under a different key. Sanity-check the
    /// SecretStore + ensure_signing_key composition.
    #[test]
    fn distinct_secret_keys_are_independent_signing_slots() {
        let store = InMemorySecretStore::default();
        let a = SecretKey::new("writ-signing-key-a").unwrap();
        let b = SecretKey::new("writ-signing-key-b").unwrap();

        let signer_a = ensure_signing_key(&store, &a).unwrap().into_signing_key();
        let signer_b = ensure_signing_key(&store, &b).unwrap().into_signing_key();

        assert_ne!(signer_a.fingerprint(), signer_b.fingerprint());
        // Loading each slot back independently yields its own
        // fingerprint, not crossed.
        assert_eq!(
            load_signing_key(&store, &a).unwrap().fingerprint(),
            signer_a.fingerprint()
        );
        assert_eq!(
            load_signing_key(&store, &b).unwrap().fingerprint(),
            signer_b.fingerprint()
        );
    }

    /// The OpenSSH public-key line emitted by `WritVerifyingKey::to_openssh`
    /// must round-trip through `WritVerifyingKey::from_openssh` and yield
    /// the same fingerprint. This pins the contract writd's first-boot
    /// warning depends on: the line it logs is exactly what an operator
    /// can paste into the file
    /// `AllowedSigners::from_openssh_lines` parses.
    #[test]
    fn verifying_key_openssh_round_trips() {
        let key = load();
        let openssh = key.verifying_key().to_openssh().unwrap();
        let reparsed = WritVerifyingKey::from_openssh(&openssh).unwrap();
        assert_eq!(reparsed.fingerprint(), key.fingerprint());
        // The emitted line must be in the bare `ssh-ed25519 AAAA…`
        // shape — no PEM headers, no multi-line wrapping. Anything
        // else would fail `AllowedSigners::from_openssh_lines`.
        assert!(openssh.starts_with("ssh-ed25519 "));
        assert!(!openssh.contains('\n'));
    }

    /// Round-trip a *freshly generated* key (not the fixture) through
    /// both `to_openssh` and `AllowedSigners::from_openssh_lines`,
    /// confirming the latter accepts the line writd's first-boot
    /// warning will print. This is the end-to-end version of the
    /// previous test — the previous test pins the emission shape;
    /// this one pins the contract with `run_verify`.
    #[test]
    fn generated_verifying_key_parses_into_allowed_signers() {
        use crate::run_verify::AllowedSigners;
        let store = InMemorySecretStore::default();
        let outcome = ensure_signing_key(&store, &store_key()).unwrap();
        assert!(outcome.was_generated(), "first call generates");
        let signer = outcome.into_signing_key();
        let openssh = signer.verifying_key().to_openssh().unwrap();
        let allowed = AllowedSigners::from_openssh_lines(&openssh)
            .expect("emitted openssh line must parse as allowed-signers content");
        // The generated key's fingerprint must be the one bailiff
        // would index by — otherwise the warning is misleading.
        assert!(
            allowed.lookup(&signer.fingerprint()).is_some(),
            "fingerprint {} not present in parsed allowed-signers",
            signer.fingerprint(),
        );
    }
}
