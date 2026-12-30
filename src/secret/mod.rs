//! Keep the daemon's long-lived secrets, such as GitHub App keys and Writ's signing
//! key, in one [`SecretStore`]. Select [`KeyringSecretStore`] for the operating
//! system's keyring or [`FileSecretStore`] for files in a private directory.

mod file;
mod keyring_store;

pub use file::FileSecretStore;
pub use keyring_store::KeyringSecretStore;

use serde::Deserialize;
use thiserror::Error;

/// Why the broker could not open the store or complete an operation.
#[derive(Debug, Error)]
pub enum SecretError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error(
        "permissions on {path} are too permissive: got mode {mode:o}, expected at most {expected:o}"
    )]
    UnsafePermissions {
        path: String,
        mode: u32,
        expected: u32,
    },

    #[error("{path} is not a directory")]
    NotADirectory { path: String },

    #[error("keyring error: {0}")]
    Keyring(String),

    #[error("invalid secret key {key:?}: {reason}")]
    InvalidKey { key: String, reason: &'static str },
}

/// The name used to look up a secret. Both stores accept the same names, so a key
/// can also serve as a filename.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub struct SecretKey(String);

impl SecretKey {
    /// Require a nonempty key with no slash or NUL byte. A leading dot is reserved
    /// for temporary files.
    pub fn new(key: impl Into<String>) -> Result<Self, SecretError> {
        let s: String = key.into();
        let reason = if s.is_empty() {
            Some("must not be empty")
        } else if s.contains('/') {
            Some("must not contain '/'")
        } else if s.contains('\0') {
            Some("must not contain NUL")
        } else if s.starts_with('.') {
            Some("must not start with '.'")
        } else {
            None
        };
        if let Some(reason) = reason {
            return Err(SecretError::InvalidKey { key: s, reason });
        }
        Ok(Self(s))
    }

    /// The original key as supplied to [`Self::new`].
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Display for SecretKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.0.fmt(f)
    }
}

// Use the same name checks when reading configuration as when writing a secret.
impl<'de> Deserialize<'de> for SecretKey {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let s = String::deserialize(d)?;
        Self::new(s).map_err(serde::de::Error::custom)
    }
}

/// Persistent storage shared by all of a broker's sessions.
pub trait SecretStore: Send + Sync {
    /// Return the stored text. A missing key gives `Ok(None)`. An inaccessible or
    /// unreadable store gives an error.
    fn get(&self, key: &SecretKey) -> Result<Option<String>, SecretError>;

    /// Store `value` under `key`, overwriting any previous value.
    fn put(&self, key: &SecretKey, value: &str) -> Result<(), SecretError>;

    /// Delete the secret if present. Removing a missing key succeeds.
    fn delete(&self, key: &SecretKey) -> Result<(), SecretError>;
}

/// Allows the daemon to hold a `Box<dyn SecretStore>` when the backend
/// is chosen at runtime from config, without having to monomorphise the
/// entire server stack twice.
impl SecretStore for Box<dyn SecretStore> {
    fn get(&self, key: &SecretKey) -> Result<Option<String>, SecretError> {
        (**self).get(key)
    }
    fn put(&self, key: &SecretKey, value: &str) -> Result<(), SecretError> {
        (**self).put(key, value)
    }
    fn delete(&self, key: &SecretKey) -> Result<(), SecretError> {
        (**self).delete(key)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn valid_keys_are_accepted() {
        for k in [
            "github-app-private-key",
            "github-app-private-key.pem",
            "foo_bar",
            "a",
        ] {
            assert!(SecretKey::new(k).is_ok(), "rejected valid key {k:?}");
        }
    }

    #[test]
    fn invalid_keys_are_rejected() {
        for bad in ["", "with/slash", ".hidden", "nul\0byte"] {
            assert!(SecretKey::new(bad).is_err(), "accepted invalid key {bad:?}");
        }
    }
}
