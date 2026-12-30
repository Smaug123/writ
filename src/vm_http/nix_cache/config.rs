//! Configure where the broker finds Nix store objects and how it verifies them.

use std::path::PathBuf;

use writ_core::byte_size::ByteSize;

use crate::nix_binary_cache::NixTrustedPublicKeys;
use crate::upstream_base_url::{UpstreamBaseUrl, UpstreamBaseUrlError};

/// Cache locations, trusted signing keys and size limits for one guest.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VmHttpNixCacheConfig {
    upstream_base_url: UpstreamBaseUrl,
    max_metadata_bytes: ByteSize,
    max_nar_bytes: ByteSize,
    trusted_public_keys: NixTrustedPublicKeys,
    /// Search order matters. The operator's prepared cache normally comes before
    /// flake inputs archived by the broker.
    local_cache_dirs: Vec<PathBuf>,
}

/// An invalid cache URL or a zero size limit.
#[derive(Debug, thiserror::Error, Eq, PartialEq)]
pub enum VmHttpNixCacheConfigError {
    #[error("Nix cache upstream URL {0}")]
    UpstreamUrl(#[from] UpstreamBaseUrlError),
    #[error("Nix cache max metadata bytes must be greater than zero")]
    EmptyMaxMetadataBytes,
    #[error("Nix cache max NAR bytes must be greater than zero")]
    EmptyMaxNarBytes,
}

impl VmHttpNixCacheConfig {
    /// Configure a cache with no local directories or trusted signing keys. Both
    /// size limits must be positive. Add keys with
    /// [`Self::with_trusted_public_keys`] before fetching signed entries from
    /// upstream.
    pub fn new(
        upstream_base_url: impl AsRef<str>,
        max_metadata_bytes: ByteSize,
        max_nar_bytes: ByteSize,
    ) -> Result<Self, VmHttpNixCacheConfigError> {
        Self::new_with_trusted_public_keys(
            upstream_base_url,
            max_metadata_bytes,
            max_nar_bytes,
            NixTrustedPublicKeys::empty(),
        )
    }

    /// As [`Self::new`], with the keys the broker trusts to sign cache metadata.
    pub fn new_with_trusted_public_keys(
        upstream_base_url: impl AsRef<str>,
        max_metadata_bytes: ByteSize,
        max_nar_bytes: ByteSize,
        trusted_public_keys: NixTrustedPublicKeys,
    ) -> Result<Self, VmHttpNixCacheConfigError> {
        let upstream_base_url = UpstreamBaseUrl::parse(upstream_base_url)?;
        if max_metadata_bytes.is_zero() {
            return Err(VmHttpNixCacheConfigError::EmptyMaxMetadataBytes);
        }
        if max_nar_bytes.is_zero() {
            return Err(VmHttpNixCacheConfigError::EmptyMaxNarBytes);
        }
        Ok(Self {
            upstream_base_url,
            max_metadata_bytes,
            max_nar_bytes,
            trusted_public_keys,
            local_cache_dirs: Vec::new(),
        })
    }

    /// Replace the keys used to verify signatures in `.narinfo` files. This lets
    /// callers check the URL and the list of keys separately.
    #[must_use]
    pub fn with_trusted_public_keys(mut self, trusted_public_keys: NixTrustedPublicKeys) -> Self {
        self.trusted_public_keys = trusted_public_keys;
        self
    }

    /// Search these directories for `<hash>.narinfo` in order. Missing
    /// directories are skipped. A malformed entry stops the search even if
    /// another cache holds a valid copy. Pass an empty list to disable local
    /// lookups.
    #[must_use]
    pub fn with_local_cache_dirs(mut self, dirs: Vec<PathBuf>) -> Self {
        self.local_cache_dirs = dirs;
        self
    }

    /// Where the proxy looks for entries absent from all local directories.
    pub fn upstream_base_url(&self) -> &UpstreamBaseUrl {
        &self.upstream_base_url
    }

    /// Local cache directories in search order.
    pub fn local_cache_dirs(&self) -> &[PathBuf] {
        &self.local_cache_dirs
    }

    /// Maximum size of a cache metadata response.
    pub fn max_metadata_bytes(&self) -> ByteSize {
        self.max_metadata_bytes
    }

    /// Maximum size of a NAR, both in transit and as declared after
    /// decompression.
    pub fn max_nar_bytes(&self) -> ByteSize {
        self.max_nar_bytes
    }

    /// Keys the broker trusts for signed local and upstream entries.
    pub fn trusted_public_keys(&self) -> &NixTrustedPublicKeys {
        &self.trusted_public_keys
    }
}
