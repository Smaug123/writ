//! Express a limit or measurement in bytes. For example, compare
//! `ByteSize::of(body.len())` with `ByteSize::mib(64)` to check whether a response
//! fits a 64 MiB limit.
//!
//! The byte count fits in a `u64` even when it exceeds the host's address space.
//! Use [`ByteSize::to_usize`] before treating a configured limit as a buffer
//! length.

use std::fmt;

use serde::{Deserialize, Serialize};

/// A size in bytes. Both JSON and the displayed value use the byte count. For
/// example, 64 MiB is `67108864`.
#[derive(Debug, Clone, Copy, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct ByteSize(u64);

impl ByteSize {
    /// A size of zero bytes.
    pub const ZERO: Self = Self(0);

    /// A count of bytes.
    pub const fn from_bytes(bytes: u64) -> Self {
        Self(bytes)
    }

    /// Convert kibibytes (1,024 bytes each) to bytes. The result saturates at
    /// `u64::MAX`.
    pub const fn kib(count: u64) -> Self {
        Self(count.saturating_mul(1024))
    }

    /// Convert mebibytes (1,024 KiB each) to bytes. The result saturates at
    /// `u64::MAX`.
    pub const fn mib(count: u64) -> Self {
        Self(count.saturating_mul(1024 * 1024))
    }

    /// Convert gibibytes (1,024 MiB each) to bytes. The result saturates at
    /// `u64::MAX`.
    pub const fn gib(count: u64) -> Self {
        Self(count.saturating_mul(1024 * 1024 * 1024))
    }

    /// Convert a length already measured in bytes, for example `slice.len()` for a
    /// byte slice.
    pub const fn of(len: usize) -> Self {
        Self(len as u64)
    }

    /// Return the number of bytes.
    pub const fn get(self) -> u64 {
        self.0
    }

    /// Check whether the count is zero.
    pub const fn is_zero(self) -> bool {
        self.0 == 0
    }

    /// Return the byte count as a buffer length, or `None` if it exceeds
    /// `usize::MAX` on this platform.
    pub fn to_usize(self) -> Option<usize> {
        usize::try_from(self.0).ok()
    }

    /// Add two sizes, limiting the result to `u64::MAX` bytes on overflow.
    pub const fn saturating_add(self, other: Self) -> Self {
        Self(self.0.saturating_add(other.0))
    }
}

impl fmt::Display for ByteSize {
    // Use the same units an operator sees in the configuration file.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    proptest! {
        /// Measuring never loses information, and round-trips back to the same
        /// length whenever the platform can express it.
        #[test]
        fn measuring_a_length_round_trips(len: usize) {
            let size = ByteSize::of(len);
            prop_assert_eq!(size.get(), len as u64);
            prop_assert_eq!(size.to_usize(), Some(len));
        }

        /// The narrowing conversion refuses rather than truncates. On a 64-bit
        /// platform nothing exceeds `usize::MAX`, so this asserts the
        /// equivalence that actually holds: convertible exactly when it fits.
        #[test]
        fn narrowing_is_exact_or_refused(bytes: u64) {
            let size = ByteSize::from_bytes(bytes);
            match size.to_usize() {
                Some(narrowed) => prop_assert_eq!(narrowed as u64, bytes),
                None => prop_assert!(bytes > usize::MAX as u64),
            }
        }

        /// Ordering on the wrapper is ordering on the count, so comparisons
        /// against a limit keep their meaning.
        #[test]
        fn ordering_follows_the_count(a: u64, b: u64) {
            prop_assert_eq!(
                ByteSize::from_bytes(a).cmp(&ByteSize::from_bytes(b)),
                a.cmp(&b)
            );
        }

        /// The wire form is the bare number, so configs written before this
        /// type parse unchanged.
        #[test]
        fn serialises_as_a_bare_number(bytes: u64) {
            let json = serde_json::to_string(&ByteSize::from_bytes(bytes)).unwrap();
            prop_assert_eq!(&json, &bytes.to_string());
            let parsed: ByteSize = serde_json::from_str(&json).unwrap();
            prop_assert_eq!(parsed.get(), bytes);
        }

        /// Headroom arithmetic cannot wrap a cap around to a tiny one.
        #[test]
        fn saturating_add_never_wraps(a: u64, b: u64) {
            let sum = ByteSize::from_bytes(a).saturating_add(ByteSize::from_bytes(b));
            prop_assert!(sum.get() >= a.max(b));
        }

        /// Nor can scaling. A constructor that wrapped would turn a huge
        /// configured limit into a small one — the precise failure this type is
        /// meant to make unreachable — so every scale is monotonic in its
        /// count and never smaller than the count itself.
        #[test]
        fn scale_constructors_never_wrap(count: u64) {
            for scaled in [
                ByteSize::kib(count),
                ByteSize::mib(count),
                ByteSize::gib(count),
            ] {
                prop_assert!(
                    scaled.get() >= count,
                    "scaling {count} produced the smaller {scaled}",
                );
            }
            prop_assert!(ByteSize::kib(count) <= ByteSize::mib(count));
            prop_assert!(ByteSize::mib(count) <= ByteSize::gib(count));
        }
    }

    #[test]
    fn scale_constructors_agree_with_their_magnitudes() {
        assert_eq!(ByteSize::kib(1).get(), 1024);
        assert_eq!(ByteSize::mib(64).get(), 64 * 1024 * 1024);
        assert_eq!(ByteSize::gib(2).get(), 2 * 1024 * 1024 * 1024);
        // The two spellings the tree used to mix, now provably the same value.
        assert_eq!(ByteSize::mib(256).get(), 256 << 20);
        assert_eq!(ByteSize::mib(512).get(), 512 * 1024 * 1024);
    }

    #[test]
    fn display_is_the_bare_count() {
        assert_eq!(ByteSize::mib(64).to_string(), "67108864");
    }
}
