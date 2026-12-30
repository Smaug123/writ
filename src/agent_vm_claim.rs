//! Keep what a guest reports separate from what the host has verified.
//!
//! For example, a guest might report that it reached a listener. The host can
//! check its own access log to find out whether it served the request. A
//! `true` from the guest alone can’t establish that. A `false` can still be
//! useful. If the observations disagree, the host should treat the result as
//! inconclusive.
//!
//! Use [`Claim::corroborated_by`] when the host has its own value to compare.
//! Otherwise, the `doubt_*` methods let the host withhold its conclusion.
//! Reserve [`Claim::guest_only_precondition`] for setup checks only the guest
//! can make.
//!
//! Keep `Debug` and `Serialize` for diagnostics and transport. Neither
//! representation should be used to make a decision about isolation.

use serde::{Deserialize, Serialize};

/// A value reported by an untrusted guest.
///
/// Suppose the host generates a nonce and serves it from one listener. If the
/// guest can only learn that nonce by contacting the listener, the host can
/// check the guest’s answer against its own copy.
///
/// ```
/// use writ::agent_vm_claim::{Claim, NonceHex};
///
/// // The host minted this nonce and never sent it to the guest, so bytes
/// // matching it can only have come from the listener that serves it.
/// let claimed = Claim::asserted(NonceHex::of(b"served-by-the-host-listener"));
/// assert!(claimed.corroborated_by(&NonceHex::of(b"served-by-the-host-listener")));
/// assert!(!claimed.corroborated_by(&NonceHex::of(b"some-other-listener")));
/// ```
///
/// Two claims can’t be compared directly.
///
/// ```compile_fail
/// use writ::agent_vm_claim::Claim;
///
/// let claimed: Claim<bool> = Claim::asserted(true);
/// let _ = claimed == Claim::asserted(true);
/// ```
///
/// A boolean can’t be corroborated because the host has no independent copy
/// of the guest’s verdict.
///
/// ```compile_fail
/// use writ::agent_vm_claim::Claim;
///
/// let claimed: Claim<bool> = Claim::asserted(true);
/// let _ = claimed.corroborated_by(&true);
/// ```
///
/// Wrapping a boolean in `Option` doesn’t make it [`HostHeld`] either.
///
/// ```compile_fail
/// fn host_held<T: writ::agent_vm_claim::HostHeld>() {}
/// host_held::<Option<bool>>();
/// ```
///
/// The same type check succeeds for [`NonceHex`].
///
/// ```
/// use writ::agent_vm_claim::{HostHeld, NonceHex};
///
/// fn host_held<T: HostHeld>() {}
/// host_held::<NonceHex>();
/// ```
///
/// A [`Doubt`] can turn the host’s verdict into an inconclusive result. A
/// boolean has no such third state.
///
/// ```compile_fail
/// use writ::agent_vm_claim::Claim;
///
/// let claimed: Claim<bool> = Claim::asserted(true);
/// let _ = claimed.doubt_unless_true().shadowing(true);
/// ```
///
/// `Option` would let the caller use `unwrap_or(false)` to recover the
/// guest’s answer, so it also lacks [`Withheld`].
///
/// ```compile_fail
/// use writ::agent_vm_claim::Claim;
///
/// let claimed: Claim<bool> = Claim::asserted(true);
/// let _ = claimed.doubt_unless_true().shadowing(Some(true));
/// ```
///
/// [`HostHeld`] is sealed. A caller can’t implement it for an arbitrary
/// verdict.
///
/// ```compile_fail
/// #[derive(Eq, PartialEq)]
/// struct Verdict(bool);
/// impl writ::agent_vm_claim::HostHeld for Verdict {}
/// ```
#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize)]
#[serde(transparent)]
pub struct Claim<T>(T);

/// A value the host can compare with an independent copy it holds. Only
/// [`NonceHex`] qualifies. Arbitrary strings, counts and booleans reported by
/// the guest can’t be used this way.
pub trait HostHeld: Eq + sealed::HostHeldSealed {}

/// A nonce encoded in lowercase hexadecimal. Keep the host’s original nonce
/// for comparison with the guest’s answer.
#[derive(Clone, Debug, Deserialize, Eq, Hash, PartialEq, Serialize)]
#[serde(try_from = "String", into = "String")]
pub struct NonceHex(String);

/// Maximum length of a nonce, in bytes, before hex encoding.
pub const MAX_NONCE_BYTES: usize = 128;

impl NonceHex {
    /// Encode a nonce as lowercase hexadecimal.
    ///
    /// # Panics
    ///
    /// Panics if `bytes` exceeds [`MAX_NONCE_BYTES`].
    #[must_use]
    pub fn of(bytes: &[u8]) -> Self {
        assert!(
            bytes.len() <= MAX_NONCE_BYTES,
            "a host-minted nonce of {} bytes exceeds the {MAX_NONCE_BYTES}-byte bound",
            bytes.len()
        );
        const DIGITS: &[u8; 16] = b"0123456789abcdef";
        let mut encoded = String::with_capacity(bytes.len() * 2);
        for byte in bytes {
            encoded.push(char::from(DIGITS[usize::from(byte >> 4)]));
            encoded.push(char::from(DIGITS[usize::from(byte & 0x0f)]));
        }
        Self(encoded)
    }
}

impl TryFrom<String> for NonceHex {
    type Error = String;

    fn try_from(value: String) -> Result<Self, String> {
        if value.len() > MAX_NONCE_BYTES * 2 {
            return Err(format!(
                "nonce hex of {} chars is out of bounds",
                value.len()
            ));
        }
        if !value.chars().all(|character| character.is_ascii_hexdigit()) {
            return Err("nonce hex contains a non-hex character".to_string());
        }
        // Odd-length hex encodes no byte string, so it could never equal a
        // real nonce. Refusing it at the boundary keeps the type's contents
        // exactly the set of values `of` can produce.
        if !value.len().is_multiple_of(2) {
            return Err(format!(
                "nonce hex of {} chars is not whole bytes",
                value.len()
            ));
        }
        // Normalised at the boundary so that comparison is exact equality,
        // rather than a case-insensitive check a later caller might forget.
        Ok(Self(value.to_ascii_lowercase()))
    }
}

impl From<NonceHex> for String {
    fn from(value: NonceHex) -> Self {
        value.0
    }
}

impl HostHeld for NonceHex {}

// Keep separate lists for the types the host can compare independently and
// the verdicts it can withhold. Implementing one trait mustn’t grant the
// other.
mod sealed {
    // Each type listed here needs an independent source on the host.
    pub trait HostHeldSealed {}

    impl HostHeldSealed for super::NonceHex {}

    /// Seals [`super::Withheld`], whose membership is a different question:
    /// what may stand for "the host reached no conclusion".
    pub trait WithheldSealed {}

    // The vertical proof's verdict is host-only, as the grading is; the guest
    // binary that constructs claims never withdraws a conclusion.
    #[cfg(feature = "host")]
    impl WithheldSealed for crate::agent_vm_proof::guest::SessionVerdict {}

    #[cfg(test)]
    impl WithheldSealed for super::tests::Verdict {}
}

/// Whether a claim gives the host a reason to withhold a conclusion. Use
/// [`Self::shadowing`] to apply it to a verdict based on the host’s own
/// observations.
// `PartialEq` is available only to tests, for the same reason `Claim` has none
// at all: `doubts == Doubt::none()` reads the very bit this type exists to
// keep out of a conclusion, and reads it as *agreement*, which it never is.
#[derive(Clone, Copy, Debug)]
#[cfg_attr(test, derive(Eq, PartialEq))]
#[must_use = "a doubt that is not applied to an observation has been discarded"]
pub struct Doubt(bool);

/// A verdict with an explicit inconclusive outcome. For example, the host’s
/// VM isolation checks can return `SessionVerdict::Inconclusive`. A [`Doubt`]
/// can only preserve a verdict or replace it with that outcome.
pub trait Withheld: sealed::WithheldSealed {
    /// The outcome to use when the host can’t draw a conclusion.
    fn withheld() -> Self;
}

impl Doubt {
    /// The guest’s answer calls the host’s conclusion into question.
    pub const fn raised() -> Self {
        Self(true)
    }

    /// No reason to withhold the result. The host still needs its own
    /// evidence.
    pub const fn none() -> Self {
        Self(false)
    }

    /// Withhold the result if either check raised a concern.
    pub fn or(self, other: Self) -> Self {
        Self(self.0 || other.0)
    }

    /// Withhold the result if any check raised a concern.
    pub fn any(doubts: impl IntoIterator<Item = Self>) -> Self {
        doubts.into_iter().fold(Self::none(), Self::or)
    }

    /// Return the verdict the host reached independently, unless a concern
    /// was raised. In that case return [`Withheld::withheld`].
    pub fn shadowing<T: Withheld>(self, host_derived: T) -> T {
        if self.0 { T::withheld() } else { host_derived }
    }
}

impl<T> Claim<T> {
    /// Record the value the guest reported.
    pub const fn asserted(value: T) -> Self {
        Self(value)
    }

    /// Check a prerequisite that only the guest can observe.
    ///
    /// The caller must ensure a false claim can at most undermine the test
    /// setup. Never rely on this check to grant access or establish
    /// isolation. Prefer a host observation whenever one is available.
    #[must_use]
    pub fn guest_only_precondition(&self, read: fn(&T) -> bool) -> bool {
        read(&self.0)
    }
}

impl<T: HostHeld> Claim<T> {
    /// Compare the claim with a value the host obtained independently. Supply
    /// the host’s own copy in `held`.
    pub fn corroborated_by(&self, held: &T) -> bool {
        self.0 == *held
    }
}

impl Claim<bool> {
    /// Withhold the result if the guest reported `false`.
    pub fn doubt_unless_true(&self) -> Doubt {
        if self.0 {
            Doubt::none()
        } else {
            Doubt::raised()
        }
    }

    /// Withhold the result if the guest reported `true`.
    pub fn doubt_if_true(&self) -> Doubt {
        if self.0 {
            Doubt::raised()
        } else {
            Doubt::none()
        }
    }
}

impl<T> Claim<Option<T>> {
    /// Withhold the result if the guest reported a value, such as an error.
    pub fn doubt_if_present(&self) -> Doubt {
        if self.0.is_some() {
            Doubt::raised()
        } else {
            Doubt::none()
        }
    }
}

impl<T: Ord> Claim<T> {
    /// Withhold the result if the guest reported a value below `floor`.
    pub fn doubt_unless_at_least(&self, floor: &T) -> Doubt {
        if self.0 >= *floor {
            Doubt::none()
        } else {
            Doubt::raised()
        }
    }

    /// Withhold the result if the guest reported a value at or above
    /// `ceiling`.
    pub fn doubt_if_at_least(&self, ceiling: &T) -> Doubt {
        if self.0 >= *ceiling {
            Doubt::raised()
        } else {
            Doubt::none()
        }
    }
}

/// Unparsed text from the guest, such as the contents of a file under
/// `/proc/net`.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(transparent)]
pub struct RawCapture(String);

impl RawCapture {
    /// Keep at most `limit` bytes of text, stopping at the last complete
    /// UTF-8 character that fits. The result contains no truncation marker.
    pub fn capture(text: &str, limit: usize) -> Self {
        let mut end = limit.min(text.len());
        while end > 0 && !text.is_char_boundary(end) {
            end -= 1;
        }
        Self(text[..end].to_string())
    }
}

impl Claim<RawCapture> {
    /// Apply the host’s parser to the text. The result is still a [`Claim`].
    /// For example, parsing an empty address list tells you what the guest
    /// sent. Only an independent check could establish which addresses it
    /// actually had.
    pub fn interpreted_by<U>(&self, parse: fn(&str) -> U) -> Claim<U> {
        Claim(parse(&self.0.0))
    }

    /// Number of bytes retained after any truncation.
    pub fn captured_bytes(&self) -> usize {
        self.0.0.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    #[test]
    fn corroboration_needs_the_hosts_own_copy() {
        let claimed = Claim::asserted(NonceHex::of(b"abc"));
        assert!(claimed.corroborated_by(&NonceHex::of(b"abc")));
        assert!(!claimed.corroborated_by(&NonceHex::of(b"abd")));
    }

    /// The shape every real member of [`Withheld`] has: the withheld value is
    /// a variant of the verdict, not a hole a caller gets to fill.
    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub(super) enum Verdict {
        Observed,
        Indeterminate,
    }

    impl Withheld for Verdict {
        fn withheld() -> Self {
            Self::Indeterminate
        }
    }

    #[test]
    fn a_doubt_can_only_withdraw_a_conclusion() {
        assert_eq!(
            Doubt::none().shadowing(Verdict::Observed),
            Verdict::Observed
        );
        assert_eq!(
            Doubt::raised().shadowing(Verdict::Observed),
            Verdict::Indeterminate
        );
    }

    #[test]
    fn a_capture_is_truncated_on_a_character_boundary() {
        // Four bytes, one character.
        let capture = RawCapture::capture("𝄞x", 3);
        assert_eq!(capture, RawCapture(String::new()));
        let capture = RawCapture::capture("𝄞x", 4);
        assert_eq!(capture, RawCapture("𝄞".to_string()));
    }

    proptest! {
        /// A nonce this module mints is always one it would accept back. The
        /// two constructors enforced different bounds once, so a host-minted
        /// value could serialize and then fail to deserialize.
        #[test]
        fn every_minted_nonce_survives_its_own_round_trip(
            bytes in proptest::collection::vec(any::<u8>(), 0..=MAX_NONCE_BYTES),
        ) {
            let minted = NonceHex::of(&bytes);
            let text = String::from(minted.clone());
            let parsed = NonceHex::try_from(text);
            prop_assert!(parsed.is_ok(), "a minted nonce was refused: {:?}", parsed);
            prop_assert!(parsed.unwrap() == minted);
        }

        /// Doubt only ever accumulates: no combination of claims can talk the
        /// host back into a conclusion another claim withdrew.
        #[test]
        fn doubt_never_cancels(flags in proptest::collection::vec(any::<bool>(), 0..12)) {
            let doubts: Vec<Doubt> = flags
                .iter()
                .map(|raised| if *raised { Doubt::raised() } else { Doubt::none() })
                .collect();
            let combined = Doubt::any(doubts);
            let expected = if flags.iter().any(|raised| *raised) {
                Doubt::raised()
            } else {
                Doubt::none()
            };
            prop_assert_eq!(combined, expected);
        }

        /// A capture never grows and never splits a character, whatever bound
        /// it is given.
        #[test]
        fn a_capture_is_bounded_and_still_valid_text(
            text in ".{0,64}",
            limit in 0_usize..80,
        ) {
            let capture = RawCapture::capture(&text, limit);
            prop_assert!(capture.0.len() <= limit);
            prop_assert!(text.starts_with(&capture.0));
        }
    }
}
