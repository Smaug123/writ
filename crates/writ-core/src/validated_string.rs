//! Define a string type that checks input wherever it enters Writ.
//!
//! [`validated_string!`](crate::validated_string!) uses the same check in the
//! constructor, `FromStr` and deserialisation. The type displays and serialises as
//! the stored string. An optional normalisation step runs after validation.
//!
//! Use [`validated_string_laws!`](crate::validated_string_laws) to check that these
//! entry points accept the same strings and that accepted values round-trip.

/// Define a string type with a named constructor and a validation function. For
/// example, a notes reference can reject invalid Git ref names before they reach
/// the broker.
///
/// ```ignore
/// validated_string! {
///     /// Docs for the type.
///     pub struct NotesRef;
///     error = NotesRefError;
///     constructor = try_new;
///     validate = validate_notes_ref;            // fn(&str) -> Result<(), NotesRefError>
///     // normalise = |s: String| s.to_ascii_lowercase();   (optional; runs after validation)
/// }
/// ```
///
/// The type derives `Clone, Debug, Eq, Hash, PartialEq`; put any further
/// derives in the attribute list before `struct`.
#[macro_export]
macro_rules! validated_string {
    (
        $(#[$meta:meta])*
        $vis:vis struct $name:ident;
        error = $err:ty;
        constructor = $ctor:ident;
        validate = $validate:expr;
        $(normalise = $normalise:expr;)?
    ) => {
        $(#[$meta])*
        #[derive(Clone, Debug, Eq, Hash, PartialEq)]
        $vis struct $name(String);

        impl $name {
            /// Check `raw` against this type's rules and return the validated value
            /// or the reason it was rejected.
            $vis fn $ctor(raw: impl Into<String>) -> Result<Self, $err> {
                let raw: String = raw.into();
                let validate: fn(&str) -> Result<(), $err> = $validate;
                validate(&raw)?;
                $(
                    let normalise: fn(String) -> String = $normalise;
                    let raw = normalise(raw);
                )?
                Ok(Self(raw))
            }

            /// Borrow the stored text after any normalisation.
            $vis fn as_str(&self) -> &str {
                &self.0
            }
        }

        impl ::std::fmt::Display for $name {
            fn fmt(&self, f: &mut ::std::fmt::Formatter<'_>) -> ::std::fmt::Result {
                ::std::fmt::Display::fmt(&self.0, f)
            }
        }

        impl ::std::str::FromStr for $name {
            type Err = $err;
            fn from_str(raw: &str) -> Result<Self, Self::Err> {
                Self::$ctor(raw)
            }
        }

        impl $crate::__serde::Serialize for $name {
            fn serialize<S: $crate::__serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
                s.serialize_str(&self.0)
            }
        }

        impl<'de> $crate::__serde::Deserialize<'de> for $name {
            fn deserialize<D: $crate::__serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
                let raw = <String as $crate::__serde::Deserialize>::deserialize(d)?;
                Self::$ctor(raw).map_err($crate::__serde::de::Error::custom)
            }
        }
    };
}

/// Check the constructor, parsing, display and JSON conversions against the
/// validation function. Supply a `proptest` strategy that produces both valid and
/// invalid strings. Invoke this in a test module with `proptest` and `serde_json`
/// as development dependencies.
///
/// ```ignore
/// validated_string_laws!(NotesRef, try_new, validate_notes_ref, notes_ref_candidates());
/// ```
#[macro_export]
macro_rules! validated_string_laws {
    ($name:ident, $ctor:ident, $validate:expr, $candidates:expr) => {
        ::proptest::proptest! {
            #[test]
            fn validated_string_laws(raw in $candidates) {
                let validate: fn(&str) -> Result<(), _> = $validate;
                let parsed = $name::$ctor(raw.clone());
                ::proptest::prop_assert_eq!(parsed.is_ok(), validate(&raw).is_ok());
                ::proptest::prop_assert_eq!(&raw.parse::<$name>(), &parsed);
                let wire = ::serde_json::to_string(&raw).unwrap();
                match &parsed {
                    Ok(value) => {
                        ::proptest::prop_assert_eq!(value.to_string(), value.as_str());
                        ::proptest::prop_assert_eq!(
                            ::serde_json::to_string(value).unwrap(),
                            ::serde_json::to_string(value.as_str()).unwrap()
                        );
                        ::proptest::prop_assert_eq!(
                            ::serde_json::from_str::<$name>(&wire).unwrap(),
                            value.clone()
                        );
                        ::proptest::prop_assert_eq!(
                            $name::$ctor(value.as_str()),
                            Ok(value.clone()),
                            "an accepted value re-parses to itself"
                        );
                    }
                    Err(err) => {
                        let message = ::serde_json::from_str::<$name>(&wire)
                            .unwrap_err()
                            .to_string();
                        ::proptest::prop_assert!(
                            message.contains(&err.to_string()),
                            "wire rejection {message:?} does not name the rule {err}"
                        );
                    }
                }
            }
        }
    };
}
