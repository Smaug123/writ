//! Report independent configuration errors together. For example, if the port and
//! host are both invalid, an operator should learn about both before restarting the
//! daemon.
//!
//! Record each check on the same [`Accumulator`]. Then call [`Accumulator::unpack`]
//! to get either all the values or a nonempty report.
//!
//! ```ignore
//! let mut errors = Accumulator::new();
//! let port = errors.record(Port::new(raw_port));
//! let host = errors.record(Host::parse(&raw_host));
//! // Both checks have run; a bad port no longer hides a bad host.
//! let (port, host) = errors.unpack(all_recorded!(port, host))?;
//! ```

use std::fmt;

/// A check failed and its value is unavailable. The error is stored in the
/// accumulator that ran the check. Keep results from different accumulators
/// separate.
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub(crate) struct Failed(());

/// One or more validation errors in the order Writ found them. Formatting the
/// report shows a single error directly or a counted list of problems.
#[derive(Debug, Clone, Eq, PartialEq)]
pub struct Errors<E> {
    first: E,
    rest: Vec<E>,
}

impl<E> Errors<E> {
    /// Build a report for a single failed check.
    pub fn single(error: E) -> Self {
        Self {
            first: error,
            rest: Vec::new(),
        }
    }

    /// Borrow the first error in the report.
    pub fn first(&self) -> &E {
        &self.first
    }

    /// How many failures this report carries. Always at least 1.
    pub fn len(&self) -> usize {
        1 + self.rest.len()
    }

    /// Always `false`. A report contains at least one error.
    pub fn is_empty(&self) -> bool {
        false
    }

    /// Every failure, in discovery order.
    pub fn iter(&self) -> impl Iterator<Item = &E> {
        std::iter::once(&self.first).chain(self.rest.iter())
    }

    /// Convert each error to the caller's error type, preserving the order of the
    /// report.
    pub fn map_into<F: From<E>>(self) -> Errors<F> {
        let mut rest = Vec::with_capacity(self.rest.len());
        rest.extend(self.rest.into_iter().map(F::from));
        Errors {
            first: F::from(self.first),
            rest,
        }
    }

    /// Take the errors in the order Writ found them.
    pub fn into_vec(self) -> Vec<E> {
        let mut all = Vec::with_capacity(self.len());
        all.push(self.first);
        all.extend(self.rest);
        all
    }
}

impl<E> IntoIterator for Errors<E> {
    type Item = E;
    type IntoIter = std::vec::IntoIter<E>;

    fn into_iter(self) -> Self::IntoIter {
        self.into_vec().into_iter()
    }
}

impl<E: fmt::Display> fmt::Display for Errors<E> {
    /// Format one problem directly or list all problems with a count.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.rest.is_empty() {
            return write!(f, "{}", self.first);
        }
        write!(f, "{} problems found:", self.len())?;
        for error in self.iter() {
            write!(f, "\n  - {error}")?;
        }
        Ok(())
    }
}

impl<E: std::error::Error> std::error::Error for Errors<E> {
    /// Returns `None`. A report can have several causes. Use [`Errors::iter`] to
    /// examine each one.
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        None
    }
}

/// Collect errors while continuing to run independent checks. Call [`Self::finish`]
/// for the report or [`Self::unpack`] if you also need the successful values.
#[derive(Debug)]
pub(crate) struct Accumulator<E> {
    errors: Vec<E>,
}

impl<E> Default for Accumulator<E> {
    fn default() -> Self {
        Self::new()
    }
}

impl<E> Accumulator<E> {
    /// Start a new set of checks.
    pub fn new() -> Self {
        Self { errors: Vec::new() }
    }

    /// Return a successful value unchanged. On failure save the error and return
    /// [`Failed`] so checks that need this value can skip it.
    pub fn record<T>(&mut self, result: Result<T, E>) -> Result<T, Failed> {
        match result {
            Ok(value) => Ok(value),
            Err(error) => {
                self.errors.push(error);
                Err(Failed(()))
            }
        }
    }

    /// [`Self::record`] for a check whose error type converts into this
    /// accumulator's.
    pub fn record_from<T, E2: Into<E>>(&mut self, result: Result<T, E2>) -> Result<T, Failed> {
        self.record(result.map_err(Into::into))
    }

    /// On failure add each error from a nested report to this one.
    pub fn record_many<T, E2: Into<E>>(
        &mut self,
        result: Result<T, Errors<E2>>,
    ) -> Result<T, Failed> {
        match result {
            Ok(value) => Ok(value),
            Err(errors) => {
                self.errors.extend(errors.into_iter().map(Into::into));
                Err(Failed(()))
            }
        }
    }

    /// `Ok(())` when nothing failed, otherwise the whole report.
    pub fn finish(self) -> Result<(), Errors<E>> {
        let mut errors = self.errors.into_iter();
        match errors.next() {
            None => Ok(()),
            Some(first) => Err(Errors {
                first,
                rest: errors.collect(),
            }),
        }
    }

    /// Return the values if all checks passed, or the full report, including errors
    /// from checks whose values you left out.
    ///
    /// Pass [`all_recorded!`] the results from this accumulator only. Mixing
    /// accumulators can panic.
    pub fn unpack<T>(self, values: Result<T, Failed>) -> Result<T, Errors<E>> {
        // A `Failed` value carries no information about which accumulator issued
        // it. Use our own list for the report and reject inconsistent results.
        match (values, self.finish()) {
            (Ok(values), Ok(())) => Ok(values),
            (_, Err(errors)) => Err(errors),
            (Err(Failed(())), Ok(())) => unreachable!(
                "a Failed witness is minted only by Accumulator::record, which pushes an \
                 error at the same moment; reaching here means a witness was paired with a \
                 different accumulator than the one that produced it",
            ),
        }
    }
}

/// Collect successful values into a tuple for [`Accumulator::unpack`]. Pass results
/// you already recorded. The macro stops evaluating arguments at the first
/// [`Failed`].
macro_rules! all_recorded {
    ($($value:expr),+ $(,)?) => {
        // Keep `?` inside the closure so a missing value skips the tuple but still
        // lets the caller produce the full report.
        (|| Ok::<_, $crate::config::accumulate::Failed>(($($value?,)+)))()
    };
}

pub(crate) use all_recorded;

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    /// All failures appear exactly once and in input order.
    #[test]
    fn finish_reports_every_failure_in_order() {
        proptest!(|(results: Vec<Result<u8, String>>)| {
            let expected: Vec<String> = results
                .iter()
                .filter_map(|r| r.as_ref().err().cloned())
                .collect();
            let mut acc = Accumulator::new();
            for result in results {
                let _ = acc.record(result);
            }
            match acc.finish() {
                Ok(()) => prop_assert!(expected.is_empty()),
                Err(errors) => prop_assert_eq!(errors.into_vec(), expected),
            }
        });
    }

    /// The values a caller gets back are exactly the successes, and only when
    /// there were no failures at all.
    #[test]
    fn unpack_yields_values_only_when_nothing_failed() {
        proptest!(|(a: Result<u8, String>, b: Result<u16, String>, c: Result<u32, String>)| {
            let expected_errors: Vec<String> = [
                a.as_ref().err().cloned(),
                b.as_ref().err().cloned(),
                c.as_ref().err().cloned(),
            ]
            .into_iter()
            .flatten()
            .collect();
            let expected_values = match (a.clone(), b.clone(), c.clone()) {
                (Ok(a), Ok(b), Ok(c)) => Some((a, b, c)),
                _ => None,
            };

            let mut acc = Accumulator::new();
            let ra = acc.record(a);
            let rb = acc.record(b);
            let rc = acc.record(c);
            match acc.unpack(all_recorded!(ra, rb, rc)) {
                Ok(values) => prop_assert_eq!(Some(values), expected_values),
                Err(errors) => {
                    prop_assert_eq!(expected_values, None);
                    prop_assert_eq!(errors.into_vec(), expected_errors);
                }
            }
        });
    }

    /// A report is never empty, whatever it was built from.
    #[test]
    fn reports_are_always_non_empty() {
        proptest!(|(results: Vec<Result<u8, String>>)| {
            let mut acc = Accumulator::new();
            for result in results {
                let _ = acc.record(result);
            }
            if let Err(errors) = acc.finish() {
                prop_assert!(!errors.is_empty());
                let reported_len = errors.len();
                prop_assert_eq!(reported_len, errors.iter().count());
                // The self-reported length must be honest about the payload,
                // which is what "non-empty" actually has to mean.
                prop_assert!(!errors.into_vec().is_empty());
            }
        });
    }

    /// The rendered report mentions every failure — the property an operator
    /// actually depends on, since stderr is all they see.
    #[test]
    fn display_mentions_every_failure() {
        proptest!(|(first: String, rest: Vec<String>)| {
            let mut acc = Accumulator::new();
            let _ = acc.record::<()>(Err(first.clone()));
            for error in &rest {
                let _ = acc.record::<()>(Err(error.clone()));
            }
            let rendered = acc.finish().unwrap_err().to_string();
            for error in std::iter::once(&first).chain(rest.iter()) {
                prop_assert!(
                    rendered.contains(error.as_str()),
                    "rendered report {rendered:?} omits {error:?}"
                );
            }
        });
    }

    /// A lone failure renders as itself, so accumulation costs nothing in
    /// legibility for the overwhelmingly common one-mistake case.
    #[test]
    fn a_single_failure_renders_bare() {
        let errors = Errors::single("work root must be absolute");
        assert_eq!(errors.to_string(), "work root must be absolute");
        assert_eq!(errors.len(), 1);
    }

    /// Several failures render as a counted list.
    #[test]
    fn several_failures_render_as_a_list() {
        let mut acc = Accumulator::new();
        let _ = acc.record::<()>(Err("bad port"));
        let _ = acc.record::<()>(Err("bad url"));
        assert_eq!(
            acc.finish().unwrap_err().to_string(),
            "2 problems found:\n  - bad port\n  - bad url"
        );
    }

    /// A nested report folds in whole, rather than collapsing to its first
    /// error — this is what stops tiering reappearing at each nesting level.
    #[test]
    fn nested_reports_flatten() {
        #[derive(Debug, Eq, PartialEq)]
        struct Outer(String);
        impl From<&'static str> for Outer {
            fn from(s: &'static str) -> Self {
                Outer(s.to_string())
            }
        }

        let mut inner = Accumulator::new();
        let _ = inner.record::<()>(Err("inner one"));
        let _ = inner.record::<()>(Err("inner two"));
        let inner: Result<(), _> = Err(inner.finish().unwrap_err());

        let mut outer = Accumulator::<Outer>::new();
        let _ = outer.record_many(inner);
        let _ = outer.record_from::<(), &'static str>(Err("outer one"));

        assert_eq!(
            outer.finish().unwrap_err().into_vec(),
            vec![
                Outer("inner one".into()),
                Outer("inner two".into()),
                Outer("outer one".into())
            ]
        );
    }

    /// `unpack` still reports a failure that was recorded but omitted from the
    /// `all_recorded!` tuple, so a forgotten binding cannot swallow an error.
    #[test]
    fn unpack_catches_recorded_but_unlisted_failures() {
        let mut acc = Accumulator::new();
        let listed = acc.record(Ok::<u8, &str>(1));
        let _unlisted = acc.record::<u8>(Err("dropped on the floor"));
        let result = acc.unpack(all_recorded!(listed));
        assert_eq!(result.unwrap_err().into_vec(), vec!["dropped on the floor"]);
    }
}
