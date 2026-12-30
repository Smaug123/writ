//! Make sure that an approval publishes the commits that the operator was shown.
//!
//! `writ promote show` prints a [`ReviewCode`] for the commits that it lists.
//! `writ promote approve` sends the code back, and the broker lists the commits
//! again. If the code is different, somebody has changed a branch on GitHub in
//! the meantime, and the broker refuses to publish anything.

use std::str::FromStr;

use serde::{Deserialize, Serialize};

use crate::agent_run::sha256_hex;
use crate::core::{RequestId, Sha256Hex, Sha256HexError};
use crate::vm_git::GitObjectId;

/// A hash of a push's ID and the commits that the operator was shown. A commit
/// ID covers the commit's files and history, so the code covers those too.
///
/// This isn't a secret and doesn't prove who reviewed the push. Anybody who
/// knows the commits can work it out.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct ReviewCode(Sha256Hex);

impl ReviewCode {
    /// The order of `commits` doesn't matter.
    pub fn new(push: RequestId, commits: &[GitObjectId]) -> Self {
        let mut commits: Vec<&str> = commits.iter().map(GitObjectId::as_str).collect();
        commits.sort_unstable();
        commits.dedup();
        // No field can contain a newline, so different inputs give different text.
        let text = format!("writ push review 1\n{push}\n{}\n", commits.join("\n"));
        Self(sha256_hex(text.as_bytes()))
    }
}

impl std::fmt::Display for ReviewCode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.0.as_str())
    }
}

impl FromStr for ReviewCode {
    type Err = Sha256HexError;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        Sha256Hex::try_new(text).map(Self)
    }
}

/// Whether the operator looked at the commits before approving them.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Review {
    /// Only publish the push if it still has this code.
    Reviewed(ReviewCode),
    /// The operator chose to approve the push without looking. They need this if
    /// the push is too large to show.
    Skipped,
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    fn arb_commits() -> impl Strategy<Value = Vec<GitObjectId>> {
        // Use few different commits, so that two lists are often the same.
        prop::collection::vec(0u8..4, 0..5).prop_map(|commits| {
            commits
                .into_iter()
                .map(|n| GitObjectId::new(format!("{n:040x}")).unwrap())
                .collect()
        })
    }

    proptest! {
        /// Two codes are the same exactly when they are for the same push and
        /// the same set of commits.
        #[test]
        fn a_code_identifies_the_push_and_its_commits(
            (a, b) in (arb_commits(), arb_commits()),
            same_push in any::<bool>(),
        ) {
            let set = |commits: &[GitObjectId]| {
                commits.iter().map(ToString::to_string).collect::<std::collections::BTreeSet<_>>()
            };
            let push = RequestId::new();
            let other = if same_push { push } else { RequestId::new() };
            prop_assert_eq!(
                ReviewCode::new(push, &a) == ReviewCode::new(other, &b),
                same_push && set(&a) == set(&b),
            );
        }

        /// The operator copies the code from one command to the next.
        #[test]
        fn a_printed_code_can_be_read_back(commits in arb_commits()) {
            let code = ReviewCode::new(RequestId::new(), &commits);
            prop_assert_eq!(code.to_string().parse::<ReviewCode>().unwrap(), code);
        }
    }
}
