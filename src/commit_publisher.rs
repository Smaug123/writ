//! Decide which committer name and signing key to use when publishing commits.
//!
//! When an operator approves a push, writ creates the commits again on GitHub,
//! so writ is the committer. The author is still the one that the agent used.
//! We ignore the committer that the guest set.
//!
//! GitHub only marks a commit as Verified if the signing key and the
//! committer's email address belong to the same account. That's why both are in
//! the same section of the configuration.

use time::OffsetDateTime;

use crate::github_git_db::{CommitIdentity, CommitIdentityError};
use crate::signing::WritSigningKey;

/// A committer's name and email address, checked so that they can be used in a
/// Git commit.
#[derive(Clone, Debug, Eq, PartialEq, serde::Deserialize)]
#[serde(try_from = "RawCommitter")]
pub struct Committer {
    name: String,
    email: String,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct RawCommitter {
    name: String,
    email: String,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum CommitterError {
    #[error("committer {0} must not be empty or have surrounding whitespace")]
    Blank(&'static str),
    #[error("committer {0} must not contain '<', '>' or control characters")]
    Delimiter(&'static str),
    #[error("committer email must contain '@'")]
    NotAnEmail,
}

impl TryFrom<RawCommitter> for Committer {
    type Error = CommitterError;

    fn try_from(raw: RawCommitter) -> Result<Self, CommitterError> {
        Self::new(raw.name, raw.email)
    }
}

impl Committer {
    pub fn new(name: impl Into<String>, email: impl Into<String>) -> Result<Self, CommitterError> {
        let (name, email) = (name.into(), email.into());
        for (field, value) in [("name", &name), ("email", &email)] {
            if value.is_empty() || value.trim() != value {
                return Err(CommitterError::Blank(field));
            }
            if value.contains(|c: char| c == '<' || c == '>' || c.is_control()) {
                return Err(CommitterError::Delimiter(field));
            }
        }
        if !email.contains('@') {
            return Err(CommitterError::NotAnEmail);
        }
        Ok(Self { name, email })
    }

    pub fn email(&self) -> &str {
        &self.email
    }

    /// Use this committer with the given date.
    pub fn at(&self, at: OffsetDateTime) -> Result<CommitIdentity, CommitIdentityError> {
        CommitIdentity::new(&self.name, &self.email, at)
    }
}

/// The committer, and the signing key that is registered to the same GitHub
/// account.
#[derive(Clone, Debug)]
pub struct CommitPublisher {
    pub committer: Committer,
    pub signing_key: WritSigningKey,
}

/// The committer, date and signing key for all the commits in one push.
#[derive(Clone, Copy, Debug)]
pub struct PublishAs<'a> {
    pub committer: &'a CommitIdentity,
    pub signing_key: &'a WritSigningKey,
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    proptest! {
        /// In the commit, the name comes before ` <` and the email address ends
        /// at `>`. Any name and email address that we accept can be read back
        /// that way.
        #[test]
        fn an_accepted_committer_parses_back_off_a_git_identity_line(
            name in "\\PC{0,12}|[ <>a\n]{0,6}",
            email in "[a-z<> \n]{0,4}@?[a-z.]{0,6}",
        ) {
            if let Ok(committer) = Committer::new(name.clone(), email.clone()) {
                let line = format!("{} <{}> 0 +0000", committer.name, committer.email);
                let (got_name, rest) = line.split_once(" <").unwrap();
                let (got_email, date) = rest.split_once('>').unwrap();
                prop_assert_eq!((got_name, got_email, date), (&*name, &*email, " 0 +0000"));
                prop_assert!(!line.contains('\n'));
            }
        }
    }

    #[test]
    fn committer_accepts_a_github_noreply_address() {
        let json = r#"{"name":"Ann Example","email":"1+ann@users.noreply.github.com"}"#;
        let committer: Committer = serde_json::from_str(json).unwrap();
        assert_eq!(committer.email(), "1+ann@users.noreply.github.com");
    }
}
