//! Choose the Linux capabilities the initializer needs at startup.
//!
//! Apple’s `container` command takes a list of flags.
//! [`locked_capability_argv_profile`] drops all capabilities and adds back just
//! the five in [`TemporaryCapability::ALL`].
//! [`parse_locked_capability_argv_profile`] checks the exact sequence, including
//! the spelling and order of the flags.

/// A capability PID 1 needs during setup and gives up before starting the
/// workload. The initializer never receives `CAP_NET_RAW`, `CAP_SYS_ADMIN`,
/// `CAP_BPF` or `CAP_SYS_PTRACE`.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash, PartialOrd, Ord)]
pub enum TemporaryCapability {
    /// Give the workload ownership of its runtime directory, home, workspace and
    /// Nix store.
    Chown,
    /// Clear supplementary groups and change the group ID.
    Setgid,
    /// Change the user ID.
    Setuid,
    /// Drop the capability bounding set before changing the user ID.
    Setpcap,
    /// Write the IPv6 settings under `/proc/sys/net`.
    NetAdmin,
}

impl TemporaryCapability {
    /// All temporary capabilities in command-line order.
    pub const ALL: [Self; 5] = [
        Self::Chown,
        Self::Setgid,
        Self::Setuid,
        Self::Setpcap,
        Self::NetAdmin,
    ];

    /// The name to pass to `--cap-add`, for example `CHOWN`.
    pub fn container_name(self) -> &'static str {
        match self {
            Self::Chown => "CHOWN",
            Self::Setgid => "SETGID",
            Self::Setuid => "SETUID",
            Self::Setpcap => "SETPCAP",
            Self::NetAdmin => "NET_ADMIN",
        }
    }
}

/// The exact arguments [`parse_locked_capability_argv_profile`] accepts.
pub const LOCKED_CAPABILITY_ARGV_PROFILE: [&str; 12] = [
    "--cap-drop",
    "ALL",
    "--cap-add",
    "CHOWN",
    "--cap-add",
    "SETGID",
    "--cap-add",
    "SETUID",
    "--cap-add",
    "SETPCAP",
    "--cap-add",
    "NET_ADMIN",
];

/// Build the capability flags to pass to `container` when launching a locked
/// guest.
pub fn locked_capability_argv_profile() -> Vec<String> {
    let mut argv = vec!["--cap-drop".to_string(), "ALL".to_string()];
    for capability in TemporaryCapability::ALL {
        argv.push("--cap-add".to_string());
        argv.push(capability.container_name().to_string());
    }
    argv
}

/// Proof that [`parse_locked_capability_argv_profile`] found an exact match.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct LockedCapabilityArgvProfile(());

/// Where an argument slice first departs from the locked profile.
#[derive(Clone, Debug, Eq, PartialEq, thiserror::Error)]
pub enum LockedCapabilityArgvParseError {
    /// The first mismatch, counting from zero. `None` means the corresponding
    /// argument list ended before this position.
    #[error(
        "agent VM capability argv is not the locked-v1 profile: at position {position} \
         expected {expected:?}, found {found:?}"
    )]
    Mismatch {
        position: usize,
        expected: Option<&'static str>,
        found: Option<String>,
    },
}

/// Check just the capability arguments and report the first difference from
/// [`LOCKED_CAPABILITY_ARGV_PROFILE`]. Even `--cap-drop=ALL` fails because the
/// profile requires `--cap-drop` and `ALL` as separate arguments.
pub fn parse_locked_capability_argv_profile(
    argv: &[String],
) -> Result<LockedCapabilityArgvProfile, LockedCapabilityArgvParseError> {
    let expected = LOCKED_CAPABILITY_ARGV_PROFILE;
    let longest = argv.len().max(expected.len());
    for position in 0..longest {
        let want = expected.get(position).copied();
        let have = argv.get(position).map(String::as_str);
        if want != have {
            return Err(LockedCapabilityArgvParseError::Mismatch {
                position,
                expected: want,
                found: have.map(str::to_string),
            });
        }
    }
    Ok(LockedCapabilityArgvProfile(()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;
    use std::cell::Cell;

    /// Check that the arguments derived from the capability list match the fixed
    /// sequence accepted by the parser.
    #[test]
    fn the_constant_and_the_derived_profile_agree() {
        let derived = locked_capability_argv_profile();
        assert_eq!(derived, LOCKED_CAPABILITY_ARGV_PROFILE.map(str::to_string));
        assert!(parse_locked_capability_argv_profile(&derived).is_ok());
    }

    #[test]
    fn never_granted_capabilities_are_absent() {
        for forbidden in ["NET_RAW", "SYS_ADMIN", "BPF", "SYS_PTRACE"] {
            assert!(
                !LOCKED_CAPABILITY_ARGV_PROFILE.contains(&forbidden),
                "{forbidden} must never be granted"
            );
        }
    }

    /// One edit to the rendered profile.
    #[derive(Clone, Debug)]
    enum Mutation {
        Remove(usize),
        /// Swap two arguments with different values.
        Swap(usize, usize),
        Duplicate(usize),
        Insert(usize, String),
        /// Replace one argument with a different value.
        Replace(usize, String),
    }

    impl Mutation {
        fn kind(&self) -> &'static str {
            match self {
                Self::Remove(_) => "remove",
                Self::Swap(..) => "swap",
                Self::Duplicate(_) => "duplicate",
                Self::Insert(..) => "insert",
                Self::Replace(..) => "replace",
            }
        }

        /// Change the profile. The test checks that every edit really does change
        /// the argument list.
        fn apply(&self, profile: &[String]) -> Vec<String> {
            let mut out = profile.to_vec();
            match self {
                Self::Remove(i) => {
                    out.remove(*i);
                }
                Self::Swap(i, j) => out.swap(*i, *j),
                Self::Duplicate(i) => out.insert(*i, profile[*i].clone()),
                Self::Insert(i, s) => out.insert(*i, s.clone()),
                Self::Replace(i, s) => out[*i] = s.clone(),
            }
            out
        }
    }

    /// Generate other capability names, alternative flag spellings and short
    /// strings.
    fn arb_token() -> impl Strategy<Value = String> {
        prop_oneof![
            Just("NET_RAW".to_string()),
            Just("SYS_ADMIN".to_string()),
            Just("--cap-add=NET_ADMIN".to_string()),
            Just("--cap-drop".to_string()),
            Just("--cap-add".to_string()),
            Just("ALL".to_string()),
            Just("net_admin".to_string()),
            "[A-Z_a-z0-9=-]{0,12}",
        ]
    }

    fn arb_mutation() -> impl Strategy<Value = Mutation> {
        let n = LOCKED_CAPABILITY_ARGV_PROFILE.len();
        let profile = LOCKED_CAPABILITY_ARGV_PROFILE;
        // Swapping equal arguments would leave the list unchanged.
        let distinct_pairs: Vec<(usize, usize)> = (0..n)
            .flat_map(|i| (0..n).map(move |j| (i, j)))
            .filter(|(i, j)| i < j && profile[*i] != profile[*j])
            .collect();
        prop_oneof![
            (0..n).prop_map(Mutation::Remove),
            proptest::sample::select(distinct_pairs).prop_map(|(i, j)| Mutation::Swap(i, j)),
            (0..n).prop_map(Mutation::Duplicate),
            (0..=n, arb_token()).prop_map(|(i, s)| Mutation::Insert(i, s)),
            (0..n, arb_token()).prop_flat_map(move |(i, s)| {
                // If the replacement matches, append a byte to make it different.
                let s = if s == profile[i] { format!("{s}_") } else { s };
                Just(Mutation::Replace(i, s))
            }),
        ]
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(2000))]

        /// Every edit must fail at the first mismatch. Inserting a duplicate can
        /// move the mismatch one position past the edit.
        #[test]
        fn any_single_edit_is_refused(mutation in arb_mutation()) {
            let profile = locked_capability_argv_profile();
            let mutated = mutation.apply(&profile);
            prop_assert_ne!(&mutated, &profile, "generator produced a non-mutation: {:?}", mutation);

            let err = parse_locked_capability_argv_profile(&mutated)
                .expect_err("a mutated profile must not parse");
            let LockedCapabilityArgvParseError::Mismatch { position, .. } = err;
            // For example, after inserting a second ALL, the first ALL still
            // matches. The second one displaces --cap-add.
            let latest = match &mutation {
                Mutation::Remove(i) | Mutation::Swap(i, _) | Mutation::Replace(i, _) => *i,
                Mutation::Duplicate(i) | Mutation::Insert(i, _) => *i + 1,
            };
            prop_assert!(
                position <= latest,
                "mismatch reported at {position} but the edit was at or before {latest}: {:?}",
                mutation
            );
        }
    }

    /// Check that the property above exercises all five kinds of edit. In 2,000
    /// uniform draws the chance of seeing fewer than 200 examples of any kind is
    /// below 1e-11.
    #[test]
    fn the_mutation_generator_reaches_every_kind() {
        let mut runner = proptest::test_runner::TestRunner::new(ProptestConfig::with_cases(2000));
        let counts: [Cell<u32>; 5] = [const { Cell::new(0) }; 5];
        runner
            .run(&arb_mutation(), |mutation| {
                let slot = &counts[match mutation.kind() {
                    "remove" => 0,
                    "swap" => 1,
                    "duplicate" => 2,
                    "insert" => 3,
                    "replace" => 4,
                    other => panic!("unknown mutation kind {other}"),
                }];
                slot.set(slot.get() + 1);
                Ok(())
            })
            .unwrap();
        let counts = counts.map(|c| c.get());
        for (kind, count) in ["remove", "swap", "duplicate", "insert", "replace"]
            .iter()
            .zip(counts)
        {
            assert!(
                count >= 200,
                "mutation kind {kind} seen only {count} times: {counts:?}"
            );
        }
    }
}
