//! Decide when a notes repository needs repacking and whether it helped.
//!
//! Note writes tend to create loose objects. Fetching notes from another
//! repository tends to add whole packs. Either count can trigger compaction. For
//! example, with [`CompactionThreshold::GIT_DEFAULT`], a repository with 51
//! eligible packs needs repacking even if it has no loose objects.
//!
//! [`super::NotesRepo::compact_if_needed`] collects the counts, runs Git and
//! handles retries. The rules here work on those counts and file names alone.

/// The number of unpacked objects in a repository.
#[derive(Copy, Clone, Debug, Eq, PartialEq, PartialOrd, Ord)]
pub struct LooseObjectCount(u64);

impl LooseObjectCount {
    /// Wrap a raw count.
    pub const fn new(count: u64) -> Self {
        Self(count)
    }

    /// The raw count, for formatting into an operator log line.
    pub const fn get(self) -> u64 {
        self.0
    }
}

impl std::fmt::Display for LooseObjectCount {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// The number of local packs eligible for consolidation. See
/// [`count_packs_towards_the_limit`].
#[derive(Copy, Clone, Debug, Eq, PartialEq, PartialOrd, Ord)]
pub struct PackCount(u64);

impl PackCount {
    /// Wrap a raw count.
    pub const fn new(count: u64) -> Self {
        Self(count)
    }

    /// The raw count, for formatting into an operator log line.
    pub const fn get(self) -> u64 {
        self.0
    }
}

impl std::fmt::Display for PackCount {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// The two measurements used to decide whether to repack a repository.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct ObjectCounts {
    /// Loose objects reported by `git count-objects -v`.
    pub loose_objects: LooseObjectCount,
    /// Indexed local packs without a matching `.keep` file.
    pub packs: PackCount,
}

impl std::fmt::Display for ObjectCounts {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} loose, {} packs", self.loose_objects, self.packs)
    }
}

/// Repack when either count reaches its threshold. A threshold of zero always
/// triggers compaction.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct CompactionThreshold {
    loose_objects: LooseObjectCount,
    packs: PackCount,
}

impl CompactionThreshold {
    /// The first counts above Git’s default limits. Git triggers above 6,700
    /// loose objects or 50 eligible packs, so Writ triggers at 6,701 or 51
    /// respectively.
    pub const GIT_DEFAULT: Self = Self {
        loose_objects: LooseObjectCount::new(6701),
        packs: PackCount::new(51),
    };

    /// Choose the first count that should trigger compaction for each kind of
    /// object.
    pub const fn new(loose_objects: LooseObjectCount, packs: PackCount) -> Self {
        Self {
            loose_objects,
            packs,
        }
    }
}

/// Which counts reached their thresholds. A repack makes progress only if it
/// reduces each triggering count that was positive.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum CompactionTrigger {
    LooseObjects,
    Packs,
    Both,
}

impl std::fmt::Display for CompactionTrigger {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::LooseObjects => "loose objects",
            Self::Packs => "packs",
            Self::Both => "loose objects and packs",
        })
    }
}

/// Whether the measured counts warrant a repack.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub(crate) enum CompactionDecision {
    /// Under both thresholds. Leave the repo alone.
    Skip { counts: ObjectCounts },
    /// At or above at least one threshold. Repack.
    Compact {
        counts: ObjectCounts,
        trigger: CompactionTrigger,
    },
}

/// Check both counts against their inclusive thresholds. The caller checks the
/// retry delay before taking the measurements.
pub(crate) const fn decide(
    counts: ObjectCounts,
    threshold: CompactionThreshold,
) -> CompactionDecision {
    let loose_over = counts.loose_objects.get() >= threshold.loose_objects.get();
    let packs_over = counts.packs.get() >= threshold.packs.get();
    match (loose_over, packs_over) {
        (false, false) => CompactionDecision::Skip { counts },
        (true, false) => CompactionDecision::Compact {
            counts,
            trigger: CompactionTrigger::LooseObjects,
        },
        (false, true) => CompactionDecision::Compact {
            counts,
            trigger: CompactionTrigger::Packs,
        },
        (true, true) => CompactionDecision::Compact {
            counts,
            trigger: CompactionTrigger::Both,
        },
    }
}

/// Did every positive count that triggered compaction decrease? A successful Git
/// exit can still leave the repository unchanged. For example, a repository with
/// only packs must lose packs to count as progress.
pub(crate) const fn made_progress(
    before: ObjectCounts,
    after: ObjectCounts,
    threshold: CompactionThreshold,
) -> bool {
    let loose_ok = before.loose_objects.get() == 0
        || before.loose_objects.get() < threshold.loose_objects.get()
        || after.loose_objects.get() < before.loose_objects.get();
    let packs_ok = before.packs.get() == 0
        || before.packs.get() < threshold.packs.get()
        || after.packs.get() < before.packs.get();
    loose_ok && packs_ok
}

/// Read the loose-object count from `git count-objects -v`. Require exactly one
/// numeric `count:` line and ignore other fields. To count eligible packs, use
/// [`count_packs_towards_the_limit`].
pub fn parse_count_objects_verbose(
    stdout: &str,
) -> Result<LooseObjectCount, CountObjectsParseError> {
    let mut found: Option<LooseObjectCount> = None;
    for line in stdout.lines() {
        let Some((key, value)) = line.split_once(':') else {
            continue;
        };
        if key.trim() != "count" {
            continue;
        }
        // Structural error first: two `count:` lines mean the output is not the
        // shape we think it is, which is worth saying even if the second value
        // also happens to be unparseable.
        if found.is_some() {
            return Err(CountObjectsParseError::DuplicateCount);
        }
        let raw = value.trim();
        let parsed = raw
            .parse::<u64>()
            .map_err(|_| CountObjectsParseError::UnparseableCount {
                raw: raw.to_string(),
            })?;
        found = Some(LooseObjectCount::new(parsed));
    }
    found.ok_or(CountObjectsParseError::MissingCount)
}

/// Why `git count-objects -v` output could not be read.
#[derive(Debug, thiserror::Error, Eq, PartialEq)]
pub enum CountObjectsParseError {
    #[error("git count-objects -v output has no `count:` line")]
    MissingCount,
    #[error("git count-objects -v output has more than one `count:` line")]
    DuplicateCount,
    #[error("git count-objects -v reported a non-numeric loose-object count {raw:?}")]
    UnparseableCount { raw: String },
}

/// Count the local packs Git can consolidate. Pass the file names in
/// `objects/pack`. For example, `a.pack` counts if `a.idx` exists and `a.keep` is
/// absent.
///
/// An interrupted repack can leave a `.pack` without an index. A `.keep` file
/// tells Git to leave a pack alone. Counting either would let unusable packs
/// trigger repeated compaction.
pub fn count_packs_towards_the_limit<'a>(names: impl IntoIterator<Item = &'a str>) -> PackCount {
    use std::collections::BTreeSet;
    let (mut packs, mut indexes, mut kept): (BTreeSet<&str>, BTreeSet<&str>, BTreeSet<&str>) =
        Default::default();
    for name in names {
        if let Some(stem) = name.strip_suffix(".pack") {
            packs.insert(stem);
        } else if let Some(stem) = name.strip_suffix(".idx") {
            indexes.insert(stem);
        } else if let Some(stem) = name.strip_suffix(".keep") {
            kept.insert(stem);
        }
    }
    PackCount::new(
        packs
            .iter()
            .filter(|stem| indexes.contains(*stem) && !kept.contains(*stem))
            .count() as u64,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    /// The shape git 2.54 actually emits, used as the base for tests that vary
    /// one thing about it. Verified against real `git count-objects -v` output
    /// for a fresh bare repo, a repo with only loose objects, and a packed one.
    fn real_output(count: u64, packs: u64) -> String {
        format!(
            "count: {count}\nsize: 12\nin-pack: 2\npacks: {packs}\nsize-pack: 1\nprune-packable: 0\ngarbage: 0\nsize-garbage: 0\n"
        )
    }

    fn counts(loose_objects: u64, packs: u64) -> ObjectCounts {
        ObjectCounts {
            loose_objects: LooseObjectCount::new(loose_objects),
            packs: PackCount::new(packs),
        }
    }

    fn threshold(loose_objects: u64, packs: u64) -> CompactionThreshold {
        CompactionThreshold::new(LooseObjectCount::new(loose_objects), PackCount::new(packs))
    }

    #[test]
    fn parses_the_output_git_actually_emits() {
        assert_eq!(
            parse_count_objects_verbose(&real_output(3, 1)).unwrap(),
            LooseObjectCount::new(3),
        );
    }

    #[test]
    fn tolerates_an_alternate_line_whose_value_is_not_a_number() {
        // `count-objects -v` prints one `alternate:` line per configured
        // alternate object store. A parser that required numeric values would
        // reject every repo that has one.
        let out = format!("{}alternate: /srv/shared/objects\n", real_output(7, 2));
        assert_eq!(
            parse_count_objects_verbose(&out).unwrap(),
            LooseObjectCount::new(7),
        );
    }

    #[test]
    fn tolerates_unknown_keys_blank_lines_and_reordering() {
        let out = "\nsize-garbage: 0\nfuture-key: whatever\n\ncount: 42\npacks: 9\n";
        assert_eq!(
            parse_count_objects_verbose(out).unwrap(),
            LooseObjectCount::new(42),
        );
    }

    #[test]
    fn is_not_confused_by_keys_that_merely_contain_count() {
        // `prune-packable` and `size-pack` are real keys; a substring match on
        // "count" would be fine today, but a future `loose-count:` would not be.
        let out = "loose-count: 999\nrecount: 888\ncount: 5\n";
        assert_eq!(
            parse_count_objects_verbose(out).unwrap(),
            LooseObjectCount::new(5),
        );
    }

    #[test]
    fn rejects_output_with_no_count_line() {
        assert_eq!(
            parse_count_objects_verbose("size: 12\npacks: 1\n").unwrap_err(),
            CountObjectsParseError::MissingCount,
        );
    }

    #[test]
    fn rejects_a_non_numeric_count() {
        assert_eq!(
            parse_count_objects_verbose("count: banana\n").unwrap_err(),
            CountObjectsParseError::UnparseableCount {
                raw: "banana".to_string(),
            },
        );
    }

    #[test]
    fn rejects_a_negative_count() {
        // Not a thing git emits, but `-1` parsed as a `u64` failure rather than
        // wrapping to `u64::MAX` is the difference between "refuse" and
        // "compact immediately, forever".
        assert_eq!(
            parse_count_objects_verbose("count: -1\n").unwrap_err(),
            CountObjectsParseError::UnparseableCount {
                raw: "-1".to_string(),
            },
        );
    }

    #[test]
    fn rejects_duplicated_count_lines() {
        assert_eq!(
            parse_count_objects_verbose("count: 1\ncount: 2\n").unwrap_err(),
            CountObjectsParseError::DuplicateCount,
        );
    }

    /// **A kept pack does not count towards the limit**, which is the one case
    /// git's own policy singles out.
    ///
    /// Counting it would mean a repo holding enough kept packs compacts on every
    /// request for ever: `gc` cannot consolidate what it may not touch, so the
    /// count never falls and the retry gate reopens an hour later to try again.
    #[test]
    fn kept_packs_do_not_count_towards_the_limit() {
        let names = [
            "pack-aaa.pack",
            "pack-aaa.idx",
            "pack-bbb.pack",
            "pack-bbb.idx",
            "pack-bbb.keep",
            "pack-ccc.pack",
            "pack-ccc.idx",
            "pack-ccc.rev",
            // A stray keep with no pack beside it counts nothing either way.
            "pack-ddd.keep",
        ];
        assert_eq!(
            count_packs_towards_the_limit(names),
            PackCount::new(2),
            "only pack-aaa and pack-ccc are indexed and unkept",
        );
    }

    /// Git 2.54 reports an unindexed `.pack` as garbage. It must not count
    /// towards the threshold.
    #[test]
    fn an_unindexed_pack_does_not_count() {
        assert_eq!(
            count_packs_towards_the_limit(["pack-aaa.pack"]),
            PackCount::new(0),
            "a pack with no index is garbage to git",
        );
        // ...and one interrupted repack does not hide a real pack.
        assert_eq!(
            count_packs_towards_the_limit(["pack-aaa.pack", "pack-aaa.idx", "pack-half.pack"]),
            PackCount::new(1),
        );
        // A killed repack usually leaves both halves, and git counts that pair.
        // Matching git is the point, not being cleverer than it.
        assert_eq!(
            count_packs_towards_the_limit([".tmp-9-pack-abc.pack", ".tmp-9-pack-abc.idx"]),
            PackCount::new(1),
        );
    }

    #[test]
    fn an_empty_pack_directory_has_no_packs() {
        assert_eq!(count_packs_towards_the_limit([]), PackCount::new(0));
        // `.idx`/`.rev`/`.mtimes` siblings and the `pack` subdirectory's own
        // odds and ends are not packs.
        assert_eq!(
            count_packs_towards_the_limit(["pack-aaa.idx", "pack-aaa.rev", "tmp_pack_x"]),
            PackCount::new(0),
        );
    }

    /// Git triggers above the configured limit, while our threshold names the
    /// first count that triggers. Check both boundaries explicitly.
    #[test]
    fn the_defaults_fire_where_git_fires() {
        assert_eq!(CompactionThreshold::GIT_DEFAULT, threshold(6701, 51));

        // Stated behaviourally as well as numerically, since that is the claim.
        for (at_gits_limit, one_past) in [
            (counts(6700, 0), counts(6701, 0)),
            (counts(0, 50), counts(0, 51)),
        ] {
            assert!(
                matches!(
                    decide(at_gits_limit, CompactionThreshold::GIT_DEFAULT),
                    CompactionDecision::Skip { .. },
                ),
                "git does not compact *at* its limit, only past it: {at_gits_limit:?}",
            );
            assert!(
                matches!(
                    decide(one_past, CompactionThreshold::GIT_DEFAULT),
                    CompactionDecision::Compact { .. },
                ),
                "one past git's limit must compact: {one_past:?}",
            );
        }
    }

    proptest! {
        /// Round trip: any count git could report is recovered exactly.
        #[test]
        fn any_count_round_trips_through_the_real_output_shape(loose: u64, packs: u64) {
            prop_assert_eq!(
                parse_count_objects_verbose(&real_output(loose, packs)).unwrap(),
                LooseObjectCount::new(loose),
            );
        }

        /// Generate pack, index and keep names independently and compare the
        /// result with the set of indexed packs that have no keep file.
        #[test]
        fn a_pack_counts_iff_it_is_indexed_and_not_kept(
            packs in prop::collection::hash_set("[a-c]{1,2}", 0..6),
            indexes in prop::collection::hash_set("[a-c]{1,2}", 0..6),
            kept in prop::collection::hash_set("[a-c]{1,2}", 0..6),
        ) {
            let mut names: Vec<String> = packs.iter().map(|s| format!("pack-{s}.pack")).collect();
            names.extend(indexes.iter().map(|s| format!("pack-{s}.idx")));
            names.extend(kept.iter().map(|s| format!("pack-{s}.keep")));
            // Siblings that are none of the three, to make sure they are ignored.
            names.extend(packs.iter().map(|s| format!("pack-{s}.rev")));

            let expected = packs
                .iter()
                .filter(|s| indexes.contains(*s) && !kept.contains(*s))
                .count() as u64;
            prop_assert_eq!(
                count_packs_towards_the_limit(names.iter().map(String::as_str)),
                PackCount::new(expected),
            );
        }

        /// The whole of the policy, stated independently of how `decide` is
        /// written: compact exactly when *either* axis reaches its threshold.
        ///
        /// Over the *whole* domain. This does not on its own pin the boundary —
        /// see the two properties below for why.
        #[test]
        fn decide_compacts_exactly_when_either_axis_reaches_its_threshold(
            loose: u64,
            packs: u64,
            loose_threshold: u64,
            pack_threshold: u64,
        ) {
            let decision = decide(
                counts(loose, packs),
                threshold(loose_threshold, pack_threshold),
            );
            let compacted = matches!(decision, CompactionDecision::Compact { .. });
            prop_assert_eq!(compacted, loose >= loose_threshold || packs >= pack_threshold);
        }

        /// Try small counts as well so the test frequently lands exactly on each
        /// threshold.
        #[test]
        fn decide_agrees_with_the_policy_on_a_domain_dense_enough_to_hit_equality(
            loose in 0u64..8,
            packs in 0u64..8,
            loose_threshold in 1u64..8,
            pack_threshold in 1u64..8,
        ) {
            let decision = decide(
                counts(loose, packs),
                threshold(loose_threshold, pack_threshold),
            );
            let compacted = matches!(decision, CompactionDecision::Compact { .. });
            prop_assert_eq!(compacted, loose >= loose_threshold || packs >= pack_threshold);
        }

        /// A repository that grows by fetching packs may need compaction even
        /// when it has no loose objects.
        #[test]
        fn either_axis_alone_triggers_a_compaction(over in 1u64..64, under in 0u64..64) {
            let by_packs = decide(counts(0, over), threshold(u64::MAX, over));
            prop_assert!(
                matches!(
                    by_packs,
                    CompactionDecision::Compact { trigger: CompactionTrigger::Packs, .. },
                ),
                "packs alone must trigger: {by_packs:?}",
            );

            let by_loose = decide(counts(over, 0), threshold(over, u64::MAX));
            prop_assert!(
                matches!(
                    by_loose,
                    CompactionDecision::Compact { trigger: CompactionTrigger::LooseObjects, .. },
                ),
                "loose objects alone must trigger: {by_loose:?}",
            );

            // ...and neither axis fires for the other's sake.
            let neither = decide(counts(under, under), threshold(u64::MAX, u64::MAX));
            prop_assert!(matches!(neither, CompactionDecision::Skip { .. }), "{neither:?}");
        }

        /// The trigger names exactly the axes that were over, which is what an
        /// operator log line claims and what `made_progress` is judged against.
        #[test]
        fn the_trigger_names_exactly_the_axes_that_were_over(
            loose in 0u64..8,
            packs in 0u64..8,
            loose_threshold in 1u64..8,
            pack_threshold in 1u64..8,
        ) {
            let decision = decide(
                counts(loose, packs),
                threshold(loose_threshold, pack_threshold),
            );
            let expected = match (loose >= loose_threshold, packs >= pack_threshold) {
                (false, false) => None,
                (true, false) => Some(CompactionTrigger::LooseObjects),
                (false, true) => Some(CompactionTrigger::Packs),
                (true, true) => Some(CompactionTrigger::Both),
            };
            let actual = match decision {
                CompactionDecision::Skip { .. } => None,
                CompactionDecision::Compact { trigger, .. } => Some(trigger),
            };
            prop_assert_eq!(actual, expected);
        }

        /// The boundary, pinned directly for every threshold on each axis: at
        /// the threshold compact, one below skip. This is the sharpest form of
        /// the "at-or-above, not strictly-above" claim in `decide`'s docstring,
        /// and the assertion that kills a `>` regression outright.
        #[test]
        fn decide_compacts_at_each_threshold_and_skips_one_below(t in 1u64..u64::MAX) {
            // The other axis is held unreachable so it cannot mask the result.
            for (at, below, threshold) in [
                (counts(t, 0), counts(t - 1, 0), threshold(t, u64::MAX)),
                (counts(0, t), counts(0, t - 1), threshold(u64::MAX, t)),
            ] {
                prop_assert!(
                    matches!(decide(at, threshold), CompactionDecision::Compact { .. }),
                    "a count equal to the threshold must compact: {at:?}",
                );
                prop_assert!(
                    matches!(decide(below, threshold), CompactionDecision::Skip { .. }),
                    "one below the threshold must skip: {below:?}",
                );
            }
        }

        /// Whichever branch fires carries the measurement through unchanged, so
        /// the shell can log what it saw without measuring a second time.
        #[test]
        fn decide_carries_the_observed_counts_into_either_branch(
            loose: u64,
            packs: u64,
            loose_threshold: u64,
            pack_threshold: u64,
        ) {
            let observed = counts(loose, packs);
            let decision = decide(observed, threshold(loose_threshold, pack_threshold));
            let carried = match decision {
                CompactionDecision::Skip { counts } | CompactionDecision::Compact { counts, .. } => counts,
            };
            prop_assert_eq!(carried, observed);
        }

        /// A threshold of zero always compacts. This is what the behavioural
        /// tests rely on to provoke a real `git gc` from a handful of notes.
        ///
        /// `Just(0)` is in the strategy on purpose: a bare `any::<u64>()` never
        /// generates the empty repo, which is the one case where "always" is
        /// doing any work.
        #[test]
        fn a_zero_threshold_always_compacts(
            loose in prop_oneof![Just(0u64), 1u64..1_000, any::<u64>()],
            packs in prop_oneof![Just(0u64), 1u64..1_000, any::<u64>()],
        ) {
            let decision = decide(counts(loose, packs), threshold(0, 0));
            prop_assert!(
                matches!(decision, CompactionDecision::Compact { .. }),
                "a zero threshold must always compact",
            );
        }

        /// Progress is a strict decrease **on every axis that was over its
        /// threshold**, and only on those.
        ///
        /// Stated over a dense domain so `after == before` — the case the whole
        /// check exists for — actually occurs.
        #[test]
        fn progress_is_a_strict_decrease_on_every_axis_that_triggered(
            loose_before in 1u64..8,
            loose_after in 0u64..8,
            packs_before in 1u64..8,
            packs_after in 0u64..8,
            loose_threshold in 1u64..8,
            pack_threshold in 1u64..8,
        ) {
            let t = threshold(loose_threshold, pack_threshold);
            let progressed = made_progress(
                counts(loose_before, packs_before),
                counts(loose_after, packs_after),
                t,
            );
            let loose_ok = loose_before < loose_threshold || loose_after < loose_before;
            let packs_ok = packs_before < pack_threshold || packs_after < packs_before;
            prop_assert_eq!(progressed, loose_ok && packs_ok);
        }

        /// Repacking a repository with only packs must reduce the pack count to
        /// count as progress.
        #[test]
        fn a_pack_triggered_gc_that_consolidates_nothing_is_not_progress(packs in 1u64..64) {
            let t = threshold(u64::MAX, packs);
            prop_assert!(
                !made_progress(counts(0, packs), counts(0, packs), t),
                "an unmoved pack count with no loose objects must read as ineffective",
            );
            // ...and one that does consolidate is progress, so the check is not
            // simply always-false.
            prop_assert!(made_progress(counts(0, packs), counts(0, packs - 1), t));
        }

        /// An axis already at zero never counts as having failed to progress,
        /// whatever the call reports afterwards. There was no progress available
        /// to make on it, so its absence is not evidence of an ineffective `gc`.
        /// Reachable only through a zero threshold, which is a test's way of
        /// saying "always compact".
        #[test]
        fn an_empty_axis_always_counts_as_progress(loose_after: u64, packs_after: u64) {
            prop_assert!(
                made_progress(counts(0, 0), counts(loose_after, packs_after), threshold(0, 0)),
                "a repo with nothing to pack cannot have stalled",
            );
        }
    }
}
