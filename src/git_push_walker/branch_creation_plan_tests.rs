//! Test `plan_branch_creation_via_rev_list` with random commit graphs in a real
//! repository. Compare each plan with a simple calculation of which commits are
//! new.

use std::collections::{BTreeSet, HashMap};

use proptest::prelude::*;

use super::test_support::*;
use super::*;

/// The indices of a commit's parents, and its commit date.
type Commit = (Vec<usize>, u32);

/// A random commit graph. The parents of commit `i` all have smaller indices. A
/// commit without parents starts an unrelated history.
///
/// Most commits form a single line, because Git only gets confused by dates
/// when there are several commits in a row. The dates are random, as if someone
/// had rebased or had a wrong clock.
fn arb_graph() -> impl Strategy<Value = Vec<Commit>> {
    (2usize..=14).prop_flat_map(|n| {
        (0..n)
            .map(|i| {
                let line = i.checked_sub(1).into_iter().collect::<Vec<_>>();
                let any = prop::sample::subsequence((0..i).collect::<Vec<_>>(), 0..=i.min(3));
                (prop_oneof![6 => Just(line), 1 => any], 0u32..5000)
            })
            .collect::<Vec<_>>()
    })
}

/// Everything that `starts` can reach, including `starts` themselves.
fn reachable(graph: &[Commit], starts: impl IntoIterator<Item = usize>) -> BTreeSet<usize> {
    let mut stack: Vec<usize> = starts.into_iter().collect();
    let mut seen = BTreeSet::new();
    while let Some(i) = stack.pop() {
        if seen.insert(i) {
            stack.extend(&graph[i].0);
        }
    }
    seen
}

/// Write `graph` into the repository, using commits without any files.
fn materialise(git: &Path, repo: &Path, graph: &[Commit]) -> Vec<GitObjectId> {
    let tree = git_stdout(git, repo, &["hash-object", "-w", "-t", "tree", "/dev/null"]);
    let file = repo.join("commit");
    let mut ids: Vec<GitObjectId> = Vec::new();
    for (i, (parents, date)) in graph.iter().enumerate() {
        let mut commit = format!("tree {tree}\n");
        for parent in parents {
            commit += &format!("parent {}\n", ids[*parent]);
        }
        let who = format!("Test <test@example.invalid> {} +0000", 1_700_000_000 + date);
        commit += &format!("author {who}\ncommitter {who}\n\nc{i}\n");
        std::fs::write(&file, commit).unwrap();
        let written = &["hash-object", "-w", "-t", "commit", file.to_str().unwrap()];
        ids.push(GitObjectId::new(git_stdout(git, repo, written)).unwrap());
    }
    ids
}

/// Plan a push when GitHub's branches are at `heads`. Create a ref for each
/// one, as the real staging repository does.
fn plan(
    git: &Path,
    repo: &Path,
    ids: &[GitObjectId],
    tip: usize,
    heads: &[usize],
) -> Result<BranchCreationPlan, FastForwardPlanError> {
    for head in heads {
        let name = format!("refs/writ/base/{}", ids[*head]);
        run_git(git, repo, &["update-ref", &name, ids[*head].as_str()]);
    }
    let heads: Vec<GitObjectId> = heads.iter().map(|i| ids[*i].clone()).collect();
    tokio::runtime::Runtime::new()
        .unwrap()
        .block_on(plan_branch_creation_via_rev_list(
            &ids[tip],
            &heads,
            repo,
            git,
            TEST_GIT_TIMEOUT,
            REV_LIST_STDOUT_BYTE_CAP,
        ))
}

/// A case that Codex found. Random graphs only hit something like it about once
/// in 25 tries. `c1` has a later date than all of its descendants. Without the
/// commit graph, Git stops searching before it discovers that `c8` can reach
/// `c1`, and reports `c1` as new.
#[test]
fn a_published_commit_dated_after_its_descendants_is_still_published() {
    let (_dir, repo, git) = init_test_repo();
    let graph: Vec<Commit> = [0, 10, 2, 3, 4, 5, 6, 7, 8]
        .into_iter()
        .enumerate()
        .map(|(i, date)| (i.checked_sub(1).into_iter().collect(), date))
        .collect();
    let ids = materialise(&git, &repo, &graph);
    assert_eq!(
        plan(&git, &repo, &ids, 1, &[0, 8]).unwrap(),
        BranchCreationPlan::AlreadyPublished {
            tip: ids[1].clone()
        },
    );
}

proptest! {
    // Use fewer cases than usual, because each one runs Git once per commit.
    #![proptest_config(ProptestConfig::with_cases(32))]

    #[test]
    fn plan_is_exactly_the_commits_no_published_head_reaches(
        (graph, tip, heads) in arb_graph().prop_flat_map(|graph| {
            let n = graph.len();
            let heads = prop::sample::subsequence((0..n).collect::<Vec<_>>(), 0..=n.min(4));
            (Just(graph), 0..n, heads)
        }),
    ) {
        let (_dir, repo, git) = init_test_repo();
        let ids = materialise(&git, &repo, &graph);
        let index: HashMap<&GitObjectId, usize> =
            ids.iter().enumerate().map(|(i, id)| (id, i)).collect();

        let published = reachable(&graph, heads.iter().copied());
        let wanted = reachable(&graph, [tip]);
        let new: BTreeSet<usize> = wanted.difference(&published).copied().collect();

        let plan = plan(&git, &repo, &ids, tip, &heads);

        if new.is_empty() {
            prop_assert_eq!(
                plan.unwrap(),
                BranchCreationPlan::AlreadyPublished { tip: ids[tip].clone() }
            );
        } else if wanted.is_disjoint(&published) {
            prop_assert!(
                matches!(plan, Err(FastForwardPlanError::UnrelatedHistory { .. })),
                "unrelated history must be refused, got {:?}", plan,
            );
        } else {
            let BranchCreationPlan::Replay { commits, seed } = plan.unwrap() else {
                panic!("{new:?} are new, so the plan must replay them");
            };
            let order: Vec<usize> = commits.iter().map(|id| index[id]).collect();
            prop_assert_eq!(order.iter().copied().collect::<BTreeSet<_>>(), new.clone());
            prop_assert_eq!(order.len(), new.len(), "no commit is replayed twice");
            // The walker uses the last commit as the new branch tip.
            prop_assert_eq!(order.last(), Some(&tip));
            // Each parent must be earlier in the list or already on GitHub.
            for (position, i) in order.iter().enumerate() {
                for parent in &graph[*i].0 {
                    if new.contains(parent) {
                        prop_assert!(order[..position].contains(parent));
                        prop_assert_eq!(seed.commit(&ids[*parent]), None);
                    } else {
                        prop_assert!(published.contains(parent));
                        prop_assert_eq!(seed.commit(&ids[*parent]), Some(&ids[*parent]));
                    }
                }
            }
        }
    }
}
