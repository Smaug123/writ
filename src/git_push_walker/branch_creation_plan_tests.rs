//! Test `plan_branch_creation_via_rev_list` with random commit graphs in a real
//! repository. Compare each plan with a simple calculation of which commits are
//! new.

use std::collections::{BTreeSet, HashMap, HashSet};

use proptest::prelude::*;

use super::test_support::*;
use super::*;

/// The indices of a commit's parents, its commit date, and which of the
/// [`TREES`] it contains.
type Commit = (Vec<usize>, u32, usize);

/// How many different sets of files the commits choose from. Keep this small,
/// so that new commits often go back to files that an older commit had.
const TREES: usize = 4;

/// A set of files, `top` and `dir/file`, with the IDs of all its objects.
struct Contents {
    root: GitObjectId,
    dir: GitObjectId,
    blobs: [GitObjectId; 2],
}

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
                (prop_oneof![6 => Just(line), 1 => any], 0u32..5000, 0..TREES)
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

/// Write an object to the repository. Pass the contents in a file, because the
/// helper that runs Git doesn't support stdin.
fn write_object(git: &Path, repo: &Path, kind: &str, bytes: &[u8]) -> GitObjectId {
    let file = repo.join("object");
    std::fs::write(&file, bytes).unwrap();
    let args = ["hash-object", "-w", "-t", kind, file.to_str().unwrap()];
    GitObjectId::new(git_stdout(git, repo, &args)).unwrap()
}

fn tree_entry(mode: &str, name: &str, id: &GitObjectId) -> Vec<u8> {
    let mut entry = format!("{mode} {name}\0").into_bytes();
    entry.extend(
        (0..40)
            .step_by(2)
            .map(|at| u8::from_str_radix(&id.as_str()[at..at + 2], 16).unwrap()),
    );
    entry
}

/// Create the [`TREES`]. There are two versions of `top` and two of `dir/file`,
/// and we use every combination. This means that different commits can share a
/// file, a directory or both.
fn write_trees(git: &Path, repo: &Path) -> Vec<Contents> {
    let tops = [b"t0", b"t1"].map(|bytes| write_object(git, repo, "blob", bytes));
    let files = [b"f0", b"f1"].map(|bytes| write_object(git, repo, "blob", bytes));
    let dirs = files
        .each_ref()
        .map(|file| write_object(git, repo, "tree", &tree_entry("100644", "file", file)));
    (0..TREES)
        .map(|i| {
            let (top, file, dir) = (&tops[i % 2], &files[i / 2], &dirs[i / 2]);
            let root = [
                tree_entry("40000", "dir", dir),
                tree_entry("100644", "top", top),
            ];
            Contents {
                root: write_object(git, repo, "tree", &root.concat()),
                dir: dir.clone(),
                blobs: [top.clone(), file.clone()],
            }
        })
        .collect()
}

/// Write `graph` into the repository.
fn materialise(git: &Path, repo: &Path, graph: &[Commit], trees: &[Contents]) -> Vec<GitObjectId> {
    let mut ids: Vec<GitObjectId> = Vec::new();
    for (i, (parents, date, tree)) in graph.iter().enumerate() {
        let mut commit = format!("tree {}\n", trees[*tree].root);
        for parent in parents {
            commit += &format!("parent {}\n", ids[*parent]);
        }
        let who = format!("Test <test@example.invalid> {} +0000", 1_700_000_000 + date);
        commit += &format!("author {who}\ncommitter {who}\n\nc{i}\n");
        ids.push(write_object(git, repo, "commit", commit.as_bytes()));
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

/// List what the operator would see if the default branch were at `default`.
fn list(
    git: &Path,
    repo: &Path,
    ids: &[GitObjectId],
    tip: usize,
    default: Option<usize>,
) -> Vec<GitObjectId> {
    let default = default.map(|i| ids[i].clone());
    tokio::runtime::Runtime::new()
        .unwrap()
        .block_on(list_new_commits_via_rev_list(
            &ids[tip],
            default.as_slice(),
            repo,
            git,
            TEST_GIT_TIMEOUT,
            REV_LIST_STDOUT_BYTE_CAP,
        ))
        .unwrap()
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
        .map(|(i, date)| (i.checked_sub(1).into_iter().collect(), date, 0))
        .collect();
    let ids = materialise(&git, &repo, &graph, &write_trees(&git, &repo));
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
        let trees = write_trees(&git, &repo);
        let ids = materialise(&git, &repo, &graph, &trees);
        let index: HashMap<&GitObjectId, usize> =
            ids.iter().enumerate().map(|(i, id)| (id, i)).collect();

        let published = reachable(&graph, heads.iter().copied());
        let wanted = reachable(&graph, [tip]);
        let new: BTreeSet<usize> = wanted.difference(&published).copied().collect();

        let plan = plan(&git, &repo, &ids, tip, &heads);

        // Whichever branch is the default, the operator sees everything that
        // isn't on it. That includes every commit that we would upload.
        for default in heads.iter().map(Some).chain([None]) {
            let shown = list(&git, &repo, &ids, tip, default.copied());
            let shown: BTreeSet<usize> = shown.iter().map(|id| index[id]).collect();
            let on_default = reachable(&graph, default.copied());
            prop_assert_eq!(&shown, &wanted.difference(&on_default).copied().collect());
            prop_assert!(new.is_subset(&shown));
        }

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

            // Check the files. If we aren't going to upload something, GitHub
            // must have it. The reverse isn't always true, because Git can list
            // a file as new if it was last used in an older commit. It should
            // never do that for files in the boundary commits, though.
            let held = |commits: &BTreeSet<usize>| -> HashSet<&GitObjectId> {
                commits
                    .iter()
                    .map(|i| &trees[graph[*i].2])
                    .flat_map(|t| [&t.root, &t.dir, &t.blobs[0], &t.blobs[1]])
                    .collect()
            };
            let boundary: BTreeSet<usize> = new
                .iter()
                .flat_map(|i| graph[*i].0.iter().copied())
                .filter(|parent| !new.contains(parent))
                .collect();
            let (on_github, on_boundary) = (held(&published), held(&boundary));
            for i in &new {
                let t = &trees[graph[*i].2];
                for (id, skipped) in [
                    (&t.root, seed.tree(&t.root).is_some()),
                    (&t.dir, seed.tree(&t.dir).is_some()),
                    (&t.blobs[0], seed.blob(&t.blobs[0]).is_some()),
                    (&t.blobs[1], seed.blob(&t.blobs[1]).is_some()),
                ] {
                    prop_assert!(!skipped || on_github.contains(id), "{id} is owed");
                    prop_assert!(skipped || !on_boundary.contains(id), "{id} is on GitHub");
                }
            }
        }
    }
}
