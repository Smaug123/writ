//! Test how the broker prepares a staged push and checks that the remote branch
//! still matches what the operator reviewed.

use std::path::{Path, PathBuf};
use std::process::Command;
use std::str::FromStr;
use std::time::Duration;

use serde_json::json;
use time::macros::datetime;
use wiremock::matchers::{body_partial_json, method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

use super::*;
use crate::git_push_promote::UpdateRefError;
use crate::git_push_walker::{GitObjectSourceError, ReplayError};
use crate::github_git_db::{CommitIdentity, GitDataError};
use crate::signing::WritSigningKey;
use crate::test_support::{
    find_in_path, git_stdout, init_test_repo, required_tool, rev_parse, run_git, sample_object_id,
};
use crate::vm_git::GitBranchName;
use crate::vm_git_bundle::{GitCloneBaseUrl, GitCredentialBoundary, GitSecretEnvVar};
use writ_core::git_env::apply_clean_git_config;

// ---------- shared fixtures ----------

fn sample_repo() -> GitCloneRepo {
    GitCloneRepo::new(RepoRef::from_str("owner/name").unwrap()).unwrap()
}

fn sample_token() -> GitSecretValue {
    GitSecretValue::new("ghs_test_token_value").unwrap()
}

/// A bundle for tests that fail before reading it.
fn sample_bundle() -> StagedBundle<'static> {
    use std::sync::LazyLock;
    static BRANCH: LazyLock<GitBranchName> = LazyLock::new(|| GitBranchName::new("main").unwrap());
    static TIP: LazyLock<GitObjectId> = LazyLock::new(|| sample_object_id('b'));
    StagedBundle {
        branch: &BRANCH,
        tip: &TIP,
        bytes: b"not a bundle",
    }
}

/// The client the approve orchestrator is handed, pointed at a test
/// server. Each call builds its own transport, which production must not
/// do (see [`GitDataHttp`]) but a test may: one approve per test.
fn sample_client(api_base: impl Into<String>) -> GitDataClient {
    GitDataClient::new(
        &GitDataHttp::production(),
        api_base,
        sample_token().as_str(),
    )
}

use crate::test_support::ED25519_SIGNING_PEM as PRIVATE_PEM;

fn sample_publish_as() -> PublishAs<'static> {
    use std::sync::LazyLock;
    static KEY: LazyLock<WritSigningKey> =
        LazyLock::new(|| WritSigningKey::from_openssh_pem(PRIVATE_PEM).unwrap());
    static COMMITTER: LazyLock<CommitIdentity> = LazyLock::new(sample_identity);
    PublishAs {
        committer: &COMMITTER,
        signing_key: &KEY,
    }
}

fn sample_runtime(work_root: PathBuf) -> PromoteRuntimeConfig {
    PromoteRuntimeConfig::new(
        PathBuf::from("/usr/bin/git"),
        GitCloneBaseUrl::github(),
        GitCredentialBoundary::new(
            PathBuf::from("/usr/local/bin/fake-askpass"),
            GitSecretEnvVar::new("WRIT_GIT_TOKEN").unwrap(),
        )
        .unwrap(),
        work_root,
        Duration::from_secs(30),
    )
    .unwrap()
}

// ---------- pure invocation-shape tests ----------

#[test]
fn init_bare_invocation_pins_argv_and_clean_env() {
    let runtime = sample_runtime(PathBuf::from("/tmp/promote"));
    let staging = PathBuf::from("/tmp/promote/approve/abc");
    let inv = build_init_bare_invocation(&runtime, &staging);
    assert_eq!(inv.program(), Path::new("/usr/bin/git"));
    assert_eq!(
        inv.display_args_lossy(),
        vec![
            "-C".to_string(),
            staging.display().to_string(),
            "init".to_string(),
            "--bare".to_string(),
            "--quiet".to_string(),
        ],
    );
    assert!(inv.required_secret_env().is_empty());
    let names: Vec<&str> = inv.env().iter().map(|e| e.name()).collect();
    assert!(names.contains(&"GIT_CONFIG_NOSYSTEM"));
    assert!(names.contains(&"HOME"));
    assert!(!names.contains(&"GIT_ASKPASS"));
}

#[test]
fn fetch_prereq_invocation_pins_credential_wiring() {
    let runtime = sample_runtime(PathBuf::from("/tmp/promote"));
    let staging = PathBuf::from("/tmp/promote/approve/abc");
    let repo = sample_repo();
    let head = sample_object_id('a');
    let inv = build_fetch_prereq_invocation(&runtime, &staging, &repo, std::slice::from_ref(&head));
    assert_eq!(inv.program(), Path::new("/usr/bin/git"));
    assert_eq!(
        inv.display_args_lossy(),
        vec![
            "-C".to_string(),
            staging.display().to_string(),
            "-c".to_string(),
            "credential.helper=".to_string(),
            "-c".to_string(),
            "credential.useHttpPath=true".to_string(),
            "fetch".to_string(),
            "--no-tags".to_string(),
            "--quiet".to_string(),
            "--".to_string(),
            "https://github.com/owner/name.git".to_string(),
            format!("{head}:refs/writ/base/{head}"),
        ],
    );
    assert_eq!(inv.required_secret_env(), &["WRIT_GIT_TOKEN".to_string()]);
    let env: std::collections::BTreeMap<&str, &str> =
        inv.env().iter().map(|e| (e.name(), e.value())).collect();
    assert_eq!(env.get("GIT_TERMINAL_PROMPT"), Some(&"0"));
    assert_eq!(env.get("GIT_ASKPASS"), Some(&"/usr/local/bin/fake-askpass"),);
    // Hardened env must still be present alongside the fetch-specific bits.
    assert_eq!(env.get("GIT_CONFIG_NOSYSTEM"), Some(&"1"));
    assert_eq!(env.get("GIT_CONFIG_GLOBAL"), Some(&"/dev/null"));
    assert_eq!(env.get("HOME"), Some(&"/dev/null"));
}

#[test]
fn unbundle_invocation_pins_argv_and_takes_no_secret() {
    let runtime = sample_runtime(PathBuf::from("/tmp/promote"));
    let staging = PathBuf::from("/tmp/promote/approve/abc");
    let bundle = staging.join("staged.bundle");
    let branch = GitBranchName::new("agent/topic").unwrap();
    let inv = build_unbundle_invocation(&runtime, &staging, &bundle, &branch);
    assert_eq!(
        inv.display_args_lossy(),
        vec![
            "-C".to_string(),
            staging.display().to_string(),
            "bundle".to_string(),
            "unbundle".to_string(),
            bundle.display().to_string(),
            "refs/heads/agent/topic".to_string(),
        ],
    );
    // `--quiet` must not appear: `git bundle unbundle` rejects it as
    // an unknown flag and the subprocess would exit with usage
    // status, which would mask the real approve outcome.
    assert!(
        !inv.display_args_lossy().iter().any(|a| a == "--quiet"),
        "`git bundle unbundle` does not accept --quiet",
    );
    assert!(inv.required_secret_env().is_empty());
}

#[test]
fn staging_dir_for_isolates_each_attempt_under_approve() {
    let runtime = sample_runtime(PathBuf::from("/tmp/promote"));
    let id_a = ApproveAttemptId::new();
    let id_b = ApproveAttemptId::new();
    let a = staging_dir_for(&runtime, id_a);
    let b = staging_dir_for(&runtime, id_b);
    assert_ne!(a, b);
    assert!(a.starts_with("/tmp/promote/approve/"));
    assert!(b.starts_with("/tmp/promote/approve/"));
}

// ---------- prepare_staging_repo guard test (does not run git) ----------

#[tokio::test]
async fn prepare_refuses_pre_existing_staging_dir() {
    let work = tempfile::tempdir().unwrap();
    let runtime = sample_runtime(work.path().to_path_buf());
    let attempt_id = ApproveAttemptId::new();
    let staging = staging_dir_for(&runtime, attempt_id);
    // Plant a colliding dir.
    std::fs::create_dir_all(&staging).unwrap();

    let err = prepare_staging_repo(
        &runtime,
        attempt_id,
        ReplayBase::ExpectedHead(sample_object_id('a')),
        &sample_repo(),
        &sample_token(),
        &sample_bundle(),
    )
    .await
    .expect_err("must refuse pre-existing staging dir");

    assert!(matches!(
        err,
        PrepareStagingError::StagingDirExists(ref p) if p == &staging
    ));
}

// ---------- real-git integration: build_real_staging_repo helper ----------

/// Spin up a non-bare workspace, two empty commits (parent -> child),
/// then push both into a fresh bare repo to act as the staging repo
/// the orchestrator's planner reads from. Returns the staging dir
/// plus the two SHAs.
fn build_real_staging_repo() -> (tempfile::TempDir, PathBuf, GitObjectId, GitObjectId) {
    let git = required_tool("git");
    let tmp = tempfile::tempdir().unwrap();
    let work = tmp.path().join("work");
    let staging = tmp.path().join("staging.git");
    std::fs::create_dir(&work).unwrap();
    run_git(&git, &work, &["init", "--quiet", "--initial-branch=main"]);
    run_git(
        &git,
        &work,
        &["commit", "--allow-empty", "--quiet", "-m", "parent"],
    );
    let parent = rev_parse(&git, &work, "HEAD");
    run_git(
        &git,
        &work,
        &["commit", "--allow-empty", "--quiet", "-m", "child"],
    );
    let child = rev_parse(&git, &work, "HEAD");

    run_git(
        &git,
        tmp.path(),
        &["init", "--bare", "--quiet", "staging.git"],
    );
    run_git(
        &git,
        &staging,
        &[
            "fetch",
            "--no-tags",
            "--quiet",
            &work.display().to_string(),
            "refs/heads/main:refs/heads/main",
        ],
    );

    (tmp, staging, parent, child)
}

fn sample_identity() -> CommitIdentity {
    CommitIdentity::new(
        "Test",
        "test@example.invalid",
        datetime!(2024-01-15 10:30:45 UTC),
    )
    .expect("sample identity must be valid")
}

/// Drive both production halves back to back, standing in for the
/// `mark_attempt_uncertain` the broker does in between. Tests that
/// care about *which* half a failure comes from call the halves
/// directly instead.
#[allow(clippy::too_many_arguments)]
async fn prepare_and_commit(
    staging: &StagingRepo,
    runtime: &PromoteRuntimeConfig,
    api_base: &str,
    repo: &RepoRef,
    branch: &GitBranchName,
    bundle_tip: &GitObjectId,
) -> Result<Result<RunApproveOutcome, CommitError>, RunApproveError> {
    let attempt_id = ApproveAttemptId::new();
    let prepared = prepare_approve_with_staging_repo(
        staging,
        runtime,
        sample_client(api_base),
        repo,
        branch,
        bundle_tip,
        RequestId::new(),
        &Review::Skipped,
        sample_publish_as(),
        &[],
        attempt_id,
    )
    .await?;
    Ok(prepared
        .commit(&UncertainAttempt::for_test(attempt_id))
        .await)
}

/// A repository where the default branch is at `head` and there are no others.
fn published_at(head: GitObjectId) -> ReplayBase {
    ReplayBase::PublishedHeads {
        heads: vec![head.clone()],
        default: Some(DefaultBranch {
            name: GitBranchName::new("main").unwrap(),
            head,
        }),
    }
}

fn ref_response_body(branch: &str, sha: &GitObjectId) -> serde_json::Value {
    json!({
        "ref": format!("refs/heads/{branch}"),
        "object": { "sha": sha.as_str(), "type": "commit" },
    })
}

fn runtime_pointed_at(staging_parent: &Path) -> PromoteRuntimeConfig {
    // Use the *real* `git` binary so the planner and CatFileObjectSource
    // can run against the staging repo.
    let git = required_tool("git");
    PromoteRuntimeConfig::new(
        git,
        GitCloneBaseUrl::github(),
        GitCredentialBoundary::new(
            PathBuf::from("/usr/local/bin/fake-askpass"),
            GitSecretEnvVar::new("WRIT_GIT_TOKEN").unwrap(),
        )
        .unwrap(),
        staging_parent.to_path_buf(),
        Duration::from_secs(30),
    )
    .unwrap()
}

// ---------- prepare_approve_with_staging_repo: wiremock-backed ----------

/// Replay arm happy path: pre-walk lease matches, walker uploads
/// the single commit (its empty tree + the commit), post-walk
/// lease still matches, PATCH advances the branch. Asserted by
/// counts on each mock plus the returned `new_app_tip`.
#[tokio::test]
async fn run_approve_advances_branch_when_bundle_is_fast_forward() {
    let (tmp, staging_path, parent, child) = build_real_staging_repo();
    let staging =
        StagingRepo::from_path_for_test(staging_path, ReplayBase::ExpectedHead(parent.clone()));
    let runtime = runtime_pointed_at(tmp.path());

    let server = MockServer::start().await;
    let new_app_tree = sample_object_id('e');
    let new_app_tip = sample_object_id('f');

    Mock::given(method("GET"))
        .and(path("/repos/owner/name/git/ref/heads/main"))
        .respond_with(ResponseTemplate::new(200).set_body_json(ref_response_body("main", &parent)))
        // Pre-walk, post-walk, and commit's final pre-PATCH recheck.
        .expect(3)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/repos/owner/name/git/trees"))
        .respond_with(ResponseTemplate::new(201).set_body_json(json!({
            "sha": new_app_tree.as_str(),
        })))
        // This commit has the same files as its parent, so there is nothing
        // else to upload.
        .expect(0)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/repos/owner/name/git/commits"))
        .respond_with(ResponseTemplate::new(201).set_body_json(json!({
            "sha": new_app_tip.as_str(),
            "author": {
                "name": sample_identity().name(),
                "email": sample_identity().email(),
                "date": "2024-01-15T10:30:45Z",
            },
            // The approve path signs, so GitHub's affirmative
            // verification verdict is part of a faithful response —
            // without it `create_commit` refuses the SHA.
            "verification": { "verified": true, "reason": "valid" },
        })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("PATCH"))
        .and(path("/repos/owner/name/git/refs/heads/main"))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(ref_response_body("main", &new_app_tip)),
        )
        .expect(1)
        .mount(&server)
        .await;

    let branch = GitBranchName::new("main").unwrap();
    let outcome = prepare_and_commit(
        &staging,
        &runtime,
        &server.uri(),
        &sample_repo().as_repo_ref().clone(),
        &branch,
        &child,
    )
    .await
    .expect("happy-path approve must prepare")
    .expect("happy-path approve must commit");

    assert_eq!(outcome.new_app_tip(), &new_app_tip);
}

/// Pre-walk lease miss: the GitHub-side branch tip is not the
/// `expected_remote_head` the staged push was authorised against.
/// `execute_fast_forward_plan` reports `ExpectedHeadMoved` and
/// does not issue any upload or PATCH.
#[tokio::test]
async fn run_approve_refuses_when_branch_moved_before_walk() {
    let (tmp, staging_path, parent, child) = build_real_staging_repo();
    let staging =
        StagingRepo::from_path_for_test(staging_path, ReplayBase::ExpectedHead(parent.clone()));
    let runtime = runtime_pointed_at(tmp.path());

    let server = MockServer::start().await;
    let elsewhere = sample_object_id('9');
    Mock::given(method("GET"))
        .and(path("/repos/owner/name/git/ref/heads/main"))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(ref_response_body("main", &elsewhere)),
        )
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(500))
        .expect(0)
        .mount(&server)
        .await;
    Mock::given(method("PATCH"))
        .respond_with(ResponseTemplate::new(500))
        .expect(0)
        .mount(&server)
        .await;

    let branch = GitBranchName::new("main").unwrap();
    let err = prepare_and_commit(
        &staging,
        &runtime,
        &server.uri(),
        &sample_repo().as_repo_ref().clone(),
        &branch,
        &child,
    )
    .await
    .expect_err("pre-walk lease miss must surface as ExpectedHeadMoved");

    assert!(matches!(
        err,
        RunApproveError::Execute(ExecuteError::ExpectedHeadMoved { .. })
    ));
}

/// Noop path: bundle's tip equals the lease anchor, so the
/// planner returns `AlreadyAtExpected`. No upload and no PATCH are
/// issued (`expect(0)` on POST/PATCH), but the commit half still
/// issues the single lease-check `GET` before recording the noop
/// as approved — the branch is confirmed still at the anchor, so
/// the returned `new_app_tip` is the lease anchor itself.
#[tokio::test]
async fn run_approve_returns_noop_after_lease_check_when_bundle_tip_equals_lease() {
    let (tmp, staging_path, _parent, child) = build_real_staging_repo();
    let staging =
        StagingRepo::from_path_for_test(staging_path, ReplayBase::ExpectedHead(child.clone()));
    let runtime = runtime_pointed_at(tmp.path());

    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/repos/owner/name/git/ref/heads/main"))
        .respond_with(ResponseTemplate::new(200).set_body_json(ref_response_body("main", &child)))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(500))
        .expect(0)
        .mount(&server)
        .await;
    Mock::given(method("PATCH"))
        .respond_with(ResponseTemplate::new(500))
        .expect(0)
        .mount(&server)
        .await;

    let branch = GitBranchName::new("main").unwrap();
    let outcome = prepare_and_commit(
        &staging,
        &runtime,
        &server.uri(),
        &sample_repo().as_repo_ref().clone(),
        &branch,
        &child,
    )
    .await
    .expect("noop approve must prepare")
    .expect("noop approve must commit");

    assert_eq!(outcome.new_app_tip(), &child);
}

/// Even when the bundle tip matches the expected branch tip, somebody else may
/// have moved the branch since staging. Approval must report `FinalLeaseMoved`
/// and leave the branch untouched.
#[tokio::test]
async fn run_approve_noop_refuses_when_branch_moved_away_from_lease() {
    let (tmp, staging_path, _parent, child) = build_real_staging_repo();
    let staging =
        StagingRepo::from_path_for_test(staging_path, ReplayBase::ExpectedHead(child.clone()));
    let runtime = runtime_pointed_at(tmp.path());

    let server = MockServer::start().await;
    let moved = sample_object_id('9');
    Mock::given(method("GET"))
        .and(path("/repos/owner/name/git/ref/heads/main"))
        .respond_with(ResponseTemplate::new(200).set_body_json(ref_response_body("main", &moved)))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("PATCH"))
        .respond_with(ResponseTemplate::new(500))
        .expect(0)
        .mount(&server)
        .await;

    let branch = GitBranchName::new("main").unwrap();
    let err = prepare_and_commit(
        &staging,
        &runtime,
        &server.uri(),
        &sample_repo().as_repo_ref().clone(),
        &branch,
        &child,
    )
    .await
    .expect("noop approve must prepare")
    .expect_err("a moved branch must refuse the noop resolution");

    match err {
        CommitError::FinalLeaseMoved { expected, actual } => {
            assert_eq!(expected, BranchState::At(child));
            assert_eq!(actual, BranchState::At(moved));
        }
        other => panic!("expected FinalLeaseMoved, got {other:?}"),
    }
}

/// `PATCH /git/refs/heads/<branch>` returns non-2xx after a
/// successful walk. The walker's commits *did* land on GitHub but
/// the ref was not advanced. The failure must come out of the
/// *commit* half — `prepare` has to have succeeded, because that is
/// what tells the broker to record `Uncertain` before the PATCH and
/// `PostPatchFailure` after it.
#[tokio::test]
async fn run_approve_surfaces_update_ref_failure_after_walk() {
    let (tmp, staging_path, parent, child) = build_real_staging_repo();
    let staging =
        StagingRepo::from_path_for_test(staging_path, ReplayBase::ExpectedHead(parent.clone()));
    let runtime = runtime_pointed_at(tmp.path());

    let server = MockServer::start().await;
    let new_app_tree = sample_object_id('e');
    let new_app_tip = sample_object_id('f');
    Mock::given(method("GET"))
        .and(path("/repos/owner/name/git/ref/heads/main"))
        .respond_with(ResponseTemplate::new(200).set_body_json(ref_response_body("main", &parent)))
        // Pre-walk, post-walk, and commit's final pre-PATCH recheck.
        .expect(3)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/repos/owner/name/git/trees"))
        .respond_with(ResponseTemplate::new(201).set_body_json(json!({
            "sha": new_app_tree.as_str(),
        })))
        // This commit has the same files as its parent, so there is nothing
        // else to upload.
        .expect(0)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/repos/owner/name/git/commits"))
        .respond_with(ResponseTemplate::new(201).set_body_json(json!({
            "sha": new_app_tip.as_str(),
            "verification": { "verified": true, "reason": "valid" },
        })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("PATCH"))
        .and(path("/repos/owner/name/git/refs/heads/main"))
        .respond_with(
            ResponseTemplate::new(422)
                .set_body_string(r#"{"message":"not a fast forward","documentation_url":"..."}"#),
        )
        .expect(1)
        .mount(&server)
        .await;

    let branch = GitBranchName::new("main").unwrap();
    let err = prepare_and_commit(
        &staging,
        &runtime,
        &server.uri(),
        &sample_repo().as_repo_ref().clone(),
        &branch,
        &child,
    )
    .await
    .expect("the walk and both lease checks succeed: this failure is the PATCH's")
    .expect_err("update_ref failure must surface");

    let CommitError::UpdateRef(UpdateRefError(GitDataError::ApiError { status, .. })) = err else {
        panic!("expected an update_ref API error, got: {err:?}");
    };
    assert_eq!(status.as_u16(), 422);
}

/// Preparing a push can upload objects and check the branch, but only committing
/// the approval may move it. Drop the prepared approval and assert that GitHub
/// received no PATCH. This lets the broker keep the attempt in `Started` during
/// long uploads and reserve `Uncertain` for the request that can move the branch.
#[tokio::test]
async fn prepare_approve_uploads_every_new_object_but_never_patches() {
    let (tmp, staging_path, parent, child) = build_real_staging_repo();
    let staging =
        StagingRepo::from_path_for_test(staging_path, ReplayBase::ExpectedHead(parent.clone()));
    let runtime = runtime_pointed_at(tmp.path());

    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/repos/owner/name/git/ref/heads/main"))
        .respond_with(ResponseTemplate::new(200).set_body_json(ref_response_body("main", &parent)))
        // Both lease checks — the pre-walk one and the post-walk
        // recheck — belong to the prepare half.
        .expect(2)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/repos/owner/name/git/trees"))
        .respond_with(ResponseTemplate::new(201).set_body_json(json!({
            "sha": sample_object_id('e').as_str(),
        })))
        // This commit has the same files as its parent, so there is nothing
        // else to upload.
        .expect(0)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/repos/owner/name/git/commits"))
        .respond_with(ResponseTemplate::new(201).set_body_json(json!({
            "sha": sample_object_id('f').as_str(),
            // The approve path signs, so GitHub's affirmative
            // verification verdict is part of a faithful response —
            // without it `create_commit` refuses the SHA.
            "verification": { "verified": true, "reason": "valid" },
        })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("PATCH"))
        .respond_with(ResponseTemplate::new(200))
        .expect(0)
        .mount(&server)
        .await;

    let prepared = prepare_approve_with_staging_repo(
        &staging,
        &runtime,
        sample_client(server.uri()),
        &sample_repo().as_repo_ref().clone(),
        &GitBranchName::new("main").unwrap(),
        &child,
        RequestId::new(),
        &Review::Skipped,
        sample_publish_as(),
        &[],
        ApproveAttemptId::new(),
    )
    .await
    .expect("prepare must run the walk to completion");

    drop(prepared);
    // `MockServer`'s `expect` bounds are verified on drop; make the
    // failure legible if the PATCH did fire.
    server.verify().await;
}

/// Return a wrapper that runs real Git commands except for `cat-file --batch`.
/// That command sleeps indefinitely to simulate a child that never replies to an
/// object request.
fn write_stalling_cat_file_wrapper(dir: &Path, git: &Path, sleep: &Path) -> PathBuf {
    use std::os::unix::fs::PermissionsExt;
    let wrapper = dir.join("git-stall-batch.sh");
    let script = format!(
        "#!/bin/sh\n\
         for arg in \"$@\"; do\n\
         \tif [ \"$arg\" = \"--batch\" ]; then\n\
         \t\texec {sleep} 600\n\
         \tfi\n\
         done\n\
         exec {git} \"$@\"\n",
        sleep = sleep.display(),
        git = git.display(),
    );
    std::fs::write(&wrapper, script).expect("write cat-file stall wrapper");
    std::fs::set_permissions(&wrapper, std::fs::Permissions::from_mode(0o755))
        .expect("chmod wrapper");
    wrapper
}

/// A stalled `git cat-file --batch` read must produce a retryable replay error
/// within its own deadline. Give ordinary Git commands plenty of time so a busy
/// test runner can reach the read. Set a much shorter timeout for each object and
/// use a separate outer timeout to catch an unbounded wait.
#[tokio::test]
async fn prepare_approve_bounds_a_stalled_cat_file_traversal() {
    let git = required_tool("git");
    let Some(sleep) = find_in_path("sleep") else {
        eprintln!("skipping: `sleep` not on PATH");
        return;
    };
    let (tmp, staging_path, parent, child) = build_real_staging_repo();
    let staging =
        StagingRepo::from_path_for_test(staging_path, ReplayBase::ExpectedHead(parent.clone()));
    let wrapper = write_stalling_cat_file_wrapper(tmp.path(), &git, &sleep);

    // The step timeout is generous — the wrapper really does exec
    // `git` for `cat-file -t` and `rev-list`, and those must not be
    // racing anything. The cat-file read below stalls forever, so the
    // short per-object deadline is what has to fire.
    let deadline = Duration::from_millis(500);
    let runtime = PromoteRuntimeConfig::new(
        wrapper,
        GitCloneBaseUrl::github(),
        GitCredentialBoundary::new(
            PathBuf::from("/usr/local/bin/fake-askpass"),
            GitSecretEnvVar::new("WRIT_GIT_TOKEN").unwrap(),
        )
        .unwrap(),
        tmp.path().to_path_buf(),
        // Generous, and nothing here waits on it: the whole point is that the
        // per-object read deadline is independent of the step timeout.
        Duration::from_secs(120),
    )
    .unwrap()
    .with_cat_file_timeout(deadline)
    .unwrap();

    let server = MockServer::start().await;
    // The Replay arm's pre-walk lease check must succeed so the walk
    // reaches the (stalling) object read; the stall precedes any
    // upload, so no object is ever POSTed and no ref is PATCHed.
    Mock::given(method("GET"))
        .and(path("/repos/owner/name/git/ref/heads/main"))
        .respond_with(ResponseTemplate::new(200).set_body_json(ref_response_body("main", &parent)))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(500))
        .expect(0)
        .mount(&server)
        .await;
    Mock::given(method("PATCH"))
        .respond_with(ResponseTemplate::new(500))
        .expect(0)
        .mount(&server)
        .await;

    // This guard exists to convert a hang into a failure, so it only has
    // to sit well clear of the legitimate costs inside the call: two real
    // `git` execs (via the stalling wrapper) and the 500 ms deadline under
    // test. It is deliberately far larger than those costs. A 10s guard was
    // reached on an oversubscribed harness — where two real `git` execs are
    // not the sub-second affair they are on a quiet machine — and it then
    // reported a regression in the deadline under test, which is precisely
    // backwards (issue #355). Nothing waits on this in the passing case, and
    // the failure it exists to catch is an unbounded read, so two minutes of
    // headroom costs nothing and is worth the certainty.
    let outcome = tokio::time::timeout(
        Duration::from_secs(120),
        prepare_approve_with_staging_repo(
            &staging,
            &runtime,
            sample_client(server.uri()),
            &sample_repo().as_repo_ref().clone(),
            &GitBranchName::new("main").unwrap(),
            &child,
            RequestId::new(),
            &Review::Skipped,
            sample_publish_as(),
            &[],
            ApproveAttemptId::new(),
        ),
    )
    .await
    .expect("the per-object read deadline must return; a hang means the fix regressed");

    // A wedged read surfaces as a retryable replay failure carrying
    // the timeout diagnostic — not a hang, and not a whole-traversal
    // timeout that would also have failed a slow-but-legitimate push.
    match outcome {
        Err(RunApproveError::Execute(ExecuteError::Replay(ReplayError::Source(
            GitObjectSourceError::ReadTimedOut { .. },
        )))) => {}
        other => panic!("expected Execute(Replay(Source(ReadTimedOut))), got {other:?}"),
    }

    // The stall is upstream of any upload; verify no POST/PATCH fired.
    server.verify().await;
}

/// Suppose both checks during preparation succeed, then someone rewinds the
/// branch before publication. GitHub could still accept the new tip as a
/// fast-forward from the earlier commit. The broker must check the branch again
/// immediately before publication and refuse without issuing a PATCH.
#[tokio::test]
async fn commit_rechecks_lease_and_refuses_when_branch_moved_after_prepare() {
    let (tmp, staging_path, parent, child) = build_real_staging_repo();
    let staging =
        StagingRepo::from_path_for_test(staging_path, ReplayBase::ExpectedHead(parent.clone()));
    let runtime = runtime_pointed_at(tmp.path());

    let server = MockServer::start().await;
    // Both prepare-side lease checks see the expected head…
    Mock::given(method("GET"))
        .and(path("/repos/owner/name/git/ref/heads/main"))
        .respond_with(ResponseTemplate::new(200).set_body_json(ref_response_body("main", &parent)))
        .up_to_n_times(2)
        .expect(2)
        .mount(&server)
        .await;
    // …and any later lease check sees the rewound branch.
    Mock::given(method("GET"))
        .and(path("/repos/owner/name/git/ref/heads/main"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(ref_response_body("main", &sample_object_id('9'))),
        )
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/repos/owner/name/git/trees"))
        .respond_with(ResponseTemplate::new(201).set_body_json(json!({
            "sha": sample_object_id('e').as_str(),
        })))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/repos/owner/name/git/commits"))
        .respond_with(ResponseTemplate::new(201).set_body_json(json!({
            "sha": sample_object_id('f').as_str(),
            "verification": { "verified": true, "reason": "valid" },
        })))
        .mount(&server)
        .await;
    Mock::given(method("PATCH"))
        .respond_with(ResponseTemplate::new(200))
        .expect(0)
        .mount(&server)
        .await;

    let branch = GitBranchName::new("main").unwrap();
    let attempt_id = ApproveAttemptId::new();
    let prepared = prepare_approve_with_staging_repo(
        &staging,
        &runtime,
        sample_client(server.uri()),
        &sample_repo().as_repo_ref().clone(),
        &branch,
        &child,
        RequestId::new(),
        &Review::Skipped,
        sample_publish_as(),
        &[],
        attempt_id,
    )
    .await
    .expect("prepare must succeed while the lease still holds");

    let err = prepared
        .commit(&UncertainAttempt::for_test(attempt_id))
        .await
        .expect_err("a branch rewound after prepare must refuse to publish");
    assert!(
        matches!(err, CommitError::FinalLeaseMoved { .. }),
        "expected FinalLeaseMoved, got {err:?}",
    );
    // The PATCH `expect(0)` is enforced here.
    server.verify().await;
}

/// The witness is per-attempt: committing a prepared approve under
/// some *other* attempt's `Uncertain` row would publish to GitHub
/// with the wrong row holding the "a PATCH may exist" record — the
/// exact confusion the witness exists to prevent. Fail loudly.
#[tokio::test]
#[should_panic(expected = "PATCH authorised by the wrong attempt")]
async fn commit_under_another_attempts_witness_panics() {
    let (tmp, staging_path, parent, child) = build_real_staging_repo();
    let staging =
        StagingRepo::from_path_for_test(staging_path, ReplayBase::ExpectedHead(parent.clone()));
    let runtime = runtime_pointed_at(tmp.path());

    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/repos/owner/name/git/ref/heads/main"))
        .respond_with(ResponseTemplate::new(200).set_body_json(ref_response_body("main", &parent)))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/repos/owner/name/git/trees"))
        .respond_with(ResponseTemplate::new(201).set_body_json(json!({
            "sha": sample_object_id('e').as_str(),
        })))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/repos/owner/name/git/commits"))
        .respond_with(ResponseTemplate::new(201).set_body_json(json!({
            "sha": sample_object_id('f').as_str(),
            // The approve path signs, so GitHub's affirmative
            // verification verdict is part of a faithful response —
            // without it `create_commit` refuses the SHA.
            "verification": { "verified": true, "reason": "valid" },
        })))
        .mount(&server)
        .await;
    Mock::given(method("PATCH"))
        .respond_with(ResponseTemplate::new(200))
        .expect(0)
        .mount(&server)
        .await;

    let prepared = prepare_approve_with_staging_repo(
        &staging,
        &runtime,
        sample_client(server.uri()),
        &sample_repo().as_repo_ref().clone(),
        &GitBranchName::new("main").unwrap(),
        &child,
        RequestId::new(),
        &Review::Skipped,
        sample_publish_as(),
        &[],
        ApproveAttemptId::new(),
    )
    .await
    .expect("prepare must succeed");

    let someone_elses = UncertainAttempt::for_test(ApproveAttemptId::new());
    let _ = prepared.commit(&someone_elses).await;
}

/// Use real Git to fetch the prerequisite from the test HTTP server and unpack
/// the bundle. Both the prerequisite and the proposed tip must end up in the
/// staging repository.
#[tokio::test]
async fn prepare_staging_repo_fetches_prereq_from_fake_origin() {
    use crate::fake_origin::FakeOrigin;
    let origin = FakeOrigin::start().await;
    let git = required_tool("git");
    let work_root = tempfile::tempdir().unwrap();
    let runtime = PromoteRuntimeConfig::new(
        git.clone(),
        origin.clone_base_url(),
        GitCredentialBoundary::new(
            PathBuf::from("/usr/local/bin/fake-askpass"),
            GitSecretEnvVar::new("WRIT_GIT_TOKEN").unwrap(),
        )
        .unwrap(),
        work_root.path().to_path_buf(),
        Duration::from_secs(30),
    )
    .unwrap();

    let staging = prepare_staging_repo(
        &runtime,
        ApproveAttemptId::new(),
        ReplayBase::ExpectedHead(origin.prereq().clone()),
        &sample_repo(),
        &sample_token(),
        &StagedBundle {
            branch: &GitBranchName::new("main").unwrap(),
            tip: origin.tip(),
            bytes: origin.bundle_bytes(),
        },
    )
    .await
    .expect("prepare must fetch the prereq over dumb HTTP and unbundle the tip");

    for (what, sha) in [("prereq", origin.prereq()), ("bundle tip", origin.tip())] {
        let exists = writ_core::process_spawn::output(apply_clean_git_config(
            Command::new(&git)
                .arg("-C")
                .arg(staging.path())
                .args(["cat-file", "-e", sha.as_str()])
                .env_clear(),
        ))
        .expect("spawning git cat-file failed")
        .status;
        assert!(
            exists.success(),
            "{what} {sha} must be present in the staging repo",
            sha = sha.as_str(),
        );
    }
}

// ---------- prepare-side real-git regression tests ----------

/// Run the unbundle command on a real bundle and check for the commit in the
/// staging repository. This catches arguments such as `--quiet` that Git rejects
/// for `bundle unbundle`.
#[tokio::test]
async fn unbundle_invocation_runs_against_real_git() {
    let git = required_tool("git");
    let tmp = tempfile::tempdir().unwrap();
    let work = tmp.path().join("work");
    let staging = tmp.path().join("staging.git");
    let bundle_path = tmp.path().join("staged.bundle");

    std::fs::create_dir(&work).unwrap();
    run_git(&git, &work, &["init", "--quiet", "--initial-branch=main"]);
    run_git(
        &git,
        &work,
        &["commit", "--allow-empty", "--quiet", "-m", "one"],
    );
    let head = rev_parse(&git, &work, "HEAD");

    run_git(
        &git,
        &work,
        &[
            "bundle",
            "create",
            bundle_path.to_str().unwrap(),
            "refs/heads/main",
        ],
    );
    run_git(
        &git,
        tmp.path(),
        &["init", "--bare", "--quiet", "staging.git"],
    );

    let runtime = runtime_pointed_at(tmp.path());
    let inv = build_unbundle_invocation(
        &runtime,
        &staging,
        &bundle_path,
        &GitBranchName::new("main").unwrap(),
    );
    clean_git::run_clean_git(&inv, runtime.step_timeout(), None)
        .await
        .expect("`git bundle unbundle` must succeed against a real staging repo");

    // The bundled commit must now be present in the staging repo's
    // object database (no ref is created — that's the planner's
    // job — but `cat-file -e` confirms reachability).
    let exists = writ_core::process_spawn::output(apply_clean_git_config(
        Command::new(&git)
            .arg("-C")
            .arg(&staging)
            .args(["cat-file", "-e", head.as_str()])
            .env_clear(),
    ))
    .expect("spawning git cat-file failed")
    .status;
    assert!(
        exists.success(),
        "bundled commit {head} not present in staging repo after unbundle",
        head = head.as_str(),
    );
}

/// A bundle tip must name a commit directly. Pass an annotated tag that points to
/// a commit and check for `BundleTipNotACommit`. Relying on `rev-list` alone
/// would let Git follow the tag.
#[tokio::test]
async fn run_approve_rejects_non_commit_bundle_tip() {
    let git = required_tool("git");
    let tmp = tempfile::tempdir().unwrap();
    let work = tmp.path().join("work");
    let staging_path = tmp.path().join("staging.git");
    std::fs::create_dir(&work).unwrap();
    run_git(&git, &work, &["init", "--quiet", "--initial-branch=main"]);
    run_git(
        &git,
        &work,
        &["commit", "--allow-empty", "--quiet", "-m", "one"],
    );
    let commit = rev_parse(&git, &work, "HEAD");
    run_git(&git, &work, &["tag", "-a", "v1", "-m", "tagmsg"]);
    // `git rev-parse v1` returns the tag-object SHA (not the
    // commit it points at), which is exactly what a hostile VM
    // would stage if it tried to launder a tag through approve.
    let tag_sha = rev_parse(&git, &work, "v1");
    assert_ne!(
        tag_sha, commit,
        "annotated tag must be a distinct object from its target",
    );

    run_git(
        &git,
        tmp.path(),
        &["init", "--bare", "--quiet", "staging.git"],
    );
    // Fetch the tag explicitly so the tag object lands in staging.
    run_git(
        &git,
        &staging_path,
        &[
            "fetch",
            "--no-tags",
            "--quiet",
            &work.display().to_string(),
            "refs/tags/v1:refs/tags/v1",
        ],
    );

    let runtime = runtime_pointed_at(tmp.path());
    let staging =
        StagingRepo::from_path_for_test(staging_path, ReplayBase::ExpectedHead(commit.clone()));
    let server = MockServer::start().await;
    // Reject before any HTTP traffic is issued: no mocks needed,
    // but assert the staging-repo type check fires first.
    let branch = GitBranchName::new("main").unwrap();
    let err = prepare_and_commit(
        &staging,
        &runtime,
        &server.uri(),
        &sample_repo().as_repo_ref().clone(),
        &branch,
        &tag_sha,
    )
    .await
    .expect_err("tag-SHA bundle tip must be rejected before planning");

    assert!(
        matches!(
            err,
            RunApproveError::BundleTipNotACommit { ref sha, ref actual_type }
                if *sha == tag_sha && actual_type == "tag"
        ),
        "expected BundleTipNotACommit{{tag}}, got: {err:?}",
    );
}

/// Regression test that prepare creates the staging dir and the
/// bundle file with private (0700 / 0600) permissions on Unix.
/// Other local users must not be able to read the staged bundle
/// or the loose objects in the bare repo.
#[cfg(unix)]
#[tokio::test]
async fn prepare_creates_staging_artifacts_with_private_permissions() {
    // We don't need fetch to succeed for this test — just the
    // chmod-after-create path. Run prepare against a nonexistent
    // git binary so init fails *after* the staging dir + bundle
    // file have been created, then inspect their modes on the
    // returned-but-cleaned-up... wait — cleanup removes them.
    // Instead, run prepare just up to the bundle write by
    // exercising the helpers directly. They're the targets of
    // the codex finding so a direct test is the right granularity.
    use std::os::unix::fs::PermissionsExt;
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("private-dir");
    create_exclusive_private_dir(&dir).await.unwrap();
    let dir_mode = std::fs::metadata(&dir).unwrap().permissions().mode() & 0o777;
    assert_eq!(
        dir_mode, 0o700,
        "private staging dir must be 0700, got 0o{dir_mode:o}",
    );

    let file = dir.join("staged.bundle");
    write_private_file(&file, b"bundle-bytes").await.unwrap();
    let file_mode = std::fs::metadata(&file).unwrap().permissions().mode() & 0o777;
    assert_eq!(
        file_mode, 0o600,
        "private bundle file must be 0600, got 0o{file_mode:o}",
    );
}

/// Regression test for the prepare-side cleanup hole: if any of
/// the git-subprocess steps fail after the staging dir has been
/// created, `prepare_staging_repo` must remove the staging dir
/// before returning the error. Trigger by pointing the runtime at
/// a nonexistent git binary so `git init --bare` fails to spawn.
#[tokio::test]
async fn prepare_cleans_staging_dir_when_step_fails() {
    let work_root = tempfile::tempdir().unwrap();
    // Nonexistent git binary forces the init step to fail at spawn.
    let runtime = PromoteRuntimeConfig::new(
        PathBuf::from("/nonexistent/bin/git-does-not-exist"),
        GitCloneBaseUrl::github(),
        GitCredentialBoundary::new(
            PathBuf::from("/usr/local/bin/fake-askpass"),
            GitSecretEnvVar::new("WRIT_GIT_TOKEN").unwrap(),
        )
        .unwrap(),
        work_root.path().to_path_buf(),
        Duration::from_secs(30),
    )
    .unwrap();
    let attempt_id = ApproveAttemptId::new();
    let staging_dir = staging_dir_for(&runtime, attempt_id);

    let err = prepare_staging_repo(
        &runtime,
        attempt_id,
        ReplayBase::ExpectedHead(sample_object_id('a')),
        &sample_repo(),
        &sample_token(),
        &sample_bundle(),
    )
    .await
    .expect_err("nonexistent git binary must fail prepare");

    assert!(
        matches!(err, PrepareStagingError::GitInit(_)),
        "expected GitInit error, got: {err:?}",
    );
    assert!(
        !tokio::fs::try_exists(&staging_dir).await.unwrap_or(true),
        "staging dir {} must be cleaned up after prepare failure",
        staging_dir.display(),
    );
}

/// Two approvals for the same request must never share a staging directory.
/// Otherwise one could remove the other's files during cleanup. Race several
/// tasks to create a single directory. Exactly one must succeed, and all others
/// must see `AlreadyExists`.
#[tokio::test]
async fn create_exclusive_private_dir_serialises_concurrent_callers() {
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("contested");
    let mut handles = Vec::new();
    for _ in 0..16 {
        let p = path.clone();
        handles.push(tokio::spawn(async move {
            create_exclusive_private_dir(&p).await
        }));
    }
    let mut wins = 0usize;
    let mut already_exists = 0usize;
    for h in handles {
        match h.await.unwrap() {
            Ok(()) => wins += 1,
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {
                already_exists += 1;
            }
            Err(err) => panic!("unexpected error: {err:?}"),
        }
    }
    assert_eq!(wins, 1, "exactly one caller must win the mkdir race");
    assert_eq!(
        already_exists, 15,
        "all losers must report AlreadyExists, got {already_exists}",
    );
}

/// Companion to the race test: `ensure_private_dir` is the
/// shared-parent variant that *absorbs* AlreadyExists and just
/// (re-)tightens the mode. Calling it repeatedly must succeed
/// every time and must always leave the dir at 0700 even if a
/// prior caller had left it loose.
#[cfg(unix)]
#[tokio::test]
async fn ensure_private_dir_is_idempotent_and_tightens_mode() {
    use std::os::unix::fs::PermissionsExt;
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("shared");
    std::fs::create_dir(&path).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();

    ensure_private_dir(&path).await.unwrap();
    let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
    assert_eq!(
        mode, 0o700,
        "first ensure must tighten to 0700, got 0o{mode:o}"
    );

    // A second call on a dir already at 0700 must remain a no-op.
    ensure_private_dir(&path).await.unwrap();
    let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o700, "second ensure must keep 0700, got 0o{mode:o}");
}

// ---------- creating a branch ----------

/// Someone else creates the branch after our last check but before our request.
/// GitHub rejects our request and keeps their branch. We report
/// [`CommitError::UpdateRef`], because once a request has been sent an operator
/// has to check what happened.
#[tokio::test]
async fn commit_refused_by_a_rival_creation_is_reported_as_an_unconfirmed_ref_write() {
    let (tmp, staging_path, parent, child) = build_real_staging_repo();
    let staging = StagingRepo::from_path_for_test(staging_path, published_at(parent.clone()));
    let runtime = runtime_pointed_at(tmp.path());

    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/repos/owner/name/git/ref/heads/agent/topic"))
        .respond_with(ResponseTemplate::new(404))
        // One check before the upload, one after it, and one just before
        // publishing.
        .expect(3)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/repos/owner/name/git/trees"))
        .respond_with(ResponseTemplate::new(201).set_body_json(json!({
            "sha": sample_object_id('e').as_str(),
        })))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/repos/owner/name/git/commits"))
        .and(body_partial_json(json!({ "parents": [parent.as_str()] })))
        .respond_with(ResponseTemplate::new(201).set_body_json(json!({
            "sha": sample_object_id('f').as_str(),
            "verification": { "verified": true, "reason": "valid" },
        })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/repos/owner/name/git/refs"))
        .and(body_partial_json(json!({
            "ref": "refs/heads/agent/topic",
            "sha": sample_object_id('f').as_str(),
        })))
        .respond_with(
            ResponseTemplate::new(422)
                .set_body_json(json!({ "message": "Reference already exists" })),
        )
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("PATCH"))
        .respond_with(ResponseTemplate::new(200))
        .expect(0)
        .mount(&server)
        .await;

    let err = prepare_and_commit(
        &staging,
        &runtime,
        &server.uri(),
        &sample_repo().as_repo_ref().clone(),
        &GitBranchName::new("agent/topic").unwrap(),
        &child,
    )
    .await
    .expect("the lease holds throughout prepare")
    .expect_err("GitHub refused the create");
    assert!(
        matches!(err, CommitError::UpdateRef(_)),
        "expected UpdateRef, got {err:?}",
    );
    server.verify().await;
}

/// Creating a branch at a commit that GitHub already has doesn't upload
/// anything, but it does create the branch. The commit keeps its ID.
#[tokio::test]
async fn creating_a_branch_at_a_published_commit_uploads_nothing_and_creates_the_ref() {
    let (tmp, staging_path, parent, child) = build_real_staging_repo();
    let staging = StagingRepo::from_path_for_test(staging_path, published_at(child));
    let runtime = runtime_pointed_at(tmp.path());

    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/repos/owner/name/git/ref/heads/agent/topic"))
        .respond_with(ResponseTemplate::new(404))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/repos/owner/name/git/refs"))
        .and(body_partial_json(json!({
            "ref": "refs/heads/agent/topic",
            "sha": parent.as_str(),
        })))
        .respond_with(ResponseTemplate::new(201).set_body_json(json!({})))
        .expect(1)
        .mount(&server)
        .await;

    // The upload endpoints aren't mocked, so any upload would fail with a 404.
    let outcome = prepare_and_commit(
        &staging,
        &runtime,
        &server.uri(),
        &sample_repo().as_repo_ref().clone(),
        &GitBranchName::new("agent/topic").unwrap(),
        &parent,
    )
    .await
    .expect("nothing to upload")
    .expect("the branch is free");
    assert_eq!(outcome.new_app_tip(), &parent);
    server.verify().await;
}

/// GitHub's API can list a commit that the clone URL doesn't have. The fetch
/// then fails and the operator can retry. We never carry on with only some of
/// the commits.
#[tokio::test]
async fn a_head_the_clone_origin_lacks_fails_the_fetch() {
    use crate::fake_origin::FakeOrigin;
    let origin = FakeOrigin::start().await;
    let work_root = tempfile::tempdir().unwrap();
    let runtime = PromoteRuntimeConfig::new(
        required_tool("git"),
        origin.clone_base_url(),
        GitCredentialBoundary::new(
            PathBuf::from("/usr/local/bin/fake-askpass"),
            GitSecretEnvVar::new("WRIT_GIT_TOKEN").unwrap(),
        )
        .unwrap(),
        work_root.path().to_path_buf(),
        Duration::from_secs(30),
    )
    .unwrap();
    let err = prepare_staging_repo(
        &runtime,
        ApproveAttemptId::new(),
        ReplayBase::PublishedHeads {
            heads: vec![origin.prereq().clone(), sample_object_id('c')],
            default: None,
        },
        &sample_repo(),
        &sample_token(),
        &StagedBundle {
            branch: &GitBranchName::new("main").unwrap(),
            tip: origin.tip(),
            bytes: origin.bundle_bytes(),
        },
    )
    .await
    .expect_err("an unfetchable head must fail prepare");
    assert!(
        matches!(err, PrepareStagingError::GitFetch(_)),
        "got {err:?}"
    );
}

/// Branches are listed from the server where the new branch will be created. If
/// several branches point to the same commit, it is only listed once. The
/// default branch might not exist.
#[tokio::test]
async fn a_new_branch_is_based_on_the_distinct_heads_the_api_lists() {
    let github = crate::fake_github::FakeGitHub::start("owner", "name", 999).await;
    let (a, b) = (sample_object_id('a'), sample_object_id('b'));
    for (name, head) in [("main", &b), ("release", &a), ("same-as-main", &b)] {
        github.set_ref(name, head.as_str());
    }
    for (default, default_head) in [("main", Some(&b)), ("release", Some(&a)), ("gone", None)] {
        github.set_default_branch(default);
        let base = published_heads(
            &sample_client(github.uri()),
            sample_repo().as_repo_ref(),
            &GitBranchName::new("agent/topic").unwrap(),
        )
        .await
        .unwrap();
        assert_eq!(
            base,
            ReplayBase::PublishedHeads {
                heads: vec![a.clone(), b.clone()],
                default: default_head.map(|head| DefaultBranch {
                    name: GitBranchName::new(default).unwrap(),
                    head: head.clone(),
                }),
            },
        );
    }
}

/// The bundle must contain exactly the commit and branch that the receipt
/// names. Otherwise a receipt could name a commit that is already on GitHub,
/// and it would be approved whatever the bundle contained.
#[tokio::test]
async fn prepare_refuses_a_bundle_that_does_not_advertise_the_receipts_tip() {
    use crate::fake_origin::{FakeOrigin, NEW_BRANCH};
    let origin = FakeOrigin::start().await;
    let work_root = tempfile::tempdir().unwrap();
    let runtime = PromoteRuntimeConfig::new(
        required_tool("git"),
        origin.clone_base_url(),
        GitCredentialBoundary::new(
            PathBuf::from("/usr/local/bin/fake-askpass"),
            GitSecretEnvVar::new("WRIT_GIT_TOKEN").unwrap(),
        )
        .unwrap(),
        work_root.path().to_path_buf(),
        Duration::from_secs(30),
    )
    .unwrap();

    let head = origin.prereq().clone();
    for base in [ReplayBase::ExpectedHead(head.clone()), published_at(head)] {
        for (branch, tip, advertised) in [
            (NEW_BRANCH, origin.tip(), true),
            // This commit is on GitHub and in the bundle, but isn't the
            // bundle's tip.
            (NEW_BRANCH, origin.prereq(), false),
            ("agent/another-name", origin.tip(), false),
        ] {
            let result = prepare_staging_repo(
                &runtime,
                ApproveAttemptId::new(),
                base.clone(),
                &sample_repo(),
                &sample_token(),
                &StagedBundle {
                    branch: &GitBranchName::new(branch).unwrap(),
                    tip,
                    bytes: origin.full_history_bundle_bytes(),
                },
            )
            .await;
            match (advertised, result) {
                (true, Ok(_)) => {}
                (false, Err(PrepareStagingError::BundleTipNotAdvertised { .. })) => {}
                (_, other) => {
                    panic!("{branch} at {tip}, {base:?}: advertised is {advertised}, got {other:?}")
                }
            }
        }
    }
}

proptest::proptest! {
    /// A branch can be created unless its name is a parent directory of another
    /// branch's name, or the other way round. Compare with a simple model that
    /// splits names at each `/`. Names use only two letters, so that clashes
    /// are common.
    #[test]
    fn a_branch_is_refused_exactly_when_it_nests_with_a_listed_one(
        listed in proptest::collection::vec("[ab]{1,2}(/[ab]{1,2}){0,2}", 0..4),
        branch in "[ab]{1,2}(/[ab]{1,2}){0,2}",
    ) {
        let nests = |a: &str, b: &str| {
            let (a, b): (Vec<_>, Vec<_>) = (a.split('/').collect(), b.split('/').collect());
            a.len() != b.len() && a.iter().zip(&b).all(|(x, y)| x == y)
        };
        let result = check_creatable(
            &GitBranchName::new(branch.clone()).unwrap(),
            listed.iter().map(String::as_str),
        );
        let conflict = listed.iter().find(|name| nests(name, &branch));
        match (conflict, result) {
            (None, Ok(_)) => {}
            (Some(name), Err(ReplayBaseError::NameConflict { existing, .. })) => {
                proptest::prop_assert_eq!(name, &existing);
            }
            (_, other) => proptest::prop_assert!(false, "{branch} beside {listed:?}: {other:?}"),
        }
    }
}

/// GitHub's documentation says that a branch name can't be 40 hexadecimal
/// characters.
#[test]
fn a_branch_named_like_a_commit_id_is_refused() {
    let check = |name: &str| check_creatable(&GitBranchName::new(name).unwrap(), []);
    for name in ["0123456789abcdef0123456789abcdef01234567", &"F".repeat(40)] {
        assert!(
            matches!(check(name), Err(ReplayBaseError::NameReserved { .. })),
            "{name}"
        );
    }
    for name in [
        "a".repeat(39),
        "a".repeat(41),
        "g".repeat(40),
        format!("x/{}", "a".repeat(40)),
    ] {
        check(&name).expect(&name);
    }
}

/// A merge can throw away the changes from `main` and keep only the agent's
/// version. The reviewer must see that those changes would be undone.
#[test]
fn a_merge_that_undoes_changes_is_shown() {
    let (_dir, repo, git) = init_test_repo();
    let commit = |text: &str| {
        std::fs::write(repo.join("file"), text).unwrap();
        run_git(&git, &repo, &["add", "file"]);
        run_git(&git, &repo, &["commit", "--quiet", "-m", text.trim()]);
        rev_parse(&git, &repo, "HEAD")
    };
    let fork = commit("before\n");
    let published = commit("security fix\n");
    run_git(
        &git,
        &repo,
        &["checkout", "--quiet", "-b", "agent", fork.as_str()],
    );
    run_git(
        &git,
        &repo,
        &["commit", "--quiet", "--allow-empty", "-m", "work"],
    );
    run_git(
        &git,
        &repo,
        &[
            "merge",
            "--quiet",
            "--strategy=ours",
            "-m",
            "merge",
            published.as_str(),
        ],
    );
    let tip = rev_parse(&git, &repo, "HEAD");

    let invocation =
        build_changes_log_invocation(&runtime_pointed_at(&repo), &repo, &tip, &[published]);
    let args: Vec<&str> = invocation
        .args()
        .iter()
        .map(|arg| arg.to_str().unwrap())
        .collect();
    let log = git_stdout(&git, &repo, &args);
    assert!(log.contains("\n-security fix\n+before"), "{log}");
}

/// Git refuses some files because they could attack whoever checks them out. The
/// VM can put any bytes in a bundle, so check that approve refuses them too.
///
/// Each of these passes our own checks of commits and trees, but not Git's. The
/// history that they build on has a commit that Git would refuse, but it is
/// already on GitHub.
#[tokio::test]
async fn prepare_refuses_files_that_git_considers_dangerous() {
    use crate::fake_origin::FakeOrigin;
    let git = required_tool("git");
    let origin = FakeOrigin::start().await;
    let tmp = tempfile::tempdir().unwrap();
    let work_root = tmp.path().join("work-root");
    std::fs::create_dir(&work_root).unwrap();
    let runtime = PromoteRuntimeConfig::new(
        git.clone(),
        origin.clone_base_url(),
        GitCredentialBoundary::new(
            PathBuf::from("/usr/local/bin/fake-askpass"),
            GitSecretEnvVar::new("WRIT_GIT_TOKEN").unwrap(),
        )
        .unwrap(),
        work_root,
        Duration::from_secs(30),
    )
    .unwrap();

    // Start from the same history as the origin.
    let (_dir, repo, _) = init_test_repo();
    let history = tmp.path().join("history.bundle");
    std::fs::write(&history, origin.full_history_bundle_bytes()).unwrap();
    let new_branch = format!("refs/heads/{}", crate::fake_origin::NEW_BRANCH);
    run_git(
        &git,
        &repo,
        &["fetch", "--quiet", history.to_str().unwrap(), &new_branch],
    );
    let write = |kind: &str, bytes: &[u8]| {
        let file = tmp.path().join("object");
        std::fs::write(&file, bytes).unwrap();
        let file = file.to_str().unwrap();
        // Without `--literally`, Git refuses to write a tree like these.
        git_stdout(
            &git,
            &repo,
            &["hash-object", "-w", "--literally", "-t", kind, file],
        )
    };
    let harmless = write("blob", b"hello\n");
    let submodule = write(
        "blob",
        b"[submodule \"x\"]\n\tpath = x\n\turl = -u./payload\n",
    );

    let branch = GitBranchName::new("agent/topic").unwrap();
    let head = origin.prereq();
    for (mode, name, blob, complaint) in [
        ("100644", "harmless", &harmless, None),
        // An invisible character, which some Mac file systems ignore.
        ("100644", ".g\u{200c}it", &harmless, Some("hasDotgit")),
        // Windows reads this as a file called `git~1` in `dir`, and `git~1` is
        // another name for `.git`.
        ("100644", "dir\\git~1", &harmless, Some("hasDotgit")),
        // Windows can use this name for `.gitmodules`.
        ("120000", "gi7eba~1", &harmless, Some("gitmodulesSymlink")),
        // Old versions of Git run this URL as an option.
        ("100644", ".gitmodules", &submodule, Some("gitmodulesUrl")),
    ] {
        let mut tree = format!("{mode} {name}\0").into_bytes();
        tree.extend(
            (0..40)
                .step_by(2)
                .map(|at| u8::from_str_radix(&blob[at..at + 2], 16).unwrap()),
        );
        crate::git_push_object_parse::parse_tree_object(&tree)
            .expect("our own checks don't catch this");
        let tree = write("tree", &tree);
        let commit = ["commit-tree", &tree, "-p", head.as_str(), "-m", "commit"];
        let tip = GitObjectId::new(git_stdout(&git, &repo, &commit)).unwrap();
        let branch_ref = branch.as_heads_ref();
        run_git(&git, &repo, &["update-ref", &branch_ref, tip.as_str()]);

        // An update only sends the new commit, but a new branch sends everything.
        let only_new = format!("{head}..{branch_ref}");
        for (base, range) in [
            (ReplayBase::ExpectedHead(head.clone()), &only_new),
            (published_at(head.clone()), &branch_ref),
        ] {
            let bundle = tmp.path().join("bundle");
            let create = ["bundle", "create", bundle.to_str().unwrap(), range];
            run_git(&git, &repo, &create);
            let result = prepare_staging_repo(
                &runtime,
                ApproveAttemptId::new(),
                base.clone(),
                &sample_repo(),
                &sample_token(),
                &StagedBundle {
                    branch: &branch,
                    tip: &tip,
                    bytes: &std::fs::read(&bundle).unwrap(),
                },
            )
            .await;
            match (complaint, result) {
                (None, Ok(staging)) => {
                    let found = rev_parse(&git, staging.path(), &format!("{tip}^{{commit}}"));
                    assert_eq!(found, tip);
                }
                (Some(complaint), Err(PrepareStagingError::GitCheck(err))) => {
                    let err = err.to_string();
                    assert!(err.contains(complaint), "{name:?}, {base:?}: {err}");
                }
                (_, other) => panic!("{name:?}, {base:?}: {other:?}"),
            }
        }
    }

    // Git doesn't need the bundle if GitHub already has its tip, but we still
    // refuse one that is damaged.
    let branch_ref = branch.as_heads_ref();
    run_git(&git, &repo, &["update-ref", &branch_ref, head.as_str()]);
    let bundle = tmp.path().join("bundle");
    let create = ["bundle", "create", bundle.to_str().unwrap(), &branch_ref];
    run_git(&git, &repo, &create);
    let bytes = std::fs::read(&bundle).unwrap();
    for (bytes, damaged) in [(&bytes[..], false), (&bytes[..bytes.len() - 10], true)] {
        let result = prepare_staging_repo(
            &runtime,
            ApproveAttemptId::new(),
            published_at(head.clone()),
            &sample_repo(),
            &sample_token(),
            &StagedBundle {
                branch: &branch,
                tip: head,
                bytes,
            },
        )
        .await;
        match result {
            Ok(_) => assert!(!damaged),
            Err(PrepareStagingError::GitUnbundle(_)) => assert!(damaged),
            Err(err) => panic!("{err}"),
        }
    }
}

/// GitHub can have many branches, and one of them can have an old commit that Git
/// would refuse. We must still accept a new commit that merges that branch.
#[tokio::test]
async fn unpacking_only_checks_objects_that_github_does_not_have() {
    let (tmp, repo, git) = init_test_repo();
    let write = |kind: &str, bytes: &[u8]| {
        let file = repo.join("object");
        std::fs::write(&file, bytes).unwrap();
        let file = file.to_str().unwrap();
        let args = ["hash-object", "-w", "--literally", "-t", kind, file];
        GitObjectId::new(git_stdout(&git, &repo, &args)).unwrap()
    };
    let tree = write("tree", b"");
    let commit = |parents: &[&GitObjectId], day: u32, zone: &str| {
        let who = format!("Test <test@example.invalid> {} {zone}", day * 86_400);
        let parents: String = parents.iter().map(|p| format!("parent {p}\n")).collect();
        let text = format!("tree {tree}\n{parents}author {who}\ncommitter {who}\n\nx\n");
        write("commit", text.as_bytes())
    };
    let root = commit(&[], 1, "+0000");
    // This time zone is malformed.
    let old_branch = commit(&[&commit(&[&root], 2, "+0")], 3, "+0000");
    let mut heads: Vec<GitObjectId> = (0..40)
        .map(|i| commit(&[&root], 1000 + i, "+0000"))
        .collect();
    let tip = commit(&[&heads[39], &old_branch], 2000, "+0000");
    heads.push(old_branch);

    let staging = tmp.path().join("staging.git");
    run_git(
        &git,
        tmp.path(),
        &["init", "--quiet", "--bare", "staging.git"],
    );
    let refspecs: Vec<String> = heads
        .iter()
        .map(|head| format!("{head}:{REPLAY_BASE_REF_PREFIX}{head}"))
        .collect();
    let mut push = vec!["push", "--quiet", staging.to_str().unwrap()];
    push.extend(refspecs.iter().map(String::as_str));
    run_git(&git, &repo, &push);

    let branch = GitBranchName::new("agent/topic").unwrap();
    let branch_ref = branch.as_heads_ref();
    run_git(&git, &repo, &["update-ref", &branch_ref, tip.as_str()]);
    let path = tmp.path().join("bundle");
    let create = ["bundle", "create", path.to_str().unwrap(), &branch_ref];
    run_git(&git, &repo, &create);
    let bundle = StagedBundle {
        branch: &branch,
        tip: &tip,
        bytes: &std::fs::read(&path).unwrap(),
    };
    unpack_bundle(&runtime_pointed_at(&repo), &staging, &path, &bundle)
        .await
        .unwrap();
    assert_eq!(rev_parse(&git, &staging, &format!("{tip}^{{commit}}")), tip);
}
