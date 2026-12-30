//! The crash harness's world fixture and full-pipeline approve tests.
//!
//! [`ApproveWorld`] assembles the real broker around the two fakes:
//! the staged push's prerequisite lives in a [`FakeOrigin`] served
//! over dumb HTTP (the prepare fetch is a real `git fetch`), the Git
//! Data API and the token mint are a [`FakeGitHub`] whose model is the
//! oracle's ground truth, the audit DB is **file-backed** (an
//! in-memory DB cannot survive the sweep's reboots), and the staging
//! store, work root and signing key are real. Every test that needs
//! `git` skips when it is absent, matching the suite convention.
//!
//! This module carries the Stage-4 oracles: the first end-to-end
//! *successful* approve through `dispatch_message` (everything prior
//! stopped at a stubbed git), and the counting run that discovers the
//! sweep's upper bound. The single-crash sweep is Stage 5; the
//! double-crash and torn-residue stretch tests (Stage 6) reuse its
//! recovery helpers.

use std::path::PathBuf;

use super::test_support::{InMemorySecretStore, open_session, sample_committer};
use super::*;
use crate::audit::{GitPushApproveAttemptOutcome, GitPushApproveAttemptState, GitPushResolution};
use crate::core::AgentKind;
use crate::core::RepoRef;
use crate::crash_point::{CrashOutcome, CrashPlan, run_until_crash};
use crate::fake_github::FakeGitHub;
use crate::fake_origin::{FakeOrigin, NEW_BRANCH, ORIGIN_NAME, ORIGIN_OWNER};
use crate::git_push_review::ReviewCode;
use crate::signing::WritSigningKey;
use crate::test_support::{broker_state, github_app, required_tool};
use crate::vm_git::{GitBranchName, GitCloneRepo, GitObjectId, VmGitPushMetadata};
use crate::vm_git_bundle::{GitCredentialBoundary, GitSecretEnvVar};

use crate::test_support::ED25519_SIGNING_PEM as SIGNING_PEM;
const INSTALLATION_ID: u64 = 999;
/// The branch that already exists on the origin and on the fake GitHub.
const EXISTING_BRANCH: &str = "main";
pub(super) const OPERATOR: &str = "alice";

/// What the staged push does to its branch. Every crash test runs for both.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum PushShape {
    /// Update an existing branch.
    FastForward,
    /// Create a new branch.
    CreateBranch,
}

impl PushShape {
    pub(super) const ALL: [Self; 2] = [Self::FastForward, Self::CreateBranch];

    fn branch(self) -> &'static str {
        match self {
            Self::FastForward => EXISTING_BRANCH,
            // This name contains a slash, as agents' branch names often do.
            Self::CreateBranch => NEW_BRANCH,
        }
    }
}

/// The real broker wired to the fakes, with one staged push ready to
/// approve. Fields are the handles the sweep's oracle needs.
pub(super) struct ApproveWorld {
    pub(super) state: Arc<BrokerState<InMemorySecretStore>>,
    pub(super) github: FakeGitHub,
    pub(super) origin: FakeOrigin,
    pub(super) request_id: RequestId,
    shape: PushShape,
    /// The audit DB file — reopened across simulated reboots.
    pub(super) audit_path: PathBuf,
    staging_path: PathBuf,
    work_root: PathBuf,
    /// The write allowlist the broker was built with — reused verbatim
    /// when the sweep reboots so policy is identical across the crash.
    writable_repos: Vec<RepoRef>,
    /// Owns staging store, work root and audit DB alike.
    pub(super) _tmp: tempfile::TempDir,
}

impl ApproveWorld {
    /// The staged push's target repo is on the write allowlist, so policy
    /// grants the approve-time mint — the setup every crash-recovery oracle
    /// wants. Use [`start_with_writable_repos`](Self::start_with_writable_repos)
    /// to exercise a policy that denies.
    pub(super) async fn start(shape: PushShape) -> Self {
        let repo: RepoRef = format!("{ORIGIN_OWNER}/{ORIGIN_NAME}").parse().unwrap();
        Self::start_with_writable_repos(shape, vec![repo]).await
    }

    /// As [`start`](Self::start), but with an explicit write allowlist.
    /// The staged push always targets `ORIGIN_OWNER/ORIGIN_NAME`; pass
    /// an allowlist that omits it to build a world whose policy denies
    /// the approve.
    pub(super) async fn start_with_writable_repos(
        shape: PushShape,
        writable_repos: Vec<RepoRef>,
    ) -> Self {
        let origin = FakeOrigin::start().await;
        let github = FakeGitHub::start(ORIGIN_OWNER, ORIGIN_NAME, INSTALLATION_ID).await;
        // The existing branch points to the commit that the bundle builds on.
        // An update starts from here, and a new branch forks from here.
        github.set_ref(EXISTING_BRANCH, origin.prereq().as_str());
        let (trees, blobs) = origin.published_contents();
        github.seed_contents(trees, blobs);

        let tmp = tempfile::tempdir().expect("approve world tempdir");
        let audit_path = tmp.path().join("audit.sqlite3");
        let staging_path = tmp.path().join("staging");
        let work_root = tmp.path().join("promote");
        std::fs::create_dir_all(&work_root).expect("create work root");

        let state = build_state(
            &audit_path,
            &staging_path,
            &work_root,
            &github,
            &origin,
            &writable_repos,
        );

        // Stage the push whose prerequisite the origin serves and
        // whose bundle the origin built: receipt and world agree by
        // construction.
        let session_id = open_session(&state).await;
        let request_id = RequestId::new();
        let repo: GitCloneRepo = format!("{ORIGIN_OWNER}/{ORIGIN_NAME}").parse().unwrap();
        let branch: GitBranchName = shape.branch().parse().unwrap();
        let (expected_remote_head, bundle) = match shape {
            PushShape::FastForward => (Some(origin.prereq().clone()), origin.bundle_bytes()),
            PushShape::CreateBranch => (None, origin.full_history_bundle_bytes()),
        };
        let bundle = bundle.to_vec();
        let metadata = VmGitPushMetadata::new(
            repo.clone(),
            branch.clone(),
            expected_remote_head.clone(),
            origin.tip().clone(),
        );
        let staging = state.staging_store.as_ref().unwrap().clone();
        tokio::task::spawn_blocking(move || {
            staging
                .stage(
                    request_id,
                    UnixMillis::from_millis(1_700_000_040_000),
                    metadata,
                    bundle,
                )
                .unwrap();
        })
        .await
        .unwrap();
        state
            .audit
            .record_git_push_request(&crate::audit::GitPushRequestRecord {
                push_request_id: request_id,
                session_id,
                received_at: UnixMillis::from_millis(1_700_000_040_500),
                repo,
                branch,
                expected_remote_head,
                new_head: origin.tip().clone(),
                correlation_id: None,
            })
            .unwrap();
        state
            .audit
            .record_git_push_outcome(&crate::audit::GitPushOutcomeRecord {
                push_request_id: request_id,
                completed_at: UnixMillis::from_millis(1_700_000_040_500),
                result: crate::audit::GitPushOutcomeResult::Staged,
                github_status: None,
                message: "staged for operator review",
            })
            .unwrap();

        Self {
            state,
            github,
            origin,
            request_id,
            shape,
            audit_path,
            staging_path,
            work_root,
            writable_repos,
            _tmp: tmp,
        }
    }

    /// The branch that the staged push changes.
    pub(super) fn branch(&self) -> &'static str {
        self.shape.branch()
    }

    /// Where the branch is before anything is published. `None` means that it
    /// doesn't exist.
    pub(super) fn baseline(&self) -> Option<String> {
        match self.shape {
            PushShape::FastForward => Some(self.origin.prereq().as_str().to_string()),
            PushShape::CreateBranch => None,
        }
    }

    /// How many times the branch has changed since then.
    fn publishes(&self) -> usize {
        let seeded = usize::from(self.baseline().is_some());
        self.github.ref_history(self.branch()).len() - seeded
    }

    /// Approve the push, having reviewed the one commit that it adds.
    pub(super) fn approve_message(&self) -> ClientMessage {
        let code = ReviewCode::new(self.request_id, std::slice::from_ref(self.origin.tip()));
        self.approve_message_with(Review::Reviewed(code))
    }

    fn approve_message_with(&self, review: Review) -> ClientMessage {
        ClientMessage::ApproveStagedPush {
            request_id: self.request_id,
            operator: OPERATOR.into(),
            review,
        }
    }

    /// Ask what the push changes. Return the log, the commits that GitHub
    /// already has and the review code.
    async fn show_changes(&self) -> (String, Vec<GitObjectId>, ReviewCode) {
        let msg = ClientMessage::ShowStagedPushChanges {
            request_id: self.request_id,
        };
        match dispatch_message(msg, &self.state).await {
            ServerMessage::StagedPushChanges {
                log,
                already_published,
                code,
                ..
            } => (String::from_utf8(log).unwrap(), already_published, code),
            other => panic!("{other:?}"),
        }
    }

    /// The requests that could have changed something on GitHub.
    fn writes(&self) -> Vec<crate::fake_github::RequestRecord> {
        let mut requests = self.github.requests();
        requests.retain(|r| r.method != "GET" && !r.path.ends_with("/access_tokens"));
        requests
    }

    /// A fresh broker over the same durable stores — the "rebooted
    /// daemon" the sweep retries through. The crashed broker's state
    /// stays alive in the world (as a crashed process's kernel
    /// resources would not, but its *disk* state is what matters and
    /// that is shared by path).
    pub(super) fn rebooted_state(&self) -> Arc<BrokerState<InMemorySecretStore>> {
        build_state(
            &self.audit_path,
            &self.staging_path,
            &self.work_root,
            &self.github,
            &self.origin,
            &self.writable_repos,
        )
    }
}

fn build_state(
    audit_path: &std::path::Path,
    staging_path: &std::path::Path,
    work_root: &std::path::Path,
    github: &FakeGitHub,
    origin: &FakeOrigin,
    writable_repos: &[RepoRef],
) -> Arc<BrokerState<InMemorySecretStore>> {
    let git = required_tool("git");
    let promote_runtime = crate::git_push_promote::PromoteRuntimeConfig::new(
        git,
        origin.clone_base_url(),
        GitCredentialBoundary::new(
            PathBuf::from("/usr/local/bin/fake-askpass"),
            GitSecretEnvVar::new("WRIT_GIT_TOKEN").unwrap(),
        )
        .unwrap(),
        work_root.to_path_buf(),
        std::time::Duration::from_secs(30),
    )
    .expect("promote runtime config");

    let secrets = InMemorySecretStore::default();
    let mut apps = github_app(&secrets, AgentKind::Claude, &github.uri(), ORIGIN_OWNER);
    apps.get_mut(&AgentKind::Claude).unwrap().installation_id = INSTALLATION_ID;
    let mut state = broker_state(secrets, apps);
    state.audit = Arc::new(AuditLog::open(audit_path).expect("file-backed audit DB opens"));
    state.policy.writable_repos = writable_repos.to_vec();
    state.staging_store = Some(Arc::new(
        GitPushStagingStore::open(staging_path.to_path_buf()).expect("staging store opens"),
    ));
    state.commit_publisher = Some(Arc::new(CommitPublisher {
        committer: sample_committer(),
        signing_key: WritSigningKey::from_openssh_pem(SIGNING_PEM).unwrap(),
    }));
    state.promote_runtime = Some(Arc::new(promote_runtime));
    Arc::new(state)
}

/// Stage-4 oracle, part 1: the whole pipeline — real staging fetch
/// over the origin's dumb HTTP, real unbundle/plan/walk, uploads and
/// publish against the fake GitHub — succeeds through the public
/// handler, and every layer agrees on the outcome: the wire reply, the
/// fake's ref (moved exactly once, to the reply's tip), and the audit
/// log (Resolved(Succeeded) whose resolution mint matches the v7
/// ledger).
#[tokio::test]
async fn approve_pipeline_succeeds_end_to_end_against_fake_github() {
    for shape in PushShape::ALL {
        approve_pipeline_succeeds_end_to_end(shape).await;
    }
}

async fn approve_pipeline_succeeds_end_to_end(shape: PushShape) {
    let world = ApproveWorld::start(shape).await;

    let resp = dispatch_message(world.approve_message(), &world.state).await;
    let ServerMessage::StagedPushApproved {
        request_id,
        new_app_tip,
    } = resp
    else {
        panic!("expected StagedPushApproved for {shape:?}, got {resp:?}");
    };
    assert_eq!(request_id, world.request_id);

    // The fake's ground truth agrees with the wire reply.
    assert_eq!(
        world.github.ref_of(world.branch()).unwrap(),
        new_app_tip.as_str(),
    );
    assert_eq!(world.publishes(), 1, "exactly one publish");
    assert_eq!(world.github.ref_write_requests().len(), 1);
    // We should only upload what the push changed: one commit, the file it
    // edits, and the two directories that contain it. GitHub already has
    // everything else, even if the bundle contains the whole history.
    let created = |kind: &str| {
        let requests = world.github.requests();
        requests.iter().filter(|r| r.path.ends_with(kind)).count()
    };
    assert_eq!(
        [
            created("/git/commits"),
            created("/git/trees"),
            created("/git/blobs")
        ],
        [1, 2, 1],
        "only unpublished objects are uploaded",
    );
    if shape == PushShape::CreateBranch {
        assert_eq!(
            world.github.ref_history(EXISTING_BRANCH),
            vec![world.origin.prereq().as_str().to_string()],
            "creating a branch must not move the one it grew from",
        );
    }

    // And so does the audit log.
    let attempts = world
        .state
        .audit
        .approve_attempts_for_push(world.request_id)
        .unwrap();
    assert_eq!(attempts.len(), 1);
    let GitPushApproveAttemptState::Resolved {
        outcome:
            GitPushApproveAttemptOutcome::Succeeded {
                new_app_tip: audited,
            },
        mint,
        ..
    } = &attempts[0].state
    else {
        panic!("expected Resolved(Succeeded), got {:?}", attempts[0].state);
    };
    assert_eq!(audited, &new_app_tip);
    let ledger = world
        .state
        .audit
        .attempt_recorded_mint(attempts[0].attempt_id)
        .unwrap()
        .expect("the approve minted, so the ledger has a row");
    assert_eq!(*mint, Some(ledger));
    let resolution = world
        .state
        .audit
        .get_git_push(world.request_id)
        .unwrap()
        .unwrap()
        .resolution
        .expect("approved push has a resolution row");
    let GitPushResolution::Approved(resolution_mint) = resolution.decision else {
        panic!("expected Approved, got {:?}", resolution.decision);
    };
    assert_eq!(resolution_mint.jti, ledger.jti);
}

/// The write allowlist (`policy.writable_repos`) must gate the
/// *approve* route, not only the live-credential route. A staged push
/// carries the exact capability the operator is being asked to
/// authorise — `VmGitPushMetadata::authorization_request()` yields
/// `Contents { Write, repo }` — and `policy::decide` denies writes to
/// a repo that is not on the allowlist. The clone path routes its
/// request through `policy::decide` and honours that; the approve path
/// built its `contents:write` scope by hand and minted directly, so an
/// operator could approve a guest-originated push to any *installed*
/// repo regardless of policy.
///
/// This asserts the invariant against the fake GitHub's ground truth:
/// approving an off-allowlist push mints no installation token, issues
/// no branch PATCH, leaves the branch where the lease was taken, and
/// does not report success.
#[tokio::test]
async fn approve_of_push_to_non_writable_repo_is_denied() {
    // The staged push targets `ORIGIN_OWNER/ORIGIN_NAME`; the allowlist
    // deliberately names a *different* repo under the same installation
    // (which the coarse installation-owner check in the minter would
    // still let a token be minted for). `policy::decide` denies writes
    // to the staged repo under this policy, and the approve path must
    // reach the same verdict.
    let other: RepoRef = format!("{ORIGIN_OWNER}/some-other-repo").parse().unwrap();
    for shape in PushShape::ALL {
        approve_is_denied(
            ApproveWorld::start_with_writable_repos(shape, vec![other.clone()]).await,
        )
        .await;
    }
}

async fn approve_is_denied(world: ApproveWorld) {
    let resp = dispatch_message(world.approve_message(), &world.state).await;

    // The security-critical fact: no installation token was minted for
    // the off-allowlist repo. A mint is a `POST` to
    // `/app/installations/{id}/access_tokens`, and the fake records
    // every request it serves.
    let minted = world
        .github
        .requests()
        .iter()
        .any(|r| r.method == "POST" && r.path.ends_with("/access_tokens"));
    assert!(
        !minted,
        "approve minted a token for a repo denied by writable_repos: {resp:?}",
    );

    // Corollaries at the Git Data API: no branch update was attempted,
    // and the branch still sits at the lease baseline.
    assert!(
        world.github.ref_write_requests().is_empty(),
        "approve issued a branch PATCH for a policy-denied repo: {resp:?}",
    );
    assert_eq!(
        world.github.ref_of(world.branch()),
        world.baseline(),
        "the branch moved despite the push being denied by policy: {resp:?}",
    );

    // And the operator's approve did not report success.
    assert!(
        !matches!(resp, ServerMessage::StagedPushApproved { .. }),
        "approve of a non-writable repo returned success: {resp:?}",
    );
}

/// Stage-4 oracle, part 2: a counting run over the same approve
/// discovers the sweep's upper bound. The assertion is a floor, not an
/// exact count, so adding a point is not a test-breaking event — the
/// names are printed on failure to make a shrinkage legible.
#[tokio::test]
async fn counting_run_reports_the_sweeps_upper_bound() {
    for shape in PushShape::ALL {
        let world = ApproveWorld::start(shape).await;

        let plan = CrashPlan::count();
        let resp = run_until_crash(
            &plan,
            dispatch_message(world.approve_message(), &world.state),
        )
        .await
        .expect_completed("counting mode must not crash");
        assert!(
            matches!(resp, ServerMessage::StagedPushApproved { .. }),
            "counting mode must not perturb the {shape:?} pipeline: {resp:?}",
        );
        assert!(
            plan.points_passed() >= 12,
            "expected at least the 13 instrumented boundaries for {shape:?}, saw {} ({:?})",
            plan.points_passed(),
            plan.names(),
        );
    }
}

/// One counting run over a fresh world: the sweep's upper bound `N`
/// and the point names (for labels). `None` when `git` is absent.
pub(super) async fn count_points(shape: PushShape) -> (usize, Vec<&'static str>) {
    let world = ApproveWorld::start(shape).await;
    let plan = CrashPlan::count();
    let resp = run_until_crash(
        &plan,
        dispatch_message(world.approve_message(), &world.state),
    )
    .await
    .expect_completed("counting run must complete");
    // If the approval had been refused, it would have reached few of these
    // points or none, and the crash tests wouldn't be testing anything.
    assert!(
        matches!(resp, ServerMessage::StagedPushApproved { .. }),
        "the counted {shape:?} run must publish, got {resp:?}",
    );
    let n = plan.points_passed();
    let names = plan.names();
    assert_eq!(names.len(), n);
    (n, names)
}

/// Everything the sweep needs to know about a world after a crash and
/// reboot: the reopened audit log, reconciled, with the invariants
/// I-A (recovery totality) already asserted.
async fn reboot_and_reconcile(world: &ApproveWorld, label: &str) -> AuditLog {
    let audit = AuditLog::open(&world.audit_path).expect("rebooted audit DB opens");
    crate::boot_reconcile::reconcile_pending_approve_attempts(&audit, UnixMillis::now())
        .unwrap_or_else(|err| panic!("boot reconcile failed at {label}: {err}"));

    // I-A: recovery totality. No attempt survives reconcile as
    // `Started`, and any attempt whose mint the v7 ledger recorded
    // carries exactly that mint in whatever state it is now in.
    let attempts = audit.approve_attempts_for_push(world.request_id).unwrap();
    assert!(
        !attempts.is_empty(),
        "the crashed approve started an attempt ({label})"
    );
    for attempt in &attempts {
        assert!(
            !matches!(attempt.state, GitPushApproveAttemptState::Started),
            "I-A: Started attempt survived boot reconcile at {label}",
        );
        if let Some(ledger) = audit.attempt_recorded_mint(attempt.attempt_id).unwrap() {
            match &attempt.state {
                GitPushApproveAttemptState::Uncertain { mint } => assert_eq!(
                    *mint, ledger,
                    "I-A: Uncertain mint diverged from ledger at {label}",
                ),
                GitPushApproveAttemptState::Resolved { mint, .. } => assert_eq!(
                    *mint,
                    Some(ledger),
                    "I-A: resolved attempt lost its ledger mint at {label}",
                ),
                GitPushApproveAttemptState::Started => unreachable!("asserted above"),
            }
        }
    }
    audit
}

/// The operator playbook's first step after a reboot, as
/// [`unblock_retry`] resolves it.
enum RecoveryStep {
    /// The joint success TX had already landed; the push is terminal.
    AlreadyApproved,
    /// The crashed attempt's PATCH had landed; the operator reconciled
    /// it `Applied` — terminal.
    ReconciledApplied,
    /// No publish happened (possibly established by a `NotApplied`
    /// reconciliation of an `Uncertain` survivor); a plain retry is
    /// now unblocked.
    RetryUnblocked,
}

/// Follow the operator playbook one step: read the resolution if the
/// joint TX landed; otherwise reconcile an `Eligible` survivor with
/// the verdict the fake's *actual branch* dictates (`Applied` when the
/// crashed attempt's PATCH landed, `NotApplied` when it provably did
/// not); otherwise the push is already retryable.
fn unblock_retry(world: &ApproveWorld, audit: &AuditLog, label: &str) -> RecoveryStep {
    let entry = audit.get_git_push(world.request_id).unwrap().unwrap();
    if let Some(resolution) = entry.resolution {
        assert!(
            matches!(resolution.decision, GitPushResolution::Approved(_)),
            "a crash mid-approve must never leave a non-approved resolution at {label}",
        );
        return RecoveryStep::AlreadyApproved;
    }
    match audit
        .classify_reconciliation_target(world.request_id)
        .unwrap()
    {
        crate::audit::ReconciliationTarget::Eligible {
            attempt_id: supersedes,
        } => {
            let current = world.github.ref_of(world.branch());
            if current == world.baseline() {
                audit
                    .record_reconciliation_attempt_not_applied(
                        ApproveAttemptId::new(),
                        supersedes,
                        OPERATOR,
                        "fake's branch never moved",
                        UnixMillis::now(),
                    )
                    .unwrap_or_else(|err| panic!("NotApplied must land at {label}: {err}"));
                RecoveryStep::RetryUnblocked
            } else {
                let current = current.expect("a publish leaves the branch in place");
                audit
                    .record_reconciliation_attempt_applied(
                        ApproveAttemptId::new(),
                        supersedes,
                        &current.parse().unwrap(),
                        OPERATOR,
                        "confirmed against the fake's branch",
                        UnixMillis::now(),
                    )
                    .unwrap_or_else(|err| panic!("Applied must land at {label}: {err}"));
                RecoveryStep::ReconciledApplied
            }
        }
        crate::audit::ReconciliationTarget::NothingToReconcile
        | crate::audit::ReconciliationTarget::NoAttempts => RecoveryStep::RetryUnblocked,
        crate::audit::ReconciliationTarget::AttemptInFlight => {
            panic!("boot reconcile left an in-flight attempt at {label}")
        }
    }
}

/// Drive a rebooted world the rest of the way to an approved publish:
/// one [`unblock_retry`] step, then a crash-free retry if one is
/// needed. In particular no crash residue (staging dirs, ledger rows)
/// may block the retry.
async fn drive_to_approved(world: &ApproveWorld, audit: &AuditLog, label: &str) {
    match unblock_retry(world, audit, label) {
        RecoveryStep::AlreadyApproved | RecoveryStep::ReconciledApplied => {}
        RecoveryStep::RetryUnblocked => {
            let rebooted = world.rebooted_state();
            let resp = dispatch_message(world.approve_message(), &rebooted).await;
            assert!(
                matches!(resp, ServerMessage::StagedPushApproved { .. }),
                "retry after recovery at {label} must succeed, got {resp:?}",
            );
        }
    }
}

/// I-D, single publish: recovery ends with exactly one approved
/// resolution, exactly one succeeded attempt, exactly one PATCH and
/// exactly one ref movement — and the fake's ref sits at the succeeded
/// attempt's tip. Counted against the fake's ground truth, however
/// many crashes and retries the world went through.
fn assert_single_publish(world: &ApproveWorld, label: &str) {
    let audit = AuditLog::open(&world.audit_path).unwrap();
    let entry = audit.get_git_push(world.request_id).unwrap().unwrap();
    let resolution = entry
        .resolution
        .unwrap_or_else(|| panic!("no resolution after recovery at {label}"));
    assert!(
        matches!(resolution.decision, GitPushResolution::Approved(_)),
        "I-D: recovery must end approved at {label}",
    );
    let tips: Vec<String> = audit
        .approve_attempts_for_push(world.request_id)
        .unwrap()
        .iter()
        .filter_map(|a| match &a.state {
            GitPushApproveAttemptState::Resolved {
                outcome: GitPushApproveAttemptOutcome::Succeeded { new_app_tip },
                ..
            } => Some(new_app_tip.as_str().to_string()),
            _ => None,
        })
        .collect();
    assert_eq!(
        tips.len(),
        1,
        "I-D: exactly one succeeded attempt at {label}"
    );
    assert_eq!(
        world.github.ref_write_requests().len(),
        1,
        "I-D: exactly one PATCH at {label}"
    );
    assert_eq!(
        world.publishes(),
        1,
        "I-D: exactly one ref movement at {label}"
    );
    assert_eq!(
        world.github.ref_of(world.branch()).unwrap(),
        tips[0],
        "I-D: the fake's ref must sit at the published tip at {label}"
    );
}

/// The single-crash sweep, retry scenario (DESIGN §6, invariants
/// I-A…I-D). One counting run discovers the upper bound `N`; each
/// `k ∈ 0..N` then gets a fresh world, a crash at point `k`, a reboot
/// with boot reconcile, and a drive to exactly one approved publish —
/// by plain retry when the crash was provably pre-PATCH, by operator
/// reconciliation when the PATCH had already reached the fake.
#[tokio::test]
async fn crash_sweep_every_index_recovers_to_one_approved_publish() {
    crash_sweep_recovers(PushShape::FastForward).await;
}

/// The same test for a push that creates a branch. What's uncertain after a
/// crash is now whether the branch exists.
#[tokio::test]
async fn crash_sweep_of_branch_creation_recovers_to_one_approved_publish() {
    crash_sweep_recovers(PushShape::CreateBranch).await;
}

async fn crash_sweep_recovers(shape: PushShape) {
    let (_, names) = count_points(shape).await;

    let mut saw_pre_patch = false;
    let mut saw_post_patch = false;
    for (k, &name) in names.iter().enumerate() {
        let label = format!("k={k} ({name})");
        let world = ApproveWorld::start(shape).await;
        let plan = CrashPlan::crash_at(k);
        let (index, _) = run_until_crash(
            &plan,
            dispatch_message(world.approve_message(), &world.state),
        )
        .await
        .expect_crashed("k is within the counted range");
        assert_eq!(index, k);

        let audit = reboot_and_reconcile(&world, &label).await;

        // Classify pre- vs post-PATCH from the fake's request log —
        // the ground truth, not the audit log under test.
        let patches_from_crashed_attempt = world.github.ref_write_requests().len();
        if patches_from_crashed_attempt == 0 {
            saw_pre_patch = true;
            // I-B: pre-PATCH truth. The branch is untouched. Whether
            // reject is *permitted* depends on the broker's weaker
            // knowledge: a crash between the Uncertain TX and the
            // PATCH leaves an Uncertain row the broker cannot
            // distinguish from a sent PATCH, so it conservatively
            // quarantines. Reject is allowed exactly when the crashed
            // attempt never reached Uncertain.
            assert_eq!(
                world.github.ref_of(world.branch()),
                world.baseline(),
                "I-B: branch moved without a PATCH at k={k} ({name})",
            );
            assert_eq!(world.publishes(), 0);
            let uncertain_survivor = audit
                .approve_attempts_for_push(world.request_id)
                .unwrap()
                .iter()
                .any(|a| matches!(a.state, GitPushApproveAttemptState::Uncertain { .. }));
            assert_eq!(
                audit
                    .reject_blocker_for_push(world.request_id)
                    .unwrap()
                    .is_none(),
                !uncertain_survivor,
                "I-B: reject permission must mirror the Uncertain quarantine at k={k} ({name})",
            );
        } else {
            saw_post_patch = true;
            // I-C: the fake applies a received PATCH atomically, so the
            // ref must show the movement the audit log is uncertain
            // about (or certain of, if the crash landed even later).
            assert!(
                world.publishes() >= 1,
                "I-C: a PATCH was received but the ref never moved at k={k} ({name})",
            );
        }

        // Scenario A: drive to completion (the operator playbook:
        // reconcile per the fake's ground truth, then retry if no
        // publish happened), then I-D.
        drive_to_approved(&world, &audit, &label).await;
        assert_single_publish(&world, &label);
    }

    // Meta-check: the sweep must straddle the PATCH, or the classifier
    // has silently degenerated and half the invariants never ran.
    assert!(
        saw_pre_patch && saw_post_patch,
        "sweep must observe both pre- and post-PATCH crashes \
         (pre: {saw_pre_patch}, post: {saw_post_patch})",
    );
}

/// The single-crash sweep, reject scenario. After every crash and
/// reboot the operator tries to *reject* instead: permitted (and
/// final) when the crash was provably pre-PATCH, refused while the
/// attempt is quarantined, and "already resolved" once the crash
/// landed after the joint TX or a reconciliation acknowledged the
/// applied PATCH.
#[tokio::test]
async fn crash_sweep_reject_is_permitted_exactly_when_the_patch_provably_never_fired() {
    crash_sweep_reject(PushShape::FastForward).await;
}

#[tokio::test]
async fn crash_sweep_of_branch_creation_permits_reject_exactly_when_nothing_was_published() {
    crash_sweep_reject(PushShape::CreateBranch).await;
}

async fn crash_sweep_reject(shape: PushShape) {
    let (_, names) = count_points(shape).await;

    for (k, &name) in names.iter().enumerate() {
        let world = ApproveWorld::start(shape).await;
        let plan = CrashPlan::crash_at(k);
        run_until_crash(
            &plan,
            dispatch_message(world.approve_message(), &world.state),
        )
        .await
        .expect_crashed("k is within the counted range");

        let audit = reboot_and_reconcile(&world, &format!("k={k} ({name})")).await;
        let already_resolved = audit
            .get_git_push(world.request_id)
            .unwrap()
            .unwrap()
            .resolution
            .is_some();
        let patched = !world.github.ref_write_requests().is_empty();

        let rebooted = world.rebooted_state();
        let reject = ClientMessage::RejectStagedPush {
            request_id: world.request_id,
            operator: OPERATOR.into(),
            reason: RejectionReason::try_new("sweep reject").unwrap(),
        };
        let resp = dispatch_message(reject.clone(), &rebooted).await;

        let uncertain_survivor = audit
            .approve_attempts_for_push(world.request_id)
            .unwrap()
            .iter()
            .any(|a| matches!(a.state, GitPushApproveAttemptState::Uncertain { .. }));

        if already_resolved {
            assert!(
                matches!(resp, ServerMessage::StagedPushAlreadyResolved { .. }),
                "post-TX crash: reject must see the resolution at k={k} ({name}), got {resp:?}",
            );
        } else if !patched && !uncertain_survivor {
            // I-B: the PATCH provably never fired and the broker knows
            // it, so the operator can change their mind — and the
            // branch must never move.
            assert!(
                matches!(resp, ServerMessage::StagedPushRejected { .. }),
                "pre-PATCH crash: reject must land at k={k} ({name}), got {resp:?}",
            );
            assert_eq!(
                world.github.ref_of(world.branch()),
                world.baseline(),
                "rejected push must leave the branch untouched at k={k} ({name})",
            );
        } else if !patched {
            // The Uncertain-but-no-PATCH window: the broker cannot
            // prove what ground truth knows, so reject is refused
            // until the operator reconciles NotApplied — after which
            // reject lands and the branch has never moved.
            assert!(
                matches!(resp, ServerMessage::Error { .. }),
                "Uncertain survivor must refuse reject at k={k} ({name}), got {resp:?}",
            );
            let crate::audit::ReconciliationTarget::Eligible {
                attempt_id: supersedes,
            } = audit
                .classify_reconciliation_target(world.request_id)
                .unwrap()
            else {
                panic!("Uncertain survivor must be reconcilable at k={k} ({name})");
            };
            audit
                .record_reconciliation_attempt_not_applied(
                    ApproveAttemptId::new(),
                    supersedes,
                    OPERATOR,
                    "fake's branch never moved",
                    UnixMillis::now(),
                )
                .unwrap();
            let resp = dispatch_message(reject, &world.rebooted_state()).await;
            assert!(
                matches!(resp, ServerMessage::StagedPushRejected { .. }),
                "post-NotApplied reject must land at k={k} ({name}), got {resp:?}",
            );
            assert_eq!(
                world.github.ref_of(world.branch()),
                world.baseline(),
                "rejected push must leave the branch untouched at k={k} ({name})",
            );
        } else {
            // I-C: quarantined. Reject is refused until an operator
            // reconciles; the fake shows the PATCH applied, so the
            // verdict is Applied, after which reject reports the push
            // as already (approvingly) resolved.
            assert!(
                matches!(resp, ServerMessage::Error { .. }),
                "quarantined push must refuse reject at k={k} ({name}), got {resp:?}",
            );
            let crate::audit::ReconciliationTarget::Eligible {
                attempt_id: supersedes,
            } = audit
                .classify_reconciliation_target(world.request_id)
                .unwrap()
            else {
                panic!("quarantined push must be reconcilable at k={k} ({name})");
            };
            let current = world.github.ref_of(world.branch()).unwrap();
            audit
                .record_reconciliation_attempt_applied(
                    ApproveAttemptId::new(),
                    supersedes,
                    &current.parse().unwrap(),
                    OPERATOR,
                    "confirmed against the fake's branch",
                    UnixMillis::now(),
                )
                .unwrap();
            let resp = dispatch_message(reject, &world.rebooted_state()).await;
            assert!(
                matches!(resp, ServerMessage::StagedPushAlreadyResolved { .. }),
                "post-reconciliation reject must see the resolution at k={k} ({name}), \
                 got {resp:?}",
            );
        }
    }
}

/// Stage 6, double crash (DESIGN §7): crash at `k₁`, reboot, follow
/// the operator playbook one step; if that step is a retry, crash the
/// retry at `k₂`; reboot; finish. The invariants are state-based, not
/// trace-based, so they are unchanged — that is the point of writing
/// them that way. Sampled rather than swept: the full `N²` grid costs
/// too many subprocess-heavy runs for `cargo test`; 32 proptest cases
/// keep the property honest without the bill.
#[test]
fn double_crash_sampled_pairs_recover_to_one_approved_publish() {
    use proptest::prelude::any;
    use proptest::sample::{Index, select};
    use proptest::test_runner::{Config, TestRunner};

    let rt = tokio::runtime::Runtime::new().expect("tokio runtime");
    let points = PushShape::ALL.map(|shape| (shape, rt.block_on(count_points(shape)).0));

    let mut config = Config::with_cases(32);
    config.source_file = Some(file!());
    // This runner drives an async case on the shared `rt` above, so it
    // must execute in-process. `Config::with_cases` inherits `fork` /
    // `timeout` from the environment (`PROPTEST_FORK`, `PROPTEST_TIMEOUT`),
    // and both fork the case into a subprocess that re-enters the test
    // binary rather than this closure — meaningless here. Forcing them
    // off keeps the runtime test honest under any env, and sidesteps the
    // `Must supply test_name when forking enabled` panic a hand-built
    // config (no `test_name`) would otherwise hit.
    config.fork = false;
    config.timeout = 0;
    let mut runner = TestRunner::new(config);
    runner
        .run(
            &(select(points.to_vec()), any::<Index>(), any::<Index>()),
            |((shape, n), k1, k2)| {
                rt.block_on(double_crash_case(shape, k1.index(n), k2.index(n)));
                Ok(())
            },
        )
        .unwrap_or_else(|err| panic!("double-crash property failed: {err}"));
}

async fn double_crash_case(shape: PushShape, k1: usize, k2: usize) {
    let label = format!("{shape:?}, k1={k1}, k2={k2}");
    let world = ApproveWorld::start(shape).await;
    let plan = CrashPlan::crash_at(k1);
    run_until_crash(
        &plan,
        dispatch_message(world.approve_message(), &world.state),
    )
    .await
    .expect_crashed("k1 is within the counted range");
    let audit = reboot_and_reconcile(&world, &label).await;

    match unblock_retry(&world, &audit, &label) {
        RecoveryStep::AlreadyApproved | RecoveryStep::ReconciledApplied => {
            // The first crash landed post-publish; there is nothing
            // left for the second crash to interrupt.
        }
        RecoveryStep::RetryUnblocked => {
            let plan = CrashPlan::crash_at(k2);
            match run_until_crash(
                &plan,
                dispatch_message(world.approve_message(), &world.rebooted_state()),
            )
            .await
            {
                CrashOutcome::Completed(resp) => {
                    // `k₂` lay past the retry's last point.
                    assert!(
                        matches!(resp, ServerMessage::StagedPushApproved { .. }),
                        "uncrashed retry must succeed at {label}, got {resp:?}",
                    );
                }
                CrashOutcome::Crashed { .. } => {
                    let audit = reboot_and_reconcile(&world, &label).await;
                    drive_to_approved(&world, &audit, &label).await;
                }
            }
        }
    }
    assert_single_publish(&world, &label);
}

/// Stage 6, torn residue (DESIGN §7): a real crash can tear the
/// staging dir's files, not just abandon them — SQLite's transactions
/// give the audit store torn-write freedom, but the filesystem has no
/// such shield. After every staging-phase crash, corrupt the residue
/// two ways (truncate the bundle; empty the directory) and the
/// recovery must not notice: attempt-keyed staging dirs mean nothing
/// ever reads a dead attempt's directory.
#[tokio::test]
async fn torn_staging_residue_never_blocks_the_retry() {
    // One kind of push is enough here, because both create the directory in the
    // same way.
    let shape = PushShape::FastForward;
    let (_, names) = count_points(shape).await;

    #[derive(Clone, Copy, Debug)]
    enum Tear {
        TruncateBundle,
        EmptyDir,
    }

    let staging_indices: Vec<usize> = names
        .iter()
        .enumerate()
        .filter(|(_, name)| name.starts_with("prepare::"))
        .map(|(k, _)| k)
        .collect();
    assert!(
        staging_indices.len() >= 6,
        "the staging phase has six instrumented steps, saw {names:?}",
    );
    for &k in &staging_indices {
        for tear in [Tear::TruncateBundle, Tear::EmptyDir] {
            let label = format!("k={k} ({}), {tear:?}", names[k]);
            let world = ApproveWorld::start(shape).await;
            let plan = CrashPlan::crash_at(k);
            run_until_crash(
                &plan,
                dispatch_message(world.approve_message(), &world.state),
            )
            .await
            .expect_crashed("k is within the counted range");

            // The crash abandoned the attempt's staging dir; tear it.
            let approve_root = world.work_root.join("approve");
            let dirs: Vec<PathBuf> = std::fs::read_dir(&approve_root)
                .unwrap_or_else(|err| panic!("staging root must exist after {label}: {err}"))
                .map(|entry| entry.unwrap().path())
                .collect();
            assert!(
                !dirs.is_empty(),
                "a staging-phase crash leaves residue at {label}",
            );
            for dir in &dirs {
                match tear {
                    Tear::TruncateBundle => {
                        std::fs::write(dir.join("staged.bundle"), b"").unwrap();
                    }
                    Tear::EmptyDir => {
                        for entry in std::fs::read_dir(dir).unwrap() {
                            let path = entry.unwrap().path();
                            if path.is_dir() {
                                std::fs::remove_dir_all(&path).unwrap();
                            } else {
                                std::fs::remove_file(&path).unwrap();
                            }
                        }
                    }
                }
            }

            let audit = reboot_and_reconcile(&world, &label).await;
            drive_to_approved(&world, &audit, &label).await;
            assert_single_publish(&world, &label);
        }
    }
}

/// A published commit uses writ as the committer and keeps the agent's author
/// and message. It credits every model that the broker saw working on the
/// change, once each, in the order they were first used. Models that the
/// session only used after the push aren't included.
#[tokio::test]
async fn a_published_commit_is_committed_by_writ_and_credits_the_models_used() {
    use crate::audit::{
        ClaudeProxyAuditDecision, ClaudeProxyAuditRoute, ClaudeProxyAuditTable,
        ClaudeProxyOutcomeRecord, ClaudeProxyRequestRecord,
    };
    use crate::core::ModelId;

    let world = ApproveWorld::start(PushShape::FastForward).await;
    let pushed = world
        .state
        .audit
        .get_git_push(world.request_id)
        .unwrap()
        .unwrap();
    for (model, status, after_push) in [
        ("claude-haiku-5-5-20261001", 200, -4),
        ("claude-opus-5-6", 200, -3),
        ("claude-haiku-5-5-20261001", 200, -2),
        ("claude-fable-5-2", 529, -1),
        ("claude-sonnet-5-6", 200, 1),
    ] {
        let model = ModelId::try_new(model).unwrap();
        let request_id = RequestId::new();
        let at = UnixMillis::from_millis(pushed.received_at.as_millis() + after_push);
        world
            .state
            .audit
            .record_effect_coalesced::<ClaudeProxyAuditTable>(
                &ClaudeProxyRequestRecord {
                    request_id,
                    session_id: pushed.session_id,
                    received_at: at,
                    method: "POST",
                    target: "/anthropic/v1/messages",
                    route: ClaudeProxyAuditRoute::Messages,
                    decision: &ClaudeProxyAuditDecision::Allow,
                    model: Some(&model),
                },
                &ClaudeProxyOutcomeRecord {
                    request_id,
                    completed_at: at,
                    http_status: status,
                    upstream_url: Some("https://api.example.invalid/v1/messages"),
                    upstream_status: Some(status),
                    response_bytes: 1,
                    error: None,
                },
            )
            .unwrap();
    }

    let resp = dispatch_message(world.approve_message(), &world.state).await;
    assert!(
        matches!(resp, ServerMessage::StagedPushApproved { .. }),
        "{resp:?}"
    );

    let [commit] = &world.github.commit_bodies()[..] else {
        panic!("one commit was pushed");
    };
    assert_eq!(commit["committer"]["name"], "Writ Operator");
    assert_eq!(commit["committer"]["email"], "operator@example.invalid");
    assert_eq!(commit["author"]["email"], "test@example.invalid");
    assert_eq!(
        commit["message"],
        "feature\n\n\
         Co-Authored-By: Claude Haiku 5.5 <noreply@anthropic.com>\n\
         Co-Authored-By: Claude Opus 5.6 <noreply@anthropic.com>\n",
    );
}

/// Showing a push lists the commits that approving it would publish. This is true
/// both for updating a branch and for creating one. It changes nothing on GitHub,
/// records a session in the audit log and closes it, and removes its temporary
/// directory.
#[tokio::test]
async fn the_changes_shown_are_what_approving_publishes() {
    for shape in PushShape::ALL {
        let world = ApproveWorld::start(shape).await;
        let (log, already_published, code) = world.show_changes().await;
        assert_eq!(shown_commits(&log), [world.origin.tip().as_str()]);
        assert_eq!(already_published, []);
        assert!(log.contains("\n    feature\n"), "{log}");
        assert!(log.contains("\n-before\n+after\n"), "{log}");
        assert!(!log.contains("unchanged"), "{log}");

        let writes = world.writes();
        assert!(writes.is_empty(), "showing must change nothing: {writes:?}");
        let mints = world.github.requests();
        let mints = mints.iter().filter(|r| r.path.ends_with("/access_tokens"));
        assert_eq!(mints.count(), 1, "one token, minted for the read");
        assert_eq!(
            std::fs::read_dir(world.work_root.join("approve"))
                .unwrap()
                .count(),
            0,
        );

        let approve = world.approve_message_with(Review::Reviewed(code));
        let resp = dispatch_message(approve, &world.state).await;
        assert!(
            matches!(resp, ServerMessage::StagedPushApproved { .. }),
            "showing must not get in the way of approving: {resp:?}",
        );
    }
}

/// The IDs of the commits in the output of `git log`.
fn shown_commits(log: &str) -> Vec<&str> {
    log.lines()
        .filter_map(|line| line.strip_prefix("commit "))
        .collect()
}

/// An agent can start a new branch from any branch, not just the default one.
/// The new branch then keeps the other branch's commits on GitHub, even after
/// somebody deletes the other branch. So we show those commits too, and point
/// out where they come from.
///
/// Approving works whether or not the other branch still exists, because the
/// operator has seen its commits.
#[tokio::test]
async fn commits_from_another_branch_are_shown() {
    for other_branch_is_deleted in [false, true] {
        let world = ApproveWorld::start(PushShape::CreateBranch).await;
        // `main` is just another branch here, and has a commit that `trunk`
        // doesn't.
        world.github.set_ref("trunk", world.origin.root().as_str());
        world.github.set_default_branch("trunk");
        let (from_main, tip) = (world.origin.prereq(), world.origin.tip());

        let (log, already_published, code) = world.show_changes().await;
        assert_eq!(shown_commits(&log), [from_main.as_str(), tip.as_str()]);
        assert_eq!(already_published, std::slice::from_ref(from_main));

        if other_branch_is_deleted {
            world.github.delete_branch(EXISTING_BRANCH);
        }
        let approve = world.approve_message_with(Review::Reviewed(code));
        let resp = dispatch_message(approve, &world.state).await;
        assert!(
            matches!(resp, ServerMessage::StagedPushApproved { .. }),
            "{resp:?}"
        );
        assert_eq!(
            world.github.commit_bodies().len(),
            if other_branch_is_deleted { 2 } else { 1 },
        );
    }
}

/// Suppose somebody removes a commit from the default branch after the operator
/// reviews a push, perhaps because it contains a password. The operator hasn't
/// seen that commit, so approving the push must not bring it back.
#[tokio::test]
async fn a_push_that_would_restore_an_unseen_commit_is_not_published() {
    let world = ApproveWorld::start(PushShape::CreateBranch).await;
    let (log, _, code) = world.show_changes().await;
    assert_eq!(shown_commits(&log), [world.origin.tip().as_str()]);

    world
        .github
        .set_ref(EXISTING_BRANCH, world.origin.root().as_str());
    let approve = world.approve_message_with(Review::Reviewed(code.clone()));
    let resp = dispatch_message(approve, &world.state).await;
    let ServerMessage::Error { message } = resp else {
        panic!("{resp:?}");
    };
    assert!(message.contains("writ promote show"), "{message}");
    assert_eq!(world.writes(), [], "nothing may reach GitHub");

    // Now the operator can see the commit, and can still choose to publish it.
    let (log, already_published, new_code) = world.show_changes().await;
    assert_eq!(
        shown_commits(&log),
        [world.origin.prereq().as_str(), world.origin.tip().as_str()],
    );
    assert_eq!(already_published, []);
    assert_ne!(new_code, code);
    let approve = world.approve_message_with(Review::Reviewed(new_code));
    let resp = dispatch_message(approve, &world.state).await;
    assert!(
        matches!(resp, ServerMessage::StagedPushApproved { .. }),
        "{resp:?}"
    );
}

/// The audit log says if the operator approved a push without reviewing it.
#[tokio::test]
async fn the_audit_log_records_a_skipped_review() {
    for shape in PushShape::ALL {
        for (skip, reason) in [
            (false, "approved by alice"),
            (true, "approved by alice without review"),
        ] {
            let world = ApproveWorld::start(shape).await;
            let approve = if skip {
                world.approve_message_with(Review::Skipped)
            } else {
                world.approve_message()
            };
            let resp = dispatch_message(approve, &world.state).await;
            assert!(
                matches!(resp, ServerMessage::StagedPushApproved { .. }),
                "{resp:?}"
            );
            let audit = &world.state.audit;
            let push = audit.get_git_push(world.request_id).unwrap().unwrap();
            assert_eq!(push.resolution.unwrap().reason, reason);
        }
    }
}

/// If the branch has changed since the push was staged, approving it would fail.
/// Showing it must say so, and not list commits that can't be published.
#[tokio::test]
async fn a_push_to_a_branch_that_has_changed_is_not_shown_as_publishable() {
    for shape in PushShape::ALL {
        let world = ApproveWorld::start(shape).await;
        world.github.set_ref(world.branch(), &"9".repeat(40));
        let resp = dispatch_message(
            ClientMessage::ShowStagedPushChanges {
                request_id: world.request_id,
            },
            &world.state,
        )
        .await;
        let ServerMessage::Error { message } = resp else {
            panic!("{shape:?}: {resp:?}");
        };
        assert!(message.contains(&"9".repeat(40)), "{message}");
    }
}
