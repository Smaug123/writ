//! Track GitHub objects, branch tips and received requests in a shared
//! [`GitHubModel`].
//!
//! For example, an approval can stop after GitHub updates a branch but before
//! the broker records success. Use the model's branch tip to check what
//! happened, independently of the audit log under test.
//!
//! These are the endpoints that the Git Data client uses, plus the one that
//! creates installation tokens:
//!
//! * `POST /repos/{o}/{n}/git/blobs`, `git/trees` and `git/commits` store an
//!   object and return an ID made up by the model. They return 422 if a tree or
//!   commit refers to an object that the model doesn't have, so tests fail if
//!   we forget to upload something. The response says that a commit is verified
//!   if it was sent with a signature, and `unsigned` otherwise.
//! * `GET /repos/{o}/{n}/git/ref/heads/{branch}` returns the branch tip.
//! * `GET /repos/{o}/{n}` returns the name of the default branch.
//! * `GET /repos/{o}/{n}/branches` lists every branch, one page at a time.
//! * `PATCH /repos/{o}/{n}/git/refs/heads/{branch}` moves the branch if the new
//!   commit descends from the current tip, and otherwise returns 422. Like
//!   GitHub, it doesn't check that the tip is the one the caller expected, so
//!   tests can reproduce races.
//! * `POST /repos/{o}/{n}/git/refs` creates a branch. It returns 422 if the
//!   branch exists or its name clashes with another one, such as `a` and `a/b`.
//!   It returns 409 if the repository has no branches at all.
//! * `POST /app/installations/{id}/access_tokens` returns a token that lasts
//!   for an hour, with the permissions and repository that were asked for.
//!
//! Branch names in URLs are percent-decoded, so `release%231` in a URL and
//! `release#1` in a request body are the same branch.
//!
//! The IDs made up by the model are counters padded to 40 digits. To use a real
//! commit ID, for example as the parent of an uploaded commit, add it with
//! [`FakeGitHub::set_ref`] or [`FakeGitHub::seed_commit`].

use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard};

use serde_json::json;
use wiremock::matchers::{method, path, path_regex};
use wiremock::{Mock, MockServer, Request, Respond, ResponseTemplate};

/// One observed HTTP request, in arrival order.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct RequestRecord {
    pub(crate) serial: usize,
    pub(crate) method: String,
    pub(crate) path: String,
}

#[derive(Clone, Debug, Eq, PartialEq)]
enum ObjectRecord {
    Blob,
    Tree,
    Commit { parents: Vec<String> },
}

/// The mutable world the responders share. Locked per request — the
/// mock server serialises nothing, the mutex does.
#[derive(Debug)]
pub(crate) struct GitHubModel {
    objects: HashMap<String, ObjectRecord>,
    refs: HashMap<String, String>,
    default_branch: String,
    /// Every value each ref has ever held, including the initial seed —
    /// `ref_history` is how the oracle asserts "the branch moved at
    /// most once" without trusting the audit log under test.
    ref_history: HashMap<String, Vec<String>>,
    requests: Vec<RequestRecord>,
    /// Branches to delete while a client is listing them. Each time we serve
    /// the first page, delete one of these before serving the next page.
    delete_while_listing: Vec<String>,
    /// The body of each request to create a commit, in order.
    commit_bodies: Vec<serde_json::Value>,
    next_sha: u64,
}

impl GitHubModel {
    fn new() -> Self {
        Self {
            objects: HashMap::new(),
            refs: HashMap::new(),
            default_branch: "main".into(),
            ref_history: HashMap::new(),
            requests: Vec::new(),
            delete_while_listing: Vec::new(),
            commit_bodies: Vec::new(),
            next_sha: 1,
        }
    }

    fn record(&mut self, req: &Request) {
        self.requests.push(RequestRecord {
            serial: self.requests.len(),
            method: req.method.to_string(),
            path: req.url.path().to_string(),
        });
    }

    fn mint_sha(&mut self) -> String {
        let sha = format!("{:040x}", self.next_sha);
        self.next_sha += 1;
        sha
    }

    fn set_ref(&mut self, branch: &str, sha: &str) {
        self.objects
            .entry(sha.to_string())
            .or_insert(ObjectRecord::Commit { parents: vec![] });
        self.refs.insert(branch.to_string(), sha.to_string());
        self.ref_history
            .entry(branch.to_string())
            .or_default()
            .push(sha.to_string());
    }

    /// Is `descendant` reachable from itself down to `ancestor` via
    /// the commit graph the model knows? Unknown parents terminate the
    /// walk (they descend from nothing the model can verify).
    fn descends_from(&self, descendant: &str, ancestor: &str) -> bool {
        let mut stack = vec![descendant.to_string()];
        let mut seen = std::collections::HashSet::new();
        while let Some(sha) = stack.pop() {
            if sha == ancestor {
                return true;
            }
            if !seen.insert(sha.clone()) {
                continue;
            }
            if let Some(ObjectRecord::Commit { parents }) = self.objects.get(&sha) {
                stack.extend(parents.iter().cloned());
            }
        }
        false
    }
}

fn ref_body(branch: &str, sha: &str) -> serde_json::Value {
    json!({
        "ref": format!("refs/heads/{branch}"),
        "object": { "sha": sha, "type": "commit" },
    })
}

/// Get the branch name from a request path: remove
/// `/repos/{o}/{n}/git/ref(s)/heads/` and percent-decode the rest.
fn branch_from_path(req_path: &str, route_prefix: &str) -> String {
    let encoded = req_path
        .strip_prefix(route_prefix)
        .expect("route matcher guarantees the prefix");
    let mut pieces = encoded.split('%');
    let mut bytes = pieces.next().unwrap_or_default().as_bytes().to_vec();
    for piece in pieces {
        let (hex, rest) = piece.split_at_checked(2).expect("a complete escape");
        bytes.push(u8::from_str_radix(hex, 16).expect("a hex escape"));
        bytes.extend_from_slice(rest.as_bytes());
    }
    String::from_utf8(bytes).expect("branch names in tests are UTF-8")
}

struct WithModel<F>(Arc<Mutex<GitHubModel>>, F);

impl<F> Respond for WithModel<F>
where
    F: Fn(&mut GitHubModel, &Request) -> ResponseTemplate + Send + Sync,
{
    fn respond(&self, request: &Request) -> ResponseTemplate {
        let mut model = self.0.lock().expect("GitHubModel poisoned");
        model.record(request);
        (self.1)(&mut model, request)
    }
}

/// The running fake: a `wiremock` server plus handles into the model.
pub(crate) struct FakeGitHub {
    server: MockServer,
    model: Arc<Mutex<GitHubModel>>,
}

impl FakeGitHub {
    /// Start the fake for one repo. `installation_id` parameterises the
    /// mint route so the minter under test hits the same id it was
    /// configured with.
    pub(crate) async fn start(owner: &str, name: &str, installation_id: u64) -> Self {
        let server = MockServer::start().await;
        let model = Arc::new(Mutex::new(GitHubModel::new()));

        let blobs_path = format!("/repos/{owner}/{name}/git/blobs");
        Mock::given(method("POST"))
            .and(path(blobs_path))
            .respond_with(WithModel(
                Arc::clone(&model),
                |model: &mut GitHubModel, _req: &Request| {
                    let sha = model.mint_sha();
                    model.objects.insert(sha.clone(), ObjectRecord::Blob);
                    ResponseTemplate::new(201).set_body_json(json!({ "sha": sha }))
                },
            ))
            .mount(&server)
            .await;

        let trees_path = format!("/repos/{owner}/{name}/git/trees");
        Mock::given(method("POST"))
            .and(path(trees_path))
            .respond_with(WithModel(
                Arc::clone(&model),
                |model: &mut GitHubModel, req: &Request| {
                    let body: serde_json::Value =
                        serde_json::from_slice(&req.body).unwrap_or(json!({}));
                    for entry in body["tree"].as_array().into_iter().flatten() {
                        // A submodule refers to a commit in another repository,
                        // so GitHub won't have it.
                        let known = entry["type"] == "commit"
                            || entry["sha"]
                                .as_str()
                                .is_some_and(|sha| model.objects.contains_key(sha));
                        if !known {
                            return ResponseTemplate::new(422).set_body_json(
                                json!({ "message": format!("tree.sha {} is not valid", entry["sha"]) }),
                            );
                        }
                    }
                    let sha = model.mint_sha();
                    model.objects.insert(sha.clone(), ObjectRecord::Tree);
                    ResponseTemplate::new(201).set_body_json(json!({ "sha": sha }))
                },
            ))
            .mount(&server)
            .await;

        let commits_path = format!("/repos/{owner}/{name}/git/commits");
        Mock::given(method("POST"))
            .and(path(commits_path))
            .respond_with(WithModel(
                Arc::clone(&model),
                |model: &mut GitHubModel, req: &Request| {
                    let body: serde_json::Value = match serde_json::from_slice(&req.body) {
                        Ok(v) => v,
                        Err(err) => {
                            return ResponseTemplate::new(400)
                                .set_body_json(json!({ "message": format!("bad body: {err}") }));
                        }
                    };
                    let parents: Vec<String> = body["parents"]
                        .as_array()
                        .map(|ps| {
                            ps.iter()
                                .filter_map(|p| p.as_str().map(str::to_string))
                                .collect()
                        })
                        .unwrap_or_default();
                    let tree = body["tree"].as_str().unwrap_or_default();
                    if !matches!(model.objects.get(tree), Some(ObjectRecord::Tree)) {
                        return ResponseTemplate::new(422)
                            .set_body_json(json!({ "message": "Tree SHA does not exist" }));
                    }
                    if !parents.iter().all(|parent| {
                        matches!(model.objects.get(parent), Some(ObjectRecord::Commit { .. }))
                    }) {
                        return ResponseTemplate::new(422).set_body_json(
                            json!({ "message": "Parent SHA does not exist or is not a commit object" }),
                        );
                    }
                    let signed = body.get("signature").is_some_and(|s| !s.is_null());
                    let sha = model.mint_sha();
                    model.commit_bodies.push(body);
                    model
                        .objects
                        .insert(sha.clone(), ObjectRecord::Commit { parents });
                    let verification = if signed {
                        json!({ "verified": true, "reason": "valid" })
                    } else {
                        json!({ "verified": false, "reason": "unsigned" })
                    };
                    ResponseTemplate::new(201)
                        .set_body_json(json!({ "sha": sha, "verification": verification }))
                },
            ))
            .mount(&server)
            .await;

        let ref_prefix = format!("/repos/{owner}/{name}/git/ref/heads/");
        let ref_prefix_for_get = ref_prefix.clone();
        Mock::given(method("GET"))
            .and(path_regex(format!(
                "^/repos/{owner}/{name}/git/ref/heads/.+$"
            )))
            .respond_with(WithModel(
                Arc::clone(&model),
                move |model: &mut GitHubModel, req: &Request| {
                    let branch = branch_from_path(req.url.path(), &ref_prefix_for_get);
                    match model.refs.get(&branch) {
                        Some(sha) => {
                            ResponseTemplate::new(200).set_body_json(ref_body(&branch, sha))
                        }
                        None => ResponseTemplate::new(404)
                            .set_body_json(json!({ "message": "Not Found" })),
                    }
                },
            ))
            .mount(&server)
            .await;

        Mock::given(method("GET"))
            .and(path(format!("/repos/{owner}/{name}")))
            .respond_with(WithModel(
                Arc::clone(&model),
                |model: &mut GitHubModel, _: &Request| {
                    ResponseTemplate::new(200)
                        .set_body_json(json!({ "default_branch": model.default_branch }))
                },
            ))
            .mount(&server)
            .await;

        let branches_path = format!("/repos/{owner}/{name}/branches");
        Mock::given(method("GET"))
            .and(path(branches_path))
            .respond_with(WithModel(
                Arc::clone(&model),
                |model: &mut GitHubModel, req: &Request| {
                    let query = |name: &str, default: usize| {
                        req.url
                            .query_pairs()
                            .find(|(key, _)| key == name)
                            .map_or(default, |(_, value)| value.parse().expect("a number"))
                    };
                    let (per_page, page) = (query("per_page", 30).min(100), query("page", 1));
                    let mut branches: Vec<_> = model.refs.iter().collect();
                    branches.sort();
                    let listed: Vec<_> = branches
                        .into_iter()
                        .skip((page - 1) * per_page)
                        .take(per_page)
                        .map(|(name, sha)| json!({ "name": name, "commit": { "sha": sha } }))
                        .collect();
                    if page == 1
                        && let Some(branch) = model.delete_while_listing.pop()
                    {
                        model.refs.remove(&branch);
                    }
                    ResponseTemplate::new(200).set_body_json(listed)
                },
            ))
            .mount(&server)
            .await;

        let refs_prefix = format!("/repos/{owner}/{name}/git/refs/heads/");
        Mock::given(method("PATCH"))
            .and(path_regex(format!(
                "^/repos/{owner}/{name}/git/refs/heads/.+$"
            )))
            .respond_with(WithModel(
                Arc::clone(&model),
                move |model: &mut GitHubModel, req: &Request| {
                    let branch = branch_from_path(req.url.path(), &refs_prefix);
                    let body: serde_json::Value = match serde_json::from_slice(&req.body) {
                        Ok(v) => v,
                        Err(err) => {
                            return ResponseTemplate::new(400)
                                .set_body_json(json!({ "message": format!("bad body: {err}") }));
                        }
                    };
                    let Some(new_sha) = body["sha"].as_str().map(str::to_string) else {
                        return ResponseTemplate::new(422)
                            .set_body_json(json!({ "message": "sha missing" }));
                    };
                    let force = body["force"].as_bool().unwrap_or(false);
                    let Some(current) = model.refs.get(&branch).cloned() else {
                        return ResponseTemplate::new(422)
                            .set_body_json(json!({ "message": "Reference does not exist" }));
                    };
                    // GitHub's non-forced check: the new tip must descend
                    // from the *current* head. Deliberately not
                    // compare-and-swap — this asymmetry is what lets tests
                    // express the rewind-then-fast-forward TOCTOU.
                    if !force && !model.descends_from(&new_sha, &current) {
                        return ResponseTemplate::new(422)
                            .set_body_json(json!({ "message": "Update is not a fast forward" }));
                    }
                    model.set_ref(&branch, &new_sha);
                    ResponseTemplate::new(200).set_body_json(ref_body(&branch, &new_sha))
                },
            ))
            .mount(&server)
            .await;

        let create_ref_path = format!("/repos/{owner}/{name}/git/refs");
        Mock::given(method("POST"))
            .and(path(create_ref_path))
            .respond_with(WithModel(
                Arc::clone(&model),
                |model: &mut GitHubModel, req: &Request| {
                    let refuse = |message: &str| {
                        ResponseTemplate::new(422).set_body_json(json!({ "message": message }))
                    };
                    let body: serde_json::Value = match serde_json::from_slice(&req.body) {
                        Ok(v) => v,
                        Err(err) => {
                            return ResponseTemplate::new(400)
                                .set_body_json(json!({ "message": format!("bad body: {err}") }));
                        }
                    };
                    let Some(branch) = body["ref"]
                        .as_str()
                        .and_then(|r| r.strip_prefix("refs/heads/"))
                        .map(str::to_string)
                    else {
                        return refuse("Reference name must start with 'refs/heads/'");
                    };
                    let Some(sha) = body["sha"].as_str().map(str::to_string) else {
                        return refuse("sha missing");
                    };
                    if model.refs.is_empty() {
                        return ResponseTemplate::new(409)
                            .set_body_json(json!({ "message": "Git Repository is empty." }));
                    }
                    if model.refs.contains_key(&branch) {
                        return refuse("Reference already exists");
                    }
                    if model.refs.keys().any(|existing| {
                        existing.starts_with(&format!("{branch}/"))
                            || branch.starts_with(&format!("{existing}/"))
                    }) {
                        return refuse("Reference cannot be created");
                    }
                    if !matches!(model.objects.get(&sha), Some(ObjectRecord::Commit { .. })) {
                        return refuse("Object does not exist");
                    }
                    model.set_ref(&branch, &sha);
                    ResponseTemplate::new(201).set_body_json(ref_body(&branch, &sha))
                },
            ))
            .mount(&server)
            .await;

        let mint_path = format!("/app/installations/{installation_id}/access_tokens");
        let full_name = format!("{owner}/{name}");
        Mock::given(method("POST"))
            .and(path(mint_path))
            .respond_with(WithModel(
                Arc::clone(&model),
                move |_model: &mut GitHubModel, req: &Request| {
                    let body: serde_json::Value =
                        serde_json::from_slice(&req.body).unwrap_or(json!({}));
                    // Echo the requested permissions verbatim: the minter
                    // refuses any drift between requested and returned, so
                    // the echo is the least-magic way to satisfy it.
                    let permissions = body.get("permissions").cloned().unwrap_or(json!({}));
                    ResponseTemplate::new(201).set_body_json(json!({
                        "token": "ghs_fake_installation_token",
                        "expires_at": one_hour_from_now_rfc3339(),
                        "permissions": permissions,
                        "repository_selection": "selected",
                        "repositories": [{ "full_name": full_name }],
                    }))
                },
            ))
            .mount(&server)
            .await;

        Self { server, model }
    }

    pub(crate) fn uri(&self) -> String {
        self.server.uri()
    }

    fn lock(&self) -> MutexGuard<'_, GitHubModel> {
        self.model.lock().expect("GitHubModel poisoned")
    }

    /// Point `branch` at `sha`, seeding `sha` as a parentless commit
    /// if the model has not seen it. This is how real SHAs (the staged
    /// push's `expected_remote_head`) enter the model.
    pub(crate) fn set_ref(&self, branch: &str, sha: &str) {
        self.lock().set_ref(branch, sha);
    }

    /// Change which branch is the default. It starts off as `main`.
    pub(crate) fn set_default_branch(&self, branch: &str) {
        self.default_branch_setter(branch)();
    }

    /// Return a closure that changes which branch is the default. Use this to
    /// change it while a handler is running.
    pub(crate) fn default_branch_setter(&self, branch: &str) -> impl Fn() + Send + Sync + use<> {
        let model = Arc::clone(&self.model);
        let branch = branch.to_string();
        move || model.lock().expect("GitHubModel poisoned").default_branch = branch.clone()
    }

    /// Delete `branch`, as somebody might do on GitHub.
    pub(crate) fn delete_branch(&self, branch: &str) {
        self.lock().refs.remove(branch);
    }

    /// Delete one of these branches each time a client starts to list them.
    pub(crate) fn delete_while_listing(&self, branches: Vec<String>) {
        self.lock().delete_while_listing = branches;
    }

    /// Teach the model a commit and its parents without touching refs
    /// — for building ancestor chains the rival-actor tests rewind to.
    pub(crate) fn seed_commit(&self, sha: &str, parents: &[&str]) {
        self.lock().objects.insert(
            sha.to_string(),
            ObjectRecord::Commit {
                parents: parents.iter().map(|p| p.to_string()).collect(),
            },
        );
    }

    /// Add trees and blobs that GitHub already has.
    pub(crate) fn seed_contents(&self, trees: &[String], blobs: &[String]) {
        let mut model = self.lock();
        for (shas, record) in [(trees, ObjectRecord::Tree), (blobs, ObjectRecord::Blob)] {
            for sha in shas {
                model.objects.insert(sha.clone(), record.clone());
            }
        }
    }

    /// A `'static` closure that forcibly points `branch` at `sha` —
    /// the rival actor's move, injectable at a crash point while the
    /// handler under test is live. Bypasses the fast-forward check,
    /// as a rival with force-push rights (or any out-of-band actor)
    /// would.
    pub(crate) fn force_ref_setter(
        &self,
        branch: &str,
        sha: &str,
    ) -> impl Fn() + Send + Sync + use<> {
        let model = Arc::clone(&self.model);
        let branch = branch.to_string();
        let sha = sha.to_string();
        move || {
            model
                .lock()
                .expect("GitHubModel poisoned")
                .set_ref(&branch, &sha)
        }
    }

    pub(crate) fn ref_of(&self, branch: &str) -> Option<String> {
        self.lock().refs.get(branch).cloned()
    }

    /// Every value the ref has held, oldest first, including seeds.
    pub(crate) fn ref_history(&self, branch: &str) -> Vec<String> {
        self.lock()
            .ref_history
            .get(branch)
            .cloned()
            .unwrap_or_default()
    }

    /// The body of each request to create a commit, in order.
    pub(crate) fn commit_bodies(&self) -> Vec<serde_json::Value> {
        self.lock().commit_bodies.clone()
    }

    pub(crate) fn requests(&self) -> Vec<RequestRecord> {
        self.lock().requests.clone()
    }

    /// The requests that could have changed a branch, in order: each `PATCH`
    /// that updates one and each `POST` that creates one. Crash tests use this
    /// to find out whether an attempt had tried to publish.
    pub(crate) fn ref_write_requests(&self) -> Vec<RequestRecord> {
        self.lock()
            .requests
            .iter()
            .filter(|r| match r.method.as_str() {
                "PATCH" => true,
                "POST" => r.path.ends_with("/git/refs"),
                _ => false,
            })
            .cloned()
            .collect()
    }
}

fn one_hour_from_now_rfc3339() -> String {
    let expiry = time::OffsetDateTime::now_utc() + time::Duration::hours(1);
    expiry
        .replace_nanosecond(0)
        .expect("zero nanosecond is valid")
        .format(&time::format_description::well_known::Rfc3339)
        .expect("UTC datetime formats as RFC 3339")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::RepoRef;
    use crate::github_git_db::{
        BranchState, CommitIdentity, CommitRequest, GitDataClient, GitDataHttp, TreeEntry,
        TreeEntryKind,
    };
    use crate::vm_git::{GitBranchName, GitObjectId};
    use std::str::FromStr;
    use time::macros::datetime;

    fn repo() -> RepoRef {
        RepoRef::from_str("owner/name").unwrap()
    }

    fn client(fake: &FakeGitHub) -> GitDataClient {
        GitDataClient::new(&GitDataHttp::production(), fake.uri(), "ghs_fake")
    }

    fn ident() -> CommitIdentity {
        CommitIdentity::new(
            "Test",
            "test@example.invalid",
            datetime!(2024-01-15 10:30:45 UTC),
        )
        .unwrap()
    }

    fn oid(nibble: char) -> GitObjectId {
        GitObjectId::new(std::iter::repeat_n(nibble, 40).collect::<String>()).unwrap()
    }

    /// The full upload-and-publish cycle through the *real* client:
    /// blob → tree → commit (child of the seeded head) → PATCH. The
    /// ref advances exactly once past its seed.
    #[tokio::test]
    async fn upload_then_fast_forward_patch_advances_the_ref() {
        let fake = FakeGitHub::start("owner", "name", 999).await;
        let seed = oid('a');
        fake.set_ref("main", seed.as_str());

        let client = client(&fake);
        let branch = GitBranchName::new("main").unwrap();
        assert_eq!(
            client.branch_state(&repo(), &branch).await.unwrap(),
            BranchState::At(seed.clone()),
        );

        let blob = client.create_blob(&repo(), b"payload").await.unwrap();
        let tree = client
            .create_tree(
                &repo(),
                &[TreeEntry {
                    path: "file".into(),
                    kind: TreeEntryKind::Blob,
                    sha: blob,
                }],
            )
            .await
            .unwrap();
        let identity = ident();
        let commit = client
            .create_commit(
                &repo(),
                &CommitRequest {
                    tree: &tree,
                    parents: std::slice::from_ref(&seed),
                    message: "msg",
                    author: &identity,
                    committer: &identity,
                    signature: None,
                },
            )
            .await
            .unwrap();

        client.update_ref(&repo(), &branch, &commit).await.unwrap();

        assert_eq!(fake.ref_of("main").unwrap(), commit.as_str());
        assert_eq!(
            fake.ref_history("main"),
            vec![seed.as_str().to_string(), commit.as_str().to_string()],
            "seed plus exactly one move",
        );
    }

    /// A PATCH to a commit that does not descend from the current head
    /// must be refused 422 and must not move the ref — this is the
    /// fast-forward semantics the lease-TOCTOU tests rely on.
    #[tokio::test]
    async fn non_descendant_patch_is_refused_and_ref_unmoved() {
        let fake = FakeGitHub::start("owner", "name", 999).await;
        let seed = oid('a');
        fake.set_ref("main", seed.as_str());
        // A parentless stranger: not a descendant of `seed`.
        let stranger = oid('b');
        fake.seed_commit(stranger.as_str(), &[]);

        let client = client(&fake);
        let branch = GitBranchName::new("main").unwrap();
        let err = client
            .update_ref(&repo(), &branch, &stranger)
            .await
            .expect_err("non-fast-forward must be refused");
        let crate::github_git_db::GitDataError::ApiError { status, .. } = err else {
            panic!("expected ApiError, got {err:?}");
        };
        assert_eq!(status.as_u16(), 422);
        assert_eq!(fake.ref_of("main").unwrap(), seed.as_str());
        assert_eq!(fake.ref_history("main").len(), 1, "seed only, no moves");
    }

    /// Every branch is listed exactly once, including when the number of
    /// branches is just below, at or just above a full page.
    #[tokio::test]
    async fn listing_branches_reads_every_page() {
        for count in [0, 1, 99, 100, 101, 250] {
            let fake = FakeGitHub::start("owner", "name", 999).await;
            let mut expected = Vec::new();
            for i in 0..count {
                let (name, sha) = (format!("b{i:03}"), format!("{i:040x}"));
                fake.set_ref(&name, &sha);
                expected.push((name, GitObjectId::new(sha).unwrap()));
            }
            let mut listed = client(&fake).list_branch_heads(&repo()).await.unwrap();
            listed.sort_by(|a, b| a.0.cmp(&b.0));
            assert_eq!(listed, expected, "{count} branches");
        }
    }

    /// If someone deletes a branch while we fetch the pages, the later ones move
    /// up by one place, and we could miss the first branch on the next page.
    #[tokio::test]
    async fn deleting_a_branch_during_listing_does_not_hide_another() {
        for deletions in 0..6 {
            let fake = FakeGitHub::start("owner", "name", 999).await;
            let mut expected = Vec::new();
            let mut deleted = Vec::new();
            for i in 0..250 {
                let (name, sha) = (format!("b{i:03}"), format!("{i:040x}"));
                fake.set_ref(&name, &sha);
                if i < deletions {
                    deleted.push(name);
                } else {
                    expected.push((name, GitObjectId::new(sha).unwrap()));
                }
            }
            fake.delete_while_listing(deleted);
            match client(&fake).list_branch_heads(&repo()).await {
                Ok(listed) => assert_eq!(listed, expected, "{deletions} deletions"),
                Err(crate::github_git_db::GitDataError::BranchesKeepChanging) => {
                    assert!(deletions > 2, "gave up after {deletions} deletions")
                }
                Err(err) => panic!("{err}"),
            }
        }
    }

    /// A branch can only be created once. A second attempt fails and leaves the
    /// branch where it was.
    #[tokio::test]
    async fn create_ref_lands_once_and_never_moves_an_existing_branch() {
        let fake = FakeGitHub::start("owner", "name", 999).await;
        let first = oid('a');
        let second = oid('b');
        fake.seed_commit(first.as_str(), &[]);
        fake.seed_commit(second.as_str(), &[first.as_str()]);

        let client = client(&fake);
        // `#` is allowed in a branch name but has a special meaning in a URL.
        // Create the branch by sending its name in a request body, then look it
        // up by URL.
        let branch = GitBranchName::new("agent/topic#1").unwrap();
        client
            .create_ref(&repo(), &branch, &first)
            .await
            .expect_err("GitHub refuses to create a ref in an empty repository");
        fake.set_ref("main", first.as_str());
        assert_eq!(
            client.branch_state(&repo(), &branch).await.unwrap(),
            BranchState::Absent,
        );
        client.create_ref(&repo(), &branch, &first).await.unwrap();
        assert_eq!(
            client.branch_state(&repo(), &branch).await.unwrap(),
            BranchState::At(first.clone()),
        );

        // `second` descends from `first`, so an update would have been accepted
        // here.
        let err = client
            .create_ref(&repo(), &branch, &second)
            .await
            .expect_err("an existing branch must refuse a create");
        assert!(
            matches!(
                &err,
                crate::github_git_db::GitDataError::ApiError { status, .. }
                    if status.as_u16() == 422
            ),
            "expected 422, got {err:?}",
        );
        for nested in ["agent", "agent/topic#1/more"] {
            client
                .create_ref(&repo(), &GitBranchName::new(nested).unwrap(), &first)
                .await
                .expect_err("git cannot hold a branch that nests with another");
        }
        assert_eq!(fake.ref_history("agent/topic#1"), vec![first.as_str()]);
        // This branch name ends like the URL for creating branches. Reading it
        // must still count as a read.
        let lookalike = GitBranchName::new("agent/git/refs").unwrap();
        client.branch_state(&repo(), &lookalike).await.unwrap();
        assert_eq!(fake.ref_write_requests().len(), 5);
    }

    /// Someone can force a branch back to an older commit, and an update based
    /// on the previous tip still succeeds. GitHub only checks that the new
    /// commit descends from the current tip. The rival-actor tests depend on
    /// this.
    #[tokio::test]
    async fn rewound_ref_still_accepts_a_fast_forward_from_the_old_baseline() {
        let fake = FakeGitHub::start("owner", "name", 999).await;
        let root = oid('a');
        let tip = oid('b');
        fake.seed_commit(root.as_str(), &[]);
        fake.seed_commit(tip.as_str(), &[root.as_str()]);
        fake.set_ref("main", tip.as_str());
        // Rival rewinds to the ancestor.
        fake.set_ref("main", root.as_str());

        // A new commit built on `tip` (the pre-rewind baseline)…
        let child = oid('c');
        fake.seed_commit(child.as_str(), &[tip.as_str()]);
        // …fast-forwards from `root` because it descends through `tip`.
        let client = client(&fake);
        let branch = GitBranchName::new("main").unwrap();
        client.update_ref(&repo(), &branch, &child).await.unwrap();
        assert_eq!(fake.ref_of("main").unwrap(), child.as_str());
    }

    /// GitHub rejects an object that refers to a missing one. The fake must do
    /// the same, or the tests wouldn't notice when we skip a necessary upload.
    #[tokio::test]
    async fn trees_and_commits_naming_unknown_objects_are_refused() {
        let fake = FakeGitHub::start("owner", "name", 999).await;
        let client = client(&fake);
        let entry = |sha: GitObjectId| TreeEntry {
            path: "file".into(),
            kind: TreeEntryKind::Blob,
            sha,
        };
        client
            .create_tree(&repo(), &[entry(oid('9'))])
            .await
            .expect_err("a tree cannot name a blob GitHub lacks");
        fake.seed_contents(&[], &[oid('9').as_str().to_string()]);
        let tree = client
            .create_tree(&repo(), &[entry(oid('9'))])
            .await
            .unwrap();

        let identity = ident();
        let commit = |tree: GitObjectId, parents: Vec<GitObjectId>| {
            let (client, identity) = (&client, &identity);
            async move {
                client
                    .create_commit(
                        &repo(),
                        &CommitRequest {
                            tree: &tree,
                            parents: &parents,
                            message: "msg",
                            author: identity,
                            committer: identity,
                            signature: None,
                        },
                    )
                    .await
            }
        };
        commit(oid('8'), vec![]).await.expect_err("unknown tree");
        commit(tree.clone(), vec![oid('7')])
            .await
            .expect_err("unknown parent");
        commit(tree, vec![]).await.expect("both known");
    }

    /// A commit sent with a signature comes back as verified, and the real
    /// client accepts it. A commit without one comes back as `unsigned`.
    #[tokio::test]
    async fn signed_commit_create_is_verified_end_to_end() {
        let fake = FakeGitHub::start("owner", "name", 999).await;
        let client = client(&fake);
        let identity = ident();
        let tree = client.create_tree(&repo(), &[]).await.unwrap();
        let signed = client
            .create_commit(
                &repo(),
                &CommitRequest {
                    tree: &tree,
                    parents: &[],
                    message: "msg",
                    author: &identity,
                    committer: &identity,
                    signature: Some(
                        "-----BEGIN SSH SIGNATURE-----\nx\n-----END SSH SIGNATURE-----\n",
                    ),
                },
            )
            .await
            .expect("the fake must affirm signed commits");
        // The model knows the commit it minted.
        assert!(fake.lock().objects.contains_key(signed.as_str()));
    }

    /// The request log is the harness's PATCH ground truth: serials
    /// strictly increase and PATCHes are classified.
    #[tokio::test]
    async fn request_log_orders_and_classifies_patches() {
        let fake = FakeGitHub::start("owner", "name", 999).await;
        let seed = oid('a');
        fake.set_ref("main", seed.as_str());
        let client = client(&fake);
        let branch = GitBranchName::new("main").unwrap();

        let _ = client.branch_state(&repo(), &branch).await.unwrap();
        let _ = client.create_blob(&repo(), b"x").await.unwrap();
        client.update_ref(&repo(), &branch, &seed).await.unwrap();

        let requests = fake.requests();
        assert_eq!(requests.len(), 3);
        assert!(
            requests.windows(2).all(|w| w[0].serial + 1 == w[1].serial),
            "serials must strictly increase: {requests:?}",
        );
        let patches = fake.ref_write_requests();
        assert_eq!(patches.len(), 1);
        assert!(patches[0].path.ends_with("/git/refs/heads/main"));
    }

    /// The mint endpoint echoes the requested permissions and answers
    /// with the configured repo — the shape the real minter's echo
    /// checks demand.
    #[tokio::test]
    async fn mint_endpoint_echoes_permissions_and_repo() {
        let fake = FakeGitHub::start("owner", "name", 999).await;
        let resp = reqwest::Client::new()
            .post(format!(
                "{}/app/installations/999/access_tokens",
                fake.uri()
            ))
            .json(&json!({
                "repositories": ["name"],
                "permissions": { "contents": "write", "metadata": "read" },
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status().as_u16(), 201);
        let body: serde_json::Value = resp.json().await.unwrap();
        assert_eq!(
            body["permissions"],
            json!({ "contents": "write", "metadata": "read" }),
        );
        assert_eq!(body["repositories"][0]["full_name"], "owner/name");
        assert_eq!(body["repository_selection"], "selected");
        assert!(!body["token"].as_str().unwrap().is_empty());
    }
}
