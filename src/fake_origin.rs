//! Serve a Git repository on the loopback interface for tests of staged pushes.
//!
//! The repository starts with a base commit. A matching bundle contains the
//! proposed change, which edits one file out of three. Use
//! [`FakeOrigin::prereq`] for the expected remote head and [`FakeOrigin::tip`]
//! for the proposed head. These tests require Git.
//!
//! The staging code fetches a commit by ID. Git's static HTTP protocol can
//! serve the loose objects directly once `git update-server-info` has written
//! the refs.

use crate::test_support::{git_stdout, required_tool, rev_parse, run_git};
use std::convert::Infallible;
use std::path::{Path, PathBuf};

use bytes::Bytes;
use http_body_util::Full;
use hyper::service::service_fn;
use hyper::{Response, StatusCode};

use crate::vm_git::GitObjectId;
use crate::vm_git_bundle::GitCloneBaseUrl;

/// The repository identity every fake-origin test uses; matches
/// [`crate::fake_github::FakeGitHub`]'s conventional fixture repo.
pub(crate) const ORIGIN_OWNER: &str = "owner";
pub(crate) const ORIGIN_NAME: &str = "name";

/// A branch that doesn't exist on the origin. The full-history bundle uses this
/// name for the staged tip, as a push that creates a branch would.
pub(crate) const NEW_BRANCH: &str = "agent/new-branch";

/// A running fake origin plus the staged-push fixture built from it.
pub(crate) struct FakeOrigin {
    /// Owns every repo directory; dropped last.
    _tmp: tempfile::TempDir,
    base_url: String,
    server: tokio::task::JoinHandle<()>,
    root: GitObjectId,
    prereq: GitObjectId,
    tip: GitObjectId,
    bundle: Vec<u8>,
    full_history_bundle: Vec<u8>,
    published_trees: Vec<String>,
    published_blobs: Vec<String>,
}

impl Drop for FakeOrigin {
    fn drop(&mut self) {
        // The accept loop holds no state worth flushing; stop serving.
        self.server.abort();
    }
}

impl FakeOrigin {
    /// Build the origin and start serving it. Panics when `git` is not on
    /// `PATH`: the dev shell supplies it, so its absence is a broken
    /// environment rather than a reason to report success.
    pub(crate) async fn start() -> Self {
        let git = required_tool("git");
        let tmp = tempfile::tempdir().expect("fake origin tempdir");

        // Work repo: an empty root commit, the base commit (the prerequisite
        // — what "GitHub" already has) and one feature commit (the staged
        // push).
        let work = tmp.path().join("work");
        std::fs::create_dir(&work).expect("create work dir");
        run_git(&git, &work, &["init", "--quiet", "--initial-branch=main"]);
        // Some real projects have old commits that Git's checks refuse, for
        // example because of a bad time zone. We must still accept new work on
        // top of them.
        let write_object = |kind: &str, bytes: &[u8]| {
            let file = tmp.path().join("object");
            std::fs::write(&file, bytes).expect("write object file");
            let file = file.to_str().expect("tempdir path is UTF-8");
            let args = ["hash-object", "-w", "--literally", "-t", kind, file];
            git_stdout(&git, &work, &args)
        };
        let tree = write_object("tree", b"");
        let who = "Test <test@example.invalid> 1700000000 +0";
        let root = format!("tree {tree}\nauthor {who}\ncommitter {who}\n\nroot\n");
        let root = write_object("commit", root.as_bytes());
        run_git(&git, &work, &["update-ref", "refs/heads/main", &root]);
        let root = GitObjectId::new(root).expect("a commit ID");
        std::fs::create_dir(work.join("dir")).expect("create fixture dir");
        for (path, contents) in [
            ("top", "unchanged\n"),
            ("dir/kept", "also unchanged\n"),
            ("dir/changed", "before\n"),
        ] {
            std::fs::write(work.join(path), contents).expect("write fixture file");
        }
        run_git(&git, &work, &["add", "."]);
        run_git(&git, &work, &["commit", "--quiet", "-m", "base"]);
        let prereq = rev_parse(&git, &work, "HEAD");
        let listed = |filter: &str| -> Vec<String> {
            let args = [
                "ls-tree",
                "-r",
                "-t",
                "--format=%(objecttype) %(objectname)",
                "HEAD",
            ];
            git_stdout(&git, &work, &args)
                .lines()
                .filter_map(|line| line.strip_prefix(filter))
                .map(str::to_string)
                .collect()
        };
        let published_blobs = listed("blob ");
        let mut published_trees = listed("tree ");
        published_trees.push(git_stdout(&git, &work, &["rev-parse", "HEAD^{tree}"]));
        std::fs::write(work.join("dir/changed"), "after\n").expect("change fixture file");
        run_git(&git, &work, &["commit", "--quiet", "-a", "-m", "feature"]);
        let tip = rev_parse(&git, &work, "HEAD");

        // The staged bundle: everything past the prerequisite, with
        // the prerequisite recorded as such — the shape a VM push
        // stages.
        let bundle_path = tmp.path().join("staged.bundle");
        run_git(
            &git,
            &work,
            &[
                "bundle",
                "create",
                bundle_path.to_str().expect("tempdir path is UTF-8"),
                &format!("{}..refs/heads/main", prereq.as_str()),
            ],
        );
        let bundle = std::fs::read(&bundle_path).expect("read staged bundle");

        // Also build the kind of bundle that `writ-vm git push --create-branch`
        // makes. It contains the whole history, because there is no existing
        // branch tip to leave out.
        run_git(&git, &work, &["branch", NEW_BRANCH]);
        let full_bundle_path = tmp.path().join("staged-full.bundle");
        run_git(
            &git,
            &work,
            &[
                "bundle",
                "create",
                full_bundle_path.to_str().expect("tempdir path is UTF-8"),
                &format!("refs/heads/{NEW_BRANCH}"),
            ],
        );
        let full_history_bundle =
            std::fs::read(&full_bundle_path).expect("read full-history bundle");

        // Bare origin at the dumb-HTTP layout git expects: the branch
        // points at the *prerequisite* (GitHub has not seen the staged
        // commits), and update-server-info writes info/refs.
        let origin = tmp.path().join("origin.git");
        run_git(
            &git,
            tmp.path(),
            &["init", "--bare", "--quiet", "origin.git"],
        );
        run_git(
            &git,
            &origin,
            &[
                "fetch",
                "--no-tags",
                "--quiet",
                work.to_str().expect("tempdir path is UTF-8"),
                &format!("{}:refs/heads/main", prereq.as_str()),
            ],
        );
        run_git(&git, &origin, &["update-server-info"]);

        let (base_url, server) = serve_dumb_http(origin).await;

        Self {
            _tmp: tmp,
            base_url,
            server,
            root,
            prereq,
            tip,
            bundle,
            full_history_bundle,
            published_trees,
            published_blobs,
        }
    }

    /// The clone base URL to plug into `PromoteRuntimeConfig`; the
    /// origin answers `{base}/owner/name.git/...`.
    pub(crate) fn clone_base_url(&self) -> GitCloneBaseUrl {
        GitCloneBaseUrl::parse(&self.base_url).expect("local base url parses")
    }

    /// The parent of [`Self::prereq`]. It has no parent or files.
    pub(crate) fn root(&self) -> &GitObjectId {
        &self.root
    }

    /// The prerequisite commit — the staged receipt's
    /// `expected_remote_head`, and what the origin's branch serves.
    pub(crate) fn prereq(&self) -> &GitObjectId {
        &self.prereq
    }

    /// The bundle tip — the staged receipt's `new_head`.
    pub(crate) fn tip(&self) -> &GitObjectId {
        &self.tip
    }

    /// The trees and blobs in the base commit, which GitHub already has.
    pub(crate) fn published_contents(&self) -> (&[String], &[String]) {
        (&self.published_trees, &self.published_blobs)
    }

    pub(crate) fn bundle_bytes(&self) -> &[u8] {
        &self.bundle
    }

    /// The same tip, in a bundle that contains its whole history. This is what
    /// a push that creates a branch sends.
    pub(crate) fn full_history_bundle_bytes(&self) -> &[u8] {
        &self.full_history_bundle
    }
}

/// Serve `repo_dir` (a bare repo) as `/{ORIGIN_OWNER}/{ORIGIN_NAME}.git/**`
/// over plain HTTP/1.1 on an ephemeral local port. Static GETs only —
/// the dumb protocol needs nothing else.
async fn serve_dumb_http(repo_dir: PathBuf) -> (String, tokio::task::JoinHandle<()>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind fake origin listener");
    let addr = listener.local_addr().expect("fake origin local addr");
    let base_url = format!("http://{addr}/");

    let handle = tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                return;
            };
            let repo_dir = repo_dir.clone();
            let io = hyper_util::rt::TokioIo::new(stream);
            tokio::spawn(async move {
                let service = service_fn(move |req: hyper::Request<hyper::body::Incoming>| {
                    let repo_dir = repo_dir.clone();
                    async move { Ok::<_, Infallible>(serve_file(&repo_dir, req.uri().path())) }
                });
                // Connection errors (client hangup mid-fetch) are the
                // client's story to tell; nothing to do here.
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(io, service)
                    .await;
            });
        }
    });

    (base_url, handle)
}

fn serve_file(repo_dir: &Path, url_path: &str) -> Response<Full<Bytes>> {
    let not_found = || {
        Response::builder()
            .status(StatusCode::NOT_FOUND)
            .body(Full::new(Bytes::new()))
            .expect("static response builds")
    };
    let repo_prefix = format!("/{ORIGIN_OWNER}/{ORIGIN_NAME}.git/");
    let Some(rel) = url_path.strip_prefix(&repo_prefix) else {
        return not_found();
    };
    // The dumb client only requests paths inside the repo; refuse
    // anything that could escape it anyway.
    if rel.split('/').any(|seg| seg == ".." || seg.is_empty()) {
        return not_found();
    }
    match std::fs::read(repo_dir.join(rel)) {
        Ok(bytes) => Response::builder()
            .status(StatusCode::OK)
            .header("Content-Type", "application/octet-stream")
            .body(Full::new(Bytes::from(bytes)))
            .expect("static response builds"),
        Err(_) => not_found(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The fixture's own consistency: the bundle tip descends from the
    /// prerequisite, the origin serves `info/refs` naming the
    /// prerequisite, and unknown paths 404.
    #[tokio::test]
    async fn origin_serves_info_refs_for_the_prereq() {
        let origin = FakeOrigin::start().await;
        assert_ne!(origin.prereq(), origin.tip());
        assert!(!origin.bundle_bytes().is_empty());

        let url = format!(
            "{}{}/{}.git/info/refs",
            origin.base_url, ORIGIN_OWNER, ORIGIN_NAME
        );
        let body = reqwest::get(&url).await.unwrap().text().await.unwrap();
        assert!(
            body.contains(origin.prereq().as_str()) && body.contains("refs/heads/main"),
            "info/refs must advertise the prerequisite at refs/heads/main, got: {body}",
        );

        let escape = format!(
            "{}{}/{}.git/../../../etc/passwd",
            origin.base_url, ORIGIN_OWNER, ORIGIN_NAME
        );
        let status = reqwest::Client::new()
            .get(&escape)
            .send()
            .await
            .unwrap()
            .status();
        assert_ne!(status.as_u16(), 200, "traversal must not serve files");
    }
}
