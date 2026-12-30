//! Prepare mock GitHub replies and real Git repositories for replay tests.

use super::*;
pub(super) use crate::test_support::{
    commit_empty, commit_merge, git_stdout, init_test_repo, required_tool, rev_parse, run_git,
    sample_identity, sample_object_id, sample_repo, shell_quote_path, write_executable_script,
};

use crate::github_git_db::GitDataHttp;

use serde_json::json;
use wiremock::matchers::{body_json, method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

/// Send Git database requests to the test server with the supplied token.
pub(super) fn client_against(server: &MockServer, token: &str) -> GitDataClient {
    GitDataClient::new(&GitDataHttp::production(), server.uri(), token.to_string())
}

/// Expect one request to upload these exact bytes and return `returned` as the
/// blob ID.
pub(super) async fn mount_blob_create(server: &MockServer, content: &[u8], returned: &GitObjectId) {
    use base64::Engine as _;
    let encoded = base64::engine::general_purpose::STANDARD.encode(content);
    Mock::given(method("POST"))
        .and(path("/repos/owner/name/git/blobs"))
        .and(body_json(json!({
            "content": encoded,
            "encoding": "base64",
        })))
        .respond_with(ResponseTemplate::new(201).set_body_json(json!({
            "sha": returned.as_str(),
        })))
        .expect(1)
        .mount(server)
        .await;
}

/// Expect one tree creation with `expected_body` and return the supplied tree ID.
pub(super) async fn mount_tree_create(
    server: &MockServer,
    expected_body: serde_json::Value,
    returned: &GitObjectId,
) {
    Mock::given(method("POST"))
        .and(path("/repos/owner/name/git/trees"))
        .and(body_json(expected_body))
        .respond_with(ResponseTemplate::new(201).set_body_json(json!({
            "sha": returned.as_str(),
        })))
        .expect(1)
        .mount(server)
        .await;
}

/// Expect one commit creation with `expected_body` and return the supplied commit
/// ID.
pub(super) async fn mount_commit_create(
    server: &MockServer,
    expected_body: serde_json::Value,
    returned: &GitObjectId,
) {
    Mock::given(method("POST"))
        .and(path("/repos/owner/name/git/commits"))
        .and(body_json(expected_body))
        .respond_with(ResponseTemplate::new(201).set_body_json(json!({
            "sha": returned.as_str(),
        })))
        .expect(1)
        .mount(server)
        .await;
}

/// Allow for a busy CI host while still catching a stalled Git command.
pub(super) const TEST_GIT_TIMEOUT: Duration = Duration::from_secs(10);
