//! Read and create Git objects on GitHub for one approval. Only the branch update
//! publishes the uploaded commits.

use super::*;

impl GitDataClient {
    /// A request to `{api_base}/repos/{owner}/{name}/{path}` carrying the
    /// App token and the three headers every Git Data call sends. Callers
    /// add a body, and a `small_call` timeout where the response is small.
    fn request(
        &self,
        method: reqwest::Method,
        repo: &RepoRef,
        path: &str,
    ) -> reqwest::RequestBuilder {
        let url = format!(
            "{}/repos/{}/{}/{path}",
            self.api_base.trim_end_matches('/'),
            repo.owner,
            repo.name,
        );
        self.http
            .request(method, &url)
            .bearer_auth(&self.token)
            .header("Accept", ACCEPT_HEADER)
            .header("X-GitHub-Api-Version", API_VERSION_HEADER)
            .header("User-Agent", USER_AGENT_HEADER)
    }

    /// Authenticate requests to `api_base` with the supplied installation token.
    /// Pass the API root without a trailing slash, for example
    /// `https://api.github.com`. Reuse the broker’s HTTP transport.
    pub fn new(http: &GitDataHttp, api_base: impl Into<String>, token: impl Into<String>) -> Self {
        Self {
            http: http.http.clone(),
            small_call: http.small_call,
            api_base: api_base.into(),
            token: token.into(),
        }
    }

    /// Store the exact bytes of a blob and return the object ID GitHub assigns.
    /// Binary and text files use the same interface.
    pub async fn create_blob(
        &self,
        repo: &RepoRef,
        content: &[u8],
    ) -> Result<GitObjectId, GitDataError> {
        // Base64 preserves the file bytes even when they contain invalid UTF-8.
        let body = BlobCreateBody {
            content: BASE64_STANDARD.encode(content),
            encoding: "base64",
        };
        let response = self
            .request(reqwest::Method::POST, repo, "git/blobs")
            // No `small_call` override here — deliberately. This is the
            // one request whose body can be huge (up to the staging
            // repo's 256 MiB per-object ceiling, base64-expanded), and
            // GitHub sends no response bytes until it has consumed the
            // upload, so any bound shorter than a slow uplink needs
            // would kill a legitimately progressing push. The
            // client-level `total` ceiling is what bounds it.
            .json(&body)
            .send()
            .await?;
        let response = into_success(response).await?;
        let parsed: BlobCreateResponse = response.json().await?;
        Ok(parsed.sha)
    }

    /// Create a directory tree and return its GitHub ID. Supply the complete list
    /// of entries, using the IDs of any files and subtrees already uploaded. An
    /// empty slice requests the empty tree.
    pub async fn create_tree(
        &self,
        repo: &RepoRef,
        entries: &[TreeEntry],
    ) -> Result<GitObjectId, GitDataError> {
        let body = TreeCreateBody {
            tree: entries
                .iter()
                .map(|entry| TreeEntryWire {
                    path: &entry.path,
                    mode: entry.kind.mode(),
                    object_type: entry.kind.object_type(),
                    sha: &entry.sha,
                })
                .collect(),
        };
        let response = self
            .request(reqwest::Method::POST, repo, "git/trees")
            // No `small_call` override: like `create_blob`, this is an
            // object upload whose body scales with repo content (one
            // wire entry per tree row), so it runs under the
            // client-level `total` ceiling.
            .json(&body)
            .send()
            .await?;
        let response = into_success(response).await?;
        let parsed: TreeCreateResponse = response.json().await?;
        Ok(parsed.sha)
    }

    /// Create a commit without updating a branch. Include any trailers in the
    /// supplied message. The client sends the text unchanged.
    ///
    /// With a supplied signature, this returns the commit ID only if GitHub
    /// confirms verification. A failed or missing verdict is an error even if the
    /// object was created. With no signature, this sends an unsigned commit and
    /// ignores the verdict.
    pub async fn create_commit(
        &self,
        repo: &RepoRef,
        request: &CommitRequest<'_>,
    ) -> Result<GitObjectId, GitDataError> {
        let body = CommitCreateBody {
            message: request.message,
            tree: request.tree,
            parents: request.parents,
            author: identity_wire(request.author),
            committer: identity_wire(request.committer),
            signature: request.signature,
        };
        let response = self
            .request(reqwest::Method::POST, repo, "git/commits")
            // No `small_call` override: a commit object's body is
            // dominated by its message, which the staging repo admits
            // at up to its 256 MiB per-object ceiling and which is
            // forwarded here verbatim. Like the blob upload, this runs
            // under the client-level `total` ceiling.
            .json(&body)
            .send()
            .await?;
        let response = into_success(response).await?;
        // A successful HTTP response alone confirms creation. Check the separate
        // verification result before exposing a signed commit ID for publication.
        let parsed: CommitCreateResponse = response.json().await?;
        if request.signature.is_some() {
            match parsed.verification {
                Some(CommitVerification { verified: true, .. }) => {}
                Some(CommitVerification {
                    verified: false,
                    reason,
                }) => {
                    return Err(GitDataError::UnverifiedSignedCommit {
                        sha: parsed.sha.clone(),
                        reason,
                    });
                }
                None => {
                    return Err(GitDataError::MissingVerification {
                        sha: parsed.sha.clone(),
                    });
                }
            }
        }
        Ok(parsed.sha)
    }

    /// Return the current commit ID of the named branch. Pass the branch name as
    /// written in Git, including any slashes. The response must identify a
    /// commit.
    pub async fn get_branch_head(
        &self,
        repo: &RepoRef,
        branch: &GitBranchName,
    ) -> Result<GitObjectId, GitDataError> {
        // Keep separators in names such as feature/foo, but encode characters
        // such as # in release#1 so the URL has no unintended fragment.
        let path = format!(
            "git/ref/heads/{}",
            percent_encode_ref_segment(branch.as_str())
        );
        let response = self
            .request(reqwest::Method::GET, repo, &path)
            .timeout(self.small_call)
            .send()
            .await?;
        let response = into_success(response).await?;
        let parsed: GetRefResponse = response.json().await?;
        if parsed.object.object_type != "commit" {
            return Err(GitDataError::UnexpectedRefObjectType {
                ref_name: format!("refs/heads/{}", branch.as_str()),
                object_type: parsed.object.object_type,
            });
        }
        Ok(parsed.object.sha)
    }

    /// Ask GitHub to fast-forward the branch to `new_head`. The client always
    /// sends `force: false`. A successful response confirms the update. GitHub
    /// can reject it if the branch has moved.
    ///
    /// Check the expected tip separately with [`Self::get_branch_head`]. The two
    /// requests are not atomic.
    pub async fn update_ref(
        &self,
        repo: &RepoRef,
        branch: &GitBranchName,
        new_head: &GitObjectId,
    ) -> Result<(), GitDataError> {
        // GitHub uses plural refs for PATCH and singular ref for GET.
        let path = format!(
            "git/refs/heads/{}",
            percent_encode_ref_segment(branch.as_str())
        );
        let body = UpdateRefBody {
            sha: new_head,
            force: false,
        };
        let response = self
            .request(reqwest::Method::PATCH, repo, &path)
            .timeout(self.small_call)
            .json(&body)
            .send()
            .await?;
        into_success(response).await?;
        Ok(())
    }
}

/// The response if GitHub answered 2xx, else the status and body it sent.
async fn into_success(response: reqwest::Response) -> Result<reqwest::Response, GitDataError> {
    let status = response.status();
    if status.is_success() {
        return Ok(response);
    }
    let body = response.text().await.unwrap_or_default();
    Err(GitDataError::ApiError { status, body })
}
