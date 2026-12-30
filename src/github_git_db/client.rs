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
        let mut url = format!(
            "{}/repos/{}/{}",
            self.api_base.trim_end_matches('/'),
            repo.owner,
            repo.name,
        );
        if !path.is_empty() {
            url.push('/');
            url.push_str(path);
        }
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

    /// Return the name of the repository's default branch. The branch might not
    /// exist, for example if the repository is empty.
    pub async fn default_branch(&self, repo: &RepoRef) -> Result<String, GitDataError> {
        let response = self
            .request(reqwest::Method::GET, repo, "")
            .timeout(self.small_call)
            .send()
            .await?;
        let response = into_success(response).await?;
        let parsed: GetRepoResponse = response.json().await?;
        Ok(parsed.default_branch)
    }

    /// List every branch and the commit it points to. Return an error if there
    /// are more than [`MAX_LISTED_BRANCHES`] branches.
    ///
    /// If someone deletes a branch while we fetch the pages, the later ones move
    /// up by one place and we can miss one. When there is more than one page,
    /// list the branches again until we get the same result twice in a row.
    pub async fn list_branch_heads(
        &self,
        repo: &RepoRef,
    ) -> Result<Vec<(String, GitObjectId)>, GitDataError> {
        let mut previous = None;
        for _ in 0..MAX_BRANCH_LISTINGS {
            let heads = self.list_branch_heads_once(repo).await?;
            if heads.len() < BRANCHES_PER_PAGE || previous.as_ref() == Some(&heads) {
                return Ok(heads);
            }
            previous = Some(heads);
        }
        Err(GitDataError::BranchesKeepChanging)
    }

    /// Fetch each page of the list of branches.
    async fn list_branch_heads_once(
        &self,
        repo: &RepoRef,
    ) -> Result<Vec<(String, GitObjectId)>, GitDataError> {
        let mut heads = Vec::new();
        // A full page means that there might be another one, so allow one extra
        // request in case the repository has exactly the maximum number of
        // branches.
        for page in 1..=MAX_LISTED_BRANCHES / BRANCHES_PER_PAGE + 1 {
            let path = format!("branches?per_page={BRANCHES_PER_PAGE}&page={page}");
            let response = self
                .request(reqwest::Method::GET, repo, &path)
                .timeout(self.small_call)
                .send()
                .await?;
            let response = into_success(response).await?;
            let listed: Vec<ListedBranch> = response.json().await?;
            let last = listed.len() < BRANCHES_PER_PAGE;
            heads.extend(listed.into_iter().map(|b| (b.name, b.commit.sha)));
            if heads.len() > MAX_LISTED_BRANCHES {
                break;
            }
            if last {
                return Ok(heads);
            }
        }
        Err(GitDataError::TooManyBranches {
            max: MAX_LISTED_BRANCHES,
        })
    }

    /// Return where the named branch is, or [`BranchState::Absent`] if it
    /// doesn't exist. Pass the branch name as written in Git, including any
    /// slashes. The branch must point to a commit.
    ///
    /// GitHub also returns 404 if the token can't see the repository, so
    /// `Absent` doesn't prove that the branch is missing. That's safe, because
    /// [`create_ref`](Self::create_ref) then fails.
    pub async fn branch_state(
        &self,
        repo: &RepoRef,
        branch: &GitBranchName,
    ) -> Result<BranchState, GitDataError> {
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
        if response.status() == reqwest::StatusCode::NOT_FOUND {
            return Ok(BranchState::Absent);
        }
        let response = into_success(response).await?;
        let parsed: GetRefResponse = response.json().await?;
        if parsed.object.object_type != "commit" {
            return Err(GitDataError::UnexpectedRefObjectType {
                ref_name: format!("refs/heads/{}", branch.as_str()),
                object_type: parsed.object.object_type,
            });
        }
        Ok(BranchState::At(parsed.object.sha))
    }

    /// Ask GitHub to fast-forward the branch to `new_head`. The client always
    /// sends `force: false`. A successful response confirms the update. GitHub
    /// can reject it if the branch has moved.
    ///
    /// Check the expected tip separately with [`Self::branch_state`]. The two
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

    /// Create the named branch at `head`, which must be a commit that GitHub
    /// already has.
    ///
    /// GitHub rejects this if the branch already exists, even if it points at
    /// the same commit. This means we can't move a branch that someone else
    /// created first.
    pub async fn create_ref(
        &self,
        repo: &RepoRef,
        branch: &GitBranchName,
        head: &GitObjectId,
    ) -> Result<(), GitDataError> {
        let body = CreateRefBody {
            ref_name: &branch.as_heads_ref(),
            sha: head,
        };
        let response = self
            .request(reqwest::Method::POST, repo, "git/refs")
            .timeout(self.small_call)
            .json(&body)
            .send()
            .await?;
        // Only a 201 means that the branch was created. If GitHub redirects the
        // request, the HTTP client follows it with a `GET`, which could return
        // 200 without creating anything.
        if response.status() == reqwest::StatusCode::CREATED {
            return Ok(());
        }
        Err(api_error(response).await)
    }
}

/// The response if GitHub answered 2xx, else the status and body it sent.
async fn into_success(response: reqwest::Response) -> Result<reqwest::Response, GitDataError> {
    if response.status().is_success() {
        return Ok(response);
    }
    Err(api_error(response).await)
}

async fn api_error(response: reqwest::Response) -> GitDataError {
    let status = response.status();
    let body = response.text().await.unwrap_or_default();
    GitDataError::ApiError { status, body }
}
