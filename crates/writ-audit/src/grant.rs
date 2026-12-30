//! Record each request for a credential, the policy decision and the result of any
//! attempt to issue the credential.

use rusqlite::{Connection, OptionalExtension, Row, params};
use serde::{Deserialize, Serialize};

use super::effect_table::{EffectAuditTable, sealed};
use super::{AuditError, AuditLog};
use writ_core::core::{
    CapabilityRequest, CredentialGrant, GitHubGrantedScope, GitHubRequest, GrantedScope, Jti,
    MetadataAccess, PolicyDecision, RequestId, SessionId, UnixMillis,
};

// Allow the same clock skew here as the backend does when checking a credential's
// lifetime. A larger allowance could hide a grant that outlives its policy limit.
const AUDIT_TTL_SKEW_TOLERANCE_MILLIS: i64 = 60_000;

/// A credential request that policy refused before the broker contacted the
/// backend.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MintDenialRecord {
    pub request_id: RequestId,
    pub denied_at: UnixMillis,
    /// The explanation the broker gave the agent.
    pub reason: String,
}

/// Details of a backend failure after policy allowed the request.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct MintFailureRecord {
    /// The error and its chain of causes, for the audit log.
    pub error: String,
}

/// What the agent asked for and what policy decided. Record both before contacting
/// the backend so the request survives a crash or a concurrent session close.
#[derive(Debug)]
pub struct PreMintRecord<'a> {
    pub request_id: RequestId,
    pub session_id: SessionId,
    pub received_at: UnixMillis,
    pub request: &'a CapabilityRequest,
    pub decision: &'a PolicyDecision,
}

/// How a request for a credential ended. Record one outcome for every request,
/// including requests that policy denied.
#[derive(Clone, Debug)]
pub enum HostMintOutcome<'a> {
    /// Policy refused the request. Supply the same reason the broker gave the
    /// agent.
    Denied {
        request_id: RequestId,
        denied_at: UnixMillis,
        reason: &'a str,
    },
    /// Policy allowed the request but the backend failed. Include the full error
    /// and its causes here, even if the agent saw a shorter message.
    Failed {
        request_id: RequestId,
        failed_at: UnixMillis,
        error: &'a str,
    },
    /// The backend issued a credential. The grant describes the permissions it
    /// actually issued.
    Granted(&'a CredentialGrant),
}

impl HostMintOutcome<'_> {
    /// The request this outcome belongs to.
    pub fn request_id(&self) -> RequestId {
        match self {
            Self::Denied { request_id, .. } | Self::Failed { request_id, .. } => *request_id,
            Self::Granted(grant) => grant.request_id,
        }
    }
}

/// Record a credential request and check its result against the decision on file.
///
/// Call `begin_effect::<HostMintAuditTable>` with a [`PreMintRecord`] before asking
/// the backend for a credential. Finish with [`HostMintOutcome`], even for a policy
/// denial. A grant must agree with the recorded decision, and a denial must give
/// the same reason.
pub struct HostMintAuditTable;

impl sealed::Sealed for HostMintAuditTable {}

impl EffectAuditTable for HostMintAuditTable {
    type RequestRow<'a> = PreMintRecord<'a>;
    type OutcomeRow<'a> = HostMintOutcome<'a>;
    type Key = RequestId;

    const REQUEST_TABLE: &'static str = "request";
    // Grants, failures and denials have different fields, so each uses its own
    // table. This view exposes all three by request ID for the startup scan.
    const OUTCOME_TABLE: &'static str = "mint_outcome";
    const LABEL: &'static str = "Host mint";

    fn insert_request(conn: &Connection, row: &PreMintRecord<'_>) -> Result<(), AuditError> {
        insert_pre_mint_row(conn, row)
    }

    fn insert_outcome(conn: &Connection, row: &HostMintOutcome<'_>) -> Result<(), AuditError> {
        match row {
            HostMintOutcome::Denied {
                request_id,
                denied_at,
                reason,
            } => insert_mint_denied_row(conn, *request_id, *denied_at, reason),
            HostMintOutcome::Failed {
                request_id,
                failed_at,
                error,
            } => insert_mint_failure_row(conn, *request_id, *failed_at, error),
            HostMintOutcome::Granted(grant) => insert_grant_row(conn, grant),
        }
    }

    fn session_id(row: &PreMintRecord<'_>) -> SessionId {
        row.session_id
    }

    fn request_key(row: &PreMintRecord<'_>) -> RequestId {
        row.request_id
    }

    fn outcome_key(row: &HostMintOutcome<'_>) -> RequestId {
        row.request_id()
    }
}

/// Insert the request in the transaction that checked the session.
fn insert_pre_mint_row(conn: &Connection, r: &PreMintRecord<'_>) -> Result<(), AuditError> {
    // Before we even touch the DB, make sure the decision's scope is
    // one the request could justify. Without this check a caller who
    // wires the wrong decision to the wrong request would persist an
    // audit row claiming authority the agent never asked for — e.g. a
    // Metadata request paired with a Grant of contents:write on a
    // different repo.
    if let PolicyDecision::Grant { scope, .. } = r.decision
        && !scope_authorised_by_request(r.request, scope)
    {
        return Err(AuditError::Invariant(
            "decision scope is not authorised by the request",
        ));
    }

    let request_json = serde_json::to_string(r.request)?;
    let decision_json = serde_json::to_string(r.decision)?;

    conn.execute(
        "INSERT INTO request (
             request_id,
             session_id,
             received_at,
             request_json,
             decision_json
         ) VALUES (?1, ?2, ?3, ?4, ?5)",
        params![
            r.request_id.as_uuid().to_string(),
            r.session_id.as_uuid().to_string(),
            r.received_at.as_millis(),
            request_json,
            decision_json,
        ],
    )?;
    Ok(())
}

/// Insert one `grant_log` row, verified against the decision the `request` row
/// already holds. Runs inside the caller's transaction.
fn insert_grant_row(conn: &Connection, grant: &CredentialGrant) -> Result<(), AuditError> {
    let grant_scope_json = serde_json::to_string(&grant.scope)?;
    let github_app_id = grant
        .github_app_id
        .ok_or(AuditError::Invariant("grant.github_app_id is missing"))?;
    let github_app_id = i64::try_from(github_app_id)
        .map_err(|_| AuditError::Invariant("grant.github_app_id exceeds SQLite integer"))?;

    // Load the pre-mint decision so we can verify the grant
    // agrees with it. This couples audit integrity to what the
    // DB actually holds rather than trusting the caller — a
    // lying caller can't produce a row that disagrees with the
    // recorded decision.
    let recorded: Option<(String, String)> = conn
        .query_row(
            "SELECT session_id, decision_json FROM request WHERE request_id = ?1",
            params![grant.request_id.as_uuid().to_string()],
            |row| Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?)),
        )
        .optional()?;
    let (session_id_str, decision_json) = recorded.ok_or(AuditError::Invariant(
        "no pre-mint request row for this grant",
    ))?;

    if grant.session_id.as_uuid().to_string() != session_id_str {
        return Err(AuditError::Invariant(
            "grant.session_id != request.session_id",
        ));
    }

    let decision: PolicyDecision = serde_json::from_str(&decision_json)?;
    let (decision_scope, decision_ttl) = match decision {
        PolicyDecision::Grant { scope, ttl } => (scope, ttl),
        PolicyDecision::Deny { .. } => {
            return Err(AuditError::Invariant(
                "cannot record a grant for a Deny decision",
            ));
        }
    };

    // Decision and grant are both authority claims about the same
    // request, so they must agree on what that authority is.
    if grant.scope != decision_scope {
        return Err(AuditError::Invariant("grant.scope != decision.scope"));
    }
    // An inverted expiry (expires before issued) would silently
    // pass the TTL-ceiling comparison below because saturating_sub
    // of a negative gap is a negative lifetime, trivially less
    // than any positive ceiling. Reject explicitly.
    if grant.expires_at < grant.issued_at {
        return Err(AuditError::Invariant("grant expires before it was issued"));
    }
    let lifetime_millis = grant
        .expires_at
        .as_millis()
        .saturating_sub(grant.issued_at.as_millis());
    let max_millis = decision_ttl
        .as_i64()
        .saturating_mul(1000)
        .saturating_add(AUDIT_TTL_SKEW_TOLERANCE_MILLIS);
    if lifetime_millis > max_millis {
        return Err(AuditError::Invariant("grant lifetime exceeds decision ttl"));
    }

    conn.execute(
        "INSERT INTO grant_log (jti, request_id, session_id, github_app_id, scope_json, issued_at, expires_at) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
        params![
            grant.jti.as_uuid().to_string(),
            grant.request_id.as_uuid().to_string(),
            grant.session_id.as_uuid().to_string(),
            github_app_id,
            grant_scope_json,
            grant.issued_at.as_millis(),
            grant.expires_at.as_millis(),
        ],
    )?;
    Ok(())
}

/// Insert one `mint_failure` row. Runs inside the caller's transaction.
fn insert_mint_failure_row(
    conn: &Connection,
    request_id: RequestId,
    failed_at: UnixMillis,
    error: &str,
) -> Result<(), AuditError> {
    if error.is_empty() {
        return Err(AuditError::Invariant(
            "mint failure message must not be empty",
        ));
    }
    let failure_json = serde_json::to_string(&MintFailureRecord {
        error: error.to_string(),
    })?;

    // Refuse to record a mint failure against a request whose
    // decision was Deny — such a row would be nonsense (a denied
    // request never reaches the mint step).
    match recorded_decision(
        conn,
        request_id,
        "no pre-mint request row for this mint failure",
    )? {
        PolicyDecision::Grant { .. } => {}
        PolicyDecision::Deny { .. } => {
            return Err(AuditError::Invariant(
                "cannot record a mint failure for a Deny decision",
            ));
        }
    }

    conn.execute(
        "INSERT INTO mint_failure (request_id, failed_at, failure_json) \
         VALUES (?1, ?2, ?3)",
        params![
            request_id.as_uuid().to_string(),
            failed_at.as_millis(),
            failure_json,
        ],
    )?;
    Ok(())
}

/// Check the denial against the decision on file before recording it.
fn insert_mint_denied_row(
    conn: &Connection,
    request_id: RequestId,
    denied_at: UnixMillis,
    reason: &str,
) -> Result<(), AuditError> {
    if reason.is_empty() {
        return Err(AuditError::Invariant("denial reason must not be empty"));
    }
    // If the reasons differ, a reviewer cannot tell which explanation reached the
    // agent.
    match recorded_decision(conn, request_id, "no pre-mint request row for this denial")? {
        PolicyDecision::Deny {
            reason: decided_reason,
        } => {
            if decided_reason != reason {
                return Err(AuditError::Invariant("denial reason != decision reason"));
            }
        }
        PolicyDecision::Grant { .. } => {
            return Err(AuditError::Invariant(
                "cannot record a denial for a Grant decision",
            ));
        }
    }

    conn.execute(
        "INSERT INTO mint_denied (request_id, denied_at, reason) VALUES (?1, ?2, ?3)",
        params![
            request_id.as_uuid().to_string(),
            denied_at.as_millis(),
            reason,
        ],
    )?;
    Ok(())
}

/// Read the stored decision. If the request is absent, use `missing` to identify
/// the operation that needed it.
fn recorded_decision(
    conn: &Connection,
    request_id: RequestId,
    missing: &'static str,
) -> Result<PolicyDecision, AuditError> {
    let decision_json: Option<String> = conn
        .query_row(
            "SELECT decision_json FROM request WHERE request_id = ?1",
            params![request_id.as_uuid().to_string()],
            |row| row.get::<_, String>(0),
        )
        .optional()?;
    let decision_json = decision_json.ok_or(AuditError::Invariant(missing))?;
    Ok(serde_json::from_str::<PolicyDecision>(&decision_json)?)
}

impl AuditLog {
    /// List the credentials issued for this session, oldest first. Grants issued in
    /// the same millisecond appear in the order they were recorded.
    pub fn list_grants_for_session(
        &self,
        id: SessionId,
    ) -> Result<Vec<CredentialGrant>, AuditError> {
        self.with_conn(|c| {
            // SQLite may return tied rows in any order unless the query breaks the
            // tie.
            let mut stmt = c.prepare(
                "SELECT jti, request_id, session_id, github_app_id, scope_json, issued_at, expires_at \
                 FROM grant_log WHERE session_id = ?1 ORDER BY issued_at ASC, rowid ASC",
            )?;
            let rows = stmt
                .query_map(params![id.as_uuid().to_string()], grant_from_row)?
                .collect::<Result<Vec<_>, _>>()?;
            rows.into_iter().collect::<Result<Vec<_>, _>>()
        })
    }

    /// List requests that policy denied for this session, oldest first. Denials in
    /// the same millisecond appear in the order they were recorded. Backend
    /// failures are excluded.
    pub fn list_mint_denials_for_session(
        &self,
        id: SessionId,
    ) -> Result<Vec<MintDenialRecord>, AuditError> {
        self.with_conn(|c| {
            // Only the request carries the session ID, so look it up there.
            let mut stmt = c.prepare(
                "SELECT d.request_id, d.denied_at, d.reason \
                 FROM mint_denied d JOIN request r ON r.request_id = d.request_id \
                 WHERE r.session_id = ?1 ORDER BY d.denied_at ASC, d.rowid ASC",
            )?;
            let rows = stmt
                .query_map(params![id.as_uuid().to_string()], |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, i64>(1)?,
                        row.get::<_, String>(2)?,
                    ))
                })?
                .collect::<Result<Vec<_>, _>>()?;
            rows.into_iter()
                .map(|(request_id, denied_at, reason)| {
                    let request_id = uuid::Uuid::parse_str(&request_id)
                        .map_err(|_| AuditError::Invariant("denial row: request_id not a uuid"))?;
                    Ok(MintDenialRecord {
                        request_id: RequestId::from_uuid(request_id),
                        denied_at: UnixMillis::from_millis(denied_at),
                        reason,
                    })
                })
                .collect()
        })
    }

    /// Check whether this session has ever received a grant matching `request`. For
    /// example, an earlier clone might have established read access to the same
    /// repository.
    ///
    /// This checks the recorded scope. It does not check whether the credential is
    /// still valid or the session is still open.
    pub fn session_holds_grant_authorising(
        &self,
        session_id: SessionId,
        request: &CapabilityRequest,
    ) -> Result<bool, AuditError> {
        Ok(self
            .list_grants_for_session(session_id)?
            .iter()
            .any(|grant| scope_authorised_by_request(request, &grant.scope)))
    }

    /// Look up a grant by its token ID. Returns `None` if the log has no grant for
    /// that ID.
    pub fn get_grant(&self, jti: Jti) -> Result<Option<CredentialGrant>, AuditError> {
        self.with_conn(|c| {
            let row = c
                .query_row(
                    "SELECT jti, request_id, session_id, github_app_id, scope_json, issued_at, expires_at \
                     FROM grant_log WHERE jti = ?1",
                    params![jti.as_uuid().to_string()],
                    grant_from_row,
                )
                .optional()?;
            match row {
                Some(Ok(g)) => Ok(Some(g)),
                Some(Err(e)) => Err(e),
                None => Ok(None),
            }
        })
    }
}

/// Check that this scope could have come from this request. We can compare the
/// repository and permissions without the configuration needed to rerun policy.
fn scope_authorised_by_request(request: &CapabilityRequest, scope: &GrantedScope) -> bool {
    match (request, scope) {
        (CapabilityRequest::GitHub(r), GrantedScope::GitHub(s)) => {
            github_scope_authorised_by_request(r, s)
        }
    }
}

fn github_scope_authorised_by_request(r: &GitHubRequest, s: &GitHubGrantedScope) -> bool {
    // Policy copies the repository name verbatim. Comparing it byte for byte also
    // catches edits that only changed its case.
    if &s.repository != r.repo() {
        return false;
    }
    // Every GitHub installation token includes metadata read access. Match
    // explicitly so adding another access level requires a decision here.
    match s.permissions.metadata {
        None | Some(MetadataAccess::Read) => {}
    }
    match r {
        GitHubRequest::Metadata { .. } => {
            s.permissions.contents.is_none()
                && s.permissions.issues.is_none()
                && s.permissions.pull_requests.is_none()
        }
        GitHubRequest::Contents { access, .. } => {
            s.permissions.contents == Some(*access)
                && s.permissions.issues.is_none()
                && s.permissions.pull_requests.is_none()
        }
        GitHubRequest::Issues { access, .. } => {
            s.permissions.issues == Some(*access)
                && s.permissions.contents.is_none()
                && s.permissions.pull_requests.is_none()
        }
        GitHubRequest::PullRequests { access, .. } => {
            s.permissions.pull_requests == Some(*access)
                && s.permissions.contents.is_none()
                && s.permissions.issues.is_none()
        }
    }
}

pub(super) fn grant_from_row(
    row: &Row<'_>,
) -> rusqlite::Result<Result<CredentialGrant, AuditError>> {
    let jti_str: String = row.get("jti")?;
    let request_id_str: String = row.get("request_id")?;
    let session_id_str: String = row.get("session_id")?;
    let github_app_id: Option<i64> = row.get("github_app_id")?;
    let scope_json: String = row.get("scope_json")?;
    let issued_at: i64 = row.get("issued_at")?;
    let expires_at: i64 = row.get("expires_at")?;

    let parse = || -> Result<CredentialGrant, AuditError> {
        let jti = uuid::Uuid::parse_str(&jti_str)
            .map_err(|_| AuditError::Invariant("grant row: jti not a uuid"))?;
        let request_id = uuid::Uuid::parse_str(&request_id_str)
            .map_err(|_| AuditError::Invariant("grant row: request_id not a uuid"))?;
        let session_id = uuid::Uuid::parse_str(&session_id_str)
            .map_err(|_| AuditError::Invariant("grant row: session_id not a uuid"))?;
        let github_app_id = github_app_id
            .map(|id| {
                u64::try_from(id)
                    .map_err(|_| AuditError::Invariant("grant row: github_app_id is negative"))
            })
            .transpose()?;
        let scope: GrantedScope = serde_json::from_str(&scope_json)?;
        Ok(CredentialGrant {
            jti: Jti::from_uuid(jti),
            request_id: RequestId::from_uuid(request_id),
            session_id: SessionId::from_uuid(session_id),
            github_app_id,
            scope,
            issued_at: UnixMillis::from_millis(issued_at),
            expires_at: UnixMillis::from_millis(expires_at),
        })
    };
    Ok(parse())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::{
        pre_mint, record_grant, record_mint_failure, sample_repo, sample_request, sample_scope,
        sample_session,
    };
    use writ_core::core::{
        GitHubAccess, GitHubGrantedScope, GitHubPermissions, GitHubRequest, MetadataAccess,
        RepoRef, TtlSeconds,
    };

    #[test]
    fn pre_mint_then_record_grant_writes_both_tables() {
        let log = AuditLog::open_in_memory().unwrap();
        let s = sample_session();
        log.open_session(&s).unwrap();

        let request_id = RequestId::new();
        let req = sample_request();
        let scope = sample_scope();
        let decision = PolicyDecision::Grant {
            scope: scope.clone(),
            ttl: TtlSeconds::new(300).unwrap(),
        };
        let grant = CredentialGrant {
            jti: Jti::new(),
            request_id,
            session_id: s.session_id,
            github_app_id: Some(42),
            scope: scope.clone(),
            issued_at: UnixMillis::from_millis(1_700_000_100),
            expires_at: UnixMillis::from_millis(1_700_000_400),
        };

        pre_mint(
            &log,
            request_id,
            s.session_id,
            &req,
            &decision,
            UnixMillis::from_millis(1_700_000_100),
        )
        .unwrap();
        record_grant(&log, &grant).unwrap();

        let grants = log.list_grants_for_session(s.session_id).unwrap();
        assert_eq!(grants, vec![grant.clone()]);
        let got = log.get_grant(grant.jti).unwrap().unwrap();
        assert_eq!(got, grant);
    }

    #[test]
    fn session_holds_grant_authorising_matches_only_the_recorded_request() {
        let log = AuditLog::open_in_memory().unwrap();
        let s = sample_session();
        log.open_session(&s).unwrap();

        let request_id = RequestId::new();
        let req = sample_request();
        let scope = sample_scope();
        let decision = PolicyDecision::Grant {
            scope: scope.clone(),
            ttl: TtlSeconds::new(300).unwrap(),
        };
        pre_mint(
            &log,
            request_id,
            s.session_id,
            &req,
            &decision,
            UnixMillis::from_millis(1_700_000_100),
        )
        .unwrap();
        record_grant(
            &log,
            &CredentialGrant {
                jti: Jti::new(),
                request_id,
                session_id: s.session_id,
                github_app_id: Some(42),
                scope,
                issued_at: UnixMillis::from_millis(1_700_000_100),
                expires_at: UnixMillis::from_millis(1_700_000_400),
            },
        )
        .unwrap();

        // The recorded grant authorises the exact request it was minted from.
        assert!(
            log.session_holds_grant_authorising(s.session_id, &req)
                .unwrap()
        );
        // It does not authorise a different repository,
        let other_repo = CapabilityRequest::GitHub(GitHubRequest::Contents {
            access: GitHubAccess::Write,
            repo: RepoRef {
                owner: "o".into(),
                name: "other".into(),
            },
        });
        assert!(
            !log.session_holds_grant_authorising(s.session_id, &other_repo)
                .unwrap()
        );
        // nor any request for a session that holds no grants.
        assert!(
            !log.session_holds_grant_authorising(SessionId::new(), &req)
                .unwrap()
        );
    }

    #[test]
    fn record_grant_rejects_missing_github_app_id() {
        let log = AuditLog::open_in_memory().unwrap();
        let s = sample_session();
        log.open_session(&s).unwrap();

        let request_id = RequestId::new();
        let req = sample_request();
        let scope = sample_scope();
        let decision = PolicyDecision::Grant {
            scope: scope.clone(),
            ttl: TtlSeconds::new(300).unwrap(),
        };
        pre_mint(
            &log,
            request_id,
            s.session_id,
            &req,
            &decision,
            UnixMillis::from_millis(1_700_000_100),
        )
        .unwrap();

        let grant = CredentialGrant {
            jti: Jti::new(),
            request_id,
            session_id: s.session_id,
            github_app_id: None,
            scope,
            issued_at: UnixMillis::from_millis(1_700_000_100),
            expires_at: UnixMillis::from_millis(1_700_000_400),
        };

        let err = record_grant(&log, &grant).unwrap_err();
        assert!(
            matches!(err, AuditError::Invariant("grant.github_app_id is missing")),
            "got: {err:?}"
        );
    }

    #[test]
    fn pre_mint_for_deny_writes_no_grant() {
        let log = AuditLog::open_in_memory().unwrap();
        let s = sample_session();
        log.open_session(&s).unwrap();

        let request_id = RequestId::new();
        let req = sample_request();
        let decision = PolicyDecision::Deny {
            reason: "policy says no".into(),
        };

        pre_mint(
            &log,
            request_id,
            s.session_id,
            &req,
            &decision,
            UnixMillis::from_millis(1_700_000_100),
        )
        .unwrap();

        assert!(
            log.list_grants_for_session(s.session_id)
                .unwrap()
                .is_empty()
        );
    }

    // A denied request never reaches the backend, so it cannot produce a grant.
    #[test]
    fn record_grant_rejected_when_request_has_deny_decision() {
        let log = AuditLog::open_in_memory().unwrap();
        let s = sample_session();
        log.open_session(&s).unwrap();
        let request_id = RequestId::new();
        let req = sample_request();
        let decision = PolicyDecision::Deny {
            reason: "no".into(),
        };
        pre_mint(
            &log,
            request_id,
            s.session_id,
            &req,
            &decision,
            UnixMillis::from_millis(1_700_000_100),
        )
        .unwrap();

        let bogus_grant = CredentialGrant {
            jti: Jti::new(),
            request_id,
            session_id: s.session_id,
            github_app_id: Some(42),
            scope: sample_scope(),
            issued_at: UnixMillis::from_millis(1),
            expires_at: UnixMillis::from_millis(2),
        };
        let err = record_grant(&log, &bogus_grant).unwrap_err();
        assert!(matches!(err, AuditError::Invariant(_)));
    }

    // A grant needs a previously recorded request.
    #[test]
    fn record_grant_without_pre_mint_is_rejected() {
        let log = AuditLog::open_in_memory().unwrap();
        let s = sample_session();
        log.open_session(&s).unwrap();
        let grant = CredentialGrant {
            jti: Jti::new(),
            request_id: RequestId::new(),
            session_id: s.session_id,
            github_app_id: Some(42),
            scope: sample_scope(),
            issued_at: UnixMillis::from_millis(1),
            expires_at: UnixMillis::from_millis(2),
        };
        let err = record_grant(&log, &grant).unwrap_err();
        assert!(
            matches!(err, AuditError::Invariant(_)),
            "expected Invariant, got: {err:?}"
        );
    }

    // A backend failure also needs a previously recorded request.
    #[test]
    fn record_mint_failure_without_pre_mint_is_rejected() {
        let log = AuditLog::open_in_memory().unwrap();
        let err = record_mint_failure(&log, RequestId::new(), UnixMillis::from_millis(1), "boom")
            .unwrap_err();
        assert!(
            matches!(err, AuditError::Invariant(_)),
            "expected Invariant, got: {err:?}"
        );
    }

    #[test]
    fn grants_are_returned_in_issue_order() {
        let log = AuditLog::open_in_memory().unwrap();
        let s = sample_session();
        log.open_session(&s).unwrap();

        let mk_grant = |at: i64| {
            let request_id = RequestId::new();
            let decision = PolicyDecision::Grant {
                scope: sample_scope(),
                ttl: TtlSeconds::new(300).unwrap(),
            };
            let grant = CredentialGrant {
                jti: Jti::new(),
                request_id,
                session_id: s.session_id,
                github_app_id: Some(42),
                scope: sample_scope(),
                issued_at: UnixMillis::from_millis(at),
                expires_at: UnixMillis::from_millis(at + 300),
            };
            let request = sample_request();
            pre_mint(
                &log,
                request_id,
                s.session_id,
                &request,
                &decision,
                UnixMillis::from_millis(at),
            )
            .unwrap();
            record_grant(&log, &grant).unwrap();
            grant
        };

        let a = mk_grant(1000);
        let b = mk_grant(2000);
        let c = mk_grant(1500);

        let listed = log.list_grants_for_session(s.session_id).unwrap();
        assert_eq!(
            listed
                .iter()
                .map(|g| g.issued_at.as_millis())
                .collect::<Vec<_>>(),
            vec![1000, 1500, 2000]
        );
        assert_eq!(
            listed.iter().map(|g| g.jti).collect::<Vec<_>>(),
            vec![a.jti, c.jti, b.jti]
        );
    }

    /// With millisecond resolution two grants can still share an
    /// `issued_at`, so `list_grants_for_session` must fall back on insert
    /// order rather than leaving the tie undefined. Record two rows with
    /// identical timestamps and check they come back in the order they
    /// were written.
    #[test]
    fn grants_with_identical_issued_at_preserve_insert_order() {
        let log = AuditLog::open_in_memory().unwrap();
        let s = sample_session();
        log.open_session(&s).unwrap();

        let mk_grant = || {
            let request_id = RequestId::new();
            let decision = PolicyDecision::Grant {
                scope: sample_scope(),
                ttl: TtlSeconds::new(300).unwrap(),
            };
            let grant = CredentialGrant {
                jti: Jti::new(),
                request_id,
                session_id: s.session_id,
                github_app_id: Some(42),
                scope: sample_scope(),
                issued_at: UnixMillis::from_millis(5_000),
                expires_at: UnixMillis::from_millis(5_300),
            };
            let request = sample_request();
            pre_mint(
                &log,
                request_id,
                s.session_id,
                &request,
                &decision,
                UnixMillis::from_millis(5_000),
            )
            .unwrap();
            record_grant(&log, &grant).unwrap();
            grant
        };

        let first = mk_grant();
        let second = mk_grant();
        let third = mk_grant();

        let listed = log.list_grants_for_session(s.session_id).unwrap();
        assert_eq!(
            listed.iter().map(|g| g.jti).collect::<Vec<_>>(),
            vec![first.jti, second.jti, third.jti]
        );
    }

    /// If the decision grants one scope but the supplied grant record
    /// carries a different one, the two rows would describe contradictory
    /// authority for the same request. `record_grant` loads the recorded
    /// decision back from the DB so it can cross-check without trusting
    /// the caller to re-supply it.
    #[test]
    fn record_grant_rejects_grant_with_divergent_scope() {
        let log = AuditLog::open_in_memory().unwrap();
        let s = sample_session();
        log.open_session(&s).unwrap();

        let request_id = RequestId::new();
        let req = sample_request();
        let decision_scope = sample_scope();
        let decision = PolicyDecision::Grant {
            scope: decision_scope,
            ttl: TtlSeconds::new(300).unwrap(),
        };
        pre_mint(
            &log,
            request_id,
            s.session_id,
            &req,
            &decision,
            UnixMillis::from_millis(1_000),
        )
        .unwrap();

        let other_scope = GrantedScope::GitHub(GitHubGrantedScope {
            repository: RepoRef {
                owner: "different".into(),
                name: "repo".into(),
            },
            permissions: GitHubPermissions {
                contents: Some(GitHubAccess::Read),
                metadata: Some(MetadataAccess::Read),
                ..Default::default()
            },
        });
        let grant = CredentialGrant {
            jti: Jti::new(),
            request_id,
            session_id: s.session_id,
            github_app_id: Some(42),
            scope: other_scope,
            issued_at: UnixMillis::from_millis(1_000),
            expires_at: UnixMillis::from_millis(2_000),
        };

        let err = record_grant(&log, &grant).unwrap_err();
        assert!(matches!(err, AuditError::Invariant(_)), "got: {err:?}");
    }

    /// Same idea as scope divergence: if the grant's effective lifetime
    /// grossly overshoots the decision's TTL ceiling, the two rows would
    /// disagree on how long the authority lasts. The audit layer allows
    /// a small skew (so minter clock tolerance doesn't spuriously trip
    /// it) but rejects anything beyond that.
    #[test]
    fn record_grant_rejects_lifetime_exceeding_ttl() {
        let log = AuditLog::open_in_memory().unwrap();
        let s = sample_session();
        log.open_session(&s).unwrap();

        let request_id = RequestId::new();
        let req = sample_request();
        let decision = PolicyDecision::Grant {
            scope: sample_scope(),
            ttl: TtlSeconds::new(60).unwrap(),
        };
        pre_mint(
            &log,
            request_id,
            s.session_id,
            &req,
            &decision,
            UnixMillis::from_millis(0),
        )
        .unwrap();

        // Decision says 60s (60_000 ms). Grant lifetime is 1h (3_600_000 ms),
        // well past the 60_000 ms skew tolerance.
        let grant = CredentialGrant {
            jti: Jti::new(),
            request_id,
            session_id: s.session_id,
            github_app_id: Some(42),
            scope: sample_scope(),
            issued_at: UnixMillis::from_millis(0),
            expires_at: UnixMillis::from_millis(3_600_000),
        };

        let err = record_grant(&log, &grant).unwrap_err();
        assert!(matches!(err, AuditError::Invariant(_)), "got: {err:?}");
    }

    /// An inverted expiry (expires before issued) would otherwise slip
    /// past the TTL-ceiling comparison because the signed
    /// `saturating_sub` produces a negative lifetime that's trivially
    /// under any positive ceiling. Explicit check catches the sign class.
    #[test]
    fn record_grant_rejects_expiry_before_issue() {
        let log = AuditLog::open_in_memory().unwrap();
        let s = sample_session();
        log.open_session(&s).unwrap();

        let request_id = RequestId::new();
        let req = sample_request();
        let decision = PolicyDecision::Grant {
            scope: sample_scope(),
            ttl: TtlSeconds::new(300).unwrap(),
        };
        pre_mint(
            &log,
            request_id,
            s.session_id,
            &req,
            &decision,
            UnixMillis::from_millis(500),
        )
        .unwrap();

        let grant = CredentialGrant {
            jti: Jti::new(),
            request_id,
            session_id: s.session_id,
            github_app_id: Some(42),
            scope: sample_scope(),
            issued_at: UnixMillis::from_millis(500),
            // Deliberately before issued_at.
            expires_at: UnixMillis::from_millis(100),
        };

        let err = record_grant(&log, &grant).unwrap_err();
        assert!(matches!(err, AuditError::Invariant(_)), "got: {err:?}");
    }

    /// The other side of the boundary: a grant whose lifetime lands
    /// exactly at the TTL+skew ceiling must still be accepted, otherwise
    /// a minter operating inside its documented skew tolerance couldn't
    /// record its own grants.
    #[test]
    fn record_grant_accepts_lifetime_within_ttl_plus_skew() {
        let log = AuditLog::open_in_memory().unwrap();
        let s = sample_session();
        log.open_session(&s).unwrap();

        let request_id = RequestId::new();
        let req = sample_request();
        let ttl_seconds: i64 = 300;
        let decision = PolicyDecision::Grant {
            scope: sample_scope(),
            ttl: TtlSeconds::new(ttl_seconds).unwrap(),
        };
        pre_mint(
            &log,
            request_id,
            s.session_id,
            &req,
            &decision,
            UnixMillis::from_millis(0),
        )
        .unwrap();

        // Lifetime = ttl + full skew tolerance, exactly on the boundary.
        let lifetime_millis = ttl_seconds * 1000 + AUDIT_TTL_SKEW_TOLERANCE_MILLIS;
        let grant = CredentialGrant {
            jti: Jti::new(),
            request_id,
            session_id: s.session_id,
            github_app_id: Some(42),
            scope: sample_scope(),
            issued_at: UnixMillis::from_millis(0),
            expires_at: UnixMillis::from_millis(lifetime_millis),
        };

        record_grant(&log, &grant).unwrap();
    }

    #[test]
    fn record_mint_failure_writes_to_mint_failure_table() {
        let log = AuditLog::open_in_memory().unwrap();
        let s = sample_session();
        log.open_session(&s).unwrap();

        let request_id = RequestId::new();
        let req = sample_request();
        let decision = PolicyDecision::Grant {
            scope: sample_scope(),
            ttl: TtlSeconds::new(300).unwrap(),
        };
        pre_mint(
            &log,
            request_id,
            s.session_id,
            &req,
            &decision,
            UnixMillis::from_millis(1_700_000_100),
        )
        .unwrap();

        record_mint_failure(
            &log,
            request_id,
            UnixMillis::from_millis(1_700_000_105),
            "GitHub returned 422: repository not installed",
        )
        .unwrap();

        assert!(
            log.list_grants_for_session(s.session_id)
                .unwrap()
                .is_empty()
        );
        let recorded = log
            .with_conn(|c| {
                let json: String = c.query_row(
                    "SELECT failure_json FROM mint_failure WHERE request_id = ?1",
                    params![request_id.as_uuid().to_string()],
                    |row| row.get(0),
                )?;
                Ok(json)
            })
            .unwrap();
        let failure: MintFailureRecord = serde_json::from_str(&recorded).unwrap();
        assert_eq!(
            failure.error,
            "GitHub returned 422: repository not installed"
        );
    }

    /// Recording a grant *and* a mint failure for the same request_id
    /// would leave replay with contradictory outcomes. The cross-
    /// exclusion trigger on each table refuses the second insert.
    #[test]
    fn record_grant_and_mint_failure_are_mutually_exclusive() {
        for grant_first in [true, false] {
            let log = AuditLog::open_in_memory().unwrap();
            let s = sample_session();
            log.open_session(&s).unwrap();
            let request_id = RequestId::new();
            let req = sample_request();
            let decision = PolicyDecision::Grant {
                scope: sample_scope(),
                ttl: TtlSeconds::new(300).unwrap(),
            };
            pre_mint(
                &log,
                request_id,
                s.session_id,
                &req,
                &decision,
                UnixMillis::from_millis(0),
            )
            .unwrap();
            let grant = CredentialGrant {
                jti: Jti::new(),
                request_id,
                session_id: s.session_id,
                github_app_id: Some(42),
                scope: sample_scope(),
                issued_at: UnixMillis::from_millis(0),
                expires_at: UnixMillis::from_millis(1_000),
            };

            let (first, second) = if grant_first {
                (
                    record_grant(&log, &grant),
                    record_mint_failure(&log, request_id, UnixMillis::from_millis(10), "boom"),
                )
            } else {
                (
                    record_mint_failure(&log, request_id, UnixMillis::from_millis(10), "boom")
                        .map(|_| ()),
                    record_grant(&log, &grant),
                )
            };
            first.unwrap_or_else(|e| panic!("first insert should succeed: {e}"));
            let err = second.unwrap_err();
            let msg = format!("{err}").to_lowercase();
            assert!(
                msg.contains("already recorded"),
                "expected cross-exclusion trigger, got: {err:?}"
            );
        }
    }

    /// If the caller accidentally pairs a `Metadata` request with a
    /// `Contents:write` grant decision, the pre-mint row would claim
    /// authority the request never asked for. The request-row insert rejects
    /// the pairing before any row lands.
    #[test]
    fn pre_mint_rejects_decision_scope_exceeding_request() {
        let log = AuditLog::open_in_memory().unwrap();
        let s = sample_session();
        log.open_session(&s).unwrap();

        let metadata_request = CapabilityRequest::GitHub(GitHubRequest::Metadata {
            repo: sample_repo(),
        });
        let contents_write_scope = sample_scope();
        let decision = PolicyDecision::Grant {
            scope: contents_write_scope,
            ttl: TtlSeconds::new(300).unwrap(),
        };

        let err = pre_mint(
            &log,
            RequestId::new(),
            s.session_id,
            &metadata_request,
            &decision,
            UnixMillis::from_millis(0),
        )
        .unwrap_err();
        assert!(matches!(err, AuditError::Invariant(_)), "got: {err:?}");
    }

    /// Grant decision for a different repo than the request — structurally
    /// impossible output of the policy engine, so recording it would
    /// corrupt replay.
    #[test]
    fn pre_mint_rejects_grant_decision_on_different_repo() {
        let log = AuditLog::open_in_memory().unwrap();
        let s = sample_session();
        log.open_session(&s).unwrap();

        let request = CapabilityRequest::GitHub(GitHubRequest::Contents {
            access: GitHubAccess::Write,
            repo: sample_repo(),
        });
        let other_scope = GrantedScope::GitHub(GitHubGrantedScope {
            repository: RepoRef {
                owner: "other".into(),
                name: "repo".into(),
            },
            permissions: GitHubPermissions {
                contents: Some(GitHubAccess::Write),
                metadata: Some(MetadataAccess::Read),
                ..Default::default()
            },
        });
        let decision = PolicyDecision::Grant {
            scope: other_scope,
            ttl: TtlSeconds::new(300).unwrap(),
        };

        let err = pre_mint(
            &log,
            RequestId::new(),
            s.session_id,
            &request,
            &decision,
            UnixMillis::from_millis(0),
        )
        .unwrap_err();
        assert!(matches!(err, AuditError::Invariant(_)), "got: {err:?}");
    }

    /// Grant decision with the right resource but wrong access level
    /// (request read, decision write) is not a possible policy output for
    /// a correctly-paired request. Reject.
    #[test]
    fn pre_mint_rejects_decision_access_level_exceeding_request() {
        let log = AuditLog::open_in_memory().unwrap();
        let s = sample_session();
        log.open_session(&s).unwrap();

        let read_request = CapabilityRequest::GitHub(GitHubRequest::Contents {
            access: GitHubAccess::Read,
            repo: sample_repo(),
        });
        // sample_scope() grants contents:write — stricter than the read
        // the request asked for.
        let decision = PolicyDecision::Grant {
            scope: sample_scope(),
            ttl: TtlSeconds::new(300).unwrap(),
        };

        let err = pre_mint(
            &log,
            RequestId::new(),
            s.session_id,
            &read_request,
            &decision,
            UnixMillis::from_millis(0),
        )
        .unwrap_err();
        assert!(matches!(err, AuditError::Invariant(_)), "got: {err:?}");
    }

    /// A Deny decision cannot carry a mint failure — the denied request
    /// never reaches the mint step.
    #[test]
    fn record_mint_failure_rejected_for_deny_decision() {
        let log = AuditLog::open_in_memory().unwrap();
        let s = sample_session();
        log.open_session(&s).unwrap();

        let request_id = RequestId::new();
        let req = sample_request();
        let decision = PolicyDecision::Deny {
            reason: "no".into(),
        };
        pre_mint(
            &log,
            request_id,
            s.session_id,
            &req,
            &decision,
            UnixMillis::from_millis(1_700_000_100),
        )
        .unwrap();

        let err = record_mint_failure(
            &log,
            request_id,
            UnixMillis::from_millis(1_700_000_110),
            "should not exist",
        )
        .unwrap_err();
        assert!(matches!(err, AuditError::Invariant(_)));
    }

    // The decision and denial both give the reason the agent saw. Re-read the
    // decision so even a second plausible explanation fails the check.
    #[test]
    fn a_denial_must_carry_the_reason_the_decision_recorded() {
        let log = std::sync::Arc::new(AuditLog::open_in_memory().unwrap());
        let s = sample_session();
        log.open_session(&s).unwrap();
        let req = sample_request();
        let decision = PolicyDecision::Deny {
            reason: "write access to o/n is not on the writable-repos allowlist".into(),
        };
        let begin = |request_id| {
            log.begin_effect::<HostMintAuditTable>(&PreMintRecord {
                request_id,
                session_id: s.session_id,
                received_at: UnixMillis::from_millis(1_700_000_100),
                request: &req,
                decision: &decision,
            })
            .unwrap()
        };

        // A different sentence — even a plausible-looking summary of the same
        // refusal — is refused.
        let mismatched = RequestId::new();
        let err = begin(mismatched)
            .complete(&HostMintOutcome::Denied {
                request_id: mismatched,
                denied_at: UnixMillis::from_millis(1_700_000_110),
                reason: "not on the allowlist",
            })
            .unwrap_err();
        assert!(
            matches!(
                err,
                AuditError::Invariant("denial reason != decision reason")
            ),
            "got: {err:?}",
        );
        assert!(
            log.list_mint_denials_for_session(s.session_id)
                .unwrap()
                .is_empty(),
        );

        // Non-vacuity: the very same shape, with the recorded reason, lands.
        let matching = RequestId::new();
        begin(matching)
            .complete(&HostMintOutcome::Denied {
                request_id: matching,
                denied_at: UnixMillis::from_millis(1_700_000_110),
                reason: "write access to o/n is not on the writable-repos allowlist",
            })
            .unwrap();
        assert_eq!(
            log.list_mint_denials_for_session(s.session_id)
                .unwrap()
                .len(),
            1,
        );
    }

    /// An empty mint-failure message is not a legitimate audit row —
    /// replay couldn't distinguish it from a missing error.
    #[test]
    fn record_mint_failure_rejects_empty_error() {
        let log = AuditLog::open_in_memory().unwrap();
        let s = sample_session();
        log.open_session(&s).unwrap();
        let request_id = RequestId::new();
        let req = sample_request();
        let decision = PolicyDecision::Grant {
            scope: sample_scope(),
            ttl: TtlSeconds::new(300).unwrap(),
        };
        pre_mint(
            &log,
            request_id,
            s.session_id,
            &req,
            &decision,
            UnixMillis::from_millis(0),
        )
        .unwrap();
        let err =
            record_mint_failure(&log, request_id, UnixMillis::from_millis(5), "").unwrap_err();
        assert!(matches!(err, AuditError::Invariant(_)), "got: {err:?}");
    }

    // Check the application's session check here. The database trigger separately
    // prevents new requests after a close.
    #[test]
    fn pre_mint_rejects_write_against_closed_session() {
        let log = AuditLog::open_in_memory().unwrap();
        let s = sample_session();
        log.open_session(&s).unwrap();
        log.close_session(s.session_id, UnixMillis::from_millis(1_700_000_050))
            .unwrap();

        let req = sample_request();
        let decision = PolicyDecision::Grant {
            scope: sample_scope(),
            ttl: TtlSeconds::new(300).unwrap(),
        };
        let err = pre_mint(
            &log,
            RequestId::new(),
            s.session_id,
            &req,
            &decision,
            UnixMillis::from_millis(1_700_000_100),
        )
        .unwrap_err();
        assert!(
            matches!(err, AuditError::SessionClosed { .. }),
            "got: {err:?}"
        );
    }

    // Even denied requests must arrive while the session is open.
    #[test]
    fn pre_mint_rejects_deny_against_closed_session() {
        let log = AuditLog::open_in_memory().unwrap();
        let s = sample_session();
        log.open_session(&s).unwrap();
        log.close_session(s.session_id, UnixMillis::from_millis(1_700_000_050))
            .unwrap();

        let req = sample_request();
        let decision = PolicyDecision::Deny {
            reason: "any".into(),
        };
        let err = pre_mint(
            &log,
            RequestId::new(),
            s.session_id,
            &req,
            &decision,
            UnixMillis::from_millis(1_700_000_100),
        )
        .unwrap_err();
        assert!(
            matches!(err, AuditError::SessionClosed { .. }),
            "got: {err:?}"
        );
    }

    // The session can close while the broker waits for GitHub. We still need to
    // know which credentials GitHub issued.
    #[test]
    fn record_grant_succeeds_when_session_closed_after_pre_mint() {
        let log = AuditLog::open_in_memory().unwrap();
        let s = sample_session();
        log.open_session(&s).unwrap();

        let request_id = RequestId::new();
        let req = sample_request();
        let decision = PolicyDecision::Grant {
            scope: sample_scope(),
            ttl: TtlSeconds::new(300).unwrap(),
        };
        pre_mint(
            &log,
            request_id,
            s.session_id,
            &req,
            &decision,
            UnixMillis::from_millis(1_700_000_100),
        )
        .unwrap();

        // Simulate CloseSession landing during the mint's `await`.
        log.close_session(s.session_id, UnixMillis::from_millis(1_700_000_150))
            .unwrap();

        let grant = CredentialGrant {
            jti: Jti::new(),
            request_id,
            session_id: s.session_id,
            github_app_id: Some(42),
            scope: sample_scope(),
            issued_at: UnixMillis::from_millis(1_700_000_200),
            expires_at: UnixMillis::from_millis(1_700_000_500),
        };
        record_grant(&log, &grant).unwrap();
        assert_eq!(
            log.list_grants_for_session(s.session_id).unwrap(),
            vec![grant]
        );
    }

    // The result also matters if GitHub reports a failure after the session closes.
    #[test]
    fn record_mint_failure_succeeds_when_session_closed_after_pre_mint() {
        let log = AuditLog::open_in_memory().unwrap();
        let s = sample_session();
        log.open_session(&s).unwrap();

        let request_id = RequestId::new();
        let req = sample_request();
        let decision = PolicyDecision::Grant {
            scope: sample_scope(),
            ttl: TtlSeconds::new(300).unwrap(),
        };
        pre_mint(
            &log,
            request_id,
            s.session_id,
            &req,
            &decision,
            UnixMillis::from_millis(1_700_000_100),
        )
        .unwrap();
        log.close_session(s.session_id, UnixMillis::from_millis(1_700_000_150))
            .unwrap();

        record_mint_failure(
            &log,
            request_id,
            UnixMillis::from_millis(1_700_000_200),
            "GitHub 503",
        )
        .unwrap();
    }

    /// The request-row insert reports an unknown session explicitly, so the
    /// error is readable rather than SQLite's foreign-key message.
    #[test]
    fn pre_mint_rejects_write_against_nonexistent_session() {
        let log = AuditLog::open_in_memory().unwrap();
        let phantom = SessionId::new();
        let req = sample_request();
        let decision = PolicyDecision::Deny {
            reason: "any".into(),
        };
        let err = pre_mint(
            &log,
            RequestId::new(),
            phantom,
            &req,
            &decision,
            UnixMillis::from_millis(1),
        )
        .unwrap_err();
        assert!(
            matches!(err, AuditError::SessionNotFound { .. }),
            "got: {err:?}"
        );
    }
}
