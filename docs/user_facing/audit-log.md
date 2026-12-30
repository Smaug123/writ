# Audit log

Use the SQLite database to find out what a session requested and which
permissions the broker granted. The default path is
`$XDG_DATA_HOME/writ/audit/audit.db`. The [examples below](#useful-queries)
also show how to find failed requests, cache activity and agent runs.

A grant records the token the broker issued. It cannot tell you which
GitHub operations the agent performed with that token.

## Schema

Use `.schema` in SQLite for the exact columns, constraints and indexes
in your database. The [SQL migrations](../../crates/writ-audit/src/migrations)
define the schema installed by `writd`.

| To find out… | Start here |
| --- | --- |
| Who opened a session and when | `session` |
| Which credential an agent asked for and what policy decided | `request` |
| Whether the broker issued a token, failed to get one or denied the request | `mint_outcome`, a view over `grant_log`, `mint_failure` and `mint_denied` |
| Which files contain the output of a run | `agent_run` and `agent_run_outcome` |
| What happened to a proposed push | `git_push_request`, `git_push_outcome`, `git_push_approve_attempt` and `git_push_resolution` |
| Which Nix requests the broker handled | `nix_cache_request` and `nix_cache_outcome`, or `flake_provision_request` and `flake_provision_outcome` |
| Which model requests the broker handled | The `claude_proxy_request` and `openai_proxy_request` tables and their matching `_outcome` tables |

### How to read the records

- **Times are milliseconds since the Unix epoch.** Use
  `datetime(ts/1000, 'unixepoch')` in SQLite to display one.
- **Check the decision first.** A denial needs no token. For an allowed
  request the broker saves the request before asking GitHub for a token.
  If you find neither a grant nor a mint failure, the operation may still
  be running or the broker may have stopped before recording the result.
- **A credential request has at most one outcome.** The `mint_outcome`
  view shows `granted`, `failed` or `denied`. For example, policy can
  allow a write but GitHub can refuse the token. In that case the
  decision is `grant` and the outcome is `failed`.
- **Nix cache requests use their own request/outcome pair.**
  `nix_cache_request` commits before the broker contacts the upstream
  binary cache. `nix_cache_outcome` records the broker HTTP status,
  optional upstream URL/status, response byte count, and a bounded
  error label. A crash between those two commits leaves a Nix cache
  request with no outcome.
- **Nix cache auth denials are audited without upstream contact.**
  They appear as `decision = 'deny'` with a `deny_reason`, no
  upstream URL/status, and the HTTP status returned to the VM in
  `nix_cache_outcome`.
- **Claude proxy requests use host-side credentials only.**
  `claude_proxy_request` records the sandbox-visible broker request. The
  matching outcome records the broker HTTP status, optional upstream
  URL/status, response byte count, and bounded error label. Guest auth denials
  are recorded with `decision = 'deny'`; successful upstream requests are made
  by the broker after it strips sandbox auth and injects the configured
  host-side Anthropic credential. `model` is the model that the request asked
  for. It is `NULL` if the request didn't use a model or was denied, and in rows
  from before writ recorded this. `openai_proxy_request` has the same column.
- **Agent prompts are not stored raw.** `agent_run` stores the prompt byte
  length, SHA-256, and a redacted preview marker. The prompt itself is carried
  over the host protocol and the authenticated one-shot VM prompt route, capped
  at 1 MiB, and not written into SQLite.
- **Agent stream bodies are not stored in SQLite.** `agent_run_outcome` stores
  private stdout/stderr file paths, byte counts, SHA-256 values, truncation
  flags, terminal status, and exit code. The stream files are separate
  artifacts owned by the runtime. For truncated VM uploads, the broker records
  the retained artifact's byte count and SHA-256 rather than trusting an
  unverified guest-reported full-stream count/hash.
- **An outcome can arrive after the session closes.** For example, the
  broker can still record how an agent exited while its VM was shutting
  down. Closing the session prevents new credential requests and keeps
  all earlier records.
- **The token itself is never stored.** Only the metadata that proves
  it was issued — the `jti` (a UUID the broker generates), the
  `github_app_id`, `scope_json`, and timestamps. Older rows written
  before schema version 5 may have `github_app_id = NULL`.

## Useful queries

Open a SQLite shell:

```bash
sqlite3 "${XDG_DATA_HOME:-$HOME/.local/share}/writ/audit/audit.db"
```

(Add `.headers on` and `.mode column` for a friendlier display.)

### What did this session do?

```sql
SELECT
  datetime(received_at/1000, 'unixepoch') AS at,
  json_extract(request_json, '$.request') AS action,
  json_extract(decision_json, '$.result') AS decision,
  mint_outcome.kind AS outcome
FROM request LEFT JOIN mint_outcome USING (request_id)
WHERE session_id = '00000000-0000-0000-0000-...'
ORDER BY received_at;
```

### Recent grants, with scope

```sql
SELECT
  datetime(g.issued_at/1000, 'unixepoch')  AS issued,
  datetime(g.expires_at/1000, 'unixepoch') AS expires,
  s.label,
  s.agent_kind,
  s.agent_model,
  g.github_app_id,
  g.scope_json
FROM grant_log g
JOIN session s USING (session_id)
ORDER BY g.issued_at DESC
LIMIT 20;
```

### Anything denied recently

```sql
SELECT
  datetime(received_at/1000, 'unixepoch') AS at,
  json_extract(decision_json, '$.reason') AS reason,
  request_json
FROM request
WHERE json_extract(decision_json, '$.result') = 'deny'
ORDER BY received_at DESC
LIMIT 20;
```

### Allowed requests that failed to produce a token

```sql
SELECT
  datetime(failed_at/1000, 'unixepoch') AS at,
  request_id,
  failure_json
FROM mint_failure
ORDER BY failed_at DESC
LIMIT 10;
```

Read the `error` field in `failure_json` to see why the broker
couldn't issue the token.

### VM Nix cache activity

```sql
SELECT
  datetime(r.received_at/1000, 'unixepoch') AS received,
  r.method,
  r.target,
  r.route,
  r.decision,
  r.deny_reason,
  o.http_status,
  o.upstream_status,
  o.response_bytes,
  o.error
FROM nix_cache_request r
LEFT JOIN nix_cache_outcome o USING (request_id)
WHERE r.session_id = '00000000-0000-0000-0000-...'
ORDER BY r.received_at DESC;
```

For auth denials, `decision` is `deny` and `deny_reason` names the
transport failure. For upstream cache misses, `decision` is `allow`,
`http_status` is `404`, and `upstream_status` is usually `404`.

### Agent runs and outcomes

```sql
SELECT
  datetime(r.requested_at/1000, 'unixepoch') AS requested,
  r.run_id,
  r.agent_kind,
  r.prompt_bytes,
  r.prompt_sha256,
  o.status,
  o.exit_code,
  o.stdout_bytes,
  o.stderr_bytes,
  o.stdout_truncated,
  o.stderr_truncated
FROM agent_run r
LEFT JOIN agent_run_outcome o USING (run_id)
WHERE r.session_id = '00000000-0000-0000-0000-...'
ORDER BY r.requested_at DESC;
```

### Requests with no recorded outcome

```sql
SELECT request_id, session_id, received_at
FROM request
WHERE NOT EXISTS (
  SELECT 1 FROM mint_outcome
  WHERE mint_outcome.request_id = request.request_id
);
```

A request may still be running. If an older request has no outcome,
check whether the daemon stopped before it could write one. The view
includes denials, so an ordinary policy denial won't appear here.

For brokered Nix cache requests, use the matching query:

```sql
SELECT request_id, session_id, received_at, method, target, route, decision
FROM nix_cache_request
WHERE NOT EXISTS (
  SELECT 1
  FROM nix_cache_outcome
  WHERE request_id = nix_cache_request.request_id
);
```

For managed agent runs, use the matching query:

```sql
SELECT run_id, session_id, requested_at, agent_kind, prompt_bytes
FROM agent_run
WHERE NOT EXISTS (
  SELECT 1
  FROM agent_run_outcome
  WHERE run_id = agent_run.run_id
);
```

### Sessions still open

```sql
SELECT session_id, label, agent_kind, agent_model,
       datetime(opened_at/1000, 'unixepoch') AS opened
FROM session
WHERE closed_at IS NULL
ORDER BY opened_at DESC;
```

## Schema versioning

The `schema_version` table has one row for each migration applied. To see
the database's schema version, run:

```sql
SELECT MAX(version) FROM schema_version;
```

The daemon updates the schema and version together in one transaction
per migration. After an interruption it resumes at the last committed
version. If a newer daemon has already upgraded the database beyond
what this binary understands, use a compatible version of `writd`.

## Backups

Use SQLite's backup command to copy the database while the daemon runs.

```sh
sqlite3 "${XDG_DATA_HOME:-$HOME/.local/share}/writ/audit/audit.db" ".backup target.db"
```

The backup includes the recorded paths and hashes of agent output.
Keep the stream files separately if you need the contents. The GitHub
App private keys also live separately in the configured secret store.
