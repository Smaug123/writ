# CLI reference

Two binaries: `writd` (the daemon) and `writ` (the client an agent
calls).

## `writd` — the daemon

```text
writd [--config <path>] [--socket <path>] [--audit-db <path>]
```

| Flag           | Description                                                                                  |
| -------------- | -------------------------------------------------------------------------------------------- |
| `-c, --config` | Path to `config.json`. Default: `$XDG_CONFIG_HOME/writ/config.json`.                          |
| `--socket`     | Override the Unix socket path. Beats both `socket_path` in config and the XDG default.        |
| `--audit-db`   | Override the audit DB path. Beats both `audit_db` in config and the XDG default.              |

`writd` runs in the foreground; supervise it however you usually do
(systemd user unit, launchd, tmux, `&`).

## `writ` — the client

```text
writ [--socket <path>] <subcommand>
```

| Flag       | Description                                                                                          |
| ---------- | ---------------------------------------------------------------------------------------------------- |
| `--socket` | Path to the daemon socket. Also reads `WRIT_SOCKET`. Default: `$XDG_RUNTIME_DIR/writ/writd.sock`.    |

Each invocation makes one request and exits. Successful output goes to
**stdout** (a session ID, or a token). Errors go to **stderr** and the
process exits with code 1.

A 60-second timeout is applied to each request; if the daemon takes
longer than that, the CLI bails rather than wedging the agent's
pipeline.

### `writ open-session [--label <text>] [--agent claude|codex] [--model <text>]`

Opens a session and prints its UUID to stdout.

| Flag      | Description                                                                                       |
| --------- | ------------------------------------------------------------------------------------------------- |
| `--label` | Free-form description shown in the audit log. Use it: `--label "fixing bug 42"`. Optional.        |
| `--agent` | Selects which configured GitHub App is used. Required: must be `claude` or `codex`, and the value must match a key in `github_apps`. |
| `--model` | Agent/model identifier shown in the audit log, e.g. `claude-opus-4-7`. Optional.                  |

`--label` and `--model` are stored verbatim and ignored by policy.
`--agent` is not free-form: the broker treats it as the session's
identity for selecting `github_apps.claude` or `github_apps.codex`.
It does not authenticate that the calling process is actually Claude
or Codex; that is the operator's job, usually through the socket or VM
boundary.

```bash
SESSION=$(writ open-session --label "fixing bug 42" --agent claude --model claude-opus-4-7)
```

### `writ close-session <session-id>`

Records the close timestamp on the session. Closing is **advisory and
idempotent**; audit rows outlive their session, and an agent that
forgets to close does not lose its grants.

```bash
writ close-session "$SESSION"
```

### `writ request <session-id> github <action> <repo>`

Asks the broker to evaluate policy and, on grant, mint a credential.
Prints the raw token to stdout (so you can capture it with
`TOKEN=$(writ …)`).

The action grammar:

| Subcommand                                           | What it asks for                  |
| ---------------------------------------------------- | --------------------------------- |
| `github contents read <owner/repo>`                  | Read repo contents (clone, pull). |
| `github contents write <owner/repo>`                 | Write repo contents (push).       |
| `github issues read <owner/repo>`                    | Read issues.                      |
| `github issues write <owner/repo>`                   | Create/comment on issues.         |
| `github pull-requests read <owner/repo>`             | Read PRs.                         |
| `github pull-requests write <owner/repo>`            | Create/comment on PRs.            |
| `github metadata <owner/repo>`                       | Repo metadata only (always read). |

Any granted token also carries `metadata: read`, because GitHub
requires it on every installation token.

Examples:

```bash
TOKEN=$(writ request "$SESSION" github contents read smaug123/writ)

TOKEN=$(writ request "$SESSION" github pull-requests write smaug123/writ)

TOKEN=$(writ request "$SESSION" github metadata smaug123/writ)
```

### `writ agent run --repo <owner/repo> --agent claude|codex --model <text> --prompt <text> [--warm none|sources|devshell]`

Asks the daemon to start an agent VM, bootstrap a clean workspace for the
repository, and run the selected agent command there. The command returns once
the daemon has accepted the run, without waiting for the VM to start or the
agent to finish.

For both agents, the guest command fetches the brokered prompt and model, then
runs the selected agent with the prompt on stdin:

```text
writ-vm agent run --run-id <uuid> --agent <agent>
```

For `--agent claude`, `writ-vm` invokes Claude Code in print mode:

```text
claude --bare --print --model <model> --effort low --output-format text \
  --no-session-persistence --permission-mode bypassPermissions
```

`<model>` is the value of `--model`. Claude's own permission prompts are
bypassed; `writ-vm` sets `IS_SANDBOX=1` because Claude Code otherwise refuses
that mode when running as root, as it does in the guest.

Claude is pointed at the VM HTTP broker's Anthropic
namespace (`ANTHROPIC_BASE_URL=<broker>/anthropic`; codex is likewise pointed at
`<broker>/openai/v1`, so the two vendors' identically-named endpoints such as
`/v1/models` cannot collide), and uses the per-session VM bearer token as its
sandbox-local auth token. The broker accepts that token, strips it from the
upstream request, and adds the host-side Anthropic credential before forwarding
to the configured Claude API endpoint. The Anthropic credential is not copied
into the VM.

For `--agent codex`, `writ-vm` invokes `codex exec`, with `-` as the prompt
argument:

```text
codex exec --model <model> \
  --config model_reasoning_effort=low \
  --config web_search=disabled \
  --config tools.view_image=false \
  --config 'model_providers.writ-broker.name="writ broker"' \
  --config 'model_providers.writ-broker.base_url="<broker>/openai/v1"' \
  --config 'model_providers.writ-broker.wire_api="responses"' \
  --config 'model_providers.writ-broker.env_key="OPENAI_API_KEY"' \
  --config model_providers.writ-broker.supports_websockets=false \
  --config 'model_provider="writ-broker"' \
  --json -
```

`OPENAI_API_KEY` holds the per-session VM bearer token, not an OpenAI
credential. As with Claude, the broker drops it from the upstream request and
adds the host-side OpenAI credential before forwarding.

With the default `--warm devshell`, the adapter is executed inside the default
devshell with the same bounded-build/no-lockfile envelope used by workspace
devshell warmup — substitution is preferred (`fallback` stays `false`, so a
failed substitution is a hard error), but `max-jobs = 1` lets the handful of
un-substitutable setup-hook derivations build locally rather than failing the
warm; `builders` stays empty so nothing is offloaded:

```text
nix --option builders "" \
  --option max-jobs 1 \
  --option fallback false \
  develop --no-write-lock-file .#default \
  --command writ-vm agent run --run-id <uuid> --agent <agent>
```

Successful output is the IDs of the accepted run:

```text
session_id=<uuid>
run_id=<uuid>
accepted: queued to start; stop it with `writ agent-vm stop <uuid>`
```

The `<uuid>` in the last line is the session ID. Acceptance means the run is
queued, not that it is already running.

| Flag          | Description                                                                                  |
| ------------- | -------------------------------------------------------------------------------------------- |
| `--repo`      | GitHub repository in `owner/repo` form. Required.                                             |
| `--agent`     | Agent identity, `claude` or `codex`. Required; also selects the configured GitHub App.        |
| `--prompt`    | Prompt sent to the daemon as protocol data and fetched once by the guest through the VM broker. Required and capped at 1 MiB. It is not placed in guest argv or daemon lifecycle state, but the local shell can still expose this flag value before `writ` sends it. |
| `--warm`      | Workspace warmup: `none`, `sources`, or `devshell`. Default: `devshell`.                     |
| `--workspace` | Override checkout destination. Defaults to `/workspace/<repo-name>`.                          |
| `--label`     | Optional audit-log session label.                                                            |
| `--model`     | Model identifier passed to the guest agent CLI's `--model` and stored in the audit log. Required. |
| `--correlation-id` | Optional opaque ID tying this run to a wider task, stored in the audit log. 1 to 64 bytes from `[A-Za-z0-9_-]`; the broker never interprets it. |

Example:

```bash
writ agent run \
  --repo smaug123/writ \
  --agent claude \
  --model haiku \
  --prompt "explain the failing test" \
  --warm devshell
```

### Exit codes

| Exit | Meaning                                                                          |
| ---- | -------------------------------------------------------------------------------- |
| 0    | Success. Stdout is the requested value.                                          |
| 1    | Anything else: invalid args, daemon unreachable, denial, mint error, timeout. The reason is on stderr. |

The CLI does not retry on its own. An agent that gets a non-zero exit
should surface the stderr line to the user, not silently re-attempt.

## Using the token

The token is a standard GitHub App installation token. Anywhere a PAT
or OAuth token works, this works:

```bash
# git over HTTPS
git -c "http.extraheader=Authorization: Bearer $TOKEN" \
    push origin HEAD

# gh CLI
GH_TOKEN=$TOKEN gh pr create --title "..." --body "..."

# raw API
curl -H "Authorization: Bearer $TOKEN" \
     -H "Accept: application/vnd.github+json" \
     https://api.github.com/repos/smaug123/writ
```

The token expires within ~1 hour. For a longer-running task, request a
fresh token per action rather than storing it.

## UI HTTP — read-only data API

When `ui_http` is configured (see [Configuration](configuration.md#ui_http)),
`writd` exposes a small JSON HTTP API on loopback for consumption by a
web UI, TUI, MCP wrapper, or ad-hoc `curl`. The API is read-only: only
`GET` is accepted, and every request must carry the bearer token written
to the `ui_http` bearer path.

```bash
TOKEN=$(cat "${XDG_RUNTIME_DIR:-$HOME/.local/run}/writ/ui-bearer")
curl -sS -H "Authorization: Bearer $TOKEN" \
  http://127.0.0.1:7717/v1/agent-vms
```

### Error shape

Non-2xx responses always have the body `{"error": "<tag>", …}` and the
appropriate HTTP status. The current tags:

| Tag                     | Status | Meaning                                                       |
| ----------------------- | ------ | ------------------------------------------------------------- |
| `missing_bearer`        | 401    | No `Authorization` header.                                    |
| `invalid_bearer`        | 401    | Wrong, malformed, or duplicate `Authorization` header.        |
| `method_not_allowed`    | 405    | Unsupported method; body includes `allowed: [...]`.           |
| `not_found`             | 404    | Unknown path.                                                 |
| `malformed_session_id`  | 404    | Path segment is not a UUID; body includes `session_id`.       |
| `unknown_session`       | 404    | No such VM session is known to the broker.                    |
| `internal`              | 503    | Daemon-side failure; body includes a human-readable message.  |

Branch on the tag, not on the prose.

### `GET /v1/health`

Liveness check. `200 OK` with `{"ok": true}` when the listener is up
and the bearer matches. Useful for confirming the bearer round-trip
before reaching for the real endpoints.

### `GET /v1/agent-vms`

Lists every persisted daemon-managed agent VM, newest `opened_at`
first. Sessions with no audit row sink to the bottom of the list.

Response:

```json
{
  "agent_vms": [
    {
      "session_id": "…",
      "status": "running",
      "vm_name": "…",
      "network_name": "…",
      "subnet_index": 17,
      "broker_urls": ["http://…:…/"],
      "runtime_attached": true,
      "label": "fixing bug 42",
      "agent_kind": "claude",
      "agent_model": "claude-opus-4-7",
      "opened_at": 1715500000000,
      "closed_at": null,
      "current_run_id": "…"
    }
  ]
}
```

`agent_vms` is always present, even when empty. `current_run_id` is the
most recent `agent_run.run_id` on the session (by `requested_at`), or
`null` if no run has been recorded. The run itself is not inlined; future
versions will expose it through its own resource.

When `writd` is configured without `agent_vm`, the list is always empty —
there are no managed VMs to expose.

### `GET /v1/agent-vms/{session_id}`

Returns the same row shape as the list endpoint, unwrapped. `404
malformed_session_id` if `session_id` is not a UUID; `404
unknown_session` if no VM matches.
