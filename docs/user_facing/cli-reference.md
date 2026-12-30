# CLI reference

Start `writd` on the host. Use `writ` to open a session, request a
credential or run an agent. The [read-only HTTP API](#ui-http--read-only-data-api)
lets you inspect VM sessions and runs.

## `writd` — the daemon

```text
writd [--config <path>] [--socket <path>] [--audit-db <path>]
```

| Flag           | Description                                                                                  |
| -------------- | -------------------------------------------------------------------------------------------- |
| `-c, --config` | Path to `config.json`. Default: `$XDG_CONFIG_HOME/writ/config.json`.                          |
| `--socket`     | Override the Unix socket path. Takes precedence over `socket_path` in the config and the XDG default.        |
| `--audit-db`   | Override the audit DB path. Takes precedence over `audit_db` in the config and the XDG default.              |

Run `writd` in the foreground while you try it out. To keep it running
between sessions, use a service manager such as systemd or launchd.

The `writd broker` subcommand serves one agent from a dedicated
broker VM. For new sessions, run `writd` on the host. See
[broker placement](configuration.md#broker-placement).

## `writ` — the client

```text
writ [--socket <path>] <subcommand>
```

| Flag       | Description                                                                                          |
| ---------- | ---------------------------------------------------------------------------------------------------- |
| `--socket` | Path to the daemon socket. Also reads `WRIT_SOCKET`. Default: `$XDG_RUNTIME_DIR/writ/writd.sock`.    |

For a session ID or token, capture standard output. The client prints
errors to standard error. Ordinary requests have a 60-second timeout.
Starting a VM or approving a push can take longer, so the client allows
more time for those operations.

### `writ open-session [--label <text>] --agent claude|codex [--model <text>]`

Opens a session and prints its UUID to stdout.

| Flag      | Description                                                                                       |
| --------- | ------------------------------------------------------------------------------------------------- |
| `--label` | Optional description for the audit log, such as `--label "fixing bug 42"`.        |
| `--agent` | The daemon requires `claude` or `codex`. To request tokens, configure the corresponding GitHub App in `github_apps`. |
| `--model` | Agent/model identifier shown in the audit log, e.g. `claude-opus-4-7`. Optional.                  |

The broker records `--label` and `--model` in the audit log. Neither
affects policy. Anyone who can use the socket can choose an agent
identity with `--agent`, so restrict who can connect to it.

```bash
SESSION=$(writ open-session --label "fixing bug 42" --agent claude --model claude-opus-4-7)
```

### `writ close-session <session-id>`

The broker records when you close the session and rejects new credential
requests for it. You can close a session more than once. Closing it
preserves its audit history and leaves existing tokens valid until
they expire or are revoked. If the session belongs to `writ agent run`,
closing it also stops the VM. If the run is still waiting to start, this
has no effect, so use `writ agent-vm stop` to cancel it.

```bash
writ close-session "$SESSION"
```

### `writ request <session-id> github <action> <repo>`

The broker [checks the request](policy.md) and asks GitHub for a token.
On success, `writ` prints just the token to standard output. For example,
`TOKEN=$(writ request "$SESSION" github contents read smaug123/writ)`
captures a token for reading the repository.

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

### `writ agent-vm`

Use these commands to manage VMs on a host with
[VM support configured](configuration.md#agent_vm).

| Command | What it does |
| --- | --- |
| `writ agent-vm list` | Show the session ID, status, network health and broker addresses for each managed VM. |
| `writ agent-vm start --agent <agent> -- <command> [args...]` | Run a command in a new VM and print its session ID and broker URL. The daemon requires `claude` or `codex` for `--agent`. |
| `writ agent-vm stop <session-id>` | Stop the VM identified by the session ID. |
| `writ agent-vm build-image` | Build the guest image on macOS and load it into Apple’s `container` image store. |
| `writ agent-vm build-broker-image` | Build and load `writ-broker-vm:latest` on macOS. The daemon refuses new sessions with a separate broker VM. |

On `start`, put the VM options before `--` and the guest command after
it. To prepare a checkout, add `--repo owner/name`. You can then set
`--workspace` to change its destination or `--warm` to choose `none`,
`sources` or `devshell`. The default is `devshell`.

Both image commands take `--flake` (default `.`) and `--guest-system`
(`aarch64-linux` or `x86_64-linux`). By default they target the host’s
architecture.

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

Claude sends its requests to `<broker>/anthropic`. Codex uses
`<broker>/openai/v1`. This keeps the two providers' routes separate,
even when both serve a path such as `/v1/models`. The guest identifies
itself to the broker with its session token. The broker replaces that
token with the appropriate provider credential when forwarding the
request.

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

In the guest, `OPENAI_API_KEY` contains the VM session token.

With `--warm devshell` (the default), the agent runs inside the
repository's default development shell. Nix leaves the lock file
alone and can run one local build at a time. It has no remote builders.
If a package is available from a cache but the download fails, Nix
stops instead of trying to build that package locally.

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

When the agent finishes, writd saves its output and stops the VM. If the agent
staged a push, use `writ promote list` to find it and `writ promote show <id>`
to review it.

### `writ agent verify --envelope <path>`

Supply a file containing the body of a signed run note, or use `-`
to read it from standard input. The client checks that the output in
your copy matches its recorded digest. The daemon verifies the signed
metadata and compares it with its audit log and saved output.

A successful check prints `corroborated run_id=<uuid>`. If the daemon
reports `mismatch`, the following lines show which values differ. A
missing run, missing outcome or unrecognised signer also gives a
nonzero exit status.

### `writ promote`

When an agent proposes a push from a VM, the broker holds it for
review. Staging leaves the branch on GitHub unchanged.

| Command | Result |
| --- | --- |
| `writ promote list [--session-id <uuid>]` | List pending proposals, oldest first. |
| `writ promote show <request-id> [--no-changes]` | Show the branch, expected and proposed commits, bundle size and audit details, followed by the commits and patches that the push adds to the branch, and the command that approves them. This asks GitHub where its branches are, unless you add `--no-changes`. |
| `writ promote approve <request-id> --reviewed <code>` | Ask the broker to sign and publish the commits. `writ promote show` prints the code. On success this prints the resulting commit ID on GitHub. |
| `writ promote reject <request-id> --reason <text>` | Record the reason and remove the staged files. |

For a new branch, `show` prints every commit that isn't on the
repository's default branch. If some of them come from another branch, it
warns you and lists them. The new branch would keep those commits on
GitHub even if somebody deletes the other one.

The code makes sure that you only publish commits that you have seen. If
the push would now add different commits, for example because somebody has
removed a commit from the default branch, `approve` refuses and publishes
nothing. Run `show` again to see the new list and get a new code.

`show` can't print more than 1 MiB of commits and patches. To approve a
larger push, or to approve one without looking at it, use
`--without-review` instead of `--reviewed <code>`. When the approval
succeeds, the audit log records that you did this.

If the broker lost contact with GitHub during approval, it may be
unable to tell whether the branch moved. Check the branch on GitHub
before using `writ promote reconcile <request-id>`. Add one of the
following sets of flags.

- If the update succeeded, use `--confirmed-applied --new-app-tip <sha> --reason <text>`.
- If the update did not happen, use `--confirmed-not-applied --detail <text>`.
  You can then retry or reject the push.

### `writ agent interactive --repo <owner/repo> --agent claude|codex --model <model> [--warm none|sources|devshell]`

Start a VM with a clean copy of the repository, and work with the agent in your
terminal. The agent doesn't ask for permission before running commands, because it can
only affect the VM. It knows how to stage a push, which you can then review with
`writ promote show` and publish with `writ promote approve`.

When the agent exits, you are asked whether to stop the VM. Stopping it deletes any work
that hasn't been pushed. If you say no or close the terminal, the VM keeps running.

`--label` and `--workspace` work as they do for `writ agent run`. This command runs
Apple's `container` program directly. If it isn't on your `PATH`, use `--container` to
say where it is. `writ agent attach` has the same option.

### `writ agent attach <session-id>`

Go back to a VM that `writ agent interactive` started. This starts a new agent in the
same directory. In Claude Code, use `/resume` to continue the earlier conversation. Use
`writ agent-vm list` to find the session ID.

### Exit codes

A successful command exits with status 0. A failed request, denial or
timeout exits with status 1 and prints the reason to standard error.
Command-line parsing errors normally exit with status 2.

The client does not retry automatically. A timeout can occur after the
broker has accepted a request, so check the outcome before repeating it.

## Using the token

Each token grants specific permissions on one repository. For example,
to push a branch over HTTPS and then open a pull request, ask for
`contents write` for the push and `pull-requests write` for the PR.
These examples assume you have an open session in `$SESSION` and your
`origin` remote points to `smaug123/writ`.

```bash
TOKEN=$(writ request "$SESSION" github contents write smaug123/writ)
git -c "http.extraheader=Authorization: Bearer $TOKEN" push origin HEAD

TOKEN=$(writ request "$SESSION" github pull-requests write smaug123/writ)
GH_TOKEN=$TOKEN gh pr create --title "..." --body "..."
```

To read the repository’s metadata through the GitHub API, use a
metadata token.

```bash
TOKEN=$(writ request "$SESSION" github metadata smaug123/writ)
curl -H "Authorization: Bearer $TOKEN" \
     -H "Accept: application/vnd.github+json" \
     https://api.github.com/repos/smaug123/writ
```

Request a fresh token for each action. The audit log then records each
request separately. See [Policy](policy.md) for the expiry checks.

## UI HTTP — read-only data API

Enable [`ui_http`](configuration.md#ui_http) to query `writd` over
loopback. The daemon accepts only `GET` requests. Each one must include
the bearer token that `writd` writes to the configured file. For
example, if you set `bind` to `127.0.0.1:7717` and use the default
token path, this command lists the managed VMs.

```bash
TOKEN=$(cat "${XDG_RUNTIME_DIR:-$HOME/.local/run}/writ/ui-bearer")
curl -sS -H "Authorization: Bearer $TOKEN" \
  http://127.0.0.1:7717/v1/agent-vms
```

### Error responses

Use the `error` field in a JSON error response to decide what to do
next. For example, `{"error":"missing_bearer"}` means you need to
supply an `Authorization` header.

| Tag                     | Status | Meaning                                                       |
| ----------------------- | ------ | ------------------------------------------------------------- |
| `missing_bearer`        | 401    | No `Authorization` header.                                    |
| `invalid_bearer`        | 401    | Wrong, malformed, or duplicate `Authorization` header.        |
| `method_not_allowed`    | 405    | Unsupported method; body includes `allowed: [...]`.           |
| `not_found`             | 404    | Unknown path.                                                 |
| `malformed_session_id`  | 404    | Path segment is not a UUID; body includes `session_id`.       |
| `unknown_session`       | 404    | No such VM session is known to the broker.                    |
| `malformed_run_id`      | 404    | The supplied `run_id` is not a UUID.                           |
| `unknown_run`           | 404    | The audit log has no record of this run.                       |
| `internal`              | 503    | Daemon-side failure; body includes a human-readable message.  |

### `GET /v1/health`

Check the connection and token first. A successful request returns
`200 OK` and `{"ok": true}`.

### `GET /v1/agent-vms`

The daemon lists the VM sessions it manages, starting with the most
recently opened. Sessions without an audit record come last. For
example, a single running VM might give this response.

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

The response always includes `agent_vms`. The list is empty if the
daemon has no managed VMs or you haven’t configured `agent_vm`.
Each entry’s `current_run_id` identifies the most recently requested
run for that session, even if the run has finished. It’s `null` if
there’s no recorded run.

### `GET /v1/agent-vms/{session_id}`

Look up one VM by its session ID. The response is a single object with
the same fields as an entry in `agent_vms`. A malformed ID and a missing
session both give HTTP 404. Check the `error` field to distinguish them.

### `GET /v1/agent-runs/{run_id}`

Use a VM's `current_run_id` to look up its latest run. Save the ID if
you want to look up the run again after the VM session closes.

The response includes the session ID, agent kind, request time,
prompt summary and any recorded purpose, correlation ID and outcome.

If `outcome` is `null`, the run may still be in progress or the daemon
may have stopped before it recorded a result. A recorded outcome
includes the exit code and summaries of standard output and standard
error. The daemon returns the digests from the audit log without
reading the files again.
