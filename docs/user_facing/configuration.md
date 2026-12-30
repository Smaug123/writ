# Configuration

Edit `config.json` and restart `writd` to apply your changes.
Use the example below for two GitHub Apps or follow
[Getting started](getting-started.md) to set up a single App.

## Where the daemon looks

| What            | Default location                                | Override                      |
| --------------- | ----------------------------------------------- | ----------------------------- |
| Config file     | `$XDG_CONFIG_HOME/writ/config.json`             | `writd --config <path>`       |
| Audit database  | `$XDG_DATA_HOME/writ/audit/audit.db`            | `writd --audit-db <path>` or `audit_db` in config |
| Unix socket     | `$XDG_RUNTIME_DIR/writ/writd.sock`              | `writd --socket <path>` or `socket_path` in config |
| File secret store base | `$XDG_DATA_HOME/writ/secrets/`           | `secret_store.path` in config |
| UI HTTP bearer  | `$XDG_RUNTIME_DIR/writ/ui-bearer`               | `ui_http.bearer_path` in config (only present when `ui_http` is set) |

If `XDG_CONFIG_HOME` / `XDG_DATA_HOME` / `XDG_RUNTIME_DIR` are unset, the
daemon falls back to `~/.config`, `~/.local/share`, and
`~/.local/run` respectively.

The CLI client (`writ`) finds the socket via `--socket`, the
`WRIT_SOCKET` environment variable, or the same default.

## Example configuration

```json
{
  "github_apps": {
    "claude": {
      "app_id": 12345,
      "installation_id": 67890,
      "installation_owner": "smaug123",
      "private_key_secret": "claude-gh-app-pk",
      "api_base": "https://api.github.com"
    },
    "codex": {
      "app_id": 22345,
      "installation_id": 77890,
      "installation_owner": "smaug123",
      "private_key_secret": "codex-gh-app-pk"
    }
  },
  "policy": {
    "default_ttl": 3600,
    "writable_repos": ["smaug123/writ", "smaug123/notes"]
  },
  "secret_store": { "type": "file", "path": "/home/me/.local/share/writ/secrets" },
  "socket_path": "/run/user/1000/writ/writd.sock",
  "audit_db": "/home/me/.local/share/writ/audit/audit.db",
  "ui_http": {
    "bind": "127.0.0.1:7717"
  }
}
```

### `github_apps`

Configure at least one of `github_apps.claude` and `github_apps.codex`.
For example, opening a session with `--agent codex` selects the App
in `github_apps.codex`. The broker trusts the caller to choose the
agent name, so limit access to the socket.

| Field                | Required | Description                                                                  |
| -------------------- | -------- | ---------------------------------------------------------------------------- |
| `app_id`             | yes      | GitHub App ID (numeric).                                                     |
| `installation_id`    | yes      | Installation ID (numeric).                                                   |
| `installation_owner` | yes      | User or org login that the installation belongs to. Used to reject requests for repos owned by anyone else **before** any GitHub call. |
| `private_key_secret` | yes      | Key under which the App's RSA private key is stored in the secret store. Must be non-empty, contain no `/` or NUL, and not start with `.`. |
| `api_base`           | no       | Defaults to `https://api.github.com`. Override for GitHub Enterprise Server (no trailing slash). |

### `policy`

| Field             | Required | Description |
| ----------------- | -------- | ----------- |
| `default_ttl` | yes | Maximum lifetime to accept for a requested token, in seconds (1–3600). Use `3600` for GitHub installation tokens, which normally last about an hour. |
| `writable_repos` | no | Repositories that agents can write to, as `owner/name` strings. Matching ignores case. Omit the list to deny all write requests. |

See [Policy](policy.md) for what "write" means per request type.

### `secret_store`

A tagged enum, defaulting to the file backend at
`$XDG_DATA_HOME/writ/secrets`.

```json
{ "type": "file", "path": "/path/to/dir" }
```

```json
{ "type": "keyring", "service": "writ" }
```

If you omit the field entirely, you get the file backend at the default
path.

### `socket_path` / `audit_db`

Optional path overrides. The CLI flags `--socket` and `--audit-db` take
precedence over the config; the config takes precedence over the XDG
defaults.

**Give the audit database its own directory.** With `broker_placement = vm`,
the broker VM mounts the entire directory read-write so SQLite can
create files alongside the database. The default path already gives
SQLite a dedicated directory.

The daemon refuses to launch the broker VM if the directory contains
anything except the database and its `-wal`, `-shm` and `-journal` files.
Keep the socket, configuration and secret store elsewhere.

### `git_push_publish`

The committer and signing key to use when you approve a push. Without this
section, `writ promote approve` doesn't work. You can still stage, list and
reject pushes.

```json
"git_push_publish": {
  "committer": {
    "name": "Your Name",
    "email": "12345+you@users.noreply.github.com"
  }
}
```

| Field                | Required | Description |
| -------------------- | -------- | ----------- |
| `committer`          | yes      | `name` and `email` of the committer for every published commit. The author is still the agent. |
| `signing_key_secret` | no       | Name of the SSH signing key in the secret store. Defaults to `writ-signing-key`. writd creates the key if it doesn't exist. |

You also need to add the signing key to the GitHub account that owns the
committer's email address, because writ only publishes commits that GitHub marks
as Verified. `writd` logs its public key every time it starts. Add it at
<https://github.com/settings/ssh/new> and choose the type **Signing Key**. Don't
choose "Authentication Key", because that would let anyone who has the private
key push to your repositories.

Each published commit gets a `Co-Authored-By` trailer for every model that worked
on it, according to the audit log.

### `ui_http`

Optional. When present, `writd` opens a read-only JSON HTTP listener
suitable for a web UI, TUI, MCP wrapper, or `curl`. The listener is
separate from the Unix socket (the primary control plane) and from the
per-VM HTTP listener (guest-to-host).

```json
"ui_http": {
  "bind": "127.0.0.1:7717"
}
```

| Field          | Required | Description |
| -------------- | -------- | ----------- |
| `bind`         | yes      | `host:port` for the listener. Must be a loopback address; binding to a routable interface is refused at startup. Pick a stable port your clients can hard-code. |
| `bearer_path`  | no       | Override where the daemon writes the bearer token file (`0600`). Defaults to `$XDG_RUNTIME_DIR/writ/ui-bearer`. |

On startup the daemon generates a fresh random bearer, writes it to
`bearer_path` atomically (`0600`), then binds the listener. Every
request must carry an `Authorization: Bearer <token>` header. There is
no other auth: file permissions on the bearer path are the boundary, so
keep the path inside a directory only your user can read.

Example client use:

```bash
TOKEN=$(cat "${XDG_RUNTIME_DIR:-$HOME/.local/run}/writ/ui-bearer")
curl -sS -H "Authorization: Bearer $TOKEN" \
  http://127.0.0.1:7717/v1/agent-vms
```

The listener is read-only: only `GET` is accepted. See
[CLI reference](cli-reference.md) for the available routes.

### `agent_vm`

Use `agent_vm.lifecycle` to configure how VMs start and
`agent_vm.vm_http` to configure the broker that serves each guest.
See the [VM setup example](getting-started.md#optional-agent_vm-block).

#### Broker placement

For new sessions, keep `agent_vm.lifecycle.broker_placement` at its
default, `"host"`. The agent runs in a VM and the broker runs on the
host. The daemon ignores `broker_image` in this mode.

The command `writ agent-vm build-broker-image` loads the image
`writ-broker-vm:latest` without changing the configuration. If you see
`"broker_placement": "vm"` in an existing `lifecycle` block, it must
also specify `broker_image`. Even with a valid image, the daemon refuses
to start new sessions in this mode. IPv6 traffic between the two guests
can bypass the host firewall, and the broker VM has no firewall on its
internal interface.

#### Development shell dependencies

To run `nix develop` in a guest without internet access, the broker
needs to fetch the public inputs pinned in the repository's lock file.
Set `flake_mirror_cache_dir` to turn this on. The following fields all
belong under `agent_vm.vm_http`.

| Field | What to set |
| --- | --- |
| `flake_mirror_cache_dir` | Private directory for bare Git mirrors, keyed by repository and revision. The broker creates it with mode `0700`. If omitted, the broker discards each mirror after cloning and `/v1/nix/flake/provision` returns `404`. |
| `flake_input_cache_dir` | Where to store inputs that the broker serves through its Nix cache. Sessions can share this directory. Defaults to `<work_root>/flake-input-cache`. |
| `flake_materialize_scratch_dir` | Private directory for temporary checkouts used by `nix flake archive`. Defaults to `<work_root>/flake-materialize`. |
| `nix_program` | Nix executable to run. Defaults to `nix`. |
| `flake_provision_max_input_count` | Maximum number of locked inputs per request. Defaults to 256. |
| `flake_provision_max_total_bytes` | Maximum bytes to archive per request. Defaults to 2147483648 (2 GiB). |
| `flake_provision_timeout_secs` | How long to allow `nix flake archive` to run. Defaults to 600 seconds. |
| `nix_prewarm_cache_dir` | Optional directory of signed packages for development shells. See below. |

By default, the guest can fetch development shell dependencies through
the broker's usual cache proxy. To restrict it to a prepared set of
packages, populate a signed cache with the
[builder tools](../../host-setup/prewarm-cache/README.md), set
`nix_prewarm_cache_dir` and include the signing public key in
`nix_cache_trusted_public_keys`.

With that setting, the guest prepares the shell using only the signed
cache and `flake_input_cache_dir` via `/v1/nix/prewarm`. If a dependency
is missing, preparation fails without consulting `cache.nixos.org`.

### Agent runs

A request to start a managed run can return before the agent starts.
At the top level of `config.json`, `max_concurrent_agent_runs` limits
how many runs can execute at once. `max_pending_agent_runs` limits how
many more can wait. Both settings take positive integers. For example,
limits of 2 and 4 let the daemon accept six runs before it has to turn
away another request.

If you configure `run_agent` for host execution, set `spawn_command` to
the program to run and `spawn_agent_kind` to `claude` or `codex`. The
agent kind must match the session. You can supply `spawn_args` for that
program. The broker passes the prompt on standard input.

## Secret stores

The broker holds one long-lived secret per configured GitHub App: that
App's RSA private key. There are two backends.

### File (default)

PEM is stored as a `0600` file under a `0700` directory.

```bash
mkdir -p "${XDG_DATA_HOME:-$HOME/.local/share}/writ/secrets"
chmod 0700 "${XDG_DATA_HOME:-$HOME/.local/share}/writ/secrets"
install -m 0600 ~/Downloads/your-app.private-key.pem \
  "${XDG_DATA_HOME:-$HOME/.local/share}/writ/secrets/gh-app-pk"
```

The daemon refuses to read a secret file whose permissions are looser
than `0600`, or whose parent directory is looser than `0700`. Fix the
permissions; don't try to disable the check.

Filenames are the **secret key** referenced from `config.json` as
`private_key_secret`. Names cannot contain `/`, NUL, or start with `.`.

### Keyring (opt-in)

Uses macOS Keychain or the freedesktop Secret Service. Set:

```json
"secret_store": { "type": "keyring", "service": "writ" }
```

Then add the secret with whatever tool fits your OS (`security
add-generic-password` on macOS; `secret-tool store` on Linux), using
`writ` as the service and your `private_key_secret` value as the
account.

The keyring backend is convenient on a desktop where the OS unlocks the
keychain for you at login. On a headless host (CI runner, server) the
file backend with strict permissions is usually the right default.

## What `writd` does on startup

1. Reads `config.json`. Invalid JSON or out-of-range values fail loudly.
2. Opens the audit database and applies any pending migrations. If the
   database requires a newer schema than this binary supports, use a
   newer version of `writd`.
3. Constructs the configured secret store. The file backend will create
   the directory if missing; it will *not* loosen permissions on a
   directory that already exists.
4. Binds the Unix socket. If the socket already exists (e.g. from a
   crashed previous run), it's removed first. The parent directory is
   created with `0700` if missing.
5. Logs `writd: listening on …` to stderr and starts the dispatch loop.
6. If `ui_http` is configured, generates a fresh bearer, writes it to
   `bearer_path` (atomic `0600`), validates that `bind` is loopback,
   and starts the read-only HTTP listener. Failure on any of these is
   fatal.

The daemon exits non-zero on fatal errors (config, DB, socket bind).
Per-connection errors are logged and don't bring the daemon down.
