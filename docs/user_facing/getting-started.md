# Getting started

End-to-end: from a fresh checkout to an agent that can `git push`.

## 1. Create a GitHub App

`writ` mints **GitHub App installation tokens**, so you need a GitHub App
that you (or your org) own. The PAT/OAuth-token paths are not supported.

1. Go to **Settings → Developer settings → GitHub Apps → New GitHub App**
   (the URL depends on whether the app belongs to a user or an org).
2. Name it anything (e.g. `writ-bot-yourname`). Webhook can be disabled.
3. Set permissions to the union of what you want the broker to be able to
   ask for. A reasonable starting set:
    - **Contents:** Read & write
    - **Issues:** Read & write
    - **Pull requests:** Read & write
    - **Metadata:** Read-only (forced by GitHub)
4. Create the app. Note the **App ID** shown on the settings page.
5. Under **Private keys**, **Generate a private key**. GitHub will
   download a `.pem` file. Keep it.
6. Under **Install App**, install it on your account or org and pick the
   repositories you want the broker to be able to mint tokens for.
   Note the numeric **Installation ID** (visible in the URL after install,
   e.g. `/settings/installations/67890`).

You now have three things: an app ID, an installation ID, and a private
key PEM file.

## 2. Build and install

The repo is a single Cargo crate that produces two binaries.

```bash
cargo build --release
# binaries land in ./target/release/{writ,writd}
```

On Linux, copy them onto your `$PATH` however you usually do
(`install -m 0755 target/release/{writ,writd} ~/.local/bin/`).

On **macOS**, install through the helper so `writd` gets a stable
code-signing identity — otherwise the Application Firewall re-blocks its broker
listener on every rebuild (see [step 2a](#2a-macos-application-firewall)):

```bash
# one-time: create a persistent self-signed signing identity for writd
scripts/create-writd-signing-identity.sh
# each build: install writ + writd to ~/.local/bin and sign writd stably
scripts/install-macos.sh
```

Expect two one-time dialogs: the identity script asks for your login password
(it marks the new certificate trusted for code signing — `codesign` refuses an
untrusted self-signed identity outright), and the first install asks to
authorise the signing key; click "Always Allow".

There is also a Nix flake (`flake.nix`) if you prefer.

### 2a. macOS Application Firewall

`writd` binds the broker and UI TCP listeners. macOS's Application Firewall
filters incoming connections per binary. A blocked `writd` still completes the
TCP handshake — the kernel ACKs the request — but the firewall detaches the
socket before `accept()` returns it, so `accept()` yields a not-connected
socket and the request never reaches the process. From an agent VM this looks
like a broker that never answers; loopback is exempt, so local tools appear
fine. (This symptom was long mistaken for an Apple `vmnet` defect; see
[`docs/vmnet-accept-bug-and-broker-vm-plan.md`](../vmnet-accept-bug-and-broker-vm-plan.md).)

Allow `writd` once:

```bash
scripts/allow-writd-firewall.sh   # needs sudo
```

Because `writd` is installed at a stable path and signed with the identity from
`create-writd-signing-identity.sh`, its firewall designated requirement does
not change when you rebuild, so this allow **sticks across rebuilds**. Always
run the daemon from the installed path (`~/.local/bin/writd`), not from
`target/` or the Nix store — those are different paths, and identities, to the
firewall. If you distribute `writ` to machines you do not administer, sign it
with an Apple Developer ID and notarize it instead; the firewall then
auto-allows it with no per-machine step.

The `scripts/prove-*.sh` harnesses do not use `writd` for this: they stand a
`python3 -m http.server` up as a stand-in broker, so the binary the firewall
judges is whichever interpreter `python3` resolves to — on a nix host, a store
path that gets its own entry, blocked by default, and a fresh one on every
version bump. Those harnesses now probe for this before they build anything or
boot a VM, and print the exact `socketfilterfw --unblockapp` command for the
interpreter they resolved. Note that `/usr/bin/python3` is not a way around it:
that path is Apple's `xcode_select` shim, which execs whatever `python3`
`PATH` yields.

## 3. Store the private key

The broker never reads the PEM file directly — it goes through a
[secret store](configuration.md#secret-stores). The default is a file
backend under `$XDG_DATA_HOME/writ/secrets/` with `0600` permissions.

```bash
mkdir -p "${XDG_DATA_HOME:-$HOME/.local/share}/writ/secrets"
chmod 0700 "${XDG_DATA_HOME:-$HOME/.local/share}/writ/secrets"
install -m 0600 ~/Downloads/writ-bot-yourname.*.private-key.pem \
  "${XDG_DATA_HOME:-$HOME/.local/share}/writ/secrets/gh-app-pk"
```

The filename (`gh-app-pk` here) is the **secret key name** you'll
reference in `config.json` as `private_key_secret`.

### Alternative: macOS Keychain

If you'd rather have macOS unlock the secret for you at login, store the
PEM in the login keychain as a generic password. `security` is the
built-in CLI; no extra install needed.

```bash
security add-generic-password \
  -s writ \
  -a gh-app-pk \
  -w "$(cat ~/Downloads/writ-bot-yourname.*.private-key.pem)"
```

- `-s writ` is the **service**. It has to match `secret_store.service`
  in `config.json` below.
- `-a gh-app-pk` is the **account**, which is the secret key name
  referenced from `private_key_secret` in `config.json`.
- `-w "$(...)"` passes the PEM as the password. It appears briefly in
  `ps`-visible argv; if that matters on a shared machine, drop the
  trailing argument (`-w` with no value makes `security` prompt
  interactively) and paste the PEM at the prompt.

To replace an existing entry in place, add `-U`:

```bash
security add-generic-password -U \
  -s writ -a gh-app-pk \
  -w "$(cat ~/Downloads/writ-bot-yourname.*.private-key.pem)"
```

Sanity-check by reading it back:

```bash
security find-generic-password -s writ -a gh-app-pk -w
```

That should print the PEM verbatim. To remove the entry later:

```bash
security delete-generic-password -s writ -a gh-app-pk
```

When you use the keychain, point `config.json` at the keyring backend
(otherwise the daemon still looks in the file store):

```json
"secret_store": { "type": "keyring", "service": "writ" }
```

For the freedesktop Secret Service equivalent on Linux, see
[Configuration → Secret stores](configuration.md#secret-stores).

## 4. Write `config.json`

Default location is `$XDG_CONFIG_HOME/writ/config.json` (typically
`~/.config/writ/config.json`).

```json
{
  "github_apps": {
    "claude": {
      "app_id": 12345,
      "installation_id": 67890,
      "installation_owner": "smaug123",
      "private_key_secret": "gh-app-pk"
    }
  },
  "policy": {
    "default_ttl": 3600,
    "writable_repos": ["smaug123/writ"]
  }
}
```

`github_apps` is keyed by agent kind (`claude` or `codex`). At least one
entry is required; sessions must be opened with `--agent claude` or
`--agent codex` so the broker knows which App to mint with. If you run
both Claude and Codex with separate GitHub Apps, list both keys; see
[Configuration](configuration.md#github_apps).

`installation_owner` is the user or org that the installation belongs to.
The broker rejects requests for repos owned by anybody else before
talking to GitHub at all — that's how it stops a typo'd request like
`openai/agent-infra` from quietly minting a token for your private fork.

`writable_repos` is the allowlist for *write* requests. Read requests are
permitted on any repo the installation can see, since the GitHub App
itself enforces the installation boundary.

### Optional: `agent_vm` block

`writ agent` boots a per-session VM that the agent runs inside. To
enable it, add an `agent_vm` block alongside the others. Both inner
structs (`lifecycle` and `vm_http`) are `deny_unknown_fields`, so don't
sneak in keys outside the documented schema — the daemon refuses to
start.

```json
"agent_vm": {
  "lifecycle": {
    "ipv4_pool": "192.168.0.0/16",
    "ipv6_pool": "fd83:b6f2:e57::/48",
    "subnet_index_min": 252,
    "subnet_index_max": 252,
    "container": "container",
    "sudo": "sudo",
    "pf_helper": "/usr/local/libexec/writ-agent-vm-pf-helper",
    "state_dir": "/abs/path/to/writ/agent-vm-state",
    "ipv6_mode": "ipv4_only_no_guest_ipv6",
    "image": "writ-agent-vm-guest:latest",
    "cpus": 1,
    "memory_mib": 512
  },
  "vm_http": {
    "bind_addr": "0.0.0.0",
    "broker_port_min": 49152,
    "broker_port_max": 65535,
    "git_program": "/abs/path/to/git",
    "askpass_program": "/abs/path/to/git-askpass.sh",
    "token_env": "WRIT_GIT_TOKEN",
    "work_root": "/abs/path/to/writ/git-work",
    "clone_timeout_secs": 30,
    "max_bundle_bytes": 1048576,
    "nix_cache_url": "https://cache.nixos.org",
    "nix_cache_trusted_public_keys": [
      "cache.nixos.org-1:6NCHdD59X431o0gWypbMrAURkbJ16ZPMQFGspcDShjY="
    ],
    "nix_cache_max_metadata_bytes": 1048576,
    "nix_cache_max_nar_bytes": 67108864,
    "flake_mirror_cache_dir": "/abs/path/to/writ/flake-mirror-cache",
    "git_push_staging_root": "/abs/path/to/writ/git-push-staging"
  }
}
```

`ipv6_mode` selects the IPv6 profile, and `ipv4_only_no_guest_ipv6` is the value
to use: it is the only one that starts a session on current Apple `container`.
IPv6 is disabled inside the guest and — because a root workload can undo that —
blocked on the agent's own bridge by a host PF rule the guest cannot reach. Once
the VM is up, every rule of its session anchor is scoped to the agent's bridge
and members: IPv4 passes only to the broker, every other IPv4 frame is blocked
whatever source the guest gives it, and all IPv6 is blocked. The interface scope
is what makes the containment real: a rule matched on the guest's source address
would not survive the guest reassigning it.

`dual_stack_required` is accepted but does not currently start a session. It
requires the session network to report the IPv6 `/64` writ planned, and writ
never asks `container` for an IPv6 subnet, so the start fails closed at network
validation. This has been true since the profile was introduced and is not a
regression; a session that cannot be confined does not run.

`ipv4_only_locked_v1` is the successor to the ipv4-only profile, in which the
guest cannot undo the deny at all: an initializer writes the sysctls and drops
every capability before the agent's command starts. It is the one profile whose
admission is a claim about your *host* rather than about what you asked for —
writd reads the PF helper's protocol version and preflight report, the guest
image's isolation-ABI label and resolved digest, the Apple `container` version
and the macOS build, and starts a session only if that exact combination
appears in the allowlist writ ships, each entry of which records the dated
proof run behind it. That list is empty today, so the profile starts a session
nowhere; a config naming it is refused with the fact that was missing, and your
existing sessions are untouched.

A `writd` older than this change rejects that spelling outright as an unknown
value, which is what makes rolling back fail closed rather than silently
running under some other profile.


Before that block does anything useful you need four things on disk:

1. **`pf_helper`** — `writ-agent-vm-pf-helper`, which sets up the firewall
   rules for each VM. The daemon runs it as root through `sudo`. To install
   it, along with a sudo rule so that it doesn't need a password:
   ```bash
   cargo build --release
   scripts/install-pf-helper.sh   # needs sudo
   ```
   The script puts the helper in `/usr/local/libexec`, where only root can
   change it. Don't write a `NOPASSWD` rule for a copy in your home
   directory or in `target/`. Any program running as you could overwrite
   that copy and become root. Run the script again whenever you upgrade
   writ.

   If you already have a sudo rule for the helper, remove it. The script
   only replaces the one in `/etc/sudoers.d/writ-pf-helper`.

   The helper loads each session's rules under a
   bootstrap anchor that must already be in the main ruleset, and its
   *position* matters: PF consults the main ruleset top to bottom, a
   `quick` rule ends evaluation, and a filter anchor's rules run in place,
   so anything the session anchor sits behind can pass a packet before
   the session's rules are ever consulted. Put it in `/etc/pf.conf` after
   the translation anchors and **before** `anchor "com.apple/*"`:
   ```pf
   scrub-anchor "com.apple/*"
   nat-anchor "com.apple/*"
   rdr-anchor "com.apple/*"
   dummynet-anchor "com.apple/*"
   anchor "writ/session/*"
   anchor "com.apple/*"
   load anchor "com.apple" from "/etc/pf.anchors/com.apple"
   ```
   then `sudo pfctl -f /etc/pf.conf`. The helper checks this placement
   every time it installs a session's rules and refuses to start the
   session otherwise, naming the lines in the way; an anchor merely
   *appended* to the file is refused, because `com.apple/*` holds
   nested anchors whose contents a main-ruleset readback cannot see.
   The helper also refuses if any loaded translation rule carries the
   `pass` modifier (`rdr pass ...`, `nat pass ...`, `binat pass ...`), in
   the main ruleset or in any anchor: PF translates before it filters,
   and `pass` there sends matching packets past every filter rule,
   including the session anchor. Such rules are common in local
   port-forwarding recipes; drop the `pass` and add an ordinary filter
   `pass` rule instead, then reload. You can ask for these three facts
   without starting anything:
   `sudo /usr/local/libexec/writ-agent-vm-pf-helper preflight` prints them
   as one JSON line and runs only `pfctl` status queries.
   Every install also reads the session anchor back after loading it
   and refuses the session unless the readback is exactly the intended
   ruleset (and, for the post-start IPv6 deny, unless the agent's bridge
   and members resolve to the same names after the load as before); the
   error names the phase that failed and whether the anchor may have
   been loaded.

   The helper also needs its **policy file**,
   `/etc/writ/agent-vm-pf-policy.json`: the pools and broker-port range
   it validates every session against. These used to be arguments, which
   meant the daemon it is meant to bound was the one supplying the
   bounds; now they come from a file only root can write. It must be a
   regular file (not a symlink) owned by root, writable by neither group
   nor world, in a directory that is likewise root-owned and not
   writable by others, and it must name the same `ipv4_pool` and
   `ipv6_pool` as the `lifecycle` block and the same
   `broker_port_min`/`broker_port_max` as the `vm_http` block, or the
   helper refuses every subnet and port the daemon asks for:
   ```sh
   policy="$(mktemp)"
   cat > "$policy" <<'EOF'
   {
     "version": 1,
     "ipv4_pool": "192.168.0.0/16",
     "ipv6_pool": "fd83:b6f2:e57::/48",
     "broker_port_min": 49152,
     "broker_port_max": 65535
   }
   EOF
   sudo install -d -o root -g wheel -m 0755 /etc/writ
   sudo install -o root -g wheel -m 0644 "$policy" /etc/writ/agent-vm-pf-policy.json
   rm "$policy"
   ```
   The helper also refuses a file or directory carrying an access
   control list (`ls -le` shows one as `0:` lines under the entry; `chmod
   -N` removes it), because on macOS an ACL can grant write access the
   mode bits do not show. `preflight` reports the loaded policy alongside
   the PF facts, and refuses (exit 1, naming the reason) if the file does
   not load. The helper and `writd` must be upgraded together: a `writd`
   from before protocol v2 still passes the bounds as arguments, which
   this helper rejects outright rather than ignoring.
2. **`image`** — `writ-agent-vm-guest:latest` is just a tag. Apple's
   `container` won't find it until you build the guest image (e.g.
   `nix build .#agent-vm-guest-image-aarch64-linux`) and load the
   resulting archive via `container image load --input <archive>`.
3. **`askpass_program`** — there's no shipped binary; drop a small
   script wherever the config points and `chmod +x` it. The two
   prompts Git sends during HTTPS auth need to be answered like so:
   ```sh
   #!/usr/bin/env sh
   case "$1" in
     *Username*) printf 'x-access-token\n' ;;
     *Password*) printf '%s\n' "${WRIT_GIT_TOKEN:?missing WRIT_GIT_TOKEN for git askpass}" ;;
     *) printf 'unexpected askpass prompt: %s\n' "$1" >&2; exit 1 ;;
   esac
   ```
   The env var name must match `token_env` above.
4. **`git_program`** — absolute path to the git binary you want the
   broker to shell out to. Don't rely on `$PATH`.

`git_push_staging_root` is optional; if omitted it defaults to a
subdirectory of `work_root`.

`agent_run_log_root` is a **top-level** key, not part of `agent_vm`. Every run
— host-spawned or inside a VM — writes its `stdout.log` / `stderr.log`
beneath it, and neither config section can own it: a daemon serving only
host-spawned runs has no `agent_vm` block at all.

```json
"agent_run_log_root": "/abs/path/to/writ/agent-run-logs"
```

It is optional and defaults to `$XDG_DATA_HOME/writ/agent-runs` (falling back
to `~/.local/share/writ/agent-runs`). The daemon creates it at boot and proves
it writable, so a bad path is a startup error rather than a surprise mid-run.
Paths recorded on audit rows are absolute, so moving this root leaves logs
already written where they are.

`flake_mirror_cache_dir` is optional but recommended: setting it turns on
**flake-input provisioning**, so `writ agent … --warm devshell` works for a
repo with public flake inputs even though the guest has no egress. The broker
fetches the repo's committed, locked inputs on the host and serves them to the
guest's Nix through the cache it already trusts; without this key, a no-egress
`nix develop` cannot resolve `github:` inputs and warm fails. (v1 provisions
public inputs only; a private or auth-requiring input is not provisioned.) See
[configuration](configuration.md#agent_vm) for the related knobs and
[the design doc](../design/apple-container-agent-vm.md) for the
guarantee/envelope.

### Optional: `claude_proxy` block

`writ agent run --model …` only reaches Anthropic via a broker-side
proxy. Without it, the run fails with a proxy-not-configured error
rather than the actual upstream call. Add a `claude_proxy` block under
`vm_http`:

```json
"claude_proxy": {
  "upstream_base_url": "https://api.anthropic.com",
  "auth_secret": "anthropic-key",
  "auth_kind": "x_api_key",
  "anthropic_version": "2023-06-01",
  "timeout_secs": 60,
  "max_request_bytes": 2097152,
  "max_response_bytes": 8388608
}
```

`auth_secret` is the secret-store key (same store as
`private_key_secret`) holding the API key or OAuth token.
`auth_kind` is one of `x_api_key`, `authorization_bearer`, or `oauth`
— the broker picks the matching header per variant. Anthropic OAuth
tokens beginning `sk-ant-oat01-` must use `oauth`; static Anthropic API
keys use `x_api_key`.

## 5. Run the daemon

```bash
writd
# writd: listening on /run/user/1000/writ/writd.sock
```

Leave that running in a terminal pane (or under your supervisor of
choice — `systemd --user`, `launchd`, `tmux`, whatever). Restarting is
cheap; the daemon keeps no in-memory state that isn't also in the
audit DB.

## 6. Make a request

In another shell:

```bash
SESSION=$(writ open-session --label "first run" --agent claude)
echo "session: $SESSION"

# Read access — granted on any repo the installation can see.
TOKEN=$(writ request "$SESSION" github metadata smaug123/writ)
echo "got a token, length ${#TOKEN}"

writ close-session "$SESSION"
```

If the daemon's running and your config is good, you should see a
session UUID, then a `ghs_…` token printed to stdout, then nothing.

A real agent recipe looks like:

```bash
SESSION=$(writ open-session --label "fixing bug 42" --agent claude --model claude-opus-4-7)
TOKEN=$(writ request "$SESSION" github contents write smaug123/writ)
git -c "http.extraheader=Authorization: Bearer $TOKEN" \
    push origin HEAD
writ close-session "$SESSION"
```

The token is good for ~1 hour; if you need another action, ask for
another credential. Each request is one row in the audit log.

## 7. Check the audit log

```bash
sqlite3 "${XDG_DATA_HOME:-$HOME/.local/share}/writ/audit/audit.db" \
  'SELECT request_id, request_json, decision_json FROM request ORDER BY received_at DESC LIMIT 5;'
```

See [Audit log](audit-log.md) for the full schema and useful queries.

## Troubleshooting

- **`cannot connect to /run/user/1000/writ/writd.sock`** — the daemon
  isn't running, or it's running under a different user. Start `writd`.
- **`denied: write access to X is not on the writable-repos allowlist`** —
  add the repo to `policy.writable_repos` in `config.json` and restart
  `writd`.
- **`installation X does not own Y`** — `installation_owner` in your
  config doesn't match the repo you asked for. Either fix the config,
  or install the GitHub App on the right account.
- **Mint failures** — check `mint_failure` in the audit DB; the
  `failure_json` column has GitHub's response body.
