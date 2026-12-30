# Getting started

Set up a GitHub App and ask `writd` for your first token. You can skip
the optional VM and proxy settings if you only need credentials on the
host. After [writing the configuration](#4-write-configjson), go straight
to [starting the daemon](#5-run-the-daemon).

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

For this walkthrough you need two programs from the `writ` package.
The client (`writ`) sends requests to the daemon (`writd`). Build both
from the root of the Cargo workspace.

```bash
cargo build --release -p writ --bin writ --bin writd
```

Cargo puts the binaries in `target/release/`.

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

If a VM can connect but never gets a reply from `writd`, check the
macOS Application Firewall. It can block the connection after the TCP
handshake, before the daemon receives the request. Local tools may
still work because the firewall exempts loopback connections.
See the [investigation](../vmnet-accept-bug-and-broker-vm-plan.md)
for details.

Allow `writd` once:

```bash
scripts/allow-writd-firewall.sh   # needs sudo
```

Start the daemon from `~/.local/bin/writd` after each rebuild. Installing
at the same path and signing with the same identity lets the firewall
recognise it. A build in `target/` or the Nix store has a different path.
If you distribute Writ to machines you don’t administer, sign it with
an Apple Developer ID and have Apple notarise it.

Some tests, such as `scripts/prove-agent-vm-lifecycle.sh`, use a
Python server in place of the broker. In that case the firewall checks
the Python interpreter.
If the test reports a block, check the interpreter path in its diagnostic.
After a Nix update, `python3` may point to a different executable.
On macOS, `/usr/bin/python3` is a shim. Check which interpreter it
launches before you change the firewall settings.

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

Save the following as `$XDG_CONFIG_HOME/writ/config.json`, usually
`~/.config/writ/config.json`. Replace the example IDs, owner and repository
with your own. Use the same key name you chose in step 3.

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

When you open a session with `--agent claude`, the broker uses
`github_apps.claude`. To use a second App for Codex, add a
[`github_apps.codex` entry](configuration.md#github_apps).

Set `installation_owner` to the GitHub user or organisation that
installed the App. The broker checks that owner before asking GitHub
for a token. See [why the owner matters](policy.md#the-installation-owner-check).

The App installation controls which repositories an agent can read.
Add a repository to `writable_repos` to allow write requests as well.

### Optional: `agent_vm` block

To run an agent in a VM, add `agent_vm` at the top level of
`config.json`. The daemon checks the fields under `lifecycle` and
`vm_http` at startup and rejects unknown names.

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

### Choose an IPv6 profile

Use `ipv4_only_no_guest_ipv6` for `ipv6_mode` with Apple’s `container`.
Writ disables IPv6 inside the guest. A process running as root in the
guest could turn it back on, so the host also blocks IPv6 on the VM’s
bridge and its member interfaces. The host allows IPv4 connections to
the broker and blocks other IPv4 traffic on those interfaces. Changing
the guest’s source address leaves those rules in effect.

Two other profiles appear in the configuration schema.

- `dual_stack_required` needs the network to report the IPv6 `/64` that
  Writ planned for the session. Writ requests only an IPv4 subnet from
  `container`, so network validation stops the VM from starting.
- `ipv4_only_locked_v1` starts an initializer that disables IPv6 and
  gives up its privileges before running the workload. To use this
  profile, Writ requires a tested combination of macOS build, `container`
  version, packet filter (PF) helper and guest image. It checks the
  helper’s protocol and preflight report, the image’s isolation label
  and digest, and the host versions against its list of tested platforms.
  This version ships with an empty list, so the daemon refuses new
  sessions with this profile. Existing sessions are unaffected.

### Prepare the VM runtime

The example runs the agent in a VM and keeps the broker on the host.
Leave [broker placement](configuration.md#broker-placement) at its
default so the daemon can start new sessions.

1. **`pf_helper`** is the absolute path to `writ-agent-vm-pf-helper`.
   Build and install it from the account that runs `writd`. The script
   asks for your password.

   ```sh
   cargo build --release -p writ --bin writ-agent-vm-pf-helper
   scripts/install-pf-helper.sh
   ```
   This puts the helper in `/usr/local/libexec`, where only root can
   change it, and adds a `sudo` rule so that `writd` can run it without a
   password. Don't write such a rule for a copy in your home directory or
   in `target/`. Any program running as you could overwrite that copy and
   become root.

   If you already have a `sudo` rule for the helper, remove it. The script
   only replaces the one in `/etc/sudoers.d/writ-pf-helper`.

   The helper loads each session’s rules under `writ/session/*` in the
   host’s PF ruleset.

   PF reads the rules from top to bottom. An earlier `quick` rule could
   allow a packet before PF reaches the session rules.
   In `/etc/pf.conf`, put the session anchor after the translation
   anchors and before `anchor "com.apple/*"`.

   ```pf
   scrub-anchor "com.apple/*"
   nat-anchor "com.apple/*"
   rdr-anchor "com.apple/*"
   dummynet-anchor "com.apple/*"
   anchor "writ/session/*"
   anchor "com.apple/*"
   load anchor "com.apple" from "/etc/pf.anchors/com.apple"
   ```
   After editing the file, reload it with `sudo pfctl -f /etc/pf.conf`.
   The helper checks the order of the anchors on each install. It also
   checks the main ruleset and every anchor for translation rules such
   as `rdr pass`, `nat pass` or `binat pass`. The `pass` modifier lets
   matching traffic skip the filter rules. If the helper reports one
   of these rules, move the permission into a separate filter rule
   and reload the configuration.

   After loading a session’s rules, the helper reads them back and
   checks that they match what it requested. When it installs rules
   for the VM’s interfaces, it also checks that the bridge and its
   members stayed the same throughout the install. On failure the
   diagnostic identifies the step and says whether PF may already
   have loaded the rules.

   Give the helper its own policy file at
   `/etc/writ/agent-vm-pf-policy.json`. The helper uses this file to
   check the networks and ports requested by the daemon. Copy
   `ipv4_pool` and `ipv6_pool` from `lifecycle`, and `broker_port_min`
   and `broker_port_max` from `vm_http`.

   Use a regular file, with no symlink. Both the file and its directory
   must belong to root. Neither may allow group or other users to write.
   For the example settings above, run the following commands.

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
   The helper also rejects access control lists on the file or its
   directory. Check both with `ls -le`. An ACL can grant write access
   even when the mode bits say otherwise.

   Run `sudo /usr/local/libexec/writ-agent-vm-pf-helper preflight` to
   check the policy file and PF configuration without starting a VM. It
   prints a JSON report or exits with an error if it cannot load the
   policy. When you upgrade writ, build the helper and run the install
   script again, because the helper and `writd` must use the same
   protocol.
2. **`image`** names the guest image. On macOS, run
   `writ agent-vm build-image` from the workspace root to build the
   image and load it into `container`. The example uses
   `writ-agent-vm-guest:latest`.
3. **`askpass_program`** points to an executable script that answers
   Git’s HTTPS prompts. Save this script at the configured path and make
   it executable with `chmod +x`.

   ```sh
   #!/usr/bin/env sh
   case "$1" in
     *Username*) printf 'x-access-token\n' ;;
     *Password*) printf '%s\n' "${WRIT_GIT_TOKEN:?missing WRIT_GIT_TOKEN for git askpass}" ;;
     *) printf 'unexpected askpass prompt: %s\n' "$1" >&2; exit 1 ;;
   esac
   ```
   The variable name `WRIT_GIT_TOKEN` must match `token_env`.
4. **`git_program`** is the absolute path to the Git executable the
   broker should use.

If you omit `git_push_staging_root`, the broker stores pending pushes
in a subdirectory of `work_root`.

### Choose where to save agent output

Set `agent_run_log_root` at the top level of `config.json`. The daemon
stores each run’s `stdout.log` and `stderr.log` under this directory
whether the agent runs on the host or in a VM.

```json
"agent_run_log_root": "/abs/path/to/writ/agent-run-logs"
```

The default is `$XDG_DATA_HOME/writ/agent-runs` or, if `XDG_DATA_HOME`
is unset, `~/.local/share/writ/agent-runs`. At startup the daemon creates
the directory and checks that it can write there. Audit records store
absolute paths, so changing this setting leaves existing logs in place.

### Prepare a development shell

If you plan to use `--warm devshell`, set `flake_mirror_cache_dir`.
A guest without internet access can't fetch inputs such as `github:`
references itself. The broker reads the checked-in lock file, fetches
supported public inputs and serves them to the guest through the Nix
cache. Private inputs that require authentication won't work. See
[VM configuration](configuration.md#agent_vm) for cache settings and limits.

### Optional: `claude_proxy` block

To run Claude in a VM, add `claude_proxy` under `agent_vm.vm_http`.
The broker uses this proxy to contact Anthropic. Without it, a Claude
run fails before it reaches Anthropic.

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

Leave the daemon running and open a second terminal for the next step.

## 6. Make a request

Replace `smaug123/writ` with a repository your installation can access.
This example opens a Claude session, requests a token and closes the
session.

```bash
SESSION=$(writ open-session --label "first run" --agent claude)
echo "session: $SESSION"

# Read access — granted on any repo the installation can see.
TOKEN=$(writ request "$SESSION" github metadata smaug123/writ)
echo "got a token, length ${#TOKEN}"

writ close-session "$SESSION"
```

You should see a session ID followed by the length of the token.
The token stays in the shell variable `TOKEN`. Closing the session
prints nothing on success.

For example, an agent can use a token for a Git operation.

```bash
SESSION=$(writ open-session --label "fixing bug 42" --agent claude --model claude-opus-4-7)
TOKEN=$(writ request "$SESSION" github contents write smaug123/writ)
git -c "http.extraheader=Authorization: Bearer $TOKEN" \
    push origin HEAD
writ close-session "$SESSION"
```

A token normally lasts about an hour. Ask for a new credential for each
action so the audit log records each request separately.

## 7. Check the audit log

```bash
sqlite3 "${XDG_DATA_HOME:-$HOME/.local/share}/writ/audit/audit.db" \
  'SELECT request_id, request_json, decision_json FROM request ORDER BY received_at DESC LIMIT 5;'
```

See [Audit log](audit-log.md) for examples of how to read these records.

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
