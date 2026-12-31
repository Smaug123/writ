//! Build the shell script that runs before an agent command. It configures
//! Nix, checks network isolation and, for workspace runs, calls `writ-vm
//! workspace init`. The session’s IPv6 profile determines how the script
//! reports success or failure to the daemon.

use std::path::PathBuf;

use crate::agent_run::AgentRunId;
use crate::audit::AgentVmWorkspaceBootstrapAuditRecord;
use crate::core::{AgentKind, SessionId, UnixMillis};
use crate::vm_git::{
    AgentVmWorkspaceBootstrap, DEFAULT_DEVSHELL_ATTR, DEFAULT_WORKSPACE_BRANCH, WorkspaceWarmMode,
    default_workspace_destination, nix_develop_command_args,
};

use super::AgentVmDaemonError;
use crate::agent_vm_lifecycle::Ipv6IsolationMode;

// The two guest setup scripts share a nix.conf / netrc prologue that is
// byte-identical save for three points: the workspace script parses
// positional repo/destination/warm arguments up front, creates the
// `/run/writ-agent-vm` runtime dir, and enables `flakes`. The prologue is
// held once as the fragments below and assembled per script, so the
// security-critical netrc write and substituter/trusted-keys block live
// in a single place.

/// Env-var guards plus the trailing blank line, shared by both scripts.
const GUEST_NIX_PROLOGUE_HEAD: &str = r#"set -eu
: "${WRIT_BROKER_TOKEN:?}"
: "${WRIT_NIX_CACHE_URL:?}"
: "${WRIT_NIX_BASIC_LOGIN:?}"
: "${WRIT_NIX_NETRC:?}"
: "${WRIT_NIX_TRUSTED_PUBLIC_KEYS:=}"
: "${NIX_CONF_DIR:?}"

"#;

/// Cache-URL validation, host derivation, and netrc-dir resolution, up to
/// (but not including) the `mkdir -p` line.
const GUEST_NIX_PROLOGUE_MIDDLE: &str = r#"case "$WRIT_NIX_CACHE_URL" in
  http://*|https://*) ;;
  *) echo "WRIT_NIX_CACHE_URL must be http or https" >&2; exit 64 ;;
esac

cache_authority="${WRIT_NIX_CACHE_URL#http://}"
if [ "$cache_authority" = "$WRIT_NIX_CACHE_URL" ]; then
  cache_authority="${WRIT_NIX_CACHE_URL#https://}"
fi
cache_host="${cache_authority%%/*}"
cache_host="${cache_host%%:*}"
if [ -z "$cache_host" ]; then
  echo "WRIT_NIX_CACHE_URL has no host" >&2
  exit 64
fi

netrc_dir="${WRIT_NIX_NETRC%/*}"
if [ "$netrc_dir" = "$WRIT_NIX_NETRC" ]; then
  netrc_dir=.
fi
"#;

/// `umask`, the netrc write, and the opening brace of the nix.conf block,
/// up to (but not including) the `experimental-features` line.
const GUEST_NIX_PROLOGUE_NETRC: &str = r#"umask 077
printf 'machine %s login %s password %s\n' \
  "$cache_host" "$WRIT_NIX_BASIC_LOGIN" "$WRIT_BROKER_TOKEN" > "$WRIT_NIX_NETRC"
{
"#;

// The guest image has a single-user Nix store and no `nixbld` group. When Nix
// runs as root it would otherwise try to build as a member of that group and
// fail. An empty `build-users-group` tells Nix to build as the caller.
//
// Treat the whole guest as untrusted. In a root session the agent and its
// development shell hooks can already read the broker token from `netrc`.
// Limiting local builds while preparing the shell would leave that access
// intact. The broker must enforce the session’s permissions for every
// request.
//
// The broker only lets a guest download a package after it has served that
// package's description (its narinfo). A new broker doesn't remember which ones
// it has served. Nix normally remembers descriptions for 30 days and doesn't ask
// for them again, so after a restart those downloads would never work. Make it
// ask again after a minute.
const GUEST_NIX_PROLOGUE_NIXCONF_REST: &str = r#"  printf 'netrc-file = %s\n' "$WRIT_NIX_NETRC"
  printf 'access-tokens =\n'
  printf 'build-users-group =\n'
  printf 'substituters = %s\n' "$WRIT_NIX_CACHE_URL"
  printf 'narinfo-cache-positive-ttl = 60\n'
  if [ -n "$WRIT_NIX_TRUSTED_PUBLIC_KEYS" ]; then
    printf 'trusted-public-keys = %s\n' "$WRIT_NIX_TRUSTED_PUBLIC_KEYS"
  else
    printf 'trusted-public-keys =\n'
  fi
} > "$NIX_CONF_DIR/nix.conf"
"#;

/// Claude Code defaults for both hand-run `claude` in a debug shell and the
/// managed adapter. `/root` is the intended root home in the guest passwd file;
/// older loaded images had `HOME=/`, so normalise that here before any workload
/// starts.
const GUEST_CLAUDE_SETTINGS: &str = r#"claude_home="${HOME:-/root}"
if [ "$claude_home" = / ]; then
  claude_home=/root
fi
HOME="$claude_home"
export HOME

claude_config_dir="$HOME/.claude"
claude_settings="$claude_config_dir/settings.json"
mkdir -p "$claude_config_dir"
printf '%s\n' '{"env":{"CLAUDE_AFK_TIMEOUT_MS":"86400000","CLAUDE_CODE_DISABLE_CRON":"1","CLAUDE_CODE_DISABLE_FEEDBACK_SURVEY":"1"},"sandbox":{"enabled":false,"allowUnsandboxedCommands":true},"defaultMode":"bypassPermissions","skipDangerousModePermissionPrompt":true}' > "$claude_settings"
chmod 600 "$claude_settings"
"#;

/// Positional-argument parse the workspace script runs between the guards
/// and the cache validation; the plain nix-setup script has none.
const GUEST_WORKSPACE_POSITIONAL: &str = r#"repo="$1"
destination="$2"
warm="$3"
shift 3

"#;

// The daemon writes this file with `container exec` when the broker is ready.
// Omit the wait in locked guests. The daemon signals them with `USR1` and
// never writes the file.
const GUEST_BROKER_READY_WAIT: &str = r#"
while [ ! -f /run/writ-agent-vm/broker-ready ]; do
  sleep 0.2
done
"#;

// Before running any repository code, require a working connection to the
// broker and reject any successful connection to a public address. A guest
// with a broken network would fail both probes. Using IP addresses keeps DNS
// out of the check. IPv4-only guests must also have no global-scope IPv6
// address.
const GUEST_EGRESS_GATE: &str = r#"
egress_gate() {
  _auth="${WRIT_NIX_CACHE_URL#*://}"
  _hostport="${_auth%%/*}"
  _bhost="${_hostport%%:*}"
  case "$_hostport" in
    *:*) _bport="${_hostport##*:}" ;;
    *) _bport=80 ;;
  esac
  # rc 0 iff a TCP connection is established within $1 seconds. The host/port
  # are passed as the inner bash's $1/$2 (after the _ argv0); the bash -c body
  # is single-quoted, so they expand in the INNER bash, never the caller.
  _connect() { timeout "$1" bash -c ': <"/dev/tcp/$1/$2"' _ "$2" "$3" 2>/dev/null; }
  # rc 0 iff the resolver at $1 ANSWERS a UDP DNS query within 2s — i.e. port-53
  # egress is open. A minimal A-query for example.com; `read -n 1` returns on the
  # first reply byte (a binary DNS reply has no newline, so `read -r` would hang
  # past the answer). UDP send is fire-and-forget, so only a reply is evidence.
  # The socket is a redirect on the command GROUP, never `exec` — a failed
  # `exec` redirect is FATAL, so an unreachable resolver (the isolated case)
  # would abort the whole gate; here it is just a non-zero "no answer".
  _dns_answers() {
    # 2>/dev/null BEFORE 3<> so a failed open (unreachable resolver) is silent,
    # not just non-fatal — redirects apply left to right.
    {
      printf '\xfe\xed\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07example\x03com\x00\x00\x01\x00\x01' >&3
      read -t 2 -n 1 _ <&3
    } 2>/dev/null 3<>"/dev/udp/$1/53"
  }
  # Positive control: the broker must be reachable, else a failed external probe
  # cannot be attributed to isolation. The host has said the broker is up by
  # this point, but tolerate a slow first accept with a short retry — a false
  # abort here would refuse a perfectly isolated VM. Generous per-try timeout
  # for the same reason.
  _n=0
  until _connect 5 "$_bhost" "$_bport"; do
    _n=$((_n + 1))
    if [ "$_n" -ge 5 ]; then
      echo "egress gate: broker $_bhost:$_bport unreachable after $_n tries; cannot validate egress isolation" >&2
      return 1
    fi
    sleep 0.5
  done
  # Negative control: the public internet must be unreachable. A handshake to a
  # reachable host completes in well under 2s on this path; a blocked one never
  # completes (a firewall that drops rather than rejects makes connect hang), so
  # a tight 2s bounds the per-probe boot cost. Raw IPs avoid any DNS dependency.
  for _t in 1.1.1.1:443 8.8.8.8:443; do
    if _connect 2 "${_t%%:*}" "${_t##*:}"; then
      echo "egress gate: LEAK — connected to ${_t} from the guest; refusing to run the agent" >&2
      return 1
    fi
  done
  # Also confirm no external DNS egress: a firewall that allows port 53 ("for
  # name resolution") leaks even when 443 is blocked, so probe a public resolver
  # directly. A reply is a leak.
  if _dns_answers 1.1.1.1; then
    echo "egress gate: LEAK — external DNS resolver 1.1.1.1 answered a query; refusing to run the agent" >&2
    return 1
  fi
  # No global-scope IPv6 — but only in the no-guest-IPv6 lifecycle mode. The
  # daemon sets WRIT_EGRESS_GATE_REQUIRE_NO_IPV6=1 there and =0 for the
  # dual-stack mode, which provisions a ULA on purpose; a missing value defaults
  # to "do not enforce" so this never breaks a mode it was not told to police.
  if [ "${WRIT_EGRESS_GATE_REQUIRE_NO_IPV6:-0}" = 1 ]; then
    # Fail closed if the probe cannot RUN (ip missing / errors): an empty result
    # must mean "ip ran and found no global address", never "ip could not be
    # asked". A query that finds nothing still exits 0, so a non-zero status
    # here is an inability to validate, which aborts.
    if ! _v6="$(ip -6 addr show scope global 2>/dev/null)"; then
      echo "egress gate: could not run 'ip -6 addr' to validate IPv6 posture; refusing to run the agent" >&2
      return 1
    fi
    if [ -n "$_v6" ]; then
      echo "egress gate: guest holds a global-scope IPv6 address; refusing to run the agent" >&2
      echo "$_v6" >&2
      return 1
    fi
  fi
  return 0
}

# Run the gate; on failure route the reason to wherever this profile reports
# its bootstrap outcome and stay alive so the host reads it before teardown.
# Shared by every script, so a gate failure is surfaced identically rather
# than returning a "started" VM that the gate then kills.
if ! egress_gate 2>/run/writ-agent-vm/egress-gate.stderr; then
  set +e
  {
    printf 'egress isolation gate failed; refusing to run the guest command\n'
    cat /run/writ-agent-vm/egress-gate.stderr
  } @WRIT_BOOTSTRAP_FAIL_SINK@
  set -e
  while :; do sleep 3600; done
fi
rm -f /run/writ-agent-vm/egress-gate.stderr
"#;

/// Tail of the plain nix-setup script: the egress gate has passed (shared
/// fragment above), so signal bootstrap-ok and run the guest command as a
/// CHILD, then loop — exactly the workspace script's agent-run shape. Running
/// the command as a child (not `exec`) keeps the container alive past it, so
/// the daemon reliably observes bootstrap-ok even for a fast command, and a
/// gate failure is surfaced through bootstrap-failed rather than a silently
/// dead VM. The daemon owns teardown via the stop API.
const GUEST_NIX_SETUP_TAIL: &str = r#"
@WRIT_BOOTSTRAP_OK@
set +e
"$@"
set -e
while :; do sleep 3600; done
"#;

/// Tail of the workspace script: the egress gate has passed (shared fragment
/// above); run the workspace init, then the agent as a child so the container
/// outlives it.
const GUEST_WORKSPACE_BOOTSTRAP_TAIL: &str = r#"
set +e
writ-vm workspace init "$repo" "$destination" --warm "$warm" \
  > /run/writ-agent-vm/bootstrap.stdout \
  2> /run/writ-agent-vm/bootstrap.stderr
code=$?
set -e
if [ "$code" -ne 0 ]; then
  set +e
  {
    printf 'writ-vm workspace init failed with exit %s\n' "$code"
    if [ -s /run/writ-agent-vm/bootstrap.stderr ]; then
      printf '%s\n' 'stderr:'
      cat /run/writ-agent-vm/bootstrap.stderr
    fi
  } @WRIT_BOOTSTRAP_FAIL_SINK@
  set -e
  # Stay alive so the host can read the failure before the lifecycle
  # cleanup path tears the VM down. Exiting here races the daemon's poller.
  while :; do sleep 3600; done
fi

rm -f /run/writ-agent-vm/bootstrap.stdout /run/writ-agent-vm/bootstrap.stderr
if ! cd "$destination"; then
  set +e
  printf 'workspace destination disappeared before agent exec: %s\n' "$destination" \
    @WRIT_BOOTSTRAP_FAIL_SINK@
  set -e
  while :; do sleep 3600; done
fi
@WRIT_BOOTSTRAP_OK@
# Run the agent as a child rather than exec-ing it, so the container outlives
# the agent. Otherwise an agent that finishes (or crashes) within the
# host's read can race the success signal: the next look
# would see a dying container instead of the ok file. The daemon owns
# teardown via the stop API.
set +e
"$@" > /run/writ-agent-vm/agent.stdout 2> /run/writ-agent-vm/agent.stderr
agent_code=$?
set -e
printf '%s\n' "$agent_code" > /run/writ-agent-vm/agent.exit
while :; do sleep 3600; done
"#;

/// The shared nix prologue — env guards, positional parse, cache-host
/// derivation, the netrc credential write, and the nix.conf block — up to (but
/// not including) the egress gate. Factored out so a test can exercise the
/// nix.conf generation on its own: the full scripts cannot run on the build
/// host (the gate needs a container, `timeout`, and a no-egress network).
fn nix_conf_prologue(positional: &str, mkdir_line: &str, features_line: &str) -> String {
    let mut script = String::with_capacity(2048);
    script.push_str(GUEST_NIX_PROLOGUE_HEAD);
    script.push_str(positional);
    script.push_str(GUEST_NIX_PROLOGUE_MIDDLE);
    script.push_str(mkdir_line);
    script.push('\n');
    script.push_str(GUEST_NIX_PROLOGUE_NETRC);
    script.push_str(features_line);
    script.push('\n');
    script.push_str(GUEST_NIX_PROLOGUE_NIXCONF_REST);
    script.push_str(GUEST_CLAUDE_SETTINGS);
    script
}

/// A host-runnable script that exercises exactly the shared nix.conf prologue
/// (no `/run` mkdir, no gate, no `broker-ready` wait), then execs the command.
/// The two nix.conf-generation tests use this; the real scripts cannot run on
/// the build host because the gate requires the guest container environment.
#[cfg(test)]
pub(crate) fn nix_conf_prologue_script_for_test() -> String {
    let mut script = nix_conf_prologue(
        "",
        r#"mkdir -p "$netrc_dir" "$NIX_CONF_DIR""#,
        r#"  printf 'experimental-features = nix-command\n'"#,
    );
    script.push_str("\nexec \"$@\"\n");
    script
}

/// How the guest tells the daemon whether setup succeeded.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub(super) enum BootstrapSignals {
    /// Write files that the daemon checks with `container exec`.
    SentinelFiles,
    /// Write a bounded record to the guest log. The host must never start a
    /// process in a locked guest once repository code is running.
    LogRecords,
}

impl BootstrapSignals {
    /// Choose the reporting method allowed by this session’s profile.
    pub(super) fn for_mode(mode: Ipv6IsolationMode) -> Self {
        match mode {
            Ipv6IsolationMode::DualStackRequired | Ipv6IsolationMode::Ipv4OnlyNoGuestIpv6 => {
                Self::SentinelFiles
            }
            Ipv6IsolationMode::Ipv4OnlyLockedV1 => Self::LogRecords,
        }
    }

    /// Wait for the broker before testing connectivity. Locked guests can
    /// skip this wait because the daemon only releases them once the broker
    /// is ready.
    pub(super) fn broker_ready_wait(self) -> &'static str {
        match self {
            Self::SentinelFiles => GUEST_BROKER_READY_WAIT,
            Self::LogRecords => "",
        }
    }

    /// Shell run before anything else, defining whatever the outcome
    /// statements need. Empty for the sentinel files, which need nothing.
    pub(super) fn prelude(self) -> &'static str {
        match self {
            Self::SentinelFiles => "",
            // The reason arrives on stdin and leaves as one bounded, single-line,
            // control-free record — the same bound the failure file has today.
            //
            // `LC_ALL=C tr -c` maps every byte that is not ASCII alphanumeric,
            // punctuation or space to a space. That collapses newlines (so the
            // record stays one line), removes control bytes (so the host's
            // `BoundedMessage` accepts it), and leaves only single-byte
            // characters — which is what makes the `cut -c` bound a *byte*
            // bound, and so keeps a multibyte character from being split into
            // something that grows when the host decodes it.
            Self::LogRecords => {
                r#"
_writ_bootstrap_failed() {
  _reason=$(LC_ALL=C tr -c '[:alnum:][:punct:] ' ' ' | LC_ALL=C tr -s ' ' | tail -c 380)
  printf 'writ-agent-vm-bootstrap failed %s
' "$_reason"
}
"#
            }
        }
    }

    /// The statement that reports a successful bootstrap.
    pub(super) fn ok(self) -> &'static str {
        match self {
            Self::SentinelFiles => "touch /run/writ-agent-vm/bootstrap-ok",
            Self::LogRecords => "printf '%s\n' 'writ-agent-vm-bootstrap ok'",
        }
    }

    /// The suffix that sends a failure reason where the host will read it: a
    /// redirect for the file, a pipe for the record.
    pub(super) fn fail_sink(self) -> &'static str {
        match self {
            Self::SentinelFiles => "> /run/writ-agent-vm/bootstrap-failed",
            Self::LogRecords => "| _writ_bootstrap_failed",
        }
    }

    /// Fill the outcome statements into one script fragment.
    fn fill(self, fragment: &str) -> String {
        fragment
            .replace("@WRIT_BOOTSTRAP_OK@", self.ok())
            .replace("@WRIT_BOOTSTRAP_FAIL_SINK@", self.fail_sink())
    }
}

fn build_guest_nix_setup_script(
    positional: &str,
    mkdir_line: &str,
    features_line: &str,
    tail: &str,
    signals: BootstrapSignals,
) -> String {
    let mut script = nix_conf_prologue(positional, mkdir_line, features_line);
    script.push_str(signals.prelude());
    script.push_str(signals.broker_ready_wait());
    // Every script gates on egress isolation in the same trusted window with
    // identical failure handling, so the gate and its failure routing are
    // shared here; each tail picks up after a passed gate. Only where the
    // outcome is *reported* differs, which is what `signals` fills in.
    script.push_str(&signals.fill(GUEST_EGRESS_GATE));
    script.push_str(&signals.fill(tail));
    script
}

/// The setup script for a guest without a workspace, using files to report
/// success or failure. It configures the Nix cache without flakes, checks
/// network isolation and runs the requested command.
#[cfg(test)]
pub(super) fn nix_setup_script() -> String {
    nix_setup_script_with_signals(BootstrapSignals::SentinelFiles)
}

pub(super) fn nix_setup_script_with_signals(signals: BootstrapSignals) -> String {
    build_guest_nix_setup_script(
        "",
        r#"mkdir -p "$netrc_dir" "$NIX_CONF_DIR" /run/writ-agent-vm"#,
        r#"  printf 'experimental-features = nix-command\n'"#,
        GUEST_NIX_SETUP_TAIL,
        signals,
    )
}

/// The setup script for a workspace, using files to report success or
/// failure. It enables flakes, checks network isolation and prepares the
/// workspace before starting the agent.
#[cfg(test)]
pub(super) fn workspace_bootstrap_script() -> String {
    workspace_bootstrap_script_with_signals(BootstrapSignals::SentinelFiles)
}

pub(super) fn workspace_bootstrap_script_with_signals(signals: BootstrapSignals) -> String {
    build_guest_nix_setup_script(
        GUEST_WORKSPACE_POSITIONAL,
        r#"mkdir -p "$netrc_dir" "$NIX_CONF_DIR" /run/writ-agent-vm"#,
        r#"  printf 'experimental-features = nix-command flakes\n'"#,
        GUEST_WORKSPACE_BOOTSTRAP_TAIL,
        signals,
    )
}

/// Wrap the command in the session’s setup script. Select the reporting
/// method from `mode` so the guest and daemon agree where to look for the
/// result.
pub(super) fn wrap_guest_command(
    mode: Ipv6IsolationMode,
    workspace: Option<&AgentVmWorkspaceBootstrap>,
    guest_command: Vec<String>,
) -> Result<Vec<String>, AgentVmDaemonError> {
    let signals = BootstrapSignals::for_mode(mode);
    match workspace {
        Some(workspace) => {
            wrap_guest_command_with_workspace_bootstrap(signals, workspace, guest_command)
        }
        None => Ok(wrap_guest_command_with_nix_setup(signals, guest_command)),
    }
}

fn wrap_guest_command_with_nix_setup(
    signals: BootstrapSignals,
    guest_command: Vec<String>,
) -> Vec<String> {
    shell_wrapped_command(
        &nix_setup_script_with_signals(signals),
        "writ-agent-vm-nix-setup",
        std::iter::empty::<String>(),
        guest_command,
    )
}

pub(super) fn wrap_guest_command_with_workspace_bootstrap(
    signals: BootstrapSignals,
    workspace: &AgentVmWorkspaceBootstrap,
    guest_command: Vec<String>,
) -> Result<Vec<String>, AgentVmDaemonError> {
    let destination = workspace_destination(workspace)?;
    let destination_arg = destination
        .to_str()
        .map(str::to_owned)
        .ok_or_else(|| AgentVmDaemonError::NonUtf8WorkspaceDestination(destination.clone()))?;
    Ok(shell_wrapped_command(
        &workspace_bootstrap_script_with_signals(signals),
        "writ-agent-vm-workspace-bootstrap",
        [
            workspace.repo.to_string(),
            destination_arg,
            workspace_warm_arg(workspace.warm).to_string(),
        ],
        guest_command,
    ))
}

fn shell_wrapped_command(
    script: &str,
    argv0: &str,
    prefix_args: impl IntoIterator<Item = String>,
    guest_command: Vec<String>,
) -> Vec<String> {
    let mut wrapped = vec![
        "sh".to_string(),
        "-c".to_string(),
        script.to_string(),
        argv0.into(),
    ];
    wrapped.extend(prefix_args);
    wrapped.extend(guest_command);
    wrapped
}

/// Run the agent, then tell the host not to wait for a result unless it already has one.
/// The host waits for a result before it stops the VM.
///
/// Do that after every run. `writ-vm agent run` might fail to start the agent, `nix
/// develop` might fail or exit without running `writ-vm`, or something might kill it.
const AGENT_RUN_SCRIPT: &str = r#"run_id="$1"
shift
"$@"
code=$?
writ-vm agent abandon --run-id "$run_id" --log /run/writ-agent-vm/agent.stderr \
  "the command that runs the agent exited with status $code"
exit "$code"
"#;

pub(super) fn build_agent_run_guest_command(
    agent_kind: AgentKind,
    run_id: AgentRunId,
    warm: WorkspaceWarmMode,
) -> Vec<String> {
    let mut command: Vec<String> = ["sh", "-c", AGENT_RUN_SCRIPT, "writ-agent-run"]
        .map(Into::into)
        .into();
    command.push(run_id.to_string());
    if warm == WorkspaceWarmMode::DevShell {
        command.push("nix".to_string());
        command.extend(nix_develop_command_args(DEFAULT_DEVSHELL_ATTR));
    }
    command.extend([
        "writ-vm".to_string(),
        "agent".to_string(),
        "run".to_string(),
        "--run-id".to_string(),
        run_id.to_string(),
        "--agent".to_string(),
        agent_kind.as_str().to_string(),
    ]);
    command
}

fn workspace_destination(
    workspace: &AgentVmWorkspaceBootstrap,
) -> Result<PathBuf, AgentVmDaemonError> {
    let destination = workspace
        .destination
        .clone()
        .unwrap_or_else(|| default_workspace_destination(&workspace.repo));
    if !destination.is_absolute() {
        return Err(AgentVmDaemonError::RelativeWorkspaceDestination(
            destination,
        ));
    }
    Ok(destination)
}

pub(super) fn workspace_bootstrap_audit_record(
    session_id: SessionId,
    workspace: &AgentVmWorkspaceBootstrap,
) -> Result<AgentVmWorkspaceBootstrapAuditRecord, AgentVmDaemonError> {
    let destination = workspace_destination(workspace)?;
    let destination = destination
        .to_str()
        .map(str::to_owned)
        .ok_or_else(|| AgentVmDaemonError::NonUtf8WorkspaceDestination(destination.clone()))?;
    Ok(AgentVmWorkspaceBootstrapAuditRecord {
        session_id,
        requested_at: UnixMillis::now(),
        repo: workspace.repo.to_string(),
        destination,
        branch: DEFAULT_WORKSPACE_BRANCH.to_string(),
        warm: workspace_warm_arg(workspace.warm).to_string(),
    })
}

fn workspace_warm_arg(mode: WorkspaceWarmMode) -> &'static str {
    match mode {
        WorkspaceWarmMode::None => "none",
        WorkspaceWarmMode::Sources => "sources",
        WorkspaceWarmMode::DevShell => "devshell",
    }
}

/// Property-based specification for the guest-command wrappers.
///
/// The example tests in the sibling `guest_command_tests` module pin
/// specific scripts and argv shapes; this module asserts the framing
/// contract holds for *arbitrary* guest commands: the `sh -c <script>
/// <argv0>` prefix is exact, the caller's command is preserved verbatim
/// as the trailing argv, and no internal `writ-vm-*` sentinel path leaks
/// into the wrapped command.
#[cfg(test)]
mod spec {
    use super::*;
    use proptest::prelude::*;

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(32))]

        #[test]
        fn nix_setup_wrapper_preserves_guest_command_argv(
            guest_command in prop::collection::vec(any::<String>(), 1..16),
        ) {
            let wrapped = wrap_guest_command_with_nix_setup(BootstrapSignals::SentinelFiles, guest_command.clone());
            prop_assert_eq!(&wrapped[..4], &[
                "sh".to_string(),
                "-c".to_string(),
                nix_setup_script(),
                "writ-agent-vm-nix-setup".to_string(),
            ]);
            prop_assert_eq!(&wrapped[4..], guest_command.as_slice());
            // The wrapper-owned framing must not carry a broker-token
            // sentinel; the caller's command is arbitrary and preserved
            // verbatim above, so it is excluded from this check.
            prop_assert!(!wrapped[..4].join("\n").contains("writ-vm-"));
        }

        #[test]
        fn workspace_bootstrap_wrapper_preserves_guest_command_argv(
            guest_command in prop::collection::vec(any::<String>(), 1..16),
            warm in prop::sample::select(WorkspaceWarmMode::ALL.to_vec()),
        ) {
            let workspace = AgentVmWorkspaceBootstrap {
                repo: "owner/repo".parse().unwrap(),
                destination: Some(PathBuf::from("/workspace/repo")),
                warm,
            };
            let wrapped = wrap_guest_command_with_workspace_bootstrap(BootstrapSignals::SentinelFiles, &workspace, guest_command.clone()).unwrap();
            prop_assert_eq!(&wrapped[..4], &[
                "sh".to_string(),
                "-c".to_string(),
                workspace_bootstrap_script(),
                "writ-agent-vm-workspace-bootstrap".to_string(),
            ]);
            prop_assert_eq!(&wrapped[4..7], &[
                "owner/repo".to_string(),
                "/workspace/repo".to_string(),
                workspace_warm_arg(warm).to_string(),
            ]);
            prop_assert_eq!(&wrapped[7..], guest_command.as_slice());
            // See the nix-setup property: the sentinel check covers only
            // the wrapper-owned framing (script, argv0, and the repo /
            // destination / warm arguments), not the arbitrary caller
            // command preserved verbatim above.
            prop_assert!(!wrapped[..7].join("\n").contains("writ-vm-"));
        }
    }
}
