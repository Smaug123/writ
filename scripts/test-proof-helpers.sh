#!/usr/bin/env bash
set -Eeuo pipefail

# Unit tests for the pure helpers the proof harnesses share.
#
# The harnesses themselves need real hardware: a macOS host, Apple container,
# sudo, PF. The *classification* of their evidence is pure string logic, so it
# is tested here instead, on any machine, in milliseconds. That matters because
# a misclassification is silent: it does not fail a proof, it explains one
# wrongly, and a wrong explanation sends a human off to debug the wrong
# subsystem.
#
# Usage: scripts/test-proof-helpers.sh [evidence-lib] [preflight-lib]

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
EVIDENCE_LIB="${1:-${ROOT_DIR}/scripts/lib/broker-reach-evidence.sh}"
PREFLIGHT_LIB="${2:-${ROOT_DIR}/scripts/lib/host-listener-preflight.sh}"

# shellcheck source-path=SCRIPTDIR
# shellcheck source=lib/broker-reach-evidence.sh
source "$EVIDENCE_LIB"
# shellcheck source-path=SCRIPTDIR
# shellcheck source=lib/host-listener-preflight.sh
source "$PREFLIGHT_LIB"
# shellcheck source-path=SCRIPTDIR
# shellcheck source=lib/pf-helper-install.sh
source "${ROOT_DIR}/scripts/lib/pf-helper-install.sh"

FAILURES=0
CHECKS=0

check() {
  local label="$1" expected="$2" actual="$3"
  CHECKS=$((CHECKS + 1))
  if [[ "$actual" == "$expected" ]]; then
    printf '  ok    %s\n' "$label"
  else
    printf '  FAIL  %s\n         expected %q, got %q\n' "$label" "$expected" "$actual"
    FAILURES=$((FAILURES + 1))
  fi
}

check_phase() {
  local pair="$1" expected="$2"
  check "state pair ${pair:-<none>} is ${expected}" \
    "$expected" "$(writ_tcp_state_pair_phase "$pair")"
}

# check_verdict <label> <expected> [key=value ...]
# Defaults describe the waivable signature; each case overrides what it is about.
check_verdict() {
  local label="$1" expected="$2"
  shift 2
  local pass_packets=10 pass_states=1 deny_packets=0
  local loopback_logged=1 guest_logged=0
  local state_pair='ESTABLISHED:FIN_WAIT_2' listener_detached=0
  local kv
  for kv in "$@"; do
    case "$kv" in
      pass_packets=*|pass_states=*|deny_packets=*|loopback_logged=*|guest_logged=*|state_pair=*|listener_detached=*)
        eval "${kv%%=*}=\${kv#*=}"
        ;;
      *) printf 'bad override %q\n' "$kv" >&2; exit 2 ;;
    esac
  done
  check "$label" "$expected" \
    "$(writ_classify_broker_reach_evidence "$pass_packets" "$pass_states" \
      "$deny_packets" "$loopback_logged" "$guest_logged" "$state_pair" \
      "$listener_detached")"
}

printf 'writ_tcp_state_pair_phase\n'
check_phase 'ESTABLISHED:ESTABLISHED' post-handshake
check_phase 'ESTABLISHED:FIN_WAIT_2' post-handshake
check_phase 'FIN_WAIT_2:TIME_WAIT' post-handshake
check_phase 'TIME_WAIT:TIME_WAIT' indeterminate
check_phase 'SYN_SENT:CLOSED' pre-handshake
check_phase 'SYN_SENT:ESTABLISHED' pre-handshake
check_phase 'NO_TRAFFIC:NO_TRAFFIC' pre-handshake
check_phase '' indeterminate
check_phase 'garbage' indeterminate

printf 'writ_classify_broker_reach_evidence\n'

# The signature originally captured on this host: the state still showed a
# post-handshake phase when the failure was graded.
check_verdict 'post-handshake state, no process witness: blocked listener' \
  listener-never-saw-request

# The 2026-09-19 run: same cause, but both ends had closed by grading time, so
# the PF state alone was inconclusive and the listener's own ENOTCONN is the
# witness that accept() had happened.
check_verdict 'TIME_WAIT pair with an ENOTCONN witness: blocked listener' \
  listener-never-saw-request state_pair='TIME_WAIT:TIME_WAIT' listener_detached=1

# Without that witness a bare TIME_WAIT pair stays inconclusive: a reset can
# leave a reset-adjacent state, so it is not evidence the handshake completed.
check_verdict 'TIME_WAIT pair with no witness: inconclusive' \
  inconclusive state_pair='TIME_WAIT:TIME_WAIT'

# A half-open connection is never waived, whatever else is true: an ENOTCONN
# from some earlier request must not launder a SYN that was never answered.
check_verdict 'half-open state, even with a witness: inconclusive' \
  inconclusive state_pair='SYN_SENT:ESTABLISHED' listener_detached=1
check_verdict 'SYN to a dead port: inconclusive' \
  inconclusive state_pair='SYN_SENT:CLOSED'

# PF's own deny counter firing outranks everything: the anchor is implicated,
# which is the opposite conclusion, so it must never be reported as a filter
# above PF.
check_verdict 'deny counter fired: PF dropped it' \
  pf-dropped deny_packets=3
check_verdict 'deny counter fired even with the blocked-listener shape' \
  pf-dropped deny_packets=1 state_pair='TIME_WAIT:TIME_WAIT' listener_detached=1

# The remaining shapes are different failures, not a blocked listener.
check_verdict 'guest request was served: inconclusive' \
  inconclusive guest_logged=1
check_verdict 'loopback control never logged: inconclusive' \
  inconclusive loopback_logged=0
check_verdict 'PF pass rule counted nothing: inconclusive' \
  inconclusive pass_packets=0
check_verdict 'PF pass rule made no state: inconclusive' \
  inconclusive pass_states=0

# No PF state survived to grading time, but the process reported a detached
# socket while serving the guest: that witness stands on its own.
check_verdict 'no PF state but an ENOTCONN witness: blocked listener' \
  listener-never-saw-request state_pair='' listener_detached=1
check_verdict 'no PF state and no witness: inconclusive' \
  inconclusive state_pair=''

printf 'writ_require_reachable_host_listener\n'

# The probe itself needs a network stack and a spare port, so these stub it and
# test the wrapper's contract instead: which reporter gets called for each
# outcome, and — the part a waiver depends on — whether the run continues when
# the caller's fatal reporter chooses to return rather than exit.
STUB_RC=0
writ_probe_host_listener_offloopback() {
  printf 'stub finding line one\n'
  printf 'stub finding line two\n'
  return "$STUB_RC"
}

REPORTED=""
FATAL_CALLS=0
stub_log() { REPORTED="${REPORTED}log:$1
"; }
stub_die_returns() { FATAL_CALLS=$((FATAL_CALLS + 1)); REPORTED="${REPORTED}fatal:$1
"; }
stub_die_exits() { printf 'fatal:%s\n' "$1"; exit 1; }

# Bash 3.2 — stock on macOS, and what this script's shebang resolves to on a
# machine without a newer bash on PATH — misparses an unparenthesised `case`
# pattern inside a command substitution. So substring assertions live in a
# function rather than inline in `$(...)`, and this file stays runnable by the
# oldest bash on any machine that runs the harnesses.
reported_has() {  # <needle>... -> "yes" if $REPORTED contains all of them, in order
  local rest="$REPORTED" needle
  for needle in "$@"; do
    case "$rest" in
      *"$needle"*) rest="${rest#*"$needle"}" ;;
      *) printf '%s\n' "$REPORTED"; return 0 ;;
    esac
  done
  printf 'yes\n'
}

run_wrapper() {  # <probe-rc> <fatal-fn> -> prints the wrapper's own return code
  STUB_RC="$1"
  REPORTED=""
  FATAL_CALLS=0
  local rc=0
  writ_require_reachable_host_listener stub_log "$2" || rc=$?
  printf '%s\n' "$rc"
}

check 'reachable: wrapper returns 0' 0 "$(run_wrapper 0 stub_die_returns)"
run_wrapper 0 stub_die_returns >/dev/null
check 'reachable: nothing fatal is reported' 0 "$FATAL_CALLS"
check 'reachable: the finding is logged as a pass' \
  yes "$(reported_has 'log:pass: stub finding line one')"

check 'untestable: wrapper returns 0' 0 "$(run_wrapper 2 stub_die_returns)"
run_wrapper 2 stub_die_returns >/dev/null
check 'untestable: nothing fatal is reported' 0 "$FATAL_CALLS"
check 'inconclusive: warned about, and every finding line reported' \
  yes "$(reported_has 'log:warning: the host-listener preflight was inconclusive' \
    'log:  stub finding line one' 'log:  stub finding line two')"

# A fatal reporter that exits stops the run: the default, so a blocked listener
# costs a second instead of a VM boot.
( run_wrapper 1 stub_die_exits >/dev/null ) >/dev/null 2>&1 && wrapper_rc=0 || wrapper_rc=$?
check 'unreachable with an exiting reporter: the run stops' 1 "$wrapper_rc"

# A fatal reporter that RETURNS lets the run continue. This is the contract the
# lifecycle proof's waiver rides on: WRIT_PROVE_TOLERATE_BLOCKED_HOST_LISTENER=1
# must reach the later legs, which a fatal preflight would make unreachable.
check 'unreachable with a returning reporter: the run continues' \
  0 "$(run_wrapper 1 stub_die_returns)"
run_wrapper 1 stub_die_returns >/dev/null
check 'unreachable: the fatal reporter is called exactly once' 1 "$FATAL_CALLS"
check 'unreachable: every finding line is reported, in order' \
  yes "$(reported_has 'log:  stub finding line one' 'log:  stub finding line two')"

printf 'writ_listener_detached_for_peer\n'

# python's http.server frames each failed request as a block: a separator line of
# dashes, "Exception occurred during processing of request from ('<ip>', <port>)",
# the traceback, then another separator. The witness only counts if the peer and
# the not-connected error are in the SAME block: the listener binds 0.0.0.0, so a
# traceback from some other peer says nothing about the guest's request, and
# accepting it would waive a real guest failure.
GUEST=192.168.252.2
OTHER=10.0.0.9

fixture_block() {  # <peer-ip> <final-error-line>
  printf -- '----------------------------------------\n'
  printf "Exception occurred during processing of request from ('%s', 51234)\\n" "$1"
  printf 'Traceback (most recent call last):\n'
  printf '  File "/nix/store/x/http/server.py", line 468, in handle_one_request\n'
  printf '    self.raw_requestline = self.rfile.readline(65537)\n'
  printf -- '%s\n' "$2"
  printf -- '----------------------------------------\n'
}

detached_for() {  # <log-text> <peer> -> the function's verdict
  printf '%s' "$1" | writ_listener_detached_for_peer "$2"
}

ENOTCONN='OSError: [Errno 57] Socket is not connected'
RESET='ConnectionResetError: [Errno 54] Connection reset by peer'

check 'guest block reports ENOTCONN: witness accepted' \
  1 "$(detached_for "$(fixture_block "$GUEST" "$ENOTCONN")" "$GUEST")"

# The case Codex reproduced: someone else's ENOTCONN plus a different failure for
# the guest must NOT count. The greps this replaced said 1 here.
check 'another peer ENOTCONN + guest reset: witness refused' \
  0 "$(detached_for "$(fixture_block "$OTHER" "$ENOTCONN")$(fixture_block "$GUEST" "$RESET")" "$GUEST")"

check 'another peer ENOTCONN only: witness refused' \
  0 "$(detached_for "$(fixture_block "$OTHER" "$ENOTCONN")" "$GUEST")"

check 'guest ENOTCONN after an unrelated clean block: witness accepted' \
  1 "$(detached_for "$(fixture_block "$OTHER" "$RESET")$(fixture_block "$GUEST" "$ENOTCONN")" "$GUEST")"

check 'guest reset only: witness refused' \
  0 "$(detached_for "$(fixture_block "$GUEST" "$RESET")" "$GUEST")"

check 'access-log lines only: witness refused' \
  0 "$(detached_for "$(printf '%s - - [19/Sep/2026 08:55:04] "GET / HTTP/1.1" 200 -\n' "$GUEST")" "$GUEST")"

check 'empty log: witness refused' 0 "$(detached_for '' "$GUEST")"

# A peer whose address is a prefix of another must not match it.
check 'peer 192.168.252.2 does not match 192.168.252.22' \
  0 "$(detached_for "$(fixture_block 192.168.252.22 "$ENOTCONN")" "$GUEST")"

printf 'writ_classify_offloopback_failure\n'

# A failed off-loopback probe is only *attributable* when the firewall says the
# listener binary is blocked. If it says permitted, the probe has found something
# it cannot name — PF on that interface, a VPN, another socket filter — and that
# says nothing about the host-only path the proof actually uses, so it must not be
# fatal.
check 'firewall reports blocked: attributed to the listener' \
  blocked-listener \
  "$(writ_classify_offloopback_failure 'Incoming connection to /nix/store/x/python3.14 is blocked.')"
check 'firewall reports permitted: unattributed' \
  unattributed \
  "$(writ_classify_offloopback_failure 'Incoming connection to /nix/store/x/python3.14 is permitted.')"
check 'no firewall tool: unattributed' \
  unattributed \
  "$(writ_classify_offloopback_failure 'no firewall tool at /usr/libexec/ApplicationFirewall/socketfilterfw (not macOS?)')"
check 'empty verdict: unattributed' unattributed "$(writ_classify_offloopback_failure '')"

printf 'accept-logging-http-server.py\n'

# The proof grades a listener's silence on its log. Plain `http.server` writes
# nothing for a connection that is accepted and closed without a request, so a
# forbidden port reached that way would read as silent. The proof's listener
# logs every accept before it reads a byte; this runs it on loopback and checks
# that a silent connection leaves exactly one `accept` line, and that a served
# request still leaves the access line the grader parses.
LISTENER="${ROOT_DIR}/scripts/lib/accept-logging-http-server.py"
listener_dir="$(mktemp -d "${TMPDIR:-/tmp}/writ-accept-listener.XXXXXX")"
printf 'listener-ok\n' >"${listener_dir}/probe.txt"
listener_port="$(python3 -c 'import socket
s = socket.socket()
s.bind(("127.0.0.1", 0))
print(s.getsockname()[1])
s.close()')"
python3 "$LISTENER" "$listener_port" "$listener_dir" >"${listener_dir}/log" 2>&1 &
listener_pid=$!
# shellcheck disable=SC2064  # the values are wanted as they are now
trap "kill ${listener_pid} 2>/dev/null; rm -rf -- '${listener_dir}'" EXIT

accept_lines() {
  grep -c "^accept 127\.0\.0\.1 [0-9]*$" "${listener_dir}/log" || true
}

served=""
for _ in {1..50}; do
  served="$(curl --silent --fail --noproxy '*' --max-time 1 \
    "http://127.0.0.1:${listener_port}/probe.txt" 2>/dev/null || true)"
  [[ "$served" == listener-ok ]] && break
  sleep 0.1
done
check "the listener serves its directory" listener-ok "$served"
check "a served request leaves an access line" 1 \
  "$(grep -c '^127\.0\.0\.1 - - \[.*\] "GET /probe.txt HTTP/1.1" 200 -$' "${listener_dir}/log" || true)"

before="$(accept_lines)"
python3 -c "import socket; socket.create_connection(('127.0.0.1', ${listener_port})).close()"
after="$before"
for _ in {1..20}; do
  after="$(accept_lines)"
  (( after > before )) && break
  sleep 0.1
done
check "a connection closed without a request is still logged, once" \
  "$(( before + 1 ))" "$after"

echo "install-pf-helper.sh: which sudoers lines can be replaced"
helper=/usr/local/libexec/writ-agent-vm-pf-helper
# These lines are safe to replace, so nothing should be printed.
while IFS= read -r line; do
  check "replaceable: ${line:-<blank>}" "" "$(unrecognised_sudoers_lines <<<"$line")"
done <<EOF

   
# A comment
#
pat ALL=(root) NOPASSWD: $helper
pat ALL=(ALL) NOPASSWD: /Users/pat/writ/target/debug/writ-agent-vm-pf-helper
pat ALL = (ALL : ALL) NOPASSWD:$helper
pat	ALL=NOPASSWD: $helper
EOF
# These mean something else to sudo, so the script must stop and show them.
while IFS= read -r line; do
  check "kept: $line" "$line" "$(unrecognised_sudoers_lines <<<"$line")"
done <<EOF
pat ALL=(root) NOPASSWD: /bin/ls, $helper
pat ALL=(root) NOPASSWD: /bin/ls, NOPASSWD: $helper
pat ALL=(root) NOPASSWD: $helper, /bin/ls
pat ALL=(root) NOPASSWD: $helper status
pat ALL=(root) NOPASSWD: /bin/ls : ALL=(root) NOPASSWD: $helper
pat, sam ALL=(root) NOPASSWD: $helper
Defaults !authenticate
#include /etc/sudoers.local
  #includedir /etc/sudoers.d
@include /etc/sudoers.local
#501 ALL=(root) NOPASSWD: $helper
#501 ALL=(ALL) ALL
# A comment that continues \\
EOF

echo "install-pf-helper.sh: ACLs in the output of ls -lde"
check "no ACL" "" "$(acl_entries <<<"drwxr-xr-x  7 root  wheel  224 Dec 25 13:58 /usr/local")"
check "extended attributes but no ACL" "" "$(acl_entries <<<"drwxr-xr-x@ 11 root  wheel  352 Dec 18 23:37 /usr")"
check "an ACL" " 0: user:pat allow add_file,add_subdirectory" \
  "$(printf '%s\n' "drwxr-xr-x+ 7 root  wheel  224 Dec 25 13:58 /usr/local" \
    " 0: user:pat allow add_file,add_subdirectory" | acl_entries)"

echo "install-pf-helper.sh: the protocol version"
check "is read from the source" "yes" \
  "$(expected_protocol <"${ROOT_DIR}/src/agent_vm_pf_helper_protocol.rs" |
    grep -qxE '\{"protocol":"writ-agent-vm-pf-helper","version":[0-9]+\}' && echo yes || echo no)"
check "is empty if it cannot be found" "" "$(expected_protocol <<<"something else")"

# These need the Mac versions of stat and ls.
if [[ "$(uname -s)" == Darwin ]]; then
  echo "install-pf-helper.sh: directories"
  scratch="$(mktemp -d)"
  ln -s /usr "$scratch/link"
  check "/usr is safe" "" "$(why_directory_is_unsafe /usr)"
  check "a symlink to it is not" "$scratch/link is a symlink" \
    "$(why_directory_is_unsafe "$scratch/link")"
  check "another user's directory is not" "$scratch is owned by uid $(id -u), not root" \
    "$(why_directory_is_unsafe "$scratch")"
  check "/tmp's target is not" "/private/tmp is writable by group or others (mode 777)" \
    "$(why_directory_is_unsafe /private/tmp)"
  check "a missing directory is not" "$scratch/missing cannot be checked" \
    "$(why_directory_is_unsafe "$scratch/missing" 2>/dev/null)"
  rm "$scratch/link"
  rmdir "$scratch"
fi

printf '\n%d check(s), %d failure(s)\n' "$CHECKS" "$FAILURES"
(( FAILURES == 0 )) || exit 1
