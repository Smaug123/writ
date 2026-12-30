#!/usr/bin/env bash
set -Eeuo pipefail

# shellcheck source-path=SCRIPTDIR
# shellcheck source=lib/pf-helper-install.sh
source "$(dirname "${BASH_SOURCE[0]}")/lib/pf-helper-install.sh"
REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

usage() {
  cat <<'EOF'
Usage: scripts/install-pf-helper.sh [--print] [SRC_DIR]

Install the PF helper in a directory that only root can change, and let you run it
through sudo without a password. The script asks for your password to do this.

writd uses the helper to set up firewall rules whenever it starts a VM. The helper
runs as root, and writd can't type a password, so sudo has to allow it without one.
That's only safe if nobody else can replace the file. If sudo allowed a helper in
target/, any program running as you could overwrite it and become root.

The script installs two files:

  /usr/local/libexec/writ-agent-vm-pf-helper   the helper
  /etc/sudoers.d/writ-pf-helper                the sudo rule

If the second file exists, it is replaced, which removes any older rules in it. If it
contains anything other than rules for this helper, the script stops without installing
anything. If you have a rule for the helper in another file, such as /etc/sudoers,
remove it yourself.

SRC_DIR is the directory to copy the helper from (default: target/release). Build it
first with `cargo build --release`. Run this script again whenever you upgrade writ,
because writd and the helper have to be the same version.

  --print   show the sudo rule without installing anything

Afterwards, set agent_vm.lifecycle.pf_helper in writ's config.json to
/usr/local/libexec/writ-agent-vm-pf-helper and restart writd.
EOF
}

HELPER_NAME=writ-agent-vm-pf-helper
# Don't make these configurable. The script is only safe for directories owned by root.
DEST_DIR=/usr/local/libexec
DEST="${DEST_DIR}/${HELPER_NAME}"
RULE_FILE=/etc/sudoers.d/writ-pf-helper

print_only=0
case "${1:-}" in
  -h|--help) usage; exit 0 ;;
  --print) print_only=1; shift ;;
esac
SRC="${1:-target/release}/${HELPER_NAME}"

die() { echo "error: $*" >&2; exit 1; }

[[ "$(uname -s)" == Darwin ]] || die "this script is macOS-only (the helper drives pfctl)"
[[ "$(id -u)" -ne 0 ]] || die "run this as the user who runs writd; it calls sudo itself"

user="$(id -un)"
# Some characters have a special meaning in sudoers files, and so do names in capital
# letters, such as ALL. Only accept simple lowercase names.
[[ "$user" =~ ^[a-z_][a-z0-9_.-]*$ ]] || die "cannot write a sudoers rule for user name '$user'"

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
printf '%s ALL=(root) NOPASSWD: %s\n' "$user" "$DEST" >"$tmp/rule"
/usr/sbin/visudo -cqf "$tmp/rule" || die "generated sudoers rule does not parse: $(cat "$tmp/rule")"

if [[ "$print_only" -eq 1 ]]; then
  echo "${RULE_FILE}:"
  cat "$tmp/rule"
  exit 0
fi

[[ -f "$SRC" && ! -L "$SRC" ]] || die "$SRC not found; build with 'cargo build --release'"

# writd refuses to work with a helper that has a different protocol version. An old build
# may have been left in SRC_DIR.
expected="$(expected_protocol <"$REPO_DIR/src/agent_vm_pf_helper_protocol.rs")"
[[ -n "$expected" ]] || die "cannot find the protocol version in $REPO_DIR"
# Work with a copy, so that we install the same file that we check here even if somebody
# rebuilds the helper while sudo is waiting for a password.
/usr/bin/install -m 0755 "$SRC" "$tmp/$HELPER_NAME"
actual="$("$tmp/$HELPER_NAME" protocol-version)" || die "$SRC does not run"
[[ "$actual" == "$expected" ]] ||
  die "$SRC is from a different version of writ; rebuild it (it says $actual, expected $expected)"

echo "Installing as root (you may be asked for your password):"
echo "  $SRC"
echo "  sha256 $(/usr/bin/shasum -a 256 "$tmp/$HELPER_NAME" | cut -d' ' -f1)"

# Only root may be able to change any of the parent directories. Otherwise somebody
# could rename one of them and put their own helper in its place. Check each one before
# creating the next.
for dir in / /usr /usr/local "$DEST_DIR"; do
  [[ -e "$dir" || -L "$dir" ]] || sudo /bin/mkdir -m 0755 "$dir"
  problem="$(why_directory_is_unsafe "$dir")" || die "cannot check $dir"
  [[ -z "$problem" ]] || die "the helper would not be safe in $DEST_DIR: $problem"
done

# `install` would put the helper inside this directory instead of replacing it.
[[ ! -d "$DEST" ]] || die "$DEST is a directory; remove it first"

# shellcheck disable=SC2016
existing="$(sudo /bin/sh -c 'if [ -e "$1" ] || [ -L "$1" ]; then cat "$1"; fi' sh "$RULE_FILE")" ||
  die "cannot read $RULE_FILE"
other="$(unrecognised_sudoers_lines <<<"$existing")" || die "cannot check the contents of $RULE_FILE"
[[ -z "$other" ]] ||
  die "$RULE_FILE contains lines that are not rules for this helper; move them to another file first:"$'\n'"$other"

# Install the helper before the rule, so that the rule never refers to a missing file.
sudo /usr/bin/install -o root -g wheel -m 0755 "$tmp/$HELPER_NAME" "$DEST"
sudo /usr/bin/install -o root -g wheel -m 0440 "$tmp/rule" "$RULE_FILE"

echo "installed:"
/bin/ls -l "$DEST"
# Make sudo forget the password that was just typed, so that this tests the new rule.
sudo -k
actual="$(sudo -n "$DEST" protocol-version)" ||
  die "the new rule does not let $user run $DEST without a password"
[[ "$actual" == "$expected" ]] || die "$DEST is not the helper that was just installed (it says $actual)"
echo
echo "next: set agent_vm.lifecycle.pf_helper to \"$DEST\" in writ's config.json, and restart writd"
