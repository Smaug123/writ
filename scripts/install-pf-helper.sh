#!/usr/bin/env bash
set -Eeuo pipefail

# shellcheck source-path=SCRIPTDIR
# shellcheck source=lib/pf-helper-install.sh
source "$(dirname "${BASH_SOURCE[0]}")/lib/pf-helper-install.sh"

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

If the sudo rule already exists, it is replaced. This removes any older rule in that
file for a helper in your home directory. If the file contains anything other than
rules for this helper, the script stops without installing anything.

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
# Some characters have a special meaning in sudoers files. Only accept simple names.
[[ "$user" =~ ^[A-Za-z_][A-Za-z0-9_.-]*$ ]] || die "cannot write a sudoers rule for user name '$user'"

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

echo "Installing as root (you may be asked for your password):"
echo "  $SRC"
echo "  sha256 $(/usr/bin/shasum -a 256 "$SRC" | cut -d' ' -f1)"

# Only root may be able to change any of the parent directories. Otherwise somebody
# could rename one of them and put their own helper in its place.
sudo /bin/mkdir -p "$DEST_DIR"
for dir in / /usr /usr/local "$DEST_DIR"; do
  read -r owner mode < <(/usr/bin/stat -f '%u %Lp' "$dir")
  [[ "$owner" -eq 0 ]] || die "$dir is owned by uid $owner, not root, so the helper would not be safe there"
  (( (8#$mode & 8#022) == 0 )) || die "$dir is writable by group or others (mode $mode), so the helper would not be safe there"
  # An ACL can let somebody write to the directory even if the mode doesn't.
  acl="$(/bin/ls -lde "$dir" | acl_entries)" || die "cannot check $dir for an ACL"
  [[ -z "$acl" ]] || die "$dir has an ACL, so the helper might not be safe there:"$'\n'"$acl"
done

# shellcheck disable=SC2016
existing="$(sudo /bin/sh -c 'if [ -e "$1" ] || [ -L "$1" ]; then cat "$1"; fi' sh "$RULE_FILE")" ||
  die "cannot read $RULE_FILE"
other="$(unrecognised_sudoers_lines <<<"$existing")" || die "cannot check the contents of $RULE_FILE"
[[ -z "$other" ]] ||
  die "$RULE_FILE contains lines that are not rules for this helper; move them to another file first:"$'\n'"$other"

# Install the helper before the rule, so that the rule never refers to a missing file.
sudo /usr/bin/install -o root -g wheel -m 0755 "$SRC" "$DEST"
sudo /usr/bin/install -o root -g wheel -m 0440 "$tmp/rule" "$RULE_FILE"

echo "installed:"
/bin/ls -l "$DEST"
# Make sudo forget the password that was just typed, so that this tests the new rule.
sudo -k
sudo -n "$DEST" protocol-version || die "the new rule does not let $user run $DEST without a password"
echo
echo "next: set agent_vm.lifecycle.pf_helper to \"$DEST\" in writ's config.json, and restart writd"
