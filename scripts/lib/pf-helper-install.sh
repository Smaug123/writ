# shellcheck shell=bash
#
# Functions used by install-pf-helper.sh. None of them needs root, so
# test-proof-helpers.sh can test them.

# Read a sudoers file and print every line that isn't blank, a comment or a rule for
# the PF helper. If nothing is printed, the file is safe to replace. Fail if grep does.
#
# A `#` doesn't always start a comment in a sudoers file. `#include` reads another file
# and `#501` is a user ID, so only accept comments with a space after the `#`.
unrecognised_sudoers_lines() {
  local blank='[[:space:]]*'
  local comment='[[:space:]]*#+([[:space:]](.*[^\])?)?'
  local user='[[:space:]]*[A-Za-z_][A-Za-z0-9_.-]*[[:space:]]+'
  local host_and_target='ALL[[:space:]]*=[[:space:]]*(\([A-Za-z0-9_ :]*\)[[:space:]]*)?'
  local command='NOPASSWD:[[:space:]]*/[A-Za-z0-9_./-]*/writ-agent-vm-pf-helper[[:space:]]*'
  local status=0
  grep -Ev "^(${blank}|${comment}|${user}${host_and_target}${command})\$" || status=$?
  # grep returns 1 if there is nothing to print, and 2 or more for an error.
  ((status <= 1))
}

# Read the output of `ls -lde DIR` on a Mac and print the ACL entries, which come after
# the first line.
acl_entries() {
  sed 1d
}

# Read agent_vm_pf_helper_protocol.rs and print what a helper with the same protocol
# version prints for `protocol-version`. Print nothing if the version isn't there.
expected_protocol() {
  sed -n 's/^pub const PF_HELPER_PROTOCOL_VERSION: u16 = \([0-9]*\);$/{"protocol":"writ-agent-vm-pf-helper","version":\1}/p'
}

# Print why DIR isn't safe for a program that runs as root, or nothing if it is safe.
# Only root may be able to change it.
why_directory_is_unsafe() { # dir
  local owner mode acl
  # The checks below look at the link itself, so they say nothing about its target.
  if [[ -L "$1" ]]; then
    echo "$1 is a symlink"
    return
  fi
  read -r owner mode < <(/usr/bin/stat -f '%u %Lp' "$1")
  if [[ -z "$owner" || -z "$mode" ]]; then
    echo "$1 cannot be checked"
  elif [[ "$owner" -ne 0 ]]; then
    echo "$1 is owned by uid $owner, not root"
  elif (((8#$mode & 8#022) != 0)); then
    echo "$1 is writable by group or others (mode $mode)"
  # An ACL can let somebody write to the directory even if the mode doesn't.
  elif ! acl="$(/bin/ls -lde "$1" | acl_entries)"; then
    echo "$1 cannot be checked for an ACL"
  elif [[ -n "$acl" ]]; then
    echo "$1 has an ACL: $acl"
  fi
}
