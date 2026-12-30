# shellcheck shell=bash
#
# Functions used by install-pf-helper.sh. They only read text, so
# test-proof-helpers.sh can test them without root.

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
