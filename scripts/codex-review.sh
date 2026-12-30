#!/usr/bin/env bash
#
# Run `codex review` on a branch, save the result on GitHub, and check in CI that
# every pull request has been reviewed.
#
# Usage:
#   codex-review.sh run [--effort high|xhigh] [--log FILE]
#     Review the current branch and record the result. The review covers the
#     commits since the branch left the remote's `main`. It takes several minutes
#     and prints the verdict and findings at the end.
#
#     Commit first: codex reads the working tree, so the tree must be clean. Don't
#     touch the checkout until the review finishes. If the tree or HEAD has changed
#     by then, the review is printed but not recorded. The script only compares
#     before with after, so it can't tell if somebody changed the checkout during
#     the review and then put it back.
#
#     Codex's full output goes to FILE, which must not exist yet and must be
#     outside the checkout. By default it goes to a new temporary file.
#
#   codex-review.sh waive --reason TEXT
#     Let the current change through without a review, giving a one-line reason.
#     This only works if codex's content filter has cut off at least two reviews of
#     the change, and no review of it has succeeded.
#
#   codex-review.sh check [BRANCH BASE HEAD]
#     Check that the change has been reviewed. In CI the arguments default to the
#     pull request's branch, base and head (GITHUB_HEAD_REF, GITHUB_PR_BASE_SHA and
#     GITHUB_PR_HEAD_SHA). Elsewhere they default to the current branch, the
#     remote's `main` and HEAD.
#
# Environment:
#   WRIT_CODEX  the codex binary (default: ~/.local/bin/codex if it exists,
#               otherwise the one on PATH)
#   CODEX_HOME  codex's state directory (default: ~/.codex)
#
# Exit status:
#   0  The review or waiver was recorded, or `check` found one for this change.
#   1  `check` found that nobody has reviewed this change.
#   2  Something went wrong. `run` and `waive` recorded nothing, unless the message
#      says otherwise. `check` uses this when it couldn't read some of the reviews
#      and none of the others covers the change.
#   3  Codex's content filter cut the review off. `run` recorded that it happened.
#
# How reviews are stored
# ----------------------
# Each review is a commit pushed to refs/reviews/<branch>/<n>, where n counts up
# from 1. The commit message is JSON holding the verdict, the model and the commits
# that were compared. The commit's parent is the commit that was reviewed, so GitHub
# keeps that commit even if the branch is force-pushed later. (GitHub doesn't accept
# tag objects outside refs/tags, which is why these are commits.)
#
# A ref is created once and never changed. If two people record a review at the same
# time, the second push fails and the script tries again with the next number.
#
# Instead of a verdict, the JSON can say that codex's content filter interrupted the
# review, or that somebody waived it and why.
#
# The verdict comes from codex's own session log, where it is stored as JSON. We
# don't try to parse it out of the terminal output, and we never upload that output.
#
# What counts as reviewed
# -----------------------
# `check` looks for a review of the same change at high or xhigh reasoning effort. To
# compare changes, it applies the reviewed change to the pull request's merge base
# (a three-way merge). If there are no conflicts and the result is exactly the pull
# request's files, the change was reviewed. You can therefore usually rebase without
# needing another review, as long as there are no conflicts. Any other edit needs one,
# even if it's only whitespace.
#
# In rare cases, a rebase without conflicts does need a new review. The branch is
# compared as a single change, so if one commit renames a file and a later one rewrites
# it, git may not recognise the rename.
#
# `check` prints the verdict but passes whatever it says. The author decides which
# findings to act on.
#
# A waiver covers a change in the same way that a review does. `check` counts the
# interruptions again for itself, and shows a warning in CI. It can't check who wrote
# the waiver, because anybody who can push can write one. CLAUDE.md says who may
# decide to waive a review.
#
# Limits
# ------
# Reviews are only read from this repository, so a pull request from a fork needs its
# review to be recorded here.
#
# If there is a branch called `fix`, a branch called `fix/1` can't record reviews. Git
# can't store both refs/reviews/fix/1 and refs/reviews/fix/1/1. `run` reports an
# error in that case.

set -euo pipefail
export LC_ALL=C
unset CDPATH
# `git replace` changes how history looks in this clone only. Ignore it, so that
# codex and this script see the same history as CI.
export GIT_NO_REPLACE_OBJECTS=1

remote=origin
ref_root=refs/reviews
# How many round numbers to try if other people keep recording reviews first.
max_push_attempts=5
# How many times codex must be interrupted before a change can be waived.
min_interruptions=2

die() {
  echo "codex-review: $*" >&2
  exit 2
}

command -v jq >/dev/null || die "jq is not on PATH"
invoked_from="$PWD"
cd "$(git rev-parse --show-toplevel 2>/dev/null)" || die "not in a git repository"

scratch="$(mktemp -d)" || die "cannot make a scratch directory"
trap 'rm -rf -- "$scratch"' EXIT

# Questions about history (merge bases, trees, applying a change) must have the same
# answer here and in CI. The user's git configuration, merge drivers and attributes
# could change the answer, so ask those questions in an empty scratch repository that
# borrows this repository's objects and ignores the user's configuration.
pure_env=(env -i PATH="$PATH" LC_ALL=C HOME="$scratch/home"
  GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_GLOBAL=/dev/null GIT_ATTR_NOSYSTEM=1 GIT_NO_REPLACE_OBJECTS=1)
pure_dir="$scratch/pure.git"
mkdir "$scratch/home"
objects="$(git rev-parse --path-format=absolute --git-path objects)" ||
  die "cannot find this repository's objects"
object_format="$(git rev-parse --show-object-format)" || die "cannot read this repository's object format"
"${pure_env[@]}" git init --quiet --bare --template= --object-format="$object_format" "$pure_dir" ||
  die "cannot make a scratch repository"
printf '%s\n' "$objects" >"$pure_dir/objects/info/alternates"

# Run git in the scratch repository.
pure_git() {
  "${pure_env[@]}" GIT_DIR="$pure_dir" git "$@"
}

is_sha() {
  [[ "$1" =~ ^[0-9a-f]{40}$ ]]
}

tree_of() { # commit
  pure_git rev-parse --verify --quiet "$1^{tree}"
}

# Print the merge base of two commits. There can be several, if two branches have
# each merged the other, and git's choice then depends on the order of the arguments.
# Take the first in sorted order so that `run` and `check` always agree.
merge_base_of() { # commit commit
  local all
  all="$(pure_git merge-base --all "$1" "$2")" && [[ -n "$all" ]] || return 1
  sort <<<"$all" | sed -n 1p
}

# Apply the change from BASE to CHANGED on top of ONTO, and print the resulting tree.
# Return 1 if there are conflicts. Exit if git can't do the merge at all. Attributes
# are read from an empty tree, so that a .gitattributes file in the change can't pick
# a merge driver.
replayed_tree() { # base changed onto
  local out status=0 no_attributes
  no_attributes="$(pure_git hash-object -t tree /dev/null)" || die "cannot name the empty tree"
  out="$(pure_git --attr-source="$no_attributes" merge-tree --write-tree --merge-base="$1" "$3" "$2" 2>"$scratch/replay.err")" ||
    status=$?
  case "$status" in
    0) printf '%s\n' "${out%%$'\n'*}" ;;
    1) return 1 ;;
    *)
      cat "$scratch/replay.err" >&2
      die "git cannot replay the change from $1 to $2 onto $3 (merge-tree exited $status)"
      ;;
  esac
}

# Fetch the remote's `main` and print the commit it points at. Use a temporary ref
# rather than FETCH_HEAD, because another `git fetch` in this checkout could change that
# before we read it.
remote_main() {
  local ref="refs/codex-review/main-$$" commit
  git fetch --quiet "$remote" "+refs/heads/main:$ref" 2>/dev/null ||
    die "cannot fetch main from $remote"
  commit="$(git rev-parse --verify --quiet "$ref^{commit}")" ||
    die "the fetch of main from $remote left no commit"
  git update-ref -d "$ref"
  printf '%s\n' "$commit"
}

# Print the numbers of the reviews recorded for BRANCH, one per line. The listing for
# branch `a` also includes reviews of branch `a/b`, so skip anything that isn't a
# plain number.
remote_rounds() { # branch
  local prefix="$ref_root/$1/" listing _sha ref
  listing="$(git ls-remote "$remote" "$prefix*")" ||
    die "cannot list $prefix* on $remote"
  while IFS=$'\t' read -r _sha ref; do
    ref="${ref#"$prefix"}"
    if [[ "$ref" =~ ^[1-9][0-9]{0,8}$ ]]; then
      printf '%s\n' "$ref"
    fi
  done <<<"$listing"
}

next_round() { # branch
  local rounds max=0 n
  rounds="$(remote_rounds "$1")" || exit 2
  while read -r n; do
    if [[ -n "$n" ]] && ((n > max)); then
      max="$n"
    fi
  done <<<"$rounds"
  printf '%s\n' "$((max + 1))"
}

# Read a raw commit object from stdin and print its parents, one per line.
commit_parents() {
  awk '/^$/ { exit } $1 == "parent" { print $2 }'
}

# Read a raw commit object from stdin and print its message, which is everything
# after the first blank line.
commit_message() {
  awk 'body { print; next } /^$/ { body = 1 }'
}

# The format of a stored review. We check this both before pushing a review and after
# reading one, so the code that prints a review can rely on every field being there.
read -r -d '' record_defs <<'JQ' || true
def is_text: type == "string";
def is_sha: is_text and test("^[0-9a-f]{40}$");
def is_finding:
  type == "object"
  and (.title | is_text) and (.body | is_text) and (.path | is_text)
  and (.line_range | type == "object"
       and (.start | type == "number") and (.end | type == "number"));
def is_line: is_text and test("[^[:space:]]") and (test("[[:cntrl:]]") | not);
def is_from_codex: (.model | is_text) and (.effort | is_text);
def is_review:
  is_from_codex
  and (.verdict | type == "object"
       and (.overall_correctness | IN("patch is correct", "patch is incorrect"))
       and (.overall_explanation | is_text)
       and (.findings | type == "array" and all(.[]; is_finding)));
def is_interruption:
  is_from_codex
  and (.interruption | type == "object"
       and .kind == "cyber_policy" and (.message | is_text))
  and (.codex | type == "object"
       and (.session | is_text and test("^[0-9a-f-]+$")));
def is_waiver: .waiver | type == "object" and (.reason | is_line);
# A record has exactly one of these fields, which says what kind it is.
def kind:
  [("verdict", "interruption", "waiver") as $k | select(has($k)) | $k]
  | if length == 1 then .[0] else "none" end;
def is_unnumbered_record:
  type == "object" and .schema == 1
  and (.branch | is_text) and (.head | is_sha) and (.base | is_sha)
  and (kind as $kind
       | if $kind == "verdict" then is_review
         elif $kind == "interruption" then is_interruption
         elif $kind == "waiver" then is_waiver
         else false end);
def is_record:
  is_unnumbered_record and (.round | type == "number" and . >= 1 and . == floor);
JQ

# Give the record in FILE the next free number for BRANCH and push it, with HEAD as
# its parent. Set `pushed_round` to the number used. If ONLY is given, fail unless
# that is the next free number. `waive` uses this to make sure that nobody recorded a
# review after it looked for one.
pushed_round=""
push_record() { # branch head file [only]
  local attempt round commit ref held
  for ((attempt = 1; attempt <= max_push_attempts; attempt++)); do
    round="$(next_round "$1")" || exit 2
    [[ -z "${4:-}" || "$round" == "$4" ]] || die "another round of $1 was recorded meanwhile: try again"
    ref="$ref_root/$1/$round"
    jq --argjson round "$round" "$record_defs"' .round = $round
      | if is_record then . else error("the numbered record is malformed") end' \
      "$3" >"$scratch/record.json" || die "cannot number the record"
    commit="$(git commit-tree "$2^{tree}" -p "$2" -F "$scratch/record.json")" ||
      die "cannot write the record's commit"
    # `--force-with-lease=REF:` with nothing after the colon means "only if REF
    # doesn't exist yet". The other flags stop the user's configuration from pushing
    # tags or submodules as well.
    if git push --quiet --no-follow-tags --no-recurse-submodules \
      "$remote" "--force-with-lease=$ref:" "$commit:$ref" 2>"$scratch/push.err"; then
      pushed_round="$round"
      return 0
    fi
    # The push may have worked even though we got an error, for example if the
    # connection dropped. Look at the ref to find out. If it holds our commit, we're
    # done. If it holds something else, somebody took this number, so try the next.
    # If it doesn't exist, the push really did fail.
    held="$(git ls-remote "$remote" "$ref")" || {
      cat "$scratch/push.err" >&2
      die "cannot tell whether $remote took the push: the round may have been recorded, as $ref"
    }
    held="${held%%$'\t'*}"
    if [[ "$held" == "$commit" ]]; then
      pushed_round="$round"
      return 0
    fi
    [[ -n "$held" ]] || {
      cat "$scratch/push.err" >&2
      die "cannot push $ref to $remote"
    }
  done
  die "lost the race for a round number $max_push_attempts times"
}

# --- run ----------------------------------------------------------------------

# Print the session ID from the header of codex's output. The header is between the
# first two `--------` lines. Don't look further down, because the rest of the output
# quotes files that could contain a similar line.
header_session() { # log
  awk '
    /^--------$/ { rules++; next }
    rules == 1 && /^session id: / { print $3; exit }
    rules >= 2 { exit }
  ' "$1"
}

# Print the working directory from the header of codex's output.
header_workdir() { # log
  awk '
    /^--------$/ { rules++; next }
    rules == 1 && /^workdir: / { sub(/^workdir: /, ""); print; exit }
    rules >= 2 { exit }
  ' "$1"
}

# List codex's session logs. The directory doesn't exist until codex has run once.
rollout_files() { # sessions-dir
  [[ -d "$1" ]] || return 0
  find -H "$1" -type f -name 'rollout-*.jsonl' | sort
}

# Find the log that holds the verdict. Codex does the review in a separate session
# started by SESSION, and the first line of that session's log names SESSION as its
# parent. Only look at logs that appeared during the review, which are the ones in
# AFTER but not BEFORE.
find_rollout() { # session before after
  local f found=()
  while IFS= read -r f; do
    if [[ -n "$f" ]] && head -n 1 "$f" | jq -e --arg session "$1" '
        .type == "session_meta"
        and .payload.source == {subagent: "review"}
        and .payload.parent_thread_id == $session
      ' >/dev/null 2>&1; then
      found+=("$f")
    fi
  done < <(comm -13 "$2" "$3")
  ((${#found[@]} == 1)) ||
    die "expected one review rollout for session $1, found ${#found[@]}"
  printf '%s\n' "${found[0]}"
}

# Turn codex's session log into a record. Fail if the log doesn't contain either one
# complete verdict or an interruption by the content filter.
#
# Records are published, so remove the user's directory names from them. Paths in the
# checkout become relative, and the home directory becomes `~`.
read -r -d '' record_program <<'JQ' || true
def text($what): if type == "string" then . else error("\($what) is not a string") end;
# Replace the directory $dir with $self, and `$dir/` with $under. Leave longer names
# alone: when $dir is /a/writ, don't change /a/writ-old.
def rename($dir; $self; $under):
  split($dir) | .[0] + (.[1:] | map(
    if startswith("/") then $under + .[1:]
    elif test("^([A-Za-z0-9_-]|[.][A-Za-z0-9])") then $dir + .
    else $self + . end) | add // "");
def scrub: rename($root; "the checkout"; "") | rename($home; "~"; "~/");
reduce inputs as $r (
  {meta: null, contexts: [], completes: []};
  if $r.type == "session_meta" then .meta = $r.payload
  elif $r.type == "turn_context" then
    .contexts += [{model: $r.payload.model, effort: $r.payload.effort}]
  elif $r.type == "event_msg" and $r.payload.type == "task_complete" then
    .completes += [$r.payload]
  else . end
)
| (.contexts | unique) as $contexts
| if ($contexts | length) != 1 then
    error("expected one model and effort, found \($contexts | length)")
  else . end
| if (.completes | length) != 1 then
    error("expected one task_complete event, found \(.completes | length)")
  else . end
| .completes[0] as $done
| {
    schema: 1,
    branch: $branch,
    round: null,
    head: $head,
    base: $base,
    model: ($contexts[0].model | text("the model")),
    effort: ($contexts[0].effort | text("the reasoning effort")),
    codex: {cli_version: .meta.cli_version, session: $session},
    duration_ms: $done.duration_ms
  } as $round
| if $done.last_agent_message == null and ($done.error | type) == "object"
     and $done.error.codex_error_info == "cyber_policy" then
    $round + {
      interruption: {
        kind: "cyber_policy",
        message: ($done.error.message | text("the error's message") | scrub)
      }
    }
  else
    ($done.last_agent_message
       | if type == "string" then . else error("the review ended without a verdict") end
       | try fromjson catch error("the verdict is not JSON")) as $v
    | if ($v | type) != "object" then error("the verdict is not an object") else . end
    | if ($v.overall_correctness | IN("patch is correct", "patch is incorrect") | not) then
        error("the verdict has no overall_correctness")
      else . end
    | if ($v.findings | type) != "array" then error("the verdict has no findings list") else . end
    | $round + {
        verdict: {
          overall_correctness: $v.overall_correctness,
          overall_explanation: ($v.overall_explanation | text("the explanation") | scrub),
          overall_confidence_score: $v.overall_confidence_score,
          findings: [
            $v.findings[]
            | {
                title: (.title | text("a finding's title") | scrub),
                body: (.body | text("a finding's body") | scrub),
                priority,
                confidence_score,
                path: (.code_location.absolute_file_path | text("a finding's path") | scrub),
                line_range: .code_location.line_range
              }
          ]
        }
      }
  end
| if is_unnumbered_record then . else error("the review does not make a well-formed record") end
JQ

read -r -d '' summary_program <<'JQ' || true
if has("interruption") then
  "the review was interrupted (\(.interruption.kind)): \(.interruption.message)"
else
  "\(.verdict.overall_correctness), \(.verdict.findings | length) finding(s), "
    + "\(.model) at \(.effort) effort",
  "",
  .verdict.overall_explanation,
  (.verdict.findings[]
   | "",
     "- \(.title) — \(.path):\(.line_range.start)-\(.line_range.end)",
     "  \(.body)")
end
JQ

# Is DIR the same as ROOT, or inside it? Compare directories with -ef rather than by
# name, because a Mac treats /Users/me/Writ and /Users/me/writ as the same place.
in_checkout() { # dir root
  local d="$1"
  while :; do
    [[ ! "$d" -ef "$2" ]] || return 0
    [[ "$d" != / ]] || return 1
    d="$(dirname -- "$d")"
  done
}

# Check that LOG is a usable place for codex's output, and print its full path. It must
# be outside the checkout ROOT, or codex would review its own output. It must not
# exist yet.
transcript_path() { # log root
  local dir path
  dir="$(cd -P -- "$(dirname -- "$1")" 2>/dev/null && pwd -P)" ||
    die "the transcript's directory, $(dirname -- "$1"), does not exist"
  ! in_checkout "$dir" "$2" ||
    die "the transcript's file, $1, is in the checkout: codex would review it"
  path="$dir/$(basename -- "$1")"
  # Check for ourselves, because noclobber (used below) allows devices and pipes.
  [[ ! -e "$path" && ! -L "$path" ]] || die "the transcript's file, $path, already exists"
  printf '%s\n' "$path"
}

cmd_run() {
  local log="" effort=high
  while (($# > 0)); do
    case "$1" in
      --effort)
        (($# >= 2)) || die "--effort needs a value"
        [[ "$2" == high || "$2" == xhigh ]] || die "--effort must be high or xhigh, because CI does not accept any other"
        effort="$2"
        shift 2
        ;;
      --log)
        (($# >= 2)) || die "--log needs a file"
        log="$2"
        shift 2
        ;;
      *) die "run: unexpected argument $1" ;;
    esac
  done

  # Prefer the user's own codex. The one in the dev shell can be months old, and may
  # not support the current models.
  local codex="${WRIT_CODEX:-$HOME/.local/bin/codex}"
  if [[ -z "${WRIT_CODEX:-}" && ! -x "$codex" ]]; then
    codex="$(command -v codex)" || die "no codex at $HOME/.local/bin/codex or on PATH"
  fi
  local sessions="${CODEX_HOME:-$HOME/.codex}/sessions"
  [[ -x "$codex" ]] || die "no codex at $codex"
  local root
  root="$(pwd -P)"

  # Check the path now, but don't create the file until we know the review can start.
  if [[ -n "$log" ]]; then
    [[ "$log" == /* ]] || log="$invoked_from/$log"
    log="$(transcript_path "$log" "$root")" || exit 2
  fi

  local branch head
  branch="$(git branch --show-current)"
  [[ -n "$branch" ]] || die "HEAD is detached: a round is recorded against a branch"
  [[ "$branch" != main ]] || die "on main: review a branch"
  # Codex reads the working tree but we record a commit, so the two must match.
  local dirt
  dirt="$(git status --porcelain --untracked-files=all)" || die "cannot tell whether the working tree is clean"
  [[ -z "$dirt" ]] || die "the working tree is not clean: commit first"
  head="$(git rev-parse HEAD)"

  local main_tip base
  main_tip="$(remote_main)" || exit 2
  base="$(merge_base_of "$head" "$main_tip")" || die "no merge base of HEAD and $remote's main"
  [[ "$(tree_of "$base")" != "$(tree_of "$head")" ]] ||
    die "HEAD does not differ from its merge base with main: nothing to review"

  # Create the output file with noclobber, which fails if the file has appeared since
  # we checked. Codex then writes through file descriptor 3.
  if [[ -z "$log" ]]; then
    log="$(mktemp -d "${TMPDIR:-/tmp}/codex-review.XXXXXX")/transcript" ||
      die "cannot make a directory for the transcript"
    log="$(transcript_path "$log" "$root")" || exit 2
  fi
  set -o noclobber
  { exec 3>"$log"; } 2>/dev/null || die "cannot create the transcript's file, $log: it must not already exist"
  set +o noclobber

  local work="$scratch"
  rollout_files "$sessions" >"$work/before"
  echo "codex-review: reviewing $branch ($head) against $base; transcript in $log" >&2
  echo "codex-review: REMINDER: leave this checkout alone until the review finishes (several minutes)." \
    "Don't edit, stash, commit or switch branches here, because codex reads the working tree." \
    "If the checkout is different when codex finishes, the review won't be recorded." >&2
  local codex_status=0
  "$codex" -C "$root" review -c "model_reasoning_effort=\"$effort\"" --base "$base" >&3 2>&1 || {
    codex_status=$?
    echo "codex-review: codex exited with status $codex_status; its transcript is $log" >&2
  }
  rollout_files "$sessions" >"$work/after"

  local session rollout
  session="$(header_session "$log")"
  [[ "$session" =~ ^[0-9a-f-]+$ ]] || die "no session id in the header of $log"
  [[ "$(header_workdir "$log")" == "$root" ]] ||
    die "codex reviewed a different directory, not $root (see the workdir line of $log), so the review is not recorded"
  rollout="$(find_rollout "$session" "$work/before" "$work/after")" || exit 2
  jq -n \
    --arg branch "$branch" --arg head "$head" --arg base "$base" \
    --arg session "$session" --arg root "$root" --arg home "$HOME" \
    "$record_defs $record_program" "$rollout" >"$work/unnumbered.json" ||
    die "cannot read a verdict from $rollout"
  # Codex exits with an error when its content filter interrupts it, which is fine. If
  # it failed for any other reason, don't trust the verdict.
  local interrupted
  interrupted="$(jq 'has("interruption")' "$work/unnumbered.json")" || exit 2
  [[ "$codex_status" == 0 || "$interrupted" == true ]] ||
    die "codex failed, so its verdict is not recorded"
  # Print the review before doing anything else that could fail, so it isn't lost.
  jq -r "$summary_program" "$work/unnumbered.json"
  echo

  # If the checkout changed during the review, codex may have reviewed something other
  # than this commit. If the branch did, we would record the review under the old name.
  local left
  left="$(git status --porcelain --untracked-files=all)" ||
    die "cannot tell whether the checkout changed during the review, so the review is not recorded"
  [[ "$(git rev-parse HEAD)" == "$head" && "$(git branch --show-current)" == "$branch" && -z "$left" ]] || {
    printf '%s\n' "$left" >&2
    die "the checkout changed during the review, so the review is not recorded"
  }

  push_record "$branch" "$head" "$work/unnumbered.json"
  echo "recorded as round $pushed_round of $branch at $ref_root/$branch/$pushed_round on $remote; transcript in $log"
  local ran_at
  ran_at="$(jq -r .effort "$work/unnumbered.json")" || exit 2
  counts_effort "$ran_at" ||
    die "codex ran at $ran_at reasoning effort although the script asked for $effort, so this review does not count"
  [[ "$interrupted" != true ]] || exit 3
}

# --- check --------------------------------------------------------------------

# Does a review at this reasoning effort count?
counts_effort() { # effort
  [[ "$1" == high || "$1" == xhigh ]]
}

# Look through the records for BRANCH to find a review of the change from MERGE_BASE to
# the tree WANT. Stop at the first one. For each record that doesn't match, print why.
#
# The results are left in these variables:
#   scan_review, scan_round         the matching review and its number
#   scan_waiver, scan_waiver_round  the latest waiver for this change and its number
#   scan_interruptions              how many reviews of this change were interrupted
#                                   (two records of one codex session count once)
#   scan_seen                       how many records we looked at
#   scan_last                       the number of the last one
#   scan_unchecked                  how many we couldn't check
scan_rounds() { # branch merge_base want
  local prefix="$ref_root/$1/" listing
  git fetch --quiet --prune "$remote" "+$prefix*:$prefix*" || die "cannot fetch $prefix* from $remote"
  listing="$(git for-each-ref --sort=version:refname --format='%(refname) %(objectname)' "$prefix")" ||
    die "cannot list $prefix*"

  # `target` is the commit that was reviewed, which is the record's parent.
  #
  # We can't check a record if this clone doesn't have the commits it names. Count
  # those and carry on, because another record may match. The callers report an error
  # only if none does.
  local ref object type raw target round record rbase rhead rname effort kind did session sessions=" " replayed status
  scan_seen=0 scan_last=0 scan_unchecked=0 scan_interruptions=0 scan_waiver="" scan_waiver_round="" scan_review="" scan_round=""
  while read -r ref object; do
    round="${ref#"$prefix"}"
    [[ "$round" =~ ^[1-9][0-9]{0,8}$ ]] || continue
    scan_seen=$((scan_seen + 1))
    scan_last="$round"
    record="" target=""
    type="$(pure_git cat-file -t "$object")" || {
      echo "round $round: cannot be checked: git cannot read $object"
      scan_unchecked=$((scan_unchecked + 1))
      continue
    }
    if [[ "$type" == commit ]]; then
      raw="$(pure_git cat-file commit "$object")" || {
        echo "round $round: cannot be checked: git cannot read the commit $object"
        scan_unchecked=$((scan_unchecked + 1))
        continue
      }
      target="$(commit_parents <<<"$raw")"
      record="$(commit_message <<<"$raw" |
        jq -c -s "$record_defs"' if length == 1 and (.[0] | is_record) then .[0] else empty end' 2>/dev/null)" ||
        record=""
    fi
    if [[ -z "$record" ]] || ! is_sha "$target"; then
      echo "round $round: not a readable record"
      continue
    fi
    rbase="$(jq -r .base <<<"$record")"
    rhead="$(jq -r .head <<<"$record")"
    effort="$(jq -r .effort <<<"$record")"
    kind="$(jq -r "$record_defs"' kind' <<<"$record")"
    case "$kind" in
      verdict) did="reviewed" ;;
      interruption) did="was interrupted while reviewing" ;;
      waiver) did="waives" ;;
      *) die "a readable record of no known kind: $kind" ;;
    esac
    if [[ "$rhead" != "$target" ]]; then
      echo "round $round: not a readable record: it names the head $rhead, but its commit's parent is $target"
      continue
    fi
    rname="$(jq -r '"\(.branch)/\(.round)"' <<<"$record")"
    if [[ "$rname" != "$1/$round" ]]; then
      echo "round $round: not a readable record: it says it is $rname"
      continue
    fi
    if ! pure_git cat-file -e "$rbase^{commit}" 2>/dev/null; then
      echo "round $round: $did a change from $rbase, which this clone does not have"
      scan_unchecked=$((scan_unchecked + 1))
      continue
    fi
    status=0
    replayed="$(replayed_tree "$rbase" "$target" "$2")" || status=$?
    case "$status" in
      0) ;;
      1)
        echo "round $round: $did $target, whose change does not replay without conflict onto $2"
        continue
        ;;
      *)
        echo "round $round: cannot be checked: git cannot replay its change (above)"
        scan_unchecked=$((scan_unchecked + 1))
        continue
        ;;
    esac
    if [[ "$replayed" != "$3" ]]; then
      echo "round $round: $did $target, a different change"
      continue
    fi
    if [[ "$kind" == waiver ]]; then
      scan_waiver="$record" scan_waiver_round="$round"
      continue
    fi
    if ! counts_effort "$effort"; then
      echo "round $round: $did this change, but at $effort reasoning effort"
      continue
    fi
    if [[ "$kind" == interruption ]]; then
      session="$(jq -r .codex.session <<<"$record")"
      if [[ "$sessions" == *" $session "* ]]; then
        echo "round $round: records the same interrupted review as an earlier round"
        continue
      fi
      echo "round $round: $did this change ($(jq -r .interruption.kind <<<"$record"))"
      sessions+="$session "
      scan_interruptions=$((scan_interruptions + 1))
      continue
    fi
    scan_review="$record" scan_round="$round"
    return 0
  done <<<"$listing"
}

cmd_check() {
  local branch base head
  if (($# == 3)); then
    branch="$1"
    # Turn names into commit IDs here, because the scratch repository has no branches.
    base="$(git rev-parse --verify --quiet "$2^{commit}")" || die "$2 is not a commit in this clone"
    head="$(git rev-parse --verify --quiet "$3^{commit}")" || die "$3 is not a commit in this clone"
  elif (($# != 0)); then
    die "check takes BRANCH BASE HEAD, or nothing"
  else
    case "${GITHUB_EVENT_NAME:-}" in
      pull_request)
        branch="${GITHUB_HEAD_REF:-}" base="${GITHUB_PR_BASE_SHA:-}" head="${GITHUB_PR_HEAD_SHA:-}"
        [[ -n "$branch" && -n "$base" && -n "$head" ]] ||
          die "a pull_request event without GITHUB_HEAD_REF, GITHUB_PR_BASE_SHA and GITHUB_PR_HEAD_SHA"
        ;;
      "")
        branch="$(git branch --show-current)"
        [[ -n "$branch" ]] || die "HEAD is detached; pass BRANCH BASE HEAD"
        base="$(remote_main)" || exit 2
        head="$(git rev-parse HEAD)"
        ;;
      *) die "no pull request in a ${GITHUB_EVENT_NAME} event; pass BRANCH BASE HEAD" ;;
    esac
  fi
  git check-ref-format "refs/heads/$branch" || die "not a branch name: $branch"
  pure_git cat-file -e "$base^{commit}" 2>/dev/null ||
    die "the base $base is not a commit in this clone (a shallow checkout needs fetch-depth: 0)"
  pure_git cat-file -e "$head^{commit}" 2>/dev/null || die "the head $head is not a commit in this clone"

  local merge_base want
  merge_base="$(merge_base_of "$base" "$head")" || die "no merge base of $base and $head"
  want="$(tree_of "$head")"
  [[ "$want" != "$(tree_of "$merge_base")" ]] || die "$head does not differ from its merge base with $base"

  scan_rounds "$branch" "$merge_base" "$want"
  if [[ -n "$scan_review" ]]; then
    echo "round $scan_round reviewed this change at $(jq -r .effort <<<"$scan_review") reasoning effort:"
    jq -r '"  \(.verdict.overall_correctness), \(.verdict.findings | length) finding(s)",
      (.verdict.findings[] | "  - \(.title)")' <<<"$scan_review"
    return 0
  fi
  ((scan_unchecked == 0)) ||
    die "$scan_unchecked of the $scan_seen recorded round(s) of $branch could not be checked, and none of the others reviewed the change from $merge_base to $head"
  local interruptions="$scan_interruptions"
  if [[ -n "$scan_waiver" ]]; then
    # Count the interruptions against the base that the waiver names. `main` may have
    # moved since then, so that the interrupted reviews no longer apply cleanly to it.
    local waiver="$scan_waiver" waiver_round="$scan_waiver_round" waiver_want
    waiver_want="$(tree_of "$(jq -r .head <<<"$waiver")")"
    scan_rounds "$branch" "$(jq -r .base <<<"$waiver")" "$waiver_want" >/dev/null
    if ((scan_interruptions >= min_interruptions)); then
      local waived
      waived="WAIVED, not reviewed: round $waiver_round: $(jq -r .waiver.reason <<<"$waiver")"
      echo "$waived"
      # Show a warning on the GitHub Actions run. `%` has to be escaped there.
      [[ "${GITHUB_ACTIONS:-}" != true ]] || echo "::warning title=Codex review waived::${waived//%/%25}"
      return 0
    fi
    ((scan_unchecked == 0)) ||
      die "round $waiver_round waives this change, but $scan_unchecked recorded round(s) could not be checked against the change it waived"
    echo "round $waiver_round: waives this change, but only $scan_interruptions interrupted review(s) of it are recorded, not $min_interruptions"
  fi
  echo "codex-review: none of the $scan_seen recorded round(s) of $branch reviewed the change from $merge_base to $head." >&2
  if ((interruptions >= min_interruptions)); then
    echo "Codex was interrupted $interruptions times while reviewing it. CLAUDE.md says what to do, and who may agree to a waiver." >&2
  else
    echo "Run \`bash scripts/codex-review.sh run\` on the branch's head, then rerun this check." >&2
  fi
  return 1
}

# --- waive ---------------------------------------------------------------------

cmd_waive() {
  local reason=""
  while (($# > 0)); do
    case "$1" in
      --reason)
        (($# >= 2)) || die "--reason needs a value"
        reason="$2"
        shift 2
        ;;
      *) die "waive: unexpected argument $1" ;;
    esac
  done
  jq -en --arg reason "$reason" "$record_defs"' $reason | is_line' >/dev/null ||
    die "waive needs --reason TEXT, one line saying who agreed to it and why"

  local branch head main_tip base
  branch="$(git branch --show-current)"
  [[ -n "$branch" ]] || die "HEAD is detached: a waiver is recorded against a branch"
  [[ "$branch" != main ]] || die "on main: waive a branch"
  head="$(git rev-parse HEAD)"
  main_tip="$(remote_main)" || exit 2
  base="$(merge_base_of "$head" "$main_tip")" || die "no merge base of HEAD and $remote's main"
  [[ "$(tree_of "$base")" != "$(tree_of "$head")" ]] ||
    die "HEAD does not differ from its merge base with main: nothing to waive"

  scan_rounds "$branch" "$base" "$(tree_of "$head")" >&2
  [[ -z "$scan_review" ]] || die "round $scan_round reviewed this change: there is nothing to waive"
  ((scan_unchecked == 0)) ||
    die "$scan_unchecked of the $scan_seen recorded round(s) of $branch could not be checked, and may have reviewed this change"
  [[ -z "$scan_waiver" ]] || die "round $scan_waiver_round waives this change already"
  ((scan_interruptions >= min_interruptions)) ||
    die "$scan_interruptions interrupted review(s) of this change are recorded, and a waiver needs $min_interruptions: use \`run\`"

  jq -n --arg branch "$branch" --arg head "$head" --arg base "$base" --arg reason "$reason" \
    "$record_defs"' {schema: 1, branch: $branch, round: null, head: $head, base: $base, waiver: {reason: $reason}}
      | if is_unnumbered_record then . else error("the waiver is malformed") end' \
    >"$scratch/unnumbered.json" || die "cannot write the waiver"
  push_record "$branch" "$head" "$scratch/unnumbered.json" "$((scan_last + 1))"
  echo "waived as round $pushed_round of $branch at $ref_root/$branch/$pushed_round on $remote"
}

case "${1:-}" in
  run)
    shift
    cmd_run "$@"
    ;;
  check)
    shift
    cmd_check "$@"
    ;;
  waive)
    shift
    cmd_waive "$@"
    ;;
  *) die "usage: codex-review.sh run [--effort high|xhigh] [--log FILE] | waive --reason TEXT | check [BRANCH BASE HEAD]" ;;
esac
