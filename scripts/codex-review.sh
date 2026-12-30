#!/usr/bin/env bash
#
# One `codex review` round, recorded where a pull request's gate can find it.
#
# `codex review` prints a transcript of several hundred kilobytes and exits 0
# whatever it found. Its verdict is structured all the same: the review
# subagent's session log (a rollout file under $CODEX_HOME/sessions) ends in a
# `task_complete` event whose message is JSON, a list of findings and an
# overall "patch is correct" or "patch is incorrect". `run` keeps the
# transcript in a local file and takes the verdict from that log, so nothing is
# parsed out of free text and the transcript is never uploaded.
#
# A record is a commit: its one parent is the reviewed commit, its tree is
# that commit's, its message is the record (JSON: the round, the base, the
# model and its reasoning effort, the verdict), and it lives on the remote at
#
#   refs/reviews/<branch>/<round>
#
# (GitHub refuses a tag object outside refs/tags, so the record is not one.)
# There are three kinds of record. A review holds a verdict. An interruption
# says that codex's content filter cut the review off, so there is none. A
# waiver says that somebody chose to go without, and why.
#
# Each round is its own ref, created once and never updated, so two writers
# cannot lose one another's record: a ref that already exists refuses the
# push, and the loser takes the next number. Pushing the ref pushes the
# reviewed commit with it, so a round can be recorded before its branch is
# pushed, and the commit outlives a later force-push of the branch.
#
# `check` is the gate. It passes when some recorded round, run at high or
# xhigh reasoning effort, reviewed the change the pull request proposes. A
# round reviewed the change from its base to its commit; it reviewed the pull
# request's when replaying that change onto the pull request's merge base (a
# three-way merge) gives, without conflict, exactly the tree of the pull
# request's head. So a rebase which the reviewed change survives intact keeps
# its review, and any other difference, a byte of whitespace or the same edit
# at another place, needs a new one. The gate reports the round's verdict and
# does not judge it: whether a finding is in the change's domain is the
# author's call.
#
# A change which no round reviewed also passes when a round waives it, and
# codex was interrupted while reviewing the waived change at least twice (`check`
# counts the interruptions itself). That is for the change which codex cannot
# get to the end of; no other failure of codex's is recorded, since trying again
# later answers it. The gate then says WAIVED, and in CI annotates the run with
# a warning. A waiver covers what a review of the same commit would, so a later
# edit is not waived. Who may waive is not checked, and cannot be: anyone who can
# push can write any record. CLAUDE.md says who decides.
#
# Every question a command asks of the history (which tree a commit has,
# a merge base, a replay) is put to a scratch repository which has no refs,
# configuration, attributes, hooks or replacement objects of its own, and
# reads this one's objects through an alternate, by a git whose environment
# names nothing of the user's. So the answer depends only on the objects
# named: not on this clone's merge drivers or `.git/info/attributes`, nor on
# the user's configuration, which CI's clone does not share.
#
# Records are read from, and written to, the repository itself. A round
# recorded in a fork is not seen, so a fork's pull request passes only when
# the repository holds a round for the same change.
#
# A ref cannot sit beneath another, so a branch whose name is another branch's
# followed by one of its round numbers (`fix/1` after `fix`) cannot record a
# round: the push is refused, and `run` says so.
#
# Usage:
#   codex-review.sh run [--effort high|xhigh] [--log FILE]
#     Review the current branch's commits since its merge base with the
#     remote's `main`, at the given reasoning effort (default: high), and
#     record the round against the branch's own name, which the pull request's
#     branch must have too. The working tree must be clean before and after: codex
#     reviews the working tree, and the record names a commit. Only the state
#     before and after is compared, so a change made during the review and
#     undone before it ends (a checkout of another commit and back, by codex
#     or anyone else) is not seen: codex may then have reviewed something
#     else, and the round is recorded all the same. The transcript
#     goes to FILE, which must not exist and must be outside the checkout
#     (default: a new temporary file); the verdict is printed. A review which
#     codex's content filter cut off is recorded as an interruption.
#   codex-review.sh waive --reason TEXT
#     Record that HEAD's change is to pass the gate without a review, and why
#     (one line). Refused unless codex was interrupted at least twice while
#     reviewing this change, and when a round did review it, or may have.
#   codex-review.sh check [BRANCH BASE HEAD]
#     Without arguments: in CI, the pull request's (GITHUB_HEAD_REF,
#     GITHUB_PR_BASE_SHA, GITHUB_PR_HEAD_SHA); otherwise the current branch,
#     the remote's `main` and HEAD.
#     BASE and HEAD may be any revisions this clone can resolve.
#
# Environment:
#   WRIT_CODEX  the codex binary (default: ~/.local/bin/codex, or else the one on
#               PATH)
#   CODEX_HOME    codex's state directory (default: ~/.codex)
#
# Exit status: 0 when the round is recorded (`run`, `waive`) or the change is
# reviewed or waived (`check`); 1 when `check` finds no round for the change; 2
# when the command cannot do its job, in which case `run` and `waive` have
# recorded nothing, unless they say that they may have, and `check` found no round for the change but could not check
# some round; 3 when `run` recorded an interruption.

set -euo pipefail
export LC_ALL=C
unset CDPATH
# A replacement object (`git replace`) is the clone's alone, and would show
# this script, and codex, which it runs, a history that CI's clone does not
# have.
export GIT_NO_REPLACE_OBJECTS=1

remote=origin
ref_root=refs/reviews
# A lost race for a round number takes the next one; this bounds the retries.
max_push_attempts=5
# How many interrupted reviews of a change let it be waived.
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

# git with nothing of the user's: no system or user configuration, no system
# attributes, no replacement objects, and an environment of PATH alone. Run
# in the scratch repository, it has no repository configuration, attributes
# or refs of the user's either.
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

# git in the scratch repository: this one's objects, and nothing else of it.
pure_git() {
  "${pure_env[@]}" GIT_DIR="$pure_dir" git "$@"
}

is_sha() {
  [[ "$1" =~ ^[0-9a-f]{40}$ ]]
}

tree_of() { # commit
  pure_git rev-parse --verify --quiet "$1^{tree}"
}

# The merge base of two commits. Histories which crossed have several, equally
# good, and which one git names depends on the order it is given the commits:
# the least of them, so that every command picks the same.
merge_base_of() { # commit commit
  local all
  all="$(pure_git merge-base --all "$1" "$2")" && [[ -n "$all" ]] || return 1
  sort <<<"$all" | sed -n 1p
}

# The tree which the change from BASE to CHANGED makes of ONTO, as a three-way
# merge. Returns 1 when the change does not replay there without conflict, and
# dies when git cannot perform the merge. The scratch repository holds no
# attributes, and none are read from the trees merged, so no merge driver is
# ever chosen.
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

# The tip of the remote's `main`.
remote_main() {
  git fetch --quiet "$remote" refs/heads/main 2>/dev/null ||
    die "cannot fetch main from $remote"
  git rev-parse --verify --quiet 'FETCH_HEAD^{commit}' ||
    die "the fetch of main from $remote left no commit"
}

# The round numbers BRANCH has on the remote, one a line. A ref under the
# prefix whose remainder is not a round number belongs to another branch
# (`a/b` beside `a`).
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

# Of a raw commit object on stdin: its parents, one a line.
commit_parents() {
  awk '/^$/ { exit } $1 == "parent" { print $2 }'
}

# Of a raw commit object on stdin: its message, everything after its first
# blank line.
commit_message() {
  awk 'body { print; next } /^$/ { body = 1 }'
}

# What a record is: the writer refuses to push anything else, and the reader
# reads nothing else, so every field a report prints is there and of its type.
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
# The one kind of thing a record is, by which field it has.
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

# Record the unnumbered record in FILE as BRANCH's next round, over the commit
# HEAD. Its number is left in `pushed_round`. With ONLY, a record which is true
# only of the history up to that round, it is that round or an error.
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
    # The empty expected value makes the push create-only. Only the record's
    # ref is pushed: no tags it reaches, whatever push.followTags says, and no
    # submodule's commits.
    if git push --quiet --no-follow-tags --no-recurse-submodules \
      "$remote" "--force-with-lease=$ref:" "$commit:$ref" 2>"$scratch/push.err"; then
      pushed_round="$round"
      return 0
    fi
    # The remote may have taken the push and its answer been lost, so one
    # listing says what the ref now is: this record; nothing, and the push
    # failed; or another writer's, who took this number, so try the next.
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

# The session id `codex review` prints in its header, between the first two
# rules. Only the header is read: the transcript below it quotes files and
# command output, which can hold a line of the same shape.
header_session() { # log
  awk '
    /^--------$/ { rules++; next }
    rules == 1 && /^session id: / { print $3; exit }
    rules >= 2 { exit }
  ' "$1"
}

# The working directory `codex review` prints in its header, before the
# session id.
header_workdir() { # log
  awk '
    /^--------$/ { rules++; next }
    rules == 1 && /^workdir: / { sub(/^workdir: /, ""); print; exit }
    rules >= 2 { exit }
  ' "$1"
}

# Every rollout file under the sessions directory, which codex creates with
# its first session.
rollout_files() { # sessions-dir
  [[ -d "$1" ]] || return 0
  find -H "$1" -type f -name 'rollout-*.jsonl' | sort
}

# The rollout file of the review subagent the session SESSION started: the one
# file, among those the review created, whose first record says so.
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

# The record of one round, from the review's rollout file. A rollout that holds
# neither exactly one verdict of the expected shape, nor an interruption, is an
# error, never a record. Paths inside the checkout are made relative to it, and
# the home directory is abbreviated, so a record does not publish where the
# checkout was.
read -r -d '' record_program <<'JQ' || true
def text($what): if type == "string" then . else error("\($what) is not a string") end;
def scrub: split($root + "/") | join("") | split($home + "/") | join("~/");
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

# Whether DIR, a physical path, is ROOT or beneath it. Each ancestor is
# compared with ROOT by identity, not by name, so another spelling of the
# checkout's path (letter case, on a case-insensitive file system) is caught.
in_checkout() { # dir root
  local d="$1"
  while :; do
    [[ ! "$d" -ef "$2" ]] || return 0
    [[ "$d" != / ]] || return 1
    d="$(dirname -- "$d")"
  done
}

# The physical path of the transcript's file LOG. The transcript is written
# while codex reads the working tree, so its directory must be outside the
# checkout ROOT; and the file must not exist, since `run` creates it.
transcript_path() { # log root
  local dir path
  dir="$(cd -P -- "$(dirname -- "$1")" 2>/dev/null && pwd -P)" ||
    die "the transcript's directory, $(dirname -- "$1"), does not exist"
  ! in_checkout "$dir" "$2" ||
    die "the transcript's file, $1, is in the checkout: codex would review it"
  path="$dir/$(basename -- "$1")"
  # noclobber, which creates the file, refuses only an existing regular file.
  [[ ! -e "$path" && ! -L "$path" ]] || die "the transcript's file, $path, already exists"
  printf '%s\n' "$path"
}

cmd_run() {
  local log="" effort=high
  while (($# > 0)); do
    case "$1" in
      --effort)
        (($# >= 2)) || die "--effort needs a value"
        [[ "$2" == high || "$2" == xhigh ]] || die "--effort is high or xhigh: the gate counts no other"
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

  # The user's own codex before the dev shell's, which is as old as the flake's
  # nixpkgs and may not know the current models.
  local codex="${WRIT_CODEX:-$HOME/.local/bin/codex}"
  if [[ -z "${WRIT_CODEX:-}" && ! -x "$codex" ]]; then
    codex="$(command -v codex)" || die "no codex at $HOME/.local/bin/codex or on PATH"
  fi
  local sessions="${CODEX_HOME:-$HOME/.codex}/sessions"
  [[ -x "$codex" ]] || die "no codex at $codex"
  local root
  root="$(pwd -P)"

  # A transcript's path is checked before anything else, and its file created
  # only once the review is going ahead, so a refusal leaves nothing behind.
  if [[ -n "$log" ]]; then
    [[ "$log" == /* ]] || log="$invoked_from/$log"
    log="$(transcript_path "$log" "$root")" || exit 2
  fi

  local branch head
  branch="$(git branch --show-current)"
  [[ -n "$branch" ]] || die "HEAD is detached: a round is recorded against a branch"
  [[ "$branch" != main ]] || die "on main: review a branch"
  # codex reviews the working tree, and the record names a commit.
  local dirt
  dirt="$(git status --porcelain --untracked-files=all)" || die "cannot tell whether the working tree is clean"
  [[ -z "$dirt" ]] || die "the working tree is not clean: commit first"
  head="$(git rev-parse HEAD)"

  local main_tip base
  main_tip="$(remote_main)" || exit 2
  base="$(merge_base_of "$head" "$main_tip")" || die "no merge base of HEAD and $remote's main"
  [[ "$(tree_of "$base")" != "$(tree_of "$head")" ]] ||
    die "HEAD does not differ from its merge base with main: nothing to review"

  # fd 3, which created the transcript's file, is what codex writes to: so no
  # file which existed is truncated, whatever names lead to it.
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
    "Do not edit, stash, commit or switch branches here: codex reads the working tree," \
    "and a round after which it differs is printed but not recorded, while one changed and restored meanwhile" \
    "is recorded though codex may have reviewed something else." >&2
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
    die "codex reviewed another directory than $root (see the workdir line of $log), so the round is not recorded"
  rollout="$(find_rollout "$session" "$work/before" "$work/after")" || exit 2
  jq -n \
    --arg branch "$branch" --arg head "$head" --arg base "$base" \
    --arg session "$session" --arg root "$root" --arg home "$HOME" \
    "$record_defs $record_program" "$rollout" >"$work/unnumbered.json" ||
    die "cannot read a verdict from $rollout"
  # codex fails when it is interrupted, but a verdict from a codex which failed
  # is not to be trusted.
  local interrupted
  interrupted="$(jq 'has("interruption")' "$work/unnumbered.json")" || exit 2
  [[ "$codex_status" == 0 || "$interrupted" == true ]] ||
    die "codex failed, so the verdict it left is not recorded"
  # The review is paid for by now: print it before anything else can fail.
  jq -r "$summary_program" "$work/unnumbered.json"
  echo

  # Whatever changed the checkout meanwhile, the reviewer's own experiments or
  # an edit made beside it, codex may have read it as part of the change. A
  # change undone before this point is not seen (see the usage above).
  local left
  left="$(git status --porcelain --untracked-files=all)"
  [[ "$(git rev-parse HEAD)" == "$head" && -z "$left" ]] || {
    printf '%s\n' "$left" >&2
    die "the checkout changed during the review, so the round reviewed no one commit and is not recorded"
  }

  push_record "$branch" "$head" "$work/unnumbered.json"
  echo "recorded as round $pushed_round of $branch at $ref_root/$branch/$pushed_round on $remote; transcript in $log"
  [[ "$interrupted" != true ]] || exit 3
}

# --- check --------------------------------------------------------------------

# What the rounds of BRANCH say of the change from MERGE_BASE to the tree WANT.
# It stops at the first which reviewed it, leaving that record in `scan_review`
# and its number in `scan_round`. Otherwise it says why each round did not, and
# leaves the last to waive the change in `scan_waiver` and `scan_waiver_round`,
# and the count of its interrupted reviews in `scan_interruptions`. That counts
# codex's sessions, not records. `scan_seen` counts the rounds, `scan_last` is
# the last one's number, and `scan_unchecked` counts those which git could not
# check.
scan_rounds() { # branch merge_base want
  local prefix="$ref_root/$1/" listing
  git fetch --quiet --prune "$remote" "+$prefix*:$prefix*" || die "cannot fetch $prefix* from $remote"
  listing="$(git for-each-ref --sort=version:refname --format='%(refname) %(objectname)' "$prefix")" ||
    die "cannot list $prefix*"

  # TARGET is the record's one parent, the reviewed commit. A round which git
  # cannot check (an object this clone lacks: a partial or shallow one) is counted
  # in SCAN_UNCHECKED, and the scan goes on to the next: any round which reviewed
  # the change passes it, and only when none did is an unchecked round an
  # error rather than a missing review.
  local ref object type raw target round record rbase rhead effort kind did session sessions=" " replayed status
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
    if [[ "$effort" != high && "$effort" != xhigh ]]; then
      echo "round $round: $did this change, but at $effort reasoning effort"
      continue
    fi
    if [[ "$kind" == interruption ]]; then
      session="$(jq -r .codex.session <<<"$record")"
      if [[ "$sessions" == *" $session "* ]]; then
        echo "round $round: records an interrupted review which an earlier round does"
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
    # The scratch repository which answers the questions below has no refs.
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
    # The interruptions which allow it are of the change as it was waived. They
    # need not replay onto a main which has moved since, though the waiver does.
    local waiver="$scan_waiver" waiver_round="$scan_waiver_round" waiver_want
    waiver_want="$(tree_of "$(jq -r .head <<<"$waiver")")"
    scan_rounds "$branch" "$(jq -r .base <<<"$waiver")" "$waiver_want" >/dev/null
    if ((scan_interruptions >= min_interruptions)); then
      local waived
      waived="WAIVED, not reviewed: round $waiver_round: $(jq -r .waiver.reason <<<"$waiver")"
      echo "$waived"
      # A workflow command, in which % is the one character of a line to escape.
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
