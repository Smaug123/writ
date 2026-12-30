#!/usr/bin/env bash
#
# Tests for codex-review.sh.
#
# Each test gets its own directory (a "world") with a bare `origin`, a clone of it on
# a feature branch, an empty home directory, and a fake `codex` that writes the same
# kinds of output and session logs as the real one. The tests run the real script.
# `check` runs in a fresh clone of `origin`, because that's what CI has.
#
# The last section checks that ci.yml runs `check` with enough history.

set -uo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
repo="$(cd "$here/.." && pwd)"
script="$here/codex-review.sh"
fails=0

assert_eq() { # name expected actual
  if [[ "$2" == "$3" ]]; then
    printf 'ok   - %s\n' "$1"
  else
    printf 'FAIL - %s\n    expected: [%s]\n    actual:   [%s]\n' "$1" "$2" "$3"
    fails=$((fails + 1))
  fi
}

mentions() { # haystack needle
  if grep -qF -- "$2" <<<"$1"; then echo yes; else echo no; fi
}

# Set up the cleanup only after mktemp succeeds, so that we never delete a directory
# that isn't ours.
tmp="$(mktemp -d)" && [[ -d "$tmp" ]] || {
  echo "cannot make a temporary directory" >&2
  exit 2
}
tmp="$(cd "$tmp" && pwd -P)" || exit 2
trap 'rm -rf "$tmp"' EXIT

# Ignore the developer's own Git configuration.
mkdir "$tmp/developer-home"
export HOME="$tmp/developer-home" GIT_CONFIG_NOSYSTEM=1
unset GIT_CONFIG_GLOBAL XDG_CONFIG_HOME

BRANCH=feat/one
NOISE="NOISE-MARKER-7f3a"

# The fake codex. FAKE_MODE chooses what goes wrong. FAKE_VERDICT and FAKE_EFFORT
# choose what the review says. If FAKE_ERROR is set, the review is cut off with that
# kind of error, and codex exits with FAKE_ERROR_STATUS.
write_fake_codex() { # path
  cat >"$1" <<'FAKE'
#!/usr/bin/env bash
set -euo pipefail
mode="${FAKE_MODE:-ok}"
usage() {
  echo "fake codex: unexpected arguments: $*" >&2
  exit 64
}
[[ "$1" == -C && "$(cd "$2" && pwd -P)" == "$(pwd -P)" ]] || usage "$@"
shift 2
[[ "$1" == review && "$2" == -c && "$3" =~ ^model_reasoning_effort=\"(high|xhigh)\"$ ]] || usage "$@"
# Report the effort we were asked for, unless the test overrides it.
effort="${FAKE_EFFORT:-${BASH_REMATCH[1]}}"
[[ "$4" == --base && "$5" =~ ^[0-9a-f]{40}$ ]] || usage "$@"
base="$5"
dir="$CODEX_HOME/sessions/2026/01/01"
mkdir -p "$dir"
n="$(($(cat "$CODEX_HOME/count" 2>/dev/null || echo 0) + 1))"
echo "$n" >"$CODEX_HOME/count"
session="$(printf '%08x-0000-0000' "$n")"
decoy="$(printf '%08x-dec0-0000' "$n")"
root="$(pwd -P)"
# Save the list of changed files that a reviewer would see.
git diff --name-only "$base" >"$CODEX_HOME/diffed"

verdict() { # correctness
  if [[ "$1" == "patch is correct" ]]; then
    jq -n --arg c "$1" '{findings: [], overall_correctness: $c,
      overall_explanation: "Nothing wrong.", overall_confidence_score: 0.9}'
  else
    local body="See $root/crates/x.rs and $HOME/elsewhere."
    [[ "${FAKE_BODY:-}" != standalone ]] || body="In $root. Under $HOME, or ($root)"
    jq -n --arg c "$1" --arg root "$root" --arg body "$body" '{
      findings: [{
        title: "[P2] Fix the thing",
        body: $body,
        confidence_score: 0.8, priority: 2,
        code_location: {absolute_file_path: "\($root)/crates/x.rs",
                        line_range: {start: 3, end: 4}}
      }],
      overall_correctness: $c,
      overall_explanation: "Broken in \($root)/crates/x.rs.",
      overall_confidence_score: 0.7}'
  fi
}

rollout() { # file parent correctness [error]
  local message
  message="$(verdict "$3")"
  case "$mode" in
    no-verdict) message=null ;;
    not-json) message='"The patch looks fine to me."' ;;
    wrong-shape) message="$(jq -n '{overall_correctness: "maybe", findings: [],
      overall_explanation: "Hard to say."} | tojson')" ;;
    *) message="$(jq -n --argjson v "$message" '$v | tojson')" ;;
  esac
  [[ -z "${4:-}" ]] || message=null
  {
    jq -cn --arg p "$2" '{type: "session_meta", payload: {parent_thread_id: $p,
      source: {subagent: "review"}, cli_version: "0.0.0-fake"}}'
    jq -cn --arg e "$effort" '{type: "turn_context",
      payload: {model: "fake-model", effort: $e}}'
    jq -cn --arg t "$NOISE" '{type: "response_item", payload: {type: "message", text: $t}}'
    jq -cn --argjson m "$message" --arg error "${4:-}" --arg root "$root" '{type: "event_msg",
      payload: ({type: "task_complete", last_agent_message: $m, duration_ms: 1234}
        + if $error == "" then {} else
            {error: {message: "Cut off in \($root)/f.txt.", codex_error_info: $error}} end)}'
    if [[ "$mode" == two-verdicts ]]; then
      jq -cn --argjson v "$(verdict "patch is correct")" '{type: "event_msg",
        payload: {type: "task_complete", last_agent_message: ($v | tojson), duration_ms: 1}}'
    fi
  } >"$1"
}

jq -cn --arg s "$session" '{type: "session_meta", payload: {id: $s, source: "exec"}}' \
  >"$dir/rollout-$n-parent.jsonl"
if [[ "$mode" != no-rollout ]]; then
  rollout "$dir/rollout-$n-review.jsonl" "$session" "${FAKE_VERDICT:-patch is incorrect}" "${FAKE_ERROR:-}"
fi
if [[ "$mode" == two-rollouts ]]; then
  rollout "$dir/rollout-$n-review-again.jsonl" "$session" "patch is correct"
fi
# Pretend that an unrelated review finishes at the same time with the opposite
# verdict. The output below mentions its session ID.
rollout "$dir/rollout-$n-decoy.jsonl" "$decoy" "patch is correct"

if [[ "$mode" == edits-tree ]]; then
  echo scribble >>f.txt
fi
if [[ "$mode" == renames-branch ]]; then
  git branch --move feat/renamed
fi
if [[ "$mode" == moves-head ]]; then
  git commit --quiet --allow-empty -m "the reviewer commits"
fi

cat <<OUT
OpenAI Codex v0.0.0-fake
--------
workdir: $([[ "$mode" == other-workdir ]] && echo /elsewhere || echo "$root")
model: fake-model
reasoning effort: $effort
$([[ "$mode" == headerless ]] || echo "session id: $session")
--------
user
changes against '$base'
exec
$NOISE
session id: $decoy
--------
$NOISE
codex
The summary, twice, as the real one prints it.
OUT
if [[ "$mode" == exits-nonzero ]]; then
  exit 1
fi
if [[ -n "${FAKE_ERROR:-}" ]]; then
  exit "${FAKE_ERROR_STATUS:-1}"
fi
FAKE
  chmod +x "$1"
}

commit() { # dir message
  git -C "$1" add -A
  git -C "$1" commit --quiet -m "$2"
}

# Create a world called NAME. `main` has one commit, and the clone is on BRANCH with
# one more commit.
world() { # name
  local w="$tmp/$1"
  mkdir -p "$w/home" "$w/codex-home/sessions" "$w/bin"
  write_fake_codex "$w/bin/codex"
  git init --quiet --bare -b main "$w/origin.git"
  git clone --quiet "$w/origin.git" "$w/work" 2>/dev/null
  git -C "$w/work" config user.name t
  git -C "$w/work" config user.email t@example.invalid
  git -C "$w/work" config commit.gpgsign false
  git -C "$w/work" checkout --quiet -b main
  printf 'l%s\n' 1 2 3 4 5 6 7 8 9 10 11 12 >"$w/work/f.txt"
  printf 'other\n' >"$w/work/g.txt"
  commit "$w/work" base
  git -C "$w/work" push --quiet origin main
  git -C "$w/work" checkout --quiet -b "$BRANCH"
  printf 'l%s\n' 1 2 3 4 5 6 7 8 9 '    ten' 11 12 >"$w/work/f.txt"
  commit "$w/work" change
  printf '%s\n' "$w"
}

# Run `codex-review.sh run` in the world W, with any extra environment variables given.
# Print its output, with the exit status on the last line. `review_args` holds the
# arguments for `run`. Codex's output goes to W/log.
review_args=()
review() { # w [VAR=value...]
  local w="$1"
  shift
  rm -f "$w/log"
  (
    cd "$w/work" &&
      env -u GITHUB_EVENT_NAME HOME="$w/home" CODEX_HOME="$w/codex-home" WRIT_CODEX="$w/bin/codex" \
        NOISE="$NOISE" "$@" bash "$script" run --log "$w/log" ${review_args[@]+"${review_args[@]}"} 2>&1
    echo "$?"
  )
}

status_of() { # output-with-status
  sed -n '$p' <<<"$1"
}

# Run `codex-review.sh check` as CI would, in a fresh clone of origin, comparing the
# pushed branch with origin's `main`. Print the exit status, or a message if the script
# never started. If `check_setup` is set, run that command in the clone first.
# `check_env` holds extra environment variables.
check_setup=""
check_env=()
check() { # w
  local w="$1" ci
  (
    if ! { ci="$(mktemp -d "$w/ci.XXXXXX")" &&
      git -C "$w/work" push --quiet --force origin "$BRANCH" 2>/dev/null &&
      git clone --quiet "$w/origin.git" "$ci" 2>/dev/null &&
      cd "$ci" && git checkout --quiet --detach "origin/$BRANCH" && eval "${check_setup:-:}"; }; then
      echo "the clone was not set up"
      exit
    fi
    env -u GITHUB_EVENT_NAME -u GITHUB_ACTIONS HOME="$w/home" ${check_env[@]+"${check_env[@]}"} bash "$script" check \
      "$BRANCH" "$(git rev-parse origin/main)" "$(git rev-parse "origin/$BRANCH")" >"$w/check.out" 2>&1
    echo "$?"
  )
}

records() { # w: how many review refs origin holds
  git -C "$1/origin.git" for-each-ref refs/reviews | wc -l | tr -d ' '
}

record() { # w round: the round's record
  git -C "$1/origin.git" cat-file commit "refs/reviews/$BRANCH/$2" | awk 'body { print; next } /^$/ { body = 1 }'
}

# --- run records a round --------------------------------------------------------

w="$(world records)"
head="$(git -C "$w/work" rev-parse HEAD)"
base="$(git -C "$w/work" rev-parse main)"
out="$(review "$w")"
assert_eq "a review is recorded" 0 "$(status_of "$out")"
assert_eq "as one ref" 1 "$(records "$w")"
assert_eq "which is a commit" commit "$(git -C "$w/origin.git" cat-file -t "refs/reviews/$BRANCH/1")"
assert_eq "whose one parent is the reviewed commit" "$head" \
  "$(git -C "$w/origin.git" log -1 --format=%P "refs/reviews/$BRANCH/1")"
assert_eq "and whose tree is that commit's" "$(git -C "$w/work" rev-parse "HEAD^{tree}")" \
  "$(git -C "$w/origin.git" rev-parse "refs/reviews/$BRANCH/1^{tree}")"
r="$(record "$w" 1)"
assert_eq "codex is asked for high effort by default" 0 "$(status_of "$out")"
assert_eq "the caller is reminded to leave the checkout alone" yes \
  "$(mentions "$out" "REMINDER: leave this checkout alone until the review finishes")"
assert_eq "the record names its round, branch, head and base" "1 $BRANCH $head $base" \
  "$(jq -r '"\(.round) \(.branch) \(.head) \(.base)"' <<<"$r")"
assert_eq "and the model, effort and session" "fake-model high 00000001-0000-0000 0.0.0-fake 1234" \
  "$(jq -r '"\(.model) \(.effort) \(.codex.session) \(.codex.cli_version) \(.duration_ms)"' <<<"$r")"
assert_eq "the verdict is the review's own, not the concurrent one's" "patch is incorrect 1" \
  "$(jq -r '"\(.verdict.overall_correctness) \(.verdict.findings | length)"' <<<"$r")"
assert_eq "a finding's path is relative to the checkout" "crates/x.rs 3 4 2" \
  "$(jq -r '.verdict.findings[0] | "\(.path) \(.line_range.start) \(.line_range.end) \(.priority)"' <<<"$r")"
assert_eq "its body does not say where the checkout or the home was" "See crates/x.rs and ~/elsewhere." \
  "$(jq -r '.verdict.findings[0].body' <<<"$r")"
assert_eq "the record holds no path of this machine" no "$(mentions "$r" "$tmp")"
assert_eq "the transcript is kept locally" yes "$(mentions "$(cat "$w/log")" "$NOISE")"
assert_eq "and is not in the record" no "$(mentions "$r" "$NOISE")"
assert_eq "nor printed" no "$(mentions "$out" "$NOISE")"
assert_eq "the verdict is printed" yes "$(mentions "$out" "patch is incorrect, 1 finding(s), fake-model at high effort")"
assert_eq "and where it was recorded" yes \
  "$(mentions "$out" "recorded as round 1 of $BRANCH at refs/reviews/$BRANCH/1")"
assert_eq "with its findings" yes "$(mentions "$out" "- [P2] Fix the thing — crates/x.rs:3-4")"

out="$(review "$w" FAKE_VERDICT="patch is correct")"
assert_eq "a second review is recorded" 0 "$(status_of "$out")"
assert_eq "as round 2" "2 patch is correct" \
  "$(record "$w" 2 | jq -r '"\(.round) \(.verdict.overall_correctness)"')"
assert_eq "beside round 1" 2 "$(records "$w")"

# --- run records nothing it cannot stand behind --------------------------------

refuses() { # name [VAR=value...]: `run` exits 2 and leaves no record; its output is left in `out`
  local name="$1" w
  shift
  nworld=$((nworld + 1))
  w="$(world "refuses$nworld")"
  out="$(review "$w" "$@")"
  assert_eq "$name: an error" 2 "$(status_of "$out")"
  assert_eq "$name: no record" 0 "$(records "$w")"
}
nworld=0
refuses "codex exits non-zero" FAKE_MODE=exits-nonzero
assert_eq "which is reported" yes "$(mentions "$out" "codex exited with status 1")"
refuses "the review ends without a verdict" FAKE_MODE=no-verdict
refuses "the verdict is prose" FAKE_MODE=not-json
refuses "the verdict has another shape" FAKE_MODE=wrong-shape
refuses "the review left no rollout" FAKE_MODE=no-rollout
refuses "the review left two rollouts" FAKE_MODE=two-rollouts
refuses "the rollout holds two verdicts" FAKE_MODE=two-verdicts
# The only session ID in the output is one quoted in the body, not in the header. That
# session's verdict was "patch is correct", so using it would be wrong.
refuses "the header names no session" FAKE_MODE=headerless
refuses "codex reviewed another directory" FAKE_MODE=other-workdir
refuses "the review moves HEAD" FAKE_MODE=moves-head
refuses "the branch is renamed during the review" FAKE_MODE=renames-branch
refuses "the checkout is edited during the review" FAKE_MODE=edits-tree

# Even if a review can't be recorded, print it and say what changed.
w="$(world scribbles)"
out="$(review "$w" FAKE_MODE=edits-tree)"
assert_eq "an unrecorded round's verdict is printed" yes "$(mentions "$out" "- [P2] Fix the thing — crates/x.rs:3-4")"
assert_eq "with the change that unmade it" yes "$(mentions "$out" " M f.txt")"

# The sessions directory can be a symlink.
w="$(world linkedsessions)"
mv "$w/codex-home/sessions" "$w/sessions-elsewhere"
ln -s "$w/sessions-elsewhere" "$w/codex-home/sessions"
assert_eq "a review is found through a symlinked sessions directory" "0 1" "$(status_of "$(review "$w")") $(records "$w")"

# The sessions directory doesn't exist until codex runs for the first time.
w="$(world freshhome)"
rmdir "$w/codex-home/sessions"
assert_eq "the first review in a new codex home is recorded" "0 1" "$(status_of "$(review "$w")") $(records "$w")"

w="$(world effort)"
review_args=(--effort xhigh)
review "$w" >/dev/null
review_args=(--effort medium)
out="$(review "$w")"
review_args=()
assert_eq "--effort xhigh reviews at xhigh" xhigh "$(record "$w" 1 | jq -r .effort)"
assert_eq "an effort the gate does not count is refused before codex runs" "2 1" \
  "$(status_of "$out") $(cat "$w/codex-home/count")"

w="$(world dirty)"
echo uncommitted >>"$w/work/g.txt"
out="$(review "$w")"
assert_eq "a dirty working tree is an error" 2 "$(status_of "$out")"
assert_eq "and codex is not run" no "$([[ -e "$w/codex-home/count" ]] && echo yes || echo no)"
assert_eq "and the transcript's file is not created" no "$([[ -e "$w/log" || -L "$w/log" ]] && echo yes || echo no)"
git -C "$w/work" checkout --quiet -- g.txt
out="$(cd "$w/work" && env -u GITHUB_EVENT_NAME HOME="$w/home" CODEX_HOME="$w/codex-home" WRIT_CODEX="$w/bin/codex" \
  NOISE="$NOISE" bash "$script" run --log "$w/log" 2>&1; echo "$?")"
assert_eq "so the same command succeeds once the tree is clean" 0 "$(status_of "$out")"

# If codex's output went into the checkout, codex would review it.
w="$(world loginside)"
review_args=(--log "$w/work/review.log")
out="$(review "$w")"
assert_eq "a transcript file the checkout would see is refused before codex runs" "2 no" \
  "$(status_of "$out") $([[ -e "$w/codex-home/count" ]] && echo yes || echo no)"
assert_eq "and the refusal leaves the checkout clean" "" "$(git -C "$w/work" status --porcelain)"
review_args=(--log "$w/work/g.txt")
out="$(review "$w")"
review_args=()
assert_eq "so is a tracked one, which is left as it was" "2 other" "$(status_of "$out") $(cat "$w/work/g.txt")"

w="$(world onmain)"
git -C "$w/work" checkout --quiet main
assert_eq "main is not reviewed" 2 "$(status_of "$(review "$w")")"

w="$(world detached)"
git -C "$w/work" checkout --quiet --detach
assert_eq "a detached HEAD is not reviewed" 2 "$(status_of "$(review "$w")")"

w="$(world nodiff)"
git -C "$w/work" checkout --quiet -b empty main
assert_eq "a branch with no change is not reviewed" 2 "$(status_of "$(review "$w")")"
assert_eq "and codex is not run for it" no "$([[ -e "$w/codex-home/count" ]] && echo yes || echo no)"

w="$(world symlinklog)"
ln -s "$w/work/f.txt" "$w/linklog"
review_args=(--log "$w/linklog")
out="$(review "$w")"
review_args=()
assert_eq "a symlinked transcript is refused" 2 "$(status_of "$out")"
assert_eq "and the file it points at is untouched" "l1" "$(sed -n 1p "$w/work/f.txt")"

# After a symlink, `..` means the parent of the directory that the symlink points to.
w="$(world dotdotlog)"
mkdir -p "$w/elsewhere/run" "$w/logs"
ln -s "$w/elsewhere/run" "$w/logs/current"
review_args=(--log "$w/logs/current/../transcript")
out="$(review "$w")"
review_args=()
assert_eq "a transcript past a symlink and .. is where the system puts it" "0 yes no" \
  "$(status_of "$out") $([[ -s "$w/elsewhere/transcript" ]] && echo yes || echo no) $([[ -e "$w/logs/transcript" ]] && echo yes || echo no)"

# The script also notices when a different path leads into the checkout, and it stops
# before running codex. It never overwrites an existing file.
ran() { [[ -e "$1/codex-home/count" ]] && echo ran || echo "not run"; }
w="$(world aliases)"
ln -s "$w/work" "$w/checkout-link"
review_args=(--log "$w/checkout-link/g.txt")
out="$(review "$w")"
assert_eq "a transcript through a symlinked directory to a tracked file is refused" "2 not run other" \
  "$(status_of "$out") $(ran "$w") $(cat "$w/work/g.txt")"
review_args=(--log "$w/checkout-link/new.log")
out="$(review "$w")"
assert_eq "so is a new file through a symlinked directory into the checkout" "2 not run" \
  "$(status_of "$out") $(ran "$w")"
assert_eq "which is not created" "" "$(git -C "$w/work" status --porcelain --untracked-files=all --ignored)"
ln "$w/work/g.txt" "$w/hardlink"
review_args=(--log "$w/hardlink")
out="$(review "$w")"
assert_eq "a hard link outside the checkout to a tracked file is refused" "2 not run other" \
  "$(status_of "$out") $(ran "$w") $(cat "$w/work/g.txt")"
printf 'keep\n' >"$w/existing"
review_args=(--log "$w/existing")
out="$(review "$w")"
assert_eq "an existing file outside the checkout is not overwritten" "2 not run keep" \
  "$(status_of "$out") $(ran "$w") $(cat "$w/existing")"
review_args=(--log "$w/missing-directory/new.log")
out="$(review "$w")"
assert_eq "a transcript in a directory which does not exist is refused" "2 not run" \
  "$(status_of "$out") $(ran "$w")"
review_args=(--log /dev/null)
out="$(review "$w")"
assert_eq "an existing device is refused" "2 not run" "$(status_of "$out") $(ran "$w")"
review_args=()

# `run` pushes only the review, even if the clone is configured to push more.
w="$(world onlyref)"
git -C "$w/work" config push.followTags true
git -C "$w/work" tag -a -m "work in progress" wip
out="$(review "$w")"
assert_eq "a round is recorded with push.followTags set" 0 "$(status_of "$out")"
assert_eq "and no tag is pushed with it" "" "$(git -C "$w/origin.git" for-each-ref refs/tags)"

# `git replace` in this clone doesn't affect what codex sees. Here it would make one of
# the two changed files look unchanged.
w="$(world replacedbase)"
echo changed >"$w/work/g.txt"
commit "$w/work" "change the other file too"
base_tree="$(git -C "$w/work" rev-parse "main^{tree}")"
disguise="$(git -C "$w/work" ls-tree main | sed "s/$(git -C "$w/work" rev-parse main:g.txt)/$(git -C "$w/work" rev-parse HEAD:g.txt)/" |
  git -C "$w/work" mktree)"
git -C "$w/work" replace "$base_tree" "$disguise"
out="$(review "$w")"
assert_eq "a checkout's replacement objects do not hide a file from the reviewer" "0 f.txt g.txt" \
  "$(status_of "$out") $(tr '\n' ' ' <"$w/codex-home/diffed" | sed 's/ $//')"

# --- an interrupted review is recorded as one -------------------------------------

w="$(world interrupted)"
head="$(git -C "$w/work" rev-parse HEAD)"
base="$(git -C "$w/work" rev-parse main)"
out="$(review "$w" FAKE_ERROR=cyber_policy)"
assert_eq "a review codex's content filter cut off has an exit status of its own" 3 "$(status_of "$out")"
r="$(record "$w" 1)"
assert_eq "and is recorded, with what was being reviewed" "1 $BRANCH $head $base fake-model high 00000001-0000-0000 1234" \
  "$(jq -r '"\(.round) \(.branch) \(.head) \(.base) \(.model) \(.effort) \(.codex.session) \(.duration_ms)"' <<<"$r")"
assert_eq "and codex's error, without this machine's paths" "cyber_policy Cut off in f.txt." \
  "$(jq -r '.interruption | "\(.kind) \(.message)"' <<<"$r")"
assert_eq "and no verdict" false "$(jq 'has("verdict")' <<<"$r")"
assert_eq "the caller is told" yes "$(mentions "$out" "the review was interrupted (cyber_policy)")"
assert_eq "an interrupted review does not pass the gate" 1 "$(check "$w")"
assert_eq "which reports it" yes "$(mentions "$(cat "$w/check.out")" "round 1: was interrupted while reviewing this change (cyber_policy)")"
review "$w" >/dev/null
assert_eq "a review which completes passes the gate all the same" 0 "$(check "$w")"

w="$(world interruptedquietly)"
assert_eq "an interruption is one whatever codex's exit status" "3 1" \
  "$(status_of "$(review "$w" FAKE_ERROR=cyber_policy FAKE_ERROR_STATUS=0)") $(records "$w")"

# Only the content filter counts as an interruption. For other errors, just try again.
refuses "the review ran out of usage" FAKE_ERROR=usage_limit_exceeded
refuses "an interrupted review edited the checkout" FAKE_ERROR=cyber_policy FAKE_MODE=edits-tree
refuses "an interrupted review moved HEAD" FAKE_ERROR=cyber_policy FAKE_MODE=moves-head
refuses "an interrupted review was of another directory" FAKE_ERROR=cyber_policy FAKE_MODE=other-workdir

# --- waive ------------------------------------------------------------------------

waive_env=()
waive() { # w [argument...]: as `review`, for `waive`; `waive_env` is extra environment
  local w="$1"
  shift
  (
    cd "$w/work" &&
      env -u GITHUB_EVENT_NAME HOME="$w/home" ${waive_env[@]+"${waive_env[@]}"} bash "$script" waive "$@" 2>&1
    echo "$?"
  )
}
interrupt() { # w [VAR=value...]
  local w="$1"
  shift
  review "$w" FAKE_ERROR=cyber_policy "$@" >/dev/null
}

w="$(world waived)"
out="$(waive "$w" --reason "no attempt was made")"
assert_eq "a change codex was never asked to review cannot be waived" "2 0" "$(status_of "$out") $(records "$w")"
interrupt "$w"
assert_eq "after one interruption the gate asks for a review" "1 yes" \
  "$(check "$w") $(mentions "$(cat "$w/check.out")" "codex-review.sh run")"
out="$(waive "$w" --reason "one attempt")"
assert_eq "nor can one interrupted once" "2 1" "$(status_of "$out") $(records "$w")"
interrupt "$w"
assert_eq "two interruptions do not pass the gate by themselves" 1 "$(check "$w")"
assert_eq "and the gate then points at the rules for a waiver, not at another review" "yes no" \
  "$(mentions "$(cat "$w/check.out")" "CLAUDE.md says") $(mentions "$(cat "$w/check.out")" "codex-review.sh run")"
for reason in "" "  " $'two\nlines' $'an\rother' $'esc\e[2K'; do
  out="$(waive "$w" --reason "$reason")"
  assert_eq "a reason of $(printf %q "$reason") is refused" "2 2" "$(status_of "$out") $(records "$w")"
done
assert_eq "so is none" "2 2" "$(status_of "$(waive "$w")") $(records "$w")"
out="$(waive "$w" --reason "Pat agreed: 100% stuck")"
assert_eq "one interrupted twice can" 0 "$(status_of "$out")"
head="$(git -C "$w/work" rev-parse HEAD)"
base="$(git -C "$w/work" rev-parse main)"
assert_eq "the waiver is recorded with its reason" "3 $BRANCH $head $base Pat agreed: 100% stuck" \
  "$(record "$w" 3 | jq -r '"\(.round) \(.branch) \(.head) \(.base) \(.waiver.reason)"')"
assert_eq "over the waived commit" "$head" "$(git -C "$w/origin.git" log -1 --format=%P "refs/reviews/$BRANCH/3")"
assert_eq "and claims no verdict" false "$(record "$w" 3 | jq 'has("verdict")')"
assert_eq "a waived change passes the gate" 0 "$(check "$w")"
assert_eq "which says that nothing reviewed it" yes "$(mentions "$(cat "$w/check.out")" "WAIVED, not reviewed: round 3")"
assert_eq "and why" yes "$(mentions "$(cat "$w/check.out")" "Pat agreed: 100% stuck")"
assert_eq "and does not say that it was reviewed" no "$(mentions "$(cat "$w/check.out")" "reviewed this change at")"
assert_eq "outside CI there is no annotation" no "$(mentions "$(cat "$w/check.out")" "::warning")"
check_env=(GITHUB_ACTIONS=true)
check "$w" >/dev/null
check_env=()
assert_eq "in CI there is one, escaped" yes \
  "$(mentions "$(cat "$w/check.out")" "::warning title=Codex review waived::WAIVED, not reviewed: round 3: Pat agreed: 100%25 stuck")"
out="$(waive "$w" --reason "again")"
assert_eq "a waived change is not waived twice" "2 3" "$(status_of "$out") $(records "$w")"

# The waiver still applies after a rebase, just as a review would.
git -C "$w/work" checkout --quiet main
printf 'other, moved\n' >"$w/work/g.txt"
commit "$w/work" "main moves"
git -C "$w/work" push --quiet origin main
git -C "$w/work" checkout --quiet "$BRANCH"
git -C "$w/work" rebase --quiet main
assert_eq "a rebase which keeps the change keeps the waiver" 0 "$(check "$w")"
echo more >>"$w/work/g.txt"
commit "$w/work" "a change after the waiver"
assert_eq "a commit after the waiver fails the gate" 1 "$(check "$w")"
out="$(waive "$w" --reason "still stuck")"
assert_eq "and the old interruptions do not let it be waived" "2 3" "$(status_of "$out") $(records "$w")"
interrupt "$w"
interrupt "$w"
assert_eq "nor does the old waiver cover it once it has interruptions of its own" 1 "$(check "$w")"
out="$(waive "$w" --reason "stuck again")"
assert_eq "it needs a waiver of its own" "0 0" "$(status_of "$out") $(check "$w")"

w="$(world waivedreviewed)"
interrupt "$w"
interrupt "$w"
review "$w" >/dev/null
out="$(waive "$w" --reason "I dislike the findings")"
assert_eq "a change with a completed review cannot be waived" "2 3" "$(status_of "$out") $(records "$w")"
w="$(world waivedthenreviewed)"
interrupt "$w"
interrupt "$w"
waive "$w" --reason "stuck" >/dev/null
review "$w" >/dev/null
check "$w" >/dev/null
assert_eq "a review after the waiver is what the gate reports" "yes no" \
  "$(mentions "$(cat "$w/check.out")" "round 4 reviewed this change") $(mentions "$(cat "$w/check.out")" "WAIVED")"

w="$(world waivedmedium)"
interrupt "$w" FAKE_EFFORT=medium
interrupt "$w"
assert_eq "an interruption at an effort the gate does not count is no evidence" 2 \
  "$(status_of "$(waive "$w" --reason "stuck")")"

# `check` counts the interruptions itself and doesn't rely on the waiver.
w="$(world unsupported)"
interrupt "$w"
interrupt "$w"
waive "$w" --reason "stuck" >/dev/null
git -C "$w/origin.git" update-ref -d "refs/reviews/$BRANCH/2"
assert_eq "a waiver without its interruptions does not pass the gate" 1 "$(check "$w")"
assert_eq "which says so" yes "$(mentions "$(cat "$w/check.out")" "round 3: waives this change, but only 1 interrupted")"

# Recording the same interrupted session twice counts as one interruption.
w="$(world repeated)"
interrupt "$w"
once="$(git -C "$w/origin.git" rev-parse "refs/reviews/$BRANCH/1")"
git -C "$w/origin.git" update-ref "refs/reviews/$BRANCH/2" "$once"
assert_eq "one interruption recorded twice is one" 2 "$(status_of "$(waive "$w" --reason "stuck")")"
interrupt "$w"
waive "$w" --reason "stuck" >/dev/null
assert_eq "to the gate too, which passes with another" 0 "$(check "$w")"
git -C "$w/origin.git" update-ref -d "refs/reviews/$BRANCH/3"
assert_eq "and not without" 1 "$(check "$w")"

# Somebody else could record a review just after `waive` has looked for one. Use a
# pre-push hook to make that happen.
w="$(world waiverace)"
interrupt "$w"
interrupt "$w"
cat >"$w/work/.git/hooks/pre-push" <<HOOK
#!/bin/sh
[ -e "$w/raced" ] || git --git-dir="$w/origin.git" update-ref "refs/reviews/$BRANCH/3" "refs/reviews/$BRANCH/1"
: >"$w/raced"
HOOK
chmod +x "$w/work/.git/hooks/pre-push"
assert_eq "a waiver is not recorded over a history it did not see" "2 3" \
  "$(status_of "$(waive "$w" --reason "stuck")") $(records "$w")"
assert_eq "and is when tried again" "0 4" "$(status_of "$(waive "$w" --reason "stuck")") $(records "$w")"

# If a clone doesn't have the commit that a review started from, `check` can't tell what
# was reviewed.
w="$(world unknownbase)"
review "$w" >/dev/null
reviewed="$(git -C "$w/work" rev-parse HEAD)"
unknown="$(record "$w" 1 | jq '.base = "0123456789012345678901234567890123456789"' |
  git -C "$w/work" commit-tree "$reviewed^{tree}" -p "$reviewed")"
git -C "$w/work" push --quiet --force origin "$unknown:refs/reviews/$BRANCH/1"
assert_eq "a round whose base is missing cannot be checked" 2 "$(check "$w")"
interrupt "$w"
interrupt "$w"
assert_eq "so nothing is waived beside it" "2 3" "$(status_of "$(waive "$w" --reason "stuck")") $(records "$w")"

# The interruptions still count after main moves. Here main gains half of the branch's
# change, and then edits that half.
w="$(world waivedrebases)"
echo theirs >"$w/work/g.txt"
commit "$w/work" "change the other file too"
interrupt "$w"
interrupt "$w"
move_main() { # w text: main's g.txt becomes TEXT, and the branch is rebased onto it
  git -C "$1/work" checkout --quiet main
  printf '%s\n' "$2" >"$1/work/g.txt"
  commit "$1/work" "main's g.txt is $2"
  git -C "$1/work" push --quiet origin main
  git -C "$1/work" checkout --quiet "$BRANCH"
  git -C "$1/work" rebase --quiet main >/dev/null 2>&1
}
move_main "$w" theirs
assert_eq "a change half of which has landed is waived" "0 0" \
  "$(status_of "$(waive "$w" --reason "stuck")") $(check "$w")"
move_main "$w" "theirs, later"
assert_eq "and stays so when the interrupted reviews no longer replay" "0 yes" \
  "$(check "$w") $(mentions "$(cat "$w/check.out")" "does not replay without conflict")"

# Once main contains the whole change, there is nothing left to review.
w="$(world landed)"
interrupt "$w"
interrupt "$w"
git -C "$w/work" push --quiet origin "$BRANCH:main"
assert_eq "a branch with no change is not waived" "2 2" "$(status_of "$(waive "$w" --reason "stuck")") $(records "$w")"

# Put a fake git in W/fakebin. It runs the real git, but if the command is COMMAND it
# prints at most LINES lines and then fails.
failing_git() { # w command lines
  mkdir -p "$1/fakebin"
  cat >"$1/fakebin/git" <<FAKEGIT
#!/usr/bin/env bash
export PATH='$PATH'
[[ "\$1" == '$2' ]] || exec '$(command -v git)' "\$@"
'$(command -v git)' "\$@" | sed -n '1,$3p'
exit 128
FAKEGIT
  chmod +x "$1/fakebin/git"
}

# The push succeeds, but the connection drops before we hear about it.
w="$(world lostanswer)"
failing_git "$w" push 0
assert_eq "a round whose push only seemed to fail is recorded once" "3 1" \
  "$(status_of "$(review "$w" FAKE_ERROR=cyber_policy PATH="$w/fakebin:$PATH")") $(records "$w")"
interrupt "$w"
waive_env=(PATH="$w/fakebin:$PATH")
assert_eq "and so is a waiver" "0 3" "$(status_of "$(waive "$w" --reason "stuck")") $(records "$w")"
waive_env=()

# The push succeeds, the connection drops, and then we can't list the refs either. The
# script must say that the review might have been recorded. It mustn't claim that it
# wasn't, or that somebody else recorded it, and it mustn't record it a second time.
w="$(world noanswer)"
mkdir -p "$w/fakebin"
cat >"$w/fakebin/git" <<FAKEGIT
#!/usr/bin/env bash
export PATH='$PATH'
if [[ "\$1" == ls-remote && -e '$w/pushed' ]]; then
  rm '$w/pushed'
  exit 128
fi
'$(command -v git)' "\$@" || exit
[[ "\$1" != push ]] || { : >'$w/pushed'; exit 128; }
FAKEGIT
chmod +x "$w/fakebin/git"
out="$(review "$w" FAKE_ERROR=cyber_policy PATH="$w/fakebin:$PATH")"
assert_eq "a round nobody can say was recorded is an error, and not repeated" "2 1" "$(status_of "$out") $(records "$w")"
assert_eq "which says that it may be there" yes "$(mentions "$out" "may have been recorded")"
interrupt "$w"
waive_env=(PATH="$w/fakebin:$PATH")
out="$(waive "$w" --reason "stuck")"
waive_env=()
assert_eq "so is such a waiver" "2 3 yes" \
  "$(status_of "$out") $(records "$w") $(mentions "$out" "may have been recorded")"

# If listing the refs fails partway, some reviews could be missing from the list.
w="$(world cutshort)"
interrupt "$w"
interrupt "$w"
waive "$w" --reason "stuck" >/dev/null
review "$w" >/dev/null
failing_git "$w" for-each-ref 3
check_env=(PATH="$w/fakebin:$PATH")
assert_eq "a history git could not list is an error" 2 "$(check "$w")"
check_env=()

# --- two writers ---------------------------------------------------------------

# Somebody else records round 1 after we've listed the rounds but before we push. Use a
# pre-push hook to make that happen.
w="$(world race)"
cat >"$w/work/.git/hooks/pre-push" <<HOOK
#!/bin/sh
if [ ! -e "$w/raced" ]; then
  : >"$w/raced"
  git --git-dir="$w/origin.git" update-ref "refs/reviews/$BRANCH/1" "\$(git --git-dir="$w/origin.git" rev-parse main)"
fi
HOOK
chmod +x "$w/work/.git/hooks/pre-push"
other="$(git -C "$w/origin.git" rev-parse main)"
out="$(review "$w")"
assert_eq "a lost race still records" 0 "$(status_of "$out")"
assert_eq "the other writer's round 1 is untouched" "$other" \
  "$(git -C "$w/origin.git" rev-parse "refs/reviews/$BRANCH/1")"
assert_eq "and this one is round 2" 2 "$(record "$w" 2 | jq -r .round)"
assert_eq "a round that is no record does not stop the gate" 0 "$(check "$w")"
assert_eq "which says so" yes "$(mentions "$(cat "$w/check.out")" "round 1: not a readable record")"

# If the push fails for another reason, report an error but still print the review.
w="$(world pushfails)"
printf '#!/bin/sh\nexit 1\n' >"$w/work/.git/hooks/pre-push"
chmod +x "$w/work/.git/hooks/pre-push"
out="$(review "$w")"
assert_eq "a refused push is an error, with no record" "2 0" "$(status_of "$out") $(records "$w")"
assert_eq "and the verdict is printed all the same" yes "$(mentions "$out" "- [P2] Fix the thing — crates/x.rs:3-4")"

# --- check ---------------------------------------------------------------------

w="$(world gate)"
assert_eq "an unreviewed branch fails the gate" 1 "$(check "$w")"
review "$w" >/dev/null
assert_eq "a reviewed branch passes" 0 "$(check "$w")"
assert_eq "and the gate reports the verdict without judging it" yes \
  "$(mentions "$(cat "$w/check.out")" "patch is incorrect, 1 finding(s)")"

echo more >>"$w/work/g.txt"
commit "$w/work" "a change after the review"
assert_eq "a commit after the review fails the gate" 1 "$(check "$w")"
assert_eq "which names the round that reviewed something else" yes \
  "$(mentions "$(cat "$w/check.out")" "round 1: reviewed")"
review "$w" >/dev/null
assert_eq "until it is reviewed too" 0 "$(check "$w")"

w="$(world whitespace)"
review "$w" >/dev/null
printf 'l%s\n' 1 2 3 4 5 6 7 8 9 '  ten' 11 12 >"$w/work/f.txt"
git -C "$w/work" commit --quiet --amend -a -m change
assert_eq "a whitespace-only change to the patch fails the gate" 1 "$(check "$w")"

w="$(world binary)"
printf '\000\001\002' >"$w/work/b.bin"
commit "$w/work" "a binary file"
review "$w" >/dev/null
assert_eq "a reviewed binary file passes" 0 "$(check "$w")"
printf '\000\001\003' >"$w/work/b.bin"
git -C "$w/work" commit --quiet --amend -a -m "a binary file"
assert_eq "a change to its bytes fails the gate" 1 "$(check "$w")"

# `main` changes somewhere else and the branch is rebased. The patch is the same, so
# the review still counts.
w="$(world rebase)"
review "$w" >/dev/null
git -C "$w/work" checkout --quiet main
printf 'l%s\n' ONE 2 3 4 5 6 7 8 9 10 11 12 >"$w/work/f.txt"
printf 'other, moved\n' >"$w/work/g.txt"
commit "$w/work" "main moves"
git -C "$w/work" push --quiet origin main
git -C "$w/work" checkout --quiet "$BRANCH"
git -C "$w/work" rebase --quiet main
assert_eq "a rebase which keeps the change keeps the review" 0 "$(check "$w")"
# `main` changes two lines away from the patch, which still applies cleanly.
git -C "$w/work" checkout --quiet main
printf 'l%s\n' ONE 2 3 4 5 6 SEVEN 8 9 10 11 12 >"$w/work/f.txt"
commit "$w/work" "main moves nearby"
git -C "$w/work" push --quiet origin main
git -C "$w/work" checkout --quiet "$BRANCH"
git -C "$w/work" rebase --quiet main
assert_eq "so does a rebase over a nearby change" 0 "$(check "$w")"
# `main` changes the same line, so the rebase has a conflict. Nobody has reviewed the
# resolution, so it needs a new review.
git -C "$w/work" checkout --quiet main
printf 'l%s\n' ONE 2 3 4 5 6 SEVEN 8 9 TEN 11 12 >"$w/work/f.txt"
commit "$w/work" "main changes the same line"
git -C "$w/work" push --quiet origin main
git -C "$w/work" checkout --quiet "$BRANCH"
git -C "$w/work" rebase --quiet main >/dev/null 2>&1
printf 'l%s\n' ONE 2 3 4 5 6 SEVEN 8 9 '    ten' 11 12 >"$w/work/f.txt"
git -C "$w/work" add f.txt
GIT_EDITOR=true git -C "$w/work" rebase --continue >/dev/null 2>&1
assert_eq "a rebase which conflicted needs a new review" 1 "$(check "$w")"

# A merge driver configured in the clone makes no difference. This one would resolve the
# conflict by taking the reviewed version.
w="$(world driver)"
git -C "$w/work" checkout --quiet main
echo 'f.txt merge=mine' >"$w/work/.gitattributes"
commit "$w/work" "a merge driver for f.txt"
git -C "$w/work" push --quiet origin main
git -C "$w/work" rebase --quiet main "$BRANCH"
review "$w" >/dev/null
git -C "$w/work" checkout --quiet main
printf 'l%s\n' 1 2 3 4 5 6 7 8 9 TEN 11 12 >"$w/work/f.txt"
commit "$w/work" "main changes the same line"
git -C "$w/work" push --quiet origin main
git -C "$w/work" checkout --quiet "$BRANCH"
git -C "$w/work" rebase --quiet main >/dev/null 2>&1
printf 'l%s\n' 1 2 3 4 5 6 7 8 9 '    ten' 11 12 >"$w/work/f.txt"
git -C "$w/work" add f.txt
GIT_EDITOR=true git -C "$w/work" rebase --continue >/dev/null 2>&1
without="$(check "$w")"
check_setup="git config merge.mine.driver 'cp %B %A'"
with="$(check "$w")"
check_setup=""
assert_eq "a clone's merge driver does not change the gate's answer" "1 1" "$without $with"

# Create a world where `main` changed the reviewed line, and the branch was rebased by
# resolving the conflict in favour of the reviewed version. The reviewed change doesn't
# apply cleanly to the new base, although a merge driver could make it look as if it
# does.
conflicted() { # name
  local w
  w="$(world "$1")"
  review "$w" >/dev/null
  git -C "$w/work" checkout --quiet main
  printf 'l%s\n' 1 2 3 4 5 6 7 8 9 TEN 11 12 >"$w/work/f.txt"
  commit "$w/work" "main changes the same line"
  git -C "$w/work" push --quiet origin main
  git -C "$w/work" checkout --quiet "$BRANCH"
  git -C "$w/work" rebase --quiet main >/dev/null 2>&1
  printf 'l%s\n' 1 2 3 4 5 6 7 8 9 '    ten' 11 12 >"$w/work/f.txt"
  git -C "$w/work" add f.txt
  GIT_EDITOR=true git -C "$w/work" rebase --continue >/dev/null 2>&1
  printf '%s\n' "$w"
}
w="$(conflicted isolation)"
assert_eq "a conflicted rebase fails the gate" 1 "$(check "$w")"
assert_eq "which says the change did not replay" yes \
  "$(mentions "$(cat "$w/check.out")" "does not replay without conflict")"
check_setup="git config merge.mine.driver 'cp %B %A' && echo 'f.txt merge=mine' >.git/info/attributes"
assert_eq "the clone's own attributes do not change the gate's answer" 1 "$(check "$w")"
check_setup="git config merge.mine.driver 'cp %B %A' && git config merge.default mine"
assert_eq "nor does its merge.default" 1 "$(check "$w")"
check_setup=""
check_env=(GIT_CONFIG_COUNT=2 GIT_CONFIG_KEY_0=merge.mine.driver "GIT_CONFIG_VALUE_0=cp %B %A"
  GIT_CONFIG_KEY_1=merge.default GIT_CONFIG_VALUE_1=mine)
assert_eq "nor configuration from the environment" 1 "$(check "$w")"
check_env=()
printf '[merge "mine"]\n\tdriver = cp %%B %%A\n[merge]\n\tdefault = mine\n' >"$w/home/.gitconfig"
assert_eq "nor the user's configuration" 1 "$(check "$w")"
rm "$w/home/.gitconfig"

# `git replace` in the clone doesn't change which files a commit is taken to have.
w="$(world replaced)"
review "$w" >/dev/null
echo more >>"$w/work/g.txt"
git -C "$w/work" commit --quiet --amend -a -m "another change"
# shellcheck disable=SC2016
check_setup='git fetch --quiet origin "+refs/reviews/*:refs/reviews/*" &&
  git replace "$(git rev-parse "origin/$BRANCH")" "$(git rev-parse "refs/reviews/$BRANCH/1^")"'
assert_eq "a clone's replacement of the head by the reviewed commit does not pass the gate" 1 "$(check "$w")"
check_setup=""

# Put a fake git in W/fakebin whose `merge-tree` fails if any argument is FAIL_ON, or
# always if FAIL_ON is empty. For anything else it runs the real git.
#
# It has to restore the original PATH when it does that, because /usr/bin/git on a Mac
# searches PATH itself and would find the fake one again. FAIL_ON is written into the
# script because codex-review.sh clears the environment for its scratch repository.
broken_git() { # w fail_on
  mkdir -p "$1/fakebin"
  cat >"$1/fakebin/git" <<FAKEGIT
#!/bin/sh
fail_on='$2'
tree=no fail=no
for a in "\$@"; do
  [ "\$a" != merge-tree ] || tree=yes
  [ -z "\$fail_on" ] || [ "\$a" != "\$fail_on" ] || fail=yes
done
[ -n "\$fail_on" ] || fail=yes
if [ \$tree = yes ] && [ \$fail = yes ]; then
  echo "fatal: simulated merge-tree failure" >&2
  exit 128
fi
PATH='$PATH'
export PATH
exec '$(command -v git)' "\$@"
FAKEGIT
  chmod +x "$1/fakebin/git"
}

# If git can't do the merge, report an error. Don't say that the change needs a review.
w="$(world brokengit)"
review "$w" >/dev/null
broken_git "$w" ""
check_env=(PATH="$w/fakebin:$PATH")
assert_eq "a replay which git cannot perform is an error" 2 "$(check "$w")"
check_env=()
assert_eq "which shows git's own complaint" yes \
  "$(mentions "$(cat "$w/check.out")" "simulated merge-tree failure")"
# If one review can't be checked but another one matches, the change passes.
first="$(git -C "$w/work" rev-parse HEAD)"
echo more >>"$w/work/g.txt"
commit "$w/work" "a change after the first review"
review "$w" >/dev/null
broken_git "$w" "$first"
check_env=(PATH="$w/fakebin:$PATH")
assert_eq "a later round passes the gate when an earlier round's replay fails" 0 "$(check "$w")"
check_env=()
assert_eq "which reports the round it could not check" yes \
  "$(mentions "$(cat "$w/check.out")" "simulated merge-tree failure")"

# Don't allow a waiver if a review that we can't check might cover the change.
w="$(world brokenwaive)"
review "$w" >/dev/null
first="$(git -C "$w/work" rev-parse HEAD)"
git -C "$w/work" commit --quiet --amend -m "the same change, in another commit"
interrupt "$w"
interrupt "$w"
broken_git "$w" "$first"
waive_env=(PATH="$w/fakebin:$PATH")
out="$(waive "$w" --reason "stuck")"
waive_env=()
assert_eq "a change is not waived when a round cannot be checked" "2 3" "$(status_of "$out") $(records "$w")"
assert_eq "which is the reason given" yes "$(mentions "$out" "could not be checked")"

# Similarly, if we can't check a review, don't say that the change is waived without
# review.
w="$(world brokenwaived)"
interrupt "$w"
interrupt "$w"
waive "$w" --reason "stuck" >/dev/null
git -C "$w/work" commit --quiet --amend -m "the same change, in another commit"
review "$w" >/dev/null
broken_git "$w" "$(git -C "$w/work" rev-parse HEAD)"
check_env=(PATH="$w/fakebin:$PATH")
assert_eq "a waiver does not pass the gate when a round cannot be checked" 2 "$(check "$w")"
check_env=()
assert_eq "and nothing is said to be waived" no "$(mentions "$(cat "$w/check.out")" "WAIVED")"
assert_eq "a clone which can check it finds the review" 0 "$(check "$w")"

# Counting the interruptions for a waiver can also fail. Report an error in that case.
# Don't say that there were too few interruptions.
w="$(world brokenevidence)"
base="$(git -C "$w/work" rev-parse main)"
interrupt "$w"
interrupt "$w"
waive "$w" --reason "stuck" >/dev/null
move_main "$w" moved
broken_git "$w" "$base"
check_env=(PATH="$w/fakebin:$PATH")
assert_eq "a waiver whose interruptions cannot be checked is an error" 2 "$(check "$w")"
check_env=()
assert_eq "and passes when they can" 0 "$(check "$w")"

# If a review is deleted from origin, a clone that fetched it earlier forgets it too.
w="$(world pruned)"
review "$w" >/dev/null
git -C "$w/work" push --quiet origin "$BRANCH"
local_check() { (cd "$w/work" && env -u GITHUB_EVENT_NAME HOME="$w/home" bash "$script" check >/dev/null 2>&1; echo "$?"); }
before="$(local_check)"
git -C "$w/origin.git" update-ref -d "refs/reviews/$BRANCH/1"
assert_eq "a round removed from origin no longer passes a clone which had it" "0 1" "$before $(local_check)"

# Making the same edit in a different place is a different change, even if the
# surrounding lines are the same.
w="$(world moved)"
git -C "$w/work" checkout --quiet main
block() { printf '%s\n' a b c "$1" d e f; }
{ block old; echo middle; block old; } >"$w/work/dup.txt"
commit "$w/work" "two alike blocks"
git -C "$w/work" push --quiet origin main
git -C "$w/work" checkout --quiet -B "$BRANCH" main
{ block new; echo middle; block old; } >"$w/work/dup.txt"
commit "$w/work" "change the first"
review "$w" >/dev/null
assert_eq "an edit to the first of two alike blocks is reviewed" 0 "$(check "$w")"
{ block old; echo middle; block new; } >"$w/work/dup.txt"
git -C "$w/work" commit --quiet --amend -a -m "change the second"
assert_eq "the same edit to the second is not" 1 "$(check "$w")"

w="$(world medium)"
review "$w" FAKE_EFFORT=medium >/dev/null
assert_eq "a review at medium effort does not pass the gate" 1 "$(check "$w")"
assert_eq "which says why" yes "$(mentions "$(cat "$w/check.out")" "at medium reasoning effort")"
review_args=(--effort xhigh)
review "$w" >/dev/null
review_args=()
assert_eq "one at xhigh does" 0 "$(check "$w")"

# Ignore reviews of a branch whose name starts with this one's, and commits whose message
# isn't a review.
w="$(world strays)"
review "$w" >/dev/null
reviewed="$(git -C "$w/origin.git" rev-parse "refs/reviews/$BRANCH/1")"
git -C "$w/origin.git" update-ref "refs/reviews/$BRANCH/x/1" "$reviewed"
git -C "$w/origin.git" update-ref -d "refs/reviews/$BRANCH/1"
reviewed_head="$(git -C "$w/work" rev-parse HEAD)"
junk="$(jq -n --arg head "$reviewed_head" '{schema: 1, head: $head, base: "--output=/dev/null", effort: "high"}' |
  git -C "$w/work" commit-tree "$reviewed_head^{tree}" -p "$reviewed_head")"
git -C "$w/work" push --quiet origin "$junk:refs/reviews/$BRANCH/junk"
git -C "$w/origin.git" update-ref "refs/reviews/$BRANCH/1" "$junk"
assert_eq "a stray ref and a malformed record review nothing" 1 "$(check "$w")"
assert_eq "the malformed one is reported" yes "$(mentions "$(cat "$w/check.out")" "round 1: not a readable record")"

# For a pull_request event, the branch, base and head come from the environment.
w="$(world event)"
review "$w" >/dev/null
git -C "$w/work" push --quiet origin "$BRANCH"
git clone --quiet "$w/origin.git" "$w/ci" 2>/dev/null
event_check() { # [VAR=value...]
  (
    cd "$w/ci" && env HOME="$w/home" GITHUB_EVENT_NAME=pull_request GITHUB_HEAD_REF="$BRANCH" \
      GITHUB_PR_BASE_SHA="$(git rev-parse origin/main)" \
      GITHUB_PR_HEAD_SHA="$(git rev-parse "origin/$BRANCH")" "$@" bash "$script" check >/dev/null 2>&1
    echo "$?"
  )
}
assert_eq "a pull_request event's branch, base and head are checked" 0 "$(event_check)"
assert_eq "a pull_request event without its head is an error" 2 "$(event_check GITHUB_PR_HEAD_SHA=)"
assert_eq "an unknown base is an error" 2 \
  "$(event_check GITHUB_PR_BASE_SHA=0123456789012345678901234567890123456789)"
assert_eq "another event has no pull request" 2 "$(event_check GITHUB_EVENT_NAME=merge_group)"

# --- check reads only what it can report -----------------------------------------

# Take the record for ROUND in the world W and try every single-field corruption of it:
# remove each value, or replace it with something of another type. `check` must either
# say that the record is unreadable or print what it really contains. It must never
# crash. If it passes, its output must exactly match what the jq program REPORT prints
# for that record. If REPORT rejects the record, `check` must not pass.
sweep() { # w round report name
  local w="$1" round="$2" good reviewed mutant commit out status want accepted=0 rejected=0 bad=0
  local report='def text: if type == "string" then . else error("not text") end; '"$3"
  git -C "$w/work" push --quiet origin "$BRANCH"
  reviewed="$(git -C "$w/work" rev-parse HEAD)"
  good="$(record "$w" "$round" | jq -c .)"
  while IFS= read -r mutant; do
    [[ "$mutant" != "$good" ]] || continue
    if ! commit="$(printf '%s\n' "$mutant" |
      git -C "$w/origin.git" -c user.name=t -c user.email=t@example.invalid commit-tree "$reviewed^{tree}" -p "$reviewed")" ||
      ! git -C "$w/origin.git" update-ref "refs/reviews/$BRANCH/$round" "$commit"; then
      # Skip this one, or we would test the previous record again.
      bad=$((bad + 1))
      echo "    a mutant was not recorded: $mutant"
      continue
    fi
    out="$(cd "$w/work" && env -u GITHUB_EVENT_NAME -u GITHUB_ACTIONS HOME="$w/home" bash "$script" check 2>&1)"
    status=$?
    if ((status == 0)) && want="$(jq -r "$report" <<<"$mutant" 2>/dev/null)" && [[ "$out" == "$want" ]]; then
      accepted=$((accepted + 1))
    elif ((status == 1)) && grep -q "^round $round: " <<<"$out" && ! grep -q null <<<"$out"; then
      rejected=$((rejected + 1))
    else
      bad=$((bad + 1))
      if ((bad <= 3)); then
        printf '    mutant: %s\n    status %s, output:\n%s\n' "$mutant" "$status" "$out"
      fi
    fi
  done < <(jq -c '[paths] as $ps | $ps[] as $p
    | (delpaths([$p]), setpath($p; null, 0, "x", [], {}, [0]))' <<<"$good" | sort -u)
  assert_eq "no record one edit from a good $4 breaks or misleads the report" 0 "$bad"
  assert_eq "and the sweep both accepts and rejects some" "yes yes" \
    "$( ((accepted > 0)) && echo yes || echo no) $( ((rejected > 0)) && echo yes || echo no)"
}
# These are the slowest tests, so run them in parallel, each in its own world. Each one
# exits with its number of failures.
# shellcheck disable=SC2030,SC2031
(
  fails=0
  w="$(world mutants)"
  review "$w" >/dev/null
  sweep "$w" 1 '"round 1 reviewed this change at \(.effort | text) reasoning effort:",
    "  \(.verdict.overall_correctness | text), \(.verdict.findings | length) finding(s)",
    (.verdict.findings[] | "  - \(.title | text)")' review
  exit "$fails"
) >"$tmp/sweep-review" 2>&1 &
sweeps=("$!:review")
for swept in 'waiver 3 "cyber_policy" .waiver.reason' 'interruption 1 .interruption.kind "stuck"'; do
  read -r kind round first reason <<<"$swept"
  # shellcheck disable=SC2030,SC2031
  (
    fails=0
    w="$(world "${kind}mutants")"
    interrupt "$w"
    interrupt "$w"
    waive "$w" --reason "stuck" >/dev/null
    sweep "$w" "$round" 'def kind: if . == "cyber_policy" then . else error("no kind") end;
      "round 1: was interrupted while reviewing this change (\('"$first"' | kind))",
      "round 2: was interrupted while reviewing this change (cyber_policy)",
      "WAIVED, not reviewed: round 3: \('"$reason"' | text)"' "$kind"
    exit "$fails"
  ) >"$tmp/sweep-$kind" 2>&1 &
  sweeps+=("$!:$kind")
done
for sweep in "${sweeps[@]}"; do
  # shellcheck disable=SC2031
  wait "${sweep%%:*}" || fails=$((fails + $?))
  cat "$tmp/sweep-${sweep#*:}"
done

# --- the branch a round is recorded against --------------------------------------

# Record the review under the branch's own name, even if it tracks a different branch.
w="$(world tracking)"
git -C "$w/work" push --quiet origin main:other 2>/dev/null
git -C "$w/work" fetch --quiet origin
for upstream in main other; do
  git -C "$w/work" branch --quiet --set-upstream-to="origin/$upstream"
  out="$(review "$w")"
  assert_eq "a branch tracking $upstream is recorded under its own name" "0 $BRANCH" \
    "$(status_of "$out") $(record "$w" "$(records "$w")" | jq -r .branch)"
done

# The arguments to `check` can be anything that git accepts as a revision.
w="$(world revnames)"
review "$w" >/dev/null
git -C "$w/work" push --quiet origin "$BRANCH"
git clone --quiet "$w/origin.git" "$w/ci" 2>/dev/null
assert_eq "check takes revision names for its base and head" 0 \
  "$(cd "$w/ci" && env -u GITHUB_EVENT_NAME HOME="$w/home" bash "$script" check "$BRANCH" origin/main "origin/$BRANCH" \
    >/dev/null 2>&1; echo "$?")"

# --- what codex found in this script ---------------------------------------------

# If `git status` fails, don't assume that the working tree is clean.
w="$(world status-fails)"
mkdir "$w/shim"
real_git="$(command -v git)"
cat >"$w/shim/git" <<SHIM
#!/usr/bin/env bash
for arg in "\$@"; do [[ "\$arg" != status ]] || exit 128; done
exec "$real_git" "\$@"
SHIM
chmod +x "$w/shim/git"
out="$(review "$w" PATH="$w/shim:$PATH")"
assert_eq "a git status that fails stops the review" "2 0" \
  "$(status_of "$out") $(records "$w")"

# Another `git fetch` in the same checkout can overwrite FETCH_HEAD just after `run` has
# fetched main. Here it would make the branch look as if it had no changes.
w="$(world fetch-race)"
mkdir "$w/shim"
cat >"$w/shim/git" <<SHIM
#!/usr/bin/env bash
"$real_git" "\$@" || exit
if [[ "\$1" == fetch && "\$*" == *refs/heads/main* ]]; then
  "$real_git" fetch --quiet . HEAD
fi
SHIM
chmod +x "$w/shim/git"
out="$(review "$w" PATH="$w/shim:$PATH")"
assert_eq "another fetch at the same time does not change what is reviewed" \
  "0 $(git -C "$w/origin.git" rev-parse main)" \
  "$(status_of "$out") $(record "$w" 1 | jq -r .base)"
assert_eq "and run leaves no refs behind" "" \
  "$(git -C "$w/work" for-each-ref refs/codex-review)"

# If codex ran at too low an effort, the review is recorded but `run` fails.
w="$(world uncounted)"
out="$(review "$w" FAKE_EFFORT=medium)"
assert_eq "a verdict at an effort the gate does not count is recorded, but fails" "2 1 yes" \
  "$(status_of "$out") $(records "$w") $(mentions "$out" "codex ran at medium reasoning effort although the script asked for high")"
out="$(review "$w" FAKE_EFFORT=medium FAKE_ERROR=cyber_policy)"
assert_eq "so does an interruption" "2 2" "$(status_of "$out") $(records "$w")"

# Remove the checkout and home directories themselves, not only paths inside them.
w="$(world standalone)"
out="$(review "$w" FAKE_BODY=standalone)"
assert_eq "a path which ends at the checkout or the home is not published" \
  "In the checkout. Under ~, or (the checkout)" \
  "$(record "$w" 1 | jq -r '.verdict.findings[0].body')"

# A record names its branch and round. Ignore it if it's stored anywhere else.
w="$(world misfiled)"
review "$w" >/dev/null
git -C "$w/origin.git" update-ref "refs/reviews/$BRANCH/2" "refs/reviews/$BRANCH/1"
git -C "$w/origin.git" update-ref -d "refs/reviews/$BRANCH/1"
assert_eq "a record under another round's name does not pass the gate" "1 yes" \
  "$(check "$w") $(mentions "$(cat "$w/check.out")" "it says it is $BRANCH/1")"

# If main and the branch have each merged the other, there are two merge bases. `run` and
# `check` must pick the same one.
w="$(world criss-cross)"
git -C "$w/work" checkout --quiet main
printf 'theirs\n' >"$w/work/h.txt"
commit "$w/work" theirs
# Give both commits the same date, so that git's choice depends only on argument order.
GIT_COMMITTER_DATE="$(git -C "$w/work" show -s --format=%cI "$BRANCH")" \
  git -C "$w/work" commit --quiet --amend --no-edit
theirs="$(git -C "$w/work" rev-parse HEAD)"
ours="$(git -C "$w/work" rev-parse "$BRANCH")"
git -C "$w/work" merge --quiet --no-edit "$ours"
git -C "$w/work" push --quiet origin main
git -C "$w/work" checkout --quiet "$BRANCH"
git -C "$w/work" merge --quiet --no-edit "$theirs"
printf 'more\n' >"$w/work/i.txt"
commit "$w/work" more
assert_eq "the histories crossed" 2 "$(git -C "$w/work" merge-base --all main "$BRANCH" | grep -c .)"
out="$(review "$w")"
git -C "$w/work" push --quiet origin "$BRANCH"
git clone --quiet "$w/origin.git" "$w/ci" 2>/dev/null
assert_eq "a change reviewed across crossed histories passes the gate" "0 0" "$(status_of "$out") $(
  cd "$w/ci" && env -u GITHUB_EVENT_NAME HOME="$w/home" \
    bash "$script" check "$BRANCH" origin/main "origin/$BRANCH" >/dev/null 2>&1
  echo "$?"
)"

# --- CI runs it -----------------------------------------------------------------

ci="$repo/.github/workflows/ci.yml"
job="$(awk '
  /^  codex-review:$/ { on = 1; print; next }
  on && /^  [A-Za-z0-9_-]+:$/ { exit }
  on { print }
' "$ci")"
assert_eq "ci.yml has a codex-review job running the gate" yes \
  "$(grep -qx "        ./scripts/codex-review.sh check" <<<"$job" && echo yes || echo no)"
assert_eq "the job fetches the history the diff needs" yes "$(mentions "$job" "fetch-depth: 0")"
assert_eq "the job checks out, and runs the gate, on pull requests only" 2 \
  "$(grep -cF "if: github.event_name == 'pull_request'" <<<"$job")"
# shellcheck disable=SC2016
assert_eq "the job passes the pull request's head" yes \
  "$(mentions "$job" 'GITHUB_PR_HEAD_SHA: ${{ github.event.pull_request.head.sha }}')"
assert_eq "the job is required" yes \
  "$(awk '/^  all-required-checks-complete:$/ { on = 1 } on' "$ci" |
    grep -qE '^    needs: \[(.*, )?codex-review(, .*)?\]$' && echo yes || echo no)"
assert_eq "CI runs this test" yes \
  "$(grep -qx "        ./scripts/codex-review.test.sh" "$ci" && echo yes || echo no)"

if ((fails > 0)); then
  printf '\n%d failure(s)\n' "$fails"
  exit 1
fi
printf '\nall passed\n'
