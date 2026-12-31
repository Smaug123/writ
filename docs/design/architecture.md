# writ — architecture (current state)

Use this guide to find the code that implements each subsystem and the
guarantees its callers rely on. Start with the [workspace crates](#2-workspace-crates)
or go straight to [the subsystems](#5-subsystems).

Update the relevant section in the same PR as a change to the architecture.
Keep the reasoning behind a change in a dated plan under `docs/plans/`.
The [design journals](#appendix-design-journals-historical) describe earlier
versions. The [refactoring backlog](../plans/2026-07-17-architecture-refactor-backlog.md)
covers proposed changes to the layout.

## 1. What writ does and whom it trusts

A coding agent asks `writd` for permission to perform an action. For
example, it can ask for write access to one GitHub repository. The daemon
checks policy, requests a short-lived installation token and records what
it granted in SQLite. The log tells you which credentials an agent
received. It cannot tell you everything the agent did with them.

Two rules apply throughout the broker.

1. **Record the request before acting.** For example, if the daemon
   stops while waiting for GitHub, the log still shows what was requested.
   A missing outcome leaves the result unknown.
2. **Treat an agent in a VM as untrusted.** A confined guest has no host
   mounts or direct internet access. It asks a broker for Git, Nix and
   model API operations. The broker checks the request even if the guest
   client already checked it. For a proposed push, that includes the
   repository, branch, commit ancestry and Git objects.

### The host account

Writ assumes a single operator. The account running `writd` controls the
configuration, signing key and audit database. Anyone who can open the
Unix socket can act as a trusted client. Protecting against a hostile
user on the same host lies outside this model.

The secret store, socket directory and bearer file checks help catch
accidental sharing. They check group and other permission bits
(`mode & 0o077 == 0`). They do not check ownership, walk all ancestor
directories or account for macOS ACLs. Keep those checks, but don't rely
on them to isolate local users. Ownership checks, ancestor walks and
`openat`-anchored descriptors are outside the scope of this design.

The host still has to choose paths safely when the input comes from a
guest. For example, `MirrorCacheKey` uses a SHA-256 digest for its path
component, and the host creates a UUID for each `AgentRunId`.

## 2. Workspace crates

| Crate | Role | Depends on |
|---|---|---|
| `writ-core` | Shared request, decision, permission and identity types, firewall model and process helpers. | — |
| `writ-vm-git` | Git and workspace requests exchanged by a guest and the broker. | `writ-core` |
| `writ-agent-run` | Prompts, output records and the code that runs an agent process. | `writ-core` |
| `writ-guest-init` | Plans the guest startup sequence. Its Linux executable prepares the VM before releasing the workload. | `writ-core` in tests only |
| `writ-vm-client` | Implements `writ-vm` commands inside the guest. | `writ-core`, `writ-vm-git`, `writ-agent-run` |
| `writ-audit` | Stores requests and outcomes in SQLite and upgrades the database schema. | `writ-core`, `writ-agent-run`, `writ-vm-git` |
| `writ` (root) | Builds `writd`, `writ`, `writ-vm` and the agent VM runner, PF helper and proof tools. | `writ-core`, `writ-agent-run` and, depending on features, `writ-vm-git`, `writ-vm-client`, `writ-guest-init` and `writ-audit` |
| `bailiff` | Uses writ to submit, review, decide on and implement plans. | `writ` |

All members except the root live under `crates/<package-name>/`.
Keep dependencies pointing in one direction. Bailiff calls writ. The
guest client can build without linking the host daemon. Section 5 shows
where to find each subsystem in the root crate.

## 3. Feature flags

- **`host`** (in `default`) — the daemon, CLI, and all host-side deps (SQLite,
  keyring, GitHub/JWT, hyper, compression), plus `reqwest` for its own outbound
  HTTP (GitHub minter, VM proxies) and `writ-vm-git` for the shared wire types.
- **`vm-client`** — the guest-side surface. The `writ-vm` binary builds with
  `--no-default-features --features vm-client` and must not pull in host deps.

The two surfaces are **disjoint**: `host` does not enable `vm-client`, and the
guest client is its own crate (`writ-vm-client`), pulled in only under the
`vm-client` feature — so a `--features host` build never compiles it or its
`reqwest`-for-guest. Host-dep-freedom is therefore a **crate-graph property**: a
host dependency creeping into the guest surface is a compile error, not a lint.
The shared host↔guest wire contract — the VM-git request/response types and the
broker/pre-warm env-var *names* — lives in `writ-vm-git`; the
`pub use writ_vm_git as vm_git` re-export is gated on `any(host, vm-client)` so
both surfaces get it.

`writ-vm-client` is a workspace member, so its tests run under the default
`cargo test`. `writ`'s own remaining vm-client surface is just the `writ-vm`
binary; CI exercises it with
`cargo test -p writ --no-default-features --features vm-client --lib --bins`.

## 4. Cross-cutting invariants

These hold across subsystems and are the reason to trust the whole:

- **Interpreter pattern, not traits.** `CapabilityRequest` is a discriminated
  union; `policy::decide` is a pure `match` producing a `Decision`; the shell
  then mints. Policy *inspects* request data, so it is a DU, not a `Backend`
  trait with a `mint()` method (`policy.rs:118`, `crates/writ-core/src/core/request.rs:11`).
- **Parse, don't validate, at every wire boundary.** Inbound messages carry
  `#[serde(deny_unknown_fields)]`; scalars are newtypes with fallible
  constructors (`TtlSeconds`, `Sha256Hex`, `NotesRef`, `PfInterface`,
  `GitObjectId`, `GitCommitSha`). Interior code receives proof, not promises.
- **Server-issued identity.** Session ids are minted by the broker
  (`SessionId::new()` at `server.rs:203`), never chosen by the client. Grant
  authority (`AuthorizedMint`, `policy.rs:52`) has private fields and no public
  constructor, so it cannot be forged outside the policy engine.
- **Transport auth = filesystem permissions.** The Unix socket's parent dir is
  forced/checked to `0700` and refuses group/world bits (`server.rs:823`). If
  you can open the socket, you are trusted — which is a safe thing to say
  because writ is single-operator (§1). There is no peer-credential check, and
  under that threat model there does not need to be one.
- **Two-phase, append-only audit.** The request row commits *before* any
  network mint; the outcome row follows, and the outcome is *total* — a grant, a
  mint failure, or a policy denial, all three recorded, so "a request row with no
  outcome" means one thing only: writ stopped mid-effect, which is what the boot
  scan reports. A minted token whose grant fails to record is never delivered.
  A DB at a higher/mismatched schema version than the binary is refused, not
  opened (correctness over availability).
- **Re-validation on the guest boundary.** Nothing the guest claims is trusted:
  the broker re-derives object graphs from bundle bytes, re-checks branch tips
  before and after replay, re-authorises repos against the session's grants,
  and reads guest-writable files with `O_NOFOLLOW` + fstat + byte caps.
- **One definition per safety-critical discipline.** Subprocess supervision and
  the hardened Git environment each have exactly one home, and
  `tests/shared_hardening_helpers.rs` scans the workspace to keep it that way.
  Spawning a child goes through `writ_core::process_spawn` (one
  transient-refusal classifier); bounding one goes through `process_supervisor`
  (timeout, byte caps, process-group SIGKILL); running `git` goes through
  `writ_core::git_env`'s recipe. The guard exists because duplication here is a
  *structural* defect no behavioural test can catch — two implementations is not
  a wrong answer, it only becomes a bug later when one is updated and the other
  is not. This was not hypothetical: five partial copies of the process
  discipline had accumulated, and the `GIT_CONFIG_*` recipe had been re-typed at
  eight sites, three of which silently omitted `GIT_CONFIG_COUNT=0`. Separately,
  the recipe was *documented* as neutralising `GIT_CONFIG_PARAMETERS` via
  `GIT_CONFIG_COUNT=0` and did not — git parses that variable on an independent
  path. Every production caller also calls `env_clear`, which strips it anyway,
  so no live hole existed there; the exposure was in test helpers, which layer the
  recipe over an inherited environment. `git_env` now names the variable
  explicitly, with a test that asks real `git` rather than trusting the
  reasoning — because a recipe that is only safe when callers happen to do
  something else as well is not a recipe you can reason about locally.

  **What these guards do and do not establish.** They ask "is this discipline
  defined twice?", which is not the same question as "is it applied everywhere?".
  A helper that simply never mentions the recipe passes all of them, and several
  did — including `writ-vm-client`'s four guest-side git runners, which
  `git_env`'s own module doc named as consumers while they ran git with no
  hardening at all. A sixth guard now flags any `git`-named helper that builds and
  runs a process `Command` without applying the recipe. That is still a
  name-keyed heuristic; the durable form of the invariant is a **construction
  boundary** — a type from which the only obtainable runnable git `Command` is a
  hardened one, so the recipe is enforced by construction rather than by the
  author remembering. `clean_git`'s `CleanGitInvocation` is the closest existing
  thing (it carries the recipe as validated `CleanGitEnv` values and is the
  guard's one recorded exemption); generalising it is not yet done.

---

## 5. Subsystems

Each subsystem below lists **Purpose · Lives in · Primitives · Guarantees ·
Invariants · Neighbours**. File:line pointers are entry points, not
exhaustive.

### 5.1 writ-core — the pure functional core

**Purpose.** The dependency-free foundation: writ's closed set of pure data
types, so editing the application layers doesn't recompile the core.
("Dependency-free" means no dependency on the rest of writ, not zero external
crates.)

**Lives in.** `crates/writ-core/src/core/` (nine submodules) plus four
low-level shared helpers (`bearer`, `git_env`, `process_spawn`, `telemetry`).
Re-exported from the root crate as `writ::core` (`lib.rs:37`).

Being the crate everything else depends on makes this the right home for
anything that must have exactly one definition workspace-wide, which is why
`git_env` (the hardened `GIT_CONFIG_*`/`HOME` recipe) and `process_spawn` (the
transient-spawn-refusal classifier) live here rather than beside their main
consumers: a copy in a crate the guest-side crates cannot reach is a copy those
crates will re-type.

**Primitives.** UUID newtypes via the `uuid_id!` macro — `SessionId`,
`RequestId`, `Jti`, `ApproveAttemptId` (`core/mod.rs:37`); `UnixMillis`
(`core/mod.rs:105`); `RepoRef`/case-folded `CanonicalRepoRef`
(`core/mod.rs:144`); `CapabilityRequest`/`GitHubRequest`
(`core/request.rs:11,22`); `PolicyDecision`, `GrantedScope`, bounded
`TtlSeconds` (≤ `GITHUB_INSTALLATION_TOKEN_MAX_SECONDS`=3600)
(`core/decision.rs`); `CredentialGrant` (deliberately omits the token string,
`core/grant.rs:10`); `CapabilitySet`; `Sha256Hex`; `NotesRef`;
`SshKeyFingerprint`/`SshSignature`; the entire Apple-container network model
(`AgentNetwork`, `Ipv4Cidr`, `PfRuleset`, `render_pf`) in `core/agent_vm.rs`;
and the `NetworkHealth` reachability enum (`core/network_health.rs`).

**Guarantees.** `core` is pure — no IO. The only host-only surfaces are
`process_spawn::spawn_async` and `git_env::apply_clean_git_config_async`, both
gated behind the crate's own `host` feature (which alone pulls in tokio); the
blocking twins of each are available everywhere, including `vm-client` builds.
`git_env` also guarantees the recipe is applied whole: `GIT_CONFIG_DENY_ENV` is
the complete config-source denial set (`GIT_CONFIG_NOSYSTEM=1`,
`GIT_CONFIG_GLOBAL=/dev/null`, `GIT_CONFIG_COUNT=0`, **and**
`GIT_CONFIG_PARAMETERS=` — the last is a separate channel git parses
independently of the count, so it needs its own entry), `CLEAN_GIT_CONFIG_ENV` is
that plus `HOME=/dev/null` plus `GIT_IMPOSED_CONFIG`, and tests assert the three
cannot drift apart. A caller needing a real `HOME` (nix fetching a flake input)
takes the denial set and supplies its own — never a subset. One test runs real
`git` under the recipe with injections on every channel and asserts none lands,
because the shape of the constant cannot tell you whether git honours it.

`GIT_IMPOSED_CONFIG` is the one part of the recipe that *asserts* configuration
rather than denying it: `maintenance.auto=false` and `gc.auto=0`, so no
`git maintenance run --auto --quiet --detach` outlives the command that spawned
it and keeps writing to `objects/`. writd reasons about the contents of the
repositories it owns — object graphs, ancestry, which refs exist — and a detached
process rewriting the store underneath that reasoning is the nonlocal effect this
codebase rejects. It also actually happened: a fixture that committed and then
cloned raced maintenance's transient `.tmp-<pid>-pack-*.idx` and got ENOENT.
`git fetch` is the live blast radius (the notes repo and the push staging store
both fetch; `notes add`, `hash-object -w` and `bundle unbundle` spawn nothing),
measured on git 2.54 rather than inferred.

Two consequences worth knowing. First, `CLEAN_GIT_CONFIG_ENV` is delivered
through the numbered `GIT_CONFIG_KEY_<n>` channel, so its `GIT_CONFIG_COUNT` is
the pair count and not `0`; that denies inherited pairs just as completely,
provided the recipe fills every slot below the count, which is what
`the_imposed_config_fills_exactly_the_slots_the_count_declares` pins. Second, the
denial set deliberately does *not* impose this: its callers are nix (operating on
caches writ does not own) and the guest's git inside the VM (whose filesystem
dies with the VM). Nor can the env channel reach a `receive-pack` — `git push`
strips `GIT_CONFIG_COUNT` for a local-transport child. Approve pushes into its
staging repository, so it turns off `receive.autogc` in that repository's own
config. Suppression does not remove writ's ability to
compact: the `*.auto` knobs gate only the uninvited run, and an explicit
`git gc` still packs. Writ now schedules that itself — see
`NotesRepo::compact_if_needed` below.

**Invariants.** Make-illegal-states-unrepresentable: `Metadata` requests carry a
one-variant `MetadataAccess::Read`; private constructors (`AgentNetwork::new`,
`CanonicalRepoRef`) carry proof; parse-don't-validate constructors reject bad
input (`PfInterface::new` rejects pf.conf metacharacters, `Ipv4Cidr::new`
rejects host bits, `TtlSeconds::new`). Load-bearing `deny_unknown_fields` on
`GitHubPermissions` and `CapabilitySet`.

**Neighbours.** Consumed by the root crate's host modules and by `writ-vm-git`.
`bailiff` does *not* depend on `writ-core` directly (it goes through `writ`).

### 5.2 Broker daemon — transport, protocol, sessions, policy, config

**Purpose.** The `writd` process: a single Unix-socket broker that opens/closes
sessions, runs each capability request through the pure policy chokepoint, mints
a short-lived token, and audits every step. It also hosts staged-push
approve/reject/reconcile and agent-run/agent-VM orchestration.

**Lives in.** `server.rs` (922 lines: transport, dispatch, connection handling)
plus `server/staged_push.rs` (1772: the list/show/reject/approve/reconcile
approval handlers) and `server/run_agent.rs` (543: both `RunAgent` arms — host
spawn and VM dispatch — and the signing/notes tail they share);
`server/` also holds the test submodules. `protocol/`
(`mod.rs` 534 for the `ClientMessage`/`ServerMessage` DUs + `views.rs` 246 for
the payload types they carry + `tests.rs` for the wire tests),
`broker_session.rs`, `broker_protocol.rs`, `policy.rs`,
`config/` (`mod.rs` 1375 + `audit_dir.rs` + `tests.rs`), `bin/writd.rs`,
`bin/writ.rs` (the
operator CLI verbs).

**Primitives.** Wire DUs `ClientMessage` (`protocol/mod.rs:38`, tagged +
`deny_unknown_fields`) and `ServerMessage` (`protocol/mod.rs:304`, tagged, not
`deny_unknown_fields` since outbound); `Decision`/`AuthorizedMint`
(`policy.rs:97,52`); config root `DaemonConfig` (`config/mod.rs`,
`deny_unknown_fields`): `github_apps`, `policy`, `agent_vm?`, `secret_store`,
`socket_path?`, `audit_db?`, `ui_http?`, `run_agent?`, `agent_run_log_root?`,
`max_concurrent_agent_runs?`, `max_pending_agent_runs?`.

**Agent-run concurrency.** One broker-wide `BrokerState::agent_run_slots`
(`AgentRunSlots`) carries *two* bounds, and they cover every way to start an
agent run: both `RunAgent` arms and `StartAgentRun`. One pair rather than one per
path — the paths differ in what a run costs (a child plus threads, or a whole VM)
but not in whose machine pays. Top-level config for the same reason as
`agent_run_log_root`: a VM-only daemon has no `run_agent` section and a host-only
one has no `agent_vm` section. Both are `NonZeroUsize` and both are rejected above
`Semaphore::MAX_PERMITS` during preflight, so neither a wedged daemon nor a
startup panic is reachable from a config value.

The two bounds answer different questions, and differ in what happens at the
edge:

* **How many runs execute** — `max_concurrent_agent_runs?`, default 2. Over it, a
  caller **queues**: an agent run is a minutes-long job dispatched by a workflow
  tool, so a delay beats a failure the caller must write retry logic around.
* **How far ahead writd accepts work** — `max_pending_agent_runs?`, default 64.
  Over it, a caller is **refused outright, at once**, with an error naming both
  fields and saying to retry later. So the most runs writd holds at all is the
  sum, and nothing is recorded for a refusal — there is no row claiming writd was
  asked to do a run it declined to take.

The asymmetry is the design, not an inconsistency. Queueing is only a delay while
the queue is finite; an unbounded one grows tasks, connections and buffered
prompts without limit, and its callers cannot tell being scheduled from being
forgotten. The depth bound is what makes "you will be served" checkable *before*
it is promised, so past it writd fails a request rather than making a promise it
cannot size. `AgentRunQueuePlace` makes this structural rather than remembered:
`AgentRunSlots` exposes no way to wait, so the only route to a slot is a place
obtained from `enqueue`, and a future caller that forgets the bound has nothing to
call.

**The two are counted as one admission, not as two populations.** The bound that
refuses is `limit + queue_limit` held together, from `enqueue` until the run ends
— execution included — and the concurrency limit then decides how many of the
admitted may run at a time. `AgentRunSlot` carries both permits so there is no way
to release one and forget the other. (Because the semaphore holds the sum, it is
the sum that is range-checked at preflight, not each field alone.)

The guarantee this buys is narrow, and stating it exactly matters because two
stronger-sounding versions are false: **writd refuses a run exactly when it is
already holding `limit + queue_limit` of them.** One `try_acquire` on one
semaphore, so no interleaving of concurrent callers can produce a refusal writd's
own accounting does not justify. It is *not* the claim that a free slot permit
implies a free admission — admitted runs that have not yet reached
`wait_for_slot` hold admission without yet holding the slots they are about to
take, so the slot count can read non-zero at the instant of a refusal. Those
slots are spoken for.

Two alternatives were tried, in successive rounds of Codex review, and both split
the decision into two steps that are not atomic together. Counting waiters in
their own semaphore and vacating the place once a slot was granted meant a run
passing through an *idle* slot still occupied depth in transit. Reserving the slot
inside admission (`try_acquire` the slot, fall back to a queue place) makes the
stronger claim instantaneously true in the quiet case, but with limits 1 and 1 two
requests can both find the slot full, the running run can then finish, the first
takes the sole queue place, and the second is refused with a slot now free.
Trading an exact guarantee for a stronger-sounding one a race can break is the
wrong way round.

The slot's *lifetime* differs by path, and that is the load-bearing part. A host
run ends when its handler returns, so a function-scoped permit is the run's
lifetime. A VM run does not: `StartAgentRun` has answered before the VM even
exists, so `complete_agent_run_session` hands the permit to the running session,
where it lives inside the `running` map's value and is released when the session
is removed — by construction rather than by remembering, since a missed release
is permanent and shrinks the bound for the daemon's lifetime.

*How long* a caller admitted to the queue then waits is unbounded, on every
path, and `AgentRunQueueFull` is the only thing writd will ever say about
capacity. It used to be per-path: `StartAgentRun` gave up after five minutes,
because its CLI has a 30-minute deadline of which the bootstrap may take 20, and
a permit granted after that would boot a VM whose session id reached nobody.
Answering that RPC *before* the start (below) removes the caller with the
deadline, and with it the reason to abandon a run writd has already named.
Refusals happen at `enqueue`, before the per-session lock is registered and
before any ids are handed out, so a rejected start leaves nothing behind.

**Interactive agents** (`cli/interactive.rs`). `writ agent interactive` uses
`StartAgentVm` with a guest command that prepares the workspace, saves its environment
to a file and then sleeps. The CLI starts the agent itself, by running
`container exec` in the operator's terminal. Apart from the commands that build images,
nothing else in the CLI runs `container` directly. The VM keeps running until the
operator stops it, so they can lose their terminal and use `writ agent attach` to go
back.

**`StartAgentRun` is accept-then-start.** `accept_agent_run_session` is not
`async`: it validates, mints the session and run ids, takes a place in the queue,
and returns. Dispatch answers `AgentRunAccepted { session_id, run_id }` from that
and returns the rest of the start as *data* — `Dispatched::after_reply`, an inert
description the socket loop performs by calling `begin_deferred_work` **after**
`write_all` has succeeded. `complete_agent_run_session` then waits for a slot,
opens the audit session, writes the workspace-bootstrap and `agent_run` rows, and
boots the VM, on a spawned task. The same task then waits for the run to end and stops
the VM, which frees its slot for the next run. A run ends when the guest reports a
result, or when somebody closes its audit session. There is no time limit. If the VM
can't be stopped, writd logs an error and tries again every minute.
Stopping a VM that has already been stopped succeeds. The guarantee is:

> writd starts nothing until it has sent the name of what it is starting.

Enforced by ownership, not discipline: the work is unreachable except through
`begin_deferred_work`, and a failed write drops the whole `Dispatched` — queue
place, registry entry and all — having started nothing.

That is what the previous shape could not offer. writd sits inside `dispatch` for
the whole handler and never sees the client's EOF, so a start completed after the
client gave up left a live, slot-holding VM findable only through `writ agent-vm
list`. Note the guarantee is about *sending*, not receipt: a successful
`write_all` puts bytes in the kernel, and no local mechanism can do better
without an acknowledgement round trip nobody has asked for. What it does close is
the case that actually happens — a client killed before writd answers now leaves
no VM at all.

Two consequences worth stating, because both are load-bearing:

* **Nothing is recorded at accept time**, so a lookup by the returned
  `session_id` finds nothing until the run actually starts. The obvious
  alternative — open the audit session early, so the caller's ids are durable
  immediately — would leave an open audit session with no VM behind it for the
  whole queue wait, and boot reconciliation is driven by the lifecycle state
  store (which a queued run has no record in), so a crash while queued would
  strand it open across restarts. Recording nothing keeps the audit log's claim
  true: a session row means writd started something.

  The price is that an accepted run is **not durable**. It lives in the daemon's
  memory — the spawned task and the accepted-run registry — until it starts, so a
  writd that exits while it is queued discards it, and the ids its caller holds
  then name nothing. That is consistent with what a restart does to runs that had
  already started (reconciliation tears every persisted agent VM down, below), so
  a restart loses queued and running runs alike rather than treating them
  differently. But it does mean "not found" cannot be read as "still coming"
  across a restart. Making an accepted run recoverable is a separate decision —
  it needs somewhere durable to put the prompt and both ids, and an answer to
  whether boot should *resume* such a run, which would be the first thing
  reconciliation ever started rather than destroyed.
* **A queued run is stoppable by name.** `stop_session` takes the accepted-run
  registration under the per-session lock, and `complete_agent_run_session` takes
  that same registration under that same lock before recording or booting
  anything. So either the start claims it — and the stop then blocks on the lock
  and tears down a real session — or the stop claims it and the start abandons.
  There is no ordering in which a stopped run still boots a VM. Cancelling *is*
  the whole stop for such a session: there is no state record, no audit session
  and no VM, so it returns success rather than falling through to a teardown that
  would report `NotFound`. Dropping the registration also wakes the queued start,
  so a stopped run gives its admission back on the next poll rather than when
  some unrelated run happens to finish — the stop does not wait for that poll, so
  a replacement submitted in the same breath can still be refused for capacity
  that is about to free. One scheduler tick, already scheduled, and the refusal
  says to retry; the two ways to close it are worse, and `stop_session_locked`
  records why.

  **How far that reaches, exactly.** Promptly, while the run is queued. Once the
  start claims its registration it holds the session lock through
  `start_session_after_audit_opened`, which includes the container invocations
  and a workspace bootstrap allowed 20 minutes, so a stop arriving then does not
  interrupt the start — it serialises behind it and tears down whatever the start
  produced. Correct, but slower than the CLI's 5-minute call timeout, so an
  operator can see their stop time out against a start that is still running.
  This is not new (`StartAgentVm` has always held the lock across its bootstrap);
  what is new is that a caller now holds the id early enough to try. Making an
  in-progress start interruptible is its own question — it applies to both start
  paths, and needs an answer for what a stop does to a half-built VM.

**Reporting a run's result.** `writd` stops a run's VM once the guest reports a
result or its session closes, and it waits for as long as that takes.

* `writ-vm agent run` keeps trying to report the result while the broker is away. It
  gives up only on an answer that won't change, such as a 426 for the wrong contract
  version. Another program might be using the port, so the guest checks that it has
  reached the broker before each attempt, and ignores replies without a `writ-broker`
  header.
* The guest command always ends with `writ-vm agent abandon`, in case the agent couldn't
  start or `nix develop` failed first. If the run has no result, the broker logs the
  guest's reason and closes the session. It doesn't record a result, because the agent
  may never have run, and `RunAgent` would sign that as the agent's work.

Once a session has closed, the broker accepts no new result for its run, but finishes
saving one that has already arrived.

Failures after the accept have nobody to return to, so they must be legible
afterwards: an error-level log line, plus — for anything downstream of the audit
session being opened — a closed session with an unpaired `agent_run` row, which
is this codebase's established reading of "this run did not complete".

A restart does not carry slots over, because boot reconciliation tears down every
persisted agent VM before writd serves. The exception is a VM that it can't tear down
(§5.5). Its agent may still be running, so it counts towards both limits, even if there
are now more runs than those allow (`AgentRunSlots::count_existing_run`). No new run is
accepted or started until enough of them have ended.

**Agent-run deadlines.** A host-spawned run may be bounded by
`run_agent.spawn_timeout_secs`. It is **absent by default and absent means
unbounded** — writ has no basis for guessing an agent's longest legitimate run,
and a wrong guess kills real work — so the default path is the plain blocking
`wait(2)` it has always been, not a deadline set to infinity. Zero is refused at
parse time rather than read as either "unbounded" or "immediately", since those
are opposites and absence already spells the first.

A run stopped this way is recorded `AgentRunTerminalStatus::TimedOut`, which
exists precisely so it is not recorded `Failed`: `Failed` means the agent ran to
completion and chose a non-zero code, and this ending is writ's decision, not the
agent's. The run is *paired* in the log — request and outcome both — because
writ knows exactly how it ended; contrast the VM arm, whose `RUN_AGENT_VM_TIMEOUT`
leaves the request unpaired because a guest that never uploaded an outcome leaves
writ with nothing truthful to record. Whatever the agent emitted before the kill
is still captured, minus anything left unflushed in the dead process's buffers.

**The deadline is a promise about the call, not about one of the things the call
waits on** — the same rule `process_supervisor` states for its own timeout. A
host run waits on three things, and all three are under it:

* **The prompt write.** It goes to its own thread, so waiting for the agent is
  the only thing the run blocks on. Written inline, a 1 MiB prompt to an agent
  that neither reads stdin nor exits blocks in `write(2)` against a 64 KiB pipe
  buffer and the deadline is never evaluated at all.
* **The agent.** Polled to the deadline, then its process group is signalled.
  Killing a pid reaches one process; any descendant inherits the stdout/stderr
  pipes, so the capture threads never see EOF. Measured: before the group kill, a
  fake agent that backgrounds a `sleep` kept a 500ms-deadline run pending past a
  60-second backstop. Real coding agents spawn subprocesses constantly, so
  without this the timeout would have been a bound in name only.
* **The stream drains.** The half a wait-shaped deadline cannot reach: when the
  agent exits promptly but leaves a descendant holding the pipes, the wait is
  *over*, so there is nothing left for it to fire on, and yet the run is not
  assembled until EOF. Reached by the sweep below, which runs before them.

Ordering is load-bearing: **observe, then kill, then reap**, the discipline
`writ_core::process_group` documents. A group kill is only safe while the leader
is unreaped, because the pgid *is* the leader's pid and a reaped pid can be
recycled onto a group writ does not own. So **every** run observes the agent's
exit with `waitid(WNOWAIT)` — blocking on the unbounded path, polled on the
bounded one — then sweeps the group, then reaps, and only then drains the
streams. The three steps are adjacent on purpose: the reap releases the pid and
with it the pgid, so it must follow the last thing that needs the group and
precede anything that can block for a long time. Draining is the latter — a
stream held open by a descendant outside the group has no bound — and leaving the
reap until after it would park a zombie for the length of the stall. That
primitive lives in `writ-core` rather than beside either caller because there are
now two of them in different crates, and its errno argument took three review
rounds to state.

Which ending gets recorded turns on **who ended the process**: an exit code means
the agent decided, even a moment past its deadline; `SIGKILL` *that writ sent* is
the timeout; any other signal is somebody else's doing and is recorded as the
failure it is. So a run whose agent finished and whose leftovers writ swept is
recorded as the agent's own outcome — writ stopped a descendant, not the run.

**Every run sweeps its group, deadline or no deadline.** The sweep happens once
the agent is gone, on the way to assembling the outcome, so a run that ends by
itself leaves no more behind than one writ stopped. Containment is not something
an operator should get only as a side effect of having configured a timeout, and
the unbounded path is the default. It also stops a finished run hanging on its
own leftovers: a descendant holding the pipes used to keep a run that had
completed in milliseconds open for that descendant's entire lifetime.

**One `killpg` is not atomic against `fork`.** The kernel walks the group's
members, and a member that forks after the walk has passed it hands its child the
pgid without the signal ever reaching that child. The child is then alive, in a
group writ believes it emptied, holding the stream pipes. This is not a corner
case at the moment writ signals: sweeping the instant the leader exits is exactly
when its subshell is likely to be mid-fork, and **one kill left a live descendant
in 32 of 80 measured trials**. So the sweep is repeated over a short window (0,
2ms, 10ms), which left 0 of 80. `SIGSTOP` first is not the fix and was measured
too: signal delivery is asynchronous, so a process with a stop pending still
completes the fork it had started.

Repetition narrows the race; it cannot close it, because nothing here freezes the
group. That is a bound on how *likely* an escape is, not a guarantee there is
none — the guarantee has to come from bounding the drain.

**State the guarantee precisely: a run tears down descendants that stay in the
agent's process group.** Two things leave that set. A descendant may call
`setsid`/`setpgid` and step out deliberately — one syscall. (Not merely
"anything that daemonises": plain `&` backgrounding stays in the group, and a
correctly-written daemoniser closes stdio as step two of the double fork, so the
ones that bite are those that escape *and* keep the inherited pipe.) Or it may be
forked in the window above and never signalled, which needs no cooperation at
all and is the likelier of the two. Either way it holds stdout or stderr and the
drains never see EOF.

**So the drain is bounded, and says when it was.** Once the sweep has run, every
legitimate writer is dead and EOF should follow within microseconds; the captures
are given `DRAIN_GRACE` (five seconds) beyond that, and a stream that still has
not ended is closed and flagged rather than waited on. The grace is measured from
the *sweep*, not from the run's deadline: tying it to the deadline would make a
run whose agent exited in a second but whose deadline was an hour away wait the
full hour, and would leave an unbounded run — equally vulnerable — with no bound
at all.

Stopping, rather than abandoning the thread, is the load-bearing part. An
abandoned reader goes on appending to the file after the outcome is recorded, so
the `byte_len` and `sha256_hex` in the row would describe something still
growing. Here the file is closed and synced before the summary is built, so the
row stays true of it — which is what makes the row checkable at all.

That gives a captured stream a **third** way to be incomplete, and it gets its
own flag rather than reusing `truncated`:

| flags | meaning |
| --- | --- |
| neither | drained to EOF; the file *is* the stream |
| `truncated` | the stream outran the capture cap; the remainder is past a bound writ chose |
| `stopped_at_deadline` | writ stopped reading; the remainder is **unknown and unbounded** |

Two flags rather than one three-valued field, because they are independent — a
stream can outrun the cap and *then* be cut short — and because the questions
differ: "did writ choose to keep less?" against "did writ stop listening?".

The drain reads *before* consulting the deadline, so an expired deadline never
costs bytes that were already sitting readable: the grace is wall clock, and a
thread descheduled past it must not record a complete run as cut short on
scheduling luck. That alone would hand the bound back to the writer, though — a
source that never yields a `WouldBlock` never reaches the check — so draining
past the deadline is allowed but capped at
`DRAIN_POST_DEADLINE_ALLOWANCE` (1 MiB, far more than a pipe's 64 KiB buffer).
A stream that hits that cap is by definition still being written, and is
recorded as cut.

**Both arms can produce it.** The guest runs the same `run_agent_process`, which
arms the drain deadline after *every* sweep and not only on runs given a
timeout, so `AgentRunStreamUpload` carries the flag. The broker cannot re-derive
it — nothing else in the upload implies it — and takes it on trust, which is
safe in the only direction it moves: the flag can make a stream look *less*
complete than it was and never more, so a hostile guest gains nothing by setting
it, and one that clears it is in the same position as one lying about
`byte_len`, already treated as a claim and checked against the retained bytes.
The field is `#[serde(default)]`, so an older guest binary decodes to `false` —
what such a guest would have meant.

The signed envelope does *not* keep the two apart, and deliberately so. It asks
one question — are these bytes the whole stream, or a prefix? — and both endings
answer "a prefix", so both set `*_truncated_at`. The case that forces this is a
stream cut at the deadline before reaching either cap: `truncated` is false and
the file is under the read-back cap, so without consulting `stopped_at_deadline`
the envelope would be signed as the complete output of a run whose output writ
merely stopped listening to.

The same fork race applies to `process_supervisor`'s group kill, which is
single-shot. Its consequence there is already bounded — that supervisor stops
waiting on an escaped descendant rather than hanging — so it is tracked rather
than changed here; and its kill runs in a `Drop` that may execute inside an async
executor, where the sweep's sleeps would block a runtime thread. That is why
`kill_process_group` stays single-shot and `sweep_process_group` is a separate,
blocking-only call.

`GuestReportedRunStatus` is the guest-facing half of the status enum, and it has
no `TimedOut`. A guest asserting that the broker stopped its run would give one
audit value two meanings, so the wire type simply cannot express it and
`"timed_out"` from a guest fails to deserialise.

**Entry points.** Accept loop `serve_broker_with_agent_vm` (`server.rs:843`,
task-per-connection) → `handle_connection` (`server.rs:662`) →
`dispatch_message_with_agent_vm` (`server.rs:189`, the big `ClientMessage`
match) → `dispatch_capability`/`request_capability` (`server.rs:438`); the
staged-push arms delegate to `server/staged_push.rs`.

**Guarantees.** Filesystem-permission transport auth (§4); two-phase audit
ordering (§4); each connection line is bounded (`MAX_LINE_BYTES`,
`server.rs:614`) with a 60s idle timeout.

**Invariants.** Server-issued session ids; policy exhaustiveness by `match`
(`decide`, `policy.rs:118`; `is_write`, `policy.rs:148`); config validated at
load (`deny_unknown_fields` throughout plus explicit `validate()`).

**Config validation accumulates.** Every config check runs on every boot and
the failures are reported together, rather than one per restart
(`config/accumulate.rs`). `Accumulator::record` stores a failure instead of
short-circuiting and hands back a `Failed` marker; `all_recorded!` +
`Accumulator::unpack` recover the values only when all of them are present.
`Errors<E>` is a **non-empty** report, always derived from an accumulator's own
error list, so "rejected with no reasons given" is unrepresentable. (`Failed`
is crate-private: it says *some* accumulator failed, not *this* one, and Rust
cannot bind a zero-sized witness to an instance without generative branding —
so `unpack` never trusts it for the report's contents.) Two rules shape where
the errors come from:

- A check whose own inputs failed is *skipped*, not reported, so an operator
  sees a root cause once instead of a cascade of its consequences.
- Nested reports flatten (`record_many` / `Errors::map_into`), so a bad
  `lifecycle` section cannot hide every fault in `vm_http`.

**Validation is planned, then executed.** `AgentVmHttpConfig::check` runs every
check that touches nothing and returns a `VmHttpPlan` — the validated runtime
config plus the directories that still need creating; `VmHttpPlan::materialize`
carries that out. This is the interpreter pattern applied to config, and it *composes*:
`AgentVmDaemonConfig::check` holds a `VmHttpPlan` inside an
`AgentVmDaemonPlan`, and `check_daemon_sections` holds that while it validates
`ui_http` and the shape of `agent_run_log_root`, so nothing is created until
every section — plus the daemon-level bind invariant, via
`AgentVmDaemonRuntimeConfig::check_bind_addr`, which takes the bare address so
it cannot hide behind an unrelated fault — has been checked. **No config
rejected on its text leaves debris.** That matters most for `work_root`, where
a directory created at the process umask (0755) would make
`validate_existing_work_root` refuse that path on every later boot too.

Once the text is known good, the two effectful steps — creating
`agent_run_log_root` and materialising the `agent_vm` plan — are independent, so
both run and both report into one accumulator: an unwritable log root must not
hide an unwritable `git_push_staging_root`. This is the one place where a
rejected config *can* leave a directory behind, and only one whose own creation
succeeded.

Inside `materialize` the work root is prepared first, and **every** root waits on
it, including one the operator named explicitly. Whether a named root is really a
descendant cannot be decided there — it need not exist yet, so it cannot be
canonicalised, and a lexical `starts_with` is case-sensitive and blind to
symlinks and `..`. Guessing permissively would mutate the filesystem for an
already-rejected config, since a rejected work root is often one that merely
*exists* with loose permissions and happily accepts `create_dir_all` of a child.
The cost is one extra round-trip when the work root and another root are both
broken; textual faults in those roots are unaffected, as `check` reports them
without gating on anything.

This split leaves one place an operator can still need two passes: once for what
the config says, once for what the filesystem permits.

**Known granularity limit.** Leaf constructors (`VmHttpNixCacheConfig::new`,
`VmGitPushBodyLimits::new`, the proxy configs, …) are still fail-fast, so each
counts as *one* check: setting two bad fields within a single constructor
reports only the first. The section-level tiering that cost a restart per
mistake is gone; per-field accumulation inside those constructors would mean
reworking them across `vm_http`, `writ-core`, and the lifecycle module.

`writd` calls `check_daemon_sections`, which validates `agent_vm`, `ui_http`,
and `agent_run_log_root` together, up front, before the socket bind, the
signing key, and the reconcile passes — so a bad `ui_http.bind` is reported
alongside everything else rather than after all of that succeeds.

`agent_run_log_root` is top-level rather than a `vm_http` key because neither
subsystem section can own it: `StartAgentRun` reaches the VM `RunAgent` arm
with no `run_agent` section configured, and a host-spawn-only daemon has no
`agent_vm` section. It defaults to `$XDG_DATA_HOME/writ/agent-runs` and is
created **owner-only** and probed at boot, via the `AgentRunLogRoot`
check/prepare pair — the same text-then-effect split the `vm_http` roots use,
as a type so that a raw relative path cannot reach
`AgentVmDaemonConfig::to_runtime_config`. 0700 is what makes the two effectful
steps order-independent: a log root named beneath a not-yet-existing
`vm_http.work_root` creates that parent at 0700, which is exactly what
`ensure_vm_http_work_root_private` demands, and it matches what the runtime
(`writ_agent_run`'s `ensure_private_dir`) enforces before every run. Its
default comes from the `config::default_paths` table like every other (see
"Default paths" below). Both `RunAgent` arms
write here: per-run `<root>/<run-id>/stdout.log` and `stderr.log`, pointed at
by `agent_run_outcome` rows. The host arm reaches it through
`RunAgentSpawnConfig.log_root`, which is non-optional — a spawn config with
nowhere to put streams describes a run that could start but never be audited.
The VM arm writes each file under a temporary name first
(`private_fs::create_whole_0600`), so if `writd` crashes while saving a guest's
output, the guest can send it again.

**Default paths.** Every location writ derives from the environment is a
`DefaultPath` entry in `config::default_paths` — the config file, the audit DB
(and its legacy sibling), the notes repo, the secret store, the agent-run log
root, the socket, the UI bearer file, the agent-VM work root and state dir.
Each entry names the XDG variable that owns it, the two suffixes, and the
config key that overrides it; `DefaultPath::resolve_from` is the one function
that turns an entry plus an environment into a path. Consumers outside the
crate declare their own entry (bailiff's repo) and resolve it with the same
code.

Resolution is **fallible, and refuses rather than guessing**. Two holes had
been copy-pasted into all nine resolvers: `var_os` returns `Some("")` for an
exported-but-empty XDG variable, so joining produced a *CWD-relative* path; and
an unset `HOME` fell back to `/tmp`. The second is not hypothetical on macOS,
which sets no `XDG_RUNTIME_DIR` — every macOS install already takes the `HOME`
branch for the socket and bearer file. It matters most for two entries: the
audit DB is consulted as a live authorisation oracle (`flake_provision` gates
guest access on `session_holds_grant_authorising`, over unsigned rows), so a
pre-created database fabricates *grants*, not just history; and writ performs
no peer-credential check, so whoever binds the socket path first *is* writd to
every client. Refusing was chosen over normalising because normalising moves
durable state — the exact silent-fork failure the legacy-audit-DB guard exists
to prevent — whereas refusing moves nothing and names both the variable and
the config key. Because `AUDIT_DB` and `LEGACY_AUDIT_DB` are entries in one
table resolved by one function, the guard can no longer probe a different base
directory than the one writd is about to open.

Resolving a path is **not** trusting it: nothing here checks directory
ownership, and the mode-only (`mode & 0o077 == 0`) checks guarding the secret
store, socket parent, and bearer file are bypassable by a macOS ACL, which
`st_mode` does not reflect. That is a separate, still-open question.

**The connection's version handshake.** The first line on every host-socket
connection is a `ClientMessage::Hello` declaring `HOST_PROTOCOL_VERSION`;
`server::handshake::admit` is a pure `(state, message) -> Admission` and
`Dispatch` is unreachable from `AwaitingHello`, so **nothing is acted on before
the peer has said what it speaks**. It is an exact-match assertion, not a
negotiation of a common subset: `writ` and `writd` are one build, so the only
question worth asking is "are these the same build?".

Two details are load-bearing and easy to get backwards:

- **The refusal is `ServerMessage::Error`, never a new variant.**
  `ServerMessage` is `#[serde(tag = "type")]`, so an unknown tag is a
  deserialization error at the peer — a refusal the refused peer cannot parse is
  the original bug wearing a different name. `Error` is the one variant every
  version has understood. (`HelloAccepted` *is* a new variant, and safely so:
  only a client that sent `Hello` can receive it.)
- **The client must not pipeline its request behind the `Hello`.** A daemon too
  old to know `Hello` answers `Error` and *keeps reading*, so a pipelined
  request would be dispatched by exactly the daemon that just failed the
  handshake. Both clients pay a full round trip for the handshake instead;
  `writ_client::tests::an_old_daemon_is_refused_before_the_request_is_written`
  drives a pre-handshake stub and asserts it received one line.

What this does *not* buy is stated where the constant is: it protects the
**next** breaking change, not the one already shipped. An old `writ` binary
never sends a `Hello`; what changes is that it is refused cleanly instead of
being served half an operation — which is what #21's `AgentRunStarted` →
`AgentRunAccepted` rename did to it, booting a VM whose name the caller could
not read.

The test stubs that stand in for writd (bailiff has two, `writ_client` a third)
call the exported `server::answer_host_handshake` rather than re-implementing
the server half, so a stub cannot accept a version writd would refuse.

**Neighbours.** Calls audit, credential minting, the git pipeline
(staged-push), and the VM sandbox (`AgentVmDaemon`). Called by the `writ` CLI
over the socket; guests reach the *separate* `vm_http` surface (§5.6), not this
one.

**Current-state note.** The host transport is still line-delimited JSON over a
Unix socket, as `broker.md` describes — but that doc's "add HTTP later"
prediction has landed as *three* additional transports it never documents: the
guest-facing `vm_http` HTTP listener (§5.6), the read-only `ui_http` JSON API
(§5.10), and a broker-in-VM mode (`writd broker`, `broker_entrypoint.rs`) that
binds a fixed TCP port and negotiates `BROKER_PROTOCOL_VERSION` via a
ready-file handshake (§5.5). The staged-push approval subsystem and the
run-agent orchestration have been split into `server/staged_push.rs` and
`server/run_agent.rs`; `server.rs` is now ~880 lines of transport, dispatch, and
connection handling — the shared output-capture helper (`capture_stream_capped`,
also used by `agent_vm_daemon::materialize`) stays at the module root.

### 5.3 Credential minting & secrets

**Purpose.** Mints short-lived, narrowly-scoped GitHub App installation tokens;
produces SSHSIG commit/run signatures; brokers ChatGPT/OpenAI OAuth for model
proxying; and stores the few long-lived secrets those flows need.

**Lives in.** `github.rs` (1832), `signing.rs`, `git_commit_sign.rs`,
`openai_chatgpt_auth.rs`, `secret/` (`mod.rs`, `file.rs`, `keyring_store.rs`).

**Primitives.** Per-`AgentKind` App registry `GitHubAppRegistryConfig`
(`github.rs:88`, non-empty by construction); `MintRequest`/`MintResponse`
(`github.rs:636`); `MintedToken` with redacting `Debug` (`github.rs:148`);
`SecretStore` trait + `FileSecretStore`/`KeyringSecretStore`
(`secret/mod.rs:94`); `WritSigningKey`/`WritVerifyingKey` (`signing.rs:82,269`);
redacting OAuth `ChatgptAuthBundle`/`ChatgptTokens` (`openai_chatgpt_auth.rs`).

**Entry points.** `GitHubMinter::mint_for_agent` (`github.rs:278`);
`WritSigningKey::sign`/`sign_commit` (`signing.rs:127`); `git_commit_sign`
canonical-commit signing (`git_commit_sign.rs:117`);
`ChatgptOauthAuthority::current_headers` (`openai_chatgpt_auth.rs:525`).

**Guarantees.** Token TTL bounded at mint (reject if GitHub's `expires_at`
exceeds `issued_at + ttl + 60s`, `github.rs:477`); the raw token is **never
persisted** — only the `CredentialGrant` record is. GitHub failures collapse to
`MintError::ApiError` with a truncated body.

**Invariants.** JWT is RS256, `iat` backdated 60s, `exp = now+8min` under
GitHub's 10-min ceiling; scope is narrowed in the POST body to a single repo +
exact permissions, then **echo-verified** against GitHub's response
(owner/repo-set/permissions equality, `github.rs:345,427,454`). The
`SecretStore` is the only long-lived-secret home. Outbound HTTP clients that
carry a live secret refuse redirects so a 3xx `Location` can't exfiltrate it
(ChatGPT refresh client, `openai_chatgpt_auth.rs:395`; and the shared VM proxy
client, §5.6).

**Neighbours.** Held by `BrokerState` (`server.rs:94`); called by the
capability path and staged-push promote; signing consumed by the git pipeline;
OAuth headers consumed by the VM model proxies.

**Current-state note.** `broker.md` describes a *single*-App minter; it is now a
per-`AgentKind` registry, and commit/run SSHSIG signing and full ChatGPT OAuth
rotation are new since that doc.

### 5.4 Audit log & boot reconciliation

**Purpose.** The SQLite system-of-record for *all* broker activity — sessions,
requests, grants/mint-failures, and every effect path (git-push, proxies,
nix-cache, flake-provision, agent runs). Complete by construction (§4).

**Lives in.** The `writ-audit` crate (`lib.rs`, `schema.rs`, `migrations/`,
`session.rs`, `grant.rs`, `git_push.rs` + `git_push/`, `agent_run.rs`,
`proxy_table.rs`, `nix_binary_cache`-audit `nix_cache.rs`, `flake_provision.rs`,
`effect_table.rs`, `effect_scan.rs`, …), re-exported as `writ::audit`. Its
boot-time reconciler, `boot_reconcile.rs`,
stays in `writ` — it *drives* the audit DAOs but also needs the git pipeline
(`git_push_staging`), so it is an orchestrator, not audit storage.

**Primitives.** `AuditLog { conn: Mutex<Connection> }`
(`writ-audit/src/lib.rs`); refuse-to-open errors
`SchemaTooNew`/`SchemaHistoryMismatch` (same); `Migration { version, name, sql }`
+ `MIGRATIONS` (`writ-audit/src/schema.rs:38,57`); generic proxy row types
(`proxy_table.rs`); git-push state enums (`writ-audit/src/git_push.rs`); the
approve-attempt state machine (`writ-audit/src/git_push/approve_attempt.rs`, see
below); `ReconcileReport`
(`boot_reconcile.rs:55`). The generic two-phase audit-pair guard
(`effect_table.rs`) is the emerging spine of the "complete by construction"
work: `EffectAuditTable` describes any `(request, outcome)` table pair, and the
`RecordedRequest` guard makes the pair the only expressible write —
`begin_effect` records the request row (session-open-checked) and returns a
`#[must_use]` guard whose `complete` records the matching outcome (refusing one
whose key disagrees); `record_effect_coalesced` writes both in one commit for the
authority-free Nix-cache serve and for locally-generated proxy responses (a
denial, an unsupported route), which perform no IO. The shared open-session check
lives once in `validation::check_session_open`. The VM-HTTP driver (§5.6) has
adopted the guard, and for the four tables it fully owns — both model proxies,
Nix-cache, flake-provision — the unguarded half-pair writers are now `#[cfg(test)]`,
so **the guard is the only way production code can write those tables**. The two
that keep public unpaired writers do so for stated reasons: `git_push` (boot
reconciliation appends an outcome for an orphaned carrier) and `agent_run` (the
VM arm mints the request row at run launch, and the outcome arrives later over
the guest's HTTP surface — see the outcome-only shape in §5.6).

**The host mint is an effect table too, and it is the multi-outcome precedent.**
`HostMintAuditTable` (`grant.rs`) pairs the `request` table with a
`mint_outcome` **view** over three physically different tables: `grant_log` (a
credential was issued), `mint_failure` (the backend refused), and `mint_denied`
(policy refused, schema 11). Its outcome slot is therefore a DU,
`HostMintOutcome`, rather than one row shape. Two things follow, and both are
the pattern any future multi-outcome effect should copy:

- *Keep one precise table per ending.* A grant carries a jti, a scope and an
  expiry; a failure carries an error; a denial carries a reason. Collapsing them
  into one wide table with mostly-NULL columns would trade three exact shapes
  for one that permits nonsense.
- *Union them into a view whose only obligation is to expose the join column.*
  The guard, the boot scan, and the Stage-0 oracle then need to know nothing
  about the fan-out — `OUTCOME_TABLE` becomes a *logical* name, and every
  existing one-pair query keeps working unchanged.

`mint_denied` is what made this expressible at all. Before it, a denied request
wrote a `request` row and no outcome, so "unpaired" meant "denied" far more
often than "writd stopped mid-mint" — which is why the mint could not join the
boot scan, and why `PlainRoute::GitClone` (§5.6) had to be documented as
"audited, but elsewhere". A denial is a *row* rather than the guard's `abandon`
escape hatch because it is a truthful outcome and the common case; `abandon` is
for the rare ending no outcome can honestly describe, and routing denials
through it would put a dangling row in the log for every refused request.

The mint's half-pair writers (`record_pre_mint` / `record_grant` /
`record_mint_failure`) are `#[cfg(test)]`, like the four VM-HTTP tables': the
only production path is `begin_effect` + `complete`, held across the mint by
`server::request_capability`. That function is the mint's *driver*, in the sense
`broker_effect` (§5.6) is the VM-HTTP one; it is separate because
`broker_effect` is shaped around a `VmHttpResponse` and is `vm_http`-private,
while the mint also answers the host Unix socket. What the two share is
`RecordedRequest`, which is the part that carries the guarantee.

One asymmetry is deliberate. A failure to record the *grant* withholds the token
(delivering an unrecorded credential would break "no unaudited grant"); a
failure to record the *denial* still answers `Denied`. Nothing is conferred by a
denial and the decision itself is already durable in `request.decision_json`, so
answering `Error` would trade a true answer for a false one without making the
log any more complete. The write failure is logged on
`AUDIT_WRITE_FAILURE_TARGET` and the dangling row is left for the boot scan.

The host arm records the agent kind its `run_agent.spawn_agent_kind` config
declares, not the one the caller's session declares, and refuses a session that
disagrees. The arm spawns exactly one binary and the operator who chose it is
the only party who knows what it is; a caller's kind is a guess about a
daemon-side configuration it cannot see (bailiff's `--agent` defaults to
`claude` regardless). Neither value is checkable against the binary, but only
one is written by someone in a position to know — and the refusal matters
because the session's kind is not inert: it routes credential mints to a GitHub
App, so a mismatch would mint as one agent and execute as another. The VM arm
has no such gap: there the kind *builds* the guest command.

`agent_run` is the one table used in *both* guard shapes, because its two arms
genuinely differ. The VM arm spans two processes and two lifecycle events, so
it is outcome-only: launch writes the row, the outcome endpoint `resume_effect`s
it. The host-spawn arm performs the whole run inside one handler, so it is
ordinary two-phase — `begin_effect` before the child starts, `complete` with
the capture's outcome, `abandon` when the run cannot report one truthfully (an
unspawnable command, a stream that could not be captured). Both leave an
unpaired row in that last case, which is what an unfinished run looks like;
neither fabricates a terminal status, because the outcome row is keyed on the
run id and a fabricated row would consume the run's only outcome slot forever.
This is also why `EFFECT_AUDIT_PAIRS` excludes `agent_run`: an unpaired row
there is indistinguishable from a run still in flight, so the generic boot scan
would false-positive on every live run.

**The two caller tags on an `agent_run` row.** `correlation_id` and `purpose`
are both opaque strings writ stores and never interprets, but they arrive from
different RPCs and neither substitutes for the other. `RunAgent` carries a
`purpose` and no correlation id; `StartAgentRun` the reverse. `AgentRunTags`
bundles them so each call site states which it is supplying and which it is
not, rather than passing a lengthening tail of positional `Option`s.

They are separate columns because `CorrelationId`'s class (alnum, `-`, `_`) is
narrow by design — it must not be able to pose as a path segment or URL scheme
— and rejects the colon in bailiff's `review:plan-abc`. Routing a purpose
through it would have turned a valid request into a parse error.

`RunPurpose` is therefore its own type: 1..=128 bytes of printable ASCII with
no leading or trailing space. The class is an allowlist rather than a blocklist
of dangerous characters, which is what makes it exhaustive — it excludes NUL,
CR/LF, ESC, C1, zero-width spaces, and bidi overrides by construction, so two
purposes cannot be unequal as join keys while rendering identically. Allowing
Unicode could not deliver that: it would need a format-character blocklist that
is wrong by default whenever Unicode gains a member, and would still admit the
homoglyphs (Cyrillic `а` is an ordinary letter) that motivate it. The cost is
that a purpose is Latin-script; that is a loud parse-time rejection, and the
class can be widened later without invalidating a single stored value, whereas
a log full of Unicode purposes could never be narrowed.

The migration-8 CHECK is an *exact* mirror of `RunPurpose::try_new` rather than
a coarse floor, because printable ASCII is expressible in SQLite's GLOB. That
matters: `agent_run_from_row` turns an unparseable value into an `Invariant`
error, so a CHECK any weaker than the parser would admit rows the reader later
refuses — an audit log that cannot be read back. One clause is subtle and
load-bearing: `length(cast(purpose AS BLOB)) = length(purpose)` is the only
guard against an embedded NUL, because both `length()` and `GLOB` stop at the
first one.

The column is nullable and is not backfilled — a sentinel would be fabricated
audit data. `NULL` reads as "no purpose was supplied", which covers both rows
predating the migration and every `StartAgentRun` row permanently.

**The approve-attempt state machine.** `approve_attempt.rs` owns the vocabulary
and the transition relation of the operator-approve lifecycle, which the DAO
merely persists. Three layers:

- **Vocabulary.** `ApproveAttemptStateName` / `ApproveAttemptOutcomeName` — the
  flat discriminants the `state` / `outcome` columns hold, generated with
  `as_wire`/`parse_wire`/`ALL` from one variant⇒literal table, so no hand-kept
  list can fall out of step. Every DAO read *and* write goes through them; the
  names appear nowhere else as literals.
- **Position.** `ApproveAttempt { state, ledger_mint }`. The v7 mint ledger
  (`git_push_approve_attempt_mint`) is part of the attempt's durable position,
  not a side table: migration 0007 adopted it only because SQLite cannot widen a
  CHECK to add a `minted` state, and two triggers judge writes against it. A
  machine blind to it would permit moves the schema refuses.
- **Relation.** `apply(&ApproveAttempt, &ApproveAttemptTransition) ->
  Result<ApproveAttempt, IllegalApproveTransition>` — one wildcard-free match,
  each refusal naming the invariant it protects. The DAO reads the row, asks
  `apply`, and writes every mutable column from the position it returns, so a
  write cannot disagree with the decision.

- **Derived predicates.** `AttemptPosition` (the `(state, outcome)` pair) answers
  the questions the queries ask — `blocks_resolution`, `is_in_flight`,
  `is_reconcilable`, `reject_blocker` — once each. `position_predicate_sql`
  renders a position set as a SQL `IN` clause, so the queries that ask those
  questions *derive* their predicate from the same functions the Rust folds use
  rather than restating it. Note `blocks_resolution` excludes
  `Resolved(Succeeded)`: the approve path's own joint transaction writes the
  resolution row.
- **Refusals are typed.** The one trigger whose firing a caller must act on
  (`git_push_resolution_refuses_active_approve`) is classified inside the crate
  into `AuditError::ResolutionRefusedByActiveApprove`; its abort text is matched
  in exactly one place, beside the predicate, because SQLite gives
  `RAISE(ABORT, …)` no machine-readable identity.

**Guarantee (schema-backed).** The triggers below remain the authority — the
database refuses a contradiction even when every Rust caller is wrong — and the
Rust machine is held to them mechanically:
`approve_attempt::tests::transition_agrees_with_the_schema` drives every
(position, transition) pair against a real database, comparing `apply` against a
naive writer that never consults it, and
`rust_and_schema_admit_the_same_{state,outcome}_names` compares `ALL` against the
CHECK literals read back from `sqlite_master`;
`blocks_resolution_agrees_with_the_trigger` and
`trigger_message_matches_the_live_trigger` do the same for the blocking
predicate and its abort text. Divergence in *either* direction fails the build.
Each of these reads the **live** schema rather than the migration list — a
superseded migration still carries the old definition, so searching history
would let a reworded trigger pass. The one place the machine is deliberately stricter than the
schema (a mint-capturing resolve from `Uncertain`) is enumerated in the test, not
implicit.

**Schema.** ~24 live tables and one view across **12 migrations**
(`audit/schema.rs`), versus the 4 tables `broker.md` documents. Version is
tracked in a `schema_version` *registry table* — **not** `PRAGMA user_version` as
`broker.md` implies.

**Guarantees & invariants.** Each migration runs its DDL + version-bump in one
`BEGIN IMMEDIATE` transaction, so a mid-migration crash resumes cleanly; a
down-rev/mismatched DB is refused (§4). At-most-one-outcome per mint request is
enforced by one SQL trigger per outcome table, each phrased against the
`mint_outcome` view (`grant_log_excludes_other_mint_outcomes` and its two
siblings) — the pairwise `grant_excludes_mint_failure` /
`mint_failure_excludes_grant` triggers this replaced would have needed four more
to admit a third ending. They are `BEFORE INSERT`, so `NEW` is not yet in its
own table and the view reflects only committed outcomes, which is what makes it
correct for a trigger on a table to consult a view that includes it. Alongside
these are forward-only triggers on the approve-attempt ledger. Timestamps are
`UnixMillis` integers. Boot reconciliation
(`boot_reconcile.rs`) runs three passes at daemon startup:
`reconcile_pending_approve_attempts` recovers or flags-uncertain "in-flight at
crash" approve-attempt rows; `reconcile_orphaned_staged_carriers` re-pairs staged
git-push carriers left on disk without an outcome; and
`reconcile_unpaired_effect_rows` — the durable backstop for the audit-pair
invariant (§4) — scans every short-lived `(request, outcome)` effect pair
(`effect_scan::EFFECT_AUDIT_PAIRS`: the host mint, the proxies, nix-cache,
flake-provision, and git-push, but *not* outcome-only `agent_run`, whose request
row legitimately outlives its outcome) and flags any request row left without its
partner. That
last pass is **report-only** (it never fabricates an outcome) and runs *after*
persisted-session reconciliation (§5.5), so a broker VM that survived a host
crash and still writes the DB over virtiofs has been torn down — leaving the DB
quiescent — before the scan reads it.

**Neighbours.** Written by the broker core and every effect handler; read by
`ui_http`/CLI and by boot reconcile at daemon startup.

### 5.5 Agent-VM sandbox — lifecycle, firewall, broker-in-VM

**Purpose.** Run an agent inside an Apple-`container` Linux VM given only tmpfs
mounts and no NAT egress, so it can touch neither the host filesystem nor the
network directly. A broker (the §5.6 HTTP surface) is the sole bridge for
external effects, reachable only on a whitelisted broker port/IP.

**Lives in.** `agent_vm_lifecycle.rs` (2102) + `agent_vm_lifecycle/` (the
`parse`/`state_store`/`network_health`/`invocation`/`plan`/`cleanup` submodules —
`invocation` holds the `ProcessInvocation` execution primitive, `plan` the
`AgentVmSessionPlan` start-step state machine + invocation builders, `cleanup`
the session-teardown execution — run stop invocations, poll resources until
absent, fold errors),
`agent_vm_daemon.rs` (1295, with the `AgentVmDaemon` method impl in
`agent_vm_daemon/daemon_impl.rs`) + `agent_vm_daemon/`, `agent_vm_firewall.rs`,
`agent_vm_pf_helper_protocol.rs`,
`broker_vm.rs` (966, with the `BrokerVmPlan` invocation builders in
`broker_vm/plan.rs` and tests in `broker_vm/tests.rs`), `broker_vm_runner.rs`,
`broker_entrypoint.rs`,
`broker_session.rs`, `broker_log_forwarder.rs`, `process_supervisor.rs`,
`bin/writ-agent-vm-runner.rs`, `bin/writ-agent-vm-pf-helper.rs`. The PF ruleset
model itself lives in `writ-core` (`core/agent_vm.rs`).

**Topology.** *Host:* the `writd` daemon (`AgentVmDaemon`), an unprivileged
lifecycle runner (`writ-agent-vm-runner`, owns Apple-`container` ordering), and
a root PF helper (`writ-agent-vm-pf-helper`, pins `/sbin/pfctl` +
`/sbin/ifconfig`, trusts no caller-supplied path; its `protocol-version`
subcommand answers with the one bounded JSON line of
`agent_vm_pf_helper_protocol::PfHelperProtocolDoc`, running neither tool, and
the host-side parser accepts exactly the renderer's output — the helper
reports v2, which names the whole of the locked-profile boundary. Its pools
and broker-port range come from the root-owned policy file
`/etc/writ/agent-vm-pf-policy.json` (`agent_vm_pf_helper_policy`: loaded
through the opened descriptor, refused unless a regular file owned by root,
unwritable by others, in a directory with the same properties), never from
the caller, so the unprivileged daemon passes only a session's own facts. Its
`preflight` subcommand reports that policy and the host-local PF facts an
install is conditional on as `PfHelperPreflightDoc`, read by the same
`pf_preflight` whose `require_clean` is the install's first phase. Its
`counters` subcommand reports one session anchor's labelled rule counters
from `pfctl -vsr` as `PfHelperCountersDoc` (`PfCounterSnapshot`, keyed by
label and interface; `delta` between two readings refuses a different key
set or a fallen counter), the host-owned evidence a confinement proof grades
on; nothing in the daemon reads it yet.
`install` itself is phased — `PfInstallPhase`: precheck, resolve, syntax
check, load, readback, re-resolve — and proves the loaded anchor is exactly
the intent by parsing `pfctl -sr` with `writ-core`'s `pf_readback` grammar
(rendered per port as pfctl normalises it; pinned to the real pfctl by an
ignored macOS-only test) and resolving the interfaces again after the load;
a failure names its phase and whether the anchor may be loaded, and success
prints `PfHelperInstallReportDoc`).

The agent runs in a guest VM. For new sessions, the broker runs on the
host. `BrokerPlacement::Vm` describes a second VM running `writd broker`
on the same `--internal` network as the agent. The daemon refuses to
start new sessions in this mode because the host firewall can miss IPv6
traffic switched directly between the two guests.

`process_supervisor.rs` (2069, byte-cap policy in
`process_supervisor/capture.rs`) is filed under this subsystem for historical
reasons but is **workspace-wide**: it supervises every bounded child (agent-VM
and broker lifecycle, `clean_git`'s git replay, `flake_provision`'s nix,
`notes_repo`'s git). Two arms over one contract — `run_supervised` (async) and
`run_supervised_blocking` (for callers not on a runtime, notably `notes_repo`,
which holds a `std::sync::Mutex` across the whole invocation and so cannot
await). Both give a wall-clock timeout, a stdout byte cap, a line-aligned
tail-capped stderr, and a process-group SIGKILL, and both share the byte-cap
policy, the `waitid(WNOWAIT)`-then-`killpg`-then-reap ordering, and the cleanup
guard, so the pair cannot drift. The blocking arm additionally owns **stdin**,
because a single-threaded caller that writes stdin to completion before draining
stdout deadlocks against a child that fills its stdout pipe; it drives all three
streams from one non-blocking `poll(2)` loop. `git_push_objects_cat_file`'s
long-lived `cat-file --batch` session is not spawn-and-wait, so it uses neither
arm, but it shares the group-kill primitives rather than re-deriving them.

Two properties are stated jointly for both arms because having them in only one
was a live defect in each case. **The timeout bounds the whole call, not just the
child**: a capture drain reaches EOF only when every fd on the pipe's write end
closes, and a descendant that called `setsid` has left the process group, survives
the SIGKILL, and holds it open indefinitely — so the drain joins are bounded by the
same deadline, and a capture that cannot complete is reported as `TimedOut` rather
than as a short but plausible-looking stdout. **A failed capture is never a
capture**: a read error, or a drain task that dies, surfaces as
`SupervisorError::CaptureRead` instead of being folded into EOF, because callers
parse stdout as data (one object id per `rev-list` line) where a truncated prefix
reads as a complete, shorter answer.

**What the supervisor does not decide.** It reports a `born_dead_signature` — pid
absent when probed, and killed by `SIGKILL` (§`docs/known-test-flakes.md`) — as
*evidence*, not as permission to re-run. The probe cannot prove non-execution:
`getpgid` answers `ESRCH` for an exited-but-unreaped child on macOS, so a child
that ran, took effect, and was then killed matches the same signature. Replay
safety is therefore a fact about the command, decided at the call site
(`notes_repo::OnBornDead`), not a boolean the supervisor hands out.

**Primitives.** The locked profile's guest handoff lives in its own pure
crate, `crates/writ-guest-init` (no host deps): the `container run`
capability profile and its exact parser (`capability_argv`), the ordered
`HandoffStep` plan with `simulate`, a reference model of the Linux privilege
rules that accepts a plan iff every step could succeed and it ends, once, in
a verification that finds the locked state (`handoff`), the
`/proc/<pid>/status` acceptance types (`proc_status`): `LockedAwaitingRelease`,
which the host checks before release while PID 1 is parked in the release wait
with `SIGUSR1` blocked, and `LockedReleased`, checked of the `exec`ed workload,
where `SIGUSR1` must be unblocked, and the versioned, single-line, byte-bounded
record PID 1 writes to stdout — `SecurityReady` (gates release) or
`HandoffFailed` — as the `record` module's `GuestInitRecord` ABI. The Linux-only
interpreter that performs the plan is the `writ-agent-vm-guest-init` binary
(`src/bin/`, with a macOS stub so the library stays pure): it blocks `SIGUSR1`
first (arming the wait for the whole handoff), enumerates interfaces from
`/proc/net/dev`, walks the plan as real syscalls, verifies no IPv6 address *or
live route* survives, emits the ready record, waits for `SIGUSR1` via a
`signalfd` (which — unlike `sigwait` — leaves the signal visibly blocked in
`/proc/self/status`, the state the host's release gate requires), unblocks
`SIGUSR1`, and `exec`s the workload; any step's failure emits one `HandoffFailed`
record and never starts the workload. `tests/interpreter_handoff.rs` runs it in
an unprivileged user namespace against both acceptance types, `#[ignore]`d
because a GitHub runner's locked mounts block the namespace, so it runs on
demand and the runtime evidence comes from the official-image test below and
E3's proof. The official guest image (`flake.nix`, `mkAgentVmGuestImage`)
ships the initializer at `/sbin/writ-agent-vm-guest-init`
(`INITIALIZER_PATH`; cross-compiled fully static by `mkCrossGuestInit` and
installed as a regular file outside `/nix`, because the handoff chowns the
whole store to the workload and an initializer, loader, or libc the workload
owns would be its to replace for a restarted container), the locked identity
`writ` 1000:1000 in `/etc/passwd`
with an empty root-owned `/home/writ` and `/workspace` for the initializer to
chown, and the `org.writ.agent-vm.isolation-abi` label, whose name and
value are read from `crates/writ-guest-init/isolation-abi-label` and
`…/isolation-abi-version` — the same two files the crate compiles
`ISOLATION_ABI_LABEL` and `ISOLATION_ABI_VERSION` from, so the label the image
stamps, the label the host's locked-profile admission looks for, and the
number the ready record announces cannot disagree. The image build scans its closure for setuid/setgid files and
asserts the initializer is a regular file with no `/nix/store` reference
whose binary and directory carry no write bit. The image's
entrypoint is deliberately unchanged: the legacy profile still launches it as
today, and the locked start path (E2) names the initializer as the container
command, which makes it PID 1. `tests/official_image_handoff.rs` runs that
launch against the built image under exactly the locked capability profile —
Docker on the Linux CI runner (`guest-image` job), Apple `container` on a Mac —
reads the ready record and PID 1's pre-release status from the host side,
releases with `USR1`, and checks the released status, the absence of IPv6
addresses and live routes, that `git`, `nix`, `claude`, and `codex` start
as UID 1000, and that the released identity cannot write the initializer or
its directory. See `ipv4-only-network-confinement.md`, layer 2.
`AgentVmSessionPlan`/`StopPlan`
(`agent_vm_lifecycle.rs:160,193`); `AgentVmSessionState`/`Store`
(`agent_vm_lifecycle/state_store.rs`, **state schema v3**); the start-step state machine
`AgentVmStartStep` (ProbeNetworkAbsent → CreateNetwork → InspectAndValidate →
InstallFirewall → ProbeVmAbsent → StartVm → InstallGuestIpv6Deny →
ProbeAndValidateGuestIpv6 → ReleaseGuestCommand); firewall
`SessionFirewallInstall`/`Removal`/`PfctlInvocation` (`agent_vm_firewall.rs`);
broker `BrokerVmPlan`/`BrokerSessionSpec`/`GuestAbsPath` (`broker_vm.rs:190`,
`broker_session.rs:63,24`).

**Guarantees.** No egress except the broker: host placement via PF default-deny
on the agent's own interfaces — once the VM's bridge and `vmenet` members
exist, the helper replaces the session anchor with one whose every rule is
scoped to them (`pass` the broker tuple, `block return` every other IPv4 frame
whatever source the guest gave it, `block return` all IPv6;
`session_attached_pf_ruleset`, `writ-core`), and the workload is released only
after that anchor has been read back exactly. The subnet-scoped anchor loaded
before the VM exists is a bootstrap no agent code runs under. VM placement by
topology (`--internal`, no NAT). Before any session rules are loaded, the helper
reads the main ruleset back and refuses unless `anchor "writ/session/*"`
precedes every other filter anchor and every `quick` pass
(`session_anchor_placement`, `agent_vm_firewall.rs`): a `quick` pass ahead of
it, including one inside `com.apple/*` that a main-ruleset readback cannot
see, would pass a packet before the session's rules were consulted. Placement
alone is not enough, because PF translates before it filters and a `nat`,
`rdr`, or `binat` rule with the `pass` modifier passes matching packets
without consulting any filter rule, from any anchor and in any position; so
the helper also reads the main translation ruleset and every anchor
`pfctl -v -sA` lists, and refuses if any of them holds such a rule
(`ensure_no_pass_translation_rules`). IPv6 is
confined for host placement by the attached anchor's
`block return in quick on <iface> inet6 all`, with a guest deny in front of it that is a
precondition rather than an authority boundary — the root workload can
reverse it. Under **VM broker placement there is no such confinement**: PF may
not see frames switched directly between two guests on the shared vmnet, and
the broker VM does not yet install its own internal-interface firewall, so
starting a new session there is refused outright
(`AgentVmDaemonError::Ipv6ConfinementUnavailableForVmBroker`). Sessions
already running are untouched; only new starts are refused.

**Which IPv6 profile may start a session is a separate question from which a
session can be running in**, and they are separate types: `ConfiguredIpv6Profile`
is what an operator writes in `ipv6_mode`, `Ipv6IsolationMode` is what a running
— and persisted — session is in, and `admit_on_this_host` is the only way
between them. The two sets are now variant for variant the same; what keeps
them apart is standing, not size. A configured profile is a request, and an
`Ipv6IsolationMode` is proof that a session may run in it.

`dual_stack_required` and `ipv4_only_no_guest_ipv6` are decided on their
spelling and read nothing off the host. `ipv4_only_locked_v1` is a claim about
the *platform*, so deciding it means going and looking: five probes, then
`admit_locked` over what they observed and `ProvenPlatforms::shipped()`. That
list is empty, so today the profile is open in the code and admits nowhere. A
shipped entry is not three facts but four: the fourth is the dated proof run
that put it there, required by the type and checked for a date by a test, so a
platform cannot be added without answering "where is the proof?" at the point
of adding.

The decision is asked **once** per start and threaded onward, because it is no
longer free: five subprocesses, and two readings of a host could disagree.
`AcceptedAgentRun` carries the `AdmittedProfile` decided when the run was
accepted, and `accept_agent_run_session` is where that happens — after
`enqueue`, so the probes run inside the pending-run bound rather than outside
it. That ordering is what keeps "how many runs writd will admit" and "how many
requests can have it probing at once" the same number; a guard test asserts
it, beside the one saying this is the only place that enqueues.

Concurrent starts do not multiply that work between them: the probes ask a
question about the host, so an `admission_lock` serialises the gathering. The
raw start route needs it most — it has no queue place, and its subnet lock
comes after the decision. Waiters queue rather than being handed an answer
gathered before they asked, which would admit a session on evidence predating
the request.

`--dry-run` cannot ask at all, since it must run nothing.
`ConfiguredIpv6Profile::is_decided_by_the_host` is the pure question it asks
instead: for the locked profile the runner prints the *probes*, which are the
first thing a real start would run and the only part of it a dry run can
know.

Both front doors (`start_session` / `accept_agent_run_session`, and
`writ-agent-vm-runner start`) come through the one function, so the runner
cannot start a session on a host the daemon would refuse. A refusal costs the
probes and nothing else — no network, no VM, no audit row, no state record —
which is what keeps it safe to ask before a session has an id. Stop, reconcile
and persisted-state decoding never ask at all: a record carries its own mode,
so a host that has stopped satisfying its profile can still be cleaned up.

`agent_vm_locked_lifecycle` holds the locked profile's start sequence as an
ordered lifecycle, also built and tested but not wired. A live start would
advance through typestates (`Claimed` … `WorkloadReleased`), each holding the
facts proven by the time it exists and each constructible only from its
predecessor, so releasing a workload without `GuestSecurityLocked` and
`FinalFirewallInstalled` is a compile error. A persisted record carries the
snapshot instead — `LockedLifecycle`, one variant per phase with that phase's
facts — because reading is not progressing. State schema v3 is that section
plus everything v2 had; a record with no locked section is a session under a
profile that has no phases, and a v2 record (which cannot have one) loads
cleanup-only. `ReleaseSignal` is the one effect the types order: only
`AgentVmSessionStateStore::record_release_attempted` mints the
`container kill --signal USR1`, and only after writing `ReleaseAttempted`, so
the daemon cannot send a signal it has not first written down. See §5.5 and
Stage E1 of the plan.

`Ipv6IsolationMode` has a third variant, `Ipv4OnlyLockedV1`, and state schema
v3 carries the spelling. Reaching it needs a host the proof record names, and
the shipped record list is empty. Beyond that, what the variant buys is that
every site dispatching on the mode answers for it — the
`== Ipv4OnlyNoGuestIpv6` comparisons that would have handed a locked session
the legacy answer are now predicates named for the question each asks
(`requires_guest_command`, `has_firewall_ipv6_cidr`,
`startable_without_a_state_store`).

**Locked sessions are managed-only, structurally.** The release signal exists
only once the state store has recorded the attempt to send it, so a start path
with no store could start a guest, confine it, and never release it:
`start_agent_vm_session` refuses the mode before creating anything. For the
same reason the locked sequence is its own ordered type,
`agent_vm_locked_start::LockedStartStep` (create → verify → start → final
firewall → await `security-ready` → release), rather than more variants on
`AgentVmStartStep`: that enum's interpreter is synchronous and store-less, and
the locked tail is neither. Each step names the `LockedPhase` it establishes.

`agent_vm_guest_log` also carries the *post-release* vocabulary:
`GuestBootstrapRecord` (`ok`, or `failed` with a bounded reason) under its own
`writ-agent-vm-bootstrap` prefix, and `scan_bootstrap_log` to read it. The
separate prefix is the point — neither reader can see the other's vocabulary,
so a released workload printing a `security-ready` line is not making a claim
the host will act on, and a bootstrap line in the pre-release window cannot
release anything. The locked guest scripts print these records instead of
touching the sentinel files the daemon polls over `container exec`;
`BootstrapSignals` substitutes the two outcome statements into the otherwise
shared script, so the legacy profile's scripts are byte-identical to before.

`agent_vm_locked_session::run_locked_start` is the interpreter for that
sequence, and the daemon's start arm is its caller. It advances E1's
typestates and the persisted record together:
`NetworkValidated` once the shared prefix has run, `AgentVmStarted` after
create → readback → start, `FinalFirewallInstalled` from the helper's own
install report (refused unless it reached `reresolve`), `GuestSecurityLocked`
from the guest's `security-ready` record, then `record_release_attempted` —
which writes the phase and mints the `ReleaseSignal` in one call, so the
daemon cannot send a signal it has not written down. A locked plan claims a
locked record at `Claimed`, since `advance_locked` refuses one that is not
already locked, and `start_steps` stops after the shared prefix for a locked
plan. Every failure leaves the workload unreleased except the two from the release
onwards — a `kill` that failed, and a final write that failed after a `kill`
that succeeded — which report that the workload may be running rather than
that it stayed put.

`agent_vm_locked_start` is the locked profile's launch and its readback.
`AgentVmSessionPlan::locked_create_vm_invocation` emits a `container create`:
the shared `base_container_argv`, Stage B1's capability profile, a
`--read-only-path NONE` plus give-back that relaxes exactly `/proc/sys`, the
image by *tag*, and `/sbin/writ-agent-vm-guest-init` as the container command
with the guest command behind it. `LockedContainerShape` is what `container
inspect <vm>` reports, and `verify` accepts only the admitted digest, exactly
B1's capability set over a dropped-all base, exactly that `/proc` relaxation,
no interposed runtime init, and the initializer as a root PID 1. Only then
does `locked_start_vm_invocation` (`container start <vm>`) run it: create
resolves and records the image without executing it, so a repointed tag is
refused before its PID 1 exists.

Two facts shape it, both measured on Apple `container` 1.4.1. A local image
cannot be named by digest — `name@sha256:…` is resolved against the registry
and a bare digest is refused — so the admitted-image guarantee is taken by
readback rather than by reference, which is also stronger: it reports what the
runtime built rather than what the host asked for, and `container inspect`
spells capabilities `CAP_CHOWN` where `--cap-add` spells them `CHOWN`. And
vminit mounts `/proc/sys` read-only, while the B1 handoff must write
`disable_ipv6` (a missing one is a handoff failure), so the launch relaxes
that one path; the legacy profile's `--kernel-arg ipv6.disable=1` is excluded
because it removes the very sysctl the handoff requires. See §5.5 and Stage
E2b of the plan.

`agent_vm_guest_log` is the host's read side of a locked guest's one-way
record channel. `scan_guest_log` decides
what one bounded `container logs` read reports — nothing yet, the
initializer's `security-ready` record, or its `handoff-failed` one — and
refuses everything else: a line wearing the record prefix that does not parse,
a second record, a log too large to read whole. `GuestLogChannel` polls that
read to a deadline and yields the `GuestFacts` Stage E1's
`guest_security_locked` takes, only for a lone ready record naming the ABI
this host implements. The read is plain `container logs <vm>`, because `-n`
keeps the last n lines and a flooding guest could push the record out of that
window. `GuestBootstrapChannel` is the post-release wait, a separate type over
the same command with bounds of its own — a wider byte cap, a slower poll, and
the twenty minutes a Nix warm can take — so neither wait can perform the
other's read or spend the other's budget. `agent_vm_probe` holds the
bounded-run policy both channels share with the admission gatherer below: one
supervised process group, one byte cap, one deadline. See §5.5 and Stage E2 of
the plan.

**The daemon's start arm dispatches on the admitted profile.** A locked plan
claims its record, runs the shared prefix
(`complete_locked_session_prefix`, which is `start_steps` under the same
rollback rule the legacy completion uses), spawns the broker, and hands off to
`run_locked_start`; every other mode runs the whole legacy step machine and is
untouched. The order is forced by what the release means: it is how a locked
guest learns the broker exists, since this profile has no broker-ready file to
wait on. `run_locked_start` therefore takes a `vm_http::BrokerListening`,
which only `RunningVmHttpSession` produces and only `spawn` produces one of —
the same move `ReleaseSignal` makes for the record — and it refuses a proof
naming a port its own plan does not advertise. After the release the daemon
waits on `GuestBootstrapChannel` rather than polling sentinel files over
`container exec`, so a locked session has no `exec` in its life at all, which
a fake-tool daemon test asserts over the whole invocation log. A bootstrap
success gates nothing that carries authority — the workload runs as PID 1's
UID by then and can print whatever it likes — and a workspace guard enumerates
the outcome's readers so a grant, proxy or staged push that began keying off
it would fail the build.

A locked session is also told where its home is. Its workload runs as
1000:1000, while the image's `HOME` is root's, mode 0700 — and the guest setup
script runs under `set -eu` and writes to `$HOME/.claude` before it can report
anything, so an unwritable home is a container that dies without a record and
a host that waits out the whole bootstrap budget. The daemon sets `HOME` to
`OwnedDirectory::Home`'s official-image path, which is the constant the
initializer's own interpreter maps that directory onto, so the host cannot
name a home the handoff did not chown. No other mode sets it; they run as
root, whose home the image's value already is.

The decision the arm dispatches on is `AdmittedProfile`, which mirrors
`Ipv6IsolationMode` variant for variant and carries the `LockedV1Admission`
on the locked one. The digest has to travel with the decision because the
readback accepts no other image, and pairing a mode with an optional
admission would let a locked decision exist without its evidence. `admit`
returns one; it still refuses the locked profile, so nothing constructs that
variant yet.

`agent_vm_locked_admission` holds what the locked profile's admission *will*
be, built and tested but not wired: `LockedV1RuntimeEvidence` is six facts the
host reads from its own tools (the PF helper's protocol version and preflight
report, the guest image's isolation-ABI label and resolved manifest digest, the
Apple `container` CLI version line, the macOS build), each of which may be
`Unreadable` rather than absent; `gather_locked_v1_evidence` runs the five
probes under a byte cap and a deadline and cannot fail, only observe less; and
`ConfiguredIpv6Profile::admit_locked` is the pure decision over the evidence
and a `ProvenPlatforms` allowlist of (CLI, macOS build, image digest) records
the vertical proof has been run against — a whole record, not three
independent pins, because two facts proven separately were never proven
together.

`admit_probing` is the shell around that pure core: gather, then decide.
`admit_on_this_host` is `admit_probing` for this host against
`ProvenPlatforms::shipped()`, and is what both front doors call. The shipped
list is empty, so the profile admits on no host. See §5.5 and Stages D–E of
the plan.

There is deliberately **no admission check on the plan itself**. A plan carries
an `Ipv6IsolationMode`, and the only way to one is admission — so holding a
plan already means the question was asked and answered, and a check there could
only restate what the compiler has enforced. It would also be the wrong place
to ask: admission for the locked profile is five subprocesses, and building a
plan is pure.

**Only `ipv4_only_no_guest_ipv6` actually starts a session on current Apple
`container`.** `dual_stack_required` requires the session network to report
writ's planned IPv6 `/64`, but `create_network_invocation` passes only
`--subnet`, so it fails closed at network validation — as it has since the
ipv4-only mode was introduced (see `apple-container-agent-vm.md`), deliberately.
Admission is not the place to say so: whether the platform provisions IPv6 is a
fact about the host, not about what the operator asked for. Making dual-stack
work needs both a `--subnet-v6` on network create (the CLI has one) *and* an
interface-scoped deny, because vmnet advertises RAs on an Apple-chosen ULA
regardless of the network's own v6 config, and a source-CIDR rule cannot pin an
address the guest can reassign. That is also why the ipv4-only profile is the
*stronger* of the two today: its confinement is interface-scoped. The agent VM
gets no host mounts (tmpfs only); only the broker VM bind-mounts
session/secrets(ro)/audit. Idempotent restart: `Probe*Absent` steps refuse to
touch infra this call didn't create. On boot, `reconcile_one_session` closes
broker authority in the audit log *before* teardown. The daemon refuses to start if it
can't do that. If only the teardown fails, the daemon starts anyway and tries again every
minute (`retry_failed_stops`), and does the same for a stop that fails later. Until that
works, the session keeps its record, and no new session gets its subnet or port. An agent
run also keeps counting towards the limits on runs (§5.2). The VM's
firewall rules may outlive it and apply to a new VM with the same interface names. They
only block traffic, so that VM fails to start. A session with a broker VM is an exception:
the daemon refuses to start if it can't tear one down, because the broker VM writes to the
audit database.
Cleaning up a session can take dozens of commands, so they share one time limit
(`CleanupDeadline`), and a command that is still running then is killed. A command that
`sudo` runs as root can survive that. `writd` doesn't wait for it, but won't run the same
command again until it has exited.

**Invariants.** Fail-closed firewall (`ensure_pf_enabled` +
`ensure_session_bootstrap_anchor` before install; `ensure_session_anchor_empty`
after remove). Guest-compromised re-validation: the PF helper self-discovers
deny interfaces from the gateway; the broker reads guest-writable ready/log
files with `O_NOFOLLOW` + fstat-regular + byte caps
(`broker_vm_runner.rs:284`); the broker port is re-checked against the config
range; a protocol-version gate rejects a stale broker image. Session state is
persisted as a versioned record under a single-owner file lock.

**Neighbours.** Hosts the §5.6 HTTP endpoints; feeds the git-push pipeline;
shares the audit log. Design detail (empirical isolation findings, PF strategy)
lives in the `apple-container-agent-vm.md` journal; the IPv6-confinement
security argument and the target state behind `ipv4_only_locked_v1` are in
`ipv4-only-network-confinement.md`.

### 5.6 VM broker HTTP surface & Nix provisioning

**Purpose.** The host-side, VM-facing HTTP surface every guest effect must
cross. The guest reaches only these localhost-subnet routes; each re-validates
the request and injects host-held credentials before touching the outside
world. Nix provisioning lets a no-egress guest still realise a locked flake:
the broker fetches and content-addresses the flake's inputs host-side, then
serves them through a substituter the guest trusts, keeping evaluation offline.

Every request needs the session's token and has to come from the session's subnet.
The server only keeps a SHA-256 hash of the token (`VmHttpTokenHash`). The daemon
generates the token, gives it to the guest and then forgets it.

**Lives in.** `vm_http/` (`mod.rs` [1677 lines, tests in `vm_http/tests.rs`],
`claude_proxy.rs`,
`openai_proxy.rs`, `git_clone.rs`, `git_push.rs`, `flake_provision.rs`,
`nix_cache.rs` + `nix_cache/`, `agent_runs.rs`, `proxy_common.rs`) plus the
Nix domain modules `nix_binary_cache.rs` (1345, with its test suite in
`nix_binary_cache/tests.rs`), `flake_lock.rs`,
`flake_materialize.rs`, `flake_provision.rs`, `flake_provision_from_mirror.rs`.

**Endpoint map** (`vm_http/route_table.rs`). writ's own API lives under `/v1/*`:
`GET /v1/session`; `/v1/nix/cache/*` & `/v1/nix/prewarm/*`; `POST /v1/git/clone`;
`POST /v1/git/push`; `POST /v1/nix/flake/provision`; `GET/POST
/v1/agent-runs/{id}/config|outcome|abandon`. All of those but `/v1/session` and the Nix
cache are `writ-vm`-originated, and require the contract-version header (below). Each **model vendor has its own namespace**:
Claude proxy `/anthropic/v1/messages`, `/anthropic/v1/messages/count_tokens`,
`/anthropic/v1/models*`; OpenAI proxy `/openai/v1/responses`,
`/openai/v1/responses/{id}/cancel`, `/openai/v1/models*`. Path literals are
pinned in `crates/writ-vm-git/src/lib.rs:20`.

The vendor split is load-bearing, not cosmetic: `/v1/models` is a real endpoint
of *both* vendor APIs, so while they shared one namespace the backend classified
first (Claude) shadowed the other's models routes — answering `404` from the
wrong proxy and recording the attempt against the wrong vendor's audit table.
`route_table`'s `no_target_is_claimed_by_both_proxy_backends` property now makes
that unrepresentable, and `writs_own_v1_api_is_never_a_proxy_route` keeps `/v1/*`
writ's alone. The migration is complete: the pre-split paths are ordinary
unknown targets, and the `410 Gone` shim that named the rebuild is deleted. It
was there for guest images built before the split, and no such image can reach a
model proxy any more — it declares no contract version (below), so the broker
refuses its `workspace init` clone with `426` naming the same remedy, before an
agent process exists to issue a model request
(`docs/plans/2026-07-25-proxy-vendor-namespaces.md`, Stage 2).

**Three version handshakes, one fingerprint.** Every side of writ is built from
the same tree and only ever meant to ship together — but images are loaded into
the local container store and daemons outlive upgrades, so any of the three can
meet a stale peer. Each axis has a constant and refuses a mismatch with an
actionable message naming the stale side:

- **client ↔ writd** (the host Unix socket): `HOST_PROTOCOL_VERSION`
  (`protocol/mod.rs`), declared by the client in a `Hello` that must be the
  first line on every connection, and checked by `server::handshake::admit`
  before anything is dispatched. See §5.2 for why the refusal is
  `ServerMessage::Error` rather than a variant of its own, and why the client
  must not pipeline its request behind the `Hello`.
- **host ↔ broker VM** (`broker_placement = vm`): `BROKER_PROTOCOL_VERSION`
  (`broker_protocol.rs`), stamped into the broker's ready file and checked by the
  host at launch.
- **guest ↔ broker**: `VM_HTTP_CONTRACT_VERSION` (`writ-vm-git`), reported in
  `GET /v1/session` and checked by `writ-vm` at startup before any real work —
  `writ-vm session` is exempt, being the diagnostic one needs *during* a
  mismatch. The guest parses only the `version` field, so a newer broker's extra
  fields cannot stop an older guest from diagnosing the skew, and the version
  ordering decides which side is told to rebuild.

  The startup check is **guest-side**, so it protects only a guest that has it.
  The broker therefore enforces the same version from its own side: `writ-vm`
  declares `VM_HTTP_CONTRACT_VERSION` in a `writ-contract-version` header on
  every request it originates, and a route that requires one refuses a missing
  or mismatched declaration with `426 Upgrade Required`, naming the stale side —
  **after** authentication (so an unauthenticated peer learns no versions) and
  **before** the body read (so a refused push is not buffered first), hence
  before any effect and with no audit row written.

  It cannot be demanded of every request: most guest traffic is `nix`, Claude
  Code and codex, which will never send a writ header. So `VmHttpRoute` carries
  an exhaustive `contract_check()` — `Required`, or `Exempt` with the reason
  (`Handshake` / `ThirdPartyClient` / `NoEffect`) — and a new capability must
  choose. `GET /v1/session` is writ-vm-originated and still exempt: it is where a
  guest *reads* the broker's version, so gating it would make a skew
  undiagnosable, and the readiness probes hand-roll it. The two sides are kept in
  step by `WRIT_VM_ORIGINATED_TARGETS` (`writ-vm-git`), against which the route
  table pins two implications: everything the guest originates is
  `Required`-or-`Handshake`, and everything `Required` is originated.

  What this does **not** cover, stated plainly: the exempt surface — the model
  proxies and the binary cache — stays reachable to a stale guest, so it can burn
  model tokens before its first clone is refused. And the header is
  guest-controlled, so this is skew protection between builds we control, not a
  security control; the boundary remains the broker's independent re-validation
  of every field.

Both are pinned by one CI test, `broker_contract_fingerprint_is_pinned`
(`broker_vm/tests.rs`): it snapshots the broker's CLI flags and ready-doc schema,
and pins a **digest of the guest-facing route surface** — sourced from the route
table's endpoint map, which the totality oracle already forces to be complete,
and including each route's `contract_check`, so that changing *which* routes
demand a declaration moves the digest even though no path moved —
in an append-only `GUEST_ROUTE_DIGEST_HISTORY` indexed by
`VM_HTTP_CONTRACT_VERSION`. Because the live digest must equal the row *for the
current version*, and the history must have exactly one row per version, moving a
path fails until a new row is appended and the version bumped. (A golden test
cannot make the wrong repair impossible; it can make the right one easy and the
wrong one — overwriting recorded history — conspicuous in review.) That coverage
exists because the mechanism was twice not applied: the model-proxy namespaces
moved every guest URL, and `/v1/session` began reporting a contract version, both
without a bump. A path change *is* a contract change.

**The route table.** A request is classified **once**, by
`VmHttpRoute::resolve`, into one of three kinds:

- `Brokered(BrokeredRoute)` — an effect whose `(request, outcome)` audit pair the
  `broker_effect` driver owns.
- `HostMinted(HostMintedRoute)` — an effect whose *authority is a host
  capability mint*, so its pair is the mint's own (`request` ⋈ `mint_outcome`,
  §5.4) and is held by `server::request_capability`'s guard. `POST
  /v1/git/clone` is the sole member: it mints a `contents:read` installation
  token, clones with it, and returns a bundle.
- `Plain(PlainRoute)` — a *closed* set of routes that deliberately record no
  pair: the session endpoint, and the agent-run *config* and *abandon* endpoints.
  Abandoning a run closes the session that it already has, and records no outcome.

The two audited kinds differ only in which driver holds the guard, and for a
stated reason: `broker_effect` is shaped around a `VmHttpResponse` and is private
to `vm_http`, while the mint also answers the host Unix socket. Routing the guest
side through a second driver would give one effect two begin-sites, which is the
thing the guard exists to make impossible.

`git_clone` sat in `PlainRoute` — nominally "records nothing" — until the host
mint became an `EffectAuditTable`, with a comment explaining that it did in fact
record something, elsewhere. That is exactly the drift a closed enum is supposed
to prevent, so it now has a kind that is true of it.

The resolved route then answers every downstream question: which auth scheme
applies, what body limit to read under, how an auth *denial* is recorded against
that route's own table, and which handler runs. Four sites used to re-derive that
from the target independently.

Two oracles keep it honest, and together make the invariant
add-a-capability-proof: adding an audited-route variant is a **compile error**
until the body-limit, denial, and dispatch matches all handle it; a coverage test
then fails until it appears in the documented endpoint map; and
`every_audited_route_records_a_complete_audit_pair` (`vm_http/tests.rs`) — which
ranges over *both* audited enums — fails until the route is actually driven
end-to-end and leaves a complete audit pair.

**Nix binary cache — model vs service (two modules).** Two different *layers*,
now named apart (they were both `nix_cache` until backlog Slice 2):
- **`src/nix_binary_cache.rs`** is a pure host-side **domain library** — the
  primitive types (`NixStorePath`, `NixNarInfo`), Ed25519 signature
  verification, NAR hashing, and the admission parsers. Zero HTTP code.
- **`src/vm_http/nix_cache.rs`** is the imperative **HTTP shell** —
  `VmHttpNixCacheService` serves the binary-cache protocol, does archive IO and
  upstream proxying, and audits, importing the parsers/types from
  `crate::nix_binary_cache`.

  Data-model-plus-crypto vs. the network service that uses it.

The service only serves a package (a NAR) after it has served that package's narinfo
to the same session, and it remembers this in memory. Nix also remembers narinfos,
normally for 30 days. The guest's `nix.conf` cuts that to a minute, so that downloads
work again soon after the broker restarts.

**Primitives.** Proxy: `ProxyRequestFields`, `ProxyFetch`, `UpstreamAuth`
(`proxy_common.rs`). Flake: `FlakeLock`/`FlakeProvisionPlan`
(`flake_lock.rs:49,95`), `MaterializedFlake` (`flake_materialize.rs:46`),
`AdmittedFlakeProvision`/`PerformedFlakeProvision`/`FlakeProvisionReport`
(`flake_provision.rs`) — the admit/run split that lets the shell record the
attempt between pre-flight and egress; the flake modules write no audit rows
themselves. Nix cache: `NixNarInfo`,
`NixTrustedPublicKeys` (`nix_binary_cache.rs:50,68`), route enum `VmNixCacheRoute`
(`vm_http/nix_cache/route.rs:28`).

**Guarantees.** The guest reaches only these routes (subnet auth). Each
re-validates: the nix cache admits only signed narinfos and verifies NAR bytes
before relay; flake provision re-derives the checkout from the broker's own
retained mirror and re-authorises the repo against this session's grants
(`vm_http/flake_provision.rs:120`). Model credentials are injected host-side
only: guest auth is stripped and the host key attached from the secret store.

**The brokered-effect driver.** An effect's `(request, outcome)` audit pair is
written by `vm_http/broker_effect.rs`, not by the handler: an effect declares
`BrokeredEffect` (which `EffectAuditTable`, how to *acquire* the guard, how to
`perform`), and the *driver* holds the `#[must_use]` `RecordedRequest` guard
across the effect and discharges it — `complete` with a truthful outcome,
`abandon` where no outcome is truthful, or into a streaming body that completes
on drop. Acquisition has two shapes: **two-phase** (`begin_effect` writes the
request row before the effect — the proxies, git-push staging, flake
provisioning) and **outcome-only** (`resume_effect` re-acquires the row an
earlier lifecycle event minted — agent-run outcomes, whose `agent_run` row is
written at run *launch*). `resume_effect` also *claims* the key for the guard's
lifetime, so two concurrent uploads for one run cannot both perform the effect
and then race for the outcome row's primary key; the loser is refused with
`409` rather than told a `200` it cannot verify. Each handler keeps a
*reject-before-begin* phase for everything that answers without attempting an
effect (a malformed body, a closed session, a foreign or unknown run, an
idempotent retry, a flake cache miss or a lock the classifier refuses), so those
record nothing. The authority-free nix-cache serve — already atomically paired
via `record_effect_coalesced` — joins with the route registry.

**Invariants.** Proxy clients refuse redirects
(`reqwest::redirect::Policy::none()`, `proxy_common.rs:708`) so a `Location`
header can't leak the live host key cross-origin. Per-route byte caps
(`MAX_VM_HTTP_BODY_BYTES=64K`, outcome 4M, streamed-response caps). Guest fields
(e.g. a flake request's `(repo, rev)`) are re-validated, never trusted;
store-hash/NAR-name inputs are parsed into strict typed enums.

**Neighbours.** Mounted by the in-VM broker (`VmHttpServices`, all
`Option<Service>`); proxies use minting for creds; git push feeds §5.7; clone
retains a `(repo, rev)` mirror (§5.8) that flake provision reuses; every route
is audited.

### 5.7 Git-push pipeline — host-side re-validation & replay

**Purpose.** Because the guest is untrusted, the broker never forwards the
guest's bundle to GitHub. It persists the bundle host-side and, at approval
time, **re-derives the object graph itself**: unbundle into an isolated repo →
`git rev-list` ancestry walk → re-upload every blob/tree/commit under the App
identity via GitHub's Git Data API → move the ref. Nothing the guest claims
(tip SHA, ancestry, object bytes) is trusted.

**Lives in.** `git_push_staging.rs` (1503), `git_push_approve.rs` (898, with its
test suite in `git_push_approve/tests.rs`),
`git_push_promote.rs` (1782), `git_push_trailers.rs` (the commit-trailer
vocabulary), `git_push_object_parse.rs` (827, tests in
`git_push_object_parse/tests.rs`),
`git_push_objects_cat_file.rs`, `git_push_walker.rs` (1485) +
`git_push_walker/`, `clean_git.rs` (661 — the git-flavoured wrapper: it owns
program resolution, stderr secret-redaction, and the success/exit-status policy,
delegating the supervision loop to `process_supervisor` (§5.5) and the env recipe
to `writ_core::git_env` (§5.1)).

**Stage flow.**
1. **Stage** (`git_push_staging.rs:151`): the guest POST persists `bundle` +
   `entry.json` receipt atomically (scratch → fsync → rename, idempotent by
   `RequestId`). No GitHub contact.
   **Review.** `writ promote show` prints the commits and patches that the push adds to
   its branch (`describe_push`), and a code that identifies them (`ReviewCode`). The broker opens an audit session for this, gets a
   read-only token through the usual policy check, and builds the same temporary
   repository as approve. It uploads nothing. It fails if the branch has moved,
   but doesn't check everything that approve does. For example, approve can still refuse
   the push because of the policy. The CLI prints control characters
   and invisible characters as codes, because the guest wrote the text.
2. **Approve** (`git_push_approve.rs`): stand up a fresh `0700` bare staging
   repo, fetch the replay base, unbundle, gate that the tip is a commit, plan the
   walk, replay, re-check the lease. Split at `PreparedApprove::commit` — the only
   step that moves a GitHub branch.
3. **Promote** (`git_push_promote.rs`): upload the closure via
   `replay_commits`, then issue the single ref write: a `PATCH` under
   `force=false` to advance an existing branch, or a `POST /git/refs` to create one.
4. **Replay/walk** (`git_push_walker.rs:319`): per-commit → tree closure
   → blob re-upload.

**Primitives.** `StagedEntry`/`GitPushStagingStore` (`git_push_staging.rs`);
parsed `StagingCommit`/`StagingTree` + `ParseObjectError`
(`git_push_object_parse.rs`); plan types `FastForwardPlan`, `ShaMap`
(`git_push_walker.rs`); the object-source
abstraction `trait GitObjectSource` with production `CatFileObjectSource`
(`git_push_objects_cat_file.rs`).

**Approving what was shown.** For an update, `show` lists the commits that aren't on the
branch yet. For a new branch, it lists the ones that aren't on the default branch. That
includes commits from other branches, which don't need uploading. The new branch would
keep them on GitHub after the other branch is deleted, so the operator has to see them.
The list always includes every commit that approve would upload.

Approve makes the list again from the current branches on GitHub. If its `ReviewCode`
differs from the one that the operator sent, approve fails before it uploads anything.
The operator can skip this check with `--without-review`, and the audit log then says so.
Just before creating a branch, approve also checks that the default branch hasn't changed
since it made the list. If somebody changes it between that check and the creation, nobody
notices. The audit log only says that the review was skipped if the approval succeeds. If
the operator has to reconcile the result by hand, the log has the reason they give then.

**Updating and creating branches.** A push either updates an existing branch or
creates a new one. The receipt says which, and the operator approves a change from
that starting point: the branch is at a particular commit, or it doesn't exist yet
(`BranchState::At` or `BranchState::Absent`).

To avoid uploading commits that GitHub already has, the broker needs to know what's
there. For an existing branch, it uses the commit in the receipt. For a new branch, it
lists every branch on GitHub and fetches them all. It never relies on the guest to say
where a new branch started. The push is refused if:

- it has no commits in common with GitHub;
- the bundle doesn't contain the commit and branch named in the receipt;
- Git's own checks find something wrong with the new objects, such as a disguised `.git`
  or a malicious `.gitmodules`; or
- the new branch's name clashes with an existing one, such as `a` and `a/b`.

To run those checks, the broker unpacks the bundle into a separate quarantine repository.
It then pushes from there to the staging repository, which has `receive.fsckObjects` turned
on. Git leaves out the commits that are already on GitHub, so a mistake in one of those
doesn't normally matter. The exception is a repository whose commit dates are far out of
order. Git can then send some old commits too, and refuses the push if one of them has a
mistake.

Many files and directories in a new commit are the same as before. `rev-list --objects`
lists the ones that might be new, and only those are uploaded. The others have the same
IDs on GitHub already.

**Guarantees.** The broker checks the state of the branch before the upload, after it,
and again just before publishing. It uses `rev-list` to find the ancestry, and doesn't
trust the guest's claims about it. GitHub refuses to create a branch that already
exists, so approve can't move a branch that the operator didn't know about. Updates are
slightly weaker, because GitHub only checks that they are fast-forwards. If somebody
rewinds the branch between the broker's last check and its update, nobody notices.
Objects reach GitHub only as App-identity re-uploads (optionally SSH-signed for the
Verified badge), never the guest's raw bytes.

**Authors and committers.** Approve creates new commits, so writ is their committer. The
name, email address and signing key come from the `git_push_publish` section of the
configuration (`commit_publisher.rs`). The author is still the one that the agent used.
Approve also adds a `Co-Authored-By` trailer for each model that worked on the change,
unless the agent has already added it. It gets these from the audit log
(`AuditLog::models_answering_session`).

**Invariants.** Parse-don't-validate on object bytes: the parser rejects
anything `git fsck` would (tree sort order, `.git`/name aliases, bad tz, NUL) so
an invalid object can't launder into a valid one. The planner refuses shallow
repositories and unrelated histories. When updating a branch, it also refuses histories
that have diverged or been rewound. Byte caps bound subprocess stdout
(`REV_LIST_STDOUT_BYTE_CAP=16 MiB`, `SMALL_STDOUT_CAP=4 KiB`); a per-object read
deadline + `max_object_bytes` bound `cat-file`, with poison + `killpg` on
timeout.

**Neighbours.** Fed by `vm_http/git_push.rs`; uses `github_git_db` (§5.8) for
authority; hardened subprocesses via `clean_git`; audit/mint rows are written by
the caller (`server.rs`); `boot_reconcile` recovers stranded carriers.

**Current-state note.** Entirely absent from `broker.md`. The former
`git_push_replay.rs` held a vestigial staging-repo bring-up path
(`GitPushReplayPlan`/`ingest_bundle`/`prepare_staging_repo`) constructed only by
its own tests — a dead duplicate of the live `git_push_approve.rs` bring-up. It
was deleted; its one live export, the commit-trailer vocabulary
(`TrailerSource`/`TrailerKey`/`TrailerValue`), moved to `git_push_trailers.rs`.

### 5.8 Git storage & transport

**Purpose.** Four host-side components under the pipeline:
- **`github_git_db.rs`** (571, with the `GitDataClient` request methods in
  `github_git_db/client.rs` and tests in `github_git_db/tests.rs`) — a typed
  client for GitHub's Git Database API
  (blobs/trees/commits/refs), used to re-create bundle commits object-by-object
  under the App identity so published commits land Verified. Split in two by
  lifetime: the bounded transport (`GitDataHttp`, one per broker, held on
  `BrokerState`) and the credentials (`GitDataClient`, one per approve, since
  the installation token is minted per approve).
- **`notes_repo.rs`** (1154, tests in `notes_repo/tests.rs`) — a shared bare-repo wrapper (used by both writ and
  bailiff) for attaching/reading git notes that carry signed run envelopes.
- **`vm_git_bundle.rs`** (1760) — plans/executes `git clone --mirror` + `git
  bundle create` for a guest clone request.
- **`vm_git_mirror_cache.rs`** (951) — a `(repo, rev)`-keyed on-disk cache of
  bare mirrors so flake provisioning reuses a mirror instead of re-fetching.

**Primitives.** `GitDataHttp`/`GitDataClient`/`CommitRequest`/`CommitIdentity`/
`TreeEntry` (`github_git_db.rs`); `NotesRepo`/`WriteOutcome` (`notes_repo.rs:120,101`);
`GitCloneBundlePlan`/`GitCredentialBoundary` (`vm_git_bundle.rs:51,22`);
`MirrorCache`/`MirrorCacheKey`/`MirrorCacheBounds` (`vm_git_mirror_cache.rs`).

**Guarantees.** `github_git_db`: every client is time-bounded by construction
(a `GitDataClient` can only be built from a `GitDataHttp`, which can only be
built from `GitDataTimeouts`), and the approve path is handed a client rather
than the credentials to build one, so it cannot construct a per-request
transport;
blobs are always base64 to avoid SHA desync; a signed `create_commit` returns a
SHA only if GitHub reports `verified:true`; `update_ref` hard-codes
`force:false` so non-fast-forwards surface as errors. `notes_repo`: byte-exact
round-trip (bypassing `stripspace`), append-only notes in a validated bare repo,
serialised by a per-repo process-wide mutex; the note **body is an opaque signed
envelope — verification lives in callers** (`run_verify.rs`), not here. Every
`notes_repo` git child is supervised (§5.5), so each invocation is bounded by a
wall-clock deadline, a stdout cap, and a process-group kill — these calls are
bailiff workflow steps, so an unbounded wait is a workflow that stops with no
diagnosis, and a `for-each-ref` over a corrupted ref namespace must not be able
to buffer without bound. `vm_git_bundle`: size cap + path-containment re-checked
post-run. `vm_git_mirror_cache`: atomic-rename publish, pin-protected + bounded
eviction.

**Invariants.** Commit-signature check (`github_git_db/client.rs:228`); bundle
byte cap + path containment enforced at plan time (lexically — the bundle does
not exist yet) and re-checked at runtime by a single `validate_bundle_location`
that canonicalises once and asserts both "under the work dir" and "not under the
mirror", so the two halves of the boundary cannot be updated out of step;
`GitCommitSha::parse`/`MirrorCacheKey` sha256 slug are parse-don't-validate;
cache eviction honours `max_entries` + `max_bytes` oldest-first and skips
pinned slugs.

**Neighbours.** `github_git_db` → git pipeline + minting; `notes_repo` →
`run_verify`, `server`, `agent_vm_daemon/materialize`, bailiff;
`vm_git_bundle`/mirror cache → the VM git endpoints and flake provisioning.

**Current-state note.** `notes_repo` is *not* bailiff-only: each daemon owns its
own bare repo (writ writes `refs/notes/writ/v1/*`; bailiff fetches those and
curates `refs/notes/bailiff/v1/plans/*`).

**Compaction.** Because §5.1 suppresses git's background auto-maintenance in
every repo writ owns, packing loose objects is now writ's job.
`NotesRepo::compact_if_needed` measures with `count-objects -v`, decides with the
pure policy in `notes_repo/compaction.rs`, and runs a plain `git gc` when the
repo passes **either** of git's own trigger points — `gc.auto`'s 6700 loose
objects or `gc.autoPackLimit`'s 50 packs — the aim being to do what git would
have done, where git would have done it, but synchronously and under the
per-repo mutex every other mutation here already takes.

Reproducing that policy turned out to mean honouring two details git states and
that are easy to skip. Git phrases both knobs as *more than* N, while a `CompactionThreshold`
is the count *at which* writ compacts, so `GIT_DEFAULT` is 6701 and 51 — 6700 and
50 would fire one object and one pack early. And the pack count is read from
`<repo>/objects/pack` rather than from `count-objects -v`'s `packs:` line,
because git's limit sees a narrower set than that line reports: a pack counts
only if it is **indexed** (a `.pack` with no `.idx` is `garbage:` to git) and
**not marked `.keep`**. Both were measured on git 2.54 rather than inferred.

That scan is the one piece of this subsystem that is not a supervised
subprocess, so it carries its own bound: `MAX_PACK_DIR_ENTRIES` refuses a pack
directory past a quarter-million entries rather than counting on. Refusing beats
saturating — a saturated count would read as "far over the pack threshold" and
provoke a full `gc` on a directory that plainly needs an operator, whereas the
error closes the retry gate and leaves the repo as compaction found it. It bounds
memory and iteration, not the kernel: a *stalled* filesystem blocks `read_dir` in
the calling thread with the notes-write mutex held, which is a property this
module's in-process file access already had (the retry-gate read has it too) and
which would equally hang the `count-objects` child's own walk.

Neither divergence is cosmetic, and both fail the same way: a repo over the threshold on
packs no `gc` can consolidate compacts, fails to progress, backs off an hour, and
repeats — for ever. The index half is reachable in this codebase specifically,
because writ kills a `gc` at `COMPACTION_GIT_TIMEOUT` and an interrupted repack
is how a half-written pack appears. (A killed repack usually leaves the `.idx`
too, and git counts *that* pair; so does writ. Matching git is the point, not
being cleverer than it.)

Two axes because writ has two shapes of repo, and the second is not decoration.
A daemon-owned notes repo grows chiefly by **loose objects** (three per note
write); bailiff's grows chiefly by whole **packs**, one per `fetch_from_remote`.
Under a loose-only policy bailiff's repo needed roughly 2200 note writes to trip
a threshold while accumulating a pack per fetch throughout — so on that repo a
loose-only threshold was not a smaller version of this policy, it was one that
essentially never fired.

The effectiveness check is **per axis**, and that is the load-bearing part rather
than a tidiness. `made_progress` demands a strict decrease on every axis that was
over its threshold, and asks nothing of an axis that was under it. Judging a
pack-triggered compaction by its loose-object count would call it effective
whenever the repo had no loose objects — exactly the state a fetch-heavy repo is
in when it trips the pack threshold — so the retry gate would never close and the
repo would run a full `gc` on every request, for ever. `CompactionTrigger` on the
outcome names which axis fired, both for that check and because "compacted: 51
packs" and "compacted: 6700 loose objects" are different stories for an
operator. `writd` calls it
after the note write in `sign_and_store_run`, so both `RunAgent` arms are covered;
a compaction failure is logged and does not fail a run whose envelope is already
durable.

Three facts behind that shape, each measured on git 2.54 rather than assumed.
(1) `gc` serialises against `gc` through `<repo>/gc.pid` — a second gc whose
recorded pid looks live refuses outright — whereas `git maintenance` does not
consult that lock at all, which is why `GC_ARGV` is a `gc` and why `--force` is
forbidden. (2) The prune grace (default two weeks) is the *only* concurrent-writer
mitigation these repos get: git-gc(1) lists two and the other is reflog
retention, which does not apply because a bare repo defaults
`core.logAllRefUpdates` to false and so writes no reflog. Because that grace is
the only one, writ *imposes* the date (`--prune=2.weeks.ago`, git's own default
spelled out) rather than inheriting it: the hardened recipe silences the system
and global config but deliberately not `<repo>/config`, and a `gc.pruneExpire=now`
set there makes a plain `gc` prune a freshly-written unreferenced object
immediately. (3) Compaction is read-safe even though it eventually
prunes writ's seed blobs. Those blobs are genuinely unreachable — git-gc(1) is
explicit that a note attached to an object does not keep it alive — but a note
lookup does not need them, because the notes tree keys entries on the OID's hex
string rather than on a reference to the object. `notes_stay_readable_after_a_gc_
prunes_the_unreachable_seed_blob` pins this, and bailiff has always relied on it
implicitly: a fetch only ever transferred the reachable objects, so bailiff's
mirror has never held writ's seed blobs.

Compaction runs on a request path, so a failure that repeats every request would
be a permanent tax on every agent run — and the worst case is self-sustaining, a
`gc` killed at the invocation deadline having published nothing, leaving the
loose count above the threshold for the next request to retry from scratch. A
per-repo retry gate (`COMPACTION_RETRY_BACKOFF`, one hour) bounds that to one
attempt per window, so the fallback is "no compaction" — what writ did before —
rather than "no compaction plus a deadline's delay on everything".

The gate is **durable** — a wall-clock deadline in `<repo>/.writ-compaction-retry-after`
— because the process it bounds is not always long-lived. It began as an
`Instant` in the notes-write mutex's payload, which was right for `writd` and
useless for bailiff: bailiff is a one-shot CLI, so the gate was born empty on
every `plan submit`/`review`/`implement`/`decide` and discarded at exit, and a
repo in the failing state paid a full `NOTES_GIT_TIMEOUT` twice per command
under a held lock instead of once an hour. `writd` had a weaker version of the
same hole across a restart, so "one attempt per hour" was already a stronger
claim than the mechanism supported.

It stays *behind* the mutex's payload — reachable only through `&self`/`&mut
self` on `NotesRepoState` — so consulting or moving it without holding the
notes-write lock is still unwriteable. Two consequences of wall-clock follow.
Reads fail *open* on anything missing or unparseable, because a corrupt gate
that disabled compaction for ever is worse than one extra attempt. And a
deadline further out than `COMPACTION_RETRY_BACKOFF` is treated as expired,
since the backoff is the only deadline this code can produce, so anything beyond
it means the clock moved.

The gate covers the whole attempt. It is consulted *before* `count-objects`,
because measuring is itself an invocation against the object directory and can be
the thing holding to the deadline; it closes on a failure at any step, including
the measurement taken *after* a successful repack; and it closes on a `gc` that
returns success having moved the count not at all, which would otherwise be a
full repack per request for as long as the cause lasts. "At any step" is
structural rather than remembered: `attempt_compaction` is not given the state to
record in, so the gate is written in exactly one place and no exit can forget it.
Three separate hand-written exits were tried first, and two of them missed a
path. That is reachable rather than theoretical:
measured on git 2.54, `gc.cruftPacks=false` in `<repo>/config` leaves young
unreachable objects loose, and writ's seed blobs are exactly those, so `GC_ARGV`
imposes `--cruft` alongside the prune date. Those two are where imposition stops
— they are the settings writ's stated guarantees rest on, whereas other config
can make a `gc` slower or looser without breaking a guarantee, and chasing every
knob would be re-implementing git's configuration in argv.

Bailiff now compacts too: `write_stage_note` and `write_decision_note` call
`compact_if_needed` after the note write and return the outcome beside the OID
(`NoteWritten`), the same shape and for the same reason as `sign_and_store_run`
— the note is durable by then, so a failure to pack must not turn a recorded
decision into a failed command. Deliberately after a *note write* and not after
a bare fetch: a fetch-only path would measure and skip on every read. That was a
real gap while the threshold counted only loose objects, because the fetches were
bailiff's actual growth; the pack axis closes it, since the packs those fetches
leave behind are now what the next note write's measurement sees.

**The repack gets its own deadline.** A plain `gc` rewrites all packs, so its
cost grows with total history while the threshold that fires it counts only the
recent backlog. It is the only command in the module with that mismatch —
everything else is O(one operation) — so bounding it like a `notes add` was what
let a repo grow large enough that no attempt could ever finish, at which point
compaction stops working permanently. `COMPACTION_GIT_TIMEOUT` (ten minutes)
replaces `NOTES_GIT_TIMEOUT` (two minutes) for the `gc` alone; `count-objects`
keeps the ordinary bound, being a walk of the 256 fanout directories with no such
growth.

The number is not sized to a legitimate repack but to sit past all of them, so
its job is catching a *wedged* git rather than a busy one. Measured on git 2.54,
a 3000-commit bare repo with 320 loose objects packs in 0.158s, which puts two
minutes somewhere around two to three million notes and ten minutes at roughly
ten times that. No fixed deadline survives unbounded growth — that is inherent —
but this moves the cliff past any plausible notes repo. The cost is paid only in
the state that trips it: the mutex is held throughout, so a killed repack stalls
note writes for its deadline, which `COMPACTION_RETRY_BACKOFF` then caps at ten
minutes per hour rather than per request.

Making the operation cheaper instead was investigated and does not work, which is
recorded so it is not re-proposed. `git repack -d` looks like the answer — pack
the loose objects without rewriting existing packs — but writ needs `--cruft`,
and git-repack(1) defines `--cruft` as "same as `-a`": a `repack -d --cruft` runs
`pack-objects --all --reflog --indexed-objects`, a full repack costing what the
`gc` costs (0.100s against 0.158s on the repo above, the difference being `gc`'s
cheap extra steps rather than the repack). And `--cruft` cannot be dropped,
because every note leaves one permanently unreachable seed blob, so a plain
`repack -d` leaves those loose — measured, 320 loose objects becomes 20, exactly
the unreachable ones — giving the repo a loose-object floor equal to the number
of notes ever written. That trades expensive-and-correct for
cheap-and-permanently-ineffective.

### 5.9 Run provenance — envelopes & verification

When `writd` finishes a `RunAgent` request, it stores a signed record
of the run in a Git note. Bailiff can fetch the note and check it
offline. An operator can also ask the daemon to compare the note with
the records it still holds.

#### What the broker signs

`writ-agent-run` defines the request and outcome types shared by the
host and guest. Both ways of running an agent use
`agent_run_envelope::materialize_signed_run_envelope` to build the
record from an outcome row and the files it names.

The note contains a `SignedRunEnvelope` (`run_envelope.rs`). Its
`output` field holds the encoded `OutputEnvelope` containing stdout,
stderr and the point where either stream was cut short. The metadata
includes a digest of those encoded bytes. The broker signs
`SignedRunMetadata::canonical_bytes()` (`protocol/views.rs`), using
the SSH signature namespace `writ.run-agent`. The order of the fields
in the compact JSON is part of the signed format. Deserialisation
rejects unknown fields.

#### Checking the saved files

A host process could change a file between capture and signing. For
example, an agent may leave a helper running that keeps appending to
stdout after the agent exits. The broker checks the length and hash
of each file against the outcome row before it signs anything. The host
records those values at capture time. For a guest run the broker
computes them from the uploaded bytes (§5.6). Both paths use
`writ_agent_run::Sha256Stream`.

The broker opens the path with `O_NONBLOCK | O_NOFOLLOW` and checks the
open descriptor with `fstat`. This avoids blocking while opening a
named pipe and ensures the check applies to the file it reads.

The broker keeps a bounded prefix for the note but checks the entire
recorded file. Even a change beyond the prefix must prevent signing.
The read stops at most one byte past the recorded length. That extra byte
is enough to detect growth, even if the writer never stops.

#### Verifying a copy of the note

`run_verify::verify_run_envelope` needs the note and an `AllowedSigners`
keyring. It checks the following in order.

1. Hash the output and compare it with `output_envelope_sha256`.
   A difference gives `OutputDigestMismatch`.
2. Look up the fingerprint in the keyring. An absent key gives
   `UnknownSigner`.
3. Check the metadata signature with that key. A failure gives
   `SignatureInvalid`.

The first check also matters when asking the daemon to verify a note.
Suppose a file contains the original signed metadata but someone has
replaced the output. The daemon only receives the metadata and signature,
so it could confirm its own record without noticing that your copy had
changed. `writ agent verify` calls `run_verify::check_output_digest`
locally before sending `ClientMessage::VerifyAgentRun`.

The daemon verifies the signature, looks up the run and reconstructs the
output digest from its own files. `run_provenance::cross_check` compares
the session ID, prompt hash, exit code, completion time and output digest.
The daemon reports missing requests and outcomes separately. Only a
completed comparison with no differences counts as corroboration.

This comparison can catch an edit to the note, a changed stream file or
a mistake in either writer. It assumes the host account is trusted (§1).
That account controls both the signing key and the audit log.

### 5.10 Clients & UI

Choose a client according to where it runs and what it needs to do.

| Caller | Interface | Code |
| --- | --- | --- |
| Operator on the host | `writ` commands over the Unix socket | `src/bin/writ.rs` and `src/cli/` |
| Bailiff | Open a session, run an agent or close a session over the Unix socket | `src/writ_client.rs` |
| Agent in a VM | `writ-vm` commands over the broker's per-session HTTP API (§5.6) | `crates/writ-vm-client/`, re-exported as `writ::vm_client` |
| Local dashboard or script | Read-only JSON over loopback HTTP | `src/ui_http/` |

The guest gets `WRIT_BROKER_URL` and `WRIT_BROKER_TOKEN` when the VM
starts. The broker holds the GitHub credentials. The guest checks for
obvious problems, such as a branch that points at a different commit
from the one proposed for a push. The broker independently checks each
request. The shared message types live in `writ-vm-git`.

The UI requires a bearer token and accepts only GET requests. It returns
405 for writes. Check `/v1/health` for service health and
`/v1/agent-vms` for the VM list. A request to
`/v1/agent-vms/{session_id}` returns the same fields for one VM. Both
routes use `sessions_with_latest_run` to read session and run records
together. The list batches lookups to limit database calls.

Use the `current_run_id` from a VM entry to query
`/v1/agent-runs/{run_id}`. You can still use that ID after the session
closes. The response reports the hashes recorded at completion. To
compare those hashes with files on disk, use the checks in §5.9.

### 5.11 bailiff — workflow on top of writ

**Purpose.** A separate binary implementing a per-plan **submit → review →
decide → implement** workflow layered on writ's `RunAgent`/`OpenSession` RPCs.
Each step verifies a broker-minted signed run envelope and records a
bailiff-owned note in bailiff's own bare git repo, keeping product-level
workflow out of the security-critical broker.

**Lives in.** `crates/bailiff/` (`bailiff_plan_{submit,review,implement,write,
read,view,note,state}.rs`, `bailiff_stage.rs`, `bailiff_decision.rs`,
`bailiff_repo_guard.rs`, `bin/`).

**Stage phases.** The three agent-run workflows are compositions of a shared
phase vocabulary in `bailiff_stage.rs`, not three hand-written bodies:
`open_plan_stage` (take the plan lock, then gate), `compose_with_plan_body`
(read the submission note, verify the planner envelope, splice the body under
the stage's framing), and one of two run phases. `AgentStage` is `PlanStage`
minus `Decide` — the stage with no agent run — and `PlanBodyStage` refines it
further to the two stages that *consume* a plan body, so "compose a prompt for
decide" and "splice a plan body into the planner's own prompt" are both
unrepresentable. Each phase's error type is total for its callers, so every
workflow's map into its own error enum is an exhaustive match with no
unreachable arm.

**Session ownership is a type-level distinction.** `run_under_owned_session`
(submit, review) opens the session, binds `RunAgent` to it, cross-checks the id
the broker stamped into the signed metadata, and closes it on every exit path
after the open. The broker requires this: its host-spawn arm refuses a
`RunAgent` with no `session_id`, because the run's `agent_run` row keys onto a
`session` row and there is no honest id to record without one (it used to mint
an unopened `SessionId` and stamp it into the signed envelope, which claimed a
session no verifier could resolve). `run_under_broker_session` (implement) does
none of that: writd's VM dispatch arm mints its own audit session and closes it
before `RunAgent` returns — and correspondingly *refuses* a caller-supplied
`session_id`. Two functions rather than one function over a flag, so the
close-session path is not *reachable* from the VM-dispatched stage. Callers are routed by the
data they hold — only implement has an `AgentVmWorkspaceBootstrap`, which is the
same field writd's dispatch keys on.

**Workflow.** One transition relation, in `bailiff_plan_state.rs`. `NotePresence`
is the observation (whether the plan's ref exists, which of the four notes exist,
and the decision's outcome — ref existence is what keeps an untouched id apart
from an existing-but-empty ref, which is an anomaly rather than a fresh plan),
`derive_state` parses it into a `PlanState` (Absent/Submitted/Accepted/Rejected/
Reviewed/Implemented/Corrupt), and `allows(state, stage)` is the gate every
mutating verb calls — submit from `Absent`, review from `Submitted`, decide from
`Reviewed`, implement from `Accepted` **or `Implemented`**.

`implement` is the one repeatable stage: fan-out is N implementer runs on one
accepted plan, so a plan that is already `Implemented` may take another attempt.
Each attempt owns a seed (`<plan-id>::implement`, then `::implement::<n>`;
attempt zero keeps the pre-fan-out bytes so existing notes are not orphaned) and
attempts are **dense from zero**, which is what lets the gate ask about attempt
zero alone rather than scanning. A gap is refused, not truncated. The attempt
index is chosen by the workflow under the plan lock, never named by an operator,
and it rides on `StageNoteSlot` rather than on `AgentStage` so that "the third
submission" stays unrepresentable. Attempts on one plan share that lock, so they
serialise; parallel variants would need the write keyed by `(plan, attempt)`. Review precedes the decision because
reviewer feedback is an input to it (`2026-05-11-agent-plans.md`: "the review →
decide → execute cycle"; "reviewer feedback is for the decision, not for
execution"). The four ad-hoc idempotency gates are
subsumed: a stage is illegal from the state it produces, so "already decided /
reviewed / implemented" needs no separate check (the write-side
`write_note_if_absent` rejection remains as the backstop, in the same spirit as
the approve path's SQL triggers).

`Corrupt` is *defined by* the relation rather than listed separately: it is any
note set no legal stage sequence could have produced. That makes the corruption
detector and the gate two readings of one definition, checked by a reference
implementation that walks the relation without consulting the state⇒presence map
(`reachable_presences_are_exactly_the_non_corrupt_states`).

**History.** Until 2026-07-26 this was four disagreeing encodings: `plan_decide`
read no precondition at all (so it could stamp a verdict on an unsubmitted plan
and *manufacture* the `Corrupt` row the display layer exists to report),
`submit_review` gated on the submission alone, `submit_implement` gated on
submission → `Accepted` → no prior implement but never read the review note at
all, and `BailiffPlanSummary::state` derived a fourth relation for display whose
"highest stage reached" rule assumed the opposite stage order. Unifying them
tightened every gate; see `docs/plans/2026-07-26-bailiff-workflow-as-data.md`
for the delta table.

**Reading back.** `bailiff plan show` renders each note's metadata and
verification status; `bailiff plan dossier` renders what the runs *produced* —
the approved plan body once, then every implementer attempt's verified stdout —
which is what makes N variants comparable. The dossier re-verifies against
writ's current copy rather than trusting the note, withholds the bytes of any
attempt that fails to verify (recording the failure per attempt, so one bad
attempt does not hide the rest), and length-prefixes agent-controlled bytes
(`stdout_bytes=<n>` then exactly `n` bytes) so the output stays parseable
without escaping what a human needs to read. The shared fetch→verify→decode
chain is `read_verified_output`; acceptance policy is the caller's, because the
planner's stdout must be non-empty text while an implementer's need not be.

**Guarantees & invariants.** Each stage attaches a distinct note under one
per-plan ref `refs/notes/bailiff/v1/plans/<id>` at deterministic per-stage seed
OIDs, projected from `AgentStage::note_seed`. Every signed stage runs
fetch → verify: fetch writ's `refs/notes/writ/v1/*`, re-decode the envelope,
check metadata+signature parity against the RPC reply, then
`verify_run_envelope`. All three envelope-bearing stages go through one
`write_stage_note`; append-only/idempotent via `NotesRepo::write_note_if_absent`
(duplicate → `WriteStageNoteError::AlreadyRecorded`, which names its stage);
`deny_unknown_fields` on all notes; cross-plan `PlanIdMismatch` guards.

The three note bodies are field-identical and emitted by one `stage_note!`
macro, but stay **distinct types**: `read_plan_body_bytes` takes the submission
specifically, because its body is what gets spliced into the reviewer's and
implementer's prompts, and under a shared type handing it the review note would
compile. The macro removes the duplication at the source; the type system keeps
the distinction at the call sites. Their canonical bytes are pinned by a
checked-in literal, since a wire-format change orphans every note already in an
operator's repo.

**Locking.** Single-writer **per plan**, via `PlanGuard` (`bailiff_repo_guard.rs`):
one `flock` on `<bailiff_repo>/bailiff-locks/<plan-id>.lock`, taken on a blocking
thread and held for the whole workflow, so every gate-then-write sequence is
atomic. `acquire` waits rather than failing — the holder is typically
mid-LLM-run. All four mutating verbs take it, including `decide`, which before
2026-07-26 took no lock at all.

A **second, repo-wide** lock (`lock_repo_mutations`,
`<repo>/bailiff-locks/_repo-mutation.lock`) serialises every mutation of the
repo — fetches into the shared writ mirror and note writes alike. Per-plan locks
are the wrong granularity for git's repo-level structures:
`NotesRepo::fetch_from_remote` states that "Git's index / refs / objects writes
are not safe under concurrent fetch+notes-add into the same destination" and
enforces it with a *process-wide* mutex, which is the one scope that does not
help two `bailiff` processes on different plans. Held across each
fetch→read→write, inside the plan lock — the ordering is total (plan, then
mutation), so the pair cannot deadlock.

Waiting on a plan lock **polls with async backoff** rather than parking a
`spawn_blocking` worker on a blocking `flock`: a plan lock can be held across an
agent run, and a waiter occupying a pool worker for that long starves the holder
of the worker it needs to write the note that would release the lock.

One mechanism per scope, not two per scope: an `flock` binds to an *open file
description*, so two `open` calls contend even inside one process, and the kernel
supplies the in-process queueing that an earlier draft built a mutex registry to
provide. `PlanGuard::run_blocking` hands its lockfile *to* the blocking task, so
a cancelled workflow keeps the lock until its closure actually returns.
Per-plan granularity is safe because each plan owns its ref and git updates refs
through their own lockfiles (measured: 32 concurrent cross-process `git notes
add` calls on distinct refs, all successful); concurrent *git invocations*
against one repo are serialised a layer down by `NotesRepo`'s own per-path
mutex.

**Current-state note.** The bailiff *split* is **complete in code**: the writ
root crate has no `agent_plan` module and no plan/decide CLI verb (top-level
`Cmd` is only OpenSession/CloseSession/Request/AgentVm/Agent/Promote). bailiff's
docstrings match: they describe the strip in the past tense, not as pending.

---

## Appendix: design journals (historical)

These predate this document and are **journals of how subsystems were built**,
decomposed into slices. They remain useful for *rationale and empirical
findings*, but where they describe directory layout, schema, or "what exists,"
this document is authoritative. Do not extend them slice-by-slice; record new
rationale in a dated `docs/plans/` slice and update §5 here.

| Journal | Still useful for | Superseded here by |
|---|---|---|
| [`broker.md`](./broker.md) | The original "why this shape": capability model, why-a-DU, the audit rationale, XDG path conventions. | §1, §4, §5.1–5.4 (its file layout and 4-table schema are stale). |
| [`apple-container-agent-vm.md`](./apple-container-agent-vm.md) | Empirical VM-isolation findings, PF strategy, the no-egress proof spikes, the Nix-in-VM reasoning. | §5.5, §5.6. |
| [`ipv4-only-network-confinement.md`](./ipv4-only-network-confinement.md) | The IPv6-confinement security argument: why the deny is interface-scoped, the guest handoff (its guest-side interpreter is now built; the host release path is not) and broker-ingress layers behind `ipv4_only_locked_v1`, and the evidence protocol for proving any of it. Not a journal: it is the target state, with layer 1 described as shipped. | §5.5 for what exists; the plan is `docs/plans/2026-09-01-ipv4-only-locked-v1.md`. |
| [`vm-mediated-push.md`](./vm-mediated-push.md) | The trust-boundary argument and ancestry-validation reasoning behind the push pipeline. | §5.7. |
| [`approve_state_machine.md`](./approve_state_machine.md) | The approve/reject state model and boot-reconcile design (schema "v5" is a snapshot). | §5.4, §5.7. |
| [`approve-crash-injection-harness.md`](./approve-crash-injection-harness.md) | The deterministic crash-injection test design (fake GitHub, fake origin, crash points). | Still current as a *test* design; not superseded. |

Planned implementation slices live in [`../plans/`](../plans/); the structural
remediation of the debt noted in §2–§3 is
[`../plans/2026-07-17-architecture-refactor-backlog.md`](../plans/2026-07-17-architecture-refactor-backlog.md).
