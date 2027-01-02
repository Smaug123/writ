# Keep agent VMs running when `writd` restarts

Implement this plan with each stage on its own branch, stacked as necessary on
previous branches, so that a reviewer can review each branch in isolation.

## The problem

When `writd` starts, it stops every agent VM left over from the previous process.
Installing a new `writd`, or closing the terminal it runs in, therefore destroys
any work an agent hasn't pushed yet.

The VMs themselves are fine. They run under Apple's `container` service, so they
keep going when `writd` exits, and so do their networks and firewall rules.
`writd` stops them because it can no longer serve them. It kept these things only
in memory:

| What was lost | What the guest needs it for |
| --- | --- |
| The session's token | Every request to the broker |
| The listener on the session's port | Every request to the broker |
| The run's prompt and model | Starting the agent |
| The task that waits for the run to finish | Stopping the VM afterwards |
| The run's slot | Enforcing `max_concurrent_agent_runs` |
| The list of Nix packages the session may download | Nix downloads (see stage 4) |

The rest is already on disk. The session record has the port, subnet, VM
name and IPv6 mode, and the audit log says whether the session is still open and
whether its run has finished.

## What should happen instead

After a restart, each saved session ends up in one of three states:

- **Resumed.** `writd` listens on the same port and accepts the same token. The
  agent sees an outage and then carries on.
- **Stopped.** This is what happens to every session today. It applies when the
  session can't or shouldn't continue.
- **Detached.** The VM keeps running without a broker, and `writ agent-vm list`
  shows it as detached. You can still open a shell in it with `container exec`,
  stop it, or restart `writd` to try again. This happens when `writd` couldn't find
  out whether the session can continue, for example because `container` didn't
  answer. It also happens if the new `writd` expects a different version of
  `writ-vm`.

These guarantees must hold:

1. `writd` never resumes a session whose audit session is closed.
2. `writd` never serves a VM until it has reinstalled that VM's firewall rules and
   read them back.
3. Every VM has a session record until it has been removed.
4. `writd` doesn't store the token, only a hash of it.
5. The audit log records each time `writd` resumes a session.

### This changes what a restart means

At the moment, restarting `writd` takes away every agent's access. After this
change it doesn't. An agent still can't use the broker while `writd` is stopped,
but it can again once `writd` is back. To end a session for good, use
`writ agent-vm stop`.

### What isn't covered

- **Runs still waiting for a slot.** They exist only in memory and are lost, as
  they are now. Keeping them would mean storing prompts on disk.
- **VMs that are still starting.** They are stopped. An agent run hasn't received
  its prompt at that point. A command may already have been running, normally for no
  more than two seconds, which is how often `writd` checks whether setup has finished.
- **`RunAgent` runs, which `bailiff` uses.** The caller waits on a connection that
  the restart breaks, and the details needed to sign the result are lost with it.
  These VMs are stopped, as they are now.
- **Rebooting the Mac.** That stops the VMs themselves.
- **Broker VMs, and every IPv6 mode except `ipv4_only_no_guest_ipv6`.** That is the
  only mode that can start a session on current versions of `container`. Any other
  sessions are stopped.
- **Upgrades that change how `writ-vm` talks to `writd`.** The broker only accepts
  clones, pushes and results from a `writ-vm` with the same contract version. If
  that changes, running sessions become detached. Push anything you want to keep
  before such an upgrade.
- **Requests in progress when `writd` stops.** They fail and have to be retried.
  Both agents already retry model requests (see below), but a `nix` command may need
  running again. If `writd` crashes after saving a push but before replying, the
  agent may push again, and you will see the same push twice in `writ promote list`.

## How agents cope with an outage

I measured this on 2026-12-31 with the current guest image, which has Claude Code
2.1.358 and Codex 0.180.0. A fake model server on an isolated network dropped the
connection halfway through an answer, then refused new connections for a while.
Each result comes from a single run.

| Outage | Claude Code | Codex |
| --- | --- | --- |
| 15 seconds | Finished | Finished |
| 1 minute | Finished | Finished |
| 3 minutes | Failed | Finished |
| 10 minutes | Failed | Not measured |

I also tried refusing connections from the start. Both agents finished after 47
seconds and after 2 minutes 47 seconds. After nearly 10 minutes, Codex finished but
Claude Code had failed.

Claude Code gave up between 2 minutes 20 seconds and 3 minutes into the outage. In a
separate 4-minute outage it failed with its default settings, but finished with
`CLAUDE_CODE_MAX_RETRIES` set to either 15 or 300. I haven't tested 300 with a longer
outage.

How long is an outage likely to be? I have logs of ten starts on this Mac. Four took
less than 0.3 seconds, five took between 7 and 113 seconds, and one never finished.
Each slow start spent almost all of its time reading the signing key from the
Keychain, which is where macOS can stop to ask for permission. It can ask again
after a new build, so an upgrade is when the outage is likely to be longest.

The other weak point is `writ-vm`, which reports a run's result only once. If
`writd` is down at that moment, the result is lost, and because `writd` never
hears that the run ended, the VM stays up until somebody stops it. The same thing
happens if `writ-vm` can't fetch its prompt.

## Alternatives

- **Run a separate broker process for each VM.** Those processes would survive a
  `writd` restart, so agents wouldn't notice it at all. But each would hold
  credentials, run an old version after an upgrade, and need its own protocol to
  talk to `writd`. That is a lot to maintain to avoid a short outage that agents
  can already handle.
- **Pass the open sockets from the old `writd` to the new one.** This doesn't help
  after a crash. It also still needs everything in this plan, because the new
  process has to learn the same facts.
- **Store the token itself.** `writd` only ever compares it with what the guest
  sends, so a hash is enough. The token has 244 random bits, so nobody can
  find it from the hash by guessing.

## Design

### The session record

Add an optional section to the record, and raise the schema version to 4:

```rust
/// Present once the session can be resumed.
struct Resumable {
    token_hash: TokenHash, // SHA-256
    contract: u32,         // writd's VM_HTTP_CONTRACT_VERSION when the VM started
    workload: Workload,
}
enum Workload { Command, AgentRun(AgentRunId) }
```

`writd` writes it when the guest reports that setup succeeded.

An agent run must not start work before then, or a crash in between would lose that
work. So `writd` only hands over the prompt after writing this section, and a guest
that asks for it earlier has to wait. If `writd` crashes after writing the section
but before handing over the prompt, the run can't start. The guest then abandons it
(see stage 1). None of this applies to `RunAgent` runs. They never get this
section, so they get their prompt straight away, as now.

A record without this section is always stopped. That covers old records, VMs that
were still starting, and `RunAgent` runs, which never get one. No separate rules
are needed for them.

Writing this section must fail if the record has been removed. Otherwise it could
recreate the record of a session that was stopped at the same moment.

An older `writd` refuses to start if it finds a version 4 record, so stop all agent
VMs before going back to an older version. The change from version 2 to version 3
had the same restriction. Stage 7 also changes the audit database, which can't be
undone: an older `writd` can't open it, even with no VMs left.

### Deciding what to do

A pure function takes the record, what the audit log says and the current
configuration. It returns `Resume` with the validated details, or `Stop` or `Detach`
with a reason.

It returns `Stop` unless all of these are true:

- the record has a `Resumable` section
- the audit session exists and is open
- the run, if there is one, is in the audit log under the same session, and has no
  recorded result
- the broker runs on the host, and the IPv6 mode is `ipv4_only_no_guest_ipv6`, both
  in the record and in the current configuration
- the subnet pool is the one configured now, and both the subnet's index and the port
  are in their configured ranges

If they are all true but the contract version has changed, it returns `Detach`.
Resuming would leave an agent that can think but can't push. (`contract` is the version
that `writd` had, not one that the guest reported. If the guest was already out of
date when it started, it couldn't push before the restart either, so resuming it
doesn't make anything worse.) Still check that the VM exists. If it has gone, stop the
session instead, because there is nothing left to keep.

The pool and port matter because the configuration may have changed. Until now no
session has outlived the configuration it started with. In particular, `writd`
avoids overlapping subnets by comparing their index within the pool, which only
works if every session uses the same pool.

Stop all VMs before changing `state_dir`, or turning off agent VMs in the
configuration. `writd` only looks for records in the directory that is configured now,
so it wouldn't know about the old VMs.

Also stop them before changing the subnet pool in the firewall helper's own policy file.
The helper refuses to touch rules for a subnet outside its pool, so it couldn't clean
up after the old VMs. Both of these are already true today.

New requests from a resumed session follow the new configuration. For example, if you
remove a repository from `writable_repos` and restart, an agent can no longer get
permission to push to it. A restart doesn't affect permissions that a session already
has. They last for as long as they would have without it.

Some settings only reach a VM when it starts, such as the keys that its Nix trusts. A
resumed VM keeps the old ones, so stop it if you change those.

### Starting up

The order matters:

1. Load the records and decide what to do with each one.
2. Stop the sessions that can't continue. First delete the `Resumable` section from the
   record. If stopping one fails, a later start then can't change its mind, for example
   because the configuration has changed back.
3. For each session to resume:
   1. Check with `container` that the VM is running on the expected network.
   2. Listen on the recorded port. Don't answer requests yet.
   3. Reinstall the firewall rules with the existing `install --deny-guest-ipv6`
      command. It replaces the rules atomically and reads them back, so the
      privileged helper doesn't need to change.
4. Look for audit rows without an outcome, as now. This has to happen before any
   guest is served, or it would report requests that are still in progress.
5. For each resumed session, record that in the audit log, then start answering
   requests.
6. Accept connections from the `writ` command. New sessions can't start before
   this, so they can't take a port or subnet that a resumed session needs.

If step 3 finds that the VM is gone, that its network is wrong or that the firewall
rules can't be confirmed, stop the session. If `container` fails or times out, or
the port is in use, leave the session detached.

New sessions must not use the port or the subnet of a detached one. The detached
VM's firewall rules still allow its old port, so its requests would reach the wrong
broker. `writd` already avoids subnets that have a saved record, but it compares
their index in the pool. If the pool has changed, the same subnet can have a
different index, so compare the addresses instead.

One stuck VM must not keep the others offline. Steps 2 and 3 therefore have a time
limit for each session as a whole, because stopping one can take dozens of commands.
When the time runs out, kill the command that is running. If stopping a session
fails, `writd` currently refuses to start. Instead, leave that session detached,
keep its record and carry on. Its audit session has already been closed, so it can
never be served again. If closing the audit session is what failed, `writd` still
refuses to start.

Treat a stop that fails later on in the same way. A run that finishes normally can
leave a session detached too, if its network can't be removed.

Every minute, try again to clean up each detached session that is being stopped. Until
that works, the session keeps its port, its subnet and its place in the limit on runs,
because its VM may still be running. The network health monitor only watches sessions
that `writd` is serving. A detached session may have a closed audit session, or a
subnet from an old pool.

A VM's firewall rules may outlive it, and macOS may give the same interface names to the
next VM. The old rules then block the new VM's traffic, so it fails to start. That is
safe, and the next cleanup attempt fixes it.

Installing rules needs more care than removing them, because an install that finishes
late can put back rules that a cleanup has already removed. The helper runs as root, so
it can survive being killed, and even the death of `writd`. So:

- never kill an install and carry on. Wait for it. Each command that the helper runs
  already has a 30-second limit.
- the helper holds a lock while it changes the rules, so that one left over from a
  killed `writd` can't interfere with the next. This means installing a new helper.

`writd` also still refuses to start if it can't stop a session that has its own broker VM.
That broker writes to the audit database directly, so step 4 could mistake a request
that is still in progress for one that was abandoned.

## Stages

Each stage updates `docs/design/architecture.md` for the behaviour that it changes.

Stages 1 to 5 don't depend on each other. Stage 5 is worth having even if we go no
further, and so is the part of stage 1 that abandons a run. The others only
matter once VMs survive a restart.

### Stage 1: make the guest keep trying to report its result

**Depends on**: nothing. Needs new guest and broker images.

- `writ-vm` retries when it can't connect or gets a response that might be
  temporary. It waits longer each time, up to 30 seconds, and doesn't give up. The
  VM has nothing else to do by then, and stopping the session still ends it. Each
  attempt has a time limit as well, in case the broker accepts a connection and then
  never answers.
- The broker puts its contract version in every reply, and `writ-vm` ignores replies
  without one. While `writd` is away, some other program on the host could be listening
  on that port.
- List the responses that are final, and retry everything else. For example, 426
  means the contract version is wrong, which won't change. The broker also uses 400
  for an upload that was cut off, which is worth retrying, so give that case a
  different status.
- If a run won't have a result, the guest tells the broker to abandon it, and the
  broker logs the reason and closes the session. That stops the VM. At the moment it
  would wait forever. The outermost guest script does this after every run, because
  `nix develop` might fail before `writ-vm` starts. The broker ignores it if the run
  already has a result. If a result is still being saved, the guest has to ask again.
- `RunAgent` stops waiting when the session closes, too. At the moment it waits for its
  whole 30-minute timeout.
- Don't record such a run as failed. The agent may never have run, and `RunAgent` would
  sign that as the agent's work.
- `writ-vm agent run` also keeps trying when it checks the broker's version, which it
  does before anything else.
- Set `CLAUDE_CODE_MAX_RETRIES=300` for Claude, so that it waits longer than two
  minutes for the broker.
- Increase `VM_HTTP_CONTRACT_VERSION`. Otherwise `writd` could later resume a run
  whose old `writ-vm` had already tried to report its result, once, and given up.
  The broker VM uses the same contract, so `BROKER_PROTOCOL_VERSION` has to increase
  too.

**How we know it works**

- Property: for any sequence of connection failures and responses, `writ-vm` sends
  the same result each time, stops at the first final response, and never waits
  more than 30 seconds. Test this with a pure function that chooses the next step,
  so that the test doesn't need to sleep.
- Test: a server that is down, or that stops answering, when the agent finishes gets
  the result once it is back.
- Test: if the agent can't start, or `writ-vm` never runs, the session closes without a
  result. If there is already a result, nothing changes.
- Test: `writ-vm agent run` waits for a broker that isn't there yet.

### Stage 2: make saving a run's output safe to retry

**Depends on**: nothing.

`writd` writes the output files directly to their final names. If it crashes
halfway through, a retry finds a file with different contents and fails every time.
Until now that couldn't happen, because the VM didn't outlive the crash. Write to a
temporary file, then link it into place. Don't use a rename, because that could replace
output that is already there.

**How we know it works**

- Test, which fails today: leave behind each possible partial write, retry the
  upload, and check that it succeeds and the files are complete.
- The existing tests that refuse different contents still pass.

### Stage 3: check tokens against a hash

**Depends on**: nothing. Doesn't change behaviour.

The HTTP session holds a `TokenHash` instead of the token. Nix sends the token as a
Basic password, so decode that header and check the login and the hash separately.

**How we know it works**

- Property: for any header, the new check and the old one give the same answer.
  Keep the old check in the test.
- The type of a running session no longer contains the token.

### Stage 4: let Nix recover from a restart

**Depends on**: nothing.

The broker only lets a guest download a package after it has served that package's
description, and it remembers this in memory. Nix, however, remembers descriptions
for 30 days. After a restart it would skip straight to the download, and the broker
would refuse it every time.

Set `narinfo-cache-positive-ttl` to about a minute in the guest's `nix.conf`, so
that Nix soon asks for the description again. `writd` generates that file, so this
doesn't need a new image. It does mean more requests, so measure how long a VM with
`--warm devshell` takes to start before and after. If it is noticeably slower, save
the list to disk instead.

**How we know it works**

- Test with the real `nix` and a new broker process: look up a package, restart the
  broker, wait for the cached description to expire, and download the package. This
  fails today.

### Stage 5: don't let one stuck VM stop `writd` from starting

**Depends on**: nothing.

Add the time limits to stopping a session, leave a session detached if stopping it
fails, and keep trying to clean it up. Don't give its port or subnet to a new session.
This only applies when the broker runs on the host. Count detached runs towards the
limit, and stop monitoring the network of detached sessions.

This is large enough for three PRs: the time limits, then detaching sessions, then
counting the runs.

**How we know it works**

- Test: with one session for which every `container` command hangs, `writd` still
  starts within that session's time limit, stops the others and lists that one as
  detached. No command is left running.
- Test: if the audit session can't be closed, `writd` refuses to start.
- Property: a new session never gets a port that is in a saved record, or a subnet
  that overlaps one, even if the pool has changed since.
- Test: `writd` still refuses to start if it can't stop a session with a broker VM.
- Test: with a limit of one, a detached run stops a new run from starting until its
  cleanup succeeds. Its network never appears in the audit log.

### Stage 6: record which sessions can be resumed

**Depends on**: stages 2, 3 and 4. A session that started before stage 4 would have the
old Nix settings, and a crash before stage 2 could leave a half-written result. Neither
must be recorded as a session that can be resumed.

Add `Resumable` and schema version 4, write it when setup succeeds, and hold back the
prompt until then. `writd` still stops every session when it starts.

**How we know it works**

- Property: any record can be written and read back unchanged. Version 2 and 3
  records still load, and never have the new section.
- Property: for any order of "setup finished", "prompt requested" and "stopped", the
  guest never gets its prompt before the section is on disk, and a removed record
  never comes back.
- Test: crash on either side of writing the section. Either the guest never got its
  prompt, or the section is there.
- The token never appears in the state directory.

### Stage 7: resume interactive sessions

**Depends on**: stages 5 and 6. Needs a new firewall helper, which has to be installed as
root.

Add the decision, the startup order and the audit table, which needs schema version
13. Resume `Workload::Command` sessions, and keep stopping agent runs. The network
health monitor has to start as well, because at the moment it only starts with the
first new session.

**How we know it works**

- Property: the decision matches a simple list of the rules, over every
  combination of its inputs.
- Property: start sessions, stop some, crash at a random point, change the
  configuration and restart. The guarantees above hold every time. Drive this
  through the crash points that the approve tests already use, with the fake
  `container` and firewall tools.
- Test: kill `writd` while the helper is about to load a VM's rules, and start it again.
  Once the VM has been cleaned up, its rules never come back.
- Test: a client with the old token gets an answer from the new daemon on the same
  port. A client with the wrong token doesn't.
- Test: each failure in step 3 leaves the session stopped or detached, as described,
  and doesn't stop another session from resuming.

### Stage 8: resume agent runs

**Depends on**: stages 1, 2 and 7.

Resume `Workload::AgentRun` sessions, and start the task that waits for the run and
then stops its VM.

Every surviving run counts towards both `max_concurrent_agent_runs` and the limit on
waiting runs, even if there are now more of them than those limits allow. Stopping
the extra ones would lose work. No new run is accepted or started until enough of
them have ended.

**How we know it works**

- Extend the stage 7 property to runs. Each run gets at most one result, and its VM
  is stopped once it has one, even if `writd` crashes between the two.
- Property: no new run starts while the number of runs, including resumed and detached
  ones, is at or above the limit. This holds for any limits, including ones lower than
  the number of surviving runs, and whichever run ends first.

### Stage 9: prove it on a real VM

**Depends on**: stage 8.

Add `scripts/prove-agent-vm-restart.sh`. Start an interactive session and a run,
kill `writd` with `SIGKILL` and start it again. Then check that:

- both VMs are still running, and both can use the broker
- the run's result arrives and its VM stops
- neither VM can reach the internet, before, during or after the restart
- a session whose VM was removed during the outage is cleaned up

Then explain in the README what a restart does now.
