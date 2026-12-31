//! Run a host tool such as `git` or `nix flake archive` with a timeout and a limit
//! on captured output. Use [`run_supervised`] from async code or
//! [`run_supervised_blocking`] for a synchronous caller.
//!
//! Choose the program, arguments, environment and working directory. If you clear
//! the child's environment, call [`resolve_program`] first. The supervisor starts a
//! new process group and sends `SIGKILL` to that group even when the command exits
//! normally, so helpers left in the group cannot keep working.

use std::path::{Path, PathBuf};
use std::process::{ExitStatus, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::process::Command;

use crate::process_spawn;

mod capture;

use capture::{Absorb, CaptureBuffer, CapturePolicy};

const CHILD_EXIT_POLL_INTERVAL: Duration = Duration::from_millis(10);

/// How long the supervisor waits to reap a child after sending `SIGKILL`. A
/// command run through `sudo` can become a privileged process the parent cannot
/// signal. On macOS the resulting `EPERM` can also mean the group is empty. Bound
/// the wait in case the child is still running.
const POST_KILL_REAP_GRACE: Duration = Duration::from_secs(5);

/// Maximum number of stderr bytes to keep. Retain the end of the stream because a
/// tool often reports the cause of failure just before exiting.
pub(crate) const STDERR_CAPTURE_TAIL_CAP: usize = 8 * 1024;

/// Choose whether to retain the command's stdout. When parsing data such as a Git
/// object list, require a complete result within a known size limit.
#[derive(Copy, Clone)]
pub(crate) enum StdoutMode {
    /// Discard stdout without buffering it.
    Discard,
    /// Return all of stdout if it fits. Otherwise stop the group and report
    /// [`SupervisedOutcome::StdoutCapExceeded`].
    Capture { byte_cap: usize },
}

/// Choose how much of the command's diagnostic output to retain.
#[derive(Copy, Clone)]
pub(crate) enum StderrMode {
    /// Discard stderr, for example when evaluating an untrusted flake.
    Discard,
    /// Keep at most [`STDERR_CAPTURE_TAIL_CAP`] bytes from the end of stderr.
    Capture,
}

/// How a supervised command ended. Inspect the status in [`Self::Exited`] to
/// distinguish success from a nonzero exit.
pub(crate) enum SupervisedOutcome {
    /// The command finished and the supervisor collected its exit status.
    Exited {
        status: ExitStatus,
        /// The blocking supervisor saw a missing PID immediately after spawn and a
        /// `SIGKILL` exit. The command could still have run. Retry only if
        /// repeating the operation is safe. Always false for the async supervisor.
        born_dead_signature: bool,
        /// Complete stdout when captured, otherwise empty.
        stdout: Vec<u8>,
        /// Last bytes of stderr, or empty if discarded. Truncation drops through
        /// the first newline in the retained bytes so a cut line cannot leak a
        /// partial credential. Redact secrets before displaying the remaining text.
        stderr: Vec<u8>,
    },
    /// The command or its output pipes were still open at the deadline.
    TimedOut,
    /// The child wrote more than `cap` bytes to captured stdout. The supervisor
    /// stopped the group and discarded the partial result. A truncated `git
    /// rev-list`, for example, could look like a complete list of fewer objects.
    StdoutCapExceeded { cap: usize },
}

/// A failure to prepare, run or monitor a command. A normal command failure is
/// reported in [`SupervisedOutcome::Exited`].
#[derive(Debug, thiserror::Error)]
pub(crate) enum SupervisorError {
    #[error(
        "program must be absolute or discoverable on PATH before clearing the child environment: {0}"
    )]
    ProgramNotFound(PathBuf),
    #[error("cannot canonicalize {field} path {path}: {source}")]
    Canonicalize {
        field: &'static str,
        path: PathBuf,
        source: std::io::Error,
    },
    #[error("command could not be spawned: {0}")]
    Spawn(std::io::Error),
    /// An earlier run of the same command timed out, and it ignored the signal to stop.
    #[error("the same command is still running as process {pid}, which could not be killed")]
    StillRunning { pid: u32 },
    #[error("command wait failed: {0}")]
    Wait(std::io::Error),
    #[error("command did not expose a child process id")]
    MissingProcessId,
    #[error("child process id {0} cannot be represented as a process group id")]
    InvalidProcessId(u32),
    #[error("process group {pgid} could not be killed after child exit: {source}")]
    KillProcessGroup {
        pgid: libc::pid_t,
        source: std::io::Error,
    },
    #[error("writing the child's stdin failed after {written} of {total} bytes: {source}")]
    StdinWrite {
        written: usize,
        total: usize,
        source: std::io::Error,
    },
    #[error("reading the child's captured stdout failed: {0}")]
    CaptureRead(std::io::Error),
}

/// Run `command` in its own process group. Set the program, arguments, environment,
/// working directory and stdin first. The supervisor configures stdout and stderr
/// and sends `SIGKILL` to the group on exit, timeout or excess stdout.
///
/// The timeout starts after spawn and covers both the command and collection of its
/// output. Waiting to reap a killed child may take up to [`POST_KILL_REAP_GRACE`]
/// longer.
pub(crate) async fn run_supervised(
    command: &mut Command,
    timeout: Duration,
    stdout_mode: StdoutMode,
    stderr_mode: StderrMode,
) -> Result<SupervisedOutcome, SupervisorError> {
    let stdout_byte_cap = match stdout_mode {
        StdoutMode::Discard => None,
        StdoutMode::Capture { byte_cap } => Some(byte_cap),
    };
    command.stdout(match stdout_mode {
        StdoutMode::Discard => Stdio::null(),
        StdoutMode::Capture { .. } => Stdio::piped(),
    });
    command.stderr(match stderr_mode {
        StderrMode::Discard => Stdio::null(),
        StderrMode::Capture => Stdio::piped(),
    });
    command.process_group(0);

    let mut child = process_spawn::spawn_async(command)
        .await
        .map_err(SupervisorError::Spawn)?;
    // Start one deadline after spawn so retries during spawn do not use the
    // command's time budget. A helper can keep a pipe open after the child exits,
    // so reading output must use the same deadline.
    let deadline = tokio::time::Instant::now() + timeout;
    let pid = child.id().ok_or(SupervisorError::MissingProcessId)?;
    let pgid = process_group_id(pid)?;
    // Set by the stdout drain when the child exceeds `byte_cap`. It is a
    // one-way, monotonic wake-up hint: the poll loop reads it each tick so it
    // can break out promptly and SIGKILL the group instead of blocking on a
    // child that has stalled writing into the now-unread pipe until the
    // wall-clock timeout fires. The drain's return value stays authoritative —
    // the `Exited` arm re-checks the flag after joining the drain to close the
    // race where the child exits in the same tick the cap is crossed.
    let stdout_capped = Arc::new(AtomicBool::new(false));
    // Drain stdout/stderr concurrently with the child's lifetime so a child
    // that writes more than one pipe buffer's worth before we reach `wait()`
    // cannot stall on a full pipe. A drain task only reaches EOF once every fd
    // pointing at the write end is closed — that includes any helper the tool
    // forked into the same process group, so we rely on the group SIGKILL
    // further down to close inherited pipes when the leader has exited.
    let stdout_drain = match stdout_byte_cap {
        None => None,
        Some(byte_cap) => {
            let stdout = child
                .stdout
                .take()
                .expect("stdout was configured as Stdio::piped()");
            Some(tokio::spawn(drain_under_policy(
                stdout,
                CapturePolicy::RejectOverCap { cap: byte_cap },
                Arc::clone(&stdout_capped),
            )))
        }
    };
    let stderr_drain = match stderr_mode {
        StderrMode::Discard => None,
        StderrMode::Capture => {
            let stderr = child
                .stderr
                .take()
                .expect("stderr was configured as Stdio::piped()");
            Some(tokio::spawn(drain_under_policy(
                stderr,
                CapturePolicy::TailCap {
                    cap: STDERR_CAPTURE_TAIL_CAP,
                },
                // Its own flag, never read: a tail cap truncates instead of
                // overrunning, so stderr must not be able to trip the stdout
                // cap rejection even if the policy were changed later.
                Arc::new(AtomicBool::new(false)),
            )))
        }
    };
    let mut cleanup_guard = ProcessGroupCleanupGuard::new(pgid);
    match wait_for_child_exit_before_reap(pgid, deadline, &stdout_capped).await? {
        ChildExitObservation::Exited => {
            cleanup_guard.tolerate_empty_group();
            cleanup_guard.kill_now()?;
            let status = child.wait().await;
            cleanup_guard.disarm();
            let status = status.map_err(SupervisorError::Wait)?;
            // Both joins are bounded by the same deadline that bounded the
            // child: the contract is a wall-clock bound on the whole call, and
            // the child exiting is not the last thing that can block it.
            // Both early returns below abort the *stderr* drain on the way out.
            // Dropping its `JoinHandle` would only detach it, leaving a task
            // holding a pipe fd for as long as whatever is keeping the write end
            // open lives — which, in the escaped-descendant case, is unbounded.
            let stdout = match join_capture(stdout_drain, deadline).await {
                CaptureJoin::NotCaptured => Vec::new(),
                CaptureJoin::Finished(DrainOutput {
                    read_error: Some(error),
                    ..
                }) => {
                    abort_captures(None, stderr_drain);
                    return Err(SupervisorError::CaptureRead(error));
                }
                CaptureJoin::Finished(DrainOutput { bytes, .. }) => bytes,
                // The capture never reached EOF, so we cannot certify it is
                // complete. Report the deadline rather than a short stdout that
                // a caller would parse as the child's whole answer.
                CaptureJoin::DeadlineExpired => {
                    abort_captures(None, stderr_drain);
                    return Ok(SupervisedOutcome::TimedOut);
                }
            };
            // Stderr is diagnostics under a tail cap, so an incomplete capture
            // is already an accepted outcome here: keep whatever arrived and let
            // the run stand on stdout, which is the channel carrying data.
            let stderr = match join_capture(stderr_drain, deadline).await {
                CaptureJoin::Finished(DrainOutput { bytes, .. }) => bytes,
                CaptureJoin::NotCaptured | CaptureJoin::DeadlineExpired => Vec::new(),
            };
            // Race backstop: the child may have written past the cap and exited
            // before the poll loop observed the flag. The drain has now fully
            // joined, so the flag is settled — reject rather than surface the
            // over-cap prefix.
            if stdout_capped.load(Ordering::Acquire) {
                return Ok(SupervisedOutcome::StdoutCapExceeded {
                    cap: stdout_byte_cap.expect("cap only set under Capture"),
                });
            }
            Ok(SupervisedOutcome::Exited {
                status,
                // The async arm takes no born-dead probe: its callers replay git
                // against a staging repo and do not want an automatic re-run.
                born_dead_signature: false,
                stdout,
                stderr,
            })
        }
        ChildExitObservation::StdoutCapExceeded => {
            // The child overran the stdout cap and the drain stopped reading and
            // dropped the read end of the pipe. A child mid-write then takes
            // SIGPIPE and dies before we reach `killpg`, so — exactly as in the
            // `Exited` arm — `killpg` can find no live member and report a benign
            // EPERM on macOS. Mark the exit as observed so that EPERM is
            // tolerated: we own this group (we created it with `process_group(0)`)
            // and can signal any live member we have the privilege to signal, so
            // EPERM here means the group is empty — *unless* the command raised
            // its own privilege, as one launched through `sudo` does. That case
            // is why the reap below is bounded rather than trusting the kill.
            cleanup_guard.tolerate_empty_group();
            let kill = cleanup_guard.kill_now_io();
            reap_after_kill(&mut child).await;
            cleanup_guard.disarm();
            // Both outcomes below discard captured output by contract, so the
            // drains are aborted rather than awaited. Awaiting them would
            // reintroduce the unbounded wait this arm exists to escape: an
            // escaped descendant can hold the write end open forever, and we
            // have nothing to gain by listening.
            abort_captures(stdout_drain, stderr_drain);
            kill.map_err(|source| SupervisorError::KillProcessGroup { pgid, source })?;
            Ok(SupervisedOutcome::StdoutCapExceeded {
                cap: stdout_byte_cap.expect("cap only set under Capture"),
            })
        }
        ChildExitObservation::TimedOut => {
            // Same exposure as the blocking timeout arm: the child may exit of its
            // own accord between the deadline and this kill, emptying the group.
            // We have not reaped it, so an empty group is what `EPERM` means for
            // a child we could have signalled, and a timeout must not surface as
            // a kill failure. For one that raised its own privilege it means the
            // kill did not take, which is what bounds the reap below.
            cleanup_guard.tolerate_empty_group();
            let kill = cleanup_guard.kill_now_io();
            reap_after_kill(&mut child).await;
            cleanup_guard.disarm();
            abort_captures(stdout_drain, stderr_drain);
            kill.map_err(|source| SupervisorError::KillProcessGroup { pgid, source })?;
            Ok(SupervisedOutcome::TimedOut)
        }
    }
}

/// Give a killed child up to [`POST_KILL_REAP_GRACE`] to exit. If the signal did
/// not reach it, return without waiting any longer. Timeout and excess-output
/// results need no exit status.
async fn reap_after_kill(child: &mut tokio::process::Child) {
    let _ = tokio::time::timeout(POST_KILL_REAP_GRACE, child.wait()).await;
}

/// Children that were still running after [`POST_KILL_REAP_GRACE`], with the command that
/// each one runs. Only a command that raised its own privileges should end up here.
static UNKILLABLE: Mutex<Vec<(CommandLine, std::process::Child)>> = Mutex::new(Vec::new());

/// A program and its arguments.
type CommandLine = Vec<std::ffi::OsString>;

fn command_line(command: &std::process::Command) -> CommandLine {
    std::iter::once(command.get_program())
        .chain(command.get_args())
        .map(Into::into)
        .collect()
}

/// Reap any of the [`UNKILLABLE`] children that have exited by now. Return the process ID
/// of one that is still running `command_line`, if there is one.
fn still_running(command_line: &CommandLine) -> Option<u32> {
    let mut children = UNKILLABLE
        .lock()
        .unwrap_or_else(|poison| poison.into_inner());
    children.retain_mut(|(_, child)| matches!(child.try_wait(), Ok(None)));
    let (_, child) = children.iter().find(|(other, _)| other == command_line)?;
    Some(child.id())
}

/// Like [`reap_after_kill`]. If the child is still running after the grace period, remember
/// it for later and return an error.
fn reap_after_kill_blocking(
    mut child: std::process::Child,
    command_line: CommandLine,
) -> std::io::Result<ExitStatus> {
    let deadline = std::time::Instant::now() + POST_KILL_REAP_GRACE;
    loop {
        if let Some(status) = child.try_wait()? {
            return Ok(status);
        }
        if std::time::Instant::now() >= deadline {
            let mut children = UNKILLABLE
                .lock()
                .unwrap_or_else(|poison| poison.into_inner());
            children.push((command_line, child));
            return Err(std::io::ErrorKind::TimedOut.into());
        }
        std::thread::sleep(CHILD_EXIT_POLL_INTERVAL);
    }
}

/// Cancel both reads without waiting for EOF. The result discards all output, and a
/// descendant outside the process group could keep the pipe open.
fn abort_captures(
    stdout_drain: Option<tokio::task::JoinHandle<DrainOutput>>,
    stderr_drain: Option<tokio::task::JoinHandle<DrainOutput>>,
) {
    for handle in [stdout_drain, stderr_drain].into_iter().flatten() {
        handle.abort();
    }
}

/// Captured bytes and any error that interrupted the read. A failed stdout read
/// invalidates the result. Partial stderr can still help diagnose a failure.
struct DrainOutput {
    bytes: Vec<u8>,
    read_error: Option<std::io::Error>,
}

/// Read until EOF, a read error or rejection by the capture policy. Signal excess
/// stdout immediately through `capped` so the supervisor can stop the group. Keep
/// reading truncated stderr to prevent a full pipe from blocking the child.
async fn drain_under_policy<R>(
    mut reader: R,
    policy: CapturePolicy,
    capped: Arc<AtomicBool>,
) -> DrainOutput
where
    R: tokio::io::AsyncRead + Unpin,
{
    use tokio::io::AsyncReadExt;
    let mut buffer = CaptureBuffer::new(policy);
    let mut chunk = [0u8; 8192];
    let mut read_error = None;
    loop {
        match reader.read(&mut chunk).await {
            Ok(0) => break,
            Err(error) => {
                read_error = Some(error);
                break;
            }
            Ok(n) => {
                if buffer.push(&chunk[..n]) == Absorb::Stop {
                    if buffer.overran() {
                        capped.store(true, Ordering::Release);
                    }
                    break;
                }
            }
        }
    }
    DrainOutput {
        bytes: buffer.finish(),
        read_error,
    }
}

/// How a capture drain ended, once the supervisor stopped waiting for it.
enum CaptureJoin {
    /// The stream was not captured at all (`Discard` mode).
    NotCaptured,
    /// The drain ran to completion — EOF or a reported read error.
    Finished(DrainOutput),
    /// The deadline passed with the drain still running, so it was abandoned.
    /// No bytes: the capture is provably incomplete.
    DeadlineExpired,
}

/// Wait for captured output until `deadline`, then cancel the reader. A descendant
/// that leaves the process group can keep the write end open after the group is
/// killed.
async fn join_capture(
    handle: Option<tokio::task::JoinHandle<DrainOutput>>,
    deadline: tokio::time::Instant,
) -> CaptureJoin {
    let Some(mut handle) = handle else {
        return CaptureJoin::NotCaptured;
    };
    // Borrow the handle so we can abort the task on timeout. Dropping a Tokio
    // handle would leave the task running with its pipe still open.
    match tokio::time::timeout_at(deadline, &mut handle).await {
        Ok(Ok(output)) => CaptureJoin::Finished(output),
        // The drain task panicked or was cancelled. It holds the only copy of
        // the captured bytes, so there is nothing to return and no basis for
        // calling the capture complete.
        Ok(Err(join_error)) => CaptureJoin::Finished(DrainOutput {
            bytes: Vec::new(),
            read_error: Some(std::io::Error::other(format!(
                "capture drain task did not finish: {join_error}"
            ))),
        }),
        Err(_elapsed) => {
            handle.abort();
            CaptureJoin::DeadlineExpired
        }
    }
}

/// Did `getpgid` report `ESRCH` just after spawn? On macOS this can happen even
/// when the child ran and exited. Use this observation only with
/// [`matches_born_dead_signature`].
pub(crate) fn pid_absent_when_probed(pid: u32) -> bool {
    // XNU excludes zombies from this lookup. A child can write a file and exit
    // before this probe even though its PID is still reserved until we reap it.
    // SAFETY: `getpgid` is async-signal-safe and reads no memory we own.
    let probed = unsafe { libc::getpgid(pid as libc::pid_t) };
    probed == -1 && std::io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH)
}

/// Check for the macOS failure where a just-spawned PID is already absent and the
/// child dies by `SIGKILL`. See `docs/known-test-flakes.md`.
///
/// A Git command that updates a ref and then gets killed can match both conditions.
/// Retry only commands that are safe to repeat even if their effects have already
/// taken place.
pub(crate) fn matches_born_dead_signature(pid_absent: bool, status: &ExitStatus) -> bool {
    use std::os::unix::process::ExitStatusExt;
    // Empty output says nothing about whether the child ran. A caller may have
    // discarded the whole stream.
    pid_absent && status.signal() == Some(libc::SIGKILL)
}

/// Run a command synchronously with the same output limits and group cleanup as
/// [`run_supervised`]. Pass `Some(bytes)` to write those bytes to stdin or `None`
/// for a null input stream.
///
/// The timeout covers the child and its input and output pipes after spawn. The
/// supervisor then waits up to [`POST_KILL_REAP_GRACE`] for the child to exit. A
/// command run through `sudo` can ignore the signal and keep running after this
/// returns. Until that exits, running the same command again is an error.
pub(crate) fn run_supervised_blocking(
    command: &mut std::process::Command,
    timeout: Duration,
    stdin_input: Option<&[u8]>,
    stdout_mode: StdoutMode,
    stderr_mode: StderrMode,
) -> Result<SupervisedOutcome, SupervisorError> {
    run_supervised_blocking_probed(
        command,
        timeout,
        stdin_input,
        stdout_mode,
        stderr_mode,
        pid_absent_when_probed,
    )
}

/// Like [`run_supervised_blocking`], with a caller-supplied PID check so tests can
/// exercise the missing-PID case reliably.
pub(crate) fn run_supervised_blocking_probed(
    command: &mut std::process::Command,
    timeout: Duration,
    stdin_input: Option<&[u8]>,
    stdout_mode: StdoutMode,
    stderr_mode: StderrMode,
    probe: impl FnOnce(u32) -> bool,
) -> Result<SupervisedOutcome, SupervisorError> {
    use std::os::unix::process::CommandExt;

    let stdout_byte_cap = match stdout_mode {
        StdoutMode::Discard => None,
        StdoutMode::Capture { byte_cap } => Some(byte_cap),
    };
    command.stdin(match stdin_input {
        Some(_) => Stdio::piped(),
        None => Stdio::null(),
    });
    command.stdout(match stdout_mode {
        StdoutMode::Discard => Stdio::null(),
        StdoutMode::Capture { .. } => Stdio::piped(),
    });
    command.stderr(match stderr_mode {
        StderrMode::Discard => Stdio::null(),
        StderrMode::Capture => Stdio::piped(),
    });
    command.process_group(0);

    // Something may run the same command again and again until it works. If we couldn't
    // kill the last one, another would only add to the pile.
    let command_line = command_line(command);
    if let Some(pid) = still_running(&command_line) {
        return Err(SupervisorError::StillRunning { pid });
    }
    let mut child = process_spawn::spawn(command).map_err(SupervisorError::Spawn)?;

    // Probe immediately while we still hold the child's PID. The result alone
    // cannot tell us whether the command ran.
    let pid_absent = probe(child.id());

    // Handle failures after spawn here so all paths signal and reap the child.
    // Dropping `std::process::Child` alone leaves a zombie.
    let pgid = match process_group_id(child.id()) {
        Ok(pgid) => pgid,
        Err(err) => {
            // No pgid means no group to signal; still reap the child we made.
            let _ = child.kill();
            let _ = reap_after_kill_blocking(child, command_line);
            return Err(err);
        }
    };
    let mut cleanup_guard = ProcessGroupCleanupGuard::new(pgid);
    let outcome = supervise_blocking_child(
        &mut child,
        &mut cleanup_guard,
        timeout,
        stdin_input,
        stdout_byte_cap,
    );
    let BlockingRunState {
        observation,
        stdout_buf,
        stderr_buf,
        child_exited,
        retained_captures,
        stdin_undelivered,
        stdin_write_error,
        stdout_read_error,
    } = match outcome {
        Ok(state) => state,
        Err(err) => {
            // Kill the group and reap before surfacing, so a supervision failure
            // costs us an error and not a process-table entry.
            let _ = cleanup_guard.kill_now_io();
            let _ = reap_after_kill_blocking(child, command_line);
            cleanup_guard.disarm();
            return Err(err);
        }
    };

    if !child_exited {
        // The command may have exited after the deadline, or closed stdout on
        // `SIGPIPE` after a rejected capture. An empty group is harmless while the
        // leader's PID is still ours and we can signal the child.
        cleanup_guard.tolerate_empty_group();
        // Reap the child even if signalling failed.
        if let Err(err) = cleanup_guard.kill_now() {
            let _ = reap_after_kill_blocking(child, command_line);
            cleanup_guard.disarm();
            return Err(err);
        }
    }
    // The group is dead; nothing is left to SIGPIPE, so the captures may close.
    drop(retained_captures);
    let status = reap_after_kill_blocking(child, command_line);
    cleanup_guard.disarm();

    match observation {
        ChildExitObservation::Exited => {
            let status = status.map_err(SupervisorError::Wait)?;
            // Settled-flag backstop, mirroring the async twin: the drain may have
            // crossed the cap in the same iteration the child exited.
            if stdout_buf.overran() {
                return Ok(SupervisedOutcome::StdoutCapExceeded {
                    cap: stdout_byte_cap.expect("cap only set under Capture"),
                });
            }
            let born_dead_signature = matches_born_dead_signature(pid_absent, &status);
            settle_stdin_delivery(
                stdin_input.map_or(0, |b| b.len()),
                stdin_undelivered,
                stdin_write_error,
                born_dead_signature,
            )?;
            // A failed stdout read means the capture is a prefix, not an answer.
            if let Some(err) = stdout_read_error {
                return Err(SupervisorError::CaptureRead(err));
            }
            Ok(SupervisedOutcome::Exited {
                born_dead_signature,
                status,
                stdout: stdout_buf.finish(),
                stderr: stderr_buf.finish(),
            })
        }
        ChildExitObservation::StdoutCapExceeded => Ok(SupervisedOutcome::StdoutCapExceeded {
            cap: stdout_byte_cap.expect("cap only set under Capture"),
        }),
        ChildExitObservation::TimedOut => Ok(SupervisedOutcome::TimedOut),
    }
}

/// Report any input the supervisor could not write. For example, `git hash-object
/// --stdin` can exit successfully after hashing only a prefix. Preserve the
/// missing-PID and `SIGKILL` result in preference to a broken-pipe error so the
/// caller can decide whether a retry is safe.
fn settle_stdin_delivery(
    total: usize,
    undelivered: usize,
    write_error: Option<(usize, std::io::Error)>,
    born_dead_signature: bool,
) -> Result<(), SupervisorError> {
    if born_dead_signature {
        return Ok(());
    }
    if let Some((written, source)) = write_error {
        return Err(SupervisorError::StdinWrite {
            written,
            total,
            source,
        });
    }
    if undelivered > 0 {
        return Err(SupervisorError::StdinWrite {
            written: total - undelivered,
            total,
            source: std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "the child exited before the rest of its stdin was written",
            ),
        });
    }
    Ok(())
}

/// Drive stdin, stdout and stderr until exit, timeout or excess stdout. The caller
/// must reap the child even when this loop returns an error.
fn supervise_blocking_child(
    child: &mut std::process::Child,
    cleanup_guard: &mut ProcessGroupCleanupGuard,
    timeout: Duration,
    stdin_input: Option<&[u8]>,
    stdout_byte_cap: Option<usize>,
) -> Result<BlockingRunState, SupervisorError> {
    let pgid = process_group_id(child.id())?;

    // Read and write concurrently. Finishing stdin first can deadlock if the child
    // fills stdout before reading the remaining input. Taking a stream out of its
    // `Option` closes that pipe.
    let mut stdin_pipe = child.stdin.take();
    let mut stdout_pipe = child.stdout.take();
    let mut stderr_pipe = child.stderr.take();
    for fd in [
        stdin_pipe.as_ref().map(as_raw),
        stdout_pipe.as_ref().map(as_raw),
        stderr_pipe.as_ref().map(as_raw),
    ]
    .into_iter()
    .flatten()
    {
        set_nonblocking(fd).map_err(SupervisorError::Wait)?;
    }

    let mut stdout_buf = CaptureBuffer::new(CapturePolicy::RejectOverCap {
        cap: stdout_byte_cap.unwrap_or(0),
    });
    let mut stderr_buf = CaptureBuffer::new(CapturePolicy::TailCap {
        cap: STDERR_CAPTURE_TAIL_CAP,
    });
    let mut stdin_remaining = stdin_input.unwrap_or(&[]);
    // Keep a failed write until we know whether the child died by `SIGKILL`.
    let mut stdin_write_error: Option<(usize, std::io::Error)> = None;
    let mut stdout_read_error: Option<std::io::Error> = None;

    let deadline = std::time::Instant::now() + timeout;
    let observation: ChildExitObservation;
    let mut child_exited = false;

    loop {
        if stdout_buf.overran() {
            observation = ChildExitObservation::StdoutCapExceeded;
            break;
        }
        // Done only when the child is gone *and* both pipes have hit EOF, so a
        // child that exits with bytes still in flight does not lose them.
        if child_exited && stdout_pipe.is_none() && stderr_pipe.is_none() {
            observation = ChildExitObservation::Exited;
            break;
        }
        let now = std::time::Instant::now();
        if now >= deadline {
            // A child may have exited while a helper still holds a pipe open. A
            // partial `git for-each-ref` result can look like a complete list and
            // cause the caller to lose notes. Timeout applies to both exit and EOF.
            observation = ChildExitObservation::TimedOut;
            break;
        }
        let slice = std::cmp::min(CHILD_EXIT_POLL_INTERVAL, deadline - now);

        let mut fds: Vec<libc::pollfd> = Vec::with_capacity(3);
        // Index bookkeeping: `poll` returns results positionally, so remember
        // which slot each stream took (or -1 when it is not being polled).
        let mut stdin_slot = -1i32;
        let mut stdout_slot = -1i32;
        let mut stderr_slot = -1i32;
        if let Some(pipe) = stdin_pipe.as_ref()
            && !stdin_remaining.is_empty()
        {
            stdin_slot = fds.len() as i32;
            fds.push(pollfd_for(as_raw(pipe), libc::POLLOUT));
        }
        if let Some(pipe) = stdout_pipe.as_ref() {
            stdout_slot = fds.len() as i32;
            fds.push(pollfd_for(as_raw(pipe), libc::POLLIN));
        }
        if let Some(pipe) = stderr_pipe.as_ref() {
            stderr_slot = fds.len() as i32;
            fds.push(pollfd_for(as_raw(pipe), libc::POLLIN));
        }

        if fds.is_empty() {
            // No live stream to wait on: just pace the exit probe.
            std::thread::sleep(slice);
        } else {
            poll_wait(&mut fds, slice).map_err(SupervisorError::Wait)?;
        }

        if stdin_slot >= 0
            && fds[stdin_slot as usize].revents != 0
            && let Some(pipe) = stdin_pipe.as_mut()
        {
            match write_available(pipe, stdin_remaining) {
                // Hold the error rather than treating a short write as EOF. A
                // child that closed stdin early (EPIPE) may still exit 0, and
                // reporting that as success would mean `git hash-object --stdin`
                // returning the id of a *truncated* body — silent corruption of
                // the very data the note is meant to attest. Whether this is the
                // born-dead flake or a real broken pipe is not decidable yet; the
                // wait below settles it (same reasoning as f36b4c0).
                Err(source) => {
                    stdin_write_error = Some((
                        stdin_input.map_or(0, |b| b.len()) - stdin_remaining.len(),
                        source,
                    ));
                    stdin_remaining = &[];
                    stdin_pipe = None;
                }
                Ok(written) => stdin_remaining = &stdin_remaining[written..],
            }
        }
        if stdin_remaining.is_empty() {
            // Drop the writer so a child reading to EOF is not left waiting.
            stdin_pipe = None;
        }

        if stdout_slot >= 0 && fds[stdout_slot as usize].revents != 0 {
            // A read failure on *captured stdout* is fatal: the caller parses
            // these bytes, so a short buffer is a wrong answer, not a degraded
            // one. (Before this branch, `wait_with_output` surfaced such failures
            // as `GitWait`; preserve that rather than silently truncating.)
            if let Some(err) = drain_available(&mut stdout_pipe, &mut stdout_buf) {
                stdout_read_error = Some(err);
            }
        }
        if stderr_slot >= 0 && fds[stderr_slot as usize].revents != 0 {
            // Stderr stays best-effort: it is a diagnostic, and losing part of one
            // must not fail an otherwise-successful command.
            let _ = drain_available(&mut stderr_pipe, &mut stderr_buf);
        }

        if !child_exited && child_has_exited_without_reaping(pgid)? {
            child_exited = true;
            // Kill the group the moment the leader is gone: any helper it forked
            // into the group holds a copy of the stdout/stderr write end, and
            // until those close the pipes never reach EOF.
            cleanup_guard.tolerate_empty_group();
            cleanup_guard.kill_now()?;
        }
    }

    Ok(BlockingRunState {
        observation,
        stdout_buf,
        stderr_buf,
        child_exited,
        retained_captures: (stdout_pipe, stderr_pipe),
        stdin_undelivered: stdin_remaining.len(),
        stdin_write_error,
        stdout_read_error,
    })
}

/// How a supervised child left [`supervise_blocking_child`]'s event loop.
struct BlockingRunState {
    observation: ChildExitObservation,
    stdout_buf: CaptureBuffer,
    stderr_buf: CaptureBuffer,
    child_exited: bool,
    /// Keep these pipe readers open until the caller signals the group. Closing
    /// them first can kill a writer with `SIGPIPE` and leave an empty group. On
    /// macOS that can turn a timeout into an `EPERM` error.
    retained_captures: (
        Option<std::process::ChildStdout>,
        Option<std::process::ChildStderr>,
    ),
    /// Bytes of stdin never handed to the kernel. Non-zero without a write
    /// error when the child exited between a successful write and the next
    /// attempt, which would have failed.
    stdin_undelivered: usize,
    /// Write failure to interpret once the caller knows the exit status.
    stdin_write_error: Option<(usize, std::io::Error)>,
    /// Set when reading captured stdout failed, which invalidates the capture.
    stdout_read_error: Option<std::io::Error>,
}

fn as_raw<T: std::os::fd::AsRawFd>(handle: &T) -> libc::c_int {
    handle.as_raw_fd()
}

fn pollfd_for(fd: libc::c_int, events: libc::c_short) -> libc::pollfd {
    libc::pollfd {
        fd,
        events,
        revents: 0,
    }
}

/// Put `fd` in non-blocking mode so the single-threaded event loop can read and
/// write without any one stream being able to block the others (or the deadline).
fn set_nonblocking(fd: libc::c_int) -> std::io::Result<()> {
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    if flags == -1 {
        return Err(std::io::Error::last_os_error());
    }
    if unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } == -1 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

/// Wait up to `slice` for any of `fds` to become ready. `EINTR` is reported as
/// "nothing ready": the caller's loop re-derives its state from scratch each
/// iteration, so a spurious early return is harmless.
fn poll_wait(fds: &mut [libc::pollfd], slice: Duration) -> std::io::Result<()> {
    let millis = libc::c_int::try_from(slice.as_millis()).unwrap_or(libc::c_int::MAX);
    let ready = unsafe { libc::poll(fds.as_mut_ptr(), fds.len() as libc::nfds_t, millis) };
    if ready == -1 {
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::EINTR) {
            for fd in fds.iter_mut() {
                fd.revents = 0;
            }
            return Ok(());
        }
        return Err(err);
    }
    Ok(())
}

/// Maximum reads before the blocking supervisor checks the deadline again. A child
/// writing continuously might never let the pipe run dry.
const MAX_READS_PER_DRAIN: usize = 64;

/// Read up to [`MAX_READS_PER_DRAIN`] chunks. Close the pipe on EOF, rejection or a
/// read error. If more bytes are waiting, `poll` will report the pipe ready again
/// after the next deadline check.
fn drain_available<R: std::io::Read>(
    pipe: &mut Option<R>,
    buffer: &mut CaptureBuffer,
) -> Option<std::io::Error> {
    let reader = pipe.as_mut()?;
    let mut chunk = [0u8; 8192];
    let mut reads = 0;
    while reads < MAX_READS_PER_DRAIN {
        reads += 1;
        match reader.read(&mut chunk) {
            Ok(0) => {
                *pipe = None;
                return None;
            }
            Ok(n) => {
                if buffer.push(&chunk[..n]) == Absorb::Stop {
                    *pipe = None;
                    return None;
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => return None,
            Err(err) if err.kind() == std::io::ErrorKind::Interrupted => {
                // Retry without consuming the budget: no progress was made.
                reads -= 1;
                continue;
            }
            // Report the failure and stop; the caller decides whether losing
            // bytes on this stream invalidates the run (it does for captured
            // stdout, which is parsed; it does not for stderr diagnostics).
            Err(err) => {
                *pipe = None;
                return Some(err);
            }
        }
    }
    None
}

/// Write as much of `bytes` as the pipe will currently accept, returning the
/// count consumed. A would-block is zero bytes, not an error.
fn write_available<W: std::io::Write>(pipe: &mut W, bytes: &[u8]) -> std::io::Result<usize> {
    match pipe.write(bytes) {
        Ok(n) => Ok(n),
        Err(err)
            if matches!(
                err.kind(),
                std::io::ErrorKind::WouldBlock | std::io::ErrorKind::Interrupted
            ) =>
        {
            Ok(0)
        }
        Err(err) => Err(err),
    }
}

/// Find an executable and return its canonical path before clearing the child's
/// environment. Supply an absolute path or a single name to look up on `PATH`. Use
/// `field` to identify the setting in errors, for example `git_program`.
pub(crate) async fn resolve_program(
    program: &Path,
    field: &'static str,
) -> Result<PathBuf, SupervisorError> {
    if program.is_absolute() {
        return match tokio::fs::metadata(program).await {
            Ok(metadata) if is_executable_file(&metadata) => {
                canonicalize_path(field, program).await
            }
            Ok(_) => Err(SupervisorError::ProgramNotFound(program.to_path_buf())),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                Err(SupervisorError::ProgramNotFound(program.to_path_buf()))
            }
            Err(source) => Err(SupervisorError::Canonicalize {
                field,
                path: program.to_path_buf(),
                source,
            }),
        };
    }
    if program.components().count() != 1 {
        return Err(SupervisorError::ProgramNotFound(program.to_path_buf()));
    }

    let Some(path) = std::env::var_os("PATH") else {
        return Err(SupervisorError::ProgramNotFound(program.to_path_buf()));
    };
    for dir in std::env::split_paths(&path) {
        let candidate = dir.join(program);
        match tokio::fs::metadata(&candidate).await {
            Ok(metadata) if is_executable_file(&metadata) => {
                return canonicalize_path(field, &candidate).await;
            }
            Ok(_) => {}
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(source) => {
                return Err(SupervisorError::Canonicalize {
                    field,
                    path: candidate,
                    source,
                });
            }
        }
    }
    Err(SupervisorError::ProgramNotFound(program.to_path_buf()))
}

async fn canonicalize_path(field: &'static str, path: &Path) -> Result<PathBuf, SupervisorError> {
    tokio::fs::canonicalize(path)
        .await
        .map_err(|source| SupervisorError::Canonicalize {
            field,
            path: path.to_path_buf(),
            source,
        })
}

#[cfg_attr(test, allow(dead_code))]
pub(crate) fn is_executable_file(metadata: &std::fs::Metadata) -> bool {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    if !metadata.is_file() {
        return false;
    }
    let mode = metadata.permissions().mode();
    let euid = unsafe { libc::geteuid() };
    if euid == 0 {
        return mode & 0o111 != 0;
    }
    if metadata.uid() == euid {
        return mode & 0o100 != 0;
    }
    if metadata.gid() == unsafe { libc::getegid() }
        || current_supplementary_groups().contains(&metadata.gid())
    {
        return mode & 0o010 != 0;
    }
    mode & 0o001 != 0
}

enum ChildExitObservation {
    Exited,
    TimedOut,
    StdoutCapExceeded,
}

async fn wait_for_child_exit_before_reap(
    pid: libc::pid_t,
    deadline: tokio::time::Instant,
    stdout_capped: &AtomicBool,
) -> Result<ChildExitObservation, SupervisorError> {
    loop {
        // Checked before the exit probe so an overrun that coincides with the
        // child exiting is reported as the (more specific, actionable) cap
        // rejection rather than a plain exit.
        if stdout_capped.load(Ordering::Acquire) {
            return Ok(ChildExitObservation::StdoutCapExceeded);
        }
        if child_has_exited_without_reaping(pid)? {
            return Ok(ChildExitObservation::Exited);
        }

        let now = tokio::time::Instant::now();
        if now >= deadline {
            return Ok(ChildExitObservation::TimedOut);
        }
        tokio::time::sleep(std::cmp::min(CHILD_EXIT_POLL_INTERVAL, deadline - now)).await;
    }
}

fn child_has_exited_without_reaping(pid: libc::pid_t) -> Result<bool, SupervisorError> {
    pid_has_exited_without_reaping(pid).map_err(SupervisorError::Wait)
}

/// Check for exit while retaining the child's PID. Signal the group before reaping
/// its leader. If the kernel reuses the PID, a later signal can reach an unrelated
/// group.
pub(crate) use writ_core::process_group::pid_has_exited_without_reaping;

/// Wait indefinitely for the leader to exit without reaping it. Use
/// [`run_supervised`] or [`run_supervised_blocking`] when you need a timeout.
pub(crate) async fn wait_for_pid_exit_no_reap(pid: libc::pid_t) -> std::io::Result<bool> {
    loop {
        if pid_has_exited_without_reaping(pid)? {
            return Ok(true);
        }
        tokio::time::sleep(CHILD_EXIT_POLL_INTERVAL).await;
    }
}

fn process_group_id(pid: u32) -> Result<libc::pid_t, SupervisorError> {
    writ_core::process_group::process_group_id(pid).ok_or(SupervisorError::InvalidProcessId(pid))
}

/// Send `SIGKILL` to the group on drop, including during unwinding or cancellation,
/// unless explicitly disarmed.
///
/// Declare the guard **after** the child. Locals drop in reverse order, so the
/// guard must signal the group while the child's PID is still reserved. Disarm it
/// once you have handled cleanup.
pub(crate) struct ProcessGroupCleanupGuard {
    pgid: libc::pid_t,
    empty_group_is_benign: bool,
    armed: bool,
}

impl ProcessGroupCleanupGuard {
    pub(crate) fn new(pgid: libc::pid_t) -> Self {
        Self {
            pgid,
            empty_group_is_benign: false,
            armed: true,
        }
    }

    /// Allow an already-empty group when the leader is still unreaped. See
    /// [`kill_process_group`] for the conditions under which this is safe.
    pub(crate) fn tolerate_empty_group(&mut self) {
        self.empty_group_is_benign = true;
    }

    /// Signal the group now, leaving the guard armed.
    pub(crate) fn kill_now(&self) -> Result<(), SupervisorError> {
        kill_process_group_inner(self.pgid, self.empty_group_is_benign)
    }

    /// Signal the group now and return any failure as an I/O error.
    pub(crate) fn kill_now_io(&self) -> std::io::Result<()> {
        kill_process_group(self.pgid, self.empty_group_is_benign)
    }

    /// Prevent further signals when the guard drops.
    pub(crate) fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for ProcessGroupCleanupGuard {
    fn drop(&mut self) {
        if self.armed {
            let _ = kill_process_group_inner(self.pgid, self.empty_group_is_benign);
        }
    }
}

fn current_supplementary_groups() -> Vec<libc::gid_t> {
    let count = unsafe { libc::getgroups(0, std::ptr::null_mut()) };
    if count <= 0 {
        return Vec::new();
    }
    let mut groups = vec![0 as libc::gid_t; count as usize];
    let actual = unsafe { libc::getgroups(count, groups.as_mut_ptr()) };
    if actual <= 0 {
        return Vec::new();
    }
    groups.truncate(actual as usize);
    groups
}

fn kill_process_group_inner(
    pgid: libc::pid_t,
    empty_group_is_benign: bool,
) -> Result<(), SupervisorError> {
    kill_process_group(pgid, empty_group_is_benign)
        .map_err(|source| SupervisorError::KillProcessGroup { pgid, source })
}

/// Send `SIGKILL` to the group before reaping its leader. See
/// [`writ_core::process_group`] for how to interpret an empty group.
pub(crate) use writ_core::process_group::kill_process_group;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::required_tool;

    /// A privileged command started through `sudo` may outlive our attempt to kill
    /// the group. Simulate a successful signal with a surviving child by moving it
    /// to another group before exec. Reaping must still respect the grace period.
    #[tokio::test]
    async fn a_child_the_group_kill_does_not_reach_still_ends_inside_the_bound() {
        let dir = tempfile::tempdir().expect("temp dir");
        let pid_file = dir.path().join("escaped.pid");
        let mut command = Command::new(required_tool("sh"));
        command.arg("-c").arg(format!(
            "printf '%s\\n' \"$$\" > {}; exec sleep 600",
            pid_file.display()
        ));
        // Read this process's group *before* the spawn: by the time the closure
        // runs, std has already made the child its own group leader, so asking
        // then would only return the group we are trying to leave. The parent's
        // group is in the same session and already exists, which is what
        // `setpgid` requires of a target it did not create.
        // SAFETY: `getpgrp` takes no arguments and cannot fail.
        let parent_pgid = unsafe { libc::getpgrp() };
        // SAFETY: `setpgid` is async-signal-safe, allocates nothing, and touches
        // no memory shared with the parent — the only things a `pre_exec`
        // closure may do between `fork` and `execve`. std sets the requested
        // process group before running these closures, so this overrides it.
        unsafe {
            command.pre_exec(move || {
                if libc::setpgid(0, parent_pgid) == -1 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }

        let timeout = Duration::from_millis(200);
        let started = std::time::Instant::now();
        let outcome = run_supervised(
            &mut command,
            timeout,
            StdoutMode::Discard,
            StderrMode::Discard,
        )
        .await
        .expect("supervised sh run");
        let elapsed = started.elapsed();

        assert!(
            matches!(outcome, SupervisedOutcome::TimedOut),
            "a child that never exits is a timeout, not {outcome:?}",
            outcome = match outcome {
                SupervisedOutcome::Exited { status, .. } => format!("Exited({status})"),
                SupervisedOutcome::TimedOut => "TimedOut".to_string(),
                SupervisedOutcome::StdoutCapExceeded { cap } => format!("StdoutCapExceeded({cap})"),
            }
        );
        assert!(
            elapsed < timeout + POST_KILL_REAP_GRACE + Duration::from_secs(20),
            "the call took {elapsed:?}, past its {timeout:?} deadline and the \
             {POST_KILL_REAP_GRACE:?} reap grace"
        );

        // The escaped child is genuinely outside the supervisor's reach, so the
        // test that created it cleans it up rather than leaving it to age out.
        let recorded = std::fs::read_to_string(&pid_file).expect("the child records its pid");
        let pid: libc::pid_t = recorded.trim().parse().expect("a pid");
        // SAFETY: `kill` takes no pointers; SIGKILL on a pid this test created.
        unsafe { libc::kill(pid, libc::SIGKILL) };
    }

    #[tokio::test]
    async fn captures_stdout_and_stderr_on_nonzero_exit() {
        let mut command = Command::new(required_tool("sh"));
        command.arg("-c").arg("printf out; printf err 1>&2; exit 3");
        let outcome = run_supervised(
            &mut command,
            Duration::from_secs(10),
            StdoutMode::Capture { byte_cap: 4096 },
            StderrMode::Capture,
        )
        .await
        .expect("supervised sh run");
        match outcome {
            SupervisedOutcome::Exited {
                status,
                stdout,
                stderr,
                ..
            } => {
                assert_eq!(status.code(), Some(3));
                assert_eq!(stdout, b"out");
                assert_eq!(stderr, b"err");
            }
            SupervisedOutcome::TimedOut => panic!("sh exited well within the timeout"),
            SupervisedOutcome::StdoutCapExceeded { cap } => {
                panic!("3 bytes of stdout are well under the {cap}-byte cap")
            }
        }
    }

    #[tokio::test]
    async fn discarded_stderr_is_empty() {
        let mut command = Command::new(required_tool("sh"));
        command.arg("-c").arg("printf noise 1>&2; exit 0");
        let outcome = run_supervised(
            &mut command,
            Duration::from_secs(10),
            StdoutMode::Discard,
            StderrMode::Discard,
        )
        .await
        .expect("supervised sh run");
        match outcome {
            SupervisedOutcome::Exited { stderr, .. } => assert!(stderr.is_empty()),
            SupervisedOutcome::TimedOut => panic!("sh exited well within the timeout"),
            SupervisedOutcome::StdoutCapExceeded { .. } => {
                panic!("stdout is discarded, so the cap is never evaluated")
            }
        }
    }

    #[tokio::test]
    async fn captured_stderr_is_tail_capped_against_a_verbose_child() {
        // A child that streams far more than the cap must not stall (its stderr
        // is fully drained) and must not blow the bound (only the tail is kept),
        // while the final complete line — the informative fatal message — and
        // the line alignment both survive.
        let mut command = Command::new(required_tool("sh"));
        command.arg("-c").arg(format!(
            "i=0; while [ $i -lt {n} ]; do printf 'noise-line-padding\\n' 1>&2; i=$((i+1)); done; printf 'fatal: the-tail\\n' 1>&2; exit 1",
            n = (STDERR_CAPTURE_TAIL_CAP / 19) + 500,
        ));
        let outcome = run_supervised(
            &mut command,
            Duration::from_secs(30),
            StdoutMode::Discard,
            StderrMode::Capture,
        )
        .await
        .expect("supervised sh run");
        match outcome {
            SupervisedOutcome::Exited { stderr, .. } => {
                assert!(
                    stderr.len() <= STDERR_CAPTURE_TAIL_CAP,
                    "stderr {} exceeded cap {STDERR_CAPTURE_TAIL_CAP}",
                    stderr.len()
                );
                assert!(
                    stderr.ends_with(b"fatal: the-tail\n"),
                    "the informative tail must be retained"
                );
                // Line alignment: the retained tail starts at a line boundary,
                // never mid-line.
                assert!(
                    stderr.starts_with(b"noise-line-padding\n"),
                    "the retained tail must begin on a line boundary, got {:?}",
                    String::from_utf8_lossy(&stderr[..stderr.len().min(40)])
                );
            }
            SupervisedOutcome::TimedOut => panic!("verbose child should still exit promptly"),
            SupervisedOutcome::StdoutCapExceeded { .. } => {
                panic!("stdout is discarded, so the cap is never evaluated")
            }
        }
    }

    #[tokio::test]
    async fn stdout_capture_returns_full_output_at_the_cap_boundary() {
        // Exactly `cap` bytes is *not* an overrun (the drain rejects on
        // `len > cap`), so the whole output is returned intact.
        let mut command = Command::new(required_tool("sh"));
        command.arg("-c").arg("printf aaaa");
        let outcome = run_supervised(
            &mut command,
            Duration::from_secs(10),
            StdoutMode::Capture { byte_cap: 4 },
            StderrMode::Discard,
        )
        .await
        .expect("supervised sh run");
        match outcome {
            SupervisedOutcome::Exited { stdout, .. } => assert_eq!(stdout, b"aaaa"),
            other => panic!(
                "expected Exited with the full 4-byte output, got a different outcome: {}",
                outcome_name(&other)
            ),
        }
    }

    #[tokio::test]
    async fn stdout_capture_rejects_and_kills_when_child_overruns_the_cap() {
        // A child that streams far more than the cap must be rejected — not
        // buffered unbounded — and the supervisor must break out and SIGKILL
        // promptly rather than wait for the wall-clock timeout. A 30s timeout
        // with a child that would take minutes to emit 64 MiB proves the kill
        // is driven by the cap, not the clock.
        let mut command = Command::new(required_tool("sh"));
        // An unbounded shell-builtin writer (no external binary, so no PATH
        // dependency): it keeps writing until the cap trips and we SIGKILL it.
        command
            .arg("-c")
            .arg("while :; do printf 'writ-overrun-padding\\n'; done");
        let outcome = run_supervised(
            &mut command,
            Duration::from_secs(30),
            StdoutMode::Capture {
                byte_cap: 64 * 1024,
            },
            StderrMode::Discard,
        )
        .await
        .expect("supervised sh run");
        match outcome {
            SupervisedOutcome::StdoutCapExceeded { cap } => assert_eq!(cap, 64 * 1024),
            other => panic!("expected StdoutCapExceeded, got {}", outcome_name(&other)),
        }
    }

    /// A reader that yields some bytes and then fails.
    ///
    /// A genuine mid-stream pipe read failure cannot be provoked on demand, so
    /// the drain is exercised against its `AsyncRead` contract directly. That is
    /// where the defect lived: the read result was matched as `Ok(0) | Err(_)`,
    /// making a failure indistinguishable from the child closing the stream.
    struct FailsAfterFirstChunk {
        first: Vec<u8>,
        sent: bool,
    }

    impl tokio::io::AsyncRead for FailsAfterFirstChunk {
        fn poll_read(
            mut self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
            buf: &mut tokio::io::ReadBuf<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            if self.sent {
                return std::task::Poll::Ready(Err(std::io::Error::other(
                    "simulated mid-stream pipe read failure",
                )));
            }
            self.sent = true;
            let first = std::mem::take(&mut self.first);
            buf.put_slice(&first);
            std::task::Poll::Ready(Ok(()))
        }
    }

    /// A failed stdout read must be reported, never folded into EOF.
    ///
    /// The bytes read so far are a prefix of the child's answer. Returning them
    /// as though the stream had ended is the failure mode that matters: a
    /// truncated `rev-list` is a *shorter valid-looking object list*, so a caller
    /// parsing it acts on a subset and never learns it was short.
    #[tokio::test]
    async fn a_capture_read_error_is_reported_not_folded_into_eof() {
        let reader = FailsAfterFirstChunk {
            first: b"refs/notes/one\n".to_vec(),
            sent: false,
        };
        let output = drain_under_policy(
            reader,
            CapturePolicy::RejectOverCap { cap: 64 * 1024 },
            Arc::new(AtomicBool::new(false)),
        )
        .await;
        assert!(
            output.read_error.is_some(),
            "a mid-stream read failure must be reported; got a clean capture of \
             {:?}, which is indistinguishable from the child closing the stream",
            String::from_utf8_lossy(&output.bytes)
        );
    }

    /// A capture drain that dies must not present as an empty capture.
    ///
    /// `handle.await.unwrap_or_default()` turned a panicked or cancelled drain
    /// into `Vec::new()` — i.e. "the child printed nothing", a perfectly ordinary
    /// result that a caller has no way to distinguish from the truth.
    #[tokio::test]
    async fn a_dead_capture_drain_is_not_an_empty_success() {
        let handle = tokio::spawn(async {
            panic!("drain task failure");
        });
        match join_capture(
            Some(handle),
            tokio::time::Instant::now() + Duration::from_secs(5),
        )
        .await
        {
            CaptureJoin::Finished(DrainOutput { read_error, .. }) => assert!(
                read_error.is_some(),
                "a drain that never finished must not be reported as a complete, \
                 empty capture"
            ),
            CaptureJoin::NotCaptured => panic!("a handle was supplied"),
            CaptureJoin::DeadlineExpired => panic!("the deadline was five seconds away"),
        }
    }

    /// A descendant that escapes the process group must not be able to hold the
    /// supervisor past its deadline.
    ///
    /// The group SIGKILL is what normally closes every copy of the stdout write
    /// end and lets the drain reach EOF. A descendant that calls `setsid` is no
    /// longer in the group, so the kill misses it and the pipe stays open — and
    /// with the leader already reaped there is nothing left to wait *on*, only a
    /// stream that will never end. Verified out-of-band before this test was
    /// written: with such a helper alive, `killpg` reports `EPERM` (the group is
    /// already empty) and the read end never sees EOF.
    ///
    /// This is the one failure mode a timeout exists to prevent, so the assertion
    /// is on the wall clock as much as on the outcome. That the abandoned drain is
    /// also *cancelled* rather than left running is the subject of
    /// [`an_abandoned_capture_drain_is_cancelled_not_detached`].
    #[tokio::test]
    async fn an_escaped_descendant_cannot_hold_the_supervisor_past_the_deadline() {
        // `setsid(2)` has no shell builtin and macOS ships no `setsid(1)`, so the
        // escape is done in perl. Skip rather than pass vacuously where it is
        // absent (the `maybe_git` precedent).
        let Some(perl) = ["/usr/bin/perl", "/bin/perl"]
            .into_iter()
            .map(PathBuf::from)
            .find(|candidate| candidate.is_file())
        else {
            eprintln!("skipping: no perl to call setsid(2) with");
            return;
        };
        let dir = tempfile::tempdir().expect("tempdir");
        let timeout = Duration::from_secs(1);
        {
            let escaped = dir.path().join("escaped");
            // The helper must confirm the escape *before* the leader exits:
            // otherwise the supervisor's killpg races it and kills it while still
            // in the group, which would make this test pass for the wrong reason.
            // It outlives the deadline severalfold but not by so much that a
            // failing run leaves long-lived strays behind.
            let script = format!(
                "{perl} -e 'use POSIX; POSIX::setsid() or exit 3; \
                 open(F, \">\", \"{escaped}\") or exit 4; print F \"escaped\\n\"; close F; \
                 sleep 8' & \
                 i=0; while [ ! -f {escaped} ] && [ $i -lt 200 ]; do sleep 0.05; i=$((i+1)); done; \
                 exit 0",
                perl = perl.display(),
                escaped = escaped.display(),
            );
            let mut command = Command::new(required_tool("sh"));
            command.arg("-c").arg(script);

            let started = std::time::Instant::now();
            let outcome = run_supervised(
                &mut command,
                timeout,
                StdoutMode::Capture {
                    byte_cap: 64 * 1024,
                },
                StderrMode::Capture,
            )
            .await
            .expect("supervised sh run");
            let elapsed = started.elapsed();

            if !escaped.exists() {
                eprintln!("skipping: the helper never confirmed its setsid escape");
                return;
            }
            assert!(
                elapsed < Duration::from_secs(30),
                "the call must return on the supervisor's schedule, not the escaped \
                 helper's: took {elapsed:?} against a {timeout:?} timeout"
            );
            // The leader exits cleanly, so the exit poll observes `Exited`; the
            // capture then cannot reach EOF, and an incomplete capture must be
            // reported as the deadline rather than as a short but complete stdout.
            match outcome {
                SupervisedOutcome::TimedOut => {}
                other => panic!(
                    "expected TimedOut once the capture could not complete, got {}",
                    outcome_name(&other)
                ),
            }
        }
    }

    /// A drain abandoned at the deadline must be **cancelled**, not merely dropped.
    ///
    /// `tokio::time::timeout_at` consumes the `JoinHandle` it is given, and dropping
    /// a `JoinHandle` *detaches* the task — it keeps running, holding the pipe
    /// descriptor it was reading. Against a child whose capture can never reach EOF
    /// that is one task and one descriptor retained per supervised run, unbounded
    /// over the daemon's lifetime.
    ///
    /// The property is observed from inside the task: a guard whose `Drop` fires
    /// only when the task's future is dropped, which cancellation does and
    /// detaching does not. Measuring the process's open descriptors instead was the
    /// first attempt and is unsound here — the test binary is one process with many
    /// threads, so `/dev/fd` is shared with every concurrently running test.
    #[tokio::test]
    async fn an_abandoned_capture_drain_is_cancelled_not_detached() {
        struct CancelFlag(Arc<AtomicBool>);
        impl Drop for CancelFlag {
            fn drop(&mut self) {
                self.0.store(true, Ordering::Release);
            }
        }
        let cancelled = Arc::new(AtomicBool::new(false));
        let flag = Arc::clone(&cancelled);
        let handle: tokio::task::JoinHandle<DrainOutput> = tokio::spawn(async move {
            let _guard = CancelFlag(flag);
            // Stands in for a drain whose pipe never reaches EOF.
            loop {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        });

        // A deadline already in the past, so the abandon path is taken at once.
        let joined = join_capture(Some(handle), tokio::time::Instant::now()).await;
        assert!(
            matches!(joined, CaptureJoin::DeadlineExpired),
            "an already-expired deadline must abandon the drain"
        );

        for _ in 0..200 {
            if cancelled.load(Ordering::Acquire) {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!(
            "the abandoned drain was still running two seconds later: it was \
             detached rather than aborted, so it keeps its pipe descriptor"
        );
    }

    fn outcome_name(outcome: &SupervisedOutcome) -> &'static str {
        match outcome {
            SupervisedOutcome::Exited { .. } => "Exited",
            SupervisedOutcome::TimedOut => "TimedOut",
            SupervisedOutcome::StdoutCapExceeded { .. } => "StdoutCapExceeded",
        }
    }
}

/// Exercise the same cases as the async tests so both supervisors agree on output
/// limits, timeouts and exit status.
#[cfg(test)]
mod blocking_tests {
    use super::*;
    use crate::test_support::required_tool;

    fn sh(script: &str) -> std::process::Command {
        let mut command = std::process::Command::new(required_tool("sh"));
        command.arg("-c").arg(script);
        command
    }

    fn outcome_name(outcome: &SupervisedOutcome) -> &'static str {
        match outcome {
            SupervisedOutcome::Exited { .. } => "Exited",
            SupervisedOutcome::TimedOut => "TimedOut",
            SupervisedOutcome::StdoutCapExceeded { .. } => "StdoutCapExceeded",
        }
    }

    /// Mirrors `captures_stdout_and_stderr_on_nonzero_exit`.
    #[test]
    fn captures_stdout_and_stderr_on_nonzero_exit() {
        let outcome = run_supervised_blocking(
            &mut sh("printf out; printf err 1>&2; exit 3"),
            Duration::from_secs(10),
            None,
            StdoutMode::Capture { byte_cap: 4096 },
            StderrMode::Capture,
        )
        .expect("supervised sh run");
        match outcome {
            SupervisedOutcome::Exited {
                status,
                stdout,
                stderr,
                ..
            } => {
                assert_eq!(status.code(), Some(3));
                assert_eq!(stdout, b"out");
                assert_eq!(stderr, b"err");
            }
            other => panic!("expected Exited, got {}", outcome_name(&other)),
        }
    }

    /// Mirrors `discarded_stderr_is_empty`, and additionally pins that a
    /// `Discard` stdout can never be reported as an overrun: the cap is not
    /// evaluated when there is no pipe to read.
    #[test]
    fn discarded_streams_are_empty_and_never_overrun() {
        let outcome = run_supervised_blocking(
            &mut sh("printf lots-of-output; printf noise 1>&2; exit 0"),
            Duration::from_secs(10),
            None,
            StdoutMode::Discard,
            StderrMode::Discard,
        )
        .expect("supervised sh run");
        match outcome {
            SupervisedOutcome::Exited {
                status,
                stdout,
                stderr,
                ..
            } => {
                assert!(status.success());
                assert!(stdout.is_empty());
                assert!(stderr.is_empty());
            }
            other => panic!("expected Exited, got {}", outcome_name(&other)),
        }
    }

    /// Mirrors `stdout_capture_returns_full_output_at_the_cap_boundary`: exactly
    /// `cap` bytes is not an overrun.
    #[test]
    fn stdout_capture_returns_full_output_at_the_cap_boundary() {
        let outcome = run_supervised_blocking(
            &mut sh("printf aaaa"),
            Duration::from_secs(10),
            None,
            StdoutMode::Capture { byte_cap: 4 },
            StderrMode::Discard,
        )
        .expect("supervised sh run");
        match outcome {
            SupervisedOutcome::Exited { stdout, .. } => assert_eq!(stdout, b"aaaa"),
            other => panic!("expected Exited, got {}", outcome_name(&other)),
        }
    }

    /// Mirrors `stdout_capture_rejects_and_kills_when_child_overruns_the_cap`.
    /// The generous timeout against a child that never stops writing proves the
    /// cap ends the run, not the clock.
    #[test]
    fn stdout_capture_rejects_when_child_overruns_the_cap() {
        let outcome = run_supervised_blocking(
            &mut sh("while :; do printf 'writ-overrun-padding\\n'; done"),
            Duration::from_secs(30),
            None,
            StdoutMode::Capture {
                byte_cap: 64 * 1024,
            },
            StderrMode::Discard,
        )
        .expect("supervised sh run");
        match outcome {
            SupervisedOutcome::StdoutCapExceeded { cap } => assert_eq!(cap, 64 * 1024),
            other => panic!("expected StdoutCapExceeded, got {}", outcome_name(&other)),
        }
    }

    /// Mirrors `captured_stderr_is_tail_capped_against_a_verbose_child`.
    #[test]
    fn captured_stderr_is_tail_capped_against_a_verbose_child() {
        let outcome = run_supervised_blocking(
            &mut sh(&format!(
                "i=0; while [ $i -lt {n} ]; do printf 'noise-line-padding\\n' 1>&2; i=$((i+1)); done; printf 'fatal: the-tail\\n' 1>&2; exit 1",
                n = (STDERR_CAPTURE_TAIL_CAP / 19) + 500,
            )),
            Duration::from_secs(30),
            None,
            StdoutMode::Discard,
            StderrMode::Capture,
        )
        .expect("supervised sh run");
        match outcome {
            SupervisedOutcome::Exited { stderr, .. } => {
                assert!(
                    stderr.len() <= STDERR_CAPTURE_TAIL_CAP,
                    "stderr {} exceeded cap {STDERR_CAPTURE_TAIL_CAP}",
                    stderr.len()
                );
                assert!(
                    stderr.ends_with(b"fatal: the-tail\n"),
                    "the informative tail must be retained"
                );
                assert!(
                    stderr.starts_with(b"noise-line-padding\n"),
                    "the retained tail must begin on a line boundary"
                );
            }
            other => panic!("expected Exited, got {}", outcome_name(&other)),
        }
    }

    /// A child that never exits is killed at the deadline rather than waited on.
    /// The assertion on elapsed time is the point: a regression to an unbounded
    /// wait would hang the suite rather than fail it, so the bound is checked
    /// explicitly.
    #[test]
    fn times_out_a_child_that_never_exits() {
        let started = std::time::Instant::now();
        let outcome = run_supervised_blocking(
            &mut sh("while :; do :; done"),
            Duration::from_millis(300),
            None,
            StdoutMode::Capture { byte_cap: 4096 },
            StderrMode::Capture,
        )
        .expect("supervised sh run");
        assert!(
            matches!(outcome, SupervisedOutcome::TimedOut),
            "expected TimedOut, got {}",
            outcome_name(&outcome)
        );
        assert!(
            started.elapsed() < Duration::from_secs(10),
            "the run must end at the deadline, took {:?}",
            started.elapsed()
        );
    }

    /// The same, for a child that our signal can't reach, such as one that `sudo` runs
    /// as root. Simulate it by moving the child out of the group that we kill.
    #[test]
    fn times_out_a_child_that_cannot_be_killed() {
        use std::os::unix::process::CommandExt as _;
        let dir = tempfile::tempdir().expect("temp dir");
        let pid_file = dir.path().join("escaped.pid");
        let script = format!("printf '%s' \"$$\" > {}; exec sleep 60", pid_file.display());
        let timeout = Duration::from_millis(500);
        let run = || {
            let mut command = sh(&script);
            // SAFETY: `getpgrp` takes no arguments and cannot fail.
            let parent_pgid = unsafe { libc::getpgrp() };
            // SAFETY: `setpgid` is async-signal-safe and touches no memory that the child
            // shares with the parent.
            unsafe {
                command.pre_exec(move || match libc::setpgid(0, parent_pgid) {
                    0 => Ok(()),
                    _ => Err(std::io::Error::last_os_error()),
                });
            }
            run_supervised_blocking(
                &mut command,
                timeout,
                None,
                StdoutMode::Discard,
                StderrMode::Discard,
            )
        };

        let started = std::time::Instant::now();
        let first = run();
        let elapsed = started.elapsed();
        let second = run();

        // Don't leave the child behind, whatever happened.
        let pid: u32 = std::fs::read_to_string(&pid_file).unwrap().parse().unwrap();
        // SAFETY: the child is still ours, because nothing has reaped it yet.
        unsafe { libc::kill(pid as libc::pid_t, libc::SIGKILL) };
        let first = first.expect("supervised sh run");
        assert!(
            matches!(first, SupervisedOutcome::TimedOut),
            "expected TimedOut, got {}",
            outcome_name(&first)
        );
        assert!(
            elapsed < timeout + POST_KILL_REAP_GRACE + Duration::from_secs(20),
            "took {elapsed:?}"
        );
        match second {
            Err(SupervisorError::StillRunning { pid: other }) => assert_eq!(other, pid),
            Err(other) => panic!("expected StillRunning, got {other}"),
            Ok(outcome) => panic!("expected StillRunning, got {}", outcome_name(&outcome)),
        }

        // Once it has exited, the command can run again.
        let command_line = command_line(&sh(&script));
        while still_running(&command_line).is_some() {
            std::thread::sleep(CHILD_EXIT_POLL_INTERVAL);
        }
    }

    /// stdin is delivered to the child.
    #[test]
    fn writes_stdin_to_the_child() {
        let outcome = run_supervised_blocking(
            &mut sh("cat"),
            Duration::from_secs(10),
            Some(b"note body bytes"),
            StdoutMode::Capture { byte_cap: 4096 },
            StderrMode::Capture,
        )
        .expect("supervised sh run");
        match outcome {
            SupervisedOutcome::Exited { stdout, .. } => assert_eq!(stdout, b"note body bytes"),
            other => panic!("expected Exited, got {}", outcome_name(&other)),
        }
    }

    /// The deadlock this supervisor's single event loop exists to prevent: a
    /// child that echoes far more than one pipe buffer's worth while we are still
    /// writing far more than one pipe buffer's worth to its stdin.
    ///
    /// Writing stdin to completion before draining stdout — the obvious
    /// implementation, and what a blocking caller reaches for — wedges here: the
    /// child blocks writing into a stdout pipe nobody is reading, and we block
    /// writing into a stdin pipe the child has stopped reading. Neither side can
    /// proceed. A generous timeout means a regression fails with `TimedOut`
    /// rather than hanging the suite.
    #[test]
    fn interleaves_stdin_and_stdout_instead_of_deadlocking() {
        // 1 MiB each way, far past any platform pipe buffer (64 KiB on Linux,
        // 16 KiB typical on macOS).
        let payload = vec![b'z'; 1024 * 1024];
        let outcome = run_supervised_blocking(
            &mut sh("cat"),
            Duration::from_secs(30),
            Some(&payload),
            StdoutMode::Capture {
                byte_cap: 4 * 1024 * 1024,
            },
            StderrMode::Capture,
        )
        .expect("supervised sh run");
        match outcome {
            SupervisedOutcome::Exited { status, stdout, .. } => {
                assert!(status.success());
                assert_eq!(
                    stdout.len(),
                    payload.len(),
                    "the whole payload must round-trip"
                );
                assert_eq!(stdout, payload);
            }
            other => panic!(
                "expected Exited; a {} here means stdin and stdout were not \
                 interleaved",
                outcome_name(&other)
            ),
        }
    }

    /// Both the missing PID and `SIGKILL` are required for a match. Even then the
    /// child may have run, as [`getpgid_does_not_portably_prove_a_child_never_ran`]
    /// demonstrates.
    #[test]
    fn the_born_dead_signature_needs_both_an_absent_pid_and_a_sigkill() {
        use std::os::unix::process::ExitStatusExt;
        let sigkilled = ExitStatus::from_raw(9);
        let clean_exit = ExitStatus::from_raw(0);

        assert!(
            matches_born_dead_signature(true, &sigkilled),
            "absent pid plus SIGKILL is the signature"
        );
        assert!(
            !matches_born_dead_signature(false, &sigkilled),
            "a child the probe found ALIVE had certainly started, so it does not \
             match even though it died by the same signal"
        );
        assert!(
            !matches_born_dead_signature(true, &clean_exit),
            "a child that chose its own exit status is not this flake, whatever \
             the probe saw"
        );
        assert!(
            !matches_born_dead_signature(false, &clean_exit),
            "an ordinary successful child never matches"
        );
    }

    /// Killing a group whose every member has exited succeeds when the caller says
    /// an empty group is benign, and only then.
    ///
    /// The soak that found the bug this guards (1 failure in 24 runs of
    /// `times_out_a_child_that_floods_stderr_forever`) is evidence about a race;
    /// this is the deterministic statement of the semantics underneath it. Written
    /// to be platform-agnostic on purpose: macOS answers `EPERM` for an empty
    /// group, Linux still counts an unreaped zombie as a member and succeeds
    /// outright, and the property to pin is not which of those happens but that
    /// tolerating it is what turns it into success.
    #[test]
    fn an_empty_process_group_is_tolerated_only_when_the_caller_says_so() {
        use std::os::unix::process::CommandExt as _;
        let mut child = writ_core::process_spawn::spawn(
            std::process::Command::new("/bin/sh")
                .arg("-c")
                .arg("exit 0")
                // Its own group, exactly as the supervisor spawns children.
                .process_group(0),
        )
        .expect("spawn");
        let pid = child.id();
        let pgid = pid as libc::pid_t;

        // Leave it unreaped, which is the precondition that makes the tolerance
        // sound: the pid stays claimed, so this pgid cannot be another group's.
        loop {
            if pid_has_exited_without_reaping(pgid).expect("waitid") {
                break;
            }
            std::thread::sleep(Duration::from_millis(2));
        }

        let strict = kill_process_group(pgid, false);
        let tolerant = kill_process_group(pgid, true);
        child.wait().expect("reap");

        assert!(
            tolerant.is_ok(),
            "an empty group must be success when tolerated, got {tolerant:?}"
        );
        if let Err(error) = strict {
            assert_eq!(
                error.raw_os_error(),
                Some(libc::EPERM),
                "the only error an empty group may produce here is EPERM; anything \
                 else means this test is measuring something other than emptiness"
            );
        }
    }

    /// The repeated sweep reports the **first** kill's verdict, not the last.
    ///
    /// The later kills are aimed at a group that should already be empty, so
    /// they tolerate emptiness unconditionally. If the sweep returned one of
    /// those instead, a caller that asked for strictness would be told "fine" by
    /// an attempt that was never strict — and a genuine `EPERM` on a group writ
    /// could not signal would become invisible. Same construction as
    /// `an_empty_process_group_is_tolerated_only_when_the_caller_says_so`, whose
    /// platform note applies here too: what is pinned is not *which* answer an
    /// empty group gives, but that only the first attempt's tolerance decides.
    #[test]
    fn the_repeated_sweep_reports_the_first_kills_verdict() {
        use std::os::unix::process::CommandExt as _;
        let mut child = writ_core::process_spawn::spawn(
            std::process::Command::new("/bin/sh")
                .arg("-c")
                .arg("exit 0")
                .process_group(0),
        )
        .expect("spawn");
        let pid = child.id();
        let pgid = pid as libc::pid_t;

        loop {
            if pid_has_exited_without_reaping(pgid).expect("waitid") {
                break;
            }
            std::thread::sleep(Duration::from_millis(2));
        }

        let strict = writ_core::process_group::sweep_process_group(pgid, false);
        let tolerant = writ_core::process_group::sweep_process_group(pgid, true);
        child.wait().expect("reap");

        assert!(
            tolerant.is_ok(),
            "an empty group must be success when tolerated, got {tolerant:?}"
        );
        // Whatever the platform says about an empty group, the strict sweep must
        // say the same as a strict single kill would — the retries must not
        // launder it into success.
        if let Err(error) = strict {
            assert_eq!(
                error.raw_os_error(),
                Some(libc::EPERM),
                "the only error an empty group may produce here is EPERM; anything \
                 else means this test is measuring something other than emptiness"
            );
        }
    }

    /// On macOS a child can write a file, die by `SIGKILL` and disappear from
    /// `getpgid` before the parent reaps it. The file proves the command took
    /// effect. Callers must consider that possibility before retrying.
    #[test]
    fn getpgid_does_not_portably_prove_a_child_never_ran() {
        if !cfg!(target_os = "macos") {
            eprintln!("skipping: documents an XNU-specific behaviour, measured there only");
            return;
        }
        let dir = tempfile::tempdir().expect("tempdir");
        let marker = dir.path().join("the-child-ran");
        // Touch the marker, then die by SIGKILL — the child's own doing, so no
        // supervisor involvement is needed to reach the signature.
        let mut child = writ_core::process_spawn::spawn(
            std::process::Command::new("/bin/sh")
                .arg("-c")
                .arg(format!(": > {} && kill -9 $$", marker.display())),
        )
        .expect("spawn the marker child");
        let pid = child.id();

        // Wait for it *without reaping*, exactly as the supervisor does, so the
        // probe below sees the same state the real code would.
        loop {
            if pid_has_exited_without_reaping(pid as libc::pid_t).expect("waitid") {
                break;
            }
            std::thread::sleep(Duration::from_millis(2));
        }

        let probed_absent = pid_absent_when_probed(pid);
        let status = child.wait().expect("reap");

        assert!(
            marker.exists(),
            "precondition: the child must have run far enough to leave its marker"
        );
        use std::os::unix::process::ExitStatusExt;
        assert_eq!(
            status.signal(),
            Some(libc::SIGKILL),
            "precondition: the child must have died by SIGKILL"
        );
        assert!(
            probed_absent,
            "documents this platform: getpgid reported the pid PRESENT for an \
             unreaped zombie. If this ever fails, the zombie rule holds here and \
             the born-dead signature could be strengthened back into a proof — \
             but check every platform the daemon runs on before doing so."
        );
        assert!(
            matches_born_dead_signature(probed_absent, &status),
            "the full signature matches a child that demonstrably ran: this is \
             why it is evidence and not a licence to replay"
        );
    }

    /// A child that continually fills stderr must still time out. The reader can
    /// outpace the writer in this test, so passing alone cannot establish the read
    /// bound. [`MAX_READS_PER_DRAIN`] ensures the loop returns to check the
    /// deadline even when a pipe never empties.
    #[test]
    fn times_out_a_child_that_floods_stderr_forever() {
        let started = std::time::Instant::now();
        let outcome = run_supervised_blocking(
            &mut sh("while :; do printf 'endless-diagnostic-noise\n' 1>&2; done"),
            Duration::from_millis(500),
            None,
            StdoutMode::Discard,
            StderrMode::Capture,
        )
        .expect("supervised sh run");
        assert!(
            matches!(outcome, SupervisedOutcome::TimedOut),
            "expected TimedOut, got {}",
            outcome_name(&outcome)
        );
        assert!(
            started.elapsed() < Duration::from_secs(10),
            "a drain that reads until the pipe runs dry starves the deadline              check; took {:?}",
            started.elapsed()
        );
    }

    proptest::proptest! {
        /// Exiting counts as delivered only when every stdin byte reached the
        /// kernel: a write error or bytes still in hand are a `StdinWrite`
        /// naming what was written, unless the child was born dead, in which
        /// case the caller retries the whole run and nothing is reported.
        #[test]
        fn stdin_is_settled_as_delivered_iff_nothing_remains(
            total in 0usize..1 << 20,
            delivered_frac in 0.0f64..=1.0,
            errored in proptest::bool::ANY,
            born_dead in proptest::bool::ANY,
        ) {
            let delivered = ((total as f64) * delivered_frac) as usize;
            // The loop drops the rest on a write error, so an error and an
            // undelivered tail are never both present.
            let (undelivered, write_error) = if errored {
                (0, Some((delivered, std::io::Error::other("EPIPE"))))
            } else {
                (total - delivered, None)
            };
            match settle_stdin_delivery(total, undelivered, write_error, born_dead) {
                Ok(()) => proptest::prop_assert!(
                    born_dead || (delivered == total && !errored),
                    "{delivered} of {total} delivered, errored={errored}, reported as delivered"
                ),
                Err(SupervisorError::StdinWrite { written, total: reported, .. }) => {
                    proptest::prop_assert!(!born_dead);
                    proptest::prop_assert_eq!(reported, total);
                    proptest::prop_assert_eq!(written, delivered);
                }
                Err(other) => proptest::prop_assert!(false, "unexpected {other:?}"),
            }
        }
    }

    /// Reject incomplete input even if the child exits successfully. For example,
    /// `git hash-object --stdin` can return a valid object ID for just the prefix
    /// of a note that reached the pipe.
    #[test]
    fn a_partially_delivered_stdin_is_never_reported_as_success() {
        // Far more than any pipe buffer, against a child that reads none of it.
        let payload = vec![b'z'; 4 * 1024 * 1024];
        let outcome = run_supervised_blocking(
            &mut sh("exit 0"),
            Duration::from_secs(30),
            Some(&payload),
            StdoutMode::Capture { byte_cap: 4096 },
            StderrMode::Capture,
        );
        match outcome {
            Err(SupervisorError::StdinWrite { written, total, .. }) => {
                assert_eq!(total, payload.len());
                assert!(
                    written < total,
                    "the failure only makes sense for a short write; wrote {written} of {total}"
                );
            }
            Err(other) => panic!("expected StdinWrite, got {other:?}"),
            Ok(SupervisedOutcome::Exited { status, .. }) => panic!(
                "a child that read none of a {} byte payload and exited {:?} must \
                 not be reported as success",
                payload.len(),
                status.code()
            ),
            Ok(other) => panic!("expected StdinWrite, got {}", outcome_name(&other)),
        }
    }

    /// A helper the child forks into its own process group must not outlive the
    /// run: it holds a copy of the stdout write end, so without the group kill
    /// the drain never reaches EOF.
    #[test]
    fn kills_a_helper_left_in_the_process_group() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let marker = tmp.path().join("helper.pid");
        let sleep = required_tool("sleep");
        let outcome = run_supervised_blocking(
            &mut sh(&format!(
                "{sleep} 600 & printf '%s' \"$!\" > {marker}; exit 0",
                sleep = sleep.display(),
                marker = marker.display()
            )),
            Duration::from_secs(30),
            None,
            StdoutMode::Capture { byte_cap: 4096 },
            StderrMode::Capture,
        )
        .expect("supervised sh run");
        assert!(
            matches!(outcome, SupervisedOutcome::Exited { .. }),
            "expected Exited, got {}",
            outcome_name(&outcome)
        );
        let pid: libc::pid_t = std::fs::read_to_string(&marker)
            .expect("helper pid marker")
            .trim()
            .parse()
            .expect("helper pid is numeric");
        // The kill is synchronous with the return; reaping is the kernel's, so
        // poll briefly for the helper to disappear.
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        while unsafe { libc::kill(pid, 0) } == 0 {
            assert!(
                std::time::Instant::now() < deadline,
                "helper pid {pid} survived; the process group was not killed"
            );
            std::thread::sleep(Duration::from_millis(25));
        }
    }
}
