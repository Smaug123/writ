//! Start a child and retry if the operating system temporarily refuses to start it.
//! The helpers retry a busy executable or a shortage of processes, memory or file
//! descriptors. They return permanent errors, such as a missing program,
//! immediately.
//!
//! These helpers never repeat a command because of its exit status or an error
//! reading its output. For example, a Git command may have already updated a branch
//! before its output pipe failed.
//!
//! Use [`spawn`] when you need the child handle or [`output`] to wait for it and
//! collect any piped output.

use std::io;
use std::time::{Duration, Instant};

/// Why the operating system temporarily refused to start the child. Each cause has
/// a different retry deadline.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum SpawnRefusal {
    /// Another process has the executable open for writing. For example, a sibling
    /// may inherit a writable descriptor at `fork` and close it at `exec`.
    TextBusy,
    /// The system ran out of memory, file descriptors or process slots. Capacity
    /// can return when other children exit.
    ResourceExhausted,
}

#[derive(Clone, Copy, Debug)]
struct RetryConfig {
    text_busy_deadline: Duration,
    resource_deadline: Duration,
    initial_backoff: Duration,
    max_backoff: Duration,
}

impl RetryConfig {
    fn deadline_for(&self, refusal: SpawnRefusal) -> Duration {
        match refusal {
            SpawnRefusal::TextBusy => self.text_busy_deadline,
            SpawnRefusal::ResourceExhausted => self.resource_deadline,
        }
    }
}

// Keep the short deadline for a busy executable because readiness checks may spawn
// repeatedly. Exhausted process slots can persist for more than 500 ms during
// parallel tests, so allow longer in that case.
const DEFAULT_RETRY: RetryConfig = RetryConfig {
    text_busy_deadline: Duration::from_millis(500),
    resource_deadline: Duration::from_secs(2),
    initial_backoff: Duration::from_millis(2),
    max_backoff: Duration::from_millis(50),
};

/// Choose the retry policy for a temporary refusal. Return `None` when retrying is
/// unlikely to help.
fn classify_spawn_refusal(err: &io::Error) -> Option<SpawnRefusal> {
    // Keep the errno check because EMFILE and ENFILE have no dedicated stable
    // ErrorKind. Also check the kind for errors that have lost their errno.
    match err.raw_os_error() {
        Some(libc::ETXTBSY) => return Some(SpawnRefusal::TextBusy),
        Some(libc::EAGAIN) | Some(libc::ENOMEM) | Some(libc::EMFILE) | Some(libc::ENFILE) => {
            return Some(SpawnRefusal::ResourceExhausted);
        }
        _ => {}
    }
    match err.kind() {
        io::ErrorKind::ExecutableFileBusy => Some(SpawnRefusal::TextBusy),
        io::ErrorKind::WouldBlock | io::ErrorKind::OutOfMemory => {
            Some(SpawnRefusal::ResourceExhausted)
        }
        _ => None,
    }
}

fn retry_sync_with<T>(config: RetryConfig, mut op: impl FnMut() -> io::Result<T>) -> io::Result<T> {
    let start = Instant::now();
    let mut backoff = config.initial_backoff;
    loop {
        match op() {
            Ok(v) => return Ok(v),
            Err(err) => {
                // The deadline follows the error we actually saw, re-derived each
                // attempt: a run that starts as `ETXTBSY` and becomes `EAGAIN`
                // (or vice versa) gets the patience the current condition
                // deserves, not whichever class happened to appear first.
                let Some(refusal) = classify_spawn_refusal(&err) else {
                    return Err(err);
                };
                if Instant::now() + backoff > start + config.deadline_for(refusal) {
                    return Err(err);
                }
                std::thread::sleep(backoff);
                backoff = (backoff * 2).min(config.max_backoff);
            }
        }
    }
}

/// Start a child. Retry briefly if the executable is busy or the system temporarily
/// lacks resources. Return other errors immediately.
pub fn spawn(command: &mut std::process::Command) -> io::Result<std::process::Child> {
    retry_sync_with(DEFAULT_RETRY, || command.spawn())
}

/// Start a command using [`spawn`] and collect its output with [`wait_collecting`].
/// By default the child inherits all three standard streams. Set `Stdio::piped()`
/// for each stream you want to capture and `Stdio::null()` for stdin if the child
/// should see end of input immediately.
pub fn output(command: &mut std::process::Command) -> io::Result<std::process::Output> {
    wait_collecting(spawn(command)?)
}

/// Close the child's piped stdin, read any piped output and wait for the child to
/// exit. Unpiped output streams produce empty byte vectors.
///
/// An error here can occur after the command has already acted. Normally this waits
/// for the child even after a read error. If both output streams are piped, the
/// system refuses a reader thread and reading a pipe then fails, the child may
/// still be running when the error is returned.
pub fn wait_collecting(child: std::process::Child) -> io::Result<std::process::Output> {
    wait_collecting_with(child, DEFAULT_RETRY, |job| {
        std::thread::Builder::new().spawn(job)
    })
}

/// [`wait_collecting`] with the retry schedule and thread-start operation
/// injected, so the thread-exhaustion fallback can be tested. Real thread
/// exhaustion cannot be provoked on demand, and an untested fallback is one
/// nobody finds out about until the day it is needed.
fn wait_collecting_with(
    mut child: std::process::Child,
    config: RetryConfig,
    start: impl FnMut(ReadJob) -> io::Result<PipeReader>,
) -> io::Result<std::process::Output> {
    // A child waiting for EOF cannot exit while we hold its stdin open.
    drop(child.stdin.take());
    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();

    // If wait reports ECHILD, another caller may have reaped the child. Sending a
    // signal to that PID could hit an unrelated process.
    let (stdout, stderr, status) = if stdout_pipe.is_some() && stderr_pipe.is_some() {
        // Draining one pipe to completion can deadlock if the child fills the
        // other. Use Builder so thread exhaustion returns an error we can handle.
        match spawn_pipe_reader_with(stderr_pipe, config, start) {
            Ok(stderr_reader) => {
                let stdout = read_pipe(stdout_pipe);
                let status = child.wait();
                let stderr = stderr_reader.join().unwrap_or_else(|_| Ok(Vec::new()));
                (stdout, stderr, status)
            }
            Err((_refusal, returned_stderr)) => {
                // The child may occupy the last slot allowed by RLIMIT_NPROC. Give
                // both pipes to wait_with_output, which can poll them on this
                // thread.
                child.stdout = stdout_pipe;
                child.stderr = returned_stderr;
                return child.wait_with_output();
            }
        }
    } else {
        // At most one pipe: drain it inline, then wait. No deadlock is possible
        // with a single pipe, and no thread is needed.
        let stdout = read_pipe(stdout_pipe);
        let stderr = read_pipe(stderr_pipe);
        let status = child.wait();
        (stdout, stderr, status)
    };
    Ok(std::process::Output {
        status: status?,
        stdout: stdout?,
        stderr: stderr?,
    })
}

/// Drain `pipe` to end-of-file (empty when `None`).
fn read_pipe<R: std::io::Read>(pipe: Option<R>) -> io::Result<Vec<u8>> {
    let mut buf = Vec::new();
    if let Some(mut pipe) = pipe {
        pipe.read_to_end(&mut buf)?;
    }
    Ok(buf)
}

/// The thread draining one of a child's pipes, and its result.
type PipeReader = std::thread::JoinHandle<io::Result<Vec<u8>>>;

/// The work handed to a would-be reader thread. Boxed so the *starting* of the
/// thread can be substituted in tests.
type ReadJob = Box<dyn FnOnce() -> io::Result<Vec<u8>> + Send + 'static>;

/// Start a reader thread, retrying temporary refusals. If no thread starts, return
/// the pipe so the caller can still drain it.
fn spawn_pipe_reader_with<R: std::io::Read + Send + 'static>(
    pipe: Option<R>,
    config: RetryConfig,
    mut start: impl FnMut(ReadJob) -> io::Result<PipeReader>,
) -> Result<PipeReader, (io::Error, Option<R>)> {
    // Thread creation drops the job on failure, including anything it owns. Keep
    // the pipe here until a thread actually starts. Test callers take the job by
    // value so failures exercise the same drop behaviour.
    let cell = std::sync::Arc::new(std::sync::Mutex::new(pipe));
    let started = retry_sync_with(config, || {
        let cell = std::sync::Arc::clone(&cell);
        start(Box::new(move || {
            let pipe = cell.lock().expect("pipe cell mutex poisoned").take();
            read_pipe(pipe)
        }))
    });
    started.map_err(|err| {
        // No attempt started, so the cell still holds the pipe: hand it back so
        // the caller can collect without a thread rather than lose the stream.
        let pipe = cell.lock().expect("pipe cell mutex poisoned").take();
        (err, pipe)
    })
}

/// Start a Tokio child with the same retry policy as [`spawn`]. Yield to the
/// runtime between attempts.
#[cfg(feature = "host")]
pub async fn spawn_async(
    command: &mut tokio::process::Command,
) -> io::Result<tokio::process::Child> {
    let config = DEFAULT_RETRY;
    let start = Instant::now();
    let mut backoff = config.initial_backoff;
    loop {
        match command.spawn() {
            Ok(child) => return Ok(child),
            Err(err) => {
                let Some(refusal) = classify_spawn_refusal(&err) else {
                    return Err(err);
                };
                if Instant::now() + backoff > start + config.deadline_for(refusal) {
                    return Err(err);
                }
                tokio::time::sleep(backoff).await;
                backoff = (backoff * 2).min(config.max_backoff);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;

    fn etxtbsy() -> io::Error {
        io::Error::from(io::ErrorKind::ExecutableFileBusy)
    }

    fn fast_config() -> RetryConfig {
        RetryConfig {
            text_busy_deadline: Duration::from_millis(50),
            resource_deadline: Duration::from_millis(50),
            initial_backoff: Duration::from_millis(1),
            max_backoff: Duration::from_millis(2),
        }
    }

    /// The whole all-or-nothing class is retryable, not just `ETXTBSY`. Each of
    /// these means the spawn was *refused* — the child never ran — so a retry
    /// re-runs nothing.
    #[test]
    fn every_all_or_nothing_spawn_refusal_is_retryable() {
        for errno in [
            libc::ETXTBSY,
            libc::EAGAIN,
            libc::ENOMEM,
            libc::EMFILE,
            libc::ENFILE,
        ] {
            assert!(
                classify_spawn_refusal(&io::Error::from_raw_os_error(errno)).is_some(),
                "errno {errno} refuses the spawn outright and must be retryable"
            );
        }
    }

    /// A spawn that failed for a *permanent* reason must fail on the first
    /// attempt: retrying `ENOENT` (git not installed) or `EACCES` only converts
    /// a crisp error into a delayed one, and an error with no OS errno cannot be
    /// classified at all so must not be assumed transient.
    #[test]
    fn permanent_spawn_failures_are_not_retryable() {
        for errno in [libc::ENOENT, libc::EACCES, libc::EINVAL, libc::ENOEXEC] {
            assert!(
                classify_spawn_refusal(&io::Error::from_raw_os_error(errno)).is_none(),
                "errno {errno} is permanent and must fail fast"
            );
        }
        assert!(classify_spawn_refusal(&io::Error::other("no errno")).is_none());
    }

    /// `EAGAIN` — the sustained-fork-pressure case `notes_repo` was hardened
    /// against — must now be absorbed by the shared retry loop too.
    #[test]
    fn retries_on_resource_exhaustion_then_succeeds() {
        let calls = Cell::new(0);
        let result = retry_sync_with(fast_config(), || {
            let n = calls.get() + 1;
            calls.set(n);
            if n < 3 {
                Err(io::Error::from_raw_os_error(libc::EAGAIN))
            } else {
                Ok(n)
            }
        })
        .unwrap();
        assert_eq!(result, 3);
        assert_eq!(calls.get(), 3);
    }

    /// Each errno maps to the class whose deadline suits it. Getting this mapping
    /// backwards would be invisible — both classes still retry — but would under-wait
    /// the sustained case and over-wait the fast one.
    #[test]
    fn errno_map_to_the_right_refusal_class() {
        assert_eq!(
            classify_spawn_refusal(&io::Error::from_raw_os_error(libc::ETXTBSY)),
            Some(SpawnRefusal::TextBusy)
        );
        for errno in [libc::EAGAIN, libc::ENOMEM, libc::EMFILE, libc::ENFILE] {
            assert_eq!(
                classify_spawn_refusal(&io::Error::from_raw_os_error(errno)),
                Some(SpawnRefusal::ResourceExhausted),
                "errno {errno} is resource exhaustion"
            );
        }
    }

    /// The resource deadline must be generous enough for a *sustained*
    /// fork-pressure peak: a 500ms ceiling was observed to flake under one; 2s
    /// was not.
    #[test]
    fn resource_deadline_covers_sustained_fork_pressure() {
        assert!(
            DEFAULT_RETRY.resource_deadline >= Duration::from_secs(2),
            "resource deadline {:?} is too short for a sustained fork-pressure peak",
            DEFAULT_RETRY.resource_deadline
        );
    }

    /// The `ETXTBSY` deadline must stay well under the resource one.
    ///
    /// The `ETXTBSY` window is microseconds, and callers that spawn in a poll loop
    /// pay this bound per attempt on their fast-fail path — `broker_vm_runner`'s
    /// readiness poll asserts it fast-fails inside 5s. Raising this to match the
    /// resource deadline buys nothing and turns that budget into a flake.
    #[test]
    fn text_busy_deadline_stays_short_for_latency_sensitive_pollers() {
        assert!(
            DEFAULT_RETRY.text_busy_deadline <= Duration::from_millis(500),
            "ETXTBSY deadline {:?} is far longer than the microsecond window it \
             covers, and poll-loop callers pay it per spawn",
            DEFAULT_RETRY.text_busy_deadline
        );
        assert!(
            DEFAULT_RETRY.text_busy_deadline < DEFAULT_RETRY.resource_deadline,
            "the two classes clear on different timescales and must not share a bound"
        );
    }

    /// A persistent `ETXTBSY` gives up on its own (shorter) deadline, not the
    /// resource one — the behaviour the latency assertion above depends on.
    #[test]
    fn persistent_text_busy_gives_up_on_the_text_busy_deadline() {
        let config = RetryConfig {
            text_busy_deadline: Duration::from_millis(20),
            resource_deadline: Duration::from_secs(30),
            initial_backoff: Duration::from_millis(1),
            max_backoff: Duration::from_millis(2),
        };
        let started = Instant::now();
        let err = retry_sync_with(config, || {
            Err::<(), _>(io::Error::from_raw_os_error(libc::ETXTBSY))
        })
        .unwrap_err();
        assert_eq!(err.raw_os_error(), Some(libc::ETXTBSY));
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "gave up after {:?}; the resource deadline leaked into the ETXTBSY path",
            started.elapsed()
        );
    }

    #[test]
    fn returns_ok_immediately_when_op_succeeds() {
        let calls = Cell::new(0);
        let result = retry_sync_with(fast_config(), || {
            calls.set(calls.get() + 1);
            Ok::<_, io::Error>(42)
        })
        .unwrap();
        assert_eq!(result, 42);
        assert_eq!(calls.get(), 1);
    }

    #[test]
    fn retries_on_etxtbsy_then_succeeds() {
        let calls = Cell::new(0);
        let result = retry_sync_with(fast_config(), || {
            let n = calls.get() + 1;
            calls.set(n);
            if n < 3 { Err(etxtbsy()) } else { Ok(n) }
        })
        .unwrap();
        assert_eq!(result, 3);
        assert_eq!(calls.get(), 3);
    }

    #[test]
    fn does_not_retry_non_etxtbsy_errors() {
        let calls = Cell::new(0);
        let err = retry_sync_with(fast_config(), || {
            calls.set(calls.get() + 1);
            Err::<(), _>(io::Error::from(io::ErrorKind::PermissionDenied))
        })
        .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
        assert_eq!(calls.get(), 1);
    }

    #[test]
    fn returns_etxtbsy_after_deadline() {
        let calls = Cell::new(0);
        let err = retry_sync_with(fast_config(), || {
            calls.set(calls.get() + 1);
            Err::<(), _>(etxtbsy())
        })
        .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::ExecutableFileBusy);
        assert!(
            calls.get() >= 2,
            "expected at least one retry, got {}",
            calls.get()
        );
    }

    /// A command that *ran* is never reported as a spawn failure just because no
    /// reader thread could be had: a persistent refusal falls back to
    /// `Child::wait_with_output` (see `wait_collecting`), and both streams arrive
    /// intact with the exit status.
    #[test]
    fn a_command_that_ran_is_collected_even_when_no_thread_can_be_had() {
        let mut command = std::process::Command::new("sh");
        command
            .arg("-c")
            .arg("printf out; printf err 1>&2; exit 3")
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped());
        let child = spawn(&mut command).unwrap();

        let output = wait_collecting_with(child, fast_config(), |job| {
            // Every attempt refused, exactly as a saturated process table would.
            drop(job);
            Err(io::Error::from_raw_os_error(libc::EAGAIN))
        })
        .expect("a command that ran must be collected, not reported as refused");

        assert_eq!(output.stdout, b"out");
        assert_eq!(output.stderr, b"err");
        assert_eq!(output.status.code(), Some(3));
    }

    /// A reader thread the OS refused is retried, and the pipe survives the
    /// refusal.
    ///
    /// Both halves matter, and the second is the subtle one:
    /// `thread::Builder::spawn` drops the closure when creation fails, so a
    /// naive retry loop would drop the pipe with it and every later attempt
    /// would read from a closed descriptor — succeeding, and returning empty
    /// output, which is worse than the error it replaced. Holding the pipe
    /// outside the closure is what makes the retry sound; this pins it by
    /// asserting the *content* still arrives after two refusals.
    ///
    /// `EAGAIN` because that is what `pthread_create` answers when the thread
    /// or process limit is momentarily full — the same errno, and the same
    /// all-or-nothing property, as a refused `fork`.
    #[test]
    fn a_refused_reader_thread_is_retried_without_losing_the_pipe() {
        let mut command = std::process::Command::new("sh");
        command
            .arg("-c")
            .arg("printf hello")
            .stdout(std::process::Stdio::piped());
        let mut child = spawn(&mut command).unwrap();
        let pipe = child.stdout.take();

        let refusals = Cell::new(0);
        let reader = spawn_pipe_reader_with(pipe, fast_config(), |job| {
            if refusals.get() < 2 {
                refusals.set(refusals.get() + 1);
                // Drop the job, which is precisely what `Builder::spawn` does
                // with the closure when thread creation fails. Injecting the
                // failure *before* the job exists would leave the invariant
                // under test untouched.
                drop(job);
                return Err(io::Error::from_raw_os_error(libc::EAGAIN));
            }
            std::thread::Builder::new().spawn(job)
        })
        .expect("a transient thread-creation refusal must be retried");

        assert_eq!(refusals.get(), 2, "the hook must have refused twice");
        assert_eq!(
            reader.join().unwrap().unwrap(),
            b"hello",
            "the pipe must survive the refused attempts, not be closed with the \
             dropped closure"
        );
        let _ = child.wait();
    }

    #[cfg(unix)]
    #[test]
    fn wait_collecting_captures_both_streams_and_reaps_the_child() {
        use std::process::{Command, Stdio};
        let mut command = Command::new("/bin/sh");
        command
            .args(["-c", "printf out; printf err >&2; exit 3"])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let output = wait_collecting(spawn(&mut command).unwrap()).unwrap();
        assert_eq!(output.stdout, b"out");
        assert_eq!(output.stderr, b"err");
        assert_eq!(output.status.code(), Some(3));
    }

    #[cfg(unix)]
    #[test]
    fn wait_collecting_drops_piped_stdin_so_a_stdin_reader_does_not_hang() {
        // The command reads stdin to EOF (`cat`). With stdin piped but never
        // written, `wait_collecting` must drop the writer so the child sees EOF
        // and exits; otherwise the wait hangs forever. Bound the call in a thread
        // so a regression fails fast instead of wedging the test run.
        use std::process::{Command, Stdio};
        use std::sync::mpsc;
        use std::time::Duration;
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            let mut command = Command::new("/bin/sh");
            command
                .args(["-c", "cat; printf done"])
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped());
            let _ = tx.send(wait_collecting(spawn(&mut command).unwrap()));
        });
        let output = rx
            .recv_timeout(Duration::from_secs(10))
            .expect("wait_collecting hung — piped stdin was not dropped")
            .unwrap();
        assert!(output.status.success());
        assert_eq!(output.stdout, b"done");
    }

    #[cfg(unix)]
    #[test]
    fn wait_collecting_does_not_deadlock_on_a_one_sided_flood() {
        // A child that floods one stream far past the OS pipe buffer while writing
        // nothing to the other must not wedge the wait: both pipes are drained
        // concurrently, so the child never blocks on a full pipe.
        use std::process::{Command, Stdio};
        let mut command = Command::new("/bin/sh");
        command
            .args(["-c", "head -c 1048576 /dev/zero"])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let output = wait_collecting(spawn(&mut command).unwrap()).unwrap();
        assert_eq!(output.stdout.len(), 1_048_576);
        assert!(output.status.success());
    }
}
