//! Run a host command with limits on time and captured output. The host uses
//! these checks when deciding whether it can start a locked VM and when
//! waiting for messages from a guest.

use std::time::Duration;

use crate::agent_vm_lifecycle::ProcessInvocation;
use crate::process_supervisor::{self, StderrMode, StdoutMode, SupervisedOutcome, SupervisorError};

/// A command to run and the limits to apply while reading its output.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BoundedProbe {
    /// The program and arguments to run.
    pub invocation: ProcessInvocation,
    /// Maximum number of stdout bytes to accept.
    pub byte_cap: usize,
    /// How long the caller can wait for the result.
    pub timeout: Duration,
}

/// Why the host couldn’t collect the command’s output. A successful command
/// can still produce text the caller can’t parse.
#[derive(Copy, Clone, Debug, Eq, PartialEq, thiserror::Error)]
pub enum ProbeRunFailure {
    /// The tool could not be started at all.
    #[error("the probe could not be started")]
    Spawn,
    /// The deadline expired before the host obtained a result.
    #[error("the probe did not finish within its deadline")]
    TimedOut,
    /// Stdout exceeded the configured byte limit.
    #[error("the probe wrote more output than its cap allows")]
    OutputTooLarge,
    /// The tool exited non-zero, or on a signal.
    #[error("the probe exited unsuccessfully")]
    Failed,
    /// The host couldn’t wait for the process or stop its process group. Its
    /// outcome is unknown.
    #[error("the probe could not be supervised to completion")]
    Unsupervised,
}

/// Run `probe` and return stdout as text, replacing invalid UTF-8 sequences.
/// The caller parses that text. `what` describes the check in any warning
/// written to the log.
///
/// A timeout bounds how long the daemon waits. A privileged process started
/// by `sudo` may still be running after that deadline. Use this for
/// observations where an unknown outcome is safe.
pub async fn run_bounded_probe(
    probe: &BoundedProbe,
    what: &'static str,
) -> Result<String, ProbeRunFailure> {
    let mut command = tokio::process::Command::new(probe.invocation.program());
    command
        .args(probe.invocation.args())
        .stdin(std::process::Stdio::null());
    // Stop the process group on timeout so an ordinary descendant can’t keep
    // a pipe open after its parent exits. The daemon may lack permission to
    // stop a root process.
    let outcome = process_supervisor::run_supervised(
        &mut command,
        probe.timeout,
        StdoutMode::Capture {
            byte_cap: probe.byte_cap,
        },
        StderrMode::Capture,
    )
    .await;
    match outcome {
        Err(SupervisorError::Spawn(error)) => {
            tracing::warn!(
                probe = %probe.invocation.display_shell(),
                %error,
                "{what} could not be started"
            );
            Err(ProbeRunFailure::Spawn)
        }
        Err(error) => {
            tracing::warn!(
                probe = %probe.invocation.display_shell(),
                %error,
                "{what} could not be supervised"
            );
            Err(ProbeRunFailure::Unsupervised)
        }
        Ok(SupervisedOutcome::TimedOut) => {
            tracing::warn!(
                probe = %probe.invocation.display_shell(),
                timeout_secs = probe.timeout.as_secs(),
                "{what} timed out"
            );
            Err(ProbeRunFailure::TimedOut)
        }
        Ok(SupervisedOutcome::StdoutCapExceeded { cap }) => {
            tracing::warn!(
                probe = %probe.invocation.display_shell(),
                byte_cap = cap,
                "{what} exceeded its output cap"
            );
            Err(ProbeRunFailure::OutputTooLarge)
        }
        Ok(SupervisedOutcome::Exited {
            status,
            stdout,
            stderr,
            ..
        }) => {
            if status.success() {
                Ok(String::from_utf8_lossy(&stdout).into_owned())
            } else {
                tracing::warn!(
                    probe = %probe.invocation.display_shell(),
                    %status,
                    stderr = %String::from_utf8_lossy(&stderr).trim(),
                    "{what} failed"
                );
                Err(ProbeRunFailure::Failed)
            }
        }
    }
}
