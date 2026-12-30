//! Read the two messages that a locked guest writes at different points in
//! startup.
//!
//! Before the host releases the workload, [`GuestLogChannel`] waits for the
//! initializer’s `security-ready` record. The initializer is the only writer
//! at this point. The host requires one complete record with the expected ABI
//! version. A failure, an unreadable log or a second record leaves the
//! workload waiting for release or stopped.
//!
//! After release, [`GuestBootstrapChannel`] waits for the workspace setup
//! result. The running workload can print any message at this point. Use this
//! report for diagnostics only. A successful report must never grant
//! authority.
//!
//! Both readers use `container logs` so the host can check progress without
//! starting another process inside the guest. Each reader has its own prefix,
//! size limit and deadline.

use std::path::Path;
use std::time::{Duration, Instant};

use writ_guest_init::record::{
    BoundedMessage, BoundedMessageError, GuestInitRecord, ISOLATION_ABI_VERSION, RECORD_PREFIX,
    RecordParseError,
};

use crate::agent_vm_lifecycle::ProcessInvocation;
use crate::agent_vm_locked_lifecycle::GuestFacts;
use crate::agent_vm_probe::{BoundedProbe, ProbeRunFailure, run_bounded_probe};

/// Maximum log size the host accepts before release. It needs the entire log
/// to check that only one record was written.
pub const GUEST_LOG_MAX_BYTES: usize = 8 * 1024;

/// Time allowed for one invocation of `container logs`.
pub const GUEST_LOG_READ_TIMEOUT: Duration = Duration::from_secs(10);

/// Delay between checks for the initializer’s record.
pub const GUEST_LOG_POLL_INTERVAL: Duration = Duration::from_millis(250);

/// Maximum wait for the initializer to report that the guest is ready for
/// release.
pub const GUEST_SECURITY_READY_TIMEOUT: Duration = Duration::from_secs(120);

/// Maximum log size during workspace setup. After release the log may contain
/// output from Nix as well as the record itself.
pub const GUEST_BOOTSTRAP_LOG_MAX_BYTES: usize = 1024 * 1024;

/// Delay between checks for the workspace setup result.
pub const GUEST_BOOTSTRAP_POLL_INTERVAL: Duration = Duration::from_secs(1);

/// Maximum wait for workspace setup, including preparing the Nix environment.
pub const GUEST_BOOTSTRAP_TIMEOUT: Duration = Duration::from_secs(20 * 60);

// --- the pure scan ----------------------------------------------------------

/// What a locked guest's log says about its handoff.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum GuestHandoffReport {
    /// The initializer has published nothing yet.
    Silent,
    /// `security-ready`: the handoff completed, every capability is gone, and
    /// the release wait is armed.
    Ready(GuestFacts),
    /// The initializer reported a failure before releasing the workload.
    Failed {
        step_index: usize,
        message: BoundedMessage,
    },
}

/// A matching line was invalid or more than one record appeared.
#[derive(Clone, Debug, Eq, PartialEq, thiserror::Error)]
pub enum GuestLogScanError<E: std::error::Error> {
    /// A line carries the record prefix but is not a record this host reads.
    #[error("log line {line} carries the record prefix but is not a record: {source}")]
    Malformed { line: usize, source: E },
    /// More than one record. Each writer on this channel emits at most one.
    #[error("the log carries {count} records; at most one is expected")]
    Repeated { count: usize },
}

/// Parse lines beginning with `prefix`. Ignore unrelated lines, tolerate a
/// trailing carriage return and reject duplicate or malformed records.
fn sole_record<T, E: std::error::Error>(
    text: &str,
    prefix: &str,
    parse: impl Fn(&str) -> Result<T, E>,
) -> Result<Option<T>, GuestLogScanError<E>> {
    let mut found = None;
    let mut count = 0usize;
    for (index, raw) in text.split('\n').enumerate() {
        let line = raw.strip_suffix('\r').unwrap_or(raw);
        if !line.starts_with(prefix) {
            continue;
        }
        let record = parse(line).map_err(|source| GuestLogScanError::Malformed {
            line: index + 1,
            source,
        })?;
        count += 1;
        found.get_or_insert(record);
    }
    if count > 1 {
        return Err(GuestLogScanError::Repeated { count });
    }
    Ok(found)
}

/// Read the initializer’s record from `container logs`. Lines must start with
/// the record prefix. Unrelated lines are ignored. An invalid record or more
/// than one matching record is an error.
pub fn scan_guest_log(
    text: &str,
) -> Result<GuestHandoffReport, GuestLogScanError<RecordParseError>> {
    let found = sole_record(text, RECORD_PREFIX, GuestInitRecord::parse)?;
    Ok(match found {
        None => GuestHandoffReport::Silent,
        Some(GuestInitRecord::SecurityReady { abi }) => {
            GuestHandoffReport::Ready(GuestFacts::new(abi))
        }
        Some(GuestInitRecord::HandoffFailed {
            step_index,
            message,
        }) => GuestHandoffReport::Failed {
            step_index,
            message,
        },
    })
}

// --- the post-release vocabulary --------------------------------------------

/// Prefix for a message about workspace setup. The host uses a separate
/// prefix for the initializer’s pre-release message so neither reader
/// mistakes one for the other.
pub const BOOTSTRAP_RECORD_PREFIX: &str = "writ-agent-vm-bootstrap";

/// Maximum length of a workspace setup record in bytes.
pub const BOOTSTRAP_RECORD_MAX_BYTES: usize = 512;

const BOOTSTRAP_TAG_OK: &str = "ok";
const BOOTSTRAP_TAG_FAILED: &str = "failed";

/// What the guest says happened during workspace setup. Treat this as an
/// untrusted diagnostic because the running workload can write to the log.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum GuestBootstrapRecord {
    /// The guest reports that setup and connectivity checks passed.
    Ok,
    /// The guest reports a failure and gives a short explanation.
    Failed { message: BoundedMessage },
}

/// Why a line is not a [`GuestBootstrapRecord`].
#[derive(Clone, Debug, Eq, PartialEq, thiserror::Error)]
pub enum BootstrapRecordParseError {
    #[error("input contains a newline; a record is a single line")]
    ContainsNewline,
    #[error("input is {len} bytes, over the {BOOTSTRAP_RECORD_MAX_BYTES}-byte bound")]
    TooLong { len: usize },
    #[error("line does not begin with the bootstrap prefix {BOOTSTRAP_RECORD_PREFIX:?}")]
    MissingPrefix,
    #[error("unknown bootstrap tag {0:?}")]
    UnknownTag(String),
    #[error("the ok record has trailing data: {0:?}")]
    TrailingData(String),
    #[error("the failure reason is not a bounded message: {0}")]
    BadReason(#[from] BoundedMessageError),
}

impl GuestBootstrapRecord {
    /// The record as one line, without a trailing newline.
    pub fn render(&self) -> String {
        match self {
            Self::Ok => format!("{BOOTSTRAP_RECORD_PREFIX} {BOOTSTRAP_TAG_OK}"),
            Self::Failed { message } => format!(
                "{BOOTSTRAP_RECORD_PREFIX} {BOOTSTRAP_TAG_FAILED} {}",
                message.as_str()
            ),
        }
    }

    /// Parse one line, accepting nothing that is not exactly a rendered
    /// record.
    pub fn parse(line: &str) -> Result<Self, BootstrapRecordParseError> {
        use BootstrapRecordParseError::*;
        if line.contains('\n') {
            return Err(ContainsNewline);
        }
        if line.len() > BOOTSTRAP_RECORD_MAX_BYTES {
            return Err(TooLong { len: line.len() });
        }
        let rest = line
            .strip_prefix(BOOTSTRAP_RECORD_PREFIX)
            .and_then(|rest| rest.strip_prefix(' '))
            .ok_or(MissingPrefix)?;
        let (tag, body) = match rest.split_once(' ') {
            Some((tag, body)) => (tag, Some(body)),
            None => (rest, None),
        };
        match (tag, body) {
            (BOOTSTRAP_TAG_OK, None) => Ok(Self::Ok),
            (BOOTSTRAP_TAG_OK, Some(rest)) => Err(TrailingData(rest.to_string())),
            // The reason is the rest of the line, so an empty one is a record
            // with an empty reason rather than a malformed record.
            (BOOTSTRAP_TAG_FAILED, body) => Ok(Self::Failed {
                message: BoundedMessage::parse(body.unwrap_or(""))?,
            }),
            (other, _) => Err(UnknownTag(other.to_string())),
        }
    }
}

/// What one bounded read of the post-release channel reports.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum GuestBootstrapReport {
    /// The guest has printed no bootstrap record yet.
    Pending,
    Finished(GuestBootstrapRecord),
}

/// Find the workspace setup result in the guest log. Ignore unrelated lines
/// and reject invalid or repeated records.
pub fn scan_bootstrap_log(
    text: &str,
) -> Result<GuestBootstrapReport, GuestLogScanError<BootstrapRecordParseError>> {
    Ok(
        match sole_record(text, BOOTSTRAP_RECORD_PREFIX, GuestBootstrapRecord::parse)? {
            None => GuestBootstrapReport::Pending,
            Some(record) => GuestBootstrapReport::Finished(record),
        },
    )
}

// --- the bounded reader -----------------------------------------------------

/// Why the host stopped waiting without a usable record.
#[derive(Clone, Debug, Eq, PartialEq, thiserror::Error)]
pub enum ChannelWaitError<E: std::error::Error> {
    /// The log could not be read whole. A truncated log could be missing what
    /// would have refused, so a partial read is not acted on.
    #[error("the guest's log could not be read: {0}")]
    Unread(ProbeRunFailure),
    /// The log was read, and does not say one thing.
    #[error("the guest's log does not say one thing: {0}")]
    Unreadable(#[from] GuestLogScanError<E>),
    /// Nothing was published before the deadline.
    #[error("the guest published no record within {timeout:?}")]
    Silent { timeout: Duration },
}

/// The command, polling interval and deadline for one kind of record.
#[derive(Clone, Debug, Eq, PartialEq)]
struct ChannelWait {
    probe: BoundedProbe,
    poll_interval: Duration,
    overall_timeout: Duration,
}

impl ChannelWait {
    // Read the complete log each time. A limit on the number of lines could
    // hide an earlier record and prevent detection of duplicates.
    fn reading(
        container_tool: &Path,
        vm_name: &str,
        byte_cap: usize,
        poll_interval: Duration,
        overall_timeout: Duration,
    ) -> Self {
        Self {
            probe: BoundedProbe {
                invocation: ProcessInvocation::new(
                    container_tool.to_path_buf(),
                    ["logs".to_string(), vm_name.to_string()],
                ),
                byte_cap,
                timeout: GUEST_LOG_READ_TIMEOUT,
            },
            poll_interval,
            overall_timeout,
        }
    }

    /// Poll until `scan` finds a record or the deadline expires. The deadline
    /// includes the time spent running commands and sleeping between
    /// attempts.
    async fn await_record<T, E: std::error::Error>(
        &self,
        what: &'static str,
        scan: impl Fn(&str) -> Result<Option<T>, GuestLogScanError<E>>,
    ) -> Result<T, ChannelWaitError<E>> {
        let start = Instant::now();
        loop {
            let remaining = self.overall_timeout.saturating_sub(start.elapsed());
            if remaining.is_zero() {
                return Err(self.silent());
            }
            let budget_is_the_bound = remaining <= self.probe.timeout;
            let probe = BoundedProbe {
                // When the overall deadline cuts a read short, we only know
                // that no record was received in time.
                timeout: remaining.min(self.probe.timeout),
                ..self.probe.clone()
            };
            let text = match run_bounded_probe(&probe, what).await {
                Ok(text) => text,
                Err(ProbeRunFailure::TimedOut) if budget_is_the_bound => {
                    return Err(self.silent());
                }
                Err(failure) => return Err(ChannelWaitError::Unread(failure)),
            };
            if let Some(record) = scan(&text)? {
                return Ok(record);
            }
            tokio::time::sleep(self.next_poll_sleep(start.elapsed())).await;
        }
    }

    /// Wait at most one polling interval, or less if the deadline is closer.
    fn next_poll_sleep(&self, elapsed: Duration) -> Duration {
        self.poll_interval
            .min(self.overall_timeout.saturating_sub(elapsed))
    }

    fn silent<E: std::error::Error>(&self) -> ChannelWaitError<E> {
        ChannelWaitError::Silent {
            timeout: self.overall_timeout,
        }
    }
}

/// Why the host couldn’t confirm that it was safe to release the workload.
#[derive(Clone, Debug, Eq, PartialEq, thiserror::Error)]
pub enum SecurityReadyError {
    /// The log could not be read whole.
    #[error("the guest's log could not be read: {0}")]
    Unread(ProbeRunFailure),
    /// The log was read, and does not say one thing.
    #[error("the guest's log does not say one thing: {0}")]
    Unreadable(#[from] GuestLogScanError<RecordParseError>),
    /// The initializer reported a failed handoff step. The workload never
    /// started, so there is nothing to release.
    #[error("the guest initializer failed at handoff step {step_index}: {message}")]
    HandoffFailed { step_index: usize, message: String },
    /// The initializer announced an ABI this host does not implement.
    #[error("the guest announced isolation ABI {guest}; this host implements {host}")]
    AbiVersion { host: u32, guest: u32 },
    /// The guest published nothing before the deadline.
    #[error("the guest published no record within {timeout:?}")]
    Silent { timeout: Duration },
}

impl From<ChannelWaitError<RecordParseError>> for SecurityReadyError {
    fn from(error: ChannelWaitError<RecordParseError>) -> Self {
        match error {
            ChannelWaitError::Unread(failure) => Self::Unread(failure),
            ChannelWaitError::Unreadable(scan) => Self::Unreadable(scan),
            ChannelWaitError::Silent { timeout } => Self::Silent { timeout },
        }
    }
}

/// One locked guest's pre-release record channel, as the bounds the host will
/// read it under.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GuestLogChannel(ChannelWait);

impl GuestLogChannel {
    /// The channel a daemon reads before the release, under this module's
    /// bounds.
    pub fn new(container_tool: &Path, vm_name: &str) -> Self {
        Self(ChannelWait::reading(
            container_tool,
            vm_name,
            GUEST_LOG_MAX_BYTES,
            GUEST_LOG_POLL_INTERVAL,
            GUEST_SECURITY_READY_TIMEOUT,
        ))
    }

    /// The command the host will run to read this channel, so it can be
    /// inspected without being run.
    pub fn probe(&self) -> &BoundedProbe {
        &self.0.probe
    }

    /// The same channel with waiting bounds a test can sit through, rather
    /// than ones sized for a VM boot.
    #[cfg(test)]
    pub(crate) fn with_wait_bounds_for_test(
        mut self,
        poll_interval: Duration,
        overall_timeout: Duration,
    ) -> Self {
        self.0.poll_interval = poll_interval;
        self.0.overall_timeout = overall_timeout;
        self
    }

    /// The same channel with a shorter per-read deadline, for a test that has
    /// to wait out a tool which is hanging on purpose.
    #[cfg(test)]
    fn with_read_bounds_for_test(mut self, timeout: Duration) -> Self {
        self.0.probe.timeout = timeout;
        self
    }

    /// Wait until the initializer reports a successful handoff using the
    /// expected ABI. Fail if the log can’t be read in full, contains
    /// conflicting records or reports a failed handoff.
    pub async fn await_security_ready(&self) -> Result<GuestFacts, SecurityReadyError> {
        let report = self
            .0
            .await_record("guest record channel read", |text| {
                Ok(match scan_guest_log(text)? {
                    GuestHandoffReport::Silent => None,
                    reported => Some(reported),
                })
            })
            .await?;
        match report {
            GuestHandoffReport::Ready(guest) => {
                let announced = guest.isolation_abi();
                if announced != ISOLATION_ABI_VERSION {
                    return Err(SecurityReadyError::AbiVersion {
                        host: ISOLATION_ABI_VERSION,
                        guest: announced,
                    });
                }
                Ok(guest)
            }
            GuestHandoffReport::Failed {
                step_index,
                message,
            } => Err(SecurityReadyError::HandoffFailed {
                step_index,
                message: message.as_str().to_string(),
            }),
            // `await_record` returns only on a record, and `Silent` is the
            // absence of one.
            GuestHandoffReport::Silent => Err(SecurityReadyError::Silent {
                timeout: self.0.overall_timeout,
            }),
        }
    }
}

/// Read the guest’s workspace setup report after release. This wait can take
/// longer than the initializer check because it includes preparing the Nix
/// environment.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GuestBootstrapChannel(ChannelWait);

impl GuestBootstrapChannel {
    /// The channel a daemon reads after the release, under this module's
    /// post-release bounds.
    pub fn new(container_tool: &Path, vm_name: &str) -> Self {
        Self(ChannelWait::reading(
            container_tool,
            vm_name,
            GUEST_BOOTSTRAP_LOG_MAX_BYTES,
            GUEST_BOOTSTRAP_POLL_INTERVAL,
            GUEST_BOOTSTRAP_TIMEOUT,
        ))
    }

    /// The command the host will run to read this channel.
    pub fn probe(&self) -> &BoundedProbe {
        &self.0.probe
    }

    /// The same channel with waiting bounds a test can sit through.
    #[cfg(test)]
    pub(crate) fn with_wait_bounds_for_test(
        mut self,
        poll_interval: Duration,
        overall_timeout: Duration,
    ) -> Self {
        self.0.poll_interval = poll_interval;
        self.0.overall_timeout = overall_timeout;
        self
    }

    /// Wait for the guest’s account of workspace setup. Both success and
    /// failure reports are returned as `Ok`. An `Err` means the host couldn’t
    /// obtain a usable report.
    ///
    /// The workload can write to this log. Never grant access on the strength
    /// of its report.
    pub async fn await_bootstrap(
        &self,
    ) -> Result<GuestBootstrapRecord, ChannelWaitError<BootstrapRecordParseError>> {
        self.0
            .await_record("guest bootstrap channel read", |text| {
                Ok(match scan_bootstrap_log(text)? {
                    GuestBootstrapReport::Pending => None,
                    GuestBootstrapReport::Finished(record) => Some(record),
                })
            })
            .await
    }
}

#[cfg(test)]
mod tests;
