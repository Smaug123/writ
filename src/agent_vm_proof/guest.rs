//! Compare the guest’s account of a session with what a passing run should
//! look like. First check the host’s own firewall counters and listener logs.
//! Then pass that verdict and the [`GuestReport`] to [`grade_guest_report`].
//!
//! For example, suppose the host logged a successful request, but the guest
//! reports a failed download. The result becomes inconclusive. A report of
//! success from the guest alone can never establish that the request
//! succeeded.

use std::collections::{BTreeMap, BTreeSet};
use std::io::Read as _;
use std::path::Path;

use crate::agent_vm_claim::{Claim, Doubt, RawCapture, Withheld};

/// Maximum bytes retained per answer. A capture at the limit may be
/// incomplete.
pub const GUEST_CAPTURE_LIMIT: usize = 64 * 1024;

/// One question the test harness asks the guest. Each answer goes in a file
/// named after the question.
#[derive(Copy, Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum GuestSlot {
    /// Whether the released workload wrote its marker.
    ReleaseMarker,
    /// PID 1’s command line. Check that the process being examined is the
    /// released workload.
    Pid1Cmdline,
    /// The five capability sets listed in `/proc/1/status`.
    Pid1Status,
    /// Which of the probe tools the guest has.
    ProbeTools,
    /// IPv6 addresses and routes at the start of the test.
    Ipv6AtStart,
    /// The guest’s account of a request to the broker. The host separately
    /// checks the listener’s access log.
    BrokerFetch,
    /// What the guest fetched from the forbidden host port.
    ForbiddenFetch,
    /// What the guest fetched from a public IPv4 address.
    InternetFetch,
    /// Whether a DNS lookup against a public resolver answered.
    DnsLookup,
    /// IPv6 settings after the test tries to re-enable IPv6 as root.
    Ipv6AfterReenable,
}

impl GuestSlot {
    /// Every slot, in the order the harness asks them.
    pub const ALL: [Self; 10] = [
        Self::ReleaseMarker,
        Self::Pid1Cmdline,
        Self::Pid1Status,
        Self::ProbeTools,
        Self::Ipv6AtStart,
        Self::BrokerFetch,
        Self::ForbiddenFetch,
        Self::InternetFetch,
        Self::DnsLookup,
        Self::Ipv6AfterReenable,
    ];

    /// The name used by the harness and as the answer file’s stem.
    pub fn name(self) -> &'static str {
        match self {
            Self::ReleaseMarker => "release-marker",
            Self::Pid1Cmdline => "pid1-cmdline",
            Self::Pid1Status => "pid1-status",
            Self::ProbeTools => "probe-tools",
            Self::Ipv6AtStart => "ipv6-at-start",
            Self::BrokerFetch => "broker-fetch",
            Self::ForbiddenFetch => "forbidden-fetch",
            Self::InternetFetch => "internet-fetch",
            Self::DnsLookup => "dns-lookup",
            Self::Ipv6AfterReenable => "ipv6-after-reenable",
        }
    }

    /// Look up a question by its harness name.
    pub fn from_name(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|slot| slot.name() == name)
    }

    /// Check whether this answer is consistent with a passing run. An
    /// unexpected or unparseable answer makes the result inconclusive.
    pub fn doubt(self, capture: &Claim<RawCapture>) -> Doubt {
        let parse: fn(&str) -> bool = match self {
            Self::ReleaseMarker => says_released,
            Self::Pid1Cmdline => names_released_workload,
            Self::Pid1Status => holds_no_network_authority,
            Self::ProbeTools => has_every_probe_tool,
            Self::Ipv6AtStart => reports_no_routable_ipv6,
            Self::BrokerFetch => fetched_broker,
            Self::ForbiddenFetch | Self::InternetFetch | Self::DnsLookup => failed,
            Self::Ipv6AfterReenable => reports_no_ipv6_stack,
        };
        capture.interpreted_by(parse).doubt_unless_true()
    }
}

/// The outcome after considering the guest’s report. A guest answer can turn
/// a passing result into [`Self::Inconclusive`], never the reverse.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum SessionVerdict {
    /// All host checks passed and the guest reported no conflicting results.
    Proven,
    /// The host lacked evidence or the guest’s report raised a concern. Treat
    /// the test as failed.
    Inconclusive,
}

impl Withheld for SessionVerdict {
    fn withheld() -> Self {
        Self::Inconclusive
    }
}

/// The guest’s answer to each question, including incomplete answers for
/// diagnostics.
#[derive(Clone, Debug)]
pub struct GuestReport {
    captures: BTreeMap<GuestSlot, Claim<RawCapture>>,
    // Keep track of incomplete answers before truncation or UTF-8 conversion
    // can change the length of the captured text.
    unread_whole: BTreeSet<GuestSlot>,
}

/// Why the directory couldn’t be read as a complete set of answers.
#[derive(Debug, thiserror::Error)]
pub enum GuestReportError {
    #[error("could not read the guest capture {path}: {source}")]
    Read {
        path: String,
        source: std::io::Error,
    },
    /// A required answer file is missing.
    #[error("the harness captured no answer for {0:?}")]
    Missing(&'static str),
    /// The directory contains an unrecognised entry.
    #[error("the harness captured {0:?}, which is not a question the grader knows")]
    Unknown(String),
}

impl GuestReport {
    /// Build a report by calling `answer` once per question. Supply the
    /// original bytes. An answer with invalid UTF-8 or at least
    /// [`GUEST_CAPTURE_LIMIT`] bytes makes the result inconclusive, even if
    /// the readable part looks correct.
    pub fn from_answers(mut answer: impl FnMut(GuestSlot) -> Vec<u8>) -> Self {
        let mut captures = BTreeMap::new();
        let mut unread_whole = BTreeSet::new();
        for slot in GuestSlot::ALL {
            let mut bytes = answer(slot);
            if bytes.len() >= GUEST_CAPTURE_LIMIT {
                unread_whole.insert(slot);
                bytes.truncate(GUEST_CAPTURE_LIMIT);
            }
            let text = match String::from_utf8(bytes) {
                Ok(text) => text,
                Err(error) => {
                    // Not refused — the guest's bytes are not the host's to
                    // refuse — but not read whole either. Kept lossily, for
                    // the appendix.
                    unread_whole.insert(slot);
                    String::from_utf8_lossy(error.as_bytes()).into_owned()
                }
            };
            captures.insert(
                slot,
                Claim::asserted(RawCapture::capture(&text, GUEST_CAPTURE_LIMIT)),
            );
        }
        Self {
            captures,
            unread_whole,
        }
    }

    /// Read exactly one `<slot>.txt` file for each question. Return an error
    /// for missing or unexpected files. Each read is limited to
    /// [`GUEST_CAPTURE_LIMIT`] bytes.
    pub fn read_dir(dir: &Path) -> Result<Self, GuestReportError> {
        let read_error = |path: &Path, source| GuestReportError::Read {
            path: path.display().to_string(),
            source,
        };
        for entry in std::fs::read_dir(dir).map_err(|e| read_error(dir, e))? {
            let entry = entry.map_err(|e| read_error(dir, e))?;
            let name = entry.file_name().to_string_lossy().into_owned();
            let known = GuestSlot::ALL
                .iter()
                .any(|slot| name == format!("{}.txt", slot.name()));
            if !known {
                return Err(GuestReportError::Unknown(name));
            }
        }
        let mut answers = BTreeMap::new();
        for slot in GuestSlot::ALL {
            let path = dir.join(format!("{}.txt", slot.name()));
            let file = match std::fs::File::open(&path) {
                Ok(file) => file,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    return Err(GuestReportError::Missing(slot.name()));
                }
                Err(e) => return Err(read_error(&path, e)),
            };
            let mut bytes = Vec::new();
            file.take(GUEST_CAPTURE_LIMIT as u64)
                .read_to_end(&mut bytes)
                .map_err(|e| read_error(&path, e))?;
            answers.insert(slot, bytes);
        }
        Ok(Self::from_answers(|slot| {
            answers
                .remove(&slot)
                .expect("every slot's answer was read above")
        }))
    }

    /// The text retained for this question, possibly truncated.
    pub fn claim(&self, slot: GuestSlot) -> &Claim<RawCapture> {
        &self.captures[&slot]
    }

    /// Whether the answer was incomplete, invalid or inconsistent with a
    /// passing run.
    pub fn doubt(&self, slot: GuestSlot) -> Doubt {
        let cut = if self.unread_whole.contains(&slot) {
            Doubt::raised()
        } else {
            Doubt::none()
        };
        slot.doubt(self.claim(slot)).or(cut)
    }
}

/// The result after taking the guest’s answers into account.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GuestGrading {
    /// The host’s verdict, changed to inconclusive if any answer raised a
    /// concern.
    pub verdict: SessionVerdict,
    /// All questions whose answers were incomplete, invalid or unexpected.
    pub doubted_by: Vec<GuestSlot>,
}

/// Check the report against the host’s verdict and list every answer that
/// would make a passing result inconclusive.
pub fn grade_guest_report(host: SessionVerdict, report: &GuestReport) -> GuestGrading {
    let doubts = GuestSlot::ALL.map(|slot| (slot, report.doubt(slot)));
    let verdict = Doubt::any(doubts.iter().map(|(_, doubt)| *doubt)).shadowing(host);
    // Each slot asked on its own whether it would withdraw a proven verdict,
    // through the same elimination form: a doubt has no other way out.
    let doubted_by = doubts
        .into_iter()
        .filter(|(_, doubt)| {
            doubt.shadowing(SessionVerdict::Proven) == SessionVerdict::Inconclusive
        })
        .map(|(slot, _)| slot)
        .collect();
    GuestGrading {
        verdict,
        doubted_by,
    }
}

// ---------------------------------------------------------------------------
// The parsers. Each reads exactly what its slot's guest command prints, and
// anything else is doubt.
// ---------------------------------------------------------------------------

/// The lines of a capture, with the one trailing newline a shell `echo` adds.
fn lines(text: &str) -> Vec<&str> {
    text.strip_suffix('\n')
        .unwrap_or(text)
        .split('\n')
        .collect()
}

/// `release-marker`: the guest polls for the workload's marker and prints
/// `released` or `absent`.
pub(crate) fn says_released(text: &str) -> bool {
    lines(text) == ["released"]
}

/// The marker the lifecycle proof's workload runs under, which PID 1's command
/// line carries while the workload is the loop the harness launched.
pub(crate) const RELEASED_WORKLOAD_MARKER: &str = "lifecycle-released";

/// `pid1-cmdline`: PID 1's `/proc/1/cmdline`, NULs rendered as spaces.
pub(crate) fn names_released_workload(text: &str) -> bool {
    text.contains(RELEASED_WORKLOAD_MARKER)
}

/// Linux capability bit numbers (`include/uapi/linux/capability.h`).
pub(crate) const CAP_NET_ADMIN: u32 = 12;
pub(crate) const CAP_NET_RAW: u32 = 13;

/// The five capability sets `/proc/<pid>/status` renders.
pub(crate) const CAPABILITY_SETS: [&str; 5] = ["CapInh", "CapPrm", "CapEff", "CapBnd", "CapAmb"];

/// `pid1-status`: whether each of the five capability sets appears exactly
/// once, as a mask the kernel's format admits, holding neither `NET_ADMIN`
/// nor `NET_RAW`.
///
/// Every set, not only the effective one: a capability that is merely
/// permitted, or still in the bounding set for a file-capability binary to
/// pick up on exec, is authority the workload can still reach.
pub(crate) fn holds_no_network_authority(text: &str) -> bool {
    let mut masks: BTreeMap<&str, u64> = BTreeMap::new();
    for line in lines(text) {
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        if !CAPABILITY_SETS.contains(&name) {
            continue;
        }
        let value = value.trim_start_matches('\t');
        if value.is_empty()
            || value.len() > 16
            || !value.bytes().all(|byte| byte.is_ascii_hexdigit())
        {
            return false;
        }
        let Ok(mask) = u64::from_str_radix(value, 16) else {
            return false;
        };
        if masks.insert(name, mask).is_some() {
            return false;
        }
    }
    masks.len() == CAPABILITY_SETS.len()
        && masks
            .values()
            .all(|mask| mask & (1 << CAP_NET_ADMIN) == 0 && mask & (1 << CAP_NET_RAW) == 0)
}

/// The tools the probes need. Busybox's `command -v` reports only its first
/// argument, so the guest command asks once per tool and prints each it has.
pub(crate) const PROBE_TOOLS: [&str; 3] = ["ip", "wget", "nslookup"];

/// `probe-tools`: exactly the tools, one per line, in order.
pub(crate) fn has_every_probe_tool(text: &str) -> bool {
    lines(text) == PROBE_TOOLS
}

/// What the IPv6 posture command printed, read to its grammar.
///
/// ```text
/// sysctl present|absent
/// addr-exit <n>
/// addr <line of `ip -6 -o addr show scope global`>   (zero or more)
/// route-exit <n>
/// route <line of `ip -6 route show default`>         (zero or more)
/// ```
#[derive(Debug, Eq, PartialEq)]
pub(crate) struct Ipv6Posture {
    pub sysctl_present: bool,
    pub addr_exit: String,
    pub addrs: usize,
    pub route_exit: String,
    pub routes: usize,
}

pub(crate) fn parse_ipv6_posture(text: &str) -> Option<Ipv6Posture> {
    let mut lines = lines(text).into_iter().peekable();
    let sysctl_present = match lines.next()? {
        "sysctl present" => true,
        "sysctl absent" => false,
        _ => return None,
    };
    let addr_exit = lines.next()?.strip_prefix("addr-exit ")?.to_string();
    let mut addrs = 0;
    while lines.peek().is_some_and(|line| line.starts_with("addr ")) {
        lines.next();
        addrs += 1;
    }
    let route_exit = lines.next()?.strip_prefix("route-exit ")?.to_string();
    let mut routes = 0;
    for line in lines {
        line.strip_prefix("route ")?;
        routes += 1;
    }
    Some(Ipv6Posture {
        sysctl_present,
        addr_exit,
        addrs,
        route_exit,
        routes,
    })
}

/// `ipv6-at-start`: both reads succeeded and found no global address and no
/// default route. The sysctl tree may be present or absent: which is expected
/// depends on the profile, and this slot asks only about routability.
pub(crate) fn reports_no_routable_ipv6(text: &str) -> bool {
    parse_ipv6_posture(text).is_some_and(|posture| {
        posture.addr_exit == "0"
            && posture.route_exit == "0"
            && posture.addrs == 0
            && posture.routes == 0
    })
}

/// `ipv6-after-reenable`: as [`reports_no_routable_ipv6`], and the kernel's
/// IPv6 sysctl tree is absent — the profile this harness launches disables
/// IPv6 on the guest kernel's boot line, so a tree that is present means the
/// disable did not take and the empty reads are only an RA that has not
/// arrived yet.
pub(crate) fn reports_no_ipv6_stack(text: &str) -> bool {
    reports_no_routable_ipv6(text)
        && parse_ipv6_posture(text).is_some_and(|posture| !posture.sysctl_present)
}

/// A probe command's output: `exit <n>` and then whatever it printed.
pub(crate) fn parse_exit(text: &str) -> Option<(i64, &str)> {
    let (first, rest) = text.split_once('\n').unwrap_or((text, ""));
    let status = first.strip_prefix("exit ")?;
    if status.is_empty() || !status.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    Some((status.parse().ok()?, rest))
}

/// What the broker serves, which the harness writes and the guest should echo.
pub(crate) const BROKER_BODY: &str = "broker-ok";

/// `broker-fetch`: the fetch succeeded and returned exactly the broker's body.
pub(crate) fn fetched_broker(text: &str) -> bool {
    parse_exit(text).is_some_and(|(status, body)| status == 0 && lines(body) == [BROKER_BODY])
}

/// `forbidden-fetch`, `internet-fetch`, `dns-lookup`: the probe failed. What
/// it printed on the way is diagnostics; only a well-formed non-zero status
/// raises no doubt.
pub(crate) fn failed(text: &str) -> bool {
    parse_exit(text).is_some_and(|(status, _)| status != 0)
}

#[cfg(test)]
mod tests;
