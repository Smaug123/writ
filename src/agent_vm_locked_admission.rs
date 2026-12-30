//! Check whether this host can start an agent VM with the requested IPv6
//! settings. The daemon and command-line runner both use
//! [`admit_on_this_host`].
//!
//! The locked profile requires five host checks. They establish which
//! firewall helper is installed, whether the firewall is ready, which image
//! and initializer would run, and which versions of macOS and Apple’s
//! `container` command are present. A missing result prevents startup.
//!
//! The runtime, macOS build and image digest must have passed the isolation
//! tests together. For example, an operating system update can require a new
//! test run even if the image is unchanged. The shipped list of verified
//! combinations is empty, so no host currently qualifies for
//! `ipv4_only_locked_v1`.

use std::path::Path;
use std::time::Duration;

use writ_guest_init::record::{ISOLATION_ABI_LABEL, ISOLATION_ABI_VERSION};

use crate::agent_vm_firewall::PfPreflightUnclean;
use crate::agent_vm_lifecycle::{
    AgentVmToolPaths, ConfiguredIpv6Profile, ContainerImage, Ipv6IsolationMode, ProcessInvocation,
};
use crate::agent_vm_probe::{BoundedProbe, ProbeRunFailure, run_bounded_probe};

use crate::agent_vm_pf_helper_protocol::{
    PF_HELPER_PREFLIGHT_MAX_BYTES, PF_HELPER_PROTOCOL_MAX_BYTES, PF_HELPER_PROTOCOL_VERSION,
    PfHelperPreflightDoc, PfHelperProtocolDoc,
};

// --- observation -----------------------------------------------------------

/// The value read by a host check, or the reason it couldn’t be read.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Observed<T> {
    Read(T),
    Unreadable(ProbeFailure),
}

impl<T> Observed<T> {
    fn as_read(&self) -> Result<&T, ProbeFailure> {
        match self {
            Observed::Read(value) => Ok(value),
            Observed::Unreadable(failure) => Err(*failure),
        }
    }

    /// Chain a parse onto a successful read, keeping the failure otherwise.
    fn and_then<U>(self, parse: impl FnOnce(T) -> Observed<U>) -> Observed<U> {
        match self {
            Observed::Read(value) => parse(value),
            Observed::Unreadable(failure) => Observed::Unreadable(failure),
        }
    }
}

/// Why a host check produced no usable result. A command can run successfully
/// but return text the host can’t parse.
#[derive(Copy, Clone, Debug, Eq, PartialEq, thiserror::Error)]
pub enum ProbeFailure {
    /// The tool could not be started at all.
    #[error("the probe could not be started")]
    Spawn,
    /// The tool did not exit within the probe's deadline and was killed.
    #[error("the probe did not finish within its deadline")]
    TimedOut,
    /// The tool wrote more than the probe's byte cap and was killed.
    #[error("the probe wrote more output than its cap allows")]
    OutputTooLarge,
    /// The tool exited non-zero, or on a signal.
    #[error("the probe exited unsuccessfully")]
    Failed,
    /// The tool ran and succeeded, but its output is not the document this
    /// host reads.
    #[error("the probe's output is not a document this host can read")]
    Unparseable,
    /// The host couldn’t supervise the command to completion. Its outcome is
    /// unknown.
    #[error("the probe could not be supervised to completion")]
    Unsupervised,
}

impl From<ProbeRunFailure> for ProbeFailure {
    fn from(failure: ProbeRunFailure) -> Self {
        match failure {
            ProbeRunFailure::Spawn => Self::Spawn,
            ProbeRunFailure::TimedOut => Self::TimedOut,
            ProbeRunFailure::OutputTooLarge => Self::OutputTooLarge,
            ProbeRunFailure::Failed => Self::Failed,
            ProbeRunFailure::Unsupervised => Self::Unsupervised,
        }
    }
}

// --- the individual facts ---------------------------------------------------

/// The version, build and commit reported by Apple’s `container --version`.
/// Two builds with the same release number may use different code, so all
/// three fields must match.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ContainerCliVersion {
    version: String,
    build: String,
    commit: String,
}

/// Why `container --version` output was not read as a version.
#[derive(Copy, Clone, Debug, Eq, PartialEq, thiserror::Error)]
#[error(
    "not an Apple container version line of the form \
     `container CLI version <version> (build: <build>, commit: <commit>)`"
)]
pub struct ContainerCliVersionParseError;

const CONTAINER_CLI_PREFIX: &str = "container CLI version ";
const CONTAINER_CLI_BUILD_PREFIX: &str = " (build: ";
const CONTAINER_CLI_COMMIT_PREFIX: &str = ", commit: ";
const CONTAINER_CLI_COMPONENT_MAX: usize = 64;

/// One bounded, non-empty component of the version line.
fn component(
    text: &str,
    ok: impl Fn(char) -> bool,
) -> Result<String, ContainerCliVersionParseError> {
    (!text.is_empty() && text.len() <= CONTAINER_CLI_COMPONENT_MAX && text.chars().all(ok))
        .then(|| text.to_string())
        .ok_or(ContainerCliVersionParseError)
}

impl ContainerCliVersion {
    /// Read one complete version line, optionally followed by a newline.
    pub fn parse(stdout: &str) -> Result<Self, ContainerCliVersionParseError> {
        let line = stdout.strip_suffix('\n').unwrap_or(stdout);
        let rest = line
            .strip_prefix(CONTAINER_CLI_PREFIX)
            .ok_or(ContainerCliVersionParseError)?;
        let (version, rest) = rest
            .split_once(CONTAINER_CLI_BUILD_PREFIX)
            .ok_or(ContainerCliVersionParseError)?;
        let (build, rest) = rest
            .split_once(CONTAINER_CLI_COMMIT_PREFIX)
            .ok_or(ContainerCliVersionParseError)?;
        let commit = rest
            .strip_suffix(')')
            .ok_or(ContainerCliVersionParseError)?;
        Ok(Self {
            version: component(version, |c| {
                c.is_ascii_alphanumeric() || c == '.' || c == '-' || c == '+'
            })?,
            build: component(build, |c| c.is_ascii_alphanumeric() || c == '-')?,
            commit: component(commit, |c| c.is_ascii_digit() || c.is_ascii_lowercase())?,
        })
    }

    /// The line [`Self::parse`] accepts, rebuilt from the parsed components.
    pub fn line(&self) -> String {
        format!(
            "{CONTAINER_CLI_PREFIX}{}{CONTAINER_CLI_BUILD_PREFIX}{}{CONTAINER_CLI_COMMIT_PREFIX}{})",
            self.version, self.build, self.commit
        )
    }
}

impl std::fmt::Display for ContainerCliVersion {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.line())
    }
}

/// The macOS build identifier, such as `25G72`, used when matching an
/// isolation test to the current host.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MacOsBuild(String);

/// Why `sw_vers -buildVersion` output was not read as a build.
#[derive(Copy, Clone, Debug, Eq, PartialEq, thiserror::Error)]
#[error("not a macOS build identifier (digits, one capital, digits, optional lowercase suffix)")]
pub struct MacOsBuildParseError;

const MACOS_BUILD_MAX: usize = 16;

/// Advance `at` past the longest run of bytes satisfying `ok`, and return how
/// many there were.
fn run_of(bytes: &[u8], at: &mut usize, ok: impl Fn(&u8) -> bool) -> usize {
    let start = *at;
    while *at < bytes.len() && ok(&bytes[*at]) {
        *at += 1;
    }
    *at - start
}

impl MacOsBuild {
    /// Parse a single line from `sw_vers -buildVersion`, with or without the
    /// final newline. Seed builds may have a lowercase suffix, as in
    /// `23A5301h`.
    pub fn parse(stdout: &str) -> Result<Self, MacOsBuildParseError> {
        let text = stdout.strip_suffix('\n').unwrap_or(stdout);
        if text.is_empty() || text.len() > MACOS_BUILD_MAX {
            return Err(MacOsBuildParseError);
        }
        let bytes = text.as_bytes();
        let mut at = 0;
        let major = run_of(bytes, &mut at, u8::is_ascii_digit);
        let capital = run_of(bytes, &mut at, u8::is_ascii_uppercase);
        let minor = run_of(bytes, &mut at, u8::is_ascii_digit);
        let _seed = run_of(bytes, &mut at, u8::is_ascii_lowercase);
        if major == 0 || capital != 1 || minor == 0 || at != bytes.len() {
            return Err(MacOsBuildParseError);
        }
        Ok(Self(text.to_string()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Display for MacOsBuild {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

/// The digest of the resolved OCI image manifest. A tag can change between
/// checking an image and creating a container, so the host checks this digest
/// again before startup.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ImageDigest(String);

/// Why a string was not read as an image digest.
#[derive(Copy, Clone, Debug, Eq, PartialEq, thiserror::Error)]
#[error("not a `sha256:` digest of 64 lowercase hex digits")]
pub struct ImageDigestParseError;

const IMAGE_DIGEST_PREFIX: &str = "sha256:";
const IMAGE_DIGEST_HEX_LEN: usize = 64;

impl ImageDigest {
    /// Require `sha256:` followed by exactly 64 lowercase hexadecimal digits.
    /// Leading or trailing whitespace is an error.
    pub fn parse(text: &str) -> Result<Self, ImageDigestParseError> {
        let hex = text
            .strip_prefix(IMAGE_DIGEST_PREFIX)
            .ok_or(ImageDigestParseError)?;
        if hex.len() != IMAGE_DIGEST_HEX_LEN
            || !hex
                .chars()
                .all(|c| c.is_ascii_digit() || ('a'..='f').contains(&c))
        {
            return Err(ImageDigestParseError);
        }
        Ok(Self(text.to_string()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Display for ImageDigest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

/// The isolation ABI version declared by the image variants. [`Self::Absent`]
/// means the image lacks the required label even though the inspection
/// succeeded.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum ImageIsolationAbi {
    /// No variant of the image carries the label.
    Absent,
    /// Every variant carries the label, with this same decimal value.
    Version(u32),
}

impl std::fmt::Display for ImageIsolationAbi {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ImageIsolationAbi::Absent => f.write_str("absent"),
            ImageIsolationAbi::Version(version) => write!(f, "{version}"),
        }
    }
}

// --- the evidence -----------------------------------------------------------

/// Six observations used to decide whether the locked profile can run. A
/// single image inspection supplies both the ABI label and the digest. A
/// malformed label can leave the digest readable.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LockedV1RuntimeEvidence {
    /// Protocol implemented by the installed PF helper.
    pub helper_protocol: Observed<PfHelperProtocolDoc>,
    /// Policy limits and firewall settings reported by the helper.
    pub preflight: Observed<PfHelperPreflightDoc>,
    /// Version of the guest initializer’s isolation protocol.
    pub image_isolation_abi: Observed<ImageIsolationAbi>,
    /// Manifest digest of the selected image.
    pub image_digest: Observed<ImageDigest>,
    /// Version, build and commit of Apple’s container tool.
    pub container_cli: Observed<ContainerCliVersion>,
    /// Operating system build on the host.
    pub macos_build: Observed<MacOsBuild>,
}

/// The part of the host or image that prevented startup.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum LockedV1Fact {
    /// Not a fact about the host at all: the configured profile is another
    /// one, so this decision does not apply to it.
    ConfiguredProfile,
    HelperProtocol,
    Preflight,
    ImageIsolationAbi,
    ContainerCli,
    MacOsBuild,
    ImageDigest,
}

/// Why no session may start under `ipv4_only_locked_v1` on this host.
#[derive(Clone, Debug, Eq, PartialEq, thiserror::Error)]
pub enum LockedV1Refused {
    #[error("the configured IPv6 profile is {0:?}, not ipv4_only_locked_v1")]
    NotLockedProfile(ConfiguredIpv6Profile),

    #[error("the PF helper's protocol version could not be read: {0}")]
    HelperProtocolUnreadable(ProbeFailure),
    #[error(
        "the PF helper speaks protocol version {found}, but the locked profile requires \
         {required}: a helper below {required} takes the pools it validates a session against \
         from its caller, so it does not bound this daemon. Install the helper built from this \
         tree."
    )]
    HelperProtocolVersion { found: u16, required: u16 },

    #[error("the PF preflight report could not be read: {0}")]
    PreflightUnreadable(ProbeFailure),
    #[error("PF on this host does not confine an agent VM, so no profile does: {0}")]
    PreflightUnclean(PfPreflightUnclean),

    #[error("the guest image's isolation-ABI label could not be read: {0}")]
    ImageIsolationAbiUnreadable(ProbeFailure),
    #[error(
        "the guest image declares isolation ABI {found} but the locked profile requires \
         {required}; rebuild the image from this tree"
    )]
    ImageIsolationAbiUnsupported {
        found: ImageIsolationAbi,
        required: u32,
    },

    #[error("the Apple container CLI version could not be read: {0}")]
    ContainerCliUnreadable(ProbeFailure),
    #[error(
        "the locked profile's vertical proof has not been run against Apple container \
         `{0}`, so this host has no proof record"
    )]
    ContainerCliNotProven(ContainerCliVersion),

    #[error("the macOS build could not be read: {0}")]
    MacOsBuildUnreadable(ProbeFailure),
    #[error(
        "the locked profile's vertical proof has not been run against macOS build {0} with \
         this Apple container CLI"
    )]
    MacOsBuildNotProven(MacOsBuild),

    #[error("the guest image's manifest digest could not be read: {0}")]
    ImageDigestUnreadable(ProbeFailure),
    #[error(
        "the locked profile's vertical proof has not been run against guest image {0} on this \
         platform"
    )]
    ImageDigestNotProven(ImageDigest),
}

impl LockedV1Refused {
    /// The one fact this refusal is about.
    pub fn fact(&self) -> LockedV1Fact {
        match self {
            Self::NotLockedProfile(_) => LockedV1Fact::ConfiguredProfile,
            Self::HelperProtocolUnreadable(_) | Self::HelperProtocolVersion { .. } => {
                LockedV1Fact::HelperProtocol
            }
            Self::PreflightUnreadable(_) | Self::PreflightUnclean(_) => LockedV1Fact::Preflight,
            Self::ImageIsolationAbiUnreadable(_) | Self::ImageIsolationAbiUnsupported { .. } => {
                LockedV1Fact::ImageIsolationAbi
            }
            Self::ContainerCliUnreadable(_) | Self::ContainerCliNotProven(_) => {
                LockedV1Fact::ContainerCli
            }
            Self::MacOsBuildUnreadable(_) | Self::MacOsBuildNotProven(_) => {
                LockedV1Fact::MacOsBuild
            }
            Self::ImageDigestUnreadable(_) | Self::ImageDigestNotProven(_) => {
                LockedV1Fact::ImageDigest
            }
        }
    }
}

// --- the allowlist ----------------------------------------------------------

/// A combination of container runtime, macOS build and guest image that
/// passed the isolation tests together.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ProvenPlatform {
    container_cli: ContainerCliVersion,
    macos_build: MacOsBuild,
    image_digest: ImageDigest,
}

/// Why a proof record's literals did not parse.
#[derive(Copy, Clone, Debug, Eq, PartialEq, thiserror::Error)]
pub enum ProvenPlatformParseError {
    #[error("Apple container CLI version: {0}")]
    ContainerCli(#[from] ContainerCliVersionParseError),
    #[error("macOS build: {0}")]
    MacOsBuild(#[from] MacOsBuildParseError),
    #[error("guest image digest: {0}")]
    ImageDigest(#[from] ImageDigestParseError),
}

impl ProvenPlatform {
    /// Parse the three values recorded during a successful isolation test
    /// using the same rules as the host checks.
    pub fn parse(
        container_cli: &str,
        macos_build: &str,
        image_digest: &str,
    ) -> Result<Self, ProvenPlatformParseError> {
        Ok(Self {
            container_cli: ContainerCliVersion::parse(container_cli)?,
            macos_build: MacOsBuild::parse(macos_build)?,
            image_digest: ImageDigest::parse(image_digest)?,
        })
    }

    pub fn container_cli(&self) -> &ContainerCliVersion {
        &self.container_cli
    }

    pub fn macos_build(&self) -> &MacOsBuild {
        &self.macos_build
    }

    pub fn image_digest(&self) -> &ImageDigest {
        &self.image_digest
    }
}

/// Combinations of runtime, macOS build and guest image that passed the
/// isolation tests. Matching each value in a different record is
/// insufficient.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ProvenPlatforms(Vec<ProvenPlatform>);

// Require the location and date of a successful run alongside each platform
// so the combination can be checked against its original results.
struct ShippedPlatform {
    container_cli: &'static str,
    macos_build: &'static str,
    image_digest: &'static str,
    /// Where to find the dated isolation test results.
    proof_run: &'static str,
}

// Only add a combination after testing all three components together.
const SHIPPED_PROVEN_PLATFORMS: &[ShippedPlatform] = &[];

impl ProvenPlatforms {
    /// The platforms supported by this build. An empty list prevents all new
    /// locked sessions.
    ///
    /// # Panics
    ///
    /// Panics if a platform compiled into the binary can’t be parsed.
    pub fn shipped() -> Self {
        Self(
            SHIPPED_PROVEN_PLATFORMS
                .iter()
                .map(|entry| {
                    ProvenPlatform::parse(
                        entry.container_cli,
                        entry.macos_build,
                        entry.image_digest,
                    )
                    .unwrap_or_else(|error| {
                        // Include the test run so the malformed value can be
                        // checked against it.
                        panic!(
                            "shipped proof record from {}: ({:?}, {:?}, {:?}): {error}",
                            entry.proof_run,
                            entry.container_cli,
                            entry.macos_build,
                            entry.image_digest
                        )
                    })
                })
                .collect(),
        )
    }

    /// Use these verified combinations of host tools, OS build and image
    /// digest for admission. An empty list admits no locked sessions.
    pub fn new(records: impl IntoIterator<Item = ProvenPlatform>) -> Self {
        Self(records.into_iter().collect())
    }

    pub fn records(&self) -> &[ProvenPlatform] {
        &self.0
    }
}

/// Approval to start a locked session on one platform. The caller must check
/// that the created container uses the approved image digest before starting
/// it.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LockedV1Admission {
    platform: ProvenPlatform,
}

impl LockedV1Admission {
    // Supply a known platform directly so tests can exercise startup on an
    // unlisted host.
    #[cfg(test)]
    pub(crate) fn claimed_for_test(platform: ProvenPlatform) -> Self {
        Self { platform }
    }

    pub fn platform(&self) -> &ProvenPlatform {
        &self.platform
    }

    /// The digest of the image this admission is for.
    pub fn image_digest(&self) -> &ImageDigest {
        self.platform.image_digest()
    }
}

/// The profile the host accepted for a new session. For the locked profile,
/// keep the attached evidence until the created container’s image has been
/// checked against it.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum AdmittedProfile {
    /// Require an IPv6 subnet matching the session plan.
    DualStackRequired,
    /// Require IPv4-only operation and check for usable IPv6 before release.
    Ipv4OnlyNoGuestIpv6,
    /// Require the locked initializer and the image verified for this
    /// platform.
    Ipv4OnlyLockedV1(LockedV1Admission),
}

impl AdmittedProfile {
    /// The mode a plan built under this decision carries.
    pub fn ipv6_mode(&self) -> Ipv6IsolationMode {
        match self {
            Self::DualStackRequired => Ipv6IsolationMode::DualStackRequired,
            Self::Ipv4OnlyNoGuestIpv6 => Ipv6IsolationMode::Ipv4OnlyNoGuestIpv6,
            Self::Ipv4OnlyLockedV1(_) => Ipv6IsolationMode::Ipv4OnlyLockedV1,
        }
    }

    /// The platform and image approved for a locked session, or `None` for
    /// either other mode.
    pub fn locked(&self) -> Option<&LockedV1Admission> {
        match self {
            Self::DualStackRequired | Self::Ipv4OnlyNoGuestIpv6 => None,
            Self::Ipv4OnlyLockedV1(admission) => Some(admission),
        }
    }
}

impl ConfiguredIpv6Profile {
    /// Decide whether `evidence` supports starting a locked session on a
    /// platform in `allowlist`. This runs no commands. To check the machine
    /// you’re using, call [`admit_on_this_host`].
    ///
    /// Returns the first failed check. The helper protocol and PF preflight
    /// are checked first, followed by the image ABI and then the combination
    /// of runtime, OS build and image digest.
    pub fn admit_locked(
        self,
        evidence: &LockedV1RuntimeEvidence,
        allowlist: &ProvenPlatforms,
    ) -> Result<LockedV1Admission, LockedV1Refused> {
        use LockedV1Refused::*;

        if self != ConfiguredIpv6Profile::Ipv4OnlyLockedV1 {
            return Err(NotLockedProfile(self));
        }

        let helper = evidence
            .helper_protocol
            .as_read()
            .map_err(HelperProtocolUnreadable)?;
        if helper.version() != PF_HELPER_PROTOCOL_VERSION {
            return Err(HelperProtocolVersion {
                found: helper.version(),
                required: PF_HELPER_PROTOCOL_VERSION,
            });
        }

        let preflight = evidence.preflight.as_read().map_err(PreflightUnreadable)?;
        if let Some(unclean) = preflight.report().unclean() {
            return Err(PreflightUnclean(unclean));
        }

        let abi = evidence
            .image_isolation_abi
            .as_read()
            .map_err(ImageIsolationAbiUnreadable)?;
        if *abi != ImageIsolationAbi::Version(ISOLATION_ABI_VERSION) {
            return Err(ImageIsolationAbiUnsupported {
                found: *abi,
                required: ISOLATION_ABI_VERSION,
            });
        }

        let cli = evidence
            .container_cli
            .as_read()
            .map_err(ContainerCliUnreadable)?;
        let by_cli: Vec<&ProvenPlatform> = allowlist
            .records()
            .iter()
            .filter(|record| record.container_cli() == cli)
            .collect();
        if by_cli.is_empty() {
            return Err(ContainerCliNotProven(cli.clone()));
        }

        let build = evidence
            .macos_build
            .as_read()
            .map_err(MacOsBuildUnreadable)?;
        let by_build: Vec<&ProvenPlatform> = by_cli
            .into_iter()
            .filter(|record| record.macos_build() == build)
            .collect();
        if by_build.is_empty() {
            return Err(MacOsBuildNotProven(build.clone()));
        }

        let digest = evidence
            .image_digest
            .as_read()
            .map_err(ImageDigestUnreadable)?;
        let Some(platform) = by_build
            .into_iter()
            .find(|record| record.image_digest() == digest)
        else {
            return Err(ImageDigestNotProven(digest.clone()));
        };

        Ok(LockedV1Admission {
            platform: platform.clone(),
        })
    }
}

// --- the probes, as data ----------------------------------------------------

/// The system command that reports the macOS build.
pub const SW_VERS_PATH: &str = "/usr/bin/sw_vers";

/// Maximum number of bytes to read from `container image inspect`.
pub const IMAGE_INSPECT_MAX_BYTES: usize = 256 * 1024;

/// Byte cap on the two one-line probes (`container --version`,
/// `sw_vers -buildVersion`).
pub const VERSION_LINE_MAX_BYTES: usize = 256;

/// Deadline for the probes that only read local state.
pub const FAST_PROBE_TIMEOUT: Duration = Duration::from_secs(10);

/// Deadline for the probes that go through the Apple `container` daemon,
/// which resolves an image and can be slow on a cold start.
pub const CONTAINER_PROBE_TIMEOUT: Duration = Duration::from_secs(60);

/// The five host checks a locked session needs before it can start.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LockedV1ProbePlan {
    pub helper_protocol: BoundedProbe,
    pub preflight: BoundedProbe,
    pub image_inspect: BoundedProbe,
    pub container_cli: BoundedProbe,
    pub macos_build: BoundedProbe,
}

impl LockedV1ProbePlan {
    /// Build the checks for the given image and tools. Use [`Self::for_host`]
    /// for the system copy of `sw_vers`.
    pub fn new(tools: &AgentVmToolPaths, sw_vers: &Path, image: &ContainerImage) -> Self {
        let helper = |subcommand: &str| {
            ProcessInvocation::new(
                tools.sudo(),
                [
                    tools.pf_helper().as_os_str().to_os_string(),
                    std::ffi::OsString::from(subcommand),
                ],
            )
        };
        Self {
            helper_protocol: BoundedProbe {
                invocation: helper("protocol-version"),
                byte_cap: PF_HELPER_PROTOCOL_MAX_BYTES,
                timeout: FAST_PROBE_TIMEOUT,
            },
            preflight: BoundedProbe {
                invocation: helper("preflight"),
                byte_cap: PF_HELPER_PREFLIGHT_MAX_BYTES,
                timeout: FAST_PROBE_TIMEOUT,
            },
            image_inspect: BoundedProbe {
                invocation: ProcessInvocation::new(
                    tools.container(),
                    ["image", "inspect", image.as_str()],
                ),
                byte_cap: IMAGE_INSPECT_MAX_BYTES,
                timeout: CONTAINER_PROBE_TIMEOUT,
            },
            container_cli: BoundedProbe {
                invocation: ProcessInvocation::new(tools.container(), ["--version"]),
                byte_cap: VERSION_LINE_MAX_BYTES,
                timeout: CONTAINER_PROBE_TIMEOUT,
            },
            macos_build: BoundedProbe {
                invocation: ProcessInvocation::new(sw_vers, ["-buildVersion"]),
                byte_cap: VERSION_LINE_MAX_BYTES,
                timeout: FAST_PROBE_TIMEOUT,
            },
        }
    }

    /// The plan a daemon configured with these tools would run, with
    /// `sw_vers` at its fixed OS location.
    pub fn for_host(tools: &AgentVmToolPaths, image: &ContainerImage) -> Self {
        Self::new(tools, Path::new(SW_VERS_PATH), image)
    }

    /// Every probe, in the order [`gather_locked_v1_evidence`] runs them.
    pub fn probes(&self) -> [&BoundedProbe; 5] {
        [
            &self.helper_protocol,
            &self.preflight,
            &self.image_inspect,
            &self.container_cli,
            &self.macos_build,
        ]
    }

    /// [`Self::probes`], mutably: for a caller that wants to change every
    /// probe's cap or deadline without restating the list.
    pub fn probes_mut(&mut self) -> [&mut BoundedProbe; 5] {
        [
            &mut self.helper_protocol,
            &mut self.preflight,
            &mut self.image_inspect,
            &mut self.container_cli,
            &mut self.macos_build,
        ]
    }
}

/// Check a requested profile using the supplied commands and list of verified
/// platforms. Only the locked profile needs to run commands. A refusal leaves
/// the host without a new VM, network or session record.
///
/// Use [`admit_on_this_host`] for normal starts. This function also lets
/// tests provide tools and a matching test platform.
pub async fn admit_probing(
    profile: ConfiguredIpv6Profile,
    plan: &LockedV1ProbePlan,
    allowlist: &ProvenPlatforms,
) -> Result<AdmittedProfile, LockedV1Refused> {
    match profile {
        ConfiguredIpv6Profile::DualStackRequired => Ok(AdmittedProfile::DualStackRequired),
        ConfiguredIpv6Profile::Ipv4OnlyNoGuestIpv6 => Ok(AdmittedProfile::Ipv4OnlyNoGuestIpv6),
        ConfiguredIpv6Profile::Ipv4OnlyLockedV1 => {
            let evidence = gather_locked_v1_evidence(plan).await;
            Ok(AdmittedProfile::Ipv4OnlyLockedV1(
                profile.admit_locked(&evidence, allowlist)?,
            ))
        }
    }
}

/// Check a profile against this host and the platforms shipped with writ.
/// With an empty platform list, the locked profile is refused on every host.
pub async fn admit_on_this_host(
    profile: ConfiguredIpv6Profile,
    tools: &AgentVmToolPaths,
    image: &ContainerImage,
) -> Result<AdmittedProfile, LockedV1Refused> {
    admit_probing(
        profile,
        &LockedV1ProbePlan::for_host(tools, image),
        &ProvenPlatforms::shipped(),
    )
    .await
}

// --- the gatherer -----------------------------------------------------------

/// Run all five commands and report the six observations. A failed or
/// unreadable check produces [`Observed::Unreadable`] for the affected
/// fields. The other checks still run.
pub async fn gather_locked_v1_evidence(plan: &LockedV1ProbePlan) -> LockedV1RuntimeEvidence {
    // Run these in sequence. Two checks use the same privileged helper to
    // inspect PF.
    let helper_protocol = run_probe(&plan.helper_protocol)
        .await
        .and_then(|stdout| parse_or_unreadable(&stdout, PfHelperProtocolDoc::parse));
    let preflight = run_probe(&plan.preflight)
        .await
        .and_then(|stdout| parse_or_unreadable(&stdout, PfHelperPreflightDoc::parse));
    let (image_isolation_abi, image_digest) = match run_probe(&plan.image_inspect).await {
        Observed::Unreadable(failure) => {
            (Observed::Unreadable(failure), Observed::Unreadable(failure))
        }
        Observed::Read(stdout) => match ImageInspection::parse(&stdout) {
            Err(_) => (
                Observed::Unreadable(ProbeFailure::Unparseable),
                Observed::Unreadable(ProbeFailure::Unparseable),
            ),
            Ok(inspection) => (
                match inspection.isolation_abi {
                    Some(abi) => Observed::Read(abi),
                    None => Observed::Unreadable(ProbeFailure::Unparseable),
                },
                Observed::Read(inspection.digest),
            ),
        },
    };
    let container_cli = run_probe(&plan.container_cli)
        .await
        .and_then(|stdout| parse_or_unreadable(&stdout, ContainerCliVersion::parse));
    let macos_build = run_probe(&plan.macos_build)
        .await
        .and_then(|stdout| parse_or_unreadable(&stdout, MacOsBuild::parse));

    LockedV1RuntimeEvidence {
        helper_protocol,
        preflight,
        image_isolation_abi,
        image_digest,
        container_cli,
        macos_build,
    }
}

fn parse_or_unreadable<T, E>(text: &str, parse: impl FnOnce(&str) -> Result<T, E>) -> Observed<T> {
    match parse(text) {
        Ok(value) => Observed::Read(value),
        Err(_) => Observed::Unreadable(ProbeFailure::Unparseable),
    }
}

/// Run a bounded command and retain why it failed if it produced no usable
/// output.
async fn run_probe(probe: &BoundedProbe) -> Observed<String> {
    match run_bounded_probe(probe, "locked-profile admission probe").await {
        Ok(stdout) => Observed::Read(stdout),
        Err(failure) => Observed::Unreadable(failure.into()),
    }
}

// --- `container image inspect` ----------------------------------------------

/// What the host reads out of one `container image inspect` document.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ImageInspection {
    /// `None` if variants disagree about the label or a value can’t be
    /// parsed. A consistently missing label gives
    /// `Some(ImageIsolationAbi::Absent)`.
    pub isolation_abi: Option<ImageIsolationAbi>,
    /// The manifest digest to check against the created container before
    /// starting it.
    pub digest: ImageDigest,
}

/// Why an inspect document was not read.
#[derive(Copy, Clone, Debug, Eq, PartialEq, thiserror::Error)]
pub enum ImageInspectParseError {
    #[error("`container image inspect` output is not the expected JSON document")]
    Malformed,
    #[error("`container image inspect` named {0} images; a start needs exactly one")]
    NotExactlyOneImage(usize),
    #[error("`container image inspect` reported an image with no variants")]
    NoVariants,
    #[error("the image's resolved digest is unreadable: {0}")]
    Digest(#[from] ImageDigestParseError),
}

mod wire {
    use serde::Deserialize;
    use std::collections::BTreeMap;

    /// Apple's `container image inspect` document, as much of it as the host
    /// reads. Unknown fields are allowed deliberately: this is a tool whose
    /// output grows across releases, and refusing an image because the CLI
    /// added a field would fail closed for no security reason. The fields
    /// that *are* read are read exactly.
    #[derive(Deserialize)]
    pub(super) struct Image {
        pub(super) configuration: Configuration,
        pub(super) variants: Vec<Variant>,
    }

    #[derive(Deserialize)]
    pub(super) struct Configuration {
        pub(super) descriptor: Descriptor,
    }

    #[derive(Deserialize)]
    pub(super) struct Descriptor {
        pub(super) digest: String,
    }

    #[derive(Deserialize)]
    pub(super) struct Variant {
        pub(super) config: VariantConfig,
    }

    #[derive(Deserialize)]
    pub(super) struct VariantConfig {
        pub(super) config: Option<OciConfig>,
    }

    #[derive(Deserialize)]
    pub(super) struct OciConfig {
        #[serde(rename = "Labels")]
        pub(super) labels: Option<BTreeMap<String, String>>,
    }
}

impl ImageInspection {
    /// Read one image from `container image inspect`. Require a usable
    /// manifest digest and at least one variant. A missing or inconsistent
    /// isolation label is reported separately in [`Self::isolation_abi`].
    pub fn parse(stdout: &str) -> Result<Self, ImageInspectParseError> {
        let images: Vec<wire::Image> =
            serde_json::from_str(stdout).map_err(|_| ImageInspectParseError::Malformed)?;
        let [image] = <[wire::Image; 1]>::try_from(images)
            .map_err(|images| ImageInspectParseError::NotExactlyOneImage(images.len()))?;
        if image.variants.is_empty() {
            return Err(ImageInspectParseError::NoVariants);
        }
        let digest = ImageDigest::parse(&image.configuration.descriptor.digest)?;

        let mut labels = image.variants.iter().map(|variant| {
            variant
                .config
                .config
                .as_ref()
                .and_then(|config| config.labels.as_ref())
                .and_then(|labels| labels.get(ISOLATION_ABI_LABEL))
                .map(String::as_str)
        });
        let first = labels.next().expect("variants is non-empty");
        let agreed = labels.all(|label| label == first);
        let isolation_abi = if !agreed {
            None
        } else {
            match first {
                None => Some(ImageIsolationAbi::Absent),
                // `u32::from_str` accepts `+1` and leading zeroes; the label
                // this host stamps is exactly the decimal, so accept exactly
                // that and nothing else.
                Some(value) => is_canonical_decimal(value)
                    .then(|| value.parse().ok())
                    .flatten()
                    .map(ImageIsolationAbi::Version),
            }
        };
        Ok(Self {
            isolation_abi,
            digest,
        })
    }
}

/// Whether a string is a `u32` written the one way this host writes it:
/// ASCII digits, no sign, no leading zero unless the value is zero.
fn is_canonical_decimal(text: &str) -> bool {
    !text.is_empty()
        && text.bytes().all(|b| b.is_ascii_digit())
        && (text == "0" || !text.starts_with('0'))
}

#[cfg(test)]
mod tests;
