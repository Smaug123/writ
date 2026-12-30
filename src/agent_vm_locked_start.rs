//! Create and check a container for the locked profile before running the
//! guest initializer.
//!
//! Apple’s `container` command identifies a local image by tag. A tag can
//! point to a different image between admission and launch. Use `container
//! create` to resolve the tag while the VM is stopped. Then
//! [`LockedContainerShape::verify`] checks the manifest digest, capabilities,
//! read-only paths and process that will run as PID 1. Only start the
//! container after these checks pass.
//!
//! The initializer must be able to disable IPv6 through `/proc/sys`. It
//! writes those settings while privileged, then drops its capabilities and
//! switches to the unprivileged workload identity. The host also checks the
//! firewall before releasing the workload.

use std::collections::BTreeSet;

use writ_guest_init::capability_argv::TemporaryCapability;

use crate::agent_vm_lifecycle::ProcessInvocation;
use crate::agent_vm_locked_admission::ImageDigest;
use crate::agent_vm_locked_lifecycle::LockedPhase;

/// Where the guest image installs the initializer that must run as PID 1.
pub const GUEST_INIT_PATH: &str = "/sbin/writ-agent-vm-guest-init";

/// Paths that stay read-only in the guest. The initializer needs write access
/// to `/proc/sys` before it drops privileges.
pub const LOCKED_KEPT_READONLY_PATHS: [&str; 3] = ["/proc/bus", "/proc/fs", "/proc/irq"];

/// Build the arguments that keep the default protections for `/proc/bus`,
/// `/proc/fs` and `/proc/irq` while allowing writes under `/proc/sys`.
pub fn locked_readonly_path_argv() -> Vec<String> {
    let mut argv = vec!["--read-only-path".to_string(), "NONE".to_string()];
    for path in LOCKED_KEPT_READONLY_PATHS {
        argv.push("--read-only-path".to_string());
        argv.push(path.to_string());
    }
    argv
}

/// Translate a capability name from its command-line spelling to the spelling
/// reported by `container inspect`.
fn inspect_capability_name(capability: TemporaryCapability) -> String {
    format!("CAP_{}", capability.container_name())
}

/// The capability set [`LockedContainerShape::verify`] requires, as
/// `container inspect` spells it.
fn expected_cap_add() -> BTreeSet<String> {
    TemporaryCapability::ALL
        .into_iter()
        .map(inspect_capability_name)
        .collect()
}

/// The image and settings the runtime recorded for a created container. Parse
/// these from `container inspect` and check them before `container start`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LockedContainerShape {
    image_digest: ImageDigest,
    image_reference: String,
    cap_add: BTreeSet<String>,
    cap_drop: Vec<String>,
    readonly_paths: BTreeSet<String>,
    init_executable: String,
    init_uid: u32,
    init_gid: u32,
    use_init: bool,
}

/// Why `container inspect` output is not a locked container's shape.
#[derive(Clone, Debug, Eq, PartialEq, thiserror::Error)]
pub enum LockedShapeParseError {
    #[error("the inspect output is not the document this host reads")]
    Malformed,
    #[error("the inspect output describes {0} containers, not one")]
    NotExactlyOneContainer(usize),
    #[error("the running container's image digest is unreadable: {0}")]
    ImageDigest(#[from] crate::agent_vm_locked_admission::ImageDigestParseError),
}

/// The first difference between the created container and the locked
/// configuration.
#[derive(Clone, Debug, Eq, PartialEq, thiserror::Error)]
pub enum LockedShapeMismatch {
    #[error("the running VM is image {running}, not the admitted {admitted}")]
    ImageDigest {
        admitted: ImageDigest,
        running: ImageDigest,
    },
    #[error("the running VM holds capabilities {running:?}, not {expected:?}")]
    Capabilities {
        expected: BTreeSet<String>,
        running: BTreeSet<String>,
    },
    #[error("the running VM drops {running:?}, not [\"ALL\"]")]
    CapDrop { running: Vec<String> },
    #[error("the running VM keeps {running:?} read-only, not {expected:?}")]
    ReadonlyPaths {
        expected: BTreeSet<String>,
        running: BTreeSet<String>,
    },
    #[error("the running VM's first process is {running:?}, not {GUEST_INIT_PATH:?}")]
    InitExecutable { running: String },
    #[error("the running VM's first process is {uid}:{gid}, not root")]
    InitIdentity { uid: u32, gid: u32 },
    #[error("the running VM interposes the runtime's own init process as PID 1")]
    RuntimeInitInterposed,
}

impl LockedContainerShape {
    /// Read the document `container inspect <vm>` prints.
    pub fn parse(stdout: &str) -> Result<Self, LockedShapeParseError> {
        let containers: Vec<wire::Container> =
            serde_json::from_str(stdout).map_err(|_| LockedShapeParseError::Malformed)?;
        let [container] = <[wire::Container; 1]>::try_from(containers)
            .map_err(|found| LockedShapeParseError::NotExactlyOneContainer(found.len()))?;
        let configuration = container.configuration;
        Ok(Self {
            image_digest: ImageDigest::parse(&configuration.image.descriptor.digest)?,
            image_reference: configuration.image.reference,
            cap_add: configuration.cap_add.into_iter().collect(),
            cap_drop: configuration.cap_drop,
            readonly_paths: configuration.readonly_paths.into_iter().collect(),
            init_executable: configuration.init_process.executable,
            init_uid: configuration.init_process.user.id.uid,
            init_gid: configuration.init_process.user.id.gid,
            use_init: configuration.use_init,
        })
    }

    pub fn image_digest(&self) -> &ImageDigest {
        &self.image_digest
    }

    /// The image reference reported by the runtime. Use
    /// [`Self::image_digest`] to identify the resolved image.
    pub fn image_reference(&self) -> &str {
        &self.image_reference
    }

    /// Check that the runtime selected `admitted` and applied exactly the
    /// intended capabilities and read-only paths. The guest initializer must
    /// run as root and as PID 1. Returns the first mismatch.
    pub fn verify(&self, admitted: &ImageDigest) -> Result<(), LockedShapeMismatch> {
        if &self.image_digest != admitted {
            return Err(LockedShapeMismatch::ImageDigest {
                admitted: admitted.clone(),
                running: self.image_digest.clone(),
            });
        }
        if self.cap_drop != ["ALL"] {
            return Err(LockedShapeMismatch::CapDrop {
                running: self.cap_drop.clone(),
            });
        }
        let expected = expected_cap_add();
        if self.cap_add != expected {
            return Err(LockedShapeMismatch::Capabilities {
                expected,
                running: self.cap_add.clone(),
            });
        }
        let expected: BTreeSet<String> = LOCKED_KEPT_READONLY_PATHS
            .into_iter()
            .map(str::to_string)
            .collect();
        if self.readonly_paths != expected {
            return Err(LockedShapeMismatch::ReadonlyPaths {
                expected,
                running: self.readonly_paths.clone(),
            });
        }
        // `useInit` makes the runtime's own signal-forwarding init PID 1 and
        // the configured executable its *child*, so every claim below about
        // "PID 1" would be about the wrong process — including the release
        // gate's later read of `/proc/1/status`, and the `USR1` the runtime
        // would be free to handle itself rather than deliver.
        if self.use_init {
            return Err(LockedShapeMismatch::RuntimeInitInterposed);
        }
        if self.init_executable != GUEST_INIT_PATH {
            return Err(LockedShapeMismatch::InitExecutable {
                running: self.init_executable.clone(),
            });
        }
        // PID 1 must start as root: the handoff chowns directories and changes
        // identity, and both need the authority it gives up on the way out.
        // The locked identity is what PID 1 *becomes*, never what it starts
        // as — a container started as 1000:1000 outright could hand nothing
        // over, and would reach `security-ready` having proved nothing.
        if self.init_uid != 0 || self.init_gid != 0 {
            return Err(LockedShapeMismatch::InitIdentity {
                uid: self.init_uid,
                gid: self.init_gid,
            });
        }
        Ok(())
    }
}

/// The subset of `container inspect`'s document this host reads.
mod wire {
    use serde::Deserialize;

    #[derive(Deserialize)]
    pub(super) struct Container {
        pub(super) configuration: Configuration,
    }

    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    pub(super) struct Configuration {
        pub(super) image: Image,
        #[serde(default)]
        pub(super) cap_add: Vec<String>,
        #[serde(default)]
        pub(super) cap_drop: Vec<String>,
        #[serde(default)]
        pub(super) readonly_paths: Vec<String>,
        pub(super) init_process: InitProcess,
        /// Absent is the runtime's default, which is "no interposed init".
        #[serde(default)]
        pub(super) use_init: bool,
    }

    #[derive(Deserialize)]
    pub(super) struct Image {
        pub(super) descriptor: Descriptor,
        #[serde(default)]
        pub(super) reference: String,
    }

    #[derive(Deserialize)]
    pub(super) struct Descriptor {
        pub(super) digest: String,
    }

    #[derive(Deserialize)]
    pub(super) struct InitProcess {
        pub(super) executable: String,
        pub(super) user: User,
    }

    #[derive(Deserialize)]
    pub(super) struct User {
        pub(super) id: UserId,
    }

    #[derive(Deserialize)]
    pub(super) struct UserId {
        pub(super) uid: u32,
        pub(super) gid: u32,
    }
}

// --- the locked start sequence, as ordered data ------------------------------

/// One operation in a locked start. Creation and verification precede
/// startup. The running initializer then waits for the host to check the
/// final firewall and the guest’s readiness record before releasing the
/// agent.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum LockedStartStep {
    /// Resolve the image tag and save the configuration without executing
    /// guest code.
    CreateVm(ProcessInvocation),
    /// Inspect the saved configuration and check it against the approved
    /// image and settings.
    VerifyVm(ProcessInvocation),
    /// Start the verified VM. Its initializer prepares the guest and waits
    /// for release.
    StartVm(ProcessInvocation),
    /// Replace the initial rules with rules for the VM’s bridge and its
    /// members.
    InstallFinalFirewall(ProcessInvocation),
    /// Wait for the initializer’s `security-ready` record in the guest log.
    AwaitGuestSecurityLocked(ProcessInvocation),
    /// Preview the release signal. To send it, use the command issued by the
    /// state store after it records the release attempt.
    ReleaseWorkload(ProcessInvocation),
}

impl LockedStartStep {
    /// The phase associated with this operation. Several operations can
    /// contribute to one phase.
    pub fn establishes(&self) -> LockedPhase {
        match self {
            Self::CreateVm(_) | Self::VerifyVm(_) | Self::StartVm(_) => LockedPhase::AgentVmStarted,
            Self::InstallFinalFirewall(_) => LockedPhase::FinalFirewallInstalled,
            Self::AwaitGuestSecurityLocked(_) => LockedPhase::GuestSecurityLocked,
            Self::ReleaseWorkload(_) => LockedPhase::ReleaseAttempted,
        }
    }

    /// What this step runs, for a dry run to print.
    pub fn invocation(&self) -> &ProcessInvocation {
        match self {
            Self::CreateVm(invocation)
            | Self::VerifyVm(invocation)
            | Self::StartVm(invocation)
            | Self::InstallFinalFirewall(invocation)
            | Self::AwaitGuestSecurityLocked(invocation)
            | Self::ReleaseWorkload(invocation) => invocation,
        }
    }
}

#[cfg(test)]
mod tests;
