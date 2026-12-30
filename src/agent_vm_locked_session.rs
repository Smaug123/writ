//! Start the locked guest after the daemon has reserved the session, checked
//! the network, installed the initial firewall and started the broker.
//!
//! [`run_locked_start`] checks the container before starting its initializer.
//! It then installs the final firewall, waits for the guest to drop
//! privileges and records the release attempt before sending a signal. The
//! saved phase lets cleanup determine whether the workload might already be
//! running.

use crate::agent_vm_firewall::PfInstallPhase;
use crate::agent_vm_guest_log::{GuestLogChannel, SecurityReadyError};
use crate::agent_vm_lifecycle::{
    AgentVmSessionPlan, AgentVmSessionState, AgentVmSessionStateStore, AgentVmToolPaths,
    ProcessInvocation, ReleaseSignal,
};
use crate::agent_vm_locked_admission::ImageDigest;
use crate::agent_vm_locked_lifecycle::{Claimed, FirewallFacts, NoInterfacesError};
use crate::agent_vm_locked_start::{
    LockedContainerShape, LockedShapeMismatch, LockedShapeParseError, LockedStartStep,
};
use crate::agent_vm_pf_helper_protocol::{
    PF_HELPER_INSTALL_REPORT_MAX_BYTES, PfHelperInstallReportDoc,
};
use crate::agent_vm_probe::{BoundedProbe, ProbeRunFailure, run_bounded_probe};
use crate::vm_http::BrokerListening;
use std::time::Duration;

/// How long to wait for each individual `container` command.
pub const LOCKED_CONTAINER_STEP_TIMEOUT: Duration = Duration::from_secs(120);

/// Maximum number of stdout bytes accepted from one command.
pub const LOCKED_CONTAINER_STEP_MAX_BYTES: usize = 64 * 1024;

/// Why the locked session didn’t finish starting. Use
/// [`Self::workload_may_be_running`] to decide whether the agent might
/// already have started.
#[derive(Debug, thiserror::Error)]
pub enum LockedStartError {
    #[error("the locked start's {step} step could not be run: {source}")]
    StepUnrun {
        step: &'static str,
        source: ProbeRunFailure,
    },
    #[error("the created VM could not be read back: {0}")]
    ShapeUnreadable(#[from] LockedShapeParseError),
    #[error("the created VM is not the one that was asked for: {0}")]
    ShapeMismatch(#[from] LockedShapeMismatch),
    #[error("the firewall install could not be run: {source}")]
    FirewallUnrun {
        source: Box<crate::agent_vm_lifecycle::ProcessInvocationError>,
    },
    #[error("the firewall install reported nothing this host can read: {0}")]
    FirewallReportUnreadable(String),
    #[error("the firewall install reported no interfaces: {0}")]
    FirewallWithoutInterfaces(#[from] NoInterfacesError),
    #[error("the firewall install stopped at {reached}, not {expected}")]
    FirewallIncomplete {
        reached: PfInstallPhase,
        expected: PfInstallPhase,
    },
    #[error("the guest was not released: {0}")]
    GuestNotReady(#[from] SecurityReadyError),
    #[error("the session's guest environment could not be written: {0}")]
    GuestEnvironmentUnwritten(#[from] crate::agent_vm_lifecycle::GuestEnvironmentError),
    #[error("the session's phase could not be recorded: {0}")]
    PhaseNotRecorded(#[from] crate::agent_vm_lifecycle::AgentVmSessionStateError),
    /// The release command succeeded, but the host couldn’t save that result.
    #[error("the workload was released but the final phase could not be recorded: {source}")]
    ReleasedButNotRecorded {
        source: crate::agent_vm_lifecycle::AgentVmSessionStateError,
    },
    /// The host tried to release the guest but couldn’t confirm delivery.
    #[error("the release signal was recorded but not confirmed sent: {source}")]
    ReleaseUnconfirmed { source: ProbeRunFailure },
    /// The listening broker uses a port this session didn’t advertise.
    #[error("the listening broker is on port {listening}, not a port this session advertises")]
    BrokerIsNotThisSessions { listening: u16 },
}

impl LockedStartError {
    /// Whether the workload might have started despite this error. Delivery
    /// can succeed even when the host fails to observe or save the result.
    pub fn workload_may_be_running(&self) -> bool {
        match self {
            Self::ReleaseUnconfirmed { .. } | Self::ReleasedButNotRecorded { .. } => true,
            Self::StepUnrun { .. }
            | Self::ShapeUnreadable(_)
            | Self::ShapeMismatch(_)
            | Self::FirewallUnrun { .. }
            | Self::FirewallReportUnreadable(_)
            | Self::FirewallWithoutInterfaces(_)
            | Self::FirewallIncomplete { .. }
            | Self::GuestNotReady(_)
            | Self::GuestEnvironmentUnwritten(_)
            | Self::PhaseNotRecorded(_)
            | Self::BrokerIsNotThisSessions { .. } => false,
        }
    }
}

/// Finish starting a locked VM. Pass the saved claim, the digest of the
/// approved image and the channel for reading the initializer’s log. The
/// network and initial firewall must be in place and the broker must be
/// listening on a port advertised by this plan.
///
/// On success the host has recorded release. On failure the caller must clean
/// up the session. Check [`LockedStartError::workload_may_be_running`] before
/// assuming that no guest code ran after the initializer.
pub async fn run_locked_start(
    store: &AgentVmSessionStateStore,
    plan: &AgentVmSessionPlan,
    tools: &AgentVmToolPaths,
    state: AgentVmSessionState,
    admitted_image: &ImageDigest,
    guest_channel: &GuestLogChannel,
    broker: BrokerListening,
) -> Result<AgentVmSessionState, LockedStartError> {
    let listening = broker.broker_port();
    if !plan.broker_ports().as_slice().contains(&listening) {
        return Err(LockedStartError::BrokerIsNotThisSessions {
            listening: listening.get(),
        });
    }
    // Written before the sequence is built, because the create's `--env-file`
    // names it, and dropped as soon as the create has read it — the same
    // lifetime the legacy launch gives it.
    let guest_env = plan.create_guest_env_file()?;
    let sequence = plan.locked_start_sequence(guest_env.as_ref().map(|file| file.path()));
    let claimed = Claimed::new();

    // The prefix has run, so the network exists, is validated, and carries the
    // bootstrap anchor. That is what `NetworkValidated` means.
    let network_validated = claimed.network_validated();
    let state = store.advance_locked(&state, network_validated.lifecycle())?;

    for step in &sequence {
        if let LockedStartStep::CreateVm(invocation) = step {
            run_quiet(invocation, "create", LOCKED_CONTAINER_STEP_TIMEOUT).await?;
        }
    }
    drop(guest_env);
    let shape = read_back(&sequence).await?;
    shape.verify(admitted_image)?;
    for step in &sequence {
        if let LockedStartStep::StartVm(invocation) = step {
            run_quiet(invocation, "start", LOCKED_CONTAINER_STEP_TIMEOUT).await?;
        }
    }
    let agent_vm_started = network_validated.agent_vm_started();
    let state = store.advance_locked(&state, agent_vm_started.lifecycle())?;

    let firewall = install_final_firewall(&sequence).await?;
    let final_firewall = agent_vm_started.final_firewall_installed(firewall);
    let state = store.advance_locked(&state, final_firewall.lifecycle())?;

    let guest = guest_channel.await_security_ready().await?;
    let guest_security_locked = final_firewall.guest_security_locked(guest);
    let state = store.advance_locked(&state, guest_security_locked.lifecycle())?;

    // The one door: the record is written and the signal minted together, so
    // the daemon cannot send a signal it has not first written down. There is
    // no way to get this wrong from here — `send_release` needs a
    // `ReleaseSignal`, and the store is the only thing that makes one — so the
    // test asserts the consequence (the record already says `ReleaseAttempted`
    // when the `kill` runs) rather than guarding the order here.
    let release = store.record_release_attempted(&state, guest_security_locked, tools)?;
    send_release(&release.signal).await?;
    let released = release.attempted.workload_released();
    store
        .advance_locked(&release.state, released.lifecycle())
        .map_err(|source| LockedStartError::ReleasedButNotRecorded { source })
}

/// Run a step expected to say nothing, and refuse it if it does not succeed.
async fn run_quiet(
    invocation: &ProcessInvocation,
    step: &'static str,
    timeout: Duration,
) -> Result<String, LockedStartError> {
    let probe = BoundedProbe {
        invocation: invocation.clone(),
        byte_cap: LOCKED_CONTAINER_STEP_MAX_BYTES,
        timeout,
    };
    run_bounded_probe(&probe, "locked start step")
        .await
        .map_err(|source| LockedStartError::StepUnrun { step, source })
}

async fn read_back(sequence: &[LockedStartStep]) -> Result<LockedContainerShape, LockedStartError> {
    let invocation = sequence
        .iter()
        .find_map(|step| match step {
            LockedStartStep::VerifyVm(invocation) => Some(invocation),
            _ => None,
        })
        .expect("the locked sequence has a verify step");
    let stdout = run_quiet(invocation, "verify", LOCKED_CONTAINER_STEP_TIMEOUT).await?;
    Ok(LockedContainerShape::parse(&stdout)?)
}

/// Install and check the firewall rules for the VM’s interfaces. Require the
/// helper to finish checking the rules and resolving the interfaces again.
async fn install_final_firewall(
    sequence: &[LockedStartStep],
) -> Result<FirewallFacts, LockedStartError> {
    let invocation = sequence
        .iter()
        .find_map(|step| match step {
            LockedStartStep::InstallFinalFirewall(invocation) => Some(invocation),
            _ => None,
        })
        .expect("the locked sequence has a firewall step");
    // Wait for the helper even if it takes longer than a probe. The daemon
    // cannot stop a root process. If cleanup ran before the helper finished,
    // it could remove the rules only for the helper to load them again. Limit
    // the output size instead.
    let output = invocation
        .run_capturing_output_bounded(PF_HELPER_INSTALL_REPORT_MAX_BYTES)
        .await
        .map_err(|source| LockedStartError::FirewallUnrun {
            source: Box::new(source),
        })?;
    if output.truncated || !output.status.is_some_and(|status| status.success()) {
        return Err(LockedStartError::FirewallReportUnreadable(format!(
            "the install exited {:?} (truncated: {})",
            output.status, output.truncated
        )));
    }
    let stdout = output.stdout;
    let report = PfHelperInstallReportDoc::parse(stdout.trim())
        .map_err(|error| LockedStartError::FirewallReportUnreadable(error.to_string()))?;
    if report.phase() != PfInstallPhase::Reresolve {
        return Err(LockedStartError::FirewallIncomplete {
            reached: report.phase(),
            expected: PfInstallPhase::Reresolve,
        });
    }
    Ok(FirewallFacts::new(
        report.interfaces().to_vec(),
        report.phase(),
    )?)
}

/// Send a release signal issued by the state store. A failed command can
/// leave delivery uncertain.
async fn send_release(signal: &ReleaseSignal) -> Result<(), LockedStartError> {
    let probe = BoundedProbe {
        invocation: signal.invocation().clone(),
        byte_cap: LOCKED_CONTAINER_STEP_MAX_BYTES,
        timeout: LOCKED_CONTAINER_STEP_TIMEOUT,
    };
    run_bounded_probe(&probe, "locked release signal")
        .await
        .map(|_| ())
        .map_err(|source| LockedStartError::ReleaseUnconfirmed { source })
}

#[cfg(test)]
mod tests;
