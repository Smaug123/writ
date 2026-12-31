//! Clean up a stopped VM or a failed start. A removal command can return
//! before the resource disappears, so check the host’s VM and network lists
//! and retry for a bounded time. If cleanup fails, report the errors together
//! so the caller can keep the session record for a retry.

use super::*;
use std::time::{Duration, Instant};

/// When to give up on one attempt to clean up a session. The attempt can run dozens of
/// commands, so limiting each of them separately wouldn't limit the whole by much.
#[derive(Clone, Copy, Debug)]
pub(super) struct CleanupDeadline(Instant);

impl CleanupDeadline {
    pub(super) fn after(limit: Duration) -> Self {
        Self(Instant::now() + limit)
    }

    /// `None` once the time has run out.
    pub(super) fn time_left(self) -> Option<Duration> {
        let left = self.0.saturating_duration_since(Instant::now());
        (!left.is_zero()).then_some(left)
    }

    fn sleep(self, duration: Duration) {
        std::thread::sleep(duration.min(self.time_left().unwrap_or_default()));
    }
}

pub(super) fn fail_after_cleanup<T>(
    original: StartFailure,
    plan: &AgentVmSessionPlan,
    outcome: StartOutcome,
) -> Result<T, AgentVmLifecycleRunError> {
    match run_cleanup_for_phase(plan, cleanup_phase_for_failure(outcome, &original)) {
        Ok(()) => Err(original.into()),
        Err(cleanup) => Err(AgentVmLifecycleRunError::CleanupAfterFailure {
            original: Box::new(original),
            cleanup: Box::new(cleanup),
        }),
    }
}

/// Skip cleanup for a resource if its creation command never started. For
/// example, if `container run` could not start, remove the firewall and
/// network only. Once the command has started, even an error reading its
/// output leaves the VM’s existence uncertain.
pub(super) fn cleanup_phase_for_failure(
    outcome: StartOutcome,
    original: &StartFailure,
) -> Option<CompletedStartStep> {
    let never_spawned = matches!(
        original,
        StartFailure::Process(ProcessInvocationError::Run { .. })
    );
    if never_spawned {
        match outcome {
            // `network create` is the first creating step: nothing exists yet.
            StartOutcome::CreateNetworkFailed => return None,
            // The firewall helper never ran, so no anchor was loaded; only the
            // already-created network exists.
            StartOutcome::InstallFirewallFailed => return Some(CompletedStartStep::NetworkCreated),
            // `container run` never started the VM; the network and PF anchor
            // already exist and are ours.
            StartOutcome::StartVmFailed => return Some(CompletedStartStep::FirewallInstalled),
            _ => {}
        }
    }
    cleanup_step_after_start_outcome(outcome)
}

/// Remove the resources this attempt may have created. Cleanup uses names, so
/// callers must follow the session ID restrictions on [`AgentVmOwnerToken`].
fn run_cleanup_for_phase(
    plan: &AgentVmSessionPlan,
    phase: Option<CompletedStartStep>,
) -> Result<(), CleanupErrors> {
    let stop = plan.stop_plan();
    let deadline = CleanupDeadline::after(stop.tools.cleanup_time_limit);
    match phase {
        // Network-created phase: the firewall is not yet installed. Host removes
        // the network it created; vm has nothing to clean (the broker arm owns
        // the shared network).
        Some(CompletedStartStep::NetworkCreated) => match plan.broker_placement {
            BrokerPlacement::Host => {
                single_cleanup_result(run_network_cleanup_until_absent(&stop, deadline))
            }
            BrokerPlacement::Vm => Ok(()),
        },
        // Firewall-installed phase: PF anchor + (host) network, but no VM — the VM
        // was never started (its absence probe failed, or the firewall step did).
        Some(CompletedStartStep::FirewallInstalled) => {
            finish_cleanup_errors(firewall_then_network_cleanup_errors(&stop, deadline))
        }
        // Vm-started phase: host removes VM+PF+network, vm removes VM+PF.
        Some(CompletedStartStep::VmStarted) => run_stop_plan_cleanup(&stop, deadline),
        None => Ok(()),
    }
}

fn single_cleanup_result(result: Result<(), ProcessInvocationError>) -> Result<(), CleanupErrors> {
    result.map_err(|err| CleanupErrors::new(vec![err]))
}

pub(super) fn run_stop_plan_cleanup(
    plan: &AgentVmSessionStopPlan,
    deadline: CleanupDeadline,
) -> Result<(), CleanupErrors> {
    let errors = stop_plan_cleanup_errors(run_vm_cleanup_until_absent(plan, deadline), || {
        firewall_then_network_cleanup_errors(plan, deadline)
    });
    finish_cleanup_errors(errors)
}

/// Keep the firewall and network until the host confirms the agent VM is
/// gone. An internal network still lets a guest reach the host, so removing
/// the firewall while a VM might be running would expose host services. If
/// the VM still appears or the check itself fails, return that error and let
/// a later stop retry.
pub(super) fn stop_plan_cleanup_errors(
    vm_cleanup: Result<(), ProcessInvocationError>,
    remove_firewall_then_network: impl FnOnce() -> Vec<ProcessInvocationError>,
) -> Vec<ProcessInvocationError> {
    match vm_cleanup {
        Ok(()) => remove_firewall_then_network(),
        Err(vm) => vec![vm],
    }
}

fn firewall_then_network_cleanup_errors(
    plan: &AgentVmSessionStopPlan,
    deadline: CleanupDeadline,
) -> Vec<ProcessInvocationError> {
    let mut errors = Vec::new();
    // Both placements remove the host PF anchor (an `--internal` network does not
    // isolate the agent from host services).
    if let Err(err) = plan.remove_firewall_invocation().run_before(deadline) {
        errors.push(err);
    }
    // Only host mode removes the network: in vm mode the broker arm owns and
    // tears down the shared network, so removing it here would destroy a resource
    // this session never created.
    if plan.broker_placement == BrokerPlacement::Host
        && let Err(err) = run_network_cleanup_until_absent(plan, deadline)
    {
        errors.push(err);
    }
    errors
}

pub(super) fn finish_cleanup_errors(
    errors: Vec<ProcessInvocationError>,
) -> Result<(), CleanupErrors> {
    if errors.is_empty() {
        Ok(())
    } else {
        Err(CleanupErrors::new(errors))
    }
}

fn run_vm_cleanup_until_absent(
    plan: &AgentVmSessionStopPlan,
    deadline: CleanupDeadline,
) -> Result<(), ProcessInvocationError> {
    run_cleanup_until_resource_absent(
        &plan.vm_presence_probe(),
        plan.vm_removal_invocations(),
        "VM still appears in container list after removal attempts",
        deadline,
    )
}

/// Remove the broker VM and its outbound network. Set `remove_shared_network`
/// only once the agent VM is gone, since both VMs use that network. Check for
/// each resource after removal. An already absent resource counts as success,
/// so a later attempt can finish an interrupted cleanup.
pub(super) fn run_broker_vm_cleanup_until_absent(
    container_tool: &Path,
    session_id: SessionId,
    internal_network: &str,
    remove_shared_network: bool,
    deadline: CleanupDeadline,
) -> Result<(), CleanupErrors> {
    let names = BrokerVmNames::for_session(session_id);
    let list_containers = || {
        ProcessInvocation::new(
            container_tool.to_path_buf(),
            [
                "list".to_string(),
                "--all".to_string(),
                "--quiet".to_string(),
            ],
        )
    };
    let list_networks = || {
        ProcessInvocation::new(
            container_tool.to_path_buf(),
            [
                "network".to_string(),
                "list".to_string(),
                "--quiet".to_string(),
            ],
        )
    };
    // Presence probes in the same resource order as `broker_vm_removal_invocations`
    // (broker VM, egress network, shared internal network), so each shared removal
    // command is paired with the right probe.
    let probes = [
        (
            ResourcePresenceProbe::new(list_containers(), names.vm().to_string()),
            "broker VM still appears in container list after removal attempts",
        ),
        (
            ResourcePresenceProbe::new(list_networks(), names.egress_network().to_string()),
            "broker egress network still appears in network list after removal attempts",
        ),
        (
            ResourcePresenceProbe::new(list_networks(), internal_network.to_string()),
            "shared internal network still appears in network list after removal attempts",
        ),
    ];
    let removals = broker_vm_removal_invocations(container_tool, &names, internal_network);
    // The shared internal network is the last (probe, removal) pair; drop it from
    // the sequence when the agent VM is not proven absent, preserving the network a
    // possibly-live agent still sits on. The broker VM + egress network pairs always
    // run.
    let step_count = if remove_shared_network {
        probes.len()
    } else {
        probes.len() - 1
    };
    let mut errors = Vec::new();
    for ((probe, still_present), removal) in probes.into_iter().zip(removals).take(step_count) {
        if let Err(err) =
            run_cleanup_until_resource_absent(&probe, vec![removal], still_present, deadline)
        {
            errors.push(err);
        }
    }
    finish_cleanup_errors(errors)
}

fn run_network_cleanup_until_absent(
    plan: &AgentVmSessionStopPlan,
    deadline: CleanupDeadline,
) -> Result<(), ProcessInvocationError> {
    run_cleanup_until_resource_absent(
        &plan.network_presence_probe(),
        plan.network_removal_invocations(),
        "network still appears in container network list after removal attempts",
        deadline,
    )
}

fn run_cleanup_until_resource_absent(
    probe: &ResourcePresenceProbe,
    removals: Vec<ProcessInvocation>,
    still_present: &'static str,
    deadline: CleanupDeadline,
) -> Result<(), ProcessInvocationError> {
    let removals_len = removals.len();
    let mut timed_out_removal = None;
    let result = run_cleanup_until_resource_absent_with(
        removals_len,
        RESOURCE_ABSENCE_ATTEMPTS,
        || probe.contains_resource_before(deadline),
        |index| {
            // Absence from Apple Container's list output is the cleanup
            // contract; individual removal commands may race or report
            // already-removed resources after an earlier attempt succeeded.
            let has_time = deadline.time_left().is_some();
            if let Err(err @ ProcessInvocationError::TimedOut { .. }) =
                removals[index].run_before(deadline)
                && has_time
            {
                timed_out_removal.get_or_insert(err);
            }
        },
        || deadline.sleep(RESOURCE_ABSENCE_DELAY),
        || probe.resource_still_present(still_present),
    );
    result.map_err(|err| cause_of_failed_cleanup(err, timed_out_removal))
}

/// Which error to report. If a removal used up the time, that's the command that is stuck.
/// The error from checking for the resource might only say that there was no time left.
pub(super) fn cause_of_failed_cleanup(
    probe_error: ProcessInvocationError,
    timed_out_removal: Option<ProcessInvocationError>,
) -> ProcessInvocationError {
    timed_out_removal.unwrap_or(probe_error)
}

pub(super) fn run_cleanup_until_resource_absent_with<E>(
    removal_count: usize,
    absence_attempts: usize,
    mut contains_resource: impl FnMut() -> Result<bool, E>,
    mut run_removal: impl FnMut(usize),
    mut wait_before_next_probe: impl FnMut(),
    resource_still_present: impl FnOnce() -> E,
) -> Result<(), E> {
    let mut first_presence_error = match contains_resource() {
        Ok(false) => return Ok(()),
        Ok(true) => None,
        Err(err) => Some(err),
    };
    for removal_index in 0..removal_count {
        run_removal(removal_index);
        match contains_resource() {
            Ok(false) => return Ok(()),
            Ok(true) => {}
            Err(err) => {
                if first_presence_error.is_none() {
                    first_presence_error = Some(err);
                }
            }
        }
    }
    for attempt in 0..absence_attempts {
        match contains_resource() {
            Ok(false) => return Ok(()),
            Ok(true) => {}
            Err(err) => {
                if first_presence_error.is_none() {
                    first_presence_error = Some(err);
                }
            }
        }
        if attempt + 1 < absence_attempts {
            wait_before_next_probe();
        }
    }
    if let Some(err) = first_presence_error {
        return Err(err);
    }
    Err(resource_still_present())
}
