//! Build the commands an [`AgentVmSessionPlan`](super::AgentVmSessionPlan)
//! needs to start a session and clean it up. Building a plan leaves the host
//! and guest untouched.

use super::*;
use crate::agent_vm_guest_log::GuestLogChannel;
use crate::agent_vm_locked_lifecycle::LOCKED_RELEASE_SIGNAL;
use crate::agent_vm_locked_start::{GUEST_INIT_PATH, LockedStartStep, locked_readonly_path_argv};
use writ_guest_init::capability_argv::locked_capability_argv_profile;

impl AgentVmSessionPlan {
    /// Plan a session with a host broker and no extra guest environment.
    /// Choose a subnet index in the pool and ports within
    /// `broker_port_range`. Both IPv4-only modes require an explicit guest
    /// command.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        session_id: SessionId,
        pool: AgentNetworkPool,
        subnet_index: u16,
        broker_ports: BrokerPorts,
        broker_port_range: BrokerPortRange,
        ipv6_mode: Ipv6IsolationMode,
        image: ContainerImage,
        guest_command: Vec<String>,
        resources: AgentVmResources,
        tools: AgentVmToolPaths,
    ) -> Result<Self, AgentVmLifecycleConfigError> {
        // The convenience constructor (no guest env) is host-mode only; the vm
        // arm always supplies guest env via `new_with_guest_env`.
        Self::new_with_guest_env(
            session_id,
            pool,
            subnet_index,
            broker_ports,
            broker_port_range,
            ipv6_mode,
            BrokerPlacement::Host,
            image,
            Vec::new(),
            guest_command,
            resources,
            tools,
        )
    }

    /// Plan a session with the given broker placement and guest environment.
    /// Reject an invalid subnet index, an out-of-range port or an empty
    /// command in either IPv4-only mode. For a dedicated broker VM, supply
    /// its address with [`Self::with_broker_pf_host`] once it is known.
    #[allow(clippy::too_many_arguments)]
    pub fn new_with_guest_env(
        session_id: SessionId,
        pool: AgentNetworkPool,
        subnet_index: u16,
        broker_ports: BrokerPorts,
        broker_port_range: BrokerPortRange,
        ipv6_mode: Ipv6IsolationMode,
        broker_placement: BrokerPlacement,
        image: ContainerImage,
        guest_env: Vec<AgentVmGuestEnvVar>,
        guest_command: Vec<String>,
        resources: AgentVmResources,
        tools: AgentVmToolPaths,
    ) -> Result<Self, AgentVmLifecycleConfigError> {
        broker_port_range.require_contains(&broker_ports)?;
        if ipv6_mode.requires_guest_command() && guest_command.is_empty() {
            return Err(AgentVmLifecycleConfigError::EmptyGuestCommandForIpv4OnlyNoGuestIpv6);
        }
        let (network, names) = derive_session_network(session_id, pool, subnet_index)?;
        Ok(Self {
            session_id,
            pool,
            subnet_index,
            network,
            names,
            broker_ports,
            broker_port_range,
            ipv6_mode,
            broker_placement,
            broker_pf_host: None,
            image,
            guest_env,
            guest_command,
            resources,
            tools,
            owner_token: AgentVmOwnerToken::generate(),
        })
    }

    /// Set the host-PF allow target to the broker VM's IP (vm placement). Without
    /// this the PF allows the subnet gateway (the host-broker default).
    pub fn with_broker_pf_host(mut self, broker_pf_host: Ipv4Addr) -> Self {
        self.broker_pf_host = Some(broker_pf_host);
        self
    }

    /// Pin the ownership token instead of the random default — for tests that
    /// assert the exact `--label` on the create/run invocations.
    pub fn with_owner_token(mut self, owner_token: AgentVmOwnerToken) -> Self {
        self.owner_token = owner_token;
        self
    }

    pub fn session_id(&self) -> SessionId {
        self.session_id
    }

    pub fn network(&self) -> AgentNetwork {
        self.network
    }

    pub fn subnet_index(&self) -> u16 {
        self.subnet_index
    }

    pub fn ipv6_mode(&self) -> Ipv6IsolationMode {
        self.ipv6_mode
    }

    pub fn names(&self) -> &AgentVmNames {
        &self.names
    }

    /// The broker ports this session's guest is pointed at.
    pub fn broker_ports(&self) -> &BrokerPorts {
        &self.broker_ports
    }

    /// Return one URL per broker port, using the subnet gateway. For the
    /// address of a running broker VM, use the saved session’s
    /// [`AgentVmSessionState::broker_urls`].
    pub fn broker_urls(&self) -> Vec<BrokerUrl> {
        self.broker_ports
            .as_slice()
            .iter()
            .map(|port| {
                BrokerUrl(format!(
                    "http://{}:{}/",
                    self.network.ipv4_gateway(),
                    port.get()
                ))
            })
            .collect()
    }

    /// List the operations in the order they run. For a locked session, this
    /// stops after checking that the VM name is free. Continue with
    /// [`Self::locked_start_sequence`].
    ///
    /// When a guest needs environment variables, the plan uses a placeholder.
    /// The runner writes a private file just before starting the VM.
    pub fn start_steps(&self) -> Vec<AgentVmStartStep> {
        let mut steps = Vec::new();
        // The agent creates its own network for a host broker. A broker VM
        // creates and owns the shared network. Both placements need a host
        // firewall because an internal network still lets guests reach the
        // gateway.
        if self.broker_placement == BrokerPlacement::Host {
            // Check for name conflicts before creation. Cleanup removes
            // resources by name.
            steps.push(AgentVmStartStep::ProbeNetworkAbsent(
                self.stop_plan().network_presence_probe(),
            ));
            steps.push(AgentVmStartStep::CreateNetwork(
                self.create_network_invocation(),
            ));
        }
        steps.push(AgentVmStartStep::InspectAndValidateNetwork(
            self.inspect_network_invocation(),
        ));
        steps.push(AgentVmStartStep::InstallFirewall(
            self.install_firewall_invocation(),
        ));
        // Both placements create the agent VM, so both check the VM name.
        steps.push(AgentVmStartStep::ProbeVmAbsent(
            self.stop_plan().vm_presence_probe(),
        ));
        if self.ipv6_mode == Ipv6IsolationMode::Ipv4OnlyLockedV1 {
            // The daemon handles the remaining steps. It needs to inspect a
            // stopped VM and record its release attempt in the state store.
            return steps;
        }
        steps.push(AgentVmStartStep::StartVm(self.start_vm_invocation()));
        if self.ipv6_mode == Ipv6IsolationMode::Ipv4OnlyNoGuestIpv6 {
            // Once the guest joins the network the helper can discover the
            // bridge and its members. Restrict those interfaces to the
            // broker’s IPv4 endpoint before inspecting the guest or letting
            // it run the command.
            steps.push(AgentVmStartStep::InstallGuestIpv6Deny(
                self.firewall_install_invocation(true),
            ));
            // Verify IPv6 is disabled inside the guest before release.
            steps.push(AgentVmStartStep::ProbeAndValidateGuestIpv6 {
                probe_invocation: self.enforce_and_probe_guest_ipv6_invocation(),
            });
            steps.push(AgentVmStartStep::ReleaseGuestCommand(
                self.release_guest_command_invocation(),
            ));
        }
        steps
    }

    /// List commands for display, with placeholders for files created at
    /// runtime. A locked session also needs [`Self::locked_start_sequence`].
    pub fn start_invocations(&self) -> Vec<AgentVmStartInvocation> {
        self.start_steps()
            .into_iter()
            .map(AgentVmStartStep::into_display_invocation)
            .collect()
    }

    /// List the commands to remove this session’s resources.
    pub fn stop_invocations(&self) -> Vec<ProcessInvocation> {
        self.stop_plan().stop_invocations()
    }

    /// List the cleanup commands to run if startup failed at `completed`.
    pub fn cleanup_after_partial_start(
        &self,
        completed: CompletedStartStep,
    ) -> Vec<ProcessInvocation> {
        let stop = self.stop_plan();
        match completed {
            // Host removes the network it created. In vm mode the broker arm owns
            // the shared network and no firewall is installed in this phase yet,
            // so there is nothing for the agent to clean up.
            CompletedStartStep::NetworkCreated => match self.broker_placement {
                BrokerPlacement::Host => stop.network_removal_invocations(),
                BrokerPlacement::Vm => Vec::new(),
            },
            // Firewall installed but no VM yet: remove the host PF anchor, and
            // (host only) the network. No VM teardown — `StartVm` has not run.
            // Both placements keep the PF removal — `--internal` does not isolate
            // the agent from host services.
            CompletedStartStep::FirewallInstalled => {
                let mut invocations = vec![stop.remove_firewall_invocation()];
                if self.broker_placement == BrokerPlacement::Host {
                    invocations.extend(stop.network_removal_invocations());
                }
                invocations
            }
            // `stop_invocations` is placement-aware: host removes the VM, host PF,
            // and the network; vm removes the VM and host PF only (the broker arm
            // owns the network).
            CompletedStartStep::VmStarted => stop.stop_invocations(),
        }
    }

    /// List the cleanup commands for this outcome. The list is empty after
    /// success or a failure before any resource could have been created.
    pub fn cleanup_after_start_outcome(&self, outcome: StartOutcome) -> Vec<ProcessInvocation> {
        match cleanup_step_after_start_outcome(outcome) {
            Some(step) => self.cleanup_after_partial_start(step),
            None => Vec::new(),
        }
    }

    /// Keep the names, network and firewall settings that cleanup will need.
    /// The guest environment and command are unnecessary for stopping a
    /// session.
    pub fn stop_plan(&self) -> AgentVmSessionStopPlan {
        AgentVmSessionStopPlan {
            session_id: self.session_id,
            pool: self.pool,
            network: self.network,
            firewall_ipv6: self.firewall_ipv6_cidr(),
            names: self.names.clone(),
            broker_placement: self.broker_placement,
            tools: self.tools.clone(),
        }
    }

    fn firewall_ipv6_cidr(&self) -> Option<Ipv6Cidr> {
        firewall_ipv6_cidr_for_mode(self.ipv6_mode, self.network)
    }

    fn create_network_invocation(&self) -> ProcessInvocation {
        ProcessInvocation::new(
            self.tools.container.clone(),
            [
                "network".to_string(),
                "create".to_string(),
                "--internal".to_string(),
                "--label".to_string(),
                self.owner_label_arg(),
                "--subnet".to_string(),
                self.network.ipv4().to_string(),
                self.names.network.clone(),
            ],
        )
    }

    /// `writ.owner=<token>`, the ownership label stamped on the network and VM.
    fn owner_label_arg(&self) -> String {
        format!("{AGENT_VM_OWNER_LABEL}={}", self.owner_token.as_str())
    }

    fn inspect_network_invocation(&self) -> ProcessInvocation {
        ProcessInvocation::new(
            self.tools.container.clone(),
            [
                "network".to_string(),
                "inspect".to_string(),
                self.names.network.clone(),
            ],
        )
    }

    /// Check that the inspected IPv4 subnet and gateway match the plan.
    /// Dual-stack sessions also require the planned IPv6 subnet and gateway.
    ///
    /// For IPv4-only sessions, Apple `container` may still report a unique
    /// local IPv6 `/64`. Accept it only if any reported IPv6 gateway lies
    /// inside it. The host must still block IPv6 traffic on the guest’s
    /// interfaces.
    pub fn validate_network_inspection(
        &self,
        inspection: &AppleNetworkInspection,
    ) -> Result<(), NetworkInspectionError> {
        if inspection.ipv4_subnet != self.network.ipv4() {
            return Err(NetworkInspectionError::Ipv4SubnetMismatch {
                expected: self.network.ipv4(),
                actual: inspection.ipv4_subnet,
            });
        }
        if inspection.ipv4_gateway != self.network.ipv4_gateway() {
            return Err(NetworkInspectionError::Ipv4GatewayMismatch {
                expected: self.network.ipv4_gateway(),
                actual: inspection.ipv4_gateway,
            });
        }
        match self.ipv6_mode {
            Ipv6IsolationMode::DualStackRequired => {
                self.validate_dual_stack_ipv6_inspection(inspection)?;
            }
            // The network can report a local IPv6 subnet even though the
            // guest must run without routable IPv6.
            Ipv6IsolationMode::Ipv4OnlyNoGuestIpv6 | Ipv6IsolationMode::Ipv4OnlyLockedV1 => {
                validate_ipv4_only_observed_ipv6(inspection)?;
            }
        }
        Ok(())
    }

    fn validate_dual_stack_ipv6_inspection(
        &self,
        inspection: &AppleNetworkInspection,
    ) -> Result<(), NetworkInspectionError> {
        let expected_ipv6 = self.network.ipv6();
        match (inspection.ipv6_subnet, inspection.ipv6_gateway) {
            (Some(ipv6_subnet), Some(ipv6_gateway)) => {
                if ipv6_subnet != expected_ipv6 {
                    return Err(NetworkInspectionError::Ipv6SubnetMismatch {
                        expected: expected_ipv6,
                        actual: ipv6_subnet,
                    });
                }
                let expected_gateway = expected_ipv6.first_host();
                if ipv6_gateway != expected_gateway {
                    return Err(NetworkInspectionError::Ipv6GatewayMismatch {
                        expected: expected_gateway,
                        actual: ipv6_gateway,
                    });
                }
                Ok(())
            }
            (Some(_), None) => Err(NetworkInspectionError::MissingField("ipv6Gateway")),
            (None, Some(_)) => Err(NetworkInspectionError::MissingField("ipv6Subnet")),
            (None, None) => Err(NetworkInspectionError::MissingField("ipv6Subnet")),
        }
    }

    fn install_firewall_invocation(&self) -> ProcessInvocation {
        self.firewall_install_invocation(false)
    }

    /// Build the command to install the initial subnet rules or, with
    /// `deny_guest_ipv6`, replace them atomically with rules for the VM’s
    /// interfaces. The privileged helper discovers the interfaces and checks
    /// the request against its own policy file.
    fn firewall_install_invocation(&self, deny_guest_ipv6: bool) -> ProcessInvocation {
        let mut args = vec![
            self.tools.pf_helper.as_os_str().to_os_string(),
            OsString::from("install"),
            OsString::from("--session-id"),
            OsString::from(self.session_id.to_string()),
            OsString::from("--ipv4-cidr"),
            OsString::from(self.network.ipv4().to_string()),
        ];
        if self.ipv6_mode == Ipv6IsolationMode::DualStackRequired {
            args.push(OsString::from("--ipv6-cidr"));
            args.push(OsString::from(self.network.ipv6().to_string()));
        }
        // Retarget the PF allow rule to the broker VM (vm placement). Absent for
        // host placement, where the helper defaults to the subnet gateway.
        if let Some(broker_pf_host) = self.broker_pf_host {
            args.push(OsString::from("--broker-host"));
            args.push(OsString::from(broker_pf_host.to_string()));
        }
        for port in self.broker_ports.as_slice() {
            args.push(OsString::from("--broker-port"));
            args.push(OsString::from(port.get().to_string()));
        }
        if deny_guest_ipv6 {
            args.push(OsString::from("--deny-guest-ipv6"));
        }
        ProcessInvocation::new(self.tools.sudo.clone(), args)
    }

    fn start_vm_invocation(&self) -> AgentVmStartInvocation {
        let invocation = self.start_vm_invocation_with_env_file(None);
        if self.guest_env.is_empty() {
            AgentVmStartInvocation::Static(invocation)
        } else {
            AgentVmStartInvocation::RuntimeGuestEnvFile {
                invocation,
                display_shell: self
                    .start_vm_invocation_with_env_file(Some(Path::new(GUEST_ENV_FILE_DISPLAY)))
                    .display_shell(),
            }
        }
    }

    /// Arguments shared by `container run` and `container create`. Only `run`
    /// starts a process that can detach.
    fn base_container_argv(&self, subcommand: &str, detach: bool) -> Vec<String> {
        let mut args = vec![
            subcommand.to_string(),
            "--name".to_string(),
            self.names.vm.clone(),
            "--label".to_string(),
            self.owner_label_arg(),
            "--network".to_string(),
            self.names.network.clone(),
            "--cpus".to_string(),
            self.resources.cpus.to_string(),
            "--memory".to_string(),
            format!("{}m", self.resources.memory_mib),
        ];
        if detach {
            args.push("-d".to_string());
        }
        for mount in AGENT_VM_TMPFS_MOUNTS {
            args.extend(["--tmpfs".to_string(), (*mount).to_string()]);
        }
        args
    }

    /// Create a stopped VM for a locked session. Inspect it with
    /// [`Self::locked_verify_vm_invocation`] and verify the image digest and
    /// configuration before starting it.
    ///
    /// Apple `container` resolves a local image by tag. A tag can change
    /// after admission, so the digest recorded at creation must match the one
    /// the host approved.
    pub fn locked_create_vm_invocation(&self, env_file: Option<&Path>) -> ProcessInvocation {
        let mut args = self.base_container_argv("create", false);
        args.extend(locked_capability_argv_profile());
        args.extend(locked_readonly_path_argv());
        if let Some(env_file) = env_file {
            args.extend(["--env-file".to_string(), env_file.display().to_string()]);
        }
        args.push(self.image.as_str().to_string());
        args.push(GUEST_INIT_PATH.to_string());
        args.extend(self.guest_command.iter().cloned());
        ProcessInvocation::new(self.tools.container.clone(), args)
    }

    /// Start a locked VM after verifying its configuration. Read the guest’s
    /// records with `container logs`.
    pub fn locked_start_vm_invocation(&self) -> ProcessInvocation {
        ProcessInvocation::new(
            self.tools.container.clone(),
            ["start".to_string(), self.names.vm.clone()],
        )
    }

    /// Inspect the stopped VM. Parse the output with
    /// [`LockedContainerShape`](crate::agent_vm_locked_start::LockedContainerShape).
    pub fn locked_verify_vm_invocation(&self) -> ProcessInvocation {
        ProcessInvocation::new(
            self.tools.container.clone(),
            ["inspect".to_string(), self.names.vm.clone()],
        )
    }

    /// Write the guest environment to a mode `0600` file, or return `None`
    /// for an empty environment. Keep the result until the command finishes.
    /// Dropping it deletes the file.
    pub(crate) fn create_guest_env_file(
        &self,
    ) -> Result<Option<TempGuestEnvFile>, GuestEnvironmentError> {
        if self.guest_env.is_empty() {
            return Ok(None);
        }
        TempGuestEnvFile::create(&self.guest_env).map(Some)
    }

    /// List the remaining steps for a locked session after
    /// [`Self::start_steps`]. They create and inspect the VM, boot it, check
    /// its firewall and wait for the initializer before releasing the
    /// workload.
    ///
    /// The release command in this list is for display only. Send the signal
    /// returned by
    /// [`AgentVmSessionStateStore::record_release_attempted`](crate::agent_vm_lifecycle::AgentVmSessionStateStore::record_release_attempted).
    pub fn locked_start_sequence(&self, env_file: Option<&Path>) -> Vec<LockedStartStep> {
        vec![
            LockedStartStep::CreateVm(self.locked_create_vm_invocation(env_file)),
            LockedStartStep::VerifyVm(self.locked_verify_vm_invocation()),
            LockedStartStep::StartVm(self.locked_start_vm_invocation()),
            LockedStartStep::InstallFinalFirewall(self.firewall_install_invocation(true)),
            LockedStartStep::AwaitGuestSecurityLocked(
                GuestLogChannel::new(&self.tools.container, &self.names.vm)
                    .probe()
                    .invocation
                    .clone(),
            ),
            LockedStartStep::ReleaseWorkload(ProcessInvocation::new(
                self.tools.container.clone(),
                [
                    "kill".to_string(),
                    "--signal".to_string(),
                    LOCKED_RELEASE_SIGNAL.to_string(),
                    self.names.vm.clone(),
                ],
            )),
        ]
    }

    fn start_vm_invocation_with_env_file(&self, env_file: Option<&Path>) -> ProcessInvocation {
        let mut args = self.base_container_argv("run", true);
        if self.ipv6_mode == Ipv6IsolationMode::Ipv4OnlyNoGuestIpv6 {
            args.extend(IPV4_ONLY_CAPABILITY_ARGV.map(str::to_string));
            args.extend(IPV4_ONLY_KERNEL_ARGV.map(str::to_string));
        }
        if let Some(env_file) = env_file {
            args.extend(["--env-file".to_string(), env_file.display().to_string()]);
        }
        args.push(self.image.as_str().to_string());
        if self.ipv6_mode == Ipv6IsolationMode::Ipv4OnlyNoGuestIpv6 {
            args.extend([
                "sh".to_string(),
                "-c".to_string(),
                IPV4_ONLY_PRELAUNCH_SCRIPT.to_string(),
                "writ-agent-vm-prelaunch".to_string(),
            ]);
        }
        args.extend(self.guest_command.iter().cloned());
        ProcessInvocation::new(self.tools.container.clone(), args)
    }

    pub(super) fn run_start_vm_invocation(&self) -> Result<(), StartFailure> {
        if self.guest_env.is_empty() {
            return self
                .start_vm_invocation_with_env_file(None)
                .run()
                .map_err(StartFailure::from);
        }
        let env_file = TempGuestEnvFile::create(&self.guest_env)?;
        // This relies on Apple Container consuming --env-file before
        // `container run -d` returns; the host-side temp file is deleted as soon
        // as the run command has accepted it.
        self.start_vm_invocation_with_env_file(Some(env_file.path()))
            .run()
            .map_err(StartFailure::from)
    }

    fn enforce_and_probe_guest_ipv6_invocation(&self) -> ProcessInvocation {
        ProcessInvocation::new(
            self.tools.container.clone(),
            [
                "exec".to_string(),
                self.names.vm.clone(),
                "sh".to_string(),
                "-c".to_string(),
                GUEST_IPV6_ENFORCE_AND_PROBE_SCRIPT.to_string(),
            ],
        )
    }

    fn release_guest_command_invocation(&self) -> ProcessInvocation {
        ProcessInvocation::new(
            self.tools.container.clone(),
            [
                "exec".to_string(),
                self.names.vm.clone(),
                "sh".to_string(),
                "-c".to_string(),
                "mkdir -p /run/writ-agent-vm && touch /run/writ-agent-vm/start".to_string(),
            ],
        )
    }
}
