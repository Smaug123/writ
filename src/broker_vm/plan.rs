//! Build the commands that create the networks, launch the broker VM and
//! inspect it once it’s running.

use super::*;

impl BrokerVmPlan {
    /// Plan the mounts and networks for a broker. Supply host paths for the
    /// staging, secrets and audit directories.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        session_id: SessionId,
        image: ContainerImage,
        internal_network: impl Into<String>,
        internal_cidr: Ipv4Cidr,
        resources: AgentVmResources,
        container_tool: impl Into<PathBuf>,
        staging_dir: impl Into<PathBuf>,
        secret_store_dir: impl Into<PathBuf>,
        audit_dir: impl Into<PathBuf>,
    ) -> Self {
        let mounts = vec![
            BrokerVmMount {
                source: staging_dir.into(),
                target: BROKER_VM_SESSION_DIR.to_string(),
                readonly: false,
            },
            BrokerVmMount {
                source: secret_store_dir.into(),
                target: BROKER_VM_SECRETS_DIR.to_string(),
                readonly: true,
            },
            BrokerVmMount {
                source: audit_dir.into(),
                target: BROKER_VM_AUDIT_DIR.to_string(),
                readonly: false,
            },
        ];
        Self {
            names: BrokerVmNames::for_session(session_id),
            image,
            internal_network: internal_network.into(),
            internal_cidr,
            resources,
            container_tool: container_tool.into(),
            mounts,
        }
    }

    /// Add a read-only mount for the host’s prebuilt Nix environment at
    /// [`BROKER_VM_PREWARM_DIR`]. Pass `None` to leave the plan unchanged.
    /// The caller checks that the host directory exists before requesting the
    /// mount.
    #[must_use]
    pub fn with_prewarm_cache_mount(mut self, host_prewarm_dir: Option<PathBuf>) -> Self {
        if let Some(source) = host_prewarm_dir {
            self.mounts.push(BrokerVmMount {
                source,
                target: BROKER_VM_PREWARM_DIR.to_string(),
                readonly: true,
            });
        }
        self
    }

    /// The VM and outbound network names for this session.
    pub fn names(&self) -> &BrokerVmNames {
        &self.names
    }

    // Keep the arguments limited to three file paths. Put new settings in the
    // versioned session file so an incompatible image can report its version
    // before trying to read them.
    fn broker_command(&self) -> Vec<String> {
        vec![
            "writd".to_string(),
            "broker".to_string(),
            "--config".to_string(),
            format!("{BROKER_VM_SESSION_DIR}/{CONFIG_FILE}"),
            "--session-spec".to_string(),
            format!("{BROKER_VM_SESSION_DIR}/{SESSION_SPEC_FILE}"),
            "--bearer-token-file".to_string(),
            format!("{BROKER_VM_SESSION_DIR}/{BEARER_TOKEN_FILE}"),
        ]
    }

    /// Create the internal network shared by the broker and agent. Start the
    /// broker first so this network exists when the agent joins it.
    pub fn create_internal_network_invocation(&self) -> ProcessInvocation {
        ProcessInvocation::new(
            self.container_tool.clone(),
            [
                "network".to_string(),
                "create".to_string(),
                "--internal".to_string(),
                "--subnet".to_string(),
                self.internal_cidr.to_string(),
                self.internal_network.clone(),
            ],
        )
    }

    /// Create the broker’s outbound network. The runtime chooses its subnet.
    pub fn create_egress_network_invocation(&self) -> ProcessInvocation {
        ProcessInvocation::new(
            self.container_tool.clone(),
            [
                "network".to_string(),
                "create".to_string(),
                self.names.egress_network.clone(),
            ],
        )
    }

    /// Launch the broker with both networks and the session’s mounts.
    pub fn run_invocation(&self) -> ProcessInvocation {
        let mut args = vec![
            "run".to_string(),
            "--name".to_string(),
            self.names.vm.clone(),
            "--network".to_string(),
            self.names.egress_network.clone(),
            "--network".to_string(),
            self.internal_network.clone(),
            "--cpus".to_string(),
            self.resources.cpus().to_string(),
            "--memory".to_string(),
            format!("{}m", self.resources.memory_mib()),
        ];
        for mount in BROKER_VM_TMPFS_MOUNTS {
            args.extend(["--tmpfs".to_string(), (*mount).to_string()]);
        }
        for mount in &self.mounts {
            args.extend(["--mount".to_string(), mount.to_mount_arg()]);
        }
        args.push("-d".to_string());
        args.push(self.image.as_str().to_string());
        // The outbound network goes first because the runtime uses it for the
        // default route. The script also removes any default route on the
        // internal network.
        args.extend([
            "sh".to_string(),
            "-c".to_string(),
            BROKER_VM_ROUTE_FIX_SCRIPT.to_string(),
            "writ-broker-route-fix".to_string(),
            self.internal_cidr.to_string(),
        ]);
        args.extend(self.broker_command());
        ProcessInvocation::new(self.container_tool.clone(), args)
    }

    /// Inspect the running broker to discover its address on the shared
    /// network.
    pub fn inspect_invocation(&self) -> ProcessInvocation {
        ProcessInvocation::new(
            self.container_tool.clone(),
            ["inspect".to_string(), self.names.vm.clone()],
        )
    }

    /// Request recent broker logs for diagnosing a failed start.
    pub fn logs_invocation(&self) -> ProcessInvocation {
        ProcessInvocation::new(
            self.container_tool.clone(),
            [
                "logs".to_string(),
                "-n".to_string(),
                BROKER_LOG_TAIL_LINES.to_string(),
                self.names.vm.clone(),
            ],
        )
    }

    /// The network the agent uses to reach this broker.
    pub fn internal_network(&self) -> &str {
        &self.internal_network
    }
}
