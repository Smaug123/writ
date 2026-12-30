//! Start and stop agent VMs with Apple’s `container` command. This runner
//! calls `writ-agent-vm-pf-helper` for operations that require root.

use std::path::PathBuf;

use clap::{Args, Parser, Subcommand, ValueEnum};
use writ::agent_vm_lifecycle::{
    AgentVmResources, AgentVmSessionPlan, AgentVmSessionState, AgentVmSessionStateStore,
    AgentVmSessionStopPlan, AgentVmStartInvocation, AgentVmToolPaths, BrokerPlacement,
    ConfiguredIpv6Profile, ContainerImage, Ipv6IsolationMode, ProcessInvocation,
    default_agent_vm_state_dir, start_agent_vm_session, start_managed_agent_vm_session,
    stop_agent_vm_session, stop_managed_agent_vm_session,
};
use writ::agent_vm_locked_admission::{LockedV1ProbePlan, admit_on_this_host};
use writ::broker_vm::{BrokerVmNames, broker_vm_removal_invocations};
use writ::core::{
    AgentNetworkPool, BrokerPort, BrokerPortRange, BrokerPorts, Ipv4Cidr, Ipv6Cidr, SessionId,
};

#[derive(Parser)]
#[command(name = "writ-agent-vm-runner", about = "Start and stop writ agent VMs")]
struct Cli {
    /// Path to Apple’s container command.
    #[arg(long, default_value = "container", env = "WRIT_CONTAINER")]
    container: PathBuf,

    /// Path to sudo.
    #[arg(long, default_value = "sudo", env = "WRIT_SUDO")]
    sudo: PathBuf,

    /// Path to writ-agent-vm-pf-helper. Defaults to the copy beside this
    /// runner.
    #[arg(long, env = "WRIT_AGENT_VM_PF_HELPER")]
    pf_helper: Option<PathBuf>,

    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Set up a network and firewall and start the agent VM.
    ///
    /// Keep the session ID, network settings and IPv6 mode for the stop
    /// command. To save them automatically, use managed-start.
    Start(StartArgs),
    /// Remove the VM and clean up the network and firewall it owns.
    Stop(StopArgs),
    /// Start a VM and save the details needed to stop it.
    ManagedStart(ManagedStartArgs),
    /// Stop a VM using its saved session details.
    ManagedStop(ManagedStopArgs),
}

#[derive(Args)]
struct StartArgs {
    #[command(flatten)]
    session: SessionArgs,

    /// Port the VM may use to reach the broker. Repeat for each port.
    #[arg(long = "broker-port", required = true)]
    broker_ports: Vec<u16>,

    /// Lowest permitted broker port, inclusive.
    #[arg(long, default_value_t = 49152)]
    broker_port_min: u16,

    /// Highest permitted broker port, inclusive.
    #[arg(long, default_value_t = 65535)]
    broker_port_max: u16,

    /// OCI image to run.
    #[arg(long, default_value = "alpine:latest")]
    image: String,

    /// VM CPU count.
    #[arg(long, default_value_t = 1)]
    cpus: u16,

    /// VM memory in MiB.
    #[arg(long, default_value_t = 512)]
    memory_mib: u32,

    /// Which IPv6 checks must pass before the guest command runs.
    #[arg(long, value_enum, default_value = "dual-stack-required")]
    ipv6_mode: Ipv6ModeArg,

    /// Print the planned commands without running them. For the locked
    /// profile, only the initial host checks can be predicted.
    #[arg(long)]
    dry_run: bool,

    /// Command to run in the VM. Put -- before the command and its arguments.
    #[arg(last = true)]
    guest_command: Vec<String>,
}

#[derive(Args)]
struct StopArgs {
    #[command(flatten)]
    session: SessionArgs,

    /// IPv6 isolation mode used when the session was started.
    #[arg(long, value_enum)]
    ipv6_mode: Ipv6ModeArg,

    /// Where the broker ran. A session with a separate broker VM shares that
    /// broker’s network, so stop removes only the agent VM.
    #[arg(long, value_enum, default_value = "host")]
    broker_placement: BrokerPlacementArg,

    /// Print the cleanup commands without running them.
    #[arg(long)]
    dry_run: bool,
}

#[derive(Args)]
struct ManagedStartArgs {
    #[command(flatten)]
    start: StartArgs,

    /// Directory in which to save session details for managed-stop.
    #[arg(long, env = "WRIT_AGENT_VM_STATE_DIR")]
    state_dir: Option<PathBuf>,
}

#[derive(Args)]
struct ManagedStopArgs {
    /// UUID printed by managed-start.
    #[arg(long)]
    session_id: String,

    /// Directory where managed-start saved the session details.
    #[arg(long, env = "WRIT_AGENT_VM_STATE_DIR")]
    state_dir: Option<PathBuf>,

    /// Read the saved session and print the cleanup commands without running
    /// them.
    #[arg(long)]
    dry_run: bool,
}

#[derive(Args)]
struct SessionArgs {
    /// UUID used to name the VM, its network and its firewall rules.
    #[arg(long)]
    session_id: String,

    /// IPv4 address pool managed by the broker.
    #[arg(long)]
    ipv4_pool: String,

    /// IPv6 address pool managed by the broker.
    #[arg(long)]
    ipv6_pool: String,

    /// Which subnet to allocate from each pool for this session.
    #[arg(long)]
    subnet_index: u16,
}

#[derive(Copy, Clone, Debug, Eq, PartialEq, ValueEnum)]
enum Ipv6ModeArg {
    /// Require the runtime to report the planned IPv6 subnet.
    DualStackRequired,
    /// Start the guest command only after checking that the guest has no
    /// routable IPv6.
    Ipv4OnlyNoGuestIpv6,
    /// Require a verified host and guest image for locked IPv4-only
    /// operation. The shipped list of verified platforms is empty.
    Ipv4OnlyLockedV1,
}

impl From<Ipv6ModeArg> for ConfiguredIpv6Profile {
    fn from(value: Ipv6ModeArg) -> Self {
        match value {
            Ipv6ModeArg::DualStackRequired => Self::DualStackRequired,
            Ipv6ModeArg::Ipv4OnlyNoGuestIpv6 => Self::Ipv4OnlyNoGuestIpv6,
            Ipv6ModeArg::Ipv4OnlyLockedV1 => Self::Ipv4OnlyLockedV1,
        }
    }
}

impl Ipv6ModeArg {
    /// Recover the mode used for an existing session. Cleanup must remain
    /// possible even when that mode is no longer available for new sessions.
    fn started_in(self) -> Result<Ipv6IsolationMode, String> {
        match self {
            Self::DualStackRequired => Ok(Ipv6IsolationMode::DualStackRequired),
            Self::Ipv4OnlyNoGuestIpv6 => Ok(Ipv6IsolationMode::Ipv4OnlyNoGuestIpv6),
            Self::Ipv4OnlyLockedV1 => Err(
                "no session has ever been started with ipv6-mode = ipv4-only-locked-v1, so \
                 there is nothing to stop under it"
                    .to_string(),
            ),
        }
    }
}

#[derive(Copy, Clone, Debug, Eq, PartialEq, ValueEnum)]
enum BrokerPlacementArg {
    /// The broker ran on the host.
    Host,
    /// The broker ran in a separate VM.
    Vm,
}

impl From<BrokerPlacementArg> for BrokerPlacement {
    fn from(value: BrokerPlacementArg) -> Self {
        match value {
            BrokerPlacementArg::Host => Self::Host,
            BrokerPlacementArg::Vm => Self::Vm,
        }
    }
}

#[tokio::main(flavor = "current_thread")]
async fn main() {
    if let Err(e) = run().await {
        eprintln!("error: {e}");
        std::process::exit(1);
    }
}

// Only the host checks need an async runtime. They run one at a time.
async fn run() -> Result<(), Box<dyn std::error::Error>> {
    writ::telemetry::init("warn")?;
    let cli = Cli::parse();
    let tools = AgentVmToolPaths::new(
        cli.container,
        cli.pf_helper.unwrap_or_else(default_pf_helper_path),
        cli.sudo,
    );

    match cli.cmd {
        Cmd::Start(args) => {
            if args.dry_run {
                // Even checking whether a host supports the locked profile
                // runs commands.
                print_start_dry_run(args, &tools).await?;
            } else {
                let plan = build_start_plan(args, tools).await?;
                // The start routine checks for existing VMs and networks
                // before creating anything it might later have to remove.
                start_agent_vm_session(&plan)?;
                println!("session_id={}", plan.session_id());
                println!("network={}", plan.names().network());
                println!("vm={}", plan.names().vm());
                for url in plan.broker_urls() {
                    println!("broker_url={}", url.as_str());
                }
            }
        }
        Cmd::Stop(args) => {
            let dry_run = args.dry_run;
            let plan = build_stop_plan(args, tools)?;
            if dry_run {
                print_invocations(&plan.stop_invocations());
            } else {
                stop_agent_vm_session(&plan)?;
            }
        }
        Cmd::ManagedStart(args) => {
            let state_dir = args.state_dir;
            if args.start.dry_run {
                print_start_dry_run(args.start, &tools).await?;
            } else {
                let plan = build_start_plan(args.start, tools).await?;
                let state_dir = resolve_state_dir(state_dir)?;
                let store = AgentVmSessionStateStore::new(state_dir);
                let state = start_managed_agent_vm_session(&store, &plan)?;
                println!("session_id={}", state.session_id());
                println!("network={}", state.names().network());
                println!("vm={}", state.names().vm());
                for url in state.broker_urls() {
                    println!("broker_url={}", url.as_str());
                }
            }
        }
        Cmd::ManagedStop(args) => {
            let dry_run = args.dry_run;
            let session_id = parse_session_id(&args.session_id)?;
            let state_dir = resolve_state_dir(args.state_dir)?;
            let store = AgentVmSessionStateStore::new(state_dir);
            if dry_run {
                let state = store.load(session_id)?;
                print_invocations(&managed_stop_dry_run_invocations(&state, tools));
            } else {
                stop_managed_agent_vm_session(&store, session_id, tools)?;
            }
        }
    }
    Ok(())
}

fn resolve_state_dir(state_dir: Option<PathBuf>) -> Result<PathBuf, Box<dyn std::error::Error>> {
    Ok(match state_dir {
        Some(path) => path,
        None => default_agent_vm_state_dir()?,
    })
}

/// Preview the commands a start would run. For the locked profile the result
/// of the host checks determines the remaining steps, so the preview ends
/// with those checks.
async fn print_start_dry_run(
    args: StartArgs,
    tools: &AgentVmToolPaths,
) -> Result<(), Box<dyn std::error::Error>> {
    let profile = ConfiguredIpv6Profile::from(args.ipv6_mode);
    if profile.is_decided_by_the_host() {
        let image = ContainerImage::new(args.image)?;
        let probes = LockedV1ProbePlan::for_host(tools, &image);
        print_invocations(&probes.probes().map(|probe| probe.invocation.clone()));
        return Ok(());
    }
    let plan = build_start_plan(args, tools.clone()).await?;
    print_start_invocations(&plan.start_invocations());
    Ok(())
}

async fn build_start_plan(
    args: StartArgs,
    tools: AgentVmToolPaths,
) -> Result<AgentVmSessionPlan, Box<dyn std::error::Error>> {
    let parsed = parse_session(&args.session)?;
    let image = ContainerImage::new(args.image)?;
    // Use the same host checks and platform list as writd. Passing those
    // checks alone doesn’t let a start without saved state release a locked
    // guest.
    let admitted =
        admit_on_this_host(ConfiguredIpv6Profile::from(args.ipv6_mode), &tools, &image).await?;
    let broker_ports = BrokerPorts::new(
        args.broker_ports
            .into_iter()
            .map(BrokerPort::new)
            .collect::<Result<Vec<_>, _>>()?,
    )?;
    let broker_port_range = BrokerPortRange::new(args.broker_port_min, args.broker_port_max)?;
    Ok(AgentVmSessionPlan::new(
        parsed.session_id,
        parsed.pool,
        args.session.subnet_index,
        broker_ports,
        broker_port_range,
        // The plan needs the selected mode. Only the daemon’s locked startup
        // path also uses the image digest.
        admitted.ipv6_mode(),
        image,
        args.guest_command,
        AgentVmResources::new(args.cpus, args.memory_mib)?,
        tools,
    )?)
}

fn build_stop_plan(
    args: StopArgs,
    tools: AgentVmToolPaths,
) -> Result<AgentVmSessionStopPlan, Box<dyn std::error::Error>> {
    let parsed = parse_session(&args.session)?;
    Ok(AgentVmSessionStopPlan::new(
        parsed.session_id,
        parsed.pool,
        args.session.subnet_index,
        args.ipv6_mode.started_in()?,
        args.broker_placement.into(),
        tools,
    )?)
}

struct ParsedSession {
    session_id: SessionId,
    pool: AgentNetworkPool,
}

fn parse_session(args: &SessionArgs) -> Result<ParsedSession, Box<dyn std::error::Error>> {
    let session_id = parse_session_id(&args.session_id)?;
    let ipv4_pool = args.ipv4_pool.parse::<Ipv4Cidr>()?;
    let ipv6_pool = args.ipv6_pool.parse::<Ipv6Cidr>()?;
    Ok(ParsedSession {
        session_id,
        pool: AgentNetworkPool::new(ipv4_pool, ipv6_pool)?,
    })
}

fn parse_session_id(raw: &str) -> Result<SessionId, Box<dyn std::error::Error>> {
    raw.parse()
        .map_err(|e| format!("invalid session ID: {e}").into())
}

/// List the cleanup commands for this saved session, including any broker VM
/// it owns.
fn managed_stop_dry_run_invocations(
    state: &AgentVmSessionState,
    tools: AgentVmToolPaths,
) -> Vec<ProcessInvocation> {
    // The container tool is needed after `to_stop_plan` consumes `tools`.
    let container = tools.container().to_path_buf();
    let mut invocations = state.to_stop_plan(tools).stop_invocations();
    if state.broker_placement() == BrokerPlacement::Vm {
        let names = BrokerVmNames::for_session(state.session_id());
        invocations.extend(broker_vm_removal_invocations(
            &container,
            &names,
            state.names().network(),
        ));
    }
    invocations
}

fn print_invocations(invocations: &[ProcessInvocation]) {
    for invocation in invocations {
        println!("{}", invocation.display_shell());
    }
}

fn print_start_invocations(invocations: &[AgentVmStartInvocation]) {
    for invocation in invocations {
        println!("{}", invocation.display_shell());
    }
}

fn default_pf_helper_path() -> PathBuf {
    std::env::current_exe()
        .ok()
        .and_then(|path| {
            path.parent()
                .map(|parent| parent.join("writ-agent-vm-pf-helper"))
        })
        .unwrap_or_else(|| PathBuf::from("writ-agent-vm-pf-helper"))
}

#[cfg(test)]
mod tests {
    use clap::error::ErrorKind;

    use super::*;
    use std::os::unix::fs::PermissionsExt;
    use writ::agent_vm_locked_admission::{LockedV1Fact, LockedV1Refused};

    #[test]
    fn stop_requires_explicit_ipv6_mode() {
        let err = match Cli::try_parse_from([
            "writ-agent-vm-runner",
            "stop",
            "--session-id",
            "51b8fd0f-6c10-454c-b0e6-7df1d60e2e6d",
            "--ipv4-pool",
            "192.168.0.0/16",
            "--ipv6-pool",
            "fd83:b6f2:e57::/48",
            "--subnet-index",
            "252",
        ]) {
            Ok(_) => panic!("stop parsed without explicit IPv6 mode"),
            Err(err) => err,
        };
        assert_eq!(err.kind(), ErrorKind::MissingRequiredArgument);
    }

    fn start_args(ipv6_mode: &str) -> StartArgs {
        let cli = Cli::try_parse_from([
            "writ-agent-vm-runner",
            "start",
            "--session-id",
            "51b8fd0f-6c10-454c-b0e6-7df1d60e2e6d",
            "--ipv4-pool",
            "192.168.0.0/16",
            "--ipv6-pool",
            "fd83:b6f2:e57::/48",
            "--subnet-index",
            "252",
            "--broker-port",
            "51375",
            "--image",
            "alpine:latest",
            "--ipv6-mode",
            ipv6_mode,
            // The ipv4-only preflight requires an explicit guest command, so
            // supply one here: these tests are about admission, and a plan that
            // failed for want of a command would not tell us about it.
            "--",
            "sleep",
            "600",
        ])
        .expect("start args parse");
        match cli.cmd {
            Cmd::Start(args) => args,
            Cmd::Stop(_) | Cmd::ManagedStart(_) | Cmd::ManagedStop(_) => {
                panic!("expected start command")
            }
        }
    }

    /// Tool paths that cannot resolve to anything, absolute so no `PATH` on
    /// any host can make them.
    ///
    /// Bare names would be resolved through `PATH`, which on a configured
    /// development machine finds the real `container` and the real helper —
    /// and then what the admission probes read is a fact about the machine
    /// running the test. A required gate must not depend on that.
    fn tools() -> AgentVmToolPaths {
        AgentVmToolPaths::new(
            "/nonexistent/writ-test/container",
            "/nonexistent/writ-test/writ-agent-vm-pf-helper",
            "/nonexistent/writ-test/sudo",
        )
    }

    /// This binary is a second front door onto the same machinery, and a
    /// profile this host has no proof record for must not acquire one
    /// through it.
    ///
    /// Parity with the daemon is structural rather than asserted: there is
    /// one `admit_on_this_host`, and both doors are it. What is asserted here
    /// is that this door goes through it — the refusal is the one
    /// `LockedV1Refused` words, not a sentence of this binary's own.
    ///
    /// The refusal is checked by its *type*, not by its wording: the claim is
    /// that this door hands back what the shared one produced, and a
    /// `LockedV1Refused` is that. Which fact it names depends on what the
    /// host's tools do — see [`tools`], whose paths make sure that is not the
    /// host's business either.
    #[tokio::test]
    async fn starting_under_an_unproven_profile_is_refused_here_too() {
        let err = build_start_plan(start_args("ipv4-only-locked-v1"), tools())
            .await
            .expect_err("a profile with no proof record must not start a session");
        let refused = err
            .downcast::<LockedV1Refused>()
            .expect("the runner refuses in the shared vocabulary, not one of its own");
        assert_eq!(
            refused.fact(),
            LockedV1Fact::HelperProtocol,
            "a helper that cannot be spawned is the first fact that cannot be read"
        );

        // The profiles decided on their spelling still admit, and reach no
        // probe on the way.
        for mode in ["dual-stack-required", "ipv4-only-no-guest-ipv6"] {
            build_start_plan(start_args(mode), tools())
                .await
                .unwrap_or_else(|e| panic!("{mode}: {e}"));
        }
    }

    /// `--dry-run` runs nothing — including the admission it would otherwise
    /// have to run before it knew what to print.
    ///
    /// The flag's promise is that it prints commands instead of running them,
    /// and for the locked profile the decision about whether there is a start
    /// at all *is* five commands. So the preview is those commands, and the
    /// test that matters is the negative one: the tools were never invoked.
    #[tokio::test]
    async fn a_dry_run_runs_nothing_whichever_profile_decides_it() {
        let dir = tempfile::tempdir().unwrap();
        let ran = dir.path().join("ran.log");
        let tool = dir.path().join("tool");
        std::fs::write(
            &tool,
            format!(
                "#!/bin/sh\nprintf '%s\\n' \"$*\" >> '{}'\nexit 0\n",
                ran.display()
            ),
        )
        .unwrap();
        std::fs::set_permissions(&tool, std::fs::Permissions::from_mode(0o700)).unwrap();
        let tools = AgentVmToolPaths::new(&tool, &tool, &tool);

        for mode in [
            "ipv4-only-locked-v1",
            "ipv4-only-no-guest-ipv6",
            "dual-stack-required",
        ] {
            print_start_dry_run(start_args(mode), &tools)
                .await
                .unwrap_or_else(|e| panic!("{mode}: {e}"));
            assert!(
                !ran.exists(),
                "{mode}: a dry run must run nothing, and ran {:?}",
                std::fs::read_to_string(&ran)
            );
        }
    }

    /// Stopping is a separate question from starting: `stop` is *told* which
    /// mode a session was started in, so it must accept every mode a session
    /// can be running in, whatever the admitted set is now.
    #[test]
    fn stopping_a_legacy_session_is_still_possible() {
        assert_eq!(
            Ipv6ModeArg::Ipv4OnlyNoGuestIpv6.started_in(),
            Ok(Ipv6IsolationMode::Ipv4OnlyNoGuestIpv6)
        );
        assert_eq!(
            Ipv6ModeArg::DualStackRequired.started_in(),
            Ok(Ipv6IsolationMode::DualStackRequired)
        );
        // Nothing was ever started in it, so there is nothing to stop.
        assert!(Ipv6ModeArg::Ipv4OnlyLockedV1.started_in().is_err());
    }

    #[test]
    fn stop_accepts_explicit_ipv6_mode() {
        let cli = Cli::try_parse_from([
            "writ-agent-vm-runner",
            "stop",
            "--session-id",
            "51b8fd0f-6c10-454c-b0e6-7df1d60e2e6d",
            "--ipv4-pool",
            "192.168.0.0/16",
            "--ipv6-pool",
            "fd83:b6f2:e57::/48",
            "--subnet-index",
            "252",
            "--ipv6-mode",
            "ipv4-only-no-guest-ipv6",
        ])
        .unwrap();
        match cli.cmd {
            Cmd::Stop(args) => assert_eq!(args.ipv6_mode, Ipv6ModeArg::Ipv4OnlyNoGuestIpv6),
            Cmd::Start(_) | Cmd::ManagedStart(_) | Cmd::ManagedStop(_) => {
                panic!("expected stop command")
            }
        }
    }

    fn managed_state(placement: BrokerPlacement) -> (tempfile::TempDir, AgentVmSessionState) {
        let dir = tempfile::tempdir().unwrap();
        let store = AgentVmSessionStateStore::new(dir.path().join("state"));
        let pool = AgentNetworkPool::new(
            Ipv4Cidr::new("192.168.0.0".parse().unwrap(), 16).unwrap(),
            Ipv6Cidr::new("fd83:b6f2:e57::".parse().unwrap(), 48).unwrap(),
        )
        .unwrap();
        let plan = AgentVmSessionPlan::new_with_guest_env(
            "51b8fd0f-6c10-454c-b0e6-7df1d60e2e6d".parse().unwrap(),
            pool,
            252,
            BrokerPorts::new([BrokerPort::new(50000).unwrap()]).unwrap(),
            BrokerPortRange::new(49152, 65535).unwrap(),
            Ipv6IsolationMode::Ipv4OnlyNoGuestIpv6,
            placement,
            ContainerImage::new("alpine:latest").unwrap(),
            Vec::new(),
            vec!["sleep".into(), "600".into()],
            AgentVmResources::new(1, 512).unwrap(),
            AgentVmToolPaths::new("container", "pf", "sudo"),
        )
        .unwrap();
        let state = store.create_starting(&plan).unwrap();
        (dir, state)
    }

    fn dry_run_lines(state: &AgentVmSessionState) -> Vec<String> {
        managed_stop_dry_run_invocations(
            state,
            AgentVmToolPaths::new("/usr/local/bin/container", "pf", "sudo"),
        )
        .iter()
        .map(|invocation| invocation.args_lossy().join(" "))
        .collect()
    }

    #[test]
    fn managed_stop_dry_run_includes_broker_teardown_for_vm_placement() {
        let (_dir, state) = managed_state(BrokerPlacement::Vm);
        let id = state.session_id();
        let lines = dry_run_lines(&state);
        // The real vm managed stop reaps the broker VM and both broker-owned
        // networks; the dry run must list them.
        for expected in [
            format!("rm -f writ-broker-vm-{id}"),
            format!("network rm writ-broker-egress-{id}"),
            format!("network rm writ-agent-net-{id}"),
        ] {
            assert!(
                lines.iter().any(|line| line == &expected),
                "dry run missing {expected:?}: {lines:?}"
            );
        }
    }

    #[test]
    fn managed_stop_dry_run_omits_broker_teardown_for_host_placement() {
        let (_dir, state) = managed_state(BrokerPlacement::Host);
        let lines = dry_run_lines(&state);
        assert!(
            !lines.iter().any(|line| line.contains("writ-broker-vm-")),
            "host dry run must not list broker VM teardown: {lines:?}"
        );
    }

    #[test]
    fn managed_stop_requires_only_session_id_for_cleanup_scope() {
        let cli = Cli::try_parse_from([
            "writ-agent-vm-runner",
            "managed-stop",
            "--session-id",
            "51b8fd0f-6c10-454c-b0e6-7df1d60e2e6d",
        ])
        .unwrap();
        match cli.cmd {
            Cmd::ManagedStop(args) => {
                assert_eq!(args.session_id, "51b8fd0f-6c10-454c-b0e6-7df1d60e2e6d");
            }
            Cmd::Start(_) | Cmd::Stop(_) | Cmd::ManagedStart(_) => {
                panic!("expected managed-stop command")
            }
        }
    }
}
