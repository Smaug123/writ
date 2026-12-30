//! Manage the macOS packet filter (PF) rules for one agent VM session. This
//! helper runs as root and checks the requested subnets and broker ports
//! against `/etc/writ/agent-vm-pf-policy.json`.

use std::net::Ipv4Addr;
use std::path::Path;

use clap::{Args, Parser, Subcommand};
use writ::agent_vm_firewall::{
    DenyGuestIpv6, SessionCounterQuery, SessionFirewallRemoval, SessionFirewallSpec,
    SessionFirewallTools, install_session_firewall, pf_preflight, read_session_counters,
    remove_session_firewall,
};
use writ::agent_vm_pf_helper_policy::{
    PF_HELPER_POLICY_PATH, PF_HELPER_POLICY_REQUIRED_OWNER, PfHelperPolicy, load_pf_helper_policy,
};
use writ::agent_vm_pf_helper_protocol::{
    PfHelperCountersDoc, PfHelperInstallReportDoc, PfHelperPreflightDoc, PfHelperProtocolDoc,
};
use writ::core::{BrokerPort, BrokerPorts, Ipv4Cidr, Ipv6Cidr, SessionId};

// A caller can run this helper with sudo. Keep both executable paths and the
// policy location fixed so the caller can’t choose what runs as root or which
// limits apply.
const SYSTEM_PFCTL: &str = "/sbin/pfctl";
const SYSTEM_IFCONFIG: &str = "/sbin/ifconfig";

#[derive(Parser)]
#[command(
    name = "writ-agent-vm-pf-helper",
    about = "Manage PF rules for agent VMs"
)]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Print the protocol name and version as JSON.
    ///
    /// This command reads no policy file and runs no system tools.
    ProtocolVersion,
    /// Report the host’s PF settings and policy limits as JSON without
    /// changing them.
    ///
    /// The report covers whether PF is enabled, where the session anchor
    /// appears in the filter rules, and whether translation rules pass
    /// packets directly. The policy file must be readable and valid.
    Preflight,
    /// Check the session against policy and install its PF rules.
    ///
    /// The helper reads the rules back to check the installation. On success
    /// it prints the anchor, interfaces and last completed step as JSON. On
    /// failure it names the failed step on stderr and exits with a nonzero
    /// status.
    Install(InstallArgs),
    /// Remove the session’s PF rules and matching live connections.
    Remove(RemoveArgs),
    /// Read the session’s PF counters by rule label and interface.
    ///
    /// The helper checks the session against policy and prints a JSON report
    /// without changing the firewall.
    Counters(CountersArgs),
}

#[derive(Args)]
struct InstallArgs {
    #[command(flatten)]
    session: SessionNetworkArgs,

    /// Broker port the VM may use. Repeat for each port. All ports must be
    /// within the range in the policy file.
    #[arg(long = "broker-port", required = true)]
    broker_ports: Vec<u16>,

    /// IPv4 address the VM may reach on the broker ports. Defaults to the
    /// subnet gateway for a host broker.
    #[arg(long)]
    broker_host: Option<String>,

    /// Replace the initial rules with rules for the running VM’s interfaces.
    ///
    /// Allow only IPv4 traffic to the specified broker address and ports.
    /// Block all other IPv4 traffic and all IPv6 traffic. The helper checks
    /// that the VM’s bridge and its members agree before and after
    /// installation. Requires a running VM and conflicts with --ipv6-cidr.
    #[arg(long)]
    deny_guest_ipv6: bool,
}

#[derive(Args)]
struct RemoveArgs {
    #[command(flatten)]
    session: SessionNetworkArgs,
}

#[derive(Args)]
struct CountersArgs {
    #[command(flatten)]
    session: SessionNetworkArgs,
}

#[derive(Args)]
struct SessionNetworkArgs {
    /// UUID that identifies this session’s PF anchor.
    #[arg(long)]
    session_id: String,

    /// IPv4 subnet for the session. Supply a /24 inside the policy’s IPv4
    /// pool.
    #[arg(long)]
    ipv4_cidr: String,

    /// Optional IPv6 prefix for the session. Supply a /64 inside the policy’s
    /// IPv6 pool.
    #[arg(long)]
    ipv6_cidr: Option<String>,
}

fn main() {
    if let Err(e) = run() {
        eprintln!("error: {e}");
        std::process::exit(1);
    }
}

// Production uses the fixed tools and policy. Tests substitute temporary
// files here without exposing those options through the command line.
#[derive(Copy, Clone)]
struct Helper<'a> {
    tools: SessionFirewallTools<'a>,
    policy_path: &'a Path,
    policy_owner: u32,
}

impl Helper<'_> {
    fn policy(&self) -> Result<PfHelperPolicy, Box<dyn std::error::Error>> {
        Ok(load_pf_helper_policy(self.policy_path, self.policy_owner)?)
    }
}

fn run() -> Result<(), Box<dyn std::error::Error>> {
    writ::telemetry::init("warn")?;
    let cli = Cli::parse();
    let helper = Helper {
        tools: SessionFirewallTools {
            pfctl: Path::new(SYSTEM_PFCTL),
            ifconfig: Path::new(SYSTEM_IFCONFIG),
        },
        policy_path: Path::new(PF_HELPER_POLICY_PATH),
        policy_owner: PF_HELPER_POLICY_REQUIRED_OWNER,
    };
    if let Some(line) = execute(cli.cmd, helper)? {
        println!("{line}");
    }
    Ok(())
}

/// Interpret one command. Returns the single line to print on success, if any.
fn execute(cmd: Cmd, helper: Helper<'_>) -> Result<Option<String>, Box<dyn std::error::Error>> {
    match cmd {
        Cmd::ProtocolVersion => Ok(Some(PfHelperProtocolDoc::current().render())),
        Cmd::Preflight => {
            let policy = helper.policy()?;
            let report = pf_preflight(helper.tools.pfctl)?;
            Ok(Some(PfHelperPreflightDoc::new(report, policy).render()))
        }
        Cmd::Install(args) => {
            let policy = helper.policy()?;
            let parsed = parse_session_network(&args.session)?;
            let broker_ports = BrokerPorts::new(
                args.broker_ports
                    .into_iter()
                    .map(BrokerPort::new)
                    .collect::<Result<Vec<_>, _>>()?,
            )?;
            let broker_host = args
                .broker_host
                .as_deref()
                .map(|raw| raw.parse::<Ipv4Addr>())
                .transpose()
                .map_err(|e| format!("invalid --broker-host: {e}"))?;
            // The deny interfaces are discovered by the library, from the
            // pool-validated session gateway — the privileged boundary never
            // trusts caller-supplied interface names, and the discovery tool is
            // a fixed, root-owned system path. The agent's own vmenet must have
            // attached, so require its member: host placement has one (the
            // agent's), vm placement shares the bridge with the broker VM, so
            // require two (the broker's plus the agent's). `--broker-host` is
            // set exactly for vm placement, so it distinguishes the two.
            let deny_guest_ipv6 = args.deny_guest_ipv6.then_some(DenyGuestIpv6 {
                min_members: if broker_host.is_some() { 2 } else { 1 },
            });
            let spec = SessionFirewallSpec::new(
                parsed.session_id,
                policy.pool(),
                parsed.ipv4,
                parsed.ipv6,
                broker_ports,
                policy.broker_port_range(),
                broker_host,
                deny_guest_ipv6,
            )?;
            let report = install_session_firewall(helper.tools, &spec)?;
            Ok(Some(PfHelperInstallReportDoc::verified(&report).render()))
        }
        Cmd::Remove(args) => {
            let policy = helper.policy()?;
            let parsed = parse_session_network(&args.session)?;
            let removal = SessionFirewallRemoval::new(
                parsed.session_id,
                policy.pool(),
                parsed.ipv4,
                parsed.ipv6,
            )?;
            remove_session_firewall(helper.tools.pfctl, &removal)?;
            Ok(None)
        }
        Cmd::Counters(args) => {
            let policy = helper.policy()?;
            let parsed = parse_session_network(&args.session)?;
            let query = SessionCounterQuery::new(
                parsed.session_id,
                policy.pool(),
                parsed.ipv4,
                parsed.ipv6,
            )?;
            let snapshot = read_session_counters(helper.tools.pfctl, &query)?;
            Ok(Some(
                PfHelperCountersDoc::new(parsed.session_id, snapshot).render(),
            ))
        }
    }
}

struct ParsedSessionNetwork {
    session_id: SessionId,
    ipv4: Ipv4Cidr,
    ipv6: Option<Ipv6Cidr>,
}

fn parse_session_network(
    args: &SessionNetworkArgs,
) -> Result<ParsedSessionNetwork, Box<dyn std::error::Error>> {
    let session_id: SessionId = args
        .session_id
        .parse()
        .map_err(|e| format!("invalid session ID: {e}"))?;
    let ipv4 = args
        .ipv4_cidr
        .parse::<Ipv4Cidr>()
        .map_err(|e| format!("invalid --ipv4-cidr: {e}"))?;
    let ipv6 = args
        .ipv6_cidr
        .as_deref()
        .map(|raw| {
            raw.parse::<Ipv6Cidr>()
                .map_err(|e| format!("invalid --ipv6-cidr: {e}"))
        })
        .transpose()?;
    Ok(ParsedSessionNetwork {
        session_id,
        ipv4,
        ipv6,
    })
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt;
    use std::path::PathBuf;

    use clap::error::ErrorKind;
    use writ::agent_vm_firewall::SessionAnchorPlacement;
    use writ::core::{AgentNetworkPool, BrokerPortRange};

    use super::*;

    /// A stand-in for `pfctl`/`ifconfig` that appends every argument vector it
    /// is invoked with to a log beside itself, answers `-s info` as an enabled
    /// PF, and otherwise succeeds silently.
    fn write_recorder(dir: &Path, name: &str) -> (PathBuf, PathBuf) {
        let path = dir.join(name);
        let log = dir.join(format!("{name}.calls"));
        std::fs::write(
            &path,
            format!(
                "#!/bin/sh\nprintf '%s\\n' \"$*\" >> '{}'\n\
                 [ \"$*\" = '-s info' ] && printf 'Status: Enabled for 0 days 00:00:01\\n'\n\
                 exit 0\n",
                log.display()
            ),
        )
        .unwrap();
        let mut perms = std::fs::metadata(&path).unwrap().permissions();
        perms.set_mode(0o700);
        std::fs::set_permissions(&path, perms).unwrap();
        (path, log)
    }

    fn recorded_calls(log: &Path) -> Vec<String> {
        std::fs::read_to_string(log)
            .unwrap_or_default()
            .lines()
            .map(str::to_string)
            .collect()
    }

    fn policy() -> PfHelperPolicy {
        PfHelperPolicy::new(
            AgentNetworkPool::new(
                "10.200.0.0/16".parse().unwrap(),
                "fd00:7772:6974::/48".parse().unwrap(),
            )
            .unwrap(),
            BrokerPortRange::new(49152, 65535).unwrap(),
        )
    }

    /// A private directory holding the recorders and, unless `policy` is
    /// `None`, a policy file owned by this test's user.
    struct Fixture {
        dir: tempfile::TempDir,
        pfctl: PathBuf,
        pfctl_log: PathBuf,
        ifconfig: PathBuf,
        ifconfig_log: PathBuf,
        policy_path: PathBuf,
    }

    impl Fixture {
        fn new(policy: Option<PfHelperPolicy>) -> Self {
            let dir = tempfile::tempdir().unwrap();
            std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
            let (pfctl, pfctl_log) = write_recorder(dir.path(), "pfctl");
            let (ifconfig, ifconfig_log) = write_recorder(dir.path(), "ifconfig");
            let policy_path = dir.path().join("agent-vm-pf-policy.json");
            if let Some(policy) = policy {
                std::fs::write(&policy_path, policy.render()).unwrap();
                std::fs::set_permissions(&policy_path, std::fs::Permissions::from_mode(0o644))
                    .unwrap();
            }
            Self {
                dir,
                pfctl,
                pfctl_log,
                ifconfig,
                ifconfig_log,
                policy_path,
            }
        }

        fn helper(&self) -> Helper<'_> {
            Helper {
                tools: SessionFirewallTools {
                    pfctl: &self.pfctl,
                    ifconfig: &self.ifconfig,
                },
                policy_path: &self.policy_path,
                // SAFETY: getuid has no preconditions and cannot fail.
                policy_owner: unsafe { libc::getuid() },
            }
        }
    }

    fn session_args() -> SessionNetworkArgs {
        SessionNetworkArgs {
            session_id: "0e3a2b52-0a2d-4f7c-9b9e-1d9c3e4f5a6b".to_string(),
            ipv4_cidr: "10.200.7.0/24".to_string(),
            ipv6_cidr: None,
        }
    }

    #[test]
    fn protocol_version_and_preflight_are_standalone_subcommands() {
        let cli = Cli::try_parse_from(["writ-agent-vm-pf-helper", "protocol-version"]).unwrap();
        assert!(matches!(cli.cmd, Cmd::ProtocolVersion));
        let cli = Cli::try_parse_from(["writ-agent-vm-pf-helper", "preflight"]).unwrap();
        assert!(matches!(cli.cmd, Cmd::Preflight));
        // They take no session facts: any argument is a usage error, so a
        // caller cannot smuggle an install through the probe's spelling.
        for probe in ["protocol-version", "preflight"] {
            assert!(
                Cli::try_parse_from(["writ-agent-vm-pf-helper", probe, "--session-id", "x"])
                    .is_err()
            );
        }
    }

    /// The bounds are the policy file's, not the caller's: the v1 arguments
    /// that carried them are refused outright, so a daemon that still passes
    /// them fails closed rather than being silently ignored.
    #[test]
    fn the_v1_bounds_arguments_are_no_longer_accepted() {
        for (cmd, flag, value) in [
            ("install", "--ipv4-pool", "10.200.0.0/16"),
            ("install", "--ipv6-pool", "fd00:7772:6974::/48"),
            ("install", "--broker-port-min", "49152"),
            ("install", "--broker-port-max", "65535"),
            ("remove", "--ipv4-pool", "10.200.0.0/16"),
            ("remove", "--ipv6-pool", "fd00:7772:6974::/48"),
        ] {
            let err = match Cli::try_parse_from([
                "writ-agent-vm-pf-helper",
                cmd,
                "--session-id",
                "0e3a2b52-0a2d-4f7c-9b9e-1d9c3e4f5a6b",
                "--ipv4-cidr",
                "10.200.7.0/24",
                "--broker-port",
                "49152",
                flag,
                value,
            ]) {
                Ok(_) => panic!("{cmd} {flag} was accepted"),
                Err(err) => err,
            };
            assert_eq!(
                err.kind(),
                ErrorKind::UnknownArgument,
                "{cmd} {flag}: {err}"
            );
        }
    }

    #[test]
    fn protocol_version_reads_nothing_and_prints_the_current_document() {
        // No policy file at all: the probe must still answer, because it is
        // what the daemon reads before anything else is trusted.
        let fixture = Fixture::new(None);

        let line = execute(Cmd::ProtocolVersion, fixture.helper())
            .unwrap()
            .unwrap();

        assert_eq!(
            PfHelperProtocolDoc::parse(&line),
            Ok(PfHelperProtocolDoc::current())
        );
        assert_eq!(PfHelperProtocolDoc::current().version(), 2);
        assert_eq!(recorded_calls(&fixture.pfctl_log), Vec::<String>::new());
        assert_eq!(recorded_calls(&fixture.ifconfig_log), Vec::<String>::new());
    }

    #[test]
    fn install_remove_and_preflight_refuse_without_a_loadable_policy() {
        let fixture = Fixture::new(None);
        let helper = fixture.helper();
        let commands = [
            Cmd::Preflight,
            Cmd::Install(InstallArgs {
                session: session_args(),
                broker_ports: vec![49152],
                broker_host: None,
                deny_guest_ipv6: false,
            }),
            Cmd::Remove(RemoveArgs {
                session: session_args(),
            }),
            Cmd::Counters(CountersArgs {
                session: session_args(),
            }),
        ];
        for cmd in commands {
            let err = execute(cmd, helper).unwrap_err().to_string();
            assert!(err.contains("policy file"), "{err}");
        }
        // Nothing was touched: the policy is read before any tool runs.
        assert_eq!(recorded_calls(&fixture.pfctl_log), Vec::<String>::new());
        assert_eq!(recorded_calls(&fixture.ifconfig_log), Vec::<String>::new());

        // The recorders are live: with a policy, a remove shows up in the
        // same log, so the empty log above is evidence and not a broken probe.
        let fixture = Fixture::new(Some(policy()));
        execute(
            Cmd::Remove(RemoveArgs {
                session: session_args(),
            }),
            fixture.helper(),
        )
        .unwrap();
        assert!(!recorded_calls(&fixture.pfctl_log).is_empty());
        assert_eq!(recorded_calls(&fixture.ifconfig_log), Vec::<String>::new());
        drop(fixture.dir);
    }

    #[test]
    fn session_facts_are_validated_against_the_policy_not_the_caller() {
        let fixture = Fixture::new(Some(policy()));
        // A subnet outside the policy's pool is refused before any tool runs,
        // for install and remove alike.
        let outside = SessionNetworkArgs {
            ipv4_cidr: "192.168.7.0/24".to_string(),
            ..session_args()
        };
        let err = execute(
            Cmd::Install(InstallArgs {
                session: outside,
                broker_ports: vec![49152],
                broker_host: None,
                deny_guest_ipv6: false,
            }),
            fixture.helper(),
        )
        .unwrap_err()
        .to_string();
        assert!(err.contains("not inside configured pool"), "{err}");
        let err = execute(
            Cmd::Remove(RemoveArgs {
                session: SessionNetworkArgs {
                    ipv4_cidr: "192.168.7.0/24".to_string(),
                    ..session_args()
                },
            }),
            fixture.helper(),
        )
        .unwrap_err()
        .to_string();
        assert!(err.contains("not inside configured pool"), "{err}");
        let err = execute(
            Cmd::Counters(CountersArgs {
                session: SessionNetworkArgs {
                    ipv4_cidr: "192.168.7.0/24".to_string(),
                    ..session_args()
                },
            }),
            fixture.helper(),
        )
        .unwrap_err()
        .to_string();
        assert!(err.contains("not inside configured pool"), "{err}");
        // A port outside the policy's range likewise.
        let err = execute(
            Cmd::Install(InstallArgs {
                session: session_args(),
                broker_ports: vec![8080],
                broker_host: None,
                deny_guest_ipv6: false,
            }),
            fixture.helper(),
        )
        .unwrap_err()
        .to_string();
        assert!(err.contains("outside configured range"), "{err}");
        assert_eq!(recorded_calls(&fixture.pfctl_log), Vec::<String>::new());
    }

    /// A recorder that also answers one exact argument string with `stdout`.
    fn write_answering_recorder(
        dir: &Path,
        name: &str,
        answer_args: &str,
        stdout: &str,
    ) -> (PathBuf, PathBuf) {
        let path = dir.join(name);
        let log = dir.join(format!("{name}.calls"));
        std::fs::write(
            &path,
            format!(
                "#!/bin/sh\nprintf '%s\\n' \"$*\" >> '{}'\n\
                 [ \"$*\" = '{}' ] && printf '%s' '{}'\n\
                 exit 0\n",
                log.display(),
                answer_args.replace('\'', r"'\''"),
                stdout.replace('\'', r"'\''"),
            ),
        )
        .unwrap();
        let mut perms = std::fs::metadata(&path).unwrap().permissions();
        perms.set_mode(0o700);
        std::fs::set_permissions(&path, perms).unwrap();
        (path, log)
    }

    #[test]
    fn counters_runs_only_the_verbose_readback_and_prints_a_parseable_document() {
        use writ::core::{PfCounterKey, PfCounters, PfInterface};
        let fixture = Fixture::new(Some(policy()));
        let anchor = "writ/session/0e3a2b52-0a2d-4f7c-9b9e-1d9c3e4f5a6b";
        let dump = "pass in quick on bridge100 inet proto tcp from 10.200.7.0/24 to 10.200.7.1 port = 49152 flags S/SA keep state\n\
                    \x20 [ Evaluations: 12        Packets: 8         Bytes: 640        States: 1     ]\n\
                    \x20 [ Inserted: uid 0 pid 4242 ]\n\
                    block return in quick on bridge100 inet all label \"writ deny agent v4 iface\"\n\
                    \x20 [ Evaluations: 4         Packets: 3         Bytes: 180        States: 0     ]\n\
                    \x20 [ Inserted: uid 0 pid 4242 ]\n\
                    block return in quick on bridge100 inet6 all label \"writ deny agent v6 iface\"\n\
                    \x20 [ Evaluations: 0         Packets: 0         Bytes: 0          States: 0     ]\n\
                    \x20 [ Inserted: uid 0 pid 4242 ]\n";
        let (pfctl, pfctl_log) = write_answering_recorder(
            fixture.dir.path(),
            "answering-pfctl",
            &format!("-a {anchor} -vsr"),
            dump,
        );
        let helper = Helper {
            tools: SessionFirewallTools {
                pfctl: &pfctl,
                ifconfig: &fixture.ifconfig,
            },
            ..fixture.helper()
        };

        let line = execute(
            Cmd::Counters(CountersArgs {
                session: session_args(),
            }),
            helper,
        )
        .unwrap()
        .unwrap();

        let doc = PfHelperCountersDoc::parse(&line).unwrap();
        assert_eq!(doc.anchor().as_str(), anchor);
        let bridge = PfInterface::new("bridge100").unwrap();
        assert_eq!(doc.snapshot().len(), 2);
        assert_eq!(
            doc.snapshot()
                .get(&PfCounterKey::new("writ deny agent v4 iface", Some(bridge.clone())).unwrap()),
            Some(PfCounters {
                packets: 3,
                bytes: 180
            })
        );
        assert_eq!(
            doc.snapshot()
                .get(&PfCounterKey::new("writ deny agent v6 iface", Some(bridge)).unwrap()),
            Some(PfCounters {
                packets: 0,
                bytes: 0
            })
        );
        assert_eq!(
            recorded_calls(&pfctl_log),
            vec![format!("-a {anchor} -vsr")]
        );
        assert_eq!(recorded_calls(&fixture.ifconfig_log), Vec::<String>::new());
    }

    #[test]
    fn preflight_runs_only_status_queries_and_prints_a_parseable_report() {
        let fixture = Fixture::new(Some(policy()));

        let line = execute(Cmd::Preflight, fixture.helper()).unwrap().unwrap();

        let doc = PfHelperPreflightDoc::parse(&line).unwrap();
        assert_eq!(doc.policy(), policy());
        // The recorder answers only `-s info`; every other query reads as
        // empty, so the report says: enabled, anchor absent, nothing loaded.
        assert!(doc.report().pf_enabled);
        assert_eq!(doc.report().session_anchor, SessionAnchorPlacement::Absent);
        assert_eq!(doc.report().pass_translation_rules, Vec::new());

        let calls = recorded_calls(&fixture.pfctl_log);
        assert_eq!(calls, vec!["-s info", "-sr", "-sn", "-v -sA"]);
        // Nothing that changes PF: no load (`-f`), flush (`-F`), or state kill
        // (`-k`).
        for call in &calls {
            for mutating in ["-f", "-F", "-k"] {
                assert!(
                    !call.split(' ').any(|arg| arg == mutating),
                    "preflight ran a mutating pfctl call: {call}"
                );
            }
        }
        assert_eq!(recorded_calls(&fixture.ifconfig_log), Vec::<String>::new());
    }
}
