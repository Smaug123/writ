//! Check the observations collected by `scripts/prove-*.sh`. The privileged
//! helper reads the firewall counters and this program interprets them
//! without root privileges.
//!
//! Only observations made by the host can establish that a check passed. A
//! guest report can make that result inconclusive, for example when the guest
//! reports a different outcome from the one the host observed.

use std::io::Read as _;
use std::net::Ipv4Addr;
use std::path::PathBuf;

use clap::{Args, Parser, Subcommand};
use writ::agent_vm_pf_helper_protocol::PfHelperCountersDoc;
use writ::agent_vm_proof::guest::{GuestReport, GuestSlot, SessionVerdict, grade_guest_report};
use writ::agent_vm_proof::listener::{ListenerExpectation, grade_listener_log};
use writ::agent_vm_proof::{DeniedFamily, DenyExpectation, grade_deny_window};
use writ_core::core::Ipv4Cidr;

#[derive(Parser)]
#[command(
    name = "writ-agent-vm-proof",
    about = "Check evidence of agent VM isolation"
)]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Compare two readings of a session’s firewall counters.
    ///
    /// Choose an address family and say whether the number of packets blocked
    /// must stay the same or increase by a minimum amount.
    DenyWindow(DenyWindowArgs),
    /// Check whether the host listener served one client or logged no
    /// requests from a subnet.
    ListenerLog(ListenerLogArgs),
    /// Read the guest’s IPv4 address from container inspect JSON on stdin.
    GuestAddress(GuestAddressArgs),
    /// Check the guest’s answers after all host checks have passed.
    ///
    /// Print each answer for diagnosis. An unexpected answer makes the result
    /// inconclusive and causes a nonzero exit. Guest answers alone cannot
    /// establish success.
    GuestReport(GuestReportArgs),
}

#[derive(Args)]
struct ListenerLogArgs {
    /// The listener's access log.
    #[arg(long)]
    log: PathBuf,
    /// Require a successful HTTP GET from this address for the path given by
    /// --path.
    #[arg(long, requires = "path", conflicts_with = "silent_to")]
    served_to: Option<Ipv4Addr>,
    /// Request path to match in the listener’s log.
    #[arg(long, requires = "served_to")]
    path: Option<String>,
    /// Fail if any client from this subnet appears in the log.
    #[arg(
        long,
        conflicts_with = "served_to",
        required_unless_present = "served_to"
    )]
    silent_to: Option<Ipv4Cidr>,
}

#[derive(Args)]
struct GuestAddressArgs {
    /// Network on which to look up the guest’s address.
    #[arg(long)]
    network: String,
}

#[derive(Args)]
struct GuestReportArgs {
    /// Directory of guest answers, one text file per question.
    #[arg(long)]
    dir: PathBuf,
    /// Mark a question the test harness has already waived. Repeat for each
    /// question.
    ///
    /// The result is still inconclusive. If all unexpected answers are
    /// waived, exit with status 3. An unwaived failure gives status 1 and
    /// invalid arguments give status 2.
    #[arg(long, value_parser = parse_slot)]
    waived: Vec<GuestSlot>,
}

fn parse_slot(name: &str) -> Result<GuestSlot, String> {
    GuestSlot::from_name(name).ok_or_else(|| format!("{name:?} is not a guest report slot"))
}

#[derive(Args)]
struct DenyWindowArgs {
    /// Counter report from before the test.
    #[arg(long)]
    before: PathBuf,
    /// Counter report from after the test.
    #[arg(long)]
    after: PathBuf,
    /// Address family whose blocked packets to count.
    #[arg(long, value_enum)]
    family: Family,
    /// Minimum number of additional packets the firewall must have blocked.
    #[arg(long, conflicts_with = "unmoved", required_unless_present = "unmoved")]
    rose_by_at_least: Option<u64>,
    /// Require the number of blocked packets to stay the same.
    #[arg(long, conflicts_with = "rose_by_at_least")]
    unmoved: bool,
}

#[derive(Copy, Clone, Debug, clap::ValueEnum)]
enum Family {
    Ipv4,
    Ipv6,
}

impl From<Family> for DeniedFamily {
    fn from(family: Family) -> Self {
        match family {
            Family::Ipv4 => Self::Ipv4,
            Family::Ipv6 => Self::Ipv6,
        }
    }
}

fn main() {
    if let Err(e) = run() {
        eprintln!("error: {e}");
        std::process::exit(1);
    }
}

fn run() -> Result<(), Box<dyn std::error::Error>> {
    match Cli::parse().cmd {
        Cmd::DenyWindow(args) => {
            let expected = match (args.rose_by_at_least, args.unmoved) {
                (Some(least), false) => DenyExpectation::RoseByAtLeast(least),
                (None, true) => DenyExpectation::Unmoved,
                // clap's `conflicts_with` and `required_unless_present` make
                // both other combinations unreachable, and saying so here
                // beats an `unreachable!` that would be a panic if either
                // attribute were ever edited away.
                _ => {
                    return Err(
                        "exactly one of --rose-by-at-least and --unmoved is required".into(),
                    );
                }
            };
            let before = read_counters(&args.before)?;
            let after = read_counters(&args.after)?;
            if before.session_id() != after.session_id() {
                return Err(format!(
                    "the two readings are of different sessions: {} then {}",
                    before.session_id(),
                    after.session_id()
                )
                .into());
            }
            let reading = grade_deny_window(
                before.snapshot(),
                after.snapshot(),
                args.family.into(),
                expected,
            )?;
            println!(
                "{:?} denies counted {} packet(s) across {} rule(s) in {}",
                DeniedFamily::from(args.family),
                reading.packets,
                reading.rules,
                before.anchor().as_str()
            );
        }
        Cmd::ListenerLog(args) => {
            let expected = match (args.served_to, args.path, args.silent_to) {
                (Some(peer), Some(path), None) => ListenerExpectation::Served { peer, path },
                (None, None, Some(peers)) => ListenerExpectation::Silent { peers },
                // As for `deny-window`: clap's attributes make these
                // unreachable, and an error beats a panic if they are edited.
                _ => {
                    return Err(
                        "exactly one of --served-to (with --path) and --silent-to is required"
                            .into(),
                    );
                }
            };
            let log = std::fs::read_to_string(&args.log)
                .map_err(|e| format!("could not read {}: {e}", args.log.display()))?;
            let served = grade_listener_log(&log, &expected)?;
            match expected {
                ListenerExpectation::Served { peer, path } => {
                    println!("the listener answered GET {path} to {peer} {served} time(s)");
                }
                ListenerExpectation::Silent { peers } => {
                    println!("the listener logged nothing from {peers}");
                }
            }
        }
        Cmd::GuestAddress(args) => {
            let mut inspect = String::new();
            std::io::stdin().read_to_string(&mut inspect)?;
            let address = writ::broker_vm::parse_broker_ipv4_on_network(&inspect, &args.network)?;
            println!("{address}");
        }
        Cmd::GuestReport(args) => {
            let report = GuestReport::read_dir(&args.dir)?;
            // The appendix is printed through `Debug`, so each answer is one
            // escaped line: a guest cannot print a newline and a line of its
            // own that reads like the harness's.
            println!("guest answers (untrusted diagnostics, never evidence):");
            for slot in GuestSlot::ALL {
                println!("  {}: {:?}", slot.name(), report.claim(slot));
            }
            let graded = grade_guest_report(SessionVerdict::Proven, &report);
            match graded.verdict {
                SessionVerdict::Proven => {
                    println!("no guest answer doubts the host-graded verdict");
                }
                SessionVerdict::Inconclusive => {
                    let names: Vec<&str> =
                        graded.doubted_by.iter().map(|slot| slot.name()).collect();
                    if graded
                        .doubted_by
                        .iter()
                        .all(|slot| args.waived.contains(slot))
                    {
                        eprintln!(
                            "error: the host-graded verdict is withdrawn, only by waived answers: {}",
                            names.join(", ")
                        );
                        std::process::exit(3);
                    }
                    return Err(format!(
                        "the guest's answers to {} are not what a passing run gives, so the \
                         host-graded verdict is withdrawn: inconclusive is failure",
                        names.join(", ")
                    )
                    .into());
                }
            }
        }
    }
    Ok(())
}

fn read_counters(path: &PathBuf) -> Result<PfHelperCountersDoc, Box<dyn std::error::Error>> {
    let text = std::fs::read_to_string(path)
        .map_err(|e| format!("could not read {}: {e}", path.display()))?;
    Ok(PfHelperCountersDoc::parse(text.trim())
        .map_err(|e| format!("{} is not a counters document: {e}", path.display()))?)
}
