//! `writ` — the writ broker CLI client.
//!
//! Ask `writd` for a credential over the local Unix socket. For example,
//! to clone a repository using the GitHub App configured for Claude, run
//!
//! ```bash
//! SESSION=$(writ open-session --agent claude --label "fixing bug 42")
//! TOKEN=$(writ request "$SESSION" github contents read smaug123/writ)
//! git -c "http.extraheader=Authorization: Bearer $TOKEN" \
//!     clone https://github.com/smaug123/writ
//! writ close-session "$SESSION"
//! ```
//!
//! Successful output goes to stdout (session IDs, tokens). Errors go to
//! stderr and exit with code 1.

use std::io::{BufRead, BufReader, Write};
use std::os::fd::AsFd as _;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};

use clap::{ArgGroup, Parser, Subcommand, ValueEnum};

use writ::agent_run::{AgentPrompt, CorrelationId};
use writ::cli::identity::{capture_operator_identity, resolve_reconcile_outcome};
use writ::cli::interactive::{
    NOT_INTERACTIVE, attach_container_args, commands_for_running_vm, hold_guest_command,
    wait_for_input,
};
use writ::cli::output::{
    write_agent_vm_sessions, write_staged_push_changes, write_staged_push_detail,
    write_staged_push_summaries, write_untrusted_text,
};
use writ::cli::parse::{parse_agent_kind, parse_correlation_id};
use writ::cli::workspace::{
    GuestSystem, broker_image_attr, build_workspace_bootstrap, build_workspace_bootstrap_from_repo,
    default_guest_system, guest_image_attr,
};
use writ::core::{
    AgentKind, CapabilityRequest, GitHubAccess, GitHubRequest, RepoRef, RequestId, SessionId,
};
use writ::git_push_review::{Review, ReviewCode};
use writ::protocol::{ClientMessage, RejectionReason, ServerMessage};
use writ::vm_git::{AgentVmWorkspaceBootstrap, WorkspaceWarmMode};

#[derive(Parser)]
#[command(name = "writ", about = "writ broker client")]
struct Args {
    /// Path to the broker Unix socket.
    #[arg(long, env = "WRIT_SOCKET")]
    socket: Option<PathBuf>,

    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Open a new session and print its ID.
    OpenSession {
        /// Human-readable description stored in the audit log.
        #[arg(long)]
        label: Option<String>,
        /// The daemon requires an agent name (claude or codex) to select
        /// the GitHub App for this session.
        #[arg(long, value_parser = parse_agent_kind)]
        agent: Option<AgentKind>,
        /// Agent model identifier stored in the audit log.
        #[arg(long)]
        model: Option<String>,
    },
    /// Close an open session.
    CloseSession { session_id: String },
    /// Request a credential for one capability.
    Request {
        session_id: String,
        #[command(subcommand)]
        backend: BackendCmd,
    },
    /// Start or stop daemon-managed agent VMs.
    AgentVm {
        #[command(subcommand)]
        action: AgentVmCmd,
    },
    /// Run an agent in a daemon-managed VM workspace.
    Agent {
        #[command(subcommand)]
        action: AgentCmd,
    },
    /// Inspect, approve or reject a Git push proposed by a VM.
    Promote {
        #[command(subcommand)]
        action: PromoteCmd,
    },
}

#[derive(Subcommand)]
enum PromoteCmd {
    /// List pushes awaiting review. To see just one session, pass `--session-id`.
    List {
        /// Audit session id to restrict the listing to. When omitted, the
        /// broker returns every staged push it is holding.
        #[arg(long)]
        session_id: Option<String>,
    },
    /// Show where a staged push came from, and the commits and patches that it
    /// adds to its branch. For a new branch, this shows every commit that isn't on
    /// the default branch. It asks GitHub where the branches are.
    ///
    /// At the end, this prints the command that approves those commits.
    ///
    /// An agent wrote these commits. Invisible characters, and ones that could
    /// change how your terminal displays the text, are shown as codes such as
    /// `\u{1b}`.
    Show {
        request_id: String,
        /// Only show the summary. Don't contact GitHub or print the commits.
        #[arg(long)]
        no_changes: bool,
    },
    /// Publish the proposed commits on GitHub under the App's identity.
    ///
    /// The broker signs each commit and updates the branch, or creates it if
    /// the push was staged with `--create-branch`. On success, this prints the
    /// new commit ID on GitHub. The broker records `$USER` as the operator, or
    /// `unknown` if it is unset.
    #[command(group(
        ArgGroup::new("review")
            .required(true)
            .args(["reviewed", "without_review"])
    ))]
    Approve {
        request_id: String,
        /// The code that `writ promote show` printed. Nothing is published if the
        /// push would now add different commits.
        #[arg(long, value_name = "CODE")]
        reviewed: Option<ReviewCode>,
        /// Approve the push without checking that you have seen its commits. Use
        /// this if the push is too large for `writ promote show`.
        #[arg(long)]
        without_review: bool,
    },
    /// Record why you rejected the push and remove the staged files. The broker
    /// records `$USER` as the operator, or `unknown` if it is unset.
    Reject {
        request_id: String,
        /// Human-readable justification recorded verbatim in the audit row.
        #[arg(long)]
        reason: String,
    },
    /// Record what happened after an approval whose result the broker couldn't
    /// confirm.
    ///
    /// Check the branch on GitHub first. If GitHub applied the update, use
    /// `--confirmed-applied` to record the approval. If it didn't, use
    /// `--confirmed-not-applied` so you can retry or reject the push. The broker
    /// records `$USER` as the operator, or `unknown` if it is unset.
    #[command(group(
        ArgGroup::new("reconcile_verdict")
            .required(true)
            .args(["confirmed_applied", "confirmed_not_applied"])
    ))]
    Reconcile {
        request_id: String,
        /// GitHub updated the branch. Supply `--new-app-tip` and `--reason`.
        #[arg(long)]
        confirmed_applied: bool,
        /// GitHub left the branch unchanged. Supply `--detail`.
        #[arg(long)]
        confirmed_not_applied: bool,
        /// Commit ID you saw at the tip of the updated branch on GitHub.
        #[arg(
            long,
            required_if_eq("confirmed_applied", "true"),
            conflicts_with = "confirmed_not_applied"
        )]
        new_app_tip: Option<String>,
        /// Explain how you confirmed that GitHub applied the update.
        #[arg(
            long,
            required_if_eq("confirmed_applied", "true"),
            conflicts_with = "confirmed_not_applied"
        )]
        reason: Option<String>,
        /// Explain how you confirmed that GitHub left the branch unchanged.
        #[arg(
            long,
            required_if_eq("confirmed_not_applied", "true"),
            conflicts_with = "confirmed_applied"
        )]
        detail: Option<String>,
    },
}

#[derive(Subcommand)]
enum AgentCmd {
    /// Prepare a checkout in a VM and queue the agent to run there.
    Run {
        /// GitHub repository to clone into the VM before starting the agent.
        #[arg(long)]
        repo: String,
        /// Choose the GitHub App configured for this agent (claude or codex).
        #[arg(long, value_parser = parse_agent_kind)]
        agent: AgentKind,
        /// Prompt to pass to the selected agent.
        #[arg(long)]
        prompt: String,
        /// Human-readable description stored in the audit log.
        #[arg(long)]
        label: Option<String>,
        /// Agent model identifier passed through to the guest agent CLI
        /// (e.g. codex's `--model`) and stored in the audit log.
        #[arg(long)]
        model: String,
        /// Destination path for the clean checkout. Defaults to /workspace/<repo-name>.
        #[arg(long)]
        workspace: Option<PathBuf>,
        /// Workspace warmup level to complete before starting the agent.
        #[arg(long, value_enum, default_value = "devshell")]
        warm: WorkspaceWarmArg,
        /// An ID for matching the run to your task. Use 1 to 64 ASCII letters,
        /// digits, underscores or hyphens.
        #[arg(long, value_parser = parse_correlation_id)]
        correlation_id: Option<CorrelationId>,
    },
    /// Start a VM with a copy of a repository, and work with an agent in this
    /// terminal.
    ///
    /// When you leave the agent, you are asked whether to stop the VM. If you
    /// don't, or if you lose the terminal, use `writ agent attach` to go back
    /// to it.
    Interactive {
        /// GitHub repository to clone into the VM.
        #[arg(long)]
        repo: String,
        /// Which agent to run. This also decides which GitHub App to use.
        #[arg(long, value_parser = parse_agent_kind)]
        agent: AgentKind,
        /// Model to pass to the agent.
        #[arg(long)]
        model: String,
        /// Human-readable description stored in the audit log.
        #[arg(long)]
        label: Option<String>,
        /// Destination path for the clean checkout. Defaults to /workspace/<repo-name>.
        #[arg(long)]
        workspace: Option<PathBuf>,
        /// Workspace warmup level to complete before starting the agent.
        #[arg(long, value_enum, default_value = "devshell")]
        warm: WorkspaceWarmArg,
        /// Apple's `container` program. Set this if it isn't on your PATH.
        #[arg(long, default_value = "container")]
        container: PathBuf,
    },
    /// Go back to a VM that `writ agent interactive` started. This starts a new
    /// agent in the same directory.
    Attach {
        session_id: String,
        /// Apple's `container` program. Set this if it isn't on your PATH.
        #[arg(long, default_value = "container")]
        container: PathBuf,
    },
    /// Compare a signed run note with this daemon's audit log and output files.
    ///
    /// The client checks the output in your copy. The daemon verifies the signed
    /// metadata and compares it with the run it recorded.
    Verify {
        /// Path to a file holding the signed envelope bytes, as stored in a
        /// note body. `-` reads from stdin.
        #[arg(long)]
        envelope: PathBuf,
    },
}

#[derive(Subcommand)]
enum AgentVmCmd {
    /// Start an isolated agent VM and print its session details.
    Start {
        /// Human-readable description stored in the audit log.
        #[arg(long)]
        label: Option<String>,
        /// The daemon requires an agent name (claude or codex) to select
        /// the GitHub App for this session.
        #[arg(long, value_parser = parse_agent_kind)]
        agent: Option<AgentKind>,
        /// Agent model identifier stored in the audit log.
        #[arg(long)]
        model: Option<String>,
        /// GitHub repository to clone into the VM before starting the agent.
        #[arg(long)]
        repo: Option<String>,
        /// Destination path for the clean checkout. Defaults to /workspace/<repo-name>.
        #[arg(long)]
        workspace: Option<PathBuf>,
        /// Workspace warmup level to complete before starting the agent.
        #[arg(long, value_enum)]
        warm: Option<WorkspaceWarmArg>,
        /// Command to run inside the VM after lifecycle preflight succeeds.
        #[arg(last = true, required = true)]
        guest_command: Vec<String>,
    },
    /// Stop a daemon-managed agent VM.
    Stop { session_id: String },
    /// List the agent VMs the daemon manages and their current status.
    List,
    /// Build the guest image from a Nix flake and load it into Apple’s local
    /// container image store (macOS only).
    BuildImage {
        /// Include the network tools used by the VM tests.
        #[arg(long)]
        proof: bool,
        /// Target Linux system. Defaults to the architecture of this host.
        #[arg(long, value_enum)]
        guest_system: Option<GuestSystemArg>,
        /// Flake reference passed to `nix build`. Defaults to `.` so
        /// the command works when invoked from the repo root.
        #[arg(long, default_value = ".")]
        flake: String,
    },
    /// Build and load the broker VM image (macOS only).
    ///
    /// This loads `writ-broker-vm:latest` without changing your configuration.
    /// Keep `broker_placement` set to `host` for new sessions. The daemon
    /// refuses to start them with `vm` because the host firewall can miss
    /// IPv6 traffic between guests.
    BuildBrokerImage {
        /// Target Linux system. Defaults to the architecture of this host.
        #[arg(long, value_enum)]
        guest_system: Option<GuestSystemArg>,
        /// Flake reference passed to `nix build`. Defaults to `.`.
        #[arg(long, default_value = ".")]
        flake: String,
    },
}

#[derive(Subcommand)]
enum BackendCmd {
    /// GitHub App installation-token backends.
    Github {
        #[command(subcommand)]
        action: GithubCmd,
    },
}

#[derive(Subcommand)]
enum GithubCmd {
    /// File contents (read or write).
    Contents { access: Access, repo: String },
    /// Issues (read or write).
    Issues { access: Access, repo: String },
    /// Pull requests (read or write).
    PullRequests { access: Access, repo: String },
    /// Repository metadata (always read-only).
    Metadata { repo: String },
}

#[derive(Clone, ValueEnum)]
enum Access {
    Read,
    Write,
}

#[derive(Clone, Debug, Eq, PartialEq, ValueEnum)]
enum WorkspaceWarmArg {
    None,
    Sources,
    #[value(name = "devshell", alias = "dev-shell")]
    DevShell,
}

/// Guest OCI image target system, mirroring the flake's
/// `agent-vm-guest-image-<system>` attribute suffixes. The proof
/// harnesses derive this from `uname -m`; we mirror the same mapping
/// against `std::env::consts::ARCH` so the CLI default lines up with
/// the script behaviour.
#[derive(Clone, Copy, Debug, Eq, PartialEq, ValueEnum)]
enum GuestSystemArg {
    #[value(name = "aarch64-linux")]
    Aarch64Linux,
    #[value(name = "x86_64-linux")]
    X86_64Linux,
}

impl From<Access> for GitHubAccess {
    fn from(a: Access) -> Self {
        match a {
            Access::Read => GitHubAccess::Read,
            Access::Write => GitHubAccess::Write,
        }
    }
}

fn main() {
    if let Err(e) = run() {
        // Some errors quote text that a guest wrote.
        let message = format!("error: {e}\n");
        let _ = write_untrusted_text(&mut std::io::stderr(), message.as_bytes());
        std::process::exit(1);
    }
}

fn run() -> Result<(), Box<dyn std::error::Error>> {
    writ::telemetry::init("warn")?;
    let args = Args::parse();
    let socket = args.socket;

    match args.cmd {
        Cmd::OpenSession {
            label,
            agent,
            model,
        } => {
            let msg = ClientMessage::OpenSession {
                label,
                agent_kind: agent,
                agent_model: model,
            };
            match call(&socket_path(&socket)?, &msg)? {
                ServerMessage::SessionOpened { session_id } => println!("{session_id}"),
                ServerMessage::Error { message } => return Err(message.into()),
                other => return Err(format!("unexpected response: {other:?}").into()),
            }
        }

        Cmd::CloseSession { session_id } => {
            let id: SessionId = session_id
                .parse()
                .map_err(|e| format!("invalid session ID: {e}"))?;
            let msg = ClientMessage::CloseSession { session_id: id };
            match call(&socket_path(&socket)?, &msg)? {
                ServerMessage::SessionClosed => {}
                ServerMessage::Error { message } => return Err(message.into()),
                other => return Err(format!("unexpected response: {other:?}").into()),
            }
        }

        Cmd::Request {
            session_id,
            backend,
        } => {
            let id: SessionId = session_id
                .parse()
                .map_err(|e| format!("invalid session ID: {e}"))?;

            let capability = build_capability(backend)?;
            let msg = ClientMessage::Request {
                session_id: id,
                capability,
            };

            match call(&socket_path(&socket)?, &msg)? {
                ServerMessage::TokenGranted { token, .. } => println!("{token}"),
                ServerMessage::Denied { reason } => return Err(format!("denied: {reason}").into()),
                ServerMessage::UnknownSession { session_id } => {
                    return Err(format!("unknown session {session_id}").into());
                }
                ServerMessage::ClosedSession { session_id } => {
                    return Err(format!("session {session_id} is closed").into());
                }
                ServerMessage::Error { message } => return Err(message.into()),
                other => return Err(format!("unexpected response: {other:?}").into()),
            }
        }

        Cmd::AgentVm { action } => match action {
            AgentVmCmd::Start {
                label,
                agent,
                model,
                repo,
                workspace,
                warm,
                guest_command,
            } => {
                let workspace =
                    build_workspace_bootstrap(repo, workspace, warm.map(WorkspaceWarmMode::from))?;
                start_agent_vm(
                    &socket_path(&socket)?,
                    label,
                    agent,
                    model,
                    workspace,
                    guest_command,
                )?;
            }
            AgentVmCmd::Stop { session_id } => {
                let id: SessionId = session_id
                    .parse()
                    .map_err(|e| format!("invalid session ID: {e}"))?;
                stop_agent_vm(&socket_path(&socket)?, id)?;
            }
            AgentVmCmd::List => {
                let msg = ClientMessage::ListAgentVms {};
                match call_with_timeout(&socket_path(&socket)?, &msg, AGENT_VM_CALL_TIMEOUT)? {
                    ServerMessage::AgentVmSessions { sessions } => {
                        let mut out = std::io::stdout().lock();
                        write_agent_vm_sessions(&mut out, &sessions)?;
                    }
                    ServerMessage::Error { message } => return Err(message.into()),
                    other => return Err(format!("unexpected response: {other:?}").into()),
                }
            }
            AgentVmCmd::BuildImage {
                proof,
                guest_system,
                flake,
            } => {
                build_agent_vm_guest_image(proof, guest_system, &flake)?;
            }
            AgentVmCmd::BuildBrokerImage {
                guest_system,
                flake,
            } => {
                build_broker_vm_image(guest_system, &flake)?;
            }
        },
        Cmd::Agent { action } => match action {
            AgentCmd::Run {
                repo,
                agent,
                prompt,
                label,
                model,
                workspace,
                warm,
                correlation_id,
            } => {
                let warm_mode = warm.into();
                let workspace = build_workspace_bootstrap_from_repo(repo, workspace, warm_mode)?;
                start_agent_run(
                    &socket_path(&socket)?,
                    label,
                    agent,
                    model,
                    workspace,
                    AgentPrompt::try_new(prompt)?,
                    correlation_id,
                )?;
            }
            AgentCmd::Interactive {
                repo,
                agent,
                model,
                label,
                workspace,
                warm,
                container,
            } => {
                require_terminal()?;
                let warm = warm.into();
                let workspace = build_workspace_bootstrap_from_repo(repo, workspace, warm)?;
                let guest_command = hold_guest_command(agent, &model, warm);
                let socket = socket_path(&socket)?;
                eprintln!("starting the VM and preparing the checkout; this can take minutes");
                let (session_id, _) = request_agent_vm(
                    &socket,
                    label,
                    Some(agent),
                    Some(model),
                    Some(workspace),
                    guest_command,
                )?;
                println!("session_id={session_id}");
                attach_to_agent(&socket, &container, session_id)?;
            }
            AgentCmd::Attach {
                session_id,
                container,
            } => {
                require_terminal()?;
                let session_id = session_id
                    .parse()
                    .map_err(|e| format!("invalid session ID: {e}"))?;
                attach_to_agent(&socket_path(&socket)?, &container, session_id)?;
            }
            AgentCmd::Verify { envelope } => {
                verify_agent_run(&socket_path(&socket)?, &envelope)?;
            }
        },
        Cmd::Promote { action } => match action {
            PromoteCmd::List { session_id } => {
                let session_id = session_id
                    .map(|raw| {
                        raw.parse::<SessionId>()
                            .map_err(|e| format!("invalid session id: {e}"))
                    })
                    .transpose()?;
                let msg = ClientMessage::ListStagedPushes { session_id };
                match call(&socket_path(&socket)?, &msg)? {
                    ServerMessage::StagedPushes { mut pushes } => {
                        // Disk iteration order is unspecified; sort here so the
                        // CLI output is deterministic and oldest-first.
                        pushes.sort_by_key(|p| p.staged_at);
                        let mut out = std::io::stdout().lock();
                        write_staged_push_summaries(&mut out, &pushes)?;
                    }
                    ServerMessage::Error { message } => return Err(message.into()),
                    other => return Err(format!("unexpected response: {other:?}").into()),
                }
            }
            PromoteCmd::Show {
                request_id,
                no_changes,
            } => {
                let id: RequestId = request_id
                    .parse()
                    .map_err(|e| format!("invalid request ID: {e}"))?;
                let msg = ClientMessage::ShowStagedPush { request_id: id };
                match call(&socket_path(&socket)?, &msg)? {
                    ServerMessage::StagedPush { push } => {
                        let mut out = std::io::stdout().lock();
                        write_staged_push_detail(&mut out, &push)?;
                    }
                    ServerMessage::UnknownStagedPush { request_id } => {
                        return Err(format!("no staged push with id {request_id}").into());
                    }
                    ServerMessage::Error { message } => return Err(message.into()),
                    other => return Err(format!("unexpected response: {other:?}").into()),
                }
                if !no_changes {
                    let msg = ClientMessage::ShowStagedPushChanges { request_id: id };
                    let reply = call_with_timeout(
                        &socket_path(&socket)?,
                        &msg,
                        PROMOTE_APPROVE_CALL_TIMEOUT,
                    )?;
                    match reply {
                        ServerMessage::StagedPushChanges {
                            request_id,
                            log,
                            already_published,
                            code,
                        } => {
                            let mut out = std::io::stdout().lock();
                            write_staged_push_changes(
                                &mut out,
                                request_id,
                                &log,
                                &already_published,
                                &code,
                            )?;
                        }
                        ServerMessage::UnknownStagedPush { .. }
                        | ServerMessage::StagedPushAlreadyResolved { .. } => {
                            return Err("somebody has just approved or rejected this push".into());
                        }
                        ServerMessage::Error { message } => return Err(message.into()),
                        other => return Err(format!("unexpected response: {other:?}").into()),
                    }
                }
            }
            PromoteCmd::Approve {
                request_id,
                reviewed,
                // The command line needs exactly one of these flags.
                without_review: _,
            } => {
                let id: RequestId = request_id
                    .parse()
                    .map_err(|e| format!("invalid request ID: {e}"))?;
                let operator = capture_operator_identity();
                let msg = ClientMessage::ApproveStagedPush {
                    request_id: id,
                    operator,
                    review: reviewed.map_or(Review::Skipped, Review::Reviewed),
                };
                // Use the promote-specific timeout: the broker's approve
                // pipeline (mint → walk-and-sign → push → audit) can run
                // far longer than the default 60s `CALL_TIMEOUT`. Timing
                // out before the broker would silently lose the
                // `new_app_tip` receipt even though the push may have
                // landed.
                match call_with_timeout(&socket_path(&socket)?, &msg, PROMOTE_APPROVE_CALL_TIMEOUT)?
                {
                    ServerMessage::StagedPushApproved {
                        request_id,
                        new_app_tip,
                    } => {
                        println!("approved push_request_id={request_id} new_app_tip={new_app_tip}");
                    }
                    ServerMessage::UnknownStagedPush { request_id } => {
                        return Err(format!("no staged push with id {request_id}").into());
                    }
                    ServerMessage::StagedPushAlreadyResolved { request_id } => {
                        return Err(format!(
                            "staged push {request_id} already has an operator decision recorded",
                        )
                        .into());
                    }
                    ServerMessage::Error { message } => return Err(message.into()),
                    other => return Err(format!("unexpected response: {other:?}").into()),
                }
            }
            PromoteCmd::Reject { request_id, reason } => {
                let id: RequestId = request_id
                    .parse()
                    .map_err(|e| format!("invalid request ID: {e}"))?;
                let reason = RejectionReason::try_new(reason).map_err(|e| e.to_string())?;
                let operator = capture_operator_identity();
                let msg = ClientMessage::RejectStagedPush {
                    request_id: id,
                    operator,
                    reason,
                };
                match call(&socket_path(&socket)?, &msg)? {
                    ServerMessage::StagedPushRejected { request_id } => {
                        println!("rejected push_request_id={request_id}");
                    }
                    ServerMessage::UnknownStagedPush { request_id } => {
                        return Err(format!("no staged push with id {request_id}").into());
                    }
                    ServerMessage::StagedPushAlreadyResolved { request_id } => {
                        return Err(format!(
                            "staged push {request_id} already has an operator decision recorded",
                        )
                        .into());
                    }
                    ServerMessage::Error { message } => return Err(message.into()),
                    other => return Err(format!("unexpected response: {other:?}").into()),
                }
            }
            PromoteCmd::Reconcile {
                request_id,
                confirmed_applied,
                confirmed_not_applied,
                new_app_tip,
                reason,
                detail,
            } => {
                let id: RequestId = request_id
                    .parse()
                    .map_err(|e| format!("invalid request ID: {e}"))?;
                let outcome = resolve_reconcile_outcome(
                    confirmed_applied,
                    confirmed_not_applied,
                    new_app_tip,
                    reason,
                    detail,
                )?;
                let operator = capture_operator_identity();
                let msg = ClientMessage::ReconcileStagedPush {
                    request_id: id,
                    operator,
                    outcome,
                };
                match call(&socket_path(&socket)?, &msg)? {
                    ServerMessage::StagedPushReconciled { request_id } => {
                        println!("reconciled push_request_id={request_id}");
                    }
                    ServerMessage::UnknownStagedPush { request_id } => {
                        return Err(format!("no staged push with id {request_id}").into());
                    }
                    ServerMessage::StagedPushAlreadyResolved { request_id } => {
                        return Err(format!(
                            "staged push {request_id} already has an operator decision recorded",
                        )
                        .into());
                    }
                    ServerMessage::StagedPushNotReconcilable { request_id, reason } => {
                        return Err(format!(
                            "staged push {request_id} is not reconcilable: {reason}",
                        )
                        .into());
                    }
                    ServerMessage::Error { message } => return Err(message.into()),
                    other => return Err(format!("unexpected response: {other:?}").into()),
                }
            }
        },
    }
    Ok(())
}

/// The daemon socket, for the subcommands that actually talk to writd.
///
/// Resolved per-use rather than once in `run`, because resolving it can now
/// *fail*: `agent-vm build-image` and `build-broker-image` are local Nix and
/// container operations that never open a connection, and a stripped build
/// environment with no usable `$XDG_RUNTIME_DIR` or `$HOME` should not be
/// refused over a daemon socket it has no use for.
fn socket_path(socket: &Option<PathBuf>) -> Result<PathBuf, writ::config::BaseDirError> {
    writ::config::default_paths::SOCKET.or_resolve(socket.clone())
}

fn start_agent_vm(
    socket_path: &Path,
    label: Option<String>,
    agent_kind: Option<AgentKind>,
    agent_model: Option<String>,
    workspace: Option<AgentVmWorkspaceBootstrap>,
    guest_command: Vec<String>,
) -> Result<(), Box<dyn std::error::Error>> {
    let (session_id, broker_url) = request_agent_vm(
        socket_path,
        label,
        agent_kind,
        agent_model,
        workspace,
        guest_command,
    )?;
    println!("session_id={session_id}");
    println!("broker_url={broker_url}");
    Ok(())
}

fn request_agent_vm(
    socket_path: &Path,
    label: Option<String>,
    agent_kind: Option<AgentKind>,
    agent_model: Option<String>,
    workspace: Option<AgentVmWorkspaceBootstrap>,
    guest_command: Vec<String>,
) -> Result<(SessionId, String), Box<dyn std::error::Error>> {
    let timeout = if workspace.is_some() {
        AGENT_VM_WORKSPACE_CALL_TIMEOUT
    } else {
        AGENT_VM_CALL_TIMEOUT
    };
    let msg = ClientMessage::StartAgentVm {
        label,
        agent_kind,
        agent_model,
        workspace,
        guest_command,
    };
    match call_with_timeout(socket_path, &msg, timeout)? {
        ServerMessage::AgentVmStarted {
            session_id,
            broker_url,
        } => Ok((session_id, broker_url)),
        ServerMessage::Error { message } => Err(message.into()),
        other => Err(format!("unexpected response: {other:?}").into()),
    }
}

fn stop_agent_vm(
    socket_path: &Path,
    session_id: SessionId,
) -> Result<(), Box<dyn std::error::Error>> {
    let msg = ClientMessage::StopAgentVm { session_id };
    match call_with_timeout(socket_path, &msg, AGENT_VM_CALL_TIMEOUT)? {
        ServerMessage::AgentVmStopped => Ok(()),
        ServerMessage::Error { message } => Err(message.into()),
        other => Err(format!("unexpected response: {other:?}").into()),
    }
}

fn require_terminal() -> Result<(), &'static str> {
    use std::io::IsTerminal;
    if std::io::stdin().is_terminal() && std::io::stdout().is_terminal() {
        Ok(())
    } else {
        Err(
            "`writ agent interactive` has to be run in a terminal; use `writ agent run` instead if you don't have one",
        )
    }
}

/// Run the agent for a session in this terminal. When it exits, ask whether to
/// stop the VM, and only stop it if the answer is yes.
fn session_to_attach(
    sessions: Vec<writ::protocol::AgentVmSessionInfo>,
    session_id: SessionId,
) -> Result<writ::protocol::AgentVmSessionInfo, String> {
    let session = sessions
        .into_iter()
        .find(|session| session.session_id == session_id)
        .ok_or_else(|| format!("there is no agent VM with session id {session_id}"))?;
    if !session.runtime_attached {
        return Err(format!(
            "the agent in {} can't work any more, because its VM has lost its connection to \
             writd. writd may remove the VM at any time",
            session.vm_name
        ));
    }
    Ok(session)
}

fn attach_to_agent(
    socket: &Path,
    container: &Path,
    session_id: SessionId,
) -> Result<(), Box<dyn std::error::Error>> {
    let msg = ClientMessage::ListAgentVms {};
    let sessions = match call_with_timeout(socket, &msg, AGENT_VM_CALL_TIMEOUT)? {
        ServerMessage::AgentVmSessions { sessions } => sessions,
        ServerMessage::Error { message } => return Err(message.into()),
        other => return Err(format!("unexpected response: {other:?}").into()),
    };
    let session = session_to_attach(sessions, session_id)?;

    let terminal: Vec<_> = ["TERM", "COLORTERM"]
        .into_iter()
        .filter_map(|name| Some((name, std::env::var_os(name)?)))
        .collect();
    let default_socket = socket_path(&None).ok();
    let still_running = format!(
        "The VM is still running. Go back to it or stop it with:\n{}",
        commands_for_running_vm(
            session_id,
            (Some(socket) != default_socket.as_deref()).then_some(socket),
            container,
        ),
    );
    let ended = writ_core::process_spawn::spawn(
        std::process::Command::new(container)
            .args(attach_container_args(&session.vm_name, &terminal)),
    )
    .map_err(|e| format!("cannot run {}: {e}\n{still_running}", container.display()))?
    .wait();
    wait_for_input(std::io::stdin().as_fd())
        .map_err(|e| format!("cannot use the terminal again: {e}\n{still_running}"))?;
    let status = ended.map_err(|e| format!("lost track of the agent: {e}\n{still_running}"))?;
    if status.code() == Some(NOT_INTERACTIVE) {
        return Err(format!("cannot attach to session {session_id}").into());
    }

    let mut out = std::io::stdout();
    write!(
        out,
        "Stop the VM and discard everything in it that was not pushed? [y/N] "
    )?;
    out.flush()?;
    let mut answer = String::new();
    std::io::stdin().read_line(&mut answer)?;
    if matches!(answer.trim(), "y" | "Y" | "yes") {
        stop_agent_vm(socket, session_id)?;
    } else {
        writeln!(out, "{still_running}")?;
    }
    if !status.success() {
        return Err(format!("the agent ended with {status}").into());
    }
    Ok(())
}

/// Check the output digest locally and prepare the metadata and signature for the
/// daemon.
fn verification_request(bytes: &[u8]) -> Result<ClientMessage, String> {
    let envelope = writ::run_envelope::SignedRunEnvelope::from_bytes(bytes)
        .map_err(|e| format!("not a signed run envelope: {e}"))?;
    writ::run_verify::check_output_digest(&envelope).map_err(|e| e.to_string())?;
    Ok(ClientMessage::VerifyAgentRun {
        signed_metadata: envelope.metadata,
        signature: envelope.signature,
    })
}

/// Print the result of comparing a run note with the audit log. Succeed only when
/// the daemon confirms the record and every field agrees.
fn verify_agent_run(
    socket_path: &Path,
    envelope_path: &Path,
) -> Result<(), Box<dyn std::error::Error>> {
    use writ::run_provenance::RunProvenanceVerdict;

    let bytes = if envelope_path == Path::new("-") {
        let mut buf = Vec::new();
        std::io::Read::read_to_end(&mut std::io::stdin().lock(), &mut buf)?;
        buf
    } else {
        std::fs::read(envelope_path)
            .map_err(|e| format!("cannot read {}: {e}", envelope_path.display()))?
    };
    // The broker only receives the metadata and signature. It checks its
    // own files, so only the client can detect changed output in this copy.
    let msg =
        verification_request(&bytes).map_err(|e| format!("{}: {e}", envelope_path.display()))?;
    let verdict = match call(socket_path, &msg)? {
        ServerMessage::AgentRunProvenance { verdict } => verdict,
        ServerMessage::Error { message } => return Err(message.into()),
        other => return Err(format!("unexpected response: {other:?}").into()),
    };

    match &verdict {
        RunProvenanceVerdict::NotOurs { fingerprint } => {
            println!("not-ours fingerprint={fingerprint}");
        }
        RunProvenanceVerdict::SignatureInvalid => {
            println!("signature-invalid");
        }
        RunProvenanceVerdict::UnknownRun { run_id } => {
            println!("unknown-run run_id={run_id}");
        }
        RunProvenanceVerdict::OutcomePending { run_id } => {
            println!("outcome-pending run_id={run_id}");
        }
        RunProvenanceVerdict::Checked { run_id, findings } if findings.is_empty() => {
            println!("corroborated run_id={run_id}");
        }
        RunProvenanceVerdict::Checked { run_id, findings } => {
            println!("mismatch run_id={run_id} findings={}", findings.len());
            for finding in findings {
                println!("  {finding:?}");
            }
        }
    }
    if verdict.is_corroborated() {
        Ok(())
    } else {
        Err("writ's audit log does not corroborate this note".into())
    }
}

fn start_agent_run(
    socket_path: &Path,
    label: Option<String>,
    agent_kind: AgentKind,
    agent_model: String,
    workspace: AgentVmWorkspaceBootstrap,
    prompt: AgentPrompt,
    correlation_id: Option<CorrelationId>,
) -> Result<(), Box<dyn std::error::Error>> {
    let msg = ClientMessage::StartAgentRun {
        label,
        agent_kind,
        agent_model,
        workspace,
        prompt,
        correlation_id,
    };
    // The ordinary call cap, not the workspace one: writd answers this from the
    // accept, which does no network, no Nix prefetch and no VM boot. The
    // 30-minute budget was sized for a reply that waited on the bootstrap, and
    // keeping it here would mean a wedged daemon held this CLI for half an hour
    // to deliver an answer it never spends more than milliseconds computing.
    match call_with_timeout(socket_path, &msg, AGENT_VM_CALL_TIMEOUT)? {
        ServerMessage::AgentRunAccepted { session_id, run_id } => {
            println!("session_id={session_id}");
            println!("run_id={run_id}");
            // Said out loud because the two ids above mean "this is writd's
            // to start, and yours to stop", not "this is running": a caller
            // that looked them up immediately and found nothing would
            // otherwise read that as a failure.
            println!("accepted: queued to start; stop it with `writ agent-vm stop {session_id}`");
            Ok(())
        }
        ServerMessage::Error { message } => Err(message.into()),
        other => Err(format!("unexpected response: {other:?}").into()),
    }
}

/// Build the guest image with Nix and load it into the local Apple container image
/// store.
fn build_agent_vm_guest_image(
    proof: bool,
    guest_system: Option<GuestSystemArg>,
    flake: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    let guest_system = resolve_guest_system(guest_system)?;
    let attr = guest_image_attr(proof, guest_system);
    nix_build_and_load_oci_image(&format!("{flake}#{attr}"))
}

/// Build the broker VM OCI image and load it into the Apple container store.
/// Mirrors [`build_agent_vm_guest_image`] for `broker_placement = vm`.
fn build_broker_vm_image(
    guest_system: Option<GuestSystemArg>,
    flake: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    let guest_system = resolve_guest_system(guest_system)?;
    let attr = broker_image_attr(guest_system);
    nix_build_and_load_oci_image(&format!("{flake}#{attr}"))
}

/// Resolve the target guest system, defaulting to the host architecture.
fn resolve_guest_system(
    guest_system: Option<GuestSystemArg>,
) -> Result<GuestSystem, Box<dyn std::error::Error>> {
    match guest_system {
        Some(g) => Ok(GuestSystem::from(g)),
        None => default_guest_system(std::env::consts::ARCH),
    }
}

/// `nix build` an OCI-archive flake output and `container image load` it. macOS
/// only — the `container` CLI is Apple's. The `nix build` step inherits stderr so
/// substituter progress is visible; stdout is captured for `--print-out-paths`.
fn nix_build_and_load_oci_image(flake_ref: &str) -> Result<(), Box<dyn std::error::Error>> {
    if std::env::consts::OS != "macos" {
        return Err(format!(
            "building agent VM images is macOS-only (Apple container CLI required); host OS is {}",
            std::env::consts::OS,
        )
        .into());
    }
    eprintln!("building {flake_ref}");
    let nix_output = writ_core::process_spawn::output(
        std::process::Command::new("nix")
            .args(["build", "--no-link", "--print-out-paths", flake_ref])
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::inherit()),
    )
    .map_err(|e| format!("failed to spawn nix: {e}"))?;
    if !nix_output.status.success() {
        return Err(format!(
            "nix build {flake_ref} failed with status {}",
            nix_output.status
        )
        .into());
    }
    let archive = String::from_utf8(nix_output.stdout)
        .map_err(|e| format!("nix build stdout was not valid UTF-8: {e}"))?
        .trim()
        .to_string();
    if archive.is_empty() {
        return Err("nix build printed no store path".into());
    }
    eprintln!("loading {archive} into Apple container store");
    let load_status =
        writ_core::process_spawn::output(std::process::Command::new("container").args([
            "image",
            "load",
            "--input",
            archive.as_str(),
        ]))
        .map_err(|e| format!("failed to spawn `container`: {e}"))?
        .status;
    if !load_status.success() {
        return Err(format!("container image load failed with status {load_status}").into());
    }
    println!("{archive}");
    Ok(())
}

impl From<WorkspaceWarmArg> for WorkspaceWarmMode {
    fn from(value: WorkspaceWarmArg) -> Self {
        match value {
            WorkspaceWarmArg::None => Self::None,
            WorkspaceWarmArg::Sources => Self::Sources,
            WorkspaceWarmArg::DevShell => Self::DevShell,
        }
    }
}

impl From<GuestSystemArg> for GuestSystem {
    fn from(value: GuestSystemArg) -> Self {
        match value {
            GuestSystemArg::Aarch64Linux => Self::Aarch64Linux,
            GuestSystemArg::X86_64Linux => Self::X86_64Linux,
        }
    }
}

fn build_capability(backend: BackendCmd) -> Result<CapabilityRequest, Box<dyn std::error::Error>> {
    let BackendCmd::Github { action } = backend;
    let repo_str = match &action {
        GithubCmd::Contents { repo, .. }
        | GithubCmd::Issues { repo, .. }
        | GithubCmd::PullRequests { repo, .. }
        | GithubCmd::Metadata { repo } => repo.clone(),
    };
    let repo: RepoRef = repo_str
        .parse()
        .map_err(|e| format!("invalid repo '{repo_str}': {e}"))?;

    let github_req = match action {
        GithubCmd::Contents { access, .. } => GitHubRequest::Contents {
            access: access.into(),
            repo,
        },
        GithubCmd::Issues { access, .. } => GitHubRequest::Issues {
            access: access.into(),
            repo,
        },
        GithubCmd::PullRequests { access, .. } => GitHubRequest::PullRequests {
            access: access.into(),
            repo,
        },
        GithubCmd::Metadata { .. } => GitHubRequest::Metadata { repo },
    };
    Ok(CapabilityRequest::GitHub(github_req))
}

/// One request, one reply. If the broker takes longer than this to
/// respond, something is wrong and the CLI should bail rather than
/// hang a shell pipeline. 60s is already far above any healthy
/// round-trip (the broker's own IDLE_READ_TIMEOUT is 60s, and a
/// healthy request/reply is milliseconds).
const CALL_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(60);
// Apple Container startup/teardown can include image cold-start, PF work, guest
// preflight probes. Keep the CLI patient enough that the daemon can return a
// definitive started/rolled-back result; a wedged daemon can hold the CLI until
// this same bound expires. The broker's idle read timeout is between request
// reads, not a response wall-time cap.
const AGENT_VM_CALL_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(300);
// Workspace starts may spend most of their time waiting for Nix substitute
// prefetching, and the daemon's workspace bootstrap timeout is 20 minutes.
const AGENT_VM_WORKSPACE_CALL_TIMEOUT: std::time::Duration =
    std::time::Duration::from_secs(30 * 60);
// `promote approve` shells the broker through the full mint → walk-and-sign →
// push → audit-write pipeline; for a multi-commit replay over a slow network
// this dwarfs the 60s default. The broker's `APPROVE_MINT_TTL_SECONDS` is
// 3600s, the upper bound on how long the broker is willing to spend before
// the minted token expires; a CLI cap above that adds nothing but invites
// shells to hang on a wedged daemon. 30 minutes matches
// `AGENT_VM_WORKSPACE_CALL_TIMEOUT` — both are "host CLI waits for broker
// to do potentially-network-bound work synchronously" — and leaves
// half the broker-side budget as headroom. A timeout here means the broker
// may still complete the push and stamp the resolution row; the operator's
// recourse is `writ promote show <id>` to find out.
const PROMOTE_APPROVE_CALL_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30 * 60);

#[derive(Debug, thiserror::Error)]
enum BrokerReplyError {
    #[error(
        "writ daemon at {} closed the connection without sending a reply; writd may have crashed or exited while handling the request, so check the writd logs for the daemon-side error",
        socket_path.display()
    )]
    ClosedWithoutReply { socket_path: PathBuf },
    #[error(
        "writ daemon at {} sent an empty reply; this is a protocol error, so check the writd logs for the daemon-side error",
        socket_path.display()
    )]
    EmptyReply { socket_path: PathBuf },
    #[error(
        "writ daemon at {} sent an incomplete JSON reply: {source}; reply preview: {preview}",
        socket_path.display()
    )]
    IncompleteJson {
        socket_path: PathBuf,
        preview: String,
        #[source]
        source: serde_json::Error,
    },
    #[error(
        "writ daemon at {} sent an invalid JSON reply: {source}; reply preview: {preview}",
        socket_path.display()
    )]
    InvalidJson {
        socket_path: PathBuf,
        preview: String,
        #[source]
        source: serde_json::Error,
    },
}

/// Which step of one call to the daemon was in flight when the socket
/// failed. The three share a cause type and differ only in which syscall
/// the operator should read the `io::Error` as, which is what a `step`
/// field says and three near-identical variants would not.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
enum CallStep {
    Write,
    Flush,
    Read,
}

impl std::fmt::Display for CallStep {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            CallStep::Write => "writing request to",
            CallStep::Flush => "flushing request to",
            CallStep::Read => "reading reply from",
        })
    }
}

/// Everything one call to the daemon can fail at, from connecting to
/// decoding what came back.
#[derive(Debug, thiserror::Error)]
enum BrokerCallError {
    #[error("cannot connect to {}: {source}", socket_path.display())]
    Connect {
        socket_path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("timed out waiting for the writ daemon at {}", socket_path.display())]
    BudgetExhausted { socket_path: PathBuf },
    #[error(
        "cannot bound the call to the writ daemon at {}: {source}",
        socket_path.display()
    )]
    SetTimeout {
        socket_path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("encoding request for writ daemon as JSON failed: {source}")]
    Encode {
        #[source]
        source: serde_json::Error,
    },
    #[error("{step} writ daemon at {} failed: {source}", socket_path.display())]
    Transport {
        socket_path: PathBuf,
        step: CallStep,
        #[source]
        source: std::io::Error,
    },
    /// Both directions of version skew arrive as `Error` from the daemon: a
    /// new one refusing our version, and an old one that could not parse
    /// `Hello` at all. The daemon's own prose is the only diagnosis there is.
    #[error("writ and writd disagree about the host protocol, so nothing was run: {message}")]
    ProtocolSkew { message: String },
    #[error(
        "writ daemon at {} answered the version handshake with {reply:?} instead of accepting \
         version {expected}",
        socket_path.display()
    )]
    HandshakeNotAccepted {
        socket_path: PathBuf,
        reply: Box<ServerMessage>,
        expected: u32,
    },
    #[error(transparent)]
    Reply(#[from] BrokerReplyError),
}

fn call(socket_path: &Path, msg: &ClientMessage) -> Result<ServerMessage, BrokerCallError> {
    call_with_timeout(socket_path, msg, CALL_TIMEOUT)
}

fn call_with_timeout(
    socket_path: &Path,
    msg: &ClientMessage,
    timeout: std::time::Duration,
) -> Result<ServerMessage, BrokerCallError> {
    let stream = UnixStream::connect(socket_path).map_err(|source| BrokerCallError::Connect {
        socket_path: socket_path.to_path_buf(),
        source,
    })?;

    // `timeout` is a budget for the whole call, not for each blocking read.
    // The socket options behind it (`SO_RCVTIMEO`/`SO_SNDTIMEO`) are per
    // syscall, so once the handshake made this two round trips instead of one,
    // setting them once would have let the total reach *twice* the caller's
    // bound — `promote approve`'s documented 30-minute ceiling becoming an
    // hour. One deadline, re-derived before each phase, keeps the number the
    // caller passed meaning what it says.
    let deadline = std::time::Instant::now() + timeout;

    let mut reader = BufReader::new(&stream);

    // The version handshake, and a full round trip before `msg` goes anywhere.
    // Not pipelined on purpose: a daemon too old to know `Hello` answers
    // `Error` and keeps reading, so a request sent alongside would be
    // dispatched by exactly the daemon that just failed the handshake.
    let hello = ClientMessage::Hello {
        protocol_version: writ::protocol::HOST_PROTOCOL_VERSION,
    };
    match write_and_read_reply(socket_path, &stream, &mut reader, &hello, deadline)? {
        ServerMessage::HelloAccepted { protocol_version }
            if protocol_version == writ::protocol::HOST_PROTOCOL_VERSION => {}
        // Both directions of skew arrive as `Error`: a new daemon refusing our
        // version, and an old one that could not parse `Hello` at all.
        ServerMessage::Error { message } => {
            return Err(BrokerCallError::ProtocolSkew { message });
        }
        other => {
            return Err(BrokerCallError::HandshakeNotAccepted {
                socket_path: socket_path.to_path_buf(),
                reply: Box::new(other),
                expected: writ::protocol::HOST_PROTOCOL_VERSION,
            });
        }
    }

    write_and_read_reply(socket_path, &stream, &mut reader, msg, deadline)
}

/// Set the socket's read and write timeouts to what is left of the call's
/// budget, so the two round trips share one deadline rather than getting one
/// each.
///
/// A budget already spent is an error rather than a zero timeout, and that is
/// not a stylistic choice: `set_read_timeout(Some(Duration::ZERO))` means *no
/// timeout at all* in `std`, so passing an exhausted budget through would
/// silently remove the bound at exactly the moment it was doing its job.
fn set_socket_timeouts_from_deadline(
    socket_path: &Path,
    stream: &UnixStream,
    deadline: std::time::Instant,
) -> Result<(), BrokerCallError> {
    let remaining = deadline.saturating_duration_since(std::time::Instant::now());
    if remaining.is_zero() {
        return Err(BrokerCallError::BudgetExhausted {
            socket_path: socket_path.to_path_buf(),
        });
    }
    let set_timeout = |source| BrokerCallError::SetTimeout {
        socket_path: socket_path.to_path_buf(),
        source,
    };
    // Both sides, so a stuck broker can't wedge the CLI on either write or read.
    stream
        .set_read_timeout(Some(remaining))
        .map_err(set_timeout)?;
    stream
        .set_write_timeout(Some(remaining))
        .map_err(set_timeout)?;
    Ok(())
}

/// Write one framed [`ClientMessage`] and read the framed [`ServerMessage`]
/// answering it, on an already-connected socket, within what is left of the
/// call's budget.
///
/// It applies the budget itself rather than trusting the caller to do so before
/// each round trip. That is the difference between an invariant and a habit:
/// the handshake made this two round trips, and a third would be one more place
/// to forget — after which the caller's timeout would quietly mean "per phase"
/// again.
fn write_and_read_reply(
    socket_path: &Path,
    stream: &UnixStream,
    reader: &mut BufReader<&UnixStream>,
    msg: &ClientMessage,
    deadline: std::time::Instant,
) -> Result<ServerMessage, BrokerCallError> {
    set_socket_timeouts_from_deadline(socket_path, stream, deadline)?;
    let line = writ::protocol::framing::encode_frame(msg)
        .map_err(|source| BrokerCallError::Encode { source })?;

    let at = |step| {
        move |source| BrokerCallError::Transport {
            socket_path: socket_path.to_path_buf(),
            step,
            source,
        }
    };

    let mut w = stream;
    w.write_all(line.as_bytes()).map_err(at(CallStep::Write))?;
    w.flush().map_err(at(CallStep::Flush))?;

    let mut reply = String::new();
    let bytes_read = reader.read_line(&mut reply).map_err(at(CallStep::Read))?;
    if bytes_read == 0 {
        return Err(BrokerReplyError::ClosedWithoutReply {
            socket_path: socket_path.to_path_buf(),
        }
        .into());
    }

    Ok(decode_server_reply(socket_path, &reply)?)
}

fn decode_server_reply(socket_path: &Path, reply: &str) -> Result<ServerMessage, BrokerReplyError> {
    let frame = reply.trim_end_matches(['\n', '\r']);
    if frame.trim().is_empty() {
        return Err(BrokerReplyError::EmptyReply {
            socket_path: socket_path.to_path_buf(),
        });
    }

    serde_json::from_str(frame).map_err(|source| {
        let preview = reply_preview(frame);
        if source.classify() == serde_json::error::Category::Eof {
            BrokerReplyError::IncompleteJson {
                socket_path: socket_path.to_path_buf(),
                preview,
                source,
            }
        } else {
            BrokerReplyError::InvalidJson {
                socket_path: socket_path.to_path_buf(),
                preview,
                source,
            }
        }
    })
}

fn reply_preview(reply: &str) -> String {
    const MAX_CHARS: usize = 160;
    let mut chars = reply.chars();
    let mut preview: String = chars.by_ref().take(MAX_CHARS).collect();
    if chars.next().is_some() {
        preview.push_str("...");
    }
    format!("{preview:?}")
}

#[cfg(test)]
mod tests {
    use super::*;

    /// If writd restarts and can't stop an old VM, it keeps trying. Don't let anybody work
    /// in that VM in the meantime.
    #[test]
    fn only_a_vm_that_writd_is_connected_to_can_be_attached() {
        let info = |runtime_attached| writ::protocol::AgentVmSessionInfo {
            session_id: SessionId::new(),
            status: writ::agent_vm_lifecycle::AgentVmSessionStateStatus::Running,
            subnet_index: 252,
            vm_name: "writ-agent-vm-sample".into(),
            network_name: "writ-agent-net-sample".into(),
            broker_urls: vec![],
            runtime_attached,
            network_health: writ::agent_vm_lifecycle::NetworkHealth::Unknown,
        };
        let sessions = vec![info(false), info(true)];
        let attach = |id| session_to_attach(sessions.clone(), id);
        assert_eq!(attach(sessions[1].session_id).unwrap(), sessions[1]);
        let error = attach(sessions[0].session_id).unwrap_err();
        assert!(error.contains("lost its connection"), "{error}");
        let error = attach(SessionId::new()).unwrap_err();
        assert!(error.contains("there is no agent VM"), "{error}");
    }

    /// **The call's timeout is a budget for the call, not for each read.**
    ///
    /// `SO_RCVTIMEO` applies per blocking syscall, so once the handshake made
    /// this two round trips, a single `set_read_timeout` would have let the
    /// total reach twice what the caller asked for — `promote approve`'s
    /// documented 30-minute ceiling silently becoming an hour. Re-deriving from
    /// one deadline is what keeps the number meaning what it says, and the
    /// observable consequence is that the second application is *strictly
    /// smaller* than the first.
    #[test]
    fn the_second_round_trip_gets_what_is_left_of_the_budget() {
        let (stream, _peer) = UnixStream::pair().unwrap();
        let path = Path::new("/nonexistent.sock");
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);

        set_socket_timeouts_from_deadline(path, &stream, deadline).unwrap();
        let first = stream.read_timeout().unwrap().unwrap();

        std::thread::sleep(std::time::Duration::from_millis(50));
        set_socket_timeouts_from_deadline(path, &stream, deadline).unwrap();
        let second = stream.read_timeout().unwrap().unwrap();

        assert!(
            second < first,
            "the second phase was handed a fresh budget: first={first:?} second={second:?}",
        );
        assert!(
            first <= std::time::Duration::from_secs(5),
            "the budget grew: {first:?}",
        );
        // The write side moves with it; a stuck broker must not be able to
        // wedge the CLI on either direction.
        assert_eq!(stream.write_timeout().unwrap().unwrap(), second);
    }

    /// An exhausted budget is an error, **not** a zero timeout.
    ///
    /// `set_read_timeout(Some(Duration::ZERO))` means *no timeout at all* in
    /// `std`, so passing the remaining budget straight through would remove the
    /// bound at exactly the moment it was doing its job. The trap is invisible
    /// at the call site, which is why it gets its own test.
    #[test]
    fn an_exhausted_budget_is_refused_rather_than_disabling_the_timeout() {
        let (stream, _peer) = UnixStream::pair().unwrap();
        let path = Path::new("/nonexistent.sock");
        stream
            .set_read_timeout(Some(std::time::Duration::from_secs(1)))
            .unwrap();

        let past = std::time::Instant::now() - std::time::Duration::from_secs(1);
        let err = set_socket_timeouts_from_deadline(path, &stream, past).unwrap_err();

        assert!(
            matches!(err, BrokerCallError::BudgetExhausted { ref socket_path } if socket_path == path),
            "expected BudgetExhausted for {path:?}, got {err:?}"
        );
        assert_eq!(
            stream.read_timeout().unwrap(),
            Some(std::time::Duration::from_secs(1)),
            "a refused budget must leave the socket's existing bound alone,              never replace it with the `Duration::ZERO` that means 'no timeout'",
        );
    }

    #[test]
    fn call_reports_closed_connection_without_raw_json_eof() {
        let dir = tempfile::tempdir().unwrap();
        let socket_path = dir.path().join("writ.sock");
        let listener = std::os::unix::net::UnixListener::bind(&socket_path).unwrap();
        let task = std::thread::spawn(move || {
            if let Ok((stream, _)) = listener.accept() {
                let mut request = String::new();
                let _ = BufReader::new(stream).read_line(&mut request);
            }
        });

        let err = call_with_timeout(
            &socket_path,
            &ClientMessage::ListAgentVms {},
            std::time::Duration::from_secs(2),
        )
        .unwrap_err();
        task.join().unwrap();

        // Naming the variant is what says the raw serde EOF never reached
        // the operator: an unparsed reply would have been `IncompleteJson`.
        assert!(
            matches!(
                err,
                BrokerCallError::Reply(BrokerReplyError::ClosedWithoutReply { .. })
            ),
            "expected ClosedWithoutReply, got {err:?}"
        );
    }

    #[test]
    fn decode_server_reply_reports_blank_line_as_empty_reply() {
        let err = decode_server_reply(Path::new("/tmp/writ.sock"), "\n").unwrap_err();

        // `EmptyReply` rather than a JSON error is the assertion: a blank line
        // is refused before serde ever sees it.
        assert!(
            matches!(err, BrokerReplyError::EmptyReply { .. }),
            "expected EmptyReply, got {err:?}"
        );
    }

    #[test]
    fn decode_server_reply_reports_incomplete_json_with_context() {
        let err = decode_server_reply(Path::new("/tmp/writ.sock"), "{").unwrap_err();

        assert!(
            matches!(
                err,
                BrokerReplyError::IncompleteJson { ref preview, .. } if preview == "\"{\""
            ),
            "expected IncompleteJson carrying the frame as its preview, got {err:?}"
        );
    }

    #[test]
    fn decode_server_reply_reports_malformed_json_with_context() {
        let err = decode_server_reply(Path::new("/tmp/writ.sock"), "not json\n").unwrap_err();

        assert!(
            matches!(
                err,
                BrokerReplyError::InvalidJson { ref preview, .. } if preview == "\"not json\""
            ),
            "expected InvalidJson carrying the frame as its preview, got {err:?}"
        );
    }

    #[test]
    fn agent_run_cli_accepts_agent_repo_prompt_and_warmup() {
        let args = Args::try_parse_from([
            "writ",
            "agent",
            "run",
            "--repo",
            "owner/repo",
            "--agent",
            "claude",
            "--model",
            "claude-test",
            "--prompt",
            "fix the failing test",
            "--warm",
            "sources",
        ])
        .unwrap();

        match args.cmd {
            Cmd::Agent {
                action:
                    AgentCmd::Run {
                        repo,
                        agent,
                        prompt,
                        model,
                        warm,
                        correlation_id,
                        ..
                    },
            } => {
                assert_eq!(repo, "owner/repo");
                assert_eq!(agent, AgentKind::Claude);
                assert_eq!(prompt, "fix the failing test");
                assert_eq!(model, "claude-test");
                assert_eq!(warm, WorkspaceWarmArg::Sources);
                assert!(correlation_id.is_none());
            }
            _ => panic!("unexpected command"),
        }
    }

    #[test]
    fn agent_run_cli_accepts_correlation_id_flag() {
        let args = Args::try_parse_from([
            "writ",
            "agent",
            "run",
            "--repo",
            "owner/repo",
            "--agent",
            "codex",
            "--model",
            "gpt-5.4-mini",
            "--prompt",
            "fix it",
            "--correlation-id",
            "feat-42_xyz",
        ])
        .unwrap();

        match args.cmd {
            Cmd::Agent {
                action: AgentCmd::Run { correlation_id, .. },
            } => {
                let id = correlation_id.expect("--correlation-id should parse");
                assert_eq!(id.as_str(), "feat-42_xyz");
            }
            _ => panic!("unexpected command"),
        }
    }

    /// `parse_correlation_id` runs `CorrelationId::try_new`, so the
    /// same character-class and length rules that gate the audit
    /// column also gate the CLI flag — no malformed value ever leaves
    /// the parser. A single representative bad byte is enough; the
    /// newtype's own tests exhaustively cover the class.
    #[test]
    fn agent_run_cli_rejects_invalid_correlation_id() {
        let err = match Args::try_parse_from([
            "writ",
            "agent",
            "run",
            "--repo",
            "owner/repo",
            "--agent",
            "codex",
            "--model",
            "gpt-5.4-mini",
            "--prompt",
            "fix it",
            "--correlation-id",
            "bad space",
        ]) {
            Ok(_) => panic!("expected clap to reject malformed --correlation-id"),
            Err(error) => error,
        };
        assert!(
            err.to_string().contains("--correlation-id"),
            "unexpected clap error: {err}"
        );
    }

    #[test]
    fn agent_run_cli_defaults_to_devshell_warmup() {
        let args = Args::try_parse_from([
            "writ",
            "agent",
            "run",
            "--repo",
            "owner/repo",
            "--agent",
            "codex",
            "--model",
            "gpt-5.4-mini",
            "--prompt",
            "fix it",
        ])
        .unwrap();

        match args.cmd {
            Cmd::Agent {
                action: AgentCmd::Run { warm, .. },
            } => assert_eq!(warm, WorkspaceWarmArg::DevShell),
            _ => panic!("unexpected command"),
        }
    }

    #[test]
    fn agent_run_cli_rejects_missing_model() {
        let err = match Args::try_parse_from([
            "writ",
            "agent",
            "run",
            "--repo",
            "owner/repo",
            "--agent",
            "codex",
            "--prompt",
            "fix it",
        ]) {
            Ok(_) => panic!("expected clap to reject missing --model"),
            Err(error) => error,
        };
        assert!(
            err.to_string().contains("--model"),
            "unexpected clap error: {err}"
        );
    }

    #[test]
    fn agent_run_protocol_message_redacts_prompt_in_debug() {
        let workspace = build_workspace_bootstrap_from_repo(
            "owner/repo".into(),
            None,
            WorkspaceWarmMode::DevShell,
        )
        .unwrap();
        let msg = ClientMessage::StartAgentRun {
            label: None,
            agent_kind: AgentKind::Claude,
            agent_model: "claude-test".into(),
            workspace,
            prompt: AgentPrompt::try_new("SECRET prompt").unwrap(),
            correlation_id: None,
        };

        let debug = format!("{msg:?}");

        assert!(!debug.contains("SECRET prompt"), "{debug}");
        assert!(debug.contains("<redacted>"), "{debug}");
    }

    /// The operator must either give the code from `writ promote show` or say
    /// that they are skipping the review. Giving neither or both is an error.
    #[test]
    fn promote_approve_cli_needs_exactly_one_kind_of_review() {
        let id = "22222222-2222-2222-2222-222222222222";
        let code = "ab".repeat(32);
        let parse = |flags: &[&str]| {
            let args = ["writ", "promote", "approve", id];
            let args = Args::try_parse_from(args.iter().chain(flags)).ok()?;
            let Cmd::Promote {
                action:
                    PromoteCmd::Approve {
                        request_id,
                        reviewed,
                        without_review,
                    },
            } = args.cmd
            else {
                panic!("unexpected command");
            };
            assert_eq!(request_id, id);
            Some((reviewed.map(|code| code.to_string()), without_review))
        };
        assert_eq!(
            parse(&["--reviewed", &code]),
            Some((Some(code.clone()), false))
        );
        assert_eq!(parse(&["--without-review"]), Some((None, true)));
        assert_eq!(parse(&[]), None);
        assert_eq!(parse(&["--reviewed", &code, "--without-review"]), None);
        assert_eq!(parse(&["--reviewed", &code[1..]]), None, "a truncated code");
    }

    /// `writ promote approve` with no positional argument must fail
    /// parse: the request id is the only thing identifying which push
    /// to approve, and there is no plausible default.
    #[test]
    fn promote_approve_cli_requires_request_id() {
        let err = match Args::try_parse_from(["writ", "promote", "approve"]) {
            Ok(_) => panic!("expected clap to reject missing request id"),
            Err(error) => error,
        };
        let msg = err.to_string();
        assert!(
            msg.contains("REQUEST_ID") || msg.contains("request_id") || msg.contains("required"),
            "unexpected clap error: {err}",
        );
    }

    /// `writ promote approve` must reject `--reason`. The wire
    /// shape has no reason field; accepting one and discarding it
    /// would be a lie. This test pins the variant stays bare — a
    /// future "add a reason field" PR has to delete this test
    /// deliberately, which is the right threshold for that decision.
    #[test]
    fn promote_approve_cli_rejects_reason_flag() {
        let err = match Args::try_parse_from([
            "writ",
            "promote",
            "approve",
            "33333333-3333-3333-3333-333333333333",
            "--without-review",
            "--reason",
            "lgtm",
        ]) {
            Ok(_) => panic!("expected clap to reject unknown --reason flag"),
            Err(error) => error,
        };
        let msg = err.to_string();
        assert!(
            msg.contains("--reason") || msg.contains("unexpected"),
            "unexpected clap error: {err}",
        );
    }

    #[test]
    fn promote_reject_cli_requires_reason_flag() {
        let err = match Args::try_parse_from([
            "writ",
            "promote",
            "reject",
            "11111111-1111-1111-1111-111111111111",
        ]) {
            Ok(_) => panic!("expected clap to reject missing --reason"),
            Err(error) => error,
        };
        assert!(
            err.to_string().contains("--reason"),
            "unexpected clap error: {err}"
        );
    }

    #[test]
    fn promote_reject_cli_parses_request_id_and_reason() {
        let args = Args::try_parse_from([
            "writ",
            "promote",
            "reject",
            "11111111-1111-1111-1111-111111111111",
            "--reason",
            "contains a secret",
        ])
        .unwrap();
        match args.cmd {
            Cmd::Promote {
                action: PromoteCmd::Reject { request_id, reason },
            } => {
                assert_eq!(request_id, "11111111-1111-1111-1111-111111111111");
                assert_eq!(reason, "contains a secret");
            }
            _ => panic!("unexpected command"),
        }
    }

    /// Clap must reject `promote reconcile` invocations that pass
    /// neither verdict flag — the `ArgGroup` declares the group
    /// required, so the parse should fail before the dispatch arm runs.
    #[test]
    fn promote_reconcile_cli_requires_one_verdict_flag() {
        let err = match Args::try_parse_from([
            "writ",
            "promote",
            "reconcile",
            "11111111-1111-1111-1111-111111111111",
        ]) {
            Ok(_) => panic!("expected clap to require a verdict flag"),
            Err(error) => error,
        };
        let rendered = err.to_string();
        assert!(
            rendered.contains("--confirmed-applied")
                || rendered.contains("--confirmed-not-applied"),
            "unexpected clap error: {rendered}",
        );
    }

    /// Clap must reject invocations that pass both verdict flags — the
    /// `ArgGroup` is single-valued by default, so `multiple(false)`
    /// makes the two flags mutually exclusive.
    #[test]
    fn promote_reconcile_cli_rejects_both_verdict_flags() {
        let err = match Args::try_parse_from([
            "writ",
            "promote",
            "reconcile",
            "11111111-1111-1111-1111-111111111111",
            "--confirmed-applied",
            "--confirmed-not-applied",
            "--new-app-tip",
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "--reason",
            "x",
            "--detail",
            "y",
        ]) {
            Ok(_) => panic!("expected clap to reject both verdict flags"),
            Err(error) => error,
        };
        let rendered = err.to_string();
        assert!(
            rendered.contains("cannot be used with"),
            "unexpected clap error: {rendered}",
        );
    }

    /// `--confirmed-applied` without `--new-app-tip` must fail at parse
    /// time; the `required_if_eq` predicate is what catches this before
    /// the daemon round-trip.
    #[test]
    fn promote_reconcile_cli_applied_requires_new_app_tip() {
        let err = match Args::try_parse_from([
            "writ",
            "promote",
            "reconcile",
            "11111111-1111-1111-1111-111111111111",
            "--confirmed-applied",
            "--reason",
            "operator confirmed via GitHub UI",
        ]) {
            Ok(_) => panic!("expected clap to require --new-app-tip"),
            Err(error) => error,
        };
        assert!(
            err.to_string().contains("--new-app-tip"),
            "unexpected clap error: {err}",
        );
    }

    /// `--confirmed-applied` without `--reason` must fail at parse time
    /// even when `--new-app-tip` is present; the reason is the audit
    /// row's free-form text and the broker rejects empty values.
    #[test]
    fn promote_reconcile_cli_applied_requires_reason() {
        let err = match Args::try_parse_from([
            "writ",
            "promote",
            "reconcile",
            "11111111-1111-1111-1111-111111111111",
            "--confirmed-applied",
            "--new-app-tip",
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        ]) {
            Ok(_) => panic!("expected clap to require --reason"),
            Err(error) => error,
        };
        assert!(
            err.to_string().contains("--reason"),
            "unexpected clap error: {err}",
        );
    }

    /// A mistyped verdict — operator wrote `--confirmed-not-applied`
    /// but supplied applied-side flags — must fail at parse time
    /// rather than have clap silently discard the would-be applied
    /// SHA. For an audit-recording command this is a footgun: ignoring
    /// the flag would record a different decision than the operator
    /// intended.
    #[test]
    fn promote_reconcile_cli_rejects_new_app_tip_with_not_applied() {
        let err = match Args::try_parse_from([
            "writ",
            "promote",
            "reconcile",
            "11111111-1111-1111-1111-111111111111",
            "--confirmed-not-applied",
            "--detail",
            "branch tip unchanged",
            "--new-app-tip",
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        ]) {
            Ok(_) => panic!("expected clap to reject --new-app-tip with --confirmed-not-applied"),
            Err(error) => error,
        };
        assert!(
            err.to_string().contains("cannot be used with"),
            "unexpected clap error: {err}",
        );
    }

    /// `--reason` paired with `--confirmed-not-applied` is the same
    /// contradiction shape — without `conflicts_with` the `--reason`
    /// would have been silently discarded in favour of `--detail`.
    #[test]
    fn promote_reconcile_cli_rejects_reason_with_not_applied() {
        let err = match Args::try_parse_from([
            "writ",
            "promote",
            "reconcile",
            "11111111-1111-1111-1111-111111111111",
            "--confirmed-not-applied",
            "--detail",
            "branch tip unchanged",
            "--reason",
            "wrong field",
        ]) {
            Ok(_) => panic!("expected clap to reject --reason with --confirmed-not-applied"),
            Err(error) => error,
        };
        assert!(
            err.to_string().contains("cannot be used with"),
            "unexpected clap error: {err}",
        );
    }

    /// `--detail` paired with `--confirmed-applied` is the inverse
    /// contradiction — without `conflicts_with` the `--detail` would
    /// have been silently discarded in favour of `--reason`.
    #[test]
    fn promote_reconcile_cli_rejects_detail_with_applied() {
        let err = match Args::try_parse_from([
            "writ",
            "promote",
            "reconcile",
            "11111111-1111-1111-1111-111111111111",
            "--confirmed-applied",
            "--new-app-tip",
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "--reason",
            "manual confirmation",
            "--detail",
            "wrong field",
        ]) {
            Ok(_) => panic!("expected clap to reject --detail with --confirmed-applied"),
            Err(error) => error,
        };
        assert!(
            err.to_string().contains("cannot be used with"),
            "unexpected clap error: {err}",
        );
    }

    /// `--confirmed-not-applied` without `--detail` must fail at parse
    /// time — symmetry with the applied-side `--reason` requirement.
    #[test]
    fn promote_reconcile_cli_not_applied_requires_detail() {
        let err = match Args::try_parse_from([
            "writ",
            "promote",
            "reconcile",
            "11111111-1111-1111-1111-111111111111",
            "--confirmed-not-applied",
        ]) {
            Ok(_) => panic!("expected clap to require --detail"),
            Err(error) => error,
        };
        assert!(
            err.to_string().contains("--detail"),
            "unexpected clap error: {err}",
        );
    }

    /// Happy path: a fully-specified applied invocation parses into the
    /// expected enum shape with every field preserved verbatim.
    #[test]
    fn promote_reconcile_cli_applied_parses_full_flag_set() {
        let args = Args::try_parse_from([
            "writ",
            "promote",
            "reconcile",
            "11111111-1111-1111-1111-111111111111",
            "--confirmed-applied",
            "--new-app-tip",
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "--reason",
            "confirmed via GitHub UI after PostPatchFailure",
        ])
        .unwrap();
        match args.cmd {
            Cmd::Promote {
                action:
                    PromoteCmd::Reconcile {
                        request_id,
                        confirmed_applied,
                        confirmed_not_applied,
                        new_app_tip,
                        reason,
                        detail,
                    },
            } => {
                assert_eq!(request_id, "11111111-1111-1111-1111-111111111111");
                assert!(confirmed_applied);
                assert!(!confirmed_not_applied);
                assert_eq!(
                    new_app_tip.as_deref(),
                    Some("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"),
                );
                assert_eq!(
                    reason.as_deref(),
                    Some("confirmed via GitHub UI after PostPatchFailure"),
                );
                assert_eq!(detail, None);
            }
            _ => panic!("unexpected command"),
        }
    }

    /// Happy path for the not-applied verdict; mirrors the applied
    /// parse test but with the inverse flag set.
    #[test]
    fn promote_reconcile_cli_not_applied_parses_full_flag_set() {
        let args = Args::try_parse_from([
            "writ",
            "promote",
            "reconcile",
            "22222222-2222-2222-2222-222222222222",
            "--confirmed-not-applied",
            "--detail",
            "branch tip unchanged on GitHub",
        ])
        .unwrap();
        match args.cmd {
            Cmd::Promote {
                action:
                    PromoteCmd::Reconcile {
                        request_id,
                        confirmed_applied,
                        confirmed_not_applied,
                        new_app_tip,
                        reason,
                        detail,
                    },
            } => {
                assert_eq!(request_id, "22222222-2222-2222-2222-222222222222");
                assert!(!confirmed_applied);
                assert!(confirmed_not_applied);
                assert_eq!(new_app_tip, None);
                assert_eq!(reason, None);
                assert_eq!(detail.as_deref(), Some("branch tip unchanged on GitHub"));
            }
            _ => panic!("unexpected command"),
        }
    }

    /// The broker tells a stale guest how to rebuild its image. That advice is a
    /// string in the library, and the CLI it names lives here — so nothing but
    /// this test stops the two from drifting. It caught the original: the
    /// message named `build-guest-image`, which does not parse.
    #[test]
    fn the_image_rebuild_advice_names_real_commands() {
        for command in [
            writ::vm_git::GUEST_IMAGE_REBUILD_COMMAND,
            writ::vm_git::BROKER_IMAGE_REBUILD_COMMAND,
        ] {
            let mut words = command.split_whitespace();
            assert_eq!(
                words.next(),
                Some("writ"),
                "the advice must invoke this binary: {command}",
            );
            Args::try_parse_from(std::iter::once("writ").chain(words)).unwrap_or_else(|err| {
                panic!("an operator is told to run `{command}`, which does not parse: {err}")
            });
        }
    }

    #[test]
    fn agent_vm_build_image_cli_defaults_flake_to_dot_and_proof_to_false() {
        let args = Args::try_parse_from(["writ", "agent-vm", "build-image"]).unwrap();
        match args.cmd {
            Cmd::AgentVm {
                action:
                    AgentVmCmd::BuildImage {
                        proof,
                        guest_system,
                        flake,
                    },
            } => {
                assert!(!proof);
                assert_eq!(guest_system, None);
                assert_eq!(flake, ".");
            }
            _ => panic!("unexpected command"),
        }
    }

    #[test]
    fn agent_vm_build_image_cli_accepts_proof_guest_system_and_flake() {
        let args = Args::try_parse_from([
            "writ",
            "agent-vm",
            "build-image",
            "--proof",
            "--guest-system",
            "x86_64-linux",
            "--flake",
            "/path/to/repo",
        ])
        .unwrap();
        match args.cmd {
            Cmd::AgentVm {
                action:
                    AgentVmCmd::BuildImage {
                        proof,
                        guest_system,
                        flake,
                    },
            } => {
                assert!(proof);
                assert_eq!(guest_system, Some(GuestSystemArg::X86_64Linux));
                assert_eq!(flake, "/path/to/repo");
            }
            _ => panic!("unexpected command"),
        }
    }

    #[test]
    fn agent_vm_build_broker_image_cli_defaults_and_accepts_guest_system_and_flake() {
        let args = Args::try_parse_from(["writ", "agent-vm", "build-broker-image"]).unwrap();
        match args.cmd {
            Cmd::AgentVm {
                action:
                    AgentVmCmd::BuildBrokerImage {
                        guest_system,
                        flake,
                    },
            } => {
                assert_eq!(guest_system, None);
                assert_eq!(flake, ".");
            }
            _ => panic!("unexpected command"),
        }

        let args = Args::try_parse_from([
            "writ",
            "agent-vm",
            "build-broker-image",
            "--guest-system",
            "aarch64-linux",
            "--flake",
            "/path/to/repo",
        ])
        .unwrap();
        match args.cmd {
            Cmd::AgentVm {
                action:
                    AgentVmCmd::BuildBrokerImage {
                        guest_system,
                        flake,
                    },
            } => {
                assert_eq!(guest_system, Some(GuestSystemArg::Aarch64Linux));
                assert_eq!(flake, "/path/to/repo");
            }
            _ => panic!("unexpected command"),
        }
    }

    #[test]
    fn agent_vm_build_image_cli_rejects_unknown_guest_system() {
        let err = match Args::try_parse_from([
            "writ",
            "agent-vm",
            "build-image",
            "--guest-system",
            "riscv64-linux",
        ]) {
            Ok(_) => panic!("clap should reject unknown guest-system values"),
            Err(error) => error,
        };
        assert!(
            err.to_string().contains("--guest-system"),
            "unexpected clap error: {err}",
        );
    }

    /// An envelope whose output bytes were swapped after signing is refused
    /// locally, before writd is asked anything.
    ///
    /// This is the failure that looks most like success. The metadata is
    /// untouched and its signature still verifies, so the daemon — which
    /// receives only those two things and re-derives the output digest from
    /// its own intact files — would truthfully answer "corroborated" about a
    /// note that is not the one on disk, and `writ agent verify` would print
    /// it and exit zero over a file whose body is now someone else's.
    #[test]
    fn an_envelope_whose_output_was_swapped_is_refused_before_the_daemon_is_asked() {
        use writ::run_envelope::{OutputEnvelope, SignedRunEnvelope};

        const SIGNING_PEM: &str = include_str!("../../tests/fixtures/ed25519_test_signing.key");
        let signing_key = writ::signing::WritSigningKey::from_openssh_pem(SIGNING_PEM).unwrap();
        let output = OutputEnvelope {
            stdout: b"what the agent wrote".to_vec(),
            stderr: Vec::new(),
            stdout_truncated_at: None,
            stderr_truncated_at: None,
        }
        .to_bytes();
        let metadata = writ::protocol::SignedRunMetadata {
            run_id: writ::agent_run::AgentRunId::new(),
            session_id: SessionId::new(),
            prompt_sha256: writ::agent_run::sha256_hex(b"prompt"),
            output_envelope_sha256: writ::agent_run::sha256_hex(&output),
            capabilities: Vec::new(),
            exit_code: 0,
            completed_at: writ::core::UnixMillis::from_millis(1_700_000_000),
            signing_key_fingerprint: signing_key.fingerprint(),
        };
        let signature = signing_key.sign(&metadata.canonical_bytes()).unwrap();

        // Untampered: accepted, and the request carries exactly the signed
        // metadata.
        let honest = SignedRunEnvelope {
            metadata: metadata.clone(),
            signature: signature.clone(),
            output,
        };
        match verification_request(&honest.to_bytes()).expect("an honest envelope is accepted") {
            ClientMessage::VerifyAgentRun {
                signed_metadata, ..
            } => assert_eq!(signed_metadata, metadata),
            other => panic!("expected VerifyAgentRun, got {other:?}"),
        }

        // Body swapped, metadata and signature untouched.
        let swapped = SignedRunEnvelope {
            metadata,
            signature,
            output: OutputEnvelope {
                stdout: b"what someone else wrote".to_vec(),
                stderr: Vec::new(),
                stdout_truncated_at: None,
                stderr_truncated_at: None,
            }
            .to_bytes(),
        };
        let err = verification_request(&swapped.to_bytes())
            .expect_err("a swapped body must not reach the daemon as a question about the note");
        assert!(
            err.contains("output digest mismatch"),
            "the refusal must name what is wrong, got: {err}",
        );
    }
}
