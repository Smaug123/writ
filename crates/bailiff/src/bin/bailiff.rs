//! The `bailiff plan` commands run agents through writ, record your decision
//! and let you inspect the results.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use clap::{ArgGroup, Parser, Subcommand};

use bailiff::bailiff_decision::{Decider, Decision};
use bailiff::bailiff_plan_implement::{
    SubmitImplementError, SubmitImplementInputs, submit_implement,
};
use bailiff::bailiff_plan_note::{DecisionNote, PlanId};
use bailiff::bailiff_plan_read::{list_plan_ids, read_dossier, read_full_plan, summarize_plan};
use bailiff::bailiff_plan_review::{SubmitReviewError, SubmitReviewInputs, submit_review};
use bailiff::bailiff_plan_state::PlanStage;
use bailiff::bailiff_plan_submit::{SubmitPlanInputs, submit_plan};
use bailiff::bailiff_plan_write::{
    WriteDecisionNoteError, WriteStageNoteError, write_decision_note,
};
use bailiff::bailiff_stage::open_plan_stage;
use bailiff::output::{
    write_bailiff_plan_dossier, write_bailiff_plan_list, write_bailiff_plan_show,
};
use writ::agent_run::{AgentPrompt, RunPurpose};
use writ::config::{BaseDirError, DefaultPath};
use writ::core::{AgentKind, CapabilitySet, NotesRef, RepoRef, UnixMillis};
use writ::notes_repo::NotesRepo;
use writ::run_verify::AllowedSigners;
use writ::vm_git::{AgentVmWorkspaceBootstrap, GitCloneRepo, WorkspaceWarmMode};
use writ::writ_client::WritClient;

/// The Git notes ref where writ stores signed agent results. Bailiff asks
/// writ to use this ref and reads from the same ref after fetching.
const WRIT_OUTPUT_REF: &str = "refs/notes/writ/v1/agent-outputs";

#[derive(Parser)]
#[command(
    name = "bailiff",
    about = "Draft, review and implement plans with agents run by writ"
)]
struct Args {
    /// Unix socket for writd. Defaults to $XDG_RUNTIME_DIR/writ/writd.sock
    /// or, if XDG_RUNTIME_DIR is unset, ~/.local/run/writ/writd.sock.
    #[arg(long, env = "WRIT_SOCKET")]
    socket: Option<PathBuf>,

    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Submit, review, decide on and implement plans, or inspect the results.
    Plan {
        #[command(subcommand)]
        action: PlanCmd,
    },
}

/// Options shared by the three commands that run agents.
#[derive(clap::Args)]
struct WorkflowArgs {
    /// UTF-8 file containing instructions for the agent. Reviewers and
    /// implementers also get the verified plan after these instructions.
    #[arg(long)]
    prompt_file: PathBuf,
    /// Repository for the agent to work in, in owner/name form. Planners and
    /// reviewers get read access. Implementers can propose changes for
    /// approval.
    #[arg(long)]
    repo: String,
    /// Bailiff’s bare Git repository. Bailiff creates it on first use.
    /// Defaults to $XDG_DATA_HOME/bailiff/repo or, if XDG_DATA_HOME is unset,
    /// ~/.local/share/bailiff/repo.
    #[arg(long)]
    bailiff_repo: Option<PathBuf>,
    /// Writ’s bare Git repository. Bailiff fetches signed results from here.
    /// Defaults to $XDG_DATA_HOME/writ/repo or, if XDG_DATA_HOME is unset,
    /// ~/.local/share/writ/repo.
    #[arg(long)]
    writ_repo: Option<PathBuf>,
    /// OpenSSH allowed_signers file listing the writ keys you trust to sign
    /// agent results.
    #[arg(long)]
    writ_allowed_signers: PathBuf,
}

#[derive(Subcommand)]
enum PlanCmd {
    /// Ask a planner to draft a new plan and print its ID.
    ///
    /// Bailiff checks writ’s signature before saving the submission. Use the
    /// printed ID with the review command.
    Submit {
        #[command(flatten)]
        workflow: WorkflowArgs,
        /// Unused UUID for this plan. Leave it out to generate one.
        #[arg(long)]
        plan_id: Option<PlanId>,
        /// Label for the run in writ’s audit log and bailiff’s notes. Use up
        /// to 128 bytes of printable ASCII with no leading or trailing
        /// spaces.
        #[arg(long, default_value = "plan-submit", value_parser = parse_run_purpose)]
        purpose: RunPurpose,
        /// Session label to help you find this run in writ’s audit log.
        #[arg(long)]
        label: Option<String>,
        /// Agent to identify as the planner when opening the writ session.
        #[arg(long, default_value = "claude", value_parser = parse_agent_kind)]
        agent: AgentKind,
        /// Model name to record on the writ session.
        #[arg(long)]
        model: Option<String>,
    },
    /// Accept or reject a reviewed plan.
    ///
    /// Run 'bailiff plan review' first, then choose either --accept or
    /// --reject. You can decide only once per plan.
    #[command(group(
        ArgGroup::new("decide_outcome")
            .required(true)
            .args(["accept", "reject"]),
    ))]
    Decide {
        /// UUID of the reviewed plan.
        #[arg(long)]
        plan_id: PlanId,
        /// Allow an implementer to work on this plan.
        #[arg(long)]
        accept: bool,
        /// End work on this plan. To try again, submit a new plan.
        #[arg(long)]
        reject: bool,
        /// Name to record as the person making the decision. Defaults to
        /// cli:$USER. Supply a name if $USER is unset or empty.
        #[arg(long)]
        decider: Option<String>,
        /// Bailiff’s bare Git repository. Bailiff creates it on first use.
        /// Defaults to $XDG_DATA_HOME/bailiff/repo or, if XDG_DATA_HOME is
        /// unset, ~/.local/share/bailiff/repo.
        #[arg(long)]
        bailiff_repo: Option<PathBuf>,
    },
    /// Ask a reviewer to assess a submitted plan.
    ///
    /// Bailiff checks writ’s signature on the plan, appends the plan to your
    /// instructions and runs the reviewer. On success it prints the Git
    /// object ID of the review note.
    Review {
        /// UUID of the submitted plan.
        #[arg(long)]
        plan_id: PlanId,
        #[command(flatten)]
        workflow: WorkflowArgs,
        /// Label for the run in writ’s audit log and bailiff’s notes. Use up
        /// to 128 bytes of printable ASCII with no leading or trailing
        /// spaces.
        #[arg(long, default_value = "plan-review", value_parser = parse_run_purpose)]
        purpose: RunPurpose,
        /// Session label to help you find this run in writ’s audit log.
        #[arg(long)]
        label: Option<String>,
        /// Agent to identify as the reviewer when opening the writ session.
        #[arg(long, default_value = "claude", value_parser = parse_agent_kind)]
        agent: AgentKind,
        /// Model name to record on the writ session.
        #[arg(long)]
        model: Option<String>,
    },
    /// Run an implementer on an accepted plan in a virtual machine.
    ///
    /// Bailiff appends the verified plan to your instructions. If the agent
    /// pushes changes, Writ holds them for review. An operator must approve
    /// each push separately before Writ updates the branch on GitHub.
    /// Use 'writ promote list' to see pending pushes.
    ///
    /// On success, Bailiff prints the Git object ID of the implementation
    /// note. Running this command again starts a new attempt. Use 'bailiff
    /// plan dossier' to compare the results. After 32 recorded attempts
    /// you’ll need to submit a new plan.
    Implement {
        /// UUID of the accepted plan.
        #[arg(long)]
        plan_id: PlanId,
        #[command(flatten)]
        workflow: WorkflowArgs,
        /// Label for the run in writ’s audit log and bailiff’s notes. Use up
        /// to 128 bytes of printable ASCII with no leading or trailing
        /// spaces.
        #[arg(long, default_value = "plan-implement", value_parser = parse_run_purpose)]
        purpose: RunPurpose,
        /// Implementer identity. Writ uses it to select the GitHub App when
        /// an operator approves a push.
        #[arg(long, default_value = "claude", value_parser = parse_agent_kind)]
        agent: AgentKind,
        /// Model name for this run. Writ requires it for agents running in a
        /// virtual machine.
        #[arg(long)]
        model: String,
        /// How much of the Nix environment to prepare before the agent
        /// starts. Choose 'none' to skip preparation, 'sources' to fetch the
        /// sources for the flake’s devShell or 'devshell' to build the full
        /// environment.
        #[arg(long, default_value = "devshell", value_parser = parse_workspace_warm)]
        workspace_warm: WorkspaceWarmMode,
        /// Where to check out the repository in the VM. For owner/example,
        /// the default is /workspace/example.
        #[arg(long)]
        workspace_destination: Option<PathBuf>,
    },
    /// List each plan’s ID, state and timestamps.
    ///
    /// Bailiff reads local notes without checking signatures. Use 'bailiff
    /// plan show' to verify the records for one plan. An empty repository
    /// prints 'no plans'.
    List {
        /// Bailiff’s bare Git repository. Bailiff creates it on first use.
        /// Defaults to $XDG_DATA_HOME/bailiff/repo or, if XDG_DATA_HOME is
        /// unset, ~/.local/share/bailiff/repo.
        #[arg(long)]
        bailiff_repo: Option<PathBuf>,
    },
    /// Show a plan’s history and check the signatures on its agent results.
    ///
    /// This command works offline. It uses bailiff’s local copy of writ’s
    /// records, so a missing result may mean that copy is out of date. Each
    /// agent run gets its own verification status. The operator’s decision is
    /// unsigned.
    Show {
        /// UUID of the plan to inspect.
        #[arg(long)]
        plan_id: PlanId,
        /// OpenSSH allowed_signers file listing the writ keys you trust to
        /// sign agent results.
        #[arg(long)]
        writ_allowed_signers: PathBuf,
        /// Bailiff’s bare Git repository. Bailiff creates it on first use.
        /// Defaults to $XDG_DATA_HOME/bailiff/repo or, if XDG_DATA_HOME is
        /// unset, ~/.local/share/bailiff/repo.
        #[arg(long)]
        bailiff_repo: Option<PathBuf>,
    },
    /// Compare the outputs of all implementation attempts for a plan.
    ///
    /// Bailiff fetches writ’s records, then prints the plan once followed by
    /// each attempt’s output. If a check fails, you’ll see the error in place
    /// of that output.
    ///
    /// Redirect the result to a file. Agents can write arbitrary bytes. A
    /// line such as stdout_bytes=12 means exactly 12 bytes follow, then a
    /// newline. The plan uses the same format with plan_body_bytes.
    Dossier {
        /// UUID of the plan to inspect.
        #[arg(long)]
        plan_id: PlanId,
        /// Bailiff’s bare Git repository. Bailiff creates it on first use.
        /// Defaults to $XDG_DATA_HOME/bailiff/repo or, if XDG_DATA_HOME is
        /// unset, ~/.local/share/bailiff/repo.
        #[arg(long)]
        bailiff_repo: Option<PathBuf>,
        /// Writ’s bare Git repository. Bailiff fetches signed results from
        /// here. Defaults to $XDG_DATA_HOME/writ/repo or, if XDG_DATA_HOME is
        /// unset, ~/.local/share/writ/repo.
        #[arg(long)]
        writ_repo: Option<PathBuf>,
        /// OpenSSH allowed_signers file listing the writ keys you trust to
        /// sign agent results.
        #[arg(long)]
        writ_allowed_signers: PathBuf,
        /// Allow raw agent output on a terminal.
        ///
        /// Bailiff normally refuses to print a dossier to a terminal. An
        /// agent can include control sequences that erase or rewrite earlier
        /// lines, even the verification results.
        #[arg(long)]
        allow_terminal: bool,
    },
}

fn parse_agent_kind(raw: &str) -> Result<AgentKind, String> {
    raw.parse::<AgentKind>().map_err(|e| e.to_string())
}

// Reject a typo before we lock the plan or open a writ session.
fn parse_run_purpose(raw: &str) -> Result<RunPurpose, String> {
    raw.parse::<RunPurpose>().map_err(|e| e.to_string())
}

// Keep the flag values in sync with the workspace settings writ accepts.
fn parse_workspace_warm(raw: &str) -> Result<WorkspaceWarmMode, String> {
    match raw {
        "none" => Ok(WorkspaceWarmMode::None),
        "sources" => Ok(WorkspaceWarmMode::Sources),
        "devshell" => Ok(WorkspaceWarmMode::DevShell),
        other => Err(format!(
            "expected `none`, `sources`, or `devshell`, got {other:?}"
        )),
    }
}

/// Prepare the VM checkout and reject paths that writ can’t receive as JSON.
fn build_implement_workspace_bootstrap(
    repo: &RepoRef,
    destination: Option<PathBuf>,
    warm: WorkspaceWarmMode,
) -> Result<AgentVmWorkspaceBootstrap, String> {
    // Unix paths can contain invalid UTF-8. The client assumes it can
    // serialise every request and would panic on such a path.
    if let Some(dest) = destination.as_ref()
        && dest.to_str().is_none()
    {
        return Err(format!(
            "--workspace-destination {dest:?} is not valid UTF-8; the wire is \
             newline-delimited JSON and serde_json refuses to encode non-UTF-8 \
             paths, so the request would crash the client instead of round-\
             tripping",
        ));
    }
    let workspace_repo = GitCloneRepo::new(repo.clone())
        .map_err(|e| format!("--repo {repo} is not a valid workspace target: {e}"))?;
    Ok(AgentVmWorkspaceBootstrap {
        repo: workspace_repo,
        destination,
        warm,
    })
}

fn main() {
    if let Err(e) = run() {
        eprintln!("error: {e}");
        std::process::exit(1);
    }
}

fn run() -> Result<(), Box<dyn std::error::Error>> {
    writ::telemetry::init("warn")?;
    let args = Args::parse();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    runtime.block_on(dispatch(args.cmd, args.socket))
}

// Only commands that contact writd need a socket. Let an operator inspect a
// plan or record a decision even when there’s no default runtime directory.
fn socket_path(socket: Option<PathBuf>) -> Result<PathBuf, BaseDirError> {
    writ::config::default_paths::SOCKET.or_resolve(socket)
}

async fn dispatch(cmd: Cmd, socket: Option<PathBuf>) -> Result<(), Box<dyn std::error::Error>> {
    match cmd {
        Cmd::Plan { action } => match action {
            PlanCmd::Submit {
                workflow,
                plan_id,
                purpose,
                label,
                agent,
                model,
            } => {
                plan_submit(
                    socket_path(socket)?,
                    workflow,
                    plan_id,
                    purpose,
                    label,
                    agent,
                    model,
                )
                .await
            }
            PlanCmd::Decide {
                plan_id,
                accept,
                reject,
                decider,
                bailiff_repo,
            } => plan_decide(plan_id, accept, reject, decider, bailiff_repo).await,
            PlanCmd::Review {
                plan_id,
                workflow,
                purpose,
                label,
                agent,
                model,
            } => {
                plan_review(
                    socket_path(socket)?,
                    plan_id,
                    workflow,
                    purpose,
                    label,
                    agent,
                    model,
                )
                .await
            }
            PlanCmd::Implement {
                plan_id,
                workflow,
                purpose,
                agent,
                model,
                workspace_warm,
                workspace_destination,
            } => {
                plan_implement(
                    socket_path(socket)?,
                    plan_id,
                    workflow,
                    purpose,
                    agent,
                    model,
                    workspace_warm,
                    workspace_destination,
                )
                .await
            }
            PlanCmd::List { bailiff_repo } => plan_list(bailiff_repo).await,
            PlanCmd::Show {
                plan_id,
                writ_allowed_signers,
                bailiff_repo,
            } => plan_show(plan_id, writ_allowed_signers, bailiff_repo).await,
            PlanCmd::Dossier {
                plan_id,
                bailiff_repo,
                writ_repo,
                writ_allowed_signers,
                allow_terminal,
            } => {
                plan_dossier(
                    plan_id,
                    bailiff_repo,
                    writ_repo,
                    writ_allowed_signers,
                    allow_terminal,
                )
                .await
            }
        },
    }
}

async fn plan_submit(
    socket_path: PathBuf,
    workflow: WorkflowArgs,
    plan_id: Option<PlanId>,
    purpose: RunPurpose,
    label: Option<String>,
    agent: AgentKind,
    model: Option<String>,
) -> Result<(), Box<dyn std::error::Error>> {
    let OpenedWorkflow {
        prompt,
        repo,
        writ_repo_path,
        allowed,
        bailiff,
        writ_output_ref,
    } = workflow.open().await?;

    let plan_id = plan_id.unwrap_or_else(PlanId::new);

    let inputs = SubmitPlanInputs {
        prompt,
        capabilities: vec![CapabilitySet::WorkspaceRead { repo }],
        purpose,
        writ_output_ref,
        session_label: label,
        session_agent_kind: Some(agent),
        session_agent_model: model,
        plan_id,
    };

    let client = WritClient::new(&socket_path);
    let outcome = submit_plan(&client, bailiff, &writ_repo_path, allowed, inputs).await?;
    println!("{}", outcome.plan_id);
    Ok(())
}

async fn plan_review(
    socket_path: PathBuf,
    plan_id: PlanId,
    workflow: WorkflowArgs,
    purpose: RunPurpose,
    label: Option<String>,
    agent: AgentKind,
    model: Option<String>,
) -> Result<(), Box<dyn std::error::Error>> {
    let OpenedWorkflow {
        prompt,
        repo,
        writ_repo_path,
        allowed,
        bailiff,
        writ_output_ref,
    } = workflow.open().await?;

    let inputs = SubmitReviewInputs {
        plan_id,
        reviewer_instructions: prompt,
        capabilities: vec![CapabilitySet::WorkspaceRead { repo }],
        purpose,
        writ_output_ref,
        session_label: label,
        session_agent_kind: Some(agent),
        session_agent_model: model,
    };

    let client = WritClient::new(&socket_path);
    match submit_review(&client, bailiff, &writ_repo_path, allowed, inputs).await {
        Ok(outcome) => {
            println!("{}", outcome.review_note_oid);
            Ok(())
        }
        // A different writer may have recorded a review while the agent ran.
        Err(SubmitReviewError::WriteReviewNote {
            session_id: _,
            source:
                WriteStageNoteError::AlreadyRecorded {
                    stage,
                    plan_id,
                    target_oid,
                },
        }) => Err(format!(
            "{stage} already recorded for plan {plan_id} at target {target_oid}; bailiff does not \
             overwrite it. Submission and review are one per plan, so the recourse there is a \
             fresh plan; implementer attempts are repeatable, so seeing this for one means two \
             writers raced for the same attempt index and the other won"
        )
        .into()),
        Err(e) => Err(format!("{e}").into()),
    }
}

/// Run one implementation attempt and print its note’s object ID.
#[allow(clippy::too_many_arguments)]
async fn plan_implement(
    socket_path: PathBuf,
    plan_id: PlanId,
    workflow: WorkflowArgs,
    purpose: RunPurpose,
    agent: AgentKind,
    model: String,
    workspace_warm: WorkspaceWarmMode,
    workspace_destination: Option<PathBuf>,
) -> Result<(), Box<dyn std::error::Error>> {
    let OpenedWorkflow {
        prompt,
        repo,
        writ_repo_path,
        allowed,
        bailiff,
        writ_output_ref,
    } = workflow.open().await?;

    // The VM checkout and the write permission must refer to the same
    // repository. Use --repo for both.
    let workspace =
        build_implement_workspace_bootstrap(&repo, workspace_destination, workspace_warm)?;

    let inputs = SubmitImplementInputs {
        plan_id,
        feature_prompt: prompt,
        capabilities: vec![CapabilitySet::WorkspaceWrite { repo }],
        purpose,
        writ_output_ref,
        session_agent_kind: agent,
        session_agent_model: model,
        workspace,
    };

    let client = WritClient::new(&socket_path);
    match submit_implement(&client, bailiff, &writ_repo_path, allowed, inputs).await {
        Ok(outcome) => {
            println!("{}", outcome.implement_note_oid);
            Ok(())
        }
        // The implementer has already run. Another writer claimed this
        // attempt number before we could save its result.
        Err(SubmitImplementError::WriteImplementNote {
            session_id: _,
            source:
                WriteStageNoteError::AlreadyRecorded {
                    stage,
                    plan_id,
                    target_oid,
                },
        }) => Err(format!(
            "{stage} already recorded for plan {plan_id} at target {target_oid}; bailiff does not \
             overwrite it. Submission and review are one per plan, so the recourse there is a \
             fresh plan; implementer attempts are repeatable, so seeing this for one means two \
             writers raced for the same attempt index and the other won"
        )
        .into()),
        Err(e) => Err(format!("{e}").into()),
    }
}

/// The local inputs and open notes repository for one agent run.
struct OpenedWorkflow {
    prompt: AgentPrompt,
    repo: RepoRef,
    writ_repo_path: PathBuf,
    allowed: AllowedSigners,
    bailiff: Arc<NotesRepo>,
    writ_output_ref: NotesRef,
}

impl WorkflowArgs {
    /// Validate the prompt, repository name and signing keys before
    /// contacting writ.
    async fn open(self) -> Result<OpenedWorkflow, Box<dyn std::error::Error>> {
        let prompt = read_prompt(&self.prompt_file)?;
        let repo: RepoRef = self
            .repo
            .parse()
            .map_err(|e| format!("--repo {:?} is not 'owner/name': {e}", self.repo))?;
        let bailiff_repo_path = BAILIFF_REPO.or_resolve(self.bailiff_repo)?;
        let writ_repo_path = WRIT_NOTES_REPO.or_resolve(self.writ_repo)?;
        let allowed = read_allowed_signers(&self.writ_allowed_signers)?;
        let bailiff = Arc::new(open_bailiff_repo(bailiff_repo_path).await?);
        Ok(OpenedWorkflow {
            prompt,
            repo,
            writ_repo_path,
            allowed,
            bailiff,
            writ_output_ref: writ_output_ref(),
        })
    }
}

/// Read a UTF-8 prompt and check that writ will accept it.
fn read_prompt(prompt_file: &Path) -> Result<AgentPrompt, Box<dyn std::error::Error>> {
    let prompt_bytes = std::fs::read(prompt_file)
        .map_err(|e| format!("reading prompt file {}: {e}", prompt_file.display()))?;
    let prompt_str = String::from_utf8(prompt_bytes).map_err(|e| {
        format!(
            "prompt file {} is not valid UTF-8: {e}",
            prompt_file.display()
        )
    })?;
    AgentPrompt::try_new(prompt_str)
        .map_err(|e| format!("prompt from {} rejected: {e}", prompt_file.display()).into())
}

/// Read the keys the operator trusts to sign writ results.
fn read_allowed_signers(path: &Path) -> Result<AllowedSigners, Box<dyn std::error::Error>> {
    let text = std::fs::read_to_string(path)
        .map_err(|e| format!("reading writ allowed-signers file {}: {e}", path.display()))?;
    AllowedSigners::from_openssh_lines(&text)
        .map_err(|e| format!("parsing writ allowed-signers file {}: {e}", path.display()).into())
}

// Opening a repository runs Git, which would block the async runtime.
async fn open_bailiff_repo(path: PathBuf) -> Result<NotesRepo, Box<dyn std::error::Error>> {
    let path_for_init = path.clone();
    tokio::task::spawn_blocking(move || NotesRepo::init_or_open(path_for_init))
        .await
        .map_err(|e| format!("bailiff-repo init task failed: {e}"))?
        .map_err(|e| format!("opening bailiff repo at {}: {e}", path.display()).into())
}

fn writ_output_ref() -> NotesRef {
    NotesRef::try_new(WRIT_OUTPUT_REF).expect("WRIT_OUTPUT_REF is a static well-formed ref")
}

/// Where bailiff keeps plan notes.
const BAILIFF_REPO: DefaultPath = DefaultPath {
    what: "bailiff's notes repo",
    override_hint: "`--bailiff-repo`",
    xdg_var: "XDG_DATA_HOME",
    xdg_suffix: "bailiff/repo",
    home_suffix: ".local/share/bailiff/repo",
};

// Use writd’s default location, but point users to the flag this command
// accepts if they need to override it.
const WRIT_NOTES_REPO: DefaultPath =
    writ::config::default_paths::NOTES_REPO.with_override_hint("`--writ-repo`");

async fn plan_decide(
    plan_id: PlanId,
    accept: bool,
    reject: bool,
    decider: Option<String>,
    bailiff_repo: Option<PathBuf>,
) -> Result<(), Box<dyn std::error::Error>> {
    let outcome = resolve_decision_outcome(accept, reject);
    let user_env = std::env::var("USER").ok().filter(|s| !s.is_empty());
    let decider = resolve_decider(decider, user_env)?;
    let bailiff_repo_path = BAILIFF_REPO.or_resolve(bailiff_repo)?;

    let repo = open_bailiff_repo(bailiff_repo_path).await?;

    // A decision can only follow a review. Without this check, writing a
    // decision for an unknown ID would create a plan with no submission.
    let mut guard = open_plan_stage(Arc::new(repo), plan_id, PlanStage::Decide)
        .await
        .map_err(|e| format!("{e}"))?;

    let result = guard
        .run_blocking(move |repo| {
            // We might have waited for an entire review while taking the
            // lock. A timestamp taken before that wait could put the decision
            // before the review.
            let note = DecisionNote {
                plan_id,
                outcome,
                decider,
                decided_at: UnixMillis::now(),
            };
            write_decision_note(repo, &note)
        })
        .await
        .map_err(|e| format!("decide task failed: {e}"))?;

    match result {
        Ok(_target_oid) => Ok(()),
        Err(WriteDecisionNoteError::DecisionAlreadyRecorded {
            plan_id,
            target_oid,
        }) => Err(format!(
            "decision already recorded for plan {plan_id} at target {target_oid}; bailiff does not overwrite verdicts — submit a fresh plan if the operator wants to change course"
        )
        .into()),
        Err(e) => Err(format!("recording decision: {e}").into()),
    }
}

async fn plan_list(bailiff_repo: Option<PathBuf>) -> Result<(), Box<dyn std::error::Error>> {
    let bailiff_repo_path = BAILIFF_REPO.or_resolve(bailiff_repo)?;

    // Run all the blocking Git commands together and return only the
    // summaries.
    let bailiff_repo_path_for_task = bailiff_repo_path.clone();
    let result: Result<Vec<_>, ListError> = tokio::task::spawn_blocking(move || {
        let repo = NotesRepo::init_or_open(bailiff_repo_path_for_task)?;
        let ids = list_plan_ids(&repo).map_err(ListError::List)?;
        let mut summaries = Vec::with_capacity(ids.len());
        for id in ids {
            summaries.push(summarize_plan(&repo, id).map_err(ListError::Summarize)?);
        }
        Ok(summaries)
    })
    .await
    .map_err(|e| format!("list task failed: {e}"))?;

    let summaries = match result {
        Ok(s) => s,
        Err(ListError::OpenRepo(e)) => {
            return Err(format!(
                "opening bailiff repo at {}: {e}",
                bailiff_repo_path.display()
            )
            .into());
        }
        Err(ListError::List(e)) => return Err(format!("listing plans: {e}").into()),
        Err(ListError::Summarize(e)) => return Err(format!("summarizing plan: {e}").into()),
    };

    let stdout = std::io::stdout();
    let mut handle = stdout.lock();
    write_bailiff_plan_list(&mut handle, &summaries)?;
    Ok(())
}

/// Which step failed while listing the plans.
enum ListError {
    OpenRepo(writ::notes_repo::NotesRepoError),
    List(bailiff::bailiff_plan_read::ListPlanIdsError),
    Summarize(bailiff::bailiff_plan_read::SummarizePlanError),
}

impl From<writ::notes_repo::NotesRepoError> for ListError {
    fn from(e: writ::notes_repo::NotesRepoError) -> Self {
        ListError::OpenRepo(e)
    }
}

async fn plan_show(
    plan_id: PlanId,
    writ_allowed_signers: PathBuf,
    bailiff_repo: Option<PathBuf>,
) -> Result<(), Box<dyn std::error::Error>> {
    // Check the keys before opening or creating the repository.
    let allowed = read_allowed_signers(&writ_allowed_signers)?;

    let bailiff_repo_path = BAILIFF_REPO.or_resolve(bailiff_repo)?;

    // Keep both the Git commands and the signature checks off the async
    // runtime.
    let bailiff_repo_path_for_task = bailiff_repo_path.clone();
    let result: Result<_, ShowError> = tokio::task::spawn_blocking(move || {
        let repo = NotesRepo::init_or_open(bailiff_repo_path_for_task)?;
        read_full_plan(&repo, plan_id, &allowed).map_err(ShowError::ReadFullPlan)
    })
    .await
    .map_err(|e| format!("show task failed: {e}"))?;

    let view = match result {
        Ok(v) => v,
        Err(ShowError::OpenRepo(e)) => {
            return Err(format!(
                "opening bailiff repo at {}: {e}",
                bailiff_repo_path.display()
            )
            .into());
        }
        Err(ShowError::ReadFullPlan(e)) => return Err(format!("reading plan: {e}").into()),
    };

    let stdout = std::io::stdout();
    let mut handle = stdout.lock();
    write_bailiff_plan_show(&mut handle, &view)?;
    Ok(())
}

/// Write the plan and the output of each attempt, refusing raw terminal
/// output unless the operator opts in.
async fn plan_dossier(
    plan_id: PlanId,
    bailiff_repo: Option<PathBuf>,
    writ_repo: Option<PathBuf>,
    writ_allowed_signers: PathBuf,
    allow_terminal: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    // An agent can print control sequences that overwrite the verification
    // status on screen. Check the destination before fetching anything.
    if !allow_terminal && std::io::IsTerminal::is_terminal(&std::io::stdout()) {
        return Err(
            "refusing to write a dossier to a terminal: it embeds implementer stdout \
                    verbatim, and those bytes can rewrite what you see (including the \
                    verification lines). Redirect to a file or a pager, or pass \
                    --allow-terminal to accept that risk"
                .into(),
        );
    }

    let allowed = read_allowed_signers(&writ_allowed_signers)?;

    let bailiff_repo_path = BAILIFF_REPO.or_resolve(bailiff_repo)?;
    let writ_repo_path = WRIT_NOTES_REPO.or_resolve(writ_repo)?;
    let writ_output_ref = writ_output_ref();

    let bailiff_repo_path_for_task = bailiff_repo_path.clone();
    let result: Result<_, DossierError> = tokio::task::spawn_blocking(move || {
        let repo = NotesRepo::init_or_open(bailiff_repo_path_for_task)?;
        read_dossier(&repo, plan_id, &writ_repo_path, &writ_output_ref, &allowed)
            .map_err(DossierError::ReadDossier)
    })
    .await
    .map_err(|e| format!("dossier task failed: {e}"))?;

    let dossier = match result {
        Ok(d) => d,
        Err(DossierError::OpenRepo(e)) => {
            return Err(format!(
                "opening bailiff repo at {}: {e}",
                bailiff_repo_path.display()
            )
            .into());
        }
        Err(DossierError::ReadDossier(e)) => {
            return Err(format!("assembling the dossier: {e}").into());
        }
    };

    let stdout = std::io::stdout();
    let mut handle = stdout.lock();
    write_bailiff_plan_dossier(&mut handle, &dossier)?;
    Ok(())
}

/// Which step failed while reading the history for `show`.
enum ShowError {
    OpenRepo(writ::notes_repo::NotesRepoError),
    ReadFullPlan(bailiff::bailiff_plan_read::ReadFullPlanError),
}

/// Which step failed while collecting the outputs for `dossier`.
enum DossierError {
    OpenRepo(writ::notes_repo::NotesRepoError),
    ReadDossier(bailiff::bailiff_plan_read::ReadDossierError),
}

impl From<writ::notes_repo::NotesRepoError> for DossierError {
    fn from(e: writ::notes_repo::NotesRepoError) -> Self {
        DossierError::OpenRepo(e)
    }
}

impl From<writ::notes_repo::NotesRepoError> for ShowError {
    fn from(e: writ::notes_repo::NotesRepoError) -> Self {
        ShowError::OpenRepo(e)
    }
}

/// Read the operator’s verdict. Clap requires exactly one flag.
fn resolve_decision_outcome(accept: bool, reject: bool) -> Decision {
    match (accept, reject) {
        (true, false) => Decision::Accepted,
        (false, true) => Decision::Rejected,
        (false, false) | (true, true) => {
            unreachable!("clap ArgGroup enforces exactly one of --accept / --reject")
        }
    }
}

/// Use `--decider` if supplied. Otherwise record `cli:<user>` from `$USER`.
/// Fail if neither identifies the operator.
fn resolve_decider(
    flag: Option<String>,
    user_env: Option<String>,
) -> Result<Decider, Box<dyn std::error::Error>> {
    let raw = match flag {
        Some(explicit) => explicit,
        None => match user_env {
            Some(u) => format!("cli:{u}"),
            None => {
                return Err("no --decider flag and $USER is unset; pass --decider <attribution> or set $USER before running `bailiff plan decide`".into());
            }
        },
    };
    Decider::try_new(raw.clone()).map_err(|e| format!("--decider {raw:?} rejected: {e}").into())
}

// A binary crate root resolves `mod tests;` to a sibling `src/bin/tests.rs`,
// which cargo would auto-discover as a second binary. Point at the subdirectory
// file explicitly instead (cargo does not treat `src/bin/bailiff/` as a bin).
#[cfg(test)]
#[path = "bailiff/tests.rs"]
mod tests;
