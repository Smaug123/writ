//! Ask the host broker to prepare a workspace or run an agent from inside a
//! managed VM.
//!
//! The daemon supplies `WRIT_BROKER_URL` and `WRIT_BROKER_TOKEN`. The broker keeps
//! the GitHub credentials on the host.

use std::ffi::OsString;
use std::path::{Path, PathBuf};

use clap::{Parser, Subcommand};

use writ::agent_run::{
    AgentProcessPlan, AgentRunCapture, AgentRunId, AgentRunTerminalStatus, run_agent_process,
};
use writ::core::AgentKind;
use writ::vm_client::{
    VM_BROKER_TOKEN_ENV, VM_BROKER_URL_ENV, VM_NIX_PREWARM_URL_ENV, VmClientConfig,
    VmClientConfigError, VmGitCloneCommand, VmGitPushCommand, VmWorkspaceInitCommand,
    clone_from_broker, fetch_agent_run_config, get_session_json, init_workspace_from_broker,
    push_to_broker, report_failed_agent_run, upload_agent_run_outcome, verify_broker_contract,
    wait_for_broker_contract,
};
use writ::vm_git::{
    GitBranchName, GitCloneRef, GitCloneRepo, GitObjectId, WorkspaceWarmMode,
    anthropic_proxy_base_url, openai_proxy_base_url,
};

#[derive(Parser)]
#[command(name = "writ-vm", about = "guest-side writ VM broker client")]
struct Args {
    /// VM broker base URL injected by the daemon.
    #[arg(long, env = VM_BROKER_URL_ENV)]
    broker_url: Option<String>,
    /// VM bearer token injected by the daemon.
    #[arg(long, env = VM_BROKER_TOKEN_ENV, hide_env_values = true)]
    broker_token: Option<String>,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Print the VM session descriptor as JSON.
    Session,
    /// Git operations mediated by the host broker.
    Git {
        #[command(subcommand)]
        action: GitCmd,
    },
    /// Workspace operations mediated by the host broker.
    Workspace {
        #[command(subcommand)]
        action: WorkspaceCmd,
    },
    /// Agent runtime operations.
    Agent {
        #[command(subcommand)]
        action: AgentCmd,
    },
}

#[derive(Subcommand)]
enum GitCmd {
    /// Clone a GitHub repository through the host broker.
    Clone {
        /// Repository in owner/name form.
        repo: String,
        /// Destination checkout path. Defaults to the repository name.
        destination: Option<PathBuf>,
        /// Optional branch, tag, or ref to clone.
        #[arg(long = "ref")]
        git_ref: Option<String>,
        /// Git executable inside the guest.
        #[arg(long, default_value = "git")]
        git: PathBuf,
    },
    /// Propose a push for review on the host. This command leaves GitHub
    /// unchanged.
    ///
    /// Give the local branch and its tip with `--branch` and `--new-head`. For an
    /// existing branch, pass the commit you expect on GitHub with
    /// `--expected-remote-head`. Use `--create-branch` to propose a new branch.
    Push {
        /// Repository in owner/name form.
        repo: String,
        /// Branch name to push (without the `refs/heads/` prefix).
        #[arg(long)]
        branch: String,
        /// New commit object ID that the local branch must currently resolve to.
        #[arg(long = "new-head")]
        new_head: String,
        /// Commit ID you expect at the tip of the existing branch on GitHub.
        #[arg(long = "expected-remote-head", conflicts_with = "create_branch")]
        expected_remote_head: Option<String>,
        /// Propose a new branch and include its entire history in the bundle.
        #[arg(
            long = "create-branch",
            required_unless_present = "expected_remote_head"
        )]
        create_branch: bool,
        /// Local repository working directory containing the branch to push.
        #[arg(long)]
        workdir: PathBuf,
        /// Git executable inside the guest.
        #[arg(long, default_value = "git")]
        git: PathBuf,
    },
}

#[derive(Subcommand)]
enum WorkspaceCmd {
    /// Initialise a clean workspace checkout through the host broker.
    Init {
        /// Repository in owner/name form.
        repo: String,
        /// Destination checkout path. Defaults to `/workspace/<repo-name>`.
        destination: Option<PathBuf>,
        /// Warmup level to complete before returning.
        #[arg(long, default_value = "devshell")]
        warm: WorkspaceWarmArg,
        /// Git executable inside the guest.
        #[arg(long, default_value = "git")]
        git: PathBuf,
        /// Nix executable inside the guest.
        #[arg(long, default_value = "nix")]
        nix: PathBuf,
        /// Cache URL supplied by the daemon. When set, Nix uses only this cache to
        /// prepare the development shell.
        #[arg(long, env = VM_NIX_PREWARM_URL_ENV)]
        prewarm_substituter_url: Option<String>,
    },
}

#[derive(Subcommand)]
enum AgentCmd {
    /// Fetch the brokered prompt and run the agent adapter.
    Run {
        /// Agent run UUID assigned by the host daemon.
        #[arg(long)]
        run_id: String,
        /// Session agent identity.
        #[arg(long, value_parser = parse_agent_kind)]
        agent: AgentKind,
        /// Test-only external fake adapter. The prompt is written to stdin.
        #[arg(long, hide = true)]
        fake_agent: Option<PathBuf>,
    },
    /// Tell the host that a run failed, unless the run already has a result. The host
    /// runs this if `agent run` couldn't start or didn't finish.
    ReportFailure {
        #[arg(long)]
        run_id: String,
        /// Send the end of this file along with the reason.
        #[arg(long)]
        log: Option<PathBuf>,
        reason: String,
    },
    /// Run the agent's interactive interface in this terminal and directory.
    /// `writ agent interactive` on the host runs this.
    Interactive {
        #[arg(long, value_parser = parse_agent_kind)]
        agent: AgentKind,
        #[arg(long)]
        model: String,
    },
}

#[derive(Clone, Debug, Eq, PartialEq, clap::ValueEnum)]
enum WorkspaceWarmArg {
    None,
    Sources,
    #[value(name = "devshell", alias = "dev-shell")]
    DevShell,
}

#[tokio::main]
async fn main() {
    if let Err(error) = run().await {
        eprintln!("error: {error}");
        std::process::exit(1);
    }
}

async fn run() -> Result<(), Box<dyn std::error::Error>> {
    writ::telemetry::init("warn")?;
    let args = Args::parse();
    let config = config_from_args(&args)?;

    // Refuse a stale image *before* any real work. `session` is exempt on
    // purpose: it is the diagnostic that shows what the broker reports, and a
    // tool for inspecting a mismatch must keep working during one.
    //
    // The host waits for a run to report its result, so a run has to wait for the
    // broker. Anything else can fail and be tried again.
    match &args.cmd {
        Cmd::Session => {}
        Cmd::Agent {
            action: AgentCmd::Run { .. } | AgentCmd::ReportFailure { .. },
        } => wait_for_broker_contract(&config).await?,
        _ => verify_broker_contract(&config).await?,
    }

    match args.cmd {
        Cmd::Session => {
            let session = get_session_json(&config).await?;
            println!("{}", serde_json::to_string_pretty(&session)?);
        }
        Cmd::Git { action } => match action {
            GitCmd::Clone {
                repo,
                destination,
                git_ref,
                git,
            } => {
                let repo = parse_repo(&repo)?;
                let git_ref = git_ref.as_deref().map(parse_git_ref).transpose()?;
                let command = VmGitCloneCommand::new(repo, git_ref, destination, git)?;
                let destination = clone_from_broker(&config, &command).await?;
                println!("{}", destination.display());
            }
            GitCmd::Push {
                repo,
                branch,
                new_head,
                expected_remote_head,
                create_branch,
                workdir,
                git,
            } => {
                let repo = parse_repo(&repo)?;
                let branch = parse_branch(&branch)?;
                let new_head = parse_object_id(&new_head)?;
                let expected_remote_head = match (expected_remote_head, create_branch) {
                    (Some(_), true) => unreachable!("clap conflicts_with rules out this case"),
                    (Some(oid), false) => Some(parse_object_id(&oid)?),
                    (None, true) => None,
                    (None, false) => unreachable!(
                        "clap required_unless_present rules out --expected-remote-head absent without --create-branch"
                    ),
                };
                let command = VmGitPushCommand::new(
                    repo,
                    branch,
                    new_head,
                    expected_remote_head,
                    workdir,
                    git,
                )?;
                let receipt = push_to_broker(&config, &command).await?;
                println!("{}", serde_json::to_string_pretty(&receipt)?);
            }
        },
        Cmd::Workspace { action } => match action {
            WorkspaceCmd::Init {
                repo,
                destination,
                warm,
                git,
                nix,
                prewarm_substituter_url,
            } => {
                let repo = parse_repo(&repo)?;
                let command = VmWorkspaceInitCommand::new(
                    repo,
                    destination,
                    warm.into(),
                    git,
                    nix,
                    prewarm_substituter_url,
                )?;
                let destination = init_workspace_from_broker(&config, &command).await?;
                println!("{}", destination.display());
            }
        },
        Cmd::Agent { action } => match action {
            AgentCmd::Run {
                run_id,
                agent,
                fake_agent,
            } => {
                let run_id = parse_agent_run_id(&run_id)?;
                run_stage_agent(agent, run_id, &config, fake_agent.as_deref()).await?;
            }
            AgentCmd::ReportFailure {
                run_id,
                log,
                reason,
            } => {
                let run_id = parse_agent_run_id(&run_id)?;
                let reason = match log {
                    Some(log) => format!("{reason}\n{}", end_of_log(&log)),
                    None => reason,
                };
                report_failed_agent_run(&config, run_id, &reason).await?;
            }
            AgentCmd::Interactive { agent, model } => {
                use std::os::unix::process::CommandExt;
                if agent == AgentKind::Claude {
                    let home = std::env::var_os("HOME").ok_or("HOME is not set")?;
                    skip_claude_onboarding(Path::new(&home), &std::env::current_dir()?)?;
                }
                let error = interactive_command(agent, &model, &config).exec();
                return Err(format!("cannot start {agent}: {error}").into());
            }
        },
    }
    Ok(())
}

fn config_from_args(args: &Args) -> Result<VmClientConfig, VmClientConfigError> {
    let broker_url = match &args.broker_url {
        Some(value) => value.clone(),
        None => return Err(VmClientConfigError::MissingEnv(VM_BROKER_URL_ENV)),
    };
    let broker_token = match &args.broker_token {
        Some(value) => value.clone(),
        None => return Err(VmClientConfigError::MissingEnv(VM_BROKER_TOKEN_ENV)),
    };
    VmClientConfig::new(broker_url, broker_token)
}

fn parse_repo(raw: &str) -> Result<GitCloneRepo, Box<dyn std::error::Error>> {
    raw.parse()
        .map_err(|error| format!("invalid GitHub repository {raw:?}: {error}").into())
}

fn parse_git_ref(raw: &str) -> Result<GitCloneRef, Box<dyn std::error::Error>> {
    raw.parse()
        .map_err(|error| format!("invalid Git ref {raw:?}: {error}").into())
}

fn parse_branch(raw: &str) -> Result<GitBranchName, Box<dyn std::error::Error>> {
    raw.parse()
        .map_err(|error| format!("invalid Git branch name {raw:?}: {error}").into())
}

fn parse_object_id(raw: &str) -> Result<GitObjectId, Box<dyn std::error::Error>> {
    raw.parse()
        .map_err(|error| format!("invalid Git object id {raw:?}: {error}").into())
}

fn parse_agent_kind(raw: &str) -> Result<AgentKind, String> {
    raw.parse::<AgentKind>().map_err(|error| error.to_string())
}

fn parse_agent_run_id(raw: &str) -> Result<AgentRunId, Box<dyn std::error::Error>> {
    raw.parse()
        .map_err(|error| format!("invalid agent run ID {raw:?}: {error}").into())
}

/// The last part of a log, to send with a failure report.
fn end_of_log(path: &Path) -> String {
    const LIMIT: usize = 16 * 1024;
    match std::fs::read(path) {
        Ok(log) => {
            let end = &log[log.len().saturating_sub(LIMIT)..];
            String::from_utf8_lossy(end).into_owned()
        }
        Err(error) => format!("cannot read {}: {error}", path.display()),
    }
}

/// Run the agent and report the result to the broker. The host waits for that
/// report before it stops the VM, so send one even if the agent couldn't start or
/// the broker rejected its output.
async fn run_stage_agent(
    agent: AgentKind,
    run_id: AgentRunId,
    config: &VmClientConfig,
    fake_agent: Option<&Path>,
) -> Result<(), Box<dyn std::error::Error>> {
    let outcome = match run_and_upload(agent, run_id, config, fake_agent).await {
        Ok(outcome) => outcome,
        Err(error) => {
            let error = error.to_string();
            return Err(
                match report_failed_agent_run(config, run_id, &error).await {
                    Ok(()) => error,
                    Err(report) => format!("{error}; and could not report that: {report}"),
                }
                .into(),
            );
        }
    };
    if outcome.status != AgentRunTerminalStatus::Succeeded {
        return Err(format!("agent exited with status code {}", outcome.exit_code).into());
    }
    Ok(())
}

async fn run_and_upload(
    agent: AgentKind,
    run_id: AgentRunId,
    config: &VmClientConfig,
    fake_agent: Option<&Path>,
) -> Result<AgentRunCapture, Box<dyn std::error::Error>> {
    let (prompt, model) = fetch_agent_run_config(config, run_id).await?;
    let plan = match fake_agent {
        Some(program) => fake_agent_plan(agent, run_id, program)?,
        None => agent_process_plan(agent, run_id, &model, config)?,
    };
    let log_root = std::env::temp_dir().join("writ-vm-agent-runs");
    let outcome = run_agent_process(&plan, &prompt, &log_root)?;
    upload_agent_run_outcome(config, &outcome).await?;
    Ok(outcome)
}

fn fake_agent_plan(
    agent: AgentKind,
    run_id: AgentRunId,
    program: &Path,
) -> Result<AgentProcessPlan, Box<dyn std::error::Error>> {
    Ok(AgentProcessPlan::new(run_id, program, [] as [OsString; 0])?
        .with_env_remove(VM_BROKER_URL_ENV)
        .with_env_remove(VM_BROKER_TOKEN_ENV)
        .with_env("WRIT_AGENT_KIND", agent.as_str()))
}

fn agent_process_plan(
    agent: AgentKind,
    run_id: AgentRunId,
    model: &str,
    config: &VmClientConfig,
) -> Result<AgentProcessPlan, Box<dyn std::error::Error>> {
    match agent {
        AgentKind::Claude => claude_process_plan(run_id, model, config),
        AgentKind::Codex => codex_process_plan(run_id, model, config),
    }
}

fn claude_process_plan(
    run_id: AgentRunId,
    model: &str,
    config: &VmClientConfig,
) -> Result<AgentProcessPlan, Box<dyn std::error::Error>> {
    let plan = AgentProcessPlan::new(
        run_id,
        "claude",
        [
            OsString::from("--bare"),
            OsString::from("--print"),
            OsString::from("--model"),
            OsString::from(model),
            OsString::from("--effort"),
            OsString::from("low"),
            OsString::from("--output-format"),
            OsString::from("text"),
            OsString::from("--no-session-persistence"),
            OsString::from("--permission-mode"),
            OsString::from("bypassPermissions"),
        ],
    )?
    .with_env_remove(VM_BROKER_URL_ENV)
    .with_env_remove(VM_BROKER_TOKEN_ENV);
    Ok(with_agent_env(plan, claude_env(config)))
}

/// Environment variables to set and remove before starting an agent.
struct AgentEnv {
    remove: Vec<&'static str>,
    set: Vec<(&'static str, String)>,
}

fn with_agent_env(plan: AgentProcessPlan, env: AgentEnv) -> AgentProcessPlan {
    let plan = env
        .remove
        .into_iter()
        .fold(plan, AgentProcessPlan::with_env_remove);
    env.set
        .into_iter()
        .fold(plan, |plan, (key, value)| plan.with_env(key, value))
}

fn claude_env(config: &VmClientConfig) -> AgentEnv {
    AgentEnv {
        remove: vec!["ANTHROPIC_API_KEY", "CLAUDE_CODE_OAUTH_TOKEN"],
        set: vec![
            // Anthropic and OpenAI both have an endpoint called `/v1/models`,
            // so the broker serves them under different prefixes. The SDK adds
            // `/v1/...` to this URL.
            (
                "ANTHROPIC_BASE_URL",
                anthropic_proxy_base_url(config.broker_url().as_str()),
            ),
            (
                "ANTHROPIC_AUTH_TOKEN",
                config.bearer_token().as_str().into(),
            ),
            ("CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC", "1".into()),
            // The VM can only reach the broker, so checking for updates would
            // just waste time. The nixpkgs version of Claude Code normally sets
            // these variables, but the VM image uses the original binary.
            ("DISABLE_AUTOUPDATER", "1".into()),
            ("DISABLE_INSTALLATION_CHECKS", "1".into()),
            // By default Claude Code gives up after two or three minutes without a
            // broker. Restarting writd can take longer than that, because macOS may
            // stop to ask for permission to use the keychain.
            ("CLAUDE_CODE_MAX_RETRIES", "300".into()),
            // The agent runs as root in the VM. Claude Code refuses to skip its
            // permission prompts as root unless this is set.
            ("IS_SANDBOX", "1".into()),
        ],
    }
}

/// Make codex use the broker as its API server. Codex sends the broker's token
/// as an API key, read from `OPENAI_API_KEY`. The broker replaces it with the
/// real ChatGPT credentials, so codex never needs to log in.
///
/// The broker doesn't support WebSockets. Without `supports_websockets=false`,
/// codex spends about 50 seconds trying them first.
fn codex_provider_args(config: &VmClientConfig) -> Vec<OsString> {
    let openai_base_url = openai_proxy_base_url(config.broker_url().as_str());
    [
        "model_providers.writ-broker.name=\"writ broker\"".to_string(),
        format!("model_providers.writ-broker.base_url=\"{openai_base_url}\""),
        "model_providers.writ-broker.wire_api=\"responses\"".to_string(),
        "model_providers.writ-broker.env_key=\"OPENAI_API_KEY\"".to_string(),
        "model_providers.writ-broker.supports_websockets=false".to_string(),
        "model_provider=\"writ-broker\"".to_string(),
    ]
    .into_iter()
    .flat_map(|setting| ["--config".into(), setting.into()])
    .collect()
}

fn codex_process_plan(
    run_id: AgentRunId,
    model: &str,
    config: &VmClientConfig,
) -> Result<AgentProcessPlan, Box<dyn std::error::Error>> {
    let mut args: Vec<OsString> = [
        "exec",
        "--model",
        model,
        "--config",
        "model_reasoning_effort=low",
        "--config",
        "web_search=disabled",
        "--config",
        "tools.view_image=false",
    ]
    .map(Into::into)
    .into();
    args.extend(codex_provider_args(config));
    args.extend(["--json", "-"].map(Into::into));
    Ok(AgentProcessPlan::new(run_id, "codex", args)?
        .with_env_remove(VM_BROKER_URL_ENV)
        .with_env_remove(VM_BROKER_TOKEN_ENV)
        .with_env("OPENAI_API_KEY", config.bearer_token().as_str()))
}

/// What to tell an interactive agent about the VM. Keep it short, because the
/// repository has its own instructions and the agent can ask the user.
const INTERACTIVE_INSTRUCTIONS: &str = "You are in a disposable VM with no network \
    except a broker on the host. `git push` does not work here. To publish commits, run \
    `writ-vm git push <owner/repo> --branch <branch> --new-head <full commit id> \
    --workdir <checkout>` with `--create-branch` if the branch is not on GitHub yet, or \
    `--expected-remote-head <full commit id>` if it is. The push then waits for the \
    user to review it on the host, so say when you have made one.";

/// Start the agent's own interface in this terminal.
///
/// Unlike `agent run`, this leaves the broker's address and token in the
/// environment, so that the agent can run `writ-vm git push`. The agent already
/// has the token anyway, because it uses it as an API key.
fn interactive_command(
    agent: AgentKind,
    model: &str,
    config: &VmClientConfig,
) -> std::process::Command {
    let mut command = match agent {
        AgentKind::Claude => {
            let mut command = std::process::Command::new("claude");
            command.args(["--model", model, "--permission-mode", "bypassPermissions"]);
            command.args(["--append-system-prompt", INTERACTIVE_INSTRUCTIONS]);
            let env = claude_env(config);
            for key in env.remove {
                command.env_remove(key);
            }
            command.envs(env.set);
            command
        }
        AgentKind::Codex => {
            let mut command = std::process::Command::new("codex");
            command.args([
                "--model",
                model,
                "--dangerously-bypass-approvals-and-sandbox",
            ]);
            command.args(codex_provider_args(config));
            // TOML accepts all of JSON's string escapes.
            let instructions = serde_json::Value::from(INTERACTIVE_INSTRUCTIONS);
            command.args([
                "--config",
                &format!("developer_instructions={instructions}"),
            ]);
            command.env("OPENAI_API_KEY", config.bearer_token().as_str());
            command
        }
    };
    // `writ-vm git push` reads these. We may have been given the values as
    // command-line options instead.
    command.env(VM_BROKER_URL_ENV, config.broker_url().as_str());
    command.env(VM_BROKER_TOKEN_ENV, config.bearer_token().as_str());
    // Set a name and email address so that Git doesn't refuse to commit. The
    // broker sets its own committer when it publishes.
    for role in ["AUTHOR", "COMMITTER"] {
        command.env(format!("GIT_{role}_NAME"), "writ agent");
        command.env(format!("GIT_{role}_EMAIL"), "agent@writ.invalid");
    }
    command
}

/// Claude Code asks for a theme when it first starts on a new machine, and
/// whether to trust the directory. Answer those questions in advance, because
/// every VM is a new machine. Don't change any settings that already exist.
fn skip_claude_onboarding(home: &Path, workspace: &Path) -> std::io::Result<()> {
    use std::io::Write;
    let state = serde_json::json!({
        "hasCompletedOnboarding": true,
        "projects": { workspace.to_string_lossy(): { "hasTrustDialogAccepted": true } },
    });
    match std::fs::File::create_new(home.join(".claude.json")) {
        Ok(mut file) => file.write_all(state.to_string().as_bytes()),
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => Ok(()),
        Err(error) => Err(error),
    }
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

#[cfg(test)]
mod tests {
    use std::ffi::OsString;

    use clap::CommandFactory;

    use super::*;

    struct EnvGuard {
        key: &'static str,
        previous: Option<OsString>,
    }

    impl EnvGuard {
        fn set(key: &'static str, value: &str) -> Self {
            let previous = std::env::var_os(key);
            // Process environment mutation is isolated to this binary's unit
            // test process and guarded so the previous value is restored.
            unsafe {
                std::env::set_var(key, value);
            }
            Self { key, previous }
        }
    }

    impl Drop for EnvGuard {
        fn drop(&mut self) {
            unsafe {
                match &self.previous {
                    Some(value) => std::env::set_var(self.key, value),
                    None => std::env::remove_var(self.key),
                }
            }
        }
    }

    mod reporting {
        use super::*;
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};
        use writ::agent_run::{
            AgentPrompt, GuestReportedRunStatus, VmAgentRunConfigResponse, VmAgentRunOutcomeUpload,
            vm_agent_run_config_path, vm_agent_run_outcome_path,
        };

        const RUN_ID: &str = "00000000-0000-0000-0000-000000000601";

        /// A broker that has a prompt for the run, unless `has_prompt` is false.
        async fn broker(has_prompt: bool) -> (MockServer, VmClientConfig, AgentRunId) {
            let run_id: AgentRunId = RUN_ID.parse().unwrap();
            let server = MockServer::start().await;
            let prompt = AgentPrompt::try_new("prompt".to_string()).unwrap();
            let config = VmAgentRunConfigResponse::new(run_id, prompt, "model".to_string());
            Mock::given(method("GET"))
                .and(path(vm_agent_run_config_path(run_id)))
                .respond_with(if has_prompt {
                    ResponseTemplate::new(200).set_body_json(config)
                } else {
                    ResponseTemplate::new(404)
                })
                .mount(&server)
                .await;
            let client = VmClientConfig::new(server.uri(), "writ-vm-secret").unwrap();
            (server, client, run_id)
        }

        async fn results(server: &MockServer, run_id: AgentRunId) -> Vec<VmAgentRunOutcomeUpload> {
            let requests = server.received_requests().await.unwrap();
            requests
                .iter()
                .filter(|request| request.url.path() == vm_agent_run_outcome_path(run_id))
                .map(|request| serde_json::from_slice(&request.body).unwrap())
                .collect()
        }

        async fn accept_results(server: &MockServer, run_id: AgentRunId) {
            Mock::given(method("POST"))
                .and(path(vm_agent_run_outcome_path(run_id)))
                .respond_with(ResponseTemplate::new(200).set_body_string(run_id.to_string()))
                .mount(server)
                .await;
        }

        #[tokio::test]
        async fn a_run_without_a_prompt_is_reported_as_failed() {
            let (server, config, run_id) = broker(false).await;
            accept_results(&server, run_id).await;

            run_stage_agent(AgentKind::Claude, run_id, &config, None)
                .await
                .unwrap_err();

            let [result] = &results(&server, run_id).await[..] else {
                panic!("expected one result");
            };
            assert_eq!(result.status, GuestReportedRunStatus::Failed);
        }

        #[tokio::test]
        async fn an_agent_that_cannot_start_is_reported_as_failed() {
            let (server, config, run_id) = broker(true).await;
            accept_results(&server, run_id).await;

            let missing = Path::new("/nonexistent/agent");
            let error = run_stage_agent(AgentKind::Claude, run_id, &config, Some(missing))
                .await
                .unwrap_err();

            let [result] = &results(&server, run_id).await[..] else {
                panic!("expected one result");
            };
            assert_eq!(result.status, GuestReportedRunStatus::Failed);
            let stderr = format!("writ-vm: {error}\n");
            assert_eq!(
                result.stderr.sha256_hex,
                writ::agent_run::sha256_hex(stderr.as_bytes())
            );
            let _ = std::fs::remove_dir_all(
                std::env::temp_dir().join("writ-vm-agent-runs").join(RUN_ID),
            );
        }
    }

    #[test]
    fn end_of_log_keeps_the_end() {
        let dir = tempfile::tempdir().unwrap();
        let log = dir.path().join("log");
        std::fs::write(&log, format!("{}the reason", "x".repeat(100_000))).unwrap();
        let end = end_of_log(&log);
        assert!(end.ends_with("the reason"));
        assert_eq!(end.len(), 16 * 1024);
        assert!(end_of_log(&dir.path().join("missing")).contains("cannot read"));
    }

    #[test]
    fn help_does_not_print_broker_token_env_value() {
        let _guard = EnvGuard::set(VM_BROKER_TOKEN_ENV, "writ-vm-secret");
        let mut command = Args::command();
        let mut help = Vec::new();

        command.write_long_help(&mut help).unwrap();

        let help = String::from_utf8(help).unwrap();
        assert!(help.contains(VM_BROKER_TOKEN_ENV), "{help}");
        assert!(!help.contains("writ-vm-secret"), "{help}");
    }

    #[test]
    fn git_push_requires_either_create_branch_or_expected_remote_head() {
        let oid = "a".repeat(40);
        let result = Args::try_parse_from([
            "writ-vm",
            "git",
            "push",
            "owner/repo",
            "--branch",
            "feature/x",
            "--new-head",
            oid.as_str(),
            "--workdir",
            "/tmp/repo",
        ]);
        let err = match result {
            Ok(_) => panic!(
                "clap should reject the command without --create-branch or --expected-remote-head"
            ),
            Err(err) => err,
        };
        let message = err.to_string();
        assert!(
            message.contains("--create-branch")
                || message.contains("create-branch")
                || message.contains("expected-remote-head"),
            "{message}"
        );
    }

    #[test]
    fn git_push_rejects_create_branch_combined_with_expected_remote_head() {
        let oid = "a".repeat(40);
        let other = "b".repeat(40);
        let result = Args::try_parse_from([
            "writ-vm",
            "git",
            "push",
            "owner/repo",
            "--branch",
            "feature/x",
            "--new-head",
            oid.as_str(),
            "--expected-remote-head",
            other.as_str(),
            "--create-branch",
            "--workdir",
            "/tmp/repo",
        ]);
        let err = match result {
            Ok(_) => {
                panic!("clap should reject --create-branch combined with --expected-remote-head")
            }
            Err(err) => err,
        };
        let message = err.to_string();
        assert!(
            message.contains("cannot be used") || message.contains("conflicts"),
            "{message}"
        );
    }

    #[test]
    fn git_push_accepts_explicit_expected_remote_head_form() {
        let new_head = "a".repeat(40);
        let expected = "b".repeat(40);
        let args = Args::try_parse_from([
            "writ-vm",
            "git",
            "push",
            "owner/repo",
            "--branch",
            "feature/x",
            "--new-head",
            new_head.as_str(),
            "--expected-remote-head",
            expected.as_str(),
            "--workdir",
            "/tmp/repo",
        ])
        .unwrap();

        match args.cmd {
            Cmd::Git {
                action:
                    GitCmd::Push {
                        repo,
                        branch,
                        new_head: nh,
                        expected_remote_head,
                        create_branch,
                        workdir,
                        ..
                    },
            } => {
                assert_eq!(repo, "owner/repo");
                assert_eq!(branch, "feature/x");
                assert_eq!(nh, new_head);
                assert_eq!(expected_remote_head.as_deref(), Some(expected.as_str()));
                assert!(!create_branch);
                assert_eq!(workdir, PathBuf::from("/tmp/repo"));
            }
            _ => panic!("unexpected command"),
        }
    }

    #[test]
    fn git_push_accepts_create_branch_form() {
        let new_head = "a".repeat(40);
        let args = Args::try_parse_from([
            "writ-vm",
            "git",
            "push",
            "owner/repo",
            "--branch",
            "feature/new",
            "--new-head",
            new_head.as_str(),
            "--create-branch",
            "--workdir",
            "/tmp/repo",
        ])
        .unwrap();

        match args.cmd {
            Cmd::Git {
                action:
                    GitCmd::Push {
                        expected_remote_head,
                        create_branch,
                        ..
                    },
            } => {
                assert!(expected_remote_head.is_none());
                assert!(create_branch);
            }
            _ => panic!("unexpected command"),
        }
    }

    #[test]
    fn workspace_init_accepts_warm_none() {
        let args = Args::try_parse_from([
            "writ-vm",
            "workspace",
            "init",
            "owner/repo",
            "--warm",
            "none",
        ])
        .unwrap();

        match args.cmd {
            Cmd::Workspace {
                action:
                    WorkspaceCmd::Init {
                        repo,
                        destination,
                        warm,
                        ..
                    },
            } => {
                assert_eq!(repo, "owner/repo");
                assert_eq!(destination, None);
                assert_eq!(warm, WorkspaceWarmArg::None);
            }
            _ => panic!("unexpected command"),
        }
    }

    #[test]
    fn agent_run_accepts_run_id_and_agent_without_prompt_arg() {
        let args = Args::try_parse_from([
            "writ-vm",
            "agent",
            "run",
            "--run-id",
            "00000000-0000-0000-0000-000000000301",
            "--agent",
            "claude",
        ])
        .unwrap();

        match args.cmd {
            Cmd::Agent {
                action:
                    AgentCmd::Run {
                        run_id,
                        agent,
                        fake_agent,
                    },
            } => {
                assert_eq!(run_id, "00000000-0000-0000-0000-000000000301");
                assert_eq!(agent, AgentKind::Claude);
                assert_eq!(fake_agent, None);
            }
            _ => panic!("unexpected command"),
        }
    }

    #[test]
    fn claude_agent_plan_uses_low_cost_health_check_settings() {
        let run_id: AgentRunId = "00000000-0000-0000-0000-000000000302".parse().unwrap();
        let config = VmClientConfig::new("http://192.168.252.1:49152/", "writ-vm-secret").unwrap();

        let plan = claude_process_plan(run_id, "haiku", &config).unwrap();

        assert_eq!(plan.program(), std::path::Path::new("claude"));
        assert_eq!(
            plan.args(),
            &[
                OsString::from("--bare"),
                OsString::from("--print"),
                OsString::from("--model"),
                OsString::from("haiku"),
                OsString::from("--effort"),
                OsString::from("low"),
                OsString::from("--output-format"),
                OsString::from("text"),
                OsString::from("--no-session-persistence"),
                OsString::from("--permission-mode"),
                OsString::from("bypassPermissions"),
            ]
        );

        let env: std::collections::HashMap<&OsString, &OsString> =
            plan.env().iter().map(|(key, value)| (key, value)).collect();
        assert_eq!(
            env.get(&OsString::from("ANTHROPIC_BASE_URL"))
                .map(|v| v.to_str().unwrap()),
            Some("http://192.168.252.1:49152/anthropic"),
        );
        assert_eq!(
            env.get(&OsString::from("ANTHROPIC_AUTH_TOKEN"))
                .map(|v| v.to_str().unwrap()),
            Some("writ-vm-secret"),
        );
        assert_eq!(
            env.get(&OsString::from("CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC"))
                .map(|v| v.to_str().unwrap()),
            Some("1"),
        );
        assert_eq!(
            env.get(&OsString::from("DISABLE_AUTOUPDATER"))
                .map(|v| v.to_str().unwrap()),
            Some("1"),
        );
        assert_eq!(
            env.get(&OsString::from("DISABLE_INSTALLATION_CHECKS"))
                .map(|v| v.to_str().unwrap()),
            Some("1"),
        );
        assert_eq!(
            env.get(&OsString::from("IS_SANDBOX"))
                .map(|v| v.to_str().unwrap()),
            Some("1"),
        );
        assert_eq!(
            env.get(&OsString::from("CLAUDE_CODE_MAX_RETRIES"))
                .map(|v| v.to_str().unwrap()),
            Some("300"),
        );
        assert!(
            !env.contains_key(&OsString::from("CLAUDE_CONFIG_DIR")),
            "managed Claude should use the default ~/.claude settings provisioned by the VM bootstrap",
        );

        let removed: std::collections::HashSet<&OsString> = plan.env_remove().iter().collect();
        for key in [
            VM_BROKER_URL_ENV,
            VM_BROKER_TOKEN_ENV,
            "ANTHROPIC_API_KEY",
            "CLAUDE_CODE_OAUTH_TOKEN",
        ] {
            assert!(
                removed.contains(&OsString::from(key)),
                "expected {key} to be removed from the Claude child env",
            );
        }
    }

    #[test]
    fn codex_agent_plan_uses_low_cost_health_check_settings() {
        let run_id: AgentRunId = "00000000-0000-0000-0000-000000000303".parse().unwrap();
        let config = VmClientConfig::new("http://192.168.252.1:49152/", "writ-vm-secret").unwrap();

        let plan = codex_process_plan(run_id, "gpt-5.4-mini", &config).unwrap();

        assert_eq!(plan.program(), std::path::Path::new("codex"));
        assert_eq!(
            plan.args(),
            &[
                OsString::from("exec"),
                OsString::from("--model"),
                OsString::from("gpt-5.4-mini"),
                OsString::from("--config"),
                OsString::from("model_reasoning_effort=low"),
                OsString::from("--config"),
                OsString::from("web_search=disabled"),
                OsString::from("--config"),
                OsString::from("tools.view_image=false"),
                OsString::from("--config"),
                OsString::from("model_providers.writ-broker.name=\"writ broker\""),
                OsString::from("--config"),
                OsString::from(
                    "model_providers.writ-broker.base_url=\"http://192.168.252.1:49152/openai/v1\""
                ),
                OsString::from("--config"),
                OsString::from("model_providers.writ-broker.wire_api=\"responses\""),
                OsString::from("--config"),
                OsString::from("model_providers.writ-broker.env_key=\"OPENAI_API_KEY\""),
                OsString::from("--config"),
                OsString::from("model_providers.writ-broker.supports_websockets=false"),
                OsString::from("--config"),
                OsString::from("model_provider=\"writ-broker\""),
                OsString::from("--json"),
                OsString::from("-"),
            ]
        );

        let env: std::collections::HashMap<&OsString, &OsString> =
            plan.env().iter().map(|(key, value)| (key, value)).collect();
        assert!(
            !env.contains_key(&OsString::from("OPENAI_BASE_URL")),
            "OPENAI_BASE_URL is ignored by codex; the broker URL is passed via --config openai_base_url",
        );
        assert_eq!(
            env.get(&OsString::from("OPENAI_API_KEY"))
                .map(|v| v.to_str().unwrap()),
            Some("writ-vm-secret"),
            "OPENAI_API_KEY carries the broker bearer; the broker swaps it for the real ChatGPT credentials upstream",
        );

        let removed: std::collections::HashSet<&OsString> = plan.env_remove().iter().collect();
        for key in [VM_BROKER_URL_ENV, VM_BROKER_TOKEN_ENV] {
            assert!(
                removed.contains(&OsString::from(key)),
                "expected {key} to be removed from the Codex child env",
            );
        }
    }

    #[test]
    fn an_interactive_agent_reaches_the_broker_and_can_push() {
        let config = VmClientConfig::new("http://192.168.252.1:49152/", "writ-vm-secret").unwrap();
        for (agent, model, credential) in [
            (AgentKind::Claude, "claude-opus-5-6", "ANTHROPIC_AUTH_TOKEN"),
            (AgentKind::Codex, "gpt-6-astra", "OPENAI_API_KEY"),
        ] {
            let command = interactive_command(agent, model, &config);
            assert_eq!(command.get_program(), agent.as_str());
            let args: Vec<_> = command.get_args().map(|a| a.to_str().unwrap()).collect();
            assert_eq!(args[..2], ["--model", model]);
            assert!(!args.contains(&"exec") && !args.contains(&"--print"));
            assert!(
                args.iter().any(|a| a.contains("writ-vm git push")),
                "{agent} is not told how to publish: {args:?}",
            );
            let env: std::collections::HashMap<_, _> = command.get_envs().collect();
            assert_eq!(
                env[std::ffi::OsStr::new(credential)],
                Some(std::ffi::OsStr::new("writ-vm-secret")),
            );
            for (key, value) in [
                (VM_BROKER_URL_ENV, config.broker_url().as_str()),
                (VM_BROKER_TOKEN_ENV, "writ-vm-secret"),
            ] {
                assert_eq!(
                    env.get(std::ffi::OsStr::new(key)),
                    Some(&Some(std::ffi::OsStr::new(value))),
                );
            }
        }
    }

    /// We tell the agent to run a particular push command. Check that `writ-vm`
    /// accepts it.
    #[test]
    fn the_push_an_interactive_agent_is_told_about_parses() {
        let told = INTERACTIVE_INSTRUCTIONS;
        let start = told.find("writ-vm git push").unwrap();
        let push = &told[start..start + told[start..].find('`').unwrap()];
        let push = push
            .replace("<owner/repo>", "o/r")
            .replace("<branch>", "b")
            .replace(
                "<full commit id>",
                "0000000000000000000000000000000000000001",
            )
            .replace("<checkout>", ".");
        for lease in [
            vec!["--create-branch"],
            vec![
                "--expected-remote-head",
                "0000000000000000000000000000000000000002",
            ],
        ] {
            let flag = lease[0];
            assert!(told.contains(flag));
            let args = push.split_whitespace().chain(lease);
            Args::try_parse_from(args).unwrap_or_else(|e| panic!("{flag}: {e}"));
        }
    }

    #[test]
    fn claude_onboarding_is_skipped_once_and_never_overwritten() {
        let home = tempfile::tempdir().unwrap();
        let state = home.path().join(".claude.json");
        skip_claude_onboarding(home.path(), Path::new("/workspace/writ")).unwrap();
        let written: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&state).unwrap()).unwrap();
        assert_eq!(written["hasCompletedOnboarding"], true);
        assert_eq!(
            written["projects"]["/workspace/writ"]["hasTrustDialogAccepted"],
            true
        );
        std::fs::write(&state, "mine").unwrap();
        skip_claude_onboarding(home.path(), Path::new("/workspace/writ")).unwrap();
        assert_eq!(std::fs::read_to_string(&state).unwrap(), "mine");
    }
}
