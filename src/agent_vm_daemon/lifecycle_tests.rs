//! Example/edge-case tests for the daemon lifecycle: session
//! start/stop, failure cleanup, workspace-bootstrap polling, listing,
//! and boot-time reconcile of persisted sessions.
use super::test_support::*;
use super::*;
use crate::agent_vm_lifecycle::AgentVmSessionStateStatus;
use crate::agent_vm_locked_admission::LockedV1ProbePlan;
use crate::agent_vm_locked_lifecycle::{LockedLifecycle, LockedPhase};
use crate::audit::{NixCacheAuditDecision, NixCacheAuditEntry, NixCacheAuditRoute};
use crate::core::RequestId;
use crate::vm_git::{DEFAULT_WORKSPACE_BRANCH, WorkspaceWarmMode};
use proptest::prelude::*;
use std::fs;
use std::path::{Path, PathBuf};
use writ_guest_init::handoff::OwnedDirectory;

/// A profile this host has no proof record for refuses new sessions and
/// leaves nothing behind but the probes it had to run to find out.
///
/// The refusal arrives before the session has an id — and so before an audit
/// row, a network, a VM, or a state record — which is why the error is bare
/// rather than wrapped in `StartFailed`: there is no session for it to name.
///
/// Swept over hosts that refuse for different reasons, because the cost of a
/// refusal has to be the same whichever fact refused it. The shipped
/// allowlist is empty, so even the host whose every probe answers perfectly
/// is refused — which is this stage's whole shipped behaviour.
#[tokio::test]
async fn an_unproven_host_refuses_new_sessions_and_creates_nothing() {
    for host in LockedProbeHost::ALL {
        let dir = tempfile::tempdir().unwrap();
        let args_log = dir.path().join("args.log");
        let fake_tool = write_fake_locked_probe_tool(dir.path(), &args_log, host);
        let (config, state_store) = daemon_config_with_ipv6_profile(
            dir.path(),
            &fake_tool,
            ConfiguredIpv6Profile::Ipv4OnlyLockedV1,
        );
        let image = config.lifecycle.image.clone();
        let tools = config.lifecycle.tools.clone();
        let daemon = AgentVmDaemon::new(config);
        let audit_db = dir.path().join("audit.db");
        let state = make_state_with_audit(AuditLog::open(&audit_db).unwrap());

        let err = daemon
            .start_session(
                Arc::clone(&state),
                Some("unproven".into()),
                Some(AgentKind::Claude),
                Some("claude-test".into()),
                None,
                vec!["sleep".into(), "600".into()],
            )
            .await
            .unwrap_err();
        // Which fact refused, not merely that something did: a sweep whose
        // cases all refuse over the same fact is one case wearing four names,
        // and would not notice a fixture that stopped producing the host it
        // claims to.
        match &err {
            AgentVmDaemonError::Ipv6ProfileRefused(refused) => {
                assert_eq!(
                    refused.fact(),
                    host.refused_over(),
                    "on {host:?}: {refused}"
                );
            }
            other => panic!("start_session on {host:?}: got {other:?}"),
        }

        // The agent-run route refuses the same way, and equally early: it
        // cannot even be *accepted* without a decision, and there is none.
        let run_err = daemon
            .admitted_profile()
            .await
            .expect_err("the agent-run route asks the same question");
        assert!(
            matches!(run_err, AgentVmDaemonError::Ipv6ProfileRefused(_)),
            "the agent-run route on {host:?}: got {run_err:?}"
        );

        // Nothing ran but the probes. Computed from the probe plan itself, so
        // this says "only the probes" rather than "none of the commands I
        // thought to list".
        let plan = LockedV1ProbePlan::for_host(&tools, &image);
        let probes: Vec<String> = plan
            .probes()
            .iter()
            .map(|probe| probe.invocation.args_lossy().join(" "))
            .collect();
        for line in fs::read_to_string(&args_log).unwrap_or_default().lines() {
            assert!(
                probes.iter().any(|probe| probe == line),
                "{host:?}: a refused start ran {line:?}, which is not one of the probes {probes:?}"
            );
        }
        assert!(
            state_store.load_all().unwrap().is_empty(),
            "{host:?}: a refused start must persist no session state"
        );
        // No session was ever named, so none was opened in the audit log. Read
        // the table directly: the log has no "list every session" accessor, and
        // a refused start has no id to ask about.
        let conn = rusqlite::Connection::open(&audit_db).unwrap();
        let sessions: i64 = conn
            .query_row("SELECT COUNT(*) FROM session", [], |row| row.get(0))
            .unwrap();
        assert_eq!(
            sessions, 0,
            "{host:?}: a refused start must open no audit session"
        );
    }
}

/// A `writd` whose configured profile this host refuses still stops what is
/// running.
///
/// This is why admission and recognition are separate questions: an operator
/// who edits `ipv6_mode` — or a `writd` whose host stops satisfying the
/// profile across an upgrade — must still be able to reconcile the sessions
/// already running. The persisted record carries its own mode, the stop plan
/// is derived from the record alone (`to_stop_plan` takes no config), and
/// boot-time reconcile removes the session.
///
/// The probes are scripted to fail, which is the sharp version of the claim:
/// reconcile does not merely tolerate a refusing host, it never asks. A
/// daemon that gathered evidence on the way to a teardown would be one an
/// unreadable host could not be cleaned up on.
#[tokio::test]
async fn a_daemon_whose_host_refuses_its_profile_still_reconciles_a_running_session() {
    let dir = tempfile::tempdir().unwrap();
    let args_log = dir.path().join("args.log");
    let fake_tool = write_fake_locked_probe_tool(dir.path(), &args_log, LockedProbeHost::Silent);
    let (config, state_store) = daemon_config_with_ipv6_profile(
        dir.path(),
        &fake_tool,
        ConfiguredIpv6Profile::Ipv4OnlyLockedV1,
    );
    // Started, in an earlier life, under the legacy profile.
    occupy_subnet(&state_store, 252);
    let persisted = state_store.load_all().unwrap().pop().unwrap();
    assert_eq!(
        persisted.ipv6_mode(),
        Ipv6IsolationMode::Ipv4OnlyNoGuestIpv6,
        "the record keeps the mode it was started in"
    );

    let session_id = persisted.session_id();
    let audit = Arc::new(AuditLog::open_in_memory().unwrap());
    audit
        .open_session(&SessionRecord {
            session_id,
            label: None,
            agent_kind: Some(AgentKind::Claude),
            agent_model: None,
            opened_at: UnixMillis::from_millis(1_700_000_000),
            closed_at: None,
        })
        .unwrap();
    let image = config.lifecycle.image.clone();
    let tools = config.lifecycle.tools.clone();
    let daemon = AgentVmDaemon::new(config);

    let report = daemon.reconcile_persisted_sessions(&audit).await.unwrap();

    assert_eq!(report.cleaned(), &[session_id]);
    assert!(report.failed().is_empty());
    assert!(state_store.load_all().unwrap().is_empty());
    assert!(
        args_log.exists(),
        "reconcile tears the session down with real invocations"
    );
    // And none of them was an admission probe: teardown asked the host
    // nothing about whether a *new* session could start.
    let plan = LockedV1ProbePlan::for_host(&tools, &image);
    let probes: Vec<String> = plan
        .probes()
        .iter()
        .map(|probe| probe.invocation.args_lossy().join(" "))
        .collect();
    for line in fs::read_to_string(&args_log).unwrap().lines() {
        assert!(
            !probes.iter().any(|probe| probe == line),
            "reconcile ran the admission probe {line:?}"
        );
    }
}

/// Starts a VM-placement session past the admission gate.
///
/// New VM-placement sessions are refused outright while nothing confines IPv6
/// between guests there, so the public entry point cannot reach the machinery
/// below it. The tests that are *about* that machinery — which broker the
/// agent is pointed at, what its environment advertises — call the inner start
/// directly, opening the audit session the way `start_session` would. They
/// stay honest about what they cover: how a VM-placement session is built, not
/// whether one may be.
async fn start_vm_placement_session_past_the_gate<S>(
    daemon: &AgentVmDaemon,
    state: &Arc<BrokerState<S>>,
    label: &str,
    agent_kind: Option<AgentKind>,
) -> Result<AgentVmStarted, AgentVmDaemonError>
where
    S: crate::secret::SecretStore + Send + Sync + 'static,
{
    let session_id = SessionId::new();
    state
        .audit
        .open_session(&crate::core::SessionRecord {
            session_id,
            label: Some(label.to_string()),
            agent_kind,
            agent_model: agent_kind.map(|_| "claude-test".to_string()),
            opened_at: UnixMillis::now(),
            closed_at: None,
        })
        .unwrap();
    daemon
        .start_session_after_audit_opened(
            Arc::clone(state),
            session_id,
            // Supplied rather than admitted, because these tests are about what
            // a vm-placement session *is* and the gate refuses one outright.
            // It must still be the mode such a session would really run in:
            // `AgentVmLifecycleRuntimeConfig::new` rejects vm placement under
            // dual-stack, so passing that would build a combination the config
            // layer forbids and would stop covering the ipv4-only guest setup
            // this placement depends on.
            AdmittedProfile::Ipv4OnlyNoGuestIpv6,
            agent_kind,
            None,
            vec!["sleep".into(), "600".into()],
            None,
            None,
        )
        .await
}

/// No new session may start under a placement that cannot confine IPv6.
///
/// Host PF confines IPv6 for host placement and may not see frames switched
/// directly between two guests on the shared vmnet, so under VM placement a
/// guest that reacquires IPv6 reaches the broker VM, and another session's
/// guest, over a path nothing inspects. Until the broker VM installs its own
/// internal firewall there is nothing to enforce the guarantee the placement
/// above it advertises, so the start is refused rather than served weakly.
///
/// The refusal has to leave nothing behind: it comes before the session has an
/// id, and so before it has an audit row, a network, a VM, or anything that
/// would need cleaning up.
#[tokio::test]
async fn vm_broker_placement_refuses_new_sessions_while_ipv6_is_unconfined() {
    let dir = tempfile::tempdir().unwrap();
    let args_log = dir.path().join("args.log");
    let env_path_log = dir.path().join("env-path.log");
    let env_log = dir.path().join("env.log");
    let fake_tool = write_fake_tool(dir.path(), &args_log, &env_path_log, &env_log);
    let (config, state_store) =
        daemon_config_with_broker_placement(dir.path(), &fake_tool, BrokerPlacement::Vm);
    let daemon = AgentVmDaemon::new(config);
    let audit_path = dir.path().join("audit.db");
    let state = make_state_with_audit(AuditLog::open(&audit_path).unwrap());

    let err = daemon
        .start_session(
            Arc::clone(&state),
            Some("vm placement".into()),
            Some(AgentKind::Claude),
            Some("claude-test".into()),
            None,
            vec!["sleep".into(), "600".into()],
        )
        .await
        .unwrap_err();

    // Bare, not wrapped in `StartFailed`: there is no session for it to name.
    assert!(
        matches!(
            err,
            AgentVmDaemonError::Ipv6ConfinementUnavailableForVmBroker
        ),
        "expected Ipv6ConfinementUnavailableForVmBroker, got {err:?}"
    );

    assert!(
        !args_log.exists(),
        "a refused start must run no container command"
    );
    assert!(
        state_store.load_all().unwrap().is_empty(),
        "a refused start must persist no session state"
    );
    // Nothing to look an audit row up *by* is the point: `open_session` takes a
    // session id, and the bare error above says none was ever minted.
}

#[tokio::test]
async fn vm_broker_placement_requires_an_agent_kind() {
    let dir = tempfile::tempdir().unwrap();
    let args_log = dir.path().join("args.log");
    let env_path_log = dir.path().join("env-path.log");
    let env_log = dir.path().join("env.log");
    let fake_tool = write_fake_tool(dir.path(), &args_log, &env_path_log, &env_log);
    let (config, _state_store) =
        daemon_config_with_broker_placement(dir.path(), &fake_tool, BrokerPlacement::Vm);
    let daemon = AgentVmDaemon::new(config);
    let state = make_state_with_audit(AuditLog::open(dir.path().join("audit.db")).unwrap());

    // No agent_kind: the broker has no GitHub App to mint with, so vm placement
    // fails fast — before any container/network work. Reached past the
    // admission gate, which refuses these sessions for an unrelated reason.
    let err = start_vm_placement_session_past_the_gate(&daemon, &state, "vm placement", None)
        .await
        .unwrap_err();
    assert!(
        matches!(err, AgentVmDaemonError::AgentKindRequiredForVmBroker),
        "expected AgentKindRequiredForVmBroker, got {err:?}"
    );
    assert!(
        !args_log.exists(),
        "no container command should run when agent_kind is missing"
    );
}

#[tokio::test]
async fn vm_broker_placement_rejects_agent_run_sessions() {
    let dir = tempfile::tempdir().unwrap();
    let args_log = dir.path().join("args.log");
    let env_path_log = dir.path().join("env-path.log");
    let env_log = dir.path().join("env.log");
    let fake_tool = write_fake_tool(dir.path(), &args_log, &env_path_log, &env_log);
    let (config, _state_store) =
        daemon_config_with_broker_placement(dir.path(), &fake_tool, BrokerPlacement::Vm);
    let daemon = AgentVmDaemon::new(config);
    let state = make_state_with_audit(AuditLog::open(dir.path().join("audit.db")).unwrap());

    // The v1 broker VM has no agent-run route, so an agent-run session must be
    // rejected before any container work (rather than start a VM whose guest 404s
    // fetching its run config and strands RunAgent waiting for an outcome).
    let err = daemon
        .start_agent_run_session(
            Arc::clone(&state),
            Some("run".into()),
            AgentKind::Claude,
            "claude-test".into(),
            AgentVmWorkspaceBootstrap {
                repo: "owner/repo".parse().unwrap(),
                destination: None,
                warm: WorkspaceWarmMode::None,
            },
            crate::agent_run::AgentPrompt::new("do it"),
            crate::agent_vm_daemon::AgentRunTags::default(),
        )
        .await
        .unwrap_err();
    // Bare, not wrapped in `StartFailed`: the refusal comes before the run has
    // an id, so there is no session for it to name.
    assert!(
        matches!(err, AgentVmDaemonError::AgentRunUnsupportedForVmBroker),
        "expected AgentRunUnsupportedForVmBroker, got {err:?}"
    );
    assert!(
        !args_log.exists(),
        "no container command should run for a rejected agent-run session"
    );
}

/// A host config the broker VM's materializer accepts: a claude app whose private
/// key secret matches `make_state`'s app config (`gh-app-pk`), no proxy (so the
/// only secret the broker needs is that key), and the vm_http section
/// `broker_config_json` requires.
fn vm_broker_host_config_json() -> String {
    r#"{
        "github_apps": { "claude": { "app_id": 42, "installation_id": 999,
            "installation_owner": "o", "private_key_secret": "gh-app-pk" } },
        "policy": { "default_ttl": 3600, "writable_repos": [] },
        "secret_store": { "type": "keyring", "service": "writ" },
        "audit_db": "/tmp/audit.db",
        "agent_vm": {
            "lifecycle": {
                "ipv4_pool": "192.168.0.0/16", "ipv6_pool": "fd83:b6f2:e57::/48",
                "subnet_index_min": 252, "subnet_index_max": 253,
                "pf_helper": "/usr/local/libexec/writ-agent-vm-pf-helper",
                "ipv6_mode": "ipv4_only_no_guest_ipv6",
                "image": "writ-agent-vm-guest:latest", "cpus": 1, "memory_mib": 512
            },
            "vm_http": {
                "bind_addr": "0.0.0.0", "broker_port_min": 1024, "broker_port_max": 65535,
                "git_clone_base_url": "https://github.com",
                "askpass_program": "/usr/local/libexec/writ-git-askpass",
                "work_root": "/var/lib/writ/git-work",
                "clone_timeout_secs": 30, "max_bundle_bytes": 1048576,
                "nix_cache_url": "https://cache.nixos.org",
                "nix_cache_trusted_public_keys": [],
                "nix_cache_max_metadata_bytes": 1048576, "nix_cache_max_nar_bytes": 67108864
            }
        }
    }"#
    .to_string()
}

/// A stateful fake `container` for the full vm-broker start: it answers `network
/// inspect` (agent subnet), publishes the broker VM's ready file from its
/// `/writ/session` mount on `run`, returns the broker VM's IP from `inspect`, logs
/// the agent VM's `--env-file`, and answers the bootstrap `exec` probe.
fn write_vm_broker_fake_tool(dir: &Path, args_log: &Path, env_log: &Path) -> std::path::PathBuf {
    use std::os::unix::fs::PermissionsExt as _;
    let path = dir.join("fake-vm-broker");
    // The real broker publishes a versioned ready doc; the host gates its protocol
    // version and bound port (see `broker_vm_runner::gate_ready_doc`). The fake
    // must therefore publish a *well-formed* doc for the fixed test port (1024,
    // the low end of the config's broker port range), not an empty marker.
    let ready_json = serde_json::to_string(&crate::broker_protocol::BrokerReadyDoc {
        protocol_version: crate::broker_protocol::BROKER_PROTOCOL_VERSION,
        broker_port: 1024,
        writd_build: None,
    })
    .unwrap();
    let script = format!(
        "#!/bin/sh\n\
         printf '%s\\n' \"$*\" >> {args_log}\n\
         if [ \"$1\" = network ] && [ \"$2\" = inspect ]; then\n\
         printf '%s\\n' 'ipv4Subnet: 192.168.252.0/24' 'ipv4Gateway: 192.168.252.1'; exit 0; fi\n\
         if [ \"$1\" = inspect ]; then id=\"${{2#writ-broker-vm-}}\";\n\
         printf '[{{\"status\":{{\"networks\":[{{\"network\":\"writ-agent-net-%s\",\"ipv4Address\":\"192.168.252.7/24\"}}],\"state\":\"running\"}}}}]\\n' \"$id\"; exit 0; fi\n\
         if [ \"$1\" = run ]; then prev=\"\";\n\
         for a in \"$@\"; do\n\
         case \"$a\" in type=virtiofs,source=*,target=/writ/session*) s=\"${{a#type=virtiofs,source=}}\"; s=\"${{s%%,*}}\"; printf '%s' '{ready_json}' > \"$s/ready\" ;; esac\n\
         if [ \"$prev\" = --env-file ]; then printf '%s\\n' \"$a\" > {env_path}; cat \"$a\" > {env_log}; fi\n\
         prev=\"$a\"\n\
         done\n\
         exit 0; fi\n\
         if [ \"$1\" = exec ]; then case \"${{5:-}}\" in *bootstrap-failed*) printf 'ok' ;; esac; fi\n\
         exit 0\n",
        args_log = shell_quote_path(args_log),
        env_log = shell_quote_path(env_log),
        env_path = shell_quote_path(&dir.join("env-path.log")),
    );
    fs::write(&path, script).unwrap();
    let mut permissions = fs::metadata(&path).unwrap().permissions();
    permissions.set_mode(0o700);
    fs::set_permissions(&path, permissions).unwrap();
    path
}

#[tokio::test]
async fn vm_broker_placement_starts_agent_pointed_at_the_broker_vm() {
    let dir = tempfile::tempdir().unwrap();
    let args_log = dir.path().join("args.log");
    let env_log = dir.path().join("env.log");
    let fake_tool = write_vm_broker_fake_tool(dir.path(), &args_log, &env_log);
    let (config, _state_store) =
        daemon_config_with_broker_placement(dir.path(), &fake_tool, BrokerPlacement::Vm);
    // The broker VM read-write-mounts the audit DB's directory, which must be
    // dedicated (see `ensure_audit_dir_is_dedicated`), so give it its own subdir
    // rather than sharing `dir` with the test fixtures.
    let audit_db = dir.path().join("audit").join("audit.db");
    std::fs::create_dir_all(audit_db.parent().unwrap()).unwrap();
    // Thread the host facts the vm arm needs (raw config + effective audit DB),
    // exactly as writd does.
    let config = config.with_broker_vm_host_facts(&vm_broker_host_config_json(), &audit_db);
    let daemon = AgentVmDaemon::new(config);
    let state = make_state_with_audit(AuditLog::open(&audit_db).unwrap());
    // The host secret store holds the claude app key the broker exports.
    state
        .secrets
        .put(&crate::secret::SecretKey::new("gh-app-pk").unwrap(), "PEM")
        .unwrap();

    let started = start_vm_placement_session_past_the_gate(
        &daemon,
        &state,
        "vm session",
        Some(AgentKind::Claude),
    )
    .await
    .unwrap();

    // The agent is pointed at the broker VM's discovered IP on the fixed port.
    assert_eq!(started.broker_url(), "http://192.168.252.7:1024/");
    let env = fs::read_to_string(&env_log).unwrap();
    assert!(
        env.contains(&format!(
            "{AGENT_VM_BROKER_URL_ENV}=http://192.168.252.7:1024/"
        )),
        "agent env must point WRIT_BROKER_URL at the broker VM: {env}"
    );
    assert!(env.contains(&format!("{AGENT_VM_BROKER_TOKEN_ENV}=writ-vm-")));
    assert!(
        !env.contains(AGENT_VM_NIX_PREWARM_URL_ENV),
        "no pre-warm dir is configured, so the strict warm substituter must not be advertised even under vm placement: {env}"
    );
    let args = fs::read_to_string(&args_log).unwrap();
    // The broker VM was launched, and the host PF allow target is the broker VM IP.
    assert!(
        args.lines().any(|l| l.contains("writ-broker-vm-")),
        "broker VM must be launched: {args}"
    );
    assert!(
        args.contains("--broker-host 192.168.252.7"),
        "host PF must target the broker VM IP: {args}"
    );

    // list_sessions reports the discovered broker VM URL (not the subnet gateway)
    // and the session as runtime-attached (not orphaned), even though the vm arm
    // keeps no in-process broker.
    let sessions = daemon.list_sessions().await.unwrap();
    assert_eq!(sessions.len(), 1);
    assert_eq!(
        sessions[0].broker_urls.as_slice(),
        &["http://192.168.252.7:1024/".to_string()],
        "running vm session must list the broker VM URL"
    );
    assert!(
        sessions[0].runtime_attached,
        "a live vm-broker session must be reported attached, not orphaned"
    );

    // The start materialised broker session material (config, spec, bearer, copied
    // secrets) under <state_dir>/broker-vm/<session_id>/.
    let material = dir
        .path()
        .join("state")
        .join("broker-vm")
        .join(started.session_id().to_string());
    assert!(material.exists(), "broker material must exist after start");

    // Stop the vm session: it must succeed (the broker teardown is absence-based,
    // so the fake reporting everything gone does not strand it) and remove the
    // per-session material — copied secrets included.
    daemon
        .stop_session(&state, started.session_id())
        .await
        .unwrap();
    assert!(
        !material.exists(),
        "stop must remove the broker material (copied secrets included)"
    );
}

#[tokio::test]
async fn vm_broker_placement_advertises_prewarm_substituter_when_prewarm_dir_configured() {
    // Parity with host placement: once the vm broker serves the pre-warmed closure
    // (re-pointed dir + read-only mount), the agent's strict devShell warm must be
    // pinned to /v1/nix/prewarm just as it is for host placement.
    let dir = tempfile::tempdir().unwrap();
    let args_log = dir.path().join("args.log");
    let env_log = dir.path().join("env.log");
    let fake_tool = write_vm_broker_fake_tool(dir.path(), &args_log, &env_log);
    let prewarm_dir = dir.path().join("prewarm-cache");
    let (config, _state_store) = daemon_config_with_prewarm_dir_and_placement(
        dir.path(),
        &fake_tool,
        &prewarm_dir,
        BrokerPlacement::Vm,
    );
    // Dedicated audit dir: the broker VM mounts it read-write (see
    // `ensure_audit_dir_is_dedicated`).
    let audit_db = dir.path().join("audit").join("audit.db");
    std::fs::create_dir_all(audit_db.parent().unwrap()).unwrap();
    let config = config.with_broker_vm_host_facts(&vm_broker_host_config_json(), &audit_db);
    let daemon = AgentVmDaemon::new(config);
    let state = make_state_with_audit(AuditLog::open(&audit_db).unwrap());
    state
        .secrets
        .put(&crate::secret::SecretKey::new("gh-app-pk").unwrap(), "PEM")
        .unwrap();

    let started = start_vm_placement_session_past_the_gate(
        &daemon,
        &state,
        "vm session",
        Some(AgentKind::Claude),
    )
    .await
    .unwrap();

    let env = fs::read_to_string(&env_log).unwrap();
    assert!(
        env.contains(&format!(
            "{AGENT_VM_NIX_PREWARM_URL_ENV}={}",
            nix_prewarm_url_for_broker_url(started.broker_url())
        )),
        "vm placement with a configured pre-warm dir must advertise the strict substituter: {env}"
    );

    daemon
        .stop_session(&state, started.session_id())
        .await
        .unwrap();
}

#[tokio::test]
async fn daemon_start_injects_vm_http_env_without_persisting_token_and_stop_cleans_up() {
    let Harness {
        dir,
        args_log,
        env_path_log,
        env_log,
        state_store,
        daemon,
    } = Harness::new();
    let state = make_state();

    let started = daemon
        .start_session(
            Arc::clone(&state),
            Some("agent vm".into()),
            Some(AgentKind::Codex),
            Some("gpt-test".into()),
            None,
            vec!["sleep".into(), "600".into()],
        )
        .await
        .unwrap();

    assert!(started.broker_url().starts_with("http://192.168.252.1:"));
    let audit_session = state
        .audit
        .get_session(started.session_id())
        .unwrap()
        .unwrap();
    assert_eq!(audit_session.label.as_deref(), Some("agent vm"));
    assert_eq!(audit_session.agent_kind, Some(AgentKind::Codex));
    assert!(audit_session.closed_at.is_none());

    let env = fs::read_to_string(&env_log).unwrap();
    assert!(env.contains(&format!(
        "{AGENT_VM_BROKER_URL_ENV}={}",
        started.broker_url()
    )));
    assert!(env.contains(&format!("{AGENT_VM_BROKER_TOKEN_ENV}=writ-vm-")));
    assert!(env.contains(&format!(
        "{AGENT_VM_NIX_CACHE_URL_ENV}={}",
        nix_cache_url_for_broker_url(started.broker_url())
    )));
    assert!(env.contains(&format!(
        "{AGENT_VM_NIX_BASIC_LOGIN_ENV}={VM_NIX_BASIC_LOGIN}"
    )));
    assert!(env.contains(&format!(
        "{AGENT_VM_NIX_NETRC_ENV}={AGENT_VM_NIX_NETRC_PATH}"
    )));
    assert!(env.contains(&format!(
        "{AGENT_VM_NIX_TRUSTED_PUBLIC_KEYS_ENV}={TEST_NIX_CACHE_PUBLIC_KEY}"
    )));
    assert!(env.contains(&format!(
        "{AGENT_VM_NIX_CONF_DIR_ENV}={AGENT_VM_NIX_CONF_DIR}"
    )));
    assert!(
        !env.contains(AGENT_VM_NIX_PREWARM_URL_ENV),
        "no pre-warm dir is configured, so the strict warm substituter must not be advertised: {env}"
    );
    let args = fs::read_to_string(&args_log).unwrap();
    assert!(args.contains("--env-file"));
    assert!(args.contains("writ-agent-vm-nix-setup"));
    assert!(!args.contains("writ-vm-"), "{args}");
    let state_json = fs::read_to_string(
        dir.path()
            .join("state")
            .join(format!("{}.json", started.session_id())),
    )
    .unwrap();
    assert!(!state_json.contains("writ-vm-"), "{state_json}");
    let env_path = fs::read_to_string(&env_path_log).unwrap();
    assert!(
        !Path::new(env_path.trim()).exists(),
        "guest env file should be removed after container run"
    );

    let sessions = daemon.list_sessions().await.unwrap();
    assert_eq!(sessions.len(), 1);
    assert_eq!(sessions[0].session_id, started.session_id());
    assert_eq!(sessions[0].status, AgentVmSessionStateStatus::Running);
    assert_eq!(sessions[0].subnet_index, 252);
    assert_eq!(
        sessions[0].vm_name.as_str(),
        format!("writ-agent-vm-{}", started.session_id())
    );
    assert_eq!(
        sessions[0].network_name.as_str(),
        format!("writ-agent-net-{}", started.session_id())
    );
    assert_eq!(
        sessions[0].broker_urls.as_slice(),
        &[started.broker_url().to_string()]
    );
    assert!(sessions[0].runtime_attached);

    daemon
        .stop_session(&state, started.session_id())
        .await
        .unwrap();
    assert!(state_store.load(started.session_id()).is_err());
    let audit_session = state
        .audit
        .get_session(started.session_id())
        .unwrap()
        .unwrap();
    assert!(audit_session.closed_at.is_some());
}

#[tokio::test]
async fn daemon_stop_removes_the_broker_material_dir() {
    let Harness { dir, daemon, .. } = Harness::new();
    let state = make_state();

    let started = daemon
        .start_session(
            Arc::clone(&state),
            None,
            None,
            None,
            None,
            vec!["sleep".into(), "600".into()],
        )
        .await
        .unwrap();

    // Simulate this session's broker material (the start arm writes it here for
    // vm placement). Stop removes the per-session dir on a successful teardown —
    // unconditional, so it also collects any copied secrets. Exercised here via
    // the host start/stop flow, which can actually start.
    let material = dir
        .path()
        .join("state")
        .join("broker-vm")
        .join(started.session_id().to_string());
    fs::create_dir_all(&material).unwrap();
    fs::write(material.join("bearer-token"), b"writ-vm-secret").unwrap();

    daemon
        .stop_session(&state, started.session_id())
        .await
        .unwrap();
    assert!(
        !material.exists(),
        "stop must remove the broker material dir (copied secrets included)"
    );
}

#[tokio::test]
async fn daemon_stop_preserves_state_record_when_material_removal_fails() {
    let Harness {
        dir,
        state_store,
        daemon,
        ..
    } = Harness::new();
    let state = make_state();

    let started = daemon
        .start_session(
            Arc::clone(&state),
            None,
            None,
            None,
            None,
            vec!["sleep".into(), "600".into()],
        )
        .await
        .unwrap();
    let session_id = started.session_id();

    // Wedge the material removal: put a *file* where the per-session material dir
    // would be, so `remove_dir_all` fails with NotADirectory (ENOTDIR) rather than
    // succeeding or being a NotFound no-op. Removing copied secrets must be a hard
    // step: a failure keeps the persisted state record — the sole reconciliation
    // obligation — so the stranded secrets are retried, not forgotten.
    let broker_vm_root = dir.path().join("state").join("broker-vm");
    fs::create_dir_all(&broker_vm_root).unwrap();
    let material = broker_vm_root.join(session_id.to_string());
    fs::write(&material, b"copied-secret").unwrap();

    let err = daemon.stop_session(&state, session_id).await.unwrap_err();
    assert!(
        matches!(err, AgentVmDaemonError::BrokerMaterialRemove(_)),
        "a material-removal failure must be surfaced, got {err:?}"
    );

    // The state record survives, so a boot-time reconcile (or a later stop) still
    // sees the session and can retry. The session is no longer runtime-attached
    // (the broker is torn down); the audit row was closed before the material step.
    let remaining = state_store.load_all().unwrap();
    assert_eq!(remaining.len(), 1);
    assert_eq!(remaining[0].session_id(), session_id);
    assert!(
        !daemon.list_sessions().await.unwrap()[0].runtime_attached,
        "a torn-down session must not report as runtime-attached"
    );
    assert!(
        state
            .audit
            .get_session(session_id)
            .unwrap()
            .unwrap()
            .closed_at
            .is_some()
    );

    // Clear the obstruction; the retained obligation now drives to completion:
    // the copied secrets go and the state record is dropped.
    fs::remove_file(&material).unwrap();
    daemon.stop_session(&state, session_id).await.unwrap();
    assert!(!material.exists());
    assert!(state_store.load_all().unwrap().is_empty());
}

#[tokio::test]
async fn daemon_start_advertises_prewarm_substituter_when_prewarm_dir_configured() {
    let dir = tempfile::tempdir().unwrap();
    let args_log = dir.path().join("args.log");
    let env_path_log = dir.path().join("env-path.log");
    let env_log = dir.path().join("env.log");
    let fake_tool = write_fake_tool(dir.path(), &args_log, &env_path_log, &env_log);
    let prewarm_dir = dir.path().join("prewarm-cache");
    let (config, _state_store) =
        daemon_config_with_prewarm_dir(dir.path(), &fake_tool, &prewarm_dir);
    let daemon = AgentVmDaemon::new(config);
    let state = make_state();

    let started = daemon
        .start_session(
            Arc::clone(&state),
            None,
            None,
            None,
            None,
            vec!["sleep".into(), "600".into()],
        )
        .await
        .unwrap();

    let env = fs::read_to_string(&env_log).unwrap();
    assert!(
        env.contains(&format!(
            "{AGENT_VM_NIX_PREWARM_URL_ENV}={}",
            nix_prewarm_url_for_broker_url(started.broker_url())
        )),
        "a configured pre-warm dir must advertise the strict substituter: {env}"
    );

    daemon
        .stop_session(&state, started.session_id())
        .await
        .unwrap();
}

#[tokio::test]
async fn daemon_stop_does_not_close_audit_session_when_vm_state_is_missing() {
    let Harness {
        dir: _dir, daemon, ..
    } = Harness::new();
    let state = make_state();
    let session_id = SessionId::new();
    state
        .audit
        .open_session(&SessionRecord {
            session_id,
            label: Some("ordinary broker session".into()),
            agent_kind: None,
            agent_model: None,
            opened_at: UnixMillis::now(),
            closed_at: None,
        })
        .unwrap();

    let err = daemon.stop_session(&state, session_id).await.unwrap_err();

    assert!(matches!(
        err,
        AgentVmDaemonError::Manager(AgentVmSessionManagerError::State(
            AgentVmSessionStateError::NotFound { .. }
        ))
    ));
    let audit_session = state.audit.get_session(session_id).unwrap().unwrap();
    assert!(audit_session.closed_at.is_none());
}

/// The guest may still be running after a failed start, so close its session before
/// anything that takes time, or that could be cancelled.
#[tokio::test]
async fn a_failed_start_closes_its_audit_session_straight_away() {
    let Harness { daemon, .. } = Harness::new();
    let state = make_state();
    let session_id = SessionId::new();
    state
        .audit
        .open_session(&SessionRecord {
            session_id,
            label: None,
            agent_kind: None,
            agent_model: None,
            opened_at: UnixMillis::now(),
            closed_at: None,
        })
        .unwrap();

    // Stop at the first thing that it waits for.
    let mut ending = Box::pin(daemon.end_failed_start(&state, session_id, None));
    let mut context = std::task::Context::from_waker(std::task::Waker::noop());
    let _ = ending.as_mut().poll(&mut context);
    drop(ending);

    let session = state.audit.get_session(session_id).unwrap().unwrap();
    assert!(session.closed_at.is_some());
}

#[tokio::test]
async fn daemon_start_failure_after_audit_open_closes_audit_session() {
    let Harness {
        dir,
        state_store,
        daemon,
        ..
    } = Harness::new();
    occupy_subnet(&state_store, 252);
    occupy_subnet(&state_store, 253);
    let audit_db = dir.path().join("audit.db");
    let state = make_state_with_audit(AuditLog::open(&audit_db).unwrap());

    let err = daemon
        .start_session(
            Arc::clone(&state),
            Some("subnet pool exhausted".into()),
            None,
            None,
            None,
            vec!["sleep".into(), "600".into()],
        )
        .await
        .unwrap_err();

    assert!(matches!(
        err,
        AgentVmDaemonError::StartFailed {
            session_id: _,
            source
        } if matches!(*source, AgentVmDaemonError::NoAvailableSubnet { min: 252, max: 253 })
    ));
    let conn = rusqlite::Connection::open(audit_db).unwrap();
    let (rows, closed): (i64, i64) = conn
        .query_row(
            "SELECT COUNT(*), COALESCE(SUM(CASE WHEN closed_at IS NOT NULL THEN 1 ELSE 0 END), 0) \
                 FROM session WHERE label = 'subnet pool exhausted'",
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .unwrap();
    assert_eq!((rows, closed), (1, 1));
}

#[tokio::test]
async fn daemon_start_failure_after_vm_http_prepare_does_not_register_runtime() {
    let dir = tempfile::tempdir().unwrap();
    let args_log = dir.path().join("args.log");
    let fake_tool = write_fake_network_create_failure_tool(dir.path(), &args_log);
    let (config, state_store) = daemon_config(dir.path(), &fake_tool);
    let daemon = AgentVmDaemon::new(config);
    let state = make_state();

    let err = daemon
        .start_session(
            Arc::clone(&state),
            Some("container network create fails".into()),
            None,
            None,
            None,
            vec!["sleep".into(), "600".into()],
        )
        .await
        .unwrap_err();

    let session_id = match err {
        AgentVmDaemonError::StartFailed { session_id, source } => {
            assert!(matches!(*source, AgentVmDaemonError::Manager(_)));
            session_id
        }
        other => panic!("unexpected start error: {other:?}"),
    };
    assert!(daemon.running.lock().await.is_empty());
    assert!(state_store.load(session_id).is_err());
    let audit_session = state.audit.get_session(session_id).unwrap().unwrap();
    assert!(audit_session.closed_at.is_some());
}

#[tokio::test]
async fn daemon_workspace_bootstrap_success_records_audit_intent() {
    let dir = tempfile::tempdir().unwrap();
    let args_log = dir.path().join("args.log");
    let env_path_log = dir.path().join("env-path.log");
    let env_log = dir.path().join("env.log");
    let fake_tool =
        write_fake_workspace_success_tool(dir.path(), &args_log, &env_path_log, &env_log);
    let (config, _) = daemon_config(dir.path(), &fake_tool);
    let state = make_state();
    let daemon = AgentVmDaemon::new(config);
    let workspace = AgentVmWorkspaceBootstrap {
        repo: "owner/repo".parse().unwrap(),
        destination: None,
        warm: WorkspaceWarmMode::Sources,
    };

    let started = daemon
        .start_session(
            Arc::clone(&state),
            Some("workspace bootstrap success".into()),
            None,
            None,
            Some(workspace),
            vec!["codex".into()],
        )
        .await
        .unwrap();

    let audit_record = state
        .audit
        .get_agent_vm_workspace_bootstrap(started.session_id())
        .unwrap()
        .unwrap();
    assert_eq!(audit_record.repo, "owner/repo");
    assert_eq!(audit_record.destination, "/workspace/repo");
    assert_eq!(audit_record.branch, DEFAULT_WORKSPACE_BRANCH);
    assert_eq!(audit_record.warm, "sources");

    daemon
        .stop_session(&state, started.session_id())
        .await
        .unwrap();
}

#[tokio::test]
async fn daemon_workspace_bootstrap_failure_removes_state_and_closes_audit_session() {
    let dir = tempfile::tempdir().unwrap();
    let args_log = dir.path().join("args.log");
    let env_path_log = dir.path().join("env-path.log");
    let env_log = dir.path().join("env.log");
    let fake_tool =
        write_fake_workspace_failure_tool(dir.path(), &args_log, &env_path_log, &env_log);
    let (config, state_store) = daemon_config(dir.path(), &fake_tool);
    let state = make_state();
    let daemon = AgentVmDaemon::new(config);
    let workspace = AgentVmWorkspaceBootstrap {
        repo: "owner/repo".parse().unwrap(),
        destination: Some(PathBuf::from("/workspace/repo")),
        warm: WorkspaceWarmMode::None,
    };

    let err = daemon
        .start_session(
            Arc::clone(&state),
            Some("workspace bootstrap failure".into()),
            None,
            None,
            Some(workspace),
            vec!["codex".into()],
        )
        .await
        .unwrap_err();

    let session_id = match err {
        AgentVmDaemonError::StartFailed { session_id, source } => {
            assert!(matches!(
                *source,
                AgentVmDaemonError::WorkspaceBootstrapFailed { .. }
            ));
            session_id
        }
        other => panic!("unexpected workspace bootstrap error: {other:?}"),
    };
    assert!(state_store.load_all().unwrap().is_empty());
    assert!(daemon.running.lock().await.is_empty());
    let audit_session = state.audit.get_session(session_id).unwrap().unwrap();
    assert_eq!(
        audit_session.label.as_deref(),
        Some("workspace bootstrap failure")
    );
    assert!(audit_session.closed_at.is_some());
    let audit_record = state
        .audit
        .get_agent_vm_workspace_bootstrap(session_id)
        .unwrap()
        .unwrap();
    assert_eq!(audit_record.repo, "owner/repo");
    assert_eq!(audit_record.destination, "/workspace/repo");
    assert_eq!(audit_record.warm, "none");
}

#[tokio::test]
async fn daemon_list_reports_persisted_session_without_runtime_as_detached() {
    let Harness {
        dir: _dir,
        state_store,
        daemon,
        ..
    } = Harness::new();
    occupy_subnet(&state_store, 252);
    let state = state_store.load_all().unwrap().pop().unwrap();

    let sessions = daemon.list_sessions().await.unwrap();

    assert_eq!(sessions.len(), 1);
    assert_eq!(sessions[0].session_id, state.session_id());
    assert_eq!(sessions[0].status, AgentVmSessionStateStatus::Starting);
    assert_eq!(sessions[0].subnet_index, state.subnet_index());
    assert_eq!(sessions[0].vm_name.as_str(), state.names().vm());
    assert_eq!(sessions[0].network_name.as_str(), state.names().network());
    assert_eq!(
        sessions[0].broker_urls.as_slice(),
        &["http://192.168.252.1:51375/".to_string()]
    );
    assert!(!sessions[0].runtime_attached);
}

/// A vm-broker session whose stop/cleanup failed re-attaches its log tail, so it
/// stays reported as runtime-attached (observable + retryable) rather than
/// appearing orphaned. `false` (no prior forwarder) must not attach anything.
#[tokio::test]
async fn reattach_broker_log_forwarder_marks_session_attached() {
    let Harness {
        dir: _dir,
        state_store,
        daemon,
        ..
    } = Harness::new();
    occupy_subnet(&state_store, 252);
    let state = state_store.load_all().unwrap().pop().unwrap();
    let session_id = state.session_id();

    // No prior forwarder: nothing is attached (mirrors the detached case).
    daemon
        .reattach_broker_log_forwarder_if(false, session_id)
        .await;
    assert!(!daemon.list_sessions().await.unwrap()[0].runtime_attached);

    // A failed stop that had a forwarder re-attaches it: the session is now
    // reported attached again.
    daemon
        .reattach_broker_log_forwarder_if(true, session_id)
        .await;
    assert!(
        daemon.list_sessions().await.unwrap()[0].runtime_attached,
        "re-attached vm-broker session must be reported attached, not orphaned"
    );
}

#[tokio::test]
async fn daemon_reconcile_on_empty_store_is_noop() {
    let Harness {
        dir: _dir, daemon, ..
    } = Harness::new();
    let audit = Arc::new(AuditLog::open_in_memory().unwrap());

    let report = daemon.reconcile_persisted_sessions(&audit).await.unwrap();

    assert!(report.cleaned().is_empty());
    assert!(report.failed().is_empty());
    assert!(report.is_clean());
}

#[tokio::test]
async fn daemon_reconcile_cleans_persisted_state_and_closes_audit() {
    let Harness {
        dir: _dir,
        state_store,
        daemon,
        ..
    } = Harness::new();
    occupy_subnet(&state_store, 252);
    let session_id = state_store.load_all().unwrap().pop().unwrap().session_id();
    let audit = Arc::new(AuditLog::open_in_memory().unwrap());
    audit
        .open_session(&SessionRecord {
            session_id,
            label: None,
            agent_kind: Some(AgentKind::Claude),
            agent_model: None,
            opened_at: UnixMillis::from_millis(1_700_000_000),
            closed_at: None,
        })
        .unwrap();

    let report = daemon.reconcile_persisted_sessions(&audit).await.unwrap();

    assert_eq!(report.cleaned(), &[session_id]);
    assert!(report.failed().is_empty());
    assert!(state_store.load_all().unwrap().is_empty());
    let recorded = audit.get_session(session_id).unwrap().unwrap();
    assert!(recorded.closed_at.is_some());
}

#[tokio::test]
async fn daemon_reconcile_is_idempotent() {
    let Harness {
        dir: _dir,
        state_store,
        daemon,
        ..
    } = Harness::new();
    occupy_subnet(&state_store, 252);
    let audit = Arc::new(AuditLog::open_in_memory().unwrap());

    let first = daemon.reconcile_persisted_sessions(&audit).await.unwrap();
    assert_eq!(first.cleaned().len(), 1);
    assert!(first.failed().is_empty());

    let second = daemon.reconcile_persisted_sessions(&audit).await.unwrap();
    assert!(second.cleaned().is_empty());
    assert!(second.failed().is_empty());
}

#[tokio::test]
async fn daemon_reconcile_handles_multiple_sessions() {
    let Harness {
        dir: _dir,
        state_store,
        daemon,
        ..
    } = Harness::new();
    occupy_subnet(&state_store, 252);
    occupy_subnet(&state_store, 253);
    let mut expected: Vec<SessionId> = state_store
        .load_all()
        .unwrap()
        .into_iter()
        .map(|state| state.session_id())
        .collect();
    expected.sort();
    let audit = Arc::new(AuditLog::open_in_memory().unwrap());

    let report = daemon.reconcile_persisted_sessions(&audit).await.unwrap();

    let mut cleaned: Vec<SessionId> = report.cleaned().to_vec();
    cleaned.sort();
    assert_eq!(cleaned, expected);
    assert!(report.failed().is_empty());
    assert!(state_store.load_all().unwrap().is_empty());
}

#[tokio::test]
async fn daemon_reconcile_preserves_state_record_when_cleanup_fails() {
    let dir = tempfile::tempdir().unwrap();
    let args_log = dir.path().join("args.log");
    let fake_tool = write_fake_pf_remove_failure_tool(dir.path(), &args_log);
    let (config, state_store) = daemon_config(dir.path(), &fake_tool);
    occupy_subnet(&state_store, 252);
    let session_id = state_store.load_all().unwrap().pop().unwrap().session_id();
    let audit = Arc::new(AuditLog::open_in_memory().unwrap());
    audit
        .open_session(&SessionRecord {
            session_id,
            label: None,
            agent_kind: Some(AgentKind::Claude),
            agent_model: None,
            opened_at: UnixMillis::from_millis(1_700_000_000),
            closed_at: None,
        })
        .unwrap();
    let daemon = AgentVmDaemon::new(config);

    let report = daemon.reconcile_persisted_sessions(&audit).await.unwrap();

    assert!(report.cleaned().is_empty());
    assert!(report.is_clean(), "the daemon can start and try again");
    assert_eq!(report.detached().len(), 1);
    let failure = &report.detached()[0];
    assert_eq!(failure.session_id(), session_id);
    assert_eq!(failure.stage(), AgentVmReconcileStage::Cleanup);
    let remaining = state_store.load_all().unwrap();
    assert_eq!(remaining.len(), 1);
    assert_eq!(remaining[0].session_id(), session_id);
    // Broker authority is revoked independently of infrastructure teardown: the
    // audit row is closed before teardown, so a broker (VM) that outlived the
    // previous daemon cannot keep minting while this failed cleanup is retried.
    let recorded = audit.get_session(session_id).unwrap().unwrap();
    assert!(recorded.closed_at.is_some());
}

/// Boot reconcile of a session whose agent VM cannot be proven absent (its
/// removals never take): the PF anchor — the sole isolation of a possibly-live
/// guest from host services — MUST be preserved, and broker authority MUST be
/// revoked regardless of the failed teardown.
#[tokio::test]
async fn daemon_reconcile_preserves_firewall_and_revokes_authority_when_vm_absence_unproven() {
    let dir = tempfile::tempdir().unwrap();
    let args_log = dir.path().join("args.log");
    let present_file = dir.path().join("present-vms");
    let fake_tool = write_fake_vm_present_tool(dir.path(), &args_log, &present_file);
    let (config, state_store) = daemon_config(dir.path(), &fake_tool);
    occupy_subnet(&state_store, 252);
    let session_id = state_store.load_all().unwrap().pop().unwrap().session_id();
    // Make the agent VM probe as still-present for this session: `container list`
    // keeps reporting it and the removals never clear the file, so VM cleanup
    // cannot prove absence.
    fs::write(&present_file, format!("writ-agent-vm-{session_id}\n")).unwrap();
    let audit = Arc::new(AuditLog::open_in_memory().unwrap());
    audit
        .open_session(&SessionRecord {
            session_id,
            label: None,
            agent_kind: Some(AgentKind::Claude),
            agent_model: None,
            opened_at: UnixMillis::from_millis(1_700_000_000),
            closed_at: None,
        })
        .unwrap();
    let daemon = AgentVmDaemon::new(config);

    let report = daemon.reconcile_persisted_sessions(&audit).await.unwrap();

    assert!(report.cleaned().is_empty());
    assert!(report.is_clean(), "the daemon can start and try again");
    assert_eq!(report.detached().len(), 1);
    assert_eq!(report.detached()[0].stage(), AgentVmReconcileStage::Cleanup);

    // Problem A — the PF anchor (and the shared network) MUST NOT be removed while
    // the agent VM cannot be proven absent.
    let args = fs::read_to_string(&args_log).unwrap();
    assert!(
        !args
            .lines()
            .any(|line| line.split_whitespace().nth(1) == Some("remove")),
        "the PF anchor must be preserved until the VM is proven absent; args:\n{args}"
    );
    assert!(
        !args.contains("network rm") && !args.contains("network delete"),
        "the shared network must not be removed under a possibly-live VM; args:\n{args}"
    );

    // Problem B — broker authority is revoked independently of teardown.
    assert!(
        audit
            .get_session(session_id)
            .unwrap()
            .unwrap()
            .closed_at
            .is_some()
    );

    // The state record is kept so the next boot retries the teardown.
    let remaining = state_store.load_all().unwrap();
    assert_eq!(remaining.len(), 1);
    assert_eq!(remaining[0].session_id(), session_id);
}

/// The daemon keeps trying to stop a VM that it couldn't stop when it started.
#[tokio::test]
async fn a_vm_that_could_not_be_stopped_at_startup_is_stopped_later() {
    let dir = tempfile::tempdir().unwrap();
    let args_log = dir.path().join("args.log");
    let present_file = dir.path().join("present-vms");
    let fake_tool = write_fake_vm_present_tool(dir.path(), &args_log, &present_file);
    let (config, state_store) = daemon_config(dir.path(), &fake_tool);
    occupy_subnet(&state_store, 252);
    let session_id = state_store.load_all().unwrap().pop().unwrap().session_id();
    fs::write(&present_file, format!("writ-agent-vm-{session_id}\n")).unwrap();
    let daemon = Arc::new(AgentVmDaemon::new(config));
    let state = make_state();
    let report = daemon
        .reconcile_persisted_sessions(&state.audit)
        .await
        .unwrap();
    assert_eq!(report.detached().len(), 1);

    retry_failed_stops_once(&daemon, &state).await;
    assert_eq!(state_store.load_all().unwrap().len(), 1);

    fs::write(&present_file, "").unwrap();
    retry_failed_stops_once(&daemon, &state).await;
    assert!(state_store.load_all().unwrap().is_empty());
    assert!(daemon.failed_stops.lock().unwrap().is_empty());
}

/// What the audit log says about a session that couldn't be stopped.
#[derive(Clone, Copy, Debug)]
enum AuditedAs {
    AgentRun,
    SomethingElse,
    /// The operator may have configured a different audit log since.
    Unknown,
}

/// Save one session, and make a daemon that couldn't stop it at startup.
async fn daemon_with_a_vm_that_will_not_stop(
    dir: &Path,
    audited_as: AuditedAs,
) -> (
    Arc<AgentVmDaemon>,
    Arc<BrokerState<InMemorySecretStore>>,
    SessionId,
) {
    let present_file = dir.join("present-vms");
    let fake_tool = write_fake_vm_present_tool(dir, &dir.join("args.log"), &present_file);
    let (config, state_store) = daemon_config(dir, &fake_tool);
    occupy_subnet(&state_store, 252);
    let session_id = state_store.load_all().unwrap().pop().unwrap().session_id();
    fs::write(&present_file, format!("writ-agent-vm-{session_id}\n")).unwrap();
    let state = make_state_with_one_run_admitted();
    if !matches!(audited_as, AuditedAs::Unknown) {
        open_session(&state, session_id);
    }
    if matches!(audited_as, AuditedAs::AgentRun) {
        record_run(&state, session_id);
    }

    let daemon = Arc::new(AgentVmDaemon::new(config));
    let report = daemon
        .reconcile_persisted_sessions(&state.audit)
        .await
        .unwrap();
    assert_eq!(report.detached().len(), 1);
    daemon.count_detached_runs(&state).await;
    (daemon, state, session_id)
}

fn open_session(state: &BrokerState<InMemorySecretStore>, session_id: SessionId) {
    state
        .audit
        .open_session(&SessionRecord {
            session_id,
            label: None,
            agent_kind: Some(AgentKind::Claude),
            agent_model: None,
            opened_at: UnixMillis::from_millis(1_700_000_000),
            closed_at: None,
        })
        .unwrap();
}

fn record_run(state: &BrokerState<InMemorySecretStore>, session_id: SessionId) {
    state
        .audit
        .record_agent_run(&AgentRunAuditRecord {
            run_id: AgentRunId::new(),
            session_id,
            requested_at: UnixMillis::from_millis(1_700_000_050),
            agent_kind: AgentKind::Claude,
            prompt: AgentPrompt::new("test").summary(),
            correlation_id: None,
            purpose: None,
        })
        .unwrap();
}

async fn wait_until_free(state: &BrokerState<InMemorySecretStore>) {
    let slots = &state.agent_run_slots;
    let wait = async {
        while slots.available() < 1 || slots.admission_available() < 2 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    };
    tokio::time::timeout(Duration::from_secs(30), wait)
        .await
        .expect("the run should have stopped counting");
}

async fn wait_for_start(waiting: tokio::task::JoinHandle<crate::server::AgentRunSlot>) {
    tokio::time::timeout(Duration::from_secs(30), waiting)
        .await
        .expect("the next run should get the slot")
        .unwrap();
}

/// A VM that couldn't be stopped may still be running its agent, so it counts towards the
/// limits until it has gone.
#[tokio::test]
async fn a_run_that_could_not_be_stopped_keeps_its_place() {
    for (audited_as, counts) in [
        (AuditedAs::AgentRun, true),
        (AuditedAs::SomethingElse, false),
        (AuditedAs::Unknown, true),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let (daemon, state, _) = daemon_with_a_vm_that_will_not_stop(dir.path(), audited_as).await;
        let slots = &state.agent_run_slots;
        // Trying again doesn't count it twice.
        for _ in 0..2 {
            let expected = if counts { (0, 1) } else { (1, 2) };
            let free = (slots.available(), slots.admission_available());
            assert_eq!(free, expected, "{audited_as:?}");
            retry_failed_stops_once(&daemon, &state).await;
        }

        fs::write(dir.path().join("present-vms"), "").unwrap();
        retry_failed_stops_once(&daemon, &state).await;
        wait_until_free(&state).await;
    }
}

/// If the daemon couldn't tell what a session was, it can still find out later.
#[tokio::test]
async fn a_session_that_turns_out_not_to_be_a_run_stops_counting() {
    let dir = tempfile::tempdir().unwrap();
    let (daemon, state, session_id) =
        daemon_with_a_vm_that_will_not_stop(dir.path(), AuditedAs::Unknown).await;
    assert_eq!(state.agent_run_slots.available(), 0);

    open_session(&state, session_id);
    retry_failed_stops_once(&daemon, &state).await;
    wait_until_free(&state).await;
}

/// If a run's VM can't be started or cleaned up, the run keeps the slot that it had. If it
/// had to ask for another, a waiting run could get in first.
#[tokio::test]
async fn a_run_that_fails_to_start_and_stop_keeps_its_slot() {
    let dir = tempfile::tempdir().unwrap();
    let (daemon, state, session_id) =
        daemon_with_a_vm_that_will_not_stop(dir.path(), AuditedAs::SomethingElse).await;
    let place = state.agent_run_slots.enqueue().unwrap();
    let slot = Arc::new(place.wait_for_slot().await);
    let waiting = tokio::spawn(state.agent_run_slots.enqueue().unwrap().wait_for_slot());

    daemon
        .note_failed_stop(&state, session_id, Some(slot))
        .await;
    for _ in 0..20 {
        tokio::task::yield_now().await;
    }
    assert!(!waiting.is_finished());

    fs::write(dir.path().join("present-vms"), "").unwrap();
    retry_failed_stops_once(&daemon, &state).await;
    wait_for_start(waiting).await;
}

/// A stop can also fail after the VM has gone. The run still has its subnet, so the next
/// run has to wait.
#[tokio::test]
async fn a_run_keeps_its_slot_if_the_end_of_its_stop_fails() {
    use std::os::unix::fs::PermissionsExt as _;
    let dir = tempfile::tempdir().unwrap();
    let log = |name| dir.path().join(name);
    let fake_tool =
        write_fake_workspace_success_tool(dir.path(), &log("args"), &log("env-path"), &log("env"));
    let (config, state_store) = daemon_config(dir.path(), &fake_tool);
    let daemon = Arc::new(AgentVmDaemon::new(config));
    let state = make_state_with_one_run_admitted();
    let started = daemon
        .start_agent_run_session(
            Arc::clone(&state),
            None,
            AgentKind::Claude,
            "claude-test".into(),
            AgentVmWorkspaceBootstrap {
                repo: "owner/repo".parse().unwrap(),
                destination: None,
                warm: WorkspaceWarmMode::Sources,
            },
            AgentPrompt::new("do it"),
            crate::agent_vm_daemon::AgentRunTags::default(),
        )
        .await
        .unwrap();
    let waiting = tokio::spawn(state.agent_run_slots.enqueue().unwrap().wait_for_slot());

    // Nothing can be deleted from a read-only directory.
    let material = state_store
        .dir()
        .join("broker-vm")
        .join(started.session_id.to_string());
    fs::create_dir_all(material.join("secret")).unwrap();
    fs::set_permissions(&material, fs::Permissions::from_mode(0o500)).unwrap();
    let error = daemon.stop_session(&state, started.session_id).await;
    fs::set_permissions(&material, fs::Permissions::from_mode(0o700)).unwrap();
    assert!(daemon.running.lock().await.is_empty(), "{error:?}");
    assert!(daemon.will_retry_stop(started.session_id), "{error:?}");
    for _ in 0..20 {
        tokio::task::yield_now().await;
    }
    assert!(!waiting.is_finished(), "the next run started too soon");

    retry_failed_stops_once(&daemon, &state).await;
    assert!(state_store.load_all().unwrap().is_empty());
    wait_for_start(waiting).await;
}

/// The same goes for a stop that fails while the daemon is running.
#[tokio::test]
async fn a_failed_stop_is_retried() {
    let dir = tempfile::tempdir().unwrap();
    let args_log = dir.path().join("args.log");
    let fake_tool = write_fake_pf_remove_failure_tool(dir.path(), &args_log);
    let (config, state_store) = daemon_config(dir.path(), &fake_tool);
    occupy_subnet(&state_store, 252);
    let session_id = state_store.load_all().unwrap().pop().unwrap().session_id();
    let daemon = AgentVmDaemon::new(config);
    let state = make_state();

    daemon.stop_session(&state, session_id).await.unwrap_err();
    assert!(daemon.will_retry_stop(session_id));

    // An unknown session has nothing to clean up, even if we weren't sure of that before.
    let unknown = SessionId::new();
    daemon.failed_stops.lock().unwrap().insert(unknown, None);
    daemon.stop_session(&state, unknown).await.unwrap_err();
    assert!(!daemon.will_retry_stop(unknown));
}

/// One VM that `container` can't remove must not keep the daemon from starting, or from
/// cleaning up the others.
#[tokio::test]
async fn a_vm_whose_removal_is_slow_does_not_delay_the_others() {
    let dir = tempfile::tempdir().unwrap();
    let args_log = dir.path().join("args.log");
    let present_file = dir.path().join("present-vms");
    let fake_tool = write_fake_vm_present_tool(dir.path(), &args_log, &present_file);
    let (config, state_store) = daemon_config(dir.path(), &fake_tool);
    occupy_subnet(&state_store, 252);
    occupy_subnet(&state_store, 253);
    let ids: Vec<SessionId> = state_store
        .load_all()
        .unwrap()
        .iter()
        .map(|state| state.session_id())
        .collect();
    let [stuck, other] = ids[..] else {
        panic!("expected two sessions");
    };
    fs::write(&present_file, format!("writ-agent-vm-{stuck}\n")).unwrap();
    // The first removal doesn't end until the other session's record has gone, and then it
    // fails. Cleaning up one session after another would start with this one, and wait until
    // it runs out of time.
    let overtaken = dir.path().join("overtaken");
    let script = fs::read_to_string(&fake_tool).unwrap();
    let hang = format!(
        "#!/bin/sh\nif [ \"$1\" = rm ]; then\nwhile [ -e {} ]; do sleep 0.1; done\n\
         : > {}\nexit 1\nfi\n",
        shell_quote_path(&state_store.path_for(other)),
        shell_quote_path(&overtaken),
    );
    fs::write(&fake_tool, script.replacen("#!/bin/sh\n", &hang, 1)).unwrap();
    let daemon = AgentVmDaemon::new(config);
    let audit = Arc::new(AuditLog::open_in_memory().unwrap());

    let report = daemon.reconcile_persisted_sessions(&audit).await.unwrap();

    assert!(overtaken.exists(), "the other cleanup waited");
    assert!(report.is_clean());
    assert_eq!(report.cleaned(), &[other]);
    assert_eq!(report.detached().len(), 1);
    assert_eq!(report.detached()[0].session_id(), stuck);
}

/// Trying again to stop one VM doesn't wait for another, and there is only ever one attempt
/// for each.
#[tokio::test]
async fn attempts_to_stop_vms_do_not_wait_for_each_other() {
    let dir = tempfile::tempdir().unwrap();
    let args_log = dir.path().join("args.log");
    let present_file = dir.path().join("present-vms");
    let fake_tool = write_fake_vm_present_tool(dir.path(), &args_log, &present_file);
    let (config, state_store) = daemon_config(dir.path(), &fake_tool);
    occupy_subnet(&state_store, 252);
    occupy_subnet(&state_store, 253);
    let ids: Vec<SessionId> = state_store
        .load_all()
        .unwrap()
        .iter()
        .map(|state| state.session_id())
        .collect();
    let daemon = Arc::new(AgentVmDaemon::new(config));
    for session_id in &ids {
        daemon
            .failed_stops
            .lock()
            .unwrap()
            .insert(*session_id, None);
    }
    let state = make_state();
    // Hold the first session's lock, so that an attempt to stop it can't get anywhere.
    let lock = daemon.session_lock_handle(ids[0]).await;
    let busy = lock.lock().await;

    let mut attempts = HashMap::new();
    daemon.start_stop_attempts(&state, &mut attempts);
    attempts.remove(&ids[1]).unwrap().await.unwrap();
    let remaining = state_store.load_all().unwrap();
    assert_eq!(remaining.len(), 1);
    assert_eq!(remaining[0].session_id(), ids[0]);

    let first_attempt = attempts[&ids[0]].id();
    daemon.start_stop_attempts(&state, &mut attempts);
    assert_eq!(attempts.len(), 1);
    assert_eq!(attempts[&ids[0]].id(), first_attempt);

    drop(busy);
    attempts.remove(&ids[0]).unwrap().await.unwrap();
    assert!(state_store.load_all().unwrap().is_empty());
}

/// However many old VMs are waiting to be cleaned up, an operator can stop any VM at once.
#[tokio::test]
async fn a_requested_stop_does_not_wait_for_the_retries() {
    let dir = tempfile::tempdir().unwrap();
    let args_log = dir.path().join("args.log");
    let present_file = dir.path().join("present-vms");
    let fake_tool = write_fake_vm_present_tool(dir.path(), &args_log, &present_file);
    let (config, state_store) = daemon_config(dir.path(), &fake_tool);
    occupy_subnet(&state_store, 252);
    occupy_subnet(&state_store, 253);
    let sessions = state_store.load_all().unwrap();
    let daemon = Arc::new(AgentVmDaemon::new(config));
    let state = make_state();
    let all = u32::try_from(MAX_CONCURRENT_CLEANUPS).unwrap();
    let busy = daemon.cleanup_permits.acquire_many(all).await.unwrap();

    let waiting = sessions[0].session_id();
    daemon.failed_stops.lock().unwrap().insert(waiting, None);
    let mut attempts = HashMap::new();
    daemon.start_stop_attempts(&state, &mut attempts);
    // Let the attempt get as far as it can.
    tokio::task::yield_now().await;

    // Stop the other VM first, then the one that is waiting.
    for session in sessions.iter().rev() {
        let stop = daemon.stop_session(&state, session.session_id());
        tokio::time::timeout(Duration::from_secs(30), stop)
            .await
            .expect("the stop should not have to wait")
            .unwrap();
    }
    assert!(!attempts[&waiting].is_finished());

    drop(busy);
    attempts.remove(&waiting).unwrap().await.unwrap();
    assert!(daemon.failed_stops.lock().unwrap().is_empty());
}

/// Once a VM has gone, its broker can take any length of time to finish its last requests.
/// Other retries must not have to wait for that.
#[tokio::test]
async fn a_retry_gives_up_its_place_once_the_vm_is_gone() {
    let dir = tempfile::tempdir().unwrap();
    let args_log = dir.path().join("args.log");
    let fake_tool = write_fake_vm_present_tool(dir.path(), &args_log, &dir.path().join("none"));
    let (started, go) = (dir.path().join("started"), dir.path().join("go"));
    let script = fs::read_to_string(&fake_tool).unwrap();
    let wait = format!(
        "#!/bin/sh\n: > {}\nwhile [ ! -e {} ]; do sleep 0.05; done\n",
        shell_quote_path(&started),
        shell_quote_path(&go),
    );
    fs::write(&fake_tool, script.replacen("#!/bin/sh\n", &wait, 1)).unwrap();
    let (config, state_store) = daemon_config(dir.path(), &fake_tool);
    occupy_subnet(&state_store, 252);
    let session_id = state_store.load_all().unwrap()[0].session_id();
    let daemon = Arc::new(AgentVmDaemon::new(config));
    let state = make_state();
    let until = async |done: &dyn Fn() -> bool| {
        let wait = async {
            while !done() {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        };
        tokio::time::timeout(Duration::from_secs(30), wait).await
    };

    daemon.failed_stops.lock().unwrap().insert(session_id, None);
    let mut attempts = HashMap::new();
    daemon.start_stop_attempts(&state, &mut attempts);
    until(&|| started.exists()).await.unwrap();
    assert_eq!(
        daemon.cleanup_permits.available_permits(),
        MAX_CONCURRENT_CLEANUPS - 1
    );

    // Hold up everything after the VM's removal.
    let running = daemon.running.lock().await;
    fs::write(&go, "").unwrap();
    until(&|| daemon.cleanup_permits.available_permits() == MAX_CONCURRENT_CLEANUPS)
        .await
        .expect("the attempt should have given up its place");
    assert!(!attempts[&session_id].is_finished());

    drop(running);
    attempts.remove(&session_id).unwrap().await.unwrap();
    assert!(state_store.load_all().unwrap().is_empty());
}

/// If the daemon can't take away a VM's access to the broker and can't stop it either, it
/// must not start.
#[tokio::test]
async fn a_vm_that_keeps_its_authority_stops_the_daemon_from_starting() {
    let dir = tempfile::tempdir().unwrap();
    let args_log = dir.path().join("args.log");
    let fake_tool = write_fake_pf_remove_failure_tool(dir.path(), &args_log);
    let (config, state_store) = daemon_config(dir.path(), &fake_tool);
    occupy_subnet(&state_store, 252);
    let audit_path = dir.path().join("audit.db");
    let audit = Arc::new(AuditLog::open(&audit_path).unwrap());
    rusqlite::Connection::open(&audit_path)
        .unwrap()
        .execute("DROP TABLE session", [])
        .unwrap();
    let daemon = AgentVmDaemon::new(config);

    let report = daemon.reconcile_persisted_sessions(&audit).await.unwrap();

    assert!(!report.is_clean());
    assert!(report.detached().is_empty());
    assert_eq!(
        report.failed()[0].stage(),
        AgentVmReconcileStage::AuditClose
    );
}

/// A session's firewall rules let it reach its port even when nothing listens there.
#[test]
fn a_saved_session_reserves_its_port() {
    let dir = tempfile::tempdir().unwrap();
    let store = AgentVmSessionStateStore::new(dir.path().join("state"));
    assert!(saved_broker_ports(&store).unwrap().is_empty());
    occupy_subnet(&store, 252);
    let reserved = saved_broker_ports(&store).unwrap();
    assert_eq!(reserved, BTreeSet::from([BrokerPort::new(51375).unwrap()]));
}

/// The stop path's managed-session classification: a present record is managed, a
/// genuinely absent one is not, and any *other* load failure (here a corrupt
/// record) is propagated rather than silently classified as "unmanaged" — which
/// could otherwise let a stop skip authority revocation yet report success.
#[tokio::test]
async fn agent_vm_session_is_managed_classifies_load_outcomes() {
    let Harness {
        dir: _dir,
        state_store,
        daemon,
        ..
    } = Harness::new();

    // Absent record → not a managed agent-VM session (an ordinary broker session).
    assert!(
        !daemon
            .agent_vm_session_is_managed(SessionId::new())
            .await
            .unwrap()
    );

    // Present record → managed.
    occupy_subnet(&state_store, 252);
    let session_id = state_store.load_all().unwrap().pop().unwrap().session_id();
    assert!(
        daemon
            .agent_vm_session_is_managed(session_id)
            .await
            .unwrap()
    );

    // Corrupt record → propagated as an error, NOT collapsed to "unmanaged".
    std::fs::write(state_store.path_for(session_id), b"{ not valid json").unwrap();
    let err = daemon
        .agent_vm_session_is_managed(session_id)
        .await
        .unwrap_err();
    assert!(
        matches!(
            err,
            AgentVmDaemonError::Manager(AgentVmSessionManagerError::State(_))
        ),
        "a corrupt state record must be propagated, got {err:?}"
    );
}

/// A boot reconcile whose audit-close itself fails (e.g. the audit DB is
/// unwritable) must STILL attempt infrastructure teardown — otherwise a surviving
/// broker VM is left both running and (once the audit DB is writable again)
/// authorised. Teardown and authority revocation are independent: neither is
/// skipped because the other failed.
#[tokio::test]
async fn daemon_reconcile_still_tears_down_when_audit_close_fails() {
    let dir = tempfile::tempdir().unwrap();
    let args_log = dir.path().join("args.log");
    let env_path_log = dir.path().join("env-path.log");
    let env_log = dir.path().join("env.log");
    // The agent VM and network probe absent, so teardown succeeds if it runs.
    let fake_tool = write_fake_tool(dir.path(), &args_log, &env_path_log, &env_log);
    let (config, state_store) = daemon_config(dir.path(), &fake_tool);
    occupy_subnet(&state_store, 252);
    let session_id = state_store.load_all().unwrap().pop().unwrap().session_id();
    let audit_path = dir.path().join("audit.db");
    let audit = Arc::new(AuditLog::open(&audit_path).unwrap());
    audit
        .open_session(&SessionRecord {
            session_id,
            label: None,
            agent_kind: Some(AgentKind::Claude),
            agent_model: None,
            opened_at: UnixMillis::from_millis(1_700_000_000),
            closed_at: None,
        })
        .unwrap();
    // Break `close_session` deterministically: drop the `session` table out from
    // under the audit log via a second connection, so its UPDATE errors.
    {
        let conn = rusqlite::Connection::open(&audit_path).unwrap();
        conn.execute("DROP TABLE session", []).unwrap();
    }
    let daemon = AgentVmDaemon::new(config);

    let report = daemon.reconcile_persisted_sessions(&audit).await.unwrap();

    // Teardown was attempted despite the audit-close failure: the VM presence
    // probe ran. (On the buggy close-first ordering, the early return on the close
    // failure would skip teardown entirely and this log would be empty.)
    let args = fs::read_to_string(&args_log).unwrap_or_default();
    assert!(
        args.contains("list --all"),
        "teardown must run even when audit close fails; args:\n{args}"
    );
    // A failure is still reported (so `writd` refuses to start) and the record is
    // kept for retry.
    assert_eq!(report.failed().len(), 1);
    assert_eq!(
        report.failed()[0].stage(),
        AgentVmReconcileStage::AuditClose
    );
    let remaining = state_store.load_all().unwrap();
    assert_eq!(remaining.len(), 1);
    assert_eq!(remaining[0].session_id(), session_id);
}

/// A stop whose infrastructure teardown fails (the `pf-helper remove` step exits
/// non-zero) must still revoke broker authority — the audit session is closed up
/// front, so a possibly-live guest is left de-authorised rather than authorised —
/// while keeping the state record for retry. The in-process broker is left
/// attached (its graceful drain is deferred until teardown disconnects the guest),
/// so the session stays observable and retryable.
#[tokio::test]
async fn daemon_stop_revokes_authority_when_teardown_fails() {
    let dir = tempfile::tempdir().unwrap();
    let args_log = dir.path().join("args.log");
    let env_path_log = dir.path().join("env-path.log");
    let env_log = dir.path().join("env.log");
    let fake_tool = write_fake_stop_firewall_remove_failure_tool(
        dir.path(),
        &args_log,
        &env_path_log,
        &env_log,
    );
    let (config, state_store) = daemon_config(dir.path(), &fake_tool);
    let daemon = AgentVmDaemon::new(config);
    let state = make_state();

    let started = daemon
        .start_session(
            Arc::clone(&state),
            None,
            None,
            None,
            None,
            vec!["sleep".into(), "600".into()],
        )
        .await
        .unwrap();
    let session_id = started.session_id();

    let err = daemon.stop_session(&state, session_id).await.unwrap_err();
    assert!(
        matches!(
            err,
            AgentVmDaemonError::Manager(AgentVmSessionManagerError::Stop(_))
        ),
        "a firewall-removal failure surfaces as a Stop cleanup error, got {err:?}"
    );

    // Authority is revoked even though teardown failed: the audit session is closed
    // up front, so the broker refuses to mint regardless of the still-running VM.
    assert!(
        state
            .audit
            .get_session(session_id)
            .unwrap()
            .unwrap()
            .closed_at
            .is_some()
    );
    // The in-process broker's graceful drain is deferred until teardown disconnects
    // the guest, so on a failed teardown it is left attached (de-authorised) and
    // retryable rather than blocking or being force-dropped mid-connection.
    assert!(
        daemon.list_sessions().await.unwrap()[0].runtime_attached,
        "a failed stop leaves the de-authorised broker attached for retry"
    );

    // The state record is kept so a later stop / boot reconcile retries teardown.
    let remaining = state_store.load_all().unwrap();
    assert_eq!(remaining.len(), 1);
    assert_eq!(remaining[0].session_id(), session_id);
}

#[tokio::test]
async fn daemon_reconcile_preserves_state_record_when_material_removal_fails() {
    let Harness {
        dir,
        state_store,
        daemon,
        ..
    } = Harness::new();
    occupy_subnet(&state_store, 252);
    let session_id = state_store.load_all().unwrap().pop().unwrap().session_id();
    let audit = Arc::new(AuditLog::open_in_memory().unwrap());
    audit
        .open_session(&SessionRecord {
            session_id,
            label: None,
            agent_kind: Some(AgentKind::Claude),
            agent_model: None,
            opened_at: UnixMillis::from_millis(1_700_000_000),
            closed_at: None,
        })
        .unwrap();

    // Wedge the material removal (see the stop-path test): a file where the
    // per-session material dir would be forces `remove_dir_all` to fail. Teardown
    // succeeds, so reconcile reaches — and fails at — the MaterialRemove stage.
    let broker_vm_root = dir.path().join("state").join("broker-vm");
    fs::create_dir_all(&broker_vm_root).unwrap();
    let material = broker_vm_root.join(session_id.to_string());
    fs::write(&material, b"copied-secret").unwrap();

    let report = daemon.reconcile_persisted_sessions(&audit).await.unwrap();

    assert!(report.cleaned().is_empty());
    assert_eq!(report.failed().len(), 1);
    let failure = &report.failed()[0];
    assert_eq!(failure.session_id(), session_id);
    assert_eq!(failure.stage(), AgentVmReconcileStage::MaterialRemove);
    // The state record is kept for the next boot's retry rather than being
    // dropped with the copied secrets stranded on disk. The audit row was closed
    // (MaterialRemove is ordered after AuditClose).
    let remaining = state_store.load_all().unwrap();
    assert_eq!(remaining.len(), 1);
    assert_eq!(remaining[0].session_id(), session_id);
    assert!(
        audit
            .get_session(session_id)
            .unwrap()
            .unwrap()
            .closed_at
            .is_some()
    );

    // Clear the obstruction; the retained obligation reconciles cleanly next time.
    fs::remove_file(&material).unwrap();
    let report = daemon.reconcile_persisted_sessions(&audit).await.unwrap();
    assert_eq!(report.cleaned(), &[session_id]);
    assert!(report.failed().is_empty());
    assert!(state_store.load_all().unwrap().is_empty());
}

#[test]
fn nix_cache_url_is_the_broker_url_under_the_cache_route() {
    assert_eq!(
        nix_cache_url_for_broker_url("http://192.168.252.1:51375/"),
        "http://192.168.252.1:51375/v1/nix/cache"
    );
    assert_eq!(
        nix_cache_url_for_broker_url("http://192.168.252.1:51375"),
        "http://192.168.252.1:51375/v1/nix/cache"
    );
}

#[test]
fn nix_prewarm_url_is_the_broker_url_under_the_prewarm_route() {
    assert_eq!(
        nix_prewarm_url_for_broker_url("http://192.168.252.1:51375/"),
        "http://192.168.252.1:51375/v1/nix/prewarm"
    );
    assert_eq!(
        nix_prewarm_url_for_broker_url("http://192.168.252.1:51375"),
        "http://192.168.252.1:51375/v1/nix/prewarm"
    );
}

fn nix_cache_entry(target: &str, route: NixCacheAuditRoute, status: u16) -> NixCacheAuditEntry {
    let session_id = SessionId::new();
    NixCacheAuditEntry {
        request_id: RequestId::new(),
        session_id,
        received_at: UnixMillis::from_millis(1),
        method: "GET".into(),
        target: target.into(),
        route,
        decision: NixCacheAuditDecision::Allow,
        completed_at: Some(UnixMillis::from_millis(2)),
        http_status: Some(status),
        upstream_url: None,
        upstream_status: None,
        response_bytes: Some(9),
        error: None,
    }
}

#[test]
fn workspace_bootstrap_prewarm_diagnostic_summarises_strict_misses() {
    let entries = vec![
        nix_cache_entry(
            "/v1/nix/prewarm/00000000000000000000000000000000.narinfo",
            NixCacheAuditRoute::NarInfo,
            404,
        ),
        nix_cache_entry(
            "/v1/nix/prewarm/11111111111111111111111111111111.narinfo",
            NixCacheAuditRoute::NarInfo,
            404,
        ),
        nix_cache_entry(
            "/v1/nix/prewarm/22222222222222222222222222222222.narinfo",
            NixCacheAuditRoute::NarInfo,
            200,
        ),
        nix_cache_entry(
            "/v1/nix/prewarm/nar/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.nar.xz",
            NixCacheAuditRoute::Nar,
            200,
        ),
        nix_cache_entry(
            "/v1/nix/prewarm/nar/bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb.nar.xz",
            NixCacheAuditRoute::Nar,
            404,
        ),
        nix_cache_entry(
            "/v1/nix/cache/33333333333333333333333333333333.narinfo",
            NixCacheAuditRoute::NarInfo,
            404,
        ),
    ];

    let diagnostic = workspace_bootstrap_prewarm_diagnostic(&entries).unwrap();

    assert!(diagnostic.contains("narinfo: 2 missing, 1 served"));
    assert!(diagnostic.contains("nar: 1 missing, 1 served"));
    assert!(diagnostic.contains(
        "first missing narinfo hashes: 00000000000000000000000000000000, \
         11111111111111111111111111111111"
    ));
    assert!(diagnostic.contains("--warm sources"));
    assert!(diagnostic.contains("--warm none"));
    assert!(!diagnostic.contains("33333333333333333333333333333333"));
}

#[test]
fn workspace_bootstrap_prewarm_diagnostic_is_absent_without_prewarm_misses() {
    let entries = vec![
        nix_cache_entry(
            "/v1/nix/prewarm/00000000000000000000000000000000.narinfo",
            NixCacheAuditRoute::NarInfo,
            200,
        ),
        nix_cache_entry(
            "/v1/nix/prewarmevil/11111111111111111111111111111111.narinfo",
            NixCacheAuditRoute::NarInfo,
            404,
        ),
        nix_cache_entry(
            "/v1/nix/cache/22222222222222222222222222222222.narinfo",
            NixCacheAuditRoute::NarInfo,
            404,
        ),
    ];

    assert_eq!(workspace_bootstrap_prewarm_diagnostic(&entries), None);
}

#[test]
fn workspace_bootstrap_poll_interval_backs_off_after_initial_polls() {
    assert_eq!(
        workspace_bootstrap_poll_interval(0),
        AGENT_VM_WORKSPACE_BOOTSTRAP_QUICK_POLL_INTERVAL
    );
    assert_eq!(
        workspace_bootstrap_poll_interval(AGENT_VM_WORKSPACE_BOOTSTRAP_QUICK_POLLS - 1),
        AGENT_VM_WORKSPACE_BOOTSTRAP_QUICK_POLL_INTERVAL
    );
    assert_eq!(
        workspace_bootstrap_poll_interval(AGENT_VM_WORKSPACE_BOOTSTRAP_QUICK_POLLS),
        AGENT_VM_WORKSPACE_BOOTSTRAP_SLOW_POLL_INTERVAL
    );
}

#[test]
fn workspace_bootstrap_failure_message_is_bounded_and_control_scrubbed() {
    let raw = format!(
        "\u{1b}[31m{}\u{7}",
        "x".repeat(AGENT_VM_WORKSPACE_BOOTSTRAP_FAILURE_MESSAGE_LIMIT + 32)
    );

    let message = normalise_workspace_bootstrap_failure_message(&raw);

    assert!(
        message.len()
            <= AGENT_VM_WORKSPACE_BOOTSTRAP_FAILURE_MESSAGE_LIMIT
                + AGENT_VM_WORKSPACE_BOOTSTRAP_FAILURE_TRUNCATION_MARKER.len()
    );
    // The trailing BEL falls inside the kept tail, so it must be scrubbed.
    assert!(!message.contains('\u{7}'));
    assert!(!message.contains('\u{1b}'));
    // The marker leads, because the meaningful Nix error lives at the tail.
    assert!(message.starts_with(AGENT_VM_WORKSPACE_BOOTSTRAP_FAILURE_TRUNCATION_MARKER));
}

#[test]
fn workspace_bootstrap_failure_message_keeps_tail_not_head() {
    // Nix emits hundreds of `copying path ...` progress lines before the line
    // that actually explains the failure. The head-noise alone overflows the
    // limit, so the meaningful tail must survive while the head is dropped.
    let head_marker = "HEAD_MARKER_SHOULD_BE_DROPPED\n";
    let noise = "copying path '/nix/store/deadbeefdeadbeefdeadbeefdeadbeef-source' from cache...\n"
        .repeat(AGENT_VM_WORKSPACE_BOOTSTRAP_FAILURE_MESSAGE_LIMIT / 16);
    let real_error = "error: cannot build '/nix/store/abcd.drv' since max-jobs is set to 0";
    let raw = format!("{head_marker}{noise}{real_error}");
    assert!(raw.len() > AGENT_VM_WORKSPACE_BOOTSTRAP_FAILURE_MESSAGE_LIMIT);

    let message = normalise_workspace_bootstrap_failure_message(&raw);

    assert!(message.starts_with(AGENT_VM_WORKSPACE_BOOTSTRAP_FAILURE_TRUNCATION_MARKER));
    assert!(message.ends_with(real_error));
    assert!(!message.contains(head_marker));
}

#[test]
fn workspace_bootstrap_failure_message_passes_short_input_through_with_scrubbing() {
    let raw = "error: oh no\u{1b}[0m\u{7}\twith tab\n";

    let message = normalise_workspace_bootstrap_failure_message(raw);

    // Short enough to keep verbatim: no marker, controls (ESC/BEL) scrubbed,
    // tab and newline preserved.
    assert_eq!(message, "error: oh no?[0m?\twith tab\n");
    assert!(!message.contains(AGENT_VM_WORKSPACE_BOOTSTRAP_FAILURE_TRUNCATION_MARKER));
}

fn failure_message_input() -> impl Strategy<Value = String> {
    // Repeat an arbitrary (possibly multi-byte, possibly control-laden) unit so
    // the generator straddles the truncation threshold instead of only ever
    // producing short strings.
    (
        prop::collection::vec(any::<char>(), 1..64),
        0usize..400usize,
    )
        .prop_map(|(chars, reps)| chars.into_iter().collect::<String>().repeat(reps))
}

proptest! {
    #[test]
    fn workspace_bootstrap_failure_message_is_bounded_scrubbed_and_tail_preserving(
        raw in failure_message_input(),
    ) {
        let scrubbed: String = raw
            .chars()
            .map(|ch| if ch.is_control() && ch != '\n' && ch != '\t' { '?' } else { ch })
            .collect();

        let message = normalise_workspace_bootstrap_failure_message(&raw);

        // No terminal-corrupting control characters survive.
        prop_assert!(
            !message.chars().any(|ch| ch.is_control() && ch != '\n' && ch != '\t')
        );
        // Always bounded by the limit plus the (prepended) marker.
        prop_assert!(
            message.len()
                <= AGENT_VM_WORKSPACE_BOOTSTRAP_FAILURE_MESSAGE_LIMIT
                    + AGENT_VM_WORKSPACE_BOOTSTRAP_FAILURE_TRUNCATION_MARKER.len()
        );

        if scrubbed.len() <= AGENT_VM_WORKSPACE_BOOTSTRAP_FAILURE_MESSAGE_LIMIT {
            // Fits: passed through verbatim with no marker.
            prop_assert_eq!(&message, &scrubbed);
        } else {
            // Overflows: marker leads, and the kept content is a genuine suffix
            // of the scrubbed input (the tail, not the head).
            let content = message
                .strip_prefix(AGENT_VM_WORKSPACE_BOOTSTRAP_FAILURE_TRUNCATION_MARKER)
                .expect("a truncated message must start with the marker");
            prop_assert!(scrubbed.ends_with(content));
            prop_assert!(content.len() <= AGENT_VM_WORKSPACE_BOOTSTRAP_FAILURE_MESSAGE_LIMIT);
        }
    }
}
#[tokio::test]
async fn workspace_bootstrap_wait_reports_timeout_at_supplied_bound() {
    let dir = tempfile::tempdir().unwrap();
    let args_log = dir.path().join("args.log");
    // A tool that never signals bootstrap-ok/failed, so the wait reaches its
    // timeout (the default tool now reports ok, since every start waits).
    let fake_tool = write_fake_pending_bootstrap_tool(dir.path(), &args_log);
    let (config, _) = daemon_config(dir.path(), &fake_tool);
    let daemon = AgentVmDaemon::new(config);

    let err = daemon
        .release_and_wait_for_workspace_bootstrap_with_timeout("writ-agent-vm-test", Duration::ZERO)
        .await
        .unwrap_err();

    assert!(matches!(
        err,
        AgentVmDaemonError::WorkspaceBootstrapTimedOut {
            timeout: Duration::ZERO
        }
    ));
}

#[tokio::test]
async fn workspace_bootstrap_wait_bounds_a_hung_inspect_exec() {
    let dir = tempfile::tempdir().unwrap();
    let args_log = dir.path().join("args.log");
    // The inspect exec sleeps far longer than the budget; the release exec
    // still returns fast. A correct wait bounds each exec under the remaining
    // deadline and returns promptly; the pre-fix code checks the deadline only
    // *after* an exec returns, so it would block on the wedged exec.
    let fake_tool = write_fake_hung_inspect_tool(dir.path(), &args_log);
    let (config, _) = daemon_config(dir.path(), &fake_tool);
    let daemon = AgentVmDaemon::new(config);

    // Outer cap well below the guest's 30s sleep: if the per-exec deadline is
    // not enforced, this fires and the `expect` fails loudly rather than
    // hanging the suite.
    let outcome = tokio::time::timeout(
        Duration::from_secs(5),
        daemon.release_and_wait_for_workspace_bootstrap_with_timeout(
            "writ-agent-vm-test",
            Duration::from_millis(200),
        ),
    )
    .await;

    let err = outcome
        .expect("wait must return within 5s: each guest exec must run under the remaining deadline")
        .unwrap_err();
    assert!(
        matches!(
            err,
            AgentVmDaemonError::WorkspaceBootstrapExecTimedOut { .. }
                | AgentVmDaemonError::WorkspaceBootstrapTimedOut { .. }
        ),
        "expected a timeout error, got {err:?}"
    );
}

/// The bootstrap budget for the two tests below, whose subject is what the wait
/// does with the guest's *output* — reject it as oversized, or preserve its
/// tail. Neither is about timing, and each guest exec is a shell script that
/// returns at once, so the budget only has to be out of the way. It was 20s,
/// which an oversubscribed harness reached (`WorkspaceBootstrapExecTimedOut` for
/// the trivial "release guest bootstrap" step) — see issue #355.
const UNHURRIED_BOOTSTRAP_BUDGET: Duration = Duration::from_secs(180);

/// Converts a hang into a failure, so it need only sit clear of the budget above.
const WORKSPACE_BOOTSTRAP_ANTI_HANG_GUARD: Duration = Duration::from_secs(240);

#[tokio::test]
async fn workspace_bootstrap_wait_rejects_oversized_inspect_output() {
    let dir = tempfile::tempdir().unwrap();
    let args_log = dir.path().join("args.log");
    // The inspect exec floods ~2 MiB of output, past the 1 MiB capture cap. A
    // correct wait caps the read and fails fast; the pre-fix code buffers the
    // whole guest-controlled payload and reports it as a bootstrap failure.
    let fake_tool = write_fake_oversized_inspect_tool(dir.path(), &args_log);
    let (config, _) = daemon_config(dir.path(), &fake_tool);
    let daemon = AgentVmDaemon::new(config);

    let outcome = tokio::time::timeout(
        WORKSPACE_BOOTSTRAP_ANTI_HANG_GUARD,
        daemon.release_and_wait_for_workspace_bootstrap_with_timeout(
            "writ-agent-vm-test",
            UNHURRIED_BOOTSTRAP_BUDGET,
        ),
    )
    .await;

    let err = outcome
        .expect("wait must return, not buffer the payload unboundedly")
        .unwrap_err();
    assert!(
        matches!(
            err,
            AgentVmDaemonError::WorkspaceBootstrapOutputTooLarge { .. }
        ),
        "expected oversized-output error, got {err:?}"
    );
}

#[tokio::test]
async fn workspace_bootstrap_wait_preserves_tail_of_large_failure() {
    let dir = tempfile::tempdir().unwrap();
    let args_log = dir.path().join("args.log");
    // The guest's failure file is large (the actionable error is its last
    // line). A plain `cat` would let the host head-truncate and drop that line
    // as oversized; a cooperative `tail -c` in the inspect script keeps it
    // under the capture cap, so the daemon surfaces it as a normal failure.
    let fake_tool = write_fake_large_failure_tool(dir.path(), &args_log);
    let (config, _) = daemon_config(dir.path(), &fake_tool);
    let daemon = AgentVmDaemon::new(config);

    let outcome = tokio::time::timeout(
        WORKSPACE_BOOTSTRAP_ANTI_HANG_GUARD,
        daemon.release_and_wait_for_workspace_bootstrap_with_timeout(
            "writ-agent-vm-test",
            UNHURRIED_BOOTSTRAP_BUDGET,
        ),
    )
    .await;

    let err = outcome
        .expect("wait must return")
        .expect_err("a large failure is still a bootstrap failure");
    let AgentVmDaemonError::WorkspaceBootstrapFailed { message } = err else {
        panic!("expected a preserved bootstrap failure, got {err:?}");
    };
    assert!(
        message.contains("NIX_ERROR_SENTINEL"),
        "the actionable tail of a large failure must survive, got: {message:?}"
    );
}

/// A state whose agent-run bound is exactly one, so a single session exhausts it
/// and the slot's whereabouts are unambiguous.
fn state_with_one_run_slot(audit: AuditLog) -> Arc<BrokerState<InMemorySecretStore>> {
    let mut state = make_state_with_audit(audit);
    let inner = Arc::get_mut(&mut state).expect("fresh state Arc is unshared");
    inner.agent_run_slots = crate::server::AgentRunSlots::new(
        std::num::NonZeroUsize::new(1).unwrap(),
        crate::server::DEFAULT_MAX_PENDING_AGENT_RUNS,
    )
    .unwrap();
    state
}

/// An agent-run start that fails *after taking a slot* gives it back.
///
/// A leak here is permanent and silent: nothing reclaims from the semaphore, so
/// every failed start would shrink the bound by one until the daemon could run
/// nothing at all, with no error to explain why.
///
/// The failure has to happen after acquisition to prove anything, which is a
/// sharper requirement than it looks: every *refusal* is checked ahead of the
/// acquire, so driving one would pass without a permit ever being taken and
/// assert nothing. This fails inside VM startup, which is downstream of the
/// slot.
#[tokio::test]
async fn a_failed_agent_run_start_returns_its_slot() {
    let dir = tempfile::tempdir().unwrap();
    let args_log = dir.path().join("args.log");
    let fake_tool = write_fake_network_create_failure_tool(dir.path(), &args_log);
    let (config, _state_store) = daemon_config(dir.path(), &fake_tool);
    let daemon = AgentVmDaemon::new(config);
    let state = state_with_one_run_slot(AuditLog::open(dir.path().join("audit.db")).unwrap());

    assert_eq!(state.agent_run_slots.available(), 1, "precondition");

    daemon
        .start_agent_run_session(
            Arc::clone(&state),
            Some("run".into()),
            AgentKind::Claude,
            "claude-test".into(),
            AgentVmWorkspaceBootstrap {
                repo: "owner/repo".parse().unwrap(),
                destination: None,
                warm: WorkspaceWarmMode::None,
            },
            crate::agent_run::AgentPrompt::new("do it"),
            crate::agent_vm_daemon::AgentRunTags::default(),
        )
        .await
        .expect_err("the fake tooling fails network creation during startup");

    assert!(
        args_log.exists(),
        "the failure must happen inside startup, i.e. after the slot was taken; \
         a failure before it would make the assertion below vacuous"
    );
    assert_eq!(
        state.agent_run_slots.available(),
        1,
        "a start that failed holds no run, so it must hold no slot either"
    );
}

/// A running agent-run session holds its slot for as long as it exists, and
/// gives it back when it is stopped.
///
/// This is the property the whole VM-side design rests on, and the one a source
/// scan cannot see. `StartAgentRun` answers as soon as the VM is up, so a slot
/// scoped to the request handler would be released while the VM was still
/// running — `acquire` would still be there to find, and the bound would count
/// requests in flight rather than agents. A mutation that dropped the slot at
/// start survived every other test in this suite.
#[tokio::test]
async fn a_running_agent_run_session_holds_its_slot_until_it_is_stopped() {
    let dir = tempfile::tempdir().unwrap();
    let args_log = dir.path().join("args.log");
    let env_path_log = dir.path().join("env-path.log");
    let env_log = dir.path().join("env.log");
    let fake_tool =
        write_fake_workspace_success_tool(dir.path(), &args_log, &env_path_log, &env_log);
    let (config, _state_store) = daemon_config(dir.path(), &fake_tool);
    let daemon = AgentVmDaemon::new(config);
    let state = state_with_one_run_slot(AuditLog::open(dir.path().join("audit.db")).unwrap());

    assert_eq!(state.agent_run_slots.available(), 1, "precondition");

    let started = daemon
        .start_agent_run_session(
            Arc::clone(&state),
            Some("held".into()),
            AgentKind::Claude,
            "claude-test".into(),
            AgentVmWorkspaceBootstrap {
                repo: "owner/repo".parse().unwrap(),
                destination: None,
                warm: WorkspaceWarmMode::Sources,
            },
            crate::agent_run::AgentPrompt::new("do it"),
            crate::agent_vm_daemon::AgentRunTags::default(),
        )
        .await
        .expect("the fake container tooling completes a session start");

    assert_eq!(
        state.agent_run_slots.available(),
        0,
        "the VM is up and the agent is running, so its slot must still be held; \
         a slot released here would bound requests rather than agents"
    );

    daemon
        .stop_session(&state, started.session_id())
        .await
        .expect("stopping a started session");

    assert_eq!(
        state.agent_run_slots.available(),
        1,
        "teardown must return the slot, or the bound shrinks permanently"
    );
}

/// A start that is refused registers no per-session lock.
///
/// Session ids are fresh UUIDs no later request reuses, so the lock map's own
/// eviction — which runs when a *started* session finishes — never sees an entry
/// left by a start that never happened. One per rejection, for the life of the
/// daemon. A caller repeatedly hitting a refusal (a misconfigured
/// `broker_placement`, say) would grow it without bound while every visible
/// symptom stayed normal.
///
/// The refusal used here is the cheapest to provoke; the fix is positional
/// rather than per-branch — every refusal now happens before the lock is
/// registered — so this covers the capacity and workspace refusals too.
#[tokio::test]
async fn a_refused_agent_run_start_registers_no_session_lock() {
    let dir = tempfile::tempdir().unwrap();
    let args_log = dir.path().join("args.log");
    let env_path_log = dir.path().join("env-path.log");
    let env_log = dir.path().join("env.log");
    let fake_tool = write_fake_tool(dir.path(), &args_log, &env_path_log, &env_log);
    let (config, _state_store) =
        daemon_config_with_broker_placement(dir.path(), &fake_tool, BrokerPlacement::Vm);
    let daemon = AgentVmDaemon::new(config);
    let state = make_state_with_audit(AuditLog::open(dir.path().join("audit.db")).unwrap());

    for _ in 0..5 {
        daemon
            .start_agent_run_session(
                Arc::clone(&state),
                Some("refused".into()),
                AgentKind::Claude,
                "claude-test".into(),
                AgentVmWorkspaceBootstrap {
                    repo: "owner/repo".parse().unwrap(),
                    destination: None,
                    warm: WorkspaceWarmMode::None,
                },
                crate::agent_run::AgentPrompt::new("do it"),
                crate::agent_vm_daemon::AgentRunTags::default(),
            )
            .await
            .expect_err("agent runs are unsupported under a VM broker");
    }

    assert!(
        daemon.session_lock_count().await == 0,
        "a refused start must leave no lock-map entry; after five refusals there \
         were {}",
        daemon.session_lock_count().await
    );
}

/// A state whose whole admission bound is two: one running, one waiting.
///
/// Small on purpose. Both counts are then unambiguous — a third `enqueue` is
/// refused — so a test can say "the cancelled run gave its admission back" and
/// mean it, rather than observing a number 64 away from anything that matters.
fn state_with_one_run_slot_and_one_queue_place(
    audit: AuditLog,
) -> Arc<BrokerState<InMemorySecretStore>> {
    let mut state = make_state_with_audit(audit);
    let inner = Arc::get_mut(&mut state).expect("fresh state Arc is unshared");
    inner.agent_run_slots = crate::server::AgentRunSlots::new(
        std::num::NonZeroUsize::new(1).unwrap(),
        std::num::NonZeroUsize::new(1).unwrap(),
    )
    .unwrap();
    state
}

/// The bootstrap every agent-run test in this section starts a run with.
fn a_workspace() -> AgentVmWorkspaceBootstrap {
    AgentVmWorkspaceBootstrap {
        repo: "owner/repo".parse().unwrap(),
        destination: None,
        warm: WorkspaceWarmMode::None,
    }
}

/// Accepting a run names it and does nothing else.
///
/// The whole contract `StartAgentRun` now offers, asserted as the conjunction it
/// is: the caller gets both ids, and at that moment writd has booted nothing,
/// recorded nothing, and taken no slot. Each half matters separately. If
/// accepting started something, the reply would be as slow as the thing it
/// started, which is the failure this replaced. If accepting recorded something,
/// the audit log would claim a session that has not begun — and, because boot
/// reconciliation reads the lifecycle state store rather than the audit log,
/// would go on claiming it after a crash with nothing to close it.
#[tokio::test]
async fn accepting_an_agent_run_names_it_without_starting_anything() {
    let Harness {
        dir,
        args_log,
        daemon,
        ..
    } = Harness::new();
    let state = state_with_one_run_slot(AuditLog::open(dir.path().join("audit.db")).unwrap());

    let accepted = daemon
        .accept_agent_run_session(
            &state,
            Some("named".into()),
            AgentKind::Claude,
            "claude-test".into(),
            a_workspace(),
            crate::agent_run::AgentPrompt::new("do it"),
            crate::agent_vm_daemon::AgentRunTags::default(),
        )
        .await
        .expect("a well-formed run under a free bound is accepted");

    assert!(
        !args_log.exists(),
        "accepting must run no container command: the caller is being answered \
         *before* the slow part, and a VM booted here would put it back"
    );
    assert_eq!(
        state.agent_run_slots.available(),
        1,
        "an accepted run holds a place in the queue, not a slot; counting it as \
         running would let the bound refuse work that is not being done"
    );
    assert_eq!(
        state
            .audit
            .agent_run_for_session(accepted.session_id())
            .expect("querying the audit log"),
        None,
        "nothing may be recorded under a run that has not started — an
         `agent_run` row is writd saying it began one"
    );
    assert_ne!(
        accepted.session_id().to_string(),
        accepted.run_id().to_string(),
        "the two ids the caller is given are distinct handles: one names the \
         audit session, the other the run inside it"
    );
}

/// A run stopped while it queues never starts, and says so promptly.
///
/// The hazard the early reply creates and must answer for. Before it, nobody
/// could stop a run that had not started, because nobody knew its name until it
/// had; now the name arrives first, so `stop_session` has to mean something the
/// whole time the run is queued. If it did not, an operator would be told the
/// run was stopped and then get a VM anyway — the orphan the early reply exists
/// to abolish, restored by the fix for it.
///
/// The slot stays held for the entire test. That is the sharp part: the stop
/// must reach a run that is *waiting*, and reach it without waiting for the
/// queue to move. A cancellation noticed only once a slot came free would pass a
/// weaker version of this test and hang this one.
#[tokio::test]
async fn stopping_an_accepted_run_before_it_starts_prevents_the_start() {
    let Harness {
        dir,
        args_log,
        daemon,
        ..
    } = Harness::new();
    let daemon = Arc::new(daemon);
    let state = state_with_one_run_slot_and_one_queue_place(
        AuditLog::open(dir.path().join("audit.db")).unwrap(),
    );

    // Occupy the only slot, so the accepted run below can do nothing but queue.
    let occupied = state
        .agent_run_slots
        .enqueue()
        .expect("the bound is free")
        .wait_for_slot()
        .await;
    assert_eq!(state.agent_run_slots.available(), 0, "precondition");

    let accepted = daemon
        .accept_agent_run_session(
            &state,
            Some("queued".into()),
            AgentKind::Claude,
            "claude-test".into(),
            a_workspace(),
            crate::agent_run::AgentPrompt::new("do it"),
            crate::agent_vm_daemon::AgentRunTags::default(),
        )
        .await
        .expect("the queue has room for one");
    let session_id = accepted.session_id();

    let starting = tokio::spawn({
        let daemon = Arc::clone(&daemon);
        let state = Arc::clone(&state);
        async move { daemon.complete_agent_run_session(state, accepted).await }
    });

    daemon.stop_session(&state, session_id).await.expect(
        "stopping a run that has not started is an ordinary stop: there \
                 is no VM to fail to tear down",
    );

    let outcome = tokio::time::timeout(std::time::Duration::from_secs(30), starting)
        .await
        .expect(
            "the stop must wake the queued start, not leave it waiting for a \
                 slot that is still held",
        )
        .expect("the start task must not panic");

    match outcome {
        Err(AgentVmDaemonError::AgentRunStoppedBeforeStart {
            session_id: reported,
        }) => {
            assert_eq!(
                reported, session_id,
                "the error must name the run it abandoned"
            );
        }
        other => panic!("expected AgentRunStoppedBeforeStart, got {other:?}"),
    }

    assert!(
        !args_log.exists(),
        "a stopped run must boot nothing; a container command here is the orphan \
         VM this whole contract exists to prevent"
    );
    assert_eq!(
        state
            .audit
            .agent_run_for_session(session_id)
            .expect("querying the audit log"),
        None,
        "an abandoned run records nothing: it never opened its audit session"
    );
    assert_eq!(
        daemon.accepted_agent_run_count(),
        0,
        "the registration must go with the run, or the daemon accumulates one \
         entry per stopped run for its lifetime"
    );

    drop(occupied);
    assert!(
        state.agent_run_slots.enqueue().is_ok(),
        "the cancelled run must have given its admission back, or the bound that \
         refuses new runs goes on counting one that will never run"
    );
}

/// A run that starts leaves no accepted-run registration behind.
///
/// The other end of the same bookkeeping. `complete_agent_run_session` claims
/// the registration to decide it may proceed; if it claimed without removing,
/// every started run would leave an entry, and a later stop would find a
/// registration for a session that had long since booted — reading "not started
/// yet" off a live VM.
#[tokio::test]
async fn a_started_agent_run_leaves_no_accepted_run_registration() {
    let dir = tempfile::tempdir().unwrap();
    let args_log = dir.path().join("args.log");
    let env_path_log = dir.path().join("env-path.log");
    let env_log = dir.path().join("env.log");
    let fake_tool =
        write_fake_workspace_success_tool(dir.path(), &args_log, &env_path_log, &env_log);
    let (config, _state_store) = daemon_config(dir.path(), &fake_tool);
    let daemon = AgentVmDaemon::new(config);
    let state = state_with_one_run_slot(AuditLog::open(dir.path().join("audit.db")).unwrap());

    let started = daemon
        .start_agent_run_session(
            Arc::clone(&state),
            Some("started".into()),
            AgentKind::Claude,
            "claude-test".into(),
            AgentVmWorkspaceBootstrap {
                repo: "owner/repo".parse().unwrap(),
                destination: None,
                warm: WorkspaceWarmMode::Sources,
            },
            crate::agent_run::AgentPrompt::new("do it"),
            crate::agent_vm_daemon::AgentRunTags::default(),
        )
        .await
        .expect("the fake container tooling completes a session start");

    assert_eq!(
        daemon.accepted_agent_run_count(),
        0,
        "a started run is no longer an accepted-but-unstarted one"
    );

    daemon
        .stop_session(&state, started.session_id())
        .await
        .expect("stopping a started session");
}

/// `StartAgentRun` answers while the run is still queued.
///
/// The end-to-end statement of what this contract is for, and the one test that
/// fails if the dispatch arm goes back to awaiting the start. The slot is held
/// throughout, so the run cannot possibly have begun when the reply arrives; a
/// handler that waited for the start would still be waiting when the timeout
/// below fires.
///
/// Why it matters that the reply is early rather than merely fast: writd is
/// inside `dispatch` for the whole handler and never observes the client's EOF.
/// A CLI with a 30-minute deadline can therefore be gone by the time a slow
/// start finishes, leaving a live VM whose session id reached nobody —
/// findable only by listing, stoppable only by an operator who thinks to look.
#[tokio::test]
async fn start_agent_run_answers_while_the_run_is_still_queued() {
    let Harness {
        dir,
        args_log,
        daemon,
        ..
    } = Harness::new();
    let daemon = Arc::new(daemon);
    let state = state_with_one_run_slot(AuditLog::open(dir.path().join("audit.db")).unwrap());

    let occupied = state
        .agent_run_slots
        .enqueue()
        .expect("the bound is free")
        .wait_for_slot()
        .await;
    assert_eq!(state.agent_run_slots.available(), 0, "precondition");

    let dispatched = tokio::time::timeout(
        std::time::Duration::from_secs(30),
        crate::server::dispatch_message_with_agent_vm(
            crate::protocol::ClientMessage::StartAgentRun {
                label: Some("queued".into()),
                agent_kind: AgentKind::Claude,
                agent_model: "claude-test".into(),
                workspace: a_workspace(),
                prompt: crate::agent_run::AgentPrompt::new("do it"),
                correlation_id: None,
            },
            &state,
            Some(&daemon),
        ),
    )
    .await
    .expect(
        "the reply must not wait for a slot: with the only one held, a handler \
         that awaited the start would hang here for as long as the run lasted",
    );

    let crate::protocol::ServerMessage::AgentRunAccepted {
        session_id,
        run_id: _,
    } = *dispatched.reply()
    else {
        panic!("expected AgentRunAccepted, got {:?}", dispatched.reply());
    };
    assert!(
        dispatched.owes_deferred_work(),
        "the reply must arrive owing the start, not having done it — that owed \
         work is what the socket loop begins once the reply is out"
    );

    // What the socket loop does once the reply has been written.
    dispatched.begin_deferred_work();

    assert!(
        !args_log.exists(),
        "the caller has been answered and the run has not started — that is the \
         whole point; a booted VM here would mean the reply waited for it"
    );
    assert_eq!(
        state
            .audit
            .agent_run_for_session(session_id)
            .expect("querying the audit log"),
        None,
        "a queued run has recorded nothing yet; the ids the caller holds name \
         what writd will start, not what it has"
    );

    // And the caller can act on what it was given, immediately: stopping by the
    // id it just received must reach the run before the run reaches a slot.
    daemon
        .stop_session(&state, session_id)
        .await
        .expect("the session id from an accept is a name `stop` already answers to");
    drop(occupied);
}

/// What a guest reports when its agent exits successfully.
fn a_successful_outcome(run_id: AgentRunId) -> crate::audit::AgentRunOutcomeAuditRecord {
    use crate::agent_run::{AgentRunOutcome, AgentRunStreamSummary, AgentRunTerminalStatus};
    let stream = |label: &str| AgentRunStreamSummary {
        path: format!("/tmp/agent-runs/{run_id}/{label}.log").into(),
        byte_len: 0,
        sha256_hex: crate::agent_run::sha256_hex(b""),
        truncated: false,
        stopped_at_deadline: false,
    };
    crate::audit::AgentRunOutcomeAuditRecord {
        completed_at: UnixMillis::now(),
        outcome: AgentRunOutcome {
            run_id,
            status: AgentRunTerminalStatus::Succeeded,
            exit_code: 0,
            stdout: stream("stdout"),
            stderr: stream("stderr"),
        },
    }
}

/// writd stops the VM that `writ agent run` started when the agent finishes, or
/// when somebody closes its audit session. This revokes the VM's token and lets
/// the next run start. Stopping it again by hand isn't an error.
async fn a_run_stops_its_own_vm(end_run: impl FnOnce(&AuditLog, SessionId, AgentRunId)) {
    let dir = tempfile::tempdir().unwrap();
    let args_log = dir.path().join("args.log");
    let env_path_log = dir.path().join("env-path.log");
    let env_log = dir.path().join("env.log");
    let fake_tool =
        write_fake_workspace_success_tool(dir.path(), &args_log, &env_path_log, &env_log);
    let (config, state_store) = daemon_config(dir.path(), &fake_tool);
    let daemon = Arc::new(AgentVmDaemon::new(config));
    let state = state_with_one_run_slot(AuditLog::open(dir.path().join("audit.db")).unwrap());

    let dispatched = crate::server::dispatch_message_with_agent_vm(
        crate::protocol::ClientMessage::StartAgentRun {
            label: None,
            agent_kind: AgentKind::Claude,
            agent_model: "claude-test".into(),
            workspace: AgentVmWorkspaceBootstrap {
                repo: "owner/repo".parse().unwrap(),
                destination: None,
                warm: WorkspaceWarmMode::Sources,
            },
            prompt: crate::agent_run::AgentPrompt::new("do it"),
            correlation_id: None,
        },
        &state,
        Some(&daemon),
    )
    .await;
    let crate::protocol::ServerMessage::AgentRunAccepted { session_id, run_id } =
        *dispatched.reply()
    else {
        panic!("expected AgentRunAccepted, got {:?}", dispatched.reply());
    };
    dispatched.begin_deferred_work();

    // Only here so that a broken test doesn't hang forever.
    let eventually = async |what: &str, done: &dyn Fn() -> bool| {
        tokio::time::timeout(std::time::Duration::from_secs(120), async {
            while !done() {
                tokio::time::sleep(std::time::Duration::from_millis(20)).await;
            }
        })
        .await
        .unwrap_or_else(|_| panic!("timed out waiting for {what}"));
    };
    let is_open = || {
        let session = state.audit.get_session(session_id).unwrap();
        session.is_some_and(|s| s.closed_at.is_none())
    };
    let is_running = || {
        let record = state_store.load(session_id);
        is_open()
            && state.agent_run_slots.available() == 0
            && record.is_ok_and(|record| record.status() == AgentVmSessionStateStatus::Running)
    };
    eventually("the run to start", &is_running).await;
    // Wait for several checks. The VM must keep running until the agent
    // finishes.
    tokio::time::sleep(std::time::Duration::from_millis(1200)).await;
    assert!(is_running(), "the VM must run until its agent finishes");

    end_run(&state.audit, session_id, run_id);
    eventually("the VM to be stopped", &|| {
        let is_slot_free = state.agent_run_slots.available() == 1;
        let is_subnet_free = matches!(
            state_store.load(session_id),
            Err(AgentVmSessionStateError::NotFound { .. })
        );
        // The next run starts when it gets the slot, and then needs a subnet.
        assert!(is_subnet_free || !is_slot_free);
        is_slot_free
    })
    .await;
    assert!(!is_open());

    daemon.stop_session(&state, session_id).await.unwrap();
}

#[tokio::test]
async fn a_finished_agent_run_stops_its_own_vm() {
    a_run_stops_its_own_vm(|audit, _, run_id| {
        audit
            .record_agent_run_outcome(&a_successful_outcome(run_id))
            .unwrap();
    })
    .await;
}

#[tokio::test]
async fn closing_the_session_of_an_agent_run_stops_its_vm() {
    a_run_stops_its_own_vm(|audit, session_id, _| {
        audit.close_session(session_id, UnixMillis::now()).unwrap();
    })
    .await;
}

/// An accepted run that is simply dropped leaves nothing behind.
///
/// Accepting hands out a value that owns a queue place and a registry entry, so
/// the obvious hazard is an obligation: call `complete_agent_run_session` or
/// leak. There is no such obligation, and this is what says so. The leak it
/// forecloses is quiet and permanent — a registry entry is a run writd still
/// believes it might start, and an unreturned place counts against the bound
/// that refuses new runs.
///
/// Unreachable from the dispatcher today, which never drops an accepted run.
/// That is exactly why it is worth making structural rather than remembering:
/// the natural next change here — noticing a client's EOF and abandoning its
/// request — would otherwise start leaking silently.
#[tokio::test]
async fn dropping_an_accepted_run_gives_back_everything_it_took() {
    let Harness { dir, daemon, .. } = Harness::new();
    let state = state_with_one_run_slot_and_one_queue_place(
        AuditLog::open(dir.path().join("audit.db")).unwrap(),
    );

    let occupied = state
        .agent_run_slots
        .enqueue()
        .expect("the bound is free")
        .wait_for_slot()
        .await;

    let accepted = daemon
        .accept_agent_run_session(
            &state,
            Some("abandoned".into()),
            AgentKind::Claude,
            "claude-test".into(),
            a_workspace(),
            crate::agent_run::AgentPrompt::new("do it"),
            crate::agent_vm_daemon::AgentRunTags::default(),
        )
        .await
        .expect("the queue has room for one");
    assert_eq!(
        daemon.accepted_agent_run_count(),
        1,
        "precondition: the accept registered this run"
    );
    assert!(
        state.agent_run_slots.enqueue().is_err(),
        "precondition: one running plus this one is the whole admission bound"
    );

    drop(accepted);

    assert_eq!(
        daemon.accepted_agent_run_count(),
        0,
        "a dropped accept must take its registration with it, or the daemon goes \
         on believing it might start a run nobody is holding"
    );
    assert!(
        state.agent_run_slots.enqueue().is_ok(),
        "a dropped accept must give its admission back"
    );
    drop(occupied);
}

/// A reply that never reaches the client starts nothing.
///
/// The ordering the whole accept/start split rests on, and the one a reader
/// cannot see by looking at either half alone. Dispatch *describes* the start;
/// the socket loop performs it, and only after `write_all` has succeeded. So a
/// write that fails drops the description instead of running it, and a client
/// that has already gone gets no VM booted in its name — the very orphan the
/// early reply exists to abolish, which would otherwise be recreated in the
/// microseconds between accepting and answering.
///
/// Both halves are here on purpose. The negative one alone would pass just as
/// well if `begin_deferred_work` had stopped starting anything at all.
#[tokio::test]
async fn a_dispatched_start_boots_a_vm_only_once_its_reply_is_begun() {
    async fn dispatch_a_start(
        daemon: &Arc<AgentVmDaemon>,
        state: &Arc<BrokerState<InMemorySecretStore>>,
    ) -> crate::server::Dispatched<InMemorySecretStore> {
        crate::server::dispatch_message_with_agent_vm(
            crate::protocol::ClientMessage::StartAgentRun {
                label: Some("deferred".into()),
                agent_kind: AgentKind::Claude,
                agent_model: "claude-test".into(),
                workspace: AgentVmWorkspaceBootstrap {
                    repo: "owner/repo".parse().unwrap(),
                    destination: None,
                    warm: WorkspaceWarmMode::Sources,
                },
                prompt: crate::agent_run::AgentPrompt::new("do it"),
                correlation_id: None,
            },
            state,
            Some(daemon),
        )
        .await
    }

    let dir = tempfile::tempdir().unwrap();
    let args_log = dir.path().join("args.log");
    let env_path_log = dir.path().join("env-path.log");
    let env_log = dir.path().join("env.log");
    let fake_tool =
        write_fake_workspace_success_tool(dir.path(), &args_log, &env_path_log, &env_log);
    let (config, _state_store) = daemon_config(dir.path(), &fake_tool);
    let daemon = Arc::new(AgentVmDaemon::new(config));
    let state = state_with_one_run_slot(AuditLog::open(dir.path().join("audit.db")).unwrap());

    // Undelivered: the reply is dropped rather than begun, exactly as a failed
    // `write_all` drops it.
    let undelivered = dispatch_a_start(&daemon, &state).await;
    assert!(
        undelivered.owes_deferred_work(),
        "precondition: this reply is one writd owes a start on"
    );
    drop(undelivered);

    for _ in 0..20 {
        tokio::task::yield_now().await;
    }
    assert!(
        !args_log.exists(),
        "a reply that was never delivered must start nothing: writd would be \
         booting a VM under a name it failed to hand out"
    );
    assert_eq!(
        state.agent_run_slots.available(),
        1,
        "and it must give back what accepting took"
    );
    assert_eq!(
        daemon.accepted_agent_run_count(),
        0,
        "and leave no registration for a run nobody asked for any more"
    );

    // Delivered: the same dispatch, begun the way the socket loop begins it.
    let delivered = dispatch_a_start(&daemon, &state).await;
    let crate::protocol::ServerMessage::AgentRunAccepted { session_id, .. } = *delivered.reply()
    else {
        panic!("expected AgentRunAccepted, got {:?}", delivered.reply());
    };
    delivered.begin_deferred_work();

    let booted = tokio::time::timeout(std::time::Duration::from_secs(60), async {
        while !args_log.exists() {
            tokio::time::sleep(std::time::Duration::from_millis(25)).await;
        }
    })
    .await;
    assert!(
        booted.is_ok(),
        "begun work must actually start the run — otherwise the negative half \
         above proves nothing"
    );

    daemon
        .stop_session(&state, session_id)
        .await
        .expect("stopping the run this test started");
}

// --- locked-session reconciliation ------------------------------------------
//
// Stage E1 of docs/plans/2026-09-01-ipv4-only-locked-v1.md. No production path
// can create one of these records yet (Stage E2 opens the profile), so they
// are written directly; what is being pinned is that reconciliation, which
// already treats every persisted session as a teardown obligation, keeps doing
// so for a locked record at *any* phase — and in particular never re-sends the
// release signal, which would be the one way boot could hand a guest its
// authority back.

/// Every phase, with its facts, as a persisted lifecycle.
fn locked_lifecycle_at(phase: LockedPhase) -> LockedLifecycle {
    use crate::agent_vm_locked_lifecycle::{Claimed, FirewallFacts, GuestFacts};
    let firewall = FirewallFacts::new(
        vec![
            crate::core::PfInterface::new("bridge100").unwrap(),
            crate::core::PfInterface::new("vmenet0").unwrap(),
        ],
        crate::agent_vm_firewall::PfInstallPhase::Reresolve,
    )
    .expect("a final firewall names at least one interface");
    let guest = GuestFacts::new(1);
    let started = Claimed::new().network_validated().agent_vm_started();
    match phase {
        LockedPhase::Claimed => Claimed::new().lifecycle(),
        LockedPhase::NetworkValidated => Claimed::new().network_validated().lifecycle(),
        LockedPhase::AgentVmStarted => started.lifecycle(),
        LockedPhase::FinalFirewallInstalled => {
            started.final_firewall_installed(firewall).lifecycle()
        }
        LockedPhase::GuestSecurityLocked => started
            .final_firewall_installed(firewall)
            .guest_security_locked(guest)
            .lifecycle(),
        LockedPhase::ReleaseAttempted => started
            .final_firewall_installed(firewall)
            .guest_security_locked(guest)
            .release_attempted()
            .lifecycle(),
        LockedPhase::WorkloadReleased => started
            .final_firewall_installed(firewall)
            .guest_security_locked(guest)
            .release_attempted()
            .workload_released()
            .lifecycle(),
    }
}

/// A boot that finds a locked session cleans it up, whatever phase its start
/// reached — and never sends the release signal, at any phase.
///
/// The second half is the one with teeth. `ReleaseAttempted` says "the signal
/// may or may not have been delivered"; a reconciler that resolved that
/// ambiguity by sending it again would be handing a workload its authority
/// during boot, after the daemon has decided to tear the session down.
#[tokio::test]
async fn daemon_reconcile_cleans_a_locked_session_at_every_phase_and_never_releases_it() {
    for phase in LockedPhase::ALL {
        let Harness {
            dir: _dir,
            args_log,
            state_store,
            daemon,
            ..
        } = Harness::new();
        occupy_subnet(&state_store, 252);
        let legacy = state_store.load_all().unwrap().pop().unwrap();
        let session_id = legacy.session_id();
        let locked = legacy.with_locked_lifecycle_for_test(locked_lifecycle_at(phase));
        state_store.overwrite_for_test(&locked).unwrap();
        assert_eq!(
            state_store.load(session_id).unwrap().locked_phase(),
            Some(phase)
        );

        let audit = Arc::new(AuditLog::open_in_memory().unwrap());
        audit
            .open_session(&SessionRecord {
                session_id,
                label: None,
                agent_kind: Some(AgentKind::Claude),
                agent_model: None,
                opened_at: UnixMillis::from_millis(1_700_000_000),
                closed_at: None,
            })
            .unwrap();

        let report = daemon.reconcile_persisted_sessions(&audit).await.unwrap();

        assert_eq!(report.cleaned(), &[session_id], "{phase}");
        assert!(report.failed().is_empty(), "{phase}: {:?}", report.failed());
        assert!(
            state_store.load_all().unwrap().is_empty(),
            "{phase}: the teardown obligation is discharged"
        );
        assert!(
            audit
                .get_session(session_id)
                .unwrap()
                .unwrap()
                .closed_at
                .is_some(),
            "{phase}: authority is revoked"
        );

        let log = fs::read_to_string(&args_log).unwrap_or_default();
        assert!(
            !log.contains("--signal"),
            "{phase}: reconcile must never send the release signal: {log}"
        );
        // And it tears down in the order the design requires: the VM's absence
        // is proved before PF is removed, so a session whose VM survived keeps
        // its confinement rather than losing it to a cleanup that ran anyway.
        let lines: Vec<&str> = log.lines().collect();
        let vm_absence = lines
            .iter()
            .position(|line| line.trim() == "list --all --quiet")
            .unwrap_or_else(|| panic!("{phase}: no VM-absence probe in {log}"));
        let pf_removed = lines
            .iter()
            .position(|line| line.contains("remove --session-id"))
            .unwrap_or_else(|| panic!("{phase}: PF was not removed in {log}"));
        assert!(
            vm_absence < pf_removed,
            "{phase}: PF must be removed only after the VM is proved absent: {log}"
        );
    }
}

/// The two phases either side of the unknowable `kill` reconcile identically,
/// because the daemon cannot tell them apart and must not pretend it can.
#[tokio::test]
async fn reconcile_treats_release_attempted_exactly_as_workload_released() {
    /// The invocation log with the harness's temporary directory replaced, so
    /// two runs are comparable.
    async fn invocations_for(phase: LockedPhase) -> Vec<String> {
        let Harness {
            dir,
            args_log,
            state_store,
            daemon,
            ..
        } = Harness::new();
        occupy_subnet(&state_store, 252);
        let legacy = state_store.load_all().unwrap().pop().unwrap();
        let locked = legacy.with_locked_lifecycle_for_test(locked_lifecycle_at(phase));
        state_store.overwrite_for_test(&locked).unwrap();
        let audit = Arc::new(AuditLog::open_in_memory().unwrap());
        daemon.reconcile_persisted_sessions(&audit).await.unwrap();
        let root = dir.path().display().to_string();
        fs::read_to_string(&args_log)
            .unwrap_or_default()
            .lines()
            .map(|line| line.replace(&root, "<harness>"))
            .collect()
    }

    assert_eq!(
        invocations_for(LockedPhase::ReleaseAttempted).await,
        invocations_for(LockedPhase::WorkloadReleased).await,
        "a session found at the gate is torn down exactly as one found past it"
    );
}

// --- the locked profile -----------------------------------------------------

/// A locked daemon whose fake tools answer a whole locked session.
struct LockedHarness {
    dir: tempfile::TempDir,
    args_log: PathBuf,
    env_log: PathBuf,
    session_id: SessionId,
    state_store: AgentVmSessionStateStore,
    daemon: AgentVmDaemon,
}

impl LockedHarness {
    fn new(guest: LockedGuest) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let args_log = dir.path().join("args.log");
        let env_log = dir.path().join("env.log");
        // The fixture's `pf-helper install` report names the session, so the
        // session id has to exist before the tool is written.
        let session_id = SessionId::new();
        let fake_tool = write_fake_locked_tool(dir.path(), &args_log, &env_log, session_id, guest);
        let (config, state_store) = daemon_config_with_ipv6_profile(
            dir.path(),
            &fake_tool,
            ConfiguredIpv6Profile::Ipv4OnlyLockedV1,
        );
        Self {
            dir,
            args_log,
            env_log,
            session_id,
            state_store,
            daemon: AgentVmDaemon::new(config),
        }
    }

    /// Run a start under this harness's own session id, which is the one the
    /// fixture's `pf-helper install` report names.
    ///
    /// `ConfiguredIpv6Profile::admit` still refuses the locked profile —
    /// Stage E2c-3c is what opens it — so the public entry point cannot reach
    /// the arm these tests are about. They supply the decision the gate would
    /// have made and cover what a locked session *does*, not whether one may
    /// start.
    async fn start_admitting<S>(
        &self,
        state: &Arc<BrokerState<S>>,
        admitted: AdmittedProfile,
    ) -> Result<AgentVmStarted, AgentVmDaemonError>
    where
        S: crate::secret::SecretStore + Send + Sync + 'static,
    {
        state
            .audit
            .open_session(&crate::core::SessionRecord {
                session_id: self.session_id,
                label: Some("locked".to_string()),
                agent_kind: None,
                agent_model: None,
                opened_at: UnixMillis::now(),
                closed_at: None,
            })
            .unwrap();
        self.daemon
            .start_session_after_audit_opened(
                Arc::clone(state),
                self.session_id,
                admitted,
                None,
                None,
                vec!["sleep".into(), "600".into()],
                None,
                None,
            )
            .await
    }

    /// The common case: start under an admission for the image the fixture
    /// serves.
    async fn start<S>(
        &self,
        state: &Arc<BrokerState<S>>,
    ) -> Result<AgentVmStarted, AgentVmDaemonError>
    where
        S: crate::secret::SecretStore + Send + Sync + 'static,
    {
        self.start_admitting(state, locked_admission(LOCKED_IMAGE_DIGEST))
            .await
    }

    /// The first word of every invocation the tools were given, in order.
    fn steps(&self) -> Vec<String> {
        fs::read_to_string(&self.args_log)
            .unwrap_or_default()
            .lines()
            .map(|line| line.split_whitespace().next().unwrap_or("").to_string())
            .collect()
    }

    fn argv(&self) -> String {
        fs::read_to_string(&self.args_log).unwrap_or_default()
    }
}

/// The oracle Stage E2c-3b exists for: a locked session runs end to end and
/// the host never creates a process inside the guest.
///
/// `exec` is asserted absent from the *whole* tool log, not merely from the
/// part after the release. The release is where an exec would be most
/// obviously wrong, but layer 2's promise is about the container's whole life.
#[tokio::test]
async fn a_locked_session_starts_without_ever_execing_into_the_guest() {
    let harness = LockedHarness::new(LockedGuest::BootstrapsCleanly);
    let state = make_state();
    let started = harness.start(&state).await.expect("the locked start runs");

    assert_eq!(started.session_id(), harness.session_id);
    let steps = harness.steps();
    assert!(
        !steps.iter().any(|step| step == "exec"),
        "a locked session must run no container exec: {steps:?}"
    );
    // The locked sequence, in order. The trailing `logs` is the whole point
    // of this stage: the post-release wait is another read of the same
    // channel, where every other profile would exec into the guest to poll a
    // sentinel file.
    let locked: Vec<&str> = steps
        .iter()
        .map(String::as_str)
        .filter(|step| matches!(*step, "create" | "inspect" | "start" | "logs" | "kill"))
        .collect();
    assert_eq!(
        locked,
        ["create", "inspect", "start", "logs", "kill", "logs"]
    );
    assert_eq!(
        harness
            .state_store
            .load(harness.session_id)
            .unwrap()
            .locked_phase(),
        Some(LockedPhase::WorkloadReleased)
    );
}

/// The guest's environment reaches a locked session the same way it reaches
/// any other: an `--env-file` the create reads and nothing persists.
#[tokio::test]
async fn a_locked_session_is_handed_its_broker_environment() {
    let harness = LockedHarness::new(LockedGuest::BootstrapsCleanly);
    let state = make_state();
    let started = harness.start(&state).await.unwrap();

    let env = fs::read_to_string(&harness.env_log).unwrap();
    assert!(
        env.contains(&format!(
            "{AGENT_VM_BROKER_URL_ENV}={}",
            started.broker_url()
        )),
        "{env}"
    );
    assert!(
        env.contains(&format!("{AGENT_VM_BROKER_TOKEN_ENV}=writ-vm-")),
        "{env}"
    );
    let state_json = fs::read_to_string(
        harness
            .dir
            .path()
            .join("state")
            .join(format!("{}.json", harness.session_id)),
    )
    .unwrap();
    assert!(!state_json.contains("writ-vm-"), "{state_json}");
}

/// A locked guest reports its bootstrap on the log channel, and a failure
/// there fails the start with the guest's own bounded reason.
#[tokio::test]
async fn a_locked_bootstrap_failure_is_surfaced_and_the_session_is_torn_down() {
    let harness = LockedHarness::new(LockedGuest::ReportsBootstrapFailure);
    let state = make_state();
    let error = harness
        .start(&state)
        .await
        .expect_err("the guest reported a failed bootstrap");

    match &error {
        AgentVmDaemonError::WorkspaceBootstrapFailed { message } => assert!(
            message.contains("writ-vm workspace init failed with exit 1"),
            "{message}"
        ),
        other => panic!("expected a reported bootstrap failure, got {other}"),
    }
    assert!(
        harness.state_store.load(harness.session_id).is_err(),
        "a failed bootstrap tears the session down"
    );
    assert!(
        !harness.steps().iter().any(|step| step == "exec"),
        "not even the failure path execs: {:?}",
        harness.steps()
    );
}

/// The readback is the guarantee, so an image the evidence did not admit
/// stops the start before the guest is released.
#[tokio::test]
async fn a_locked_start_against_an_unadmitted_image_never_releases_the_guest() {
    let harness = LockedHarness::new(LockedGuest::BootstrapsCleanly);
    let state = make_state();
    let error = harness
        .start_admitting(
            &state,
            locked_admission(
                "sha256:0000000000000000000000000000000000000000000000000000000000000000",
            ),
        )
        .await
        .expect_err("the readback refuses an image nothing admitted");

    assert!(
        matches!(error, AgentVmDaemonError::LockedStartFailed { .. }),
        "{error}"
    );
    let argv = harness.argv();
    assert!(
        !argv.contains("kill --signal"),
        "the workload must not be released: {argv}"
    );
}

/// A locked guest's setup script runs under `set -eu` as the fixed
/// unprivileged identity, so the first directory it cannot write to kills it
/// before it has reported anything — and the host then waits out the whole
/// bootstrap budget on a container that is already gone.
///
/// Every directory the script writes to before its first outcome must
/// therefore be one the initializer chowned to that identity. `HOME` is the
/// one the image gets wrong for this profile: the image's own is root's, mode
/// 0700, which the locked workload cannot write to at all.
#[tokio::test]
async fn every_directory_a_locked_guest_writes_to_is_one_the_handoff_owns() {
    let harness = LockedHarness::new(LockedGuest::BootstrapsCleanly);
    let state = make_state();
    harness.start(&state).await.unwrap();

    let raw = fs::read_to_string(&harness.env_log).unwrap();
    let env: std::collections::HashMap<&str, &str> = raw
        .lines()
        .filter_map(|line| line.split_once('='))
        .collect();
    let owned: Vec<&str> = OwnedDirectory::ALL
        .iter()
        .map(|dir| dir.official_image_path())
        .collect();
    for var in ["HOME", AGENT_VM_NIX_NETRC_ENV, AGENT_VM_NIX_CONF_DIR_ENV] {
        let written = env
            .get(var)
            .unwrap_or_else(|| panic!("a locked session should be handed {var}: {raw}"));
        assert!(
            owned
                .iter()
                .any(|dir| written == dir || written.starts_with(&format!("{dir}/"))),
            "{var}={written} is not under a directory the handoff chowns ({owned:?})"
        );
    }
}

/// And only the locked profile is told where its home is. Every other mode
/// runs as root, whose home is what the image already says; overriding it
/// would point a root workload at a directory nothing prepared for it.
#[tokio::test]
async fn no_other_profile_is_handed_a_home() {
    let Harness {
        // Bound so the fixture's tempdir outlives the start.
        dir: _dir,
        env_log,
        daemon,
        ..
    } = Harness::new();
    let state = make_state();
    daemon
        .start_session(
            Arc::clone(&state),
            None,
            None,
            None,
            None,
            vec!["sleep".into(), "600".into()],
        )
        .await
        .unwrap();

    let env = fs::read_to_string(&env_log).unwrap();
    assert!(
        !env.lines().any(|line| line.starts_with("HOME=")),
        "a root workload keeps the image's HOME: {env}"
    );
}

/// A placement that cannot serve an agent run is refused before the host is
/// asked about the profile.
///
/// Placement is the more specific answer — this route does not exist on the
/// v1 broker VM under any profile — and, since admission started reading the
/// host, it is also the free one. Asking about the profile first would make an
/// operator wait out five probes to be told something that was true before
/// they ran, and told it in the wrong words.
#[tokio::test]
async fn vm_placement_refuses_an_agent_run_before_probing_the_host() {
    let dir = tempfile::tempdir().unwrap();
    let args_log = dir.path().join("args.log");
    let fake_tool =
        write_fake_locked_probe_tool(dir.path(), &args_log, LockedProbeHost::Unrecorded);
    let (config, _state_store) = daemon_config_with_placement_and_profile(
        dir.path(),
        &fake_tool,
        BrokerPlacement::Vm,
        ConfiguredIpv6Profile::Ipv4OnlyLockedV1,
    );
    let daemon = AgentVmDaemon::new(config);
    let state = make_state_with_audit(AuditLog::open(dir.path().join("audit.db")).unwrap());

    let err = daemon
        .start_agent_run_session(
            Arc::clone(&state),
            Some("run".into()),
            AgentKind::Claude,
            "claude-test".into(),
            AgentVmWorkspaceBootstrap {
                repo: "owner/repo".parse().unwrap(),
                destination: None,
                warm: WorkspaceWarmMode::None,
            },
            crate::agent_run::AgentPrompt::new("do it"),
            crate::agent_vm_daemon::AgentRunTags::default(),
        )
        .await
        .unwrap_err();
    assert!(
        matches!(err, AgentVmDaemonError::AgentRunUnsupportedForVmBroker),
        "the placement is the answer, not the profile: got {err:?}"
    );
    assert!(
        !args_log.exists(),
        "nothing should have been run: {:?}",
        fs::read_to_string(&args_log)
    );
}

/// The queue bound is taken before the probes, not after them.
///
/// Deciding the locked profile is five subprocesses. A request the bound will
/// refuse must not be able to make writd run them first, or the bound stops
/// bounding the work writd does per request and bounds only the runs it
/// remembers — and the number of requests that can have it probing at once
/// becomes the number of clients that can connect.
#[tokio::test]
async fn a_run_the_queue_bound_refuses_runs_no_probe() {
    let dir = tempfile::tempdir().unwrap();
    let args_log = dir.path().join("args.log");
    let fake_tool =
        write_fake_locked_probe_tool(dir.path(), &args_log, LockedProbeHost::Unrecorded);
    let (config, _state_store) = daemon_config_with_ipv6_profile(
        dir.path(),
        &fake_tool,
        ConfiguredIpv6Profile::Ipv4OnlyLockedV1,
    );
    let daemon = AgentVmDaemon::new(config);
    let state = make_state_with_one_run_admitted();

    // Fill the admission semaphore: one running plus one waiting is all this
    // state will admit.
    let _held: Vec<_> = (0..2)
        .map(|_| state.agent_run_slots.enqueue().expect("within the bound"))
        .collect();

    let err = daemon
        .accept_agent_run_session(
            &state,
            Some("over the bound".into()),
            AgentKind::Claude,
            "claude-test".into(),
            AgentVmWorkspaceBootstrap {
                repo: "owner/repo".parse().unwrap(),
                destination: None,
                warm: WorkspaceWarmMode::None,
            },
            crate::agent_run::AgentPrompt::new("do it"),
            crate::agent_vm_daemon::AgentRunTags::default(),
        )
        .await
        .unwrap_err();
    assert!(
        matches!(err, AgentVmDaemonError::AgentRunQueueFull(_)),
        "the bound is the answer: got {err:?}"
    );
    assert!(
        !args_log.exists(),
        "a run the bound refused must have run no probe: {:?}",
        fs::read_to_string(&args_log)
    );
}

/// Concurrent starts do not multiply the host work between them.
///
/// Deciding the locked profile asks the *host* five questions, and every
/// concurrent start would ask them to learn the same thing. Unchecked, the
/// number of subprocesses writd runs to refuse a start is the number of
/// clients that can connect times five — and the raw start route has no queue
/// place to bound it with, its subnet lock coming after the decision.
///
/// The overlap is detected by the probe itself, not timed by the test: the
/// fake writes a file while it is running and records any second probe that
/// finds it there. With the lock, that file can never be found, whatever the
/// scheduling; the sleep inside the probe only makes the overlap likely when
/// nothing is stopping it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_starts_gather_admission_one_at_a_time() {
    let dir = tempfile::tempdir().unwrap();
    let args_log = dir.path().join("args.log");
    let fake_tool =
        write_fake_locked_probe_tool(dir.path(), &args_log, LockedProbeHost::RefusesToOverlap);
    let (config, _state_store) = daemon_config_with_ipv6_profile(
        dir.path(),
        &fake_tool,
        ConfiguredIpv6Profile::Ipv4OnlyLockedV1,
    );
    let daemon = Arc::new(AgentVmDaemon::new(config));
    let state = make_state();

    let starts = (0..4).map(|n| {
        let daemon = Arc::clone(&daemon);
        let state = Arc::clone(&state);
        tokio::spawn(async move {
            daemon
                .start_session(
                    state,
                    Some(format!("concurrent {n}")),
                    Some(AgentKind::Claude),
                    Some("claude-test".into()),
                    None,
                    vec!["sleep".into(), "600".into()],
                )
                .await
        })
    });
    for start in futures_util::future::join_all(starts).await {
        let err = start.unwrap().expect_err("this host is in no proof record");
        assert!(
            matches!(err, AgentVmDaemonError::Ipv6ProfileRefused(_)),
            "{err:?}"
        );
    }

    let overlap = dir.path().join("overlap.log");
    assert!(
        !overlap.exists(),
        "writd gathered admission concurrently: {:?}",
        fs::read_to_string(&overlap)
    );
}
