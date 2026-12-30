//! Run the official guest image under the locked capability profile.
//!
//! The test starts `/sbin/writ-agent-vm-guest-init` as PID 1, waits for
//! `security-ready` and checks PID 1’s status before sending `SIGUSR1`. The
//! workload prints its own status and IPv6 configuration and tries to run Git,
//! Nix, Claude and Codex as UID 1000.
//!
//! CI uses Docker with the Linux x86_64 image. On Apple Silicon use Apple’s
//! `container` with the aarch64 image. Load the image first, then run the ignored
//! test explicitly.
//!
//! ```sh
//! WRIT_GUEST_IMAGE_RUNTIME=docker WRIT_GUEST_IMAGE_REF=writ-agent-vm-guest:latest \
//!   cargo test -p writ-guest-init --test official_image_handoff -- --ignored
//! ```
//!
//! `WRIT_GUEST_IMAGE_TOOL` overrides the runtime's executable path.

use std::io::Read;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use writ_guest_init::INITIALIZER_PATH;
use writ_guest_init::capability_argv::LOCKED_CAPABILITY_ARGV_PROFILE;
use writ_guest_init::proc_status::{LockedAwaitingRelease, LockedReleased, ProcStatus};
use writ_guest_init::record::{GuestInitRecord, ISOLATION_ABI_VERSION};

const RELEASED_MARKER: &str = "===RELEASED-WORKLOAD-RAN===";
const IPV6_ADDR_MARKER: &str = "===IPV6-ADDR===";
const IPV6_ROUTE_MARKER: &str = "===IPV6-ROUTE===";
const SMOKE_MARKER: &str = "===SMOKE===";
const DONE_MARKER: &str = "===DONE===";
const SMOKE_TOOLS: [&str; 4] = ["git", "nix", "claude", "codex"];
/// Each `ip -6` command prints its exit status after the output. An empty list is
/// meaningful only if the command succeeded.
const INSPECT_RC_PREFIX: &str = "===INSPECT-RC=";

/// Allow time for the Apple runtime to boot a VM and transfer ownership of the
/// Nix store.
const READY_DEADLINE: Duration = Duration::from_secs(180);
const DONE_DEADLINE: Duration = Duration::from_secs(180);
const POLL_INTERVAL: Duration = Duration::from_millis(250);
/// Maximum time for one runtime command, including cleanup.
const TOOL_DEADLINE: Duration = Duration::from_secs(60);

/// The workload prints markers around each result so the host can find it in the
/// log.
fn workload_script() -> String {
    let smoke = SMOKE_TOOLS
        .iter()
        .map(|t| {
            format!(
                "if v=$({t} --version 2>&1); then echo \"SMOKE {t} ok: $v\"; \
                 else echo \"SMOKE {t} FAIL: $v\"; fi"
            )
        })
        .collect::<Vec<_>>()
        .join("\n");
    format!(
        "echo {RELEASED_MARKER}\n\
         cat /proc/self/status\n\
         echo {IPV6_ADDR_MARKER}\n\
         ip -6 addr; echo \"{INSPECT_RC_PREFIX}$?\"\n\
         echo {IPV6_ROUTE_MARKER}\n\
         ip -6 route; echo \"{INSPECT_RC_PREFIX}$?\"\n\
         echo {SMOKE_MARKER}\n\
         echo \"uid=$(id -u) gid=$(id -g) groups=$(id -G)\"\n\
         echo \"init-writable=$([ -w {INITIALIZER_PATH} ] && echo yes || echo no) \
         init-dir-writable=$([ -w $(dirname {INITIALIZER_PATH}) ] && echo yes || echo no) \
         init-owner=$(stat -c %u:%g {INITIALIZER_PATH})\"\n\
         {smoke}\n\
         echo {DONE_MARKER}\n"
    )
}

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
enum Runtime {
    Docker,
    AppleContainer,
}

impl Runtime {
    fn from_env() -> Self {
        match std::env::var("WRIT_GUEST_IMAGE_RUNTIME").as_deref() {
            Ok("docker") => Self::Docker,
            Ok("apple-container") => Self::AppleContainer,
            other => panic!(
                "WRIT_GUEST_IMAGE_RUNTIME must be `docker` or `apple-container`, got {other:?}"
            ),
        }
    }

    fn default_tool(self) -> &'static str {
        match self {
            Self::Docker => "docker",
            Self::AppleContainer => "container",
        }
    }

    /// Choose runtime flags for this integration test. Both runtimes get the same
    /// locked capability set.
    fn run_flags(self) -> Vec<&'static str> {
        match self {
            // Docker normally mounts /proc/sys read-only and AppArmor also blocks
            // writes to the network settings. The test needs to write those
            // settings, so it relaxes both restrictions and gives the container
            // only loopback.
            Self::Docker => vec![
                "--network",
                "none",
                "--security-opt",
                "systempaths=unconfined",
                "--security-opt",
                "apparmor=unconfined",
            ],
            // Keep Apple’s default network to exercise real router
            // advertisements.
            Self::AppleContainer => vec![],
        }
    }
}

struct Harness {
    runtime: Runtime,
    tool: String,
    image: String,
    name: String,
}

struct ToolOutput {
    ok: bool,
    /// The command was killed for exceeding its deadline (`ok` is false).
    timed_out: bool,
    stdout: String,
    stderr: String,
}

impl Harness {
    fn from_env() -> Self {
        let runtime = Runtime::from_env();
        let tool = std::env::var("WRIT_GUEST_IMAGE_TOOL")
            .unwrap_or_else(|_| runtime.default_tool().to_string());
        let image = std::env::var("WRIT_GUEST_IMAGE_REF")
            .expect("WRIT_GUEST_IMAGE_REF must name the loaded official image");
        let name = format!(
            "writ-b3-image-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        );
        Self {
            runtime,
            tool,
            image,
            name,
        }
    }

    fn run_tool(&self, args: &[&str]) -> ToolOutput {
        self.run_tool_within(args, TOOL_DEADLINE)
    }

    /// Run one command. Kill the child if it exceeds the deadline.
    fn run_tool_within(&self, args: &[&str], deadline: Duration) -> ToolOutput {
        let mut command = Command::new(&self.tool);
        command
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut child = writ_core::process_spawn::spawn(&mut command)
            .unwrap_or_else(|e| panic!("could not spawn {} {args:?}: {e}", self.tool));
        // Read both pipes concurrently so neither fills up and stalls the child.
        // A descendant may keep a pipe open after the child exits. Wait for
        // results on channels so we can stop waiting at the deadline even then.
        fn drain<R: Read + Send + 'static>(pipe: Option<R>) -> std::sync::mpsc::Receiver<Vec<u8>> {
            let (tx, rx) = std::sync::mpsc::channel();
            std::thread::spawn(move || {
                let mut buf = Vec::new();
                if let Some(mut p) = pipe {
                    let _ = p.read_to_end(&mut buf);
                }
                let _ = tx.send(buf);
            });
            rx
        }
        let stdout = drain(child.stdout.take());
        let stderr = drain(child.stderr.take());
        let start = Instant::now();
        let (status, mut timed_out) = loop {
            match child.try_wait() {
                Ok(Some(status)) => break (Some(status), false),
                Ok(None) if start.elapsed() > deadline => {
                    let _ = child.kill();
                    let _ = child.wait();
                    break (None, true);
                }
                Ok(None) => std::thread::sleep(Duration::from_millis(50)),
                Err(e) => panic!("waiting on {} {args:?}: {e}", self.tool),
            }
        };
        let mut collect = |rx: std::sync::mpsc::Receiver<Vec<u8>>| {
            let remaining = deadline.saturating_sub(start.elapsed());
            match rx.recv_timeout(remaining) {
                Ok(bytes) => bytes,
                Err(_) => {
                    timed_out = true;
                    Vec::new()
                }
            }
        };
        let stdout = collect(stdout);
        let stderr = collect(stderr);
        ToolOutput {
            ok: status.is_some_and(|s| s.success()) && !timed_out,
            timed_out,
            stdout: String::from_utf8_lossy(&stdout).into_owned(),
            stderr: String::from_utf8_lossy(&stderr).into_owned(),
        }
    }

    fn must(&self, args: &[&str]) -> ToolOutput {
        let out = self.run_tool(args);
        assert!(
            out.ok,
            "{} {args:?} {}\n--- stdout ---\n{}\n--- stderr ---\n{}",
            self.tool,
            if out.timed_out {
                format!("did not finish within {TOOL_DEADLINE:?}")
            } else {
                "failed".to_string()
            },
            out.stdout,
            out.stderr
        );
        out
    }

    /// Start the initializer as PID 1 in a detached container. Give it `workload`
    /// to run after release.
    fn start(&self, extra_env: &[(&str, &str)], workload: &str) {
        let mut args: Vec<&str> = vec!["run", "--detach", "--name", &self.name];
        args.extend(self.runtime.run_flags());
        args.extend(LOCKED_CAPABILITY_ARGV_PROFILE);
        args.extend(["--env", "HOME=/home/writ"]);
        let env_args: Vec<String> = extra_env.iter().map(|(k, v)| format!("{k}={v}")).collect();
        for e in &env_args {
            args.extend(["--env", e.as_str()]);
        }
        args.extend([self.image.as_str(), INITIALIZER_PATH, "sh", "-c", workload]);
        self.must(&args);
    }

    fn logs(&self) -> String {
        self.logs_within(TOOL_DEADLINE)
    }

    fn logs_within(&self, deadline: Duration) -> String {
        let out = self.run_tool_within(&["logs", &self.name], deadline);
        assert!(
            !out.timed_out,
            "{} logs did not finish within {deadline:?}",
            self.tool
        );
        // Both runtimes can send logs to stderr. Keep diagnostics even if the
        // container has already exited.
        format!("{}{}", out.stdout, out.stderr)
    }

    /// Poll until the log satisfies `pred` or time runs out. Limit each read to
    /// the time left.
    fn wait_for_log(&self, deadline: Duration, what: &str, pred: impl Fn(&str) -> bool) -> String {
        let start = Instant::now();
        loop {
            let remaining = deadline.saturating_sub(start.elapsed());
            let logs = self.logs_within(remaining.max(POLL_INTERVAL).min(TOOL_DEADLINE));
            if pred(&logs) {
                return logs;
            }
            if start.elapsed() > deadline {
                panic!("timed out after {deadline:?} waiting for {what}\n--- logs ---\n{logs}");
            }
            std::thread::sleep(POLL_INTERVAL);
        }
    }

    /// PID 1's `/proc/<pid>/status`, read from the host side before release.
    fn awaiting_status(&self) -> String {
        // Docker exposes the host PID directly. Apple runs a separate VM, so this
        // test reads its /proc/1/status inside that VM before release.
        match self.runtime {
            Runtime::Docker => {
                let pid = self
                    .must(&["inspect", "-f", "{{.State.Pid}}", &self.name])
                    .stdout
                    .trim()
                    .to_string();
                assert!(
                    pid.parse::<u32>().is_ok_and(|p| p > 0),
                    "docker did not report a host PID for the container: {pid:?}"
                );
                std::fs::read_to_string(format!("/proc/{pid}/status"))
                    .unwrap_or_else(|e| panic!("read host /proc/{pid}/status: {e}"))
            }
            Runtime::AppleContainer => {
                self.must(&["exec", &self.name, "cat", "/proc/1/status"])
                    .stdout
            }
        }
    }

    fn release(&self) {
        self.must(&["kill", "--signal", "USR1", &self.name]);
    }
}

/// Try to stop and remove the container even if an assertion fails. A waiting
/// initializer would leave a whole VM running on Apple Silicon.
impl Drop for Harness {
    // Catch cleanup failures because a second panic during unwinding would abort
    // the process.
    fn drop(&mut self) {
        let name = self.name.clone();
        let argvs: Vec<Vec<&str>> = match self.runtime {
            Runtime::Docker => vec![vec!["rm", "-f", &name]],
            Runtime::AppleContainer => vec![vec!["stop", &name], vec!["rm", &name]],
        };
        for argv in &argvs {
            let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                self.run_tool(argv);
            }));
        }
    }
}

fn record_lines(logs: &str) -> Vec<&str> {
    logs.lines()
        .filter(|l| l.starts_with("writ-agent-vm-guest-init"))
        .collect()
}

/// Require a successful exit before interpreting empty output as no IPv6
/// addresses or routes.
fn assert_inspection_succeeded(what: &str, section: &str) {
    let rc = section
        .lines()
        .find_map(|l| l.trim().strip_prefix(INSPECT_RC_PREFIX))
        .unwrap_or_else(|| panic!("{what} recorded no exit status\n{section}"));
    assert_eq!(
        rc.trim(),
        "0",
        "{what} failed in the released guest\n{section}"
    );
}

fn section<'a>(logs: &'a str, start: &str, end: &str) -> Option<&'a str> {
    let (_, rest) = logs.split_once(start)?;
    let (body, _) = rest.split_once(end)?;
    Some(body)
}

#[test]
#[ignore = "needs a container runtime and the built official image; see the module docs. Run with --ignored"]
fn official_image_handoff_releases_to_the_locked_identity_and_tools_run() {
    let harness = Harness::from_env();
    harness.start(&[], &workload_script());

    // Require exactly the expected ready line before release.
    let logs = harness.wait_for_log(READY_DEADLINE, "the security-ready record", |logs| {
        !record_lines(logs).is_empty()
    });
    let records = record_lines(&logs);
    assert_eq!(
        records.len(),
        1,
        "expected exactly one record before release, got {records:?}\n--- logs ---\n{logs}"
    );
    assert_eq!(
        GuestInitRecord::parse(records[0]),
        Ok(GuestInitRecord::SecurityReady {
            abi: ISOLATION_ABI_VERSION
        }),
        "record line {:?}\n--- logs ---\n{logs}",
        records[0]
    );
    assert!(
        !logs.contains(RELEASED_MARKER),
        "the workload ran before the host released it\n--- logs ---\n{logs}"
    );

    // PID 1 must already have dropped privileges and still block SIGUSR1.
    let awaiting_text = harness.awaiting_status();
    let awaiting = ProcStatus::parse(awaiting_text.trim())
        .unwrap_or_else(|e| panic!("pre-release PID 1 status did not parse: {e}\n{awaiting_text}"));
    if let Err(violations) = LockedAwaitingRelease::verify(&awaiting) {
        panic!(
            "parked PID 1 is not the awaiting-release locked identity (the host would refuse \
             to release it): {violations:?}\n{awaiting_text}"
        );
    }

    harness.release();
    let logs = harness.wait_for_log(DONE_DEADLINE, "the workload to finish", |logs| {
        logs.contains(DONE_MARKER)
    });
    drop(harness);

    // Recheck the entire log to catch a second record after release.
    assert_eq!(
        record_lines(&logs).len(),
        1,
        "the ready record must be emitted exactly once\n--- logs ---\n{logs}"
    );

    // The workload must see the same identity with SIGUSR1 unblocked.
    let status_text = section(&logs, RELEASED_MARKER, IPV6_ADDR_MARKER)
        .unwrap_or_else(|| panic!("no released status section\n--- logs ---\n{logs}"));
    let status = ProcStatus::parse(status_text.trim())
        .unwrap_or_else(|e| panic!("released status did not parse: {e}\n{status_text}"));
    LockedReleased::verify(&status).unwrap_or_else(|violations| {
        panic!("released workload is not the locked identity: {violations:?}\n{status_text}")
    });

    // Independently check the addresses and routes with iproute2 after release.
    let addrs = section(&logs, IPV6_ADDR_MARKER, IPV6_ROUTE_MARKER)
        .unwrap_or_else(|| panic!("no ip -6 addr section\n--- logs ---\n{logs}"));
    assert_inspection_succeeded("ip -6 addr", addrs);
    // Compare the whole address. A substring check for ::1/128 would also accept
    // fe80::1/128.
    let stray_addrs: Vec<&str> = addrs
        .lines()
        .filter(|l| {
            let mut fields = l.split_whitespace();
            fields.next() == Some("inet6") && fields.next() != Some("::1/128")
        })
        .collect();
    assert!(
        stray_addrs.is_empty(),
        "IPv6 addresses survived the handoff: {stray_addrs:?}\n{addrs}"
    );
    let routes = section(&logs, IPV6_ROUTE_MARKER, SMOKE_MARKER)
        .unwrap_or_else(|| panic!("no ip -6 route section\n--- logs ---\n{logs}"));
    assert_inspection_succeeded("ip -6 route", routes);
    let live_routes: Vec<&str> = routes
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with(INSPECT_RC_PREFIX))
        .filter(|l| {
            !(l.starts_with("::1 ")
                || l.starts_with("unreachable ")
                || l.starts_with("prohibit ")
                || l.starts_with("blackhole "))
        })
        .collect();
    assert!(
        live_routes.is_empty(),
        "live IPv6 routes survived the handoff: {live_routes:?}\n{routes}"
    );

    // Check ID 1000 for both user and group, no supplementary groups and a
    // successful version query for each tool.
    let smoke = section(&logs, SMOKE_MARKER, DONE_MARKER)
        .unwrap_or_else(|| panic!("no smoke section\n--- logs ---\n{logs}"));
    assert!(
        smoke
            .lines()
            .any(|l| l.trim() == "uid=1000 gid=1000 groups=1000"),
        "workload identity is not 1000:1000 with no supplementary groups\n{smoke}"
    );
    // The workload owns the Nix store. It must still be unable to write to the
    // initializer or its parent directory.
    assert!(
        smoke
            .lines()
            .any(|l| l.trim() == "init-writable=no init-dir-writable=no init-owner=0:0"),
        "the released workload can reach the initializer\n{smoke}"
    );
    for tool in SMOKE_TOOLS {
        assert!(
            smoke
                .lines()
                .any(|l| l.starts_with(&format!("SMOKE {tool} ok:"))),
            "{tool} did not start as the locked identity\n{smoke}"
        );
    }
}

/// Make the initializer fail by placing the Nix directory under a regular file.
/// Expect one failure record and no workload output.
#[test]
#[ignore = "needs a container runtime and the built official image; see the module docs. Run with --ignored"]
fn official_image_injected_failure_prevents_exec() {
    let harness = Harness::from_env();
    harness.start(
        &[("WRIT_GUEST_INIT_NIX_STORE_DIR", "/etc/passwd/nope")],
        "echo THIS-MUST-NOT-PRINT",
    );
    harness.wait_for_log(READY_DEADLINE, "a record line", |logs| {
        !record_lines(logs).is_empty()
    });
    // Give a wrongly-released workload time to print, then read the whole log
    // once more and stop looking.
    std::thread::sleep(Duration::from_secs(2));
    let logs = harness.logs();
    drop(harness);

    let records = record_lines(&logs);
    assert_eq!(
        records.len(),
        1,
        "expected exactly one record, got {records:?}\n--- logs ---\n{logs}"
    );
    match GuestInitRecord::parse(records[0]) {
        Ok(GuestInitRecord::HandoffFailed { .. }) => {}
        other => panic!(
            "expected a HandoffFailed record, got {other:?} from {:?}",
            records[0]
        ),
    }
    assert!(
        !logs.contains("THIS-MUST-NOT-PRINT"),
        "the workload ran after a failed handoff\n--- logs ---\n{logs}"
    );
}
