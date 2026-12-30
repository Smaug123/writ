//! Exercise the initializer on Linux and check its process status on both sides
//! of the release signal.
//!
//! Run with `cargo test -p writ-guest-init --test interpreter_handoff --
//! --ignored` on a host that permits unprivileged user namespaces and private
//! mounts. The test needs a subordinate ID range and the setuid helpers
//! `newuidmap` and `newgidmap` to reach UID and GID 1000.
//!
//! Inside the namespace the initializer starts as root with a full capability set
//! and a private network. It must give up its privileges before starting the
//! workload. The separate `official_image_handoff` test checks the actual image
//! with the exact capabilities granted at VM launch.
//!
//! CI compiles this test but cannot run it. The runner’s locked, shared mounts
//! prevent the namespace from mounting its own temporary filesystem.

#![cfg(target_os = "linux")]

use std::process::{Command, Stdio};

use writ_guest_init::proc_status::{LockedAwaitingRelease, LockedReleased, ProcStatus};
use writ_guest_init::record::{GuestInitRecord, ISOLATION_ABI_VERSION};

/// The interpreter binary, built by cargo for this test.
const BIN: &str = env!("CARGO_BIN_EXE_writ-agent-vm-guest-init");
/// The first line of workload output, before the process status.
const RELEASED_MARKER: &str = "===RELEASED-WORKLOAD-RAN===";
/// Markers around the initializer’s status before release.
const AWAITING_START: &str = "===AWAITING-STATUS===";
const AWAITING_END: &str = "===END-AWAITING-STATUS===";

/// Build a script that starts the initializer as a child, reads its status before
/// sending `SIGUSR1` and waits for it to exit.
fn namespace_program(env_lines: &str, workload: &str) -> String {
    // Only a filesystem owned by this user namespace will let the initializer
    // transfer directories to the mapped UID. Give the temporary directory its
    // own private mount so the tmpfs stays in the test’s namespace. Both
    // /proc/net/dev and the IPv6 settings follow the new network namespace
    // without a separate sysfs mount.
    format!(
        r#"set -eu
d=$(mktemp -d)
mount --bind "$d" "$d"
mount --make-private "$d"
mount -t tmpfs tmpfs "$d"
mkdir -p "$d/run" "$d/home" "$d/workspace" "$d/nix"
export WRIT_GUEST_INIT_RUNTIME_DIR="$d/run"
export WRIT_GUEST_INIT_HOME_DIR="$d/home"
export WRIT_GUEST_INIT_WORKSPACE_DIR="$d/workspace"
export WRIT_GUEST_INIT_NIX_STORE_DIR="$d/nix"
{env_lines}
"{BIN}" {workload} &
pid=$!
sleep 1
echo "===AWAITING-STATUS==="
cat "/proc/$pid/status" 2>/dev/null || true
echo "===END-AWAITING-STATUS==="
kill -USR1 "$pid" 2>/dev/null || true
if wait "$pid"; then rc=0; else rc=$?; fi
exit "$rc"
"#
    )
}

/// Run the script in an unprivileged namespace and return stdout, stderr and
/// whether it succeeded. Panic if `unshare` cannot start.
fn run_in_userns(env_lines: &str, workload: &str) -> (String, String, bool) {
    let program = namespace_program(env_lines, workload);
    let mut command = Command::new("unshare");
    command
        .args([
            "--user",
            "--net",
            "--mount",
            "--propagation",
            "unchanged",
            "--map-root-user",
            "--map-auto",
            "bash",
            "-c",
            &program,
        ])
        // The spawn helper inherits the caller’s streams by default. Capture both
        // outputs and give the child EOF on stdin.
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let output = writ_core::process_spawn::output(&mut command).unwrap_or_else(|e| {
        panic!(
            "could not spawn `unshare` (needed for the unprivileged user \
             namespace this test runs the interpreter in): {e}"
        )
    });
    (
        String::from_utf8_lossy(&output.stdout).into_owned(),
        String::from_utf8_lossy(&output.stderr).into_owned(),
        output.status.success(),
    )
}

/// Check that the workload runs with the required identity. Repeat the handoff to
/// exercise the timing of the release signal.
#[test]
#[ignore = "needs an unprivileged-userns-capable host; see the module docs. Run with --ignored"]
fn userns_locked_handoff_releases_to_the_locked_identity() {
    let workload = "sh -c 'echo ===RELEASED-WORKLOAD-RAN===; cat /proc/self/status'";
    for iteration in 0..5 {
        let (stdout, stderr, ok) = run_in_userns("", workload);
        assert!(
            ok,
            "iteration {iteration}: interpreter did not exit cleanly\n\
             --- stdout ---\n{stdout}\n--- stderr ---\n{stderr}"
        );

        // Check the entire ready line, including the protocol version.
        let ready_line = stdout
            .lines()
            .find(|l| l.starts_with("writ-agent-vm-guest-init"))
            .unwrap_or_else(|| {
                panic!(
                    "iteration {iteration}: no record line\nstdout:\n{stdout}\nstderr:\n{stderr}"
                )
            });
        assert_eq!(
            GuestInitRecord::parse(ready_line),
            Ok(GuestInitRecord::SecurityReady {
                abi: ISOLATION_ABI_VERSION
            }),
            "iteration {iteration}: ready line {ready_line:?}"
        );

        // Check SigBlk during the wait as well as after release. A sigwait call
        // would temporarily hide the blocked signal from this status.
        let awaiting_text = stdout
            .split_once(AWAITING_START)
            .and_then(|(_, rest)| rest.split_once(AWAITING_END))
            .map(|(section, _)| section)
            .unwrap_or_else(|| {
                panic!("iteration {iteration}: no awaiting-status section\nstdout:\n{stdout}\nstderr:\n{stderr}")
            });
        let awaiting = ProcStatus::parse(awaiting_text.trim()).unwrap_or_else(|e| {
            panic!("iteration {iteration}: awaiting status did not parse: {e}\n{awaiting_text}")
        });
        LockedAwaitingRelease::verify(&awaiting).unwrap_or_else(|violations| {
            panic!(
                "iteration {iteration}: parked PID 1 is not the awaiting-release locked identity \
                 (the host would reject it): {violations:?}"
            )
        });

        // After exec the workload must have UID and GID 1000, empty capability
        // sets, NoNewPrivs set and SIGUSR1 unblocked.
        let status_text = stdout
            .split_once(RELEASED_MARKER)
            .map(|(_, rest)| rest)
            .unwrap_or_else(|| {
                panic!(
                    "iteration {iteration}: workload never ran (release wait not armed?)\n\
                 stdout:\n{stdout}\nstderr:\n{stderr}"
                )
            });
        let status = ProcStatus::parse(status_text.trim()).unwrap_or_else(|e| {
            panic!("iteration {iteration}: released status did not parse: {e}\n{status_text}")
        });
        LockedReleased::verify(&status).unwrap_or_else(|violations| {
            panic!(
                "iteration {iteration}: released status is not the locked identity: {violations:?}"
            )
        });
    }
}

/// A failure must produce one record and a nonzero exit without running the
/// workload. Use a regular file as the parent of the Nix directory so creation
/// fails.
#[test]
#[ignore = "needs an unprivileged-userns-capable host; see the module docs. Run with --ignored"]
fn userns_injected_failure_prevents_exec_and_emits_one_failure_record() {
    let env_lines = "touch \"$d/afile\"\nexport WRIT_GUEST_INIT_NIX_STORE_DIR=\"$d/afile/nope\"";
    let workload = "sh -c 'echo THIS-MUST-NOT-PRINT'";
    let (stdout, stderr, ok) = run_in_userns(env_lines, workload);

    assert!(
        !ok,
        "the interpreter must fail when a handoff step cannot run\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );
    assert!(
        !stdout.contains("THIS-MUST-NOT-PRINT"),
        "the workload ran after a failed handoff\nstdout:\n{stdout}"
    );

    let record_lines: Vec<&str> = stdout
        .lines()
        .filter(|l| l.starts_with("writ-agent-vm-guest-init"))
        .collect();
    assert_eq!(
        record_lines.len(),
        1,
        "expected exactly one record, got {record_lines:?}\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );
    match GuestInitRecord::parse(record_lines[0]) {
        Ok(GuestInitRecord::HandoffFailed { .. }) => {}
        other => panic!(
            "expected a HandoffFailed record, got {other:?} from {:?}",
            record_lines[0]
        ),
    }
}
