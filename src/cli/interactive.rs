//! Work with an agent interactively in its VM.
//!
//! The VM's main command only prepares the workspace and then waits. We start
//! the agent separately, from the operator's terminal. If they lose the
//! terminal, the VM and any unpushed work are still there until somebody stops
//! the VM.

use std::ffi::OsString;
use std::os::fd::{AsRawFd, BorrowedFd};
use std::path::Path;

use crate::core::{AgentKind, SessionId};
use crate::vm_git::{DEFAULT_DEVSHELL_ATTR, WorkspaceWarmMode, nix_develop_command_args};

/// The VM's main command. Save the current environment, then wait.
///
/// A process started with `container exec` doesn't get the variables that `nix
/// develop` set, so we save them to a file for [`ATTACH_SCRIPT`] to use. The
/// file includes the broker's token, which every process in the VM can already
/// read. Write it under a temporary name and then rename it, because
/// [`ATTACH_SCRIPT`] starts as soon as the file exists.
///
/// If any of this fails, the command has to fail too. [`ATTACH_SCRIPT`] would
/// otherwise wait for the file forever.
const HOLD_SCRIPT: &str = r#"set -e
umask 077
export WRIT_ATTACH_AGENT="$2" WRIT_ATTACH_MODEL="$3"
export -p > "$1/session-env.new"
mv "$1/session-env.new" "$1/session-env"
exec sleep 2147483647
"#;

/// Start the agent with the saved environment, but keep the terminal settings
/// from the operator's own terminal.
///
/// The environment can take a while to prepare, so wait for the file to appear.
/// Stop waiting if the VM's main command has exited, because that only happens
/// if it failed.
///
/// Before waiting, check that the VM was started for this. `$2` is the command
/// line of the VM's main process, which contains [`HOLD_NAME`] if so.
const ATTACH_SCRIPT: &str = r#"term="${TERM:-xterm-256color}"
colorterm="${COLORTERM:-}"
if [ ! -f "$1/session-env" ] && ! tr '\0' '\n' < "$2" | grep -qx writ-hold; then
  echo 'this VM was not started by `writ agent interactive`' >&2
  exit 97
fi
if ! writ-vm agent interactive --help >/dev/null 2>&1; then
  echo 'the VM image is too old for this; run `writ agent-vm build-image` and start a new VM' >&2
  exit 1
fi
until [ -f "$1/session-env" ]; do
  if [ -f "$1/agent.exit" ]; then
    echo "the workspace could not be opened:" >&2
    cat "$1/agent.stderr" >&2
    exit 1
  fi
  sleep 0.2
done
. "$1/session-env"
cd "$PWD" || exit
export TERM="$term" COLORTERM="$colorterm"
exec writ-vm agent interactive --agent "$WRIT_ATTACH_AGENT" --model "$WRIT_ATTACH_MODEL"
"#;

/// The name that [`HOLD_SCRIPT`] runs under.
const HOLD_NAME: &str = "writ-hold";

/// Exit status of [`attach_container_args`] if the VM isn't an interactive one.
pub const NOT_INTERACTIVE: i32 = 97;

/// The command line of the VM's main process.
const GUEST_MAIN_COMMAND: &str = "/proc/1/cmdline";

/// Where the VM keeps files for the session.
const GUEST_RUN_DIR: &str = "/run/writ-agent-vm";

/// The main command for an interactive VM.
pub fn hold_guest_command(agent: AgentKind, model: &str, warm: WorkspaceWarmMode) -> Vec<String> {
    let mut command = match warm {
        WorkspaceWarmMode::DevShell => {
            let mut nix = vec!["nix".to_string()];
            nix.extend(nix_develop_command_args(DEFAULT_DEVSHELL_ATTR));
            nix
        }
        WorkspaceWarmMode::None | WorkspaceWarmMode::Sources => Vec::new(),
    };
    command.extend(
        [
            "sh",
            "-c",
            HOLD_SCRIPT,
            HOLD_NAME,
            GUEST_RUN_DIR,
            agent.as_str(),
            model,
        ]
        .map(String::from),
    );
    command
}

/// The commands for going back to a session's VM and for stopping it, one per
/// line. Pass `socket` if it isn't the default one.
pub fn commands_for_running_vm(
    session_id: SessionId,
    socket: Option<&Path>,
    container: &Path,
) -> String {
    let writ = match socket {
        Some(socket) => format!("writ --socket {}", shell_quote(socket)),
        None => "writ".to_string(),
    };
    let container = match container.to_str() {
        Some("container") => String::new(),
        _ => format!(" --container {}", shell_quote(container)),
    };
    format!("  {writ} agent attach {session_id}{container}\n  {writ} agent-vm stop {session_id}")
}

/// Quote a path so that it can be pasted into a shell.
fn shell_quote(path: &Path) -> String {
    let path = path.display().to_string();
    let is_plain = |c: char| c.is_ascii_alphanumeric() || "/._-".contains(c);
    if !path.is_empty() && path.chars().all(is_plain) {
        return path;
    }
    format!("'{}'", path.replace('\'', r"'\''"))
}

/// Make reads from `file` wait for input again.
///
/// `container` puts the terminal into non-blocking mode and doesn't change it
/// back. Reading the user's next answer would then fail straight away.
pub fn wait_for_input(file: BorrowedFd<'_>) -> std::io::Result<()> {
    // SAFETY: `file` is open for as long as it is borrowed, and these calls only
    // read and change its flags.
    let flags = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GETFL) };
    if flags < 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: as above.
    if unsafe { libc::fcntl(file.as_raw_fd(), libc::F_SETFL, flags & !libc::O_NONBLOCK) } < 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

/// Arguments for `container` to run a session's agent in this terminal.
pub fn attach_container_args(vm_name: &str, terminal: &[(&str, OsString)]) -> Vec<OsString> {
    let mut args: Vec<OsString> = ["exec", "--interactive", "--tty"].map(Into::into).into();
    for (name, value) in terminal {
        let mut setting = OsString::from(format!("{name}="));
        setting.push(value);
        args.extend(["--env".into(), setting]);
    }
    args.extend(
        [
            vm_name,
            "sh",
            "-c",
            ATTACH_SCRIPT,
            "writ-attach",
            GUEST_RUN_DIR,
            GUEST_MAIN_COMMAND,
        ]
        .map(Into::into),
    );
    args
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;
    use std::os::fd::AsFd as _;
    use std::os::unix::fs::PermissionsExt;
    use std::process::{Command, Stdio};

    /// A fake `writ-vm` that prints its arguments, environment and working
    /// directory.
    fn fake_writ_vm(dir: &Path) {
        fake_tool(
            dir,
            "writ-vm",
            "printf '%s\\0' \"$@\" \"$PWD\" \"$TERM\" \"$FROM_BOOTSTRAP\"",
        );
    }

    fn path_with(dir: &Path) -> String {
        let bin = dir.join("bin");
        format!("{}:{}", bin.display(), std::env::var("PATH").unwrap())
    }

    /// Write a fake program that runs `script`.
    fn fake_tool(dir: &Path, name: &str, script: &str) {
        let bin = dir.join("bin");
        std::fs::create_dir_all(&bin).unwrap();
        let tool = bin.join(name);
        std::fs::write(&tool, format!("#!/bin/sh\n{script}\n")).unwrap();
        std::fs::set_permissions(&tool, std::fs::Permissions::from_mode(0o755)).unwrap();
    }

    fn attach(run_dir: &Path) -> std::process::Output {
        attach_to(run_dir, "sh\0-c\0script\0writ-hold\0")
    }

    /// Attach to a VM with the given main command line.
    fn attach_to(run_dir: &Path, main_command: &str) -> std::process::Output {
        let cmdline = run_dir.join("cmdline");
        std::fs::write(&cmdline, main_command).unwrap();
        writ_core::process_spawn::output(
            Command::new("sh")
                .args(["-c", ATTACH_SCRIPT, "writ-attach"])
                .args([run_dir, &cmdline])
                .env("PATH", path_with(run_dir))
                .env("TERM", "operators-terminal")
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped()),
        )
        .unwrap()
    }

    /// After `container` exits, a read waits for the answer instead of failing.
    #[test]
    fn reading_waits_after_the_terminal_was_left_non_blocking() {
        use std::io::{ErrorKind, Read as _, Write as _};
        let (mut terminal, mut user) = std::os::unix::net::UnixStream::pair().unwrap();
        terminal.set_nonblocking(true).unwrap();
        let mut answer = [0];
        let error = terminal.read(&mut answer).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::WouldBlock);

        wait_for_input(terminal.as_fd()).unwrap();
        let typing = std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_millis(50));
            user.write_all(b"y").unwrap();
        });
        terminal.read_exact(&mut answer).unwrap();
        assert_eq!(&answer, b"y");
        typing.join().unwrap();
    }

    /// The agent gets the environment, directory, agent name and model that
    /// were saved, even if they contain unusual characters.
    fn check_round_trip(model: &str, value: &str) {
        let dir = tempfile::tempdir().unwrap();
        fake_writ_vm(dir.path());
        let workspace = dir.path().join("it's a \"work\" $dir");
        std::fs::create_dir(&workspace).unwrap();
        let mut command = hold_guest_command(AgentKind::Claude, model, WorkspaceWarmMode::Sources);
        let run_dir = command.iter_mut().find(|arg| *arg == GUEST_RUN_DIR);
        *run_dir.unwrap() = dir.path().to_str().unwrap().to_string();
        let mut hold = writ_core::process_spawn::spawn(
            Command::new(&command[0])
                .args(&command[1..])
                .current_dir(&workspace)
                .env("PATH", path_with(dir.path()))
                .env("TERM", "the-bootstrap-has-none")
                .env("FROM_BOOTSTRAP", value)
                .stdin(Stdio::null())
                .stdout(Stdio::null()),
        )
        .unwrap();
        let output = attach(dir.path());
        hold.kill().unwrap();
        hold.wait().unwrap();

        assert!(output.status.success(), "{output:?}");
        let stdout = String::from_utf8(output.stdout).unwrap();
        let workspace = workspace.canonicalize().unwrap();
        let seen: Vec<&str> = stdout.split_terminator('\0').collect();
        let [head @ .., cwd, term, from_bootstrap] = seen.as_slice() else {
            panic!("{seen:?}");
        };
        assert_eq!(
            head,
            [
                "agent",
                "interactive",
                "--agent",
                "claude",
                "--model",
                model
            ]
        );
        assert_eq!(Path::new(cwd).canonicalize().unwrap(), workspace);
        assert_eq!(*term, "operators-terminal");
        assert_eq!(*from_bootstrap, value);
        let mode = std::fs::metadata(dir.path().join("session-env"))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o077, 0, "the environment holds the broker token");
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(16))]

        /// The commands work when they are pasted into a shell, whatever the
        /// paths contain.
        #[test]
        fn the_commands_for_a_running_vm_can_be_pasted(
            socket in prop::option::of("/[ -~]{0,12}"),
            container in prop_oneof![Just("container".to_string()), "[!-~][ -~]{0,12}"],
        ) {
            let session_id = SessionId::new();
            let commands = commands_for_running_vm(
                session_id,
                socket.as_deref().map(Path::new),
                Path::new(&container),
            );
            let script = format!("writ() {{ printf '%s\\n' \"$@\"; }}\n{commands}\n");
            let output = writ_core::process_spawn::output(
                Command::new("sh")
                    .args(["-c", &script])
                    .stdin(Stdio::null())
                    .stdout(Stdio::piped()),
            )
            .unwrap();
            let id = session_id.to_string();
            let global: Vec<&str> = socket.iter().flat_map(|s| ["--socket", s.as_str()]).collect();
            let mut expected = [&global[..], &["agent", "attach", &id]].concat();
            if container != "container" {
                expected.extend(["--container", &container]);
            }
            expected.extend(global);
            expected.extend(["agent-vm", "stop", &id]);
            let shown = String::from_utf8(output.stdout).unwrap();
            prop_assert_eq!(shown.lines().collect::<Vec<_>>(), expected);
        }

        #[test]
        fn an_attached_agent_runs_in_the_held_environment(
            model in "[ -~]{1,20}",
            value in "[ -~\n\t]{0,30}",
        ) {
            check_round_trip(&model, &value);
        }
    }

    #[test]
    fn attaching_to_a_workspace_that_failed_to_open_says_why() {
        let dir = tempfile::tempdir().unwrap();
        fake_writ_vm(dir.path());
        std::fs::write(dir.path().join("agent.stderr"), "no such flake\n").unwrap();
        std::fs::write(dir.path().join("agent.exit"), "1\n").unwrap();
        let output = attach(dir.path());
        assert!(!output.status.success());
        let stderr = String::from_utf8(output.stderr).unwrap();
        assert!(stderr.contains("no such flake"), "{stderr}");
    }

    /// Otherwise the agent would never start, and we would wait for it forever.
    #[test]
    fn attaching_to_another_kind_of_vm_fails_at_once() {
        let dir = tempfile::tempdir().unwrap();
        fake_writ_vm(dir.path());
        let output = attach_to(dir.path(), "sh\0-c\0script\0sleep\0infinity\0");
        assert_eq!(output.status.code(), Some(NOT_INTERACTIVE), "{output:?}");
    }

    #[test]
    fn attaching_to_an_old_image_says_how_to_rebuild_it() {
        let dir = tempfile::tempdir().unwrap();
        fake_tool(dir.path(), "writ-vm", "exit 2");
        let output = attach(dir.path());
        assert!(!output.status.success());
        let stderr = String::from_utf8(output.stderr).unwrap();
        assert!(stderr.contains("writ agent-vm build-image"), "{stderr}");
    }

    /// If we can't save the environment, the VM's main command has to fail. The
    /// fake `sleep` stops a broken script from hanging the test.
    #[test]
    fn a_vm_whose_environment_cannot_be_saved_does_not_wait() {
        let dir = tempfile::tempdir().unwrap();
        fake_tool(dir.path(), "mv", "exit 1");
        fake_tool(dir.path(), "sleep", "exit 0");
        let output = writ_core::process_spawn::output(
            Command::new("sh")
                .args(["-c", HOLD_SCRIPT, HOLD_NAME])
                .arg(dir.path())
                .args(["claude", "m"])
                .env("PATH", path_with(dir.path()))
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped()),
        )
        .unwrap();
        assert!(!output.status.success(), "{output:?}");
    }

    #[test]
    fn a_warmed_dev_shell_is_what_the_session_is_held_in() {
        let command = hold_guest_command(AgentKind::Codex, "m", WorkspaceWarmMode::DevShell);
        assert_eq!(command[0], "nix");
        let held = hold_guest_command(AgentKind::Codex, "m", WorkspaceWarmMode::None);
        assert!(command.ends_with(&held), "{command:?}");
    }

    #[test]
    fn the_terminal_is_described_to_the_guest() {
        let args = attach_container_args("vm-1", &[("TERM", "xterm-ghostty".into())]);
        let args: Vec<&str> = args.iter().map(|a| a.to_str().unwrap()).collect();
        assert_eq!(
            args[..8],
            [
                "exec",
                "--interactive",
                "--tty",
                "--env",
                "TERM=xterm-ghostty",
                "vm-1",
                "sh",
                "-c"
            ]
        );
    }
}
