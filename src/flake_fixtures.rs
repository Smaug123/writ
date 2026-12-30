//! Test flake provisioning with a real Git mirror and a configurable stand-in for
//! Nix. Tests can check both successful and failed audit entries on hosts without
//! a Nix daemon.

use crate::test_support::required_tool;
use std::path::{Path, PathBuf};
use std::process::Stdio;

use crate::vm_git_mirror_cache::GitCommitSha;
use writ_core::git_env::apply_clean_git_config;

/// An empty input graph lets Nix archive the flake without network access.
pub(crate) const NO_INPUT_LOCK: &str = r#"{"nodes":{"root":{}},"root":"root","version":7}"#;

/// A lock the broker rejects because the SSH input requires credentials.
pub(crate) const SSH_INPUT_LOCK: &str = r#"{
    "version": 7,
    "root": "root",
    "nodes": {
        "root": { "inputs": { "dep": "dep" } },
        "dep": {
            "locked": {
                "type": "git",
                "url": "git+ssh://git@example.com/acme/secret",
                "rev": "1111111111111111111111111111111111111111",
                "narHash": "sha256-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
            }
        }
    }
}"#;

/// Format a failed Git command for CI logs. Include the directory, exit status
/// and both output streams since Git can report errors on either stream.
pub(crate) fn git_failure(args: &[&str], cwd: &Path, out: &std::process::Output) -> String {
    format!(
        "git {args:?} in {} failed: {}\n--- stderr ---\n{}\n--- stdout ---\n{}",
        cwd.display(),
        out.status,
        String::from_utf8_lossy(&out.stderr).trim(),
        String::from_utf8_lossy(&out.stdout).trim(),
    )
}

/// Prepare a Git command using the same configuration as the broker.
fn fixture_git_command(program: &Path, args: &[&str], cwd: &Path) -> std::process::Command {
    let mut command = std::process::Command::new(program);
    // A detached maintenance process could keep changing the pack directory after
    // `git commit` returns. A local clone might then find a temporary index that
    // disappears before Git copies it. The shared configuration prevents Git from
    // starting that background work.
    apply_clean_git_config(&mut command)
        .args(args)
        .current_dir(cwd)
        .stdin(Stdio::null());
    command
}

/// Run Git with a fixed test author and committer. Fail the test if Git fails.
pub(crate) fn git(program: &Path, args: &[&str], cwd: &Path) {
    let out = writ_core::process_spawn::output(
        fixture_git_command(program, args, cwd)
            .env("GIT_AUTHOR_NAME", "t")
            .env("GIT_AUTHOR_EMAIL", "t@e")
            .env("GIT_COMMITTER_NAME", "t")
            .env("GIT_COMMITTER_EMAIL", "t@e")
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped()),
    )
    .unwrap();
    assert!(out.status.success(), "{}", git_failure(args, cwd, &out));
}

/// Return trimmed UTF-8 stdout from a successful Git command.
pub(crate) fn git_stdout(program: &Path, args: &[&str], cwd: &Path) -> String {
    let out = writ_core::process_spawn::output(
        fixture_git_command(program, args, cwd)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped()),
    )
    .unwrap();
    assert!(out.status.success(), "{}", git_failure(args, cwd, &out));
    String::from_utf8(out.stdout).unwrap().trim().to_string()
}

/// Commit `lock` as `flake.lock` and return the bare mirror and commit ID that
/// the clone service would retain.
pub(crate) fn flake_mirror_with_lock(
    git_program: &Path,
    root: &Path,
    lock: &str,
) -> (PathBuf, GitCommitSha) {
    let repo = root.join("repo");
    std::fs::create_dir_all(&repo).unwrap();
    git(git_program, &["init", "-q", "-b", "main"], &repo);
    std::fs::write(
        repo.join("flake.nix"),
        "{\n  description = \"fixture\";\n  outputs = { self }: { ok = true; };\n}\n",
    )
    .unwrap();
    std::fs::write(repo.join("flake.lock"), lock).unwrap();
    git(git_program, &["add", "."], &repo);
    git(git_program, &["commit", "-qm", "flake"], &repo);
    let rev = GitCommitSha::parse(&git_stdout(git_program, &["rev-parse", "HEAD"], &repo))
        .expect("rev-parse must yield a commit hash");
    let mirror = root.join("mirror.git");
    git(
        git_program,
        &[
            "clone",
            "-q",
            "--mirror",
            repo.to_str().unwrap(),
            mirror.to_str().unwrap(),
        ],
        root,
    );
    (mirror, rev)
}

/// [`flake_mirror_with_lock`] with the no-input lock.
pub(crate) fn no_input_flake_mirror(git_program: &Path, root: &Path) -> (PathBuf, GitCommitSha) {
    flake_mirror_with_lock(git_program, root, NO_INPUT_LOCK)
}

/// Write an executable `nix` shim under `root` and return its absolute path.
fn write_fake_nix(root: &Path, script: &str) -> PathBuf {
    let bin = root.join("fake-nix-bin");
    std::fs::create_dir_all(&bin).unwrap();
    let program = bin.join("nix");
    std::fs::write(&program, script).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&program, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    program
}

/// Create a fake `nix` that writes one metadata file and one NAR to the staging
/// directory passed with `--to`. The broker can then scan, size and publish the
/// files.
pub(crate) fn fake_nix_archiving(root: &Path) -> PathBuf {
    write_fake_nix(
        root,
        r#"#!/bin/sh
to=
prev=
for arg in "$@"; do
    if [ "$prev" = "--to" ]; then to=$arg; fi
    prev=$arg
done
[ -n "$to" ] || exit 64
dir=${to#file://}
mkdir -p "$dir/nar" || exit 65
printf 'fixture-nar-bytes\n' > "$dir/nar/fixture.nar" || exit 66
printf 'StorePath: /nix/store/00000000000000000000000000000000-fixture\nURL: nar/fixture.nar\nNarHash: sha256-0000\n' \
    > "$dir/00000000000000000000000000000000.narinfo" || exit 67
"#,
    )
}

/// Create a fake `nix` that exits with `code` and leaves the archive untouched.
pub(crate) fn fake_nix_failing(root: &Path, code: u8) -> PathBuf {
    write_fake_nix(root, &format!("#!/bin/sh\nexit {code}\n"))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Check the Git trace for detached maintenance. A repository inspection
    /// after the commit could miss a background process that already finished.
    #[test]
    fn a_fixture_commit_leaves_no_background_writer_behind() {
        let git_program = required_tool("git");
        let temp = tempfile::tempdir().unwrap();
        let repo = temp.path().join("repo");
        std::fs::create_dir_all(&repo).unwrap();
        git(&git_program, &["init", "-q", "-b", "main"], &repo);
        std::fs::write(repo.join("f"), "x").unwrap();
        git(&git_program, &["add", "."], &repo);

        let out = writ_core::process_spawn::output(
            fixture_git_command(&git_program, &["commit", "-qm", "m"], &repo)
                .env("GIT_AUTHOR_NAME", "t")
                .env("GIT_AUTHOR_EMAIL", "t@e")
                .env("GIT_COMMITTER_NAME", "t")
                .env("GIT_COMMITTER_EMAIL", "t@e")
                .env("GIT_TRACE", "1")
                .stdin(std::process::Stdio::null())
                .stdout(std::process::Stdio::piped())
                .stderr(std::process::Stdio::piped()),
        )
        .unwrap();
        assert!(
            out.status.success(),
            "{}",
            git_failure(&["commit"], &repo, &out),
        );

        // GIT_TRACE goes to stderr. An unconfigured commit shows several
        // `maintenance run --auto` lines here.
        let trace = String::from_utf8_lossy(&out.stderr);
        assert!(
            !trace.contains("maintenance run --auto"),
            "fixture commit spawned background maintenance:\n{trace}",
        );
        assert!(
            !trace.contains("gc --auto"),
            "fixture commit spawned background gc:\n{trace}",
        );
    }

    /// Run a real failing command so this test checks both that we capture Git's
    /// diagnostic and that we include it in the failure message.
    #[test]
    fn a_failed_fixture_git_reports_gits_own_stderr() {
        let git_program = required_tool("git");
        let temp = tempfile::tempdir().unwrap();
        let args = ["clone", "-q", "--mirror", "definitely-not-a-repo", "dest"];

        // Drive the helper itself, not a hand-built `Output`: what broke
        // was the plumbing (stderr was routed to `Stdio::null()` before
        // anything could read it), so a test that formats its own
        // `Output` would still pass with the bug present. The panic
        // message printed by the default hook during this is expected.
        let panic = std::panic::catch_unwind(|| git(&git_program, &args, temp.path()))
            .expect_err("cloning a nonexistent repository must fail");
        let rendered = panic
            .downcast_ref::<String>()
            .expect("assert! panics with a formatted String")
            .clone();
        assert!(
            rendered.contains("definitely-not-a-repo"),
            "must name the command: {rendered}",
        );
        assert!(
            rendered.contains(temp.path().to_str().unwrap()),
            "must name the working directory: {rendered}",
        );
        // git's own words. Without this the message is a tautology: the
        // command failed, which we already knew from the assertion.
        assert!(
            rendered.to_lowercase().contains("repository")
                || rendered.to_lowercase().contains("does not exist"),
            "must carry git's stderr: {rendered}",
        );
    }
}
