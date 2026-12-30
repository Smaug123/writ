//! Choose the Git settings for a command that Writ runs.
//!
//! For a repository Writ manages, use [`apply_clean_git_config`]. It disables
//! automatic maintenance so the broker can inspect the object store after Git
//! exits. For example, a detached maintenance process started by `git fetch` could
//! remove a temporary pack index between listing it and opening it. The broker can
//! still request compaction explicitly with `git gc`.
//!
//! For the guest's Git or a Nix process that needs its own writable home directory,
//! use [`apply_git_config_denials`]. Those repositories manage their own
//! maintenance.
//!
//! Both helpers disable system and global Git configuration and remove inherited
//! Git configuration overrides. They leave repository configuration and unrelated
//! environment variables alone. If a child must inherit only selected variables,
//! call `env_clear` first and add back what it needs, such as `PATH`.
//!
//! A local `git push` starts `receive-pack` without the numbered settings. To
//! control maintenance at that destination, configure the receiving repository
//! itself.

/// Environment settings that ignore system and global configuration and inherited
/// Git options. Use [`apply_git_config_denials`] to remove `GIT_CONFIG` as well.
pub const GIT_CONFIG_DENY_ENV: [(&str, &str); 4] = [
    ("GIT_CONFIG_NOSYSTEM", "1"),
    ("GIT_CONFIG_GLOBAL", "/dev/null"),
    // Git reads GIT_CONFIG_PARAMETERS independently of the numbered key/value
    // pairs. Clear both channels.
    ("GIT_CONFIG_COUNT", "0"),
    ("GIT_CONFIG_PARAMETERS", ""),
];

// Modern Git can start detached maintenance even with gc.auto=0. Keep both settings
// to cover older Git and explicit git gc --auto calls.
/// Git options that prevent automatic maintenance in Writ's repositories. Explicit
/// maintenance commands still work.
pub const GIT_IMPOSED_CONFIG: [(&str, &str); 2] = [("maintenance.auto", "false"), ("gc.auto", "0")];

// git config treats GIT_CONFIG as --file. Redirecting it to /dev/null would also
// redirect writes intended for the repository.
/// Environment variables that must be absent. Both command helpers remove these as
/// well as adding their settings.
pub const GIT_CONFIG_REMOVE_ENV: [&str; 1] = ["GIT_CONFIG"];

/// Settings for a repository Writ owns. Use [`apply_clean_git_config`] to apply
/// these settings and remove [`GIT_CONFIG_REMOVE_ENV`] in one step.
pub const CLEAN_GIT_CONFIG_ENV: [(&str, &str); 9] = [
    ("GIT_CONFIG_NOSYSTEM", "1"),
    ("GIT_CONFIG_GLOBAL", "/dev/null"),
    // Git only reads numbered pairs below GIT_CONFIG_COUNT. Set every slot below
    // that count to keep inherited pairs from taking effect.
    ("GIT_CONFIG_COUNT", "2"),
    ("GIT_CONFIG_PARAMETERS", ""),
    ("HOME", "/dev/null"),
    ("GIT_CONFIG_KEY_0", "maintenance.auto"),
    ("GIT_CONFIG_VALUE_0", "false"),
    ("GIT_CONFIG_KEY_1", "gc.auto"),
    ("GIT_CONFIG_VALUE_1", "0"),
];

/// Configure a Git command for a repository Writ manages. This suppresses system
/// and global configuration, inherited Git configuration overrides, home directory
/// lookups via `HOME` and automatic maintenance.
///
/// Git still inherits other variables, including `GIT_DIR` and `GIT_WORK_TREE`.
/// If you want to clear the inherited environment, call `env_clear` first.
/// Calling it afterwards would erase the settings this function adds.
///
/// For example, prepare a fetch in the current checkout even if the parent
/// process has set `GIT_DIR` to point to another repository.
///
/// ```
/// use std::process::Command;
/// use writ_core::git_env::apply_clean_git_config;
///
/// let mut git = Command::new("git");
/// git.env_clear();
/// apply_clean_git_config(&mut git).arg("fetch");
/// ```
pub fn apply_clean_git_config(command: &mut std::process::Command) -> &mut std::process::Command {
    for (name, value) in CLEAN_GIT_CONFIG_ENV {
        command.env(name, value);
    }
    for name in GIT_CONFIG_REMOVE_ENV {
        command.env_remove(name);
    }
    command
}

/// Apply [`apply_clean_git_config`] to a Tokio command.
#[cfg(feature = "host")]
pub fn apply_clean_git_config_async(
    command: &mut tokio::process::Command,
) -> &mut tokio::process::Command {
    apply_clean_git_config(command.as_std_mut());
    command
}

/// Ignore system and global Git configuration and inherited Git configuration
/// overrides. Leave `HOME` and automatic maintenance alone. Use this for Nix and
/// guest commands that manage their own repositories. For Writ's repositories, use
/// [`apply_clean_git_config`].
pub fn apply_git_config_denials(command: &mut std::process::Command) -> &mut std::process::Command {
    for (name, value) in GIT_CONFIG_DENY_ENV {
        command.env(name, value);
    }
    for name in GIT_CONFIG_REMOVE_ENV {
        command.env_remove(name);
    }
    command
}

/// Apply [`apply_git_config_denials`] to a Tokio command.
#[cfg(feature = "host")]
pub fn apply_git_config_denials_async(
    command: &mut tokio::process::Command,
) -> &mut tokio::process::Command {
    apply_git_config_denials(command.as_std_mut());
    command
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Create an empty directory for this test. Give each parallel test a
    /// different `label` so they can share a process without sharing files.
    fn scratch(label: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("writ-git-env-{label}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("scratch dir");
        dir
    }

    /// Look a name up in the clean recipe.
    fn clean(name: &str) -> Option<&'static str> {
        CLEAN_GIT_CONFIG_ENV
            .iter()
            .find(|(candidate, _)| *candidate == name)
            .map(|(_, value)| *value)
    }

    /// The clean recipe is the denial set, plus `HOME`, plus the imposed
    /// config — and the only entry it is allowed to disagree with the denial
    /// set about is `GIT_CONFIG_COUNT`, which is the imposition's own channel.
    ///
    /// Written as a test rather than a const expression because the array
    /// lengths are part of the public shape: if someone adds a variable to one
    /// constant and forgets the other, the divergence this module exists to
    /// prevent reappears inside the module itself.
    #[test]
    fn clean_recipe_is_the_denial_set_plus_home_and_the_imposed_config() {
        for (name, value) in GIT_CONFIG_DENY_ENV {
            if name == "GIT_CONFIG_COUNT" {
                continue;
            }
            assert_eq!(
                clean(name),
                Some(value),
                "the clean recipe must carry every denial unchanged; {name} differs"
            );
        }
        assert_eq!(clean("HOME"), Some("/dev/null"));
        // Everything else must be accounted for by the imposition's channel, so
        // a variable smuggled into one constant and not the other is caught.
        let accounted: usize = GIT_CONFIG_DENY_ENV.len() + 1 + 2 * GIT_IMPOSED_CONFIG.len();
        assert_eq!(
            CLEAN_GIT_CONFIG_ENV.len(),
            accounted,
            "the clean recipe is the denials, HOME, and one key/value pair per \
             imposed setting — nothing else: {CLEAN_GIT_CONFIG_ENV:?}"
        );
    }

    /// `GIT_CONFIG_COUNT` is the recipe's only *load-bearing* number: git reads
    /// `GIT_CONFIG_KEY_<n>` for `n` in `0..count`, so an inherited pair is
    /// unreachable exactly when the recipe itself fills every slot below the
    /// count.
    ///
    /// That is the property that lets the clean recipe use the numbered channel
    /// to *impose* config while the denial set still uses `count=0` to refuse
    /// it. Get the count wrong by one and the recipe either drops a setting it
    /// believes it made or reads a slot an attacker filled — neither of which
    /// looks wrong at a call site.
    #[test]
    fn the_imposed_config_fills_exactly_the_slots_the_count_declares() {
        assert_eq!(
            clean("GIT_CONFIG_COUNT"),
            Some(GIT_IMPOSED_CONFIG.len().to_string().as_str()),
            "the count must equal the number of imposed settings"
        );
        for (index, (name, value)) in GIT_IMPOSED_CONFIG.iter().enumerate() {
            assert_eq!(
                clean(&format!("GIT_CONFIG_KEY_{index}")),
                Some(*name),
                "slot {index} must name the imposed setting"
            );
            assert_eq!(
                clean(&format!("GIT_CONFIG_VALUE_{index}")),
                Some(*value),
                "slot {index} must carry the imposed value"
            );
        }
        // No stray slot at or above the count: it would be silently ignored by
        // git, so the recipe would claim a setting it never makes.
        let beyond = GIT_IMPOSED_CONFIG.len();
        assert_eq!(clean(&format!("GIT_CONFIG_KEY_{beyond}")), None);
        assert_eq!(clean(&format!("GIT_CONFIG_VALUE_{beyond}")), None);
        // The denial set imposes nothing, so it must keep the refusing count.
        assert!(
            GIT_CONFIG_DENY_ENV.contains(&("GIT_CONFIG_COUNT", "0")),
            "the denial set must keep count=0; it imposes no config of its own"
        );
    }

    /// The imposition actually stops the detached writer, asked of real git
    /// rather than derived from the documentation.
    ///
    /// `git fetch` is the reason this matters: it is the one command writd runs
    /// against its own repositories (the notes repo and the push staging store)
    /// that spawns `git maintenance run --auto --quiet --detach`, a process
    /// that outlives the fetch and keeps writing to `objects/`. Measured on git
    /// 2.54: one spawn without the imposition, zero with it — and `notes add`,
    /// `hash-object -w` and `bundle unbundle` spawn none either way, so `fetch`
    /// is the whole live blast radius.
    #[test]
    fn the_recipe_stops_git_fetch_spawning_detached_maintenance() {
        let git = crate::test_support::required_tool("git");
        let dir = scratch("no-detached-maintenance");
        let source = dir.join("source.git");
        let destination = dir.join("destination.git");

        // Built with plumbing only (`hash-object`, `commit-tree`,
        // `update-ref`), none of which runs auto-maintenance. The setup
        // therefore cannot itself leave a detached child racing the assertion
        // — which matters when this test is run with the imposition reverted,
        // to check it fails for the stated reason.
        let run = |args: &[&std::ffi::OsStr], stdin: &'static str| -> String {
            let mut command = std::process::Command::new(&git);
            apply_clean_git_config(&mut command);
            command
                .args(args)
                .env("GIT_AUTHOR_NAME", "t")
                .env("GIT_AUTHOR_EMAIL", "t@e")
                .env("GIT_COMMITTER_NAME", "t")
                .env("GIT_COMMITTER_EMAIL", "t@e")
                .env("GIT_AUTHOR_DATE", "1700000000 +0000")
                .env("GIT_COMMITTER_DATE", "1700000000 +0000")
                .stdin(std::process::Stdio::piped())
                .stdout(std::process::Stdio::piped());
            let mut child =
                crate::process_spawn::spawn(&mut command).expect("git must be spawnable");
            {
                use std::io::Write;
                let mut sink = child.stdin.take().expect("piped stdin");
                sink.write_all(stdin.as_bytes()).expect("write stdin");
            }
            let out = child.wait_with_output().expect("git must complete");
            assert!(
                out.status.success(),
                "git {args:?} failed: {}",
                String::from_utf8_lossy(&out.stderr)
            );
            String::from_utf8_lossy(&out.stdout).trim().to_string()
        };
        let os = std::ffi::OsStr::new;
        for repo in [&source, &destination] {
            run(&[os("init"), os("-q"), os("--bare"), repo.as_os_str()], "");
        }
        let git_dir = format!("--git-dir={}", source.display());
        let tree = run(
            &[
                os(&git_dir),
                os("hash-object"),
                os("-t"),
                os("tree"),
                os("-w"),
                os("--stdin"),
            ],
            "",
        );
        let commit = run(
            &[
                os(&git_dir),
                os("commit-tree"),
                os(&tree),
                os("-m"),
                os("c"),
            ],
            "",
        );
        run(
            &[
                os(&git_dir),
                os("update-ref"),
                os("refs/heads/main"),
                os(&commit),
            ],
            "",
        );

        // `GIT_TRACE` names every child git spawns, so the detached
        // maintenance process is visible whether or not it goes on to do work
        // — which is the point: the hazard is the second writer existing, not
        // it deciding to repack.
        let mut fetch = std::process::Command::new(&git);
        apply_clean_git_config(&mut fetch);
        let output = crate::process_spawn::output(
            fetch
                .arg(format!("--git-dir={}", destination.display()))
                .args(["fetch", "--no-tags", "-q"])
                .arg(&source)
                .arg("+refs/heads/*:refs/remotes/s/*")
                .env("GIT_TRACE", "1")
                .stdin(std::process::Stdio::null())
                .stdout(std::process::Stdio::piped())
                .stderr(std::process::Stdio::piped()),
        )
        .expect("git fetch must run");
        let trace = String::from_utf8_lossy(&output.stderr).into_owned();
        let _ = std::fs::remove_dir_all(&dir);
        assert!(
            output.status.success(),
            "the fetch must succeed for this assertion to mean anything: {trace}"
        );
        let spawned: Vec<&str> = trace
            .lines()
            .filter(|line| {
                line.contains("run_command: git maintenance")
                    || line.contains("run_command: git gc")
            })
            .collect();
        assert!(
            spawned.is_empty(),
            "the recipe must leave no background writer behind, but git spawned:\n  {}",
            spawned.join("\n  ")
        );
    }

    /// The recipe actually stops a config injection, checked against real `git`
    /// rather than against our belief about what the variables do.
    ///
    /// This exists because the belief was wrong: the recipe carried a comment
    /// asserting `GIT_CONFIG_COUNT=0` disabled inherited `GIT_CONFIG_PARAMETERS`,
    /// and it does not — git parses that variable on an independent path, so
    /// `-c`-style overrides sailed straight through a recipe documented as
    /// denying everything. No test over the constant's *shape* could have caught
    /// that; only asking git could. Skips (rather than fails) where `git` is
    /// absent so the suite stays portable.
    #[test]
    fn the_recipe_blocks_a_real_git_config_injection() {
        let git = crate::test_support::required_tool("git");

        // Inject through every env channel a caller could inherit, then confirm
        // none reaches git once the recipe is layered on top — which is the
        // order a caller adding the recipe to an inherited environment produces.
        // A config file the recipe must not let git reach via `GIT_CONFIG`
        // (which `git config` honours as `--file`).
        let dir = scratch("injection");
        let evil = dir.join("evil.cfg");
        std::fs::write(&evil, "[core]\n\tpager = INJECTED\n").expect("write evil config");

        // A *complete* inherited numbered environment: count 9 with every slot
        // 0..=8 filled. Both halves of that matter.
        //
        // Slots the recipe fills (0 and 1) must be overwritten; slots above its
        // count must be out of range. Injecting only at slot 0 would pass for
        // the wrong reason now that the recipe no longer sets
        // `GIT_CONFIG_COUNT=0` — the count is the only thing keeping the upper
        // slots unreachable, and nothing else here would notice it drifting up.
        //
        // And the injection has to fill *every* slot to be worth anything,
        // because a count naming a slot that is unset is a fatal git error
        // ("missing config key GIT_CONFIG_KEY_2", exit 128) rather than a silent
        // read. A sparse injection therefore fails this test via git refusing to
        // start, which would pass whether or not the recipe had bounded the
        // channel at all. Checked, rather than assumed: filled 0..=8 inline,
        // git happily returns INJECTED.
        let mut command = std::process::Command::new(&git);
        command
            .args(["config", "--get", "core.pager"])
            .env("GIT_CONFIG_PARAMETERS", "'core.pager=INJECTED'")
            .env("GIT_CONFIG_COUNT", "9")
            .env("GIT_CONFIG", &evil);
        for slot in 0..9 {
            command
                .env(format!("GIT_CONFIG_KEY_{slot}"), "core.pager")
                .env(format!("GIT_CONFIG_VALUE_{slot}"), "INJECTED");
        }
        apply_clean_git_config(&mut command);

        let output = crate::process_spawn::output(
            command
                .stdin(std::process::Stdio::null())
                .stdout(std::process::Stdio::piped())
                .stderr(std::process::Stdio::piped()),
        )
        .expect("git config must be runnable once located on PATH");
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(
            !stdout.contains("INJECTED"),
            "the hardened recipe let a config injection through: {stdout:?}"
        );
        assert!(
            !output.status.success(),
            "core.pager must be unset under the recipe; git printed {stdout:?}"
        );

        // The other half of the same claim: the settings the recipe *does*
        // impose must actually arrive. A recipe that denied everything
        // including its own imposition would pass the assertions above.
        for (name, value) in GIT_IMPOSED_CONFIG {
            let mut probe = std::process::Command::new(&git);
            probe.args(["config", "--get", name]);
            apply_clean_git_config(&mut probe);
            let got = crate::process_spawn::output(
                probe
                    .stdin(std::process::Stdio::null())
                    .stdout(std::process::Stdio::piped())
                    .stderr(std::process::Stdio::piped()),
            )
            .expect("git config must run");
            assert_eq!(
                String::from_utf8_lossy(&got.stdout).trim(),
                value,
                "the recipe must impose {name}={value}"
            );
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Every config source is denied. Pinned by name so dropping one — the
    /// original bug — fails here rather than in production.
    #[test]
    fn every_git_config_source_is_denied() {
        for required in [
            "GIT_CONFIG_NOSYSTEM",
            "GIT_CONFIG_GLOBAL",
            "GIT_CONFIG_COUNT",
            "GIT_CONFIG_PARAMETERS",
        ] {
            assert!(
                GIT_CONFIG_DENY_ENV
                    .iter()
                    .any(|(name, _)| *name == required),
                "{required} must be in the denial set"
            );
        }
        // `GIT_CONFIG_SYSTEM` is deliberately absent: `GIT_CONFIG_NOSYSTEM=1`
        // supersedes it, and setting both invites confusion about which wins.
        assert!(
            !GIT_CONFIG_DENY_ENV
                .iter()
                .any(|(name, _)| *name == "GIT_CONFIG_SYSTEM"),
            "prefer GIT_CONFIG_NOSYSTEM=1 over redirecting GIT_CONFIG_SYSTEM"
        );
    }

    #[test]
    fn apply_sets_every_entry_and_removes_git_config() {
        let mut command = std::process::Command::new("/bin/true");
        apply_clean_git_config(&mut command);
        let seen: Vec<(String, Option<String>)> = command
            .get_envs()
            .map(|(k, v)| {
                (
                    k.to_string_lossy().into_owned(),
                    v.map(|v| v.to_string_lossy().into_owned()),
                )
            })
            .collect();
        for (name, value) in CLEAN_GIT_CONFIG_ENV {
            assert!(
                seen.iter()
                    .any(|(k, v)| k == name && v.as_deref() == Some(value)),
                "{name}={value:?} must reach the command; saw {seen:?}"
            );
        }
        // A removal shows up as an explicit `None`, which is what distinguishes
        // "unset it" from "never mentioned it" when the parent env is inherited.
        for name in GIT_CONFIG_REMOVE_ENV {
            assert!(
                seen.iter().any(|(k, v)| k == name && v.is_none()),
                "{name} must be removed, not merely absent; saw {seen:?}"
            );
        }
    }
}
