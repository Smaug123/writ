//! Find tools and create executable scripts for tests. Downstream crates can enable
//! the `test-support` feature on their development dependency.

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

/// Find the first executable regular file named `name` on `PATH`. Returns `None`
/// when the tool is unavailable. The path is absolute, so a test can change working
/// directories before running it.
pub fn find_in_path(name: &str) -> Option<PathBuf> {
    let path = std::env::var_os("PATH")?;
    std::env::split_paths(&path).find_map(|dir| {
        // Preserve the name used to invoke the tool. For example, Bash behaves
        // differently through its sh symlink, and Nix coreutils chooses a command
        // by argv[0].
        let candidate = if dir.is_absolute() {
            dir.join(name)
        } else {
            std::env::current_dir().ok()?.join(dir).join(name)
        };
        let meta = std::fs::metadata(&candidate).ok()?;
        (meta.is_file() && meta.permissions().mode() & 0o111 != 0).then_some(candidate)
    })
}

/// Find `name` on `PATH`. Panics if the tool is missing. Use [`find_in_path`] when
/// a test can skip the tool.
pub fn required_tool(name: &str) -> PathBuf {
    find_in_path(name).unwrap_or_else(|| {
        panic!(
            "required test tool `{name}` not found on PATH ({:?})",
            std::env::var_os("PATH").unwrap_or_default()
        )
    })
}

/// Try the given tool names in order, for example `bash` followed by `sh`. Panics
/// if none can be found on `PATH`.
pub fn required_tool_any(names: &[&str]) -> PathBuf {
    names
        .iter()
        .find_map(|name| find_in_path(name))
        .unwrap_or_else(|| {
            panic!(
                "none of {names:?} found on PATH ({:?})",
                std::env::var_os("PATH").unwrap_or_default()
            )
        })
}

/// Quote `value` as one POSIX shell word, including any embedded single quotes.
pub fn shell_single_quote(value: &str) -> String {
    format!("'{}'", value.replace('\'', "'\\''"))
}

/// Quote the path's display text as one shell word. Non-UTF-8 bytes may be
/// replaced.
pub fn shell_quote_path(path: &Path) -> String {
    shell_single_quote(&path.display().to_string())
}

/// Write an executable script to `dir/name` and return its path. A test can put
/// this directory first on `PATH` to supply its own version of a tool such as
/// `git`. Panics if the script cannot be written or made executable.
pub fn write_executable_script(dir: &Path, name: &str, body: &str) -> PathBuf {
    let path = dir.join(name);
    std::fs::write(&path, body).expect("write test script");
    let mut perms = std::fs::metadata(&path)
        .expect("stat test script")
        .permissions();
    perms.set_mode(0o755);
    std::fs::set_permissions(&path, perms).expect("chmod test script");
    path
}
