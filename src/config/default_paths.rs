//! Find Writ's default files and directories in the host environment. An explicit
//! path takes precedence. Otherwise Writ uses the location's XDG variable, falling
//! back to `HOME` only when that variable is unset. An empty or relative value is
//! an error.
//!
//! For example, if `XDG_DATA_HOME` is unset and `HOME=/home/lee`, the audit
//! database defaults to `/home/lee/.local/share/writ/audit/audit.db`. If
//! `XDG_DATA_HOME` is set to an empty string, Writ asks for an explicit path.
//! Guessing could open an empty database and leave the existing audit history
//! behind.
//!
//! # Finding files after an upgrade
//!
//! Before changing the environment, locate any existing state and use the override
//! named by [`BaseDirError`]. Older installations treated empty variables
//! differently depending on the setting.
//!
//! For the config file, both audit database paths, notes repository, secrets,
//! socket and UI bearer file, an empty base could put files under the daemon's
//! working directory. A missing `HOME` could put them under `/tmp` with the same
//! suffix used under `HOME`.
//!
//! For `vm_http.work_root` an empty `XDG_STATE_HOME` fell back to `HOME`. An empty
//! `HOME` could produce a relative path and a missing one could put files under
//! `/tmp`. The agent log directory treated empty values as unset and also fell back
//! to `/tmp`. The VM session directory rejected relative paths and required a
//! usable base.
//!
//! # Choosing a trusted directory
//!
//! Defaults come from the host operator's environment. Resolution checks the path
//! text only. It does not inspect ownership, permissions or ACLs. Use directories
//! you trust. Writ consults the audit database for live grants, and clients use the
//! socket path to identify the daemon. See `docs/design/architecture.md` section 1.

use std::ffi::OsString;
use std::path::PathBuf;

/// Writ could not derive a default path. The error names the relevant environment
/// variables and the setting or flag you can use to supply a path directly.
#[derive(Clone, Debug, Eq, PartialEq, thiserror::Error)]
pub enum BaseDirError {
    /// Both the XDG variable and `HOME` are unset.
    #[error(
        "cannot derive the default path for {what}: neither ${xdg_var} nor $HOME is set. Set \
         {override_hint} to the path writ should use. (Setting ${xdg_var} or $HOME instead may \
         resolve somewhere other than this install's existing state — earlier versions fell back \
         to /tmp when $HOME was unset.)"
    )]
    NoBase {
        /// What writ was deriving, phrased for an operator.
        what: &'static str,
        /// The XDG variable that owns this location.
        xdg_var: &'static str,
        /// How to name the path explicitly instead.
        override_hint: &'static str,
    },
    /// The selected variable is set to an empty string. Specify the existing path
    /// explicitly before changing the environment, since the new default could
    /// point elsewhere.
    #[error(
        "cannot derive the default path for {what}: ${var} is set but empty, which writ refuses \
         rather than guess at. Set {override_hint} to the path writ should use. (Changing ${var} \
         instead — including unsetting it — may resolve somewhere other than this install's \
         existing state.)"
    )]
    Empty {
        /// What writ was deriving, phrased for an operator.
        what: &'static str,
        /// The variable that was set to the empty string.
        var: &'static str,
        /// How to name the path explicitly instead.
        override_hint: &'static str,
    },
    /// The selected directory is relative and would depend on where the daemon was
    /// started.
    #[error(
        "cannot derive the default path for {what}: ${var} must be absolute, got {path:?}. Set \
         {override_hint} to the path writ should use. (Earlier versions accepted this and \
         resolved beneath writd's working directory, so changing ${var} to an absolute path may \
         resolve somewhere other than this install's existing state.)"
    )]
    Relative {
        /// What writ was deriving, phrased for an operator.
        what: &'static str,
        /// The variable whose value was relative.
        var: &'static str,
        /// The offending value.
        path: PathBuf,
        /// How to name the path explicitly instead.
        override_hint: &'static str,
    },
}

/// How to find one file or directory using an XDG variable or `HOME`. See
/// [`DEFAULT_PATHS`] for the locations Writ manages.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DefaultPath {
    /// Description to include in errors, for example “the audit database”.
    pub what: &'static str,
    /// Setting or command-line option that specifies this path directly.
    pub override_hint: &'static str,
    /// The XDG base-directory variable this location belongs under.
    pub xdg_var: &'static str,
    /// Where the location sits beneath `$XDG_…`.
    pub xdg_suffix: &'static str,
    /// Path under `HOME` when the XDG variable is absent. Include the base
    /// directory, such as `.local/share`.
    pub home_suffix: &'static str,
}

impl DefaultPath {
    /// Resolve a path from the supplied environment values without reading the
    /// process environment. Use `None` for an unset variable.
    ///
    /// An absolute `xdg` wins even if `home` is unusable. Only `xdg = None` selects
    /// `home`. An empty or relative value for the selected base is an error.
    pub fn resolve_from(
        &self,
        xdg: Option<OsString>,
        home: Option<OsString>,
    ) -> Result<PathBuf, BaseDirError> {
        let (base, var, suffix) = match xdg {
            Some(dir) => (dir, self.xdg_var, self.xdg_suffix),
            None => match home {
                Some(home) => (home, "HOME", self.home_suffix),
                None => {
                    return Err(BaseDirError::NoBase {
                        what: self.what,
                        xdg_var: self.xdg_var,
                        override_hint: self.override_hint,
                    });
                }
            },
        };
        // An empty base would turn the suffix into a path relative to the working
        // directory. Falling back to `HOME` could move both the audit database and
        // the migration check away from existing data.
        if base.is_empty() {
            return Err(BaseDirError::Empty {
                what: self.what,
                var,
                override_hint: self.override_hint,
            });
        }
        let base = PathBuf::from(base);
        if !base.is_absolute() {
            return Err(BaseDirError::Relative {
                what: self.what,
                var,
                path: base,
                override_hint: self.override_hint,
            });
        }
        Ok(base.join(suffix))
    }

    /// Resolve against the process environment.
    pub fn resolve(&self) -> Result<PathBuf, BaseDirError> {
        self.resolve_from(std::env::var_os(self.xdg_var), std::env::var_os("HOME"))
    }

    /// Change the advice in errors without changing the path. For example,
    /// `bailiff` and `writd` use the same [`NOTES_REPO`] but have different ways to
    /// override it.
    #[must_use]
    pub const fn with_override_hint(self, override_hint: &'static str) -> Self {
        Self {
            override_hint,
            ..self
        }
    }

    /// Return an explicit path unchanged, without checking it or consulting the
    /// environment. If omitted, call [`Self::resolve`].
    pub fn or_resolve(&self, configured: Option<PathBuf>) -> Result<PathBuf, BaseDirError> {
        match configured {
            Some(path) => Ok(path),
            None => self.resolve(),
        }
    }
}

/// Daemon configuration file. Keep it private because it names programs the daemon
/// will run.
pub const CONFIG_FILE: DefaultPath = DefaultPath {
    what: "the daemon config file",
    override_hint: "`writd --config`",
    xdg_var: "XDG_CONFIG_HOME",
    xdg_suffix: "writ/config.json",
    home_suffix: ".config/writ/config.json",
};

/// SQLite database of audit events and grants. The broker VM mounts its parent
/// directory read-write, so the database needs its own directory. See
/// [`ensure_audit_dir_is_dedicated`](super::ensure_audit_dir_is_dedicated).
pub const AUDIT_DB: DefaultPath = DefaultPath {
    what: "the audit database",
    override_hint: "the `audit_db` config key (or `writd --audit-db`)",
    xdg_var: "XDG_DATA_HOME",
    xdg_suffix: "writ/audit/audit.db",
    home_suffix: ".local/share/writ/audit/audit.db",
};

/// Where the daemon checks for audit history from before July 2026. If the database
/// exists only here, starting up with the new default [`AUDIT_DB`] would leave that
/// history behind.
pub const LEGACY_AUDIT_DB: DefaultPath = DefaultPath {
    what: "the legacy audit database",
    override_hint: "the `audit_db` config key (or `writd --audit-db`)",
    xdg_var: "XDG_DATA_HOME",
    xdg_suffix: "writ/audit.db",
    home_suffix: ".local/share/writ/audit.db",
};

/// Bare Git repository of signed run results. A backup of the `writ` data directory
/// includes both this repository and the audit database.
pub const NOTES_REPO: DefaultPath = DefaultPath {
    what: "the notes repo",
    override_hint: "the `run_agent.notes_repo_path` config key",
    xdg_var: "XDG_DATA_HOME",
    xdg_suffix: "writ/repo",
    home_suffix: ".local/share/writ/repo",
};

/// The file secret store's base directory.
pub const SECRET_STORE: DefaultPath = DefaultPath {
    what: "the secret store",
    override_hint: "the `secret_store.path` config key",
    xdg_var: "XDG_DATA_HOME",
    xdg_suffix: "writ/secrets",
    home_suffix: ".local/share/writ/secrets",
};

/// Captured stdout and stderr for each run. The audit log refers to these files
/// even after a run ends.
pub const AGENT_RUN_LOG_ROOT: DefaultPath = DefaultPath {
    what: "the agent run log root",
    override_hint: "the `agent_run_log_root` config key",
    xdg_var: "XDG_DATA_HOME",
    xdg_suffix: "writ/agent-runs",
    home_suffix: ".local/share/writ/agent-runs",
};

/// Unix socket where `writ` and `bailiff` connect to `writd`. Clients rely on the
/// socket path to identify the daemon.
pub const SOCKET: DefaultPath = DefaultPath {
    what: "the daemon socket",
    override_hint: "the `socket_path` config key (or `--socket` / `WRIT_SOCKET`)",
    xdg_var: "XDG_RUNTIME_DIR",
    xdg_suffix: "writ/writd.sock",
    home_suffix: ".local/run/writ/writd.sock",
};

/// Bearer token for the local UI API, stored alongside the Unix socket.
pub const UI_HTTP_BEARER: DefaultPath = DefaultPath {
    what: "the UI HTTP bearer file",
    override_hint: "the `ui_http.bearer_path` config key",
    xdg_var: "XDG_RUNTIME_DIR",
    xdg_suffix: "writ/ui-bearer",
    home_suffix: ".local/run/writ/ui-bearer",
};

/// Workspace for temporary files the HTTP broker prepares for agent VMs.
pub const VM_HTTP_WORK_ROOT: DefaultPath = DefaultPath {
    what: "the agent-VM work root",
    override_hint: "the `agent_vm.vm_http.work_root` config key",
    xdg_var: "XDG_STATE_HOME",
    xdg_suffix: "writ/vm-work",
    home_suffix: ".local/state/writ/vm-work",
};

/// Per-session agent-VM lifecycle state, used to reconcile VMs across a daemon
/// restart.
pub const AGENT_VM_STATE_DIR: DefaultPath = DefaultPath {
    what: "the agent-VM state directory",
    override_hint: "the `agent_vm.lifecycle.state_dir` config key (or `--state-dir` / \
                    `WRIT_AGENT_VM_STATE_DIR`)",
    xdg_var: "XDG_STATE_HOME",
    xdg_suffix: "writ/agent-vm-sessions",
    home_suffix: ".local/state/writ/agent-vm-sessions",
};

/// All default paths Writ derives from the environment. Other programs can define
/// their own [`DefaultPath`] values. Include new Writ paths here so the property
/// tests cover each one.
pub const DEFAULT_PATHS: &[DefaultPath] = &[
    CONFIG_FILE,
    AUDIT_DB,
    LEGACY_AUDIT_DB,
    NOTES_REPO,
    SECRET_STORE,
    AGENT_RUN_LOG_ROOT,
    SOCKET,
    UI_HTTP_BEARER,
    VM_HTTP_WORK_ROOT,
    AGENT_VM_STATE_DIR,
];

#[cfg(test)]
mod tests;
