//! Check the directory a broker VM will mount read-write and detect audit databases
//! that still need to move into a dedicated directory.

use std::path::{Path, PathBuf};

/// The broker VM cannot safely mount the audit directory. Give the database and its
/// SQLite files a directory of their own. Otherwise the guest could replace other
/// files the host uses, such as a configuration file or an executable.
#[derive(Debug, thiserror::Error)]
pub enum AuditDirNotDedicated {
    /// A non-audit entry was found in the mounted directory.
    #[error(
        "the audit DB directory {audit_dir:?} is mounted read-write into the broker VM but also \
         contains {foreign:?}, which is not the audit database or a SQLite sidecar of it; give the \
         audit DB a directory dedicated to it (e.g. $XDG_DATA_HOME/writ/audit/audit.db) so the \
         broker VM cannot reach any other host file"
    )]
    Foreign {
        /// The directory the broker VM mounts read-write.
        audit_dir: PathBuf,
        /// The offending non-audit entry within it.
        foreign: PathBuf,
    },
    /// Writ could not read the directory or inspect an entry.
    #[error("cannot read the audit DB directory {audit_dir:?} to verify it is dedicated: {source}")]
    Io {
        /// The directory the read failed on.
        audit_dir: PathBuf,
        /// The underlying IO error.
        #[source]
        source: std::io::Error,
    },
    /// The database path is a symlink, a non-regular file or a file with multiple
    /// hard links.
    #[error(
        "the audit database path {path:?} is a symlink or hard link, not a plain regular file; \
         refusing to open it, since it could redirect the audit log outside the mounted directory \
         (a compromised broker VM with the directory mounted read-write could plant such a link)"
    )]
    NotRegularFile {
        /// The offending audit DB path.
        path: PathBuf,
    },
}

/// Match the database name and SQLite's three exact suffixes. For example,
/// `audit.db-wal` is allowed but `audit.db-helper` is foreign. The host operator
/// must reserve these filenames for SQLite.
fn is_audit_artifact(name: &std::ffi::OsStr, basename: &std::ffi::OsStr) -> bool {
    const SIDECAR_SUFFIXES: [&[u8]; 3] = [b"-wal", b"-shm", b"-journal"];
    let name = name.as_encoded_bytes();
    let base = basename.as_encoded_bytes();
    if name == base {
        return true;
    }
    SIDECAR_SUFFIXES.iter().any(|suffix| {
        name.len() == base.len() + suffix.len()
            && &name[..base.len()] == base
            && &name[base.len()..] == *suffix
    })
}

/// Check that no other directory entry names the same file.
fn has_single_link(meta: &std::fs::Metadata) -> bool {
    use std::os::unix::fs::MetadataExt;
    meta.nlink() == 1
}

/// Identify a file independently of how the caller capitalised its name.
fn file_identity(meta: &std::fs::Metadata) -> (u64, u64) {
    use std::os::unix::fs::MetadataExt;
    (meta.dev(), meta.ino())
}

/// Call before `AuditLog::open` when using a broker VM. A missing database is fine.
/// An existing entry must be a regular file with a single link. Writ refuses
/// symlinks and reports errors inspecting the path.
pub fn ensure_audit_db_entry_is_regular_file(audit_db: &Path) -> Result<(), AuditDirNotDedicated> {
    let abs = std::path::absolute(audit_db).unwrap_or_else(|_| audit_db.to_path_buf());
    // Opening the database can already initialise or migrate it. Check the entry
    // itself first so a link left behind by a broker VM cannot redirect those
    // writes before the directory scan.
    let metadata = match std::fs::symlink_metadata(&abs) {
        Ok(metadata) => metadata,
        Err(source) if source.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(source) => {
            return Err(AuditDirNotDedicated::Io {
                audit_dir: abs.parent().unwrap_or(&abs).to_path_buf(),
                source,
            });
        }
    };
    if !metadata.is_file() || !has_single_link(&metadata) {
        return Err(AuditDirNotDedicated::NotRegularFile { path: abs });
    }
    Ok(())
}

/// Check the directory a broker VM will mount. It may contain only the audit
/// database and SQLite's `-wal`, `-shm` and `-journal` files. Each must be a
/// regular file with a single link. A missing directory passes. Other read errors
/// prevent the mount.
///
/// Call after opening the database and again immediately before mounting. Files
/// created after startup are visible to the guest too.
pub fn ensure_audit_dir_is_dedicated(audit_db: &Path) -> Result<(), AuditDirNotDedicated> {
    let abs = std::path::absolute(audit_db).unwrap_or_else(|_| audit_db.to_path_buf());
    let Some(parent) = abs.parent() else {
        return Ok(());
    };
    // Resolve the parent as virtiofs will. Resolving the database first could
    // follow a final symlink into a different directory from the mount.
    let mount_dir = match parent.canonicalize() {
        Ok(dir) => dir,
        Err(source) if source.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(source) => {
            return Err(AuditDirNotDedicated::Io {
                audit_dir: parent.to_path_buf(),
                source,
            });
        }
    };
    // Identify the database by device and inode so a case difference between the
    // configured path and the directory entry does not hide it.
    let configured_basename = abs.file_name().map(|n| n.to_os_string());
    let db_identity = std::fs::metadata(&abs).ok().map(|m| file_identity(&m));

    // Collect the entries before checking names. A sidecar may appear before the
    // database in the directory listing.
    let read = match std::fs::read_dir(&mount_dir) {
        Ok(read) => read,
        Err(source) if source.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(source) => {
            return Err(AuditDirNotDedicated::Io {
                audit_dir: mount_dir,
                source,
            });
        }
    };
    let mut files = Vec::new();
    for entry in read {
        let entry = match entry {
            Ok(entry) => entry,
            // A concurrent audit writer can delete a transient sidecar mid-scan;
            // an entry that vanished is not exposed, so treat it as transient.
            Err(source) if source.kind() == std::io::ErrorKind::NotFound => continue,
            Err(source) => {
                return Err(AuditDirNotDedicated::Io {
                    audit_dir: mount_dir.clone(),
                    source,
                });
            }
        };
        let io = |source| AuditDirNotDedicated::Io {
            audit_dir: mount_dir.clone(),
            source,
        };
        // `file_type` does not follow symlinks, so a symlink is not `is_file`.
        let file_type = match entry.file_type() {
            Ok(file_type) => file_type,
            Err(source) if source.kind() == std::io::ErrorKind::NotFound => continue,
            Err(source) => return Err(io(source)),
        };
        if !file_type.is_file() {
            return Err(AuditDirNotDedicated::Foreign {
                audit_dir: mount_dir.clone(),
                foreign: entry.path(),
            });
        }
        let metadata = match entry.metadata() {
            Ok(metadata) => metadata,
            Err(source) if source.kind() == std::io::ErrorKind::NotFound => continue,
            Err(source) => return Err(io(source)),
        };
        files.push((entry, metadata));
    }

    // SQLite creates sidecars using the name it opened, but an existing sidecar can
    // retain an earlier spelling. For example, opening `audit.db` as `AUDIT.DB` on
    // a case-insensitive volume can leave `audit.db-wal` in place. Accept suffixes
    // on either spelling.
    let dirent_basename = db_identity.and_then(|id| {
        files
            .iter()
            .find(|(_, meta)| file_identity(meta) == id)
            .map(|(entry, _)| entry.file_name())
    });

    for (entry, metadata) in &files {
        let name = entry.file_name();
        let is_db = db_identity == Some(file_identity(metadata));
        let is_named_artifact = configured_basename
            .as_deref()
            .is_some_and(|base| is_audit_artifact(&name, base))
            || dirent_basename
                .as_deref()
                .is_some_and(|base| is_audit_artifact(&name, base));
        // A hard link named like a sidecar (or the DB) would alias an inode
        // elsewhere on the host that the guest could read or overwrite through
        // the read-write mount, so require a single link too.
        if (is_db || is_named_artifact) && has_single_link(metadata) {
            continue;
        }
        return Err(AuditDirNotDedicated::Foreign {
            audit_dir: mount_dir.clone(),
            foreign: entry.path(),
        });
    }
    Ok(())
}

/// Resolve the default audit path used before July 2026. Use this to detect history
/// that still needs moving to [`AUDIT_DB`](super::default_paths::AUDIT_DB).
pub fn legacy_default_audit_db_path() -> Result<PathBuf, super::BaseDirError> {
    super::default_paths::LEGACY_AUDIT_DB.resolve()
}

/// The daemon found a database at the old default path and would start with empty
/// history at the new one. It refuses to start until the operator chooses where to
/// keep that history.
///
/// With `writd` stopped, use the command shown in the error to move a regular
/// database and its SQLite sidecars. Moving only `audit.db` could lose recent
/// commits or prevent crash recovery. If the old path is a symlink, set `audit_db`
/// to the resolved database path instead. Moving a relative symlink can change its
/// target.
#[derive(Debug)]
pub struct LegacyAuditDbNotMigrated {
    /// The legacy default location that still holds the audit history.
    pub legacy: PathBuf,
    /// The new default location the daemon would otherwise create empty.
    pub new: PathBuf,
    /// Directory the recovery command creates before moving the database.
    pub new_parent: PathBuf,
}

impl std::error::Error for LegacyAuditDbNotMigrated {}

/// Wrap `s` in single quotes for safe POSIX-shell interpolation, escaping any
/// embedded single quote via the `'\''` idiom. Used so the recovery command
/// stays valid even for paths containing shell metacharacters or quotes.
fn shell_single_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

impl std::fmt::Display for LegacyAuditDbNotMigrated {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let (legacy, new) = (self.legacy.display(), self.new.display());
        // Shell-quoted forms for the copy-pasteable recovery command.
        let ql = shell_single_quote(&self.legacy.to_string_lossy());
        let qp = shell_single_quote(&self.new_parent.to_string_lossy());
        write!(
            f,
            "found a legacy audit database at {legacy}, but the default audit DB path has moved to \
             {new} (a dedicated directory the broker VM can mount read-write without exposing \
             anything else). Refusing to start with an empty audit log. To keep the existing \
             history, first stop writd AND any running broker VMs — a detached broker holds this \
             database open and its directory mounted, so moving it while live risks divergent or \
             lost writes — then move the database with its SQLite sidecars into the new directory \
             (sidecars first, the database last, so an interrupted move is re-detected rather than \
             opening a database without its recovery journal):\
             \n  (set -e; mkdir -p {qp}; for s in -wal -shm -journal ''; do [ -e {ql}\"$s\" ] && \
             mv {ql}\"$s\" {qp}/; done)\n\
             Alternatively, if the legacy directory holds nothing but the database, set `audit_db` \
             to {legacy} to keep using it in place."
        )
    }
}

/// Should startup stop for migration? Only when the operator used the default path
/// and a database exists at the old location alone. Pass the results of the
/// filesystem checks.
pub fn legacy_audit_db_needs_migration(
    used_default: bool,
    new_default_exists: bool,
    legacy_exists: bool,
) -> bool {
    used_default && !new_default_exists && legacy_exists
}

/// Check whether a directory entry exists, including a dangling symlink. A
/// temporarily missing symlink target must not make the daemon overlook an old
/// database. Return `false` for a missing entry and propagate all other I/O errors.
pub fn path_entry_present(path: &Path) -> std::io::Result<bool> {
    match std::fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(source) if source.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(source) => Err(source),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{default_paths, default_secret_store_path};
    use proptest::prelude::*;

    // `the_legacy_and_current_audit_defaults_share_a_base_directory` stood
    // here. It checked one environment — the test process's own — and could
    // not check the case it was written for, since it cannot set
    // `XDG_DATA_HOME` without racing every other test in the process. Both
    // locations are now entries in `config::default_paths`, and the property
    // `the_audit_db_locations_share_a_base_in_every_environment` quantifies
    // over environments instead.

    #[test]
    fn audit_dir_with_only_db_and_sidecars_is_dedicated() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("audit");
        std::fs::create_dir_all(&dir).unwrap();
        let db = dir.join("audit.db");
        std::fs::write(&db, b"").unwrap();
        std::fs::write(dir.join("audit.db-wal"), b"").unwrap();
        std::fs::write(dir.join("audit.db-shm"), b"").unwrap();
        std::fs::write(dir.join("audit.db-journal"), b"").unwrap();
        ensure_audit_dir_is_dedicated(&db).expect("the DB and its sidecars only is dedicated");
    }

    #[test]
    fn audit_dir_with_a_foreign_file_is_rejected() {
        // A host-control file (e.g. the config) sharing the mounted directory.
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("audit");
        std::fs::create_dir_all(&dir).unwrap();
        let db = dir.join("audit.db");
        std::fs::write(&db, b"").unwrap();
        std::fs::write(dir.join("config.json"), b"{}").unwrap();
        match ensure_audit_dir_is_dedicated(&db).expect_err("a foreign file must be rejected") {
            AuditDirNotDedicated::Foreign { foreign, .. } => {
                assert!(foreign.ends_with("config.json"))
            }
            other => panic!("unexpected error: {other:?}"),
        }
    }

    #[test]
    fn audit_dir_with_a_foreign_subdir_is_rejected() {
        // e.g. a secret store or executable directory dropped into the mount.
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("audit");
        std::fs::create_dir_all(dir.join("secrets")).unwrap();
        let db = dir.join("audit.db");
        std::fs::write(&db, b"").unwrap();
        ensure_audit_dir_is_dedicated(&db).expect_err("a foreign subdirectory must be rejected");
    }

    #[test]
    fn case_aliased_db_name_is_accepted() {
        // Regression (P2): configuring the DB under a different-cased name than
        // the on-disk entry (valid on case-insensitive filesystems) must not
        // false-reject a dedicated directory. The DB is matched by filesystem
        // identity, not by the caller's spelling. A no-op on case-sensitive
        // filesystems, where `AUDIT.DB` is simply a different, absent file.
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("audit");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("audit.db"), b"").unwrap();
        let aliased = dir.join("AUDIT.DB");
        if !aliased.exists() {
            return; // case-sensitive filesystem: nothing to test.
        }
        ensure_audit_dir_is_dedicated(&aliased)
            .expect("a case-aliased DB name in a dedicated directory must be accepted");
    }

    #[test]
    fn case_aliased_sidecar_is_accepted() {
        // Regression (P2): SQLite names sidecars after the path it was opened
        // with, so a DB configured as `AUDIT.DB` yields `AUDIT.DB-journal`. That
        // must be accepted even though the DB entry is on-disk `audit.db`. A
        // no-op on case-sensitive filesystems.
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("audit");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("audit.db"), b"").unwrap();
        let aliased_db = dir.join("AUDIT.DB");
        if !aliased_db.exists() {
            return; // case-sensitive filesystem: nothing to test.
        }
        std::fs::write(dir.join("AUDIT.DB-journal"), b"").unwrap();
        ensure_audit_dir_is_dedicated(&aliased_db)
            .expect("a sidecar named after the configured (aliased) DB path must be accepted");
    }

    #[test]
    fn persistent_sidecar_keeps_original_casing_after_config_alias() {
        // Regression (P2): a DB created as `audit.db` (leaving `audit.db-wal`),
        // then reconfigured as `AUDIT.DB`, keeps the on-disk `audit.db-wal`
        // spelling; SQLite opens it through the aliased path. It must be accepted
        // against the DB entry's own basename. No-op on case-sensitive systems.
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("audit");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("audit.db"), b"").unwrap();
        std::fs::write(dir.join("audit.db-wal"), b"").unwrap();
        let aliased_db = dir.join("AUDIT.DB");
        if !aliased_db.exists() {
            return; // case-sensitive filesystem: nothing to test.
        }
        ensure_audit_dir_is_dedicated(&aliased_db)
            .expect("a persistent lowercase sidecar must be accepted under an aliased config");
    }

    #[test]
    fn regular_audit_db_entry_passes_preflight() {
        let tmp = tempfile::tempdir().unwrap();
        let db = tmp.path().join("audit.db");
        std::fs::write(&db, b"").unwrap();
        ensure_audit_db_entry_is_regular_file(&db).expect("a plain regular DB file is fine");
    }

    #[test]
    fn absent_audit_db_entry_passes_preflight() {
        let tmp = tempfile::tempdir().unwrap();
        ensure_audit_db_entry_is_regular_file(&tmp.path().join("audit.db"))
            .expect("a not-yet-created DB is created as a regular file by open");
    }

    #[cfg(unix)]
    #[test]
    fn symlinked_audit_db_entry_is_rejected_by_preflight() {
        // A symlink planted at the DB path (e.g. by a compromised broker VM) must
        // be rejected before `AuditLog::open` follows it to an unintended target.
        use std::os::unix::fs::symlink;
        let tmp = tempfile::tempdir().unwrap();
        let target = tmp.path().join("elsewhere.db");
        std::fs::write(&target, b"").unwrap();
        let link = tmp.path().join("audit.db");
        symlink(&target, &link).unwrap();
        match ensure_audit_db_entry_is_regular_file(&link)
            .expect_err("a symlinked DB path must be rejected")
        {
            AuditDirNotDedicated::NotRegularFile { path } => assert!(path.ends_with("audit.db")),
            other => panic!("unexpected error: {other:?}"),
        }
    }

    #[cfg(unix)]
    #[test]
    fn hard_linked_audit_db_entry_is_rejected_by_preflight() {
        let tmp = tempfile::tempdir().unwrap();
        let external = tmp.path().join("external");
        std::fs::write(&external, b"").unwrap();
        let db = tmp.path().join("audit.db");
        std::fs::hard_link(&external, &db).unwrap();
        ensure_audit_db_entry_is_regular_file(&db)
            .expect_err("a hard-linked DB path must be rejected");
    }

    #[test]
    fn audit_dir_not_yet_created_is_not_a_violation() {
        let tmp = tempfile::tempdir().unwrap();
        let db = tmp.path().join("audit").join("audit.db"); // dir absent
        ensure_audit_dir_is_dedicated(&db).expect("a not-yet-created audit dir is not a violation");
    }

    #[test]
    fn shell_single_quote_escapes_embedded_quotes() {
        assert_eq!(shell_single_quote("plain"), "'plain'");
        assert_eq!(shell_single_quote("a b"), "'a b'");
        // An embedded single quote closes, escapes, and reopens.
        assert_eq!(shell_single_quote("it's"), "'it'\\''s'");
    }

    #[cfg(unix)]
    #[test]
    fn path_entry_present_detects_a_dangling_symlink() {
        use std::os::unix::fs::symlink;
        let tmp = tempfile::tempdir().unwrap();
        let missing = tmp.path().join("missing");
        assert!(!path_entry_present(&missing).unwrap());
        let dangling = tmp.path().join("dangling");
        symlink(tmp.path().join("no-such-target"), &dangling).unwrap();
        // `try_exists` would follow the link and report absent; we must detect it.
        assert!(!dangling.try_exists().unwrap());
        assert!(path_entry_present(&dangling).unwrap());
    }

    #[test]
    fn legacy_audit_db_migration_truth_table() {
        // Refuse only when the default was used, the new DB is absent, and a
        // legacy DB is present.
        assert!(legacy_audit_db_needs_migration(true, false, true));
        assert!(!legacy_audit_db_needs_migration(false, false, true)); // explicit path chosen
        assert!(!legacy_audit_db_needs_migration(true, true, true)); // already on the new path
        assert!(!legacy_audit_db_needs_migration(true, false, false)); // fresh install
    }

    #[test]
    fn legacy_default_audit_db_path_differs_from_new_default() {
        // The legacy detector must point at the old sibling location, not the new
        // dedicated dir, or it could never fire; the new default is that legacy
        // dir's `audit/` subdirectory.
        let legacy = legacy_default_audit_db_path().expect("the test env has HOME");
        let current = default_paths::AUDIT_DB
            .resolve()
            .expect("the test env has HOME");
        assert_ne!(legacy, current);
        assert_eq!(
            current.parent().unwrap().parent().unwrap(),
            legacy.parent().unwrap(),
        );
    }

    #[test]
    fn default_secret_store_is_not_inside_the_default_audit_dir() {
        // Regression (P1): the broker VM read-write-mounts the audit DB's
        // directory, so the default secret store must not live inside it. Fails
        // on the pre-fix default (audit.db a sibling of secrets/ under writ/).
        let audit_db = default_paths::AUDIT_DB
            .resolve()
            .expect("the test env has HOME");
        let audit_dir = audit_db.parent().unwrap().to_path_buf();
        let secrets = default_secret_store_path().expect("the test env has HOME");
        assert!(
            !secrets.starts_with(&audit_dir),
            "default secret store {secrets:?} must not be inside the default audit dir {audit_dir:?}",
        );
    }

    #[cfg(unix)]
    #[test]
    fn audit_dir_with_a_symlink_entry_is_rejected() {
        // A symlink inside the mount is guest-retargetable whatever it points at.
        use std::os::unix::fs::symlink;
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("audit");
        std::fs::create_dir_all(&dir).unwrap();
        let db = dir.join("audit.db");
        std::fs::write(&db, b"").unwrap();
        symlink(tmp.path().join("elsewhere"), dir.join("link")).unwrap();
        ensure_audit_dir_is_dedicated(&db).expect_err("a symlink entry must be rejected");
    }

    #[cfg(unix)]
    #[test]
    fn symlinked_db_whose_mount_exposes_siblings_is_rejected() {
        // `resolve_broker_audit_paths` mounts the DB's *lexical* parent. If the
        // DB is a symlink into a subdir, the mount still exposes that parent and
        // its siblings; the symlink entry (not a regular file) is rejected.
        use std::os::unix::fs::symlink;
        let tmp = tempfile::tempdir().unwrap();
        let shared = tmp.path().join("shared");
        let real = shared.join("real");
        std::fs::create_dir_all(&real).unwrap();
        std::fs::write(real.join("audit.db"), b"").unwrap();
        std::fs::create_dir_all(shared.join("secrets")).unwrap();
        let db_link = shared.join("audit.db");
        symlink(real.join("audit.db"), &db_link).unwrap();
        ensure_audit_dir_is_dedicated(&db_link)
            .expect_err("a symlinked DB whose mount exposes sibling dirs must be rejected");
    }

    #[test]
    fn directory_named_like_a_sidecar_is_rejected() {
        // A non-file object using a sidecar name (e.g. a secret store at
        // `<audit>/audit.db-wal/…`) must not be accepted on the name alone.
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("audit");
        std::fs::create_dir_all(dir.join("audit.db-wal")).unwrap(); // a directory
        std::fs::write(dir.join("audit.db"), b"").unwrap();
        ensure_audit_dir_is_dedicated(&dir.join("audit.db"))
            .expect_err("a directory named like a sidecar must be rejected");
    }

    #[cfg(unix)]
    #[test]
    fn hard_linked_sidecar_is_rejected() {
        // A sidecar-named entry that is a hard link aliases an inode elsewhere;
        // the guest could overwrite that external file through the mount.
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("audit");
        std::fs::create_dir_all(&dir).unwrap();
        let db = dir.join("audit.db");
        std::fs::write(&db, b"").unwrap();
        let external = tmp.path().join("external-secret");
        std::fs::write(&external, b"secret").unwrap();
        std::fs::hard_link(&external, dir.join("audit.db-wal")).unwrap();
        ensure_audit_dir_is_dedicated(&db)
            .expect_err("a hard-linked sidecar aliasing an external inode must be rejected");
    }

    #[test]
    fn audit_dir_with_prefix_sharing_file_is_rejected() {
        // A file that merely shares the DB prefix (e.g. a spawn_command named
        // `audit.db-helper`) is not a sidecar and must be rejected.
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("audit");
        std::fs::create_dir_all(&dir).unwrap();
        let db = dir.join("audit.db");
        std::fs::write(&db, b"").unwrap();
        std::fs::write(dir.join("audit.db-helper"), b"").unwrap();
        ensure_audit_dir_is_dedicated(&db)
            .expect_err("a prefix-sharing non-sidecar file must be rejected");
    }

    proptest! {
        /// A directory containing the DB plus arbitrary extra entries is
        /// dedicated iff every extra entry is a recognised SQLite sidecar.
        #[test]
        fn dedicated_iff_only_db_and_sidecars(
            extras in proptest::collection::vec("[a-z][a-z0-9.-]{0,10}", 0..5),
        ) {
            let tmp = tempfile::tempdir().unwrap();
            let dir = tmp.path().join("audit");
            std::fs::create_dir_all(&dir).unwrap();
            let db = dir.join("audit.db");
            std::fs::write(&db, b"").unwrap();
            const ALLOWED: [&str; 4] =
                ["audit.db", "audit.db-wal", "audit.db-shm", "audit.db-journal"];
            let mut any_foreign = false;
            for name in &extras {
                if name == "audit.db" {
                    continue; // the DB itself, already present
                }
                std::fs::write(dir.join(name), b"").unwrap();
                if !ALLOWED.contains(&name.as_str()) {
                    any_foreign = true;
                }
            }
            prop_assert_eq!(ensure_audit_dir_is_dedicated(&db).is_err(), any_foreign);
        }
    }
}
