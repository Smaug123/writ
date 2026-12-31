//! Create directories and files that only the owner can access. The directory
//! helpers use mode `0700` and the file helpers use `0600`. These operations block,
//! so consider `spawn_blocking` on an async runtime.
//!
//! Use trusted paths. When reusing a directory or file, some helpers change
//! permissions on the existing path. Use [`create_dir_0700`] or [`create_new_0600`]
//! if an existing entry should be an error.

use std::fs::{self, File, OpenOptions, Permissions};
use std::io;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::Path;

// Request private permissions at creation. Another user could open a file created
// with looser permissions and keep the descriptor after chmod. Set the mode again
// afterwards because umask can remove permissions the owner needs.
const DIR_MODE: u32 = 0o700;
const FILE_MODE: u32 = 0o600;

/// Create a directory with mode `0700`. If anything already exists at `path`,
/// return [`io::ErrorKind::AlreadyExists`]. If setting the final permissions fails,
/// try to remove the new directory before returning the error.
pub fn create_dir_0700(path: &Path) -> io::Result<()> {
    fs::DirBuilder::new().mode(DIR_MODE).create(path)?;
    if let Err(err) = fs::set_permissions(path, Permissions::from_mode(DIR_MODE)) {
        let _ = fs::remove_dir(path);
        return Err(err);
    }
    Ok(())
}

/// Create missing directories along `path`, requesting mode `0700` for each. Set
/// the final directory to exactly `0700`, even if it already existed. Existing
/// parents keep their permissions.
pub fn create_dir_all_0700(path: &Path) -> io::Result<()> {
    fs::DirBuilder::new()
        .recursive(true)
        .mode(DIR_MODE)
        .create(path)?;
    fs::set_permissions(path, Permissions::from_mode(DIR_MODE))
}

/// Create one directory or set the existing entry's permissions to `0700`. Use this
/// when several callers share the directory and its parent already exists. The
/// caller must ensure that any existing entry is the intended directory.
pub fn ensure_dir_0700(path: &Path) -> io::Result<()> {
    match create_dir_0700(path) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {
            fs::set_permissions(path, Permissions::from_mode(DIR_MODE))
        }
        Err(err) => Err(err),
    }
}

/// Create a file with mode `0600` and return it open for writing. Returns
/// [`io::ErrorKind::AlreadyExists`] if anything is already at `path`.
pub fn create_new_0600(path: &Path) -> io::Result<File> {
    let file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(FILE_MODE)
        .open(path)?;
    file.set_permissions(Permissions::from_mode(FILE_MODE))?;
    Ok(file)
}

/// Create a new file with mode `0600`, write `contents` and sync the file before
/// returning. An existing entry is an error. A failed write can leave a partial
/// file.
pub fn write_new_0600(path: &Path, contents: &[u8]) -> io::Result<()> {
    use std::io::Write as _;
    let mut file = create_new_0600(path)?;
    file.write_all(contents)?;
    file.sync_all()
}

/// Create a file with mode `0600` that holds all of `contents` from the moment it
/// appears at `path`. If the process dies partway through, there is either no file
/// at `path` or a complete one, so the caller can simply try again.
///
/// Returns [`io::ErrorKind::AlreadyExists`] if anything is already at `path`.
///
/// The contents are first written to a file next to `path`, whose name ends in
/// `.partial`. A crash can leave that file behind, and the next attempt removes it.
/// Two callers must not create the same `path` at the same time.
pub fn create_whole_0600(path: &Path, contents: &[u8]) -> io::Result<()> {
    use std::io::Write as _;
    create_whole_with(path, |file| file.write_all(contents))
}

fn create_whole_with(
    path: &Path,
    write: impl FnOnce(&mut File) -> io::Result<()>,
) -> io::Result<()> {
    let mut partial = path.as_os_str().to_owned();
    partial.push(".partial");
    let partial = Path::new(&partial);

    // Delete an old partial file. Don't truncate it. If the last attempt died just
    // after `hard_link`, it is the same file as the one at `path`.
    remove_file_if_present(partial)?;
    // `hard_link` checks this too. Checking first means that repeating a finished
    // write doesn't need space for a second copy.
    if fs::symlink_metadata(path).is_ok() {
        return Err(io::ErrorKind::AlreadyExists.into());
    }
    let mut file = create_new_0600(partial)?;
    write(&mut file)?;
    file.sync_all()?;

    // Unlike a rename, this fails if there is already a file at `path`.
    let linked = fs::hard_link(partial, path);
    remove_file_if_present(partial)?;
    linked?;

    let parent = path.parent().filter(|dir| !dir.as_os_str().is_empty());
    File::open(parent.unwrap_or(Path::new(".")))?.sync_all()
}

fn remove_file_if_present(path: &Path) -> io::Result<()> {
    match fs::remove_file(path) {
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
        result => result,
    }
}

/// Create or truncate a file, set its mode to `0600` and write `contents`. For
/// example, a retried launch can replace an earlier token. This does not sync the
/// file.
pub fn write_0600(path: &Path, contents: &[u8]) -> io::Result<()> {
    use std::io::Write as _;
    let mut file = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(FILE_MODE)
        .open(path)?;
    file.set_permissions(Permissions::from_mode(FILE_MODE))?;
    file.write_all(contents)
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    fn mode_of(path: &Path) -> u32 {
        fs::metadata(path).unwrap().permissions().mode() & 0o777
    }

    proptest! {
        /// Whatever a directory's mode was before, every directory helper
        /// leaves it at exactly 0700; the exclusive one refuses to touch an
        /// existing directory at all.
        #[test]
        fn directory_helpers_leave_exactly_0700(prior in 0u32..=0o777) {
            let tmp = tempfile::tempdir().unwrap();

            let fresh = tmp.path().join("fresh");
            create_dir_0700(&fresh).unwrap();
            prop_assert_eq!(mode_of(&fresh), 0o700);
            prop_assert_eq!(
                create_dir_0700(&fresh).unwrap_err().kind(),
                io::ErrorKind::AlreadyExists
            );

            let nested = tmp.path().join("a").join("b").join("c");
            create_dir_all_0700(&nested).unwrap();
            prop_assert_eq!(mode_of(&nested), 0o700);
            prop_assert!(create_dir_all_0700(&nested).is_ok(), "create_dir_all is idempotent");

            let existing = tmp.path().join("existing");
            fs::create_dir(&existing).unwrap();
            fs::set_permissions(&existing, Permissions::from_mode(prior)).unwrap();
            ensure_dir_0700(&existing).unwrap();
            prop_assert_eq!(mode_of(&existing), 0o700);
            let absent = tmp.path().join("absent");
            ensure_dir_0700(&absent).unwrap();
            prop_assert_eq!(mode_of(&absent), 0o700);
        }

        /// The file helpers round-trip arbitrary bytes at exactly 0600;
        /// `write_new_0600` refuses an existing file, `write_0600` replaces
        /// its contents and tightens its mode.
        #[test]
        fn file_helpers_leave_exactly_0600(
            first in proptest::collection::vec(any::<u8>(), 0..512),
            second in proptest::collection::vec(any::<u8>(), 0..512),
            prior in 0u32..=0o777,
        ) {
            let tmp = tempfile::tempdir().unwrap();

            let fresh = tmp.path().join("fresh");
            write_new_0600(&fresh, &first).unwrap();
            prop_assert_eq!(mode_of(&fresh), 0o600);
            prop_assert_eq!(fs::read(&fresh).unwrap(), first.clone());
            prop_assert_eq!(
                write_new_0600(&fresh, &second).unwrap_err().kind(),
                io::ErrorKind::AlreadyExists
            );
            prop_assert_eq!(fs::read(&fresh).unwrap(), first.clone(), "a refused write changes nothing");

            let handle = tmp.path().join("handle");
            drop(create_new_0600(&handle).unwrap());
            prop_assert_eq!(mode_of(&handle), 0o600);

            let rewritten = tmp.path().join("rewritten");
            fs::write(&rewritten, &first).unwrap();
            fs::set_permissions(&rewritten, Permissions::from_mode(prior | 0o600)).unwrap();
            write_0600(&rewritten, &second).unwrap();
            prop_assert_eq!(mode_of(&rewritten), 0o600);
            prop_assert_eq!(fs::read(&rewritten).unwrap(), second.clone());
        }
    }

    /// Everything that [`create_whole_0600`] can leave behind when it dies.
    #[derive(Clone, Copy, Debug)]
    enum Crash {
        /// It had written this much of the contents.
        WhileWriting(prop::sample::Index),
        /// The complete file was in place, but the partial one was still there.
        BeforeCleaningUp,
    }

    proptest! {
        /// Whenever the process dies, there is no incomplete file at `path`, and
        /// trying again works.
        #[test]
        fn a_whole_file_survives_a_crash_at_any_point(
            contents in proptest::collection::vec(any::<u8>(), 0..512),
            crashes in proptest::collection::vec(
                prop_oneof![
                    any::<prop::sample::Index>().prop_map(Crash::WhileWriting),
                    Just(Crash::BeforeCleaningUp),
                ],
                0..4,
            ),
        ) {
            use std::io::Write as _;
            let tmp = tempfile::tempdir().unwrap();
            let path = tmp.path().join("whole");
            let partial = tmp.path().join("whole.partial");

            for crash in crashes {
                match crash {
                    Crash::WhileWriting(at) => {
                        let written = &contents[..at.index(contents.len() + 1)];
                        create_whole_with(&path, |file| {
                            file.write_all(written)?;
                            Err(io::Error::other("the process died"))
                        })
                        .unwrap_err();
                    }
                    Crash::BeforeCleaningUp => {
                        if !path.exists() {
                            create_whole_0600(&path, &contents).unwrap();
                        }
                        let _ = fs::remove_file(&partial);
                        fs::hard_link(&path, &partial).unwrap();
                    }
                }
                if path.exists() {
                    prop_assert_eq!(fs::read(&path).unwrap(), contents.clone());
                }
            }

            match create_whole_0600(&path, &contents) {
                Ok(()) => {}
                Err(err) => prop_assert_eq!(err.kind(), io::ErrorKind::AlreadyExists),
            }
            prop_assert_eq!(fs::read(&path).unwrap(), contents);
            prop_assert_eq!(mode_of(&path), 0o600);
            prop_assert!(!partial.exists());
        }

        /// A second file never replaces the first.
        #[test]
        fn a_whole_file_is_never_replaced(
            first in proptest::collection::vec(any::<u8>(), 0..64),
            second in proptest::collection::vec(any::<u8>(), 0..64),
        ) {
            let tmp = tempfile::tempdir().unwrap();
            let path = tmp.path().join("whole");
            create_whole_0600(&path, &first).unwrap();
            let refused = create_whole_with(&path, |_| panic!("no need to write {second:?}"));
            prop_assert_eq!(refused.unwrap_err().kind(), io::ErrorKind::AlreadyExists);
            prop_assert_eq!(fs::read(&path).unwrap(), first);
        }
    }

    /// A chmod failure after the `mkdir` unwinds the directory, so the next
    /// attempt is not refused as a duplicate. Forced by creating the leaf
    /// inside a parent the caller cannot write to after the fact is not
    /// possible for the owner, so this pins the shape with the one failure a
    /// test can provoke: the leaf is a file, not a directory, and the chmod
    /// step is never reached.
    #[test]
    fn create_dir_refuses_a_file_at_the_path() {
        let tmp = tempfile::tempdir().unwrap();
        let file = tmp.path().join("file");
        fs::write(&file, b"x").unwrap();
        assert_eq!(
            create_dir_0700(&file).unwrap_err().kind(),
            io::ErrorKind::AlreadyExists
        );
        assert!(file.is_file(), "the file is left alone");
    }
}
