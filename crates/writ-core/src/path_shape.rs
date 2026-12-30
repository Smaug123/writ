//! Check paths in configuration files before accessing the filesystem. The daemon
//! runs from `/`, so a directory written as a relative path could resolve somewhere
//! the author never intended.

use std::path::{Path, PathBuf};

/// Which path setting was empty or relative.
#[derive(Debug, thiserror::Error, Eq, PartialEq)]
pub enum PathShapeError {
    #[error("{field} path must not be empty")]
    Empty { field: &'static str },
    #[error("{field} path must be absolute: {path:?}")]
    Relative { field: &'static str, path: PathBuf },
}

/// Reject an empty setting and name `field` in the error. Use this for a program
/// such as `git` that can be found through `PATH`.
pub fn require_non_empty(field: &'static str, path: &Path) -> Result<(), PathShapeError> {
    if path.as_os_str().is_empty() {
        return Err(PathShapeError::Empty { field });
    }
    Ok(())
}

/// Require a nonempty absolute path, naming `field` in the error. This does not
/// check whether the path exists.
pub fn require_absolute(field: &'static str, path: &Path) -> Result<(), PathShapeError> {
    require_non_empty(field, path)?;
    if !path.is_absolute() {
        return Err(PathShapeError::Relative {
            field,
            path: path.to_path_buf(),
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    proptest! {
        /// Exactly the non-empty absolute paths are accepted; an empty path
        /// is `Empty`, and any other relative path comes back in `Relative`
        /// unchanged so the message can show it.
        #[test]
        fn accepts_exactly_the_non_empty_absolute_paths(
            raw in prop_oneof![Just(String::new()), "/?[a-z./ -]{0,24}", any::<String>()],
        ) {
            let path = Path::new(&raw);
            let expected = if raw.is_empty() {
                Err(PathShapeError::Empty { field: "key" })
            } else if !path.is_absolute() {
                Err(PathShapeError::Relative { field: "key", path: path.to_path_buf() })
            } else {
                Ok(())
            };
            prop_assert_eq!(require_absolute("key", path), expected);
        }
    }
}
