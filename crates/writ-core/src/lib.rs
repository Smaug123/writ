//! The types and utilities shared by Writ's broker, agent clients and tools.
//!
//! Start with [`core`] for sessions, capability requests and the grants they
//! produce. [`byte_size`] and [`path_shape`] help check configuration before use.
//! To run Git in a repository that Writ manages, configure the command with
//! [`git_env::apply_clean_git_config`] before passing it to [`process_spawn`].
//!
//! [`telemetry`] writes operational diagnostics. The broker keeps the record of
//! grants and proxy decisions separately in its audit log.

pub mod bearer;
pub mod byte_size;
pub mod core;
pub mod git_env;
pub mod path_shape;
pub mod private_fs;
pub mod process_group;
pub mod process_spawn;
pub mod telemetry;
#[cfg(any(test, feature = "test-support"))]
pub mod test_support;
pub mod validated_string;

#[doc(hidden)]
pub use serde as __serde;
#[doc(hidden)]
pub use uuid as __uuid;
