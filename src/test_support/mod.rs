//! Set up a local broker, Git repository or sample request for a test. Downstream
//! tests can enable the `test-support` feature to use these helpers.

mod broker;
mod fixtures;
mod git;
mod sample;
mod secret;

pub use broker::{
    GITHUB_APP_SECRET, SpawnedBroker, broker_state, cat_run_agent_spawn, claude_broker_state,
    github_app,
};
pub use fixtures::*;
pub use git::{commit_empty, commit_merge, git_stdout, init_test_repo, rev_parse, run_git};
pub use sample::{
    sample_branch, sample_clone_repo, sample_identity, sample_object_id, sample_push_metadata,
    sample_repo, sample_signature,
};
pub use secret::InMemorySecretStore;
pub use writ_core::test_support::{
    find_in_path, required_tool, required_tool_any, shell_quote_path, shell_single_quote,
    write_executable_script,
};
