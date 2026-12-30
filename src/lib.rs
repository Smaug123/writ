//! Request a short-lived GitHub credential, run a coding agent or inspect a record
//! of what the broker authorised.
//!
//! On the host, `writd` applies the configured policy and records each credential
//! request in the audit log. A guest in a managed VM uses `writ-vm` to ask the
//! broker to act on its behalf. For example, the guest can stage a proposed Git
//! push for approval on the host.
//!
//! The default `host` feature includes the daemon and its Unix socket client. To
//! build just the guest client, use `--no-default-features --features vm-client`.
//! See `docs/design/architecture.md` for a guide to the modules.

pub use writ_agent_run as agent_run;
#[cfg(feature = "host")]
pub mod agent_run_envelope;
// Both the guest test binary and the host verifier construct these claims.
// The guest builds without the host feature.
pub mod agent_vm_claim;
#[cfg(feature = "host")]
pub mod agent_vm_daemon;
#[cfg(feature = "host")]
pub mod agent_vm_firewall;
#[cfg(feature = "host")]
pub mod agent_vm_guest_log;
#[cfg(feature = "host")]
pub mod agent_vm_lifecycle;
#[cfg(feature = "host")]
pub mod agent_vm_locked_admission;
#[cfg(feature = "host")]
pub mod agent_vm_locked_lifecycle;
#[cfg(feature = "host")]
pub mod agent_vm_locked_session;
#[cfg(feature = "host")]
pub mod agent_vm_locked_start;
#[cfg(feature = "host")]
pub mod agent_vm_pf_helper_policy;
#[cfg(feature = "host")]
pub mod agent_vm_pf_helper_protocol;
#[cfg(feature = "host")]
pub mod agent_vm_probe;
#[cfg(feature = "host")]
pub mod agent_vm_proof;
#[cfg(feature = "host")]
pub use writ_audit as audit;
#[cfg(feature = "host")]
pub(crate) use writ_core::bearer;
#[cfg(feature = "host")]
pub mod boot_reconcile;
#[cfg(feature = "host")]
pub mod broker_entrypoint;
#[cfg(feature = "host")]
pub mod broker_log_forwarder;
#[cfg(feature = "host")]
pub mod broker_protocol;
#[cfg(feature = "host")]
pub mod broker_session;
#[cfg(feature = "host")]
pub mod broker_vm;
#[cfg(feature = "host")]
pub mod broker_vm_runner;
#[cfg(feature = "host")]
pub(crate) mod clean_git;
/// Match this error to find out why a local Git command failed.
#[cfg(feature = "host")]
pub use clean_git::CleanGitError;
#[cfg(feature = "host")]
pub mod cli;
#[cfg(feature = "host")]
pub mod config;
pub use writ_core::core;
pub use writ_core::uuid_id;
#[cfg(feature = "host")]
pub mod commit_publisher;
#[cfg(feature = "host")]
pub(crate) mod crash_point;
#[cfg(all(test, feature = "host"))]
pub(crate) mod fake_github;
#[cfg(all(test, feature = "host"))]
pub(crate) mod fake_origin;
#[cfg(all(test, feature = "host"))]
pub(crate) mod flake_fixtures;
#[cfg(feature = "host")]
pub mod flake_lock;
#[cfg(feature = "host")]
pub mod flake_materialize;
#[cfg(feature = "host")]
pub mod flake_provision;
#[cfg(feature = "host")]
pub mod flake_provision_from_mirror;
#[cfg(feature = "host")]
pub mod git_commit_sign;
#[cfg(feature = "host")]
pub mod git_push_approve;
#[cfg(feature = "host")]
pub(crate) mod git_push_object_parse;
#[cfg(feature = "host")]
pub mod git_push_objects_cat_file;
#[cfg(feature = "host")]
pub mod git_push_promote;
#[cfg(feature = "host")]
pub mod git_push_review;
#[cfg(feature = "host")]
pub mod git_push_staging;
#[cfg(feature = "host")]
pub mod git_push_trailers;
#[cfg(feature = "host")]
pub mod git_push_walker;
#[cfg(feature = "host")]
pub mod github;
#[cfg(feature = "host")]
pub mod github_git_db;
#[cfg(feature = "host")]
pub mod nix_binary_cache;
#[cfg(feature = "host")]
pub mod notes_repo;
#[cfg(feature = "host")]
pub mod openai_chatgpt_auth;
#[cfg(feature = "host")]
pub mod policy;
pub use writ_core::process_spawn;
#[cfg(feature = "host")]
pub(crate) mod process_supervisor;
#[cfg(feature = "host")]
pub mod protocol;
#[cfg(feature = "host")]
pub mod run_envelope;
#[cfg(feature = "host")]
pub mod run_provenance;
#[cfg(feature = "host")]
pub mod run_verify;
#[cfg(feature = "host")]
pub mod secret;
#[cfg(feature = "host")]
pub mod server;
#[cfg(feature = "host")]
pub mod signing;
#[cfg(all(feature = "host", any(test, feature = "test-support")))]
pub mod test_support;
pub use writ_core::telemetry;
#[cfg(feature = "host")]
pub mod ui_http;
#[cfg(feature = "vm-client")]
pub use writ_vm_client as vm_client;
// Both sides must agree on the format of a Git request.
#[cfg(any(feature = "host", feature = "vm-client"))]
pub use writ_vm_git as vm_git;
#[cfg(feature = "host")]
pub mod upstream_base_url;
#[cfg(feature = "host")]
pub mod vm_git_bundle;
#[cfg(feature = "host")]
pub mod vm_git_mirror_cache;
#[cfg(feature = "host")]
pub mod vm_http;
#[cfg(feature = "host")]
pub mod writ_client;
