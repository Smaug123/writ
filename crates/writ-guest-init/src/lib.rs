//! Plan how a guest VM gives up its privileges before starting an agent, and
//! check the result from the host.
//!
//! Under `ipv4_only_locked_v1`, an initializer runs as PID 1. It starts as root
//! with the temporary capabilities in [`capability_argv`]. It prepares the
//! agent’s directories, disables IPv6 and gives up its privileges. The
//! [`handoff`] module describes these steps and lets you simulate them without
//! starting a VM.
//!
//! PID 1 writes a [`record::GuestInitRecord`] to stdout. A ready record means the
//! host can check [`proc_status::LockedAwaitingRelease`] before sending
//! `SIGUSR1`. The initializer blocks that signal while waiting. It unblocks it
//! before replacing itself with the workload, whose status should then pass
//! [`proc_status::LockedReleased`].
//!
//! The library describes and checks this protocol. The Linux binary
//! `writ-agent-vm-guest-init` runs the steps inside the guest.

pub mod capability_argv;
pub mod handoff;
pub mod proc_status;
pub mod record;

/// The user ID the official image assigns to the workload. The host checks that
/// PID 1 has this ID before releasing it.
pub const LOCKED_UID: u32 = 1000;
/// The workload’s required group ID in the official image.
pub const LOCKED_GID: u32 = 1000;

/// Launch this executable as PID 1 in the official image. The initializer is a
/// root-owned file outside `/nix` so that the workload cannot replace it after
/// taking ownership of the Nix store.
pub const INITIALIZER_PATH: &str = "/sbin/writ-agent-vm-guest-init";
