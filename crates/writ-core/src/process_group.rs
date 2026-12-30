//! Stop the process group created for a child and its helpers.
//!
//! Keep the group leader unreaped until the last signal has been sent. Reaping the
//! leader frees its process ID for reuse. A later signal to that group ID could
//! reach unrelated processes.
//!
//! For example, to clean up helpers when a child finishes, wait for its exit with
//! `wait_for_pid_without_reaping`, call `sweep_process_group` and only then call
//! `Child::wait` to collect the exit status.

/// Convert the leader's process ID to the type used by `killpg`. Returns `None` if
/// the ID cannot be represented.
#[cfg(unix)]
pub fn process_group_id(pid: u32) -> Option<libc::pid_t> {
    pid.try_into().ok()
}

/// Check whether a child has exited without blocking or collecting its status. Even
/// if this returns `true`, wait to reap the child until you have finished
/// signalling its group.
#[cfg(unix)]
pub fn pid_has_exited_without_reaping(pid: libc::pid_t) -> std::io::Result<bool> {
    let mut status = std::mem::MaybeUninit::<libc::siginfo_t>::zeroed();
    // SAFETY: `waitid` writes only through the out-pointer, which points at a
    // zeroed `siginfo_t` that outlives the call. `WNOWAIT` leaves the child
    // unreaped; `WNOHANG` makes the call non-blocking.
    let result = unsafe {
        libc::waitid(
            libc::P_PID,
            pid as libc::id_t,
            status.as_mut_ptr(),
            libc::WEXITED | libc::WNOHANG | libc::WNOWAIT,
        )
    };
    if result == -1 {
        return Err(std::io::Error::last_os_error());
    }

    // SAFETY: `waitid` returned success, so it initialised the struct. The
    // zeroing above is what makes `si_pid == 0` readable as "no state change",
    // which is how `WNOHANG` reports "not yet".
    let status = unsafe { status.assume_init() };
    let observed_pid = unsafe { status.si_pid() };
    Ok(observed_pid != 0)
}

/// Wait for the child to exit, leaving its status available while you finish
/// signalling the group. This blocks and retries if interrupted by a signal. For a
/// nonblocking check, use [`pid_has_exited_without_reaping`].
#[cfg(unix)]
pub fn wait_for_pid_without_reaping(pid: libc::pid_t) -> std::io::Result<()> {
    loop {
        let mut status = std::mem::MaybeUninit::<libc::siginfo_t>::zeroed();
        // SAFETY: `waitid` writes only through the out-pointer, which points at
        // a zeroed `siginfo_t` that outlives the call. `WNOWAIT` leaves the
        // child unreaped; without `WNOHANG` the call blocks until it exits.
        let result = unsafe {
            libc::waitid(
                libc::P_PID,
                pid as libc::id_t,
                status.as_mut_ptr(),
                libc::WEXITED | libc::WNOWAIT,
            )
        };
        if result == 0 {
            return Ok(());
        }
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() != Some(libc::EINTR) {
            return Err(err);
        }
    }
}

// Wait briefly for a child that was being forked during the first signal to join
// the group. In 80 Darwin trials a single signal missed descendants 32 times. A
// second signal after 2 ms missed none. Allow a longer final interval for a busy
// machine.
#[cfg(unix)]
const SWEEP_RETRY_DELAYS: [std::time::Duration; 2] = [
    std::time::Duration::from_millis(2),
    std::time::Duration::from_millis(10),
];

/// Send `SIGKILL` to a group you created, then repeat twice to catch descendants
/// that were starting when the first signal went out. Keep the leader unreaped
/// until this call returns.
///
/// This blocks between signals and reports the result of the first
/// [`kill_process_group`] call. Use that function directly if you cannot block.
///
/// A descendant can still escape the final signal and keep a pipe open. Set a
/// separate deadline for draining the child's output.
#[cfg(unix)]
pub fn sweep_process_group(pgid: libc::pid_t, empty_group_is_benign: bool) -> std::io::Result<()> {
    let first = kill_process_group(pgid, empty_group_is_benign);
    // A member may fork after the kernel has passed it. The new child inherits the
    // group ID and any open pipes but misses the signal. An empty group on a later
    // pass is expected.
    for delay in SWEEP_RETRY_DELAYS {
        std::thread::sleep(delay);
        let _ = kill_process_group(pgid, true);
    }
    first
}

/// Send `SIGKILL` once to a group you created. Keep the group leader unreaped
/// throughout the call so its ID cannot be reused.
///
/// A missing group (`ESRCH`) counts as success. macOS can also return `EPERM` when
/// every member has exited. Set `empty_group_is_benign` only when you can rule out
/// a genuine permission error, for example when a child you control may have just
/// exited at its deadline.
#[cfg(unix)]
pub fn kill_process_group(pgid: libc::pid_t, empty_group_is_benign: bool) -> std::io::Result<()> {
    // The child was spawned with process_group(0), making its pid the process
    // group id inherited by any ordinary helpers it starts.
    //
    // SAFETY: `killpg` takes no pointers and has no memory effects.
    if unsafe { libc::killpg(pgid, libc::SIGKILL) } == 0 {
        return Ok(());
    }
    let source = std::io::Error::last_os_error();
    match source.raw_os_error() {
        Some(libc::ESRCH) => Ok(()),
        Some(libc::EPERM) if empty_group_is_benign => Ok(()),
        _ => Err(source),
    }
}
