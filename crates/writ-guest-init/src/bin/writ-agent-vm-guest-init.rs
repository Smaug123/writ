//! Start the workload as an unprivileged user inside a locked Linux VM.
//!
//! Launch `writ-agent-vm-guest-init <program> [args...]` as PID 1. It blocks
//! `SIGUSR1` and follows the plan in [`writ_guest_init::handoff`]. If a step
//! fails, it writes a single `handoff-failed` record and exits without starting
//! the program.
//!
//! After giving up its privileges, PID 1 prints `security-ready`. The host checks
//! `/proc/1/status` before sending `SIGUSR1`. PID 1 consumes this signal,
//! unblocks it and replaces itself with the requested program.
//!
//! On other operating systems this binary refuses to run.

#[cfg(target_os = "linux")]
fn main() -> std::process::ExitCode {
    linux::run()
}

#[cfg(not(target_os = "linux"))]
fn main() -> std::process::ExitCode {
    eprintln!(
        "writ-agent-vm-guest-init runs only on Linux, as the agent VM's PID 1; \
         it has no function on this platform"
    );
    std::process::ExitCode::FAILURE
}

#[cfg(target_os = "linux")]
mod linux {
    use std::io::Write;
    use std::os::unix::process::CommandExt;
    use std::path::PathBuf;
    use std::process::ExitCode;

    use writ_guest_init::handoff::{
        HandoffStep, InterfaceName, Ipv6Sysctl, OwnedDirectory, SysctlScope, handoff_plan,
    };
    use writ_guest_init::proc_status::{LockedAwaitingRelease, ProcStatus};
    use writ_guest_init::record::{BoundedMessage, GuestInitRecord, ISOLATION_ABI_VERSION};
    use writ_guest_init::{LOCKED_GID, LOCKED_UID};

    // Use the names from <linux/prctl.h>. Some libc releases omit these
    // constants.
    const PR_CAPBSET_DROP: libc::c_int = 24;
    const PR_SET_NO_NEW_PRIVS: libc::c_int = 38;
    const PR_CAP_AMBIENT: libc::c_int = 47;
    const PR_CAP_AMBIENT_CLEAR_ALL: libc::c_ulong = 4;

    /// `_LINUX_CAPABILITY_VERSION_3`: the 64-bit, two-block capability ABI.
    const LINUX_CAPABILITY_VERSION_3: u32 = 0x2008_0522;

    #[repr(C)]
    struct CapHeader {
        version: u32,
        pid: libc::c_int,
    }

    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    struct CapData {
        effective: u32,
        permitted: u32,
        inheritable: u32,
    }

    /// The last OS error, formatted, with a prefix naming the syscall.
    fn os_err(context: &str) -> String {
        format!("{context}: {}", std::io::Error::last_os_error())
    }

    pub fn run() -> ExitCode {
        let workload: Vec<std::ffi::OsString> = std::env::args_os().skip(1).collect();
        if workload.is_empty() {
            eprintln!(
                "writ-agent-vm-guest-init: no workload command given; usage: \
                 writ-agent-vm-guest-init <program> [args...]"
            );
            return ExitCode::from(2);
        }

        // Block SIGUSR1 first. If it arrives during setup, Linux keeps it pending
        // until the wait consumes it.
        if let Err(reason) = arm_sigusr1() {
            emit(&GuestInitRecord::HandoffFailed {
                step_index: 0,
                message: BoundedMessage::new(&reason),
            });
            return ExitCode::FAILURE;
        }

        let interfaces = enumerate_interfaces();
        let plan = handoff_plan(&interfaces);

        for (index, step) in plan.iter().enumerate() {
            if let Err(reason) = perform(step) {
                emit(&GuestInitRecord::HandoffFailed {
                    step_index: index,
                    message: BoundedMessage::new(&reason),
                });
                return ExitCode::FAILURE;
            }
        }

        // The host may signal us as soon as it sees this line.
        emit(&GuestInitRecord::SecurityReady {
            abi: ISOLATION_ABI_VERSION,
        });

        if let Err(reason) = wait_for_release() {
            // We already sent the ready record. Report the failed wait on stderr
            // so the host never sees two records.
            eprintln!("writ-agent-vm-guest-init: {reason}");
            return ExitCode::FAILURE;
        }

        let program = &workload[0];
        let error = std::process::Command::new(program)
            .args(&workload[1..])
            .exec();
        // exec only returns on failure.
        eprintln!(
            "writ-agent-vm-guest-init: exec {:?} failed: {error}",
            program
        );
        ExitCode::from(127)
    }

    /// Write and flush one line so the host can see it in the container log.
    fn emit(record: &GuestInitRecord) {
        let mut stdout = std::io::stdout().lock();
        let _ = writeln!(stdout, "{}", record.render());
        let _ = stdout.flush();
    }

    /// Return sorted, distinct interface names. Skip invalid names and return an
    /// empty list if the interface table cannot be read.
    fn enumerate_interfaces() -> Vec<InterfaceName> {
        // Like the IPv6 settings under /proc/sys/net, /proc/net/dev reflects our
        // network namespace. It needs no sysfs mount. Each data row begins with
        // an interface name and a colon.
        let text = match std::fs::read_to_string("/proc/net/dev") {
            Ok(text) => text,
            Err(_) => return Vec::new(),
        };
        let mut names: Vec<InterfaceName> = text
            .lines()
            .filter_map(|line| line.split_once(':'))
            .filter_map(|(name, _)| InterfaceName::new(name.trim()).ok())
            .collect();
        names.sort();
        names.dedup();
        names
    }

    /// Look up a directory in the environment, defaulting to the official image’s
    /// path. This lets tests use temporary directories with the same fixed user
    /// and group IDs.
    fn owned_directory_path(dir: OwnedDirectory) -> PathBuf {
        let var = match dir {
            OwnedDirectory::Runtime => "WRIT_GUEST_INIT_RUNTIME_DIR",
            OwnedDirectory::Home => "WRIT_GUEST_INIT_HOME_DIR",
            OwnedDirectory::Workspace => "WRIT_GUEST_INIT_WORKSPACE_DIR",
            OwnedDirectory::NixStore => "WRIT_GUEST_INIT_NIX_STORE_DIR",
        };
        std::env::var_os(var)
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(dir.official_image_path()))
    }

    /// Perform one step or return a diagnostic for the failure record.
    fn perform(step: &HandoffStep) -> Result<(), String> {
        match step {
            HandoffStep::PrepareOwnedDirectory(dir) => prepare_owned_directory(*dir),
            HandoffStep::WriteSysctl { scope, sysctl } => write_sysctl(scope, *sysctl),
            HandoffStep::VerifyNoIpv6 => verify_no_ipv6(),
            HandoffStep::DropBoundingSet => drop_bounding_set(),
            HandoffStep::ClearInheritableAndAmbient => clear_inheritable_and_ambient(),
            HandoffStep::SetNoNewPrivs => set_no_new_privs(),
            HandoffStep::ClearSupplementaryGroups => clear_supplementary_groups(),
            HandoffStep::SetResgid(gid) => set_resgid(*gid),
            HandoffStep::SetResuid(uid) => set_resuid(*uid),
            HandoffStep::VerifyLockedIdentity => verify_locked_identity(),
        }
    }

    fn prepare_owned_directory(dir: OwnedDirectory) -> Result<(), String> {
        let path = owned_directory_path(dir);
        std::fs::create_dir_all(&path).map_err(|e| format!("create {}: {e}", path.display()))?;
        chown_recursive(&path)
    }

    /// Give this tree to the workload. Change ownership of symlinks themselves
    /// without following them.
    fn chown_recursive(path: &std::path::Path) -> Result<(), String> {
        let metadata =
            std::fs::symlink_metadata(path).map_err(|e| format!("stat {}: {e}", path.display()))?;
        if metadata.is_dir() {
            for entry in
                std::fs::read_dir(path).map_err(|e| format!("read dir {}: {e}", path.display()))?
            {
                let entry = entry.map_err(|e| format!("read entry in {}: {e}", path.display()))?;
                chown_recursive(&entry.path())?;
            }
        }
        std::os::unix::fs::lchown(path, Some(LOCKED_UID), Some(LOCKED_GID))
            .map_err(|e| format!("chown {}: {e}", path.display()))
    }

    fn write_sysctl(scope: &SysctlScope, sysctl: Ipv6Sysctl) -> Result<(), String> {
        let path = format!(
            "/proc/sys/net/ipv6/conf/{}/{}",
            scope.path_component(),
            sysctl.file_name()
        );
        match std::fs::write(&path, sysctl.locked_value()) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound && !sysctl.must_exist() => {
                // Some kernels omit optional settings for individual interfaces.
                Ok(())
            }
            Err(e) => Err(format!("write {path}={}: {e}", sysctl.locked_value())),
        }
    }

    /// Check that IPv6 has no remaining addresses or live routes beyond loopback.
    fn verify_no_ipv6() -> Result<(), String> {
        verify_no_ipv6_addresses()?;
        // A route can outlive its address, particularly when the route uses a
        // separate next-hop object.
        verify_no_ipv6_routes()
    }

    /// Reject IPv6 addresses outside host scope on interfaces other than `lo`.
    fn verify_no_ipv6_addresses() -> Result<(), String> {
        // /proc/net/if_inet6 columns: address ifindex prefixlen scope flags name.
        let text = match std::fs::read_to_string("/proc/net/if_inet6") {
            Ok(text) => text,
            // The kernel can omit this file when the IPv6 module is absent.
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(format!("read /proc/net/if_inet6: {e}")),
        };
        for line in text.lines() {
            let fields: Vec<&str> = line.split_whitespace().collect();
            if fields.len() < 6 {
                continue;
            }
            let scope = fields[3];
            let device = fields[5];
            // Allow host scope (0x10) and the loopback interface.
            if scope.eq_ignore_ascii_case("10") || device == "lo" {
                continue;
            }
            return Err(format!(
                "a non-loopback IPv6 address survives: {} on {} (scope {})",
                fields[0], device, scope
            ));
        }
        Ok(())
    }

    /// Reject any active route that can carry IPv6 traffic beyond loopback.
    fn verify_no_ipv6_routes() -> Result<(), String> {
        const RTF_UP: u32 = 0x0001;
        const RTF_REJECT: u32 = 0x0200;
        // `::1`, the loopback host address, as the 32-hex column is written.
        const LOOPBACK_DEST: &str = "00000000000000000000000000000001";

        let text = match std::fs::read_to_string("/proc/net/ipv6_route") {
            Ok(text) => text,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(format!("read /proc/net/ipv6_route: {e}")),
        };
        for line in text.lines() {
            let fields: Vec<&str> = line.split_whitespace().collect();
            if fields.len() < 10 {
                continue;
            }
            // /proc/net/ipv6_route lists the destination and prefix length,
            // source and prefix length, next hop, metric, reference count, use
            // count, flags and device, in that order.
            let (dest, dest_prefix, flags_hex, device) =
                (fields[0], fields[1], fields[8], fields[9]);
            let flags = u32::from_str_radix(flags_hex, 16).unwrap_or(0);
            // Linux can retain fallback routes that drop traffic even after IPv6
            // is disabled.
            if flags & RTF_UP == 0 || flags & RTF_REJECT != 0 {
                continue;
            }
            if dest.eq_ignore_ascii_case(LOOPBACK_DEST) {
                continue;
            }
            return Err(format!(
                "a live IPv6 route survives: {dest}/{dest_prefix} dev {device} flags {flags_hex}"
            ));
        }
        Ok(())
    }

    fn drop_bounding_set() -> Result<(), String> {
        let last = cap_last_cap();
        for cap in 0..=last {
            let rc = unsafe { libc::prctl(PR_CAPBSET_DROP, cap as libc::c_ulong, 0, 0, 0) };
            if rc != 0 {
                return Err(os_err(&format!("prctl(PR_CAPBSET_DROP, {cap})")));
            }
        }
        Ok(())
    }

    /// The kernel’s highest capability number, defaulting to 40 if unavailable.
    fn cap_last_cap() -> u32 {
        std::fs::read_to_string("/proc/sys/kernel/cap_last_cap")
            .ok()
            .and_then(|s| s.trim().parse().ok())
            .unwrap_or(40)
    }

    fn clear_inheritable_and_ambient() -> Result<(), String> {
        // Each ambient capability must also be inheritable. Empty both sets so
        // the workload cannot raise it again.
        let rc = unsafe { libc::prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_CLEAR_ALL, 0, 0, 0) };
        if rc != 0 {
            return Err(os_err("prctl(PR_CAP_AMBIENT_CLEAR_ALL)"));
        }

        let mut header = CapHeader {
            version: LINUX_CAPABILITY_VERSION_3,
            pid: 0,
        };
        let mut data = [CapData::default(); 2];
        let rc = unsafe {
            libc::syscall(
                libc::SYS_capget,
                &mut header as *mut CapHeader,
                data.as_mut_ptr(),
            )
        };
        if rc != 0 {
            return Err(os_err("capget"));
        }
        data[0].inheritable = 0;
        data[1].inheritable = 0;
        let rc = unsafe {
            libc::syscall(
                libc::SYS_capset,
                &mut header as *mut CapHeader,
                data.as_ptr(),
            )
        };
        if rc != 0 {
            return Err(os_err("capset (clear inheritable)"));
        }
        Ok(())
    }

    fn set_no_new_privs() -> Result<(), String> {
        let rc = unsafe { libc::prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) };
        if rc != 0 {
            return Err(os_err("prctl(PR_SET_NO_NEW_PRIVS)"));
        }
        Ok(())
    }

    fn clear_supplementary_groups() -> Result<(), String> {
        let rc = unsafe { libc::setgroups(0, std::ptr::null()) };
        if rc != 0 {
            return Err(os_err("setgroups(0)"));
        }
        Ok(())
    }

    fn set_resgid(gid: u32) -> Result<(), String> {
        let rc = unsafe { libc::setresgid(gid, gid, gid) };
        if rc != 0 {
            return Err(os_err(&format!("setresgid({gid})")));
        }
        Ok(())
    }

    fn set_resuid(uid: u32) -> Result<(), String> {
        let rc = unsafe { libc::setresuid(uid, uid, uid) };
        if rc != 0 {
            return Err(os_err(&format!("setresuid({uid})")));
        }
        Ok(())
    }

    fn verify_locked_identity() -> Result<(), String> {
        let text = std::fs::read_to_string("/proc/self/status")
            .map_err(|e| format!("read /proc/self/status: {e}"))?;
        let status = ProcStatus::parse(&text).map_err(|e| format!("parse status: {e}"))?;
        // Check the same status the host expects before sending SIGUSR1.
        LockedAwaitingRelease::verify(&status).map_err(|violations| {
            let mut reasons: Vec<String> = violations.iter().map(|v| v.to_string()).collect();
            reasons.sort();
            format!("not the locked identity: {}", reasons.join("; "))
        })?;
        Ok(())
    }

    /// Block `SIGUSR1` until [`wait_for_release`] consumes it.
    fn arm_sigusr1() -> Result<(), String> {
        unsafe {
            let mut set: libc::sigset_t = std::mem::zeroed();
            if libc::sigemptyset(&mut set) != 0 {
                return Err(os_err("sigemptyset"));
            }
            if libc::sigaddset(&mut set, libc::SIGUSR1) != 0 {
                return Err(os_err("sigaddset(SIGUSR1)"));
            }
            if libc::pthread_sigmask(libc::SIG_BLOCK, &set, std::ptr::null_mut()) != 0 {
                return Err(os_err("pthread_sigmask(SIG_BLOCK)"));
            }
        }
        Ok(())
    }

    /// Wait for the host’s `SIGUSR1` and unblock it before the workload starts.
    fn wait_for_release() -> Result<(), String> {
        unsafe {
            let mut set: libc::sigset_t = std::mem::zeroed();
            libc::sigemptyset(&mut set);
            libc::sigaddset(&mut set, libc::SIGUSR1);
            // The host checks SigBlk while PID 1 waits. On Linux 6.18, sigwait
            // temporarily hides SIGUSR1 from that mask (0x0). Reading signalfd
            // leaves it visibly blocked (0x200) until we explicitly unblock it.
            let fd = libc::signalfd(-1, &set, libc::SFD_CLOEXEC);
            if fd < 0 {
                return Err(os_err("signalfd(SIGUSR1)"));
            }
            let mut buf = [0u8; std::mem::size_of::<libc::signalfd_siginfo>()];
            loop {
                let n = libc::read(fd, buf.as_mut_ptr().cast::<libc::c_void>(), buf.len());
                if n == buf.len() as isize {
                    break;
                }
                if n < 0 {
                    let err = std::io::Error::last_os_error();
                    if err.raw_os_error() == Some(libc::EINTR) {
                        continue;
                    }
                    libc::close(fd);
                    return Err(format!("read(signalfd for SIGUSR1): {err}"));
                }
                // Keep waiting until we have a complete siginfo.
            }
            libc::close(fd);
            // The launcher may already have blocked SIGUSR1, so restoring the
            // inherited mask could leave it blocked in the workload.
            if libc::pthread_sigmask(libc::SIG_UNBLOCK, &set, std::ptr::null_mut()) != 0 {
                return Err(os_err("pthread_sigmask(SIG_UNBLOCK, SIGUSR1)"));
            }
        }
        Ok(())
    }
}
