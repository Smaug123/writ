//! Check the identity and privileges of PID 1 before and after the guest starts
//! the workload.
//!
//! Parse `/proc/1/status` with [`ProcStatus::parse`]. In both phases, all user
//! and group IDs must match [`LOCKED_UID`] and [`LOCKED_GID`], the supplementary
//! groups and all five capability sets must be empty, and `NoNewPrivs` must be
//! set.
//!
//! After `security-ready`, the host checks [`LockedAwaitingRelease`] before
//! sending `SIGUSR1`. The initializer must still block this signal so it can
//! receive it even if the host sends it before the wait begins.
//!
//! After `exec`, check [`LockedReleased`] instead. The workload inherits the
//! initializer’s signal mask, so `SIGUSR1` must now be unblocked. The two checks
//! return different types to keep the evidence for each phase separate.
//!
//! ```
//! use writ_guest_init::proc_status::{
//!     LockedAwaitingRelease, LockedReleased, SignalWaitPhase, locked_status,
//! };
//!
//! let waiting = locked_status(SignalWaitPhase::AwaitingRelease);
//! assert!(LockedAwaitingRelease::verify(&waiting).is_ok());
//! assert!(LockedReleased::verify(&waiting).is_err());
//! ```

use std::collections::BTreeMap;

use crate::{LOCKED_GID, LOCKED_UID};

/// The Linux signal number for `SIGUSR1` on the guest, represented by bit
/// `SIGUSR1 - 1` in `SigBlk`.
pub const SIGUSR1: u32 = 10;

/// The `SigBlk` bit that says `SIGUSR1` is blocked.
const USR1_BIT: u64 = 1u64 << (SIGUSR1 - 1);

/// The fields the initializer and host read from `/proc/<pid>/status`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ProcStatus {
    /// Real, effective, saved and filesystem user IDs, in order.
    pub uid: [u32; 4],
    /// Real, effective, saved and filesystem group IDs, in order.
    pub gid: [u32; 4],
    /// Supplementary group IDs.
    pub groups: Vec<u32>,
    /// Inheritable capabilities, as a bit mask.
    pub cap_inh: u64,
    /// Permitted capabilities, as a bit mask.
    pub cap_prm: u64,
    /// Effective capabilities, as a bit mask.
    pub cap_eff: u64,
    /// Capability bounding set, as a bit mask.
    pub cap_bnd: u64,
    /// Ambient capabilities, as a bit mask.
    pub cap_amb: u64,
    /// A value of 1 prevents the process from gaining privileges through `exec`.
    pub no_new_privs: u8,
    /// Mask of blocked signals. See [`Self::usr1_blocked`].
    pub sig_blk: u64,
}

/// Why a status document did not parse.
#[derive(Clone, Debug, Eq, PartialEq, thiserror::Error)]
pub enum ProcStatusParseError {
    #[error("line {line} has no ':' separator: {text:?}")]
    NoSeparator { line: usize, text: String },
    #[error("field {field} appears twice")]
    Duplicate { field: &'static str },
    #[error("field {field} is missing")]
    Missing { field: &'static str },
    #[error("field {field} has {count} values, expected {expected}")]
    WrongArity {
        field: &'static str,
        count: usize,
        expected: usize,
    },
    #[error("field {field} value {value:?} is not {kind}")]
    BadValue {
        field: &'static str,
        value: String,
        kind: &'static str,
    },
}

const FIELDS: [&str; 10] = [
    "Uid",
    "Gid",
    "Groups",
    "CapInh",
    "CapPrm",
    "CapEff",
    "CapBnd",
    "CapAmb",
    "NoNewPrivs",
    "SigBlk",
];

impl ProcStatus {
    /// Read a Linux status file. Fields may appear in any order. Ignore unrelated
    /// lines, but require each field above exactly once.
    pub fn parse(text: &str) -> Result<Self, ProcStatusParseError> {
        let mut seen: BTreeMap<&'static str, &str> = BTreeMap::new();
        for (index, raw) in text.lines().enumerate() {
            if raw.trim().is_empty() {
                continue;
            }
            let Some((key, value)) = raw.split_once(':') else {
                return Err(ProcStatusParseError::NoSeparator {
                    line: index + 1,
                    text: raw.to_string(),
                });
            };
            if let Some(field) = FIELDS.iter().find(|f| **f == key.trim())
                && seen.insert(field, value.trim()).is_some()
            {
                return Err(ProcStatusParseError::Duplicate { field });
            }
        }
        let get = |field: &'static str| -> Result<&str, ProcStatusParseError> {
            seen.get(field)
                .copied()
                .ok_or(ProcStatusParseError::Missing { field })
        };
        let dec = |field: &'static str, value: &str| -> Result<u32, ProcStatusParseError> {
            value.parse().map_err(|_| ProcStatusParseError::BadValue {
                field,
                value: value.to_string(),
                kind: "a decimal integer",
            })
        };
        let hex = |field: &'static str| -> Result<u64, ProcStatusParseError> {
            let value = get(field)?;
            u64::from_str_radix(value, 16).map_err(|_| ProcStatusParseError::BadValue {
                field,
                value: value.to_string(),
                kind: "a hexadecimal mask",
            })
        };
        let four = |field: &'static str| -> Result<[u32; 4], ProcStatusParseError> {
            let values: Vec<u32> = get(field)?
                .split_whitespace()
                .map(|v| dec(field, v))
                .collect::<Result<_, _>>()?;
            values
                .as_slice()
                .try_into()
                .map_err(|_| ProcStatusParseError::WrongArity {
                    field,
                    count: values.len(),
                    expected: 4,
                })
        };
        let groups = get("Groups")?
            .split_whitespace()
            .map(|v| dec("Groups", v))
            .collect::<Result<Vec<_>, _>>()?;
        let no_new_privs = {
            let value = get("NoNewPrivs")?;
            match value {
                "0" => 0,
                "1" => 1,
                other => {
                    return Err(ProcStatusParseError::BadValue {
                        field: "NoNewPrivs",
                        value: other.to_string(),
                        kind: "0 or 1",
                    });
                }
            }
        };
        Ok(Self {
            uid: four("Uid")?,
            gid: four("Gid")?,
            groups,
            cap_inh: hex("CapInh")?,
            cap_prm: hex("CapPrm")?,
            cap_eff: hex("CapEff")?,
            cap_bnd: hex("CapBnd")?,
            cap_amb: hex("CapAmb")?,
            no_new_privs,
            sig_blk: hex("SigBlk")?,
        })
    }

    /// Format just these fields as lines of a Linux status file, for use in
    /// tests.
    pub fn render(&self) -> String {
        let four = |v: [u32; 4]| v.iter().map(u32::to_string).collect::<Vec<_>>().join("\t");
        let groups = self
            .groups
            .iter()
            .map(u32::to_string)
            .collect::<Vec<_>>()
            .join(" ");
        format!(
            "Uid:\t{}\nGid:\t{}\nGroups:\t{}{}\nCapInh:\t{:016x}\nCapPrm:\t{:016x}\nCapEff:\t{:016x}\n\
             CapBnd:\t{:016x}\nCapAmb:\t{:016x}\nNoNewPrivs:\t{}\nSigBlk:\t{:016x}\n",
            four(self.uid),
            four(self.gid),
            groups,
            if self.groups.is_empty() { "" } else { " " },
            self.cap_inh,
            self.cap_prm,
            self.cap_eff,
            self.cap_bnd,
            self.cap_amb,
            self.no_new_privs,
            self.sig_blk,
        )
    }

    /// Whether `SigBlk` has the `SIGUSR1` bit set.
    pub fn usr1_blocked(&self) -> bool {
        self.sig_blk & USR1_BIT != 0
    }
}

/// When the status was read. This determines whether `SIGUSR1` should be blocked.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash, PartialOrd, Ord)]
pub enum SignalWaitPhase {
    /// PID 1 has announced readiness and must still block `SIGUSR1`.
    AwaitingRelease,
    /// PID 1 has started the workload with `SIGUSR1` unblocked.
    Released,
}

impl SignalWaitPhase {
    /// The two phases in the order the guest goes through them.
    pub const ALL: [Self; 2] = [Self::AwaitingRelease, Self::Released];

    /// The `SIGUSR1` violation this phase finds in a mask, if any.
    fn usr1_violation(self, sig_blk: u64) -> Option<IdentityViolation> {
        let blocked = sig_blk & USR1_BIT != 0;
        match (self, blocked) {
            (Self::AwaitingRelease, false) => Some(IdentityViolation::Usr1NotBlocked(sig_blk)),
            (Self::Released, true) => Some(IdentityViolation::Usr1Blocked(sig_blk)),
            _ => None,
        }
    }
}

/// A status field that failed the check for the requested phase.
#[derive(Clone, Debug, Eq, PartialEq, thiserror::Error)]
pub enum IdentityViolation {
    #[error("Uid slot {slot} is {value}, not {LOCKED_UID}")]
    Uid { slot: usize, value: u32 },
    #[error("Gid slot {slot} is {value}, not {LOCKED_GID}")]
    Gid { slot: usize, value: u32 },
    #[error("supplementary groups are {0:?}, not empty")]
    Groups(Vec<u32>),
    #[error("{set} is {value:#x}, not 0")]
    Capability { set: &'static str, value: u64 },
    #[error("NoNewPrivs is {0}, not 1")]
    NoNewPrivs(u8),
    /// The workload inherited a blocked release signal.
    #[error("SIGUSR1 is blocked (SigBlk {0:#x}); the initializer must unblock it before exec")]
    Usr1Blocked(u64),
    /// The initializer announced readiness without `SIGUSR1` blocked.
    #[error("SIGUSR1 is not blocked (SigBlk {0:#x}); the release wait is not armed")]
    Usr1NotBlocked(u64),
}

/// List all the checks the supplied status fails for this phase.
fn violations(status: &ProcStatus, phase: SignalWaitPhase) -> Vec<IdentityViolation> {
    let mut violations = Vec::new();
    for (slot, value) in status.uid.iter().enumerate() {
        if *value != LOCKED_UID {
            violations.push(IdentityViolation::Uid {
                slot,
                value: *value,
            });
        }
    }
    for (slot, value) in status.gid.iter().enumerate() {
        if *value != LOCKED_GID {
            violations.push(IdentityViolation::Gid {
                slot,
                value: *value,
            });
        }
    }
    if !status.groups.is_empty() {
        violations.push(IdentityViolation::Groups(status.groups.clone()));
    }
    for (set, value) in [
        ("CapInh", status.cap_inh),
        ("CapPrm", status.cap_prm),
        ("CapEff", status.cap_eff),
        ("CapBnd", status.cap_bnd),
        ("CapAmb", status.cap_amb),
    ] {
        if value != 0 {
            violations.push(IdentityViolation::Capability { set, value });
        }
    }
    if status.no_new_privs != 1 {
        violations.push(IdentityViolation::NoNewPrivs(status.no_new_privs));
    }
    violations.extend(phase.usr1_violation(status.sig_blk));
    violations
}

/// Evidence that the supplied status matches the locked identity and `SIGUSR1` is
/// blocked. The host needs this check before release.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LockedAwaitingRelease(());

impl LockedAwaitingRelease {
    /// Check PID 1’s status before sending `SIGUSR1`. Report every mismatch.
    pub fn verify(status: &ProcStatus) -> Result<Self, Vec<IdentityViolation>> {
        let violations = violations(status, SignalWaitPhase::AwaitingRelease);
        if violations.is_empty() {
            Ok(Self(()))
        } else {
            Err(violations)
        }
    }
}

/// Evidence that the supplied status matches the locked identity and `SIGUSR1` is
/// unblocked.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LockedReleased(());

impl LockedReleased {
    /// Check the workload’s status after `exec`. Report every mismatch.
    pub fn verify(status: &ProcStatus) -> Result<Self, Vec<IdentityViolation>> {
        let violations = violations(status, SignalWaitPhase::Released);
        if violations.is_empty() {
            Ok(Self(()))
        } else {
            Err(violations)
        }
    }
}

/// Build a sample status that passes the checks for `phase`. Only `SIGUSR1` is
/// blocked while waiting, and no signals are blocked after release.
pub fn locked_status(phase: SignalWaitPhase) -> ProcStatus {
    ProcStatus {
        uid: [LOCKED_UID; 4],
        gid: [LOCKED_GID; 4],
        groups: Vec::new(),
        cap_inh: 0,
        cap_prm: 0,
        cap_eff: 0,
        cap_bnd: 0,
        cap_amb: 0,
        no_new_privs: 1,
        sig_blk: match phase {
            SignalWaitPhase::AwaitingRelease => USR1_BIT,
            SignalWaitPhase::Released => 0,
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    /// Collect all violations for this phase. Success gives an empty list.
    fn verify_at(
        status: &ProcStatus,
        phase: SignalWaitPhase,
    ) -> Result<(), Vec<IdentityViolation>> {
        match phase {
            SignalWaitPhase::AwaitingRelease => LockedAwaitingRelease::verify(status).map(|_| ()),
            SignalWaitPhase::Released => LockedReleased::verify(status).map(|_| ()),
        }
    }

    /// A root process at container launch, including fields the checks ignore.
    const ROOT_AT_LAUNCH: &str = "Name:\twrit-agent-vm-guest-init\n\
Umask:\t0022\n\
State:\tS (sleeping)\n\
Tgid:\t1\n\
Pid:\t1\n\
Uid:\t0\t0\t0\t0\n\
Gid:\t0\t0\t0\t0\n\
Groups:\t \n\
NStgid:\t1\n\
CapInh:\t0000000000000000\n\
CapPrm:\t00000000000010c1\n\
CapEff:\t00000000000010c1\n\
CapBnd:\t00000000000010c1\n\
CapAmb:\t0000000000000000\n\
NoNewPrivs:\t0\n\
Seccomp:\t0\n\
SigBlk:\t0000000000000200\n\
Threads:\t1\n";

    #[test]
    fn parses_a_kernel_shaped_document_and_finds_every_violation() {
        let status = ProcStatus::parse(ROOT_AT_LAUNCH).unwrap();
        assert_eq!(status.uid, [0; 4]);
        assert_eq!(status.groups, Vec::<u32>::new());
        assert_eq!(status.cap_eff, 0x10c1);
        assert_eq!(status.sig_blk, 0x200);
        assert!(status.usr1_blocked());

        // A released workload would fail on four user IDs, four group IDs, three
        // capability sets, NoNewPrivs and the blocked release signal.
        let released = LockedReleased::verify(&status).unwrap_err();
        assert_eq!(released.len(), 13, "{released:?}");
        assert!(released.contains(&IdentityViolation::Usr1Blocked(0x200)));
        assert!(released.contains(&IdentityViolation::Capability {
            set: "CapBnd",
            value: 0x10c1
        }));

        // Before release the blocked signal is correct, so expect one fewer
        // violation.
        let awaiting = LockedAwaitingRelease::verify(&status).unwrap_err();
        assert_eq!(awaiting.len(), 12, "{awaiting:?}");
        assert!(!awaiting.iter().any(|v| matches!(
            v,
            IdentityViolation::Usr1Blocked(_) | IdentityViolation::Usr1NotBlocked(_)
        )));
    }

    /// A blocked `SIGUSR1` is required before release and forbidden afterwards.
    #[test]
    fn each_phase_accepts_its_own_locked_document_and_refuses_the_others() {
        let parked = locked_status(SignalWaitPhase::AwaitingRelease);
        let released = locked_status(SignalWaitPhase::Released);
        assert!(parked.usr1_blocked());
        assert!(!released.usr1_blocked());

        assert!(LockedAwaitingRelease::verify(&parked).is_ok());
        assert_eq!(
            LockedAwaitingRelease::verify(&released),
            Err(vec![IdentityViolation::Usr1NotBlocked(0)])
        );

        assert!(LockedReleased::verify(&released).is_ok());
        assert_eq!(
            LockedReleased::verify(&parked),
            Err(vec![IdentityViolation::Usr1Blocked(USR1_BIT)])
        );

        for phase in SignalWaitPhase::ALL {
            let locked = locked_status(phase);
            assert_eq!(ProcStatus::parse(&locked.render()).unwrap(), locked);
        }
    }

    #[test]
    fn missing_duplicate_and_malformed_fields_are_refused_by_name() {
        let without_bnd = ROOT_AT_LAUNCH.replace("CapBnd:\t00000000000010c1\n", "");
        assert_eq!(
            ProcStatus::parse(&without_bnd),
            Err(ProcStatusParseError::Missing { field: "CapBnd" })
        );
        let twice = format!("{ROOT_AT_LAUNCH}Uid:\t0\t0\t0\t0\n");
        assert_eq!(
            ProcStatus::parse(&twice),
            Err(ProcStatusParseError::Duplicate { field: "Uid" })
        );
        let three_uids = ROOT_AT_LAUNCH.replace("Uid:\t0\t0\t0\t0\n", "Uid:\t0\t0\t0\n");
        assert_eq!(
            ProcStatus::parse(&three_uids),
            Err(ProcStatusParseError::WrongArity {
                field: "Uid",
                count: 3,
                expected: 4
            })
        );
        let bad_nnp = ROOT_AT_LAUNCH.replace("NoNewPrivs:\t0\n", "NoNewPrivs:\t2\n");
        assert!(matches!(
            ProcStatus::parse(&bad_nnp),
            Err(ProcStatusParseError::BadValue {
                field: "NoNewPrivs",
                ..
            })
        ));
    }

    fn arb_status() -> impl Strategy<Value = ProcStatus> {
        (
            proptest::array::uniform4(any::<u32>()),
            proptest::array::uniform4(any::<u32>()),
            proptest::collection::vec(any::<u32>(), 0..4),
            any::<u64>(),
            any::<u64>(),
            any::<u64>(),
            any::<u64>(),
            any::<u64>(),
            0u8..=1,
            any::<u64>(),
        )
            .prop_map(
                |(
                    uid,
                    gid,
                    groups,
                    cap_inh,
                    cap_prm,
                    cap_eff,
                    cap_bnd,
                    cap_amb,
                    no_new_privs,
                    sig_blk,
                )| {
                    ProcStatus {
                        uid,
                        gid,
                        groups,
                        cap_inh,
                        cap_prm,
                        cap_eff,
                        cap_bnd,
                        cap_amb,
                        no_new_privs,
                        sig_blk,
                    }
                },
            )
    }

    fn arb_phase() -> impl Strategy<Value = SignalWaitPhase> {
        proptest::sample::select(SignalWaitPhase::ALL.to_vec())
    }

    /// Change one status field to an invalid value for this phase.
    #[derive(Clone, Debug)]
    enum Edit {
        Uid(usize, u32),
        Gid(usize, u32),
        Groups(Vec<u32>),
        Cap(&'static str, u64),
        NoNewPrivs,
        /// Clear the `SIGUSR1` bit before release or set it after release.
        Usr1(u64),
    }

    fn arb_edit(phase: SignalWaitPhase) -> impl Strategy<Value = Edit> {
        let non_locked_id = any::<u32>().prop_map(|v| if v == LOCKED_UID { v + 1 } else { v });
        let non_zero_u64 = any::<u64>().prop_map(|v| if v == 0 { 1 } else { v });
        let wrong_usr1 = any::<u64>().prop_map(move |v| match phase {
            SignalWaitPhase::AwaitingRelease => v & !USR1_BIT,
            SignalWaitPhase::Released => v | USR1_BIT,
        });
        prop_oneof![
            (0..4usize, non_locked_id.clone()).prop_map(|(s, v)| Edit::Uid(s, v)),
            (0..4usize, non_locked_id).prop_map(|(s, v)| Edit::Gid(s, v)),
            proptest::collection::vec(any::<u32>(), 1..4).prop_map(Edit::Groups),
            (
                proptest::sample::select(vec!["CapInh", "CapPrm", "CapEff", "CapBnd", "CapAmb"]),
                non_zero_u64
            )
                .prop_map(|(s, v)| Edit::Cap(s, v)),
            Just(Edit::NoNewPrivs),
            wrong_usr1.prop_map(Edit::Usr1),
        ]
    }

    impl Edit {
        fn apply(&self, status: &mut ProcStatus) {
            match self {
                Edit::Uid(slot, v) => status.uid[*slot] = *v,
                Edit::Gid(slot, v) => status.gid[*slot] = *v,
                Edit::Groups(g) => status.groups = g.clone(),
                Edit::Cap(set, v) => match *set {
                    "CapInh" => status.cap_inh = *v,
                    "CapPrm" => status.cap_prm = *v,
                    "CapEff" => status.cap_eff = *v,
                    "CapBnd" => status.cap_bnd = *v,
                    "CapAmb" => status.cap_amb = *v,
                    _ => unreachable!(),
                },
                Edit::NoNewPrivs => status.no_new_privs = 0,
                Edit::Usr1(mask) => status.sig_blk = *mask,
            }
        }

        fn names_itself(&self, phase: SignalWaitPhase, violation: &IdentityViolation) -> bool {
            match (self, violation) {
                (Edit::Uid(s, v), IdentityViolation::Uid { slot, value }) => {
                    s == slot && v == value
                }
                (Edit::Gid(s, v), IdentityViolation::Gid { slot, value }) => {
                    s == slot && v == value
                }
                (Edit::Groups(g), IdentityViolation::Groups(seen)) => g == seen,
                (Edit::Cap(s, v), IdentityViolation::Capability { set, value }) => {
                    s == set && v == value
                }
                (Edit::NoNewPrivs, IdentityViolation::NoNewPrivs(0)) => true,
                (Edit::Usr1(m), IdentityViolation::Usr1NotBlocked(seen)) => {
                    phase == SignalWaitPhase::AwaitingRelease && m == seen
                }
                (Edit::Usr1(m), IdentityViolation::Usr1Blocked(seen)) => {
                    phase == SignalWaitPhase::Released && m == seen
                }
                _ => false,
            }
        }
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(2000))]

        /// Every status should survive formatting and parsing, even with large
        /// values or many bits set.
        #[test]
        fn render_parse_round_trips(status in arb_status()) {
            prop_assert_eq!(ProcStatus::parse(&status.render()).unwrap(), status);
        }

        /// Changing one field should produce one violation that identifies the
        /// field and its new value.
        #[test]
        fn one_edit_yields_exactly_the_violation_that_names_it(
            (phase, edit) in arb_phase().prop_flat_map(|p| (Just(p), arb_edit(p))),
        ) {
            let mut status = locked_status(phase);
            edit.apply(&mut status);
            let violations = verify_at(&status, phase)
                .expect_err("an edited locked document must not verify");
            prop_assert_eq!(violations.len(), 1, "{:?} at {:?} -> {:?}", edit, phase, violations);
            prop_assert!(
                edit.names_itself(phase, &violations[0]),
                "{:?} at {:?} -> {:?}", edit, phase, violations
            );
            // The same violation must survive formatting and parsing.
            let reparsed = ProcStatus::parse(&status.render()).unwrap();
            prop_assert_eq!(verify_at(&reparsed, phase), Err(violations));
        }

        /// Exactly one phase should report a `SIGUSR1` error for any given
        /// status. All other violations should be identical.
        #[test]
        fn the_phases_differ_only_in_the_usr1_bit(status in arb_status()) {
            let is_usr1 = |v: &IdentityViolation| matches!(
                v,
                IdentityViolation::Usr1Blocked(_) | IdentityViolation::Usr1NotBlocked(_)
            );
            let awaiting = violations(&status, SignalWaitPhase::AwaitingRelease);
            let released = violations(&status, SignalWaitPhase::Released);
            let usr1_awaiting: Vec<IdentityViolation> =
                awaiting.iter().filter(|v| is_usr1(v)).cloned().collect();
            let usr1_released: Vec<IdentityViolation> =
                released.iter().filter(|v| is_usr1(v)).cloned().collect();
            if status.usr1_blocked() {
                prop_assert_eq!(usr1_awaiting, Vec::new());
                prop_assert_eq!(usr1_released, vec![IdentityViolation::Usr1Blocked(status.sig_blk)]);
            } else {
                prop_assert_eq!(usr1_awaiting, vec![IdentityViolation::Usr1NotBlocked(status.sig_blk)]);
                prop_assert_eq!(usr1_released, Vec::new());
            }
            let rest = |vs: &[IdentityViolation]| -> Vec<IdentityViolation> {
                vs.iter().filter(|v| !is_usr1(v)).cloned().collect()
            };
            prop_assert_eq!(rest(&awaiting), rest(&released));
        }
    }

    /// Exercise every kind of edit in each phase.
    #[test]
    fn the_edit_generator_reaches_every_field() {
        for phase in SignalWaitPhase::ALL {
            let mut runner =
                proptest::test_runner::TestRunner::new(ProptestConfig::with_cases(2000));
            let counts: [std::cell::Cell<u32>; 6] = [const { std::cell::Cell::new(0) }; 6];
            runner
                .run(&arb_edit(phase), |edit| {
                    let slot = &counts[match edit {
                        Edit::Uid(..) => 0,
                        Edit::Gid(..) => 1,
                        Edit::Groups(_) => 2,
                        Edit::Cap(..) => 3,
                        Edit::NoNewPrivs => 4,
                        Edit::Usr1(_) => 5,
                    }];
                    slot.set(slot.get() + 1);
                    Ok(())
                })
                .unwrap();
            let counts = counts.map(|c| c.get());
            // With six equally likely edits in 2,000 draws, the chance of seeing
            // fewer than 150 of any one kind is below 1e-11.
            for (kind, count) in ["uid", "gid", "groups", "cap", "nnp", "usr1"]
                .iter()
                .zip(counts)
            {
                assert!(
                    count >= 150,
                    "edit kind {kind} seen only {count} times at {phase:?}: {counts:?}"
                );
            }
        }
    }
}
