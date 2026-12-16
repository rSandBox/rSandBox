// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The rSandBox Project and contributors

//! seccomp: a small BPF program the kernel runs before every system call.
//! Filters are inherited by children and execs, and can only be tightened.

use super::syscalls::{self, Call};
use std::io;

/// `SECCOMP_RET_DATA`: the bits of a seccomp answer that carry a number.
const DATA: u32 = 0x0000_ffff;

/// `__X32_SYSCALL_BIT`: x32 system calls carry this bit in their number.
const X32_SYSCALL_BIT: u32 = 0x4000_0000;

/// The bits of the first argument of `clone` that ask for a new namespace.
const NAMESPACE_FLAGS: u32 = (libc::CLONE_NEWNS
    | libc::CLONE_NEWUTS
    | libc::CLONE_NEWIPC
    | libc::CLONE_NEWUSER
    | libc::CLONE_NEWPID
    | libc::CLONE_NEWNET
    | libc::CLONE_NEWCGROUP
    | libc::CLONE_NEWTIME) as u32;

/// Make one instruction that answers every call with `value`.
pub fn answer(value: u32) -> libc::sock_filter {
    libc::sock_filter {
        code: (libc::BPF_RET | libc::BPF_K) as u16,
        jt: 0,
        jf: 0,
        k: value,
    }
}

/// Load the word at `offset` of the block seccomp gives the program.
fn load(offset: u32) -> libc::sock_filter {
    libc::sock_filter {
        code: (libc::BPF_LD | libc::BPF_W | libc::BPF_ABS) as u16,
        jt: 0,
        jf: 0,
        k: offset,
    }
}

/// Compare the loaded word with `value`; skip `if_equal` instructions when
/// they are equal and `if_not` instructions otherwise.
fn equal(value: u32, if_equal: u8, if_not: u8) -> libc::sock_filter {
    libc::sock_filter {
        code: (libc::BPF_JMP | libc::BPF_JEQ | libc::BPF_K) as u16,
        jt: if_equal,
        jf: if_not,
        k: value,
    }
}

/// Whether the loaded word is at least `value`; skip `if_so` when it is.
fn at_least(value: u32, if_so: u8, if_not: u8) -> libc::sock_filter {
    libc::sock_filter {
        code: (libc::BPF_JMP | libc::BPF_JGE | libc::BPF_K) as u16,
        jt: if_so,
        jf: if_not,
        k: value,
    }
}

/// Test whether any of the bits in `mask` is set in the loaded word.
fn any_bit(mask: u32, if_set: u8, if_clear: u8) -> libc::sock_filter {
    libc::sock_filter {
        code: (libc::BPF_JMP | libc::BPF_JSET | libc::BPF_K) as u16,
        jt: if_set,
        jf: if_clear,
        k: mask,
    }
}

fn refused(error: libc::c_int) -> libc::sock_filter {
    answer(libc::SECCOMP_RET_ERRNO | (error as u32 & DATA))
}

/// The offset of the lower half of a 64-bit argument that starts at `base`.
///
/// A seccomp program loads 32-bit words. Where the lower half of a 64-bit
/// argument lies depends on the byte order of the machine.
pub fn low_half(base: u32, big_endian: bool) -> u32 {
    base + u32::from(big_endian) * 4
}

/// The filter of a cell.
///
/// In this order, each for every later process too:
///
/// 1. A call made in another machine code, which none of the tests below
///    would see, kills the process.
/// 2. On x86-64, an x32 call kills it: x32 shares the machine code tag, and
///    would slip past the test of the call number.
/// 3. A number the kernel gives to no call, and a number above them all,
///    answers `ENOSYS`. Linux fills an old gap now and then, and a call the
///    filter has never heard of must not go through.
/// 4. Every call of [`Call`] with a number on this architecture gets its
///    refusal.
/// 5. A plain fork stays allowed; `clone` is refused when it asks for a
///    namespace. `clone3` answers `ENOSYS`, so the C library falls back.
/// 6. Everything else passes.
///
/// `None` on an architecture rSandBox has no table for.
pub fn cell_program() -> Option<Vec<libc::sock_filter>> {
    let arch = syscalls::audit_arch()?;
    let number = std::mem::offset_of!(libc::seccomp_data, nr) as u32;
    let machine = std::mem::offset_of!(libc::seccomp_data, arch) as u32;
    let arguments = std::mem::offset_of!(libc::seccomp_data, args) as u32;

    let mut program = vec![
        load(machine),
        equal(arch, 1, 0),
        answer(libc::SECCOMP_RET_KILL_PROCESS),
        load(number),
    ];
    if syscalls::X32_SHARES_THE_MACHINE_CODE {
        program.push(at_least(X32_SYSCALL_BIT, 0, 1));
        program.push(answer(libc::SECCOMP_RET_KILL_PROCESS));
    }
    // Above the table lie the calls private to a machine, where it has any:
    // they change nothing a cell is kept from, and a program may need them.
    if let Some(private) = syscalls::PRIVATE_FROM {
        program.push(at_least(private, 2, 0));
    }
    program.push(at_least(syscalls::HIGHEST + 1, 0, 1));
    program.push(refused(libc::ENOSYS));
    for &(first, last) in syscalls::UNSPENT {
        // In the run: the next test says no, and the refusal follows.
        program.push(at_least(first, 0, 2));
        // Above the run: the refusal is skipped.
        program.push(at_least(last + 1, 1, 0));
        program.push(refused(libc::ENOSYS));
    }
    for call in Call::ALL {
        let Some(error) = call.refusal() else {
            continue;
        };
        let here = call.number();
        if here >= 0 {
            program.push(equal(here as u32, 0, 1));
            program.push(refused(error));
        }
    }
    let fork = Call::Clone.number();
    if fork >= 0 {
        // On s390x the flags of `clone` are its second argument.
        let flags = low_half(
            arguments + 4 * syscalls::CLONE_FLAGS_ARGUMENT,
            cfg!(target_endian = "big"),
        );
        program.push(equal(fork as u32, 0, 3));
        program.push(load(flags));
        program.push(any_bit(NAMESPACE_FLAGS, 0, 1));
        program.push(refused(libc::EPERM));
    }
    program.push(answer(libc::SECCOMP_RET_ALLOW));
    Some(program)
}

/// Install `program` as the system-call filter of the calling process.
/// `no_new_privs` must already be set.
pub fn install(program: &[libc::sock_filter]) -> io::Result<()> {
    // A program is never long, but the kernel counts its length in 16 bits.
    let Some(len) = u16::try_from(program.len()).ok().filter(|len| *len > 0) else {
        return Err(io::Error::other(
            "a seccomp program must have 1 to 65535 instructions",
        ));
    };
    let wrapper = libc::sock_fprog {
        len,
        filter: program.as_ptr() as *mut libc::sock_filter,
    };
    // SAFETY: `wrapper` points to `program`, which holds exactly `len`
    // readable instructions. The kernel copies both and writes nothing.
    if unsafe {
        libc::prctl(
            libc::PR_SET_SECCOMP,
            libc::SECCOMP_MODE_FILTER,
            std::ptr::from_ref(&wrapper).cast::<libc::c_void>(),
        )
    } < 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    const ALLOW: u32 = libc::SECCOMP_RET_ALLOW;
    const KILLED: u32 = libc::SECCOMP_RET_KILL_PROCESS;
    const ERRNO: u32 = libc::SECCOMP_RET_ERRNO;

    /// The answer a program gives to one call, found the way the kernel does:
    /// by running it on the words seccomp would hand it.
    fn run(program: &[libc::sock_filter], arch: u32, number: u32, first: u32, second: u32) -> u32 {
        // `seccomp_data`: the call number, the machine code, the instruction
        // pointer and six arguments, as 32-bit words on a little-endian machine.
        let words = [
            number, arch, 0, 0, first, 0, second, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        ];
        let mut loaded = 0u32;
        let mut at = 0usize;
        loop {
            let step = program[at];
            let kind = step.code & 0x07;
            let test = step.code & 0xf0;
            if kind == libc::BPF_RET as u16 {
                return step.k;
            }
            if kind == libc::BPF_LD as u16 {
                loaded = words[(step.k / 4) as usize];
                at += 1;
            } else if kind == libc::BPF_JMP as u16 {
                let yes = if test == libc::BPF_JEQ as u16 {
                    loaded == step.k
                } else if test == libc::BPF_JSET as u16 {
                    loaded & step.k != 0
                } else if test == libc::BPF_JGE as u16 {
                    loaded >= step.k
                } else {
                    panic!("a jump the test does not know: {step:#x?}")
                };
                at += 1 + usize::from(if yes { step.jt } else { step.jf });
            } else {
                panic!("an instruction the test does not know: {step:#x?}")
            }
        }
    }

    fn errno(number: libc::c_int) -> u32 {
        ERRNO | number as u32
    }

    fn arch_of(program: &[libc::sock_filter]) -> u32 {
        // The first load reads the machine code; the next instruction compares it.
        program[1].k
    }

    /// The program must end every path in an answer, and fit in the kernel's limits.
    #[test]
    fn a_cell_program_fits_what_seccomp_accepts() {
        let program = cell_program().unwrap_or_default();
        assert!(!program.is_empty());
        // The kernel takes at most 4096 instructions of one filter.
        assert!(program.len() <= 4096, "{} instructions", program.len());
        // Every jump is short, so that none can leave the program: each test
        // lies in a chain with its answer next to it.
        for step in &program {
            if step.code & 0x07 == libc::BPF_JMP as u16 {
                assert!(
                    step.jt <= 3 && step.jf <= 3,
                    "a jump further than the next answer: {step:#x?}"
                );
            }
        }
        // The last instruction is what every allowed call reaches.
        assert_eq!(program.last().map(|step| step.k), Some(ALLOW));
    }

    #[test]
    fn every_refused_call_is_answered_with_its_error() {
        let program = cell_program().unwrap();
        let arch = arch_of(&program);
        let mut checked = 0;
        for call in Call::ALL {
            let Some(error) = call.refusal() else {
                continue;
            };
            let number = call.number();
            if number < 0 {
                continue;
            }
            assert_eq!(
                run(&program, arch, number as u32, 0, 0),
                errno(error),
                "{call:?} must be refused"
            );
            checked += 1;
        }
        assert!(
            checked >= 30,
            "the table of this machine knows fewer calls than expected"
        );
    }

    #[test]
    fn ordinary_calls_pass() {
        let program = cell_program().unwrap();
        let arch = arch_of(&program);
        for call in [
            libc::SYS_read,
            libc::SYS_write,
            libc::SYS_openat,
            libc::SYS_getpid,
        ] {
            assert_eq!(run(&program, arch, call as u32, 0, 0), ALLOW);
        }
        // The last number the kernel gives out is one of its own.
        assert_eq!(run(&program, arch, syscalls::HIGHEST, 0, 0), ALLOW);
    }

    /// A call the filter has never heard of does not go through: Linux fills
    /// an old gap now and then, and adds calls above the table.
    #[test]
    fn numbers_the_kernel_gives_to_no_call_are_missing() {
        let program = cell_program().unwrap();
        let arch = arch_of(&program);
        let missing = errno(libc::ENOSYS);
        // Above the table.
        assert_eq!(run(&program, arch, syscalls::HIGHEST + 1, 0, 0), missing);
        if let Some(private) = syscalls::PRIVATE_FROM {
            // Up to where the calls private to the machine begin, which may be made.
            assert_eq!(run(&program, arch, private - 1, 0, 0), missing);
            assert_eq!(run(&program, arch, private, 0, 0), ALLOW);
        }
        // The highest of all is an x32 call on x86-64, and kills there.
        assert_eq!(
            run(&program, arch, u32::MAX, 0, 0),
            if syscalls::X32_SHARES_THE_MACHINE_CODE {
                KILLED
            } else {
                missing
            }
        );
        for &(first, last) in syscalls::UNSPENT {
            for number in [first, (first + last) / 2, last] {
                assert_eq!(
                    run(&program, arch, number, 0, 0),
                    missing,
                    "{number} is given to no call"
                );
            }
            // The numbers around the run are given out, and are not caught by it.
            if first > 0 {
                assert_ne!(run(&program, arch, first - 1, 0, 0), missing);
            }
            assert_ne!(run(&program, arch, last + 1, 0, 0), missing);
        }
    }

    /// No number of a call rSandBox names lies in a run it says is given to
    /// none: the two come from the same kernel table.
    #[test]
    fn the_runs_given_to_no_call_hold_no_named_call() {
        for call in Call::ALL {
            let number = call.number();
            if number < 0 {
                continue;
            }
            assert!(
                number as u32 <= syscalls::HIGHEST,
                "{call:?} lies above the table"
            );
            assert!(
                !syscalls::UNSPENT
                    .iter()
                    .any(|&(first, last)| (first..=last).contains(&(number as u32))),
                "{call:?} lies in a run given to no call"
            );
        }
    }

    #[test]
    fn another_machine_code_is_killed_before_its_calls_are_looked_at() {
        let program = cell_program().unwrap();
        let arch = arch_of(&program);
        assert_eq!(run(&program, arch ^ 1, 0, 0, 0), KILLED);
        assert_eq!(
            run(&program, arch ^ 1, libc::SYS_getpid as u32, 0, 0),
            KILLED
        );
    }

    #[cfg(target_arch = "x86_64")]
    #[test]
    fn x32_calls_are_killed_even_when_their_number_is_an_allowed_call() {
        let program = cell_program().unwrap();
        let arch = arch_of(&program);
        let bit = X32_SYSCALL_BIT;
        assert_eq!(
            run(&program, arch, bit | libc::SYS_getpid as u32, 0, 0),
            KILLED
        );
        assert_eq!(
            run(&program, arch, bit | libc::SYS_mount as u32, 0, 0),
            KILLED
        );
        assert_eq!(run(&program, arch, bit, 0, 0), KILLED);
    }

    #[test]
    fn clone_is_refused_only_when_it_asks_for_a_namespace() {
        let program = cell_program().unwrap();
        let arch = arch_of(&program);
        let clone = Call::Clone.number() as u32;
        let argument = if cfg!(target_arch = "s390x") { 1 } else { 0 };
        let (first, second) = if argument == 0 {
            (libc::SIGCHLD as u32, 0)
        } else {
            (0, libc::SIGCHLD as u32)
        };
        assert_eq!(run(&program, arch, clone, first, second), ALLOW);
        for flag in [
            libc::CLONE_NEWUSER,
            libc::CLONE_NEWNS,
            libc::CLONE_NEWPID,
            libc::CLONE_NEWNET,
            libc::CLONE_NEWTIME,
            libc::CLONE_NEWCGROUP,
        ] {
            let (first, second) = if argument == 0 {
                (libc::SIGCHLD as u32 | flag as u32, 0)
            } else {
                (0, libc::SIGCHLD as u32 | flag as u32)
            };
            assert_eq!(
                run(&program, arch, clone, first, second),
                errno(libc::EPERM),
                "clone with {flag:#x} must be refused"
            );
        }
    }

    #[test]
    fn the_flags_of_clone_are_read_from_the_lower_half() {
        assert_eq!(low_half(16, false), 16, "little-endian: lower half first");
        assert_eq!(low_half(16, true), 20, "big-endian: lower half second");
    }

    #[test]
    fn clone3_is_missing_so_that_the_library_falls_back() {
        let program = cell_program().unwrap();
        let arch = arch_of(&program);
        let number = Call::Clone3.number();
        if number >= 0 {
            assert_eq!(
                run(&program, arch, number as u32, 0, 0),
                errno(libc::ENOSYS)
            );
        }
    }
}
