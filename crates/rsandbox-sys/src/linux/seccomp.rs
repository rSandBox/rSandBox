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

/// How a cell reaches the network.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Network {
    /// A network namespace of the cell's own: nothing to reach but itself.
    Own,
    /// The host's network. Only the sockets the grants can hold can be made.
    Shared {
        /// Whether datagrams may be sent and received.
        udp: bool,
        /// Whether anything may listen for connections.
        listen: bool,
    },
}

/// The families of socket a cell may make where the network is the host's.
/// Unix sockets are held by the rules for files and, the abstract ones, by
/// Landlock's scope; `AF_ALG` is the kernel's cipher service and reaches no
/// network. Netlink is not among them: measured on kernels 6.18 and 7.0, a
/// datagram of the protocol kept for programs reached the netlink socket of a
/// process of the host, and on 6.18 the process connector handed the cell the
/// events of every process of the host. Every other family reaches something
/// no grant names too: a packet socket sees every frame, Bluetooth and VSOCK
/// reach devices and the host of a virtual machine.
const SHARED_FAMILIES: [u32; 4] = [
    libc::AF_UNIX as u32,
    libc::AF_ALG as u32,
    libc::AF_INET as u32,
    libc::AF_INET6 as u32,
];
/// The bits of the type of a socket that say which kind it is; the rest are
/// flags such as `SOCK_CLOEXEC`.
const SOCK_KIND: u32 = 0xf;
const SOCK_STREAM: u32 = libc::SOCK_STREAM as u32;
const SOCK_DGRAM: u32 = libc::SOCK_DGRAM as u32;
const IPPROTO_IP: u32 = libc::IPPROTO_IP as u32;
const IPPROTO_TCP: u32 = libc::IPPROTO_TCP as u32;
const IPPROTO_UDP: u32 = libc::IPPROTO_UDP as u32;

/// `MSG_FASTOPEN`: the flag that sends data with the first packet of a
/// connection, which starts the connection.
const MSG_FASTOPEN: u32 = libc::MSG_FASTOPEN as u32;
/// The calls that take the flag of Fast Open, and the argument of each that
/// holds the flags.
/// The `ioctl` requests that put input into a terminal: `TIOCSTI`, a byte
/// as if typed, and `TIOCLINUX`, of which one form pastes the console's
/// selection. Each fits in the 32 bits the kernel reads of a request.
const TERMINAL_INPUT: [u32; 2] = [libc::TIOCSTI as u32, libc::TIOCLINUX as u32];

const FAST_OPEN: [(Call, u32); 3] = [(Call::Sendto, 3), (Call::Sendmsg, 2), (Call::Sendmmsg, 3)];

/// The number of `call` on this machine, where it has one.
fn number(call: Call) -> Option<u32> {
    let number = call.number();
    (number >= 0).then_some(number as u32)
}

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

/// Keep only the bits of `mask` in the loaded word.
fn masked(mask: u32) -> libc::sock_filter {
    libc::sock_filter {
        code: (libc::BPF_ALU | libc::BPF_AND | libc::BPF_K) as u16,
        jt: 0,
        jf: 0,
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
/// 6. `ioctl` is refused for the two requests that put input into a
///    terminal, `TIOCSTI` and `TIOCLINUX`, on any descriptor: a program of a
///    cell holding the terminal it was started from could otherwise type a
///    command into the shell that started it, to run outside the cell when
///    the cell ends. The kernel already refuses `TIOCSTI` on a terminal that
///    is not the caller's own, and the cell has a session of its own; this
///    holds on every kernel whatever its settings. The request is read from
///    the lower half of its argument alone, as the kernel reads it.
/// 7. Where the network is the host's, `socket` is looked at by its family,
///    type and protocol; `listen` is refused unless something may listen; and
///    a send with the flag of Fast Open, which starts a connection that no
///    rule of Landlock sees, is refused ([`sockets`]).
/// 8. Everything else passes.
///
/// `None` on an architecture rSandBox has no table for.
pub fn cell_program(network: Network) -> Option<Vec<libc::sock_filter>> {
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
        // The rules after this one test the call's number, and the flags of
        // a clone are not it.
        program.push(load(number));
    }
    let control = Call::Ioctl.number();
    if control >= 0 {
        let request = low_half(arguments + 8, cfg!(target_endian = "big"));
        let [inject, console] = TERMINAL_INPUT;
        program.push(equal(control as u32, 0, 4));
        program.push(load(request));
        program.push(equal(inject, 1, 0));
        program.push(equal(console, 0, 1));
        program.push(refused(libc::EPERM));
        program.push(load(number));
    }
    if let Network::Shared { udp, listen } = network {
        sockets(
            &mut program,
            udp,
            listen,
            arguments,
            cfg!(target_endian = "big"),
        );
    }
    program.push(answer(libc::SECCOMP_RET_ALLOW));
    Some(program)
}

/// The rules for sockets where the network is the host's. Appended to
/// `program`; the answer that lets a call pass must come right after them.
///
/// A family other than the allowed ones could reach something no grant names:
/// packet sockets see every frame, Bluetooth and VSOCK reach devices and the
/// host of a virtual machine. Of the internet family only the kinds granted
/// may be made: streams, and datagrams with `--udp`.
///
/// `listen` is refused unless something was granted to listen. Landlock holds
/// the port of a socket that is bound, and nothing holds the port the kernel
/// gives a socket that was never bound when it listens: measured on kernels
/// 6.18 and 7.0, such a socket listens on every address, on a port of the
/// kernel's choosing. So the call is not made at all without a grant, which
/// closes the Unix sockets of the cell's own to listening as well.
///
/// Landlock holds the port of a connection when `connect` is called. A send
/// with the flag of Fast Open starts a connection without that call, to any
/// port: measured on kernel 6.18, a cell granted one port reached another
/// this way, where `connect` was refused; on 7.0 the kernel refused it as it
/// refuses `connect`. So the flag is refused here, on every kernel. It counts
/// only in the flags of the call itself; in the header of a message, measured
/// on both kernels, the kernel does not act on it.
fn sockets(
    program: &mut Vec<libc::sock_filter>,
    udp: bool,
    listen: bool,
    arguments: u32,
    big_endian: bool,
) {
    // The old multiplexer of the socket calls cannot be looked into: its
    // arguments lie behind a pointer. It answers ENOSYS, and the C library
    // falls back to the calls themselves.
    if let Some(old) = number(Call::Socketcall) {
        program.push(equal(old, 0, 1));
        program.push(refused(libc::ENOSYS));
    }
    if !listen {
        if let Some(listen) = number(Call::Listen) {
            program.push(equal(listen, 0, 1));
            program.push(refused(libc::EPERM));
        }
    }
    for &(call, argument) in &FAST_OPEN {
        if let Some(number) = number(call) {
            let flags = low_half(arguments + 8 * argument, big_endian);
            program.push(equal(number, 0, 3));
            program.push(load(flags));
            program.push(any_bit(MSG_FASTOPEN, 0, 1));
            program.push(refused(libc::EPERM));
        }
    }
    let Some(socket) = number(Call::Socket) else {
        return;
    };
    let domain = low_half(arguments, big_endian);
    let kind = low_half(arguments + 8, big_endian);
    let protocol = low_half(arguments + 16, big_endian);
    let [unix, alg, inet, inet6] = SHARED_FAMILIES;
    // Every jump is counted from here, to one of the instructions that end a
    // way: a refusal, or the answer that lets a call pass, which follows the
    // block. The block is as long without the grant for datagrams as with it:
    // what changes is whether a datagram is looked at or refused at once.
    let end = 19;
    let pass = |at: usize| (end - 1 - at) as u8;
    let stop = |at: usize| (end - 2 - at) as u8;
    let mut block = vec![
        load(std::mem::offset_of!(libc::seccomp_data, nr) as u32),
        equal(socket, 0, pass(1)),
        load(domain),
        equal(unix, pass(3), 0),
        equal(alg, pass(4), 0),
        // Of the internet family: IPv6 skips the test for IPv4; neither is refused.
        equal(inet6, 1, 0),
        equal(inet, 0, stop(6)),
        load(kind),
        masked(SOCK_KIND),
        // A stream skips the tests for datagrams, and gets its own.
        equal(SOCK_STREAM, 5, 0),
        // A datagram goes on only where datagrams are granted.
        if udp {
            equal(SOCK_DGRAM, 0, stop(10))
        } else {
            refused(libc::EACCES)
        },
        load(protocol),
        equal(IPPROTO_IP, pass(12), 0),
        equal(IPPROTO_UDP, pass(13), 0),
        refused(libc::EACCES),
        load(protocol),
        equal(IPPROTO_IP, pass(16), 0),
        equal(IPPROTO_TCP, pass(17), 0),
    ];
    block.push(refused(libc::EACCES));
    debug_assert_eq!(block.len(), end);
    program.extend(block);
}

/// A program as the kernel takes it, an instruction at a time: its code,
/// its two jumps and its value, little-endian whatever the machine, so that
/// the same program has the same bytes everywhere. What the record's digest
/// of the filter is taken over.
pub fn bytes_of(program: &[libc::sock_filter]) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(program.len() * 8);
    for instruction in program {
        bytes.extend(instruction.code.to_le_bytes());
        bytes.push(instruction.jt);
        bytes.push(instruction.jf);
        bytes.extend(instruction.k.to_le_bytes());
    }
    bytes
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
    const CLOSED: Network = Network::Shared {
        udp: false,
        listen: false,
    };

    /// The answer a program gives to one call, found the way the kernel does:
    /// by running it on the words seccomp would hand it.
    fn run(
        program: &[libc::sock_filter],
        arch: u32,
        number: u32,
        first: u32,
        second: u32,
        third: u32,
    ) -> u32 {
        run_arguments(program, arch, number, [first, second, third, 0])
    }

    /// The same, with the fourth argument as well: `sendto` takes its flags
    /// there.
    fn run_arguments(
        program: &[libc::sock_filter],
        arch: u32,
        number: u32,
        arguments: [u32; 4],
    ) -> u32 {
        let [first, second, third, fourth] = arguments;
        // `seccomp_data`: the call number, the machine code, the instruction
        // pointer and six arguments, as 32-bit words on a little-endian machine.
        let words = [
            number, arch, 0, 0, first, 0, second, 0, third, 0, fourth, 0, 0, 0, 0, 0,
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
            } else if kind == libc::BPF_ALU as u16 {
                assert_eq!(
                    test,
                    libc::BPF_AND as u16,
                    "an operation the test does not know: {step:#x?}"
                );
                loaded &= step.k;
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
                assert!(at < program.len(), "a jump left the program");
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

    #[test]
    fn every_call_made_to_show_a_refusal_is_refused_with_its_answer() {
        // The calls a test makes in a cell must be refused by the filter as
        // they are made, or the test would show nothing; and no call the
        // filter refuses may be left out of them.
        for program in [own(), cell_program(CLOSED).unwrap()] {
            let arch = arch_of(&program);
            for refused in crate::linux::REFUSED {
                let number = refused.call.number();
                if number < 0 {
                    continue;
                }
                let mut words = [0u32; 4];
                for (word, argument) in words.iter_mut().zip(refused.arguments) {
                    *word = *argument as u32;
                }
                assert_eq!(
                    run_arguments(&program, arch, number as u32, words),
                    errno(refused.filter),
                    "{}",
                    refused.name
                );
                if let Some(refusal) = refused.call.refusal() {
                    assert_eq!(refusal, refused.filter, "{}", refused.name);
                }
            }
        }
        for call in Call::ALL {
            if call.refusal().is_some() || call == Call::Clone {
                assert!(
                    crate::linux::REFUSED
                        .iter()
                        .any(|refused| refused.call == call),
                    "{call:?} is refused, and no call shows it in a cell"
                );
            }
        }
    }

    fn own() -> Vec<libc::sock_filter> {
        cell_program(Network::Own).unwrap()
    }

    /// The program must end every path in an answer, and fit in the kernel's limits.
    #[test]
    fn a_cell_program_fits_what_seccomp_accepts() {
        for network in [
            Network::Own,
            CLOSED,
            Network::Shared {
                udp: true,
                listen: false,
            },
            Network::Shared {
                udp: true,
                listen: true,
            },
        ] {
            let program = cell_program(network).unwrap_or_default();
            assert!(!program.is_empty());
            // The kernel takes at most 4096 instructions of one filter.
            assert!(program.len() <= 4096, "{} instructions", program.len());
            // No jump leaves the program, whichever way it goes.
            for (at, step) in program.iter().enumerate() {
                if step.code & 0x07 == libc::BPF_JMP as u16 {
                    assert!(
                        at + 1 + step.jt as usize <= program.len()
                            && at + 1 + step.jf as usize <= program.len(),
                        "a jump out of the program: {step:#x?} at {at}"
                    );
                }
                // A comparison needs something loaded; so does an operation.
                if step.code & 0x07 != libc::BPF_LD as u16 {
                    assert!(
                        step.code & 0x07 != libc::BPF_ALU as u16
                            || step.code & 0xf0 == libc::BPF_AND as u16,
                        "an operation the kernel may not have: {step:#x?}"
                    );
                }
            }
            // The last instruction is what every allowed call reaches.
            assert_eq!(program.last().map(|step| step.k), Some(ALLOW));
        }
    }

    #[test]
    fn every_refused_call_is_answered_with_its_error() {
        for program in [own(), cell_program(CLOSED).unwrap()] {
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
                    run(&program, arch, number as u32, 0, 0, 0),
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
    }

    #[test]
    fn ordinary_calls_pass() {
        let program = own();
        let arch = arch_of(&program);
        for call in [
            libc::SYS_read,
            libc::SYS_write,
            libc::SYS_openat,
            libc::SYS_getpid,
        ] {
            assert_eq!(run(&program, arch, call as u32, 0, 0, 0), ALLOW);
        }
        // The last number the kernel gives out is one of its own.
        assert_eq!(run(&program, arch, syscalls::HIGHEST, 0, 0, 0), ALLOW);
    }

    /// A call the filter has never heard of does not go through: Linux fills
    /// an old gap now and then, and adds calls above the table.
    #[test]
    fn numbers_the_kernel_gives_to_no_call_are_missing() {
        let program = own();
        let arch = arch_of(&program);
        let missing = errno(libc::ENOSYS);
        // Above the table.
        assert_eq!(run(&program, arch, syscalls::HIGHEST + 1, 0, 0, 0), missing);
        if let Some(private) = syscalls::PRIVATE_FROM {
            // Up to where the calls private to the machine begin, which may be made.
            assert_eq!(run(&program, arch, private - 1, 0, 0, 0), missing);
            assert_eq!(run(&program, arch, private, 0, 0, 0), ALLOW);
        }
        // The highest of all is an x32 call on x86-64, and kills there.
        assert_eq!(
            run(&program, arch, u32::MAX, 0, 0, 0),
            if syscalls::X32_SHARES_THE_MACHINE_CODE {
                KILLED
            } else {
                missing
            }
        );
        for &(first, last) in syscalls::UNSPENT {
            for number in [first, (first + last) / 2, last] {
                assert_eq!(
                    run(&program, arch, number, 0, 0, 0),
                    missing,
                    "{number} is given to no call"
                );
            }
            // The numbers around the run are given out, and are not caught by it.
            if first > 0 {
                assert_ne!(run(&program, arch, first - 1, 0, 0, 0), missing);
            }
            assert_ne!(run(&program, arch, last + 1, 0, 0, 0), missing);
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
        let program = own();
        let arch = arch_of(&program);
        assert_eq!(run(&program, arch ^ 1, 0, 0, 0, 0), KILLED);
        assert_eq!(
            run(&program, arch ^ 1, libc::SYS_getpid as u32, 0, 0, 0),
            KILLED
        );
    }

    #[cfg(target_arch = "x86_64")]
    #[test]
    fn x32_calls_are_killed_even_when_their_number_is_an_allowed_call() {
        let program = own();
        let arch = arch_of(&program);
        let bit = X32_SYSCALL_BIT;
        assert_eq!(
            run(&program, arch, bit | libc::SYS_getpid as u32, 0, 0, 0),
            KILLED
        );
        assert_eq!(
            run(&program, arch, bit | libc::SYS_mount as u32, 0, 0, 0),
            KILLED
        );
        assert_eq!(run(&program, arch, bit, 0, 0, 0), KILLED);
    }

    #[test]
    fn clone_is_refused_only_when_it_asks_for_a_namespace() {
        let program = own();
        let arch = arch_of(&program);
        let clone = Call::Clone.number() as u32;
        let argument = if cfg!(target_arch = "s390x") { 1 } else { 0 };
        let (first, second) = if argument == 0 {
            (libc::SIGCHLD as u32, 0)
        } else {
            (0, libc::SIGCHLD as u32)
        };
        assert_eq!(run(&program, arch, clone, first, second, 0), ALLOW);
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
                run(&program, arch, clone, first, second, 0),
                errno(libc::EPERM),
                "clone with {flag:#x} must be refused"
            );
        }
    }

    #[test]
    fn a_clone_is_not_taken_for_another_call_by_its_flags() {
        // The flags of a clone that asks for no namespace go on to the rules
        // after it. Where they equal the number of a call those rules refuse,
        // the clone must still pass: here, an exit signal numbered as
        // `listen` is, where the network is shared and nothing may listen.
        let program = cell_program(Network::Shared {
            udp: false,
            listen: false,
        })
        .unwrap();
        let arch = arch_of(&program);
        let clone = Call::Clone.number() as u32;
        for flags in [Call::Listen.number(), Call::Ioctl.number()] {
            let Ok(flags) = u32::try_from(flags) else {
                continue;
            };
            let (first, second) = if cfg!(target_arch = "s390x") {
                (0, flags)
            } else {
                (flags, 0)
            };
            assert_eq!(run(&program, arch, clone, first, second, 0), ALLOW);
        }
    }

    #[test]
    fn the_requests_that_type_into_a_terminal_are_refused() {
        for program in [
            own(),
            cell_program(Network::Shared {
                udp: true,
                listen: true,
            })
            .unwrap(),
        ] {
            let arch = arch_of(&program);
            let ioctl = Call::Ioctl.number() as u32;
            for request in TERMINAL_INPUT {
                assert_eq!(
                    run(&program, arch, ioctl, 0, request, 0),
                    errno(libc::EPERM),
                    "{request:#x}"
                );
            }
            // Every other request passes: the ones a terminal is driven with,
            // and the ones of any other device.
            for request in [
                libc::TCGETS as u32,
                libc::TCSETS as u32,
                libc::TIOCGWINSZ as u32,
                libc::TIOCSWINSZ as u32,
                libc::FIONREAD as u32,
                libc::TIOCSCTTY as u32,
            ] {
                assert_eq!(
                    run(&program, arch, ioctl, 0, request, 0),
                    ALLOW,
                    "{request:#x}"
                );
            }
            // The two requests are of `ioctl` alone.
            let read = libc::SYS_read as u32;
            assert_eq!(run(&program, arch, read, 0, TERMINAL_INPUT[0], 0), ALLOW);
        }
    }

    #[test]
    fn the_flags_of_clone_are_read_from_the_lower_half() {
        assert_eq!(low_half(16, false), 16, "little-endian: lower half first");
        assert_eq!(low_half(16, true), 20, "big-endian: lower half second");
    }

    #[test]
    fn clone3_is_missing_so_that_the_library_falls_back() {
        let program = own();
        let arch = arch_of(&program);
        let number = Call::Clone3.number();
        if number >= 0 {
            assert_eq!(
                run(&program, arch, number as u32, 0, 0, 0),
                errno(libc::ENOSYS)
            );
        }
    }

    // ---- sockets, where the network is the host's ------------------------------------------

    const STREAM: u32 = libc::SOCK_STREAM as u32;
    const DGRAM: u32 = libc::SOCK_DGRAM as u32;
    const RAW: u32 = libc::SOCK_RAW as u32;
    const TCP: u32 = libc::IPPROTO_TCP as u32;
    const UDP: u32 = libc::IPPROTO_UDP as u32;
    const SCTP: u32 = libc::IPPROTO_SCTP as u32;
    const UDPLITE: u32 = libc::IPPROTO_UDPLITE as u32;
    const ICMP: u32 = libc::IPPROTO_ICMP as u32;
    const FLAGS: u32 = (libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK) as u32;

    fn socket_in(network: Network, domain: u32, kind: u32, protocol: u32) -> u32 {
        let program = cell_program(network).unwrap();
        let arch = arch_of(&program);
        let number = Call::Socket.number();
        assert!(number >= 0, "this machine has no socket call");
        run(&program, arch, number as u32, domain, kind, protocol)
    }

    fn shared(udp: bool) -> Network {
        Network::Shared { udp, listen: false }
    }

    /// In a namespace of its own any socket can be made: it reaches nothing.
    #[test]
    fn in_a_network_of_its_own_every_socket_can_be_made() {
        for (domain, kind, protocol) in [
            (libc::AF_PACKET, RAW, 0),
            (libc::AF_VSOCK, STREAM, 0),
            (libc::AF_INET, DGRAM, UDP),
            (libc::AF_INET, RAW, ICMP),
        ] {
            assert_eq!(
                socket_in(Network::Own, domain as u32, kind, protocol),
                ALLOW,
                "{domain} {kind} {protocol}"
            );
        }
    }

    #[test]
    fn where_the_network_is_shared_only_the_held_families_can_be_made() {
        let refused = errno(libc::EACCES);
        let udp = shared(true);
        // Unix sockets are files; AF_ALG is the kernel's cipher service.
        for (domain, kind) in [
            (libc::AF_UNIX, STREAM),
            (libc::AF_UNIX, DGRAM),
            (libc::AF_UNIX, RAW),
            (libc::AF_ALG, libc::SOCK_SEQPACKET as u32),
        ] {
            assert_eq!(
                socket_in(udp, domain as u32, kind, 0),
                ALLOW,
                "{domain} {kind}"
            );
        }
        // Every other family reaches something no grant names, on every kernel.
        // Netlink among them: it hands a message to the sockets of the host's
        // processes, and the events of those processes to the cell.
        for domain in [
            libc::AF_NETLINK,
            libc::AF_PACKET,
            libc::AF_VSOCK,
            libc::AF_BLUETOOTH,
            libc::AF_TIPC,
            libc::AF_CAN,
            libc::AF_NFC,
            libc::AF_X25,
            libc::AF_APPLETALK,
            libc::AF_KEY,
            libc::AF_IEEE802154,
            libc::AF_RXRPC,
            libc::AF_UNSPEC,
        ] {
            assert_eq!(
                socket_in(udp, domain as u32, STREAM, 0),
                refused,
                "family {domain}"
            );
        }
    }

    #[test]
    fn where_the_network_is_shared_the_internet_family_holds_to_its_kinds() {
        let refused = errno(libc::EACCES);
        for family in [libc::AF_INET, libc::AF_INET6] {
            let domain = family as u32;
            // Streams, with the flags programs add, over TCP or the default.
            for kind in [STREAM, STREAM | FLAGS, (STREAM | FLAGS) & !0x800] {
                for protocol in [0, TCP] {
                    assert_eq!(socket_in(shared(false), domain, kind, protocol), ALLOW);
                }
            }
            // No datagrams without the grant.
            assert_eq!(socket_in(shared(false), domain, DGRAM, 0), refused);
            assert_eq!(socket_in(shared(false), domain, DGRAM, UDP), refused);
            // With it, datagrams over UDP or the default, and nothing more.
            assert_eq!(socket_in(shared(true), domain, DGRAM, 0), ALLOW);
            assert_eq!(socket_in(shared(true), domain, DGRAM | FLAGS, UDP), ALLOW);
            // Raw, other protocols on a stream, and look-alikes of UDP.
            for (kind, protocol) in [
                (RAW, 0),
                (RAW, ICMP),
                (RAW, TCP),
                (STREAM, SCTP),
                (STREAM, UDP),
                (STREAM, 257), // MPTCP
                (DGRAM, UDPLITE),
                (DGRAM, SCTP),
                (libc::SOCK_SEQPACKET as u32, 0),
            ] {
                for udp in [false, true] {
                    assert_eq!(
                        socket_in(shared(udp), domain, kind, protocol),
                        refused,
                        "{family} {kind} {protocol}"
                    );
                }
            }
        }
    }

    #[test]
    fn nothing_listens_where_nothing_was_granted_to() {
        let listen = Call::Listen.number();
        assert!(listen >= 0, "this machine has no listen call");
        for (network, expected) in [
            (Network::Own, ALLOW),
            (CLOSED, errno(libc::EPERM)),
            (shared(true), errno(libc::EPERM)),
            (
                Network::Shared {
                    udp: false,
                    listen: true,
                },
                ALLOW,
            ),
        ] {
            let program = cell_program(network).unwrap();
            assert_eq!(
                run(&program, arch_of(&program), listen as u32, 0, 0, 0),
                expected,
                "{network:?}"
            );
        }
    }

    /// The old multiplexer hides its arguments behind a pointer, so it is
    /// missing where the network is shared: the C library falls back.
    #[test]
    fn the_old_socket_multiplexer_is_missing_where_the_network_is_shared() {
        let Some(old) = super::number(Call::Socketcall) else {
            return;
        };
        for (network, expected) in [
            (Network::Own, ALLOW),
            (CLOSED, errno(libc::ENOSYS)),
            (shared(true), errno(libc::ENOSYS)),
        ] {
            let program = cell_program(network).unwrap();
            assert_eq!(
                run(&program, arch_of(&program), old, 0, 0, 0),
                expected,
                "{network:?}"
            );
        }
    }

    /// A call next to the looked-at ones passes as before: the rules of the
    /// socket block end at their own call.
    #[test]
    fn the_socket_rules_touch_no_other_call() {
        let program = cell_program(shared(true)).unwrap();
        let arch = arch_of(&program);
        let socket = Call::Socket.number() as u32;
        // The numbers around `socket`, whatever they are, are not looked at by family.
        for number in [socket - 1, socket + 1] {
            if number > syscalls::HIGHEST {
                continue;
            }
            let answer = run(&program, arch, number, libc::AF_PACKET as u32, RAW, 0);
            assert_ne!(
                answer,
                errno(libc::EACCES),
                "number {number} was taken for socket"
            );
        }
    }

    /// Landlock holds a port when `connect` is called, and a send with the
    /// flag of Fast Open starts a connection without that call. The flag is
    /// refused on every call that takes it, wherever in the flags it is, and
    /// nothing else about those calls is touched.
    #[test]
    fn a_send_with_the_flag_of_fast_open_is_refused_where_the_network_is_shared() {
        let refused = errno(libc::EPERM);
        for (call, argument) in FAST_OPEN {
            let number = call.number();
            assert!(number >= 0, "this machine has no {call:?}");
            for network in [
                CLOSED,
                shared(true),
                Network::Shared {
                    udp: false,
                    listen: true,
                },
            ] {
                let program = cell_program(network).unwrap();
                let arch = arch_of(&program);
                for flags in [
                    MSG_FASTOPEN,
                    MSG_FASTOPEN | libc::MSG_DONTWAIT as u32,
                    !0,
                    1 << 31 | MSG_FASTOPEN,
                ] {
                    let mut arguments = [0; 4];
                    arguments[argument as usize] = flags;
                    assert_eq!(
                        run_arguments(&program, arch, number as u32, arguments),
                        refused,
                        "{call:?} with the flags {flags:#x}, in {network:?}"
                    );
                }
                // Without the flag the call passes, whatever else its flags say.
                for flags in [
                    0,
                    libc::MSG_DONTWAIT as u32,
                    libc::MSG_OOB as u32 | libc::MSG_NOSIGNAL as u32,
                    !MSG_FASTOPEN,
                ] {
                    let mut arguments = [0; 4];
                    arguments[argument as usize] = flags;
                    assert_eq!(
                        run_arguments(&program, arch, number as u32, arguments),
                        ALLOW,
                        "{call:?} with the flags {flags:#x}, in {network:?}"
                    );
                }
            }
            // In a network of its own the flag is nothing: a connection it
            // would start reaches nothing but the cell.
            let program = own();
            let mut arguments = [0; 4];
            arguments[argument as usize] = MSG_FASTOPEN;
            assert_eq!(
                run_arguments(&program, arch_of(&program), number as u32, arguments),
                ALLOW,
                "{call:?} in a network of its own"
            );
        }
    }
}
