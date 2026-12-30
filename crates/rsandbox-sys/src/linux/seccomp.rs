// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The rSandBox Project and contributors

//! seccomp: a small BPF program the kernel runs before every system call.
//! Filters are inherited by children and execs, and can only be tightened.

use super::syscalls::{self, Call};
use std::io;

/// `SECCOMP_RET_DATA`: the bits of a seccomp answer that carry a number.
const DATA: u32 = 0x0000_ffff;

/// The answer that lets a call through to the kernel.
const ALLOW: u32 = libc::SECCOMP_RET_ALLOW;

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

/// Calls most programs do without, closed in a cell unless they are asked
/// for by name. None of them reaches out of a cell; each is a part of the
/// kernel that a program with nothing to do there should not be able to try.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Group {
    /// Tracing the other processes of the cell, and reading and writing their
    /// memory: a debugger, strace, and the leak check of a program built with
    /// AddressSanitizer.
    Debug,
    /// The asynchronous reads and writes of libaio.
    Aio,
    /// Where memory is placed on a machine with several nodes.
    Numa,
}

impl Group {
    /// Every group.
    pub const ALL: [Group; 3] = [Group::Debug, Group::Aio, Group::Numa];

    /// What it is called where it is asked for.
    pub fn name(self) -> &'static str {
        match self {
            Group::Debug => "debug",
            Group::Aio => "aio",
            Group::Numa => "numa",
        }
    }

    /// The group that goes by `name`.
    pub fn named(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|group| group.name() == name)
    }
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
/// The `ioctl` requests that put input into a terminal: `TIOCSTI`, a byte
/// as if typed, and `TIOCLINUX`, of which one form pastes the console's
/// selection. Each fits in the 32 bits the kernel reads of a request.
const TERMINAL_INPUT: [u32; 2] = [libc::TIOCSTI as u32, libc::TIOCLINUX as u32];

/// The calls that take the flag of Fast Open, and the argument of each that
/// holds the flags.
const FAST_OPEN: [(Call, u32); 4] = [
    (Call::Send, 3),
    (Call::Sendto, 3),
    (Call::Sendmsg, 2),
    (Call::Sendmmsg, 3),
];

/// The number of `call` on this machine, where it has one.
fn number(call: Call) -> Option<u32> {
    let number = call.number();
    (number >= 0).then_some(number as u32)
}

/// Whether every cell may make the call of this number, whatever its
/// arguments.
fn listed(number: u32) -> bool {
    syscalls::ALLOWED
        .iter()
        .any(|&(first, last)| (first..=last).contains(&number))
}

/// What a cell that was given no group answers to a call of this number, as
/// the list has it: the error, or `None` where the call goes through, if only
/// with some arguments. For making each and seeing that it is so.
pub fn answer_to(number: u32) -> Option<libc::c_int> {
    if listed(number) {
        return None;
    }
    match Call::ALL
        .into_iter()
        .find(|call| self::number(*call) == Some(number))
    {
        Some(call) => call.refusal(),
        None => Some(libc::ENOSYS),
    }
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

/// The filter of a cell: the calls on a list go through, and no other.
///
/// In this order, each for every later process too:
///
/// 1. A call made in another machine code, which none of the tests below
///    would see, kills the process.
/// 2. On x86-64, an x32 call kills it: x32 shares the machine code tag, and
///    would slip past the test of the call number.
/// 3. A call every cell may make whatever its arguments passes
///    ([`syscalls::ALLOWED`]). The numbers are in order, so a common call is
///    let through after few tests, and a kernel from 5.11 on remembers the
///    answer and does not ask again.
/// 4. A plain fork passes; `clone` is refused when it asks for a namespace.
///    `clone3` answers `ENOSYS`, so the C library falls back.
/// 5. `ioctl` is refused for the two requests that put input into a
///    terminal, `TIOCSTI` and `TIOCLINUX`, on any descriptor: a program of a
///    cell holding the terminal it was started from could otherwise type a
///    command into the shell that started it, to run outside the cell when
///    the cell ends. The kernel already refuses `TIOCSTI` on a terminal that
///    is not the caller's own, and the cell has a session of its own; this
///    holds on every kernel whatever its settings. The request is read from
///    the lower half of its argument alone, as the kernel reads it.
/// 6. Where the network is the host's, `socket` is looked at by its family,
///    type and protocol; `listen` is refused unless something may listen; and
///    a send with the flag of Fast Open, which starts a connection that no
///    rule of Landlock sees, is refused ([`sockets`]). In a network of the
///    cell's own these calls pass: there is nothing to reach.
/// 7. The calls of a [`Group`] pass where the cell was given the group.
/// 8. A call of [`Call`] with a refusal gets it: `EPERM` where a program
///    should be told that it may not.
/// 9. Everything else answers `ENOSYS`: a call the list has not, a number the
///    kernel gives to no call, and one a later kernel puts there. Linux fills
///    an old gap now and then, and adds calls above the table; a call the
///    filter has never heard of does not go through.
///
/// `None` on an architecture rSandBox has no table for.
pub fn cell_program(network: Network, groups: &[Group]) -> Option<Vec<libc::sock_filter>> {
    let arch = syscalls::audit_arch()?;
    let call_number = std::mem::offset_of!(libc::seccomp_data, nr) as u32;
    let machine = std::mem::offset_of!(libc::seccomp_data, arch) as u32;
    let arguments = std::mem::offset_of!(libc::seccomp_data, args) as u32;

    let mut program = vec![
        load(machine),
        equal(arch, 1, 0),
        answer(libc::SECCOMP_RET_KILL_PROCESS),
        load(call_number),
    ];
    if syscalls::X32_SHARES_THE_MACHINE_CODE {
        program.push(at_least(X32_SYSCALL_BIT, 0, 1));
        program.push(answer(libc::SECCOMP_RET_KILL_PROCESS));
    }
    for &(first, last) in syscalls::ALLOWED {
        // Above the run: on to the next one, which is the only test a call
        // makes for every run below it.
        program.push(at_least(last + 1, 2, 0));
        // Below it: in the gap before it.
        program.push(at_least(first, 0, 1));
        program.push(answer(ALLOW));
    }
    // From here on a rule that knows its call answers it, one way or the
    // other, so that what the rule loaded is never taken for a call's number.
    if let Some(fork) = number(Call::Clone) {
        // On s390x the flags of `clone` are its second argument.
        let flags = low_half(
            arguments + 4 * syscalls::CLONE_FLAGS_ARGUMENT,
            cfg!(target_endian = "big"),
        );
        program.push(equal(fork, 0, 4));
        program.push(load(flags));
        program.push(any_bit(NAMESPACE_FLAGS, 0, 1));
        program.push(refused(libc::EPERM));
        program.push(answer(ALLOW));
    }
    if let Some(control) = number(Call::Ioctl) {
        let request = low_half(arguments + 8, cfg!(target_endian = "big"));
        let [inject, console] = TERMINAL_INPUT;
        program.push(equal(control, 0, 5));
        program.push(load(request));
        program.push(equal(inject, 1, 0));
        program.push(equal(console, 0, 1));
        program.push(refused(libc::EPERM));
        program.push(answer(ALLOW));
    }
    match network {
        Network::Shared { udp, listen } => sockets(
            &mut program,
            udp,
            listen,
            arguments,
            cfg!(target_endian = "big"),
        ),
        Network::Own => {
            let looked_at = [Call::Socket, Call::Listen, Call::Socketcall];
            for call in looked_at
                .into_iter()
                .chain(FAST_OPEN.map(|(call, _)| call))
                .filter_map(number)
            {
                program.push(equal(call, 0, 1));
                program.push(answer(ALLOW));
            }
        }
    }
    for call in Call::ALL {
        let (Some(error), Some(here)) = (call.refusal(), number(call)) else {
            continue;
        };
        let given = call.group().is_some_and(|group| groups.contains(&group));
        program.push(equal(here, 0, 1));
        program.push(if given { answer(ALLOW) } else { refused(error) });
    }
    program.push(refused(libc::ENOSYS));
    Some(program)
}

/// The rules for sockets where the network is the host's, appended to
/// `program`. Each answers its own call and leaves the others alone.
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
    // arguments lie behind a pointer. It answers ENOSYS as every call without
    // a rule does, and the C library falls back to the calls themselves.
    if let Some(call) = number(Call::Listen) {
        program.push(equal(call, 0, 1));
        program.push(if listen {
            answer(ALLOW)
        } else {
            refused(libc::EPERM)
        });
    }
    for &(call, argument) in &FAST_OPEN {
        if let Some(number) = number(call) {
            let flags = low_half(arguments + 8 * argument, big_endian);
            program.push(equal(number, 0, 4));
            program.push(load(flags));
            program.push(any_bit(MSG_FASTOPEN, 0, 1));
            program.push(refused(libc::EPERM));
            program.push(answer(ALLOW));
        }
    }
    let Some(socket) = number(Call::Socket) else {
        return;
    };
    let domain = low_half(arguments, big_endian);
    let kind = low_half(arguments + 8, big_endian);
    let protocol = low_half(arguments + 16, big_endian);
    let [unix, alg, inet, inet6] = SHARED_FAMILIES;
    // Every jump is counted from here, to one of the last two instructions,
    // a refusal and the answer that lets the call pass, or past the block for
    // another call. The block is as long without the grant for datagrams as
    // with it: what changes is whether a datagram is looked at or refused at
    // once.
    let end = 19;
    let other = |at: usize| (end - 1 - at) as u8;
    let pass = |at: usize| (end - 2 - at) as u8;
    let stop = |at: usize| (end - 3 - at) as u8;
    let block = [
        equal(socket, 0, other(0)),
        load(domain),
        equal(unix, pass(2), 0),
        equal(alg, pass(3), 0),
        // Of the internet family: IPv6 skips the test for IPv4; neither is refused.
        equal(inet6, 1, 0),
        equal(inet, 0, stop(5)),
        load(kind),
        masked(SOCK_KIND),
        // A stream skips the tests for datagrams, and gets its own.
        equal(SOCK_STREAM, 5, 0),
        // A datagram goes on only where datagrams are granted.
        if udp {
            equal(SOCK_DGRAM, 0, stop(9))
        } else {
            refused(libc::EACCES)
        },
        load(protocol),
        equal(IPPROTO_IP, pass(11), 0),
        equal(IPPROTO_UDP, pass(12), 0),
        refused(libc::EACCES),
        load(protocol),
        equal(IPPROTO_IP, pass(15), 0),
        equal(IPPROTO_TCP, pass(16), 0),
        refused(libc::EACCES),
        answer(ALLOW),
    ];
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

    const KILLED: u32 = libc::SECCOMP_RET_KILL_PROCESS;
    const ERRNO: u32 = libc::SECCOMP_RET_ERRNO;
    const CLOSED: Network = Network::Shared {
        udp: false,
        listen: false,
    };
    const OPEN: Network = Network::Shared {
        udp: true,
        listen: true,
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
        for program in [own(), cell_program(CLOSED, &[]).unwrap()] {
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
            // The calls of the other two groups answer as if the kernel had
            // them not, as every number without a name here does: the sweep
            // over all of those makes them.
            let missing = matches!(call.group(), Some(Group::Aio | Group::Numa));
            if (call.refusal().is_some() && !missing) || call == Call::Clone {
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
        cell_program(Network::Own, &[]).unwrap()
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
            let program = cell_program(network, &[]).unwrap_or_default();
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
            // What no rule knows reaches the last instruction, and is refused.
            assert_eq!(program.last().map(|step| step.k), Some(errno(libc::ENOSYS)));
        }
    }

    #[test]
    fn every_refused_call_is_answered_with_its_error() {
        for program in [own(), cell_program(CLOSED, &[]).unwrap()] {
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

    /// Every number is asked, up to well above the last one the kernel gives
    /// out and around the calls private to a machine, in every network and
    /// with every group: what goes through is what the list says, and no
    /// other. A call whose arguments are looked at is made as a program makes
    /// it that asks for nothing.
    #[test]
    fn only_what_is_on_the_list_goes_through() {
        let numbers: Vec<u32> = (0..=syscalls::HIGHEST + 300)
            .chain(0x000e_fff0..=0x000f_0020)
            .chain((10..32).flat_map(|bit| [(1u32 << bit) - 1, 1 << bit, (1 << bit) + 1]))
            .chain([u32::MAX])
            .collect();
        for network in [Network::Own, CLOSED, shared(true), OPEN] {
            for groups in [
                &[][..],
                &[Group::Debug],
                &[Group::Aio],
                &[Group::Numa],
                &Group::ALL,
            ] {
                let program = cell_program(network, groups).unwrap();
                let arch = arch_of(&program);
                let mut passed = 0;
                for &number in &numbers {
                    // A plain fork, a request no terminal has, a Unix stream
                    // socket, and no flags for a send.
                    let answered = run(&program, arch, number, 1, 1, 0);
                    let expected = if syscalls::X32_SHARES_THE_MACHINE_CODE
                        && number >= X32_SYSCALL_BIT
                    {
                        KILLED
                    } else if listed(number) {
                        ALLOW
                    } else if let Some(call) = named(number) {
                        match (call.refusal(), call.group()) {
                            (Some(_), Some(group)) if groups.contains(&group) => ALLOW,
                            (Some(error), _) => errno(error),
                            (None, _) => match (call, network) {
                                (Call::Listen, Network::Shared { listen: false, .. }) => {
                                    errno(libc::EPERM)
                                }
                                (Call::Socketcall, Network::Shared { .. }) => errno(libc::ENOSYS),
                                _ => ALLOW,
                            },
                        }
                    } else {
                        errno(libc::ENOSYS)
                    };
                    assert_eq!(
                        answered,
                        expected,
                        "number {number}, {:?}, in {network:?} with {groups:?}",
                        named(number)
                    );
                    passed += usize::from(answered == ALLOW);
                }
                assert!((200..400).contains(&passed), "{passed} calls go through");
            }
        }
    }

    /// What [`answer_to`] says of a number is what the program answers.
    #[test]
    fn what_a_number_is_said_to_get_is_what_it_gets() {
        let program = own();
        let arch = arch_of(&program);
        for number in 0..=syscalls::HIGHEST + 64 {
            let answered = run(&program, arch, number, 1, 1, 0);
            match answer_to(number) {
                Some(error) => assert_eq!(answered, errno(error), "{number}"),
                None => assert_eq!(answered, ALLOW, "{number}"),
            }
        }
    }

    fn named(number: u32) -> Option<Call> {
        Call::ALL
            .into_iter()
            .find(|call| super::number(*call) == Some(number))
    }

    /// The program asks for a run only once every run below has said no, so
    /// they must be in order; and a call with a rule of its own must not be
    /// on the list, or its rule would never be asked.
    #[test]
    fn the_list_is_in_order_and_holds_no_call_with_a_rule() {
        let mut end = None;
        for &(first, last) in syscalls::ALLOWED {
            assert!(first <= last, "{first} to {last}");
            assert!(
                end.is_none_or(|end| first > end + 1),
                "{first} is not above {end:?}"
            );
            end = Some(last);
        }
        for call in Call::ALL {
            let Some(number) = super::number(call) else {
                continue;
            };
            assert!(number <= syscalls::HIGHEST, "{call:?} is above the table");
            let on_the_list = matches!(
                call,
                Call::LandlockCreateRuleset | Call::LandlockAddRule | Call::LandlockRestrictSelf
            );
            assert_eq!(listed(number), on_the_list, "{call:?}");
        }
    }

    /// What a C library and an ordinary program cannot do without, by the
    /// names the libc crate has for this machine.
    #[test]
    fn ordinary_calls_pass() {
        let program = own();
        let arch = arch_of(&program);
        for call in [
            libc::SYS_read,
            libc::SYS_write,
            libc::SYS_openat,
            libc::SYS_close,
            libc::SYS_getpid,
            libc::SYS_execve,
            libc::SYS_exit_group,
            libc::SYS_rt_sigaction,
            libc::SYS_rt_sigreturn,
            libc::SYS_munmap,
            libc::SYS_mprotect,
            libc::SYS_brk,
            libc::SYS_wait4,
            libc::SYS_getdents64,
            libc::SYS_getrandom,
            libc::SYS_statx,
            libc::SYS_prlimit64,
            libc::SYS_set_robust_list,
            libc::SYS_sched_getaffinity,
            libc::SYS_epoll_pwait,
            libc::SYS_pipe2,
            libc::SYS_dup3,
            libc::SYS_seccomp,
            libc::SYS_setsid,
            libc::SYS_unlinkat,
            libc::SYS_renameat2,
        ] {
            assert_eq!(run(&program, arch, call as u32, 0, 0, 0), ALLOW, "{call}");
        }
        for name in ["read", "", "Debug", "debug "] {
            assert_eq!(Group::named(name), None, "{name}");
        }
        for group in Group::ALL {
            assert_eq!(Group::named(group.name()), Some(group));
            assert!(
                Call::ALL.iter().any(|call| call.group() == Some(group)),
                "{group:?} opens nothing"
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
        let program = cell_program(CLOSED, &[]).unwrap();
        let arch = arch_of(&program);
        let clone = Call::Clone.number() as u32;
        for flags in [Call::Listen.number(), Call::Ioctl.number()] {
            let Ok(flags) = u32::try_from(flags) else {
                continue;
            };
            // On arm64 the number of `listen` has the bit of a namespace of
            // time in it. A clone with that is refused, as the test above says.
            if flags & NAMESPACE_FLAGS != 0 {
                continue;
            }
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
        for program in [own(), cell_program(OPEN, &[]).unwrap()] {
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
        let program = cell_program(network, &[]).unwrap();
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
            let program = cell_program(network, &[]).unwrap();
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
            let program = cell_program(network, &[]).unwrap();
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
        let program = cell_program(shared(true), &[]).unwrap();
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
    /// Not every machine has each of them, so a call left out would be noticed
    /// by no cell on the others.
    #[test]
    fn every_call_that_sends_is_looked_at_for_the_flag_of_fast_open() {
        let sends = Call::ALL
            .into_iter()
            .filter(|call| format!("{call:?}").starts_with("Send"));
        assert!(sends.eq(FAST_OPEN.map(|(call, _)| call)));
        for (call, argument) in FAST_OPEN {
            // send(2), sendto(2) and sendmmsg(2) take the flags fourth, after
            // a socket, what is sent and how much; sendmsg(2) third.
            assert_eq!(
                argument,
                if call == Call::Sendmsg { 2 } else { 3 },
                "{call:?}"
            );
        }
    }

    #[test]
    fn a_send_with_the_flag_of_fast_open_is_refused_where_the_network_is_shared() {
        let refused = errno(libc::EPERM);
        for (call, argument) in FAST_OPEN {
            let number = call.number();
            if number < 0 {
                // Only some machines have a `send` beside `sendto`.
                assert_eq!(call, Call::Send, "this machine has no {call:?}");
                continue;
            }
            for network in [
                CLOSED,
                shared(true),
                Network::Shared {
                    udp: false,
                    listen: true,
                },
            ] {
                let program = cell_program(network, &[]).unwrap();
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
