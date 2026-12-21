// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The rSandBox Project and contributors

//! System call numbers of the Linux kernel, one row per machine architecture.
//!
//! GENERATED FILE. `tools/syscalls.py` writes it from the kernel's own tables
//! for Linux 6.18; do not edit it. The kernel gives a number out
//! only once, so older kernels match wherever they have the call at all.

/// A system call rSandBox refers to by name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(clippy::enum_variant_names)]
pub enum Call {
    /// `mount(2)`: add a filesystem to this mount namespace.
    Mount,
    /// `umount(2)`: remove a filesystem from this mount namespace.
    Umount,
    /// `umount2(2)`: remove a filesystem from this mount namespace.
    Umount2,
    /// `pivot_root(2)`: change the root of this mount namespace.
    PivotRoot,
    /// `chroot(2)`: change the root directory of this process.
    Chroot,
    /// `open_tree(2)`: new mount interface: get a handle on a mount.
    OpenTree,
    /// `move_mount(2)`: new mount interface: attach a mount.
    MoveMount,
    /// `mount_setattr(2)`: new mount interface: change what a mount allows.
    MountSetattr,
    /// `fsopen(2)`: new mount interface: start creating a filesystem.
    Fsopen,
    /// `fsconfig(2)`: new mount interface: set parameters of a filesystem.
    Fsconfig,
    /// `fsmount(2)`: new mount interface: get a handle on a new filesystem.
    Fsmount,
    /// `fspick(2)`: new mount interface: get a handle on an existing filesystem.
    Fspick,
    /// `open_tree_attr(2)`: new mount interface: get a handle on a mount, with attributes.
    OpenTreeAttr,
    /// `unshare(2)`: enter new namespaces.
    Unshare,
    /// `setns(2)`: join the namespaces of another process.
    Setns,
    /// `init_module(2)`: load code into the kernel.
    InitModule,
    /// `finit_module(2)`: load code into the kernel from a file.
    FinitModule,
    /// `delete_module(2)`: remove code from the kernel.
    DeleteModule,
    /// `kexec_load(2)`: load another kernel to boot into.
    KexecLoad,
    /// `kexec_file_load(2)`: load another kernel to boot into, from a file.
    KexecFileLoad,
    /// `reboot(2)`: restart or halt the machine.
    Reboot,
    /// `swapon(2)`: add swap space.
    Swapon,
    /// `swapoff(2)`: remove swap space.
    Swapoff,
    /// `acct(2)`: turn on process accounting.
    Acct,
    /// `quotactl(2)`: manage disk quotas.
    Quotactl,
    /// `quotactl_fd(2)`: manage disk quotas through a descriptor.
    QuotactlFd,
    /// `nfsservctl(2)`: command the kernel's NFS server.
    Nfsservctl,
    /// `bpf(2)`: load a BPF program into the kernel.
    Bpf,
    /// `perf_event_open(2)`: open performance counters.
    PerfEventOpen,
    /// `userfaultfd(2)`: handle page faults from user space.
    Userfaultfd,
    /// `keyctl(2)`: manage the kernel keyring.
    Keyctl,
    /// `add_key(2)`: add a key to the kernel keyring.
    AddKey,
    /// `request_key(2)`: ask the kernel to look up a key.
    RequestKey,
    /// `io_uring_setup(2)`: create an io_uring ring; its operations bypass system-call filters.
    IoUringSetup,
    /// `io_uring_enter(2)`: run operations of an io_uring ring.
    IoUringEnter,
    /// `io_uring_register(2)`: change an io_uring ring.
    IoUringRegister,
    /// `syslog(2)`: read or clear the kernel's message buffer.
    Syslog,
    /// `clone3(2)`: create a process or thread.
    Clone3,
    /// `vm86(2)`: enter virtual 8086 mode.
    Vm86,
    /// `modify_ldt(2)`: change the segment table.
    ModifyLdt,
    /// `ioperm(2)`: open access to I/O ports.
    Ioperm,
    /// `iopl(2)`: open access to all I/O ports.
    Iopl,
    /// `clone(2)`: create a process or thread; refused when it asks for namespaces.
    Clone,
    /// `ioctl(2)`: control a device; refused for the two requests that put input into a terminal.
    Ioctl,
    /// `socket(2)`: make a socket; looked at by its family and type where the network is the host's.
    Socket,
    /// `listen(2)`: wait for connections on a socket; refused where the network is the host's and nothing may listen.
    Listen,
    /// `socketcall(2)`: the old multiplexer of the socket calls on some 32-bit machines; missing where the network is the host's.
    Socketcall,
    /// `sendto(2)`: send data to a socket; refused where the network is the host's and the flags ask for Fast Open.
    Sendto,
    /// `sendmsg(2)`: send a message on a socket; refused where the network is the host's and the flags ask for Fast Open.
    Sendmsg,
    /// `sendmmsg(2)`: send many messages on a socket; refused where the network is the host's and the flags ask for Fast Open.
    Sendmmsg,
    /// `landlock_create_ruleset(2)`: create a set of Landlock rules.
    LandlockCreateRuleset,
    /// `landlock_add_rule(2)`: add a rule to a Landlock ruleset.
    LandlockAddRule,
    /// `landlock_restrict_self(2)`: apply a Landlock ruleset to the calling process.
    LandlockRestrictSelf,
}

impl Call {
    /// Every call this table knows.
    pub const ALL: [Call; 53] = [
        Call::Mount,
        Call::Umount,
        Call::Umount2,
        Call::PivotRoot,
        Call::Chroot,
        Call::OpenTree,
        Call::MoveMount,
        Call::MountSetattr,
        Call::Fsopen,
        Call::Fsconfig,
        Call::Fsmount,
        Call::Fspick,
        Call::OpenTreeAttr,
        Call::Unshare,
        Call::Setns,
        Call::InitModule,
        Call::FinitModule,
        Call::DeleteModule,
        Call::KexecLoad,
        Call::KexecFileLoad,
        Call::Reboot,
        Call::Swapon,
        Call::Swapoff,
        Call::Acct,
        Call::Quotactl,
        Call::QuotactlFd,
        Call::Nfsservctl,
        Call::Bpf,
        Call::PerfEventOpen,
        Call::Userfaultfd,
        Call::Keyctl,
        Call::AddKey,
        Call::RequestKey,
        Call::IoUringSetup,
        Call::IoUringEnter,
        Call::IoUringRegister,
        Call::Syslog,
        Call::Clone3,
        Call::Vm86,
        Call::ModifyLdt,
        Call::Ioperm,
        Call::Iopl,
        Call::Clone,
        Call::Ioctl,
        Call::Socket,
        Call::Listen,
        Call::Socketcall,
        Call::Sendto,
        Call::Sendmsg,
        Call::Sendmmsg,
        Call::LandlockCreateRuleset,
        Call::LandlockAddRule,
        Call::LandlockRestrictSelf,
    ];

    /// The error a cell gets instead of this call, or `None` when a cell
    /// may make it.
    pub fn refusal(self) -> Option<libc::c_int> {
        match self {
            Self::Mount
            | Self::Umount
            | Self::Umount2
            | Self::PivotRoot
            | Self::Chroot
            | Self::OpenTree
            | Self::MoveMount
            | Self::MountSetattr
            | Self::Fsopen
            | Self::Fsconfig
            | Self::Fsmount
            | Self::Fspick
            | Self::OpenTreeAttr
            | Self::Unshare
            | Self::Setns
            | Self::InitModule
            | Self::FinitModule
            | Self::DeleteModule
            | Self::KexecLoad
            | Self::KexecFileLoad
            | Self::Reboot
            | Self::Swapon
            | Self::Swapoff
            | Self::Acct
            | Self::Quotactl
            | Self::QuotactlFd
            | Self::Nfsservctl
            | Self::Bpf
            | Self::PerfEventOpen
            | Self::Userfaultfd
            | Self::Keyctl
            | Self::AddKey
            | Self::RequestKey
            | Self::IoUringSetup
            | Self::IoUringEnter
            | Self::IoUringRegister
            | Self::Syslog
            | Self::Vm86
            | Self::ModifyLdt
            | Self::Ioperm
            | Self::Iopl => Some(libc::EPERM),
            Self::Clone3 => Some(libc::ENOSYS),
            Self::Clone
            | Self::Ioctl
            | Self::LandlockCreateRuleset
            | Self::LandlockAddRule
            | Self::LandlockRestrictSelf
            | Self::Socket
            | Self::Listen
            | Self::Socketcall
            | Self::Sendto
            | Self::Sendmsg
            | Self::Sendmmsg => None,
        }
    }

    /// The number of this call on the architecture this program was built
    /// for, or -1 where the kernel has no such call there.
    pub fn number(self) -> libc::c_long {
        TABLE
            .iter()
            .find_map(|(call, number)| (*call == self).then_some(*number))
            .unwrap_or(-1)
    }
}

/// The numbers of Linux on x86-64 (`arch/x86/entry/syscalls/syscall_64.tbl`).
#[cfg(target_arch = "x86_64")]
const TABLE: &[(Call, libc::c_long)] = &[
    (Call::Mount, 165),
    (Call::Umount2, 166),
    (Call::PivotRoot, 155),
    (Call::Chroot, 161),
    (Call::OpenTree, 428),
    (Call::MoveMount, 429),
    (Call::MountSetattr, 442),
    (Call::Fsopen, 430),
    (Call::Fsconfig, 431),
    (Call::Fsmount, 432),
    (Call::Fspick, 433),
    (Call::OpenTreeAttr, 467),
    (Call::Unshare, 272),
    (Call::Setns, 308),
    (Call::InitModule, 175),
    (Call::FinitModule, 313),
    (Call::DeleteModule, 176),
    (Call::KexecLoad, 246),
    (Call::KexecFileLoad, 320),
    (Call::Reboot, 169),
    (Call::Swapon, 167),
    (Call::Swapoff, 168),
    (Call::Acct, 163),
    (Call::Quotactl, 179),
    (Call::QuotactlFd, 443),
    (Call::Nfsservctl, 180),
    (Call::Bpf, 321),
    (Call::PerfEventOpen, 298),
    (Call::Userfaultfd, 323),
    (Call::Keyctl, 250),
    (Call::AddKey, 248),
    (Call::RequestKey, 249),
    (Call::IoUringSetup, 425),
    (Call::IoUringEnter, 426),
    (Call::IoUringRegister, 427),
    (Call::Syslog, 103),
    (Call::Clone3, 435),
    (Call::ModifyLdt, 154),
    (Call::Ioperm, 173),
    (Call::Iopl, 172),
    (Call::Clone, 56),
    (Call::Ioctl, 16),
    (Call::Socket, 41),
    (Call::Listen, 50),
    (Call::Sendto, 44),
    (Call::Sendmsg, 46),
    (Call::Sendmmsg, 307),
    (Call::LandlockCreateRuleset, 444),
    (Call::LandlockAddRule, 445),
    (Call::LandlockRestrictSelf, 446),
];

/// The numbers of Linux on x86 (`arch/x86/entry/syscalls/syscall_32.tbl`).
#[cfg(target_arch = "x86")]
const TABLE: &[(Call, libc::c_long)] = &[
    (Call::Mount, 21),
    (Call::Umount, 22),
    (Call::Umount2, 52),
    (Call::PivotRoot, 217),
    (Call::Chroot, 61),
    (Call::OpenTree, 428),
    (Call::MoveMount, 429),
    (Call::MountSetattr, 442),
    (Call::Fsopen, 430),
    (Call::Fsconfig, 431),
    (Call::Fsmount, 432),
    (Call::Fspick, 433),
    (Call::OpenTreeAttr, 467),
    (Call::Unshare, 310),
    (Call::Setns, 346),
    (Call::InitModule, 128),
    (Call::FinitModule, 350),
    (Call::DeleteModule, 129),
    (Call::KexecLoad, 283),
    (Call::Reboot, 88),
    (Call::Swapon, 87),
    (Call::Swapoff, 115),
    (Call::Acct, 51),
    (Call::Quotactl, 131),
    (Call::QuotactlFd, 443),
    (Call::Nfsservctl, 169),
    (Call::Bpf, 357),
    (Call::PerfEventOpen, 336),
    (Call::Userfaultfd, 374),
    (Call::Keyctl, 288),
    (Call::AddKey, 286),
    (Call::RequestKey, 287),
    (Call::IoUringSetup, 425),
    (Call::IoUringEnter, 426),
    (Call::IoUringRegister, 427),
    (Call::Syslog, 103),
    (Call::Clone3, 435),
    (Call::Vm86, 166),
    (Call::ModifyLdt, 123),
    (Call::Ioperm, 101),
    (Call::Iopl, 110),
    (Call::Clone, 120),
    (Call::Ioctl, 54),
    (Call::Socket, 359),
    (Call::Listen, 363),
    (Call::Socketcall, 102),
    (Call::Sendto, 369),
    (Call::Sendmsg, 370),
    (Call::Sendmmsg, 345),
    (Call::LandlockCreateRuleset, 444),
    (Call::LandlockAddRule, 445),
    (Call::LandlockRestrictSelf, 446),
];

/// The numbers of Linux on arm (`arch/arm/tools/syscall.tbl`).
#[cfg(target_arch = "arm")]
const TABLE: &[(Call, libc::c_long)] = &[
    (Call::Mount, 21),
    (Call::Umount2, 52),
    (Call::PivotRoot, 218),
    (Call::Chroot, 61),
    (Call::OpenTree, 428),
    (Call::MoveMount, 429),
    (Call::MountSetattr, 442),
    (Call::Fsopen, 430),
    (Call::Fsconfig, 431),
    (Call::Fsmount, 432),
    (Call::Fspick, 433),
    (Call::OpenTreeAttr, 467),
    (Call::Unshare, 337),
    (Call::Setns, 375),
    (Call::InitModule, 128),
    (Call::FinitModule, 379),
    (Call::DeleteModule, 129),
    (Call::KexecLoad, 347),
    (Call::KexecFileLoad, 401),
    (Call::Reboot, 88),
    (Call::Swapon, 87),
    (Call::Swapoff, 115),
    (Call::Acct, 51),
    (Call::Quotactl, 131),
    (Call::QuotactlFd, 443),
    (Call::Nfsservctl, 169),
    (Call::Bpf, 386),
    (Call::PerfEventOpen, 364),
    (Call::Userfaultfd, 388),
    (Call::Keyctl, 311),
    (Call::AddKey, 309),
    (Call::RequestKey, 310),
    (Call::IoUringSetup, 425),
    (Call::IoUringEnter, 426),
    (Call::IoUringRegister, 427),
    (Call::Syslog, 103),
    (Call::Clone3, 435),
    (Call::Clone, 120),
    (Call::Ioctl, 54),
    (Call::Socket, 281),
    (Call::Listen, 284),
    (Call::Sendto, 290),
    (Call::Sendmsg, 296),
    (Call::Sendmmsg, 374),
    (Call::LandlockCreateRuleset, 444),
    (Call::LandlockAddRule, 445),
    (Call::LandlockRestrictSelf, 446),
];

/// The numbers of Linux on generic (`include/uapi/asm-generic/unistd.h`).
#[cfg(any(
    target_arch = "aarch64",
    target_arch = "riscv32",
    target_arch = "riscv64",
    target_arch = "loongarch64",
    target_arch = "csky",
    target_arch = "hexagon"
))]
const TABLE: &[(Call, libc::c_long)] = &[
    (Call::Mount, 40),
    (Call::Umount2, 39),
    (Call::PivotRoot, 41),
    (Call::Chroot, 51),
    (Call::OpenTree, 428),
    (Call::MoveMount, 429),
    (Call::MountSetattr, 442),
    (Call::Fsopen, 430),
    (Call::Fsconfig, 431),
    (Call::Fsmount, 432),
    (Call::Fspick, 433),
    (Call::OpenTreeAttr, 467),
    (Call::Unshare, 97),
    (Call::Setns, 268),
    (Call::InitModule, 105),
    (Call::FinitModule, 273),
    (Call::DeleteModule, 106),
    (Call::KexecLoad, 104),
    (Call::KexecFileLoad, 294),
    (Call::Reboot, 142),
    (Call::Swapon, 224),
    (Call::Swapoff, 225),
    (Call::Acct, 89),
    (Call::Quotactl, 60),
    (Call::QuotactlFd, 443),
    (Call::Nfsservctl, 42),
    (Call::Bpf, 280),
    (Call::PerfEventOpen, 241),
    (Call::Userfaultfd, 282),
    (Call::Keyctl, 219),
    (Call::AddKey, 217),
    (Call::RequestKey, 218),
    (Call::IoUringSetup, 425),
    (Call::IoUringEnter, 426),
    (Call::IoUringRegister, 427),
    (Call::Syslog, 116),
    (Call::Clone3, 435),
    (Call::Clone, 220),
    (Call::Ioctl, 29),
    (Call::Socket, 198),
    (Call::Listen, 201),
    (Call::Sendto, 206),
    (Call::Sendmsg, 211),
    (Call::Sendmmsg, 269),
    (Call::LandlockCreateRuleset, 444),
    (Call::LandlockAddRule, 445),
    (Call::LandlockRestrictSelf, 446),
];

/// The numbers of Linux on powerpc (`arch/powerpc/kernel/syscalls/syscall.tbl`).
#[cfg(target_arch = "powerpc")]
const TABLE: &[(Call, libc::c_long)] = &[
    (Call::Mount, 21),
    (Call::Umount, 22),
    (Call::Umount2, 52),
    (Call::PivotRoot, 203),
    (Call::Chroot, 61),
    (Call::OpenTree, 428),
    (Call::MoveMount, 429),
    (Call::MountSetattr, 442),
    (Call::Fsopen, 430),
    (Call::Fsconfig, 431),
    (Call::Fsmount, 432),
    (Call::Fspick, 433),
    (Call::OpenTreeAttr, 467),
    (Call::Unshare, 282),
    (Call::Setns, 350),
    (Call::InitModule, 128),
    (Call::FinitModule, 353),
    (Call::DeleteModule, 129),
    (Call::KexecLoad, 268),
    (Call::KexecFileLoad, 382),
    (Call::Reboot, 88),
    (Call::Swapon, 87),
    (Call::Swapoff, 115),
    (Call::Acct, 51),
    (Call::Quotactl, 131),
    (Call::QuotactlFd, 443),
    (Call::Bpf, 361),
    (Call::PerfEventOpen, 319),
    (Call::Userfaultfd, 364),
    (Call::Keyctl, 271),
    (Call::AddKey, 269),
    (Call::RequestKey, 270),
    (Call::IoUringSetup, 425),
    (Call::IoUringEnter, 426),
    (Call::IoUringRegister, 427),
    (Call::Syslog, 103),
    (Call::Clone3, 435),
    (Call::Clone, 120),
    (Call::Ioctl, 54),
    (Call::Socket, 326),
    (Call::Listen, 329),
    (Call::Socketcall, 102),
    (Call::Sendto, 335),
    (Call::Sendmsg, 341),
    (Call::Sendmmsg, 349),
    (Call::LandlockCreateRuleset, 444),
    (Call::LandlockAddRule, 445),
    (Call::LandlockRestrictSelf, 446),
];

/// The numbers of Linux on powerpc64 (`arch/powerpc/kernel/syscalls/syscall.tbl`).
#[cfg(target_arch = "powerpc64")]
const TABLE: &[(Call, libc::c_long)] = &[
    (Call::Mount, 21),
    (Call::Umount2, 52),
    (Call::PivotRoot, 203),
    (Call::Chroot, 61),
    (Call::OpenTree, 428),
    (Call::MoveMount, 429),
    (Call::MountSetattr, 442),
    (Call::Fsopen, 430),
    (Call::Fsconfig, 431),
    (Call::Fsmount, 432),
    (Call::Fspick, 433),
    (Call::OpenTreeAttr, 467),
    (Call::Unshare, 282),
    (Call::Setns, 350),
    (Call::InitModule, 128),
    (Call::FinitModule, 353),
    (Call::DeleteModule, 129),
    (Call::KexecLoad, 268),
    (Call::KexecFileLoad, 382),
    (Call::Reboot, 88),
    (Call::Swapon, 87),
    (Call::Swapoff, 115),
    (Call::Acct, 51),
    (Call::Quotactl, 131),
    (Call::QuotactlFd, 443),
    (Call::Bpf, 361),
    (Call::PerfEventOpen, 319),
    (Call::Userfaultfd, 364),
    (Call::Keyctl, 271),
    (Call::AddKey, 269),
    (Call::RequestKey, 270),
    (Call::IoUringSetup, 425),
    (Call::IoUringEnter, 426),
    (Call::IoUringRegister, 427),
    (Call::Syslog, 103),
    (Call::Clone3, 435),
    (Call::Clone, 120),
    (Call::Ioctl, 54),
    (Call::Socket, 326),
    (Call::Listen, 329),
    (Call::Socketcall, 102),
    (Call::Sendto, 335),
    (Call::Sendmsg, 341),
    (Call::Sendmmsg, 349),
    (Call::LandlockCreateRuleset, 444),
    (Call::LandlockAddRule, 445),
    (Call::LandlockRestrictSelf, 446),
];

/// The numbers of Linux on s390x (`arch/s390/kernel/syscalls/syscall.tbl`).
#[cfg(target_arch = "s390x")]
const TABLE: &[(Call, libc::c_long)] = &[
    (Call::Mount, 21),
    (Call::Umount, 22),
    (Call::Umount2, 52),
    (Call::PivotRoot, 217),
    (Call::Chroot, 61),
    (Call::OpenTree, 428),
    (Call::MoveMount, 429),
    (Call::MountSetattr, 442),
    (Call::Fsopen, 430),
    (Call::Fsconfig, 431),
    (Call::Fsmount, 432),
    (Call::Fspick, 433),
    (Call::OpenTreeAttr, 467),
    (Call::Unshare, 303),
    (Call::Setns, 339),
    (Call::InitModule, 128),
    (Call::FinitModule, 344),
    (Call::DeleteModule, 129),
    (Call::KexecLoad, 277),
    (Call::KexecFileLoad, 381),
    (Call::Reboot, 88),
    (Call::Swapon, 87),
    (Call::Swapoff, 115),
    (Call::Acct, 51),
    (Call::Quotactl, 131),
    (Call::QuotactlFd, 443),
    (Call::Nfsservctl, 169),
    (Call::Bpf, 351),
    (Call::PerfEventOpen, 331),
    (Call::Userfaultfd, 355),
    (Call::Keyctl, 280),
    (Call::AddKey, 278),
    (Call::RequestKey, 279),
    (Call::IoUringSetup, 425),
    (Call::IoUringEnter, 426),
    (Call::IoUringRegister, 427),
    (Call::Syslog, 103),
    (Call::Clone3, 435),
    (Call::Clone, 120),
    (Call::Ioctl, 54),
    (Call::Socket, 359),
    (Call::Listen, 363),
    (Call::Socketcall, 102),
    (Call::Sendto, 369),
    (Call::Sendmsg, 370),
    (Call::Sendmmsg, 358),
    (Call::LandlockCreateRuleset, 444),
    (Call::LandlockAddRule, 445),
    (Call::LandlockRestrictSelf, 446),
];

/// The numbers of Linux on mips-o32 (`arch/mips/kernel/syscalls/syscall_o32.tbl`).
#[cfg(target_arch = "mips")]
const TABLE: &[(Call, libc::c_long)] = &[
    (Call::Mount, 4021),
    (Call::Umount, 4022),
    (Call::Umount2, 4052),
    (Call::PivotRoot, 4216),
    (Call::Chroot, 4061),
    (Call::OpenTree, 4428),
    (Call::MoveMount, 4429),
    (Call::MountSetattr, 4442),
    (Call::Fsopen, 4430),
    (Call::Fsconfig, 4431),
    (Call::Fsmount, 4432),
    (Call::Fspick, 4433),
    (Call::OpenTreeAttr, 4467),
    (Call::Unshare, 4303),
    (Call::Setns, 4344),
    (Call::InitModule, 4128),
    (Call::FinitModule, 4348),
    (Call::DeleteModule, 4129),
    (Call::KexecLoad, 4311),
    (Call::Reboot, 4088),
    (Call::Swapon, 4087),
    (Call::Swapoff, 4115),
    (Call::Acct, 4051),
    (Call::Quotactl, 4131),
    (Call::QuotactlFd, 4443),
    (Call::Bpf, 4355),
    (Call::PerfEventOpen, 4333),
    (Call::Userfaultfd, 4357),
    (Call::Keyctl, 4282),
    (Call::AddKey, 4280),
    (Call::RequestKey, 4281),
    (Call::IoUringSetup, 4425),
    (Call::IoUringEnter, 4426),
    (Call::IoUringRegister, 4427),
    (Call::Syslog, 4103),
    (Call::Clone3, 4435),
    (Call::Clone, 4120),
    (Call::Ioctl, 4054),
    (Call::Socket, 4183),
    (Call::Listen, 4174),
    (Call::Socketcall, 4102),
    (Call::Sendto, 4180),
    (Call::Sendmsg, 4179),
    (Call::Sendmmsg, 4343),
    (Call::LandlockCreateRuleset, 4444),
    (Call::LandlockAddRule, 4445),
    (Call::LandlockRestrictSelf, 4446),
];

/// The numbers of Linux on mips-n32 (`arch/mips/kernel/syscalls/syscall_n32.tbl`).
#[cfg(all(target_arch = "mips64", target_abi = "abin32"))]
const TABLE: &[(Call, libc::c_long)] = &[
    (Call::Mount, 6160),
    (Call::Umount2, 6161),
    (Call::PivotRoot, 6151),
    (Call::Chroot, 6156),
    (Call::OpenTree, 6428),
    (Call::MoveMount, 6429),
    (Call::MountSetattr, 6442),
    (Call::Fsopen, 6430),
    (Call::Fsconfig, 6431),
    (Call::Fsmount, 6432),
    (Call::Fspick, 6433),
    (Call::OpenTreeAttr, 6467),
    (Call::Unshare, 6266),
    (Call::Setns, 6308),
    (Call::InitModule, 6168),
    (Call::FinitModule, 6312),
    (Call::DeleteModule, 6169),
    (Call::KexecLoad, 6274),
    (Call::Reboot, 6164),
    (Call::Swapon, 6162),
    (Call::Swapoff, 6163),
    (Call::Acct, 6158),
    (Call::Quotactl, 6172),
    (Call::QuotactlFd, 6443),
    (Call::Bpf, 6319),
    (Call::PerfEventOpen, 6296),
    (Call::Userfaultfd, 6321),
    (Call::Keyctl, 6245),
    (Call::AddKey, 6243),
    (Call::RequestKey, 6244),
    (Call::IoUringSetup, 6425),
    (Call::IoUringEnter, 6426),
    (Call::IoUringRegister, 6427),
    (Call::Syslog, 6101),
    (Call::Clone3, 6435),
    (Call::Clone, 6055),
    (Call::Ioctl, 6015),
    (Call::Socket, 6040),
    (Call::Listen, 6049),
    (Call::Sendto, 6043),
    (Call::Sendmsg, 6045),
    (Call::Sendmmsg, 6307),
    (Call::LandlockCreateRuleset, 6444),
    (Call::LandlockAddRule, 6445),
    (Call::LandlockRestrictSelf, 6446),
];

/// The numbers of Linux on mips-n64 (`arch/mips/kernel/syscalls/syscall_n64.tbl`).
#[cfg(all(target_arch = "mips64", not(target_abi = "abin32")))]
const TABLE: &[(Call, libc::c_long)] = &[
    (Call::Mount, 5160),
    (Call::Umount2, 5161),
    (Call::PivotRoot, 5151),
    (Call::Chroot, 5156),
    (Call::OpenTree, 5428),
    (Call::MoveMount, 5429),
    (Call::MountSetattr, 5442),
    (Call::Fsopen, 5430),
    (Call::Fsconfig, 5431),
    (Call::Fsmount, 5432),
    (Call::Fspick, 5433),
    (Call::OpenTreeAttr, 5467),
    (Call::Unshare, 5262),
    (Call::Setns, 5303),
    (Call::InitModule, 5168),
    (Call::FinitModule, 5307),
    (Call::DeleteModule, 5169),
    (Call::KexecLoad, 5270),
    (Call::Reboot, 5164),
    (Call::Swapon, 5162),
    (Call::Swapoff, 5163),
    (Call::Acct, 5158),
    (Call::Quotactl, 5172),
    (Call::QuotactlFd, 5443),
    (Call::Bpf, 5315),
    (Call::PerfEventOpen, 5292),
    (Call::Userfaultfd, 5317),
    (Call::Keyctl, 5241),
    (Call::AddKey, 5239),
    (Call::RequestKey, 5240),
    (Call::IoUringSetup, 5425),
    (Call::IoUringEnter, 5426),
    (Call::IoUringRegister, 5427),
    (Call::Syslog, 5101),
    (Call::Clone3, 5435),
    (Call::Clone, 5055),
    (Call::Ioctl, 5015),
    (Call::Socket, 5040),
    (Call::Listen, 5049),
    (Call::Sendto, 5043),
    (Call::Sendmsg, 5045),
    (Call::Sendmmsg, 5302),
    (Call::LandlockCreateRuleset, 5444),
    (Call::LandlockAddRule, 5445),
    (Call::LandlockRestrictSelf, 5446),
];

/// The numbers of Linux on sparc (`arch/sparc/kernel/syscalls/syscall.tbl`).
#[cfg(target_arch = "sparc")]
const TABLE: &[(Call, libc::c_long)] = &[
    (Call::Mount, 167),
    (Call::Umount, 159),
    (Call::Umount2, 45),
    (Call::PivotRoot, 146),
    (Call::Chroot, 61),
    (Call::OpenTree, 428),
    (Call::MoveMount, 429),
    (Call::MountSetattr, 442),
    (Call::Fsopen, 430),
    (Call::Fsconfig, 431),
    (Call::Fsmount, 432),
    (Call::Fspick, 433),
    (Call::OpenTreeAttr, 467),
    (Call::Unshare, 299),
    (Call::Setns, 337),
    (Call::InitModule, 190),
    (Call::FinitModule, 342),
    (Call::DeleteModule, 222),
    (Call::KexecLoad, 306),
    (Call::Reboot, 55),
    (Call::Swapon, 85),
    (Call::Swapoff, 213),
    (Call::Acct, 51),
    (Call::Quotactl, 165),
    (Call::QuotactlFd, 443),
    (Call::Bpf, 349),
    (Call::PerfEventOpen, 327),
    (Call::Userfaultfd, 352),
    (Call::Keyctl, 283),
    (Call::AddKey, 281),
    (Call::RequestKey, 282),
    (Call::IoUringSetup, 425),
    (Call::IoUringEnter, 426),
    (Call::IoUringRegister, 427),
    (Call::Syslog, 207),
    (Call::Clone, 217),
    (Call::Ioctl, 54),
    (Call::Socket, 97),
    (Call::Listen, 354),
    (Call::Socketcall, 206),
    (Call::Sendto, 133),
    (Call::Sendmsg, 114),
    (Call::Sendmmsg, 336),
    (Call::LandlockCreateRuleset, 444),
    (Call::LandlockAddRule, 445),
    (Call::LandlockRestrictSelf, 446),
];

/// The numbers of Linux on sparc64 (`arch/sparc/kernel/syscalls/syscall.tbl`).
#[cfg(target_arch = "sparc64")]
const TABLE: &[(Call, libc::c_long)] = &[
    (Call::Mount, 167),
    (Call::Umount, 159),
    (Call::Umount2, 45),
    (Call::PivotRoot, 146),
    (Call::Chroot, 61),
    (Call::OpenTree, 428),
    (Call::MoveMount, 429),
    (Call::MountSetattr, 442),
    (Call::Fsopen, 430),
    (Call::Fsconfig, 431),
    (Call::Fsmount, 432),
    (Call::Fspick, 433),
    (Call::OpenTreeAttr, 467),
    (Call::Unshare, 299),
    (Call::Setns, 337),
    (Call::InitModule, 190),
    (Call::FinitModule, 342),
    (Call::DeleteModule, 222),
    (Call::KexecLoad, 306),
    (Call::Reboot, 55),
    (Call::Swapon, 85),
    (Call::Swapoff, 213),
    (Call::Acct, 51),
    (Call::Quotactl, 165),
    (Call::QuotactlFd, 443),
    (Call::Nfsservctl, 254),
    (Call::Bpf, 349),
    (Call::PerfEventOpen, 327),
    (Call::Userfaultfd, 352),
    (Call::Keyctl, 283),
    (Call::AddKey, 281),
    (Call::RequestKey, 282),
    (Call::IoUringSetup, 425),
    (Call::IoUringEnter, 426),
    (Call::IoUringRegister, 427),
    (Call::Syslog, 207),
    (Call::Clone, 217),
    (Call::Ioctl, 54),
    (Call::Socket, 97),
    (Call::Listen, 354),
    (Call::Socketcall, 206),
    (Call::Sendto, 133),
    (Call::Sendmsg, 114),
    (Call::Sendmmsg, 336),
    (Call::LandlockCreateRuleset, 444),
    (Call::LandlockAddRule, 445),
    (Call::LandlockRestrictSelf, 446),
];

/// The numbers of Linux on m68k (`arch/m68k/kernel/syscalls/syscall.tbl`).
#[cfg(target_arch = "m68k")]
const TABLE: &[(Call, libc::c_long)] = &[
    (Call::Mount, 21),
    (Call::Umount, 22),
    (Call::Umount2, 52),
    (Call::PivotRoot, 217),
    (Call::Chroot, 61),
    (Call::OpenTree, 428),
    (Call::MoveMount, 429),
    (Call::MountSetattr, 442),
    (Call::Fsopen, 430),
    (Call::Fsconfig, 431),
    (Call::Fsmount, 432),
    (Call::Fspick, 433),
    (Call::OpenTreeAttr, 467),
    (Call::Unshare, 303),
    (Call::Setns, 344),
    (Call::InitModule, 128),
    (Call::FinitModule, 348),
    (Call::DeleteModule, 129),
    (Call::KexecLoad, 313),
    (Call::Reboot, 88),
    (Call::Swapon, 87),
    (Call::Swapoff, 115),
    (Call::Acct, 51),
    (Call::Quotactl, 131),
    (Call::QuotactlFd, 443),
    (Call::Bpf, 354),
    (Call::PerfEventOpen, 332),
    (Call::Userfaultfd, 373),
    (Call::Keyctl, 281),
    (Call::AddKey, 279),
    (Call::RequestKey, 280),
    (Call::IoUringSetup, 425),
    (Call::IoUringEnter, 426),
    (Call::IoUringRegister, 427),
    (Call::Syslog, 103),
    (Call::Clone3, 435),
    (Call::Clone, 120),
    (Call::Ioctl, 54),
    (Call::Socket, 356),
    (Call::Listen, 360),
    (Call::Socketcall, 102),
    (Call::Sendto, 366),
    (Call::Sendmsg, 367),
    (Call::Sendmmsg, 372),
    (Call::LandlockCreateRuleset, 444),
    (Call::LandlockAddRule, 445),
    (Call::LandlockRestrictSelf, 446),
];

/// The numbers Linux gives to no call on x86-64, as runs from the first
/// to the last. A cell answers `ENOSYS` to them, whatever a later kernel
/// puts there.
#[cfg(target_arch = "x86_64")]
pub const UNSPENT: &[(u32, u32)] = &[(337, 423)];

/// The highest number Linux gives to a call on x86-64. A cell answers
/// `ENOSYS` above it.
#[cfg(target_arch = "x86_64")]
pub const HIGHEST: u32 = 469;

/// The numbers Linux gives to no call on x86, as runs from the first
/// to the last. A cell answers `ENOSYS` to them, whatever a later kernel
/// puts there.
#[cfg(target_arch = "x86")]
pub const UNSPENT: &[(u32, u32)] = &[(222, 223), (251, 251), (285, 285), (387, 392), (415, 415)];

/// The highest number Linux gives to a call on x86. A cell answers
/// `ENOSYS` above it.
#[cfg(target_arch = "x86")]
pub const HIGHEST: u32 = 469;

/// The numbers Linux gives to no call on arm, as runs from the first
/// to the last. A cell answers `ENOSYS` to them, whatever a later kernel
/// puts there.
#[cfg(target_arch = "arm")]
pub const UNSPENT: &[(u32, u32)] = &[
    (7, 7),
    (13, 13),
    (17, 18),
    (22, 22),
    (25, 25),
    (27, 28),
    (30, 32),
    (35, 35),
    (44, 44),
    (48, 48),
    (53, 53),
    (56, 56),
    (58, 59),
    (68, 69),
    (76, 76),
    (82, 82),
    (84, 84),
    (89, 90),
    (98, 98),
    (101, 102),
    (109, 110),
    (112, 113),
    (117, 117),
    (123, 123),
    (127, 127),
    (130, 130),
    (137, 137),
    (166, 167),
    (188, 189),
    (222, 223),
    (254, 255),
    (402, 402),
    (415, 415),
    (447, 447),
];

/// The highest number Linux gives to a call on arm. A cell answers
/// `ENOSYS` above it.
#[cfg(target_arch = "arm")]
pub const HIGHEST: u32 = 469;

/// The numbers Linux gives to no call on generic, as runs from the first
/// to the last. A cell answers `ENOSYS` to them, whatever a later kernel
/// puts there.
#[cfg(any(
    target_arch = "aarch64",
    target_arch = "riscv32",
    target_arch = "riscv64",
    target_arch = "loongarch64",
    target_arch = "csky",
    target_arch = "hexagon"
))]
pub const UNSPENT: &[(u32, u32)] = &[];

/// The highest number Linux gives to a call on generic. A cell answers
/// `ENOSYS` above it.
#[cfg(any(
    target_arch = "aarch64",
    target_arch = "riscv32",
    target_arch = "riscv64",
    target_arch = "loongarch64",
    target_arch = "csky",
    target_arch = "hexagon"
))]
pub const HIGHEST: u32 = 469;

/// The numbers Linux gives to no call on powerpc, as runs from the first
/// to the last. A cell answers `ENOSYS` to them, whatever a later kernel
/// puts there.
#[cfg(target_arch = "powerpc")]
pub const UNSPENT: &[(u32, u32)] = &[
    (224, 224),
    (257, 257),
    (366, 377),
    (389, 392),
    (415, 415),
    (447, 447),
];

/// The highest number Linux gives to a call on powerpc. A cell answers
/// `ENOSYS` above it.
#[cfg(target_arch = "powerpc")]
pub const HIGHEST: u32 = 469;

/// The numbers Linux gives to no call on powerpc64, as runs from the first
/// to the last. A cell answers `ENOSYS` to them, whatever a later kernel
/// puts there.
#[cfg(target_arch = "powerpc64")]
pub const UNSPENT: &[(u32, u32)] = &[
    (192, 197),
    (204, 204),
    (224, 224),
    (226, 226),
    (254, 254),
    (257, 257),
    (366, 377),
    (389, 391),
    (403, 423),
    (447, 447),
];

/// The highest number Linux gives to a call on powerpc64. A cell answers
/// `ENOSYS` above it.
#[cfg(target_arch = "powerpc64")]
pub const HIGHEST: u32 = 469;

/// The numbers Linux gives to no call on s390x, as runs from the first
/// to the last. A cell answers `ENOSYS` to them, whatever a later kernel
/// puts there.
#[cfg(target_arch = "s390x")]
pub const UNSPENT: &[(u32, u32)] = &[
    (0, 0),
    (13, 13),
    (16, 18),
    (23, 25),
    (28, 28),
    (31, 32),
    (35, 35),
    (44, 44),
    (46, 47),
    (49, 50),
    (53, 53),
    (56, 56),
    (58, 59),
    (68, 71),
    (76, 76),
    (80, 82),
    (84, 84),
    (95, 95),
    (98, 98),
    (101, 101),
    (109, 109),
    (113, 113),
    (123, 123),
    (138, 140),
    (164, 166),
    (170, 171),
    (182, 182),
    (192, 197),
    (221, 221),
    (223, 223),
    (242, 242),
    (263, 264),
    (387, 391),
    (403, 423),
];

/// The highest number Linux gives to a call on s390x. A cell answers
/// `ENOSYS` above it.
#[cfg(target_arch = "s390x")]
pub const HIGHEST: u32 = 469;

/// The numbers Linux gives to no call on mips-o32, as runs from the first
/// to the last. A cell answers `ENOSYS` to them, whatever a later kernel
/// puts there.
#[cfg(target_arch = "mips")]
pub const UNSPENT: &[(u32, u32)] = &[
    (0, 3999),
    (4279, 4279),
    (4369, 4392),
    (4415, 4415),
    (4447, 4447),
];

/// The highest number Linux gives to a call on mips-o32. A cell answers
/// `ENOSYS` above it.
#[cfg(target_arch = "mips")]
pub const HIGHEST: u32 = 4469;

/// The numbers Linux gives to no call on mips-n32, as runs from the first
/// to the last. A cell answers `ENOSYS` to them, whatever a later kernel
/// puts there.
#[cfg(all(target_arch = "mips64", target_abi = "abin32"))]
pub const UNSPENT: &[(u32, u32)] = &[
    (0, 5999),
    (6242, 6242),
    (6333, 6402),
    (6415, 6415),
    (6447, 6447),
];

/// The highest number Linux gives to a call on mips-n32. A cell answers
/// `ENOSYS` above it.
#[cfg(all(target_arch = "mips64", target_abi = "abin32"))]
pub const HIGHEST: u32 = 6469;

/// The numbers Linux gives to no call on mips-n64, as runs from the first
/// to the last. A cell answers `ENOSYS` to them, whatever a later kernel
/// puts there.
#[cfg(all(target_arch = "mips64", not(target_abi = "abin32")))]
pub const UNSPENT: &[(u32, u32)] = &[(0, 4999), (5238, 5238), (5329, 5423), (5447, 5447)];

/// The highest number Linux gives to a call on mips-n64. A cell answers
/// `ENOSYS` above it.
#[cfg(all(target_arch = "mips64", not(target_abi = "abin32")))]
pub const HIGHEST: u32 = 5469;

/// The numbers Linux gives to no call on sparc, as runs from the first
/// to the last. A cell answers `ENOSYS` to them, whatever a later kernel
/// puts there.
#[cfg(target_arch = "sparc")]
pub const UNSPENT: &[(u32, u32)] = &[
    (52, 52),
    (164, 164),
    (366, 392),
    (415, 415),
    (435, 435),
    (447, 447),
];

/// The highest number Linux gives to a call on sparc. A cell answers
/// `ENOSYS` above it.
#[cfg(target_arch = "sparc")]
pub const HIGHEST: u32 = 469;

/// The numbers Linux gives to no call on sparc64, as runs from the first
/// to the last. A cell answers `ENOSYS` to them, whatever a later kernel
/// puts there.
#[cfg(target_arch = "sparc64")]
pub const UNSPENT: &[(u32, u32)] = &[
    (31, 32),
    (35, 35),
    (44, 44),
    (53, 53),
    (56, 56),
    (69, 70),
    (72, 72),
    (77, 77),
    (82, 82),
    (84, 84),
    (87, 87),
    (89, 89),
    (91, 91),
    (94, 94),
    (112, 112),
    (115, 115),
    (155, 155),
    (231, 231),
    (366, 391),
    (403, 423),
    (435, 435),
    (447, 447),
];

/// The highest number Linux gives to a call on sparc64. A cell answers
/// `ENOSYS` above it.
#[cfg(target_arch = "sparc64")]
pub const HIGHEST: u32 = 469;

/// The numbers Linux gives to no call on m68k, as runs from the first
/// to the last. A cell answers `ENOSYS` to them, whatever a later kernel
/// puts there.
#[cfg(target_arch = "m68k")]
pub const UNSPENT: &[(u32, u32)] = &[
    (17, 17),
    (31, 32),
    (35, 35),
    (44, 44),
    (53, 53),
    (56, 56),
    (58, 59),
    (98, 98),
    (101, 101),
    (109, 110),
    (112, 113),
    (137, 137),
    (218, 219),
    (278, 278),
    (385, 392),
    (415, 415),
    (447, 447),
];

/// The highest number Linux gives to a call on m68k. A cell answers
/// `ENOSYS` above it.
#[cfg(target_arch = "m68k")]
pub const HIGHEST: u32 = 469;

/// The identifier seccomp gives to the machine code of this program.
/// x86-64: `AUDIT_ARCH_X86_64`.
#[cfg(target_arch = "x86_64")]
const AUDIT_ARCH: Option<u32> = Some(0xc000_003e);
/// x86, 32-bit: `AUDIT_ARCH_I386`.
#[cfg(target_arch = "x86")]
const AUDIT_ARCH: Option<u32> = Some(0x4000_0003);
/// ARM, 64-bit: `AUDIT_ARCH_AARCH64`.
#[cfg(target_arch = "aarch64")]
const AUDIT_ARCH: Option<u32> = Some(0xc000_00b7);
/// ARM, 32-bit, little-endian: `AUDIT_ARCH_ARM`.
#[cfg(all(target_arch = "arm", target_endian = "little"))]
const AUDIT_ARCH: Option<u32> = Some(0x4000_0028);
/// ARM, 32-bit, big-endian: `AUDIT_ARCH_ARMEB`.
#[cfg(all(target_arch = "arm", target_endian = "big"))]
const AUDIT_ARCH: Option<u32> = Some(0x0000_0028);
/// RISC-V, 32-bit: `AUDIT_ARCH_RISCV32`.
#[cfg(target_arch = "riscv32")]
const AUDIT_ARCH: Option<u32> = Some(0x4000_00f3);
/// RISC-V, 64-bit: `AUDIT_ARCH_RISCV64`.
#[cfg(target_arch = "riscv64")]
const AUDIT_ARCH: Option<u32> = Some(0xc000_00f3);
/// PowerPC, 32-bit: `AUDIT_ARCH_PPC`.
#[cfg(target_arch = "powerpc")]
const AUDIT_ARCH: Option<u32> = Some(0x0000_0014);
/// PowerPC, 64-bit, big-endian: `AUDIT_ARCH_PPC64`.
#[cfg(all(target_arch = "powerpc64", target_endian = "big"))]
const AUDIT_ARCH: Option<u32> = Some(0x8000_0015);
/// PowerPC, 64-bit, little-endian: `AUDIT_ARCH_PPC64LE`.
#[cfg(all(target_arch = "powerpc64", target_endian = "little"))]
const AUDIT_ARCH: Option<u32> = Some(0xc000_0015);
/// s390x: `AUDIT_ARCH_S390X`.
#[cfg(target_arch = "s390x")]
const AUDIT_ARCH: Option<u32> = Some(0x8000_0016);
/// MIPS, o32, big-endian: `AUDIT_ARCH_MIPS`.
#[cfg(all(target_arch = "mips", target_endian = "big"))]
const AUDIT_ARCH: Option<u32> = Some(0x0000_0008);
/// MIPS, o32, little-endian: `AUDIT_ARCH_MIPSEL`.
#[cfg(all(target_arch = "mips", target_endian = "little"))]
const AUDIT_ARCH: Option<u32> = Some(0x4000_0008);
/// MIPS, n32, big-endian: `AUDIT_ARCH_MIPS64N32`.
#[cfg(all(target_arch = "mips64", target_abi = "abin32", target_endian = "big"))]
const AUDIT_ARCH: Option<u32> = Some(0xa000_0008);
/// MIPS, n32, little-endian: `AUDIT_ARCH_MIPSEL64N32`.
#[cfg(all(
    target_arch = "mips64",
    target_abi = "abin32",
    target_endian = "little"
))]
const AUDIT_ARCH: Option<u32> = Some(0xe000_0008);
/// MIPS, n64, big-endian: `AUDIT_ARCH_MIPS64`.
#[cfg(all(
    target_arch = "mips64",
    not(target_abi = "abin32"),
    target_endian = "big"
))]
const AUDIT_ARCH: Option<u32> = Some(0x8000_0008);
/// MIPS, n64, little-endian: `AUDIT_ARCH_MIPSEL64`.
#[cfg(all(
    target_arch = "mips64",
    not(target_abi = "abin32"),
    target_endian = "little"
))]
const AUDIT_ARCH: Option<u32> = Some(0xc000_0008);
/// LoongArch, 64-bit: `AUDIT_ARCH_LOONGARCH64`.
#[cfg(target_arch = "loongarch64")]
const AUDIT_ARCH: Option<u32> = Some(0xc000_0102);
/// SPARC, 32-bit: `AUDIT_ARCH_SPARC`.
#[cfg(target_arch = "sparc")]
const AUDIT_ARCH: Option<u32> = Some(0x0000_0002);
/// SPARC, 64-bit: `AUDIT_ARCH_SPARC64`.
#[cfg(target_arch = "sparc64")]
const AUDIT_ARCH: Option<u32> = Some(0x8000_002b);
/// m68k: `AUDIT_ARCH_M68K`.
#[cfg(target_arch = "m68k")]
const AUDIT_ARCH: Option<u32> = Some(0x0000_0004);
/// C-SKY: `AUDIT_ARCH_CSKY`.
#[cfg(target_arch = "csky")]
const AUDIT_ARCH: Option<u32> = Some(0x4000_00fc);
/// Hexagon: `AUDIT_ARCH_HEXAGON`.
#[cfg(target_arch = "hexagon")]
const AUDIT_ARCH: Option<u32> = Some(0x0000_00a4);
/// An architecture without cells.
#[cfg(not(any(
    target_arch = "x86_64",
    target_arch = "x86",
    target_arch = "aarch64",
    all(target_arch = "arm", target_endian = "little"),
    all(target_arch = "arm", target_endian = "big"),
    target_arch = "riscv32",
    target_arch = "riscv64",
    target_arch = "powerpc",
    all(target_arch = "powerpc64", target_endian = "big"),
    all(target_arch = "powerpc64", target_endian = "little"),
    target_arch = "s390x",
    all(target_arch = "mips", target_endian = "big"),
    all(target_arch = "mips", target_endian = "little"),
    all(target_arch = "mips64", target_abi = "abin32", target_endian = "big"),
    all(
        target_arch = "mips64",
        target_abi = "abin32",
        target_endian = "little"
    ),
    all(
        target_arch = "mips64",
        not(target_abi = "abin32"),
        target_endian = "big"
    ),
    all(
        target_arch = "mips64",
        not(target_abi = "abin32"),
        target_endian = "little"
    ),
    target_arch = "loongarch64",
    target_arch = "sparc",
    target_arch = "sparc64",
    target_arch = "m68k",
    target_arch = "csky",
    target_arch = "hexagon"
)))]
const AUDIT_ARCH: Option<u32> = None;

/// The identifier seccomp gives to the machine code of this program, or
/// `None` on an architecture rSandBox has no table for.
pub fn audit_arch() -> Option<u32> {
    AUDIT_ARCH
}

/// Whether calls of the x32 ABI carry the machine-code tag of this program.
/// They do on x86-64, where the kernel may have the x32 ABI built in.
#[cfg(target_arch = "x86_64")]
pub const X32_SHARES_THE_MACHINE_CODE: bool = true;
/// Whether calls of the x32 ABI carry the machine-code tag of this program.
#[cfg(not(target_arch = "x86_64"))]
pub const X32_SHARES_THE_MACHINE_CODE: bool = false;

/// Which argument of `clone(2)` holds the flags. On s390x the kernel takes
/// the stack pointer first.
#[cfg(target_arch = "s390x")]
pub const CLONE_FLAGS_ARGUMENT: u32 = 1;
/// Which argument of `clone(2)` holds the flags.
#[cfg(not(target_arch = "s390x"))]
pub const CLONE_FLAGS_ARGUMENT: u32 = 0;

/// Where the calls private to arm begin, above its whole
/// table. A cell may make them: they change nothing a cell is kept from.
#[cfg(target_arch = "arm")]
pub const PRIVATE_FROM: Option<u32> = Some(0x000f_0000);
/// Where the calls private to the machine begin, if it has any.
#[cfg(not(any(target_arch = "arm")))]
pub const PRIVATE_FROM: Option<u32> = None;
