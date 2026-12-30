// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The rSandBox Project and contributors

//! Raw Linux system calls.
//!
//! Every function makes exactly one call to the kernel. `rsandbox doctor` uses
//! them to ask what the kernel allows; the Linux cell builder uses them to
//! build a cell. Nothing is called unless one of them needs it.
//!
//! The numbers of the calls are in [`syscalls`], one row per machine
//! architecture, generated from the kernel's own tables.

pub mod gate;
pub mod landlock;
pub mod seccomp;
pub mod signal;
pub mod syscalls;

use std::ffi::CStr;
use std::io;
use std::net::SocketAddr;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd, OwnedFd};

/// `CLONE_NEWUSER`: a new user namespace.
pub const CLONE_NEWUSER: libc::c_int = libc::CLONE_NEWUSER;
/// `CLONE_NEWNS`: a new mount namespace.
pub const CLONE_NEWNS: libc::c_int = libc::CLONE_NEWNS;
/// `CLONE_NEWPID`: a new PID namespace.
pub const CLONE_NEWPID: libc::c_int = libc::CLONE_NEWPID;
/// `CLONE_NEWNET`: a new network namespace.
pub const CLONE_NEWNET: libc::c_int = libc::CLONE_NEWNET;
/// `CLONE_NEWIPC`: a new IPC namespace.
pub const CLONE_NEWIPC: libc::c_int = libc::CLONE_NEWIPC;
/// `CLONE_NEWUTS`: a new UTS namespace.
pub const CLONE_NEWUTS: libc::c_int = libc::CLONE_NEWUTS;
/// `CLONE_NEWCGROUP`: a new cgroup namespace.
pub const CLONE_NEWCGROUP: libc::c_int = libc::CLONE_NEWCGROUP;
/// `CLONE_NEWTIME`: a new time namespace.
pub const CLONE_NEWTIME: libc::c_int = libc::CLONE_NEWTIME;
/// `AF_NETLINK`: the family of the sockets that talk to the kernel.
pub const AF_NETLINK: libc::c_int = libc::AF_NETLINK;
/// `AF_INET`: the internet protocol, fourth version.
pub const AF_INET: libc::c_int = libc::AF_INET;
/// `AF_INET6`: the internet protocol, sixth version.
pub const AF_INET6: libc::c_int = libc::AF_INET6;
/// `SOCK_RAW`: the kind netlink sockets are made with.
pub const SOCK_RAW: libc::c_int = libc::SOCK_RAW;

/// `MS_RDONLY`: no writes through this mount.
pub const MS_RDONLY: libc::c_ulong = libc::MS_RDONLY;
/// `MS_NOSUID`: set-user-ID bits are ignored on this mount.
pub const MS_NOSUID: libc::c_ulong = libc::MS_NOSUID;
/// `MS_NODEV`: device nodes on this mount cannot be opened.
pub const MS_NODEV: libc::c_ulong = libc::MS_NODEV;
/// `MS_NOEXEC`: nothing on this mount can be executed.
pub const MS_NOEXEC: libc::c_ulong = libc::MS_NOEXEC;
/// `MS_REMOUNT`: change an existing mount.
pub const MS_REMOUNT: libc::c_ulong = libc::MS_REMOUNT;
/// `MS_BIND`: mount an existing file or directory somewhere else.
pub const MS_BIND: libc::c_ulong = libc::MS_BIND;
/// With `MS_BIND`: bind everything that is mounted under the source as well.
pub const MS_REC: libc::c_ulong = libc::MS_REC;

/// A mount that cannot be written to.
pub const MOUNT_RDONLY: u64 = 1;
/// A mount whose set-user-ID bits are ignored.
pub const MOUNT_NOSUID: u64 = 2;
/// A mount whose device nodes cannot be opened.
pub const MOUNT_NODEV: u64 = 4;
/// A mount from which nothing can be executed.
pub const MOUNT_NOEXEC: u64 = 8;
/// Apply a mount change to everything mounted under the mount as well.
pub const AT_RECURSIVE: libc::c_int = 0x8000;
/// `AT_FDCWD`: a path is taken from the working directory.
const AT_FDCWD: libc::c_int = -100;

/// The kernel's `mount_attr`, first version.
#[repr(C)]
struct MountAttr {
    set: u64,
    clear: u64,
    propagation: u64,
    user_namespace: u64,
}

/// Add `attributes` to the mount at `path` and, with `recursive`, to every
/// mount under it: one call, so nothing is ever locked only half way.
///
/// Needs Linux 5.12. Kernels without it answer `ENOSYS`.
pub fn set_mount_attributes(path: &CStr, attributes: u64, recursive: bool) -> io::Result<()> {
    let attr = MountAttr {
        set: attributes,
        clear: 0,
        propagation: 0,
        user_namespace: 0,
    };
    raw_call(
        syscalls::Call::MountSetattr.number(),
        &[
            AT_FDCWD as libc::c_ulong,
            path.as_ptr() as libc::c_ulong,
            if recursive {
                AT_RECURSIVE as libc::c_ulong
            } else {
                0
            },
            std::ptr::from_ref(&attr).cast::<libc::c_void>() as libc::c_ulong,
            std::mem::size_of::<MountAttr>() as libc::c_ulong,
        ],
    )?;
    Ok(())
}

/// `EPERM`: what the kernel and seccomp answer to a refused call.
pub const EPERM: i32 = libc::EPERM;
/// `EACCES`: what Landlock answers to a refused open.
pub const EACCES: i32 = libc::EACCES;
/// `EINVAL`: what the kernel answers to a flag it does not know.
pub const EINVAL: i32 = libc::EINVAL;
/// `ENOSYS`: what a kernel without the call answers.
pub const ENOSYS: i32 = libc::ENOSYS;
/// `ENOENT`: there is no such path.
pub const ENOENT: i32 = libc::ENOENT;
/// `EEXIST`: there is one already.
pub const EEXIST: i32 = libc::EEXIST;
/// `EROFS`: the filesystem is read-only.
pub const EROFS: i32 = libc::EROFS;
/// `ELOOP`: a link is where a path is looked for through none.
pub const ELOOP: i32 = libc::ELOOP;
/// `ENOTDIR`: a file is where a directory should be.
pub const ENOTDIR: i32 = libc::ENOTDIR;
/// `ENOSPC`: what the kernel answers when a user's quota of namespaces is used up.
pub const ENOSPC: i32 = libc::ENOSPC;
/// `EAGAIN`: what the kernel answers to `fork` when no more processes may run.
pub const EAGAIN: i32 = libc::EAGAIN;
/// `ENOMEM`: out of memory.
pub const ENOMEM: i32 = libc::ENOMEM;
/// `EMFILE`: this process holds all the descriptors it may.
pub const EMFILE: i32 = libc::EMFILE;
/// `ENFILE`: the system holds all the descriptors it may.
pub const ENFILE: i32 = libc::ENFILE;
/// `SIGTERM`: the signal that asks a process to end.
pub const SIGTERM: libc::c_int = libc::SIGTERM;
/// `SIGINT`: what Ctrl-C sends.
pub const SIGINT: libc::c_int = libc::SIGINT;
/// `SIGHUP`: what a closing terminal sends.
pub const SIGHUP: libc::c_int = libc::SIGHUP;
/// `SIGQUIT`: what Ctrl-\\ sends.
pub const SIGQUIT: libc::c_int = libc::SIGQUIT;
/// `SIGKILL`: the signal no process can resist.
pub const SIGKILL: libc::c_int = libc::SIGKILL;
/// `SIGALRM`: what `alarm` sends.
pub const SIGALRM: libc::c_int = libc::SIGALRM;
/// `SIGCHLD`: what a process gets when a child of its changes state.
pub const SIGCHLD: libc::c_int = libc::SIGCHLD;
/// `SIGPIPE`: what a program gets when it writes into a pipe nobody reads.
pub const SIGPIPE: libc::c_int = libc::SIGPIPE;

/// The signals by which a parent asks a program to end. They are passed on to
/// the cell's command, which may take its time.
pub const STOP_SIGNALS: [libc::c_int; 4] = [SIGTERM, SIGINT, SIGHUP, libc::SIGQUIT];

/// The signals every process that looks after a child has to be told about.
pub const SUPERVISOR_SIGNALS: [libc::c_int; 6] =
    [SIGTERM, SIGINT, SIGHUP, libc::SIGQUIT, SIGCHLD, SIGALRM];

/// A process ID, as the kernel counts them in the caller's PID namespace.
pub type Process = libc::pid_t;

/// The filesystem magic number of tmpfs.
pub const TMPFS_MAGIC: u64 = 0x0102_1994;
/// The filesystem magic number of cgroup v2.
pub const CGROUP2_MAGIC: u64 = 0x6367_7270;

pub(super) fn last_error() -> io::Error {
    io::Error::last_os_error()
}

/// The effective user ID of the calling process.
pub fn effective_uid() -> u32 {
    // SAFETY: geteuid takes no arguments, reads nothing and cannot fail.
    unsafe { libc::geteuid() }
}

/// The real user ID of the calling process.
pub fn real_uid() -> u32 {
    // SAFETY: getuid takes no arguments, reads nothing and cannot fail.
    unsafe { libc::getuid() }
}

/// The real group ID of the calling process.
pub fn real_gid() -> u32 {
    // SAFETY: getgid takes no arguments, reads nothing and cannot fail.
    unsafe { libc::getgid() }
}

/// The seccomp mode of the calling process: 0 none, 1 strict, 2 filter.
pub fn seccomp_mode() -> io::Result<i32> {
    // SAFETY: PR_GET_SECCOMP returns an integer and takes no pointers.
    let result = unsafe { libc::prctl(libc::PR_GET_SECCOMP, 0, 0, 0, 0) };
    if result < 0 {
        return Err(last_error());
    }
    Ok(result)
}

/// Set `no_new_privs` on the calling process. It cannot be unset.
pub fn set_no_new_privs() -> io::Result<()> {
    // SAFETY: PR_SET_NO_NEW_PRIVS takes an integer flag and no pointers.
    if unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) } < 0 {
        return Err(last_error());
    }
    Ok(())
}

/// Empty the set of capabilities that an `exec` may take from. The kernel
/// gives root its capabilities anew at each `exec`, and root is what uid 0 of a
/// user namespace is there: with this set empty nobody has one after the next
/// `exec`, whoever they are. What the calling process holds until then it
/// keeps, and it needs the right to do this (`CAP_SETPCAP`) in its namespace.
pub fn drop_capability_bounds() -> io::Result<()> {
    // The kernel says which it knows by refusing the first it does not. It
    // keeps them in 64 bits, so there are never more.
    for capability in 0..64 {
        // SAFETY: PR_CAPBSET_DROP takes a number and no pointers.
        if unsafe { libc::prctl(libc::PR_CAPBSET_DROP, capability, 0, 0, 0) } < 0 {
            let error = last_error();
            if capability > 0 && error.raw_os_error() == Some(libc::EINVAL) {
                break;
            }
            return Err(error);
        }
    }
    Ok(())
}

/// Install a filter that allows every system call. It restricts nothing.
///
/// Installing it only answers the question "can this process install a
/// seccomp filter?".
pub fn install_allow_all_seccomp_filter() -> io::Result<()> {
    seccomp::install(&[seccomp::answer(libc::SECCOMP_RET_ALLOW)])
}

/// What a call to `io_uring_setup` with an empty parameter block returned.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IoUring {
    /// The kernel accepted the call or rejected only the pointer.
    Reachable,
    /// A policy refused it before anything else was checked.
    Blocked,
    /// The kernel was built without io_uring.
    Absent,
    /// Any other error.
    Other(i32),
}

/// Ask whether io_uring is reachable from this process.
pub fn io_uring_reachable() -> IoUring {
    let number = syscalls::Call::IoUringSetup.number();
    if number < 0 {
        return IoUring::Absent;
    }
    // SAFETY: the parameter pointer is null, so the kernel reads an invalid
    // address, answers EFAULT and allocates nothing.
    let result = unsafe { libc::syscall(number, 1u32, std::ptr::null_mut::<libc::c_void>()) };
    if result >= 0 {
        // Unexpected: a ring was created. Close it.
        // SAFETY: `result` is a fresh, open file descriptor.
        unsafe { libc::close(result as libc::c_int) };
        return IoUring::Reachable;
    }
    match last_error().raw_os_error() {
        Some(libc::EFAULT) => IoUring::Reachable,
        Some(libc::EPERM) => IoUring::Blocked,
        Some(libc::ENOSYS) => IoUring::Absent,
        other => IoUring::Other(other.unwrap_or(-1)),
    }
}

/// Call `unshare(2)` with the given namespace flags.
pub fn unshare(flags: libc::c_int) -> io::Result<()> {
    // SAFETY: `unshare` takes integer flags and no pointers.
    if unsafe { libc::unshare(flags) } < 0 {
        return Err(last_error());
    }
    Ok(())
}

/// Stop mounts made in this mount namespace from propagating to others.
pub fn make_mounts_private() -> io::Result<()> {
    // SAFETY: the source, type and data pointers are null, as mount(2) allows
    // for a propagation change. The target is a string literal.
    if unsafe {
        libc::mount(
            std::ptr::null::<libc::c_char>(),
            c"/".as_ptr(),
            std::ptr::null::<libc::c_char>(),
            libc::MS_REC | libc::MS_PRIVATE,
            std::ptr::null::<libc::c_void>(),
        )
    } < 0
    {
        return Err(last_error());
    }
    Ok(())
}

fn optional(text: Option<&CStr>) -> *const libc::c_char {
    text.map_or(std::ptr::null(), CStr::as_ptr)
}

/// Call `mount(2)`. `None` stands for the arguments mount(2) accepts as null.
pub fn mount(
    source: Option<&CStr>,
    target: &CStr,
    kind: Option<&CStr>,
    flags: libc::c_ulong,
    data: Option<&CStr>,
) -> io::Result<()> {
    // SAFETY: every pointer is either null or a valid NUL-terminated string.
    // mount(2) only reads through them, and copies what it needs.
    if unsafe {
        libc::mount(
            optional(source),
            target.as_ptr(),
            optional(kind),
            flags,
            optional(data).cast::<libc::c_void>(),
        )
    } < 0
    {
        return Err(last_error());
    }
    Ok(())
}

/// Mount a tmpfs with no setuid bits and no devices over `target`.
pub fn mount_tmpfs(target: &CStr) -> io::Result<()> {
    mount(
        Some(c"tmpfs"),
        target,
        Some(c"tmpfs"),
        MS_NOSUID | MS_NODEV,
        None,
    )
}

/// Detach the mount at `target` from this mount namespace. The memory it
/// holds is returned once nothing uses it any more.
pub fn unmount(target: &CStr) -> io::Result<()> {
    // SAFETY: `target` is a valid string; umount2 only reads it.
    if unsafe { libc::umount2(target.as_ptr(), libc::MNT_DETACH) } < 0 {
        return Err(last_error());
    }
    Ok(())
}

/// Make `new_root` the root of this mount namespace. The old root stays
/// reachable at `put_old`, a directory beneath `new_root`, until unmounted.
///
/// The C library has no wrapper for this call on every system rSandBox builds
/// for, so it is made by number.
pub fn pivot_root(new_root: &CStr, put_old: &CStr) -> io::Result<()> {
    raw_call(
        syscalls::Call::PivotRoot.number(),
        &[
            new_root.as_ptr() as libc::c_ulong,
            put_old.as_ptr() as libc::c_ulong,
            0,
            0,
        ],
    )?;
    Ok(())
}

/// The filesystem magic number of the filesystem at `path`.
pub fn filesystem_type(path: &CStr) -> io::Result<u64> {
    // SAFETY: a zeroed `statfs` is a valid value for the kernel to overwrite.
    let mut stats: libc::statfs = unsafe { std::mem::zeroed() };
    // SAFETY: `path` is a valid string and `stats` is a valid, writable struct.
    if unsafe { libc::statfs(path.as_ptr(), &mut stats) } < 0 {
        return Err(last_error());
    }
    Ok(stats.f_type as u64)
}

/// `ST_RDONLY`: the filesystem is mounted read-only. The bits of `statvfs`
/// are the kernel's, the same under every C library.
const ST_RDONLY: libc::c_ulong = 1;
/// `ST_NOATIME`: access times are not updated.
const ST_NOATIME: libc::c_ulong = 1 << 10;
/// `ST_RELATIME`: access times are updated now and then.
const ST_RELATIME: libc::c_ulong = 1 << 12;

/// How to ask for a new mount over one that is in view, as a kernel wants
/// when it lets a process without privileges mount a procfs at all: read-only
/// when that one is, and with its way of updating access times. The bits are
/// those of the `flags` of `mount`.
pub fn mount_flags(path: &CStr) -> io::Result<libc::c_ulong> {
    // SAFETY: a zeroed `statvfs` is a valid value for the kernel to overwrite.
    let mut stats: libc::statvfs = unsafe { std::mem::zeroed() };
    // SAFETY: `path` is a valid string and `stats` is a valid, writable struct.
    if unsafe { libc::statvfs(path.as_ptr(), &mut stats) } < 0 {
        return Err(last_error());
    }
    // A mount that updates access times none of the two ways does it strictly.
    let atime = if stats.f_flag & ST_NOATIME != 0 {
        libc::MS_NOATIME
    } else if stats.f_flag & ST_RELATIME != 0 {
        libc::MS_RELATIME
    } else {
        libc::MS_STRICTATIME
    };
    let readonly = if stats.f_flag & ST_RDONLY != 0 {
        libc::MS_RDONLY
    } else {
        0
    };
    Ok(atime | readonly)
}

/// Make a socket of `domain` and `kind` and nothing more: what the filter
/// says of a family is said before anything else could.
pub fn socket_of(domain: libc::c_int, kind: libc::c_int) -> io::Result<OwnedFd> {
    // SAFETY: `socket` takes numbers only, and answers with a descriptor or -1.
    let socket = unsafe { libc::socket(domain, kind | libc::SOCK_CLOEXEC, 0) };
    if socket < 0 {
        return Err(last_error());
    }
    Ok(owned(socket))
}

/// A stream socket of `domain`, and nothing more.
pub fn stream_socket(domain: libc::c_int) -> io::Result<OwnedFd> {
    socket_of(domain, libc::SOCK_STREAM)
}

/// The `ioctl` request that puts a byte into a terminal's input, as if it
/// had been typed.
// The C library types a request as it likes: an unsigned long with glibc, an
// int with musl.
#[allow(clippy::unnecessary_cast)]
pub const TIOCSTI: u64 = libc::TIOCSTI as u64;
/// The `ioctl` request of the Linux console, one of whose forms pastes the
/// console's selection into its input.
// The C library types a request as it likes: an unsigned long with glibc, an
// int with musl.
#[allow(clippy::unnecessary_cast)]
pub const TIOCLINUX: u64 = libc::TIOCLINUX as u64;
/// The `ioctl` request that reads a terminal's settings: one any program
/// may make.
// The C library types a request as it likes: an unsigned long with glibc, an
// int with musl.
#[allow(clippy::unnecessary_cast)]
pub const TCGETS: u64 = libc::TCGETS as u64;

/// Make the `ioctl` request `request` on `fd`, with a pointer to one byte,
/// as a program typing into a terminal does. The request goes to the kernel
/// whole, as a full register, upper half included: the kernel reads only the
/// lower 32 bits of it, and a filter that read more could be passed.
pub fn terminal_request(fd: BorrowedFd<'_>, request: u64) -> io::Result<()> {
    let byte = b'x';
    // SAFETY: the descriptor is borrowed, so open for the call; the third
    // argument points at one byte that lives across the call, and the
    // requests a caller makes read at most one byte through it.
    let made = unsafe {
        libc::syscall(
            libc::SYS_ioctl,
            fd.as_raw_fd(),
            request as libc::c_ulong,
            std::ptr::addr_of!(byte),
        )
    };
    if made < 0 {
        return Err(last_error());
    }
    Ok(())
}

/// Listen on a stream socket of the internet family that was never bound, as
/// the kernel lets a program: it gives the socket a port of its own choosing,
/// on every address. Returns that port.
pub fn listen_unbound() -> io::Result<u16> {
    let socket = stream_socket(libc::AF_INET)?;
    // SAFETY: `socket` is a stream socket of this process; `listen` reads the
    // descriptor and the number, and writes nothing.
    if unsafe { libc::listen(descriptor_of(&socket), 1) } < 0 {
        return Err(last_error());
    }
    // SAFETY: a zeroed `sockaddr_in` is a valid value for the kernel to overwrite.
    let mut address: libc::sockaddr_in = unsafe { std::mem::zeroed() };
    let mut length = std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t;
    // SAFETY: `socket` is a valid descriptor, `address` is writable for the
    // length passed, and `length` is a valid, writable length.
    if unsafe {
        libc::getsockname(
            descriptor_of(&socket),
            std::ptr::from_mut(&mut address).cast(),
            &mut length,
        )
    } < 0
    {
        return Err(last_error());
    }
    Ok(u16::from_be(address.sin_port as u16))
}

/// Which call carries the flag of Fast Open. Each of the three starts a
/// connection to an address without the call `connect`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FastOpen {
    /// `sendto(2)`
    SendTo,
    /// `sendmsg(2)`
    SendMsg,
    /// `sendmmsg(2)`
    SendMMsg,
}

/// Send one byte to `address` with the flag of Fast Open, from a stream
/// socket that was never connected. Where nothing refuses the call, the kernel
/// starts a connection to `address`. Says what the call answered.
pub fn fast_open(socket: &OwnedFd, address: SocketAddr, way: FastOpen) -> io::Result<usize> {
    let (_, mut storage, length) = gate::raw_address(&address);
    let byte = b"x";
    let mut vector = libc::iovec {
        iov_base: byte.as_ptr() as *mut libc::c_void,
        iov_len: 1,
    };
    // The header of a message: all zeros, and then the fields that matter.
    // The C library of musl keeps two padding fields of it private, so the
    // record cannot be written whole.
    // SAFETY: `msghdr` is a record of integers and pointers, and all zeros is
    // a valid value for it.
    let mut header: libc::msghdr = unsafe { std::mem::zeroed() };
    header.msg_name = (&mut storage as *mut libc::sockaddr_storage).cast();
    header.msg_namelen = length;
    header.msg_iov = &mut vector;
    header.msg_iovlen = 1;
    let flags = libc::MSG_FASTOPEN | libc::MSG_DONTWAIT;
    // SAFETY: `socket` is an open descriptor; every pointer is valid for the
    // length passed with it, and the calls only read what they point to.
    let result = unsafe {
        match way {
            FastOpen::SendTo => libc::sendto(
                descriptor_of(socket),
                byte.as_ptr().cast(),
                1,
                flags,
                (&storage as *const libc::sockaddr_storage).cast(),
                length,
            ),
            FastOpen::SendMsg => libc::sendmsg(descriptor_of(socket), &header, flags),
            FastOpen::SendMMsg => {
                let mut messages = [libc::mmsghdr {
                    msg_hdr: header,
                    msg_len: 0,
                }];
                // The C library of musl counts the flags of this one as unsigned.
                libc::sendmmsg(descriptor_of(socket), messages.as_mut_ptr(), 1, flags as _) as isize
            }
        }
    };
    if result < 0 {
        return Err(last_error());
    }
    Ok(result as usize)
}

/// Which side of a `fork` this process is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Fork {
    /// The process that called `fork`, with the ID of its new child.
    Parent(libc::pid_t),
    /// The new child.
    Child,
}

/// Fork the calling process. Call it only from a process with one thread, so
/// that no lock can be held by another thread when the address space is copied.
pub fn fork() -> io::Result<Fork> {
    // SAFETY: fork takes no arguments and cannot fail except by returning -1.
    let result = unsafe { libc::fork() };
    match result {
        child if child > 0 => Ok(Fork::Parent(child)),
        0 => Ok(Fork::Child),
        _ => Err(last_error()),
    }
}

/// How a process ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Exit {
    /// A normal return from `main`, or a call to `exit`.
    Code(i32),
    /// Killed by a signal with this number.
    Signal(i32),
}

impl Exit {
    /// The code an init process passes up: the exit code, or 128 plus the
    /// signal number as shells report it.
    pub fn to_code(self) -> i32 {
        match self {
            Self::Code(code) => code & 0xff,
            Self::Signal(signal) => 128 + signal,
        }
    }

    fn from_status(status: libc::c_int) -> Option<Self> {
        if libc::WIFEXITED(status) {
            Some(Self::Code(libc::WEXITSTATUS(status)))
        } else if libc::WIFSIGNALED(status) {
            Some(Self::Signal(libc::WTERMSIG(status)))
        } else {
            // Stopped or continued: the process is still running.
            None
        }
    }
}

/// The process ID of the calling process, in its own PID namespace.
pub fn process_id() -> libc::pid_t {
    // SAFETY: getpid takes no arguments and cannot fail.
    unsafe { libc::getpid() }
}

/// Nanoseconds of the kernel's monotonic clock. It is the same clock in every
/// process of the machine, it never stands still and never goes back, and
/// nothing sets it: so two processes of one cell can measure against it.
pub fn monotonic_ns() -> io::Result<u64> {
    clock_ns(libc::CLOCK_MONOTONIC)
}

/// Nanoseconds of the kernel's real clock: what a wall clock reads, and what
/// a record is dated by. An administrator can set it, so it is no use for
/// measuring how long anything took.
pub fn realtime_ns() -> io::Result<u64> {
    clock_ns(libc::CLOCK_REALTIME)
}

fn clock_ns(clock: libc::clockid_t) -> io::Result<u64> {
    // SAFETY: a zeroed `timespec` is a valid value for the kernel to overwrite.
    let mut now: libc::timespec = unsafe { std::mem::zeroed() };
    // SAFETY: the clock is one every Linux has, and `now` is a valid,
    // writable struct.
    if unsafe { libc::clock_gettime(clock, &mut now) } < 0 {
        return Err(last_error());
    }
    Ok(now.tv_sec as u64 * 1_000_000_000 + now.tv_nsec as u64)
}

/// Fill `buffer` with bytes the kernel draws from its own pool of
/// randomness: all of them, or an error. Nothing else is mixed in, and
/// nothing is read from a file that could be swapped for another.
pub fn fill_random(buffer: &mut [u8]) -> io::Result<()> {
    let mut filled = 0;
    while filled < buffer.len() {
        let rest = &mut buffer[filled..];
        // SAFETY: `rest` is valid and writable for as many bytes as are
        // named, the flags are none, and the kernel writes at most those
        // bytes or answers -1.
        let drawn = unsafe { libc::getrandom(rest.as_mut_ptr().cast(), rest.len(), 0) };
        if drawn < 0 {
            let error = last_error();
            // A signal came between asking and being answered: ask again.
            if error.raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            return Err(error);
        }
        filled += drawn as usize;
    }
    Ok(())
}

/// Give the calling process's UTS namespace this name, which is what
/// `hostname` says in it from now on. Up to 64 bytes.
pub fn set_hostname(name: &CStr) -> io::Result<()> {
    // SAFETY: `name` is a valid string, and its length is passed with it.
    if unsafe { libc::sethostname(name.as_ptr(), name.to_bytes().len()) } < 0 {
        return Err(last_error());
    }
    Ok(())
}

/// Hold the open file for this process alone, waiting for as long as another
/// holds it. The hold ends when the descriptor is closed. A signal that this
/// process is told of ends the waiting, with an error that says so.
pub fn lock_alone(file: &impl AsFd) -> io::Result<()> {
    flock(file, libc::LOCK_EX)
}

/// The same with no waiting: whether the file is held now.
pub fn lock_alone_now(file: &impl AsFd) -> io::Result<bool> {
    match flock(file, libc::LOCK_EX | libc::LOCK_NB) {
        Ok(()) => Ok(true),
        Err(error) if error.kind() == io::ErrorKind::WouldBlock => Ok(false),
        Err(error) => Err(error),
    }
}

/// Let go of a file that is held, before its descriptor is closed.
pub fn unlock(file: &impl AsFd) -> io::Result<()> {
    flock(file, libc::LOCK_UN)
}

fn flock(file: &impl AsFd, how: libc::c_int) -> io::Result<()> {
    // SAFETY: the descriptor is open, as the borrow of it says, and `flock`
    // takes nothing else.
    if unsafe { libc::flock(file.as_fd().as_raw_fd(), how) } < 0 {
        return Err(last_error());
    }
    Ok(())
}

/// Make `/proc/<pid>/cmdline` say `title` and nothing else of this process,
/// from now on: so do `ps`, and journald, which notes the command line of
/// whoever sends it a line. Whatever this process starts by `fork` shows the
/// same; what it starts by `exec` shows its own.
///
/// The kernel keeps two addresses for each process, `arg_start` and `arg_end`,
/// between which lie the strings it was started with, in its own stack. It
/// reports them to the process itself in `/proc/self/stat`. They are read here,
/// and the bytes between them are compared with what the kernel reports as
/// the command line: only when they are the same, byte for byte, is anything
/// written. `title` takes the place of the first string, as much of it as
/// fits, and the rest is filled with zero bytes. Nothing else is touched: the
/// environment lies after `arg_end`.
///
/// This is the one function here that is not one call: it reads two files of
/// procfs and writes memory of its own.
pub fn hide_command_line(title: &[u8]) -> io::Result<()> {
    let shown = std::fs::read("/proc/self/cmdline")
        .map_err(|error| io::Error::other(format!("/proc/self/cmdline: {error}")))?;
    let (start, end) = argument_span()?;
    let Some(len) = end.checked_sub(start) else {
        return Err(io::Error::other("/proc/self/stat names no command line"));
    };
    if len != shown.len() {
        return Err(io::Error::other(
            "the command line the kernel reports is not where it says it is",
        ));
    }
    let place = start as *mut u8;
    let kept = title.len().min(len);
    // SAFETY: `place..place+len` is the span the kernel reports for this very
    // process, which it does for nobody else, and `len` is the length of what
    // it reports as this process's command line. The bytes are read and
    // compared with that first; only when they are all the same is this the
    // span of the strings in this process's own stack, which is valid for
    // reads and writes for exactly `len` bytes. No reference of Rust reaches
    // it: the arguments are copied out of it before `main` runs. `kept` is at
    // most `len`, so both writes stay inside.
    unsafe {
        if std::slice::from_raw_parts(place, len) != shown {
            return Err(io::Error::other(
                "the command line the kernel reports is not where it says it is",
            ));
        }
        std::ptr::copy_nonoverlapping(title.as_ptr(), place, kept);
        std::ptr::write_bytes(place.add(kept), 0, len - kept);
    }
    Ok(())
}

/// Where the kernel says this process's command line lies: `arg_start` and
/// `arg_end`, two of the fields after the name in `/proc/self/stat`.
fn argument_span() -> io::Result<(usize, usize)> {
    let stat = std::fs::read_to_string("/proc/self/stat")
        .map_err(|error| io::Error::other(format!("/proc/self/stat: {error}")))?;
    let after = stat
        .rsplit_once(')')
        .map(|(_, after)| after)
        .ok_or_else(|| io::Error::other("/proc/self/stat has no name in it"))?;
    // The state is the third field; `arg_start` is the forty-eighth and
    // `arg_end` the forty-ninth.
    let field = |place: usize| {
        after
            .split_whitespace()
            .nth(place)
            .and_then(|field| field.parse::<usize>().ok())
    };
    match (field(45), field(46)) {
        (Some(start), Some(end)) => Ok((start, end)),
        _ => Err(io::Error::other(
            "/proc/self/stat does not say where the command line is",
        )),
    }
}

/// The process ID of the calling process's parent.
pub fn parent_process_id() -> libc::pid_t {
    // SAFETY: getppid takes no arguments and cannot fail.
    unsafe { libc::getppid() }
}

/// End the calling process at once, without running destructors. For a
/// forked child only.
pub fn exit_now(code: i32) -> ! {
    // SAFETY: _exit takes an integer and never returns.
    unsafe { libc::_exit(code) }
}

/// Make the calling process one that only a process with a capability may
/// look into. Nothing of it under `/proc` is opened by another process of the
/// same user then: neither its descriptors, nor its program, nor its memory.
///
/// The mark is carried over a `fork`. An `exec` takes it off: the program is
/// an ordinary one again, as [`set_dumpable`] makes a process that runs on.
pub fn set_undumpable() -> io::Result<()> {
    // SAFETY: PR_SET_DUMPABLE takes an integer flag and no pointers.
    if unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) } < 0 {
        return Err(last_error());
    }
    Ok(())
}

/// Whether the calling process is of the ordinary kind, as [`set_dumpable`]
/// makes it: one that dumps core when it crashes.
pub fn dumpable() -> io::Result<bool> {
    // SAFETY: PR_GET_DUMPABLE returns an integer and takes no pointers.
    let result = unsafe { libc::prctl(libc::PR_GET_DUMPABLE, 0, 0, 0, 0) };
    if result < 0 {
        return Err(last_error());
    }
    Ok(result == 1)
}

/// Make the calling process one of the ordinary kind again: a crash of it
/// dumps core where the system puts cores, and its processes may look at it.
pub fn set_dumpable() -> io::Result<()> {
    // SAFETY: PR_SET_DUMPABLE takes an integer flag and no pointers.
    if unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 1, 0, 0, 0) } < 0 {
        return Err(last_error());
    }
    Ok(())
}

/// Ask the kernel to send this process `SIGKILL` when its parent dies.
/// The request is dropped whenever the process's credentials change, so
/// set it after the last such change.
pub fn die_on_parent_death() -> io::Result<()> {
    // SAFETY: prctl takes integer arguments here and no pointers.
    if unsafe { libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL, 0, 0, 0) } < 0 {
        return Err(last_error());
    }
    Ok(())
}

/// Look at `child` without waiting: `Some` says how it ended, `None` that it runs.
pub fn ended(child: libc::pid_t) -> io::Result<Option<Exit>> {
    let mut status: libc::c_int = 0;
    // SAFETY: `status` is a valid, writable integer. waitpid writes to it and
    // reads nothing else from user memory; WNOHANG keeps it from waiting.
    let result = unsafe { libc::waitpid(child, &mut status, libc::WNOHANG) };
    if result < 0 {
        return Err(last_error());
    }
    Ok((result == child)
        .then_some(status)
        .and_then(Exit::from_status))
}

/// A child that ended, and how.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ended {
    /// Its process ID, in the caller's PID namespace.
    pub process: Process,
    /// How it ended.
    pub exit: Exit,
}

/// Look at any child without waiting: `Some` names one that ended and how,
/// `None` that none did. The first process of a PID namespace adopts every
/// process whose parent ended, so it has to ask for any child, not only the
/// one it started: one that ended and is never taken notice of stays behind
/// as a zombie.
pub fn ended_any() -> io::Result<Option<Ended>> {
    let mut status: libc::c_int = 0;
    // SAFETY: `status` is a valid, writable integer. waitpid writes to it and
    // reads nothing else from user memory; WNOHANG keeps it from waiting.
    let result = unsafe { libc::waitpid(-1, &mut status, libc::WNOHANG) };
    if result < 0 {
        // No child is left to end.
        if last_error().raw_os_error() == Some(libc::ECHILD) {
            return Ok(None);
        }
        return Err(last_error());
    }
    Ok((result > 0)
        .then_some(status)
        .and_then(Exit::from_status)
        .map(|exit| Ended {
            process: result,
            exit,
        }))
}

/// The calling process's root directory, as a descriptor to open things under.
pub fn open_root() -> io::Result<OwnedFd> {
    // SAFETY: the path is a string literal; the flags only read. The call
    // returns a new, open descriptor or -1.
    let root = unsafe { libc::open(c"/".as_ptr(), libc::O_PATH | libc::O_CLOEXEC) };
    if root < 0 {
        return Err(last_error());
    }
    Ok(owned(root))
}

/// Open what is at `path`, whatever it is and wherever its links lead, to ask
/// what and where it is. Nothing of it can be read through the descriptor, and
/// nothing is told that it was opened: neither a socket nor a device hears it.
pub fn open_place(path: &CStr) -> io::Result<OwnedFd> {
    // SAFETY: `path` is a valid string. The call returns a new, open
    // descriptor or -1.
    let opened = unsafe { libc::open(path.as_ptr(), libc::O_PATH | libc::O_CLOEXEC) };
    if opened < 0 {
        return Err(last_error());
    }
    Ok(owned(opened))
}

/// Open the directory `name` under `dir`. A link is not followed: the call
/// fails instead. Nothing is read from the directory, so it needs no rights
/// on it beyond passing through `dir`.
pub fn open_directory_at(dir: &impl AsFd, name: &CStr) -> io::Result<OwnedFd> {
    // SAFETY: `dir` is an open descriptor and `name` a valid string. The call
    // returns a new, open descriptor or -1.
    let opened = unsafe {
        libc::openat(
            dir.as_fd().as_raw_fd(),
            name.as_ptr(),
            libc::O_PATH | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if opened < 0 {
        return Err(last_error());
    }
    Ok(owned(opened))
}

/// Make the directory `name` under `dir`. It fails when there is one already.
pub fn make_directory_at(dir: &impl AsFd, name: &CStr) -> io::Result<()> {
    // SAFETY: `dir` is an open descriptor and `name` a valid string.
    if unsafe { libc::mkdirat(dir.as_fd().as_raw_fd(), name.as_ptr(), 0o755) } < 0 {
        return Err(last_error());
    }
    Ok(())
}

/// Make the empty file `name` under `dir`, unless there is one already. A link
/// is not followed.
pub fn make_file_at(dir: &impl AsFd, name: &CStr) -> io::Result<()> {
    // SAFETY: `dir` is an open descriptor, `name` a valid string and the mode
    // plain. The call returns a new, open descriptor or -1.
    let opened = unsafe {
        libc::openat(
            dir.as_fd().as_raw_fd(),
            name.as_ptr(),
            libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            0o644,
        )
    };
    if opened < 0 {
        return Err(last_error());
    }
    // SAFETY: `opened` is a fresh, open descriptor.
    drop(unsafe { OwnedFd::from_raw_fd(opened) });
    Ok(())
}

/// Give `path` the extended attribute `name`, with `value`. A link is
/// followed.
pub fn set_attribute(path: &CStr, name: &CStr, value: &[u8]) -> io::Result<()> {
    // SAFETY: `path` and `name` are valid strings, and `value` is read for
    // its own length alone.
    let set = unsafe {
        libc::setxattr(
            path.as_ptr(),
            name.as_ptr(),
            value.as_ptr().cast(),
            value.len(),
            0,
        )
    };
    if set < 0 {
        return Err(last_error());
    }
    Ok(())
}

/// Cut or stretch the file at `path` to `length` bytes, by its path: no
/// descriptor is opened for writing, as `truncate` takes none. A link is
/// followed.
pub fn truncate_to(path: &CStr, length: u64) -> io::Result<()> {
    let length =
        libc::off_t::try_from(length).map_err(|_| io::Error::from_raw_os_error(libc::EFBIG))?;
    // SAFETY: `path` is a valid string; the call reads nothing else.
    if unsafe { libc::truncate(path.as_ptr(), length) } < 0 {
        return Err(last_error());
    }
    Ok(())
}

/// Make a named pipe at `path`. Nothing is opened through it.
pub fn make_fifo(path: &CStr) -> io::Result<()> {
    // SAFETY: `path` is a valid string and the mode is plain. The call makes
    // a file or reports failure.
    if unsafe { libc::mkfifo(path.as_ptr(), 0o644) } < 0 {
        return Err(last_error());
    }
    Ok(())
}

/// Open `name` under `dir` itself, whatever it is. A link is not followed:
/// the call fails instead. Nothing is read through such a descriptor, so it
/// needs no rights on the file.
pub fn open_at(dir: &impl AsFd, name: &CStr) -> io::Result<OwnedFd> {
    // SAFETY: `dir` is an open descriptor and `name` a valid string. The call
    // returns a new, open descriptor or -1.
    let opened = unsafe {
        libc::openat(
            dir.as_fd().as_raw_fd(),
            name.as_ptr(),
            libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if opened < 0 {
        return Err(last_error());
    }
    Ok(owned(opened))
}

/// Whether `name` under `dir` is a file of some kind, which another may be
/// mounted over: a plain file, a socket, a pipe or a device file. A directory
/// and a link are none.
pub fn mountable_at(dir: &impl AsFd, name: &CStr) -> io::Result<bool> {
    // SAFETY: a zeroed `stat` is a valid value for the kernel to overwrite.
    let mut info: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: `dir` is an open descriptor, `name` a valid string and `info` a
    // valid, writable struct.
    if unsafe {
        libc::fstatat(
            dir.as_fd().as_raw_fd(),
            name.as_ptr(),
            &mut info,
            libc::AT_SYMLINK_NOFOLLOW,
        )
    } < 0
    {
        return Err(last_error());
    }
    Ok(matches!(
        info.st_mode & libc::S_IFMT,
        libc::S_IFREG | libc::S_IFIFO | libc::S_IFSOCK | libc::S_IFCHR | libc::S_IFBLK
    ))
}

/// Whether `name` under `dir` is a link.
pub fn link_at(dir: &impl AsFd, name: &CStr) -> io::Result<bool> {
    // SAFETY: a zeroed `stat` is a valid value for the kernel to overwrite.
    let mut info: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: `dir` is an open descriptor, `name` a valid string and `info` a
    // valid, writable struct.
    if unsafe {
        libc::fstatat(
            dir.as_fd().as_raw_fd(),
            name.as_ptr(),
            &mut info,
            libc::AT_SYMLINK_NOFOLLOW,
        )
    } < 0
    {
        return Err(last_error());
    }
    Ok(info.st_mode & libc::S_IFMT == libc::S_IFLNK)
}

/// Whether anything at all is under `dir` by the name `name`. Asked through
/// the descriptor, so it is the same from inside a cell, where no path of the
/// host can be named, as from the host.
pub fn there_at(dir: &impl AsFd, name: &CStr) -> io::Result<bool> {
    // SAFETY: a zeroed `stat` is a valid value for the kernel to overwrite.
    let mut info: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: `dir` is an open descriptor, `name` a valid string and `info` a
    // valid, writable struct.
    if unsafe {
        libc::fstatat(
            dir.as_fd().as_raw_fd(),
            name.as_ptr(),
            &mut info,
            libc::AT_SYMLINK_NOFOLLOW,
        )
    } >= 0
    {
        return Ok(true);
    }
    let error = last_error();
    match error.raw_os_error() {
        Some(libc::ENOENT) => Ok(false),
        _ => Err(error),
    }
}

/// End every possibility of a core dump from the calling process. The limit
/// is not lowered for processes that were started already.
pub fn no_core_dump() -> io::Result<()> {
    let none = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: RLIMIT_CORE is a valid resource and `none` is a valid, readable struct.
    if unsafe { libc::setrlimit(libc::RLIMIT_CORE, &none) } < 0 {
        return Err(last_error());
    }
    Ok(())
}

/// A pipe whose ends close when the program that holds them is executed.
pub fn pipe() -> io::Result<(OwnedFd, OwnedFd)> {
    let mut ends = [-1 as libc::c_int; 2];
    // SAFETY: `ends` is a valid, writable pair of integers; pipe2 writes two
    // open descriptors into it, or none.
    if unsafe { libc::pipe2(ends.as_mut_ptr(), libc::O_CLOEXEC) } < 0 {
        return Err(last_error());
    }
    // SAFETY: both descriptors are new and open.
    Ok((unsafe { OwnedFd::from_raw_fd(ends[0]) }, unsafe {
        OwnedFd::from_raw_fd(ends[1])
    }))
}

/// Whether nobody holds the other end of the pipe `reader` belongs to.
pub fn other_end_gone(reader: &impl AsFd) -> io::Result<bool> {
    let mut poller = libc::pollfd {
        fd: reader.as_fd().as_raw_fd(),
        events: 0,
        revents: 0,
    };
    // SAFETY: `poller` is one valid pollfd, as the count says, and the
    // timeout is zero, so nothing waits.
    while unsafe { libc::poll(&mut poller, 1, 0) } < 0 {
        let error = last_error();
        // Even a poll that does not wait is given up for a signal.
        if error.kind() != io::ErrorKind::Interrupted {
            return Err(error);
        }
    }
    Ok(poller.revents & libc::POLLHUP != 0)
}

/// Close a descriptor by number. Closing what was never open is an error.
pub fn close(descriptor: libc::c_int) -> io::Result<()> {
    // SAFETY: close takes a descriptor number and nothing else.
    if unsafe { libc::close(descriptor) } < 0 {
        return Err(last_error());
    }
    Ok(())
}

/// Take the descriptor `number` as this process's own, to write through it
/// and close it. The caller's caller handed it on; it has to be open, and it
/// is made sure of before anything is owned.
pub fn own_descriptor(number: libc::c_int) -> io::Result<OwnedFd> {
    // SAFETY: `F_GETFD` reads the flags of a descriptor and writes nothing;
    // it only says whether the descriptor is open.
    if unsafe { libc::fcntl(number, libc::F_GETFD) } < 0 {
        return Err(last_error());
    }
    // SAFETY: the descriptor is open, as the call before has just shown; from
    // here on it has exactly one owner.
    Ok(unsafe { OwnedFd::from_raw_fd(number) })
}

/// Give the program that `command` starts a copy of the descriptor `from`, as
/// its descriptor `number`: it stays open across the run of the program, which
/// is what a caller's descriptor is for. The copy is made in the new process,
/// after the standard streams are set and before the program is run. `from`
/// itself is closed when `command` is, and the program never sees its number.
/// The program takes the copy over as a caller's descriptor: by its number.
pub fn give_descriptor(
    command: &mut std::process::Command,
    from: OwnedFd,
    number: libc::c_int,
) -> io::Result<()> {
    use std::os::unix::process::CommandExt;
    let copied = move || {
        let same = from.as_raw_fd() == number;
        // SAFETY: `from` is an open descriptor, and `number` is a number
        // no stream of the program holds. dup2 copies one onto the other;
        // where the two are the same it changes nothing, and the
        // descriptor keeps the mark that closes it at the run of the
        // program, which fcntl then clears.
        let done = unsafe {
            if same {
                libc::fcntl(number, libc::F_SETFD, 0)
            } else {
                libc::dup2(from.as_raw_fd(), number)
            }
        };
        if done < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    };
    // SAFETY: the closure runs in the new process between the fork and the
    // run of the program, where the other threads of this process are not
    // and no lock may be taken. It makes one call, dup2 or fcntl, either of
    // which is safe to make there, and touches nothing else: not even an
    // error is made that would need memory.
    unsafe { command.pre_exec(copied) };
    Ok(())
}

/// Make the program that `command` starts end when the thread that starts it
/// does, however that thread went: the kernel ends the program with `SIGKILL`
/// the moment the thread is gone. A launcher started this way takes its cell
/// with it, as a cell ends with its launcher, and nothing is left to run
/// alone. The kernel clears the setting for the children of the program, so
/// it binds the program alone.
///
/// The setting is made in the new process before the program is run, and is
/// looked at once more against a thread that went in the moment between.
pub fn ends_with_this_thread(command: &mut std::process::Command) -> io::Result<()> {
    use std::os::unix::process::CommandExt;
    // SAFETY: getpid reads one number of this process and changes nothing.
    let starter = unsafe { libc::getpid() };
    let tied = move || {
        // SAFETY: PR_SET_PDEATHSIG takes a signal number, and nothing
        // else is read or written.
        if unsafe { libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL, 0, 0, 0) } < 0 {
            return Err(io::Error::last_os_error());
        }
        // The thread may have gone between the fork and the call: the
        // setting was then never armed, and the program would start with
        // no one to answer to. It starts no further.
        // SAFETY: getppid reads one number.
        if unsafe { libc::getppid() } != starter {
            return Err(io::Error::from_raw_os_error(libc::ECHILD));
        }
        Ok(())
    };
    // SAFETY: the closure runs in the new process between the fork and the
    // run of the program, where the other threads of this process are not
    // and no lock may be taken. It makes two calls, prctl and getppid,
    // either of which is safe to make there, and touches nothing else: not
    // even an error is made that would need memory.
    unsafe { command.pre_exec(tied) };
    Ok(())
}

/// Put the calling process into a session and a process group of its own, so
/// that no terminal is its controlling terminal.
pub fn start_own_session() -> io::Result<()> {
    // SAFETY: setsid takes nothing and only reports failure.
    if unsafe { libc::setsid() } < 0 {
        return Err(last_error());
    }
    Ok(())
}

/// The version of the running kernel: its first two numbers, as in `uname -r`.
pub fn kernel_version() -> Option<(u32, u32)> {
    // SAFETY: a zeroed utsname is a valid value for the kernel to overwrite.
    let mut info: libc::utsname = unsafe { std::mem::zeroed() };
    // SAFETY: `info` is a valid, writable struct; uname only writes to it.
    if unsafe { libc::uname(&mut info) } < 0 {
        return None;
    }
    let text: Vec<u8> = info
        .release
        .iter()
        .take_while(|slot| **slot != 0)
        .map(|slot| *slot as u8)
        .collect();
    parse_release(&String::from_utf8(text).ok()?)
}

/// The first two numbers of a kernel's release string, such as `6.18` of
/// `6.18.33.2-microsoft-standard-WSL2`. A release without a dot has no minor
/// number, which counts as zero.
fn parse_release(release: &str) -> Option<(u32, u32)> {
    fn leading(digits: &str) -> Option<(u32, &str)> {
        let end = digits
            .find(|c: char| !c.is_ascii_digit())
            .unwrap_or(digits.len());
        let value = digits[..end].parse().ok()?;
        Some((value, &digits[end..]))
    }

    let (major, rest) = leading(release)?;
    let minor = match rest.strip_prefix('.') {
        Some(after) => leading(after)?.0,
        None => 0,
    };
    Some((major, minor))
}

/// Bring up the loopback interface of the calling process's network namespace.
/// Then programs can talk to themselves over 127.0.0.1, and nowhere else.
pub fn loopback_up() -> io::Result<()> {
    // SAFETY: plain arguments; the call returns a new descriptor or -1.
    let socket = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0) };
    if socket < 0 {
        return Err(last_error());
    }
    // SAFETY: a fresh, open descriptor.
    let socket = unsafe { OwnedFd::from_raw_fd(socket) };
    // SAFETY: a zeroed ifreq is a valid value for the kernel to read and write.
    let mut request: libc::ifreq = unsafe { std::mem::zeroed() };
    for (slot, byte) in request.ifr_name.iter_mut().zip(b"lo\0") {
        *slot = *byte as libc::c_char;
    }
    // SAFETY: SIOCGIFFLAGS reads the name of a valid ifreq and writes its flags.
    // The kernel takes the same number everywhere; the C library's type for
    // it is `int` with musl and `unsigned long` with glibc, hence the cast.
    if unsafe {
        libc::ioctl(
            socket.as_raw_fd(),
            libc::SIOCGIFFLAGS as libc::Ioctl,
            &mut request,
        )
    } < 0
    {
        return Err(last_error());
    }
    // SAFETY: a union field may be read only after being written as that type.
    // The kernel has just written the flags, as the short every Linux uses.
    let flags = unsafe { request.ifr_ifru.ifru_flags };
    request.ifr_ifru.ifru_flags = flags | libc::IFF_UP as libc::c_short;
    // SAFETY: SIOCSIFFLAGS reads a valid ifreq and writes nothing.
    if unsafe {
        libc::ioctl(
            socket.as_raw_fd(),
            libc::SIOCSIFFLAGS as libc::Ioctl,
            &request,
        )
    } < 0
    {
        return Err(last_error());
    }
    Ok(())
}

/// Lift the lock on the slave side of the pseudo-terminal whose master is
/// `master`, as every program does before it opens the slave.
pub fn unlock_pty(master: &impl AsFd) -> io::Result<()> {
    // SAFETY: unlockpt only lifts the lock on the slave side of an open master.
    if unsafe { libc::unlockpt(master.as_fd().as_raw_fd()) } < 0 {
        return Err(last_error());
    }
    Ok(())
}

/// The number of the pseudo-terminal whose master is `master`.
pub fn pty_number(master: &impl AsFd) -> io::Result<u32> {
    let mut number: u32 = 0;
    // SAFETY: TIOCGPTN writes one integer into a valid, writable place.
    if unsafe { libc::ioctl(master.as_fd().as_raw_fd(), libc::TIOCGPTN, &mut number) } < 0 {
        return Err(last_error());
    }
    Ok(number)
}

/// The session of the calling process, in its own PID namespace.
pub fn session_id() -> io::Result<libc::pid_t> {
    // SAFETY: getsid takes a descriptor number and only reports failure.
    let result = unsafe { libc::getsid(0) };
    if result < 0 {
        return Err(last_error());
    }
    Ok(result)
}

/// Make `number` in the x32 table of calls, which a program on x86-64 can
/// reach beside the usual one. Only used to show that the filter stops it.
#[cfg(target_arch = "x86_64")]
pub fn call_in_x32(number: libc::c_long) -> io::Result<libc::c_long> {
    const X32_SYSCALL_BIT: libc::c_long = 0x4000_0000;
    // SAFETY: one plain integer; whether the call reads memory is for the
    // caller to get right, as for any system call.
    let result = unsafe { libc::syscall(number | X32_SYSCALL_BIT) };
    if result < 0 {
        return Err(last_error());
    }
    Ok(result)
}

/// Make `getpid` through the 32-bit table, by the `int 0x80` instruction a
/// 32-bit program uses, which a program on x86-64 can use too. Only used to
/// show that the filter stops it: the filter reads the number of a call by
/// the table it was made through, and a 32-bit number names another call.
#[cfg(target_arch = "x86_64")]
pub fn call_in_i386_getpid() -> io::Result<i64> {
    // `getpid` in the 32-bit table.
    const GETPID: i64 = 20;
    let result: i64;
    // SAFETY: `getpid` takes no argument and touches no memory. The kernel
    // answers in rax; r8 to r11 are said to be overwritten, as kernels before
    // 4.17 left them so after `int 0x80`.
    unsafe {
        std::arch::asm!(
            "int 0x80",
            inlateout("rax") GETPID => result,
            out("r8") _,
            out("r9") _,
            out("r10") _,
            out("r11") _,
            options(nostack),
        );
    }
    // The 32-bit table answers in eax: an error is a small negative number.
    let answered = i64::from(result as i32);
    if answered < 0 {
        return Err(io::Error::from_raw_os_error(-answered as i32));
    }
    Ok(answered)
}

/// Fit a process limit into the kernel's own integer for it.
#[cfg(target_pointer_width = "64")]
fn rlim(limit: u64) -> libc::rlim_t {
    limit
}

/// Fit a process limit into the kernel's own integer for it. It is narrower
/// on 32-bit machines, and a limit that does not fit would be the kernel's
/// own "no limit": the largest one that fits is used instead, so that a limit
/// stays a limit.
#[cfg(not(target_pointer_width = "64"))]
fn rlim(limit: u64) -> libc::rlim_t {
    limit.try_into().unwrap_or(libc::rlim_t::MAX - 1)
}

/// Limit how many processes this user may run at once inside this user
/// namespace. Needs Linux 5.14, where the kernel began to count them per
/// namespace; before, it counted every process of the user on the host.
pub fn set_max_processes(limit: u64) -> io::Result<()> {
    let limit = rlim(limit);
    let value = libc::rlimit {
        rlim_cur: limit,
        rlim_max: limit,
    };
    // SAFETY: RLIMIT_NPROC is a valid resource and `value` is a valid,
    // readable struct.
    if unsafe { libc::setrlimit(libc::RLIMIT_NPROC, &value) } < 0 {
        return Err(last_error());
    }
    Ok(())
}

/// A limit the kernel keeps on a process.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Resource {
    /// How many processes this user may run at once.
    Processes,
    /// How many descriptors this process may have open at once.
    OpenFiles,
}

/// The limit the kernel keeps on this process for `resource`: the soft one,
/// which is enforced, and the hard one, which the process may not raise.
/// `u64::MAX` means no limit.
pub fn resource_limit(resource: Resource) -> io::Result<(u64, u64)> {
    let kind = match resource {
        Resource::Processes => libc::RLIMIT_NPROC,
        Resource::OpenFiles => libc::RLIMIT_NOFILE,
    };
    // SAFETY: a zeroed `rlimit` is a valid value for the kernel to overwrite.
    let mut limit: libc::rlimit = unsafe { std::mem::zeroed() };
    // SAFETY: `kind` is a valid resource and `limit` a valid, writable struct.
    if unsafe { libc::getrlimit(kind, &mut limit) } < 0 {
        return Err(last_error());
    }
    Ok((unlimited(limit.rlim_cur), unlimited(limit.rlim_max)))
}

/// A limit as a plain number, with "no limit" spelled the same on every machine.
#[cfg(target_pointer_width = "64")]
fn unlimited(value: libc::rlim_t) -> u64 {
    if value == libc::RLIM_INFINITY {
        u64::MAX
    } else {
        value
    }
}

/// The same where the kernel's integer for a limit is narrower than 64 bits.
#[cfg(not(target_pointer_width = "64"))]
fn unlimited(value: libc::rlim_t) -> u64 {
    if value == libc::RLIM_INFINITY {
        u64::MAX
    } else {
        u64::from(value)
    }
}

/// How the kernel answers a call the filter of a cell refuses, made as
/// [`REFUSED`] makes it, where no filter is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kernel {
    /// With another answer than the filter's: which of the two answered is
    /// plain from the answer.
    Tells,
    /// So from this version of Linux on. Before it, the kernel refused the
    /// call for want of a privilege first, as the filter does.
    TellsFrom(u32, u32),
    /// So unless this setting of the kernel is not 0, when it refuses the
    /// call itself, as the filter does.
    TellsUnless(&'static str),
    /// It refuses the call for want of a capability before it reads
    /// anything, as the filter does. A cell holds no capability, so there
    /// the call is refused twice, and only the filter's own test tells the
    /// two apart. Such a call is not made where no filter is.
    Refuses,
}

/// A call the filter of a cell refuses, with arguments that make nothing
/// whoever answers: every pointer is null, every descriptor is one no
/// process holds, and every set of flags is one the kernel turns down
/// before it does anything.
#[derive(Clone, Copy, Debug)]
pub struct Refused {
    /// The call's name, as its manual page has it, and what is asked of it.
    pub name: &'static str,
    /// The call.
    pub call: syscalls::Call,
    /// Its arguments.
    pub arguments: &'static [libc::c_ulong],
    /// What the filter of a cell answers it with.
    pub filter: libc::c_int,
    /// How the kernel answers it where no filter is.
    pub kernel: Kernel,
}

/// The highest descriptor number there is, which no process here holds.
const NOT_OPEN: libc::c_ulong = 0x7fff_ffff;
/// A clock no machine has.
const NO_SUCH_CLOCK: libc::c_ulong = 0xffff;
/// A flag no call takes.
const NO_SUCH_FLAG: libc::c_ulong = 0x8000_0000;
/// `CLONE_THREAD` without `CLONE_SIGHAND`, which the kernel turns down
/// before it makes a process: a clone asked for this way makes none.
const NO_PROCESS: libc::c_ulong = libc::CLONE_THREAD as libc::c_ulong;

/// The flags of a `clone` that asks for `namespace`, put where this machine
/// reads them. It makes no process whoever answers.
const fn clone_asking(namespace: libc::c_int) -> [libc::c_ulong; 2] {
    let flags = namespace as libc::c_ulong | NO_PROCESS;
    if syscalls::CLONE_FLAGS_ARGUMENT == 0 {
        [flags, 0]
    } else {
        [0, flags]
    }
}

/// Every call the filter of a cell refuses, each as it is made to show who
/// answers: the filter, before the kernel looks, or the kernel. Where no
/// filter is, the kernel answers each as its entry says: a null pointer is
/// `EFAULT`, a descriptor not open is `EBADF`, flags no call takes are
/// `EINVAL`, a command no call knows is `EINVAL` or `EOPNOTSUPP`, and a call
/// the kernel no longer has is `ENOSYS`. A test of the filter's own program
/// holds that each is refused there with the answer given here, and that no
/// call the filter refuses is missing.
pub const REFUSED: &[Refused] = &{
    use Kernel::{Refuses, Tells, TellsFrom, TellsUnless};
    use syscalls::Call;
    const fn entry(
        name: &'static str,
        call: Call,
        arguments: &'static [libc::c_ulong],
        kernel: Kernel,
    ) -> Refused {
        Refused {
            name,
            call,
            arguments,
            filter: libc::EPERM,
            kernel,
        }
    }
    [
        // The mount family. Where the kernel's first test is for the
        // capability to mount, the call is refused twice in a cell.
        entry("mount of nothing", Call::Mount, &[0, 0, 0, 0, 0], Tells),
        entry("umount of nothing", Call::Umount, &[0], TellsFrom(5, 9)),
        entry(
            "umount2 with no such flag",
            Call::Umount2,
            &[0, NO_SUCH_FLAG],
            Tells,
        ),
        entry("pivot_root", Call::PivotRoot, &[0, 0], Refuses),
        entry("chroot to nothing", Call::Chroot, &[0], Tells),
        entry(
            "open_tree with no such flag",
            Call::OpenTree,
            &[NOT_OPEN, 0, NO_SUCH_FLAG],
            Tells,
        ),
        entry(
            "move_mount",
            Call::MoveMount,
            &[NOT_OPEN, 0, NOT_OPEN, 0, 0],
            Refuses,
        ),
        entry(
            "mount_setattr with no such flag",
            Call::MountSetattr,
            &[NOT_OPEN, 0, NO_SUCH_FLAG, 0, 0],
            Tells,
        ),
        entry("fsopen", Call::Fsopen, &[0, 0], Refuses),
        entry(
            "fsconfig of no key",
            Call::Fsconfig,
            &[NOT_OPEN, 0, 0, 0, 0],
            Tells,
        ),
        entry("fsmount", Call::Fsmount, &[NOT_OPEN, 0, 0], Refuses),
        entry("fspick", Call::Fspick, &[NOT_OPEN, 0, 0], Refuses),
        entry(
            "open_tree_attr with no such flag",
            Call::OpenTreeAttr,
            &[NOT_OPEN, 0, NO_SUCH_FLAG, 0, 0],
            Tells,
        ),
        // Namespaces: no new one, and none of another process's.
        entry("unshare with no such flag", Call::Unshare, &[1], Tells),
        entry("setns to no descriptor", Call::Setns, &[NOT_OPEN, 0], Tells),
        entry(
            "clone asking for a mount namespace",
            Call::Clone,
            &clone_asking(libc::CLONE_NEWNS),
            Tells,
        ),
        entry(
            "clone asking for a UTS namespace",
            Call::Clone,
            &clone_asking(libc::CLONE_NEWUTS),
            Tells,
        ),
        entry(
            "clone asking for an IPC namespace",
            Call::Clone,
            &clone_asking(libc::CLONE_NEWIPC),
            Tells,
        ),
        entry(
            "clone asking for a user namespace",
            Call::Clone,
            &clone_asking(libc::CLONE_NEWUSER),
            Tells,
        ),
        entry(
            "clone asking for a PID namespace",
            Call::Clone,
            &clone_asking(libc::CLONE_NEWPID),
            Tells,
        ),
        entry(
            "clone asking for a network namespace",
            Call::Clone,
            &clone_asking(libc::CLONE_NEWNET),
            Tells,
        ),
        entry(
            "clone asking for a cgroup namespace",
            Call::Clone,
            &clone_asking(libc::CLONE_NEWCGROUP),
            Tells,
        ),
        Refused {
            name: "clone3 of nothing",
            call: Call::Clone3,
            arguments: &[0, 0],
            filter: libc::ENOSYS,
            kernel: Tells,
        },
        // Kernel code, the machine, and its accounting.
        entry("init_module", Call::InitModule, &[0, 0, 0], Refuses),
        entry(
            "finit_module",
            Call::FinitModule,
            &[NOT_OPEN, 0, 0],
            Refuses,
        ),
        entry("delete_module", Call::DeleteModule, &[0, 0], Refuses),
        entry("kexec_load", Call::KexecLoad, &[0, 0, 0, 0], Refuses),
        entry(
            "kexec_file_load",
            Call::KexecFileLoad,
            &[NOT_OPEN, NOT_OPEN, 0, 0, 0],
            Refuses,
        ),
        entry("reboot with no magic", Call::Reboot, &[0, 0, 0, 0], Refuses),
        entry("swapon", Call::Swapon, &[0, 0], Refuses),
        entry("swapoff", Call::Swapoff, &[0], Refuses),
        entry("acct", Call::Acct, &[0], Refuses),
        entry(
            "quotactl of no such type",
            Call::Quotactl,
            &[0xff, 0, 0, 0],
            Tells,
        ),
        entry(
            "quotactl_fd on no descriptor",
            Call::QuotactlFd,
            &[NOT_OPEN, 0, 0, 0],
            Tells,
        ),
        entry(
            "nfsservctl, which Linux no longer has",
            Call::Nfsservctl,
            &[0, 0, 0],
            Tells,
        ),
        // What reaches into the kernel's own workings.
        entry(
            "bpf with no such command",
            Call::Bpf,
            &[0xffff, 0, 0],
            TellsFrom(6, 5),
        ),
        entry(
            "perf_event_open of nothing",
            Call::PerfEventOpen,
            &[0, 0, 0, 0, 0],
            Tells,
        ),
        // UFFD_USER_MODE_ONLY, which needs no privilege, and a flag no
        // descriptor takes.
        entry(
            "userfaultfd with no such flag",
            Call::Userfaultfd,
            &[0x11],
            TellsFrom(5, 11),
        ),
        entry(
            "keyctl with no such command",
            Call::Keyctl,
            &[0xffff, 0, 0, 0, 0],
            Tells,
        ),
        entry("add_key of no type", Call::AddKey, &[0, 0, 0, 0, 0], Tells),
        entry(
            "request_key of no type",
            Call::RequestKey,
            &[0, 0, 0, 0],
            Tells,
        ),
        // io_uring: its operations run without system calls, past any
        // filter, so the ring itself is refused.
        entry(
            "io_uring_setup with no parameters",
            Call::IoUringSetup,
            &[1, 0],
            TellsUnless("/proc/sys/kernel/io_uring_disabled"),
        ),
        entry(
            "io_uring_enter on no ring",
            Call::IoUringEnter,
            &[NOT_OPEN, 0, 0, 0],
            Tells,
        ),
        entry(
            "io_uring_register on no ring",
            Call::IoUringRegister,
            &[NOT_OPEN, 0, 0, 0],
            Tells,
        ),
        // The size of the kernel's log, which it tells anyone unless told not to.
        entry(
            "syslog asking the size of the log",
            Call::Syslog,
            &[10, 0, 0],
            TellsUnless("/proc/sys/kernel/dmesg_restrict"),
        ),
        // The x86 calls for the machine's ports and segments.
        entry("vm86", Call::Vm86, &[0, 0], Refuses),
        entry(
            "modify_ldt with no such function",
            Call::ModifyLdt,
            &[99, 0, 0],
            Tells,
        ),
        entry("vm86old", Call::Vm86old, &[0], Refuses),
        entry("ioperm of no port", Call::Ioperm, &[0, 0, 0], Tells),
        entry("iopl above the highest level", Call::Iopl, &[4], Tells),
        // The names and the clocks of the machine. A clock is set to what a
        // pointer to nothing holds, or is one the machine has not.
        entry("sethostname", Call::Sethostname, &[0, 0], Refuses),
        entry("setdomainname", Call::Setdomainname, &[0, 0], Refuses),
        entry("vhangup", Call::Vhangup, &[], Refuses),
        entry(
            "settimeofday to nothing readable",
            Call::Settimeofday,
            &[1, 0],
            Tells,
        ),
        entry("stime to nothing readable", Call::Stime, &[1], Tells),
        entry(
            "clock_settime of no such clock",
            Call::ClockSettime,
            &[NO_SUCH_CLOCK, 0],
            Tells,
        ),
        entry(
            "clock_settime64 of no such clock",
            Call::ClockSettime64,
            &[NO_SUCH_CLOCK, 0],
            Tells,
        ),
        entry("adjtimex by nothing", Call::Adjtimex, &[0], Tells),
        entry(
            "clock_adjtime of no such clock",
            Call::ClockAdjtime,
            &[NO_SUCH_CLOCK, 0],
            Tells,
        ),
        entry(
            "clock_adjtime64 of no such clock",
            Call::ClockAdjtime64,
            &[NO_SUCH_CLOCK, 0],
            Tells,
        ),
        // Files past the directories above them, and whole filesystems. The
        // second is asked as a process without privileges may ask it, by the
        // flag that reports files by their number, with flags no event takes.
        entry(
            "open_by_handle_at",
            Call::OpenByHandleAt,
            &[NOT_OPEN, 0, 0],
            Refuses,
        ),
        entry(
            "fanotify_init with no such flag for its events",
            Call::FanotifyInit,
            &[0x200, NO_SUCH_FLAG],
            TellsFrom(5, 13),
        ),
        entry(
            "fanotify_mark with no such flag",
            Call::FanotifyMark,
            &[NOT_OPEN, NO_SUCH_FLAG, 0, 0, 0],
            Tells,
        ),
        // The calls of the group `debug`, on a process that is not there.
        entry(
            "ptrace of no process",
            Call::Ptrace,
            &[0xffff, NOT_OPEN, 0, 0],
            Tells,
        ),
        entry(
            "process_vm_readv with a flag it has not",
            Call::ProcessVmReadv,
            &[NOT_OPEN, 0, 0, 0, 0, 1],
            Tells,
        ),
        entry(
            "process_vm_writev with a flag it has not",
            Call::ProcessVmWritev,
            &[NOT_OPEN, 0, 0, 0, 0, 1],
            Tells,
        ),
        entry(
            "pidfd_getfd with a flag it has not",
            Call::PidfdGetfd,
            &[NOT_OPEN, 0, 1],
            Tells,
        ),
        entry(
            "kcmp of no processes",
            Call::Kcmp,
            &[NOT_OPEN, NOT_OPEN, 0, 0, 0],
            Tells,
        ),
    ]
};

/// The answer to one entry of [`REFUSED`], made here. `None` where this
/// machine has no such call.
pub fn try_refused(refused: &Refused) -> Option<io::Result<libc::c_long>> {
    let number = refused.call.number();
    if number < 0 {
        return None;
    }
    let answered = raw_call(number, refused.arguments);
    // `modify_ldt` answers in an `int`, as its first callers did: the kernel
    // cuts its answer to 32 bits, so that an error comes back as a large
    // number. Read as an `int`, it is the error it is.
    if refused.call == syscalls::Call::ModifyLdt {
        if let Ok(value) = answered {
            let value = value as i32;
            return Some(if value < 0 {
                Err(io::Error::from_raw_os_error(-value))
            } else {
                Ok(libc::c_long::from(value))
            });
        }
    }
    Some(answered)
}

/// Make the system call of this number, whatever it is, with arguments that
/// mean nothing: each is a descriptor no process holds, a process there is
/// not, an address nothing is at and more than any count. For showing what
/// answers a number a cell may not call; made for no other.
pub fn call(number: u32) -> io::Result<libc::c_long> {
    raw_call(i64::from(number) as libc::c_long, &[NOT_OPEN; 6])
}

/// Make a system call by number, for the calls that have no C wrapper.
///
/// Integers are pointer-sized so that the call is laid out the same way on
/// every architecture.
pub(super) fn raw_call(number: libc::c_long, args: &[libc::c_ulong]) -> io::Result<libc::c_long> {
    // SAFETY: the arguments are integers; whether one of them is a pointer is
    // for the caller to get right, as for any system call.
    let result = unsafe {
        match args {
            [] => libc::syscall(number),
            [a] => libc::syscall(number, *a),
            [a, b] => libc::syscall(number, *a, *b),
            [a, b, c] => libc::syscall(number, *a, *b, *c),
            [a, b, c, d] => libc::syscall(number, *a, *b, *c, *d),
            [a, b, c, d, e] => libc::syscall(number, *a, *b, *c, *d, *e),
            [a, b, c, d, e, f] => libc::syscall(number, *a, *b, *c, *d, *e, *f),
            _ => return Err(io::Error::other("no system call takes seven arguments")),
        }
    };
    if result < 0 {
        return Err(last_error());
    }
    Ok(result)
}

/// Turn a fresh descriptor number into an owned descriptor.
pub(super) fn owned(descriptor: libc::c_int) -> OwnedFd {
    // SAFETY: callers pass only the result of a successful call that returned
    // a new, open descriptor.
    unsafe { OwnedFd::from_raw_fd(descriptor) }
}

/// The number of an owned descriptor, for passing it to the kernel.
pub(super) fn descriptor_of(descriptor: &OwnedFd) -> libc::c_int {
    descriptor.as_raw_fd()
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::syscalls::Call;

    /// The generated table must agree with the libc crate on this machine.
    #[test]
    fn table_matches_libc_on_this_machine() {
        #[cfg(target_arch = "x86_64")]
        {
            assert_eq!(Call::Mount.number(), libc::SYS_mount);
            assert_eq!(Call::Unshare.number(), libc::SYS_unshare);
            assert_eq!(Call::OpenTree.number(), libc::SYS_open_tree);
            assert_eq!(Call::Clone3.number(), libc::SYS_clone3);
            assert_eq!(Call::Clone.number(), libc::SYS_clone);
            assert_eq!(Call::Ioctl.number(), libc::SYS_ioctl);
            assert_eq!(Call::IoUringSetup.number(), libc::SYS_io_uring_setup);
            assert_eq!(
                Call::LandlockCreateRuleset.number(),
                libc::SYS_landlock_create_ruleset
            );
            assert_eq!(
                super::syscalls::audit_arch(),
                // `AUDIT_ARCH_X86_64` of `linux/audit.h`.
                Some(0xc000_003e)
            );
            const _: () = assert!(super::syscalls::X32_SHARES_THE_MACHINE_CODE);
        }
    }

    #[test]
    fn every_call_has_a_number_where_the_kernel_has_the_call() {
        // Calls made since Linux 5.13, the oldest kernel rSandBox is written
        // for, have the same number everywhere.
        for call in [
            Call::MountSetattr,
            Call::QuotactlFd,
            Call::LandlockCreateRuleset,
            Call::LandlockAddRule,
            Call::LandlockRestrictSelf,
            Call::IoUringSetup,
            Call::Clone3,
            Call::Unshare,
            Call::Setns,
            Call::Bpf,
            Call::Userfaultfd,
            Call::PerfEventOpen,
        ] {
            assert!(call.number() >= 0, "{call:?} has no number on this machine");
        }
    }

    #[test]
    fn kernel_versions_are_read_from_the_release() {
        use super::{kernel_version, parse_release};
        assert_eq!(
            parse_release("6.18.33.2-microsoft-standard-WSL2"),
            Some((6, 18))
        );
        assert_eq!(parse_release("5.15.0-122-generic"), Some((5, 15)));
        assert_eq!(parse_release("6.1.0-30-amd64"), Some((6, 1)));
        assert_eq!(parse_release("4.18.0-553.el8.x86_64"), Some((4, 18)));
        assert_eq!(parse_release("6"), Some((6, 0)));
        assert_eq!(parse_release("6-rc2"), Some((6, 0)));
        assert_eq!(parse_release(""), None);
        assert_eq!(parse_release("-generic"), None);
        // And the running kernel reports something sensible.
        let (major, minor) = kernel_version().expect("uname works");
        assert!(major >= 3 && minor < 1000);
    }

    /// A process can make its command line say one thing and nothing else.
    /// It is the process's for good, so a process of its own does it.
    #[test]
    fn the_command_line_is_hidden() {
        use super::hide_command_line;
        const ASKED: &str = "RSANDBOX_TEST_HIDE_CHILD";
        if std::env::var_os(ASKED).is_some() {
            let before = std::fs::read("/proc/self/cmdline").unwrap();
            assert!(before.len() > 12);
            hide_command_line(b"rsandbox run").unwrap();
            let after = std::fs::read("/proc/self/cmdline").unwrap();
            assert_eq!(&after[..12], b"rsandbox run");
            assert_eq!(after.len(), before.len());
            assert!(after[12..].iter().all(|byte| *byte == 0));
            // The environment lies after the command line, and is as it was.
            assert_eq!(std::env::var(ASKED).unwrap(), "1");
            // A title with more in it than there is room for is cut to fit.
            let long = vec![b'x'; before.len() + 100];
            hide_command_line(&long).unwrap();
            let cut = std::fs::read("/proc/self/cmdline").unwrap();
            // The kernel may add one end of a string where the title has none.
            assert!(cut.starts_with(&long[..before.len()]));
            assert!(cut[before.len()..].iter().all(|byte| *byte == 0));
            return;
        }
        let status = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "the_command_line_is_hidden", "--nocapture"])
            .env(ASKED, "1")
            .status()
            .unwrap();
        assert!(status.success());
    }
}
