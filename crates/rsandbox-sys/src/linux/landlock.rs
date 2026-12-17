// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The rSandBox Project and contributors

//! Landlock: restrictions on filesystem access that a process can add to
//! itself and never lift. Children and execs inherit them.

use super::{descriptor_of, last_error, owned, raw_call, syscalls::Call};
use std::ffi::CStr;
use std::io;
use std::os::fd::OwnedFd;

// The bits of `linux/landlock.h`, in its order.
/// Execute a file, or enter a directory.
pub const EXECUTE: u64 = 1 << 0;
/// Open a file for writing.
pub const WRITE_FILE: u64 = 1 << 1;
/// Open a file for reading.
pub const READ_FILE: u64 = 1 << 2;
/// Open or list a directory.
pub const READ_DIR: u64 = 1 << 3;
/// Remove an empty directory, or rename one.
pub const REMOVE_DIR: u64 = 1 << 4;
/// Remove a file, or rename one.
pub const REMOVE_FILE: u64 = 1 << 5;
/// Create a device file for a character device.
pub const MAKE_CHAR: u64 = 1 << 6;
/// Create a directory.
pub const MAKE_DIR: u64 = 1 << 7;
/// Create a regular file.
pub const MAKE_REG: u64 = 1 << 8;
/// Create a Unix domain socket file.
pub const MAKE_SOCK: u64 = 1 << 9;
/// Create a named pipe.
pub const MAKE_FIFO: u64 = 1 << 10;
/// Create a device file for a block device.
pub const MAKE_BLOCK: u64 = 1 << 11;
/// Create a symbolic link.
pub const MAKE_SYM: u64 = 1 << 12;
/// Move a file to another directory. Needs ABI version 2.
pub const REFER: u64 = 1 << 13;
/// Shorten a file. Needs ABI version 3.
pub const TRUNCATE: u64 = 1 << 14;
/// Talk to a device file with ioctl. Needs ABI version 5.
pub const IOCTL_DEV: u64 = 1 << 15;
/// Do not reach abstract Unix sockets outside this Landlock domain. Needs ABI version 6.
pub const SCOPE_ABSTRACT_SOCKETS: u64 = 1 << 0;
/// Do not signal processes outside this Landlock domain. Needs ABI version 6.
pub const SCOPE_SIGNALS: u64 = 1 << 1;
/// Reach a Unix socket by its path name. Needs ABI version 9. The kernel
/// checks it for `connect` and for `sendmsg` with an address, against sockets
/// made outside the Landlock domain; those made inside stay reachable.
pub const RESOLVE_UNIX: u64 = 1 << 16;
/// Bind a TCP socket to a local port. Needs ABI version 4. A right the ruleset
/// does not name is restricted nowhere: not naming this one lets a cell bind
/// any port it may.
pub const NET_BIND_TCP: u64 = 1 << 0;
/// Connect a TCP socket to a remote port. Needs ABI version 4.
pub const NET_CONNECT_TCP: u64 = 1 << 1;

/// The rule type of the kernel: "everything beneath this directory".
const RULE_PATH_BENEATH: libc::c_ulong = 1;
/// The rule type of the kernel: "this one TCP port".
const RULE_NET_PORT: libc::c_ulong = 2;
/// The flag that asks `landlock_create_ruleset` for the ABI version instead.
const CREATE_RULESET_VERSION: libc::c_ulong = 1;

/// The first three fields of the kernel's `landlock_ruleset_attr`.
/// Older kernels know fewer of them and are given a shorter struct.
#[repr(C)]
struct RulesetAttr {
    fs: u64,
    net: u64,
    scoped: u64,
}

/// The kernel's `landlock_net_port_attr`.
#[repr(C)]
struct NetPort {
    allowed_access: u64,
    port: u64,
}

/// The kernel's `landlock_path_beneath_attr`: packed, so it is 12 bytes.
#[repr(C, packed)]
struct PathBeneath {
    allowed_access: u64,
    parent_fd: libc::c_int,
}

/// The Landlock ABI version of this kernel, or `None` when it has no Landlock.
///
/// The kernel reads nothing: with the version flag set and a null pointer, the
/// call only returns a number.
pub fn abi() -> Option<u32> {
    raw_call(
        Call::LandlockCreateRuleset.number(),
        &[0, 0, CREATE_RULESET_VERSION, 0],
    )
    .ok()
    .map(|version| version as u32)
}

/// A ruleset under construction. Nothing is restricted until `restrict`.
#[derive(Debug)]
pub struct Ruleset {
    descriptor: OwnedFd,
}

impl Ruleset {
    /// Create a ruleset for a kernel with ABI version `abi` that will
    /// handle the given filesystem rights, network rights and scopes.
    pub fn new(abi: u32, fs: u64, net: u64, scoped: u64) -> io::Result<Self> {
        let attr = RulesetAttr { fs, net, scoped };
        // The kernel reads what the ABI version it has knows: a ruleset is
        // passed only the fields of that version, and the rest stays zero.
        let words = match abi {
            6.. => 3,
            4.. => 2,
            _ => 1,
        };
        let size = words * std::mem::size_of::<u64>();
        let created = raw_call(
            Call::LandlockCreateRuleset.number(),
            &[
                std::ptr::from_ref(&attr).cast::<libc::c_void>() as libc::c_ulong,
                size as libc::c_ulong,
                0,
                0,
            ],
        )?;
        Ok(Self {
            descriptor: owned(created as libc::c_int),
        })
    }

    /// Allow `access` on everything beneath the directory at `path`.
    pub fn allow(&self, path: &CStr, access: u64) -> io::Result<()> {
        // SAFETY: `path` is a valid string. O_PATH resolves the name and
        // opens no content, so the descriptor carries no rights at all.
        let directory = unsafe { libc::open(path.as_ptr(), libc::O_PATH | libc::O_CLOEXEC) };
        if directory < 0 {
            return Err(last_error());
        }
        let directory = owned(directory);
        let rule = PathBeneath {
            allowed_access: access,
            parent_fd: descriptor_of(&directory),
        };
        raw_call(
            Call::LandlockAddRule.number(),
            &[
                descriptor_of(&self.descriptor) as libc::c_ulong,
                RULE_PATH_BENEATH,
                std::ptr::from_ref(&rule).cast::<libc::c_void>() as libc::c_ulong,
                0,
            ],
        )?;
        Ok(())
    }

    /// Allow `access` on TCP port `port`. The kernel takes one port per rule,
    /// so a range is one rule for each of its ports.
    pub fn allow_port(&self, port: u16, access: u64) -> io::Result<()> {
        let rule = NetPort {
            allowed_access: access,
            port: u64::from(port),
        };
        raw_call(
            Call::LandlockAddRule.number(),
            &[
                descriptor_of(&self.descriptor) as libc::c_ulong,
                RULE_NET_PORT,
                std::ptr::from_ref(&rule).cast::<libc::c_void>() as libc::c_ulong,
                0,
            ],
        )?;
        Ok(())
    }

    /// Apply the ruleset to the calling process. Nothing can undo it.
    pub fn restrict(&self) -> io::Result<()> {
        raw_call(
            Call::LandlockRestrictSelf.number(),
            &[descriptor_of(&self.descriptor) as libc::c_ulong, 0, 0, 0],
        )?;
        Ok(())
    }
}
