// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The rSandBox Project and contributors

//! Probes that must run in a fresh process, because they change the process.
#![forbid(unsafe_code)]

use rsandbox_sys::linux as sys;
use std::ffi::{CStr, CString};
use std::io::{self, Read, Write};
use std::path::Path;
use std::process::ExitCode;

type Outcome = Result<String, io::Error>;

const CREATED: &str = "created without privileges";

fn created(result: io::Result<()>) -> Outcome {
    result.map(|()| CREATED.to_string())
}

/// Run one probe by name, write its outcome to standard output, and exit.
/// The exit status is 0 when the probe succeeded and 1 when it failed.
pub fn child(name: Option<&str>, arg: Option<&str>) -> ExitCode {
    let Some(name) = name else {
        return fail("missing probe name");
    };
    let result = match name {
        "unshare-user" => created(sys::unshare(sys::CLONE_NEWUSER)),
        "unshare-user-mount" => created(sys::unshare(sys::CLONE_NEWUSER | sys::CLONE_NEWNS)),
        "unshare-user-pid" => created(sys::unshare(sys::CLONE_NEWUSER | sys::CLONE_NEWPID)),
        "unshare-user-net" => created(sys::unshare(sys::CLONE_NEWUSER | sys::CLONE_NEWNET)),
        "unshare-user-ipc" => created(sys::unshare(sys::CLONE_NEWUSER | sys::CLONE_NEWIPC)),
        "unshare-user-uts" => created(sys::unshare(sys::CLONE_NEWUSER | sys::CLONE_NEWUTS)),
        "unshare-user-cgroup" => created(sys::unshare(sys::CLONE_NEWUSER | sys::CLONE_NEWCGROUP)),
        "unshare-user-time" => created(sys::unshare(sys::CLONE_NEWUSER | sys::CLONE_NEWTIME)),
        "mount-private-tmpfs" => mount_private_tmpfs(arg),
        "mount-own-proc" => mount_own_proc(arg),
        "seccomp-allow-all" => sys::set_no_new_privs()
            .and_then(|()| sys::install_allow_all_seccomp_filter())
            .map(|()| "a filter was installed".to_string()),
        _ => Err(io::Error::other("unknown probe")),
    };
    match result {
        Ok(note) => {
            println!("{note}");
            ExitCode::SUCCESS
        }
        Err(error) => fail(&error.to_string()),
    }
}

fn fail(message: &str) -> ExitCode {
    println!("{message}");
    ExitCode::from(1)
}

/// Enter a private mount namespace and mount a tmpfs over `dir`.
fn mount_private_tmpfs(dir: Option<&str>) -> Outcome {
    let dir = dir.ok_or_else(|| io::Error::other("missing mount point"))?;
    let dir = CString::new(dir).map_err(|_| io::Error::other("bad mount point"))?;
    sys::unshare(sys::CLONE_NEWUSER | sys::CLONE_NEWNS)?;
    // From here on, mounts stay inside this namespace and cannot reach the host.
    sys::make_mounts_private()?;
    sys::mount_tmpfs(&dir)?;
    if sys::filesystem_type(&dir)? == sys::TMPFS_MAGIC {
        Ok("private tmpfs mounted without privileges".to_string())
    } else {
        Err(io::Error::other("the mount point is not a tmpfs"))
    }
}

/// Mount a `/proc` for a PID namespace of its own, as the first process of
/// that namespace and as every cell does. The kernel lets a process without
/// privileges mount a procfs only where a whole one is in view, and only when
/// this one is asked for as that one was mounted.
fn mount_own_proc(arg: Option<&str>) -> Outcome {
    let dir = arg.ok_or_else(|| io::Error::other("missing mount point"))?;
    let dir = CString::new(dir).map_err(|_| io::Error::other("bad mount point"))?;
    let (uid, gid) = (sys::real_uid(), sys::real_gid());
    sys::unshare(sys::CLONE_NEWUSER | sys::CLONE_NEWNS | sys::CLONE_NEWPID)?;
    for (path, text) in [
        ("/proc/self/setgroups", "deny".to_string()),
        ("/proc/self/uid_map", format!("{uid} {uid} 1")),
        ("/proc/self/gid_map", format!("{gid} {gid} 1")),
    ] {
        std::fs::write(path, text)?;
    }
    sys::make_mounts_private()?;
    let (report_read, report_write) = sys::pipe()?;
    match sys::fork()? {
        // The first process of the new PID namespace: the only place a procfs
        // of it can be mounted from.
        sys::Fork::Child => {
            drop(report_read);
            let mounted = sys::mount(
                Some(c"proc"),
                &dir,
                Some(c"proc"),
                sys::MS_NOSUID | sys::MS_NODEV | sys::MS_NOEXEC | sys::mount_flags(c"/proc")?,
                None,
            )
            .and_then(|()| own_procfs(&dir));
            let said = mounted.err().map(|error| said_procfs(error).to_string());
            let refused = said.is_some();
            if let Some(said) = said {
                let _ = std::fs::File::from(report_write).write_all(said.as_bytes());
            }
            sys::exit_now(i32::from(refused));
        }
        sys::Fork::Parent(_) => {}
    }
    // Only the child holds the other end now: the pipe ends when it does.
    drop(report_write);
    let mut said = String::new();
    std::fs::File::from(report_read)
        .read_to_string(&mut said)
        .map_err(|error| io::Error::other(format!("the child said nothing: {error}")))?;
    if said.is_empty() {
        Ok("mounted without privileges, for a PID namespace of its own".to_string())
    } else {
        Err(io::Error::other(said))
    }
}

/// Whether `dir` is a procfs of the PID namespace of this process, which is
/// its first process: `self` is then `1`.
fn own_procfs(dir: &CStr) -> io::Result<()> {
    let dir = dir
        .to_str()
        .map_err(|_| io::Error::other("the mount point is not text"))?;
    let first = std::fs::read_link(Path::new(dir).join("self"));
    match first {
        Ok(target) if target.as_os_str() == "1" => Ok(()),
        Ok(target) => Err(io::Error::other(format!(
            "/proc/self leads to {}, not to 1: this is the /proc of another PID namespace",
            target.display()
        ))),
        Err(error) => Err(io::Error::other(format!("no /proc/self in it: {error}"))),
    }
}

/// Why the kernel would not mount a procfs of its own, when the host's `/proc`
/// is what stands in the way.
fn said_procfs(error: io::Error) -> io::Error {
    if error.raw_os_error() != Some(sys::EPERM) {
        return error;
    }
    let over: Vec<String> = std::fs::read_to_string("/proc/self/mountinfo")
        .iter()
        .flat_map(|table| table.lines())
        .filter_map(|line| line.split_whitespace().nth(4))
        .filter(|point| point.starts_with("/proc/"))
        .map(str::to_string)
        .collect();
    if over.is_empty() {
        return error;
    }
    io::Error::other(format!(
        "{error}. These are mounted under /proc: {}. The kernel lets a process without \
         privileges mount a /proc of its own only over a /proc that is whole: start the \
         container with --security-opt systempaths=unconfined for cells to run in it",
        over.join(", ")
    ))
}
