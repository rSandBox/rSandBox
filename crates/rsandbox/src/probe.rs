// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The rSandBox Project and contributors

//! Probes that must run in a fresh process, because they change the process.
#![forbid(unsafe_code)]

use rsandbox_sys::linux as sys;
use std::ffi::CString;
use std::io;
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
