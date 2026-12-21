// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The rSandBox Project and contributors

//! What Linux allows a confined process to do.
#![forbid(unsafe_code)]

use super::util;
use crate::report::{Probe, Report, Status, System};
use rsandbox_sys::linux as sys;
use std::process::Command;

/// The report for this Linux system.
pub fn report() -> Report {
    let os_release = util::read_text("/etc/os-release").unwrap_or_default();
    let system = System {
        os: util::key_value(&os_release, "PRETTY_NAME").unwrap_or_else(|| "Linux".to_string()),
        version: util::key_value(&os_release, "VERSION_ID").unwrap_or_default(),
        architecture: std::env::consts::ARCH.to_string(),
        kernel: util::read_line("/proc/sys/kernel/osrelease").unwrap_or_default(),
        privileged: sys::effective_uid() == 0,
    };
    Report {
        tool: "rsandbox doctor".to_string(),
        version: env!("CARGO_PKG_VERSION").to_string(),
        system,
        probes: probes(),
        capacity: crate::capacity::read(),
    }
}

fn probes() -> Vec<Probe> {
    // Each namespace probe runs in a fresh copy of this program.
    let mut probes = vec![
        namespace("user namespace", "unshare-user"),
        mount_namespace(),
        namespace("PID namespace", "unshare-user-pid"),
        own_proc(),
        namespace("network namespace", "unshare-user-net"),
        namespace("IPC namespace", "unshare-user-ipc"),
        namespace("UTS namespace", "unshare-user-uts"),
        namespace("cgroup namespace", "unshare-user-cgroup"),
        namespace("time namespace", "unshare-user-time"),
    ];

    let landlock = sys::landlock::abi();
    probes.push(match landlock {
        Some(version) => Probe::new("Landlock", Status::Ok, format!("ABI version {version}")),
        None => Probe::new("Landlock", Status::Missing, "not in this kernel"),
    });
    // Read-only closes files. A socket in a read-only grant is no file to be
    // written: since the ninth version of the Landlock ABI the kernel closes
    // it, and before that only the ones rSandBox knows by name are closed.
    probes.push(match landlock {
        Some(version) if version >= 9 => Probe::new(
            "read-only sockets",
            Status::Ok,
            "closed by the kernel in a grant that is read-only",
        ),
        Some(version) => Probe::new(
            "read-only sockets",
            Status::Limited,
            format!(
                "the kernel closes none (Landlock ABI version {version}); \
                 rSandBox closes the ones it knows by name"
            ),
        ),
        None => Probe::new(
            "read-only sockets",
            Status::Limited,
            "the kernel closes none (no Landlock); rSandBox closes the ones it knows by name",
        ),
    });

    probes.push(match child("seccomp-allow-all", None) {
        Ok(_) => Probe::new("seccomp", Status::Ok, "a filter can be installed"),
        Err(error) => Probe::new("seccomp", Status::Missing, error),
    });

    // The network of the host, by grant. Landlock holds it to TCP ports (ABI
    // version 4) and closes the user's abstract Unix sockets to the cell
    // (version 6); without the second, a cell with the network would reach
    // every one of them. Listening, a connection started without the call
    // `connect`, and the socket families are the filter's.
    probes.push(match landlock {
        Some(version) if version >= 6 => Probe::new(
            "network by grant",
            Status::Ok,
            format!(
                "TCP ports by rule and the user's abstract sockets closed (Landlock ABI \
                 version {version}); listening, Fast Open, netlink and the other socket \
                 families by the call filter; UDP all or nothing"
            ),
        ),
        Some(version) => Probe::new(
            "network by grant",
            Status::Limited,
            format!(
                "not here: Landlock ABI version {version} would leave the user's abstract \
                 Unix sockets open to a cell with the network; needs version 6 (Linux 6.12)"
            ),
        ),
        None => Probe::new(
            "network by grant",
            Status::Missing,
            "not in this kernel: nothing would hold a shared network to the ports granted",
        ),
    });

    probes.push(cgroups());
    probes.push(cell_limits());

    let filesystems = filesystems();
    probes.push(if filesystems.iter().any(|f| f == "overlay") {
        Probe::new("overlayfs", Status::Ok, "supported")
    } else {
        Probe::new("overlayfs", Status::Missing, "not in this kernel")
    });
    probes.push(if filesystems.iter().any(|f| f == "fuse") {
        if util::openable("/dev/fuse") {
            Probe::new("FUSE", Status::Ok, "supported and /dev/fuse is accessible")
        } else {
            Probe::new(
                "FUSE",
                Status::Limited,
                "supported, but /dev/fuse is not accessible",
            )
        }
    } else {
        Probe::new("FUSE", Status::Missing, "not in this kernel")
    });

    probes.push(match sys::io_uring_reachable() {
        sys::IoUring::Reachable => {
            Probe::new("io_uring", Status::Ok, "reachable; cells will deny it")
        }
        sys::IoUring::Blocked => Probe::new(
            "io_uring",
            Status::Limited,
            "blocked for this process by policy",
        ),
        sys::IoUring::Absent => Probe::new("io_uring", Status::Missing, "not in this kernel"),
        sys::IoUring::Other(code) => Probe::new(
            "io_uring",
            Status::Unknown,
            format!("setup failed with error {code}"),
        ),
    });

    probes.push(
        match util::read_line("/proc/sys/kernel/unprivileged_bpf_disabled").as_deref() {
            Some("0") => Probe::new(
                "unprivileged BPF",
                Status::Ok,
                "enabled; rSandBox does not need it",
            ),
            Some(_) => Probe::new(
                "unprivileged BPF",
                Status::Ok,
                "disabled; rSandBox does not need it",
            ),
            None => Probe::new(
                "unprivileged BPF",
                Status::Unknown,
                "no answer from the kernel",
            ),
        },
    );

    probes.push(match util::read_line("/proc/self/attr/current") {
        Some(context) if !context.is_empty() => Probe::new("LSM context", Status::Ok, context),
        _ => Probe::new(
            "LSM context",
            Status::Unknown,
            "no LSM reports a context for this process",
        ),
    });

    probes.push(match util::read_line("/proc/self/loginuid") {
        Some(_) => Probe::new("kernel audit", Status::Ok, "audit login IDs are tracked"),
        None => Probe::new(
            "kernel audit",
            Status::Unknown,
            "audit is not compiled in or not readable",
        ),
    });

    probes.push(if util::openable("/dev/kvm") {
        Probe::new(
            "KVM",
            Status::Ok,
            "available, for the optional virtual-machine tier",
        )
    } else {
        Probe::new(
            "KVM",
            Status::Limited,
            "not accessible; the virtual-machine tier is unavailable",
        )
    });

    probes
}

fn namespace(name: &str, probe: &str) -> Probe {
    match child(probe, None) {
        Ok(note) => Probe::new(name, Status::Ok, note),
        Err(error) => Probe::new(name, Status::Missing, error),
    }
}

fn mount_namespace() -> Probe {
    let name = "mount namespace + tmpfs";
    let dir = std::env::temp_dir().join(format!("rsandbox-probe-{}", std::process::id()));
    if let Err(error) = std::fs::create_dir(&dir) {
        return Probe::new(
            name,
            Status::Unknown,
            format!("could not create {}: {error}", dir.display()),
        );
    }
    let outcome = child("mount-private-tmpfs", dir.to_str());
    // Only the directory itself is removed: it must be empty by now.
    drop(std::fs::remove_dir(&dir));
    match outcome {
        Ok(note) => Probe::new(name, Status::Ok, note),
        Err(error) => Probe::new(name, Status::Missing, error),
    }
}

fn cgroups() -> Probe {
    let name = "cgroups v2";
    match sys::filesystem_type(c"/sys/fs/cgroup") {
        Ok(kind) if kind == sys::CGROUP2_MAGIC => {
            let controllers =
                util::read_line("/sys/fs/cgroup/cgroup.controllers").unwrap_or_default();
            let own = util::read_line("/proc/self/cgroup")
                .and_then(|line| line.split_once("::").map(|(_, path)| path.to_string()))
                .unwrap_or_default();
            let delegated = util::openable(&format!("/sys/fs/cgroup{own}/cgroup.subtree_control"));
            if delegated {
                Probe::new(
                    name,
                    Status::Ok,
                    format!("controllers: {controllers}; this user can delegate"),
                )
            } else {
                Probe::new(
                    name,
                    Status::Limited,
                    format!("controllers: {controllers}; no delegated subtree for this user"),
                )
            }
        }
        Ok(_) => Probe::new(name, Status::Missing, "cgroup v1 is mounted"),
        Err(error) => Probe::new(name, Status::Missing, format!("not mounted: {error}")),
    }
}

/// Whether `--memory` and `--cpus` could be kept, and how. A cell without
/// them runs either way, so their absence limits; it is not missing.
fn cell_limits() -> Probe {
    let name = "cell limits (--memory, --cpus)";
    match crate::limits::probe() {
        Ok(how) => Probe::new(name, Status::Ok, how),
        Err(why) => Probe::new(name, Status::Limited, why),
    }
}

fn filesystems() -> Vec<String> {
    util::read_text("/proc/filesystems")
        .map(|text| {
            text.lines()
                .map(|line| line.trim().trim_start_matches("nodev").trim().to_string())
                .filter(|name| !name.is_empty())
                .collect()
        })
        .unwrap_or_default()
}

/// Run a probe in a fresh copy of this program.
fn child(probe: &str, arg: Option<&str>) -> Result<String, String> {
    let exe =
        std::env::current_exe().map_err(|error| format!("cannot locate this program: {error}"))?;
    let output = Command::new(exe)
        .arg("__probe")
        .arg(probe)
        .args(arg)
        .output()
        .map_err(|error| error.to_string())?;
    let text = String::from_utf8_lossy(&output.stdout).trim().to_string();
    if output.status.success() {
        Ok(text)
    } else if namespaces_restricted() {
        Err(format!("{text}; {NAMESPACE_ADVICE}"))
    } else {
        Err(text)
    }
}

/// Whether this system's AppArmor lets only programs with a profile create
/// user namespaces, as Ubuntu's does by default since 24.04.
fn namespaces_restricted() -> bool {
    util::read_line("/proc/sys/kernel/apparmor_restrict_unprivileged_userns")
        .is_some_and(|value| value == "1")
}

/// What to do about that setting.
const NAMESPACE_ADVICE: &str = "this system's AppArmor lets only programs with a profile \
     create user namespaces (kernel.apparmor_restrict_unprivileged_userns is 1): give \
     this program the one it prints, with `rsandbox apparmor | sudo tee \
     /etc/apparmor.d/rsandbox` and `sudo apparmor_parser -r /etc/apparmor.d/rsandbox`";

/// A `/proc` for a PID namespace of its own, as every cell mounts one. Without
/// it there is no cell.
fn own_proc() -> Probe {
    let name = "the cell's own /proc";
    let dir = std::env::temp_dir().join(format!("rsandbox-probe-{}-proc", std::process::id()));
    if let Err(error) = std::fs::create_dir(&dir) {
        return Probe::new(
            name,
            Status::Unknown,
            format!("could not create {}: {error}", dir.display()),
        );
    }
    let outcome = child("mount-own-proc", dir.to_str());
    // Only the directory itself is removed: the mount left with its namespace.
    drop(std::fs::remove_dir(&dir));
    match outcome {
        Ok(note) => Probe::new(name, Status::Ok, note),
        Err(error) => Probe::new(name, Status::Missing, error),
    }
}
