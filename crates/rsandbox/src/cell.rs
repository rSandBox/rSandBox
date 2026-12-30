// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The rSandBox Project and contributors

//! Linux cells: a process tree that sees only what it was granted.
//!
//! A cell starts from an empty root. Each grant attaches one host path there,
//! read-only or writable, and nothing else exists. The kernel builds this view
//! through namespaces without any privilege on the host, and keeps it shut
//! with two independent locks on every grant:
//!
//! * what the cell can *reach*: the mount namespace holds only the grants,
//!   and a seccomp filter refuses every call that could change it;
//! * what the cell may *do*: a Landlock ruleset allows exactly the granted
//!   rights, and no process inside can lift it.
//!
//! Each lock holds on its own if the other fails.
//!
//! Four processes stand between the launcher and the command:
//!
//! ```text
//! launcher ── stage ── init (PID 1) ── command (PID 2)
//! ```
//!
//! `stage` builds the root and is never seen again. It enters the empty root
//! before it attaches anything, and attaches from within: a link of the host
//! can lead anywhere in there, and nowhere else. `init` mounts `/proc`,
//! closes both locks, starts the command and ends the cell when the command
//! ends. Nothing sits between the command and the kernel, and nothing of the
//! launcher's is in the command's way: its standard streams pass straight
//! through, and that is all that does.
//!
//! Every cell ends with its launcher, whatever ends the launcher: each process
//! of the chain dies with its parent, and two pipes close the races that the
//! kernel's parent-death signal leaves open. A request to stop the launcher is
//! passed on to the command, which gets a grace period before it is made to.
#![forbid(unsafe_code)]

use crate::notice::{Line, Notice};
use crate::record;
use rsandbox_sys::linux as sys;
use std::cell::Cell;
use std::ffi::{CStr, CString, OsStr, OsString};
use std::io::{self, Read, Write};
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::process::CommandExt;
use std::path::{Component, Path, PathBuf};
use std::process::ExitCode;
use std::sync::{Mutex, PoisonError};
use std::time::Duration;
// For waiting at a held step, which only a debug build can.
#[cfg(debug_assertions)]
use std::time::Instant;

/// One host path attached to a cell.
#[derive(Debug, Clone)]
pub struct Grant {
    /// The path on the host.
    pub source: PathBuf,
    /// Where it appears inside the cell. `None` means the same path.
    pub target: Option<PathBuf>,
    /// Whether the cell may change it.
    pub writable: bool,
}

/// What a cell is given.
#[derive(Debug, Clone)]
pub struct Spec {
    /// The attached paths.
    pub grants: Vec<Grant>,
    /// Empty memory-backed directories inside the cell.
    pub tmpfs: Vec<PathBuf>,
    /// The most each of them may hold, in bytes; [`TMPFS_SIZE`] where it is
    /// not said.
    pub tmpfs_size: Option<u64>,
    /// The only variables of the environment.
    pub env: Vec<(String, String)>,
    /// Where the command starts.
    pub cwd: PathBuf,
    /// Whether the device files are present.
    pub dev: bool,
    /// The system calls the cell may make beside those every cell may, by
    /// group, in order and without a double.
    pub calls: Vec<sys::seccomp::Group>,
    /// How many processes the command and all it starts may run at once. Zero
    /// means no limit.
    pub max_processes: u64,
    /// How much memory and processor time the cell may use, kept in a
    /// cgroup of its own.
    pub limits: crate::limits::Limits,
    /// The network of the host, shared. `None` leaves the cell a network
    /// namespace of its own, with nothing to reach but its loopback.
    pub network: Option<Network>,
    /// The longest the cell may live, in seconds. `None` leaves it to the
    /// command.
    pub time_limit: Option<u32>,
    /// Where one line about the cell is written when it ends.
    pub notice: Option<Notice>,
    /// Where the cell's line is kept with the lines of the cells before it.
    pub record: Option<PathBuf>,
    /// The file the record is digested under. `None` is this user's own key,
    /// which is made the first time it is needed.
    pub record_key: Option<PathBuf>,
    /// The file with the private key the record is signed with. `None` is
    /// this user's own key, which is made the first time it is needed.
    pub sign_key: Option<PathBuf>,
    /// Whether the record is kept without signatures.
    pub unsigned: bool,
    /// Whether the line is sent to journald as well. It needs `record`.
    pub send_journal: bool,
    /// The profile the grants came from; `None` for none.
    pub profile: Option<crate::profiles::Named>,
    /// What the profile asks of a cell's posture.
    pub rules: Vec<crate::posture::Rule>,
    /// Whether a person approved what the profile asks a person to approve.
    pub approve: bool,
    /// Host paths marked as confidential data, by `--confidential` or a
    /// profile. They grant nothing; they say which grants hold secrets, so
    /// that a cell that could read them and also reach out is refused.
    pub confidential: Vec<PathBuf>,
    /// Where the cell may reach through the gate, by `--reach`; `None` leaves
    /// the cell a network of its own and no way out of it.
    pub reach: Option<crate::gate::Rules>,
    /// The rules of engagement the cell is held to, by `--engagement`. They
    /// grant nothing.
    pub engagement: Option<crate::engagement::Engagement>,
    /// The cell's id: 256 bits of the kernel's randomness, in hexadecimal,
    /// its hostname and `RSANDBOX_CELL` in it. The launcher makes it; it is
    /// empty until then.
    pub id: String,
}

/// The network of the host, as a cell is allowed to use it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Network {
    /// The TCP ports the cell may connect to, in order and without a double.
    pub connect: Vec<u16>,
    /// Whether the cell may connect to any TCP port at all: `--net` without
    /// ports. Then `connect` says nothing, and no port is named to the kernel.
    pub any_port: bool,
    /// The TCP ports the cell may bind and listen on, in order and without a
    /// double.
    pub listen: Vec<u16>,
    /// Whether the cell may send and receive UDP datagrams, to and from any
    /// port: the kernel has no rule for UDP ports.
    pub udp: bool,
}

/// How a cell ended, as its launcher reports it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum End {
    /// The command exited with this code.
    Code(u8),
    /// A signal ended the command after it was passed on to it. The launcher
    /// ends by the same signal, so that whatever started it sees what it
    /// would have seen had it started the command itself.
    BySignal(i32),
    /// The time limit ran out, and the command was asked to stop for it. How
    /// it then ended is not reported: the limit is what ended the cell.
    TimedOut,
}

/// Which lock a test takes off, to show that the others hold on their own.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Lock {
    /// The read-only mounts.
    Mounts,
    /// The Landlock ruleset.
    Landlock,
    /// The seccomp filter.
    Seccomp,
}

impl Lock {
    fn bit(self) -> u8 {
        match self {
            Lock::Mounts => 1,
            Lock::Landlock => 2,
            Lock::Seccomp => 4,
        }
    }
}

/// The locks a test took off, as bits; none by default.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct Unlocks(u8);

impl Unlocks {
    /// The same, with `lock` off as well.
    #[cfg(debug_assertions)]
    fn with(mut self, lock: Lock) -> Self {
        self.0 |= lock.bit();
        self
    }

    /// Whether `lock` is off.
    fn off(self, lock: Lock) -> bool {
        self.0 & lock.bit() != 0
    }
}

/// Where the host's root waits while the cell is built. It is gone before
/// anything runs in the cell.
const OLD_ROOT: &str = "/.host";

/// The cell's own process table, mounted by its `init`.
const PROC: &str = "/proc";

/// The device files every cell gets. They hold no information and reach no hardware.
const DEVICES: [&str; 5] = ["null", "zero", "full", "random", "urandom"];

/// Everything the cell fills `/dev` with when it has device files: the device
/// files, what programs expect around them, and the shared memory directory.
/// While they are there, no grant and no tmpfs may take their places.
const DEV_FILLED: [&str; 12] = [
    "null", "zero", "full", "random", "urandom", "pts", "ptmx", "fd", "stdin", "stdout", "stderr",
    "shm",
];

/// Host directories a cell root may be built over, in order of preference.
/// Building over one changes nothing on the host: the mount lives in the
/// cell's own namespace and disappears with it.
const ANCHORS: [&str; 5] = ["/opt", "/srv", "/mnt", "/media", "/run/lock"];

/// The names of the directories that merged systems keep as links into `/usr`.
const ALIASES: [&str; 5] = ["/bin", "/sbin", "/lib", "/lib64", "/lib32"];

/// Where the file that closes a socket waits while the cell is being built.
/// It is gone before anything runs in the cell.
const CLOSED: &str = "/.closed";

/// Sockets that lead far: what listens on them acts with the rights of this
/// user, or with more. A session bus starts programs, a container daemon is
/// root on the host, an agent signs with the user's keys. In a directory
/// granted read-only they are closed, each at its path from the grant's root.
pub(crate) const SOCKETS: [&str; 19] = [
    "bus",
    "dbus/system_bus_socket",
    "docker.sock",
    "docker/podman.sock",
    "podman/podman.sock",
    "containerd/containerd.sock",
    "libvirt/libvirt-sock",
    "snapd-snap/socket",
    "systemd/private",
    "wayland-0",
    "wayland-1",
    "X11-unix/X0",
    "X11-unix/X1",
    "pipewire-0",
    "pulse/native",
    "ssh-agent",
    "gcr/ssh",
    "gnupg/S.gpg-agent",
    "gnupg/S.gpg-agent.ssh",
];

/// The exit code for a cell that could not be built, as in other runners.
const BUILD_FAILED: i32 = 125;
/// The exit code for a command that could not be started.
const NOT_FOUND: i32 = 127;
/// The exit code for a cell that ran out of its time, as `timeout` does.
const TIMED_OUT: u8 = 124;

/// How long a command that was asked to stop gets before it is made to.
const GRACE_SECONDS: u32 = 10;

/// What asks to stop again within this time of the first request is the same
/// request, sent twice, and not a second one. `timeout` signals its child and
/// then the child's group, and a program that passes a `Ctrl-C` on does so
/// after the terminal has sent it to every process there.
pub const SAME_REQUEST: Duration = Duration::from_millis(250);

/// A step of a cell's construction, from the namespaces to the command.
///
/// Only a build with debug assertions can be made to fail at one, or to wait
/// at one, and only through what a test sets; a release build does not read
/// it. Internal: the test-suite uses it to break a cell at every step.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Point {
    Namespaces,
    MapIds,
    Hostname,
    LinkToLauncher,
    MountsPrivate,
    OpenGrants,
    Loopback,
    Gate,
    EmptyRoot,
    RoomForHostRoot,
    RoomForProc,
    ChangeRoot,
    Attach,
    MountProc,
    LetGoOfHostRoot,
    RemoveHostRoot,
    OwnSession,
    Hide,
    Landlock,
    Seccomp,
    CommandDirectory,
    Capabilities,
    ProcessLimit,
    CloseInherited,
    Signals,
    Find,
}

impl Point {
    /// Every step, in the order a cell is built in.
    pub const ALL: [Point; 26] = [
        Point::Namespaces,
        Point::MapIds,
        Point::Hostname,
        Point::LinkToLauncher,
        Point::MountsPrivate,
        Point::OpenGrants,
        Point::Loopback,
        Point::Gate,
        Point::EmptyRoot,
        Point::RoomForHostRoot,
        Point::RoomForProc,
        Point::ChangeRoot,
        Point::Attach,
        Point::MountProc,
        Point::LetGoOfHostRoot,
        Point::RemoveHostRoot,
        Point::OwnSession,
        Point::Hide,
        Point::Landlock,
        Point::Seccomp,
        Point::CommandDirectory,
        Point::Capabilities,
        Point::ProcessLimit,
        Point::CloseInherited,
        Point::Signals,
        Point::Find,
    ];

    /// The name a test names a step by.
    pub fn name(self) -> &'static str {
        match self {
            Point::Namespaces => "namespaces",
            Point::MapIds => "map-ids",
            Point::Hostname => "hostname",
            Point::LinkToLauncher => "link-to-launcher",
            Point::MountsPrivate => "mounts-private",
            Point::OpenGrants => "open-grants",
            Point::Loopback => "loopback",
            Point::Gate => "gate",
            Point::EmptyRoot => "empty-root",
            Point::RoomForHostRoot => "room-for-host-root",
            Point::RoomForProc => "room-for-proc",
            Point::ChangeRoot => "change-root",
            Point::Attach => "attach",
            Point::MountProc => "mount-proc",
            Point::LetGoOfHostRoot => "let-go-of-host-root",
            Point::RemoveHostRoot => "remove-host-root",
            Point::OwnSession => "own-session",
            Point::Hide => "hide",
            Point::Landlock => "landlock",
            Point::Seccomp => "seccomp",
            Point::CommandDirectory => "command-directory",
            Point::Capabilities => "capabilities",
            Point::ProcessLimit => "process-limit",
            Point::CloseInherited => "close-inherited",
            Point::Signals => "signals",
            Point::Find => "find",
        }
    }

    #[cfg(debug_assertions)]
    fn named(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|point| point.name() == name)
    }

    /// Whether a test can hold the cell at this step until it lets it go: the
    /// steps where the host's filesystem can still be asked, by a descriptor
    /// the stage opened before anything changed. From the call filter on, a
    /// cell asks nothing of the host, and is not held.
    pub fn can_hold(self) -> bool {
        self <= Point::Landlock
    }
}

/// The two variables a test sets, read once per process. Only a build with
/// debug assertions has them.
#[cfg(debug_assertions)]
struct TestAsks {
    /// The step to fail at.
    fail: Option<Point>,
    /// The step to wait at, and the file whose appearance lets it go.
    hold: Option<(Point, PathBuf)>,
}

#[cfg(debug_assertions)]
fn test_asks() -> io::Result<&'static TestAsks> {
    static ASKED: std::sync::OnceLock<io::Result<TestAsks>> = std::sync::OnceLock::new();
    ASKED
        .get_or_init(|| {
            let point = |variable: &str| -> io::Result<Option<Point>> {
                let Some(name) = std::env::var(variable).ok() else {
                    return Ok(None);
                };
                Ok(Some(Point::named(&name).ok_or_else(|| {
                    io::Error::other(format!("{variable} names no step: {name}"))
                })?))
            };
            let hold = match (
                point("RSANDBOX_TEST_HOLD")?,
                std::env::var_os("RSANDBOX_TEST_HOLD_FILE"),
            ) {
                (Some(point), Some(file)) => {
                    if !point.can_hold() {
                        return Err(io::Error::other(format!(
                            "RSANDBOX_TEST_HOLD names a step where a cell cannot be held: {}",
                            point.name()
                        )));
                    }
                    Some((point, PathBuf::from(file)))
                }
                _ => None,
            };
            Ok(TestAsks {
                fail: point("RSANDBOX_TEST_FAIL")?,
                hold,
            })
        })
        .as_ref()
        .map_err(|error| io::Error::other(error.to_string()))
}

/// Nothing at all in a release build: a test can neither stop nor hold a step.
#[cfg(not(debug_assertions))]
fn test_point(_at: Point) -> io::Result<()> {
    Ok(())
}

/// What a test asked of this step, if anything: nothing unless a test set the
/// variables. Called before the step is made, never after.
#[cfg(debug_assertions)]
fn test_point(at: Point) -> io::Result<()> {
    let asks = test_asks()?;
    if let Some((held, file)) = &asks.hold {
        // Asked for at the first step of all, whichever one is held: only
        // there can the directory still be opened by its name on the host.
        let directory = held_directory(file)?;
        if *held == at {
            wait_for_go(*held, file, directory)?;
        }
    }
    if asks.fail == Some(at) {
        return Err(io::Error::other(format!(
            "stopped on purpose at '{}' by RSANDBOX_TEST_FAIL",
            at.name()
        )));
    }
    Ok(())
}

/// The directory of the file a test lets a held cell go by, opened once in
/// the stage process before anything changed. The `init` inherits both the
/// descriptor and this place, with the number: from inside the cell no path
/// of the host can be named any more, but the descriptor still reaches it.
#[cfg(debug_assertions)]
fn held_directory(file: &Path) -> io::Result<&'static OwnedFd> {
    static OPENED: std::sync::OnceLock<io::Result<OwnedFd>> = std::sync::OnceLock::new();
    OPENED
        .get_or_init(|| {
            std::fs::File::open(file.parent().unwrap_or(Path::new("/"))).map(Into::into)
        })
        .as_ref()
        .map_err(|error| io::Error::other(error.to_string()))
}

/// Wait at the step `at` until the file of that name is there, in the
/// directory the descriptor reaches. A minute at the most.
#[cfg(debug_assertions)]
fn wait_for_go(at: Point, file: &Path, directory: &OwnedFd) -> io::Result<()> {
    let name = c(Path::new(file.file_name().unwrap_or_default()))?;
    let deadline = Instant::now() + Duration::from_secs(60);
    while !sys::there_at(directory, &name)? {
        if Instant::now() > deadline {
            return Err(io::Error::other(format!(
                "waited a minute at '{}' for '{}', and it never came",
                at.name(),
                file.display()
            )));
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    Ok(())
}

/// Read the options of a cell, as `rsandbox run`, `rsandbox mcp` and
/// `rsandbox hook` are given them: up to `--`, or to the end of the
/// arguments. The second of the pair is where a command starts, when one is
/// given.
pub(crate) fn options(args: &[OsString]) -> Result<(Spec, Option<usize>), String> {
    let mut spec = Spec {
        grants: Vec::new(),
        tmpfs: Vec::new(),
        tmpfs_size: None,
        env: Vec::new(),
        cwd: PathBuf::from("/"),
        dev: true,
        calls: Vec::new(),
        max_processes: 0,
        limits: crate::limits::Limits::default(),
        network: None,
        time_limit: None,
        notice: None,
        record: None,
        record_key: None,
        sign_key: None,
        unsigned: false,
        send_journal: false,
        profile: None,
        rules: Vec::new(),
        approve: false,
        confidential: Vec::new(),
        reach: None,
        engagement: None,
        id: String::new(),
    };
    // The engagement and the key it is to be signed with are read once both
    // are known.
    let (mut engagement, mut engagement_key) = (None, None);
    let mut index = 0;
    while let Some(arg) = args.get(index) {
        index += 1;
        if arg == "--" {
            spec.engagement = held_to(engagement, engagement_key)?;
            together(&spec)?;
            return Ok((spec, Some(index)));
        }
        let (option, attached) = split_option(arg)?;
        let value = |index: &mut usize| -> Result<OsString, String> {
            if let Some(value) = attached.clone() {
                return Ok(value);
            }
            let value = args.get(*index).cloned();
            *index += 1;
            value.ok_or_else(|| format!("{} needs a value", option.to_string_lossy()))
        };
        match option.to_str() {
            Some("--net") | Some("--listen") | Some("--udp") => {
                let option = option.to_string_lossy().into_owned();
                // A port list is a value that does not start with a dash. Of
                // the three, only `--listen` cannot come without one.
                let bare = attached.is_none()
                    && args
                        .get(index)
                        .is_none_or(|next| next.as_encoded_bytes().starts_with(b"-"));
                let network = spec.network.get_or_insert_with(|| Network {
                    connect: Vec::new(),
                    any_port: false,
                    listen: Vec::new(),
                    udp: false,
                });
                if option == "--udp" {
                    if bare {
                        network.udp = true;
                    } else {
                        return Err("--udp takes no ports: the kernel has no rule for UDP \
                                    ports, so datagrams are granted to every port, or to none"
                            .to_string());
                    }
                } else {
                    if bare && option == "--listen" {
                        return Err("--listen needs ports, as 8080 or 8000-8999".to_string());
                    }
                    if bare {
                        // The network without ports: any TCP port may be reached.
                        network.any_port = true;
                    } else {
                        let ports = ports(text(&value(&mut index)?)?, &option)?;
                        let into = if option == "--net" {
                            &mut network.connect
                        } else {
                            &mut network.listen
                        };
                        into.extend(ports);
                        into.sort_unstable();
                        into.dedup();
                    }
                }
            }
            Some("--ro") | Some("--rw") => {
                let value = value(&mut index)?;
                grant(&mut spec, &option, &value)?;
            }
            Some("--tmpfs") => spec.tmpfs.push(absolute(&value(&mut index)?, "--tmpfs")?),
            Some("--tmpfs-size") => {
                let value = value(&mut index)?;
                spec.tmpfs_size = Some(crate::limits::tmpfs_size("--tmpfs-size", text(&value)?)?);
            }
            Some("--env") | Some("-e") => {
                let value = value(&mut index)?;
                spec.env.push(variable("--env", text(&value)?)?);
            }
            Some("--cwd") => spec.cwd = absolute(&value(&mut index)?, "--cwd")?,
            Some("--pids") => {
                let value = value(&mut index)?;
                spec.max_processes = processes("--pids", text(&value)?)?;
            }
            Some("--memory") => {
                let value = value(&mut index)?;
                spec.limits.memory = Some(crate::limits::memory("--memory", text(&value)?)?);
            }
            Some("--cpus") => {
                let value = value(&mut index)?;
                spec.limits.cpu = Some(crate::limits::cpus("--cpus", text(&value)?)?);
            }
            Some("--time") => {
                let value = value(&mut index)?;
                let text = text(&value)?;
                spec.time_limit = Some(
                    text.parse()
                        .ok()
                        .filter(|seconds| *seconds > 0)
                        .ok_or_else(|| {
                            format!("--time takes a number of seconds from 1, not '{text}'")
                        })?,
                );
            }
            Some("--result") => {
                let value = value(&mut index)?;
                spec.notice = Some(match value.to_string_lossy().parse::<i32>() {
                    // A descriptor below 2 is the command's own output.
                    Ok(number) if number >= crate::notice::FIRST_DESCRIPTOR => {
                        Notice::Descriptor(number)
                    }
                    Ok(_) => {
                        return Err("--result takes a descriptor from 2 up, or the path of \
                                    a file"
                            .to_string());
                    }
                    Err(_) => Notice::File(file(&value, "--result")?),
                });
            }
            Some("--record") => spec.record = Some(file(&value(&mut index)?, "--record")?),
            Some("--record-key") => {
                spec.record_key = Some(file(&value(&mut index)?, "--record-key")?)
            }
            Some("--sign-key") => spec.sign_key = Some(file(&value(&mut index)?, "--sign-key")?),
            Some("--unsigned") => spec.unsigned = true,
            Some("--send-journal") => spec.send_journal = true,
            Some("--approve") => spec.approve = true,
            Some("--confidential") => {
                let path = absolute(&value(&mut index)?, "--confidential")?;
                spec.confidential.push(path);
            }
            Some("--profile") => {
                let value = value(&mut index)?;
                let named = text(&value)?;
                if let Some(first) = &spec.profile {
                    return Err(format!(
                        "--profile was given twice, as '{}' and as '{named}': a profile names \
                         one set of grants, and whatever else the cell needs is said on the \
                         command line",
                        first.name
                    ));
                }
                crate::profiles::load(named)?.apply(named, &mut spec)?;
            }
            Some("--reach") => {
                let value = value(&mut index)?;
                let rule = crate::gate::Rule::parse(text(&value)?)?;
                spec.reach
                    .get_or_insert_with(crate::gate::Rules::default)
                    .take(rule);
            }
            Some("--engagement") => {
                let path = file(&value(&mut index)?, "--engagement")?;
                if engagement.replace(path).is_some() {
                    return Err(
                        "--engagement was given twice: a cell is held to one, and which of two \
                         was meant cannot be known"
                            .to_string(),
                    );
                }
            }
            Some("--engagement-key") => {
                let path = file(&value(&mut index)?, "--engagement-key")?;
                if engagement_key.replace(path).is_some() {
                    return Err(
                        "--engagement-key was given twice: an engagement is signed by one, and \
                         which of two was meant cannot be known"
                            .to_string(),
                    );
                }
            }
            Some("--nodev") => spec.dev = false,
            Some("--calls") => {
                let group = calls("--calls", text(&value(&mut index)?)?)?;
                spec.open(group);
            }
            _ => return Err(format!("unknown option '{}'", option.to_string_lossy())),
        }
    }
    spec.engagement = held_to(engagement, engagement_key)?;
    together(&spec)?;
    Ok((spec, None))
}

/// The group of system calls that `option` names.
pub(crate) fn calls(option: &str, name: &str) -> Result<sys::seccomp::Group, String> {
    sys::seccomp::Group::named(name).ok_or_else(|| {
        let names = sys::seccomp::Group::ALL.map(sys::seccomp::Group::name);
        format!(
            "{option} names a group of system calls, and '{name}' is none of them: {}",
            names.join(", ")
        )
    })
}

impl Spec {
    /// Let the cell make the calls of `group` too.
    pub(crate) fn open(&mut self, group: sys::seccomp::Group) {
        self.calls.push(group);
        self.calls.sort_unstable();
        self.calls.dedup();
    }

    /// The groups of calls the cell may make beside every cell's, by name.
    pub(crate) fn calls_said(&self) -> Vec<String> {
        self.calls
            .iter()
            .map(|group| group.name().to_string())
            .collect()
    }
}

/// Read the engagement in the file named, which has to be signed with the key
/// named where one is.
fn held_to(
    engagement: Option<PathBuf>,
    key: Option<PathBuf>,
) -> Result<Option<crate::engagement::Engagement>, String> {
    match (engagement, key) {
        (None, Some(_)) => Err(
            "--engagement-key is the key an engagement is signed with, and no --engagement was \
             given"
                .to_string(),
        ),
        (None, None) => Ok(None),
        (Some(path), key) => crate::engagement::load(&path, key.as_deref()).map(Some),
    }
}

/// Say whether the options make sense together: what is right on its own may
/// not be right beside another.
fn together(spec: &Spec) -> Result<(), String> {
    if spec.tmpfs_size.is_some() && spec.tmpfs.is_empty() {
        return Err(
            "--tmpfs-size is the size of each --tmpfs directory, and none was given".to_string(),
        );
    }
    if spec.record.is_none() && (spec.sign_key.is_some() || spec.unsigned) {
        return Err(
            "--sign-key and --unsigned say how a record is kept, and no --record was given"
                .to_string(),
        );
    }
    if spec.sign_key.is_some() && spec.unsigned {
        return Err(
            "--sign-key and --unsigned cannot be given together: a record is signed with the \
             key, or it is not"
                .to_string(),
        );
    }
    if spec.reach.is_none() {
        return Ok(());
    }
    if spec.network.is_some() {
        return Err(
            "--reach cannot be given with --net, --listen or --udp: a cell reaches the \
             host's network either through the gate, to what its rules name, or in it, \
             to the ports granted. One of the two"
                .to_string(),
        );
    }
    if let Some((key, _)) = spec
        .env
        .iter()
        .find(|(key, _)| PROXY_VARIABLES.contains(&key.to_ascii_uppercase().as_str()))
    {
        return Err(format!(
            "--env {key}: with --reach the gate is the cell's proxy, and rSandBox names it \
             to the cell in HTTP_PROXY, HTTPS_PROXY, ALL_PROXY and NO_PROXY, in either \
             case. A program of the cell finds the gate there"
        ));
    }
    Ok(())
}

/// The variables that name a proxy to a program, in either case.
const PROXY_VARIABLES: [&str; 4] = ["HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY"];

/// Read the options of `rsandbox run` and the command after `--`.
pub fn parse(args: &[OsString]) -> Result<(Spec, Vec<OsString>), String> {
    let (spec, at) = options(args)?;
    let Some(at) = at else {
        return Err("no command given; put -- before it".to_string());
    };
    let Some(program) = args.get(at) else {
        return Err("no command given after --".to_string());
    };
    if program.is_empty() {
        return Err("the command is empty".to_string());
    }
    journal_needs_a_record(&spec)?;
    Ok((spec, args[at..].to_vec()))
}

/// Read the grants of a cell whose command is named by something else: the
/// server of `rsandbox mcp`, where a tool call names it, and a hook, where the
/// harness does. A command among them is a mistake, and not a small one: it
/// would name what runs where only a tool call may.
pub fn grants(args: &[OsString]) -> Result<Spec, String> {
    let (spec, at) = options(args)?;
    if at.is_some() {
        return Err(
            "a command was given after --: the grants say what a cell holds, and a tool \
             call names what runs in it"
                .to_string(),
        );
    }
    journal_needs_a_record(&spec)?;
    Ok(spec)
}

fn journal_needs_a_record(spec: &Spec) -> Result<(), String> {
    if spec.send_journal && spec.record.is_none() {
        return Err(
            "--send-journal needs --record: the line is sent to journald as it is written \
             to the record, and carries that record's chain"
                .to_string(),
        );
    }
    Ok(())
}

/// `--option=value` carries its value; a short option takes the next argument.
fn split_option(arg: &OsString) -> Result<(OsString, Option<OsString>), String> {
    if arg.as_encoded_bytes().starts_with(b"--") {
        let (option, value) = split_at_first_equals(arg);
        // `--option=` is a mistake, not a way to take the next argument.
        if arg != &option && value.is_empty() {
            return Err(format!(
                "{} needs a value after =",
                option.to_string_lossy()
            ));
        }
        return Ok((option, Some(value).filter(|value| !value.is_empty())));
    }
    Ok((arg.clone(), None))
}

/// Cut at the first `=`, or give the whole argument and nothing.
pub(crate) fn split_at_first_equals(arg: &OsStr) -> (OsString, OsString) {
    let bytes = arg.as_encoded_bytes();
    match bytes.iter().position(|byte| *byte == b'=') {
        // `=` is ASCII, so cutting the bytes there never splits a character.
        Some(at) => (
            OsString::from_vec(bytes[..at].to_vec()),
            OsString::from_vec(bytes[at + 1..].to_vec()),
        ),
        None => (arg.to_os_string(), OsString::new()),
    }
}

/// One grant, as `--ro` or `--rw` gives it: a host path, and where it is in
/// the cell after `=`.
pub(crate) fn grant(spec: &mut Spec, option: &OsStr, value: &OsStr) -> Result<(), String> {
    let (source, target) = split_at_first_equals(value);
    if source.is_empty() {
        return Err(format!("{} needs a path", option.to_string_lossy()));
    }
    spec.grants.push(Grant {
        source: PathBuf::from(source),
        target: Some(PathBuf::from(target)).filter(|target| !target.as_os_str().is_empty()),
        writable: option == "--rw",
    });
    Ok(())
}

/// One variable of the environment, as `KEY=VALUE`. The cell's own variable
/// is nobody's to give.
pub(crate) fn variable(option: &str, text: &str) -> Result<(String, String), String> {
    let (key, given) = text
        .split_once('=')
        .ok_or_else(|| format!("{option} takes KEY=VALUE, not '{text}'"))?;
    if key.is_empty() {
        return Err(format!("{option} needs a key before ="));
    }
    if key == CELL_VARIABLE {
        return Err(format!(
            "{CELL_VARIABLE} is the cell's own: rSandBox gives the cell its id in it, \
             and no other value can be given"
        ));
    }
    Ok((key.to_string(), given.to_string()))
}

/// How many processes, as `--pids` gives it.
pub(crate) fn processes(option: &str, text: &str) -> Result<u64, String> {
    text.parse()
        .map_err(|_| format!("{option} takes a number, not '{text}'"))
}

/// The variable that names the cell inside it.
pub const CELL_VARIABLE: &str = "RSANDBOX_CELL";

/// The ports of a list such as `80,443,8000-8999`, a range spelled out.
fn ports(list: &str, option: &str) -> Result<Vec<u16>, String> {
    Ok(port_ranges(list, option)?
        .into_iter()
        .flat_map(|(first, last)| first..=last)
        .collect())
}

/// The ports of such a list, each range as its first and its last.
pub(crate) fn port_ranges(list: &str, option: &str) -> Result<Vec<(u16, u16)>, String> {
    if list.is_empty() {
        return Err(format!("{option} needs ports, as 443 or 80,443,8000-8999"));
    }
    let mut ports = Vec::new();
    for item in list.split(',') {
        let (first, last) = item.split_once('-').unwrap_or((item, item));
        let said = |which: &str| {
            format!(
                "{option} takes ports from 1 to 65535 and ranges from low to high, \
                 not '{item}'{which}"
            )
        };
        let port = |text: &str| {
            text.parse::<u16>()
                .ok()
                .filter(|port| *port > 0)
                .ok_or_else(|| said(""))
        };
        let first = port(first)?;
        let last = port(last)?;
        if first > last {
            return Err(said(": the range is the wrong way round"));
        }
        ports.push((first, last));
    }
    Ok(ports)
}

fn text(value: &OsString) -> Result<&str, String> {
    value
        .to_str()
        .ok_or_else(|| format!("'{}' is not valid text", value.to_string_lossy()))
}

/// A file of the host, as the option names it: absolute, or from where the
/// launcher stands. It is opened before the cell exists, and what the
/// command's working directory is plays no part in it.
fn file(value: &OsString, option: &str) -> Result<PathBuf, String> {
    if value.is_empty() {
        return Err(format!("{option} needs a path"));
    }
    Ok(PathBuf::from(value))
}

pub(crate) fn absolute(value: &OsString, option: &str) -> Result<PathBuf, String> {
    if !Path::new(value).is_absolute() {
        return Err(format!(
            "{option} takes an absolute path, not '{}'",
            value.to_string_lossy()
        ));
    }
    Ok(PathBuf::from(value))
}

/// Make this process's command line say `title` and nothing else of what was
/// given. Called once the options are read: from then on they may hold what
/// no other process should read, and `ps` and journald read it there.
pub fn hide_command_line(title: &[u8]) -> io::Result<()> {
    sys::hide_command_line(title)
}

/// Send a signal, named `TERM`, `INT`, `HUP`, `QUIT`, `KILL` or `ALRM`, to one
/// process. Internal: the test-suite uses it to stop a launcher.
pub fn stop(process: Option<&str>, name: Option<&str>) -> Result<(), String> {
    let process = process
        .and_then(|process| process.parse::<i32>().ok())
        .ok_or_else(|| "a process number is needed".to_string())?;
    let signal = match name {
        Some("TERM") => sys::SIGTERM,
        Some("INT") => sys::SIGINT,
        Some("HUP") => sys::SIGHUP,
        Some("QUIT") => sys::SIGQUIT,
        Some("KILL") => sys::SIGKILL,
        Some("ALRM") => sys::SIGALRM,
        _ => return Err("a signal is needed: TERM, INT, HUP, QUIT, KILL or ALRM".to_string()),
    };
    sys::signal::send_to(process, signal).map_err(|error| error.to_string())
}

/// Run `command` inside a cell built from `spec`.
///
/// A line about the cell is written at the end when `spec` asks for one: when
/// the cell ran, and also when it could not be built. The line's destination
/// is opened first, so that a line that cannot be written is known before
/// anything runs. The record is the same, and so is its key.
///
/// What a profile asks of the cell's posture is asked before anything is
/// built: a cell that a rule refuses is never built, and is in the record
/// as refused.
///
/// `ready` is what a launcher brings that waited for this call: the id of the
/// cell, and a cell built already. Everything is asked as without it, and it
/// serves only where it is the cell that would be built.
pub fn run(
    mut spec: Spec,
    command: &[OsString],
    ready: Option<crate::ahead::Ready>,
) -> io::Result<End> {
    // First of all: from here nothing shows what was given, not `ps`, and
    // not journald, which notes the command line of whoever sends it a line.
    if let Err(error) = sys::hide_command_line(b"rsandbox run") {
        if spec.send_journal {
            return Err(unrecorded(io::Error::other(format!(
                "journald notes the command line of whoever sends it a line, and this \
                 launcher's could not be hidden: {error}"
            ))));
        }
        eprintln!(
            "rsandbox: cannot hide the command line, so other processes can read what was \
             given while the cell runs: {error}"
        );
    }
    let began = now();
    let started = record::now().map_err(unrecorded)?;
    let destination = crate::notice::open(spec.notice.as_ref()).map_err(unwritten)?;
    // From here on, what goes wrong is said in the line, as with the cell:
    // the line's destination may by now be the only place left to say it,
    // for it is the caller's descriptor, and it is closed with the line.
    let (id, ahead) = match ready {
        Some(ready) => (Ok(ready.id), ready.ahead),
        None => (record::new_id(), None),
    };
    spec.id = id.as_ref().cloned().unwrap_or_default();
    // A cell does not outlive its engagement.
    if let Some(engagement) = &spec.engagement {
        spec.time_limit = engagement.time_limit(spec.time_limit);
    }
    let mut line = Line::asked(
        spec.id.clone(),
        spec.time_limit,
        spec.tmpfs
            .iter()
            .map(|dir| dir.display().to_string())
            .collect(),
        spec.max_processes,
        spec.dev,
        spec.network.as_ref().map(|network| crate::notice::Network {
            connect: network.connect.clone(),
            any_port: network.any_port,
            listen: network.listen.clone(),
            udp: network.udp,
        }),
        sys::landlock::abi(),
    );
    line.profile = spec.profile.as_ref().map(|profile| profile.name.clone());
    line.approved = spec.approve;
    line.engagement = spec
        .engagement
        .as_ref()
        .map(crate::engagement::Engagement::stated);
    line.calls = spec.calls_said();
    line.memory_limit = spec.limits.memory;
    line.cpu_limit = spec.limits.cpu;
    line.tmpfs_size = (!spec.tmpfs.is_empty()).then(|| spec.tmpfs_size.unwrap_or(TMPFS_SIZE));
    line.gate = spec.reach.as_ref().map(|rules| {
        crate::notice::Gate::asked(crate::gate::Gate::port_for(&spec.id), rules.said())
    });
    // What the signals did before the cell. They are put back once its line is
    // in the record: a request to stop that comes when the cell has ended has
    // nothing left to stop, and would end the launcher before the line is kept.
    let mut before = None;
    // The id, the record and its keys before anything runs.
    let keys = id
        .map_err(|error| io::Error::other(format!("cannot draw the cell's id: {error}")))
        .and_then(|_id| keys_for_the_record(&spec));
    let outcome = if keys.is_err() {
        Err(io::Error::other(
            keys.as_ref()
                .err()
                .map_or_else(String::new, ToString::to_string),
        ))
    } else {
        Plan::resolve(&spec).and_then(|mut plan| {
            line.granted(
                plan.grants.iter().map(|grant| {
                    (
                        grant.source.display().to_string(),
                        (grant.target != grant.source).then(|| grant.target.display().to_string()),
                        grant.writable,
                    )
                }),
                plan.locks(),
            );
            if let Some(host) = &mut line.host {
                host.filter = filter_digest(&plan);
            }
            let signer = match &keys {
                Ok(Some(keys)) => keys.signer.as_ref(),
                _ => None,
            };
            if let Some(signer) = signer {
                out_of_reach(signer, &plan).map_err(unrecorded)?;
            }
            // The engagement first: what it refuses, nobody can approve.
            if let Some(why) = spec
                .engagement
                .as_ref()
                .and_then(|engagement| engagement.refuses(&spec, &plan))
            {
                return Err(io::Error::other(format!("{REFUSED}: nothing ran. {why}")));
            }
            let way_out = crate::posture::holds_a_way_out(&spec.confidential, &plan)?;
            if !spec.rules.is_empty() || way_out || spec.engagement.is_some() {
                let reading = crate::posture::read(&plan, &spec.confidential)?;
                line.posture = Some(reading.posture.name().to_string());
                line.exposed = Some(reading.exposure.exposed);
                let (verdict, reason) = crate::posture::decide(&spec, &reading);
                if let Some(refusal) = reading.refusal(verdict, reason.as_deref()) {
                    return Err(io::Error::other(format!("{REFUSED}: {refusal}")));
                }
            } else {
                // No way out: whatever it could read, it cannot leak it.
                line.exposed = Some(false);
            }
            if let Some(gate) = &mut plan.gate {
                if let Some(path) = &spec.record {
                    // A line for each connection through the gate, as it
                    // ends: the same record, the same chain.
                    let connections =
                        record::Connections::of(path, signer, &spec.id, spec.send_journal);
                    gate.tell_with(move |ended| connections.keep(ended).map(|_| ()));
                }
            }
            let served = ahead.and_then(|ahead| ahead.serve(&mut plan, spec.limits, command));
            line.ready = served.is_some();
            let started = match served {
                Some(started) => started,
                None => begin(&mut plan, spec.limits, Order::Command(command))?,
            };
            let end = watch(&mut plan, started, &mut line, began, &mut before).map(|(end, _)| end);
            if let (Some(group), Ok(_)) = (&plan.group, &end) {
                line.used(group.usage());
            }
            if let (Some(said), Some(gate)) = (&mut line.gate, &plan.gate) {
                said.counted(gate.told());
            }
            if let Some(dir) = &plan.owned_anchor {
                drop(std::fs::remove_dir(dir));
            }
            end
        })
    };
    if let Err(error) = &outcome {
        line.failed(&error.to_string(), began, now());
    }
    let ended_at = record::now().unwrap_or(started);
    // The line in the record, then the line about the cell: the second names
    // the first.
    let kept: io::Result<()> = (|| {
        if let (Ok(Some(keys)), Some(path)) = (&keys, &spec.record) {
            let mut record =
                record::Record::open(path, keys.signer.as_ref()).map_err(unrecorded)?;
            let prev = record.last().map_err(unrecorded)?;
            let entry = record::Entry::new(
                &keys.digests,
                record::Launcher::mine(),
                command,
                &spec.env,
                (started, ended_at),
                prev,
                line.clone(),
            );
            let appended = record.append(&entry).map_err(unrecorded)?;
            line.record = Some(appended.digest.clone());
            if spec.send_journal {
                let (sent, how) = if appended.text.len() <= record::JOURNAL_LINE_MAX {
                    (appended.text, "line")
                } else {
                    (record::shortened(&entry, &appended.digest), "shortened")
                };
                record::send_to_journal(&sent).map_err(unrecorded)?;
                line.journal = Some(how.to_string());
            }
        }
        Ok(())
    })();
    // The line about the cell goes where the caller said, who may never read
    // it: from here on a request to stop ends the launcher again.
    if let Some(before) = &before {
        sys::signal::restore(before);
    }
    // What went wrong with the cell is said first, and what went wrong with
    // its record after it is said with it: neither hides the other.
    let outcome = match (kept, outcome) {
        (Ok(()), outcome) => outcome,
        (Err(unkept), Ok(_)) => Err(unkept),
        (Err(unkept), Err(first)) => Err(io::Error::other(format!("{first}; and {unkept}"))),
    };
    if let Some(destination) = destination {
        destination.write(&line).map_err(unwritten)?;
    }
    outcome
}

/// The keys of a record.
struct Keys {
    /// What arguments and values are digested under.
    digests: record::Key,
    /// Who signs each line; `None` where the record is kept without.
    signer: Option<crate::sign::Signer>,
}

/// The record and its keys, seen to before anything runs: a record that
/// cannot be written to, or a key that cannot be had, ends the cell there,
/// and nothing runs. `None` when no record was asked for.
fn keys_for_the_record(spec: &Spec) -> io::Result<Option<Keys>> {
    let Some(path) = &spec.record else {
        return Ok(None);
    };
    // What is only looked at comes first, so that a refusal leaves nothing:
    // no key, and no record begun.
    if spec.send_journal && !record::journal_is_there() {
        return Err(unrecorded(io::Error::other(
            "journald is not there to take the line (there is no \
             /run/systemd/journal/socket), and --send-journal needs it",
        )));
    }
    // The keys first among what is made: a key that cannot be had leaves no
    // record begun.
    let digests = record::Key::load(spec.record_key.as_deref()).map_err(unrecorded)?;
    let signer = if spec.unsigned {
        None
    } else {
        Some(crate::sign::Signer::load(spec.sign_key.as_deref()).map_err(unrecorded)?)
    };
    record::can_be_written(path).map_err(unrecorded)?;
    Ok(Some(Keys { digests, signer }))
}

/// Refuse a cell that could read the key its own record is signed with: it
/// could write any line in the launcher's name, and the signatures would say
/// nothing.
fn out_of_reach(signer: &crate::sign::Signer, plan: &Plan) -> io::Result<()> {
    let key = signer.path();
    // Where the file is, and where its name is: a link's place decides which
    // key is read when the line is signed.
    let named = key
        .parent()
        .map(|dir| {
            if dir.as_os_str().is_empty() {
                Path::new(".")
            } else {
                dir
            }
        })
        .and_then(|dir| std::fs::canonicalize(dir).ok())
        .zip(key.file_name())
        .map(|(dir, name)| dir.join(name));
    for place in std::fs::canonicalize(key).ok().into_iter().chain(named) {
        if let Some(grant) = crate::posture::shown_by(&place, plan)? {
            return Err(io::Error::other(format!(
                "the cell could reach the key that signs it, '{}', through the grant '{}', and \
                 could then write what it likes in the launcher's name. Grant less, keep the key \
                 elsewhere with --sign-key, or keep the record without signatures with --unsigned",
                key.display(),
                grant.display()
            )));
        }
    }
    Ok(())
}

/// How an error of the record begins, as one of the line does.
fn unrecorded(error: io::Error) -> io::Error {
    io::Error::other(format!("cannot write the record of the cell: {error}"))
}

/// How a refusal begins (a profile's rule, or the exposure guard with no
/// profile at all), so that the caller can tell it from
/// a cell that could not be built: nothing ran, and a person may change that.
pub const REFUSED: &str = "refused";

/// Why the line about the cell was not written.
fn unwritten(error: io::Error) -> io::Error {
    io::Error::other(format!("cannot write the line about the cell: {error}"))
}

/// The kernel's monotonic clock, in nanoseconds. It cannot fail to be read on
/// Linux; if it were, no time is claimed.
fn now() -> u64 {
    sys::monotonic_ns().unwrap_or(0)
}

/// The exit that reports `end` as it happened: by the code, by the signal, or
/// as the time limit's own code.
pub fn exit(end: End) -> ExitCode {
    let signal = match end {
        End::Code(code) => return ExitCode::from(code),
        End::TimedOut => return ExitCode::from(TIMED_OUT),
        End::BySignal(signal) => signal,
    };
    if sys::signal::set_default(signal).is_ok() {
        // The command dumped what it had to. The launcher only repeats how it
        // ended, and dumps nothing.
        let _ = sys::no_core_dump();
        let _ = sys::signal::send_to(sys::process_id(), signal);
    }
    ExitCode::from((128 + signal) as u8)
}

/// The processes of a cell, and what the launcher holds of them until they
/// have ended.
#[derive(Debug)]
pub(crate) struct Started {
    /// The first of the chain, and this process's child.
    pub(crate) stage: sys::Process,
    /// Where the cell is told its command, when it was built without one.
    pub(crate) tells: Option<OwnedFd>,
    /// Where the chain says when the command starts, or why it does not.
    news: OwnedFd,
    /// Held for as long as this process lives, and never written to.
    life: OwnedFd,
    /// What the signals of the launcher did before.
    caught: sys::signal::Saved,
}

impl Started {
    /// Have the signals put back in the end as `before` says, and not as this
    /// cell found them.
    pub(crate) fn restores(&mut self, before: sys::signal::Saved) {
        self.caught = before;
    }

    /// Let go of processes that are gone, with nothing to be said of them.
    pub(crate) fn forget(self) {
        sys::signal::restore(&self.caught);
    }
}

/// What a cell is started for.
pub(crate) enum Order<'a> {
    /// This command.
    Command(&'a [OsString]),
    /// One that is told later, to [`Started::tells`].
    Later,
    /// No command: its walls are tried.
    Walls(&'a crate::walls::Walls),
}

/// What the command of a cell is to its processes.
enum Runs<'a> {
    /// Known: it starts as soon as the cell is built.
    This(&'a [OsString]),
    /// Not known yet: the cell is built, and waits for it here.
    WhatComes(OwnedFd),
    /// None: where it would start, the walls are tried.
    Walls(&'a crate::walls::Walls),
}

/// What the last process of the chain does.
enum Does<'a> {
    /// It becomes this command.
    Run(&'a [OsString]),
    /// It tries the walls, says what it found, and ends.
    Try(&'a crate::walls::Walls),
}

/// Make what the cell of `plan` has outside itself, and start its processes
/// for `order`.
pub(crate) fn begin(
    plan: &mut Plan,
    limits: crate::limits::Limits,
    order: Order<'_>,
) -> io::Result<Started> {
    if limits.any() {
        plan.group = Some(crate::limits::Group::make(&plan.id, limits)?);
    }
    if let Some(dir) = &plan.owned_anchor {
        std::fs::create_dir(dir)?;
    }
    let started = start(plan, order);
    if started.is_err() {
        plan.clear_up();
    }
    started
}

/// Start the chain.
fn start(plan: &mut Plan, order: Order<'_>) -> io::Result<Started> {
    let caught = sys::signal::catch(&sys::SUPERVISOR_SIGNALS)?;
    // Whatever started the launcher may hold those signals back. A held-back
    // signal never reaches its handler, and the launcher would wait for good.
    sys::signal::unblock(&sys::SUPERVISOR_SIGNALS)?;
    let launcher = sys::process_id();
    // The cell's `init` says on this pipe, in one number of the kernel's
    // clock, when the command starts; and whichever process of the chain
    // cannot go on says there why, so that the line about the cell says it.
    let (news_read, news_write) = sys::pipe()?;
    // This process alone holds the writing end of this pipe, for as long as
    // it lives: the chain reads in it whether the launcher is still there.
    // The kernel ends the stage with the launcher, but not at once, and a
    // stage that is still ending must not let the command start.
    let (life_read, life_write) = sys::pipe()?;
    // A pair, and no pipe: where nobody hears any more, telling is an error
    // and raises no signal.
    let told = match order {
        Order::Later => Some(sys::gate::pair()?),
        Order::Command(_) | Order::Walls(_) => None,
    };
    let stage = match sys::fork().map_err(said_fork)? {
        sys::Fork::Child => {
            let runs = match (told, order) {
                (Some((tells, hears)), _) => {
                    // The launcher's end: the cell must learn when that is
                    // let go of.
                    drop(tells);
                    Runs::WhatComes(hears)
                }
                (None, Order::Command(command)) => Runs::This(command),
                (None, Order::Walls(walls)) => Runs::Walls(walls),
                (None, Order::Later) => Runs::This(&[]),
            };
            stage(plan, runs, launcher, news_write, life_read, life_write)
        }
        sys::Fork::Parent(stage) => stage,
    };
    // Only the chain holds the other end from now on: the pipe ends with it.
    drop(news_write);
    drop(life_read);
    // From here the stage alone holds its end of the pair the gate's
    // listeners come over: this one lets go of it, and learns when the stage
    // has handed them over, or has gone.
    if let Some(gate) = &mut plan.gate {
        gate.the_stage_is_forked();
    }
    Ok(Started {
        stage,
        tells: told.map(|(tells, _)| tells),
        news: news_read,
        life: life_write,
        caught,
    })
}

/// Build the cell of `plan`, and try its walls in place of a command. The
/// spec holds the cell's id.
pub(crate) fn probe(spec: &Spec, plan: &mut Plan) -> io::Result<crate::walls::Answer> {
    let walls = crate::walls::Walls::around(plan)?;
    if let Some(gate) = &mut plan.gate {
        // It is asked for what it must refuse.
        gate.says_nothing();
    }
    let mut line = Line::asked(spec.id.clone(), None, Vec::new(), 0, false, None, None);
    let started = begin(plan, spec.limits, Order::Walls(&walls))?;
    let ended = watch(plan, started, &mut line, now(), &mut None);
    plan.clear_up();
    match (ended?, line.error) {
        ((_, Some(found)), _) => walls.judged(&found),
        (_, Some(why)) => Err(io::Error::other(why)),
        _ => Err(io::Error::other(format!(
            "the cell was built, and it ended before its walls were tried ({})",
            line.ended
        ))),
    }
}

/// The launcher from here on: pass stop requests on, keep the time limit,
/// report the end; and with it what was found where walls were tried. The
/// signals stay caught, and what they did before is left in `before`.
fn watch(
    plan: &mut Plan,
    started: Started,
    line: &mut Line,
    began: u64,
    before: &mut Option<sys::signal::Saved>,
) -> io::Result<(End, Option<Vec<u8>>)> {
    let Started {
        stage,
        tells,
        news: news_read,
        life,
        caught,
    } = started;
    *before = Some(caught);
    // It has its command, and is told no more.
    drop(tells);
    // The gate writes to sockets of programs that may be gone by then. A
    // write into one raises SIGPIPE, which would end the launcher before the
    // record of the cell is written: it is let alone while the gate is kept,
    // and such a write answers with an error instead.
    let let_alone = plan
        .gate
        .is_some()
        .then(|| sys::signal::ignore(&[sys::SIGPIPE]))
        .transpose()?;
    if let Some(seconds) = plan.time_limit {
        sys::signal::alarm_after(seconds);
    }
    // The first alarm, when a limit was asked for, is the limit running out.
    let waiting = Cell::new(plan.time_limit.is_some());
    let timed_out = Cell::new(false);
    let watched = supervise(
        Counted::Here,
        |signal| {
            let _ = sys::signal::send_to(stage, signal);
            // After a request comes the grace period, at the end of which the
            // request is made final, here as in the cell.
            let graceful = signal != sys::SIGKILL;
            if graceful {
                sys::signal::alarm_after(GRACE_SECONDS);
            }
            graceful
        },
        || sys::ended(stage),
        || {
            if waiting.replace(false) {
                timed_out.set(true);
                true
            } else {
                false
            }
        },
        plan.gate.as_mut(),
    )?;
    // Whatever alarm is still pending has nothing left to end here.
    sys::signal::alarm_after(0);
    if let Some(gate) = &mut plan.gate {
        // What is still open through the gate ends with the cell, and its
        // line is kept before the cell's own.
        gate.the_cell_ended();
        if let Some(why) = gate.broken.take() {
            return Err(io::Error::other(format!(
                "{}, and the cell was ended: {why}",
                crate::gate::CLOSED_ITSELF
            )));
        }
    }
    if let Some(let_alone) = &let_alone {
        sys::signal::restore(let_alone);
    }
    let ended = now();
    drop(life);
    let news = read_news(news_read);
    let News {
        started: command_at,
        failure,
        found,
        signal: ended_by,
    } = news?;
    line.timed(began, command_at, ended);
    if timed_out.get() {
        line.ended_in("time-limit", None, None);
        return Ok((End::TimedOut, None));
    }
    if let Some(why) = failure {
        // Nothing ran, whatever number the chain ended with: the cell could
        // not be built, or the command could not start, and that number is
        // not a command's.
        line.failed(&why, began, ended);
        let end = match watched.end {
            sys::Exit::Code(code) => End::Code(code as u8),
            sys::Exit::Signal(signal) => End::BySignal(signal),
        };
        return Ok((end, None));
    }
    match watched.end {
        sys::Exit::Signal(signal) => {
            line.ended_in(
                if watched.made_final {
                    "killed"
                } else if watched.asked {
                    "stopped"
                } else {
                    "signal"
                },
                None,
                Some(signal),
            );
            Ok((End::BySignal(signal), found))
        }
        sys::Exit::Code(code) => {
            // The number alone does not say whether the command gave it or a
            // signal ended the command: `exit 134` and an abort are one there.
            let ended_by = ended_by.filter(|signal| code == 128 + signal);
            line.ended_in(
                if watched.made_final {
                    "killed"
                } else if watched.asked {
                    "stopped"
                } else if ended_by.is_some() {
                    "signal"
                } else {
                    "exit"
                },
                ended_by.is_none().then_some(code),
                ended_by,
            );
            Ok((End::Code(code as u8), found))
        }
    }
}

/// What the chain said on the launcher's pipe.
#[derive(Debug, PartialEq, Eq)]
struct News {
    /// The moment the command started, in the kernel's clock. `None` when
    /// nothing came: it never started.
    started: Option<u64>,
    /// Why it could not, where a process of the chain gave up.
    failure: Option<String>,
    /// What was found, where the walls were tried in place of a command.
    found: Option<Vec<u8>>,
    /// The signal that ended the command, where one did.
    signal: Option<i32>,
}

/// What the chain said on the launcher's pipe, which has ended.
fn read_news(news: OwnedFd) -> io::Result<News> {
    let mut news = std::fs::File::from(news);
    let mut said = Vec::new();
    news.read_to_end(&mut said)?;
    Ok(understood(&said))
}

/// The parts of the news, each behind its mark: a cell that could not be built
/// says why and never when it started, and what was found of the walls, or the
/// signal that ended the command, comes alone after the start.
fn understood(said: &[u8]) -> News {
    let (started, rest) = match said.split_first() {
        Some((&STARTED, rest)) => match rest.split_first_chunk::<8>() {
            Some((at, rest)) => (Some(u64::from_le_bytes(*at)), rest),
            None => (None, &[][..]),
        },
        _ => (None, said),
    };
    let mut news = News {
        started,
        failure: None,
        found: None,
        signal: None,
    };
    match rest.split_first() {
        Some((&FAILED, why)) => news.failure = Some(String::from_utf8_lossy(why).into_owned()),
        Some((&FOUND, found)) if started.is_some() => news.found = Some(found.to_vec()),
        Some((&ENDED_BY, [signal])) if started.is_some() => news.signal = Some((*signal).into()),
        _ => {}
    }
    news
}

/// The mark of the moment the command starts on the launcher's pipe, before
/// that moment.
const STARTED: u8 = b'S';
/// The mark of what was found of the walls, before it.
const FOUND: u8 = b'W';
/// The mark of the signal that ended the command, before its number.
const ENDED_BY: u8 = b'K';
/// The mark of a failure on the launcher's pipe, before the sentence of it.
const FAILED: u8 = b'F';
/// The most of a sentence that is carried: a line stays a line.
const SAID_AT_MOST: usize = 4096;

/// Which process counts the requests to stop, a second one being final.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Counted {
    /// This one: it is the launcher, which callers ask.
    Here,
    /// The launcher. What it makes final comes as the end of the stage, which
    /// nothing in the cell outlives, so whatever else comes after the first
    /// request is that one again, by another way: a terminal sends its
    /// `Ctrl-C` to the stage as well as to the launcher, and a fork copies a
    /// request that the parent has yet to pass on.
    ByTheLauncher,
}

/// What became of a wait.
#[derive(Debug)]
struct Watched {
    /// How the child ended.
    end: sys::Exit,
    /// Whether a request to stop was passed on.
    asked: bool,
    /// Whether the request was made final: by a second one, or by the end of
    /// the grace period.
    made_final: bool,
}

/// Wait for the child and pass on what comes. A first request to stop is
/// passed on as it came, a second one is not asked twice, and one that the
/// child ignored for the grace period is made final. The wait is interrupted
/// by a signal, never lost. `counted` says whether a second request is this
/// process's to tell from the first one sent twice (`SAME_REQUEST`): it is
/// the launcher's alone, or one `Ctrl-C` would be two by the time it came to
/// the command, which would be killed where it was to be asked.
///
/// Where the cell reaches through a gate, the gate is seen to in the same
/// wait: a program of the cell asking for a connection wakes the launcher as
/// a signal does. A gate that closes itself ends the cell, as a request to
/// stop does: a cell whose connections cannot be kept is not left reaching
/// for nothing. Before a stop is passed on the gate is told the cell is
/// being ended, so that what the program lets go of from then on is cut with
/// the cell in the record, and not closed by the program.
///
/// `ended` looks at the child without waiting, and `forward` takes what is to
/// be passed on and says whether a grace period runs from now on. Only the
/// alarm that ends such a period counts: an alarm from anywhere else is no
/// request to stop, unless `limit_rang` says it is the limit running out.
/// That is asked only when no grace period runs, so that a caller's request
/// is never taken for the limit, and the limit never outlives a request.
fn supervise(
    counted: Counted,
    mut forward: impl FnMut(i32) -> bool,
    mut ended: impl FnMut() -> io::Result<Option<sys::Exit>>,
    mut limit_rang: impl FnMut() -> bool,
    mut gate: Option<&mut crate::gate::Gate>,
) -> io::Result<Watched> {
    let mut asked = false;
    let mut asked_at = 0;
    let mut made_final = false;
    let mut armed = false;
    loop {
        let signaled = match gate.as_mut() {
            Some(gate) => gate.wait()?,
            None => {
                sys::signal::wait()?;
                true
            }
        };
        let received = if signaled { sys::signal::take_all() } else { 0 };
        let alarm = received & sys::signal::bit(sys::SIGALRM) != 0;
        let expired = armed && alarm;
        let mut request = sys::STOP_SIGNALS
            .iter()
            .find(|signal| received & sys::signal::bit(**signal) != 0)
            .copied();
        // The first request again is no second one.
        let the_same = || {
            counted == Counted::ByTheLauncher
                || u128::from(now().saturating_sub(asked_at)) < SAME_REQUEST.as_nanos()
        };
        if request.is_some() && asked && the_same() {
            request = None;
        }
        // A request to stop from rSandBox itself: the limit ran out.
        if request.is_none() && !armed && alarm && limit_rang() {
            request = Some(sys::SIGTERM);
        }
        // A request to stop from the gate: it closed itself.
        if request.is_none() && !asked && gate.as_ref().is_some_and(|gate| gate.broken.is_some()) {
            request = Some(sys::SIGTERM);
        }
        let final_request = expired || (request.is_some() && asked);
        if let Some(signal) = request.map_or(expired.then_some(sys::SIGKILL), Some) {
            // The grace period is over, or nothing waits for one any more.
            if let Some(gate) = gate.as_deref_mut() {
                // The cell is being ended from here, whatever the program
                // does with the time it is given: what it lets go of from now
                // on is cut with the cell, and not closed by it.
                gate.the_cell_is_ending();
            }
            armed = forward(if final_request { sys::SIGKILL } else { signal });
            made_final |= final_request;
            if !asked {
                asked = true;
                asked_at = now();
            }
        }
        if let Some(end) = ended()? {
            return Ok(Watched {
                end,
                asked,
                made_final,
            });
        }
    }
}

/// Why a process could not be started, when a limit is the reason: said in a
/// sentence, as the kernel's own word is not.
fn said_fork(error: io::Error) -> io::Error {
    if error.raw_os_error() == Some(sys::EAGAIN) {
        io::Error::other(format!(
            "{error}. The kernel lets this user run no more processes at once, and a cell \
             needs four: start fewer cells at once, or have an administrator raise the limit. \
             rsandbox doctor says which limit binds"
        ))
    } else if error.raw_os_error() == Some(sys::ENOMEM) {
        io::Error::other(format!("{error}. The machine is out of memory"))
    } else {
        error
    }
}

/// Forked from the launcher: build the root, then look after the cell's `init`.
/// `news` is the launcher's end of the pipe the `init` writes the command's
/// start on, and a process of the chain why it gave up.
fn stage(
    plan: &mut Plan,
    runs: Runs<'_>,
    launcher: sys::Process,
    news: OwnedFd,
    life: OwnedFd,
    life_write: OwnedFd,
) -> ! {
    // The launcher's end, which no process of the chain may hold: the pipe
    // must end when the launcher does, and with nothing else.
    drop(life_write);
    let mut news = std::fs::File::from(news);
    // A request to stop may come at any moment, and it ends the call it comes
    // in: a cell that was asked to stop while it was built would say that it
    // could not be. And until its `exec` the command is a copy of `init`, with
    // the handlers of `init`: a request would end in one of them, and the
    // `exec` would forget it. So requests are held back from here on, by this
    // process and by those that come from it. Each lets them through once it
    // has a child to pass them on to, and the command's once it has let go of
    // the handlers.
    //
    // Then: on the launcher's pipe, this process would drain the bytes that
    // wake the launcher, and the launcher those that wake this process.
    if let Err(error) = sys::signal::block(&sys::STOP_SIGNALS).and_then(|()| sys::signal::renew()) {
        fail(
            &mut news,
            BUILD_FAILED,
            &format!("cannot start the cell: {error}"),
        );
    }
    if let Runs::WhatComes(_) = runs {
        *UNSAID.lock().unwrap_or_else(PoisonError::into_inner) = Some(Vec::new());
    }
    // Into the cell's cgroup before anything else, so that what the cell
    // starts is counted from its first page, and its cgroup namespace is
    // rooted there.
    if let Some(group) = &plan.group {
        if let Err(error) = group.enter() {
            fail(
                &mut news,
                BUILD_FAILED,
                &format!("cannot put the cell under its limits: {error}"),
            );
        }
    }
    if let Err(error) = build(plan, launcher) {
        fail(
            &mut news,
            BUILD_FAILED,
            &format!("cannot build the cell: {error}"),
        );
    }
    // Attached, and of no use to any process from here on.
    plan.release();
    let pipes = sys::pipe()
        .and_then(|(alive_read, alive_write)| Ok((sys::pipe()?, alive_read, alive_write)));
    let ((report_read, report_write), alive_read, alive_write) = match pipes {
        Ok(pipes) => pipes,
        Err(error) => fail(
            &mut news,
            BUILD_FAILED,
            &format!("cannot start the cell: {error}"),
        ),
    };
    let init = match sys::fork() {
        Ok(sys::Fork::Child) => init(
            plan,
            runs,
            alive_read,
            alive_write,
            report_write,
            life,
            &mut news,
        ),
        Ok(sys::Fork::Parent(init)) => {
            // `init` alone hears the command of a cell that waits for one:
            // the launcher learns from that when nobody will.
            drop(runs);
            init
        }
        Err(error) => fail(
            &mut news,
            BUILD_FAILED,
            &format!("cannot start the cell: {}", said_fork(error)),
        ),
    };
    // Only `init` may report, so its pipe ends with it. The other pipe is held
    // open right here for as long as this process lives: that is what tells
    // `init` whether it still has a stage process.
    drop(alive_read);
    drop(report_write);
    if let Err(error) = sys::signal::unblock(&sys::STOP_SIGNALS) {
        fail(
            &mut news,
            BUILD_FAILED,
            &format!("cannot wait for the cell: {error}"),
        );
    }
    let mut report_read = std::fs::File::from(report_read);
    let end = match supervise(
        Counted::ByTheLauncher,
        |signal| {
            let _ = sys::signal::send_to(init, signal);
            false
        },
        || sys::ended(init),
        // No limit is kept here: the launcher keeps it. No gate either: the
        // launcher alone sees to it.
        || false,
        None,
    ) {
        Ok(watched) => watched.end,
        Err(error) => fail(
            &mut news,
            BUILD_FAILED,
            &format!("cannot wait for the cell: {error}"),
        ),
    };
    drop(alive_write);
    let mut last = [0u8; 1];
    let reported = match report_read.read(&mut last) {
        Ok(1) => i32::from(last[0]),
        _ => 0,
    };
    sys::exit_now(match reported {
        1..=31 => {
            // The command died of a signal that was passed on to it. End the
            // same way, whatever became of `init` since, so that the launcher
            // does too: whoever started the cell sees what it would have seen
            // had it started the command itself.
            if sys::signal::set_default(reported).is_ok() {
                let _ = sys::no_core_dump();
                let _ = sys::signal::send_to(sys::process_id(), reported);
            }
            128 + reported
        }
        _ => end.to_code(),
    })
}

/// The first process of the cell's PID namespace. Never returns.
fn init(
    plan: &Plan,
    runs: Runs<'_>,
    alive: OwnedFd,
    alive_write: OwnedFd,
    report: OwnedFd,
    life: OwnedFd,
    news: &mut std::fs::File,
) -> ! {
    if let Err(error) = sys::signal::renew() {
        fail(
            news,
            BUILD_FAILED,
            &format!("cannot start the cell: {error}"),
        );
    }
    // From now on only the stage process holds the write end, so the pipe
    // ends exactly when that process does.
    drop(alive_write);
    if let Err(error) = prepare(plan, &alive) {
        fail(
            news,
            BUILD_FAILED,
            &format!("cannot start the cell: {error}"),
        );
    }
    drop(alive);
    // The cell is whole. One built before it was called for waits here, with
    // both locks closed on this process already, for what it is to run.
    let told;
    let (cwd, does) = match runs {
        Runs::This(command) => (plan.cwd.as_path(), Does::Run(command)),
        Runs::Walls(walls) => (plan.cwd.as_path(), Does::Try(walls)),
        // A request to stop is let through for as long as it waits, and ends
        // it: held back, it would be made of the command that comes next.
        Runs::WhatComes(hears) => match sys::signal::unblock(&sys::STOP_SIGNALS)
            .and_then(|()| crate::ahead::hear(hears))
            .and_then(|heard| sys::signal::block(&sys::STOP_SIGNALS).map(|()| heard))
        {
            Ok(Some(heard)) => {
                let unsaid = UNSAID.lock().map(|mut unsaid| unsaid.take());
                for message in unsaid.ok().flatten().unwrap_or_default() {
                    say(&message);
                }
                told = heard;
                (told.cwd.as_path(), Does::Run(&told.command))
            }
            // The launcher let go of the cell: nothing runs in it.
            Ok(None) => sys::exit_now(0),
            Err(error) => fail(
                news,
                BUILD_FAILED,
                &format!("cannot start the cell: {error}"),
            ),
        },
    };
    // Last, after every step of the building: the launcher itself. A stage
    // the kernel is ending with a launcher that was killed may not have
    // ended yet, and what it holds open says nothing then. This pipe's
    // writing end only the launcher holds, so it ends when the launcher
    // does, and the command never starts after it.
    match sys::other_end_gone(&life) {
        Ok(false) => {}
        Ok(true) => fail(
            news,
            BUILD_FAILED,
            "cannot start the command: the launcher ended before it started",
        ),
        Err(error) => fail(
            news,
            BUILD_FAILED,
            &format!("cannot start the command: {error}"),
        ),
    }
    drop(life);
    // The command starts now, as the launcher measures the building by it.
    // Said before the fork. The pipe closes itself when the command is run:
    // the command inherits nothing of it, while the process about to run it
    // can still say why it could not.
    let mut started = [STARTED; 9];
    started[1..].copy_from_slice(&now().to_le_bytes());
    let _ = news.write_all(&started);
    let a_command = matches!(does, Does::Run(_));
    // Requests to stop are held back over this fork, as they were for the
    // building: the command's process lets them through by itself.
    let payload = match sys::fork() {
        Ok(sys::Fork::Child) => payload(plan, cwd, does, news),
        Ok(sys::Fork::Parent(payload)) => payload,
        Err(error) => fail(
            news,
            BUILD_FAILED,
            &format!("cannot start the command: {}", said_fork(error)),
        ),
    };
    if let Err(error) = sys::signal::unblock(&sys::STOP_SIGNALS) {
        fail(
            news,
            BUILD_FAILED,
            &format!("cannot wait for the command: {error}"),
        );
    }
    let mut report = std::fs::File::from(report);
    let stop = Cell::new(None::<i32>);
    let end = match supervise(
        Counted::ByTheLauncher,
        |signal| {
            let graceful = signal != sys::SIGKILL;
            if graceful {
                stop.set(Some(signal));
                sys::signal::alarm_after(GRACE_SECONDS);
            }
            // Everything in the namespace but this process: the command and all it started.
            let _ = sys::signal::send_to_the_whole_namespace(signal);
            graceful
        },
        || {
            // Take notice of every process that ended. This is PID 1: whatever
            // the command's processes leave behind becomes this process's
            // child, and would stay behind as a zombie for good.
            loop {
                match sys::ended_any()? {
                    Some(sys::Ended { process, exit }) if process == payload => {
                        return Ok(Some(exit));
                    }
                    Some(_) => {}
                    None => return Ok(None),
                }
            }
        },
        // No limit is kept here: the launcher keeps it.
        || false,
        None,
    ) {
        Ok(watched) => watched.end,
        Err(error) => fail(
            news,
            BUILD_FAILED,
            &format!("cannot wait for the command: {error}"),
        ),
    };
    if let sys::Exit::Signal(signal) = end {
        // This process ends by a code, whatever ended the command. Which
        // signal it was is said to the launcher, for the line.
        if a_command {
            let _ = news.write_all(&[ENDED_BY, signal as u8]);
        }
        if stop.get().is_some() {
            let _ = report.write_all(&[signal as u8]);
        }
    }
    // Ending this process makes the kernel end whatever the command left behind.
    sys::exit_now(end.to_code())
}

fn prepare(plan: &Plan, alive: &OwnedFd) -> io::Result<()> {
    if sys::process_id() != 1 {
        return Err(io::Error::other("the cell got no PID namespace of its own"));
    }
    step(Point::MountProc, "mounting /proc", mount_procfs)?;
    // Only now: the kernel lets a process without privileges mount a procfs
    // only where a whole one is in view, and the host's was that one.
    step(
        Point::LetGoOfHostRoot,
        "letting go of the host's root",
        || sys::unmount(c"/.host"),
    )?;
    step(
        Point::RemoveHostRoot,
        "removing the place of the host's root",
        || std::fs::remove_dir(OLD_ROOT),
    )?;
    sys::die_on_parent_death()?;
    // The parent-death signal cannot cover the moment before it was asked
    // for. The pipe can: if the stage process ended in that moment, nobody
    // holds the other end any more.
    if sys::other_end_gone(alive)? {
        return Err(io::Error::other(
            "the launcher ended before the cell started",
        ));
    }
    step(
        Point::OwnSession,
        "starting the cell's own session",
        sys::start_own_session,
    )?;
    // Nothing in the cell may look at this process through `/proc`: neither
    // its files, nor its program, nor its memory. A process of the same user
    // could otherwise open its descriptors as files of its own.
    step(
        Point::Hide,
        "hiding this process from the cell",
        sys::set_undumpable,
    )?;
    lock(plan)
}

/// Mount the cell's own `/proc`: the process table of its PID namespace and
/// nothing of any other.
///
/// The kernel lets a process without privileges mount a procfs only where a
/// procfs is in view already, with nothing mounted over any of it, and only
/// when asked for the same way that one was: read-only if it is, and with its
/// way of updating access times. The host's is still in view here, under the
/// root that waits at `OLD_ROOT`.
fn mount_procfs() -> io::Result<()> {
    let shown = Path::new(OLD_ROOT).join("proc");
    // When nothing is in view under that name, the kernel's answer says so
    // better than this failure to look.
    let asked = sys::mount_flags(&c(&shown)?).unwrap_or(0);
    sys::mount(
        Some(c"proc"),
        c"/proc",
        Some(c"proc"),
        sys::MS_NOSUID | sys::MS_NODEV | sys::MS_NOEXEC | asked,
        None,
    )
    .map_err(said_procfs)
}

/// Say why the kernel would not mount the cell's `/proc`, when the host's
/// `/proc` is what stands in the way.
fn said_procfs(error: io::Error) -> io::Error {
    if error.raw_os_error() != Some(sys::EPERM) {
        return error;
    }
    let table = std::fs::read_to_string(Path::new(OLD_ROOT).join("proc/self/mountinfo"));
    let prefix = format!("{OLD_ROOT}/proc/");
    let over: Vec<String> = table
        .iter()
        .flat_map(|table| table.lines())
        .filter_map(|line| line.split_whitespace().nth(4))
        .filter_map(|point| point.strip_prefix(&prefix))
        .map(|under| format!("{PROC}/{under}"))
        .collect();
    if over.is_empty() {
        return error;
    }
    io::Error::other(format!(
        "{error}. The host's /proc has sub-mounts over it ({}), and this kernel lets a \
         process without privileges mount a /proc of its own only where a whole one is \
         in view. Start the container with --security-opt systempaths=unconfined, or \
         run rSandBox where /proc is whole",
        over.join(", ")
    ))
}

/// What to do about a system that forbids programs without privileges the
/// namespaces a cell is made of.
fn said_namespaces(error: &io::Error) -> String {
    let apparmor =
        crate::platform::util::read_line("/proc/sys/kernel/apparmor_restrict_unprivileged_userns")
            .is_some_and(|value| value == "1");
    if apparmor {
        format!(
            "{error}. This system does not let the user create namespaces: its AppArmor \
             lets only programs with a profile do it \
             (kernel.apparmor_restrict_unprivileged_userns is 1). Give this program the \
             profile it prints: `rsandbox apparmor | sudo tee /etc/apparmor.d/rsandbox`, \
             then `sudo apparmor_parser -r /etc/apparmor.d/rsandbox`"
        )
    } else {
        format!(
            "{error}. This system does not let the user create namespaces: look at \
             kernel.unprivileged_userns_clone, or at an AppArmor restriction as on \
             Ubuntu 24.04"
        )
    }
}

/// Close both locks on this process and on everything it will start.
fn lock(plan: &Plan) -> io::Result<()> {
    sys::set_no_new_privs()?;
    if !plan.unlocked.off(Lock::Landlock) {
        // A kernel without Landlock leaves the first lock alone. That is said
        // once, here, where whoever started the cell reads it.
        if sys::landlock::abi().is_none() {
            say(
                "this kernel has no Landlock. The cell has one lock, not two; rsandbox doctor \
                 says what the kernel allows",
            );
        }
        step(Point::Landlock, "closing the Landlock lock", || {
            landlock(plan)
        })?;
    }
    if !plan.unlocked.off(Lock::Seccomp) {
        step(Point::Seccomp, "closing the seccomp lock", || {
            let program = sys::seccomp::cell_program(filter_network(plan), &plan.calls)
                .ok_or_else(|| {
                    io::Error::other("rSandBox has no system-call table for this machine")
                })?;
            sys::seccomp::install(&program)
        })?;
    }
    Ok(())
}

/// What the system-call filter of a cell allows of the network.
fn filter_network(plan: &Plan) -> sys::seccomp::Network {
    match &plan.network {
        None => sys::seccomp::Network::Own,
        Some(network) => sys::seccomp::Network::Shared {
            udp: network.udp,
            listen: !network.listen.is_empty(),
        },
    }
}

/// The SHA-256 of the filter the cell's command will run under, as the
/// kernel takes it: the same program `lock` installs. `None` where the lock
/// is taken off, or rSandBox has no table for this machine.
fn filter_digest(plan: &Plan) -> Option<String> {
    use sha2::{Digest, Sha256};
    if plan.unlocked.off(Lock::Seccomp) {
        return None;
    }
    let program = sys::seccomp::cell_program(filter_network(plan), &plan.calls)?;
    let digest = Sha256::digest(sys::seccomp::bytes_of(&program));
    Some(digest.iter().map(|byte| format!("{byte:02x}")).collect())
}

/// The second lock: allow exactly the granted rights, whatever the mounts say.
fn landlock(plan: &Plan) -> io::Result<()> {
    use sys::landlock as lock;
    // A kernel without Landlock leaves the first lock alone; doctor says so.
    let Some(abi) = lock::abi() else {
        return Ok(());
    };
    let later = |right: u64, since: u32| if abi >= since { right } else { 0 };
    let file_read = lock::EXECUTE | lock::READ_FILE;
    let file_write = lock::WRITE_FILE | later(lock::TRUNCATE, 3);
    let dir_read = file_read | lock::READ_DIR;
    // Since the ninth version of the ABI, the kernel closes the pathname Unix
    // sockets of a place: the right goes with writing, so that a directory
    // granted read-only has none, and a socket granted by itself is talked to.
    let resolve = later(lock::RESOLVE_UNIX, 9);
    // Everything a writable place may make is named here: a right the ruleset
    // does not name is restricted nowhere, not even in a read-only grant.
    let dir_write = file_write
        | lock::REMOVE_DIR
        | lock::REMOVE_FILE
        | lock::MAKE_DIR
        | lock::MAKE_REG
        | lock::MAKE_SYM
        | lock::MAKE_SOCK
        | lock::MAKE_FIFO
        | later(lock::REFER, 2)
        | resolve;
    let scope = later(lock::SCOPE_ABSTRACT_SOCKETS | lock::SCOPE_SIGNALS, 6);
    // Device files may never be made anywhere: the two rights are handled,
    // and no rule grants them.
    let handled =
        dir_read | dir_write | lock::MAKE_CHAR | lock::MAKE_BLOCK | later(lock::IOCTL_DEV, 5);
    // The network of the host, where it is shared, is held to TCP ports by
    // rule. Binding is always held: a socket that was bound may listen. The
    // right to connect is named unless every port is granted, for a right the
    // ruleset does not name is restricted nowhere, and that is what a grant
    // of the whole network means.
    let (net_handled, network) = match &plan.network {
        Some(network) => {
            let connect = if network.any_port {
                0
            } else {
                lock::NET_CONNECT_TCP
            };
            (lock::NET_BIND_TCP | connect, Some(network))
        }
        None => (0, None),
    };
    let ruleset = lock::Ruleset::new(abi, handled, net_handled, scope)?;
    // A rule that cannot be added names the place or the port it was for.
    let allow = |path: &Path, rights: u64| {
        ruleset.allow(&c(path)?, rights).map_err(|error| {
            io::Error::other(format!("Landlock, for '{}': {error}", path.display()))
        })
    };
    let allow_port = |port: u16, right: u64, what: &str| {
        ruleset.allow_port(port, right).map_err(|error| {
            io::Error::other(format!("Landlock, for {what} on port {port}: {error}"))
        })
    };

    // The skeleton may be crossed and listed: it holds nothing but the grants.
    allow(Path::new("/"), lock::EXECUTE | lock::READ_DIR)?;
    // Executing `/proc/self/exe` is how many a program starts itself again.
    allow(Path::new(PROC), dir_read)?;
    for grant in &plan.grants {
        let (read, write) = if grant.directory {
            (dir_read, dir_write)
        } else {
            (file_read, file_write)
        };
        let rights = if grant.writable { read | write } else { read };
        // A device file granted for writing may also be commanded; one
        // granted read-only is opened for reading and takes no command.
        let commands = if grant.writable && grant.device {
            later(lock::IOCTL_DEV, 5)
        } else {
            0
        };
        // A socket granted by itself is granted to be talked to.
        let talked = if grant.socket { resolve } else { 0 };
        allow(&grant.target, rights | commands | talked)?;
    }
    for dir in &plan.tmpfs {
        allow(dir, dir_read | dir_write)?;
    }
    if plan.dev {
        let devices = file_read | file_write | later(lock::IOCTL_DEV, 5);
        for name in DEVICES {
            allow(&Path::new("/dev").join(name), devices)?;
        }
        let scratch = dir_read | dir_write | later(lock::IOCTL_DEV, 5);
        allow(Path::new("/dev/pts"), scratch)?;
        allow(Path::new("/dev/shm"), scratch)?;
    }
    if let Some(network) = network {
        for port in &network.listen {
            allow_port(*port, lock::NET_BIND_TCP, "listening")?;
        }
        for port in &network.connect {
            allow_port(*port, lock::NET_CONNECT_TCP, "connecting")?;
        }
    }
    ruleset.restrict()
}

/// Forked from `init`: become the command, or try the walls in its place.
/// Never returns.
fn payload(plan: &Plan, cwd: &Path, does: Does<'_>, news: &mut std::fs::File) -> ! {
    let directory =
        test_point(Point::CommandDirectory).and_then(|()| std::env::set_current_dir(cwd));
    if let Err(error) = directory {
        fail(
            news,
            BUILD_FAILED,
            &format!(
                "--cwd '{}' is not a directory inside the cell: {error}",
                cwd.display()
            ),
        );
    }
    // Nobody has a capability in a cell. The `exec` below takes them from
    // anyone but root, and from root too with none left to give.
    let ready = test_point(Point::Capabilities)
        .and_then(|()| sys::drop_capability_bounds())
        .and_then(|()| test_point(Point::ProcessLimit))
        .and_then(|()| limit_processes(plan))
        .and_then(|()| test_point(Point::CloseInherited))
        // Close everything but the standard streams: nothing of the launcher's
        // crosses into the cell.
        .and_then(|()| close_inherited(news))
        // What a shell hands a program: no signal handled or held back, and a
        // pipe that is broken ending the write instead of the program. A
        // request to stop that waited since the fork ends this process here,
        // and the command never starts. This process stays hidden, as `init`
        // is: such an end dumps no core, which would hold what the launcher
        // held. The `exec` makes an ordinary process of it.
        .and_then(|()| test_point(Point::Signals))
        .and_then(|()| {
            sys::SUPERVISOR_SIGNALS
                .iter()
                .chain(&[sys::SIGPIPE])
                .try_for_each(|signal| sys::signal::set_default(*signal))
        })
        .and_then(|()| sys::signal::unblock_all());
    if let Err(error) = ready {
        fail(
            news,
            BUILD_FAILED,
            &format!("cannot prepare the command: {error}"),
        );
    }
    let command = match does {
        Does::Run(command) => command,
        // With more than a command has: the rights over the cell's own
        // namespaces are taken away by the `exec`, and there is none here. A
        // wall that holds against this process holds against a command.
        Does::Try(walls) => {
            let mut found = vec![FOUND];
            found.extend(walls.try_each(plan));
            let _ = news.write_all(&found);
            sys::exit_now(0)
        }
    };
    let (program, arguments) = (&command[0], &command[1..]);
    if let Err(error) = test_point(Point::Find) {
        fail(news, BUILD_FAILED, &error.to_string());
    }
    let program = match find(program, &plan.env) {
        Ok(program) => program,
        Err(error) => fail(news, NOT_FOUND, &error.to_string()),
    };
    // On success this process is gone; on failure the error says why.
    let error = std::process::Command::new(&program)
        .args(arguments)
        .env_clear()
        .envs(plan.env.iter().map(|(key, value)| (key, value)))
        .exec();
    // A program that is there and still "not found" lacks what it needs to
    // start: the loader and the libraries it is linked against, which are in
    // the cell only when they are granted.
    let lacks_starter =
        error.kind() == io::ErrorKind::NotFound && std::fs::symlink_metadata(&program).is_ok();
    let help = if lacks_starter {
        "The program is there, but what it needs to start is not: a program \
         linked against shared libraries needs the loader and those libraries, \
         and they must be in a granted path"
    } else {
        "The command must be inside one of the granted paths"
    };
    fail(
        news,
        NOT_FOUND,
        &format!("cannot run '{}': {error}. {help}", program.display()),
    )
}

/// Limit the command and all it starts to `plan.max_processes` processes,
/// threads counting as processes. Zero leaves it to the system.
///
/// The kernel counts every process that is charged to the cell's user
/// namespace, and of those there are two more than the command's: the cell's
/// `init`, and the launcher's stage process, which entered the namespace to
/// build the cell and is charged for as long as it lives, which is as long as
/// the cell does. So the number is raised by two.
fn limit_processes(plan: &Plan) -> io::Result<()> {
    if plan.max_processes == 0 {
        return Ok(());
    }
    sys::set_max_processes(plan.max_processes.saturating_add(2)).map_err(|error| {
        io::Error::other(format!(
            "cannot limit the command to {} processes: {error}",
            plan.max_processes
        ))
    })
}

/// Close everything but the standard streams: nothing of the launcher's
/// crosses into the cell. The pipe to the launcher stays open until the
/// command is run, and closes itself then: the command inherits nothing of
/// it, while the process about to run the command can still say why it
/// could not.
fn close_inherited(kept: &std::fs::File) -> io::Result<()> {
    let kept = kept.as_raw_fd();
    let mut inherited = Vec::new();
    for entry in std::fs::read_dir("/proc/self/fd")? {
        let entry = entry?;
        if let Ok(number) = entry.file_name().to_string_lossy().parse::<i32>() {
            if number > 2 && number != kept {
                inherited.push(number);
            }
        }
    }
    // The listing itself is closed by now, so no number is in use twice.
    for number in inherited {
        let _ = sys::close(number);
    }
    Ok(())
}

/// The program to run: the path as given, or the first match in the cell's own
/// `PATH`. An empty entry of `PATH` is passed over: the current directory is
/// not searched.
fn find(command: &OsStr, env: &[(String, String)]) -> io::Result<PathBuf> {
    let name = command.to_string_lossy();
    if command.as_encoded_bytes().contains(&b'/') {
        return Ok(PathBuf::from(command));
    }
    let Some((_, path)) = env.iter().rev().find(|(key, _)| key == "PATH") else {
        return Err(io::Error::other(format!(
            "'{name}' is not a path, and the cell has no PATH: \
             give --env PATH=... or the full path"
        )));
    };
    path.split(':')
        .filter(|dir| !dir.is_empty())
        .map(|dir| Path::new(dir).join(command))
        .find(|candidate| executable(candidate))
        .map_or_else(
            || {
                Err(io::Error::other(format!(
                    "'{name}' was not found in the cell's PATH. \
                     The program must be inside one of the granted paths"
                )))
            },
            Ok,
        )
}

fn executable(path: &Path) -> bool {
    std::fs::metadata(path)
        .is_ok_and(|info| info.is_file() && info.permissions().mode() & 0o111 != 0)
}

/// What a cell that was built before it was called for has to say on the error
/// output, kept until it is called: `None` in any other. One that is never
/// called says nothing, and the cell that is built in its place says it.
static UNSAID: Mutex<Option<Vec<String>>> = Mutex::new(None);

/// Say `message` on the error output, for whoever started the cell.
fn say(message: &str) {
    let mut unsaid = UNSAID.lock().unwrap_or_else(PoisonError::into_inner);
    match unsaid.as_mut() {
        Some(unsaid) => unsaid.push(message.to_string()),
        None => eprintln!("rsandbox: {message}"),
    }
}

/// Give up, from a process of the chain: say why on the launcher's pipe, for
/// the line about the cell; say it on the error output, for whoever reads
/// that; and end with `code`. Never returns.
fn fail(news: &mut std::fs::File, code: i32, message: &str) -> ! {
    let mut said = vec![FAILED];
    let most = message.len().min(SAID_AT_MOST);
    said.extend_from_slice(&message.as_bytes()[..most]);
    let _ = news.write_all(&said);
    say(message);
    sys::exit_now(code)
}

/// Enter every namespace there is, in one call, so that the new user namespace owns the rest.
///
/// Where the network of the host is granted, the network namespace is the one
/// not entered: a process without privileges has no other way to reach it than
/// to stay in it, and the grants then say what may be done there. The cell has
/// no right over that network: its capabilities are over its own namespaces.
fn enter_namespaces(network: bool) -> io::Result<()> {
    let mut core = sys::CLONE_NEWUSER
        | sys::CLONE_NEWNS
        | sys::CLONE_NEWPID
        | sys::CLONE_NEWIPC
        | sys::CLONE_NEWUTS;
    if !network {
        core |= sys::CLONE_NEWNET;
    }
    // Older kernels do not know every flag. Fewer namespaces is a weaker cell,
    // but these two only hide, they do not confine.
    let mut refused = io::Error::other("the kernel refused every set of namespaces");
    for flags in [
        core | sys::CLONE_NEWCGROUP | sys::CLONE_NEWTIME,
        core | sys::CLONE_NEWCGROUP,
        core,
    ] {
        match sys::unshare(flags) {
            Ok(()) => return Ok(()),
            Err(error) if error.raw_os_error() == Some(sys::EINVAL) => refused = error,
            // Anything else, such as "not permitted", no smaller set will cure.
            Err(error) => {
                refused = error;
                break;
            }
        }
    }
    if refused.raw_os_error() == Some(sys::EPERM) {
        return Err(io::Error::other(said_namespaces(&refused)));
    }
    if refused.raw_os_error() == Some(sys::ENOSPC) {
        return Err(io::Error::other(said_quota(&refused)));
    }
    Err(refused)
}

/// What to do when this user has as many namespaces at once as the kernel
/// allows. It is read where it happens, in the kernel's own table.
fn said_quota(error: &io::Error) -> String {
    let limit = crate::platform::util::read_line("/proc/sys/user/max_user_namespaces")
        .and_then(|line| line.parse::<u64>().ok());
    let what_to_do = "start fewer cells at once, or have an administrator raise the limits under \
                      /proc/sys/user; rsandbox doctor says which one binds";
    match limit {
        Some(limit) => format!(
            "{error}. This user has as many namespaces at once as the kernel allows, and every \
             cell is one of each kind: user.max_user_namespaces is {limit}, so about {limit} \
             cells can be alive at once for this user. {what_to_do}"
        ),
        None => format!(
            "{error}. This user has as many namespaces at once as the kernel allows, and every \
             cell is one of each kind. {what_to_do}"
        ),
    }
}

/// Give the cell's root the launcher's own user and group, and nobody else.
///
/// The IDs come from before the namespace was entered: inside it, until the
/// map exists, `getuid` answers the overflow ID.
fn map_ids(uid: u32, gid: u32) -> io::Result<()> {
    write("/proc/self/setgroups", "deny")?;
    write("/proc/self/uid_map", &format!("{uid} {uid} 1"))?;
    write("/proc/self/gid_map", &format!("{gid} {gid} 1"))
}

fn write(path: &str, text: &str) -> io::Result<()> {
    std::fs::write(path, text).map_err(|error| said_mapping(path, &error))
}

/// What a write of a map that failed says. Where the kernel refused it, the
/// namespace was made but this user may not use it, as Ubuntu's AppArmor
/// does to a program without a profile, and the sentence says what to do.
/// The check is made here, on the kernel's own error: once the error is put
/// in a sentence its number is gone.
fn said_mapping(path: &str, error: &io::Error) -> io::Error {
    let said = io::Error::other(format!("cannot write {path}: {error}"));
    if matches!(error.raw_os_error(), Some(sys::EPERM) | Some(sys::EACCES)) {
        io::Error::other(said_namespaces(&said))
    } else {
        said
    }
}

/// End this process when `parent` ends, unless that already happened.
fn die_with(parent: sys::Process) -> io::Result<()> {
    // The kernel drops such a request whenever credentials change, so it comes last.
    sys::die_on_parent_death()?;
    if sys::parent_process_id() != parent {
        return Err(io::Error::other(
            "the launcher ended before the cell was built",
        ));
    }
    Ok(())
}

/// Build the cell's root and make it this process's own. Nothing here reaches the host.
///
/// The supplementary groups stay: the kernel only lets an unprivileged process
/// write a group map after `setgroups` is switched off for good, so they cannot
/// be dropped. They apply only to what the cell can see, which is the grants.
fn build(plan: &mut Plan, launcher: sys::Process) -> io::Result<()> {
    let (uid, gid) = (sys::real_uid(), sys::real_gid());
    step(Point::Namespaces, "entering the namespaces", || {
        enter_namespaces(plan.network.is_some())
    })?;
    step(Point::MapIds, "mapping the launcher's user", || {
        map_ids(uid, gid)
    })?;
    // The cell's name is its own from here on: what a program in it says of
    // itself can be joined to its record by it, and the host's name is not
    // in it to be read.
    step(Point::Hostname, "naming the cell", || {
        let name = CString::new(plan.id.as_bytes())?;
        sys::set_hostname(&name)
    })?;
    step(
        Point::LinkToLauncher,
        "arming the link to the launcher",
        || die_with(launcher),
    )?;
    // From here on, every mount stays inside this namespace.
    step(
        Point::MountsPrivate,
        "making mounts private",
        sys::make_mounts_private,
    )?;
    // From now on every path the cell is given is held, and nothing that
    // comes into its place makes any difference.
    step(Point::OpenGrants, "opening the grants", || plan.pin())?;
    // A network of the cell's own has a loopback, and it is down until told.
    if plan.network.is_none() {
        step(
            Point::Loopback,
            "bringing up the cell's loopback",
            sys::loopback_up,
        )?;
    }
    // The gate listens on the cell's own loopback, which only programs of the
    // cell can reach. Its listeners are made here, in the cell's network
    // namespace, and handed to the launcher, which stays outside it.
    step(Point::Gate, "opening the gate", || match &mut plan.gate {
        Some(gate) => gate.open_in_the_stage(),
        None => Ok(()),
    })?;
    if let Some(gate) = &mut plan.gate {
        gate.let_go_in_the_stage();
    }

    let anchor = c(&plan.anchor)?;
    step(Point::EmptyRoot, "creating the empty root", || {
        sys::mount(
            Some(c"tmpfs"),
            &anchor,
            Some(c"tmpfs"),
            sys::MS_NOSUID | sys::MS_NODEV,
            Some(c"mode=0755,size=16m"),
        )
    })?;
    // The old root waits at OLD_ROOT until the cell's /proc is mounted; /proc
    // is an empty directory until then.
    let parked = inside(&plan.anchor, Path::new(OLD_ROOT));
    step(
        Point::RoomForHostRoot,
        "making room for the host's root",
        || std::fs::create_dir(&parked),
    )?;
    step(Point::RoomForProc, "making room for /proc", || {
        std::fs::create_dir(inside(&plan.anchor, Path::new(PROC)))
    })?;
    step(Point::ChangeRoot, "changing root", || {
        sys::pivot_root(&anchor, &c(&parked)?)
    })?;
    if let Err(error) = std::env::set_current_dir("/") {
        return Err(io::Error::other(format!("entering the cell: {error}")));
    }
    // From within the cell: wherever a grant is attached, no path on the way
    // to it can lead out of it.
    step(Point::Attach, "attaching the grants", || attach(plan))
}

/// Make one step of a cell's construction. A test is asked first, so that it
/// stops the cell before the step or holds it there, and the step's own
/// failure says which step it was.
fn step<T>(at: Point, what: &str, make: impl FnOnce() -> io::Result<T>) -> io::Result<T> {
    test_point(at)
        .and_then(|()| make())
        .map_err(|error| io::Error::other(format!("{what}: {error}")))
}

/// Fill the empty root with the grants. The host's root waits at `OLD_ROOT`
/// meanwhile, and is let go of once the cell's `/proc` is mounted.
fn attach(plan: &Plan) -> io::Result<()> {
    for alias in &plan.aliases {
        std::os::unix::fs::symlink(&alias.target, &alias.name).map_err(|error| {
            io::Error::other(format!(
                "cannot link '{}' to '{}': {error}",
                alias.name.display(),
                alias.target.display()
            ))
        })?;
    }
    let mut dead: Option<DeadFile> = None;
    for placed in plan.placements() {
        match placed {
            Placed::Grant(grant) => {
                attach_grant(plan, grant)?;
                // Read-only closes files. A socket is no file to be written,
                // and is closed apart.
                if grant.directory && !grant.writable {
                    close_sockets(plan, grant, &mut dead).map_err(|error| {
                        io::Error::other(format!(
                            "cannot close the sockets in '{}': {error}",
                            grant.target.display()
                        ))
                    })?;
                }
            }
            Placed::Tmpfs(dir) => memory_backed(dir, plan.tmpfs_size).map_err(|error| {
                io::Error::other(format!(
                    "cannot mount a tmpfs on '{}': {error}",
                    dir.display()
                ))
            })?,
        }
    }
    // The mounts keep the file; the root is not to hold it.
    if let Some(dead) = &dead {
        std::fs::remove_file(&dead.0).map_err(|error| {
            io::Error::other(format!(
                "cannot remove the file that closed sockets, '{}': {error}",
                dead.0.display()
            ))
        })?;
    }
    if plan.dev {
        devices(plan)
            .map_err(|error| io::Error::other(format!("cannot give the cell its /dev: {error}")))?;
    }
    Ok(())
}

/// An empty file of the cell's own, to be mounted over a socket. Made when
/// first needed; gone from the root when the attaching is done.
struct DeadFile(PathBuf);

impl DeadFile {
    fn make() -> io::Result<Self> {
        let path = PathBuf::from(CLOSED);
        std::fs::write(&path, [])?;
        Ok(Self(path))
    }
}

/// Close the far-reaching sockets that are in a directory granted read-only:
/// an empty file is mounted over each.
///
/// A socket the cell must reach is granted by itself, and its mount takes the
/// socket's place: such a socket is not closed first. Nothing may be mounted
/// over a closing mount, for the kernel would not let the file go that the
/// closing mounts are made from: a file with a mount on its dentry is busy
/// until that mount is gone.
///
/// Since the ninth version of the Landlock ABI the kernel closes every socket
/// in such a directory, and this is only what is the same on every kernel.
/// A link is not followed: it leads where it leads, and the kernel's lock or
/// the list decides there.
fn close_sockets(plan: &Plan, grant: &Resolved, dead: &mut Option<DeadFile>) -> io::Result<()> {
    use std::os::unix::fs::FileTypeExt;
    for name in SOCKETS {
        let target = grant.target.join(name);
        if plan.grants.iter().any(|other| other.target == target) {
            continue;
        }
        let held = match std::fs::symlink_metadata(&target) {
            Ok(held) => held,
            // Not there, or not to be reached by this user: nothing to close.
            Err(error)
                if [sys::ENOENT, sys::ENOTDIR, sys::ELOOP, sys::EACCES]
                    .contains(&error.raw_os_error().unwrap_or(0)) =>
            {
                continue;
            }
            Err(error) => {
                return Err(io::Error::other(format!(
                    "looking at '{}': {error}",
                    target.display()
                )));
            }
        };
        if !held.file_type().is_socket() {
            continue;
        }
        let dead = match dead {
            Some(dead) => dead,
            None => dead.insert(DeadFile::make()?),
        };
        sys::mount(Some(&c(&dead.0)?), &c(&target)?, None, sys::MS_BIND, None)?;
        lock_one_mount(
            &c(&target)?,
            sys::MOUNT_NOSUID | sys::MOUNT_NODEV | sys::MOUNT_RDONLY,
            false,
        )?;
    }
    Ok(())
}

/// What is mounted into the cell's root: a grant from the host, or an empty
/// directory of the cell's own.
#[derive(Debug, Clone, Copy)]
enum Placed<'a> {
    Grant(&'a Resolved),
    Tmpfs(&'a Path),
}

impl<'a> Placed<'a> {
    /// Where it is mounted.
    fn path(self) -> &'a Path {
        match self {
            Placed::Grant(grant) => &grant.target,
            Placed::Tmpfs(dir) => dir,
        }
    }
}

fn attach_grant(plan: &Plan, grant: &Resolved) -> io::Result<()> {
    let name = grant.target.display().to_string();
    let context = |error: io::Error| io::Error::other(format!("cannot attach '{name}': {error}"));
    mountpoint(grant, &grant.target).map_err(context)?;
    // From what the launcher opened, not from the path again: nothing put in
    // the path's place since makes any difference.
    let Some(opened) = &grant.opened else {
        return Err(context(io::Error::other(
            "the grant was let go of too soon",
        )));
    };
    let source = descriptor_path(opened)?;
    let target = c(&grant.target)?;
    // A directory may hold mounts of the host, as `/usr` does on some
    // systems. The kernel refuses to hide those behind a grant, so they
    // come along, and the lock below takes all of them at once.
    let bind = if grant.directory {
        sys::MS_BIND | sys::MS_REC
    } else {
        sys::MS_BIND
    };
    sys::mount(Some(&source), &target, None, bind, None).map_err(context)?;
    let read_only = !grant.writable && !plan.unlocked.off(Lock::Mounts);
    // A directory may hold device files that the grant did not name: they
    // stay inert. One device file granted by itself is the grant, and works.
    let no_devices = if grant.device { 0 } else { sys::MOUNT_NODEV };
    let attributes = sys::MOUNT_NOSUID | no_devices | if read_only { sys::MOUNT_RDONLY } else { 0 };
    match sys::set_mount_attributes(&target, attributes, grant.directory) {
        Err(error) if error.raw_os_error() == Some(sys::ENOSYS) => {
            lock_one_mount(&target, attributes, grant.directory && grant.submounts)
                .map_err(context)?;
        }
        locked => locked.map_err(context)?,
    }
    Ok(())
}

/// The device files, the pseudo-terminals and the shared memory of the cell.
fn devices(plan: &Plan) -> io::Result<()> {
    let dev = Path::new("/dev");
    directory(dev)?;
    for (name, opened) in DEVICES.iter().zip(&plan.devices) {
        // A host without the device gives none.
        let Some(opened) = opened else {
            continue;
        };
        let target = dev.join(name);
        std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&target)
            .map(drop)
            .or_else(|error| match error.kind() {
                io::ErrorKind::AlreadyExists => Ok(()),
                _ => Err(error),
            })?;
        let source = descriptor_path(opened)?;
        let target = c(&target)?;
        sys::mount(Some(&source), &target, None, sys::MS_BIND, None)?;
        sys::mount(
            None,
            &target,
            None,
            sys::MS_BIND | sys::MS_REMOUNT | sys::MS_NOSUID | sys::MS_NOEXEC,
            None,
        )?;
    }
    // Pseudo-terminals of the cell's own.
    let pts = dev.join("pts");
    directory(&pts)?;
    sys::mount(
        Some(c"devpts"),
        &c(&pts)?,
        Some(c"devpts"),
        sys::MS_NOSUID | sys::MS_NOEXEC,
        Some(c"newinstance,ptmxmode=0666,mode=0620"),
    )?;
    std::os::unix::fs::symlink("pts/ptmx", dev.join("ptmx"))?;
    std::os::unix::fs::symlink("/proc/self/fd", dev.join("fd"))?;
    for (name, target) in [("stdin", "0"), ("stdout", "1"), ("stderr", "2")] {
        std::os::unix::fs::symlink(format!("/proc/self/fd/{target}"), dev.join(name))?;
    }
    // The shared memory programs expect, of the cell's own.
    memory_backed(&dev.join("shm"), TMPFS_SIZE)
}

/// The most a tmpfs of a cell holds where `--tmpfs-size` does not say: 64
/// MiB. What it holds is memory; in a cell with `--memory` it counts toward
/// that limit.
pub(crate) const TMPFS_SIZE: u64 = 64 << 20;

/// Mount a tmpfs of at most `size` bytes on `dir`, making the directory when
/// the cell lacks it.
fn memory_backed(dir: &Path, size: u64) -> io::Result<()> {
    directory(dir)?;
    let options = CString::new(format!("mode=1777,size={size}"))
        .map_err(|error| io::Error::other(error.to_string()))?;
    sys::mount(
        Some(c"tmpfs"),
        &c(dir)?,
        Some(c"tmpfs"),
        sys::MS_NOSUID | sys::MS_NODEV,
        Some(&options),
    )
}

/// For kernels before Linux 5.12: lock the one mount. Whatever the host has
/// mounted under a read-only grant would stay writable, so that is refused.
fn lock_one_mount(target: &CStr, attributes: u64, submounts: bool) -> io::Result<()> {
    if attributes & sys::MOUNT_RDONLY != 0 && submounts {
        return Err(io::Error::other(
            "the host has mounted something under it, and locking all of that read-only needs Linux 5.12",
        ));
    }
    let read_only = if attributes & sys::MOUNT_RDONLY == 0 {
        0
    } else {
        sys::MS_RDONLY
    };
    let no_devices = if attributes & sys::MOUNT_NODEV == 0 {
        0
    } else {
        sys::MS_NODEV
    };
    sys::mount(
        None,
        target,
        None,
        sys::MS_BIND | sys::MS_REMOUNT | sys::MS_NOSUID | no_devices | read_only,
        None,
    )
}

/// Make sure the mount point of a grant is there. Every directory on the way
/// to it has to be one of the cell, made here or granted: a link of the host
/// is not followed, so it cannot lead where the cell does not hold.
fn mountpoint(grant: &Resolved, target: &Path) -> io::Result<()> {
    let parts = parts(target);
    let Some((last, parents)) = parts.split_last() else {
        return Ok(());
    };
    let mut open = sys::open_root()?;
    let mut so_far = PathBuf::from("/");
    for part in parents {
        so_far.push(part);
        open = directory_under(&open, part, &so_far)?;
    }
    so_far.push(last);
    if grant.directory {
        directory_under(&open, last, &so_far)?;
    } else {
        file_under(&open, last, &so_far)?;
    }
    Ok(())
}

/// The names on an absolute path, the root left out.
fn parts(path: &Path) -> Vec<&OsStr> {
    path.components()
        .filter_map(|part| match part {
            Component::Normal(name) => Some(name),
            _ => None,
        })
        .collect()
}

/// Make sure `path` is a directory of the cell, making what is missing on the way.
fn directory(path: &Path) -> io::Result<()> {
    let mut open = sys::open_root()?;
    let mut so_far = PathBuf::from("/");
    for part in parts(path) {
        so_far.push(part);
        open = directory_under(&open, part, &so_far)?;
    }
    Ok(())
}

/// Whether the kernel answered `error` with `code`.
fn is(error: &io::Error, code: i32) -> bool {
    error.raw_os_error() == Some(code)
}

/// Why a mount point could not be made: it is not on the host, and where it
/// should come is closed to the cell or to this user.
fn cannot_be_made(path: &Path, error: &io::Error) -> io::Error {
    if is(error, sys::EROFS) {
        io::Error::other(format!(
            "there is no '{}' on the host, and it cannot be made inside a read-only grant",
            path.display()
        ))
    } else {
        io::Error::other(format!(
            "there is no '{}' on the host, and this user may not make it",
            path.display()
        ))
    }
}

/// Open the directory `name` under `open`, making it when it is not there.
/// `path` is its full name, for a message.
fn directory_under(open: &OwnedFd, name: &OsStr, path: &Path) -> io::Result<OwnedFd> {
    let name = c(Path::new(name))?;
    let said = |error: io::Error| {
        if is(&error, sys::ELOOP)
            || (is(&error, sys::ENOTDIR) && sys::link_at(open, &name).is_ok_and(|link| link))
        {
            io::Error::other(format!(
                "a link is in the way: '{}' leads elsewhere on the host. Grant the path it leads to",
                path.display()
            ))
        } else if is(&error, sys::ENOTDIR) {
            io::Error::other(format!(
                "a file is in the way: '{}' is not a directory",
                path.display()
            ))
        } else {
            io::Error::other(format!("'{}': {error}", path.display()))
        }
    };
    match sys::open_directory_at(open, &name) {
        Ok(opened) => Ok(opened),
        Err(missing) if is(&missing, sys::ENOENT) => {
            sys::make_directory_at(open, &name).map_err(|error| {
                if is(&error, sys::EROFS) || is(&error, sys::EACCES) {
                    cannot_be_made(path, &error)
                } else {
                    said(error)
                }
            })?;
            sys::open_directory_at(open, &name).map_err(said)
        }
        Err(other) => Err(said(other)),
    }
}

/// Make sure a file `name` is under `open`, an empty one when there was
/// none: a grant that is one file is mounted over it. What is there may be
/// any file: a socket that is granted by itself is mounted over the socket.
fn file_under(open: &OwnedFd, name: &OsStr, path: &Path) -> io::Result<()> {
    let name = c(Path::new(name))?;
    match sys::make_file_at(open, &name) {
        Ok(()) => Ok(()),
        // A link, or a directory, is where the file should go: over either a
        // file cannot be mounted.
        Err(error) if is(&error, sys::EEXIST) => {
            if sys::mountable_at(open, &name)? {
                Ok(())
            } else {
                Err(io::Error::other(format!(
                    "a directory or a link is where the file should go: '{}'",
                    path.display()
                )))
            }
        }
        Err(error) if is(&error, sys::EROFS) || is(&error, sys::EACCES) => {
            Err(cannot_be_made(path, &error))
        }
        Err(error) => Err(io::Error::other(format!("'{}': {error}", path.display()))),
    }
}

/// Where a descriptor of this process is a path: in the host's process
/// table, which waits under the root that is parked at `OLD_ROOT`. A mount
/// is made from there.
fn descriptor_path(opened: &OwnedFd) -> io::Result<CString> {
    c(&Path::new(OLD_ROOT)
        .join("proc/self/fd")
        .join(opened.as_raw_fd().to_string()))
}

/// The path `path` names inside a root mounted at `root`.
fn inside(root: &Path, path: &Path) -> PathBuf {
    let mut result = root.to_path_buf();
    for part in path.components() {
        if let Component::Normal(name) = part {
            result.push(name);
        }
    }
    result
}

/// A path for the kernel: no interior NUL byte.
fn c(path: &Path) -> io::Result<CString> {
    CString::new(path.as_os_str().as_bytes())
        .map_err(|_| io::Error::other("a path holds a NUL byte"))
}

/// A spec made ready: every host path resolved, the grants in mount order.
#[derive(Debug)]
pub(crate) struct Plan {
    pub(crate) grants: Vec<Resolved>,
    aliases: Vec<Alias>,
    /// The host directory the root is built over.
    anchor: PathBuf,
    /// The same, when rSandBox had to create it and must remove it afterwards.
    owned_anchor: Option<PathBuf>,
    /// What the stage opened of the device files, in the order of [`DEVICES`].
    /// Empty without device files; a host without a device leaves a gap.
    devices: Vec<Option<OwnedFd>>,
    pub(crate) tmpfs: Vec<PathBuf>,
    /// The most each tmpfs holds, in bytes.
    tmpfs_size: u64,
    env: Vec<(String, String)>,
    cwd: PathBuf,
    dev: bool,
    /// The groups of system calls opened beside those of every cell.
    calls: Vec<sys::seccomp::Group>,
    max_processes: u64,
    /// The locks a test took off.
    unlocked: Unlocks,
    /// The network of the host, shared; `None` for one of the cell's own.
    pub(crate) network: Option<Network>,
    /// The gate, where the cell reaches through one; `None` without.
    pub(crate) gate: Option<crate::gate::Gate>,
    /// The longest the cell may live, in seconds.
    time_limit: Option<u32>,
    /// The cell's cgroup, where it is limited; made just before it is
    /// launched, and removed when the plan is dropped.
    group: Option<crate::limits::Group>,
    /// The cell's id.
    id: String,
}

/// A grant whose host path is known.
#[derive(Debug)]
pub(crate) struct Resolved {
    /// The path on the host, as far as links go.
    pub(crate) source: PathBuf,
    /// Where it is in the cell.
    pub(crate) target: PathBuf,
    /// Whether the cell may change it.
    pub(crate) writable: bool,
    /// Whether it is a directory. Known once the stage opened it.
    directory: bool,
    /// Whether it is one device file. Known with `directory`.
    device: bool,
    /// Whether it is one socket, granted to be talked to. Known with `directory`.
    socket: bool,
    /// Whether the host has mounted something under it. Known with `directory`.
    submounts: bool,
    /// The path as the stage opened it, while the stage has to attach it.
    opened: Option<OwnedFd>,
}

/// What a granted path is, as the stage opened it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    Directory,
    Device,
    Socket,
    File,
}

/// What the stage found in a path it opened.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Opened {
    kind: Kind,
    /// Which device it is, as the kernel numbers devices; zero for the rest.
    device: u64,
}

/// What the options of a cell come to, beside its grants, as far as it is
/// built from them: not its time limit and not where its command starts,
/// which are no part of the building.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Rest {
    aliases: Vec<(PathBuf, PathBuf)>,
    tmpfs: Vec<PathBuf>,
    tmpfs_size: u64,
    env: Vec<(String, String)>,
    dev: bool,
    calls: Vec<sys::seccomp::Group>,
    max_processes: u64,
    unlocked: Unlocks,
    network: Option<Network>,
    gate: Option<u16>,
    id: String,
}

/// A link of the host that points into `/usr`, kept so that `/bin/sh` and
/// the loader keep working on merged systems.
#[derive(Debug)]
struct Alias {
    name: PathBuf,
    target: PathBuf,
}

/// A shared network is given only where both that hold it are on. Neither can
/// do without the other, as the mounts and Landlock do for files: the mounts
/// see nothing of sockets.
///
/// * Landlock's rules for ports need ABI version 4. Its scope for the user's
///   abstract Unix sockets needs version 6 (Linux 6.12). Sharing the network
///   without that scope would hand the cell every abstract socket of this
///   user, which no grant names, so the network is not shared there. Landlock
///   looks at the port of a connection when `connect` is called, and at no
///   other time: on kernel 6.18, a send with the flag of Fast Open started a
///   connection to any port without that call (7.0 refuses it), and on both
///   nothing holds the port of a socket that listens without having been
///   bound.
/// * The call filter closes both, and refuses the sockets of other kinds. It
///   cannot see a port. Without Landlock the ports are not held at all, and
///   without the filter the ways around Landlock are open: so a test may
///   take neither lock off and share the network.
/// * A grant of every port is no grant of ports: the ruleset then does not
///   name the right to connect, which the kernel leaves unrestricted, and
///   no rule is made for each of 65,535 ports.
fn hold_network(network: &Network, unlocked: Unlocks) -> io::Result<Network> {
    for (lock, holds) in [
        (Lock::Landlock, "the ports granted"),
        (
            Lock::Seccomp,
            "the calls that go around that: a connection started without the call \
             connect, a socket listening without a grant, and netlink",
        ),
    ] {
        if unlocked.off(lock) {
            return Err(io::Error::other(format!(
                "the network is not shared without {lock:?}, the lock that holds it to \
                 {holds}: take no lock off, or grant no network"
            )));
        }
    }
    let version = sys::landlock::abi().ok_or_else(|| {
        io::Error::other(
            "the network is not granted here: this kernel has no Landlock, and nothing \
             else would hold it to the ports granted. Grant no network on this kernel",
        )
    })?;
    if version < 6 {
        return Err(io::Error::other(format!(
            "the network is not granted here: this kernel's Landlock is ABI version \
             {version}, and holding a shared network to the ports granted needs version 6 \
             (Linux 6.12), which also closes the user's abstract Unix sockets to the cell. \
             Grant no network on this kernel"
        )));
    }
    let mut network = network.clone();
    let sort = |ports: &mut Vec<u16>| {
        ports.sort_unstable();
        ports.dedup();
    };
    sort(&mut network.connect);
    sort(&mut network.listen);
    // Ports the system keeps for processes with privileges over its network
    // are no cell's to listen on: measured on kernel 7.0, the kernel refused
    // to bind one for a cell, as for any process without them.
    let lowest = lowest_listenable_port();
    if let Some(port) = network.listen.iter().find(|port| **port < lowest) {
        return Err(io::Error::other(format!(
            "--listen {port}: this system keeps ports below {lowest} for processes with \
             privileges over its network (net.ipv4.ip_unprivileged_port_start), and a cell \
             has none. Grant ports from {lowest} up"
        )));
    }
    // Every port named one by one is the whole network, and no rule is made
    // for each of 65,535 ports: the right to connect is not named at all.
    if network.any_port || network.connect.len() == usize::from(u16::MAX) {
        network.any_port = true;
        network.connect.clear();
    }
    Ok(network)
}

/// The gate of a cell that reaches through one, as `--reach` asked: what
/// it may reach, and the pair its listeners come over.
///
/// The gate promises two things: that the network is reached only through it,
/// and that every connection is a line. Both hold only while the two locks
/// that hold the network hold, as with a shared one:
///
/// * Landlock, of ABI version 6 (Linux 6.12) or later, closes the user's
///   abstract Unix sockets to the cell. Without it a service of the host's
///   could be asked, over one, to reach the network for the cell, and no line
///   would say so.
/// * The call filter refuses the sockets of other kinds: netlink, packets,
///   VSOCK. VSOCK reaches the host of a virtual machine from any network
///   namespace, and the cell's own is no wall against it.
fn open_gate(
    rules: &crate::gate::Rules,
    unlocked: Unlocks,
    id: &str,
) -> io::Result<crate::gate::Gate> {
    for (lock, closes) in [
        (Lock::Landlock, "the user's abstract Unix sockets"),
        (
            Lock::Seccomp,
            "the sockets of other kinds, among them those between virtual machines",
        ),
    ] {
        if unlocked.off(lock) {
            return Err(io::Error::other(format!(
                "the gate is not opened without {lock:?}, the lock that closes {closes} to \
                 the cell: a service of the host's could then be made to reach the network \
                 for it. Take no lock off, or grant no gate"
            )));
        }
    }
    let version = sys::landlock::abi().ok_or_else(|| {
        io::Error::other(
            "the gate is not opened here: this kernel has no Landlock, and nothing else \
             closes the user's abstract Unix sockets to the cell, which a service of the \
             host's could be made to reach the network through. Grant no gate on this \
             kernel",
        )
    })?;
    if version < 6 {
        return Err(io::Error::other(format!(
            "the gate is not opened here: this kernel's Landlock is ABI version {version}, \
             and the gate needs version 6 (Linux 6.12), which closes the user's abstract \
             Unix sockets to the cell. Grant no gate on this kernel"
        )));
    }
    crate::gate::Gate::new(rules.clone(), crate::gate::Gate::port_for(id))
}

/// The first TCP port a process without privileges over this network may
/// bind, as the kernel keeps it: `net.ipv4.ip_unprivileged_port_start`, 1024
/// on most systems. Where it cannot be read, nothing is refused here and the
/// kernel answers at the bind.
fn lowest_listenable_port() -> u16 {
    crate::platform::util::read_line("/proc/sys/net/ipv4/ip_unprivileged_port_start")
        .and_then(|line| line.parse().ok())
        .unwrap_or(0)
}

/// Whether the kernel may know `uid` as the root of the host, by the `map` of
/// this user namespace (`/proc/self/uid_map`): it is mapped to 0 outside. In a
/// namespace inside another that 0 may be somebody else further out, which
/// cannot be seen from here.
fn may_be_the_hosts_root(uid: u32, map: &str) -> bool {
    map.lines().any(|line| {
        let mut numbers = line.split_whitespace().map(str::parse::<u32>);
        let (Some(Ok(inside)), Some(Ok(outside)), Some(Ok(count))) =
            (numbers.next(), numbers.next(), numbers.next())
        else {
            return false;
        };
        inside == uid && outside == 0 && count > 0
    })
}

impl Plan {
    pub(crate) fn resolve(spec: &Spec) -> io::Result<Plan> {
        if spec.max_processes > 0 && !sys::kernel_version().is_some_and(|v| v >= (5, 14)) {
            return Err(io::Error::other(
                "--pids needs Linux 5.14 or later: older kernels count every \
                 process this user runs on the whole system, not only the cell's",
            ));
        }
        // The kernel lets the host's root start as many as it likes, whatever
        // the limit and whatever capabilities are left to it.
        if spec.max_processes > 0
            && std::fs::read_to_string("/proc/self/uid_map").map_or(sys::real_uid() == 0, |map| {
                may_be_the_hosts_root(sys::real_uid(), &map)
            })
        {
            return Err(io::Error::other(
                "a limit of processes (--pids, or a profile's) is not kept for root: the \
                 kernel holds every user to it but the host's root. Start rsandbox as \
                 another user, or a cell without that limit",
            ));
        }
        let mut grants = Vec::new();
        for grant in &spec.grants {
            let source = std::fs::canonicalize(&grant.source).map_err(|error| {
                io::Error::other(format!(
                    "cannot grant '{}': {error}",
                    grant.source.display()
                ))
            })?;
            if source == Path::new("/") {
                return Err(io::Error::other(
                    "the whole host filesystem cannot be granted: grant the directories the cell needs",
                ));
            }
            let target = match &grant.target {
                Some(target) => clean(target)?,
                None => source.clone(),
            };
            if target == Path::new("/") {
                return Err(io::Error::other(
                    "nothing can be mounted over the cell's root",
                ));
            }
            check_place(&target, spec.dev)?;
            if grants.iter().any(|known: &Resolved| known.target == target) {
                return Err(io::Error::other(format!(
                    "'{}' is granted twice",
                    target.display()
                )));
            }
            grants.push(Resolved {
                directory: false,
                device: false,
                socket: false,
                submounts: false,
                opened: None,
                source,
                target,
                writable: grant.writable,
            });
        }
        // Parents first: a path is mounted after the mount it sits on.
        grants.sort_by(|a, b| {
            depth(&a.target)
                .cmp(&depth(&b.target))
                .then_with(|| a.target.cmp(&b.target))
        });

        let devices = if spec.dev {
            (0..DEVICES.len()).map(|_| None).collect()
        } else {
            Vec::new()
        };
        let tmpfs = spec
            .tmpfs
            .iter()
            .map(|dir| {
                let dir = clean(dir)?;
                check_place(&dir, spec.dev)?;
                // One place holds one mount. A tmpfs over a grant would hide
                // the grant; which of the two was meant cannot be known.
                if grants.iter().any(|grant| grant.target == dir) {
                    return Err(io::Error::other(format!(
                        "'{}' is granted and also made a tmpfs: one of the two",
                        dir.display()
                    )));
                }
                Ok(dir)
            })
            .collect::<io::Result<Vec<_>>>()?;
        if let Some(dir) = twice(&tmpfs) {
            return Err(io::Error::other(format!(
                "'{}' is made a tmpfs twice",
                dir.display()
            )));
        }
        let (anchor, owned_anchor) = anchor(&grants);
        let aliases = aliases(
            grants
                .iter()
                .map(|grant| grant.target.as_path())
                .chain(tmpfs.iter().map(PathBuf::as_path)),
        );
        let unlocked = asked_locks()?;
        let network = match &spec.network {
            Some(network) => Some(hold_network(network, unlocked)?),
            None => None,
        };
        let gate = match &spec.reach {
            Some(rules) => {
                let mut gate = open_gate(rules, unlocked, &spec.id)?;
                if let Some(engagement) = &spec.engagement {
                    gate.hold_to(engagement.clone());
                }
                Some(gate)
            }
            None => None,
        };
        let mut env = spec.env.clone();
        // The gate is the cell's proxy, and a program that asks the
        // environment for one is told of it, as the options refuse to say
        // otherwise.
        if let (Some(gate), Some(rules)) = (&gate, &spec.reach) {
            // What is the cell's own is reached where it is, and the program
            // is told to leave it alone, unless a rule grants the host's
            // loopback: the two have the same addresses, and then the
            // loopback a program of the cell is told of is the host's.
            let own = (!rules.reaches_loopback()).then(|| String::from("localhost,127.0.0.1,::1"));
            for variable in PROXY_VARIABLES {
                let value = match (variable == "NO_PROXY", &own) {
                    (true, Some(own)) => own.clone(),
                    (true, None) => continue,
                    _ => format!("http://127.0.0.1:{}", gate.port()),
                };
                env.push((variable.to_string(), value.clone()));
                env.push((variable.to_ascii_lowercase(), value));
            }
        }
        if !spec.id.is_empty() {
            // Last, so that it is what the cell sees should its name be given
            // twice; the options refuse that in any case.
            env.push((CELL_VARIABLE.to_string(), spec.id.clone()));
        }
        Ok(Plan {
            aliases,
            grants,
            anchor,
            owned_anchor,
            devices,
            tmpfs,
            tmpfs_size: spec.tmpfs_size.unwrap_or(TMPFS_SIZE),
            env,
            cwd: clean(&spec.cwd)?,
            dev: spec.dev,
            calls: spec.calls.clone(),
            max_processes: spec.max_processes,
            unlocked,
            network,
            gate,
            time_limit: spec.time_limit,
            group: None,
            id: spec.id.clone(),
        })
    }

    /// The locks that were closed, by name. A kernel without Landlock closes
    /// one fewer, and says so when the cell starts.
    fn locks(&self) -> Vec<&'static str> {
        let mut locks = Vec::with_capacity(3);
        if !self.unlocked.off(Lock::Mounts) {
            locks.push("mounts");
        }
        if !self.unlocked.off(Lock::Landlock) && sys::landlock::abi().is_some() {
            locks.push("landlock");
        }
        if !self.unlocked.off(Lock::Seccomp) {
            locks.push("seccomp");
        }
        locks
    }

    /// The grants and the tmpfs directories, in mount order: parents before
    /// children, whatever order they were given in. A tmpfs over a directory
    /// that holds a grant is mounted first, and the grant lands inside it;
    /// one under a read-only grant is mounted last, and hides what the host
    /// keeps there. No two share a place: that was refused.
    fn placements(&self) -> Vec<Placed<'_>> {
        let mut placed: Vec<Placed> = self
            .grants
            .iter()
            .map(Placed::Grant)
            .chain(self.tmpfs.iter().map(|dir| Placed::Tmpfs(dir.as_path())))
            .collect();
        placed.sort_by(|a, b| {
            depth(a.path())
                .cmp(&depth(b.path()))
                .then_with(|| a.path().cmp(b.path()))
        });
        placed
    }

    /// Open every path the cell is given of the host, name by name and
    /// following no link, and hold on to it until it is attached. The cell
    /// gets what the launcher resolved, whatever is put in a path's place
    /// from now on.
    ///
    /// This has to come after the mount namespace was entered: a descriptor
    /// opened before belongs to the old one, and the kernel refuses to make a
    /// mount from it.
    fn pin(&mut self) -> io::Result<()> {
        // The device files first: a device granted read-only is checked
        // against what the cell has for writing.
        let mut writable = Vec::new();
        for (name, opened) in DEVICES.iter().zip(&mut self.devices) {
            let path = Path::new("/dev").join(name);
            let said = |error: String| {
                io::Error::other(format!("cannot grant '{}': {error}", path.display()))
            };
            let source = match std::fs::canonicalize(&path) {
                Ok(source) => source,
                // A host without the device gives none.
                Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
                Err(error) => return Err(said(error.to_string())),
            };
            let (pinned, what) = pin(&source).map_err(|error| said(error.to_string()))?;
            writable.push(what.device);
            *opened = Some(pinned);
        }
        // Every device granted so far: which one, for what, under which name.
        let mut granted: Vec<(u64, bool, PathBuf)> = Vec::new();
        for grant in &mut self.grants {
            let (opened, what) = pin(&grant.source).map_err(|error| {
                io::Error::other(format!(
                    "cannot grant '{}': {error}",
                    grant.source.display()
                ))
            })?;
            grant.submounts = what.kind == Kind::Directory && has_submounts(&grant.source)?;
            grant.directory = what.kind == Kind::Directory;
            grant.device = what.kind == Kind::Device;
            grant.socket = what.kind == Kind::Socket;
            if grant.device {
                check_device_grant(
                    &grant.source,
                    what.device,
                    grant.writable,
                    &writable,
                    &granted,
                )?;
                granted.push((what.device, grant.writable, grant.target.clone()));
            }
            grant.opened = Some(opened);
        }
        Ok(())
    }

    /// What the options come to beside the grants.
    pub(crate) fn rest(&self) -> Rest {
        // Every field by name: one that is added has to be thought of here.
        let Plan {
            aliases,
            tmpfs,
            tmpfs_size,
            env,
            dev,
            calls,
            max_processes,
            unlocked,
            network,
            gate,
            id,
            // Looked at as what is there: `ahead::Look`.
            grants: _,
            devices: _,
            // Of the call, and no part of the building.
            cwd: _,
            time_limit: _,
            // What the cell has outside itself, which is taken over with it.
            anchor: _,
            owned_anchor: _,
            group: _,
        } = self;
        Rest {
            aliases: aliases
                .iter()
                .map(|alias| (alias.name.clone(), alias.target.clone()))
                .collect(),
            tmpfs: tmpfs.clone(),
            tmpfs_size: *tmpfs_size,
            env: env.clone(),
            dev: *dev,
            calls: calls.clone(),
            max_processes: *max_processes,
            unlocked: *unlocked,
            network: network.clone(),
            gate: gate.as_ref().map(crate::gate::Gate::port),
            id: id.clone(),
        }
    }

    /// The groups of system calls opened beside those of every cell.
    pub(crate) fn groups(&self) -> &[sys::seccomp::Group] {
        &self.calls
    }

    /// Where the command starts.
    pub(crate) fn cwd(&self) -> &Path {
        &self.cwd
    }

    /// Where on the host the sockets would be that [`close_sockets`] closes
    /// in the cell: each looked for in the last thing mounted over its place.
    pub(crate) fn sockets_on_the_host(&self) -> Vec<PathBuf> {
        let placed = self.placements();
        let mut found = Vec::new();
        for grant in self.grants.iter().filter(|grant| !grant.writable) {
            for name in SOCKETS {
                let target = grant.target.join(name);
                let holds = placed
                    .iter()
                    .rev()
                    .find(|placed| target.starts_with(placed.path()));
                if let Some(Placed::Grant(holds)) = holds {
                    if let Ok(under) = target.strip_prefix(&holds.target) {
                        found.push(holds.source.join(under));
                    }
                }
            }
        }
        found
    }

    /// The device files the cell is given of the host.
    pub(crate) fn devices_on_the_host(&self) -> Vec<PathBuf> {
        let given = if self.dev { &DEVICES[..] } else { &[] };
        given
            .iter()
            .map(|name| Path::new("/dev").join(name))
            .collect()
    }

    /// Take over what a cell that was built from `other` has outside itself:
    /// its cgroup, the place its root was built over, and its gate's sockets.
    pub(crate) fn take_the_place_of(&mut self, other: &mut Plan) {
        self.group = other.group.take();
        self.owned_anchor = other.owned_anchor.take();
        if let (Some(gate), Some(other)) = (&mut self.gate, &mut other.gate) {
            gate.take_the_place_of(other);
        }
    }

    /// Remove what the cell had outside itself. Its processes are gone.
    pub(crate) fn clear_up(&mut self) {
        self.group = None;
        if let Some(dir) = &self.owned_anchor {
            let _ = std::fs::remove_dir(dir);
        }
    }

    /// Let go of the host's files. Once they are attached that is of no use
    /// to any one, and no process of the cell may hold one: through `/proc`,
    /// a process's descriptors are files of its own.
    fn release(&mut self) {
        for grant in &mut self.grants {
            grant.opened = None;
        }
        self.devices.clear();
    }
}

/// Open a path of the host, name by name, and follow no link on the way: the
/// path was resolved already, so a link on it now came there while the cell
/// was being built. The descriptor holds on to what was opened, and says
/// what it is.
fn pin(path: &Path) -> io::Result<(OwnedFd, Opened)> {
    let parts = parts(path);
    let Some((last, parents)) = parts.split_last() else {
        return Err(io::Error::other("it is the root of the host"));
    };
    let said = |error: io::Error| {
        if is(&error, sys::ELOOP) {
            io::Error::other("a link came in its way while the cell was built")
        } else {
            io::Error::other(error.to_string())
        }
    };
    let mut open = sys::open_root()?;
    for part in parents {
        open = sys::open_directory_at(&open, &c(Path::new(part))?).map_err(said)?;
    }
    let name = c(Path::new(last))?;
    // What is not a directory is one file, whatever else it is.
    match sys::open_directory_at(&open, &name) {
        Ok(opened) => Ok((
            opened,
            Opened {
                kind: Kind::Directory,
                device: 0,
            },
        )),
        Err(error) if is(&error, sys::ENOTDIR) => {
            let opened = sys::open_at(&open, &name).map_err(said)?;
            let what = what_is(&opened)?;
            Ok((opened, what))
        }
        Err(error) => Err(said(error)),
    }
}

/// What an open path is. A device file and a socket are the two kinds the
/// mounts and the second lock treat apart. The kernel's table of this process
/// says what a descriptor holds, whatever name it was opened by.
fn what_is(opened: &OwnedFd) -> io::Result<Opened> {
    use std::os::unix::fs::{FileTypeExt, MetadataExt};
    let path = Path::new("/proc/self/fd").join(opened.as_raw_fd().to_string());
    let held = std::fs::metadata(path)?;
    let kind = held.file_type();
    let device = kind.is_char_device() || kind.is_block_device();
    Ok(Opened {
        kind: if kind.is_dir() {
            Kind::Directory
        } else if device {
            Kind::Device
        } else if kind.is_socket() {
            Kind::Socket
        } else {
            Kind::File
        },
        device: if device { held.rdev() } else { 0 },
    })
}

/// A grant of a device file has to say what is true:
///
/// * Read-only is held by one lock only, the second. The kernel does not
///   apply a read-only mount to a device file, as it does to a file, so where
///   there is no Landlock the grant is refused.
/// * Landlock rules follow the device, not its name. A device the cell has
///   for writing anywhere is writable through every name of it, so it cannot
///   be granted read-only beside that; and no device is granted with two
///   kinds of right.
fn check_device_grant(
    source: &Path,
    device: u64,
    writable: bool,
    own: &[u64],
    granted: &[(u64, bool, PathBuf)],
) -> io::Result<()> {
    let shown = source.display();
    if !writable && sys::landlock::abi().is_none() {
        return Err(io::Error::other(format!(
            "'{shown}' is a device file, and this kernel cannot hold a device read-only: \
             a read-only mount does not apply to one, and the kernel has no Landlock. \
             Grant it with --rw, or leave it out"
        )));
    }
    if !writable && own.contains(&device) {
        return Err(io::Error::other(format!(
            "'{shown}' is a device the cell already has for writing among its own \
             device files, and what is writable once is writable under every name. \
             Leave the grant out"
        )));
    }
    if let Some((_, other, target)) = granted.iter().find(|(known, _, _)| *known == device) {
        if *other != writable {
            return Err(io::Error::other(format!(
                "'{shown}' is the device granted {} as '{}', and a device is writable \
                 under every name once it is under one: one of the two",
                if *other { "for writing" } else { "read-only" },
                target.display()
            )));
        }
    }
    Ok(())
}

/// Refuse a place that is the cell's own to fill: `/proc` altogether; the
/// place the host's root waits at while the cell is built; and, with device
/// files, `/dev` and everything in it that the cell fills. A grant or a tmpfs
/// there would be mounted over, or would be nothing.
fn check_place(path: &Path, dev: bool) -> io::Result<()> {
    let within = |own: &str| path == Path::new(own) || path.starts_with(format!("{own}/"));
    if within(PROC) {
        return Err(io::Error::other(
            "nothing can be mounted over the cell's own /proc",
        ));
    }
    if within(OLD_ROOT) || path == Path::new(CLOSED) {
        return Err(io::Error::other(format!(
            "'{}' is the cell's own, while it is being built",
            path.display()
        )));
    }
    if !dev {
        return Ok(());
    }
    let name = path.file_name().and_then(|name| name.to_str());
    let filled = path.parent() == Some(Path::new("/dev"))
        && name.is_some_and(|name| DEV_FILLED.contains(&name));
    if path == Path::new("/dev") || filled {
        return Err(io::Error::other(format!(
            "'{}' is the cell's own while it has device files: nothing else may be \
             mounted there. A file or directory of it under another name may be \
             granted, and --nodev leaves all of it to the grants",
            path.display()
        )));
    }
    Ok(())
}

/// The lock the environment asks a test to take off, if any.
///
/// Only a build with debug assertions can take a lock off: a release build has
/// no way to, and the variable is not read.
#[cfg(not(debug_assertions))]
fn asked_locks() -> io::Result<Unlocks> {
    Ok(Unlocks::default())
}

#[cfg(debug_assertions)]
fn asked_locks() -> io::Result<Unlocks> {
    let Some(asked) = std::env::var_os("RSANDBOX_TEST_UNLOCK") else {
        return Ok(Unlocks::default());
    };
    let Some(asked) = asked.to_str() else {
        return Err(io::Error::other(UNLOCKED_MUST));
    };
    let mut locks = Unlocks::default();
    // Several may be named, separated by commas; none named takes none off.
    for name in asked.split(',').filter(|name| !name.is_empty()) {
        locks = locks.with(match name {
            "mounts" => Lock::Mounts,
            "landlock" => Lock::Landlock,
            "seccomp" => Lock::Seccomp,
            _ => return Err(io::Error::other(UNLOCKED_MUST)),
        });
    }
    Ok(locks)
}

#[cfg(debug_assertions)]
const UNLOCKED_MUST: &str =
    "RSANDBOX_TEST_UNLOCK must name locks, separated by commas: mounts, landlock, seccomp";

/// An absolute path without `.` or `..`.
fn clean(path: &Path) -> io::Result<PathBuf> {
    if !path.is_absolute() {
        return Err(io::Error::other(format!(
            "'{}' is not an absolute path",
            path.display()
        )));
    }
    let mut clean = PathBuf::new();
    for part in path.components() {
        match part {
            Component::RootDir => clean.push("/"),
            Component::CurDir => {}
            Component::ParentDir => {
                if !clean.pop() {
                    return Err(io::Error::other(format!(
                        "'{}' does not name a path inside the cell",
                        path.display()
                    )));
                }
            }
            Component::Normal(name) => clean.push(name),
            Component::Prefix(_) => {
                return Err(io::Error::other(format!(
                    "'{}' does not name a path on this system",
                    path.display()
                )));
            }
        }
    }
    Ok(clean)
}

/// Whether the host has mounted anything under `path`, from the kernel's own table.
fn has_submounts(path: &Path) -> io::Result<bool> {
    let table = std::fs::read_to_string("/proc/self/mountinfo")?;
    let prefix = format!("{}/", spelled(path));
    Ok(table
        .lines()
        .filter_map(|line| line.split_whitespace().nth(4))
        .any(|point| point.starts_with(&prefix)))
}

/// A path the way the kernel's mount table spells it.
fn spelled(path: &Path) -> String {
    path.display()
        .to_string()
        .replace('\\', "\\134")
        .replace(' ', "\\040")
}

fn depth(path: &Path) -> usize {
    path.components().count()
}

/// The first of `items` that is there twice, if any.
fn twice<T: PartialEq>(items: &[T]) -> Option<&T> {
    items
        .iter()
        .enumerate()
        .find_map(|(index, item)| items[..index].contains(item).then_some(item))
}

/// Where to build the root: a host directory that neither holds a grant nor
/// lies in one, or else a new one that is removed afterwards.
fn anchor(grants: &[Resolved]) -> (PathBuf, Option<PathBuf>) {
    for candidate in ANCHORS {
        let Ok(candidate) = std::fs::canonicalize(candidate) else {
            continue;
        };
        let overlapping = |grant: &Resolved| {
            grant.source.starts_with(&candidate) || candidate.starts_with(&grant.source)
        };
        if candidate.is_dir() && !grants.iter().any(overlapping) {
            return (candidate, None);
        }
    }
    let owned = std::env::temp_dir().join(format!("rsandbox-{}", std::process::id()));
    (owned.clone(), Some(owned))
}

/// The links into `/usr` that the host keeps, for the ones that nothing is
/// mounted at or under. A mount at a link's name would go where the link
/// leads, and Landlock would rule over one place while the mounts held another.
fn aliases<'a>(targets: impl IntoIterator<Item = &'a Path>) -> Vec<Alias> {
    let targets: Vec<&Path> = targets.into_iter().collect();
    ALIASES
        .iter()
        .filter_map(|name| {
            let name = Path::new(name);
            let target = std::fs::read_link(name).ok()?;
            let taken = targets.iter().any(|path| path.starts_with(name));
            if !target.is_relative() || taken {
                return None;
            }
            Some(Alias {
                name: name.to_path_buf(),
                target,
            })
        })
        .collect()
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    fn words(args: &[&str]) -> Vec<OsString> {
        args.iter().map(OsString::from).collect()
    }

    #[test]
    fn the_hosts_root_is_known_by_the_map_of_ids() {
        for (uid, map, root) in [
            // The host's own namespace, and a container that shares it.
            (0, "         0          0 4294967295\n", true),
            (1000, "         0          0 4294967295\n", false),
            // Root of a namespace a user made, or of a container whose ids
            // are another range of the host's.
            (0, "0 1000 1\n", false),
            (0, "0 100000 65536\n", false),
            // Root under another name, and one among several ranges.
            (1000, "1000 0 1\n", true),
            (1, "0 1000 1\n1 0 1\n2 100000 65536\n", true),
            (0, "0 1000 1\n1 0 1\n", false),
            // Nothing that names it.
            (0, "", false),
            (0, "0 0\n", false),
            (0, "0 0 0\n", false),
        ] {
            assert_eq!(may_be_the_hosts_root(uid, map), root, "{uid} in {map:?}");
        }
    }

    #[test]
    fn the_news_of_a_cell_is_what_was_said() {
        let at = 123_456_789u64;
        let started = [&[STARTED][..], &at.to_le_bytes()].concat();
        let failed = |why: &str| [&[FAILED][..], why.as_bytes()].concat();
        // Longer than a moment, and a second mark where one would end.
        let why = "Fannot Fuild FFFF: attaching the grants";
        let news = |started: Option<u64>, failure: Option<&str>, found: Option<&[u8]>| News {
            started,
            failure: failure.map(str::to_string),
            found: found.map(<[u8]>::to_vec),
            signal: None,
        };
        assert_eq!(understood(&[]), news(None, None, None));
        assert_eq!(understood(&started), news(Some(at), None, None));
        assert_eq!(understood(&failed(why)), news(None, Some(why), None));
        assert_eq!(understood(&failed("")), news(None, Some(""), None));
        assert_eq!(
            understood(&[&started[..], &failed(why)].concat()),
            news(Some(at), Some(why), None)
        );
        // Cut short, it says nothing that was not said.
        assert_eq!(understood(&started[..5]), news(None, None, None));
        // What was found of the walls comes after the start, and never alone.
        let found = [&[FOUND][..], b"[{}]"].concat();
        assert_eq!(
            understood(&[&started[..], &found].concat()),
            news(Some(at), None, Some(b"[{}]"))
        );
        assert_eq!(understood(&found), news(None, None, None));
        // So does the signal that ended the command, which is one byte.
        let ended = |rest: &[u8]| understood(&[&started[..], rest].concat());
        assert_eq!(ended(&[ENDED_BY, 6]).signal, Some(6));
        assert_eq!(ended(&[ENDED_BY]), news(Some(at), None, None));
        assert_eq!(ended(&[ENDED_BY, 6, 6]), news(Some(at), None, None));
        assert_eq!(understood(&[ENDED_BY, 6]), news(None, None, None));
    }

    #[test]
    fn a_map_the_kernel_refuses_says_what_to_do() {
        // As Ubuntu's AppArmor refuses a program without a profile: the
        // namespace is made, and the write of its first map is refused.
        for number in [sys::EPERM, sys::EACCES] {
            let said = said_mapping(
                "/proc/self/setgroups",
                &io::Error::from_raw_os_error(number),
            )
            .to_string();
            assert!(
                said.starts_with("cannot write /proc/self/setgroups: "),
                "{said}"
            );
            assert!(
                said.contains("does not let the user create namespaces"),
                "{said}"
            );
        }
        let said = said_mapping(
            "/proc/self/uid_map",
            &io::Error::from(io::ErrorKind::NotFound),
        )
        .to_string();
        assert!(
            said.starts_with("cannot write /proc/self/uid_map: "),
            "{said}"
        );
        assert!(!said.contains("namespaces"), "{said}");
    }

    #[test]
    fn options_and_command_are_read() {
        let (spec, command) = parse(&words(&[
            "--ro",
            "/usr",
            "--rw=/work=/mnt/work",
            "-e",
            "PATH=/usr/bin",
            "--env=HOME=/home/me",
            "--tmpfs",
            "/tmp",
            "--cwd",
            "/mnt/work",
            "--pids",
            "64",
            "--nodev",
            "--",
            "make",
            "all",
        ]))
        .unwrap();
        assert_eq!(command, words(&["make", "all"]));
        assert_eq!(spec.grants.len(), 2);
        assert_eq!(spec.grants[0].source, Path::new("/usr"));
        assert_eq!(spec.grants[0].target, None);
        assert!(!spec.grants[0].writable);
        assert_eq!(spec.grants[1].source, Path::new("/work"));
        assert_eq!(
            spec.grants[1].target.as_deref(),
            Some(Path::new("/mnt/work"))
        );
        assert!(spec.grants[1].writable);
        assert_eq!(spec.tmpfs, [PathBuf::from("/tmp")]);
        assert_eq!(
            spec.env,
            [
                ("PATH".to_string(), "/usr/bin".to_string()),
                ("HOME".to_string(), "/home/me".to_string())
            ]
        );
        assert_eq!(spec.cwd, Path::new("/mnt/work"));
        assert_eq!(spec.max_processes, 64);
        assert!(!spec.dev);
    }

    #[test]
    fn the_command_may_start_with_dashes() {
        let (_, command) = parse(&words(&["--ro", "/usr", "--", "-v", "--x"])).unwrap();
        assert_eq!(command, words(&["-v", "--x"]));
    }

    #[test]
    fn the_limit_and_the_line_are_read() {
        let (spec, _) = parse(&words(&["--time", "30", "--result", "3", "--", "true"])).unwrap();
        assert_eq!(spec.time_limit, Some(30));
        assert!(matches!(spec.notice, Some(Notice::Descriptor(3))));
        let (spec, _) = parse(&words(&[
            "--result=/var/tmp/cells.jsonl",
            "--time=1",
            "--",
            "true",
        ]))
        .unwrap();
        assert_eq!(spec.time_limit, Some(1));
        assert!(matches!(
            spec.notice,
            Some(Notice::File(path)) if path == Path::new("/var/tmp/cells.jsonl")
        ));
        // Nothing asked for: no limit, no line.
        let (spec, _) = parse(&words(&["--ro", "/usr", "--", "true"])).unwrap();
        assert_eq!(spec.time_limit, None);
        assert!(spec.notice.is_none());
    }

    #[test]
    fn mistakes_are_named() {
        for (args, complaint) in [
            (vec![], "no command given"),
            (vec!["--ro", "/usr"], "no command given"),
            (vec!["--ro", "/usr", "--"], "no command given after --"),
            (vec!["--ro", "/usr", "--", ""], "command is empty"),
            (vec!["--ro"], "--ro needs a value"),
            (vec!["--ro="], "needs a value after ="),
            (vec!["--env="], "needs a value after ="),
            (vec!["--ro", ""], "needs a path"),
            (vec!["--tmpfs", "rel"], "--tmpfs takes an absolute path"),
            (
                vec!["--tmpfs", "/t", "--tmpfs-size", "0", "--", "x"],
                "--tmpfs-size '0' is no size",
            ),
            (
                vec!["--tmpfs", "/t", "--tmpfs-size", "lots", "--", "x"],
                "--tmpfs-size takes an amount of memory",
            ),
            (
                vec!["--tmpfs-size", "1G", "--", "x"],
                "--tmpfs-size is the size of each --tmpfs directory, and none was given",
            ),
            (vec!["--cwd", "rel"], "--cwd takes an absolute path"),
            (vec!["--pids", "many"], "--pids takes a number"),
            (vec!["--env", "PATH"], "--env takes KEY=VALUE"),
            (vec!["--env", "=x"], "--env needs a key"),
            (vec!["--wat"], "unknown option '--wat'"),
            (vec!["-x"], "unknown option '-x'"),
            (vec!["--net", "0"], "ports from 1 to 65535"),
            (vec!["--net", "65536"], "ports from 1 to 65535"),
            (vec!["--net", "9-1"], "the wrong way round"),
            (vec!["--net", "80,abc"], "ports from 1 to 65535"),
            (vec!["--net", ""], "--net needs ports"),
            (vec!["--listen"], "--listen needs ports"),
            (vec!["--listen", "0"], "ports from 1 to 65535"),
            (vec!["--udp", "53"], "--udp takes no ports"),
            (vec!["--net="], "needs a value after ="),
            (vec!["--time", "0", "--", "true"], "seconds from 1"),
            (vec!["--time", "soon", "--", "true"], "seconds from 1"),
            (vec!["--result", "1", "--", "true"], "from 2 up"),
            (vec!["--result", "", "--", "true"], "--result needs a path"),
            (vec!["--record", "", "--", "true"], "--record needs a path"),
        ] {
            let args: Vec<OsString> = args.iter().map(OsString::from).collect();
            let error = parse(&args).err().unwrap_or_default();
            assert!(error.contains(complaint), "{args:?}: '{error}'");
        }
    }

    #[test]
    fn the_network_is_read_from_its_ports() {
        let (spec, command) = parse(&words(&[
            "--net",
            "443",
            "--net=80,8000-8002",
            "--net",
            "--listen",
            "8080-8081,8080",
            "--udp",
            "--",
            "curl",
        ]))
        .unwrap();
        assert_eq!(command, words(&["curl"]));
        let network = spec.network.expect("the network is granted");
        // `--net` without ports is every port, whatever ports were named too.
        assert!(network.any_port);
        assert_eq!(network.connect, [80, 443, 8000, 8001, 8002]);
        assert_eq!(network.listen, [8080, 8081]);
        assert!(network.udp);

        let network = |options: &[&str]| {
            let mut args = options.to_vec();
            args.extend(["--", "true"]);
            parse(&words(&args))
                .unwrap()
                .0
                .network
                .expect("the network is granted")
        };
        // A grant to listen shares the network, and grants nothing else: in
        // particular no port to connect to.
        let listen = network(&["--listen", "8080"]);
        assert!(!listen.any_port);
        assert!(listen.connect.is_empty());
        assert!(!listen.udp);
        let datagrams = network(&["--udp"]);
        assert!(datagrams.udp);
        assert!(!datagrams.any_port);
        // Without any of the three, the cell has a network of its own.
        let (spec, _) = parse(&words(&["--ro", "/usr", "--", "true"])).unwrap();
        assert!(spec.network.is_none());
    }

    #[test]
    fn every_port_named_is_the_whole_network() {
        if sys::landlock::abi().is_none_or(|version| version < 6) {
            // Nothing to hold a shared network here; a cell says so and is not built.
            return;
        }
        let every = Network {
            connect: (1..=u16::MAX).collect(),
            any_port: false,
            listen: Vec::new(),
            udp: false,
        };
        let held = hold_network(&every, Unlocks::default()).unwrap();
        assert!(held.any_port);
        assert!(held.connect.is_empty(), "no rule is made for each port");
        // A double is dropped, and the order is the kernel's convenience.
        let some = Network {
            connect: vec![443, 80, 443],
            any_port: false,
            listen: vec![8080, 8080],
            udp: true,
        };
        let held = hold_network(&some, Unlocks::default()).unwrap();
        assert_eq!(held.connect, [80, 443]);
        assert_eq!(held.listen, [8080]);
        assert!(held.udp);
        assert!(!held.any_port);
        // Where the lock is taken off that holds the network, it is not shared.
        // Only a build with debug assertions can take one off.
        #[cfg(debug_assertions)]
        {
            let refused = hold_network(&some, Unlocks::default().with(Lock::Landlock))
                .err()
                .map(|error| error.to_string())
                .unwrap_or_default();
            assert!(
                refused.contains("the network is not shared without Landlock"),
                "{refused}"
            );
        }
    }

    #[test]
    fn paths_inside_the_cell_are_cleaned() {
        assert_eq!(clean(Path::new("/a/./b/../c")).unwrap(), Path::new("/a/c"));
        assert_eq!(clean(Path::new("/")).unwrap(), Path::new("/"));
        assert_eq!(clean(Path::new("//a//b")).unwrap(), Path::new("/a/b"));
        assert!(clean(Path::new("a/b")).is_err(), "relative");
        assert!(clean(Path::new("/../a")).is_err(), "above the root");
        assert!(clean(Path::new("/..")).is_err(), "the root's parent");
    }

    #[test]
    fn what_is_there_twice_is_found() {
        assert_eq!(twice(&[1, 2, 3]), None);
        assert_eq!(twice(&[1, 2, 1, 2]), Some(&1));
        assert_eq!(twice(&[2, 1, 2]), Some(&2));
        assert_eq!(twice::<u8>(&[]), None);
    }

    #[test]
    fn parents_are_mounted_before_children_whatever_the_order_given() {
        // A grant is named by its target, a tmpfs with `tmp:` before it.
        let order = |given: &[&str]| {
            let mut plan = Plan {
                grants: Vec::new(),
                aliases: Vec::new(),
                anchor: PathBuf::from("/opt"),
                owned_anchor: None,
                devices: Vec::new(),
                tmpfs: Vec::new(),
                tmpfs_size: super::TMPFS_SIZE,
                env: Vec::new(),
                cwd: PathBuf::from("/"),
                dev: false,
                calls: Vec::new(),
                max_processes: 0,
                unlocked: Unlocks::default(),
                network: None,
                gate: None,
                time_limit: None,
                group: None,
                id: String::new(),
            };
            for target in given {
                if let Some(dir) = target.strip_prefix("tmp:") {
                    plan.tmpfs.push(PathBuf::from(dir));
                } else {
                    plan.grants.push(Resolved {
                        source: PathBuf::from("/host"),
                        target: PathBuf::from(target),
                        writable: false,
                        directory: true,
                        device: false,
                        socket: false,
                        submounts: false,
                        opened: None,
                    });
                }
            }
            plan.placements()
                .iter()
                .map(|placed| {
                    let kind = if matches!(placed, Placed::Grant(_)) {
                        "grant"
                    } else {
                        "tmpfs"
                    };
                    format!("{} {}", placed.path().display(), kind)
                })
                .collect::<Vec<_>>()
        };
        let expected = [
            "/a grant",
            "/z tmpfs",
            "/a/b tmpfs",
            "/a/d tmpfs",
            "/a/b/c grant",
        ];
        assert_eq!(
            order(&["/a/b/c", "tmp:/z", "tmp:/a/b", "/a", "tmp:/a/d"]),
            expected
        );
        assert_eq!(
            order(&["/a", "tmp:/a/b", "/a/b/c", "tmp:/a/d", "tmp:/z"]),
            expected
        );
    }

    #[test]
    fn the_program_is_found_through_the_cell_s_own_path() {
        let me = std::env::current_exe().unwrap();
        let dir = me.parent().unwrap();
        let path = dir.to_string_lossy().into_owned();
        let env = [("PATH".to_string(), format!("/nonexistent:{path}:"))];
        assert_eq!(find(me.file_name().unwrap(), &env).unwrap(), me);
        // A slash in the name means a path, looked up nowhere else.
        assert_eq!(
            find(Path::new("/x/y").as_os_str(), &env).unwrap(),
            Path::new("/x/y")
        );
        // An empty entry does not mean the current directory.
        let empty = [("PATH".to_string(), String::new())];
        assert!(find(me.file_name().unwrap(), &empty).is_err());
        // Without PATH, nothing is searched.
        assert!(find(me.file_name().unwrap(), &[]).is_err());
    }
}
