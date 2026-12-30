// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The rSandBox Project and contributors

//! Cells, tested from the outside with a program that reports from the inside.
//!
//! Every test starts the real `rsandbox` and, where a cell has to be looked at
//! from within, runs its `__check` inside the cell. A check passes when the
//! cell behaves as the test expects, and prints what it saw when it does not.
//!
//! Where a host cannot provide cells (a system that forbids unprivileged user
//! namespaces), the tests say so and return. Set `RSANDBOX_REQUIRE_CELLS=1`
//! to make that a failure, as continuous integration does.
// A test that cannot prepare a file of its own, or start the launcher, has
// nothing left to test: it may panic there and say why.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream, UdpSocket};
use std::os::linux::net::SocketAddrExt;
use std::os::unix::net::{SocketAddr, UnixListener};
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::OnceLock;
use std::time::{Duration, Instant};

/// The launcher, as it is on this host.
const EXE: &str = env!("CARGO_BIN_EXE_rsandbox");
/// Where the tests put it inside a cell: a place of its own, so that no
/// directory of the host is in a cell for its sake.
const BIN: &str = "/rsandbox/rsandbox";
const UNLOCK: &str = "RSANDBOX_TEST_UNLOCK";
const SIGKILL: i32 = 9;
const SIGTERM: i32 = 15;
const SIGSEGV: i32 = 11;
const SIGSYS: i32 = 31;

// ---- the helpers ----------------------------------------------------------------------------

/// One run of the launcher.
#[derive(Debug)]
struct Ran {
    status: ExitStatus,
    out: String,
    err: String,
}

impl Ran {
    /// The code the launcher ended with, counting a signal death as 128 plus it.
    fn code(&self) -> i32 {
        self.status
            .code()
            .unwrap_or_else(|| 128 + self.status.signal().unwrap_or(0))
    }

    fn signal(&self) -> Option<i32> {
        self.status.signal()
    }

    /// The command ran its check, and the check found the cell as expected.
    fn passed(&self) -> bool {
        self.status.success() && self.out.starts_with("ok ")
    }

    fn describe(&self) -> String {
        format!(
            "exit {} (signal {:?})\nstdout: {}\nstderr: {}",
            self.code(),
            self.signal(),
            self.out.trim_end(),
            self.err.trim_end()
        )
    }
}

/// A lock a test takes off. Only a build with debug assertions lets it.
#[derive(Debug, Clone, Copy)]
enum Lock {
    Mounts,
    Landlock,
    Seccomp,
}

impl Lock {
    fn name(self) -> &'static str {
        match self {
            Lock::Mounts => "mounts",
            Lock::Landlock => "landlock",
            Lock::Seccomp => "seccomp",
        }
    }
}

const MOUNTS: Lock = Lock::Mounts;
const LANDLOCK: Lock = Lock::Landlock;
const SECCOMP: Lock = Lock::Seccomp;
const EVERY_LOCK: [Lock; 3] = [MOUNTS, LANDLOCK, SECCOMP];

/// A launcher about to be started.
struct Launch(Command);

impl Launch {
    /// Take locks off, as only a build with debug assertions can.
    fn unlocking(mut self, locks: &[Lock]) -> Self {
        let names: Vec<&str> = locks.iter().map(|lock| lock.name()).collect();
        self.0.env(UNLOCK, names.join(","));
        self
    }

    fn with_env(mut self, key: &str, value: &str) -> Self {
        self.0.env(key, value);
        self
    }

    fn output(mut self) -> Ran {
        let output = self.0.output().expect("the launcher starts");
        Ran {
            status: output.status,
            out: String::from_utf8_lossy(&output.stdout).into_owned(),
            err: String::from_utf8_lossy(&output.stderr).into_owned(),
        }
    }

    /// Start it with pipes for the standard streams.
    fn piped(mut self) -> Child {
        self.0
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("the launcher starts")
    }

    /// Start it with nothing attached: for many launchers at once.
    fn detached(mut self) -> Child {
        self.0
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("the launcher starts")
    }
}

/// The program, which keeps its keys where the build keeps what is the tests'
/// own, and leaves this user's as they are.
fn launcher() -> Command {
    let mut command = Command::new(EXE);
    command.env("XDG_STATE_HOME", env!("CARGO_TARGET_TMPDIR"));
    command
}

/// Arguments as text.
fn list(parts: &[&str]) -> Vec<String> {
    parts.iter().map(|part| (*part).to_string()).collect()
}

/// One argument list after another.
fn chain(parts: &[Vec<String>]) -> Vec<String> {
    parts.iter().flatten().cloned().collect()
}

/// What a cell needs to run this program: the program at `BIN`, and the
/// system's own directories wherever they are real directories rather than
/// links into `/usr`.
fn system() -> Vec<String> {
    let mut grants = list(&["--ro", &format!("{EXE}={BIN}")]);
    for dir in ["/usr", "/lib", "/lib64", "/lib32", "/bin", "/sbin"] {
        let real = std::fs::symlink_metadata(dir).is_ok_and(|info| info.is_dir());
        if real {
            grants.extend(list(&["--ro", dir]));
        }
    }
    grants
}

/// What the root of a cell with the system holds: `/proc`, `/dev`, the
/// program, the system's directories, and a link for each of those that the
/// host keeps as a link into `/usr`.
fn expected_root() -> Vec<String> {
    let mut names = list(&["dev", "proc", "rsandbox"]);
    for dir in ["/usr", "/lib", "/lib64", "/lib32", "/bin", "/sbin"] {
        let real = std::fs::symlink_metadata(dir).is_ok_and(|info| info.is_dir());
        let link = std::fs::read_link(dir).is_ok_and(|target| target.is_relative());
        if real || link {
            names.push(dir.trim_start_matches('/').to_string());
        }
    }
    names.sort();
    names
}

/// A text for a path.
fn at(path: &Path) -> String {
    path.to_string_lossy().into_owned()
}

/// Start the launcher with these arguments, and wait for the end.
fn started(args: &[String]) -> Ran {
    let mut command = launcher();
    command.args(args);
    from_command(command).output()
}

/// A launcher built by hand. The variable that takes a lock off is never
/// passed on from the outside: only a test sets it, and on purpose.
fn from_command(mut command: Command) -> Launch {
    command.env_remove(UNLOCK);
    Launch(command)
}

/// `rsandbox` without `run`, for anything else.
fn plain(args: &[&str]) -> Ran {
    started(&list(args))
}

/// `rsandbox run` with the given grants and command, about to be started.
fn run(args: &[String]) -> Launch {
    let mut command = launcher();
    command.arg("run").args(args).env_remove(UNLOCK);
    Launch(command)
}

/// A cell with the system and `extra` grants, about to run one check.
fn checking(extra: &[&str], name: &str, args: &[&str]) -> Launch {
    run(&chain(&[
        system(),
        list(extra),
        list(&["--", BIN, "__check", name]),
        list(args),
    ]))
}

/// The same, run to the end.
fn cell(extra: &[&str], name: &str, args: &[&str]) -> Ran {
    checking(extra, name, args).output()
}

/// Stop a process by signal, through the program itself: this suite may not
/// write `unsafe`, and needs no C library for one call.
fn stop(process: u32, name: &str) {
    let ran = plain(&["__signal", &process.to_string(), name]);
    assert_eq!(
        ran.code(),
        0,
        "could not signal {process}: {}",
        ran.describe()
    );
}

/// Whether `process` holds back every signal that asks it to stop: `HUP`,
/// `INT`, `QUIT` and `TERM`, as the kernel shows its mask.
fn holds_back(process: u32) -> bool {
    text(Path::new(&format!("/proc/{process}/status")))
        .lines()
        .find_map(|line| line.strip_prefix("SigBlk:"))
        .and_then(|mask| u64::from_str_radix(mask.trim(), 16).ok())
        .is_some_and(|mask| mask & 0x4007 == 0x4007)
}

/// Ask a launcher that leads a process group to stop as `timeout` does: the
/// launcher, and at once its group, where the stage is too. A terminal's
/// `Ctrl-C` is the second of the two.
fn stop_with_its_group(process: u32, name: &str) {
    let asked = Command::new("/bin/sh")
        .args(["-c", "kill -s $0 $1; kill -s $0 -- -$1"])
        .args([name, &process.to_string()])
        .status()
        .expect("a shell on the host");
    assert!(asked.success(), "could not signal the group of {process}");
}

/// A fresh directory of this user on the host, for grants that are written to.
fn scratch(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("rsandbox-test-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("a directory of this user");
    dir
}

fn text(path: &Path) -> String {
    std::fs::read_to_string(path).unwrap_or_default()
}

/// Wait for `condition`, looking ten times a second; false when it never held.
fn wait_until(seconds: u64, mut condition: impl FnMut() -> bool) -> bool {
    let deadline = Instant::now() + Duration::from_secs(seconds);
    while !condition() {
        if Instant::now() > deadline {
            return false;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    true
}

/// Wait for a started launcher to end; kill it rather than wait forever.
fn finish(mut child: Child) -> ExitStatus {
    if !wait_until(40, || child.try_wait().ok().flatten().is_some()) {
        let _ = child.kill();
        panic!("the launcher did not end");
    }
    child.wait().expect("the launcher ended")
}

/// The processes on the host whose command line holds `needle`, by the bytes
/// `/proc` shows, with a NUL between arguments.
fn hosts_running(needle: &[u8]) -> Vec<u32> {
    let mut found = Vec::new();
    for entry in std::fs::read_dir("/proc").into_iter().flatten().flatten() {
        let Ok(name) = entry.file_name().into_string() else {
            continue;
        };
        let Ok(pid) = name.parse::<u32>() else {
            continue;
        };
        let Ok(line) = std::fs::read(entry.path().join("cmdline")) else {
            continue;
        };
        if line.windows(needle.len()).any(|window| window == needle) {
            found.push(pid);
        }
    }
    found
}

/// What tells a check of this run from the same check of another run of the
/// suite on this host: its last argument, which the check leaves alone.
fn mark() -> String {
    format!("mark={}", std::process::id())
}

/// The bytes of `/proc` command lines that tell the command of a cell from
/// every other process: it carries the check and its arguments. The three
/// processes before it say no more than `rsandbox run`, once the options are
/// read; they are found by [`family`] instead.
fn needle(parts: &[&str]) -> Vec<u8> {
    let mut needle = Vec::new();
    for part in parts {
        needle.push(0);
        needle.extend_from_slice(part.as_bytes());
    }
    needle.push(0);
    needle
}

/// A process and its parent, as `/proc` names them.
fn parent_of(pid: u32) -> Option<u32> {
    let status = std::fs::read_to_string(format!("/proc/{pid}/status")).ok()?;
    status.lines().find_map(|line| {
        line.strip_prefix("PPid:")
            .and_then(|rest| rest.trim().parse().ok())
    })
}

/// The processes that descend from the launcher `root`, by the parent each
/// names in `/proc`: four once the cell is up, whatever their command lines
/// say.
fn family(root: u32) -> Vec<u32> {
    let mut parents: Vec<(u32, u32)> = Vec::new();
    for entry in std::fs::read_dir("/proc").into_iter().flatten().flatten() {
        if let Ok(pid) = entry.file_name().to_string_lossy().parse::<u32>() {
            if let Some(parent) = parent_of(pid) {
                parents.push((pid, parent));
            }
        }
    }
    let mut found = vec![root];
    loop {
        let mut grew = false;
        for (pid, parent) in &parents {
            if found.contains(parent) && !found.contains(pid) {
                found.push(*pid);
                grew = true;
            }
        }
        if !grew {
            return found;
        }
    }
}

/// Wait until a cell is up: the launcher, the stage, init and the command.
fn cell_up(launcher: u32) -> bool {
    wait_until(10, || family(launcher).len() >= 4)
}

/// How a process ended, as a shell reports it: the code, or 128 plus a signal.
fn ended_with(status: &ExitStatus) -> i32 {
    status
        .code()
        .unwrap_or_else(|| 128 + status.signal().unwrap_or(0))
}

/// Whether this build can take a lock off, as only one with debug assertions can.
fn can_unlock() -> bool {
    if cfg!(debug_assertions) {
        return true;
    }
    eprintln!("skipped: only a build with debug assertions can take a lock off");
    false
}

/// Why this host cannot run cells, if it cannot.
fn unavailable() -> Option<&'static str> {
    static VERDICT: OnceLock<Option<String>> = OnceLock::new();
    let verdict = VERDICT.get_or_init(|| {
        let ran = cell(&[], "exit", &["0"]);
        match ran.code() {
            0 => None,
            125 if ran.err.contains("does not let the user create namespaces") => {
                Some("this system does not let the user create user namespaces".to_string())
            }
            // A /proc with sub-mounts over it, as containers mask theirs: the
            // kernel lets no cell mount one of its own there.
            125 if ran.err.contains("/proc has sub-mounts") => {
                Some("this host's /proc has sub-mounts over it".to_string())
            }
            _ => panic!(
                "a cell with no grants but the system could not be run: {}",
                ran.describe()
            ),
        }
    });
    if let Some(reason) = verdict {
        if std::env::var_os("RSANDBOX_REQUIRE_CELLS").is_some() {
            panic!("cells were required, but {reason}");
        }
        eprintln!("skipped: {reason}");
        return Some("no cells on this host");
    }
    None
}

/// The doctor's report, read as JSON, once.
fn doctor_report() -> &'static serde_json::Value {
    static REPORT: OnceLock<serde_json::Value> = OnceLock::new();
    REPORT.get_or_init(|| {
        let ran = plain(&["doctor", "--json"]);
        assert_eq!(ran.code(), 0, "{}", ran.describe());
        serde_json::from_str(&ran.out).unwrap_or_else(|error| {
            panic!("the doctor's report is not JSON ({error}): {}", ran.out)
        })
    })
}

/// The status the doctor gives a probe.
fn probe_status(name: &str) -> Option<String> {
    doctor_report()["probes"]
        .as_array()?
        .iter()
        .find(|probe| probe["name"] == name)?
        .get("status")?
        .as_str()
        .map(str::to_string)
}

/// A capability of the kernel, as the doctor reports it. Where cells are
/// required, as in continuous integration, a kernel without it fails the
/// suite. A test that returns because the kernel "lacks" something is how
/// eight tests of the network once passed without running, on kernels that
/// had everything: the verdict was read from the report by a line that could
/// not match it.
fn capability(probe: &str) -> bool {
    let present = probe_status(probe).as_deref() == Some("ok");
    if !present && std::env::var_os("RSANDBOX_REQUIRE_CELLS").is_some() {
        panic!(
            "cells were required, and the doctor does not say ok to '{probe}': {}",
            probe_status(probe).unwrap_or_else(|| "there is no such probe".to_string())
        );
    }
    present
}

/// Whether the kernel has Landlock, from the doctor's own report.
fn landlock() -> bool {
    capability("Landlock")
}

/// The version of the kernel's Landlock, from the doctor's report: 0 where
/// it has none.
fn landlock_abi() -> u32 {
    doctor_report()["probes"]
        .as_array()
        .and_then(|probes| probes.iter().find(|probe| probe["name"] == "Landlock"))
        .and_then(|probe| probe["detail"].as_str())
        .and_then(|detail| detail.strip_prefix("ABI version "))
        .and_then(|version| version.parse().ok())
        .unwrap_or(0)
}

/// Whether the kernel closes the sockets of a read-only grant by itself.
/// Only kernels with Landlock ABI 9 do, so it is nowhere required.
fn sockets_closed() -> bool {
    probe_status("read-only sockets").as_deref() == Some("ok")
}

/// This user's ID, as the kernel counts it.
fn user() -> String {
    let status = std::fs::read_to_string("/proc/self/status").expect("own status");
    let line = status
        .lines()
        .find(|line| line.starts_with("Uid:"))
        .expect("Uid line");
    line.split_whitespace()
        .nth(1)
        .expect("real uid")
        .to_string()
}

/// `None` when every path is on this host, else why the test returns.
fn missing(paths: &[&str]) -> Option<&'static str> {
    for path in paths {
        if !Path::new(path).exists() {
            eprintln!("skipped: {path} is not on this host");
            return Some("not on this host");
        }
    }
    None
}

// ---- what a cell holds --------------------------------------------------------------------

#[test]
fn a_cell_sees_only_what_was_granted() {
    if unavailable().is_some() {
        return;
    }
    for absent in [
        "/etc/passwd",
        "/etc",
        "/root",
        "/home",
        "/var",
        "/opt",
        "/srv",
        "/sys",
    ] {
        let ran = cell(&[], "gone", &[absent]);
        assert!(
            ran.passed(),
            "{absent} should not exist: {}",
            ran.describe()
        );
    }
    // By name: the root holds what the cell is made of, and nothing else.
    let ran = cell(&[], "root", &[]);
    assert_eq!(
        ran.out.trim_end(),
        format!("ok root: {}", expected_root().join(" ")),
        "{}",
        ran.describe()
    );
    let ran = cell(&[], "read", &["/proc/version"]);
    assert!(ran.passed(), "{}", ran.describe());
    let ran = cell(&["--ro", "/etc/passwd"], "read", &["/etc/passwd"]);
    assert!(ran.passed(), "{}", ran.describe());
    let ran = cell(&["--ro", "/etc/passwd"], "gone", &["/etc/shadow"]);
    assert!(ran.passed(), "{}", ran.describe());
}

#[test]
fn a_grant_may_be_placed_somewhere_else() {
    if unavailable().is_some() {
        return;
    }
    let dir = scratch("placed");
    std::fs::write(dir.join("note.txt"), "a note\n").unwrap();
    let grant = format!("{}=/data/note.txt", dir.join("note.txt").display());
    let ran = cell(&["--ro", &grant], "read", &["/data/note.txt"]);
    assert!(ran.passed(), "{}", ran.describe());
    // The directory it is in was not granted, so the file's old name is not there.
    let ran = cell(&["--ro", &grant], "gone", &[&at(&dir)]);
    assert!(ran.passed(), "{}", ran.describe());
}

#[test]
fn a_read_only_grant_refuses_writes_and_keeps_the_host_as_it_was() {
    if unavailable().is_some() {
        return;
    }
    let dir = scratch("readonly");
    std::fs::write(dir.join("file.txt"), "as it was\n").unwrap();
    let file = at(&dir.join("file.txt"));
    let ran = cell(&["--ro", &at(&dir)], "nowrite", &[&file]);
    assert!(ran.passed(), "{}", ran.describe());
    let ran = cell(&["--ro", &at(&dir)], "write", &[&file, "changed"]);
    assert_eq!(
        ran.code(),
        1,
        "a write through a read-only grant: {}",
        ran.describe()
    );
    assert_eq!(text(&dir.join("file.txt")), "as it was\n");
}

#[test]
fn a_writable_grant_takes_writes_that_reach_the_host() {
    if unavailable().is_some() {
        return;
    }
    let dir = scratch("writable");
    let file = at(&dir.join("new.txt"));
    let ran = cell(&["--rw", &at(&dir)], "write", &[&file, "hello"]);
    assert!(ran.passed(), "{}", ran.describe());
    assert_eq!(text(&dir.join("new.txt")), "hello");
    // Nothing else of the host became writable.
    let ran = cell(&["--rw", &at(&dir)], "gone", &["/etc/passwd"]);
    assert!(ran.passed(), "{}", ran.describe());
}

#[test]
fn a_read_only_grant_inside_a_writable_one_stays_read_only() {
    if unavailable().is_some() {
        return;
    }
    let dir = scratch("nested");
    std::fs::create_dir_all(dir.join("inner")).unwrap();
    std::fs::write(dir.join("inner/kept.txt"), "kept\n").unwrap();
    let grants = ["--rw", &at(&dir), "--ro", &at(&dir.join("inner"))];
    // Grants mount where they are on the host, the parent before the child.
    let ran = cell(&grants, "nowrite", &[&at(&dir.join("inner/kept.txt"))]);
    assert!(ran.passed(), "{}", ran.describe());
    let made = at(&dir.join("made.txt"));
    let ran = cell(&grants, "write", &[&made, "made"]);
    assert!(ran.passed(), "{}", ran.describe());
    assert_eq!(text(&dir.join("made.txt")), "made");
}

#[test]
fn a_tmpfs_of_the_cell_takes_writes_and_keeps_them_to_itself() {
    if unavailable().is_some() {
        return;
    }
    let ran = cell(
        &["--tmpfs", "/scratch"],
        "write",
        &["/scratch/note", "mine"],
    );
    assert!(ran.passed(), "{}", ran.describe());
    // The next cell gets an empty one.
    let ran = cell(&["--tmpfs", "/scratch"], "gone", &["/scratch/note"]);
    assert!(ran.passed(), "{}", ran.describe());
}

#[test]
fn a_tmpfs_may_hold_a_grant_whatever_order_they_are_given_in() {
    if unavailable().is_some() {
        return;
    }
    let dir = scratch("in-tmpfs");
    let work = format!("{}=/place/work", dir.display());
    // A cell with grants that are text, for a grant whose path is not constant.
    let check = |grants: &[String], name: &str, args: &[&str]| {
        run(&chain(&[
            system(),
            grants.to_vec(),
            list(&["--", BIN, "__check", name]),
            list(args),
        ]))
        .output()
    };
    for grants in [
        list(&["--tmpfs", "/place", "--rw", &work]),
        list(&["--rw", &work, "--tmpfs", "/place"]),
    ] {
        let wrote = check(
            &grants,
            "write",
            &["/place/work/new.txt", "reaches the host"],
        );
        assert!(wrote.passed(), "{grants:?}: {}", wrote.describe());
        let wrote = check(&grants, "write", &["/place/stays.txt", "in the cell"]);
        assert!(wrote.passed(), "{grants:?}: {}", wrote.describe());
    }
    assert_eq!(text(&dir.join("new.txt")), "reaches the host");
    // What went to the tmpfs stayed in its cell: the next one finds nothing.
    let ran = check(
        &list(&["--tmpfs", "/place", "--rw", &work]),
        "gone",
        &["/place/stays.txt"],
    );
    assert!(ran.passed(), "{}", ran.describe());
}

#[test]
fn a_tmpfs_under_a_read_only_grant_hides_what_the_host_keeps_there() {
    if unavailable().is_some() {
        return;
    }
    let dir = scratch("hidden");
    std::fs::create_dir_all(dir.join("inner/kept")).unwrap();
    std::fs::write(dir.join("inner/kept/secret.txt"), "a secret\n").unwrap();
    let secret = at(&dir.join("inner/kept/secret.txt"));
    // The tmpfs is named last, and comes after the grant it is under.
    let grants = ["--ro", &at(&dir), "--tmpfs", &at(&dir.join("inner"))];
    let ran = cell(&grants, "gone", &[&secret]);
    assert!(ran.passed(), "{}", ran.describe());
    // The hiding is the mount's: it holds with any one lock taken off.
    if can_unlock() {
        for lock in EVERY_LOCK {
            let ran = checking(&grants, "gone", &[&secret])
                .unlocking(&[lock])
                .output();
            assert!(ran.passed(), "{lock:?} off: {}", ran.describe());
        }
    }
    // The place is the cell's own to write to, for as long as the cell lasts.
    let note = at(&dir.join("inner/note.txt"));
    let ran = cell(&grants, "write", &[&note, "mine"]);
    assert!(ran.passed(), "{}", ran.describe());
    assert_eq!(text(&dir.join("inner/kept/secret.txt")), "a secret\n");
    assert!(!dir.join("inner/note.txt").exists());
}

#[test]
fn nothing_is_mounted_through_a_link_of_the_host() {
    if unavailable().is_some() {
        return;
    }
    // Only where the host keeps `/bin` as a link into `/usr`, as merged systems
    // do; a cell with the system in it has `/usr` granted.
    let Some(target) = std::fs::read_link("/bin")
        .ok()
        .filter(|target| target.is_relative())
    else {
        eprintln!("skipped: /bin is no link on this host");
        return;
    };
    if missing(&["/usr/bin/sh"]).is_some() {
        return;
    }
    // The link is kept, and leads into the grant.
    let ran = cell(&[], "link", &["/bin"]);
    assert!(
        ran.out.contains(&format!("leads to {}", target.display())),
        "{}",
        ran.describe()
    );
    // A tmpfs at the link's name is a directory of the cell's own, and
    // `/usr` stays whole: the mount did not go where the link leads.
    let grants = ["--tmpfs", "/bin"];
    let ran = cell(&grants, "link", &["/bin"]);
    assert!(ran.out.contains("is no link"), "{}", ran.describe());
    let ran = cell(&grants, "read", &["/usr/bin/sh"]);
    assert!(ran.passed(), "{}", ran.describe());
}

#[test]
fn without_device_files_dev_is_the_grants_to_fill() {
    if unavailable().is_some() {
        return;
    }
    let dir = scratch("nodev");
    let grants = [
        "--nodev",
        "--tmpfs",
        "/dev",
        "--rw",
        &format!("{}=/dev/shm", dir.display()),
    ];
    let file = "/dev/shm/new.txt";
    let ran = cell(&grants, "write", &[file, "reaches the host"]);
    assert!(ran.passed(), "{}", ran.describe());
    assert_eq!(text(&dir.join("new.txt")), "reaches the host");
    // What was not granted is not there, the device files included.
    let ran = cell(&grants, "gone", &["/dev/null"]);
    assert!(ran.passed(), "{}", ran.describe());
}

#[test]
fn a_directory_granted_read_only_closes_the_sockets_in_it() {
    if unavailable().is_some() {
        return;
    }
    // Sockets of this user on the host, each with something listening: the
    // ones rSandBox knows by name, and one it does not.
    let dir = scratch("sockets");
    let mut listening = Vec::new();
    for name in [
        "bus",
        "docker.sock",
        "ssh-agent",
        "podman/podman.sock",
        "other.sock",
    ] {
        let path = dir.join(name);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        listening.push(std::os::unix::net::UnixListener::bind(&path).unwrap());
    }
    // A cell with the system, grants that are text, and one check.
    let in_cell = |grants: &[String], name: &str, args: &[&str]| {
        run(&chain(&[
            system(),
            grants.to_vec(),
            list(&["--", BIN, "__check", name]),
            list(args),
        ]))
        .output()
    };
    let whole = format!("{}=/runtime", dir.display());
    let read_only = list(&["--ro", &whole]);
    // Read-only: the known ones are closed, on any kernel.
    for closed in ["bus", "docker.sock", "ssh-agent", "podman/podman.sock"] {
        let ran = in_cell(&read_only, "notalk", &[&format!("/runtime/{closed}")]);
        assert!(ran.passed(), "{closed}: {}", ran.describe());
    }
    // The cell's own socket, where it may write, is its to reach.
    let ran = in_cell(
        &list(&["--tmpfs", "/scratch"]),
        "unixsock",
        &["/scratch/talk"],
    );
    assert!(ran.passed(), "{}", ran.describe());
    // Granted by itself beside the directory: that one is reached, and the
    // others stay closed.
    let itself = list(&[
        "--ro",
        &whole,
        "--ro",
        &format!("{}=/runtime/bus", dir.join("bus").display()),
    ]);
    let ran = in_cell(&itself, "talk", &["/runtime/bus"]);
    assert!(ran.passed(), "{}", ran.describe());
    let ran = in_cell(&itself, "notalk", &["/runtime/docker.sock"]);
    assert!(ran.passed(), "{}", ran.describe());
    // For writing, nothing in the directory is closed.
    let ran = in_cell(&list(&["--rw", &whole]), "talk", &["/runtime/bus"]);
    assert!(ran.passed(), "{}", ran.describe());
    // A socket rSandBox does not know: closed only where the kernel closes
    // every socket of a read-only grant, which the doctor reports.
    let check = if sockets_closed() { "notalk" } else { "talk" };
    let ran = in_cell(&read_only, check, &["/runtime/other.sock"]);
    assert!(ran.passed(), "{}", ran.describe());
    drop(listening);
}

#[test]
fn a_link_of_the_host_cannot_lead_a_grant_out_of_the_cell() {
    if unavailable().is_some() {
        return;
    }
    let dir = scratch("link");
    let elsewhere = scratch("elsewhere");
    std::os::unix::fs::symlink(&elsewhere, dir.join("away")).unwrap();
    let grant = format!("{EXE}={}/away/here", dir.display());
    let ran = run(&list(&[
        "--ro",
        &at(&dir),
        "--ro",
        &grant,
        "--",
        "/bin/true",
    ]))
    .output();
    assert_eq!(ran.code(), 125, "{}", ran.describe());
    assert!(
        ran.err.contains("a link is in the way"),
        "the mistake must be named: {}",
        ran.describe()
    );
    // Nothing was made where the link leads.
    assert_eq!(std::fs::read_dir(&elsewhere).unwrap().count(), 0);
}

// ---- the locks, each on its own ------------------------------------------------------------

#[test]
fn mounts_alone_refuse_writes_to_a_read_only_grant() {
    if unavailable().is_some() {
        return;
    }
    if !can_unlock() {
        return;
    }
    let dir = scratch("mounts-alone");
    std::fs::write(dir.join("file.txt"), "as it was\n").unwrap();
    let ran = checking(
        &["--ro", &at(&dir)],
        "nowrite",
        &[&at(&dir.join("file.txt"))],
    )
    .unlocking(&[LANDLOCK, SECCOMP])
    .output();
    assert!(ran.passed(), "{}", ran.describe());
    assert!(
        ran.out.contains("Read-only file system"),
        "the refusal must come from the mount: {}",
        ran.describe()
    );
    assert_eq!(text(&dir.join("file.txt")), "as it was\n");
}

#[test]
fn landlock_alone_refuses_writes_to_a_read_only_grant() {
    if unavailable().is_some() {
        return;
    }
    if !can_unlock() {
        return;
    }
    if !landlock() {
        eprintln!("skipped: this kernel has no Landlock");
        return;
    }
    let dir = scratch("landlock-alone");
    std::fs::write(dir.join("file.txt"), "as it was\n").unwrap();
    let ran = checking(
        &["--ro", &at(&dir)],
        "nowrite",
        &[&at(&dir.join("file.txt"))],
    )
    .unlocking(&[MOUNTS, SECCOMP])
    .output();
    assert!(ran.passed(), "{}", ran.describe());
    assert!(
        ran.out.contains("Permission denied"),
        "the refusal must come from Landlock, not from a read-only mount: {}",
        ran.describe()
    );
    assert_eq!(text(&dir.join("file.txt")), "as it was\n");
}

/// A directory to try every change in: two files, an empty directory, and a
/// directory with a file to remove.
fn to_alter(name: &str) -> PathBuf {
    let dir = scratch(name);
    fill_to_alter(&dir);
    dir
}

fn fill_to_alter(dir: &Path) {
    std::fs::create_dir_all(dir).unwrap();
    std::fs::write(dir.join("file.txt"), "as it was\n").unwrap();
    std::fs::write(dir.join("rename-me.txt"), "named so\n").unwrap();
    std::fs::create_dir_all(dir.join("empty")).unwrap();
    std::fs::create_dir_all(dir.join("sub")).unwrap();
    std::fs::write(dir.join("sub/remove-me.txt"), "kept\n").unwrap();
}

/// Whether `dir` is as [`to_alter`] made it.
fn as_made(dir: &Path) -> bool {
    let mut names: Vec<_> = std::fs::read_dir(dir)
        .unwrap()
        .map(|entry| entry.unwrap().file_name())
        .collect();
    names.sort();
    names == ["empty", "file.txt", "rename-me.txt", "sub"]
        && std::fs::read_dir(dir.join("sub")).unwrap().count() == 1
        && std::fs::read_dir(dir.join("empty")).unwrap().count() == 0
        && text(&dir.join("file.txt")) == "as it was\n"
}

#[test]
fn nothing_in_a_read_only_grant_can_be_changed_by_either_lock_alone() {
    if unavailable().is_some() {
        return;
    }
    // Every change a file or a directory can take, each tried in the cell:
    // written, cut by its path, opened again for writing through
    // /proc/self/fd, made, linked beside it and under another directory,
    // made a symbolic link to, moved, named again, removed.
    let dir = to_alter("alter-locked");
    let ran = cell(&["--ro", &at(&dir)], "noalter", &[&at(&dir)]);
    assert!(ran.passed(), "{}", ran.describe());
    assert!(as_made(&dir), "the host's directory was changed");
    if !can_unlock() {
        return;
    }
    // Each of the two locks alone refuses every one. The filter has no rule
    // for files, and is off with the other lock.
    for (alone, off, says) in [
        (
            "the read-only mount",
            [LANDLOCK, SECCOMP],
            "Read-only file system",
        ),
        ("Landlock", [MOUNTS, SECCOMP], "Permission denied"),
    ] {
        if alone == "Landlock" && !landlock() {
            eprintln!("skipped: this kernel has no Landlock");
            continue;
        }
        let dir = to_alter("alter-alone");
        let ran = checking(&["--ro", &at(&dir)], "noalter", &[&at(&dir)])
            .unlocking(&off)
            .output();
        if alone == "Landlock" && landlock_abi() < 3 {
            // Below its third version, Landlock has no right to cut a file
            // by its path: the read-only mount alone holds that.
            assert_eq!(
                ran.out.trim(),
                "FAILED noalter: changed: truncated by its path",
                "{}",
                ran.describe()
            );
        } else {
            assert!(ran.passed(), "{alone} alone: {}", ran.describe());
            assert!(ran.out.contains(says), "{alone} alone: {}", ran.describe());
        }
        assert!(
            as_made(&dir),
            "{alone} alone: the host's directory was changed"
        );
    }
    // With neither, every change is made: the check sees each.
    let dir = to_alter("alter-open");
    let ran = checking(&["--ro", &at(&dir)], "noalter", &[&at(&dir)])
        .unlocking(&[MOUNTS, LANDLOCK])
        .output();
    assert!(!ran.passed(), "{}", ran.describe());
    for change in [
        "written",
        "truncated by its path",
        "opened again for writing through /proc/self/fd",
        "a file made",
        "a directory made",
        "a link made under another directory",
        "a link made beside it",
        "a symbolic link made",
        "moved to another directory",
        "named again",
        "removed",
        "a directory removed",
    ] {
        assert!(ran.out.contains(change), "{change}: {}", ran.describe());
    }
    assert!(!as_made(&dir));
}

#[test]
fn a_read_only_grant_inside_a_writable_one_is_held_by_the_mount_alone() {
    if unavailable().is_some() || !can_unlock() || !landlock() {
        return;
    }
    // Landlock gives a path the rights of every rule above it as well, and
    // cannot make a directory stricter than one it is in: a read-only grant
    // inside a writable one, as `--rw . --ro ./.git`, is writable as far as
    // Landlock knows. The read-only mount holds it, with Landlock off too.
    let parent = scratch("alter-nested");
    let inner = parent.join("inner");
    let grants = ["--rw", &at(&parent), "--ro", &at(&inner)];
    for off in [vec![], vec![LANDLOCK, SECCOMP]] {
        fill_to_alter(&inner);
        let ran = checking(&grants, "noalter", &[&at(&inner)])
            .unlocking(&off)
            .output();
        assert!(ran.passed(), "{off:?} off: {}", ran.describe());
        assert!(
            as_made(&inner),
            "{off:?} off: the host's directory was changed"
        );
    }
    // With the mounts off, it can be changed. The README says so; this fails
    // when Landlock comes to hold it too, and the README should change with
    // it.
    let _ = std::fs::remove_dir_all(&inner);
    fill_to_alter(&inner);
    let ran = checking(&grants, "noalter", &[&at(&inner)])
        .unlocking(&[MOUNTS, SECCOMP])
        .output();
    assert!(!ran.passed(), "{}", ran.describe());
    assert!(ran.out.contains("written"), "{}", ran.describe());
}

#[test]
fn a_socket_file_and_a_named_pipe_are_made_only_where_the_cell_may_write() {
    if unavailable().is_some() {
        return;
    }
    if !can_unlock() {
        return;
    }
    if !landlock() {
        eprintln!("skipped: this kernel has no Landlock");
        return;
    }
    let dir = scratch("make-socket");
    let read_only = ["--ro", &at(&dir)];
    // Read-only: not made, with any one lock taken off. A right the ruleset
    // does not name is restricted nowhere, so Landlock has to name these two.
    for lock in EVERY_LOCK {
        for (check, file) in [("nomksock", "new.sock"), ("nomkfifo", "new.fifo")] {
            let path = dir.join(file);
            let _ = std::fs::remove_file(&path);
            let ran = checking(&read_only, check, &[&at(&path)])
                .unlocking(&[lock])
                .output();
            assert!(ran.passed(), "{lock:?} off, {check}: {}", ran.describe());
            assert!(
                !path.exists(),
                "{lock:?} off, {check}: it was made on the host"
            );
        }
    }
    // A cell with the system, one more grant, and one check.
    let make = |extra: Vec<String>, path: &str, check: &str| {
        run(&chain(&[
            system(),
            extra,
            list(&["--", BIN, "__check", check]),
            list(&[path]),
        ]))
        .output()
    };
    // Where the cell may write, they are made.
    let writable = list(&["--rw", &at(&dir)]);
    for (file, check) in [("made.sock", "mksock"), ("made.fifo", "mkfifo")] {
        let path = at(&dir.join(file));
        let ran = make(writable.clone(), &path, check);
        assert!(ran.passed(), "{}", ran.describe());
        let _ = std::fs::remove_file(&path);
    }
    let tmpfs = list(&["--tmpfs", "/scratch"]);
    for (path, check) in [("/scratch/sock", "mksock"), ("/scratch/pipe", "mkfifo")] {
        let ran = make(tmpfs.clone(), path, check);
        assert!(ran.passed(), "{}", ran.describe());
    }
}

#[test]
fn the_call_filter_alone_refuses_what_could_change_the_view() {
    if unavailable().is_some() {
        return;
    }
    if !can_unlock() {
        return;
    }
    let dir = scratch("seccomp-alone");
    std::fs::write(dir.join("file.txt"), "as it was\n").unwrap();
    let file = at(&dir.join("file.txt"));
    // Only the filter is on, and the write proves the other two are not.
    let ran = checking(&["--ro", &at(&dir)], "write", &[&file, "changed"])
        .unlocking(&[MOUNTS, LANDLOCK])
        .output();
    assert!(ran.passed(), "{}", ran.describe());
    assert_eq!(text(&dir.join("file.txt")), "changed");
    // A new user namespace is what a process needs to get capabilities over
    // mounts of its own: the filter refuses the call.
    let ran = checking(&[], "nounshare", &[])
        .unlocking(&[MOUNTS, LANDLOCK])
        .output();
    assert!(ran.passed(), "{}", ran.describe());
    assert!(
        ran.out.contains("Operation not permitted"),
        "the filter answers EPERM: {}",
        ran.describe()
    );
    // And with every lock on, as every cell has it.
    let ran = cell(&[], "nounshare", &[]);
    assert!(ran.passed(), "{}", ran.describe());
    // With no lock on, the same call goes through: the refusal was the filter's.
    let ran = checking(&[], "userns", &[]).unlocking(&EVERY_LOCK).output();
    assert!(ran.passed(), "{}", ran.describe());
}

#[test]
fn landlock_refuses_what_the_mounts_would_allow() {
    if unavailable().is_some() {
        return;
    }
    if !can_unlock() {
        return;
    }
    if !landlock() {
        eprintln!("skipped: this kernel has no Landlock");
        return;
    }
    let ran = cell(&[], "landlock", &[]);
    assert!(ran.passed(), "{}", ran.describe());
    // Without Landlock the same write goes through.
    let ran = checking(&[], "landlock", &[])
        .unlocking(&[LANDLOCK])
        .output();
    assert_eq!(ran.code(), 1, "{}", ran.describe());
    let ran = checking(&[], "procwrite", &[])
        .unlocking(&[LANDLOCK])
        .output();
    assert!(ran.passed(), "{}", ran.describe());
}

#[test]
fn every_mount_under_a_read_only_grant_is_read_only() {
    if unavailable().is_some() {
        return;
    }
    if !can_unlock() {
        return;
    }
    let ran = cell(&[], "mounts-ro", &["/usr"]);
    if ran.code() == 125 && ran.err.contains("needs Linux 5.12") {
        eprintln!("skipped: {}", ran.err.trim());
        return;
    }
    assert!(ran.passed(), "{}", ran.describe());
    // With the read-only bit taken off the mounts, the kernel's own table says so.
    let ran = checking(&[], "mounts-ro", &["/usr"])
        .unlocking(&[MOUNTS])
        .output();
    assert_eq!(ran.code(), 1, "{}", ran.describe());
    assert!(ran.out.contains("writable: /usr"), "{}", ran.describe());
}

#[test]
fn a_call_in_the_x32_table_does_not_get_past_the_filter() {
    if unavailable().is_some() {
        return;
    }
    let ran = cell(&[], "x32", &[]);
    if cfg!(target_arch = "x86_64") {
        // The filter kills the process before the kernel looks at the call.
        assert_eq!(
            ran.code(),
            128 + SIGSYS,
            "expected death by SIGSYS: {}",
            ran.describe()
        );
        assert!(ran.out.is_empty(), "{}", ran.describe());
    } else {
        assert!(ran.passed(), "{}", ran.describe());
    }
}

#[test]
fn every_call_the_filter_refuses_is_refused_in_a_cell_before_the_kernel_looks() {
    if unavailable().is_some() {
        return;
    }
    // Every call the filter refuses is made for real in a cell, with
    // arguments that make nothing whoever answers, and each gets the
    // filter's answer. io_uring is among them: its operations run without
    // system calls, so no filter sees them, and the ring is what is refused.
    let ran = cell(&[], "norefused", &[]);
    assert!(ran.passed(), "{}", ran.describe());
    // With the filter off and the other two locks on, the kernel answers
    // each that it does not refuse for want of a capability, and not as the
    // filter does: the refusals were the filter's.
    if can_unlock() {
        let ran = checking(&[], "refused-kernel", &[])
            .unlocking(&[SECCOMP])
            .output();
        assert!(ran.passed(), "{}", ran.describe());
        for answered in [
            "mount of nothing: Bad address",
            "setns to no descriptor: Bad file descriptor",
            "clone asking for a user namespace: Invalid argument",
            "clone3 of nothing: Invalid argument",
            "io_uring_enter on no ring: Bad file descriptor",
            "keyctl with no such command: Operation not supported",
        ] {
            assert!(ran.out.contains(answered), "{answered}: {}", ran.describe());
        }
        // And the check of the refusals fails there: it tells a filter from none.
        let ran = checking(&[], "norefused", &[])
            .unlocking(&[SECCOMP])
            .output();
        assert!(!ran.passed(), "{}", ran.describe());
    }
}

#[test]
fn a_call_that_is_not_on_the_list_does_not_reach_the_kernel() {
    if unavailable().is_some() {
        return;
    }
    // Every number that is not on the list is called for real in a cell, up
    // to well above the last one the kernel gives out: the calls refused by
    // name, those a cell is told the kernel has not, and the numbers of no
    // call, which a later kernel may give to one.
    let ran = cell(&[], "unlisted", &[]);
    assert!(ran.passed(), "{}", ran.describe());
    // The network of the host changes the rules for sockets, and no other.
    let ran = cell(&["--net", "9", "--udp"], "unlisted", &[]);
    assert!(ran.passed(), "{}", ran.describe());
    // With the filter off the kernel answers, and the check says so.
    if can_unlock() {
        let ran = checking(&[], "unlisted", &[])
            .unlocking(&[SECCOMP])
            .output();
        assert!(!ran.passed(), "{}", ran.describe());
    }
}

#[test]
fn groups_of_calls_are_open_where_they_were_asked_for_and_nowhere_else() {
    if unavailable().is_some() {
        return;
    }
    let groups = [
        ("debug", "Operation not permitted"),
        ("aio", "Function not implemented"),
        ("numa", "Function not implemented"),
    ];
    for (group, refusal) in groups {
        // Closed, every call of the group gets the one answer.
        let closed = cell(&[], "group", &[group]);
        assert!(closed.passed(), "{}", closed.describe());
        let said = closed.out.trim();
        assert!(said.split("; ").count() >= 5, "{said}");
        assert!(
            said.split("; ").all(|answer| answer.contains(refusal)),
            "{said}"
        );
        // Open, the kernel answers each, as it does where no filter is.
        let opened = cell(&["--calls", group], "group", &[group]);
        assert!(opened.passed(), "{}", opened.describe());
        if can_unlock() {
            let bare = checking(&[], "group", &[group])
                .unlocking(&[SECCOMP])
                .output();
            assert_eq!(opened.out, bare.out, "{group}");
        }
        if group == "debug" {
            assert!(!opened.out.contains(refusal), "{}", opened.out);
        }
        // It opens nothing else: the other groups are as they were.
        for (other, refusal) in groups.iter().filter(|(other, _)| *other != group) {
            let ran = cell(&["--calls", group], "group", &[other]);
            assert!(
                ran.out.trim().split("; ").all(|it| it.contains(refusal)),
                "{group} opened {other}: {}",
                ran.out
            );
        }
    }
    // Two of them, each with its own option, and one of them twice.
    let both = cell(
        &["--calls", "numa", "--calls=debug", "--calls", "numa"],
        "group",
        &["debug"],
    );
    assert!(
        both.passed() && !both.out.contains("not permitted"),
        "{}",
        both.describe()
    );
    // A name that is none is a mistake of the caller's, and nothing runs.
    for wrong in ["", "ptrace", "Debug", "debug,aio", "all"] {
        let ran = cell(&["--calls", wrong], "exit", &["0"]);
        assert_eq!(ran.code(), 2, "{wrong}: {}", ran.describe());
        assert!(ran.err.contains("debug, aio, numa"), "{}", ran.describe());
    }
}

#[test]
fn the_calls_a_cell_was_given_are_in_its_plan_and_its_record() {
    if unavailable().is_some() {
        return;
    }
    let dir = scratch("calls");
    let path = at(&dir.join("record.jsonl"));
    let line = |options: &[&str]| {
        let _ = std::fs::remove_file(&path);
        let ran = run(&chain(&[
            system(),
            list(&["--record", &path]),
            list(options),
            list(&["--", BIN, "__check", "exit", "0"]),
        ]))
        .output();
        assert_eq!(ran.code(), 0, "{}", ran.describe());
        record(Path::new(&path)).remove(0)
    };
    // A cell that was given none says nothing of it.
    let plain_cell = line(&[]);
    assert_eq!(plain_cell["calls"], serde_json::Value::Null);
    let given = line(&["--calls", "numa", "--calls", "debug"]);
    assert_eq!(given["calls"], serde_json::json!(["debug", "numa"]));
    // The filter is another, and the same one whatever the order of asking.
    assert_ne!(given["host"]["filter"], plain_cell["host"]["filter"]);
    let turned = line(&["--calls", "debug", "--calls", "numa"]);
    assert_eq!(given["host"]["filter"], turned["host"]["filter"]);
    // The profile that builds opens what its tools need, and no more.
    let planned = |options: &[&str]| {
        let ran = plain(&[&["plan"], options].concat());
        assert_eq!(ran.code(), 0, "{}", ran.describe());
        serde_json::from_str::<serde_json::Value>(&ran.out).expect("the answer of plan")["calls"]
            .clone()
    };
    assert_eq!(planned(&["--profile", "shell"]), serde_json::json!([]));
    assert_eq!(
        planned(&["--profile", "build"]),
        serde_json::json!(["debug"])
    );
    assert_eq!(
        planned(&["--profile", "build", "--calls", "aio"]),
        serde_json::json!(["debug", "aio"])
    );
    // A profile that names no group is refused before anything runs.
    let profile = dir.join("wrong.json");
    std::fs::write(&profile, r#"{"description": "x", "calls": ["ptrace"]}"#).unwrap();
    let ran = plain(&["run", "--profile", &at(&profile), "--", "true"]);
    assert_eq!(ran.code(), 2, "{}", ran.describe());
    assert!(
        ran.err.contains("in 'calls'") && ran.err.contains("'ptrace'"),
        "{}",
        ran.describe()
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_call_in_the_32_bit_table_does_not_get_past_the_filter() {
    if unavailable().is_some() || !cfg!(target_arch = "x86_64") {
        return;
    }
    // A 64-bit program can make a call through the 32-bit table with
    // `int 0x80`, where the numbers name other calls. A filter that read the
    // number alone would be passed so; this one kills the process first.
    // Where no filter is, the call goes through, unless this kernel runs no
    // 32-bit calls at all.
    let mut runs_32_bit_calls = None;
    if can_unlock() {
        let open = checking(&[], "i386-open", &[])
            .unlocking(&[SECCOMP])
            .output();
        runs_32_bit_calls = Some(open.out.contains("through the 32-bit table answered"));
        if runs_32_bit_calls == Some(true) {
            assert!(open.passed(), "{}", open.describe());
        }
    }
    let ran = cell(&[], "i386", &[]);
    match runs_32_bit_calls {
        Some(true) => assert_eq!(
            ran.code(),
            128 + SIGSYS,
            "expected death by SIGSYS: {}",
            ran.describe()
        ),
        // A kernel without 32-bit calls refuses them before any filter: the
        // instruction faults, or the call is answered ENOSYS.
        _ => assert!(
            ran.code() == 128 + SIGSYS || ran.code() == 128 + SIGSEGV || ran.passed(),
            "{}",
            ran.describe()
        ),
    }
}

#[test]
fn what_a_file_says_of_itself_is_held_by_the_read_only_mount() {
    if unavailable().is_some() {
        return;
    }
    let dir = scratch("metadata");
    std::fs::write(dir.join("file.txt"), "as it was\n").unwrap();
    let file = at(&dir.join("file.txt"));
    // Its mode, its owner and its times, each set to what it is: refused.
    let ran = cell(&["--ro", &at(&dir)], "nometa", &[&file]);
    assert!(ran.passed(), "{}", ran.describe());
    // Landlock has no rule for what a file says of itself, so of a
    // read-only grant this alone is held by one lock: with the mounts off,
    // it can be changed. The README says so; this fails when Landlock comes
    // to hold it too, and the README should change with it.
    if can_unlock() {
        let ran = checking(&["--ro", &at(&dir)], "nometa", &[&file])
            .unlocking(&[MOUNTS])
            .output();
        assert!(!ran.passed(), "{}", ran.describe());
        assert!(
            ran.out.contains("its mode, its owner, its times"),
            "{}",
            ran.describe()
        );
    }
}

// ---- what else a cell is and is not ---------------------------------------------------------

#[test]
fn a_cell_has_no_network_but_its_own_loopback() {
    if unavailable().is_some() {
        return;
    }
    let listener = TcpListener::bind("127.0.0.1:0").expect("a port on the host");
    listener.set_nonblocking(true).unwrap();
    let port = listener.local_addr().unwrap().port().to_string();
    let ran = cell(&[], "net", &[&port]);
    assert!(ran.passed(), "{}", ran.describe());
    assert!(
        ran.out.contains("refused") || ran.out.contains("unreachable"),
        "silence would prove nothing: {}",
        ran.describe()
    );
    assert!(
        matches!(listener.accept(), Err(ref error) if error.kind() == io::ErrorKind::WouldBlock),
        "the cell reached a port of the host"
    );
    let ran = cell(&[], "loopback", &[]);
    assert!(ran.passed(), "{}", ran.describe());
}

// ---- the network of the host, by grant ------------------------------------------------------

/// A TCP port of the host, with something listening on it.
fn tcp_port() -> (TcpListener, String) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("a port on the host");
    let port = listener
        .local_addr()
        .expect("the number of the port")
        .port();
    (listener, port.to_string())
}

/// Whether this kernel can hold a shared network to grants, from the doctor's
/// own report.
fn network_by_grant() -> bool {
    capability("network by grant")
}

/// `None` where the network can be granted here, else why a test returns.
fn no_network_grant() -> Option<&'static str> {
    if network_by_grant() {
        return None;
    }
    eprintln!("skipped: this kernel cannot hold a shared network to the grants");
    Some("no network by grant on this host")
}

fn shown(port: &str) -> String {
    format!("127.0.0.1:{port}")
}

#[test]
fn a_cell_with_the_network_reaches_the_ports_granted_and_no_others() {
    if unavailable().is_some() || no_network_grant().is_some() {
        return;
    }
    let (first, a) = tcp_port();
    let (second, b) = tcp_port();

    // The port granted is reached, and the host sees it.
    let ran = cell(&["--net", &a], "tcp", &[&shown(&a)]);
    assert!(ran.passed(), "{}", ran.describe());
    // Another port is refused by the kernel, not left silent.
    let ran = cell(&["--net", &a], "notcp", &[&shown(&b)]);
    assert!(ran.passed(), "{}", ran.describe());
    assert!(
        ran.out.contains("Permission denied"),
        "the kernel's refusal was looked for: {}",
        ran.describe()
    );
    first.set_nonblocking(true).unwrap();
    second.set_nonblocking(true).unwrap();
    assert!(
        first.accept().is_ok(),
        "the host saw no connection on the port granted"
    );
    assert!(
        matches!(second.accept(), Err(ref error) if error.kind() == io::ErrorKind::WouldBlock),
        "the cell reached a port that was not granted"
    );

    // A list, and a range that holds the port.
    let ran = cell(&["--net", &format!("{a},{b}")], "tcp", &[&shown(&b)]);
    assert!(ran.passed(), "{}", ran.describe());
    let number: u16 = a.parse().unwrap();
    let range = format!("{}-{number}", number.saturating_sub(2));
    let ran = cell(&["--net", &range], "tcp", &[&shown(&a)]);
    assert!(ran.passed(), "{}", ran.describe());

    // The sixth version of the protocol is held by port the same way.
    // Measured on kernel 7.0; where there is no such loopback, nothing is proven.
    if let Ok(six) = TcpListener::bind("[::1]:0") {
        let port = six.local_addr().unwrap().port().to_string();
        let where_to = format!("[::1]:{port}");
        let ran = cell(&["--net", &port], "tcp", &[&where_to]);
        assert!(ran.passed(), "{}", ran.describe());
        let ran = cell(&["--net", &a], "notcp", &[&where_to]);
        assert!(ran.passed(), "{}", ran.describe());
    }
}

#[test]
fn the_network_without_ports_is_every_port() {
    if unavailable().is_some() || no_network_grant().is_some() {
        return;
    }
    let (_first, a) = tcp_port();
    let (_second, b) = tcp_port();
    for port in [&a, &b] {
        let ran = cell(&["--net"], "tcp", &[&shown(port)]);
        assert!(ran.passed(), "{}", ran.describe());
    }
}

#[test]
fn a_cell_listens_only_where_granted() {
    if unavailable().is_some() || no_network_grant().is_some() {
        return;
    }
    let (probe, p) = tcp_port();
    drop(probe);
    let (probe, q) = tcp_port();
    drop(probe);

    // Nothing may listen: not a port, and not a socket that was never bound,
    // which the kernel would give a port of its own choosing.
    let ran = cell(&["--net"], "nolisten", &[]);
    assert!(ran.passed(), "{}", ran.describe());
    let ran = cell(&["--net"], "notcplisten", &[&p]);
    assert!(ran.passed(), "{}", ran.describe());

    // The port granted, and no other.
    let granted = ["--listen", p.as_str()];
    let ran = cell(&granted, "tcplisten", &[&p]);
    assert!(ran.passed(), "{}", ran.describe());
    let ran = cell(&granted, "notcplisten", &[&q]);
    assert!(ran.passed(), "{}", ran.describe());

    // The host reaches the cell on that port, and reads what it serves.
    let server = checking(&granted, "serve", &[&p]).piped();
    let deadline = Instant::now() + Duration::from_secs(10);
    let client = loop {
        match TcpStream::connect(shown(&p)) {
            Ok(client) => break client,
            Err(_) if Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(50));
            }
            Err(error) => panic!("the host could not reach the cell on port {p}: {error}"),
        }
    };
    client
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let mut line = String::new();
    BufReader::new(&client)
        .read_line(&mut line)
        .expect("what the cell served");
    assert_eq!(line, "from the cell\n");
    assert!(finish(server).success(), "the cell did not end well");

    // A grant to listen is no grant to connect.
    let (_host, a) = tcp_port();
    let ran = cell(&granted, "notcp", &[&shown(&a)]);
    assert!(ran.passed(), "{}", ran.describe());
}

#[test]
fn datagrams_are_granted_all_or_nothing() {
    if unavailable().is_some() || no_network_grant().is_some() {
        return;
    }
    let host = UdpSocket::bind("127.0.0.1:0").expect("a port for datagrams on the host");
    host.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let port = host.local_addr().unwrap().port().to_string();

    let ran = cell(&["--net"], "noudp", &[]);
    assert!(ran.passed(), "{}", ran.describe());
    let ran = cell(&["--net", "--udp"], "udp", &[&shown(&port)]);
    assert!(ran.passed(), "{}", ran.describe());
    let mut buffer = [0u8; 16];
    let (got, from) = host
        .recv_from(&mut buffer)
        .expect("the datagram to reach the host");
    assert_eq!(&buffer[..got], b"rsandbox");
    assert_eq!(
        from.ip(),
        std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)
    );
}

#[test]
fn no_other_socket_family_is_opened_where_the_network_is_shared() {
    if unavailable().is_some() || no_network_grant().is_some() {
        return;
    }
    // Packet, VSOCK, Bluetooth, CAN, TIPC and X.25: each reaches something no
    // grant names. The filter refuses before the kernel is asked, so a family
    // the kernel lacks is refused the same way.
    for family in ["17", "40", "31", "29", "30", "9"] {
        let ran = cell(&["--net"], "nofamily", &[family]);
        assert!(ran.passed(), "family {family}: {}", ran.describe());
        assert!(
            ran.out.contains("Permission denied"),
            "the filter's refusal was looked for, not the kernel's: {}",
            ran.describe()
        );
    }
    // What stays: an abstract socket of the cell's own, to talk to itself.
    // What goes, besides: netlink, which hands a message to the sockets of
    // the host's processes.
    let ran = cell(&["--net"], "nonetlink", &[]);
    assert!(ran.passed(), "{}", ran.describe());
    let ran = cell(&["--net"], "ownabstract", &["rsandbox-own"]);
    assert!(ran.passed(), "{}", ran.describe());
}

/// Landlock looks at the port of a connection when `connect` is called. A send
/// with the flag of Fast Open starts a connection without that call: measured
/// on kernel 6.18, it reached a port that was not granted, where `connect`
/// was refused; 7.0 refuses it as well. The filter refuses the flag on every
/// kernel, and the host sees nothing.
#[test]
fn a_connection_is_not_started_without_the_connect_call() {
    if unavailable().is_some() || no_network_grant().is_some() {
        return;
    }
    let (listener, a) = tcp_port();
    let (probe, b) = tcp_port();
    drop(probe);
    listener.set_nonblocking(true).unwrap();
    for address in [shown(&a), format!("[::1]:{a}")] {
        let ran = cell(&["--net", &b], "fastopen", &[&address]);
        assert!(ran.passed(), "{}", ran.describe());
        for call in ["sendto", "sendmsg", "sendmmsg"] {
            assert!(
                ran.out.contains(&format!("{call} was refused")),
                "the refusal of {call} was looked for: {}",
                ran.describe()
            );
        }
    }
    assert!(
        matches!(listener.accept(), Err(ref error) if error.kind() == io::ErrorKind::WouldBlock),
        "the cell started a connection to a port that was not granted"
    );
}

/// Ports below `net.ipv4.ip_unprivileged_port_start` are the system's to give
/// (1024 on most systems): measured on kernel 7.0, the kernel refuses to bind
/// one for a cell, as for any process without privileges over the network.
/// The launcher says so before the cell is built, where it can know.
#[test]
fn a_port_the_system_keeps_is_not_granted_for_listening() {
    if unavailable().is_some() || no_network_grant().is_some() {
        return;
    }
    let kept = std::fs::read_to_string("/proc/sys/net/ipv4/ip_unprivileged_port_start")
        .expect("the system's lowest port for processes without privileges");
    let lowest: u16 = kept.trim().parse().expect("a port number");
    let ran = checking(&["--listen", "80"], "tcplisten", &["80"]).output();
    if lowest > 80 {
        assert_eq!(ran.code(), 125, "{}", ran.describe());
        assert!(
            ran.err
                .contains("--listen 80: this system keeps ports below"),
            "{}",
            ran.describe()
        );
    } else {
        // The cell is built; whether port 80 is free is the kernel's to say.
        assert_ne!(ran.code(), 125, "{}", ran.describe());
        assert!(
            !ran.err.contains("this system keeps ports"),
            "{}",
            ran.describe()
        );
    }
}

#[test]
fn the_users_abstract_sockets_are_closed_where_the_network_is_shared() {
    if unavailable().is_some() || no_network_grant().is_some() {
        return;
    }
    let name = format!("rsandbox-test-{}", std::process::id());
    let address = SocketAddr::from_abstract_name(name.as_bytes()).expect("a name for a socket");
    // A socket of this user on the host, in the network the cell shares.
    let _host = UnixListener::bind_addr(&address).expect("an abstract socket on the host");
    let ran = cell(&["--net"], "noabstract", &[&name]);
    assert!(ran.passed(), "{}", ran.describe());
    assert!(
        ran.out.contains("not permitted"),
        "the kernel's refusal was looked for: {}",
        ran.describe()
    );
}

#[test]
fn the_network_is_not_shared_without_the_lock_that_holds_it() {
    if unavailable().is_some() || !can_unlock() {
        return;
    }
    // Landlock holds the ports; the filter closes the ways around it. Neither
    // can do without the other, so with either off the network stays the cell's.
    for (lock, said) in [
        (LANDLOCK, "the network is not shared without Landlock"),
        (SECCOMP, "the network is not shared without Seccomp"),
    ] {
        let ran = checking(&["--net"], "exit", &["0"])
            .unlocking(&[lock])
            .output();
        assert_eq!(ran.code(), 125, "{}", ran.describe());
        assert!(ran.err.contains(said), "{}", ran.describe());
    }
}

#[test]
fn a_cell_sees_none_of_the_host_s_processes() {
    if unavailable().is_some() {
        return;
    }
    let ran = cell(&[], "pid", &[]);
    assert!(ran.passed(), "{}", ran.describe());
    let ran = cell(&[], "procs", &[]);
    assert_eq!(ran.out.trim_end(), "ok procs: 1 2", "{}", ran.describe());
}

#[test]
fn cells_that_run_at_once_see_nothing_of_each_other() {
    if unavailable().is_some() {
        return;
    }
    // Another cell, up and running the whole time.
    let other = checking(&["--tmpfs", "/scratch"], "sleep", &["66"]).piped();
    assert!(cell_up(other.id()), "the other cell never started");
    // It has no process in this one.
    let ran = cell(&[], "procs", &[]);
    assert_eq!(ran.out.trim_end(), "ok procs: 1 2", "{}", ran.describe());
    // A directory of the same name is another cell's own.
    let written = cell(&["--tmpfs", "/scratch"], "write", &["/scratch/mine", "x"]);
    assert!(written.passed(), "{}", written.describe());
    let seen = cell(&["--tmpfs", "/scratch"], "gone", &["/scratch/mine"]);
    assert!(
        seen.passed(),
        "a file of another cell's directory is there: {}",
        seen.describe()
    );
    stop(other.id(), "TERM");
    let status = finish(other);
    // The launcher ends the way the command did: by the signal it was passed on.
    assert_eq!(
        ended_with(&status),
        143,
        "the other cell did not end as asked"
    );
}

#[test]
fn the_command_runs_as_the_user_and_in_a_session_of_its_own() {
    if unavailable().is_some() {
        return;
    }
    let ran = cell(&[], "uid", &[&user()]);
    assert!(ran.passed(), "{}", ran.describe());
    for check in ["sid", "fds", "mask"] {
        let ran = cell(&[], check, &[]);
        assert!(ran.passed(), "{}", ran.describe());
    }
}

#[test]
fn what_a_caller_hands_on_changes_nothing_in_the_cell() {
    if unavailable().is_some() {
        return;
    }
    // Signals held back, and the mark of a process that may not dump core:
    // the command gets neither, and dumps core as any program may.
    for check in ["mask", "dumpable"] {
        let mut args = list(&["__inherited", EXE, "run"]);
        args.extend(system());
        args.extend(list(&["--", BIN, "__check", check]));
        let ran = started(&args);
        assert!(ran.passed(), "{check}: {}", ran.describe());
    }
    // And the launcher still hears its children and a request to stop.
    let mut command = launcher();
    command
        .arg("__inherited")
        .arg(EXE)
        .arg("run")
        .args(system())
        .args(["--", BIN, "__check", "sleep", "64"]);
    let child = from_command(command).piped();
    assert!(cell_up(child.id()), "the cell never started");
    stop(child.id(), "TERM");
    let status = finish(child);
    assert_eq!(
        ended_with(&status),
        143,
        "the launcher did not end as the command did"
    );
}

#[test]
fn the_cell_s_own_process_is_out_of_reach() {
    if unavailable().is_some() {
        return;
    }
    let ran = cell(&[], "hidden", &[]);
    assert!(ran.passed(), "{}", ran.describe());
}

#[test]
fn the_cell_has_the_device_files_programs_need_and_no_others() {
    if unavailable().is_some() {
        return;
    }
    for check in ["dev", "pty"] {
        let ran = cell(&[], check, &[]);
        assert!(ran.passed(), "{}", ran.describe());
    }
    let ran = cell(&["--nodev"], "nodev", &[]);
    assert!(ran.passed(), "{}", ran.describe());
    for absent in ["/dev/sda", "/dev/kvm", "/dev/tty", "/dev/mem"] {
        let ran = cell(&[], "gone", &[absent]);
        assert!(ran.passed(), "{absent}: {}", ran.describe());
    }
}

#[test]
fn a_device_file_works_when_it_is_the_grant_and_is_inert_inside_a_directory() {
    if unavailable().is_some() {
        return;
    }
    // A cell with grants that are text.
    let in_cell = |grants: &[&str], name: &str, args: &[&str]| {
        run(&chain(&[
            system(),
            list(grants),
            list(&["--", BIN, "__check", name]),
            list(args),
        ]))
        .output()
    };
    // Granted by itself, it works, for writing too.
    let wrote = in_cell(
        &["--rw", "/dev/null=/dev/mine"],
        "write",
        &["/dev/mine", "x"],
    );
    assert!(wrote.passed(), "{}", wrote.describe());
    // Granted read-only, it is: opened for reading, not for writing. Only
    // the second lock can hold a device read-only, so this needs Landlock.
    if landlock() {
        let read_only = ["--nodev", "--ro", "/dev/null=/dev/mine"];
        let read = in_cell(&read_only, "read", &["/dev/mine"]);
        assert!(read.passed(), "{}", read.describe());
        let wrote = in_cell(&read_only, "nowrite", &["/dev/mine"]);
        assert!(wrote.passed(), "{}", wrote.describe());
    }
    // Granted as part of a directory, a device file is inert: the grant did
    // not name it. Without device files of its own, the cell may have the
    // host's `/dev` whole, and still may use none of it.
    let whole = ["--nodev", "--ro", "/dev"];
    for check in ["noread", "nowrite"] {
        let ran = in_cell(&whole, check, &["/dev/null"]);
        assert!(ran.passed(), "{check}: {}", ran.describe());
    }
    // A device cannot be granted read-only where that would not hold: the
    // cell already has it for writing, or it is granted so somewhere else.
    let cases: Vec<(Vec<&str>, &str)> = vec![
        (
            vec!["--ro", "/dev/null=/dev/mine"],
            "already has for writing",
        ),
        (
            vec![
                "--nodev",
                "--rw",
                "/dev/urandom=/dev/first",
                "--ro",
                "/dev/urandom=/dev/mine",
            ],
            "writable under every name",
        ),
    ];
    for (grants, complaint) in cases {
        let ran = in_cell(&grants, "exit", &["0"]);
        assert_eq!(ran.code(), 125, "{grants:?}: {}", ran.describe());
        assert!(
            ran.err.contains(complaint),
            "{grants:?}: expected '{complaint}' in: {}",
            ran.describe()
        );
    }
}

#[test]
fn nothing_of_the_launcher_is_inherited_but_the_streams() {
    if unavailable().is_some() {
        return;
    }
    for absent in ["HOME", "PATH", "USER", "SHELL", "LD_LIBRARY_PATH"] {
        let ran = cell(&[], "env", &[absent]);
        assert!(ran.passed(), "{absent} must not be set: {}", ran.describe());
    }
    let ran = checking(&[], "env", &["SECRET_TOKEN"])
        .with_env("SECRET_TOKEN", "it-would-leak")
        .output();
    assert!(ran.passed(), "{}", ran.describe());
    let grants = ["--env", "HOME=/home/me", "--env", "PATH=/usr/bin"];
    let ran = cell(&grants, "env", &["HOME=/home/me"]);
    assert!(ran.passed(), "{}", ran.describe());
    let ran = cell(&["--env", "HOME=/home/me"], "env", &["PATH"]);
    assert!(ran.passed(), "{}", ran.describe());
}

#[test]
fn the_command_holds_no_capability_even_where_root_started_the_cell() {
    if unavailable().is_some() {
        return;
    }
    if missing(&["/usr/bin/unshare", "/usr/bin/cat", "/usr/bin/sh"]).is_some() {
        return;
    }
    // Root of a user namespace, as in a container. Where the system lets only
    // programs with a profile have capabilities in one, there is none to be.
    let restricted = "/proc/sys/kernel/apparmor_restrict_unprivileged_userns";
    let root_is_there = !std::fs::read_to_string(restricted).is_ok_and(|text| text.trim() == "1");
    if !root_is_there {
        eprintln!("skipped in part: this system lets `unshare` have no capability");
    }
    for as_root in [false, true] {
        if as_root && !root_is_there {
            continue;
        }
        for extra in [&[][..], &["--net"], &["--pids", "50"]] {
            let args = chain(&[
                list(&["run"]),
                system(),
                list(&["--env", "PATH=/usr/bin:/bin"]),
                list(extra),
                // Of the command, and of what it starts.
                list(&[
                    "--",
                    "sh",
                    "-c",
                    "cat /proc/$$/status; cat /proc/self/status",
                ]),
            ]);
            let mut command = if as_root {
                let mut command = Command::new("unshare");
                command
                    .args(["-Ur", "--", EXE])
                    .env("XDG_STATE_HOME", env!("CARGO_TARGET_TMPDIR"));
                command
            } else {
                launcher()
            };
            command.args(args).env_remove(UNLOCK);
            let ran = Launch(command).output();
            assert_eq!(ran.code(), 0, "root: {as_root}: {}", ran.describe());
            let every = |field: &str| -> Vec<String> {
                ran.out
                    .lines()
                    .filter_map(|line| line.strip_prefix(field)?.strip_prefix(':'))
                    .map(|said| said.split_whitespace().next().unwrap().to_string())
                    .collect()
            };
            // Root of its namespace is what it is meant to be.
            let is_root = every("Uid").iter().all(|uid| uid == "0");
            assert_eq!(is_root, as_root, "{}", ran.describe());
            for set in ["CapInh", "CapPrm", "CapEff", "CapBnd", "CapAmb"] {
                assert_eq!(
                    every(set),
                    ["0000000000000000"; 2],
                    "root: {as_root}, {extra:?}, {set}"
                );
            }
            assert_eq!(every("NoNewPrivs"), ["1"; 2]);
            assert_eq!(every("Seccomp"), ["2"; 2]);
        }
    }
}

#[test]
fn a_program_is_found_through_the_path_of_the_cell_only() {
    if unavailable().is_some() {
        return;
    }
    if missing(&["/usr/bin/id"]).is_some() {
        return;
    }
    let ran = run(&chain(&[
        system(),
        list(&["--env", "PATH=/nonexistent:/usr/bin", "--", "id"]),
    ]))
    .output();
    assert_eq!(ran.code(), 0, "{}", ran.describe());
    assert!(ran.out.contains("uid="), "{}", ran.describe());
    let ran = run(&chain(&[system(), list(&["--", "id"])]))
        .with_env("PATH", "/usr/bin")
        .output();
    assert_eq!(
        ran.code(),
        127,
        "the launcher's PATH must not be used: {}",
        ran.describe()
    );
    assert!(ran.err.contains("PATH"), "{}", ran.describe());
}

#[test]
fn the_standard_streams_pass_straight_through() {
    if unavailable().is_some() {
        return;
    }
    let mut child = checking(&[], "cat", &[]).piped();
    child.stdin.take().unwrap().write_all(b"ping\n").unwrap();
    let mut out = String::new();
    child
        .stdout
        .take()
        .unwrap()
        .read_to_string(&mut out)
        .unwrap();
    let status = finish(child);
    assert!(status.success(), "the command did not end well");
    assert_eq!(out, "ping\n");
}

#[test]
fn large_output_is_not_held_up() {
    if unavailable().is_some() {
        return;
    }
    if missing(&["/bin/sh", "/usr/bin/head", "/usr/bin/tr"]).is_some() {
        return;
    }
    let ran = run(&list(&[
        "--ro",
        "/usr",
        "--",
        "/bin/sh",
        "-c",
        "head -c 3000000 /dev/zero | tr '\\0' x",
    ]))
    .output();
    assert_eq!(ran.code(), 0, "{}", ran.describe());
    assert_eq!(ran.out.len(), 3_000_000, "{}", ran.describe());
    assert!(ran.out.bytes().all(|byte| byte == b'x'));
}

#[test]
fn a_shell_pipeline_works_inside_a_cell() {
    if unavailable().is_some() {
        return;
    }
    if missing(&["/bin/sh"]).is_some() {
        return;
    }
    let ran = run(&list(&[
        "--ro",
        "/usr",
        "--",
        "/bin/sh",
        "-c",
        "echo hi | cat; exit 3",
    ]))
    .output();
    assert_eq!(ran.out.trim_end(), "hi", "{}", ran.describe());
    assert_eq!(ran.code(), 3, "{}", ran.describe());
}

#[test]
fn the_working_directory_is_the_one_given() {
    if unavailable().is_some() {
        return;
    }
    let dir = scratch("cwd");
    let ran = cell(&["--ro", &at(&dir), "--cwd", &at(&dir)], "cwd", &[]);
    assert_eq!(
        ran.out.trim_end(),
        format!("ok cwd: {}", dir.display()),
        "{}",
        ran.describe()
    );
    // One that is not inside the cell is a fault of the cell, not of the command.
    let ran = cell(&["--cwd", "/no/such/dir"], "cwd", &[]);
    assert_eq!(ran.code(), 125, "{}", ran.describe());
}

#[test]
fn a_process_left_behind_does_not_stay_behind_as_a_zombie() {
    if unavailable().is_some() {
        return;
    }
    let ran = cell(&[], "orphans", &[]);
    assert!(ran.passed(), "{}", ran.describe());
}

// ---- how a cell ends ----------------------------------------------------------------------

#[test]
fn the_exit_code_is_the_command_s() {
    if unavailable().is_some() {
        return;
    }
    for code in [0, 1, 7, 42, 255] {
        let ran = cell(&[], "exit", &[&code.to_string()]);
        assert_eq!(ran.code(), code, "{}", ran.describe());
    }
}

#[test]
fn a_command_that_dies_by_signal_is_reported_as_such() {
    if unavailable().is_some() {
        return;
    }
    let ran = cell(&[], "sigterm", &[]);
    assert_eq!(ran.code(), 128 + 15, "{}", ran.describe());
    if missing(&["/bin/sh"]).is_some() {
        return;
    }
    // The line about it tells a signal from the number that a command can
    // give by itself: the exit of the launcher is the same for both.
    for (script, code, ended_by) in [
        ("kill -ABRT $$", 134, Some(6)),
        ("exit 134", 134, None),
        ("kill -SEGV $$", 139, Some(11)),
        ("exit 139", 139, None),
        ("kill -KILL $$", 137, Some(9)),
        ("exit 137", 137, None),
        // One that something else died of is not the command's.
        ("sh -c 'kill -ABRT $$'; exit 134", 134, None),
    ] {
        let ran = run(&chain(&[
            system(),
            list(&["--result", "2", "--", "/bin/sh", "-c", script]),
        ]))
        .output();
        assert_eq!(ran.code(), code, "{script}: {}", ran.describe());
        let line = line_of_last(&ran);
        let said = (
            &line["ended"],
            line["code"].as_i64(),
            line["signal"].as_i64(),
        );
        match ended_by {
            Some(signal) => assert_eq!(said, (&"signal".into(), None, Some(signal)), "{script}"),
            None => assert_eq!(said, (&"exit".into(), Some(code.into()), None), "{script}"),
        }
    }
}

#[test]
fn whatever_the_command_left_behind_ends_with_it() {
    if unavailable().is_some() {
        return;
    }
    if missing(&["/bin/sh"]).is_some() {
        return;
    }
    // So long that no other sleep of this host is.
    let long = format!("62.{}", std::process::id());
    let mark = needle(&["sleep", &long]);
    let started = Instant::now();
    let ran = run(&list(&[
        "--ro",
        "/usr",
        "--",
        "/bin/sh",
        "-c",
        &format!("sleep {long} & echo done"),
    ]))
    .output();
    assert_eq!(ran.out.trim_end(), "done", "{}", ran.describe());
    assert!(
        started.elapsed() < Duration::from_secs(10),
        "the launcher waited for a background process"
    );
    assert!(
        wait_until(5, || hosts_running(&mark).is_empty()),
        "a background process outlived its command"
    );
}

/// Start a check that writes `ready` into `log` once it is up and waiting.
fn waiting(name: &str, log: &Path) -> Child {
    let child = checking(&["--rw", &at(log.parent().unwrap())], name, &[&at(log)]).piped();
    assert!(
        wait_until(10, || text(log) == "ready\n"),
        "the command never started"
    );
    child
}

#[test]
fn a_stop_request_reaches_the_command_first() {
    if unavailable().is_some() {
        return;
    }
    let dir = scratch("trap");
    let log = dir.join("log");
    let child = waiting("trap", &log);
    stop(child.id(), "TERM");
    let status = finish(child);
    assert_eq!(
        status.code(),
        Some(0),
        "the command was not let to end well"
    );
    assert_eq!(text(&log), "caught\n");
}

#[test]
fn a_second_request_ends_the_command_at_once() {
    if unavailable().is_some() {
        return;
    }
    let dir = scratch("second");
    let log = dir.join("log");
    let child = waiting("stubborn", &log);
    let asked = Instant::now();
    stop(child.id(), "TERM");
    std::thread::sleep(Duration::from_secs(1));
    stop(child.id(), "TERM");
    let status = finish(child);
    assert_eq!(
        status.signal(),
        Some(SIGKILL),
        "the command ignored two requests"
    );
    // Not by the end of the grace, which ends it in the same way.
    assert!(asked.elapsed() < Duration::from_secs(8));
}

#[test]
fn one_request_that_comes_by_two_ways_is_one() {
    if unavailable().is_some() {
        return;
    }
    if missing(&["/bin/sh", "/usr/bin/sleep"]).is_some() {
        return;
    }
    // A command that cleans up when it is asked to stop, and needs a while
    // for it. Taken for two, the request would kill it before it is done.
    let cleans_up = "trap '/usr/bin/sleep 0.3; echo cleaned; exit 5' INT TERM
        echo up; while :; do /usr/bin/sleep 0.05; done";
    let one = |name: &str| {
        let mut launch = run(&list(&["--ro", "/usr", "--", "/bin/sh", "-c", cleans_up]));
        launch.0.process_group(0);
        let mut child = launch.piped();
        let mut out = BufReader::new(child.stdout.take().unwrap());
        let mut said = String::new();
        out.read_line(&mut said).unwrap();
        assert_eq!(said, "up\n", "the command never started");
        stop_with_its_group(child.id(), name);
        let status = finish(child);
        out.read_to_string(&mut said).unwrap();
        (said, status.code(), status.signal())
    };
    let ended: Vec<_> = std::thread::scope(|scope| {
        let threads: Vec<_> = (0..4)
            .map(|_| scope.spawn(|| ["INT", "TERM"].repeat(3).into_iter().map(one).collect()))
            .collect();
        threads
            .into_iter()
            .flat_map(|thread| -> Vec<_> { thread.join().unwrap() })
            .collect()
    });
    let well = ("up\ncleaned\n".to_string(), Some(5), None);
    let others: Vec<_> = ended.iter().filter(|end| **end != well).collect();
    assert!(
        others.is_empty(),
        "{} of {} were not let to clean up: {others:?}",
        others.len(),
        ended.len()
    );
}

#[test]
fn a_command_that_ignores_the_request_gets_a_grace_period() {
    if unavailable().is_some() {
        return;
    }
    let dir = scratch("grace");
    let log = dir.join("log");
    let child = waiting("stubborn", &log);
    let asked = Instant::now();
    stop(child.id(), "TERM");
    let status = finish(child);
    let waited = asked.elapsed();
    assert_eq!(status.signal(), Some(SIGKILL), "not made to end");
    assert!(
        waited >= Duration::from_secs(9),
        "ended before the grace was over: {waited:?}"
    );
    assert!(
        waited < Duration::from_secs(25),
        "ended long after the grace: {waited:?}"
    );
}

#[test]
fn every_way_of_asking_to_stop_reaches_the_command() {
    if unavailable().is_some() {
        return;
    }
    for (name, number, seconds) in [("INT", 2, "71"), ("HUP", 1, "72"), ("QUIT", 3, "73")] {
        let child = checking(&[], "sleep", &[seconds]).piped();
        assert!(cell_up(child.id()), "{name}: the cell never started");
        stop(child.id(), name);
        let status = finish(child);
        assert_eq!(
            status.signal(),
            Some(number),
            "{name}: the launcher must end the way the command did"
        );
    }
}

#[test]
fn a_request_to_stop_is_kept_whenever_it_comes() {
    if unavailable().is_some() {
        return;
    }
    // From before the launcher listens until the command has run a while: a
    // cell takes milliseconds to build, and more on a busy machine. One that
    // was forgotten would show as a command killed at the end of the grace.
    let next = std::sync::atomic::AtomicU32::new(0);
    let ended = std::sync::Mutex::new(Vec::new());
    std::thread::scope(|scope| {
        for _ in 0..8 {
            scope.spawn(|| {
                loop {
                    let after = 100 * next.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    if after > 16_000 {
                        return;
                    }
                    let mut launch = checking(&[], "sleep", &["74"]);
                    launch.0.process_group(0);
                    let mut child = launch.piped();
                    let mut err = child.stderr.take().unwrap();
                    std::thread::sleep(Duration::from_micros(after.into()));
                    // Every other one is asked with the processes that build
                    // the cell, as a terminal asks them all.
                    if after % 200 == 0 {
                        stop(child.id(), "TERM");
                    } else {
                        stop_with_its_group(child.id(), "TERM");
                    }
                    let status = finish(child);
                    let mut said = String::new();
                    err.read_to_string(&mut said).unwrap();
                    ended.lock().unwrap().push((after, status.signal(), said));
                }
            });
        }
    });
    let mut others = ended.into_inner().unwrap();
    assert_eq!(others.len(), 161);
    others.retain(|(_, signal, _)| *signal != Some(SIGTERM));
    others.sort_unstable();
    assert!(
        others.is_empty(),
        "asked to stop so many microseconds after the start, and ended by: {others:?}"
    );
}

#[test]
fn an_alarm_from_elsewhere_ends_nothing() {
    if unavailable().is_some() {
        return;
    }
    let mut child = checking(&[], "sleep", &["60"]).piped();
    assert!(cell_up(child.id()), "the cell never started");
    stop(child.id(), "ALRM");
    std::thread::sleep(Duration::from_millis(500));
    assert!(
        child.try_wait().unwrap().is_none() && family(child.id()).len() >= 4,
        "an alarm from elsewhere ended the cell"
    );
    // The grace period is the only alarm that counts, and it still does.
    stop(child.id(), "TERM");
    let status = finish(child);
    assert_eq!(
        ended_with(&status),
        143,
        "the launcher did not end as the command did"
    );
}

#[test]
fn killing_the_launcher_ends_the_cell() {
    if unavailable().is_some() {
        return;
    }
    let mut child = checking(&[], "sleep", &["61", &mark()]).piped();
    assert!(cell_up(child.id()), "the cell never started");
    child.kill().expect("the launcher is signalled");
    child.wait().expect("the launcher is gone");
    assert!(
        wait_until(5, || hosts_running(&needle(&[
            "__check",
            "sleep",
            "61",
            &mark()
        ]))
        .is_empty()),
        "the cell outlived its launcher"
    );
}

#[test]
fn killing_the_launcher_ends_a_cell_that_ignores_requests_at_once() {
    if unavailable().is_some() {
        return;
    }
    let dir = scratch("killed");
    let log = dir.join("log");
    let mut child = waiting("stubborn", &log);
    let marks = format!("{}\0", log.display());
    child.kill().expect("the launcher is signalled");
    child.wait().expect("the launcher is gone");
    assert!(
        wait_until(5, || hosts_running(marks.as_bytes()).is_empty()),
        "the cell outlived its launcher: the grace period is for a request, not for this"
    );
}

#[test]
fn a_cell_can_be_told_how_many_processes_it_may_run() {
    if unavailable().is_some() {
        return;
    }
    // Without a limit, every process can be started.
    let ran = cell(&[], "pids", &["6"]);
    assert_eq!(ran.code(), 1, "{}", ran.describe());
    assert!(
        ran.out.contains("all 6 processes started"),
        "{}",
        ran.describe()
    );
    if let Some(reason) = old_kernel(&ran) {
        eprintln!("skipped: {reason}");
        return;
    }
    // The limit counts the command and all it starts: nothing that works for
    // the cell is charged to it.
    for (limit, started) in [(1, 0), (2, 1), (4, 3)] {
        let ran = cell(&["--pids", &limit.to_string()], "pids", &["20"]);
        if let Some(reason) = old_kernel(&ran) {
            eprintln!("skipped: {reason}");
            return;
        }
        assert!(
            ran.passed() && ran.out.contains(&format!("only {started} of 20")),
            "--pids {limit}: {}",
            ran.describe()
        );
    }
}

#[test]
fn a_limit_of_processes_is_refused_to_who_may_be_the_hosts_root() {
    if unavailable().is_some() {
        return;
    }
    let restricted = "/proc/sys/kernel/apparmor_restrict_unprivileged_userns";
    if missing(&["/usr/bin/unshare"]).is_some()
        || std::fs::read_to_string(restricted).is_ok_and(|text| text.trim() == "1")
    {
        eprintln!("skipped: `unshare` makes no root of a namespace here");
        return;
    }
    // Root of a namespace in another whose root it is: seen from in there it
    // is mapped to 0, as the host's own root is.
    let within = |deep: usize, verb: &str, extra: &[&str]| {
        let mut command = Command::new("unshare");
        for _ in 1..deep {
            command.args(["-Ur", "--", "unshare"]);
        }
        command
            .args(["-Ur", "--", EXE, verb])
            .args(chain(&[
                system(),
                list(extra),
                list(&["--", BIN, "__check", "pids", "20"]),
            ]))
            .env_remove(UNLOCK);
        Launch(command).output()
    };
    let ran = within(2, "run", &["--pids", "2"]);
    if old_kernel(&ran).is_some() {
        return;
    }
    assert_eq!(ran.code(), 125, "{}", ran.describe());
    assert!(
        ran.err.contains("is not kept for root") && ran.out.is_empty(),
        "{}",
        ran.describe()
    );
    // What it would do is asked the same way, and a profile's limit is one.
    let ran = within(2, "plan", &["--pids", "2"]);
    assert!(
        ran.code() == 1 && ran.out.contains("is not kept for root"),
        "{}",
        ran.describe()
    );
    let ran = within(2, "run", &["--profile", "shell"]);
    assert!(
        ran.code() == 125 && ran.err.contains("is not kept for root"),
        "{}",
        ran.describe()
    );
    // Without the limit it runs; and who is somebody else outside is held.
    let ran = within(2, "run", &[]);
    assert!(
        ran.out.contains("all 20 processes started"),
        "{}",
        ran.describe()
    );
    let ran = within(1, "run", &["--pids", "2"]);
    assert!(
        ran.passed() && ran.out.contains("only 1 of 20"),
        "{}",
        ran.describe()
    );
}

/// Why `--pids` cannot work on this kernel, if it cannot.
fn old_kernel(ran: &Ran) -> Option<String> {
    (ran.code() == 125 && ran.err.contains("5.14")).then(|| ran.err.trim().to_string())
}

/// What a cell could leave behind: the directory it builds its root over
/// when no directory of the host will do, named after the launcher.
fn left_behind() -> Vec<String> {
    let mut left: Vec<String> = std::fs::read_dir(std::env::temp_dir())
        .into_iter()
        .flatten()
        .flatten()
        .map(|entry| entry.file_name().to_string_lossy().into_owned())
        .filter(|name| {
            // One whose launcher is still there is in use, by another test or
            // by another run of the suite.
            name.strip_prefix("rsandbox-")
                .and_then(|rest| rest.parse::<u32>().ok())
                .is_some_and(|launcher| !Path::new(&format!("/proc/{launcher}")).exists())
        })
        .collect();
    left.sort();
    left
}

/// The mounts of the caller's own namespace. A cell makes every mount of its
/// in a namespace of its own, and none may show up in this table, nor may one
/// that is there become another. The options of the filesystem behind each are
/// left out: they are the host's to change, whatever is mounted.
fn mounts() -> Vec<String> {
    std::fs::read_to_string("/proc/self/mountinfo")
        .unwrap_or_default()
        .lines()
        .filter_map(|line| line.split(" - ").next())
        .map(str::to_string)
        .collect()
}

#[test]
fn cells_leave_nothing_behind() {
    if unavailable().is_some() {
        return;
    }
    let args = chain(&[
        system(),
        list(&["--", BIN, "__check", "exit", "0", &mark()]),
    ]);
    let before = left_behind();
    let table = mounts();
    for _ in 0..40 {
        let ran = run(&args).output();
        assert_eq!(ran.code(), 0, "{}", ran.describe());
    }
    assert_eq!(before, left_behind(), "a cell left a directory behind");
    assert_eq!(
        table,
        mounts(),
        "a cell left a mount in the caller's namespace"
    );
    assert!(
        hosts_running(&needle(&["__check", "exit", "0", &mark()])).is_empty(),
        "a cell outlived its run"
    );
}

// ---- a limit on time, a line about the cell, and the capacity -------------------------------

/// The JSON line the launcher wrote to its stderr, which must be the whole of it.
fn line_of(ran: &Ran) -> serde_json::Value {
    let text = ran.err.trim_end();
    assert!(
        text.starts_with('{'),
        "no line about the cell on stderr: {}",
        ran.describe()
    );
    serde_json::from_str(text).unwrap_or_else(|error| panic!("not JSON ({error}): {text}"))
}

/// The doctor's report, read as JSON.
fn report() -> &'static serde_json::Value {
    doctor_report()
}

#[test]
fn the_time_limit_ends_a_cell_with_124() {
    if unavailable().is_some() {
        return;
    }
    let started = Instant::now();
    let ran = run(&chain(&[
        system(),
        list(&["--time", "1", "--", BIN, "__check", "sleep", "30"]),
    ]))
    .output();
    let waited = started.elapsed();
    assert_eq!(ran.code(), 124, "{}", ran.describe());
    assert!(
        waited < Duration::from_secs(8),
        "ended long after the limit: {waited:?}"
    );
    // A limit that is not reached changes nothing.
    let ran = run(&chain(&[
        system(),
        list(&["--time", "3600", "--", BIN, "__check", "exit", "7"]),
    ]))
    .output();
    assert_eq!(ran.code(), 7, "{}", ran.describe());
}

#[test]
fn the_time_limit_gives_the_grace_period_to_a_command_that_ignores_the_request() {
    if unavailable().is_some() {
        return;
    }
    let dir = scratch("limit-grace");
    let log = dir.join("log");
    // A command that the limit finds before it has come to ignore a request
    // ends by it, and shows nothing: a machine may be that busy. It is given
    // longer then.
    for limit in [1, 4, 12] {
        let started = Instant::now();
        let child = run(&chain(&[
            system(),
            list(&["--time", &limit.to_string(), "--rw", &at(&dir)]),
            list(&["--", BIN, "__check", "stubborn", &at(&log)]),
        ]))
        .piped();
        let status = finish(child);
        let waited = started.elapsed();
        assert_eq!(
            status.code(),
            Some(124),
            "not the limit's exit code: {status:?}"
        );
        if text(&log) != "ready\n" {
            eprintln!("the command was not ready within {limit} s: ended after {waited:?}");
            continue;
        }
        assert!(
            waited >= Duration::from_secs(limit + 9) && waited < Duration::from_secs(limit + 24),
            "the grace period was not given: {waited:?}"
        );
        return;
    }
    panic!("the command never came to ignore the request");
}

#[test]
fn a_line_is_written_about_the_cell() {
    if unavailable().is_some() {
        return;
    }
    // On a descriptor the caller handed on. Here it is stderr, which nothing
    // else writes: the line must be the whole of it.
    let ran = run(&chain(&[
        system(),
        list(&[
            "--result", "2", "--time", "60", "--", BIN, "__check", "exit", "3",
        ]),
    ]))
    .output();
    assert_eq!(ran.code(), 3, "{}", ran.describe());
    let line = line_of(&ran);
    assert_eq!(line["tool"], "rsandbox run");
    assert_eq!(line["ended"], "exit");
    assert_eq!(line["code"], 3);
    assert_eq!(line["time_limit"], 60);
    assert!(line["error"].is_null(), "{line}");
    let times: Vec<u64> = ["build_ms", "command_ms", "total_ms"]
        .iter()
        .map(|field| {
            line[field]
                .as_u64()
                .unwrap_or_else(|| panic!("{field} is not a number: {line}"))
        })
        .collect();
    assert!(
        times[2] >= times[0] + times[1],
        "the whole is shorter than its parts: {line}"
    );
    let grants = line["grants"].as_array().expect("the grants");
    assert!(
        grants
            .iter()
            .any(|grant| grant["at"] == BIN && grant["writable"] == false),
        "the program's grant, by its place in the cell: {line}"
    );
    assert_eq!(line["network"], serde_json::Value::Null, "{line}");
    assert_eq!(line["max_processes"], 0, "{line}");
    let locks = line["locks"].as_array().expect("the locks");
    assert_eq!(locks.len(), if landlock() { 3 } else { 2 }, "{line}");
    // It holds no content: no argument of the command, and no output of it.
    for word in ["__check", "ok exit", "granted paths"] {
        assert!(
            !ran.err.contains(word),
            "the stderr holds '{word}': {}",
            ran.describe()
        );
    }
}

#[test]
fn a_line_goes_to_a_file_and_tells_a_failure_too() {
    if unavailable().is_some() {
        return;
    }
    let dir = scratch("lines");
    let file = dir.join("cells.jsonl");
    let path = at(&file);
    let one = |extra: &[String], command: &[&str]| {
        run(&chain(&[
            system(),
            extra.to_vec(),
            list(&["--result", &path, "--", BIN, "__check"]),
            list(command),
        ]))
        .output()
    };
    let ran = one(&[], &["exit", "0"]);
    assert_eq!(ran.code(), 0, "{}", ran.describe());
    let ran = one(&list(&["--time", "1"]), &["sleep", "30"]);
    assert_eq!(ran.code(), 124, "{}", ran.describe());
    // A cell that cannot be built: the grant does not exist.
    let ran = run(&list(&[
        "--ro",
        "/no/such/path",
        "--result",
        &path,
        "--",
        "/bin/true",
    ]))
    .output();
    assert_eq!(ran.code(), 125, "{}", ran.describe());
    let held = text(&file);
    let lines: Vec<&str> = held.lines().collect();
    assert_eq!(lines.len(), 3, "{held}");
    let first: serde_json::Value = serde_json::from_str(lines[0]).unwrap();
    let second: serde_json::Value = serde_json::from_str(lines[1]).unwrap();
    let third: serde_json::Value = serde_json::from_str(lines[2]).unwrap();
    assert_eq!(first["ended"], "exit");
    assert_eq!(second["ended"], "time-limit", "{second}");
    assert_eq!(second["code"], serde_json::Value::Null, "{second}");
    assert_eq!(third["ended"], "failed", "{third}");
    assert!(
        third["error"]
            .as_str()
            .is_some_and(|error| error.contains("cannot grant")),
        "{third}"
    );
    assert!(
        held.ends_with("}\n"),
        "each line ends where it should: {held:?}"
    );
}

#[test]
fn a_line_tells_of_a_failure_after_the_launcher_forked() {
    if unavailable().is_some() {
        return;
    }
    let dir = scratch("late-failure");
    let file = dir.join("cells.jsonl");
    let path = at(&file);
    let one = |extra: &[String], command: &[&str]| {
        run(&chain(&[
            system(),
            extra.to_vec(),
            list(&["--result", &path, "--"]),
            list(command),
        ]))
        .output()
    };
    // A directory the cell has not: nothing runs.
    let ran = one(&list(&["--cwd", "/no/such/dir"]), &[BIN, "__check"]);
    assert_eq!(ran.code(), 125, "{}", ran.describe());
    // A program that is not in the cell.
    let ran = one(&[], &["/no/such/program"]);
    assert_eq!(ran.code(), 127, "{}", ran.describe());
    // A command that ends with such a number itself did run.
    let ran = one(&[], &[BIN, "__check", "exit", "125"]);
    assert_eq!(ran.code(), 125, "{}", ran.describe());
    let held = text(&file);
    let lines: Vec<serde_json::Value> = held
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    assert_eq!(lines.len(), 3, "{held}");
    // The number the launcher ends with is the same; the line is not fooled
    // by it, and says that nothing ran, and why.
    for line in &lines[..2] {
        assert_eq!(line["ended"], "failed", "{line}");
        assert_eq!(line["code"], serde_json::Value::Null, "{line}");
        assert_eq!(line["command_ms"], serde_json::Value::Null, "{line}");
        assert!(
            line["error"]
                .as_str()
                .is_some_and(|error| !error.is_empty()),
            "{line}"
        );
    }
    assert!(
        lines[0]["error"]
            .as_str()
            .is_some_and(|error| error.contains("is not a directory inside the cell")),
        "{}",
        lines[0]
    );
    assert!(
        lines[1]["error"]
            .as_str()
            .is_some_and(|error| error.contains("cannot run '/no/such/program'")),
        "{}",
        lines[1]
    );
    assert_eq!(lines[2]["ended"], "exit", "{}", lines[2]);
    assert_eq!(lines[2]["code"], 125, "{}", lines[2]);
    assert_eq!(lines[2]["error"], serde_json::Value::Null, "{}", lines[2]);
}

#[test]
fn a_line_that_cannot_be_written_is_known_before_anything_runs() {
    if unavailable().is_some() {
        return;
    }
    let dir = scratch("nowrite");
    let marker = dir.join("ran");
    // A descriptor nobody opened.
    let ran = run(&chain(&[
        system(),
        list(&["--result", "99", "--rw", &at(&dir)]),
        list(&["--", BIN, "__check", "write", &at(&marker), "ran"]),
    ]))
    .output();
    assert_eq!(ran.code(), 125, "{}", ran.describe());
    assert!(
        ran.err.contains("cannot write the line about the cell"),
        "{}",
        ran.describe()
    );
    assert!(!marker.exists(), "the command ran");
}

#[test]
fn doctor_says_how_many_cells_this_machine_holds() {
    let table = plain(&["doctor"]);
    assert_eq!(table.code(), 0, "{}", table.describe());
    assert!(
        table.out.contains("CAPACITY: cells at once"),
        "{}",
        table.out
    );
    assert!(
        table.out.contains("The limit that binds:")
            || table.out.contains("No limit read keeps cells"),
        "{}",
        table.out
    );
    let capacity = &report()["capacity"];
    let limits = capacity["limits"].as_array().expect("the limits");
    assert!(limits.len() >= 12, "{limits:?}");
    for name in [
        "kernel.threads-max",
        "kernel.pid_max",
        "user.max_user_namespaces",
        "RLIMIT_NPROC",
    ] {
        assert!(
            limits.iter().any(|limit| limit["name"] == name),
            "no {name} in {limits:?}"
        );
    }
    for limit in limits {
        match limit["unit"].as_str().expect("a unit") {
            "tasks" => assert_eq!(limit["per_cell"], 4, "{limit}"),
            "namespaces" => assert_eq!(limit["per_cell"], 1, "{limit}"),
            other => panic!("no such unit: {other}"),
        }
        if let (Some(value), Some(cells)) = (limit["value"].as_u64(), limit["cells"].as_u64()) {
            assert_eq!(
                cells,
                value / limit["per_cell"].as_u64().unwrap(),
                "{limit}"
            );
        }
    }
    if let (Some(binding), Some(cells)) = (capacity["binding"].as_str(), capacity["cells"].as_u64())
    {
        assert!(limits.iter().any(|limit| limit["name"] == binding));
        assert!(
            limits
                .iter()
                .filter_map(|limit| limit["cells"].as_u64())
                .all(|other| other >= cells),
            "another limit lets fewer cells exist than {binding}"
        );
    }
}

#[test]
fn a_reader_that_goes_away_ends_the_doctor_quietly() {
    let mut child = launcher()
        .arg("doctor")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("the doctor starts");
    // Gone before a word is written.
    drop(child.stdout.take());
    let output = child.wait_with_output().expect("the doctor ends");
    let err = String::from_utf8_lossy(&output.stderr);
    assert!(!err.contains("panicked"), "{err}");
}

/// The steps a test can break a cell at, by name, and whether a test can
/// hold the cell there.
fn points() -> Vec<(String, bool)> {
    let ran = plain(&["__points"]);
    assert_eq!(ran.code(), 0, "{}", ran.describe());
    ran.out
        .lines()
        .filter_map(|line| {
            let (name, hold) = line.split_once(' ')?;
            Some((name.to_string(), hold.trim() == "true"))
        })
        .collect()
}

#[test]
fn every_step_of_a_cell_can_be_broken_and_nothing_runs_or_stays() {
    if unavailable().is_some() {
        return;
    }
    if !cfg!(debug_assertions) {
        eprintln!("skipped: only a build with debug assertions can break a cell at a step");
        return;
    }
    let dir = scratch("broken");
    let marker = dir.join("ran");
    let before = left_behind();
    let points = points();
    assert!(points.len() >= 25, "{points:?}");
    let result = dir.join("line.json");
    for (point, _) in &points {
        let _ = std::fs::remove_file(&marker);
        let _ = std::fs::remove_file(&result);
        let ran = run(&chain(&[
            system(),
            list(&["--rw", &at(&dir), "--result", &at(&result)]),
            list(&["--", BIN, "__check", "write", &at(&marker), "ran"]),
        ]))
        .with_env("RSANDBOX_TEST_FAIL", point)
        .output();
        assert_eq!(ran.code(), 125, "{point}: {}", ran.describe());
        assert!(
            ran.err
                .contains(&format!("stopped on purpose at '{point}'")),
            "{point}: {}",
            ran.describe()
        );
        assert!(!marker.exists(), "{point}: the command ran");
        // The line says the same, and nothing of a command: none ran.
        let line: serde_json::Value = serde_json::from_str(&text(&result)).unwrap();
        assert_eq!(line["ended"], "failed", "{point}: {line}");
        assert_eq!(line["code"], serde_json::Value::Null, "{point}: {line}");
        assert!(
            line["error"]
                .as_str()
                .is_some_and(|error| error.contains(&format!("stopped on purpose at '{point}'"))),
            "{point}: {line}"
        );
        assert!(
            wait_until(5, || hosts_running(&needle(&[
                "__check",
                "write",
                &at(&marker)
            ]))
            .is_empty()),
            "{point}: a process of the cell stayed"
        );
    }
    assert_eq!(
        before,
        left_behind(),
        "a broken cell left a directory behind"
    );
}

#[test]
fn a_request_to_stop_waits_at_every_step_and_is_never_a_failure() {
    if unavailable().is_some() {
        return;
    }
    if !cfg!(debug_assertions) {
        eprintln!("skipped: only a build with debug assertions can hold a cell at a step");
        return;
    }
    let dir = scratch("waits");
    let points = points();
    let held: Vec<&String> = points
        .iter()
        .filter_map(|(point, hold)| hold.then_some(point))
        .collect();
    assert!(held.len() >= 18, "{points:?}");
    let one = |point: &String| {
        let hold = dir.join(point.replace('/', "-"));
        std::fs::create_dir(&hold).unwrap();
        let go = hold.join("go");
        let mut launch = checking(&[], "sleep", &["76"])
            .with_env("RSANDBOX_TEST_HOLD", point)
            .with_env("RSANDBOX_TEST_HOLD_FILE", &at(&go));
        launch.0.process_group(0);
        let mut child = launch.piped();
        let mut err = child.stderr.take().unwrap();
        // A request cuts short the call it comes in, so the process that
        // builds has it wait: the kernel says so of it, whatever the call.
        let waits = wait_until(10, || family(child.id()).iter().any(|at| holds_back(*at)));
        stop_with_its_group(child.id(), "TERM");
        std::thread::sleep(Duration::from_millis(100));
        let asked = Instant::now();
        std::fs::write(&go, b"go").unwrap();
        let status = finish(child);
        let took = asked.elapsed();
        let mut said = String::new();
        err.read_to_string(&mut said).unwrap();
        assert!(waits, "{point}: a request would not wait");
        assert_eq!(status.signal(), Some(SIGTERM), "{point}: {status}: {said}");
        assert!(took < Duration::from_secs(8), "{point}: {took:?}");
        assert!(said.is_empty(), "{point}: {said}");
    };
    std::thread::scope(|scope| {
        for some in held.chunks(held.len().div_ceil(4)) {
            scope.spawn(move || some.iter().for_each(|point| one(point)));
        }
    });
}

#[test]
fn a_cell_that_cannot_be_built_is_no_command_that_exited() {
    if unavailable().is_some() {
        return;
    }
    // As a caller meets it: a grant that is to be where a file is in the way.
    // The line and the record both say that nothing ran, and why.
    let dir = scratch("unbuilt");
    let (result, record) = (dir.join("line.json"), dir.join("record"));
    std::fs::create_dir(dir.join("given")).unwrap();
    std::fs::write(dir.join("given/file"), "").unwrap();
    let ran = run(&chain(&[
        system(),
        list(&["--ro", &format!("{}=/given", at(&dir.join("given")))]),
        list(&["--ro", &format!("{}=/given/file/x", at(&dir))]),
        list(&["--result", &at(&result), "--record", &at(&record)]),
        list(&["--", BIN, "__check", "exit", "0"]),
    ]))
    .output();
    assert_eq!(ran.code(), 125, "{}", ran.describe());
    for said in [text(&result), text(&record)] {
        let said: serde_json::Value = serde_json::from_str(said.trim()).unwrap();
        assert_eq!(said["ended"], "failed", "{said}");
        for nothing in ["code", "signal", "build_ms"] {
            assert_eq!(said[nothing], serde_json::Value::Null, "{nothing}: {said}");
        }
        assert!(
            said["error"]
                .as_str()
                .is_some_and(|error| error.contains("a file is in the way")),
            "{said}"
        );
    }
}

#[test]
fn killing_the_launcher_at_any_step_ends_the_cell() {
    if unavailable().is_some() {
        return;
    }
    if !cfg!(debug_assertions) {
        eprintln!("skipped: only a build with debug assertions can hold a cell at a step");
        return;
    }
    let dir = scratch("held");
    let marker = dir.join("ran");
    let before = left_behind();
    let points = points();
    // Every step up to the Landlock lock can be held at: eighteen here.
    assert!(
        points.iter().filter(|(_, hold)| *hold).count() >= 18,
        "{points:?}"
    );
    for (point, can_hold) in &points {
        if !can_hold {
            continue;
        }
        let hold = dir.join("hold");
        let _ = std::fs::remove_dir_all(&hold);
        std::fs::create_dir(&hold).unwrap();
        let go = hold.join("go");
        let _ = std::fs::remove_file(&marker);
        let mut child = run(&chain(&[
            system(),
            list(&["--rw", &at(&dir)]),
            list(&["--", BIN, "__check", "write", &at(&marker), "ran"]),
        ]))
        .with_env("RSANDBOX_TEST_HOLD", point)
        .with_env("RSANDBOX_TEST_HOLD_FILE", &at(&go))
        .piped();
        // Held: half a second on the launcher is still there, and nothing ran.
        std::thread::sleep(Duration::from_millis(500));
        assert!(
            child.try_wait().unwrap().is_none(),
            "{point}: the cell went on without its go"
        );
        assert!(!marker.exists(), "{point}: the command ran while held");
        child.kill().expect("the launcher is signalled");
        child.wait().expect("the launcher is gone");
        // Let it go: whatever is held runs on, and must find no launcher.
        std::fs::write(&go, b"go").unwrap();
        assert!(
            wait_until(10, || hosts_running(&needle(&[
                "__check",
                "write",
                &at(&marker)
            ]))
            .is_empty()),
            "{point}: the cell outlived its launcher"
        );
        assert!(
            !marker.exists(),
            "{point}: the command ran after the launcher was killed"
        );
    }
    assert_eq!(
        before,
        left_behind(),
        "a killed cell left a directory behind"
    );
}

#[test]
fn many_cells_run_at_once() {
    if unavailable().is_some() {
        return;
    }
    // No more than this user is allowed at once, and not even all of those:
    // the other tests of this suite run at the same time.
    let allowed = report()["capacity"]["cells"].as_u64();
    let dir = scratch("many");
    let before = left_behind();
    let table = mounts();
    for count in [64u64, 256, 1024] {
        if allowed.is_some_and(|allowed| count > allowed * 3 / 4) {
            eprintln!("skipped {count}: this user can hold about {allowed:?} cells at once");
            continue;
        }
        let started = Instant::now();
        let mut children = Vec::new();
        for index in 0..count {
            let line = dir.join(format!("{count}-{index}.json"));
            children.push(
                run(&chain(&[
                    system(),
                    list(&["--result", &at(&line), "--", BIN]),
                    list(&["__check", "sleep", "1", &mark()]),
                ]))
                .detached(),
            );
        }
        let spawned = started.elapsed();
        for child in &mut children {
            let status = child.wait().expect("the launcher ends");
            assert!(
                status.success(),
                "a cell of {count} did not end well: {status:?}"
            );
        }
        let mut builds = Vec::new();
        for index in 0..count {
            let line: serde_json::Value =
                serde_json::from_str(&text(&dir.join(format!("{count}-{index}.json")))).unwrap();
            assert_eq!(line["ended"], "exit", "{line}");
            assert_eq!(line["code"], 0, "{line}");
            builds.push(line["build_ms"].as_u64().unwrap());
        }
        builds.sort_unstable();
        let percentile = |share: usize| builds[builds.len() * share / 100];
        eprintln!(
            "{count} cells at once: all {count} started in {spawned:?}, all ended in {:?}; \
             building took p50 {} ms, p99 {} ms",
            started.elapsed(),
            percentile(50),
            percentile(99)
        );
        assert!(
            wait_until(5, || hosts_running(&needle(&[
                "__check",
                "sleep",
                "1",
                &mark()
            ]))
            .is_empty()),
            "a cell of {count} outlived its run"
        );
    }
    assert_eq!(
        before,
        left_behind(),
        "a cell of the many left a directory behind"
    );
    assert_eq!(
        table,
        mounts(),
        "a cell of the many left a mount in the caller's namespace"
    );
}

// ---- mistakes are reported, not guessed through -------------------------------------------

#[test]
fn a_missing_command_is_reported_with_127() {
    if unavailable().is_some() {
        return;
    }
    let ran = run(&list(&["--ro", "/usr", "--", "/no/such/program"])).output();
    assert_eq!(ran.code(), 127, "{}", ran.describe());
    assert!(ran.err.contains("No such file"), "{}", ran.describe());
    assert!(ran.err.contains("granted paths"), "{}", ran.describe());
}

#[test]
fn a_program_without_its_libraries_says_so() {
    if unavailable().is_some() {
        return;
    }
    // The program is in the cell, the loader it is linked against is not.
    let ran = run(&list(&["--ro", EXE, "--", EXE, "__check", "exit", "0"])).output();
    if ran.code() == 0 {
        eprintln!("skipped: this program is linked statically");
        return;
    }
    assert_eq!(ran.code(), 127, "{}", ran.describe());
    assert!(
        ran.err.contains("what it needs to start is not"),
        "{}",
        ran.describe()
    );
}

#[test]
fn a_cell_that_cannot_be_built_is_reported_with_125() {
    if unavailable().is_some() {
        return;
    }
    // A file that is on every host this suite runs on: the program itself.
    let grant = |target: &str| format!("{EXE}={target}");
    let cases: Vec<(Vec<String>, &str)> = vec![
        (
            list(&["--ro", "/no/such/path", "--", "/bin/true"]),
            "cannot grant",
        ),
        (
            list(&["--ro", "/", "--", "/bin/true"]),
            "whole host filesystem",
        ),
        (
            list(&["--ro", "/usr", "--ro", "/usr/bin=/usr", "--", "/bin/true"]),
            "granted twice",
        ),
        (
            list(&[
                "--ro",
                "/usr",
                "--ro",
                &grant("/usr/nothing-here"),
                "--",
                "/bin/true",
            ]),
            "there is no '/usr/nothing-here' on the host",
        ),
        (
            list(&[
                "--ro",
                "/usr",
                "--ro",
                &grant("/usr/bin"),
                "--",
                "/bin/true",
            ]),
            "a directory or a link is where the file should go",
        ),
        (
            list(&["--ro", &grant("/proc/version"), "--", "/bin/true"]),
            "cell's own /proc",
        ),
        (
            list(&["--ro", "/usr", "--tmpfs", "/proc", "--", "/bin/true"]),
            "cell's own /proc",
        ),
        (
            list(&["--ro", "/usr", "--ro", "/dev=/dev", "--", "/bin/true"]),
            "cell's own",
        ),
        (
            list(&["--ro", "/usr", "--tmpfs", "/usr", "--", "/bin/true"]),
            "granted and also made a tmpfs",
        ),
        (
            list(&["--tmpfs", "/same", "--tmpfs", "/same", "--", "/bin/true"]),
            "made a tmpfs twice",
        ),
        (
            list(&["--tmpfs", "/dev/null", "--", "/bin/true"]),
            "is the cell's own while it has device files",
        ),
        (
            // A grant over the cell's own shared memory would never be seen.
            list(&["--rw", &grant("/dev/shm"), "--", "/bin/true"]),
            "is the cell's own while it has device files",
        ),
    ];
    for (args, complaint) in &cases {
        let ran = run(args).output();
        assert_eq!(ran.code(), 125, "{args:?}: {}", ran.describe());
        assert!(
            ran.err.contains(complaint),
            "{args:?}: expected '{complaint}' in: {}",
            ran.describe()
        );
    }
}

/// Whether this process waits for a lock on a file, as the kernel lists it.
fn waits_for_a_lock(process: u32) -> bool {
    let process = process.to_string();
    std::fs::read_to_string("/proc/locks")
        .unwrap()
        .lines()
        .any(|line| {
            let fields: Vec<&str> = line.split_whitespace().collect();
            fields.get(1) == Some(&"->") && fields.get(5) == Some(&process.as_str())
        })
}

/// A request to stop that comes when the cell has ended has nothing left to
/// stop: the line in the record is not lost for it. And a record that nobody
/// lets go of does not keep the launcher for good.
#[test]
fn a_request_to_stop_does_not_lose_the_line_of_a_cell_that_has_ended() {
    if unavailable().is_some() {
        return;
    }
    let dir = scratch("held-record");
    let record = dir.join("record");
    let held = std::fs::File::create(&record).unwrap();
    rsandbox_sys::linux::lock_alone(&held).unwrap();
    let ended = |lets_go: bool| {
        let child = run(&chain(&[
            system(),
            list(&[
                "--record",
                record.to_str().unwrap(),
                "--record-key",
                dir.join("key").to_str().unwrap(),
                "--",
                "/usr/bin/true",
            ]),
        ]))
        .piped();
        // The command has ended, and its line waits for the record.
        assert!(
            wait_until(30, || waits_for_a_lock(child.id())),
            "the launcher does not wait for the record"
        );
        let asked = Instant::now();
        for signal in ["TERM", "INT", "HUP"] {
            let sent = Command::new("kill")
                .args(["-s", signal, &child.id().to_string()])
                .status()
                .unwrap();
            assert!(sent.success(), "{signal}");
            std::thread::sleep(Duration::from_millis(30));
        }
        if lets_go {
            rsandbox_sys::linux::unlock(&held).unwrap();
        }
        let output = child.wait_with_output().unwrap();
        assert!(asked.elapsed() < Duration::from_secs(40), "{output:?}");
        let lines = std::fs::read_to_string(&record).unwrap();
        (
            output,
            lines.lines().map(str::to_string).collect::<Vec<_>>(),
        )
    };
    let (output, lines) = ended(false);
    let said = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(125), "{said}");
    assert!(
        said.contains("another process holds it, and did not let go of it in 10s"),
        "{said}"
    );
    assert!(lines.is_empty(), "{lines:?}");
    let (output, lines) = ended(true);
    let said = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(0), "{said}");
    assert_eq!(lines.len(), 1, "{lines:?}");
    assert!(lines[0].contains(r#""ended":"exit""#), "{lines:?}");
}

#[test]
fn mistakes_in_the_options_are_reported_with_two() {
    if unavailable().is_some() {
        return;
    }
    let cases: Vec<&[&str]> = vec![
        &[],
        &["--ro", "/usr"],
        &["--ro", "/usr", "--"],
        &["--ro", "/usr", "--", ""],
        &["--ro"],
        &["--ro="],
        &["--ro", ""],
        &["--pids", "many", "--", "/bin/true"],
        &["--pids", "-1", "--", "/bin/true"],
        &["--tmpfs", "relative", "--", "/bin/true"],
        &["--wat", "x", "--", "/bin/true"],
        &["--net", "0", "--", "/bin/true"],
        &["--net", "65536", "--", "/bin/true"],
        &["--net", "9-1", "--", "/bin/true"],
        &["--net", "80,abc", "--", "/bin/true"],
        &["--net", "", "--", "/bin/true"],
        &["--listen", "--", "/bin/true"],
        &["--listen", "0", "--", "/bin/true"],
        &["--udp", "53", "--", "/bin/true"],
        &["--time", "0", "--", "/bin/true"],
        &["--time", "soon", "--", "/bin/true"],
        &["--result", "1", "--", "/bin/true"],
    ];
    for args in cases {
        let ran = run(&list(args)).output();
        assert_eq!(ran.code(), 2, "{args:?}: {}", ran.describe());
        assert!(ran.err.contains("USAGE"), "{args:?}: {}", ran.describe());
    }
}

// ---- the id, the record, the posture -------------------------------------------------------

/// A file for the key of a record, of this test's own: no test goes looking
/// for it in a home directory.
fn a_key(name: &str) -> String {
    at(&scratch(name).join("key"))
}

/// The SHA-256 of `bytes`, in hexadecimal: of this suite's own, so that what
/// the program says of a record is checked against something else.
fn sha256(bytes: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    Sha256::digest(bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

/// The name a record gives its key: the first sixteen digits of the key's
/// own digest.
fn key_name(key: &str) -> String {
    sha256(&std::fs::read(key).expect("the key file"))[..16].to_string()
}

/// The lines of a record, each as JSON.
fn record(path: &Path) -> Vec<serde_json::Value> {
    text(path)
        .lines()
        .map(|line| serde_json::from_str(line).expect("a line of the record"))
        .collect()
}

/// The strings an array of them holds.
fn strings(value: &serde_json::Value) -> Vec<String> {
    value
        .as_array()
        .unwrap_or_else(|| panic!("not an array: {value}"))
        .iter()
        .map(|item| {
            item.as_str()
                .unwrap_or_else(|| panic!("not a string: {item}"))
                .to_string()
        })
        .collect()
}

/// A cell that keeps a line about itself in the record at `path`, digested
/// under `key`, and says the same on stderr.
fn recorded(key: &str, path: &str, extra: &[String], command: &[&str]) -> Ran {
    run(&chain(&[
        system(),
        list(&["--record", path, "--record-key", key, "--result", "2"]),
        extra.to_vec(),
        list(&["--", BIN, "__check"]),
        list(command),
    ]))
    .output()
}

/// `rsandbox plan`, with `HOME` where one is given.
fn planned(home: Option<&Path>, args: &[&str]) -> Ran {
    let mut command = launcher();
    command.arg("plan").args(args);
    if let Some(home) = home {
        command.env("HOME", home);
    }
    from_command(command).output()
}

/// This user's id, as `/proc` says it of this process and so of the launcher.
fn uid() -> u64 {
    user().parse().expect("the uid is a number")
}

/// What `rsandbox plan` answered, as JSON.
fn answer(ran: &Ran) -> serde_json::Value {
    serde_json::from_str(ran.out.trim())
        .unwrap_or_else(|error| panic!("not JSON ({error}): {}", ran.describe()))
}

/// What journald noted of one line `rsandbox` sent: the line, and what it
/// read of the sender when it took the datagram. Read as journald's verbose
/// output shows it, where a field it will not print as JSON is shown too: a
/// command line that was hidden ends in zero bytes.
#[derive(Debug)]
struct Noted {
    message: String,
    fields: std::collections::BTreeMap<String, String>,
}

impl Noted {
    /// What journald noted under `name`, without the marks of its showing.
    fn field(&self, name: &str) -> Option<String> {
        self.fields.get(name).map(|value| {
            value
                .trim_matches(|byte| byte == '"' || byte == '\0')
                .to_string()
        })
    }
}

/// Every line that journald holds of the process `sender`, oldest first. It
/// has the number from the kernel, however late it was in looking.
fn journal_notes(sender: &str) -> Vec<Noted> {
    let read = Command::new("journalctl")
        .args([
            "-o",
            "verbose",
            "--no-pager",
            "-q",
            &format!("_PID={sender}"),
        ])
        .output()
        .expect("journalctl runs");
    let shown = String::from_utf8_lossy(&read.stdout).into_owned();
    let mut notes = Vec::new();
    let mut fields: std::collections::BTreeMap<String, String> = Default::default();
    // An entry opens with its time, alone at the left; its fields follow, set in.
    let take = |fields: &mut std::collections::BTreeMap<String, String>| Noted {
        message: fields.remove("MESSAGE").unwrap_or_default(),
        fields: std::mem::take(fields),
    };
    for line in shown.lines() {
        if line.is_empty() || !line.starts_with(' ') {
            if !fields.is_empty() {
                notes.push(take(&mut fields));
            }
            continue;
        }
        if let Some((name, value)) = line.trim_start().split_once('=') {
            fields
                .entry(name.to_string())
                .or_insert_with(|| value.to_string());
        }
    }
    if !fields.is_empty() {
        notes.push(take(&mut fields));
    }
    notes
}

#[test]
fn a_cell_is_known_by_its_own_id() {
    if unavailable().is_some() {
        return;
    }
    let mut ids = Vec::new();
    for _ in 0..2 {
        let ran = cell(&["--result", "2"], "id", &[]);
        assert!(ran.passed(), "{}", ran.describe());
        let id = ran.out.trim_start_matches("ok id: ").trim_end().to_string();
        assert_eq!(id.len(), 64, "{id}");
        // The line about the cell names it by the same.
        let line = line_of(&ran);
        assert_eq!(
            line["cell"], id,
            "the line about the cell names another id: {line}"
        );
        ids.push(id);
    }
    assert_ne!(ids[0], ids[1], "two cells were given one id");
}

#[test]
fn a_record_is_kept_whole_and_chained() {
    if unavailable().is_some() {
        return;
    }
    let dir = scratch("record");
    let file = dir.join("cells.jsonl");
    let path = at(&file);
    let key = a_key("record-key");
    let mut cells = Vec::new();
    let mut digests = Vec::new();
    for code in [0, 5] {
        let ran = recorded(&key, &path, &[], &["exit", &code.to_string()]);
        assert_eq!(ran.code(), code, "{}", ran.describe());
        let line = line_of(&ran);
        let digest = line["record"]
            .as_str()
            .expect("the digest of the record line");
        assert_eq!(digest.len(), 64, "{line}");
        assert!(line["journal"].is_null(), "{line}");
        cells.push(line["cell"].as_str().unwrap().to_string());
        digests.push(digest.to_string());
    }
    // A cell that could not be built is in the record too: it was asked for.
    let ran = run(&list(&[
        "--record",
        &path,
        "--record-key",
        &key,
        "--result",
        "2",
        "--ro",
        "/no/such/path",
        "--",
        "/bin/true",
    ]))
    .output();
    assert_eq!(ran.code(), 125, "{}", ran.describe());
    let line = line_of(&ran);
    cells.push(line["cell"].as_str().unwrap().to_string());
    digests.push(line["record"].as_str().unwrap().to_string());

    let held = text(&file);
    let raw: Vec<&str> = held.lines().collect();
    assert_eq!(raw.len(), 3, "{held}");
    assert!(held.ends_with("}\n"), "a line does not end: {held:?}");
    let entries = record(&file);
    let mut before: Option<String> = None;
    for (at, entry) in entries.iter().enumerate() {
        let (raw, cell, digest) = (raw[at], &cells[at], &digests[at]);
        assert_eq!(entry["schema"], 3, "{entry}");
        assert_eq!(entry["cell"], *cell, "{entry}");
        match &before {
            None => assert_eq!(entry["prev"], serde_json::Value::Null, "{entry}"),
            Some(before) => assert_eq!(entry["prev"], *before, "{entry}"),
        }
        // Of this suite's own: the digest of the line as it stands there is
        // what the result line said, and what the next line follows.
        let own = sha256(raw.as_bytes());
        assert_eq!(own, *digest, "the result line names another digest: {raw}");
        before = Some(own);
        assert_eq!(entry["launcher"]["uid"], uid(), "{entry}");
        assert!(
            entry["launcher"]["pid"].as_i64().unwrap_or(0) > 0,
            "{entry}"
        );
        let begun = entry["started"]["unix_ns"].as_u64().expect("the start");
        let ended = entry["ended_at"]["unix_ns"].as_u64().expect("the end");
        assert!(begun > 0 && ended >= begun, "{entry}");
        assert_eq!(entry["key"], key_name(&key), "{entry}");
    }
    assert_eq!(entries[0]["ended"], "exit", "{}", entries[0]);
    assert_eq!(entries[0]["code"], 0, "{}", entries[0]);
    assert_eq!(entries[0]["program"], BIN, "{}", entries[0]);
    // The one argument of the command, as a digest.
    let arguments = strings(&entries[0]["arguments"]);
    // The check's name and its two arguments.
    assert_eq!(arguments.len(), 3, "{}", entries[0]);
    assert!(arguments[0].starts_with("hmac-sha256:") && !arguments[0].contains("exit"));
    assert_eq!(entries[2]["ended"], "failed", "{}", entries[2]);
    assert!(
        entries[2]["error"]
            .as_str()
            .is_some_and(|error| error.contains("cannot grant"))
    );

    // `rsandbox verify` says as much, in a sentence and as JSON.
    let whole = plain(&["verify", &path]);
    assert_eq!(whole.code(), 0, "{}", whole.describe());
    assert!(
        whole.out.contains("whole: 3 lines") && whole.out.contains(&digests[2]),
        "{}",
        whole.out
    );
    let json = plain(&["verify", &path, "--json"]);
    assert_eq!(json.code(), 0, "{}", json.describe());
    let said = answer(&json);
    assert_eq!(said["whole"], true, "{said}");
    assert_eq!(said["lines"], 3, "{said}");
    assert_eq!(said["first_cell"], cells[0], "{said}");
    assert_eq!(said["last_cell"], cells[2], "{said}");
    assert_eq!(said["last"], digests[2], "{said}");
    assert_eq!(said["expected"], serde_json::Value::Null, "{said}");
    // With the digest a witness kept: the record ends there, and not at an
    // older line's.
    let witness = plain(&["verify", &path, "--expect-last", &digests[2]]);
    assert_eq!(witness.code(), 0, "{}", witness.describe());
    assert!(
        witness.out.contains("ends where its witness says"),
        "{}",
        witness.out
    );
    let stale = plain(&["verify", &path, "--expect-last", &digests[1]]);
    assert_eq!(stale.code(), 1, "{}", stale.describe());
    assert!(
        stale.err.contains("the newest lines are missing"),
        "{}",
        stale.describe()
    );
}

#[test]
fn every_change_to_a_record_is_found() {
    if unavailable().is_some() {
        return;
    }
    let dir = scratch("record-changes");
    let file = dir.join("cells.jsonl");
    let path = at(&file);
    let key = a_key("record-key2");
    for code in 0..4 {
        let ran = recorded(&key, &path, &[], &["exit", &code.to_string()]);
        assert_eq!(ran.code(), code, "{}", ran.describe());
    }
    let held = text(&file);
    let lines: Vec<String> = held.lines().map(str::to_string).collect();
    assert_eq!(lines.len(), 4, "{held}");
    let whole = plain(&["verify", &path, "--json"]);
    assert_eq!(whole.code(), 0, "{}", whole.describe());
    let ends = answer(&whole)["last"].as_str().unwrap().to_string();
    let find_fault = |changed: &[String], fault: &str, at: u64, complaint: &str| {
        std::fs::write(&file, changed.join("\n") + "\n").unwrap();
        let ran = plain(&["verify", &path, "--json"]);
        assert_eq!(ran.code(), 1, "{}", ran.describe());
        let said = answer(&ran);
        assert_eq!(said["whole"], false, "{said}");
        assert_eq!(said["fault"], fault, "{said}");
        assert_eq!(said["at"], at, "{said}");
        let why = said["said"].as_str().unwrap();
        assert!(why.contains(complaint), "{said}");
    };
    // An edit inside a line, a reorder, a line cut out from inside, and a
    // line that is not one of rSandBox's: each is found, and named. The
    // signature of a line that was edited names that line; the chain alone,
    // below, only the next one.
    let after = "does not follow the line before it";
    let mut edited = lines.clone();
    edited[1] = edited[1].replace("\"exit\"", "\"time-limit\"");
    find_fault(&edited, "forged", 2, "was changed after it was signed");
    let mut moved = lines.clone();
    moved.swap(1, 2);
    find_fault(&moved, "broken", 2, after);
    let mut cut = lines.clone();
    cut.remove(1);
    find_fault(&cut, "broken", 2, after);
    let mut extra = lines.clone();
    extra.push("{\"schema\":1}".to_string());
    find_fault(&extra, "not-a-line", 5, "is not a line of rSandBox");
    // The last line edited: nothing follows it, so only its signature tells.
    let mut last = lines.clone();
    last[3] = last[3].replace("\"exit\"", "\"time-limit\"");
    find_fault(&last, "forged", 4, "was changed after it was signed");
    std::fs::write(&file, "root:x:0:0:root\n").unwrap();
    let ran = plain(&["verify", &path]);
    assert_eq!(ran.code(), 1, "{}", ran.describe());
    // The newest lines cut off: nothing follows them, so the chain alone
    // sees a whole record; the witness kept elsewhere does not.
    let mut newest = lines.clone();
    newest.truncate(2);
    std::fs::write(&file, newest.join("\n") + "\n").unwrap();
    let ran = plain(&["verify", &path]);
    assert_eq!(ran.code(), 0, "{}", ran.describe());
    let ran = plain(&["verify", &path, "--expect-last", &ends]);
    assert_eq!(ran.code(), 1, "{}", ran.describe());
    assert!(
        ran.err.contains("the newest lines are missing"),
        "{}",
        ran.describe()
    );
    // No file at all.
    let ran = plain(&["verify", &at(&dir.join("no-such-record"))]);
    assert_eq!(ran.code(), 1, "{}", ran.describe());
    assert!(
        ran.err.contains("cannot read the record"),
        "{}",
        ran.describe()
    );
    // And the record as it was is whole again.
    std::fs::write(&file, &held).unwrap();
    let ran = plain(&["verify", &path, "--expect-last", &ends]);
    assert_eq!(ran.code(), 0, "{}", ran.describe());
    // A record kept without signatures has its chain.
    std::fs::remove_file(&file).unwrap();
    for code in 0..3 {
        let ran = recorded(
            &key,
            &path,
            &list(&["--unsigned"]),
            &["exit", &code.to_string()],
        );
        assert_eq!(ran.code(), code, "{}", ran.describe());
    }
    let mut edited: Vec<String> = text(&file).lines().map(str::to_string).collect();
    edited[1] = edited[1].replace("\"exit\"", "\"time-limit\"");
    find_fault(&edited, "broken", 3, after);
}

#[test]
fn a_record_and_its_key_are_found_from_where_the_launcher_stands() {
    if unavailable().is_some() {
        return;
    }
    // A path that is not absolute means a file of the host, from the
    // launcher's own directory: not a place in the cell, whatever `--cwd`
    // says of the command.
    let dir = scratch("record-relative");
    let work = dir.join("work");
    std::fs::create_dir(&work).unwrap();
    let mut command = launcher();
    command
        .args([
            "run",
            "--ro",
            "/usr",
            "--cwd",
            "/",
            "--record",
            "cells.jsonl",
            "--record-key",
            "record.key",
            "--result",
            "result.jsonl",
            "--",
            "/bin/true",
        ])
        .current_dir(&work);
    let ran = from_command(command).output();
    assert_eq!(ran.code(), 0, "{}", ran.describe());
    assert_eq!(text(&work.join("cells.jsonl")).lines().count(), 1);
    assert_eq!(text(&work.join("result.jsonl")).lines().count(), 1);
    assert!(work.join("record.key").is_file());
    // Read back from the same place, by the same name.
    let mut command = launcher();
    command.args(["verify", "cells.jsonl"]).current_dir(&work);
    let ran = from_command(command).output();
    assert_eq!(ran.code(), 0, "{}", ran.describe());
    assert!(
        ran.out.starts_with("whole: 1 line, the last ending at "),
        "{}",
        ran.out
    );
    // Nothing of it was made in the directory of the suite.
    assert!(!Path::new("cells.jsonl").exists());
}

#[test]
fn a_record_holds_no_content_and_a_known_value_is_found_in_it() {
    if unavailable().is_some() {
        return;
    }
    if missing(&["/bin/sh"]).is_some() {
        return;
    }
    let dir = scratch("record-content");
    let file = dir.join("cells.jsonl");
    let path = at(&file);
    let key = a_key("record-key3");
    let secret = "SWORDFISH-7f3a-kept-by-no-record";
    let ran = run(&chain(&[
        system(),
        list(&[
            "--record",
            &path,
            "--record-key",
            &key,
            "--env",
            &format!("TOKEN={secret}"),
        ]),
        list(&["--", "/bin/sh", "-c", "exit 0", secret]),
    ]))
    .output();
    assert_eq!(ran.code(), 0, "{}", ran.describe());
    let held = text(&file);
    assert!(
        !held.contains(secret),
        "the record holds the argument: {held}"
    );
    assert!(
        !held.contains("exit 0"),
        "the record holds an argument: {held}"
    );
    // The name of a variable is kept; what it held is a digest.
    assert!(held.contains("\"TOKEN\":\"hmac-sha256:"), "{held}");
    // The digest of a value that is known says whether a cell ran with it.
    let known = plain(&["digest", "--key", &key, secret]);
    assert_eq!(known.code(), 0, "{}", known.describe());
    let found: Vec<&str> = known.out.lines().collect();
    assert_eq!(found.len(), 2, "{}", known.out);
    assert_eq!(
        found[0].split('\t').nth(1),
        Some("argument"),
        "{}",
        known.out
    );
    assert_eq!(
        found[1].split('\t').nth(1),
        Some("environment"),
        "{}",
        known.out
    );
    let of_the_argument = found[0].split('\t').next().unwrap();
    assert!(
        held.contains(of_the_argument),
        "the digest of the argument is not in the record: {held}"
    );
    // For the environment, the value is digested with the name of its variable.
    let variable = plain(&["digest", "--key", &key, &format!("TOKEN={secret}")]);
    let of_the_variable = variable
        .out
        .lines()
        .nth(1)
        .unwrap()
        .split('\t')
        .next()
        .unwrap();
    assert!(
        held.contains(of_the_variable),
        "the digest of the value is not in the record: {held}"
    );
    // Under another key nothing is found: a digest says nothing without its key.
    let other = plain(&["digest", "--key", &a_key("record-key4"), secret]);
    let elsewhere = other
        .out
        .lines()
        .next()
        .unwrap()
        .split('\t')
        .next()
        .unwrap();
    assert_ne!(elsewhere, of_the_argument);
    assert!(!held.contains(elsewhere));
    // Values may come one per line on the standard input, where neither the
    // command line of the process nor a shell's history would hold them.
    let mut command = launcher();
    command
        .args(["digest", "--key", &key])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped());
    let mut child = command.spawn().expect("digest starts");
    child
        .stdin
        .take()
        .unwrap()
        .write_all(format!("{secret}\nanother\n").as_bytes())
        .unwrap();
    let read = child.wait_with_output().expect("digest ends");
    let said = String::from_utf8_lossy(&read.stdout).into_owned();
    let found: Vec<&str> = said.lines().collect();
    assert_eq!(found.len(), 4);
    assert_eq!(found[0].split('\t').next(), Some(of_the_argument));
    assert_eq!(
        found[2].split('\t').next(),
        plain(&["digest", "--key", &key, "another"])
            .out
            .lines()
            .next()
            .unwrap()
            .split('\t')
            .next()
    );
}

#[test]
fn a_record_that_cannot_be_kept_is_known_before_anything_runs() {
    if unavailable().is_some() {
        return;
    }
    let dir = scratch("record-refused");
    let marker = dir.join("ran");
    let key = a_key("record-refused-key");
    // A file that is no record: nothing is added to it.
    let file = dir.join("not-a-record");
    std::fs::write(&file, "root:x:0:0:root\n").unwrap();
    let ran = recorded(
        &key,
        &at(&file),
        &["--rw".to_string(), at(&dir)],
        &["write", &at(&marker), "ran"],
    );
    assert_eq!(ran.code(), 125, "{}", ran.describe());
    // The launcher's own stderr was the line's destination, and went with
    // the line: what went wrong is in the line.
    let said = line_of(&ran);
    assert_eq!(said["ended"], "failed", "{said}");
    let error = said["error"].as_str().unwrap();
    assert!(
        error.contains("cannot write the record of the cell") && error.contains("it is no record"),
        "{said}"
    );
    assert!(!marker.exists(), "the command ran");
    assert_eq!(text(&file), "root:x:0:0:root\n", "the file was added to");
    // A directory for a record.
    let ran = recorded(&key, &at(&dir), &[], &["exit", "0"]);
    assert_eq!(ran.code(), 125, "{}", ran.describe());
    let error = line_of(&ran)["error"].as_str().unwrap().to_string();
    assert!(
        error.contains("cannot write the record of the cell"),
        "{error}"
    );
    // A key that is no key.
    let bad = dir.join("bad-key");
    std::fs::write(&bad, b"neither").unwrap();
    let ran = recorded(
        &at(&bad),
        &at(&dir.join("cells.jsonl")),
        &[],
        &["exit", "0"],
    );
    assert_eq!(ran.code(), 125, "{}", ran.describe());
    let error = line_of(&ran)["error"].as_str().unwrap().to_string();
    assert!(
        error.contains("neither 32 bytes nor 64 hexadecimal digits"),
        "{error}"
    );
    assert!(
        !dir.join("cells.jsonl").exists(),
        "a record was begun for a cell that never ran"
    );
    // Mistakes in the options.
    for (args, complaint) in [
        (
            list(&["--send-journal", "--", "/bin/true"]),
            "--send-journal needs --record",
        ),
        (
            list(&["--record", "", "--", "/bin/true"]),
            "--record needs a path",
        ),
        (
            list(&["--result", "", "--", "/bin/true"]),
            "--result needs a path",
        ),
        (
            list(&["--env", "RSANDBOX_CELL=00", "--", "/bin/true"]),
            "RSANDBOX_CELL is the cell's own",
        ),
        (
            list(&[
                "--profile",
                "shell",
                "--profile",
                "build",
                "--",
                "/bin/true",
            ]),
            "--profile was given twice",
        ),
        (
            list(&["--profile", "no-such-profile", "--", "/bin/true"]),
            "is neither a built-in profile",
        ),
    ] {
        let ran = run(&args).output();
        assert_eq!(ran.code(), 2, "{args:?}: {}", ran.describe());
        assert!(ran.err.contains(complaint), "{args:?}: {}", ran.describe());
    }
    let bad = dir.join("bad-profile.json");
    std::fs::write(&bad, br#"{"description": "x", "efect": "allow"}"#).unwrap();
    let ran = run(&list(&["--profile", &at(&bad), "--", "/bin/true"])).output();
    assert_eq!(ran.code(), 2, "{}", ran.describe());
    assert!(
        ran.err.contains("is not one rSandBox can read"),
        "{}",
        ran.describe()
    );
    for args in [
        list(&["verify"]),
        list(&["verify", "one", "two"]),
        list(&["verify", "x", "--expect-last", "nope"]),
        list(&["verify", "x", "--wat"]),
        list(&["digest", "--key"]),
        list(&["digest", "--wat"]),
    ] {
        let ran = started(&args);
        assert_eq!(ran.code(), 2, "{args:?}: {}", ran.describe());
        assert!(ran.err.contains("USAGE"), "{args:?}: {}", ran.describe());
    }
}

#[test]
fn the_key_of_a_record_is_this_user_s_own_and_is_made_once() {
    if unavailable().is_some() {
        return;
    }
    let state = scratch("state");
    let dir = scratch("record-default-key");
    let file = dir.join("cells.jsonl");
    let mut names = Vec::new();
    for _ in 0..2 {
        let ran = run(&chain(&[
            system(),
            list(&["--record", &at(&file)]),
            list(&["--", BIN, "__check", "exit", "0"]),
        ]))
        .with_env("XDG_STATE_HOME", &at(&state))
        .output();
        assert_eq!(ran.code(), 0, "{}", ran.describe());
        let entries = record(&file);
        names.push(entries.last().unwrap()["key"].as_str().unwrap().to_string());
    }
    // Made the first time, and read the second: one key by one name.
    assert_eq!(names[0], names[1]);
    assert_eq!(names[0].len(), 16);
    let key = state.join("rsandbox/key");
    let mode = |path: &Path| {
        use std::os::unix::fs::PermissionsExt;
        std::fs::metadata(path)
            .unwrap_or_else(|error| panic!("{}: {error}", path.display()))
            .permissions()
            .mode()
            & 0o777
    };
    assert_eq!(mode(&key), 0o600, "the key is for this user alone");
    assert_eq!(mode(key.parent().unwrap()), 0o700);
    assert_eq!(key_name(&at(&key)), names[0]);
    // `rsandbox digest` looks under the same key.
    let mut command = launcher();
    command
        .args(["digest", "exit"])
        .env("XDG_STATE_HOME", at(&state));
    let ran = from_command(command).output();
    let digest = ran.out.lines().next().unwrap().split('\t').next().unwrap();
    assert!(
        text(&file).contains(digest),
        "the argument is not found: {digest}"
    );
}

#[test]
fn a_line_is_sent_to_journald_as_a_copy() {
    if unavailable().is_some() {
        return;
    }
    if !Path::new("/run/systemd/journal/socket").exists() {
        eprintln!("skipped: journald is not on this host");
        return;
    }
    let probe = Command::new("journalctl")
        .args(["-o", "json", "--no-pager", "-q", "-n", "1"])
        .output();
    match probe {
        Ok(output) if output.status.success() => {}
        other => {
            eprintln!("skipped: the journal cannot be read back here: {other:?}");
            return;
        }
    }
    let dir = scratch("journal");
    let file = dir.join("cells.jsonl");
    let path = at(&file);
    let key = a_key("journal-key");
    // A line longer than journald takes: sixty values, each a digest.
    let many: Vec<String> = (0..60)
        .flat_map(|n| vec!["--env".to_string(), format!("V{n:02}={}", "v".repeat(20))])
        .collect();
    // Journald reads of the sender in `/proc` when it gets round to the line,
    // and a busy one does so after the launcher has gone. What it has from the
    // kernel is always there; for the rest the line is sent again.
    let mut in_time = [false, false];
    for attempt in 0..20 {
        let long = attempt % 2 == 1;
        if in_time[usize::from(long)] {
            continue;
        }
        let mut args = chain(&[
            system(),
            list(&[
                "--record",
                &path,
                "--record-key",
                &key,
                "--result",
                "2",
                "--send-journal",
            ]),
            list(&["--", BIN, "__check", "exit", "0"]),
        ]);
        if long {
            args.extend(many.clone());
        }
        let ran = run(&args).output();
        assert_eq!(ran.code(), 0, "{}", ran.describe());
        let line = line_of(&ran);
        assert_eq!(
            line["journal"],
            if long { "shortened" } else { "line" },
            "{line}"
        );
        let cell = line["cell"].as_str().unwrap().to_string();
        let digest = line["record"].as_str().unwrap().to_string();
        let in_the_record = text(&file).lines().next_back().unwrap().to_string();
        if long {
            assert!(in_the_record.len() > 4087, "{}", in_the_record.len());
        }
        let launcher = record(&file).last().unwrap()["launcher"]["pid"]
            .as_i64()
            .unwrap()
            .to_string();
        let found = wait_until(10, || {
            journal_notes(&launcher)
                .iter()
                .any(|noted| noted.message.contains(&cell))
        });
        assert!(found, "journald holds no line about the cell {cell}");
        let note = journal_notes(&launcher)
            .into_iter()
            .find(|noted| noted.message.contains(&cell))
            .unwrap();
        let message = note.message.clone();
        let sent: serde_json::Value = serde_json::from_str(&message).expect("the line as JSON");
        if long {
            // The cell, how it ended, and the digest of the whole line: what
            // made the line long stays in the record.
            assert_eq!(sent["journal"], "shortened", "{sent}");
            assert_eq!(sent["record"], digest, "{sent}");
            assert!(message.len() <= 4087, "{}", message.len());
        } else {
            assert_eq!(message, in_the_record, "the journal holds another line");
            assert_eq!(sha256(message.as_bytes()), digest);
        }
        // Nothing here forges what journald notes of the sender: the one that
        // sent the line is the launcher the record names, and its command
        // line, where it was still there to be found, says nothing of the
        // cell.
        assert_eq!(note.field("_UID"), Some(uid().to_string()), "{note:?}");
        assert_eq!(note.field("_PID"), Some(launcher), "{note:?}");
        let (shown, program) = (note.field("_CMDLINE"), note.field("_EXE"));
        if let Some(shown) = &shown {
            assert_eq!(shown, "rsandbox run", "{note:?}");
        }
        if let Some(program) = &program {
            assert!(program.ends_with("/rsandbox"), "{note:?}");
        }
        in_time[usize::from(long)] = shown.is_some() && program.is_some();
    }
    assert_eq!(
        in_time,
        [true, true],
        "journald never found the launcher that sent a line"
    );
}

#[test]
fn no_process_shows_what_a_cell_was_given() {
    if unavailable().is_some() {
        return;
    }
    let marker = &format!("SWORDFISH-{}-given-to-no-one", std::process::id());
    let child = run(&chain(&[
        system(),
        list(&[
            "--env",
            &format!("TOKEN={marker}"),
            "--env",
            &format!("ANOTHER={marker}"),
        ]),
        list(&["--", BIN, "__check", "sleep", "63"]),
    ]))
    .piped();
    assert!(cell_up(child.id()), "the cell never started");
    // Four processes of the cell are up, and not one of them shows it.
    assert_eq!(family(child.id()).len(), 4);
    assert!(
        hosts_running(marker.as_bytes()).is_empty(),
        "a process shows what was given: {:?}",
        hosts_running(marker.as_bytes())
    );
    let shown = std::fs::read(format!("/proc/{}/cmdline", child.id())).unwrap();
    assert!(shown.starts_with(b"rsandbox run\0"), "{shown:?}");
    assert!(shown[12..].iter().all(|byte| *byte == 0), "{shown:?}");
    stop(child.id(), "TERM");
    let status = finish(child);
    assert_eq!(
        ended_with(&status),
        143,
        "the launcher did not end as asked"
    );
}

#[test]
fn a_plan_says_what_the_cell_could_do() {
    let dir = scratch("plan");
    let work = dir.join("work");
    std::fs::create_dir(&work).unwrap();
    // Read-only grants: nothing to undo.
    let ran = planned(None, &["--ro", "/usr"]);
    assert_eq!(ran.code(), 0, "{}", ran.describe());
    let said = answer(&ran);
    assert_eq!(said["posture"], "nothing-to-undo", "{said}");
    assert_eq!(said["changes"], serde_json::json!([]), "{said}");
    assert_eq!(said["residue"], serde_json::json!([]), "{said}");
    assert_eq!(said["verdict"], "allow", "{said}");
    assert_eq!(said["profile"], serde_json::Value::Null, "{said}");
    // A grant for writing: the cell could change exactly that.
    let ran = planned(
        None,
        &["--ro", "/usr", "--rw", &at(&work), "--tmpfs", "/scratch"],
    );
    assert_eq!(ran.code(), 0, "{}", ran.describe());
    let said = answer(&ran);
    assert_eq!(said["posture"], "file-reversible", "{said}");
    assert_eq!(
        said["changes"],
        serde_json::json!([{ "path": at(&work), "at": null }]),
        "{said}"
    );
    // A device granted by itself leaves residue.
    let ran = planned(None, &["--ro", "/usr", "--nodev", "--ro", "/dev/null"]);
    assert_eq!(ran.code(), 0, "{}", ran.describe());
    let said = answer(&ran);
    assert_eq!(said["posture"], "has-residue", "{said}");
    assert_eq!(said["residue"], serde_json::json!(["device"]), "{said}");
    // The network too; and a profile's rule then asks for a person. Nothing
    // is built, and the exit says why.
    if network_by_grant() {
        let ran = planned(None, &["--profile", "build", "--net", "443"]);
        assert_eq!(ran.code(), 3, "{}", ran.describe());
        let said = answer(&ran);
        assert_eq!(said["posture"], "has-residue", "{said}");
        assert_eq!(said["residue"], serde_json::json!(["network"]), "{said}");
        assert_eq!(said["verdict"], "needs-a-person", "{said}");
        assert!(
            said["reason"]
                .as_str()
                .is_some_and(|reason| reason.contains("a person should own")),
            "{said}"
        );
        assert_eq!(said["profile"]["name"], "build", "{said}");
        let ran = planned(None, &["--profile", "build", "--net", "443", "--approve"]);
        assert_eq!(ran.code(), 0, "{}", ran.describe());
        assert_eq!(answer(&ran)["verdict"], "allow");
    }
    // Credentials are named where a grant reaches them, and not where it
    // does not. What is read of one is its name.
    let home = dir.join("home");
    std::fs::create_dir_all(home.join(".ssh")).unwrap();
    std::fs::write(home.join(".ssh/id_ed25519"), b"a key").unwrap();
    let project = dir.join("project");
    std::fs::create_dir_all(project.join("config")).unwrap();
    std::fs::write(project.join("config/.env"), b"TOKEN=1").unwrap();
    std::fs::write(project.join(".env.example"), b"TOKEN=1").unwrap();
    let ran = planned(Some(&home), &["--ro", &at(&home), "--rw", &at(&project)]);
    assert_eq!(ran.code(), 0, "{}", ran.describe());
    let said = answer(&ran);
    let credentials = said["credentials"].as_array().expect("the credentials");
    let paths: Vec<&str> = credentials
        .iter()
        .map(|credential| credential["path"].as_str().unwrap())
        .collect();
    let expected = [at(&home.join(".ssh")), at(&project.join("config/.env"))];
    let mut sorted = expected.clone();
    sorted.sort();
    assert_eq!(paths, sorted, "{said}");
    assert!(
        credentials[0]["what"]
            .as_str()
            .unwrap()
            .contains("keys that open other machines"),
        "{said}"
    );
    assert!(
        credentials[1]["what"]
            .as_str()
            .unwrap()
            .contains("store of environment secrets"),
        "{said}"
    );
    let ran = planned(Some(&home), &["--ro", "/usr"]);
    assert_eq!(
        answer(&ran)["credentials"],
        serde_json::json!([]),
        "{}",
        ran.out
    );
    // What could not be built is said too.
    let ran = planned(None, &["--ro", "/no/such/path"]);
    assert_eq!(ran.code(), 1, "{}", ran.describe());
    assert!(
        answer(&ran)["error"]
            .as_str()
            .is_some_and(|error| error.contains("cannot grant"))
    );
}

#[test]
fn a_profile_adds_its_grants_and_its_rules_ask_for_a_person() {
    if unavailable().is_some() {
        return;
    }
    if missing(&["/bin/sh"]).is_some() {
        return;
    }
    let dir = scratch("profile");
    let work = dir.join("work");
    std::fs::create_dir(&work).unwrap();
    // The built-in shell profile: the system's programs, a directory of its
    // own for a home, and a directory granted beside it.
    let ran = run(&list(&[
        "--profile",
        "shell",
        "--rw",
        &at(&work),
        "--cwd",
        &at(&work),
        "--result",
        "2",
        "--",
        "/bin/sh",
        "-c",
        "echo $HOME; echo hi > out; cat out",
    ]))
    .output();
    assert_eq!(ran.code(), 0, "{}", ran.describe());
    assert_eq!(ran.out.trim_end(), "/tmp\nhi", "{}", ran.describe());
    let line = line_of(&ran);
    assert_eq!(line["profile"], "shell", "{line}");
    assert_eq!(line["posture"], "file-reversible", "{line}");
    assert_eq!(line["approved"], false, "{line}");
    assert!(line["time_limit"].is_null(), "{line}");
    assert_eq!(line["max_processes"], 256, "{line}");
    let grants: Vec<String> = line["grants"]
        .as_array()
        .unwrap()
        .iter()
        .map(|grant| grant["path"].as_str().unwrap().to_string())
        .collect();
    assert!(grants.iter().any(|grant| grant == "/etc"), "{line}");
    // HOME names a directory of the cell's own, and no home of the host's is in it.
    let ran = run(&list(&[
        "--profile",
        "shell",
        "--",
        "/bin/sh",
        "-c",
        "ls -A /home",
    ]))
    .output();
    assert_ne!(
        ran.code(),
        0,
        "a home of the host is in the cell: {}",
        ran.out.trim_end()
    );

    // A profile that needs a person for a change: nothing runs until one has.
    let asking = dir.join("asking.json");
    std::fs::write(
        &asking,
        r#"{
            "description": "For the suite",
            "ro": ["/usr", "/etc"],
            "ro_if_there": ["/bin", "/sbin", "/lib", "/lib64"],
            "rules": [
                {"effect": "require_approval", "posture": ["file-reversible"],
                 "reason": "A person must know what is changed."}
            ]
        }"#,
    )
    .unwrap();
    let file = dir.join("cells.jsonl");
    let key = a_key("profile-key");
    let mut args = list(&[
        "--profile",
        &at(&asking),
        "--rw",
        &at(&work),
        "--cwd",
        &at(&work),
        "--record",
        &at(&file),
        "--record-key",
        &key,
        "--result",
        "2",
        "--",
        "/bin/sh",
        "-c",
        "echo ran > ran",
    ]);
    let refused = run(&args).output();
    assert_eq!(refused.code(), 3, "{}", refused.describe());
    assert!(
        refused.err.contains("nothing ran")
            && refused.err.contains("A person must know what is changed")
            && refused.err.contains("--approve"),
        "{}",
        refused.describe()
    );
    assert!(!work.join("ran").exists(), "the command ran");
    // The refused cell is in the record, as refused.
    let entries = record(&file);
    let entry = entries.last().unwrap();
    assert_eq!(entry["ended"], "failed", "{entry}");
    assert!(
        entry["error"]
            .as_str()
            .is_some_and(|error| error.starts_with("refused: nothing ran.")),
        "{entry}"
    );
    assert_eq!(entry["profile"], at(&asking), "{entry}");
    assert_eq!(entry["posture"], "file-reversible", "{entry}");
    assert_eq!(entry["approved"], false, "{entry}");
    // Once one has, it runs, and the record says that one did.
    args.insert(args.len() - 4, "--approve".to_string());
    let ran = run(&args).output();
    assert_eq!(ran.code(), 0, "{}", ran.describe());
    assert_eq!(text(&work.join("ran")), "ran\n");
    let line = line_of(&ran);
    assert_eq!(line["approved"], true, "{line}");
    assert_eq!(line["ended"], "exit", "{line}");
    // A change is what the rule is for: reading alone needs no one.
    let read_only = run(&list(&[
        "--profile",
        &at(&asking),
        "--ro",
        &at(&work),
        "--cwd",
        &at(&work),
        "--result",
        "2",
        "--",
        "/bin/sh",
        "-c",
        "cat ran",
    ]))
    .output();
    assert_eq!(read_only.code(), 0, "{}", read_only.describe());
    assert_eq!(read_only.out.trim_end(), "ran");
    assert_eq!(line_of(&read_only)["posture"], "nothing-to-undo");
    // A rule that denies is asked of no one.
    let denying = dir.join("denying.json");
    std::fs::write(
        &denying,
        r#"{
            "description": "For the suite",
            "ro": ["/usr", "/etc"],
            "ro_if_there": ["/bin", "/sbin", "/lib", "/lib64"],
            "rules": [
                {"effect": "deny", "posture": ["file-reversible"],
                 "reason": "Nothing is changed on this machine."}
            ]
        }"#,
    )
    .unwrap();
    let ran = run(&list(&[
        "--profile",
        &at(&denying),
        "--rw",
        &at(&work),
        "--approve",
        "--result",
        "2",
        "--",
        "/bin/sh",
        "-c",
        "echo no > denied",
    ]))
    .output();
    assert_eq!(ran.code(), 3, "{}", ran.describe());
    assert!(
        ran.err.contains("denies") && ran.err.contains("Nothing is changed"),
        "{}",
        ran.describe()
    );
    assert!(!work.join("denied").exists());
    assert_eq!(line_of(&ran)["posture"], "file-reversible");
    // The built-in profiles ask a person for the network, and only for that.
    if network_by_grant() {
        let ran = run(&list(&[
            "--profile",
            "workspace",
            "--net",
            "443",
            "--result",
            "2",
            "--",
            "/bin/sh",
            "-c",
            "exit 0",
        ]))
        .output();
        assert_eq!(ran.code(), 3, "{}", ran.describe());
        assert_eq!(line_of(&ran)["posture"], "has-residue");
    }
}

#[test]
fn the_line_says_what_held_the_cell_and_on_what_machine() {
    if unavailable().is_some() {
        return;
    }
    let line_with = |extra: &[&str]| {
        let ran = run(&chain(&[
            system(),
            list(&["--result", "2"]),
            list(extra),
            list(&["--", BIN, "__check", "exit", "0"]),
        ]))
        .output();
        assert_eq!(ran.code(), 0, "{}", ran.describe());
        line_of(&ran)
    };
    let line = line_with(&[]);
    assert_eq!(line["isolation"], "cell", "{line}");
    let host = &line["host"];
    let kernel = std::fs::read_to_string("/proc/sys/kernel/osrelease").unwrap();
    assert_eq!(host["kernel"], kernel.trim(), "{line}");
    assert_eq!(host["architecture"], std::env::consts::ARCH, "{line}");
    let filter = host["filter"].as_str().expect("the filter's digest");
    assert!(
        filter.len() == 64 && filter.bytes().all(|byte| byte.is_ascii_hexdigit()),
        "{line}"
    );
    // The same cell, the same filter; a cell that shares the network, another.
    assert_eq!(line_with(&[])["host"]["filter"], filter);
    let shared = line_with(&["--net"]);
    assert_ne!(shared["host"]["filter"], filter, "{shared}");
    // A hypervisor is named only where the machine says there is one.
    if let Some(name) = host["hypervisor"].as_str() {
        assert!(!name.is_empty(), "{line}");
    }
}

#[test]
fn a_program_cannot_type_into_a_terminal() {
    if unavailable().is_some() {
        return;
    }
    let ran = cell(&[], "noinject", &[]);
    assert!(ran.passed(), "{}", ran.describe());
    // The refusal is the filter's: without it, the requests reach the
    // descriptor, which is no terminal, and the check fails.
    if can_unlock() {
        let ran = checking(&[], "noinject", &[])
            .unlocking(&[SECCOMP])
            .output();
        assert!(!ran.passed(), "{}", ran.describe());
        assert!(ran.out.contains("was not refused"), "{}", ran.describe());
    }
}

#[test]
fn a_tmpfs_holds_what_its_size_allows_and_no_more() {
    if unavailable().is_some() {
        return;
    }
    let filled = |extra: &[&str], bytes: &str| {
        let ran = run(&chain(&[
            system(),
            list(&["--result", "2", "--tmpfs", "/scratch"]),
            list(extra),
            list(&["--", BIN, "__check", "fill", "/scratch/data", bytes]),
        ]))
        .output();
        let line = line_of_last(&ran);
        (ran, line)
    };
    // 64 MiB by default: three are written, a hundred are not.
    let (ran, line) = filled(&[], &(3 << 20).to_string());
    assert!(ran.passed(), "{}", ran.describe());
    assert_eq!(line["tmpfs_size"], 64 << 20, "{line}");
    let (ran, _) = filled(&[], &(100 << 20).to_string());
    assert!(!ran.passed(), "{}", ran.describe());
    assert!(
        ran.out.contains("No space left on device"),
        "{}",
        ran.describe()
    );
    // With a size, that size.
    let (ran, line) = filled(&["--tmpfs-size", "2M"], &(1 << 20).to_string());
    assert!(ran.passed(), "{}", ran.describe());
    assert_eq!(line["tmpfs_size"], 2 << 20, "{line}");
    let (ran, _) = filled(&["--tmpfs-size", "2M"], &(3 << 20).to_string());
    assert!(!ran.passed(), "{}", ran.describe());
    assert!(
        ran.out.contains("No space left on device"),
        "{}",
        ran.describe()
    );
    let (ran, _) = filled(&["--tmpfs-size", "128M"], &(100 << 20).to_string());
    assert!(ran.passed(), "{}", ran.describe());
    // A cell without a tmpfs says no size.
    let ran = run(&chain(&[
        system(),
        list(&["--result", "2", "--", BIN, "__check", "exit", "0"]),
    ]))
    .output();
    assert!(line_of(&ran)["tmpfs_size"].is_null(), "{}", ran.describe());
}

/// The line about the cell: the last line of stderr, after what the check
/// said there.
fn line_of_last(ran: &Ran) -> serde_json::Value {
    let text = ran.err.trim_end().lines().last().unwrap_or_default();
    serde_json::from_str(text)
        .unwrap_or_else(|error| panic!("not JSON ({error}): {}", ran.describe()))
}
