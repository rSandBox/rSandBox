// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The rSandBox Project and contributors

//! What a cell may use of the machine: memory, and processor time. The
//! kernel keeps both, in a cgroup (version 2) of the cell's own.
//!
//! A process without privileges may make cgroups only below one that was
//! delegated to it, and only in a cgroup that holds no process of its own
//! may it enable the controllers its children are limited by. So the
//! launcher first has a cgroup of its own:
//!
//! * where it is alone in a cgroup this user owns (in a container, or in a
//!   scope made for it), that one;
//! * otherwise a scope that this user's systemd makes for it, with the
//!   cgroup delegated, as rootless Podman asks for one (`bus.rs`).
//!
//! In it, the launcher moves itself into a leaf, `launcher`, enables the
//! memory, cpu and pids controllers for the rest, and makes one cgroup for
//! each cell beside it, `cell-` and the start of the cell's id. The cell's
//! stage moves itself in first thing, before it enters the cell's
//! namespaces, so that the cell's own cgroup namespace is rooted there, and
//! everything the cell starts is counted. When the cell has ended, what it
//! used is read, and its cgroup removed.
//!
//! The server of `rsandbox mcp` does this once, before it serves, and the
//! launchers it starts find themselves in its leaf: they make the cgroups of
//! their cells beside it, and ask systemd for nothing.
//!
//! Where none of this can be had, a cell that asks for a limit is refused
//! with the reason: a limit that is asked for and not kept is worse than
//! none.
#![forbid(unsafe_code)]

use rsandbox_sys::linux as sys;
use serde::Serialize;
use std::io;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::time::{Duration, Instant};

/// Where the kernel's cgroups are mounted.
const ROOT: &str = "/sys/fs/cgroup";
/// The period processor time is counted over, in microseconds: the kernel's
/// own default.
const PERIOD_US: u64 = 100_000;
/// The least memory a cell may be limited to: below it not even a shell
/// starts.
pub const MEMORY_AT_LEAST: u64 = 4 << 20;
/// The least processor a cell may be limited to, in thousandths: the
/// kernel gives a cgroup no less than a millisecond in each period.
pub const CPU_AT_LEAST: u32 = 10;
/// The most, in thousandths: more processors than any machine has.
pub const CPU_AT_MOST: u32 = 1_024_000;
/// How long this user's systemd is given to move the launcher into the scope
/// it asked for.
const MOVED_WITHIN: Duration = Duration::from_secs(5);

/// How long the last processes of a cell are waited for, before its cgroup is
/// left for whoever ends the cgroup it is in.
const GONE_WITHIN: Duration = Duration::from_secs(3);

/// The leaf a launcher moves itself into, beside the cgroups of its cells.
const LEAF: &str = "launcher";

/// What a cell may use of the machine, beyond how many processes it runs.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
pub struct Limits {
    /// The most memory its processes may hold together, in bytes: what they
    /// allocate, the files of its memory-backed directories, and the page
    /// cache of what it reads and writes. No swap is allowed beyond it. A
    /// cell that needs more is ended, every process of it.
    pub memory: Option<u64>,
    /// The processor time it may use, in thousandths of one processor: 1500
    /// is one and a half processors' worth in each period, however many
    /// processes share it.
    pub cpu: Option<u32>,
}

impl Limits {
    /// Whether any limit is asked for.
    pub fn any(&self) -> bool {
        self.memory.is_some() || self.cpu.is_some()
    }
}

/// An amount of memory as `--memory` takes it: a number of bytes, or of
/// kibibytes, mebibytes, gibibytes or tebibytes, as `512M` or `2G`.
pub fn memory(option: &str, text: &str) -> Result<u64, String> {
    let bytes = amount(option, text)?;
    if bytes < MEMORY_AT_LEAST {
        return Err(format!(
            "{option} '{text}' is too little: a cell needs at least 4M, below which not even \
             a shell starts"
        ));
    }
    Ok(bytes)
}

/// The size of each tmpfs of a cell, as `--tmpfs-size` takes it: an amount
/// of memory as `--memory` takes it, of more than none. The kernel takes a
/// size of 0 as no limit at all, so that is refused.
pub fn tmpfs_size(option: &str, text: &str) -> Result<u64, String> {
    let bytes = amount(option, text)?;
    if bytes == 0 {
        return Err(format!(
            "{option} '{text}' is no size: the kernel would take it as no limit at all. \
             Leave it out for 64M"
        ));
    }
    Ok(bytes)
}

/// An amount of memory, of any size.
fn amount(option: &str, text: &str) -> Result<u64, String> {
    let wrong = || {
        format!(
            "{option} takes an amount of memory, as 512M or 2G (K, M, G and T are powers \
             of 1024), not '{text}'"
        )
    };
    let digits = text.bytes().take_while(u8::is_ascii_digit).count();
    let (number, unit) = text.split_at(digits);
    let number: u64 = number.parse().map_err(|_| wrong())?;
    let unit = unit
        .strip_suffix("iB")
        .or_else(|| unit.strip_suffix('B').filter(|unit| !unit.is_empty()))
        .unwrap_or(unit);
    let shift = match unit {
        "" => 0,
        "K" | "k" => 10,
        "M" | "m" => 20,
        "G" | "g" => 30,
        "T" | "t" => 40,
        _ => return Err(wrong()),
    };
    number
        .checked_mul(1 << shift)
        .ok_or_else(|| format!("{option} '{text}' is more memory than can be counted"))
}

/// A number of processors as `--cpus` takes it, as `2` or `0.5`, in
/// thousandths.
pub fn cpus(option: &str, text: &str) -> Result<u32, String> {
    let wrong = || {
        format!(
            "{option} takes a number of processors, as 2 or 0.5, with at most three places \
             after the point, not '{text}'"
        )
    };
    let (whole, part) = text.split_once('.').unwrap_or((text, ""));
    let digits = |s: &str| s.bytes().all(|b| b.is_ascii_digit());
    if whole.is_empty() || !digits(whole) || !digits(part) || part.len() > 3 {
        return Err(wrong());
    }
    if text.ends_with('.') {
        return Err(wrong());
    }
    let whole: u64 = whole.parse().map_err(|_| wrong())?;
    let part: u64 = format!("{part:0<3}").parse().map_err(|_| wrong())?;
    let millis = whole.saturating_mul(1000).saturating_add(part);
    if millis < u64::from(CPU_AT_LEAST) {
        return Err(format!(
            "{option} '{text}' is too little: the kernel gives a cell no less than 0.01 of a \
             processor"
        ));
    }
    u32::try_from(millis)
        .ok()
        .filter(|millis| *millis <= CPU_AT_MOST)
        .ok_or_else(|| format!("{option} '{text}' is more processors than any machine has"))
}

/// The cgroup this launcher divides among its cells, and the controllers
/// enabled below it.
#[derive(Debug)]
struct Home {
    dir: PathBuf,
    controllers: Vec<String>,
}

/// Made the first time a cell asks for a limit, and kept for every cell the
/// launcher starts after it.
static HOME: OnceLock<Result<Home, String>> = OnceLock::new();

fn home() -> io::Result<&'static Home> {
    HOME.get_or_init(|| make_home().map_err(|error| error.to_string()))
        .as_ref()
        .map_err(|why| io::Error::other(why.clone()))
}

/// Have the cgroup of this process now, for the launchers it starts: each
/// finds itself in it, and divides nothing anew. For a server, which starts
/// many. Where it cannot be had, each launcher finds that for itself, and the
/// line about its cell says why.
pub fn share() {
    let _ = home();
}

/// Remove the cgroup of the cell `id`, whose launcher was killed and could
/// not. Only below a cgroup that this process shares; a launcher's own goes
/// with the launcher.
pub fn forget(id: &str) {
    if let Some(Ok(home)) = HOME.get() {
        drop(Group {
            dir: home.dir.join(of_the_cell(id)),
        });
    }
}

/// What the cgroup of the cell `id` is called.
fn of_the_cell(id: &str) -> String {
    format!("cell-{}", id.get(..16).unwrap_or(id))
}

/// The cgroup this process is in, as the kernel says: a path under
/// [`ROOT`].
fn own_cgroup() -> io::Result<String> {
    let text = std::fs::read_to_string("/proc/self/cgroup")?;
    text.lines()
        .find_map(|line| line.strip_prefix("0::"))
        .map(str::to_string)
        .ok_or_else(|| {
            io::Error::other(
                "this process is in no cgroup of version 2: the machine keeps its controllers \
                 in version 1, which a process without privileges cannot divide",
            )
        })
}

fn under_root(cgroup: &str) -> PathBuf {
    Path::new(ROOT).join(cgroup.trim_start_matches('/'))
}

/// Whether `dir` is a cgroup this user owns and this process is alone in:
/// one it may divide where it is.
fn alone_in(dir: &Path) -> bool {
    let owned = std::fs::metadata(dir.join("cgroup.subtree_control"))
        .is_ok_and(|held| held.uid() == sys::real_uid());
    let pid = sys::process_id().to_string();
    let alone = std::fs::read_to_string(dir.join("cgroup.procs"))
        .is_ok_and(|procs| procs.lines().eq([pid.as_str()]));
    owned && alone
}

/// The cgroup that the starter of this process divided and shares, where
/// `own` is the leaf of it that the starter moved to: this user's, with
/// controllers enabled for what is below it and no process in it. Whoever
/// made it so, a cell of this user's may have its cgroup there.
fn shared_in(own: &Path) -> Option<Home> {
    if own.file_name()? != LEAF {
        return None;
    }
    let dir = own.parent()?;
    let enabled = dir.join("cgroup.subtree_control");
    let owned = std::fs::metadata(&enabled).is_ok_and(|held| held.uid() == sys::real_uid());
    let empty =
        std::fs::read_to_string(dir.join("cgroup.procs")).is_ok_and(|procs| procs.is_empty());
    let controllers: Vec<String> = std::fs::read_to_string(&enabled)
        .ok()?
        .split_whitespace()
        .map(str::to_string)
        .collect();
    (owned && empty && !controllers.is_empty()).then(|| Home {
        dir: dir.to_path_buf(),
        controllers,
    })
}

fn make_home() -> io::Result<Home> {
    if !sys::filesystem_type(c"/sys/fs/cgroup").is_ok_and(|kind| kind == sys::CGROUP2_MAGIC) {
        return Err(io::Error::other(
            "the kernel's cgroups of version 2 are not mounted at /sys/fs/cgroup",
        ));
    }
    let own = under_root(&own_cgroup()?);
    if alone_in(&own) {
        return divide(&own);
    }
    if let Some(home) = shared_in(&own) {
        return Ok(home);
    }
    let id = crate::record::new_id()?;
    let pid = u32::try_from(sys::process_id()).unwrap_or(0);
    let name = format!("rsandbox-{pid}-{}.scope", &id[..16]);
    crate::bus::start_scope(&name, pid)?;
    let started = Instant::now();
    let mut pause = Duration::from_micros(100);
    let scope = loop {
        let now_in = own_cgroup()?;
        if now_in.ends_with(&format!("/{name}")) {
            break under_root(&now_in);
        }
        if started.elapsed() > MOVED_WITHIN {
            return Err(io::Error::other(format!(
                "this user's systemd took the scope {name} but did not move this process \
                 into it within {} seconds",
                MOVED_WITHIN.as_secs()
            )));
        }
        std::thread::sleep(pause);
        pause = (pause * 2).min(Duration::from_millis(10));
    };
    if !alone_in(&scope) {
        return Err(io::Error::other(format!(
            "the scope {name} that this user's systemd made is not this user's alone to divide"
        )));
    }
    divide(&scope)
}

/// Move this process into a leaf of `dir`, and enable for the rest of `dir`
/// the controllers it has of memory, cpu and pids.
fn divide(dir: &Path) -> io::Result<Home> {
    let leaf = dir.join(LEAF);
    match std::fs::create_dir(&leaf) {
        Ok(()) => {}
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
        Err(error) => return Err(said(&leaf, error)),
    }
    let procs = leaf.join("cgroup.procs");
    std::fs::write(&procs, sys::process_id().to_string()).map_err(|error| said(&procs, error))?;
    let available = std::fs::read_to_string(dir.join("cgroup.controllers")).unwrap_or_default();
    let controllers: Vec<String> = available
        .split_whitespace()
        .filter(|name| ["memory", "cpu", "pids"].contains(name))
        .map(str::to_string)
        .collect();
    if !controllers.is_empty() {
        let control = dir.join("cgroup.subtree_control");
        let enable: Vec<String> = controllers.iter().map(|name| format!("+{name}")).collect();
        std::fs::write(&control, enable.join(" ")).map_err(|error| said(&control, error))?;
    }
    Ok(Home {
        dir: dir.to_path_buf(),
        controllers,
    })
}

fn said(path: &Path, error: io::Error) -> io::Error {
    io::Error::other(format!("cannot use '{}': {error}", path.display()))
}

/// The cgroup of one cell. Removed when it is dropped, once its processes
/// are gone.
#[derive(Debug)]
pub struct Group {
    dir: PathBuf,
}

/// What a cell used, read from its cgroup after it ended.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Usage {
    /// Whether the kernel ended it for wanting more memory than its limit.
    pub out_of_memory: bool,
    /// The most memory it held at once, in bytes, where the kernel counts it
    /// (Linux 5.19 and later).
    pub memory_peak: Option<u64>,
    /// The processor time it used, in microseconds.
    pub cpu_time_us: Option<u64>,
}

impl Group {
    /// The cgroup of the cell `id`, with `limits` set on it.
    pub fn make(id: &str, limits: Limits) -> io::Result<Group> {
        let refused = |why: String| {
            io::Error::other(format!(
                "--memory and --cpus need a cgroup of the launcher's own, and {why}"
            ))
        };
        let home = home().map_err(|error| refused(error.to_string()))?;
        for (asked, controller, option) in [
            (limits.memory.is_some(), "memory", "--memory"),
            (limits.cpu.is_some(), "cpu", "--cpus"),
        ] {
            if asked && !home.controllers.iter().any(|name| name == controller) {
                return Err(io::Error::other(format!(
                    "{option} cannot be kept: the {controller} controller is not delegated to \
                     this user. systemd delegates cpu, memory and pids to a user's own manager \
                     from version 244; an administrator may add it with \
                     Delegate=cpu memory pids in user@.service"
                )));
            }
        }
        let dir = home.dir.join(of_the_cell(id));
        std::fs::create_dir(&dir).map_err(|error| said(&dir, error))?;
        let group = Group { dir };
        if let Some(bytes) = limits.memory {
            group.set("memory.max", &bytes.to_string())?;
            // Without swap accounting the file is not there, and nothing can
            // go to swap beyond what the kernel counts as memory.
            if group.dir.join("memory.swap.max").exists() {
                group.set("memory.swap.max", "0")?;
            }
            // Out of memory, the whole cell ends, not one process of it.
            group.set("memory.oom.group", "1")?;
        }
        if let Some(millis) = limits.cpu {
            let quota = u64::from(millis) * PERIOD_US / 1000;
            group.set("cpu.max", &format!("{quota} {PERIOD_US}"))?;
        }
        Ok(group)
    }

    fn set(&self, file: &str, value: &str) -> io::Result<()> {
        let path = self.dir.join(file);
        std::fs::write(&path, value).map_err(|error| said(&path, error))
    }

    /// Move the calling process into the cell's cgroup: the stage does, first
    /// thing, and everything it starts is counted from then on.
    pub fn enter(&self) -> io::Result<()> {
        self.set("cgroup.procs", &sys::process_id().to_string())
    }

    /// What the cell used. Read once it has ended.
    pub fn usage(&self) -> Usage {
        let read = |file: &str| std::fs::read_to_string(self.dir.join(file)).ok();
        let events = read("memory.events").unwrap_or_default();
        Usage {
            out_of_memory: counted(&events, "oom_kill").is_some_and(|kills| kills > 0)
                || counted(&events, "oom_group_kill").is_some_and(|kills| kills > 0),
            memory_peak: read("memory.peak").and_then(|text| text.trim().parse().ok()),
            cpu_time_us: read("cpu.stat").and_then(|text| counted(&text, "usage_usec")),
        }
    }
}

impl Drop for Group {
    fn drop(&mut self) {
        // The cell's processes are gone when its stage has been waited for,
        // but the kernel may take a moment to say so. It takes longer where
        // the cell ran out of memory: the kernel ends the stage with the
        // rest then, and it may be gone first, while they still give back
        // what they held.
        let began = Instant::now();
        while let Err(error) = std::fs::remove_dir(&self.dir) {
            if error.kind() != io::ErrorKind::ResourceBusy || began.elapsed() > GONE_WITHIN {
                return;
            }
            std::thread::sleep(Duration::from_millis(2));
        }
    }
}

/// The number after `key` in a file of the kernel's of `key value` lines.
fn counted(text: &str, key: &str) -> Option<u64> {
    text.lines().find_map(|line| {
        let (name, value) = line.split_once(' ')?;
        (name == key).then(|| value.trim().parse().ok())?
    })
}

/// How this launcher would keep limits, or why it could not: what `rsandbox
/// doctor` says. Nothing is made or moved to find out.
pub fn probe() -> Result<String, String> {
    if !sys::filesystem_type(c"/sys/fs/cgroup").is_ok_and(|kind| kind == sys::CGROUP2_MAGIC) {
        return Err("cgroups of version 2 are not mounted at /sys/fs/cgroup".to_string());
    }
    let root =
        std::fs::read_to_string(Path::new(ROOT).join("cgroup.controllers")).unwrap_or_default();
    for controller in ["memory", "cpu"] {
        if !root.split_whitespace().any(|name| name == controller) {
            return Err(format!("the kernel has no {controller} controller"));
        }
    }
    let own = own_cgroup().map_err(|error| error.to_string())?;
    if alone_in(&under_root(&own)) {
        return Ok(format!("in this process's own cgroup, {own}"));
    }
    let uid = sys::real_uid();
    let manager = under_root(&format!(
        "user.slice/user-{uid}.slice/user@{uid}.service/cgroup.subtree_control"
    ));
    if let Ok(delegated) = std::fs::read_to_string(&manager) {
        for controller in ["memory", "cpu"] {
            if !delegated.split_whitespace().any(|name| name == controller) {
                return Err(format!(
                    "this user's systemd is not given the {controller} controller to delegate"
                ));
            }
        }
    }
    crate::bus::reachable()
        .map(|path| {
            format!(
                "in a scope of this user's systemd, asked for at {}",
                path.display()
            )
        })
        .map_err(|why| {
            format!(
                "this process is not alone in a cgroup of this user's, and this user's \
                 systemd cannot be reached: {why}"
            )
        })
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    #[test]
    fn amounts_of_memory_are_read() {
        for (text, bytes) in [
            ("4M", 4 << 20),
            ("512M", 512 << 20),
            ("512MiB", 512 << 20),
            ("512MB", 512 << 20),
            ("2G", 2 << 30),
            ("2g", 2 << 30),
            ("1T", 1 << 40),
            ("8192K", 8 << 20),
            ("67108864", 64 << 20),
        ] {
            assert_eq!(memory("--memory", text), Ok(bytes), "{text}");
        }
        for text in [
            "",
            "M",
            "1.5G",
            "-1G",
            "2X",
            "2 G",
            "3M",
            "0",
            "G2",
            "99999999999T",
            "2B",
            "2iB",
        ] {
            assert!(memory("--memory", text).is_err(), "{text}");
        }
    }

    #[test]
    fn numbers_of_processors_are_read() {
        for (text, millis) in [
            ("1", 1000),
            ("0.5", 500),
            ("1.25", 1250),
            ("0.01", 10),
            ("2.125", 2125),
            ("1024", 1_024_000),
        ] {
            assert_eq!(cpus("--cpus", text), Ok(millis), "{text}");
        }
        for text in [
            "", ".5", "1.", "0", "0.009", "1.2345", "-1", "1e3", "1025", "a", "1..2",
        ] {
            assert!(cpus("--cpus", text).is_err(), "{text}");
        }
    }

    #[test]
    fn the_kernels_counts_are_read() {
        let events = "low 0\nhigh 0\nmax 12\noom 3\noom_kill 1\noom_group_kill 0\n";
        assert_eq!(counted(events, "oom_kill"), Some(1));
        assert_eq!(counted(events, "oom"), Some(3));
        assert_eq!(counted(events, "kill"), None);
        let stat = "usage_usec 51234\nuser_usec 40000\nsystem_usec 11234\n";
        assert_eq!(counted(stat, "usage_usec"), Some(51234));
        assert_eq!(counted("usage_usec x\n", "usage_usec"), None);
    }

    #[test]
    fn a_cgroup_path_is_under_the_root() {
        assert_eq!(under_root("/"), Path::new("/sys/fs/cgroup"));
        assert_eq!(
            under_root("/user.slice/a.scope"),
            Path::new("/sys/fs/cgroup/user.slice/a.scope")
        );
    }

    #[test]
    fn a_limit_of_processor_time_is_a_quota_of_the_period() {
        for (millis, quota) in [(10u32, 1000u64), (500, 50_000), (1500, 150_000)] {
            assert_eq!(u64::from(millis) * PERIOD_US / 1000, quota);
        }
    }
}
