// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The rSandBox Project and contributors

//! One line about a cell, for whoever starts cells by the thousand.
//!
//! `rsandbox run --result FD` or `--result FILE` asks for it. When the cell
//! ends, the launcher writes one line of JSON: how it ended, how long the
//! building and the command took, and what the cell was granted. It holds no
//! content: not the command's output, not its arguments, not a value of its
//! environment. The grants are named as they were enforced.
//!
//! The line is also what the record holds ([record](crate::record)), with
//! what the record adds; so it can be read back as well as written.
//!
//! The destination is opened before the cell is built, so that a line that
//! could not be written is known before anything runs. A file is opened for
//! appending and written once, so the lines of many cells started at once
//! never interleave.

use rsandbox_sys::linux as sys;
use serde::{Deserialize, Serialize};
use std::io::{self, Write};
use std::path::PathBuf;

/// Where the line goes.
#[derive(Debug, Clone)]
pub enum Notice {
    /// A descriptor the caller opened and handed on: 2 or up, never the
    /// command's own output.
    Descriptor(i32),
    /// A file that is appended to.
    File(PathBuf),
}

/// The smallest descriptor a line may be written to. The command's output
/// is passed straight through the first two.
pub const FIRST_DESCRIPTOR: i32 = 2;

/// One grant, as it was enforced.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Grant {
    /// The path on the host.
    pub path: String,
    /// Where it is in the cell, when that is not the same name.
    pub at: Option<String>,
    /// Whether the cell may change it.
    pub writable: bool,
}

/// The network of the host, as it was granted.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Network {
    /// The TCP ports the cell may connect to; every one when `any_port`.
    pub connect: Vec<u16>,
    /// Whether every port may be reached.
    pub any_port: bool,
    /// The TCP ports the cell may listen on.
    pub listen: Vec<u16>,
    /// Whether datagrams may be sent and received.
    pub udp: bool,
}

/// The gate of the cell, where it reached the network through one.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Gate {
    /// The port the gate listens on, on the cell's own loopback.
    pub port: u16,
    /// What the cell may reach, as `--reach` gave it.
    pub rules: Vec<String>,
    /// The connections a line is kept about: those the program asked for,
    /// and those the gate refused.
    pub connections: u64,
    /// Those a rule of the gate refused, or the gate does not serve.
    pub refused: u64,
    /// Those it allowed that did not come to anything.
    pub failed: u64,
    /// The bytes that went from the cell to the other side.
    pub sent: u64,
    /// The bytes that came the other way.
    pub received: u64,
}

impl Gate {
    /// The gate as it was asked for: nothing has gone through it yet.
    pub fn asked(port: u16, rules: Vec<String>) -> Self {
        Self {
            port,
            rules,
            connections: 0,
            refused: 0,
            failed: 0,
            sent: 0,
            received: 0,
        }
    }

    /// Note what went through.
    pub fn counted(&mut self, told: crate::gate::Told) {
        self.connections = told.connections;
        self.refused = told.refused;
        self.failed = told.failed;
        self.sent = told.sent;
        self.received = told.received;
    }
}

/// The line itself.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Line {
    /// The program that wrote it.
    pub tool: String,
    /// Its version.
    pub version: String,
    /// The cell's id: 256 bits of the kernel's randomness, in hexadecimal.
    pub cell: String,
    /// How it ended: `exit`, `signal`, `stopped` (a request to stop was
    /// honoured within the grace period), `killed` (the request was made
    /// final), `time-limit`, `memory-limit` (the kernel ended it for wanting
    /// more memory than its limit), or `failed` (the cell could not be
    /// built).
    pub ended: String,
    /// The command's exit code, when it ended by one.
    pub code: Option<i32>,
    /// The signal that ended the command, when one did.
    pub signal: Option<i32>,
    /// Why the cell could not be built, when it could not.
    pub error: Option<String>,
    /// The limit asked for, in seconds.
    pub time_limit: Option<u32>,
    /// From the launcher's start to the command's start; for a cell that was
    /// `ready`, from the call.
    pub build_ms: Option<u64>,
    /// From the command's start to its end.
    pub command_ms: Option<u64>,
    /// From the launcher's start to the end.
    pub total_ms: u64,
    /// The grants, as enforced.
    pub grants: Vec<Grant>,
    /// The directories of the cell's own.
    pub tmpfs: Vec<String>,
    /// The most processes the command may run; zero when it was not limited.
    pub max_processes: u64,
    /// Whether the cell has the device files every cell may have.
    pub devices: bool,
    /// The groups of system calls the cell could make beside those every cell
    /// may, by name. Said only where there were any.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub calls: Vec<String>,
    /// The network of the host, when it was shared.
    pub network: Option<Network>,
    /// The gate, when the cell reached through one.
    pub gate: Option<Gate>,
    /// The Landlock ABI version of the kernel, when it has Landlock.
    pub landlock_abi: Option<u32>,
    /// The locks that were closed, by name.
    pub locks: Vec<String>,
    /// The digest of the cell's line in the record, when one was written:
    /// what a witness keeps.
    pub record: Option<String>,
    /// How the line was sent to journald, when it was: `line`, the whole of
    /// it; `shortened`, the cell and that digest, when the whole line was
    /// longer than journald takes.
    pub journal: Option<String>,
    /// The profile the grants came from, by name, when one did.
    pub profile: Option<String>,
    /// Whether a person approved what the profile asks a person to approve.
    pub approved: bool,
    /// What the cell could have changed, as `rsandbox plan` names it, when a
    /// profile's rules made that worth asking: `nothing-to-undo`,
    /// `file-reversible` or `has-residue`.
    pub posture: Option<String>,
    /// Whether the cell could reach confidential data and also reach out of
    /// the machine: `false` at once for a cell that holds no way out, and
    /// read from its grants otherwise. `rsandbox plan` names what and how.
    /// `None` where the cell was refused before its grants were read, and in
    /// a line written before this field existed.
    #[serde(default)]
    pub exposed: Option<bool>,
    /// The most memory the cell's processes could hold together, in bytes,
    /// when it was limited.
    #[serde(default)]
    pub memory_limit: Option<u64>,
    /// The processor time the cell could use, in thousandths of one
    /// processor, when it was limited.
    #[serde(default)]
    pub cpu_limit: Option<u32>,
    /// The most memory it held at once, in bytes, where it was limited and
    /// the kernel counts it.
    #[serde(default)]
    pub memory_peak: Option<u64>,
    /// The processor time it used, in microseconds, where it was limited.
    #[serde(default)]
    pub cpu_time_us: Option<u64>,
    /// The most each directory of `tmpfs` could hold, in bytes, where the
    /// cell has any.
    #[serde(default)]
    pub tmpfs_size: Option<u64>,
    /// What held the command: `cell`, this program's namespaces, locks and
    /// filter on the host's own kernel. A reader judges how strongly by it
    /// and by `host`.
    #[serde(default)]
    pub isolation: Option<String>,
    /// The machine the cell ran on, as far as a process without privileges
    /// can tell.
    #[serde(default)]
    pub host: Option<Host>,
    /// The rules of engagement the cell was held to, when it was: what the
    /// file called itself, and its digest.
    #[serde(default)]
    pub engagement: Option<crate::engagement::Stated>,
    /// Whether the cell was built before it was called for, by the server of
    /// `rsandbox mcp`. Said only where it was.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub ready: bool,
}

/// The machine a cell ran on, as a process without privileges can tell it:
/// what a reader of the line needs to judge how strongly the cell was held.
/// A cell shares the host's kernel, so a kernel's exploit is a way out of
/// it; a hypervisor around the host is a second wall.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Host {
    /// The kernel's release, as `uname -r` says it: the kernel the cell
    /// shared.
    pub kernel: String,
    /// The machine's architecture.
    pub architecture: String,
    /// The hypervisor the machine runs under, where it says so: `kvm`,
    /// `qemu`, `vmware`, `microsoft`, `oracle`, `xen`, `amazon`, `google`,
    /// `parallels`, `wsl`; `unknown` where only the processor says there is
    /// one. `None` where nothing says so: bare metal, or a hypervisor that
    /// hides itself.
    pub hypervisor: Option<String>,
    /// The container the launcher ran in, where one says so: `docker` or
    /// `podman`.
    pub container: Option<String>,
    /// The SHA-256 of the system-call filter the command ran under, as the
    /// kernel took it; `None` where that lock was taken off. Two cells with
    /// the same digest had the same filter.
    pub filter: Option<String>,
}

impl Host {
    /// This machine, as far as it says.
    pub fn here() -> Self {
        let kernel = std::fs::read_to_string("/proc/sys/kernel/osrelease")
            .map(|text| text.trim().to_string())
            .unwrap_or_default();
        Self {
            hypervisor: hypervisor(&kernel),
            kernel,
            architecture: std::env::consts::ARCH.to_string(),
            container: container(),
            filter: None,
        }
    }
}

/// The hypervisor this machine runs under, where it says so. On x86 the
/// processor says whether there is one (its `hypervisor` flag), and the
/// firmware's tables (DMI) say which; elsewhere only the tables, and only
/// for names that are a hypervisor's alone.
fn hypervisor(kernel: &str) -> Option<String> {
    let read = |path: &str| {
        std::fs::read_to_string(path)
            .map(|text| text.trim().to_string())
            .unwrap_or_default()
    };
    let flagged = processor_says_hypervisor();
    if flagged == Some(false) {
        return None;
    }
    // WSL's kernel names itself; its tables are Hyper-V's.
    if kernel.to_ascii_lowercase().contains("microsoft") {
        return Some("wsl".to_string());
    }
    let vendor = read("/sys/class/dmi/id/sys_vendor");
    let product = read("/sys/class/dmi/id/product_name");
    // A name of a maker that also makes machines (Microsoft, Google,
    // Amazon) counts only with the product of its hypervisor.
    let named = [
        ("qemu", vendor.contains("QEMU") || product.contains("QEMU")),
        ("kvm", product.contains("KVM")),
        ("vmware", vendor.contains("VMware")),
        (
            "oracle",
            vendor.contains("innotek") || product.contains("VirtualBox"),
        ),
        (
            "xen",
            vendor.contains("Xen") || !read("/sys/hypervisor/type").is_empty(),
        ),
        ("parallels", vendor.contains("Parallels")),
        (
            "microsoft",
            vendor.contains("Microsoft") && product.contains("Virtual Machine"),
        ),
        ("google", product.contains("Google Compute Engine")),
        (
            "amazon",
            vendor.contains("Amazon EC2") && flagged == Some(true),
        ),
    ]
    .into_iter()
    .find_map(|(name, so)| so.then(|| name.to_string()));
    match (named, flagged) {
        (Some(name), _) => Some(name),
        (None, Some(true)) => Some("unknown".to_string()),
        (None, _) => None,
    }
}

/// Whether the processor says it runs under a hypervisor: the `hypervisor`
/// flag of x86, from the first processor's lines of `/proc/cpuinfo`. `None`
/// where it has no such flags.
fn processor_says_hypervisor() -> Option<bool> {
    use std::io::BufRead;
    let file = std::fs::File::open("/proc/cpuinfo").ok()?;
    for line in io::BufReader::new(file).lines().take(64) {
        let line = line.ok()?;
        if let Some(flags) = line.strip_prefix("flags") {
            return Some(flags.split_whitespace().any(|flag| flag == "hypervisor"));
        }
    }
    None
}

/// The container the launcher runs in, where one says so.
fn container() -> Option<String> {
    if std::path::Path::new("/.dockerenv").exists() {
        Some("docker".to_string())
    } else if std::path::Path::new("/run/.containerenv").exists() {
        Some("podman".to_string())
    } else {
        None
    }
}

impl Line {
    /// The line about a cell that is about to be built: what was asked for,
    /// and nothing that happened yet.
    pub fn asked(
        cell: String,
        time_limit: Option<u32>,
        tmpfs: Vec<String>,
        max_processes: u64,
        devices: bool,
        network: Option<Network>,
        landlock_abi: Option<u32>,
    ) -> Self {
        Self {
            tool: "rsandbox run".to_string(),
            version: env!("CARGO_PKG_VERSION").to_string(),
            cell,
            ended: "failed".to_string(),
            code: None,
            signal: None,
            error: None,
            time_limit,
            build_ms: None,
            command_ms: None,
            total_ms: 0,
            grants: Vec::new(),
            tmpfs,
            max_processes,
            devices,
            calls: Vec::new(),
            network,
            gate: None,
            landlock_abi,
            locks: Vec::new(),
            record: None,
            journal: None,
            profile: None,
            approved: false,
            posture: None,
            exposed: None,
            memory_limit: None,
            cpu_limit: None,
            memory_peak: None,
            cpu_time_us: None,
            tmpfs_size: None,
            isolation: Some("cell".to_string()),
            host: Some(Host::here()),
            engagement: None,
            ready: false,
        }
    }

    /// Note the grants and the locks as they were resolved.
    pub fn granted(
        &mut self,
        grants: impl IntoIterator<Item = (String, Option<String>, bool)>,
        locks: Vec<&'static str>,
    ) {
        self.grants = grants
            .into_iter()
            .map(|(path, at, writable)| Grant { path, at, writable })
            .collect();
        self.locks = locks.into_iter().map(str::to_string).collect();
    }

    /// Note the times, in nanoseconds of the kernel's clock: when the
    /// launcher started, when the command started (when it did), and when
    /// the cell ended.
    pub fn timed(&mut self, began: u64, command: Option<u64>, ended: u64) {
        self.build_ms = command.map(|at| milliseconds(at.saturating_sub(began)));
        self.command_ms = command.map(|at| milliseconds(ended.saturating_sub(at)));
        self.total_ms = milliseconds(ended.saturating_sub(began));
    }

    /// Note how it ended.
    pub fn ended_in(&mut self, ended: &str, code: Option<i32>, signal: Option<i32>) {
        self.ended = ended.to_string();
        self.code = code;
        self.signal = signal;
    }

    /// Note what a limited cell used. One the kernel ended for wanting more
    /// memory than its limit ended `memory-limit`, whatever signal it died of.
    pub fn used(&mut self, usage: crate::limits::Usage) {
        self.memory_peak = usage.memory_peak;
        self.cpu_time_us = usage.cpu_time_us;
        if usage.out_of_memory && self.ended != "failed" {
            self.ended = "memory-limit".to_string();
        }
    }

    /// Note that nothing ran: the cell could not be built, or the command
    /// could not start, and why. Nothing is then said of how long the command
    /// took, as it never began.
    pub fn failed(&mut self, error: &str, began: u64, ended: u64) {
        self.ended = "failed".to_string();
        self.error = Some(error.to_string());
        self.command_ms = None;
        self.total_ms = milliseconds(ended.saturating_sub(began));
    }
}

fn milliseconds(nanoseconds: u64) -> u64 {
    nanoseconds / 1_000_000
}

/// The line's destination, opened.
#[derive(Debug)]
pub struct Destination(std::fs::File);

/// Open the destination before the cell is built. `None` when no line was
/// asked for.
pub fn open(notice: Option<&Notice>) -> io::Result<Option<Destination>> {
    let Some(notice) = notice else {
        return Ok(None);
    };
    let file = match notice {
        // The caller's descriptor is taken over: it is closed when this is.
        Notice::Descriptor(number) => std::fs::File::from(sys::own_descriptor(*number)?),
        Notice::File(path) => std::fs::OpenOptions::new()
            .append(true)
            .create(true)
            .open(path)
            .map_err(|error| io::Error::other(format!("'{}': {error}", path.display())))?,
    };
    Ok(Some(Destination(file)))
}

impl Destination {
    /// Write the line, and close the destination.
    pub fn write(mut self, line: &Line) -> io::Result<()> {
        self.0.write_all(&with_its_end(line)?)
    }
}

/// The line as JSON, ended by one newline: one line, and nothing in it that
/// ends one.
pub fn with_its_end(line: &Line) -> io::Result<Vec<u8>> {
    let text = serde_json::to_string(line)
        .map_err(|error| io::Error::other(format!("cannot put the line in JSON: {error}")))?;
    let mut text = text.into_bytes();
    debug_assert!(!text.contains(&b'\n'));
    text.push(b'\n');
    Ok(text)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    fn a_line() -> Line {
        Line {
            tool: "rsandbox run".to_string(),
            version: "0".to_string(),
            cell: "0".repeat(64),
            ended: "exit".to_string(),
            code: Some(0),
            signal: None,
            error: None,
            time_limit: None,
            build_ms: Some(3),
            command_ms: Some(12),
            total_ms: 15,
            grants: vec![Grant {
                path: "/usr".to_string(),
                at: None,
                writable: false,
            }],
            tmpfs: vec!["/tmp".to_string()],
            max_processes: 0,
            devices: true,
            calls: vec!["debug".to_string()],
            network: Some(Network {
                connect: vec![443],
                any_port: false,
                listen: Vec::new(),
                udp: false,
            }),
            landlock_abi: Some(6),
            gate: Some(Gate::asked(
                31337,
                vec!["example.com".to_string(), "10.0.0.0/8:5432".to_string()],
            )),
            locks: vec![
                "mounts".to_string(),
                "landlock".to_string(),
                "seccomp".to_string(),
            ],
            record: Some("1".repeat(64)),
            journal: Some("line".to_string()),
            profile: Some("build".to_string()),
            approved: true,
            posture: Some("file-reversible".to_string()),
            exposed: Some(false),
            ready: false,
            engagement: Some(crate::engagement::Stated {
                name: "Example, December".to_string(),
                authorized_by: "A. Person, Example Ltd".to_string(),
                reference: None,
                not_after: "2027-01-15T18:00:00Z".to_string(),
                digest: "2".repeat(64),
                signed_by: Some("3".repeat(64)),
            }),
            memory_limit: None,
            cpu_limit: None,
            memory_peak: None,
            cpu_time_us: None,
            tmpfs_size: None,
            isolation: Some("cell".to_string()),
            host: None,
        }
    }

    #[test]
    fn the_line_holds_nothing_but_facts() {
        let line = a_line();
        let json = serde_json::to_string(&line).unwrap();
        for held in [
            "\"ended\":\"exit\"",
            "\"code\":0",
            "\"build_ms\":3",
            "\"command_ms\":12",
            "\"path\":\"/usr\"",
            "\"writable\":false",
            "\"connect\":[443]",
            "\"landlock_abi\":6",
            "\"port\":31337",
            "\"rules\":[\"example.com\",\"10.0.0.0/8:5432\"]",
            "\"connections\":0",
        ] {
            assert!(json.contains(held), "{json} has no {held}");
        }
        // One line: nothing in it may end one.
        assert!(!json.contains('\n'));
    }

    #[test]
    fn the_line_is_read_back_as_it_was_written() {
        let line = a_line();
        let written = String::from_utf8(with_its_end(&line).unwrap()).unwrap();
        let read: Line = serde_json::from_str(written.trim_end()).unwrap();
        assert_eq!(
            serde_json::to_value(&read).unwrap(),
            serde_json::to_value(&line).unwrap()
        );
    }

    #[test]
    fn a_file_is_appended_to() {
        let path = std::env::temp_dir().join(format!("rsandbox-notice-{}", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let notice = Notice::File(path.clone());
        let line = a_line();
        for _ in 0..2 {
            open(Some(&notice)).unwrap().unwrap().write(&line).unwrap();
        }
        let held = std::fs::read_to_string(&path).unwrap();
        assert_eq!(held.lines().count(), 2);
        assert!(held.ends_with("}\n"));
        std::fs::remove_file(&path).unwrap();
    }

    #[test]
    fn a_closed_descriptor_is_refused_before_anything_runs() {
        // A descriptor nobody opened: taking it over says so.
        let notice = Notice::Descriptor(999);
        assert!(open(Some(&notice)).is_err());
    }
}
