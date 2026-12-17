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
//! The destination is opened before the cell is built, so that a line that
//! could not be written is known before anything runs. A file is opened for
//! appending and written once, so the lines of many cells started at once
//! never interleave.

use rsandbox_sys::linux as sys;
use serde::Serialize;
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
#[derive(Debug, Serialize)]
pub struct Grant {
    /// The path on the host.
    pub path: String,
    /// Where it is in the cell, when that is not the same name.
    pub at: Option<String>,
    /// Whether the cell may change it.
    pub writable: bool,
}

/// The network of the host, as it was granted.
#[derive(Debug, Serialize)]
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

/// The line itself.
#[derive(Debug, Serialize)]
pub struct Line {
    /// The program that wrote it.
    pub tool: &'static str,
    /// Its version.
    pub version: &'static str,
    /// How it ended: `exit`, `signal`, `stopped` (a request to stop was
    /// honoured within the grace period), `killed` (the request was made
    /// final), `time-limit`, or `failed` (the cell could not be built).
    pub ended: &'static str,
    /// The command's exit code, when it ended by one.
    pub code: Option<i32>,
    /// The signal that ended the command, when one did.
    pub signal: Option<i32>,
    /// Why the cell could not be built, when it could not.
    pub error: Option<String>,
    /// The limit asked for, in seconds.
    pub time_limit: Option<u32>,
    /// From the launcher's start to the command's start.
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
    /// The network of the host, when it was shared.
    pub network: Option<Network>,
    /// The Landlock ABI version of the kernel, when it has Landlock.
    pub landlock_abi: Option<u32>,
    /// The locks that were closed, by name.
    pub locks: Vec<&'static str>,
}

impl Line {
    /// The line about a cell that is about to be built: what was asked for,
    /// and nothing that happened yet.
    pub fn asked(
        time_limit: Option<u32>,
        tmpfs: Vec<String>,
        max_processes: u64,
        devices: bool,
        network: Option<Network>,
        landlock_abi: Option<u32>,
    ) -> Self {
        Self {
            tool: "rsandbox run",
            version: env!("CARGO_PKG_VERSION"),
            ended: "failed",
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
            network,
            landlock_abi,
            locks: Vec::new(),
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
        self.locks = locks;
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
    pub fn ended_in(&mut self, ended: &'static str, code: Option<i32>, signal: Option<i32>) {
        self.ended = ended;
        self.code = code;
        self.signal = signal;
    }

    /// Note that the cell could not be built, and why.
    pub fn failed(&mut self, error: &str, began: u64, ended: u64) {
        self.ended = "failed";
        self.error = Some(error.to_string());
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
        let text = serde_json::to_string(line)
            .map_err(|error| io::Error::other(format!("cannot put the line in JSON: {error}")))?;
        let mut text = text.into_bytes();
        text.push(b'\n');
        // One write: the lines of many cells in one file never interleave.
        self.0.write_all(&text)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn the_line_holds_nothing_but_facts() {
        let line = Line {
            tool: "rsandbox run",
            version: "0",
            ended: "exit",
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
            network: Some(Network {
                connect: vec![443],
                any_port: false,
                listen: Vec::new(),
                udp: false,
            }),
            landlock_abi: Some(6),
            locks: vec!["mounts", "landlock", "seccomp"],
        };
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
        ] {
            assert!(json.contains(held), "{json} has no {held}");
        }
        // One line: nothing in it may end one.
        assert!(!json.contains('\n'));
    }

    #[test]
    fn a_file_is_appended_to() {
        let path = std::env::temp_dir().join(format!("rsandbox-notice-{}", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let notice = Notice::File(path.clone());
        let line = Line {
            tool: "rsandbox run",
            version: "0",
            ended: "exit",
            code: Some(0),
            signal: None,
            error: None,
            time_limit: None,
            build_ms: None,
            command_ms: None,
            total_ms: 0,
            grants: Vec::new(),
            tmpfs: Vec::new(),
            max_processes: 0,
            devices: true,
            network: None,
            landlock_abi: None,
            locks: Vec::new(),
        };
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
