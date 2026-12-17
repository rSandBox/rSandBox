// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The rSandBox Project and contributors

//! The shape of a doctor report.

use crate::capacity::Capacity;

/// How one probe came out.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Status {
    /// Available and usable as rSandBox needs it.
    Ok,
    /// Present, but with less than rSandBox would use elsewhere.
    Limited,
    /// Not available on this system.
    Missing,
    /// Not probed by rSandBox.
    Unknown,
}

impl Status {
    /// The word printed in the table.
    pub fn label(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::Limited => "limited",
            Self::Missing => "missing",
            Self::Unknown => "unknown",
        }
    }
}

/// One thing checked, and how it came out.
#[derive(Debug, Clone, serde::Serialize)]
pub struct Probe {
    /// Short name, shown in the table's first column.
    pub name: String,
    /// The outcome.
    pub status: Status,
    /// One line of explanation.
    pub detail: String,
}

impl Probe {
    /// A probe with the given outcome.
    pub fn new(name: &str, status: Status, detail: impl Into<String>) -> Self {
        Self {
            name: name.to_string(),
            status,
            detail: detail.into(),
        }
    }
}

/// The system the report describes.
#[derive(Debug, Clone, serde::Serialize)]
pub struct System {
    /// The operating system's name.
    pub os: String,
    /// Its version, as a distribution or build string.
    pub version: String,
    /// The CPU architecture.
    pub architecture: String,
    /// The kernel version, where the concept applies.
    pub kernel: String,
    /// Whether the probe ran with administrator or root rights.
    pub privileged: bool,
}

/// The whole report.
#[derive(Debug, Clone, serde::Serialize)]
pub struct Report {
    /// The command that produced the report.
    pub tool: String,
    /// The version of that command.
    pub version: String,
    /// The system.
    pub system: System,
    /// Each probe, in display order.
    pub probes: Vec<Probe>,
    /// How many cells this machine can hold at once, from the limits the
    /// kernel publishes.
    pub capacity: Capacity,
}

impl Report {
    /// How many probes came out with each status.
    pub fn counts(&self) -> [usize; 4] {
        let mut counts = [0usize; 4];
        for probe in &self.probes {
            let index = match probe.status {
                Status::Ok => 0,
                Status::Limited => 1,
                Status::Missing => 2,
                Status::Unknown => 3,
            };
            counts[index] += 1;
        }
        counts
    }
}
