// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The rSandBox Project and contributors

//! What the Linux kernel allows a confined process to do: the probes of
//! `rsandbox doctor`.
#![forbid(unsafe_code)]

mod linux;

use crate::report::Report;

/// Small helpers the probes share.
pub(crate) mod util {
    /// The first line of a text file, trimmed, if it can be read.
    pub fn read_line(path: &str) -> Option<String> {
        std::fs::read_to_string(path)
            .ok()
            .and_then(|text| text.lines().next().map(str::trim).map(str::to_string))
    }

    /// The whole text of a file, if it can be read.
    pub fn read_text(path: &str) -> Option<String> {
        std::fs::read_to_string(path).ok()
    }

    /// Whether a file can be opened for reading and writing, without using it.
    pub fn openable(path: &str) -> bool {
        std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(path)
            .is_ok()
    }

    /// A value from a `KEY=value` file such as `/etc/os-release`.
    pub fn key_value(text: &str, key: &str) -> Option<String> {
        text.lines()
            .find_map(|line| line.strip_prefix(key)?.strip_prefix('='))
            .map(|value| value.trim().trim_matches('"').to_string())
    }
}

/// The report for the kernel this program runs on.
pub fn report() -> Report {
    linux::report()
}
