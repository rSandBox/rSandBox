// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The rSandBox Project and contributors

//! `rsandbox doctor`: report what this system allows a confined process to do.
#![forbid(unsafe_code)]

use crate::capacity::Capacity;
use crate::platform;
use crate::report::{Report, Status};
use std::process::ExitCode;

/// Produce the report and print it as a table or as JSON.
pub fn run(flag: Option<&str>) -> ExitCode {
    let report = platform::report();
    match flag {
        None => print_table(&report),
        Some("--json") | Some("-j") => {
            // A report made of strings and enums always serialises.
            let json = serde_json::to_string_pretty(&report).unwrap_or_else(|e| e.to_string());
            println!("{json}");
        }
        Some(other) => {
            eprintln!("rsandbox doctor: unknown option '{other}'");
            return ExitCode::from(2);
        }
    }
    ExitCode::SUCCESS
}

fn print_table(report: &Report) {
    let system = &report.system;
    let rights = if system.privileged {
        "administrator"
    } else {
        "unprivileged"
    };
    println!(
        "rsandbox {} doctor: {} {} on {}, {}",
        report.version, system.os, system.version, system.architecture, rights
    );
    println!();
    println!("{:<32} {:<9} DETAIL", "PROBE", "STATUS");
    for probe in &report.probes {
        println!(
            "{:<32} {:<9} {}",
            probe.name,
            probe.status.label(),
            probe.detail
        );
    }
    let [ok, limited, missing, unknown] = report.counts();
    println!();
    println!("ok {ok}, limited {limited}, missing {missing}, not probed {unknown}");
    if unknown > 0 {
        println!("Probes marked \"unknown\" are ones rSandBox does not probe.");
    }
    print_capacity(&report.capacity);
}

/// The limits the kernel publishes, and how many cells each lets exist.
fn print_capacity(capacity: &Capacity) {
    println!();
    println!("CAPACITY: cells at once for this user, from the limits the kernel publishes");
    println!(
        "{:<28} {:>12} {:>14} {:>12}",
        "LIMIT", "VALUE", "PER CELL", "CELLS"
    );
    for limit in &capacity.limits {
        println!(
            "{:<28} {:>12} {:>14} {:>12}",
            limit.name,
            limit
                .value
                .map_or("no limit".to_string(), |value| value.to_string()),
            match limit.unit {
                "namespaces" if limit.per_cell == 1 => "1 namespace".to_string(),
                unit => format!("{} {unit}", limit.per_cell),
            },
            limit
                .cells
                .map_or("-".to_string(), |cells| cells.to_string()),
        );
    }
    if capacity.nested {
        println!(
            "This runs in a user namespace another program made: the limits of the \
             namespaces around it apply as well, and cannot be read from here."
        );
    }
    if let (Some(binding), Some(cells)) = (capacity.binding, capacity.cells) {
        println!();
        println!("The limit that binds: {binding}, about {cells} cells at once.");
    } else {
        println!();
        println!("No limit read keeps cells from being started: memory decides.");
    }
    if let Some(kib) = capacity.memory_available_kib {
        println!(
            "Memory the kernel can give: {} MiB. No ceiling is computed from it: what a \
             cell costs depends on its command.",
            kib / 1024
        );
    }
}

/// Whether any probe failed outright, used by callers that need a verdict.
#[allow(dead_code)]
pub fn verdict(report: &Report) -> Status {
    if report.probes.iter().any(|p| p.status == Status::Missing) {
        Status::Missing
    } else if report.probes.iter().any(|p| p.status == Status::Limited) {
        Status::Limited
    } else {
        Status::Ok
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::capacity;

    fn sample(statuses: &[Status]) -> Report {
        Report {
            tool: "rsandbox doctor".into(),
            version: "0".into(),
            system: crate::report::System {
                os: "test".into(),
                version: "1".into(),
                architecture: "test".into(),
                kernel: "test".into(),
                privileged: false,
            },
            probes: statuses
                .iter()
                .map(|s| crate::report::Probe::new("p", *s, ""))
                .collect(),
            capacity: capacity::of(capacity::Values::default()),
        }
    }

    #[test]
    fn counts_add_up() {
        let report = sample(&[
            Status::Ok,
            Status::Ok,
            Status::Limited,
            Status::Missing,
            Status::Unknown,
            Status::Unknown,
        ]);
        assert_eq!(report.counts(), [2, 1, 1, 2]);
    }

    #[test]
    fn the_capacity_is_in_the_json() {
        let capacity = capacity::of(capacity::Values {
            threads_max: Some(63_455),
            ..capacity::Values::default()
        });
        let json = serde_json::to_string(&capacity).unwrap_or_default();
        for held in [
            "\"binding\":\"kernel.threads-max\"",
            "\"cells\":15863",
            "\"per_cell\":4",
            "\"unit\":\"tasks\"",
            "\"value\":63455",
        ] {
            assert!(json.contains(held), "{json} has no {held}");
        }
    }

    #[test]
    fn verdict_prefers_the_worst_outcome() {
        assert_eq!(verdict(&sample(&[Status::Ok])), Status::Ok);
        assert_eq!(
            verdict(&sample(&[Status::Ok, Status::Limited])),
            Status::Limited
        );
        assert_eq!(
            verdict(&sample(&[Status::Limited, Status::Missing])),
            Status::Missing
        );
    }

    #[test]
    fn json_uses_lowercase_status_words() {
        let json = serde_json::to_string(&sample(&[Status::Missing])).unwrap_or_default();
        assert!(json.contains("\"status\":\"missing\""));
        assert!(json.contains("\"privileged\":false"));
    }
}
