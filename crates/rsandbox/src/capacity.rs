// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The rSandBox Project and contributors

//! How many cells this machine can hold at once, from the limits the kernel
//! publishes.
//!
//! A cell costs four tasks (its launcher, its stage, its `init` and the
//! command) and one namespace of each kind it enters. The kernel publishes
//! under `/proc/sys` how many of each a user may have at once, and how many
//! tasks a user may run. The smallest of those, divided by what a cell costs,
//! is the ceiling.
//!
//! It is the ceiling for cells that do nothing. What the command does with
//! the tasks it may start (`--pids`) and with the memory is its own, so no
//! ceiling is computed from the memory: `rsandbox doctor` prints what is
//! available, and that is all.
//!
//! The figure is made from values that are read, never from defaults that are
//! remembered. A system's administrator sets these, and a kernel changes them.

use crate::platform::util;
use rsandbox_sys::linux as sys;
use serde::Serialize;
use std::path::PathBuf;

/// The tasks one cell takes before its command starts anything.
pub const TASKS_PER_CELL: u64 = 4;

/// One limit, and how far it lets cells go.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Limit {
    /// The limit's name, as the kernel spells it.
    pub name: &'static str,
    /// Where it is read.
    pub source: &'static str,
    /// The value: `None` where there is no limit, or it cannot be read.
    pub value: Option<u64>,
    /// What one cell takes of it.
    pub per_cell: u64,
    /// `namespaces` or `tasks`.
    pub unit: &'static str,
    /// How many cells it lets exist at once: `None` where there is no limit.
    pub cells: Option<u64>,
}

/// What this machine allows at once.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Capacity {
    /// Whether this runs in a user namespace another program made. The limits
    /// of the user namespaces around it apply as well, and cannot be read
    /// from here.
    pub nested: bool,
    /// The limits, the one that lets the fewest cells first.
    pub limits: Vec<Limit>,
    /// The limit that lets the fewest cells exist; `None` when none limits.
    pub binding: Option<&'static str>,
    /// How many cells the binding limit lets exist; `None` when none limits.
    pub cells: Option<u64>,
    /// The memory the kernel can give, in KiB. No ceiling is computed from it.
    pub memory_available_kib: Option<u64>,
}

/// The values as read.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Values {
    pub user_namespaces: Option<u64>,
    pub mount_namespaces: Option<u64>,
    pub pid_namespaces: Option<u64>,
    pub ipc_namespaces: Option<u64>,
    pub uts_namespaces: Option<u64>,
    pub cgroup_namespaces: Option<u64>,
    pub time_namespaces: Option<u64>,
    pub net_namespaces: Option<u64>,
    pub threads_max: Option<u64>,
    pub pid_max: Option<u64>,
    /// The smallest `pids.max` of the cgroups this process is in.
    pub cgroup_tasks: Option<u64>,
    /// The soft `RLIMIT_NPROC` of this process.
    pub user_tasks: Option<u64>,
    pub nested: bool,
    pub memory_available_kib: Option<u64>,
}

/// The capacity of values as read. `None` is no limit.
pub fn of(values: Values) -> Capacity {
    let namespaces = [
        (
            "user.max_user_namespaces",
            "/proc/sys/user/max_user_namespaces",
            values.user_namespaces,
        ),
        (
            "user.max_mnt_namespaces",
            "/proc/sys/user/max_mnt_namespaces",
            values.mount_namespaces,
        ),
        (
            "user.max_pid_namespaces",
            "/proc/sys/user/max_pid_namespaces",
            values.pid_namespaces,
        ),
        (
            "user.max_ipc_namespaces",
            "/proc/sys/user/max_ipc_namespaces",
            values.ipc_namespaces,
        ),
        (
            "user.max_uts_namespaces",
            "/proc/sys/user/max_uts_namespaces",
            values.uts_namespaces,
        ),
        (
            "user.max_cgroup_namespaces",
            "/proc/sys/user/max_cgroup_namespaces",
            values.cgroup_namespaces,
        ),
        (
            "user.max_time_namespaces",
            "/proc/sys/user/max_time_namespaces",
            values.time_namespaces,
        ),
        (
            "user.max_net_namespaces",
            "/proc/sys/user/max_net_namespaces",
            values.net_namespaces,
        ),
    ];
    let tasks = [
        (
            "kernel.threads-max",
            "/proc/sys/kernel/threads-max",
            values.threads_max,
        ),
        ("kernel.pid_max", "/proc/sys/kernel/pid_max", values.pid_max),
        (
            "cgroup pids.max",
            "/sys/fs/cgroup/**/pids.max",
            values.cgroup_tasks,
        ),
        ("RLIMIT_NPROC", "getrlimit(RLIMIT_NPROC)", values.user_tasks),
    ];
    let mut limits: Vec<Limit> = namespaces
        .iter()
        .map(|(name, source, value)| Limit {
            name,
            source,
            value: *value,
            per_cell: 1,
            unit: "namespaces",
            cells: *value,
        })
        .chain(tasks.iter().map(|(name, source, value)| Limit {
            name,
            source,
            value: *value,
            per_cell: TASKS_PER_CELL,
            unit: "tasks",
            cells: value.map(|value| value / TASKS_PER_CELL),
        }))
        .collect();
    // A stable sort: limits that let the same number keep the kernel's order.
    limits.sort_by_key(|limit| limit.cells.unwrap_or(u64::MAX));
    let binding = limits.first().filter(|limit| limit.cells.is_some());
    Capacity {
        nested: values.nested,
        binding: binding.map(|limit| limit.name),
        cells: binding.and_then(|limit| limit.cells),
        limits,
        memory_available_kib: values.memory_available_kib,
    }
}

/// The limits as this machine publishes them.
pub fn read() -> Capacity {
    let at = |name: &str| number(&format!("/proc/sys/user/{name}"));
    of(Values {
        user_namespaces: at("max_user_namespaces"),
        mount_namespaces: at("max_mnt_namespaces"),
        pid_namespaces: at("max_pid_namespaces"),
        ipc_namespaces: at("max_ipc_namespaces"),
        uts_namespaces: at("max_uts_namespaces"),
        cgroup_namespaces: at("max_cgroup_namespaces"),
        time_namespaces: at("max_time_namespaces"),
        net_namespaces: at("max_net_namespaces"),
        threads_max: number("/proc/sys/kernel/threads-max"),
        pid_max: number("/proc/sys/kernel/pid_max"),
        cgroup_tasks: cgroup_tasks(),
        user_tasks: user_tasks(),
        nested: nested(),
        memory_available_kib: memory_available(),
    })
}

/// The number a file holds, or `None`.
fn number(path: &str) -> Option<u64> {
    util::read_line(path).and_then(|line| line.parse().ok())
}

/// The smallest `pids.max` among the cgroups this process is in, from the root
/// of its hierarchy down to its own: a cgroup's limit holds for every group
/// under it. `None` where none limits, or the hierarchy is not cgroup v2.
fn cgroup_tasks() -> Option<u64> {
    let own = util::read_line("/proc/self/cgroup")?;
    let path = own.strip_prefix("0::")?;
    let mut so_far = PathBuf::from("/sys/fs/cgroup");
    let mut smallest: Option<u64> = None;
    for part in std::iter::once("")
        .chain(path.split('/'))
        .filter(|part| !part.is_empty())
    {
        if !part.is_empty() {
            so_far.push(part);
        }
        let file = so_far.join("pids.max");
        if let Some(value) = number(&file.display().to_string()) {
            smallest = Some(smallest.map_or(value, |known: u64| known.min(value)));
        }
    }
    smallest
}

/// The soft limit on this user's processes. It does not hold for the
/// administrator, so it is not read for root.
fn user_tasks() -> Option<u64> {
    if sys::real_uid() == 0 {
        return None;
    }
    sys::resource_limit(sys::Resource::Processes)
        .ok()
        .map(|(soft, _)| soft)
        .filter(|soft| *soft != u64::MAX)
}

/// Whether this process is in a user namespace another program made. The
/// first user namespace maps every ID to itself on one line; any other maps
/// less.
fn nested() -> bool {
    let Some(map) = util::read_text("/proc/self/uid_map") else {
        return false;
    };
    map.lines()
        .next()
        .is_none_or(|line| line.split_whitespace().collect::<Vec<_>>() != ["0", "0", "4294967295"])
}

/// The memory the kernel can give, in KiB as `/proc/meminfo` counts it.
fn memory_available() -> Option<u64> {
    let text = util::read_text("/proc/meminfo")?;
    let line = text
        .lines()
        .find(|line| line.starts_with("MemAvailable:"))?;
    line.split_whitespace().nth(1)?.parse().ok()
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    fn values(user_namespaces: u64, threads: u64) -> Values {
        Values {
            user_namespaces: Some(user_namespaces),
            mount_namespaces: Some(user_namespaces),
            pid_namespaces: Some(user_namespaces),
            ipc_namespaces: Some(user_namespaces),
            uts_namespaces: Some(user_namespaces),
            cgroup_namespaces: Some(user_namespaces),
            time_namespaces: Some(user_namespaces),
            net_namespaces: Some(user_namespaces),
            threads_max: Some(threads),
            pid_max: Some(4_194_304),
            cgroup_tasks: None,
            user_tasks: Some(threads),
            nested: false,
            memory_available_kib: Some(6_000_000),
        }
    }

    #[test]
    fn a_cell_costs_four_tasks_and_one_of_each_namespace() {
        // Measured on a machine with 8 GiB: every namespace quota is 31,727
        // and threads-max 63,455. Tasks run out first.
        let capacity = of(values(31_727, 63_455));
        assert_eq!(capacity.binding, Some("kernel.threads-max"));
        assert_eq!(capacity.cells, Some(15_863));
        let first = &capacity.limits[0];
        assert_eq!((first.unit, first.per_cell), ("tasks", 4));
        let quotas = capacity
            .limits
            .iter()
            .filter(|limit| limit.unit == "namespaces")
            .count();
        assert_eq!(quotas, 8);
    }

    #[test]
    fn namespaces_bind_when_they_are_the_fewest() {
        // An administrator who lowers one quota, as containers do.
        let mut read = values(100, 63_455);
        read.user_namespaces = Some(7);
        let capacity = of(read);
        assert_eq!(capacity.binding, Some("user.max_user_namespaces"));
        assert_eq!(capacity.cells, Some(7));
        assert_eq!(capacity.limits[0].value, Some(7));
    }

    #[test]
    fn no_limit_is_not_a_ceiling() {
        let capacity = of(Values::default());
        assert_eq!(capacity.binding, None);
        assert_eq!(capacity.cells, None);
        assert!(capacity.limits.iter().all(|limit| limit.value.is_none()));
        // Among limits, one that limits wins over any number of those that do not.
        let capacity = of(Values {
            pid_max: Some(400),
            ..Values::default()
        });
        assert_eq!(capacity.binding, Some("kernel.pid_max"));
        assert_eq!(capacity.cells, Some(100));
        assert_eq!(capacity.limits.last().unwrap().name, "RLIMIT_NPROC");
    }

    #[test]
    fn what_is_left_over_does_not_make_a_cell() {
        let capacity = of(Values {
            cgroup_tasks: Some(4_915),
            ..Values::default()
        });
        assert_eq!(capacity.cells, Some(1_228));
    }

    #[test]
    fn this_machine_gives_what_the_kernel_publishes() {
        // Read, not remembered: whatever comes back is a full table.
        let capacity = read();
        assert_eq!(capacity.limits.len(), 12);
        for limit in &capacity.limits {
            assert!(!limit.source.is_empty());
            if let (Some(value), Some(cells)) = (limit.value, limit.cells) {
                assert_eq!(cells, value / limit.per_cell, "{}", limit.name);
            }
        }
        if let (Some(binding), Some(cells)) = (capacity.binding, capacity.cells) {
            assert!(capacity.limits[0].name == binding);
            assert!(
                capacity
                    .limits
                    .iter()
                    .filter(|l| l.cells.is_some())
                    .all(|l| l.cells >= Some(cells)),
                "another limit lets fewer cells exist than {binding}"
            );
        }
    }
}
