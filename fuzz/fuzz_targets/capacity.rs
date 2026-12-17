// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The rSandBox Project and contributors

//! The ceilings of `rsandbox doctor`, from values that no kernel would
//! publish. The bytes are taken as the limits themselves, eight bytes each
//! and `None` for zero or where the bytes run out.
//!
//! Whatever the values, the limits must come out the tightest first, the one
//! that binds must be the first of them, and no limit may say it lets fewer
//! cells through than the number the binding one gives.

#![no_main]

use libfuzzer_sys::fuzz_target;
use rsandbox_fuzz::capacity::{TASKS_PER_CELL, Values, of};

fuzz_target!(|data: &[u8]| {
    let limit = |index: usize| -> Option<u64> {
        let bytes = data.get(index * 8..index * 8 + 8)?;
        let value = u64::from_le_bytes(bytes.try_into().expect("eight bytes"));
        (value != 0).then_some(value)
    };
    let capacity = of(Values {
        user_namespaces: limit(0),
        mount_namespaces: limit(1),
        pid_namespaces: limit(2),
        ipc_namespaces: limit(3),
        uts_namespaces: limit(4),
        cgroup_namespaces: limit(5),
        time_namespaces: limit(6),
        net_namespaces: limit(7),
        threads_max: limit(8),
        pid_max: limit(9),
        cgroup_tasks: limit(10),
        user_tasks: limit(11),
        nested: false,
        memory_available_kib: None,
    });
    assert_eq!(capacity.limits.len(), 12, "{capacity:?}");
    let ceilings: Vec<Option<u64>> = capacity.limits.iter().map(|limit| limit.cells).collect();
    let mut tightest_first = ceilings.clone();
    tightest_first.sort_by_key(|cells| cells.unwrap_or(u64::MAX));
    assert_eq!(
        ceilings, tightest_first,
        "not the tightest first: {capacity:?}"
    );
    for limit in &capacity.limits {
        let expected = match limit.unit {
            "tasks" => limit.value.map(|value| value / TASKS_PER_CELL),
            _ => limit.value,
        };
        assert_eq!(limit.cells, expected, "{limit:?}");
    }
    match capacity.cells {
        Some(cells) => {
            assert_eq!(
                capacity.binding,
                Some(capacity.limits[0].name),
                "{capacity:?}"
            );
            assert!(
                ceilings.iter().flatten().all(|other| *other >= cells),
                "a limit lets fewer cells than the binding one: {capacity:?}"
            );
        }
        None => assert_eq!(capacity.binding, None, "{capacity:?}"),
    }
});
