// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The rSandBox Project and contributors

//! One request of a harness before a tool call over any bytes. Whatever
//! comes, the hook must end in one of three ways: nothing, where the call is
//! not the shell tool's; a reply that wraps the command as it was given, in
//! the grants of the hook; or a sentence that ends the call. A person is
//! asked only where the harness can be asked, and a cell a person must
//! approve is never simply allowed.
//!
//! The first byte of the input chooses the harness and the cell: an odd one
//! is Codex, which cannot be asked; the next bit is a profile that needs a
//! person; the next, one that denies.

#![no_main]

use libfuzzer_sys::fuzz_target;
use rsandbox_fuzz::cell;
use rsandbox_fuzz::hook::{Cell, answer};
use rsandbox_fuzz::posture::{Effect, Rule};
use serde_json::Value;
use std::ffi::OsString;
use std::path::Path;
use std::sync::OnceLock;

const GRANTS: [&str; 8] = [
    "--ro",
    "/usr",
    "--ro",
    "/etc",
    "--tmpfs",
    "/tmp",
    "--env",
    "PATH=/usr/bin:/bin",
];

fuzz_target!(|data: &[u8]| {
    static CELLS: OnceLock<[Cell; 4]> = OnceLock::new();
    static ARGS: OnceLock<Vec<OsString>> = OnceLock::new();
    let cells = CELLS.get_or_init(|| {
        let of = |effect: Option<Effect>| {
            let args: Vec<OsString> = GRANTS.iter().map(OsString::from).collect();
            let mut spec = cell::grants(&args).unwrap();
            spec.rules = effect
                .map(|effect| Rule {
                    effect,
                    posture: Vec::new(),
                    residue: Vec::new(),
                    exposure: None,
                    reason: Some("Because.".to_string()),
                })
                .into_iter()
                .collect();
            Cell::of(&spec).unwrap()
        };
        [
            of(None),
            of(Some(Effect::RequireApproval)),
            of(Some(Effect::Deny)),
            of(None),
        ]
    });
    let args = ARGS.get_or_init(|| GRANTS.iter().map(OsString::from).collect());

    let Some((head, request)) = data.split_first() else {
        return;
    };
    let asks = head & 1 == 0;
    let chosen = usize::from(head >> 1 & 3);
    let cell = &cells[chosen];
    let request = String::from_utf8_lossy(request);
    // The request read again, to know what was asked: a call of the shell
    // tool is one whose command is a string with something in it and no null
    // byte.
    let message = serde_json::from_str::<serde_json::Value>(&request).ok();
    let shell_command = message.as_ref().and_then(|message| {
        (message["tool_name"] == "Bash")
            .then(|| message["tool_input"]["command"].as_str())
            .flatten()
            .filter(|command| !command.is_empty() && !command.contains('\0'))
    });
    match answer(cell, asks, Path::new("/bin/rsandbox"), args, "sh", &request) {
        Ok(None) => {
            // Nothing is said only of a call that is not the shell tool's.
            assert!(
                message
                    .as_ref()
                    .is_none_or(|message| message["tool_name"] != "Bash"),
                "a call of the shell tool was passed over: {request}"
            );
        }
        Ok(Some(reply)) => {
            // Only a cell that needs no person is simply allowed, and only a
            // harness that can be asked is asked of one that does. A cell
            // its profile denies never comes to a reply.
            let needs = chosen == 1;
            assert_ne!(chosen, 2, "a cell its profile denies was answered: {reply}");
            assert_eq!(
                reply["hookSpecificOutput"]["permissionDecision"],
                if needs { "ask" } else { "allow" },
                "{reply}"
            );
            assert!(
                !needs || asks,
                "a harness that cannot be asked was asked: {reply}"
            );
            assert_eq!(reply["hookSpecificOutput"]["hookEventName"], "PreToolUse");
            // The input as it was given, its command alone changed.
            let message = message.as_ref().unwrap();
            let mut given = message["tool_input"].clone();
            let mut answered = reply["hookSpecificOutput"]["updatedInput"].clone();
            given["command"] = Value::Null;
            answered["command"] = Value::Null;
            assert_eq!(answered, given, "{reply}");
            // The program, `run`, the grants of the hook, a limit where the
            // call asked for one, the shell, and the command as one word.
            let command = reply["hookSpecificOutput"]["updatedInput"]["command"]
                .as_str()
                .unwrap();
            let grants = GRANTS.iter().map(|g| format!("'{g}' ")).collect::<String>();
            let start = format!("'/bin/rsandbox' run {grants}");
            let end = format!(
                "-- 'sh' -c '{}'",
                shell_command.unwrap().replace('\'', "'\\''")
            );
            let Some(middle) = command
                .strip_prefix(&start)
                .and_then(|rest| rest.strip_suffix(&end))
            else {
                panic!("the command is not the call in the cell of the hook: {command}");
            };
            match message["tool_input"]["timeout"]
                .as_u64()
                .map(|milliseconds| milliseconds.div_ceil(1000))
                .and_then(|seconds| u32::try_from(seconds).ok())
                .filter(|seconds| *seconds >= 1)
            {
                Some(seconds) => assert_eq!(middle, format!("--time '{seconds}' "), "{command}"),
                None => assert!(middle.is_empty(), "{command}"),
            }
        }
        Err(said) => {
            // A sentence that ends the call: one line, with something in it.
            assert!(!said.is_empty());
            assert!(!said.contains('\n'));
            // Of a shell call, a cell that needs a person is refused where no
            // one can be asked, and a cell that denies is refused with what
            // the profile says.
            if shell_command.is_some() {
                assert_ne!(chosen, 0, "a cell that needs no one was refused: {said}");
                if chosen == 1 {
                    assert!(!asks && said.contains("cannot be asked"), "{said}");
                }
                if chosen == 2 {
                    assert!(said.contains("nothing ran."), "{said}");
                }
            }
        }
    }
});
