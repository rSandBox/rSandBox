// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The rSandBox Project and contributors

//! `rsandbox hook claude-code|codex`, tested from the outside with the
//! requests a harness makes, and with what each harness does of the answers.
//!
//! Where a host cannot provide cells, the tests that run a cell say so and
//! return. Set `RSANDBOX_REQUIRE_CELLS=1` to make that a failure, as
//! continuous integration does.
// A test that cannot start the hook has nothing left to test: it may panic
// there and say why.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use serde_json::{Value, json};
use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, ExitStatus, Output, Stdio};
use std::sync::OnceLock;

/// The program, as it is on this host.
const EXE: &str = env!("CARGO_BIN_EXE_rsandbox");
/// What the hook is given in most tests: a shell, and nothing of this user's.
const A_CELL: [&str; 8] = [
    "--ro",
    "/usr",
    "--ro",
    "/etc",
    "--tmpfs",
    "/tmp",
    "--env",
    "PATH=/usr/bin:/bin",
];
const HARNESSSES: [&str; 2] = ["claude-code", "codex"];

// ---- the helpers ----------------------------------------------------------------------------

/// What the hook answered to one request.
#[derive(Debug)]
struct Answered {
    status: ExitStatus,
    out: String,
    err: String,
}

impl Answered {
    /// The JSON of the answer, where the harness is given one.
    fn reply(&self) -> Value {
        serde_json::from_str(&self.out)
            .unwrap_or_else(|error| panic!("not one object of JSON ({error}): {}", self.out))
    }
}

/// Start the hook for a harness with these grants, in a shell of `shell`,
/// give it one request, and say what it answered.
fn hooked(harness: &str, args: &[&str], shell: Option<&str>, request: &[u8]) -> Answered {
    let mut command = Command::new(EXE);
    command.args(["hook", harness]).args(args);
    match shell {
        Some(shell) => {
            command.env("SHELL", shell);
        }
        None => {
            command.env_remove("SHELL");
        }
    }
    let mut child = command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("the hook starts");
    let mut to = child.stdin.take().unwrap();
    // The harness writes the request and closes; a hook that reads no
    // further than the request is written for is not waited for.
    let _ = to.write_all(request);
    drop(to);
    let output: Output = child.wait_with_output().expect("the hook ends");
    Answered {
        status: output.status,
        out: String::from_utf8_lossy(&output.stdout).into_owned(),
        err: String::from_utf8_lossy(&output.stderr).into_owned(),
    }
}

/// The request a harness makes before a tool call.
fn request(tool: &str, input: Value) -> Vec<u8> {
    json!({
        "session_id": "a-session",
        "transcript_path": "/nowhere/at/all",
        "cwd": "/nowhere",
        "hook_event_name": "PreToolUse",
        "permission_mode": "default",
        "tool_name": tool,
        "tool_use_id": "a-call",
        "tool_input": input,
    })
    .to_string()
    .into_bytes()
}

/// A profile, as a file with these rules; with its path, and the directory
/// it is in, to be removed when the test is done.
fn profile(rules: &str) -> (String, PathBuf) {
    static NEXT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    let dir = std::env::temp_dir().join(format!(
        "rsandbox-hook-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    ));
    std::fs::create_dir_all(&dir).expect("a directory of this user");
    let file = dir.join("profile.json");
    std::fs::write(
        &file,
        format!(
            r#"{{"description": "a test", "env": {{"PATH": "/usr/bin:/bin"}}, "rules": [{rules}]}}"#
        ),
    )
    .expect("the profile is written");
    (file.to_str().unwrap().to_string(), dir)
}

const ASKING: &str = r#"{ "effect": "require_approval", "reason": "Someone must look." }"#;

/// Whether this host can run cells; where it cannot, why not.
fn unavailable() -> Option<&'static str> {
    static VERDICT: OnceLock<Option<String>> = OnceLock::new();
    let verdict = VERDICT.get_or_init(|| {
        let status = Command::new(EXE)
            .args([
                "run",
                "--ro",
                "/usr",
                "--env",
                "PATH=/usr/bin:/bin",
                "--",
                "true",
            ])
            .status()
            .expect("the launcher starts");
        match status.code() {
            Some(0) => None,
            _ => Some(format!("a cell cannot be built on this host: {status}")),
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

// ---- the tests ------------------------------------------------------------------------------

#[test]
fn a_shell_call_is_answered_with_the_same_call_inside_a_cell() {
    for harness in HARNESSSES {
        let answer = hooked(
            harness,
            &A_CELL,
            Some("/usr/bin/bash"),
            &request(
                "Bash",
                json!({ "command": "echo \"I am $(id -un)\"", "description": "says it", "timeout": 15000 }),
            ),
        );
        assert!(answer.status.success(), "{harness}: {}", answer.err);
        assert!(answer.err.is_empty(), "{harness}: {}", answer.err);
        let reply = answer.reply();
        let out = &reply["hookSpecificOutput"];
        assert_eq!(out["hookEventName"], "PreToolUse", "{harness}: {reply}");
        assert_eq!(out["permissionDecision"], "allow", "{harness}: {reply}");
        let wrapped = out["updatedInput"]["command"].as_str().expect("a command");
        // The program, `run`, the grants of the hook, and the command as one
        // argument of the shell the harness named.
        let expected = format!(
            "'{EXE}' run '--ro' '/usr' '--ro' '/etc' '--tmpfs' '/tmp' '--env' \
             'PATH=/usr/bin:/bin' --time '15' -- 'bash' -c "
        );
        assert!(
            wrapped.starts_with(&expected),
            "{harness}:\n  {wrapped}\n  does not start with\n  {expected}"
        );
        assert!(
            wrapped.ends_with("'echo \"I am $(id -un)\"'"),
            "{harness}: {wrapped}"
        );
        // The answer replaces the whole input: what it did not change stays.
        assert_eq!(out["updatedInput"]["description"], "says it");
        assert_eq!(out["updatedInput"]["timeout"], 15000);
        assert_eq!(out["updatedInput"].as_object().unwrap().len(), 3);
        assert!(reply.as_object().unwrap().len() == 1, "{harness}: {reply}");
    }
}

#[test]
fn the_wrapped_command_runs_in_a_cell_and_the_command_comes_whole() {
    if unavailable().is_some() {
        return;
    }
    // Quotes of every kind, both substitutions, and a newline in the middle.
    let command = "printf '%s\\n' 'a b' \"c'd\" \\$HOME `x` \"e\\\\f\"\nid -un\n\
                   hostname | tr -d '\\n' | wc -c; test -e /home -o -e /root && echo host || echo cell";
    let first = "printf '%s\\n' 'a b' \"c'd\" \\$HOME `x` \"e\\\\f\"";
    let bare = Command::new("sh").args(["-c", first]).output().unwrap();
    let expected = String::from_utf8_lossy(&bare.stdout).into_owned();
    // What the bare first line prints, outside any cell: a line for each
    // argument printf is given.
    assert!(expected.lines().count() >= 3, "{expected:?}");
    let answer = hooked(
        "claude-code",
        &A_CELL,
        Some("/bin/sh"),
        &request("Bash", json!({ "command": command })),
    );
    assert!(answer.status.success(), "{}", answer.err);
    let wrapped = answer.reply()["hookSpecificOutput"]["updatedInput"]["command"]
        .as_str()
        .unwrap()
        .to_string();
    // As the harness runs it: through a shell.
    let ran = Command::new("sh").args(["-c", &wrapped]).output().unwrap();
    assert!(
        ran.status.success(),
        "{wrapped}: {}",
        String::from_utf8_lossy(&ran.stderr)
    );
    let out = String::from_utf8_lossy(&ran.stdout).into_owned();
    assert!(
        out.starts_with(&expected),
        "the command came otherwise:\n{out}\nnot from\n{expected}"
    );
    let lines: Vec<&str> = out.lines().collect();
    // The user is the same, the name of the machine is the cell's, and the host is not there.
    let user = String::from_utf8_lossy(
        &Command::new("sh")
            .args(["-c", "id -un"])
            .output()
            .unwrap()
            .stdout,
    )
    .trim_end()
    .to_string();
    let at = expected.lines().count();
    assert_eq!(lines[at], user, "{out}");
    assert_eq!(lines[at + 1], "64", "the cell's id is its hostname: {out}");
    assert_eq!(lines[at + 2], "cell", "{out}");
}

#[test]
fn a_call_that_is_not_the_shell_tool_s_goes_on_untouched() {
    for harness in HARNESSSES {
        let answer = hooked(
            harness,
            &A_CELL,
            None,
            &request("Write", json!({ "file_path": "/x" })),
        );
        assert!(answer.status.success(), "{harness}: {}", answer.err);
        assert!(
            answer.out.is_empty() && answer.err.is_empty(),
            "{harness}: {answer:?}"
        );
    }
}

#[test]
fn a_shell_call_that_names_no_command_ends_the_call() {
    for harness in HARNESSSES {
        for (input, said) in [
            (json!("sh"), "holds no input"),
            (json!({}), "names no command"),
            (
                json!({ "command": ["sh", "-c", "true"] }),
                "names no command",
            ),
            (json!({ "command": "" }), "an empty command"),
            (json!({ "command": "true\u{0}" }), "a null byte"),
        ] {
            let answer = hooked(harness, &A_CELL, None, &request("Bash", input.clone()));
            assert_eq!(answer.status.code(), Some(2), "{harness}: {input}");
            assert!(answer.out.is_empty(), "{harness}: {}", answer.out);
            assert!(answer.err.contains(said), "{harness}: {}", answer.err);
        }
    }
}

#[test]
fn where_a_profile_needs_a_person_the_person_sees_the_command_as_it_would_run() {
    let (asking, held) = profile(ASKING);
    let args = ["--profile", &asking];
    let input = json!({ "command": "curl https://example.com" });
    // Claude Code can be asked: it shows the wrapped command, and only that runs.
    let answer = hooked("claude-code", &args, None, &request("Bash", input.clone()));
    assert!(answer.status.success(), "{}", answer.err);
    let out = &answer.reply()["hookSpecificOutput"];
    assert_eq!(out["permissionDecision"], "ask");
    assert!(
        out["permissionDecisionReason"]
            .as_str()
            .unwrap()
            .contains("Someone must look."),
        "{out}"
    );
    let wrapped = out["updatedInput"]["command"].as_str().unwrap();
    assert!(
        wrapped.starts_with(&format!("'{EXE}' run '--profile' ")),
        "{wrapped}"
    );
    assert!(
        wrapped.ends_with(" -c 'curl https://example.com'"),
        "{wrapped}"
    );
    // Codex cannot: the call is refused, and nothing bare runs.
    let answer = hooked("codex", &args, None, &request("Bash", input.clone()));
    assert_eq!(answer.status.code(), Some(2));
    assert!(answer.out.is_empty());
    assert!(
        answer.err.contains("Codex cannot be asked from a hook")
            && answer.err.contains("--approve"),
        "{}",
        answer.err
    );
    // A person who approved when the hook was started is asked of nothing.
    let approved = ["--profile", &asking, "--approve"];
    for harness in HARNESSSES {
        let answer = hooked(harness, &approved, None, &request("Bash", input.clone()));
        assert!(answer.status.success(), "{harness}: {}", answer.err);
        assert_eq!(
            answer.reply()["hookSpecificOutput"]["permissionDecision"],
            "allow"
        );
    }
    std::fs::remove_dir_all(held).unwrap();
}

#[test]
fn a_cell_its_profile_denies_is_wrapped_for_no_harness() {
    let (denying, held) = profile(r#"{ "effect": "deny", "reason": "Never this." }"#);
    let args = ["--profile", &denying];
    for harness in HARNESSSES {
        let answer = hooked(
            harness,
            &args,
            None,
            &request("Bash", json!({ "command": "true" })),
        );
        assert_eq!(answer.status.code(), Some(2), "{harness}");
        assert!(answer.out.is_empty(), "{harness}: {}", answer.out);
        assert!(
            answer.err.contains("Its profile denies") && answer.err.contains("Never this."),
            "{harness}: {}",
            answer.err
        );
    }
    std::fs::remove_dir_all(held).unwrap();
}

#[test]
fn the_hook_refuses_what_it_cannot_wrap() {
    for (args, said) in [
        (vec!["--result", "2"], "--result is the hook's own here"),
        (vec!["--ro", "/usr"], "the hook needs --env PATH"),
        (
            vec!["--env", "PATH=/usr/bin:/bin", "--", "sh"],
            "a command was given after --",
        ),
        (vec!["--send-journal"], "--send-journal needs --record"),
        (
            vec!["--env", "PATH=/usr/bin:/bin", "--writable", "/"],
            "unknown option",
        ),
        (
            vec!["--env", "PATH=/usr/bin:/bin", "--ro", "/no/such/dir"],
            "the cell cannot be built",
        ),
    ] {
        let answer = hooked(
            "codex",
            &args,
            None,
            &request("Bash", json!({ "command": "true" })),
        );
        assert_eq!(answer.status.code(), Some(2), "{args:?}");
        assert!(answer.out.is_empty(), "{args:?}");
        assert!(answer.err.contains(said), "{args:?}: {}", answer.err);
    }
}

#[test]
fn the_timeout_of_a_call_makes_the_limit_of_the_cell_smaller() {
    let wrapped = |args: &[&str], timeout: Option<u64>| {
        let mut input = json!({ "command": "sleep 1" });
        if let Some(timeout) = timeout {
            input["timeout"] = json!(timeout);
        }
        let answer = hooked("claude-code", args, None, &request("Bash", input.clone()));
        answer.reply()["hookSpecificOutput"]["updatedInput"]["command"]
            .as_str()
            .unwrap()
            .to_string()
    };
    fn limit(seconds: &str) -> Vec<&str> {
        let mut args: Vec<&str> = A_CELL.to_vec();
        args.extend(["--time", seconds]);
        args
    }
    assert!(wrapped(&limit("600"), Some(2500)).contains("--time '3' --"));
    assert!(wrapped(&limit("2"), Some(2500)).contains("--time '2' --"));
    assert!(wrapped(&limit("2"), Some(100)).contains("--time '1' --"));
    assert!(wrapped(&limit("2"), None).contains("--time '2' --"));
    assert!(!wrapped(&A_CELL, None).contains("--time"));
    // A timeout that is no number is no limit.
    assert!(!wrapped(&A_CELL, Some(0)).contains("--time"));
}

#[test]
fn the_shell_is_the_one_the_harness_runs_commands_in() {
    let shell = |shell: Option<&str>| {
        hooked(
            "codex",
            &A_CELL,
            shell,
            &request("Bash", json!({ "command": "true" })),
        )
        .reply()["hookSpecificOutput"]["updatedInput"]["command"]
            .as_str()
            .unwrap()
            .split(" -- ")
            .nth(1)
            .unwrap()
            .to_string()
    };
    assert_eq!(shell(Some("/usr/bin/zsh")), "'zsh' -c 'true'");
    assert_eq!(shell(Some("/bin/bash")), "'bash' -c 'true'");
    assert_eq!(shell(Some("bash")), "'bash' -c 'true'");
    assert_eq!(shell(None), "'sh' -c 'true'");
    // A name that is anything but a plain one is no shell to run.
    assert_eq!(shell(Some("/bin/we ird;rm")), "'sh' -c 'true'");
    assert_eq!(shell(Some("/")), "'sh' -c 'true'");
}

#[test]
fn a_request_that_is_no_request_ends_the_call() {
    let too_long: Vec<u8> = std::iter::repeat_n(b' ', (1 << 20) + 1).collect();
    for (said, request) in [
        ("not one object of JSON", b"[1, 2]".to_vec()),
        ("not one object of JSON", Vec::new()),
        ("longer than a megabyte", too_long),
    ] {
        let answer = hooked("claude-code", &A_CELL, None, &request);
        assert_eq!(answer.status.code(), Some(2));
        assert!(answer.out.is_empty());
        assert!(answer.err.contains(said), "{}", answer.err);
    }
}
