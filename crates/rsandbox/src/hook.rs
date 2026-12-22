// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The rSandBox Project and contributors

//! `rsandbox hook claude-code|codex [GRANTS...]`: the request an agent
//! harness makes before a tool call, answered with the same call inside a
//! cell.
//!
//! A harness that has hooks starts this program before each call of its shell
//! tool, with the request on its standard input: the command the model wrote,
//! and the rest of the call. The hook answers with the same call, its command
//! wrapped in `rsandbox run` with the grants the hook itself was started
//! with. Those are on the hook's own command line, which the harness's
//! configuration holds: the model that wrote the command has no say in them.
//!
//! This is convenience, and no boundary. A hook that does not run leaves the
//! command bare, as both vendors say of their hooks
//! ([integrations.md](../../docs/integrations.md) names the pages). What
//! holds is the cell, once the command is in it.
//!
//! Where a profile asks that a person approve the cell, the hook shows the
//! person the command as it would run, the cell around it, where the harness
//! can be asked; and refuses where it cannot, since a refusal is the only
//! answer there that does not let the bare command through. `--approve` on
//! the hook's own command line says that a person already did.

use crate::cell::{self, Spec};
use crate::posture::{Reading, Verdict};
use serde_json::{Value, json};
use std::ffi::OsString;
use std::io::{Read, Write};
use std::path::Path;
use std::process::ExitCode;

/// The most a request may hold.
const LONGEST_REQUEST: usize = 1 << 20;
/// What both harnesses call their shell tool.
const SHELL_TOOL: &str = "Bash";
/// The shell a command runs in where the harness names none.
const POSIX_SHELL: &str = "sh";

/// `rsandbox hook claude-code|codex [GRANTS...]`.
pub fn run(harness: &str, args: &[OsString]) -> ExitCode {
    let usage = |message: String| -> ExitCode {
        eprintln!(
            "rsandbox hook {harness}: {message}\n\n{}",
            crate::usage::USAGE
        );
        ExitCode::from(2)
    };
    if args.iter().any(|arg| arg.to_str().is_none()) {
        return usage(
            "every argument is text, as the shell that runs the command reads text".to_string(),
        );
    }
    let spec = match cell::grants(args) {
        Ok(spec) => spec,
        Err(message) => return usage(message),
    };
    if spec.notice.is_some() {
        return usage(
            "--result is the hook's own here: the cell's line goes to the record where one is \
             named (--record), and nowhere else"
                .to_string(),
        );
    }
    if !spec.env.iter().any(|(key, _)| key == "PATH") {
        return usage(
            "the hook needs --env PATH=...: it runs the command in a shell, and a program is \
             looked up in the cell's PATH, never in the harness's"
                .to_string(),
        );
    }
    // The cell is read once, here, as `rsandbox plan` reads it: what cannot
    // be built, or what its profile denies, is said before any call.
    let cell = match Cell::of(&spec) {
        Ok(cell) => cell,
        Err(said) => return usage(format!("the cell cannot be built: {said}")),
    };
    if matches!(cell.verdict, Verdict::Deny | Verdict::OutsideItsEngagement) {
        return usage(format!("nothing is wrapped: {}", cell.said()));
    }
    let exe = match std::env::current_exe() {
        Ok(exe) => exe,
        Err(error) => {
            return usage(format!(
                "cannot say where this program is, to start the cell from it: {error}"
            ));
        }
    };
    let _ = cell::hide_command_line(b"rsandbox hook");
    // Fail closed: whatever keeps the hook from answering ends the call.
    let mut text = String::new();
    if std::io::stdin()
        .take(LONGEST_REQUEST as u64 + 1)
        .read_to_string(&mut text)
        .is_err()
        || text.len() > LONGEST_REQUEST
    {
        return refuse("cannot read the request, or it is longer than a megabyte");
    }
    let asks = harness == "claude-code";
    match answer(&cell, asks, &exe, args, &shell_of_the_harness(), &text) {
        Ok(None) => ExitCode::SUCCESS,
        Ok(Some(reply)) => {
            let mut out = std::io::stdout().lock();
            if writeln!(out, "{reply}").and_then(|()| out.flush()).is_err() {
                return refuse("cannot write the answer");
            }
            ExitCode::SUCCESS
        }
        Err(said) => refuse(&said),
    }
}

/// What the hook was started with, and what its cell could do.
#[derive(Debug)]
pub struct Cell {
    /// What the profile's rules say of the cell.
    verdict: Verdict,
    /// Why, as the rule says it.
    reason: Option<String>,
    /// What the cell could change, and what it could reach.
    reading: Reading,
    /// The longest the cell may live, where the hook's own grants say.
    time_limit: Option<u32>,
}

impl Cell {
    pub fn of(spec: &Spec) -> Result<Cell, String> {
        cell::Plan::resolve(spec)
            .and_then(|plan| crate::posture::judged(spec, &plan))
            .map(|(reading, verdict, reason)| Cell {
                verdict,
                reason,
                reading,
                time_limit: spec.time_limit,
            })
            .map_err(|error| error.to_string())
    }

    /// Why the cell needs a person, as the launcher says it to whoever started it.
    fn said(&self) -> String {
        self.reading
            .refusal(self.verdict, self.reason.as_deref())
            .unwrap_or_default()
    }
}

/// What the hook answers to one request: nothing, where the call is not the
/// shell tool's; a reply for the harness; or a sentence that ends the call.
/// `asks` says whether the harness can be asked to have a person look.
pub fn answer(
    cell: &Cell,
    asks: bool,
    exe: &Path,
    cell_args: &[OsString],
    shell: &str,
    request: &str,
) -> Result<Option<Value>, String> {
    let Ok(Value::Object(request)) = serde_json::from_str(request) else {
        return Err("the request is not one object of JSON".to_string());
    };
    if request.get("tool_name").and_then(Value::as_str) != Some(SHELL_TOOL) {
        // Not the shell tool: nothing is said of it.
        return Ok(None);
    }
    match cell.verdict {
        // A cell its profile denies, or outside its engagement, is refused
        // for every call, whatever the harness: the answer holds to that by itself, and not by the hook
        // having looked first.
        Verdict::Deny | Verdict::OutsideItsEngagement => return Err(cell.said()),
        Verdict::NeedsAPerson if !asks => {
            return Err(format!(
                "{} Codex cannot be asked from a hook, so the call is refused; start the hook \
                 with --approve once a person allows this cell",
                cell.said()
            ));
        }
        _ => {}
    }
    let Some(Value::Object(input)) = request.get("tool_input") else {
        return Err("the shell call holds no input".to_string());
    };
    let Some(Value::String(command)) = input.get("command") else {
        return Err("the shell call names no command".to_string());
    };
    if command.is_empty() {
        return Err("the shell call names an empty command".to_string());
    }
    if command.contains('\0') {
        return Err("the command holds a null byte, which no program can be given".to_string());
    }
    let Some(exe) = exe.to_str() else {
        return Err("this program's path is not text, so no shell can be told it".to_string());
    };
    let seconds = timeout(input, cell.time_limit);
    let mut updated = input.clone();
    updated.insert(
        "command".to_string(),
        Value::String(wrapped(exe, cell_args, shell, command, seconds)),
    );
    let reply = if cell.verdict == Verdict::NeedsAPerson {
        // The person is shown the command as it would run, the cell around
        // it; approving it lets that run, and nothing else.
        json!({
            "hookSpecificOutput": {
                "hookEventName": "PreToolUse",
                "permissionDecision": "ask",
                "permissionDecisionReason": cell.reading.asking(cell.reason.as_deref()),
                "updatedInput": updated,
            }
        })
    } else {
        json!({
            "hookSpecificOutput": {
                "hookEventName": "PreToolUse",
                "permissionDecision": "allow",
                "updatedInput": updated,
            }
        })
    };
    Ok(Some(reply))
}

/// Refuse the call: exit 2, and the sentence on stderr, which both harnesses
/// give to the model as the reason.
fn refuse(said: &str) -> ExitCode {
    eprintln!("rsandbox hook: {said}");
    ExitCode::from(2)
}

/// The shell the harness runs commands in, as its own environment names it:
/// the command was written for that shell. `sh` where it names none, or
/// names one by anything but a plain name.
fn shell_of_the_harness() -> String {
    std::env::var_os("SHELL")
        .and_then(|shell| {
            Path::new(&shell)
                .file_name()
                .and_then(|name| name.to_str())
                .map(str::to_string)
        })
        .filter(|name| {
            !name.is_empty()
                && name
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || "+_.-".contains(c))
        })
        .unwrap_or_else(|| POSIX_SHELL.to_string())
}

/// The cell's limit from the call's own timeout, in milliseconds as the
/// harness gives it: the smaller of it and the hook's.
fn timeout(input: &serde_json::Map<String, Value>, most: Option<u32>) -> Option<u32> {
    let asked = match input.get("timeout") {
        Some(Value::Number(milliseconds)) => milliseconds
            .as_u64()
            .map(|milliseconds| milliseconds.div_ceil(1000))
            .and_then(|seconds| u32::try_from(seconds).ok())
            .filter(|seconds| *seconds >= 1),
        _ => None,
    };
    match (asked, most) {
        (Some(asked), Some(most)) => Some(asked.min(most)),
        (asked, most) => asked.or(most),
    }
}

/// The command inside the cell: the program, `run`, the grants as the hook
/// was given them, and the command as one argument of the harness's shell.
fn wrapped(
    exe: &str,
    cell_args: &[OsString],
    shell: &str,
    command: &str,
    seconds: Option<u32>,
) -> String {
    let mut words = vec![quoted(exe), "run".to_string()];
    words.extend(
        cell_args
            .iter()
            .map(|arg| quoted(arg.to_string_lossy().as_ref())),
    );
    if let Some(seconds) = seconds {
        words.push("--time".to_string());
        words.push(quoted(&seconds.to_string()));
    }
    words.push("--".to_string());
    words.push(quoted(shell));
    words.push("-c".to_string());
    words.push(quoted(command));
    words.join(" ")
}

/// A word for a shell: in single quotes, where nothing is special but the
/// single quote itself, which ends the word, is escaped outside it, and
/// opens it again.
fn quoted(text: &str) -> String {
    let mut said = String::with_capacity(text.len() + 2);
    said.push('\'');
    for (at, part) in text.split('\'').enumerate() {
        if at > 0 {
            said.push_str("'\\''");
        }
        said.push_str(part);
    }
    said.push('\'');
    said
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    fn grants(args: &[&str]) -> Vec<OsString> {
        args.iter().map(OsString::from).collect()
    }

    fn request(tool: &str, input: Value) -> String {
        json!({ "hook_event_name": "PreToolUse", "tool_name": tool, "tool_use_id": "t1", "tool_input": input })
            .to_string()
    }

    fn allowed() -> Cell {
        let spec = cell::grants(&grants(&["--env", "PATH=/usr/bin:/bin"])).unwrap();
        Cell::of(&spec).unwrap()
    }

    #[test]
    fn a_word_is_quoted_so_that_a_shell_reads_it_back_whole() {
        assert_eq!(quoted(""), "''");
        assert_eq!(quoted("plain"), "'plain'");
        assert_eq!(quoted("it's"), "'it'\\''s'");
        assert_eq!(quoted("'"), "''\\'''");
        assert_eq!(quoted("a b"), "'a b'");
        // What a shell reads back is the word itself: the quoted word is
        // given to the shell as a literal, to compare with the same word
        // handed to it as an argument, which no quoting touches.
        let word = "e=mc^2; $(rm -rf /) `x` \n \"q\" '\\'' end";
        let status = std::process::Command::new("sh")
            .args(["-c", &format!("[ \"$1\" = {} ]", quoted(word)), "sh", word])
            .status()
            .unwrap();
        assert!(
            status.success(),
            "a shell does not read the quoted word back whole"
        );
    }

    #[test]
    fn the_command_is_wrapped_in_the_grants_of_the_hook() {
        let args = grants(&["--env", "PATH=/usr/bin:/bin", "--time", "600"]);
        let cell = Cell::of(&cell::grants(&args).unwrap()).unwrap();
        let reply = answer(
            &cell,
            true,
            Path::new("/bin/rsandbox"),
            &args,
            "bash",
            &request(
                "Bash",
                json!({ "command": "echo it's", "description": "says it", "timeout": 2500 }),
            ),
        )
        .unwrap()
        .unwrap();
        let out = &reply["hookSpecificOutput"];
        assert_eq!(out["hookEventName"], "PreToolUse");
        assert_eq!(out["permissionDecision"], "allow");
        assert_eq!(
            out["updatedInput"]["command"],
            "'/bin/rsandbox' run '--env' 'PATH=/usr/bin:/bin' '--time' '600' --time '3' -- \
             'bash' -c 'echo it'\\''s'"
        );
        // The rest of the input is kept as it was: the answer replaces all of it.
        assert_eq!(out["updatedInput"]["description"], "says it");
        assert_eq!(out["updatedInput"]["timeout"], 2500);
    }

    #[test]
    fn a_call_that_is_not_the_shell_tool_is_left_alone() {
        let cell = allowed();
        let args = grants(&[]);
        let reply = answer(
            &cell,
            true,
            Path::new("/bin/rsandbox"),
            &args,
            "sh",
            &request("Write", json!({ "file_path": "/x" })),
        )
        .unwrap();
        assert!(reply.is_none());
        for (said, request) in [
            ("not one object", "[1, 2]".to_string()),
            ("holds no input", json!({"tool_name": "Bash"}).to_string()),
            (
                "names no command",
                request("Bash", json!({"command": ["sh"]})),
            ),
            ("an empty command", request("Bash", json!({"command": ""}))),
            (
                "a null byte",
                request("Bash", json!({"command": "a\u{0}b"})),
            ),
        ] {
            let why = answer(
                &cell,
                true,
                Path::new("/bin/rsandbox"),
                &args,
                "sh",
                &request,
            )
            .unwrap_err();
            assert!(why.contains(said), "{why} does not say '{said}'");
        }
    }

    #[test]
    fn the_answer_holds_to_what_the_profile_says_by_itself() {
        use crate::posture::{Effect, Rule};
        let mut spec = cell::grants(&grants(&["--env", "PATH=/usr/bin:/bin"])).unwrap();
        let rule = |effect| Rule {
            effect,
            posture: Vec::new(),
            residue: Vec::new(),
            exposure: None,
            reason: Some("Never this.".to_string()),
        };
        let args = grants(&[]);
        let call = |cell: &Cell, asks: bool| {
            answer(
                cell,
                asks,
                Path::new("/bin/rsandbox"),
                &args,
                "sh",
                &request("Bash", json!({ "command": "true" })),
            )
        };
        // A cell its profile denies is refused for every harness.
        spec.rules = vec![rule(Effect::Deny)];
        let denied = Cell::of(&spec).unwrap();
        for asks in [true, false] {
            let why = call(&denied, asks).unwrap_err();
            assert!(
                why.starts_with("nothing ran. Its profile denies") && why.contains("Never this."),
                "{why}"
            );
        }
        // One that needs a person is asked of them where that can be done,
        // in the words of the rule, with the command as it would run.
        spec.rules = vec![rule(Effect::RequireApproval)];
        let asking = Cell::of(&spec).unwrap();
        let out = &call(&asking, true).unwrap().unwrap()["hookSpecificOutput"];
        assert_eq!(out["permissionDecision"], "ask");
        assert_eq!(
            out["permissionDecisionReason"],
            "The command would run in a cell that could change nothing outside itself \
             (nothing-to-undo): Never this."
        );
        assert!(
            out["updatedInput"]["command"]
                .as_str()
                .unwrap()
                .starts_with("'/bin/rsandbox' run -- 'sh' -c ")
        );
        let why = call(&asking, false).unwrap_err();
        assert!(why.contains("Codex cannot be asked from a hook"), "{why}");
    }

    #[test]
    fn the_timeout_of_a_call_is_the_smaller_limit() {
        let seconds = |milliseconds: Value, most: Option<u32>| {
            timeout(
                json!({ "timeout": milliseconds }).as_object().unwrap(),
                most,
            )
        };
        assert_eq!(seconds(json!(2500), None), Some(3));
        assert_eq!(seconds(json!(2500), Some(2)), Some(2));
        assert_eq!(seconds(json!(0), Some(2)), Some(2));
        assert_eq!(seconds(json!(-5), None), None);
        assert_eq!(seconds(json!("x"), Some(2)), Some(2));
        assert_eq!(seconds(json!(u64::MAX), None), None);
    }
}
