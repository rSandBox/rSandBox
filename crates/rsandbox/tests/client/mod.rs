// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The rSandBox Project and contributors

//! A client of `rsandbox mcp`, as a harness is one, for the tests that speak
//! to the server.
// Each test program that uses this takes what it needs.
#![allow(dead_code)]

use serde_json::{Value, json};
use std::io::{BufRead, BufReader, Read, Write};
use std::path::Path;
use std::process::{Child, ChildStdin, ChildStdout, Command, ExitStatus, Stdio};
use std::sync::OnceLock;
use std::time::{Duration, Instant};

/// The program, as it is on this host.
pub const EXE: &str = env!("CARGO_BIN_EXE_rsandbox");

/// A client of the server: one process, its lines in and its lines out.
pub struct Client {
    pub child: Child,
    pub to: ChildStdin,
    pub from: BufReader<ChildStdout>,
}

impl Client {
    /// Start the server with these arguments.
    pub fn start(args: &[&str]) -> Client {
        let mut command = Command::new(EXE);
        command
            .arg("mcp")
            .args(args)
            .env("XDG_STATE_HOME", env!("CARGO_TARGET_TMPDIR"));
        Client::from(command)
    }

    pub fn from(mut command: Command) -> Client {
        command
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut child = command.spawn().expect("the server starts");
        Client {
            to: child.stdin.take().unwrap(),
            from: BufReader::new(child.stdout.take().unwrap()),
            child,
        }
    }

    /// Write one message, without waiting for an answer.
    pub fn tell(&mut self, message: &Value) {
        writeln!(self.to, "{message}").expect("the server reads");
        self.to.flush().expect("the server reads");
    }

    /// Read one message of the server, or say that none came.
    pub fn read(&mut self) -> Value {
        let mut line = String::new();
        let read = self.from.read_line(&mut line).expect("the server writes");
        assert!(read != 0, "the server ended without an answer");
        serde_json::from_str(line.trim_end()).unwrap_or_else(|error| {
            panic!("what the server wrote is not one message of JSON ({error}): {line}")
        })
    }

    /// Ask, and read the one answer.
    pub fn ask(&mut self, message: &Value) -> Value {
        self.tell(message);
        self.read()
    }

    /// Ask for a tool, in the earlier protocol, and read the answer.
    pub fn call(&mut self, id: &str, name: &str, arguments: Value) -> Value {
        self.ask(&call_of(id, name, arguments))
    }

    /// Run a command in the server's cell, and read the line about it.
    pub fn run(&mut self, id: &str, command: &[&str]) -> (Value, Value) {
        self.run_in(id, None, command)
    }

    /// Run a command in the server's cell, from `cwd` where one is named,
    /// and read the line about it.
    pub fn run_in(&mut self, id: &str, cwd: Option<&str>, command: &[&str]) -> (Value, Value) {
        let mut arguments = json!({ "command": command });
        if let Some(cwd) = cwd {
            arguments["cwd"] = json!(cwd);
        }
        let answer = self.call(id, "run", arguments);
        assert_eq!(answer["error"], Value::Null, "{answer}");
        let text = answer["result"]["content"][0]["text"]
            .as_str()
            .unwrap_or_else(|| panic!("no line of the cell in the answer: {answer}"));
        (
            answer["result"].clone(),
            serde_json::from_str(text).unwrap_or_else(|error| panic!("{error}: {text}")),
        )
    }

    /// Write one line as it is, without waiting for an answer.
    pub fn tell_raw(&mut self, line: &str) {
        writeln!(self.to, "{line}").expect("the server reads");
        self.to.flush().expect("the server reads");
    }

    /// Close the server's input, read everything the server has to say, wait
    /// for it to end, and say how: its status, how long it took, and
    /// everything it wrote to its error output.
    pub fn end(mut self) -> (ExitStatus, Duration, String, Vec<Value>) {
        drop(self.to);
        let began = Instant::now();
        let mut err = self.child.stderr.take().unwrap();
        let reader = std::thread::spawn(move || {
            let mut said = String::new();
            let _ = err.read_to_string(&mut said);
            said
        });
        let mut answers = Vec::new();
        let mut line = String::new();
        while self.from.read_line(&mut line).unwrap() != 0 {
            answers.push(serde_json::from_str(&line).unwrap());
            line.clear();
        }
        let status = self.child.wait().expect("the server ends");
        let took = began.elapsed();
        (status, took, reader.join().unwrap(), answers)
    }
}

/// A `tools/call`.
pub fn call_of(id: &str, name: &str, arguments: Value) -> Value {
    json!({
        "jsonrpc": "2.0", "id": id, "method": "tools/call",
        "params": { "name": name, "arguments": arguments }
    })
}

/// Wait for `condition`, looking twenty times a second; false when it never
/// held.
pub fn wait_until(seconds: u64, mut condition: impl FnMut() -> bool) -> bool {
    let deadline = Instant::now() + Duration::from_secs(seconds);
    while !condition() {
        if Instant::now() > deadline {
            return false;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    true
}

/// The processes whose parent is `parent`.
pub fn children_of(parent: u32) -> Vec<u32> {
    let mut found = Vec::new();
    for entry in std::fs::read_dir("/proc").unwrap().flatten() {
        let Some(pid) = entry
            .file_name()
            .to_str()
            .and_then(|name| name.parse::<u32>().ok())
        else {
            continue;
        };
        let Ok(stat) = std::fs::read_to_string(entry.path().join("stat")) else {
            continue;
        };
        let Some((_, after)) = stat.rsplit_once(')') else {
            continue;
        };
        let mut fields = after.split_whitespace().skip(1);
        if fields.next().and_then(|field| field.parse::<u32>().ok()) == Some(parent) {
            found.push(pid);
        }
    }
    found
}

/// Every process that `parent` started, and those they started.
pub fn descendants_of(parent: u32) -> Vec<u32> {
    let mut found = children_of(parent);
    let mut next = 0;
    while let Some(process) = found.get(next).copied() {
        found.extend(children_of(process));
        next += 1;
    }
    found
}

/// How many cells of the server run `program` now.
pub fn running(server: u32, program: &str) -> usize {
    descendants_of(server)
        .iter()
        .filter_map(|process| std::fs::read_to_string(format!("/proc/{process}/comm")).ok())
        .filter(|name| name.trim_end() == program)
        .count()
}

pub fn alive(process: u32) -> bool {
    Path::new(&format!("/proc/{process}")).exists()
}

/// Whether this host can run cells; where it cannot, why not.
pub fn unavailable() -> Option<&'static str> {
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
