// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The rSandBox Project and contributors

//! `rsandbox mcp`, tested from the outside by a client that speaks to it
//! over its standard streams, as a harness does.
//!
//! Where a host cannot provide cells, the tests say so and return. Set
//! `RSANDBOX_REQUIRE_CELLS=1` to make that a failure, as continuous
//! integration does.
// A test that cannot start the server has nothing left to test: it may panic
// there and say why.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use serde_json::{Value, json};
use std::io::{BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, ChildStdout, Command, ExitStatus, Stdio};
use std::sync::OnceLock;
use std::time::{Duration, Instant};

/// The program, as it is on this host.
const EXE: &str = env!("CARGO_BIN_EXE_rsandbox");
const VERSION: &str = "io.modelcontextprotocol/protocolVersion";
const CLIENT_CAPABILITIES: &str = "io.modelcontextprotocol/clientCapabilities";
const SERVER_INFO: &str = "io.modelcontextprotocol/serverInfo";
/// The end of a stream that comes back, in bytes.
const KEPT: u64 = 64 * 1024;
/// What a cell is given in most tests: a shell, and nothing of this user's.
const A_CELL: [&str; 6] = [
    "--ro",
    "/usr",
    "--ro",
    "/etc",
    "--env",
    "PATH=/usr/bin:/bin",
];

// ---- the helpers ----------------------------------------------------------------------------

/// A client of the server: one process, its lines in and its lines out.
struct Client {
    child: Child,
    to: ChildStdin,
    from: BufReader<ChildStdout>,
}

impl Client {
    /// Start the server with these arguments.
    fn start(args: &[&str]) -> Client {
        let mut command = Command::new(EXE);
        command.arg("mcp").args(args);
        Client::from(command)
    }

    fn from(mut command: Command) -> Client {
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
    fn tell(&mut self, message: &Value) {
        writeln!(self.to, "{message}").expect("the server reads");
        self.to.flush().expect("the server reads");
    }

    /// Read one message of the server, or say that none came.
    fn read(&mut self) -> Value {
        let mut line = String::new();
        let read = self.from.read_line(&mut line).expect("the server writes");
        assert!(read != 0, "the server ended without an answer");
        serde_json::from_str(line.trim_end()).unwrap_or_else(|error| {
            panic!("what the server wrote is not one message of JSON ({error}): {line}")
        })
    }

    /// Ask, and read the one answer.
    fn ask(&mut self, message: &Value) -> Value {
        self.tell(message);
        self.read()
    }

    /// Ask for a tool, in the earlier protocol, and read the answer.
    fn call(&mut self, id: &str, name: &str, arguments: Value) -> Value {
        self.ask(&call_of(id, name, arguments))
    }

    /// Run a command in the server's cell, and read the line about it.
    fn run(&mut self, id: &str, command: &[&str]) -> (Value, Value) {
        self.run_in(id, None, command)
    }

    /// Run a command in the server's cell, from `cwd` where one is named,
    /// and read the line about it.
    fn run_in(&mut self, id: &str, cwd: Option<&str>, command: &[&str]) -> (Value, Value) {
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
    fn tell_raw(&mut self, line: &str) {
        writeln!(self.to, "{line}").expect("the server reads");
        self.to.flush().expect("the server reads");
    }

    /// Close the server's input, read everything the server has to say, wait
    /// for it to end, and say how: its status, how long it took, and
    /// everything it wrote to its error output.
    fn end(mut self) -> (ExitStatus, Duration, String, Vec<Value>) {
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
fn call_of(id: &str, name: &str, arguments: Value) -> Value {
    json!({
        "jsonrpc": "2.0", "id": id, "method": "tools/call",
        "params": { "name": name, "arguments": arguments }
    })
}

/// A request in the earlier protocol.
fn asked(method: &str, params: Value) -> Value {
    json!({ "jsonrpc": "2.0", "id": 1, "method": method, "params": params })
}

/// The `_meta` of a client of the newest revision.
fn modern() -> Value {
    json!({ VERSION: "2026-07-28", CLIENT_CAPABILITIES: {} })
}

/// The text of a tool call's answer, with whether it went wrong.
fn text_of(answer: &Value) -> (String, bool) {
    assert_eq!(answer["error"], Value::Null, "{answer}");
    (
        answer["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .to_string(),
        answer["result"]["isError"].as_bool().unwrap(),
    )
}

/// A fresh directory of this user on the host, for what is written to.
fn scratch(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("rsandbox-mcp-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("a directory of this user");
    dir
}

/// Wait for `condition`, looking twenty times a second; false when it never
/// held.
fn wait_until(seconds: u64, mut condition: impl FnMut() -> bool) -> bool {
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
fn children_of(parent: u32) -> Vec<u32> {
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

fn alive(process: u32) -> bool {
    Path::new(&format!("/proc/{process}")).exists()
}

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
fn the_earlier_revisions_are_served_from_initialize() {
    let mut client = Client::start(&A_CELL);
    let opened = client.ask(&asked(
        "initialize",
        json!({
            "protocolVersion": "2025-06-18",
            "capabilities": {},
            "clientInfo": { "name": "a test" }
        }),
    ));
    assert_eq!(opened["result"]["protocolVersion"], "2025-06-18");
    assert_eq!(
        opened["result"]["capabilities"]["tools"]["listChanged"],
        false
    );
    assert_eq!(opened["result"]["serverInfo"]["name"], "rsandbox");
    assert!(
        opened["result"]["instructions"]
            .as_str()
            .unwrap()
            .contains("it may read /usr")
    );
    assert!(opened["result"].get("resultType").is_none());
    client.tell(&json!({ "jsonrpc": "2.0", "method": "notifications/initialized" }));
    assert_eq!(client.ask(&asked("ping", json!({})))["result"], json!({}));
    let listed = client.ask(&asked("tools/list", json!({})));
    let tools = listed["result"]["tools"].as_array().unwrap();
    assert_eq!(
        tools
            .iter()
            .map(|tool| tool["name"].as_str().unwrap())
            .collect::<Vec<_>>(),
        ["run", "plan", "doctor"]
    );
    for tool in tools {
        assert_eq!(tool["inputSchema"]["type"], "object");
        assert_eq!(tool["inputSchema"]["additionalProperties"], false);
    }
    assert!(listed["result"].get("ttlMs").is_none());
    // What only the newest revision has is no method here, and nothing of it
    // stands in an answer of the earlier ones.
    let found = client.ask(&asked("server/discover", json!({})));
    assert_eq!(found["error"]["code"], -32601, "{found}");
    assert!(found.get("result").is_none(), "{found}");
    for held in ["resultType", "cacheScope", "_meta"] {
        assert!(
            listed["result"].get(held).is_none(),
            "{held} stands in an answer of the earlier revisions: {listed}"
        );
    }
    // A version never heard of is answered with the newest of its own.
    let other = client.ask(&asked(
        "initialize",
        json!({ "protocolVersion": "1999-01-01", "capabilities": {} }),
    ));
    assert_eq!(other["result"]["protocolVersion"], "2025-11-25");
    let (status, _, err, _) = client.end();
    assert!(status.success(), "{status}: {err}");
    assert!(err.is_empty(), "{err}");
}

#[test]
fn the_newest_revision_is_served_without_a_handshake() {
    let mut client = Client::start(&A_CELL);
    let found = client.ask(&asked("server/discover", json!({ "_meta": modern() })));
    assert_eq!(found["result"]["resultType"], "complete");
    assert_eq!(
        found["result"]["supportedVersions"],
        json!([
            "2026-07-28",
            "2025-11-25",
            "2025-06-18",
            "2025-03-26",
            "2024-11-05"
        ])
    );
    assert_eq!(found["result"]["_meta"][SERVER_INFO]["name"], "rsandbox");
    assert_eq!(found["result"]["ttlMs"], 3_600_000);
    assert_eq!(found["result"]["cacheScope"], "private");

    let listed = client.ask(&asked("tools/list", json!({ "_meta": modern() })));
    assert_eq!(listed["result"]["tools"].as_array().unwrap().len(), 3);
    assert_eq!(listed["result"]["ttlMs"], 3_600_000);
    assert_eq!(listed["result"]["resultType"], "complete");

    // A version that is not spoken is said to be that, with what is.
    let other = client.ask(&asked(
        "tools/list",
        json!({ "_meta": { VERSION: "2020-01-01", CLIENT_CAPABILITIES: {} } }),
    ));
    assert_eq!(other["error"]["code"], -32022);
    assert_eq!(other["error"]["data"]["requested"], "2020-01-01");
    assert_eq!(other["error"]["data"]["supported"][0], "2026-07-28");
    // A request without what the revision needs.
    let bare = client.ask(&asked(
        "tools/list",
        json!({ "_meta": { VERSION: "2026-07-28" } }),
    ));
    assert_eq!(bare["error"]["code"], -32602);
    assert!(
        bare["error"]["message"]
            .as_str()
            .unwrap()
            .contains(CLIENT_CAPABILITIES)
    );
    // Nothing is found in the newest revision, and a tool is answered in its shape.
    let gone = client.ask(&asked("ping", json!({ "_meta": modern() })));
    assert_eq!(gone["error"]["code"], -32601);
    let (status, _, _, _) = client.end();
    assert!(status.success());
}

#[test]
fn a_tool_is_answered_in_the_shape_of_its_protocol() {
    if unavailable().is_some() {
        return;
    }
    let mut client = Client::start(&A_CELL);
    let plan = client.ask(&asked(
        "tools/call",
        json!({ "_meta": modern(), "name": "plan", "arguments": {} }),
    ));
    let (text, went_wrong) = text_of(&plan);
    assert!(!went_wrong);
    assert_eq!(plan["result"]["resultType"], "complete");
    assert_eq!(plan["result"]["_meta"][SERVER_INFO]["name"], "rsandbox");
    let plan: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(plan["posture"], "nothing-to-undo");
    assert_eq!(plan["verdict"], "allow");

    let doctor = client.ask(&asked(
        "tools/call",
        json!({ "_meta": modern(), "name": "doctor", "arguments": {} }),
    ));
    let (text, went_wrong) = text_of(&doctor);
    assert!(!went_wrong);
    let doctor: Value = serde_json::from_str(&text).unwrap();
    assert!(doctor["probes"].is_array(), "{doctor}");

    // In the earlier protocol, the same answer without what it has no use for.
    let (text, _) = text_of(&client.call("7", "plan", json!({})));
    assert!(serde_json::from_str::<Value>(&text).is_ok());
    let (status, _, _, _) = client.end();
    assert!(status.success());
}

#[test]
fn what_is_no_request_is_answered_as_the_protocol_says() {
    let mut client = Client::start(&A_CELL);
    // Everything is written first, and read after: the answers come in the
    // order of the requests, and nothing comes for what asks for nothing.
    for line in [
        "not json",
        "[1, 2]",
        r#"{"jsonrpc":"2.0","id":null,"method":"ping"}"#,
        r#"{"jsonrpc":"2.0","id":1,"method":"no/such/method"}"#,
        r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"no-such-tool"}}"#,
        r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"run","arguments":{"grants":["--rw","/"]}}}"#,
        r#"{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"run","arguments":{"command":"sh -c true"}}}"#,
        r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#,
        r#"{"jsonrpc":"2.0","id":9,"result":{}}"#,
        r#"{"jsonrpc":"2.0","id":5,"method":"ping"}"#,
    ] {
        client.tell_raw(line);
    }
    client.tell_raw(&"x".repeat((1 << 20) + 1));
    client.tell_raw(r#"{"jsonrpc":"2.0","id":6,"method":"ping"}"#);
    let (status, _, err, answers) = client.end();
    assert!(status.success(), "{status}: {err}");
    assert!(err.is_empty(), "{err}");
    let expected: Vec<(Option<i64>, Value)> = vec![
        (Some(-32700), Value::Null),
        (Some(-32600), Value::Null),
        (Some(-32600), Value::Null),
        (Some(-32601), json!(1)),
        (Some(-32602), json!(2)),
        (Some(-32602), json!(3)),
        (Some(-32602), json!(4)),
        (None, json!(5)),
        (Some(-32600), Value::Null),
        (None, json!(6)),
    ];
    assert_eq!(answers.len(), expected.len(), "{answers:#?}");
    for (answer, (code, id)) in answers.iter().zip(expected) {
        assert_eq!(answer["id"], id, "{answer}");
        match code {
            Some(code) => assert_eq!(answer["error"]["code"], code, "{answer}"),
            None => assert_eq!(answer["result"], json!({}), "{answer}"),
        }
    }
}

#[test]
fn a_command_runs_in_the_cell_and_its_line_comes_back() {
    if unavailable().is_some() {
        return;
    }
    let mut client = Client::start(&A_CELL);
    let (answer, line) = client.run("1", &["sh", "-c", "echo out; echo err >&2; exit 3"]);
    assert_eq!(answer["isError"], true);
    assert_eq!(line["ended"], "exit", "{line}");
    assert_eq!(line["code"], 3);
    assert_eq!(line["stdout"], "out\n");
    assert_eq!(line["stderr"], "err\n");
    assert_eq!(line["stdout_cut"], 0);
    assert_eq!(line["stderr_cut"], 0);
    let cell = line["cell"].as_str().unwrap();
    assert_eq!(cell.len(), 64);
    assert!(cell.chars().all(|c| c.is_ascii_hexdigit()));
    assert_eq!(line["grants"].as_array().unwrap().len(), 2);

    let (answer, line) = client.run(
        "2",
        &[
            "sh",
            "-c",
            "echo ok; printf '%s' \"$RSANDBOX_CELL\" | wc -c",
        ],
    );
    assert_eq!(answer["isError"], false, "{answer}");
    assert_eq!(line["code"], 0);
    assert_eq!(line["stdout"], "ok\n64\n", "{line}");
    // Another cell has another name.
    assert_ne!(line["cell"].as_str().unwrap(), cell);

    // The cell sees none of the host, and nothing is written where nothing was granted.
    let (_, line) = client.run(
        "3",
        &[
            "sh",
            "-c",
            "touch /x; test -e /home -o -e /root && echo the-host-is-here || echo nothing-of-the-host",
        ],
    );
    // Landlock says no first where the kernel has it, and the mount says so
    // where it alone holds: nothing is written either way.
    assert!(
        line["stderr"]
            .as_str()
            .unwrap()
            .contains("cannot touch '/x'"),
        "{line}"
    );
    assert_eq!(line["stdout"], "nothing-of-the-host\n", "{line}");
    let (status, _, err, _) = client.end();
    assert!(status.success(), "{status}: {err}");
    assert!(err.is_empty(), "{err}");
}

#[test]
fn nothing_a_call_names_widens_the_cell() {
    if unavailable().is_some() {
        return;
    }
    let cell = [
        "--ro",
        "/usr",
        "--ro",
        "/etc",
        "--env",
        "PATH=/usr/bin:/bin",
        "--time",
        "1",
    ];
    let mut client = Client::start(&cell);
    // Grants as the command: the program is looked up, it is not there, and
    // nothing runs; the line says so.
    let (answer, line) = client.run("1", &["--rw", "/"]);
    assert_eq!(line["ended"], "failed", "{line}");
    assert_eq!(line["code"], Value::Null, "{line}");
    assert!(
        line["error"]
            .as_str()
            .is_some_and(|error| error.contains("was not found in the cell's PATH")),
        "{line}"
    );
    assert_eq!(answer["isError"], true);
    // The limit of the server is the most a call may ask for.
    let refused = client.call("2", "run", json!({ "command": ["true"], "time": 5 }));
    assert_eq!(refused["error"]["code"], -32602, "{refused}");
    assert!(
        refused["error"]["message"]
            .as_str()
            .unwrap()
            .contains("at most 1")
    );
    // What is asked within it holds.
    let began = Instant::now();
    let (answer, line) = client.run("3", &["sh", "-c", "sleep 8"]);
    assert!(began.elapsed() < Duration::from_secs(7));
    assert_eq!(line["ended"], "time-limit", "{line}");
    assert_eq!(line["time_limit"], 1);
    assert_eq!(answer["isError"], true);
    // A directory the cell has not is said, and nothing runs.
    let (answer, line) = client.run_in("4", Some("/no/such/dir"), &["true"]);
    assert_eq!(line["ended"], "failed", "{line}");
    assert_eq!(line["code"], Value::Null, "{line}");
    assert!(
        line["error"].as_str().unwrap().contains("/no/such/dir"),
        "{line}"
    );
    assert_eq!(answer["isError"], true);
    let (status, _, _, _) = client.end();
    assert!(status.success());
}

#[test]
fn only_the_end_of_what_a_command_writes_comes_back() {
    if unavailable().is_some() {
        return;
    }
    let mut client = Client::start(&A_CELL);
    let (_, line) = client.run(
        "1",
        &[
            "sh",
            "-c",
            "head -c 300000 /dev/zero | tr '\\0' y; head -c 100000 /dev/zero | tr '\\0' e >&2",
        ],
    );
    assert_eq!(line["stdout_cut"], 300000 - KEPT, "{line}");
    assert_eq!(line["stderr_cut"], 100000 - KEPT, "{line}");
    let out = line["stdout"].as_str().unwrap();
    let err = line["stderr"].as_str().unwrap();
    assert_eq!((out.len(), err.len()), (KEPT as usize, KEPT as usize));
    assert!(out.chars().all(|c| c == 'y') && err.chars().all(|c| c == 'e'));
    let (status, _, _, _) = client.end();
    assert!(status.success());
}

#[test]
fn a_request_asked_to_stop_is_answered_by_nothing() {
    if unavailable().is_some() {
        return;
    }
    let dir = scratch("cancel");
    let record = dir.join("record");
    let key = dir.join("key");
    let mut client = Client::start(&[
        "--ro",
        "/usr",
        "--env",
        "PATH=/usr/bin:/bin",
        "--record",
        record.to_str().unwrap(),
        "--record-key",
        key.to_str().unwrap(),
    ]);
    client.tell(&call_of(
        "long",
        "run",
        json!({ "command": ["sleep", "30"] }),
    ));
    // Let the cell be built.
    std::thread::sleep(Duration::from_millis(500));
    client.tell(&json!({
        "jsonrpc": "2.0", "method": "notifications/cancelled",
        "params": { "requestId": "long" }
    }));
    client.tell(&json!({ "jsonrpc": "2.0", "id": "2", "method": "ping" }));
    let answer = client.read();
    assert_eq!(
        answer["id"], "2",
        "a request asked to stop was answered: {answer}"
    );
    assert_eq!(answer["result"], json!({}));
    // The server ends once the cell has, and says nothing more.
    let (status, taken, _, _) = client.end();
    assert!(status.success());
    assert!(taken < Duration::from_secs(5), "{taken:?}");
    let lines = std::fs::read_to_string(&record).unwrap_or_default();
    let lines: Vec<&str> = lines.lines().collect();
    if lines.is_empty() {
        // A launcher that has not ended two seconds after the client is
        // gone is killed by the server, and a cell whose launcher is killed
        // has no line. On a machine that is starved that happens; the time
        // the server took says whether it is that and nothing else.
        assert!(
            taken >= Duration::from_secs(2),
            "no line of the stopped cell, and the server ended in {taken:?}"
        );
        std::fs::remove_dir_all(&dir).unwrap();
        return;
    }
    assert_eq!(lines.len(), 1, "{lines:?}");
    let line: Value = serde_json::from_str(lines[0]).unwrap();
    assert!(
        line["ended"] == "stopped" || line["ended"] == "killed",
        "{line}"
    );
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn a_command_that_ignores_that_its_call_was_cancelled_is_ended() {
    if unavailable().is_some() {
        return;
    }
    let mut client = Client::start(&A_CELL);
    client.tell(&call_of(
        "stubborn",
        "run",
        json!({ "command": ["sh", "-c", "trap '' TERM; sleep 30"] }),
    ));
    let server = client.child.id();
    assert!(
        wait_until(5, || children_of(server).len() == 1),
        "the launcher of the cell never started: {:?}",
        children_of(server)
    );
    // Let the shell come to its trap.
    std::thread::sleep(Duration::from_secs(1));
    client.tell(&json!({
        "jsonrpc": "2.0", "method": "notifications/cancelled",
        "params": { "requestId": "stubborn" }
    }));
    // The server is still there: what it makes to end when its client goes
    // is not what is looked at here, and neither is the end of the grace.
    assert!(
        wait_until(6, || children_of(server).is_empty()),
        "the cell of a cancelled call went on"
    );
    let (status, _, err, answers) = client.end();
    assert!(status.success(), "{status}: {err}");
    assert!(answers.is_empty(), "{answers:?}");
}

#[test]
fn a_client_that_goes_away_ends_every_cell() {
    if unavailable().is_some() {
        return;
    }
    let mut client = Client::start(&A_CELL);
    for id in ["1", "2", "3"] {
        client.tell(&call_of(id, "run", json!({ "command": ["sleep", "30"] })));
    }
    // Let the cells be built, and name their launchers while the server is
    // theirs: once it is gone they belong to another, and cannot be found.
    let server = client.child.id();
    assert!(
        wait_until(5, || children_of(server).len() == 3),
        "the launchers of the cells never started: {:?}",
        children_of(server)
    );
    let launchers = children_of(server);
    let (status, took, err, _) = client.end();
    assert!(status.success(), "{status}: {err}");
    assert!(took < Duration::from_secs(5), "{took:?}");
    assert!(err.is_empty(), "{err}");
    assert!(
        launchers.iter().all(|process| !alive(*process)),
        "a launcher outlived the server: {launchers:?}"
    );
}

#[test]
fn a_launcher_ends_with_the_server_however_the_server_went() {
    if unavailable().is_some() {
        return;
    }
    let mut client = Client::start(&A_CELL);
    client.tell(&call_of("1", "run", json!({ "command": ["sleep", "30"] })));
    let server = client.child.id();
    assert!(
        wait_until(5, || children_of(server).len() == 1),
        "the launcher of the cell never started: {:?}",
        children_of(server)
    );
    let launchers = children_of(server);
    // The server is killed, as a harness does that has waited long enough.
    client.child.kill().expect("the server is killed");
    client.child.wait().expect("the server is gone");
    assert!(
        wait_until(5, || launchers.iter().all(|process| !alive(*process))),
        "a launcher outlived the server: {launchers:?}"
    );
}

#[test]
fn too_much_waiting_is_refused_and_nothing_more() {
    if unavailable().is_some() {
        return;
    }
    let cell = [
        "--at-once",
        "1",
        "--ro",
        "/usr",
        "--env",
        "PATH=/usr/bin:/bin",
    ];
    let mut client = Client::start(&cell);
    for at in 0..70 {
        client.tell(&call_of(
            &at.to_string(),
            "run",
            json!({ "command": ["sleep", "0.3"] }),
        ));
    }
    let (status, took, _, answers) = client.end();
    assert!(status.success());
    assert!(took < Duration::from_secs(10), "{took:?}");
    let refused: Vec<&Value> = answers
        .iter()
        .filter(|answer| {
            answer["result"]["content"][0]["text"]
                .as_str()
                .is_some_and(|text| text.contains("too much is waiting"))
        })
        .collect();
    // Sixty-four wait at the most, and one is taken: at least five are
    // refused, and more where none had been taken when the sixty-fifth came.
    assert!(
        refused.len() >= 5,
        "{} answers, {} refused",
        answers.len(),
        refused.len()
    );
    assert!(
        refused
            .iter()
            .all(|answer| answer["result"]["isError"] == true)
    );
    // Of the rest, each is of a cell that ran to its end before the last
    // calls were read, which a machine under a load does. A cell that was
    // waiting when the client went is answered by nothing, and so is the one
    // that was running then.
    for answer in answers.iter().filter(|answer| !refused.contains(answer)) {
        let text = answer["result"]["content"][0]["text"]
            .as_str()
            .unwrap_or_else(|| panic!("no line of the cell in the answer: {answer}"));
        let line: Value =
            serde_json::from_str(text).unwrap_or_else(|error| panic!("{error}: {text}"));
        assert_eq!(line["ended"], "exit", "{line}");
        assert_eq!(line["code"], 0, "{line}");
    }
}

#[test]
fn cells_run_at_once_as_the_server_was_asked() {
    if unavailable().is_some() {
        return;
    }
    let dir = scratch("at-once");
    let dir = dir.to_str().unwrap();
    // Two cells that each wait for the other: both end well when they run
    // together, and the first cannot when they run one after the other.
    let waiting = |mine: &str, theirs: &str| {
        format!(
            "touch {dir}/{mine}; n=0; while ! test -e {dir}/{theirs} && test $n -lt 40; do \
             sleep 0.1; n=$((n+1)); done; test -e {dir}/{theirs}"
        )
    };
    let cell = [
        "--ro",
        "/usr",
        "--ro",
        "/etc",
        "--env",
        "PATH=/usr/bin:/bin",
        "--rw",
        dir,
        "--time",
        "5",
    ];

    let mut together = Client::start(&cell);
    together.tell(&call_of(
        "a",
        "run",
        json!({ "command": ["sh", "-c", waiting("a", "b")] }),
    ));
    together.tell(&call_of(
        "b",
        "run",
        json!({ "command": ["sh", "-c", waiting("b", "a")] }),
    ));
    let mut codes = Vec::new();
    for _ in 0..2 {
        let answer = together.read();
        assert_eq!(answer["error"], Value::Null, "{answer}");
        let text = answer["result"]["content"][0]["text"]
            .as_str()
            .unwrap_or_else(|| panic!("no line of the cell in the answer: {answer}"));
        let line: Value = serde_json::from_str(text).unwrap();
        codes.push(line["code"].as_i64().unwrap_or_else(|| panic!("{line}")));
    }
    let (status, took, _, _) = together.end();
    assert!(status.success());
    assert!(codes == [0, 0], "{codes:?} after {took:?}");

    let _ = std::fs::remove_dir_all(dir);
    std::fs::create_dir_all(dir).unwrap();
    let one_cell: Vec<&str> = ["--at-once", "1"]
        .into_iter()
        .chain(cell.iter().copied())
        .collect();
    let mut alone = Client::start(&one_cell);
    alone.tell(&call_of(
        "a",
        "run",
        json!({ "command": ["sh", "-c", waiting("a", "b")] }),
    ));
    alone.tell(&call_of(
        "b",
        "run",
        json!({ "command": ["sh", "-c", waiting("b", "a")] }),
    ));
    let mut codes = Vec::new();
    for _ in 0..2 {
        let answer = alone.read();
        let text = answer["result"]["content"][0]["text"]
            .as_str()
            .unwrap_or_else(|| panic!("no line of the cell in the answer: {answer}"));
        let line: Value = serde_json::from_str(text).unwrap();
        // The first waits for nothing. Its forty looks take four seconds, and
        // on a busy machine more than the five it has: the line then has no
        // code, for the command did not end by itself.
        codes.push(match line["code"].as_i64() {
            Some(code) => code,
            None if line["ended"] == "time-limit" => 124,
            None => panic!("{line}"),
        });
    }
    let (status, _, _, _) = alone.end();
    assert!(status.success());
    codes.sort();
    assert!(
        codes == [0, 1] || codes == [0, 124],
        "{codes:?}: one cell at a time"
    );
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn the_server_hides_what_it_was_given() {
    let mut client = Client::start(&[
        "--ro",
        "/usr",
        "--env",
        "PATH=/usr/bin:/bin",
        "--env",
        "SECRET=a-value-nobody-may-read",
    ]);
    let server = client.child.id();
    assert!(
        wait_until(5, || {
            !std::fs::read_to_string(format!("/proc/{server}/cmdline"))
                .unwrap_or_default()
                .contains("a-value-nobody-may-read")
        }),
        "the server's command line says what it was given"
    );
    let found = client.ask(&asked("server/discover", json!({ "_meta": modern() })));
    assert!(
        !found.to_string().contains("a-value-nobody-may-read"),
        "what the server says of itself holds a value of the environment"
    );
    let (status, _, _, _) = client.end();
    assert!(status.success());
}

#[test]
fn a_server_whose_grants_are_wrong_serves_nothing() {
    let dir = scratch("refused");
    let profile = dir.join("profile.json");
    std::fs::write(
        &profile,
        r#"{"description": "x", "env": {"PATH": "/usr/bin:/bin"}, "rules": [{"effect":
            "require_approval", "reason": "Someone must look."}]}"#,
    )
    .unwrap();
    let profile = profile.to_str().unwrap();
    for (args, said) in [
        (vec!["--result", "2"], "--result is the server's own here"),
        (
            vec!["--env", "PATH=/usr/bin:/bin", "--", "sh"],
            "a command was given after --",
        ),
        (vec!["--send-journal"], "--send-journal needs --record"),
        (
            vec!["--at-once", "0"],
            "--at-once takes a number from 1 to 64",
        ),
        (vec!["--at-once"], "--at-once needs a number"),
        (vec!["--writable", "/"], "unknown option '--writable'"),
        (
            vec!["--ro", "/no/such/dir/at/all"],
            "the cell cannot be served",
        ),
        (
            vec!["--profile", profile],
            "nothing is served. A person must approve",
        ),
    ] {
        let output = Command::new(EXE).arg("mcp").args(&args).output().unwrap();
        assert_eq!(output.status.code(), Some(2), "{args:?}");
        let err = String::from_utf8_lossy(&output.stderr);
        assert!(err.contains(said), "{args:?}: {err}");
        assert!(output.stdout.is_empty(), "{args:?}");
    }
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn a_hook_is_named_by_its_harness() {
    for args in [vec!["hook"], vec!["hook", "cursor"]] {
        let output = Command::new(EXE).args(&args).output().unwrap();
        assert_eq!(output.status.code(), Some(2), "{args:?}");
        assert!(String::from_utf8_lossy(&output.stderr).contains("claude-code or codex"));
    }
}
