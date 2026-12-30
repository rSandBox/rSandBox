// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The rSandBox Project and contributors

//! `rsandbox mcp`: a server on the standard streams, for any agent harness
//! with an MCP client.
//!
//! The cell is fixed by the command line the server is started with: its
//! grants, its profile, its record. A tool call names a command, and can make
//! a limit smaller; nothing a model writes can widen the cell. So where the
//! harness's own shell tool is denied and this server is the only way to run a
//! command, the grants are the policy.
//!
//! Two kinds of client are served, as the specification of 2026-07-28 asks of
//! a server that also speaks the earlier revisions. A request that carries its
//! protocol version in `_meta` is answered by the stateless protocol. An
//! `initialize` request opens the handshake of the earlier revisions, for the
//! life of the process. What the newest revision adds is served to a client of
//! it, and to no other: its methods are no methods where the earlier ones are
//! spoken, and its fields stand in none of their answers.
//!
//! The server builds nothing itself: every cell is a launcher's, started as
//! a child process, and `doctor` is started the same way. A cell is built
//! between `fork` and `exec`, which is sound only in a process with one
//! thread, and this one has a few: those that wait on cells, those that read
//! what the cells write, and one that keeps launchers ready.
//!
//! Building a cell takes longer than a small command runs, and the server
//! knows its grants before any call comes. So it keeps a launcher or more
//! (`--ready`) that built its cell already and waits for the command. The
//! launcher asks on the call all that `rsandbox run` asks, and builds the
//! cell anew where anything it was built from is not what it was
//! ([ahead](crate::ahead)). Each cell runs one command, whenever it was
//! built.
//!
//! What a cell writes on its streams is the command's, and is kept to the end
//! of each, where a failure usually says why. The line about the cell comes
//! to the server on a descriptor of its own, so the two never mix. A launcher
//! is tied to the thread that started it, so that it, and its cell with it,
//! ends however the server goes.

use crate::ahead;
use crate::cell::{self, Spec};
use crate::posture::{self, Verdict};
use rsandbox_sys::linux as sys;
use rsandbox_sys::linux::seccomp::Group;
use serde_json::{Value, json};
use std::collections::{HashSet, VecDeque};
use std::ffi::{OsStr, OsString};
use std::fs::File;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::os::fd::OwnedFd;
use std::path::PathBuf;
use std::process::{Child, Command, ExitCode, Stdio};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::thread;
use std::time::{Duration, Instant};

/// The revision without a handshake, and the earlier ones, newest first.
const MODERN: [&str; 1] = ["2026-07-28"];
const LEGACY: [&str; 4] = ["2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05"];
const VERSION: &str = "io.modelcontextprotocol/protocolVersion";
const CLIENT_CAPABILITIES: &str = "io.modelcontextprotocol/clientCapabilities";
const SERVER_INFO: &str = "io.modelcontextprotocol/serverInfo";

const PARSE_ERROR: i64 = -32700;
const INVALID_REQUEST: i64 = -32600;
const METHOD_NOT_FOUND: i64 = -32601;
const INVALID_PARAMS: i64 = -32602;
const UNSUPPORTED_VERSION: i64 = -32022;

/// The most one message may hold, and what is kept of each of a command's
/// streams: the end of it, where a failure usually says why.
const LONGEST_MESSAGE: usize = 1 << 20;
const KEPT_OF_A_STREAM: usize = 64 * 1024;
/// How long a client is told the tools are good for: an hour, in milliseconds.
const TOOLS_FRESH_FOR_MS: u64 = 3_600_000;
/// Cells running at once, the most a client may ask for, and cells waiting
/// for one to end.
const AT_ONCE: usize = 4;
const AT_ONCE_MOST: usize = 64;
const WAITING: usize = 64;
/// Cells kept ready for calls to come, and the most a caller may ask for.
const READY: usize = 1;
const READY_MOST: usize = 64;
/// How long cells are given to end when the client is gone, before their
/// launchers are killed, as a launcher killed ends its cell all the same.
const GIVEN_TO_END: Duration = Duration::from_secs(2);
/// How long the server waits before it tries again to start a launcher ahead
/// of a call, where the machine let it start none.
const TRIED_AGAIN_AFTER: Duration = Duration::from_secs(1);

/// What the server was started with, and what it says of its cell.
#[derive(Debug)]
pub struct Server {
    /// The program, as it is on this host: every cell is started from it.
    exe: PathBuf,
    /// The grants and the rest, as given: every cell is started with them.
    cell_args: Vec<OsString>,
    spec: Spec,
    at_once: usize,
    /// How many cells are kept ready for calls to come.
    ready: usize,
    /// What a client is told of the cell, in one paragraph.
    instructions: String,
    /// The tools, in an order that never changes.
    tools: Value,
    /// What `rsandbox plan` says of the cell, as JSON.
    plan: String,
}

/// `rsandbox mcp [--at-once N] [--ready N] [GRANTS...]`: serve until the standard input
/// is closed.
pub fn run(args: &[OsString]) -> ExitCode {
    let usage = |message: String| -> ExitCode {
        eprintln!("rsandbox mcp: {message}\n\n{}", crate::usage::USAGE);
        ExitCode::from(2)
    };
    let (at_once, ready, cell_args) = match numbers(args) {
        Ok(found) => found,
        Err(message) => return usage(message),
    };
    let spec = match cell::grants(cell_args) {
        Ok(spec) => spec,
        Err(message) => return usage(message),
    };
    if spec.notice.is_some() {
        return usage(
            "--result is the server's own here: the answer to a tool call is the line about \
             the cell. A record (--record) is the caller's, as it is anywhere"
                .to_string(),
        );
    }
    let exe = match std::env::current_exe() {
        Ok(exe) => exe,
        Err(error) => {
            return usage(format!(
                "cannot say where this program is, to start its cells from it: {error}"
            ));
        }
    };
    let server = match Server::assembled(spec, cell_args.to_vec(), at_once, exe) {
        Ok(server) => Server { ready, ..server },
        Err(error) => {
            // The refusal of a profile is said as the launcher says it, of what would run.
            let said = error.to_string();
            let said = said.replacen("nothing ran.", "nothing is served.", 1);
            return usage(format!("the cell cannot be served: {said}"));
        }
    };
    // The grants may hold what no other process should read, as a variable
    // of the cell's environment does.
    let _ = cell::hide_command_line(b"rsandbox mcp");
    // Once for every launcher, and before there is a thread or a child.
    if server.spec.limits.any() {
        crate::limits::share();
    }
    serve(&Arc::new(server))
}

/// `--at-once N` and `--ready N`, before the grants of the cell if at all, and
/// then those. They come first because an option is not looked for among the
/// grants, where one may be the value of another.
fn numbers(args: &[OsString]) -> Result<(usize, usize, &[OsString]), String> {
    let (mut at_once, mut ready) = (None, None);
    let mut left = args;
    while let Some(first) = left.first() {
        let text = first.to_string_lossy();
        let (name, given) = match text.split_once('=') {
            Some((name, given)) => (name.to_string(), Some(given.to_string())),
            None => (text.to_string(), None),
        };
        let (kept, least, most) = match name.as_str() {
            "--at-once" => (&mut at_once, 1, AT_ONCE_MOST),
            "--ready" => (&mut ready, 0, READY_MOST),
            _ => break,
        };
        let joined = given.is_some();
        let Some(number) =
            given.or_else(|| left.get(1).map(|next| next.to_string_lossy().to_string()))
        else {
            return Err(format!(
                "{name} needs a number, and comes before the grants"
            ));
        };
        let number = number
            .parse::<usize>()
            .ok()
            .filter(|number| (least..=most).contains(number))
            .ok_or_else(|| {
                format!("{name} takes a number from {least} to {most}, not '{number}'")
            })?;
        if kept.replace(number).is_some() {
            return Err(format!("{name} is given twice"));
        }
        left = &left[if joined { 1 } else { 2 }..];
    }
    Ok((at_once.unwrap_or(AT_ONCE), ready.unwrap_or(READY), left))
}

impl Server {
    /// The server for a cell, read from its grants as `rsandbox plan` reads
    /// it: what cannot be built, or what its profile does not let run, is an
    /// error here, before anything is served.
    pub fn assembled(
        spec: Spec,
        cell_args: Vec<OsString>,
        at_once: usize,
        exe: PathBuf,
    ) -> io::Result<Server> {
        let plan = cell::Plan::resolve(&spec)?;
        let (reading, verdict, reason) = posture::judged(&spec, &plan)?;
        if verdict != Verdict::Allow {
            return Err(io::Error::other(
                reading
                    .refusal(verdict, reason.as_deref())
                    .unwrap_or_default(),
            ));
        }
        let answer = posture::from_reading(&spec, reading, verdict, reason);
        let plan = serde_json::to_string_pretty(&answer)
            .map_err(|error| io::Error::other(format!("cannot put the plan in JSON: {error}")))?;
        let instructions = described(&spec);
        let tools = tools(&spec);
        Ok(Server {
            exe,
            cell_args,
            spec,
            at_once,
            ready: 0,
            instructions,
            tools,
            plan,
        })
    }
}

/// What a client is told of the cell, in one paragraph: the policy, in words.
/// The variables of the cell's environment are named by their keys, never by
/// what they hold: a value is for the cell, and is no message to a model.
fn described(spec: &Spec) -> String {
    let mut said = Vec::new();
    for grant in &spec.grants {
        let path = grant.source.display();
        let place = match &grant.target {
            Some(target) if target != &grant.source => {
                format!("{path}, as {} inside the cell", target.display())
            }
            _ => path.to_string(),
        };
        said.push(format!(
            "{} {place}",
            if grant.writable {
                "it may change"
            } else {
                "it may read"
            }
        ));
    }
    if !spec.tmpfs.is_empty() {
        let places: Vec<String> = spec
            .tmpfs
            .iter()
            .map(|dir| dir.display().to_string())
            .collect();
        said.push(format!("{} of the cell's own, empty", listed(&places)));
    }
    if !spec.env.is_empty() {
        let keys: Vec<String> = spec.env.iter().map(|(key, _)| key.clone()).collect();
        said.push(format!(
            "its environment holds {}, and nothing else",
            listed(&keys)
        ));
    }
    said.push(if spec.dev {
        "it has the device files a program needs, and no others".to_string()
    } else {
        "it has no device files".to_string()
    });
    for group in &spec.calls {
        said.push(
            match group {
                Group::Debug => "its programs may trace each other, as gdb and strace do",
                Group::Aio => "its programs may read and write through libaio",
                Group::Numa => "its programs may place their memory on the machine's nodes",
            }
            .to_string(),
        );
    }
    said.push(match (&spec.network, &spec.reach) {
        (None, None) => "it has no network but its own loopback".to_string(),
        (None, Some(rules)) => format!(
            "it reaches {} through a gate, the proxy its environment names, and no other \
             place; a rule without a port is ports 80 and 443",
            listed(&rules.said())
        ),
        (Some(network), _) => {
            let mut grants = Vec::new();
            if network.any_port {
                grants.push("any TCP port may be reached".to_string());
            } else if !network.connect.is_empty() {
                grants.push(format!(
                    "TCP ports {} may be reached",
                    ports(&network.connect)
                ));
            }
            if !network.listen.is_empty() {
                grants.push(format!(
                    "it may listen on TCP ports {}",
                    ports(&network.listen)
                ));
            }
            if network.udp {
                grants.push("it may send UDP to any port".to_string());
            }
            if grants.is_empty() {
                "it shares the host's network with nothing granted in it".to_string()
            } else {
                format!("it shares the host's network, where {}", grants.join("; "))
            }
        }
    });
    if let Some(engagement) = &spec.engagement {
        let engagement = engagement.stated();
        said.push(format!(
            "it is held to the engagement '{}', which ends at {}, and what that puts out of \
             scope is refused",
            engagement.name, engagement.not_after
        ));
    }
    said.push(format!("a command starts in {}", spec.cwd.display()));
    said.push(match spec.time_limit {
        Some(seconds) => format!("and may live {seconds} seconds at the most"),
        None => "with no limit on time unless the call asks for one".to_string(),
    });
    format!(
        "Commands run in a cell that holds only what was granted: {}. Nothing a tool \
         call names can widen it.",
        said.join("; ")
    )
}

/// A list as a sentence reads it: `a, b and c`.
fn listed(parts: &[String]) -> String {
    match parts {
        [] => String::new(),
        [one] => one.clone(),
        [all @ .., last] => format!("{} and {last}", all.join(", ")),
    }
}

/// Ports as a list reads them: runs spelled out as ranges.
fn ports(ports: &[u16]) -> String {
    let mut said = Vec::new();
    let mut index = 0;
    while let Some(first) = ports.get(index) {
        let mut last = index;
        while ports.get(last + 1) == Some(&(ports[last] + 1)) {
            last += 1;
        }
        said.push(if first == &ports[last] {
            first.to_string()
        } else {
            format!("{}-{}", first, ports[last])
        });
        index = last + 1;
    }
    said.join(",")
}

/// The three tools, in an order that never changes.
fn tools(spec: &Spec) -> Value {
    let mut tools = json!([
        {
            "name": "run",
            "title": "Run a command in the cell",
            "description": format!(
                "Run a program inside the cell, and return its output with one line about \
                 how it went. {} `command` is the program and its arguments, with no shell \
                 unless the program is one: give [\"sh\", \"-c\", \"...\"] for a shell \
                 command. The standard input is closed. Each output stream is returned up \
                 to its last {} bytes. The result is one object of JSON: `ended` (exit, \
                 signal, stopped, killed, time-limit or failed), `code`, `error` where the \
                 cell could not be built or its profile refused it, the cell's own id \
                 `cell`, `stdout`, `stderr`, and how many bytes of each were cut.",
                described(spec),
                KEPT_OF_A_STREAM
            ),
            "inputSchema": {
                "type": "object",
                "additionalProperties": false,
                "properties": {
                    "command": {
                        "type": "array",
                        "items": { "type": "string", "minLength": 1 },
                        "minItems": 1,
                        "description": "The program and its arguments, the program first"
                    },
                    "time": {
                        "type": "integer",
                        "minimum": 1,
                        "description": "The longest the cell may live, in seconds. It can only make the server's own limit smaller"
                    },
                    "cwd": {
                        "type": "string",
                        "pattern": "^/",
                        "description": "Where the command starts: an absolute path, inside the cell"
                    }
                },
                "required": ["command"]
            },
            "annotations": {
                "readOnlyHint": false,
                "openWorldHint": spec.network.is_some() || spec.reach.is_some()
            }
        },
        {
            "name": "plan",
            "title": "What the cell could do",
            "description": "Say, before anything runs, what a cell with this server's grants could change, and what it could reach that looks like a credential. Nothing is built.",
            "inputSchema": { "type": "object", "additionalProperties": false },
            "annotations": { "readOnlyHint": true, "openWorldHint": false }
        },
        {
            "name": "doctor",
            "title": "What this kernel allows",
            "description": "Report what this Linux kernel allows a confined process to do, and how many cells this machine can hold at once.",
            "inputSchema": { "type": "object", "additionalProperties": false },
            "annotations": { "readOnlyHint": true, "openWorldHint": false }
        }
    ]);
    if let Some(seconds) = spec.time_limit {
        tools[0]["inputSchema"]["properties"]["time"]["maximum"] = json!(seconds);
    }
    tools
}

/// Which protocol a request is in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Era {
    Modern,
    Legacy,
}

/// What a `run` call names.
#[derive(Debug)]
pub struct RunArgs {
    command: Vec<String>,
    time: Option<u32>,
    cwd: Option<String>,
}

/// One `run` call, waiting for a cell or in one.
#[derive(Debug)]
pub struct Run {
    id: Value,
    args: RunArgs,
    era: Era,
}

/// What a thread takes to do.
#[derive(Debug)]
pub enum Job {
    Cell(Run),
    Doctor { id: Value, era: Era },
}

impl Job {
    fn id(&self) -> &Value {
        match self {
            Job::Cell(run) => &run.id,
            Job::Doctor { id, .. } => id,
        }
    }

    /// The protocol the answer is to be in.
    pub fn era(&self) -> Era {
        match self {
            Job::Cell(run) => run.era,
            Job::Doctor { era, .. } => *era,
        }
    }
}

/// What one message of the client leads to.
#[derive(Debug)]
pub enum Next {
    /// Nothing is said: a notification that asks for nothing, or a response.
    Nothing,
    /// One message to write at once.
    Now(Value),
    /// A request asked to stop.
    Stop(Option<Value>),
    /// Work for a thread; its answer comes when it is done.
    Job(Job),
}

/// What the threads share: the one writer, and the state of the work.
struct Shared {
    out: Mutex<io::Stdout>,
    state: Mutex<State>,
    woke: Condvar,
    /// A launcher that waited was called, or the client is gone: for the one
    /// that keeps launchers ready. It has a condition of its own because a
    /// new job wakes one of those that wait on `woke`, and that must be one
    /// that takes jobs.
    called: Condvar,
}

/// The work, as the threads see it.
#[derive(Default)]
struct State {
    /// The jobs waiting for a thread.
    pending: VecDeque<Job>,
    /// Every cell taken by a thread and not done: the id of its request, and
    /// the process of its launcher, or [`NO_PROCESS`]. A launcher is not waited
    /// for while its number is here, so with this held it is signaled safely.
    active: Vec<(String, i32)>,
    /// The requests asked to stop while they wait or run.
    cancelled: HashSet<String>,
    /// The threads taken a job and not done with it.
    working: usize,
    /// The launchers that wait for a call, the oldest first.
    ready: VecDeque<Launcher>,
    /// The client is gone: nothing more is taken, and every cell is ended.
    stopping: bool,
}

/// In place of the number of a launcher that is not there: it has not started,
/// or it has ended.
const NO_PROCESS: i32 = 0;

/// A launcher that was not called yet: its process, and where it is called on
/// and answers. Letting go of the second without a call has it end its cell
/// and leave.
#[derive(Debug)]
struct Launcher {
    child: Child,
    channel: OwnedFd,
}

/// Start a launcher: one that builds its cell `early` and is called when that
/// is wanted, or one that is called right away. It ends with the thread that
/// calls this.
fn launcher(server: &Server, early: bool) -> io::Result<Launcher> {
    let (channel, theirs) = sys::gate::pair()?;
    let mut command = Command::new(&server.exe);
    command
        .arg(if early { "__ready" } else { "__called" })
        .args(&server.cell_args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    // The call goes and the line about the cell comes on a descriptor of the
    // server's own, and nothing of either goes to the command's streams.
    // Neither do the arguments of the call: no table of processes has them.
    sys::give_descriptor(&mut command, theirs, ahead::CALLED_ON)?;
    sys::ends_with_this_thread(&mut command)?;
    let child = command.spawn()?;
    // With the command gone its end of the pair closes here too: the line
    // ends when the launcher has written it and gone.
    drop(command);
    Ok(Launcher { child, channel })
}

/// A launcher to call now: one that waits, where one does and is alive, or a
/// new one.
fn a_launcher(server: &Server, shared: &Shared) -> io::Result<Launcher> {
    loop {
        let waits = held(&shared.state).ready.pop_front();
        let Some(mut waits) = waits else {
            return launcher(server, false);
        };
        if matches!(waits.child.try_wait(), Ok(None)) {
            return Ok(waits);
        }
        end_now(waits);
    }
}

/// One thread's work: keep launchers ready, until the client is gone. They
/// end with this thread, so it is the last to go.
fn keep_ready(server: &Server, shared: &Shared) {
    loop {
        {
            let mut state = held(&shared.state);
            while !state.stopping && state.ready.len() >= server.ready {
                state = shared
                    .called
                    .wait(state)
                    .unwrap_or_else(PoisonError::into_inner);
            }
            if state.stopping {
                break;
            }
        }
        match launcher(server, true) {
            Ok(one) => held(&shared.state).ready.push_back(one),
            // A call says why none can be started, if that is still so then.
            Err(_) => {
                let state = held(&shared.state);
                if !state.stopping {
                    drop(shared.called.wait_timeout(state, TRIED_AGAIN_AFTER));
                }
            }
        }
    }
    // Each is asked to stop, and ends its cell; one that does not is made to.
    let mut unused = std::mem::take(&mut held(&shared.state).ready);
    for one in &unused {
        if let Ok(process) = i32::try_from(one.child.id()) {
            let _ = sys::signal::send_to(process, sys::SIGTERM);
        }
    }
    let deadline = Instant::now() + GIVEN_TO_END;
    while !unused.is_empty() && Instant::now() < deadline {
        unused.retain_mut(|one| matches!(one.child.try_wait(), Ok(None)));
        thread::sleep(Duration::from_millis(1));
    }
    unused.into_iter().for_each(end_now);
    // Those that were called end with this thread too, and are given the time
    // the server gives them.
    while !gone(&shared.state) {
        thread::sleep(Duration::from_millis(5));
    }
}

fn held<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Read the standard input to its end, answering as asked; then end every
/// cell, and end when none is left.
fn serve(server: &Arc<Server>) -> ExitCode {
    let shared = Arc::new(Shared {
        out: Mutex::new(io::stdout()),
        state: Mutex::new(State::default()),
        woke: Condvar::new(),
        called: Condvar::new(),
    });
    let mut threads: Vec<thread::JoinHandle<()>> = (0..server.at_once)
        .map(|_| {
            let shared = Arc::clone(&shared);
            let server = Arc::clone(server);
            thread::spawn(move || work(&server, &shared))
        })
        .collect();
    if server.ready > 0 {
        let shared = Arc::clone(&shared);
        let server = Arc::clone(server);
        threads.push(thread::spawn(move || keep_ready(&server, &shared)));
    }
    let stdin = io::stdin();
    let mut lines = Lines::new(stdin.lock());
    while let Some(line) = lines.next() {
        let line = match line {
            Ok(line) => line,
            Err(why) => {
                send(
                    &shared.out,
                    &said_error(&Value::Null, INVALID_REQUEST, why.to_string(), None),
                );
                continue;
            }
        };
        match interpret(server, &line) {
            Next::Nothing => {}
            Next::Now(message) => send(&shared.out, &message),
            Next::Stop(request) => cancel(&shared, request.as_ref()),
            Next::Job(job) => {
                if let Some(refusal) = enqueue(&shared, job) {
                    send(&shared.out, &refusal);
                }
            }
        }
    }
    // The client closed its end, or can no longer be read. Every cell is
    // ended, as two requests to stop a launcher end one, and nothing more is
    // said; the server ends once no job is left.
    {
        let mut state = held(&shared.state);
        state.stopping = true;
        state.pending.clear();
        let taken: Vec<String> = state.active.iter().map(|(id, _)| id.clone()).collect();
        state.cancelled.extend(taken);
        for (key, process) in &state.active {
            end(&shared, key.clone(), *process);
        }
    }
    shared.woke.notify_all();
    shared.called.notify_all();
    let deadline = Instant::now() + GIVEN_TO_END;
    loop {
        if gone(&shared.state) {
            break;
        }
        thread::sleep(Duration::from_millis(10));
        let state = held(&shared.state);
        if state.active.is_empty() && state.working == 0 {
            break;
        }
        if Instant::now() > deadline {
            // A launcher that did not end is made to.
            for (_, process) in &state.active {
                if *process != NO_PROCESS {
                    let _ = sys::signal::send_to(*process, sys::SIGKILL);
                }
            }
            break;
        }
    }
    for thread in threads {
        let _ = thread.join();
    }
    ExitCode::SUCCESS
}

/// Whether no job is left: no cell, and no thread taken one.
fn gone(state: &Mutex<State>) -> bool {
    let state = held(state);
    state.active.is_empty() && state.working == 0
}

/// Read one message of the client. Nothing here waits: what takes time is
/// left to a thread, and what comes back is one message.
pub fn interpret(server: &Server, line: &[u8]) -> Next {
    let message: Value = match serde_json::from_slice(line) {
        Ok(message) => message,
        Err(error) => {
            return Next::Now(said_error(
                &Value::Null,
                PARSE_ERROR,
                format!("not one message of JSON on one line: {error}"),
                None,
            ));
        }
    };
    let Value::Object(fields) = &message else {
        return Next::Now(said_error(
            &Value::Null,
            INVALID_REQUEST,
            "a message is one object".to_string(),
            None,
        ));
    };
    let Some(method) = fields.get("method").and_then(Value::as_str) else {
        // A response has no method, and a client writes none: nothing is said of it.
        return Next::Nothing;
    };
    let params = fields.get("params");
    let Some(id) = fields.get("id") else {
        // A notification is answered by nothing. One asks that a request stop.
        if method == "notifications/cancelled" {
            return Next::Stop(params.and_then(|params| params.get("requestId")).cloned());
        }
        return Next::Nothing;
    };
    if id.is_null() || !(id.is_string() || id.is_number()) {
        return Next::Now(said_error(
            &Value::Null,
            INVALID_REQUEST,
            "the id of a request is a string or a number".to_string(),
            None,
        ));
    }
    let era = match era_of(method, params) {
        Ok(era) => era,
        Err((code, message, data)) => {
            return Next::Now(said_error(id, code, message, data));
        }
    };
    let now = |result: Value| Next::Now(answered(id, era, result));
    match (method, era) {
        ("initialize", _) => now(json!({
            "protocolVersion": legacy_version(params),
            "capabilities": { "tools": { "listChanged": false } },
            "serverInfo": info(),
            "instructions": server.instructions,
        })),
        // A method of the newest revision is no method where the earlier ones
        // are spoken: what it adds is served to a client of it, and to no
        // other.
        ("server/discover", Era::Modern) => now(json!({
            "supportedVersions": spoken(),
            "capabilities": { "tools": {} },
            "instructions": server.instructions,
            "ttlMs": TOOLS_FRESH_FOR_MS,
            "cacheScope": "private",
        })),
        ("ping", Era::Legacy) => now(json!({})),
        ("ping", Era::Modern) => Next::Now(said_error(
            id,
            METHOD_NOT_FOUND,
            "Unknown method: ping".to_string(),
            None,
        )),
        ("tools/list", _) => {
            let mut result = json!({ "tools": server.tools });
            if era == Era::Modern {
                result["ttlMs"] = json!(TOOLS_FRESH_FOR_MS);
                result["cacheScope"] = json!("private");
            }
            now(result)
        }
        ("tools/call", _) => tools_call(server, id, era, params),
        (other, _) => Next::Now(said_error(
            id,
            METHOD_NOT_FOUND,
            format!("Unknown method: {other}"),
            None,
        )),
    }
}

/// Every revision spoken, newest first.
fn spoken() -> Vec<&'static str> {
    MODERN.iter().chain(LEGACY.iter()).copied().collect()
}

/// A `tools/call`: what is read at once is answered at once, and what takes
/// time is left to a thread.
fn tools_call(server: &Server, id: &Value, era: Era, params: Option<&Value>) -> Next {
    let invalid = |why: String| Next::Now(said_error(id, INVALID_PARAMS, why, None));
    let Some(params) = params.and_then(Value::as_object) else {
        return invalid("tools/call takes parameters, as one object".to_string());
    };
    match params.get("name").and_then(Value::as_str) {
        Some("plan") => Next::Now(done(id, era, &server.plan, false)),
        Some("doctor") => Next::Job(Job::Doctor {
            id: id.clone(),
            era,
        }),
        Some("run") => match run_args(server, params.get("arguments")) {
            Ok(args) => Next::Job(Job::Cell(Run {
                id: id.clone(),
                args,
                era,
            })),
            Err(why) => invalid(format!("Invalid arguments for tool run: {why}")),
        },
        Some(other) => invalid(format!("Unknown tool: {other}")),
        None => invalid("tools/call names no tool".to_string()),
    }
}

/// Which protocol a request is in, from its `_meta`: an error where the
/// version is not spoken, or a field the protocol needs is not there.
fn era_of(method: &str, params: Option<&Value>) -> Result<Era, (i64, String, Option<Value>)> {
    if method == "initialize" {
        return Ok(Era::Legacy);
    }
    let meta = params.and_then(|params| params.get("_meta"));
    let Some(version) = meta.and_then(|meta| meta.get(VERSION)) else {
        return Ok(Era::Legacy);
    };
    let modern = version
        .as_str()
        .is_some_and(|version| MODERN.contains(&version));
    if !modern {
        return Err((
            UNSUPPORTED_VERSION,
            "Unsupported protocol version".to_string(),
            Some(json!({
                "supported": spoken(),
                "requested": version.as_str().map_or_else(|| version.to_string(), str::to_string),
            })),
        ));
    }
    if !meta.is_some_and(|meta| meta.get(CLIENT_CAPABILITIES).is_some_and(Value::is_object)) {
        return Err((
            INVALID_PARAMS,
            format!("a request of {method} carries no `{CLIENT_CAPABILITIES}` in `_meta`"),
            None,
        ));
    }
    Ok(Era::Modern)
}

/// The revision an `initialize` is answered with: the one asked for, where it
/// is one of the earlier revisions, and the newest of them otherwise.
fn legacy_version(params: Option<&Value>) -> &'static str {
    match params.and_then(|params| params.get("protocolVersion")) {
        Some(Value::String(asked)) => LEGACY
            .iter()
            .copied()
            .find(|known| *known == asked.as_str())
            .unwrap_or(LEGACY[0]),
        _ => LEGACY[0],
    }
}

fn info() -> Value {
    json!({ "name": "rsandbox", "version": env!("CARGO_PKG_VERSION") })
}

/// A result as its protocol has it.
fn answered(id: &Value, era: Era, mut result: Value) -> Value {
    if era == Era::Modern {
        result["resultType"] = json!("complete");
        result["_meta"] = json!({ SERVER_INFO: info() });
    }
    json!({ "jsonrpc": "2.0", "id": id, "result": result })
}

/// The answer to a tool call: its text, and whether it went wrong.
fn done(id: &Value, era: Era, text: &str, went_wrong: bool) -> Value {
    answered(
        id,
        era,
        json!({
            "content": [{ "type": "text", "text": text }],
            "isError": went_wrong,
        }),
    )
}

fn said_error(id: &Value, code: i64, message: String, data: Option<Value>) -> Value {
    let mut error = json!({ "code": code, "message": message });
    if let Some(data) = data {
        error["data"] = data;
    }
    json!({ "jsonrpc": "2.0", "id": id, "error": error })
}

/// One message, on one line, whole: the lock is held until the last byte.
fn send(out: &Mutex<io::Stdout>, message: &Value) {
    let mut out = held(out);
    // Every string in it is escaped, so the message holds no newline.
    if let Ok(text) = serde_json::to_string(message) {
        let _ = writeln!(out, "{text}");
        let _ = out.flush();
    }
}

/// What a `run` call names, checked against what the server allows: a tool
/// call makes a limit smaller and names nothing else.
fn run_args(server: &Server, arguments: Option<&Value>) -> Result<RunArgs, String> {
    let fields = match arguments {
        None => serde_json::Map::new(),
        Some(Value::Object(fields)) => fields.clone(),
        Some(_) => return Err("'arguments' is one object".to_string()),
    };
    for key in fields.keys() {
        if !["command", "time", "cwd"].contains(&key.as_str()) {
            return Err(format!(
                "'{key}' is not an argument of run. A call names a command, a time and a \
                 directory; the cell is fixed by the server"
            ));
        }
    }
    let Some(Value::Array(parts)) = fields.get("command") else {
        return Err(
            "'command' is needed, as an array of strings: the program and its arguments, the \
             program first"
                .to_string(),
        );
    };
    if parts.is_empty() {
        return Err("'command' is empty: name the program".to_string());
    }
    let mut command = Vec::with_capacity(parts.len());
    for part in parts {
        let Value::String(part) = part else {
            return Err("every part of 'command' is a string".to_string());
        };
        if part.is_empty() {
            return Err("a part of 'command' is empty".to_string());
        }
        if part.contains('\0') {
            return Err(
                "a part of 'command' holds a null byte, which no program can be given".to_string(),
            );
        }
        command.push(part.clone());
    }
    let time = match fields.get("time") {
        None => None,
        Some(Value::Number(seconds)) => {
            let seconds = seconds
                .as_u64()
                .and_then(|seconds| u32::try_from(seconds).ok())
                .filter(|seconds| *seconds >= 1)
                .ok_or("'time' is a whole number of seconds from 1")?;
            if let Some(most) = server.spec.time_limit {
                if seconds > most {
                    return Err(format!(
                        "'time' is at most {most}, the limit of this server's cell"
                    ));
                }
            }
            Some(seconds)
        }
        Some(_) => return Err("'time' is a whole number of seconds from 1".to_string()),
    };
    let cwd = match fields.get("cwd") {
        None => None,
        Some(Value::String(dir)) if dir.starts_with('/') && !dir.contains('\0') => {
            Some(dir.clone())
        }
        Some(_) => return Err("'cwd' is an absolute path, inside the cell".to_string()),
    };
    Ok(RunArgs { command, time, cwd })
}

/// Put a job with those waiting. `Some(message)` when none is taken: the
/// message says so, to the one who asked.
fn enqueue(shared: &Shared, job: Job) -> Option<Value> {
    let mut state = held(&shared.state);
    if state.stopping {
        return None;
    }
    if state.pending.len() >= WAITING {
        let said = format!(
            "too much is waiting: {WAITING} calls are ahead of this one, which is the most. \
             Ask again when one has ended"
        );
        return Some(done(job.id(), job.era(), &said, true));
    }
    state.pending.push_back(job);
    drop(state);
    shared.woke.notify_one();
    None
}

/// Take the next job, waiting for one; `None` once the client is gone and
/// nothing is left.
fn take_job(shared: &Shared) -> Option<Job> {
    let mut state = held(&shared.state);
    loop {
        if let Some(job) = state.pending.pop_front() {
            state.working += 1;
            if let Job::Cell(run) = &job {
                // Named from here, so that a request to stop it is found
                // before its launcher is.
                state.active.push((run.id.to_string(), NO_PROCESS));
            }
            return Some(job);
        }
        if state.stopping {
            return None;
        }
        state = shared
            .woke
            .wait(state)
            .unwrap_or_else(PoisonError::into_inner);
    }
}

/// Whether nothing more is to be said of a request: the client is gone, or
/// the request was asked to stop.
fn quiet(shared: &Shared, id: &Value) -> bool {
    let state = held(&shared.state);
    state.stopping || state.cancelled.contains(&id.to_string())
}

/// A request asked to stop: its cell is asked to stop, if it has one, and
/// nothing more is said of it.
fn cancel(shared: &Arc<Shared>, request: Option<&Value>) {
    let Some(request) = request else {
        return;
    };
    let key = request.to_string();
    let mut state = held(&shared.state);
    let known = state.pending.iter().any(|job| job.id() == request)
        || state.active.iter().any(|(id, _)| id == &key);
    if !known {
        return;
    }
    for (_, process) in state.active.iter().filter(|(id, _)| id == &key) {
        end(shared, key.clone(), *process);
    }
    state.cancelled.insert(key);
    state.pending.retain(|job| job.id() != request);
}

/// How long a command has to end by itself once its call is asked to stop:
/// long enough for the launcher to tell the second request from the first.
const TO_END_BY_ITSELF: Duration = crate::cell::SAME_REQUEST.saturating_mul(2);

/// Ask a launcher to end its cell, and to end it now where the command has
/// not ended a moment later: a second request makes the first final. It is
/// asked for as long as it is there: on a machine with no time for it, two
/// requests that come before it runs again are one to it. The server does not
/// wait for any of that, and nothing is asked of a launcher that is no longer
/// there, whose number another process may have. Where no thread can be had
/// for it, the command has the launcher's own grace.
fn end(shared: &Arc<Shared>, key: String, process: i32) {
    if process == NO_PROCESS {
        return;
    }
    let _ = sys::signal::send_to(process, sys::SIGTERM);
    let shared = Arc::clone(shared);
    let _ = thread::Builder::new().spawn(move || {
        let asked = (key, process);
        loop {
            thread::sleep(TO_END_BY_ITSELF);
            // Held while it is asked: the number is taken off the list before
            // the launcher is waited for.
            let state = held(&shared.state);
            if !state.active.contains(&asked) {
                return;
            }
            let _ = sys::signal::send_to(process, sys::SIGTERM);
        }
    });
}

/// One thread's work: cells and reports, until the client is gone.
fn work(server: &Server, shared: &Arc<Shared>) {
    while let Some(job) = take_job(shared) {
        match &job {
            Job::Cell(run) => {
                if let Some(answer) = one_cell(server, shared, run) {
                    send(&shared.out, &answer);
                }
            }
            Job::Doctor { id, era } => {
                let (text, went_wrong) = doctor(server);
                if !quiet(shared, id) {
                    send(&shared.out, &done(id, *era, &text, went_wrong));
                }
            }
        }
        held(&shared.state).working -= 1;
        shared.woke.notify_all();
    }
}

/// What `rsandbox doctor --json` says, from a process of its own.
fn doctor(server: &Server) -> (String, bool) {
    let said = |error: io::Error| (format!("cannot start the doctor: {error}"), true);
    let output = Command::new(&server.exe)
        .args(["doctor", "--json"])
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output();
    match output {
        Ok(output) if output.status.success() => {
            let text = String::from_utf8_lossy(&output.stdout)
                .trim_end()
                .to_string();
            (text, false)
        }
        Ok(output) => (
            format!(
                "the doctor ended with {} and said: {}",
                output.status,
                String::from_utf8_lossy(&output.stdout).trim()
            ),
            true,
        ),
        Err(error) => said(error),
    }
}

/// What came of one launcher that was given a call.
struct Came {
    said: Said,
    ended: io::Result<std::process::ExitStatus>,
    stdout: (Vec<u8>, u64),
    stderr: (Vec<u8>, u64),
}

/// Give `call` to `launcher`, and wait until it has ended.
fn came_of(shared: &Arc<Shared>, run: &Run, launcher: Launcher, call: &[u8]) -> Came {
    let Launcher { mut child, channel } = launcher;
    // What cannot be given is not taken, and the launcher says so by its end.
    let given = ahead::give(&channel, call);
    // The next is made ready now, and not while this one was being called.
    shared.called.notify_all();
    if given.is_err() {
        let _ = child.kill();
    }
    let key = run.id.to_string();
    let process = i32::try_from(child.id()).unwrap_or(i32::MAX);
    {
        let mut state = held(&shared.state);
        if let Some((_, there)) = state.active.iter_mut().find(|(id, _)| id == &key) {
            *there = process;
        }
    }
    if quiet(shared, &run.id) {
        end(shared, key.clone(), process);
    }
    let out = child
        .stdout
        .take()
        .map(|mut stream| thread::spawn(move || tail_of(&mut stream)));
    let err = child
        .stderr
        .take()
        .map(|mut stream| thread::spawn(move || tail_of(&mut stream)));
    // Read to its end before the launcher is waited for: a line longer than
    // the channel holds is written only as it is read.
    let said = said_by(channel);
    {
        // Its number may be another process's as soon as it is waited for.
        let mut state = held(&shared.state);
        if let Some((_, there)) = state.active.iter_mut().find(|(id, _)| id == &key) {
            *there = NO_PROCESS;
        }
    }
    let ended = child.wait();
    Came {
        said,
        ended,
        stdout: joined(out),
        stderr: joined(err),
    }
}

/// Run the cell of one `run` call, and answer it: nothing, where its request
/// was asked to stop meanwhile, or the client is gone.
fn one_cell(server: &Server, shared: &Arc<Shared>, run: &Run) -> Option<Value> {
    if quiet(shared, &run.id) {
        return None;
    }
    let not_started =
        |error: io::Error| finished(shared, run, format!("cannot start the cell: {error}"), true);
    let call = match called(run) {
        Ok(call) => call,
        Err(error) => return not_started(error),
    };
    let mut came = match a_launcher(server, shared) {
        Ok(one) => came_of(shared, run, one, &call),
        Err(error) => return not_started(error),
    };
    if !came.said.taken && !quiet(shared, &run.id) {
        // It was ending while it waited, and did not hear the call, or not
        // the whole of it. So nothing ran: another is called, once.
        crate::limits::forget(&came.said.cell);
        came = match launcher(server, false) {
            Ok(one) => came_of(shared, run, one, &call),
            Err(error) => return not_started(error),
        };
    }
    let Came {
        said: Said { cell, line, .. },
        ended,
        stdout,
        stderr,
    } = came;
    let mut result = match serde_json::from_str::<Value>(&line) {
        Ok(result @ Value::Object(_)) => result,
        _ => {
            // Whatever ended the launcher kept it from clearing up as well.
            crate::limits::forget(&cell);
            json!({
                "ended": "failed",
                "error": format!(
                    "the launcher ended with no line about the cell: {}",
                    match ended {
                        Ok(status) => status.to_string(),
                        Err(error) => error.to_string(),
                    }
                ),
            })
        }
    };
    result["stdout"] = json!(String::from_utf8_lossy(&stdout.0));
    result["stderr"] = json!(String::from_utf8_lossy(&stderr.0));
    result["stdout_cut"] = json!(stdout.1);
    result["stderr_cut"] = json!(stderr.1);
    let went_wrong = result["ended"] != "exit" || result["code"] != 0;
    let text = serde_json::to_string_pretty(&result)
        .unwrap_or_else(|error| format!("cannot put the line about the cell in JSON: {error}"));
    finished(shared, run, text, went_wrong)
}

/// What a call says to a launcher: the options it adds to the grants, and
/// the command.
pub fn called(run: &Run) -> io::Result<Vec<u8>> {
    let mut words = Vec::new();
    if let Some(seconds) = run.args.time {
        words.extend(["--time".to_string(), seconds.to_string()]);
    }
    if let Some(dir) = &run.args.cwd {
        words.extend(["--cwd".to_string(), dir.clone()]);
    }
    words.extend([
        "--result".to_string(),
        ahead::CALLED_ON.to_string(),
        "--".to_string(),
    ]);
    ahead::order(words.iter().chain(&run.args.command).map(OsStr::new))
}

/// End a launcher that could not be called, wait for it, and remove what it
/// left.
fn end_now(launcher: Launcher) {
    let Launcher { mut child, channel } = launcher;
    let _ = child.kill();
    let _ = child.wait();
    crate::limits::forget(&said_by(channel).cell);
}

/// What a launcher said on its channel.
struct Said {
    /// The id of its cell, empty where it did not come to say it.
    cell: String,
    /// It heard the whole of a call, and may have run its command.
    taken: bool,
    /// The line about the cell, empty where it was kept from writing one.
    line: String,
}

/// Read what a launcher says, to its end.
fn said_by(channel: OwnedFd) -> Said {
    let mut said = Vec::new();
    let _ = File::from(channel).read_to_end(&mut said);
    let said = String::from_utf8_lossy(&said);
    let (cell, rest) = said.split_once('\n').unwrap_or_default();
    // A mark that was cut short is one too: it is made once a call is heard.
    let (taken, line) = rest.split_once('\n').unwrap_or((rest, ""));
    Said {
        cell: cell.to_string(),
        taken: !taken.is_empty() && ahead::TAKEN.starts_with(taken),
        line: line.trim().to_string(),
    }
}

/// The answer to a `run` call, or nothing where nothing more is to be said.
fn finished(shared: &Shared, run: &Run, text: String, went_wrong: bool) -> Option<Value> {
    let key = run.id.to_string();
    let quiet = {
        let mut state = held(&shared.state);
        state.active.retain(|(id, _)| id != &key);
        state.stopping || state.cancelled.remove(&key)
    };
    (!quiet).then(|| done(&run.id, run.era, &text, went_wrong))
}

/// The end of a stream, to [`KEPT_OF_A_STREAM`] bytes, and how many bytes
/// came before what is kept. A stream that fails to be read ends there.
fn tail_of<R: Read>(reader: &mut R) -> (Vec<u8>, u64) {
    let mut tail = Vec::new();
    let mut before = 0u64;
    let mut buffer = [0u8; 16 * 1024];
    while let Ok(read) = reader.read(&mut buffer) {
        if read == 0 {
            break;
        }
        // Keep the end: what does not fit pushes what came before out.
        let excess = (tail.len() + read).saturating_sub(KEPT_OF_A_STREAM);
        let from_tail = excess.min(tail.len());
        tail.drain(..from_tail);
        tail.extend_from_slice(&buffer[excess - from_tail..read]);
        before += excess as u64;
    }
    (tail, before)
}

fn joined(reader: Option<thread::JoinHandle<(Vec<u8>, u64)>>) -> (Vec<u8>, u64) {
    reader
        .and_then(|reader| reader.join().ok())
        .unwrap_or_default()
}

/// The lines of a stream, each no longer than [`LONGEST_MESSAGE`].
struct Lines<R> {
    inner: BufReader<R>,
    held: Vec<u8>,
}

impl<R: Read> Lines<R> {
    fn new(inner: R) -> Self {
        Self {
            inner: BufReader::new(inner),
            held: Vec::new(),
        }
    }

    /// The next line, without its end; `None` at the end of the stream. A
    /// line too long to be read is `Err`, and is skipped to its end. A line
    /// with nothing in it is no message, and is not one.
    fn next(&mut self) -> Option<io::Result<Vec<u8>>> {
        loop {
            let read = (&mut self.inner)
                .take(LONGEST_MESSAGE as u64 + 3)
                .read_until(b'\n', &mut self.held)
                .ok()?;
            if read == 0 {
                return None;
            }
            let mut line = std::mem::take(&mut self.held);
            let ended = line.last() == Some(&b'\n');
            if ended {
                line.pop();
            }
            if line.last() == Some(&b'\r') {
                line.pop();
            }
            let longer_still = read == LONGEST_MESSAGE + 3 && !ended;
            if line.iter().all(|byte| byte.is_ascii_whitespace()) {
                continue;
            }
            if line.len() > LONGEST_MESSAGE || longer_still {
                // Too long by what was read, or by what is still to come: the
                // rest of it is dropped with it.
                let mut sink = Vec::new();
                while longer_still
                    && self
                        .inner
                        .read_until(b'\n', &mut sink)
                        .is_ok_and(|read| read > 0)
                {
                    if sink.last() == Some(&b'\n') {
                        break;
                    }
                    sink.clear();
                }
                return Some(Err(io::Error::other(format!(
                    "a message longer than {LONGEST_MESSAGE} bytes was not read"
                ))));
            }
            return Some(Ok(line));
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    fn served(grants: &[&str]) -> Server {
        let args: Vec<OsString> = grants.iter().map(OsString::from).collect();
        let spec = cell::grants(&args).unwrap();
        Server::assembled(spec, Vec::new(), AT_ONCE, PathBuf::new()).unwrap()
    }

    /// What the server says to a message, as text.
    fn said(server: &Server, message: &Value) -> String {
        let next = interpret(server, &serde_json::to_vec(message).unwrap());
        match next {
            Next::Now(message) => message.to_string(),
            other => format!("{other:?}"),
        }
    }

    /// What the server says to a `tools/call`.
    fn called(server: &Server, name: &str, arguments: Value) -> String {
        said(
            server,
            &json!({
                "jsonrpc": "2.0", "id": 1, "method": "tools/call",
                "params": { "name": name, "arguments": arguments }
            }),
        )
    }

    #[test]
    fn a_run_call_names_a_command_and_makes_limits_smaller() {
        let server = served(&["--time", "30", "--tmpfs", "/tmp"]);
        let next = interpret(
            &server,
            &serde_json::to_vec(&json!({
                "jsonrpc": "2.0", "id": "a", "method": "tools/call",
                "params": { "name": "run", "arguments": {
                    "command": ["sh", "-c", "true"], "time": 5, "cwd": "/tmp" } }
            }))
            .unwrap(),
        );
        let Next::Job(Job::Cell(run)) = next else {
            panic!("{next:?}");
        };
        assert_eq!(run.id, "a");
        assert_eq!(run.era, Era::Legacy);
        assert_eq!(run.args.command, ["sh", "-c", "true"]);
        assert_eq!(run.args.time, Some(5));
        assert_eq!(run.args.cwd.as_deref(), Some("/tmp"));

        // What is not a command, a time and a directory is refused, each by name.
        for (arguments, why) in [
            (json!({ "time": 5 }), "'command' is needed"),
            (json!({ "command": "sh" }), "array of strings"),
            (json!({ "command": [] }), "'command' is empty"),
            (json!({ "command": ["sh", 1] }), "is a string"),
            (json!({ "command": ["sh", ""] }), "is empty"),
            (json!({ "command": ["sh\0"] }), "null byte"),
            (json!({ "command": ["sh"], "time": 31 }), "at most 30"),
            (json!({ "command": ["sh"], "time": 0 }), "from 1"),
            (json!({ "command": ["sh"], "time": 2.5 }), "from 1"),
            (json!({ "command": ["sh"], "time": "5" }), "from 1"),
            (json!({ "command": ["sh"], "cwd": "tmp" }), "absolute path"),
            (
                json!({ "command": ["sh"], "cwd": "/tm\u{0}p" }),
                "absolute path",
            ),
            (
                json!({ "command": ["sh"], "grants": ["--rw", "/"] }),
                "is not an argument of run",
            ),
            (json!(["sh"]), "'arguments' is one object"),
        ] {
            let answer = called(&server, "run", arguments);
            assert!(answer.contains("-32602"), "{answer}");
            assert!(answer.contains(why), "{answer} does not say '{why}'");
        }
        // The same cell with no limit of its own takes any time.
        let free = served(&[]);
        let next = interpret(
            &free,
            br#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"run","arguments":{"command":["true"],"time":4000000000}}}"#,
        );
        assert!(matches!(next, Next::Job(Job::Cell(_))), "{next:?}");
    }

    #[test]
    fn two_protocols_are_spoken() {
        let server = served(&[]);
        let asked = |method: &str, params: Value| {
            said(
                &server,
                &json!({ "jsonrpc": "2.0", "id": 7, "method": method, "params": params }),
            )
        };
        // The earlier revisions open with `initialize`, and are answered in their own shape.
        let opened = asked("initialize", json!({ "protocolVersion": "2025-06-18" }));
        assert!(
            opened.contains(r#""protocolVersion":"2025-06-18""#),
            "{opened}"
        );
        assert!(
            opened.contains(r#""serverInfo":{"name":"rsandbox""#),
            "{opened}"
        );
        assert!(opened.contains(r#""listChanged":false"#), "{opened}");
        assert!(!opened.contains("resultType"), "{opened}");
        let newest = asked("initialize", json!({ "protocolVersion": "1999-01-01" }));
        assert!(
            newest.contains(r#""protocolVersion":"2025-11-25""#),
            "{newest}"
        );
        assert!(asked("ping", json!({})).contains(r#""result":{}"#));
        assert!(!asked("tools/list", json!({})).contains("ttlMs"));
        // What only the newest revision has is no method in the earlier ones,
        // and nothing of it stands in an answer to one of them.
        let found = asked("server/discover", json!({}));
        assert!(found.contains("-32601"), "{found}");
        for held in ["resultType", "ttlMs", "cacheScope", "_meta"] {
            assert!(!found.contains(held), "{found} has {held}");
        }

        // The revision without a handshake is asked for by `_meta`.
        let modern = json!({
            "_meta": {
                VERSION: "2026-07-28",
                CLIENT_CAPABILITIES: {},
            }
        });
        let found = asked("server/discover", modern.clone());
        for held in [
            r#""resultType":"complete""#,
            r#""supportedVersions":["2026-07-28","2025-11-25","2025-06-18","2025-03-26","2024-11-05"]"#,
            r#""ttlMs":3600000"#,
            r#""cacheScope":"private""#,
        ] {
            assert!(found.contains(held), "{found} has no {held}");
        }
        assert!(
            found.contains(&format!(r#""{SERVER_INFO}":{{"name":"rsandbox""#)),
            "{found}"
        );
        assert!(asked("tools/list", modern.clone()).contains("ttlMs"));
        // What the revision has no use for is not found.
        assert!(
            asked("ping", modern.clone()).contains("-32601"),
            "ping is gone in 2026-07-28"
        );

        // A version not spoken, or a field the protocol needs that is not there.
        let other = json!({ "_meta": { VERSION: "2020-01-01", CLIENT_CAPABILITIES: {} } });
        let unsupported = asked("tools/list", other);
        assert!(unsupported.contains("-32022"), "{unsupported}");
        assert!(
            unsupported.contains(r#""requested":"2020-01-01""#),
            "{unsupported}"
        );
        assert!(
            unsupported.contains(r#""supported":["2026-07-28"#),
            "{unsupported}"
        );
        let bare = json!({ "_meta": { VERSION: "2026-07-28" } });
        let missing = asked("tools/list", bare);
        assert!(missing.contains("-32602"), "{missing}");
        assert!(missing.contains(CLIENT_CAPABILITIES), "{missing}");
    }

    #[test]
    fn what_is_no_request_is_answered_as_json_rpc_says() {
        let server = served(&[]);
        let refused = |line: &[u8], code: i64| {
            let answer = match interpret(&server, line) {
                Next::Now(message) => message.to_string(),
                other => format!("{other:?}"),
            };
            assert!(answer.contains(&format!(r#""code":{code}"#)), "{answer}");
        };
        refused(b"not json", -32700);
        refused(b"[1, 2]", -32600);
        refused(br#"{"jsonrpc":"2.0","id":null,"method":"ping"}"#, -32600);
        refused(br#"{"jsonrpc":"2.0","id":[1],"method":"ping"}"#, -32600);
        refused(
            br#"{"jsonrpc":"2.0","id":1,"method":"no/such/method"}"#,
            -32601,
        );
        assert!(
            called(&server, "no-such-tool", json!({})).contains("-32602"),
            "unknown tool"
        );
        assert!(!called(&server, "run", json!({ "command": ["true"] })).contains("-32602"));
        // A response, and a notification that asks for nothing: nothing is said.
        assert!(matches!(
            interpret(&server, br#"{"jsonrpc":"2.0","id":1,"result":{}}"#),
            Next::Nothing
        ));
        assert!(matches!(
            interpret(
                &server,
                br#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#
            ),
            Next::Nothing
        ));
        // A request asked to stop is found by its id.
        let stop = interpret(
            &server,
            br#"{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":"c"}}"#,
        );
        assert!(
            matches!(&stop, Next::Stop(Some(Value::String(id))) if id == "c"),
            "{stop:?}"
        );
    }

    #[test]
    fn only_the_end_of_a_stream_is_kept() {
        let mut stream = Vec::new();
        for at in 0..200_000u32 {
            stream.extend_from_slice(&(at % 251).to_be_bytes());
        }
        let (tail, before) = tail_of(&mut io::Cursor::new(stream.clone()));
        assert_eq!(before, (stream.len() - KEPT_OF_A_STREAM) as u64);
        assert_eq!(tail.len(), KEPT_OF_A_STREAM);
        assert_eq!(tail.as_slice(), &stream[stream.len() - KEPT_OF_A_STREAM..]);
        let (little, before) = tail_of(&mut io::Cursor::new(b"short".to_vec()));
        assert_eq!((little, before), (b"short".to_vec(), 0));
    }

    #[test]
    fn a_message_too_long_is_refused_and_the_one_after_is_read() {
        let mut stream = Vec::new();
        stream.extend(std::iter::repeat_n(b'x', LONGEST_MESSAGE + 1));
        stream.extend_from_slice(b"\n{\"method\":\"ping\",\"id\":7}\r\n\n");
        let mut lines = Lines::new(io::Cursor::new(stream));
        let read = |lines: &mut Lines<io::Cursor<Vec<u8>>>| {
            lines.next().map(|line| line.map_err(|why| why.to_string()))
        };
        assert!(matches!(read(&mut lines), Some(Err(_))));
        assert_eq!(
            read(&mut lines),
            Some(Ok(br#"{"method":"ping","id":7}"#.to_vec()))
        );
        // The empty line after it is no message, and the end is the end.
        assert!(read(&mut lines).is_none());
        // A message of exactly the most is read, with either end of a line.
        for end in ["\n", "\r\n"] {
            let mut stream = vec![b'y'; LONGEST_MESSAGE];
            stream.extend_from_slice(end.as_bytes());
            let mut lines = Lines::new(io::Cursor::new(stream));
            assert_eq!(read(&mut lines), Some(Ok(vec![b'y'; LONGEST_MESSAGE])));
            assert!(read(&mut lines).is_none());
        }
    }

    #[test]
    fn the_tools_and_the_instructions_say_the_cell_and_no_more() {
        let server = served(&[
            "--env",
            "PATH=/usr/bin:/bin",
            "--env",
            "TOKEN=a-secret-value",
            "--ro",
            "/usr",
            "--time",
            "600",
            "--net",
            "443,8443",
        ]);
        let names: Vec<&str> = server
            .tools
            .as_array()
            .unwrap()
            .iter()
            .map(|tool| tool["name"].as_str().unwrap())
            .collect();
        assert_eq!(names, ["run", "plan", "doctor"]);
        let time = &server.tools[0]["inputSchema"]["properties"]["time"];
        assert_eq!(time["maximum"], 600);
        assert!(time["minimum"].is_number());
        assert_eq!(
            server.tools[2]["inputSchema"],
            json!({ "type": "object", "additionalProperties": false })
        );
        assert!(
            !server.instructions.contains("a-secret-value"),
            "{}",
            server.instructions
        );
        assert!(
            server.instructions.contains("PATH and TOKEN"),
            "{}",
            server.instructions
        );
        assert!(
            server.instructions.contains("it may read /usr"),
            "{}",
            server.instructions
        );
        assert!(
            server.instructions.contains("TCP ports 443,8443"),
            "{}",
            server.instructions
        );
        assert!(
            server.instructions.contains("may live 600 seconds"),
            "{}",
            server.instructions
        );
        assert!(
            !server.tools[0]["description"]
                .as_str()
                .unwrap()
                .contains("a-secret-value")
        );
        assert!(!server.plan.contains("a-secret-value"));
        assert!(
            server.plan.contains("\"verdict\": \"allow\""),
            "{}",
            server.plan
        );
    }

    #[test]
    fn a_cell_its_profile_does_not_let_run_is_not_served() {
        let file = std::env::temp_dir().join(format!("rsandbox-mcp-{}.json", std::process::id()));
        std::fs::write(
            &file,
            r#"{"description": "x", "env": {"PATH": "/usr/bin:/bin"}, "rules": [{"effect":
                "require_approval", "reason": "Someone must look."}]}"#,
        )
        .unwrap();
        let args: Vec<OsString> = ["--profile", file.to_str().unwrap()]
            .iter()
            .map(OsString::from)
            .collect();
        let spec = cell::grants(&args).unwrap();
        let refused = Server::assembled(spec, Vec::new(), AT_ONCE, PathBuf::new()).unwrap_err();
        assert!(
            refused.to_string().starts_with(
                "nothing ran. A person must approve a cell that could change nothing outside \
                 itself (nothing-to-undo): Someone must look."
            ),
            "{refused}"
        );
        std::fs::remove_file(&file).unwrap();
    }

    #[test]
    fn the_numbers_come_first() {
        let args = |parts: &[&str]| -> Vec<OsString> { parts.iter().map(OsString::from).collect() };
        for (given, at_once, ready, left) in [
            (&[][..], AT_ONCE, READY, 0),
            (&["--at-once", "8", "--ro", "/usr"], 8, READY, 2),
            (&["--at-once=1"], 1, READY, 0),
            (&["--ready", "0"], AT_ONCE, 0, 0),
            (&["--ready=3", "--at-once", "2", "--ro", "/usr"], 2, 3, 2),
            (&["--at-once", "2", "--ready=64", "--ro", "/usr"], 2, 64, 2),
            // Not first, it is one of the grants, and is left to them.
            (&["--ro", "/usr", "--at-once", "2"], AT_ONCE, READY, 4),
            (&["--ready=0", "--ro", "/usr", "--at-once"], AT_ONCE, 0, 3),
        ] {
            let given = args(given);
            let found = numbers(&given).unwrap();
            assert_eq!(
                (found.0, found.1, found.2.len()),
                (at_once, ready, left),
                "{given:?}"
            );
        }
        for (parts, why) in [
            (&["--at-once", "65"][..], "from 1 to 64"),
            (&["--at-once", "0"], "from 1 to 64"),
            (&["--at-once", "x"], "from 1 to 64"),
            (&["--at-once="], "from 1 to 64"),
            (&["--at-once"], "needs a number"),
            (&["--ready", "65"], "from 0 to 64"),
            (&["--ready", "-1"], "from 0 to 64"),
            (&["--at-once", "2", "--ready"], "needs a number"),
            (&["--ready=1", "--at-once=2", "--ready=1"], "given twice"),
        ] {
            let said = numbers(&args(parts)).unwrap_err();
            assert!(said.contains(why), "{said} does not say '{why}'");
        }
    }

    #[test]
    fn a_client_is_told_of_the_network_as_the_cell_has_it() {
        let of = |args: &[&str]| {
            let args: Vec<OsString> = args.iter().map(OsString::from).collect();
            let spec = cell::grants(&args).unwrap();
            let open = tools(&spec)[0]["annotations"]["openWorldHint"].clone();
            (described(&spec), open)
        };
        let (said, open) = of(&["--ro", "/usr"]);
        assert!(
            said.contains("it has no network but its own loopback"),
            "{said}"
        );
        assert_eq!(open, json!(false));
        let (said, open) = of(&["--reach", "example.com", "--reach", "10.0.0.0/8:22"]);
        assert!(!said.contains("no network"), "{said}");
        assert!(
            said.contains("it reaches example.com and 10.0.0.0/8:22 through a gate"),
            "{said}"
        );
        assert_eq!(open, json!(true));
        let (said, open) = of(&["--net", "443"]);
        assert!(said.contains("TCP ports 443 may be reached"), "{said}");
        assert_eq!(open, json!(true));
    }
}
