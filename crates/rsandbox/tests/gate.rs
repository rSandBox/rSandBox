// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The rSandBox Project and contributors

//! The gate, tested from the outside.
//!
//! A cell that reaches the network through a gate (`--reach`) reaches what
//! its rules name and nothing else, its own table of sockets shows none of
//! the host's, and the record holds every connection. The other side is a
//! server of this suite's own, on the host's loopback: nothing here needs
//! the network beyond it.
//!
//! Where a host cannot provide cells, the tests say so and return, as
//! `tests/cell.rs` does.
// A test that cannot prepare a file of its own, or start the launcher, has
// nothing left to test: it may panic there and say why.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::os::unix::process::ExitStatusExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

/// The launcher, as it is on this host.
const EXE: &str = env!("CARGO_BIN_EXE_rsandbox");
/// Where the tests put it inside a cell.
const BIN: &str = "/rsandbox/rsandbox";
const UNLOCK: &str = "RSANDBOX_TEST_UNLOCK";
/// What the server of this suite says to whoever reaches it.
const FROM_THE_HOST: &[u8] = b"HTTP/1.0 200 OK\r\nContent-Length: 14\r\n\r\nfrom the host\n";

// ---- the helpers ----------------------------------------------------------------------------

/// One run of the launcher.
#[derive(Debug)]
struct Ran {
    status: ExitStatus,
    out: String,
    err: String,
}

impl Ran {
    /// The code the launcher ended with, counting a signal death as 128 plus it.
    fn code(&self) -> i32 {
        self.status
            .code()
            .unwrap_or_else(|| 128 + self.status.signal().unwrap_or(0))
    }

    fn describe(&self) -> String {
        format!(
            "exit {}\nstdout: {}\nstderr: {}",
            self.code(),
            self.out.trim_end(),
            self.err.trim_end()
        )
    }

    /// The command ran its check, and the check found the cell as expected.
    fn passed(&self, name: &str) -> bool {
        self.status.success() && self.out.starts_with(&format!("ok {name}: "))
    }
}

/// The program, which keeps its keys where the build keeps what is the tests'
/// own, and leaves this user's as they are.
fn launcher() -> Command {
    let mut command = Command::new(EXE);
    command.env("XDG_STATE_HOME", env!("CARGO_TARGET_TMPDIR"));
    command
}

/// Arguments as text.
fn list(parts: &[&str]) -> Vec<String> {
    parts.iter().map(|part| (*part).to_string()).collect()
}

/// One argument list after another.
fn chain(parts: &[Vec<String>]) -> Vec<String> {
    parts.iter().flatten().cloned().collect()
}

/// What a cell needs to run this program: the program at `BIN`, and the
/// system's own directories wherever they are real directories rather than
/// links into `/usr`.
fn system() -> Vec<String> {
    let mut grants = list(&["--ro", &format!("{EXE}={BIN}")]);
    for dir in ["/usr", "/lib", "/lib64", "/lib32", "/bin", "/sbin"] {
        let real = std::fs::symlink_metadata(dir).is_ok_and(|info| info.is_dir());
        if real {
            grants.extend(list(&["--ro", dir]));
        }
    }
    grants
}

/// A text for a path.
fn at(path: &Path) -> String {
    path.to_string_lossy().into_owned()
}

/// A launcher built by hand. The variable that takes a lock off is never
/// passed on from the outside: only a test sets it, and on purpose.
fn from_command(mut command: Command) -> Launch {
    command.env_remove(UNLOCK);
    Launch(command)
}

/// `rsandbox` without `run`.
fn plain(args: &[&str]) -> Ran {
    let mut command = launcher();
    command.args(args);
    from_command(command).output()
}

/// A launcher about to be started.
struct Launch(Command);

impl Launch {
    /// Take a lock off, as only a build with debug assertions can: the
    /// variable is set all the same, and a build without them lets it be.
    fn unlocking(mut self, lock: &str) -> Self {
        self.0.env(UNLOCK, lock);
        self
    }

    fn output(mut self) -> Ran {
        let output = self.0.output().expect("the launcher starts");
        Ran {
            status: output.status,
            out: String::from_utf8_lossy(&output.stdout).into_owned(),
            err: String::from_utf8_lossy(&output.stderr).into_owned(),
        }
    }

    /// Start it with pipes for the standard streams.
    fn piped(mut self) -> Child {
        self.0
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("the launcher starts")
    }
}

/// `rsandbox run` with the given grants and command, about to be started.
fn run(args: &[String]) -> Launch {
    let mut command = launcher();
    command.arg("run").args(args).env_remove(UNLOCK);
    Launch(command)
}

/// A cell with the system and `extra` grants, about to run one check.
fn checking(extra: &[&str], name: &str, args: &[&str]) -> Launch {
    run(&chain(&[
        system(),
        list(extra),
        list(&["--", BIN, "__check", name]),
        list(args),
    ]))
}

/// The same, run to the end.
fn cell(extra: &[&str], name: &str, args: &[&str]) -> Ran {
    checking(extra, name, args).output()
}

/// A fresh directory of this user on the host.
fn scratch(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("rsandbox-gate-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("a directory of this user");
    dir
}

fn text(path: &Path) -> String {
    std::fs::read_to_string(path).unwrap_or_default()
}

/// Wait for `condition`, looking ten times a second; false when it never held.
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

/// The processes on the host whose command line holds `needle`, by the bytes
/// `/proc` shows, with a NUL between arguments.
fn hosts_running(needle: &[u8]) -> Vec<u32> {
    let mut found = Vec::new();
    for entry in std::fs::read_dir("/proc").into_iter().flatten().flatten() {
        let Ok(pid) = entry.file_name().to_string_lossy().parse::<u32>() else {
            continue;
        };
        let Ok(line) = std::fs::read(entry.path().join("cmdline")) else {
            continue;
        };
        if line.windows(needle.len()).any(|window| window == needle) {
            found.push(pid);
        }
    }
    found
}

/// What tells a check of this run from the same check of another run of the
/// suite on this host: its last argument, which the check leaves alone.
fn mark() -> String {
    format!("mark={}", std::process::id())
}

/// The programs that resolve a name and have no launcher any more. Those of
/// another test, or of another run of the suite, have theirs.
fn resolvers_left_alone() -> Vec<u32> {
    let shown = |process: u32| std::fs::read(format!("/proc/{process}/cmdline"));
    hosts_running(&needle(&["__resolve"]))
        .into_iter()
        .filter(|resolver| {
            std::fs::read_to_string(format!("/proc/{resolver}/status"))
                .ok()
                .and_then(|status| {
                    let parent = status.lines().find_map(|line| line.strip_prefix("PPid:"))?;
                    parent.trim().parse::<u32>().ok()
                })
                .is_some_and(|parent| {
                    !shown(parent).is_ok_and(|line| line.starts_with(b"rsandbox run\0"))
                })
        })
        .collect()
}

/// The bytes of a `/proc` command line that tell a process from every other.
fn needle(parts: &[&str]) -> Vec<u8> {
    let mut needle = Vec::new();
    for part in parts {
        needle.push(0);
        needle.extend_from_slice(part.as_bytes());
    }
    needle.push(0);
    needle
}

/// A process's parent, as `/proc` names it.
fn parent_of(pid: u32) -> Option<u32> {
    let status = std::fs::read_to_string(format!("/proc/{pid}/status")).ok()?;
    status.lines().find_map(|line| {
        line.strip_prefix("PPid:")
            .and_then(|rest| rest.trim().parse().ok())
    })
}

/// The processes that descend from the launcher `root`: four once the cell
/// is up.
fn family(root: u32) -> Vec<u32> {
    let mut parents = Vec::new();
    for entry in std::fs::read_dir("/proc").into_iter().flatten().flatten() {
        if let Ok(pid) = entry.file_name().to_string_lossy().parse::<u32>() {
            if let Some(parent) = parent_of(pid) {
                parents.push((pid, parent));
            }
        }
    }
    let mut found = vec![root];
    loop {
        let mut grew = false;
        for (pid, parent) in &parents {
            if found.contains(parent) && !found.contains(pid) {
                found.push(*pid);
                grew = true;
            }
        }
        if !grew {
            return found;
        }
    }
}

/// Wait until a cell is up: the launcher, the stage, init and the command.
fn cell_up(launcher: u32) -> bool {
    wait_until(10, || family(launcher).len() >= 4)
}

/// Why this host cannot run cells, if it cannot.
fn unavailable() -> Option<&'static str> {
    static VERDICT: OnceLock<Option<String>> = OnceLock::new();
    let verdict = VERDICT.get_or_init(|| {
        let ran = cell(&[], "exit", &["0"]);
        match ran.code() {
            0 => None,
            125 if ran.err.contains("does not let the user create namespaces") => {
                Some("this system does not let the user create user namespaces".to_string())
            }
            125 if ran.err.contains("/proc has sub-mounts") => {
                Some("this host's /proc has sub-mounts over it".to_string())
            }
            _ => panic!(
                "a cell with no grants but the system could not be run: {}",
                ran.describe()
            ),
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

/// A port nobody listens on: for what is not granted, where nothing is
/// reached either way.
struct Quiet(u16);

impl Quiet {
    /// A port the kernel had free: bound for a moment to have it, and let
    /// go of at once.
    fn free() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("a port on the loopback");
        Self(listener.local_addr().unwrap().port())
    }
}

// ---- the other side --------------------------------------------------------------------------

/// A server on the host's loopback: the other side of the gate. It answers
/// every connection with a line of its own and closes it; a request for
/// `/hold` it answers and holds until the other end goes. It counts those it
/// took and those it saw the end of.
struct Host {
    port: u16,
    taken: Arc<AtomicUsize>,
    ended: Arc<AtomicUsize>,
}

impl Host {
    fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("a port on the loopback");
        listener
            .set_nonblocking(true)
            .expect("the listener does not wait");
        let port = listener.local_addr().unwrap().port();
        let taken = Arc::new(AtomicUsize::new(0));
        let ended = Arc::new(AtomicUsize::new(0));
        let (took, saw_end) = (Arc::clone(&taken), Arc::clone(&ended));
        std::thread::spawn(move || {
            loop {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        took.fetch_add(1, Ordering::SeqCst);
                        let saw_end = Arc::clone(&saw_end);
                        std::thread::spawn(move || {
                            // What came first: to the end of a head, or for
                            // as long as more keeps coming.
                            let _ = stream.set_read_timeout(Some(Duration::from_millis(300)));
                            let mut came = Vec::new();
                            let mut held = [0u8; 1024];
                            loop {
                                match stream.read(&mut held) {
                                    Ok(0) | Err(_) => break,
                                    Ok(came_by) => {
                                        came.extend_from_slice(&held[..came_by]);
                                        if came.windows(4).any(|part| part == b"\r\n\r\n") {
                                            break;
                                        }
                                    }
                                }
                            }
                            let _ = stream.write_all(FROM_THE_HOST);
                            // A request for /hold is held until the other end
                            // goes, as one is that has more to say: the
                            // connection is open for as long as that takes.
                            if came.windows(5).any(|part| part == b"/hold") {
                                let _ = stream.set_read_timeout(Some(Duration::from_secs(120)));
                                let _ = stream.read_to_end(&mut Vec::new());
                            }
                            // One for /far is of a server far away: its end
                            // comes long after the other side's.
                            if came.windows(4).any(|part| part == b"/far") {
                                let _ = stream.set_read_timeout(Some(Duration::from_secs(20)));
                                let _ = stream.read_to_end(&mut Vec::new());
                                std::thread::sleep(Duration::from_secs(1));
                            }
                            saw_end.fetch_add(1, Ordering::SeqCst);
                        });
                    }
                    Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(2));
                    }
                    Err(_) => break,
                }
            }
        });
        Self { port, taken, ended }
    }

    fn taken(&self) -> usize {
        self.taken.load(Ordering::SeqCst)
    }

    fn ended(&self) -> usize {
        self.ended.load(Ordering::SeqCst)
    }
}

/// A server on the host's loopback that keeps a connection: it answers
/// each request on it with a line of its own, and keeps the first line of
/// every request it took, as it took it.
struct Kept {
    port: u16,
    asked: Arc<Mutex<Vec<String>>>,
}

impl Kept {
    fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("a port on the loopback");
        let port = listener.local_addr().unwrap().port();
        let asked = Arc::new(Mutex::new(Vec::new()));
        let kept = Arc::clone(&asked);
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else {
                    break;
                };
                let kept = Arc::clone(&kept);
                std::thread::spawn(move || {
                    let _ = stream.set_nodelay(true);
                    let _ = stream.set_read_timeout(Some(Duration::from_secs(60)));
                    keep_answering(&mut stream, &kept);
                });
            }
        });
        Self { port, asked }
    }

    /// The first line of each request it took, in the order it took them.
    fn asked(&self) -> Vec<String> {
        self.asked.lock().unwrap().clone()
    }
}

/// Answer each request on a connection with a line of the server's own, for
/// as long as the other end keeps the connection.
fn keep_answering(stream: &mut TcpStream, asked: &Mutex<Vec<String>>) {
    let mut byte = [0u8; 1];
    loop {
        // The head, to the empty line that ends it.
        let mut came = Vec::new();
        loop {
            if stream.read_exact(&mut byte).is_err() {
                return;
            }
            came.push(byte[0]);
            if came.ends_with(b"\r\n\r\n") {
                break;
            }
        }
        let text = String::from_utf8_lossy(&came);
        let first = text.lines().next().unwrap_or_default().to_string();
        // The body, of the length the head gives, if any.
        let length = text
            .lines()
            .find_map(|line| line.strip_prefix("Content-Length: "))
            .and_then(|length| length.trim().parse::<usize>().ok())
            .unwrap_or(0);
        if stream.read_exact(&mut vec![0u8; length]).is_err() {
            return;
        }
        asked.lock().unwrap().push(first);
        if stream.write_all(FROM_THE_HOST).is_err() {
            return;
        }
    }
}

/// What a check said, once it said `ok`.
fn note<'a>(ran: &'a Ran, name: &str) -> &'a str {
    assert!(ran.passed(name), "{}", ran.describe());
    let said = ran.out.trim_end();
    &said[format!("ok {name}: ").len()..]
}

// ---- the gate --------------------------------------------------------------------------------

/// What the host's answer says as a check shows it on one line: the answer
/// whole, not its last line alone.
fn answer() -> String {
    String::from_utf8_lossy(FROM_THE_HOST)
        .replace("\r\n", "\n")
        .lines()
        .collect::<Vec<_>>()
        .join(" | ")
}

/// A cell that reaches `127.0.0.1:port` through the gate, and nothing else,
/// about to run one check.
fn reaching(port: u16, name: &str, args: &[&str]) -> Launch {
    checking(&["--reach", &format!("127.0.0.1:{port}")], name, args)
}

#[test]
fn a_cell_reaches_through_the_gate_what_its_rules_name_and_nothing_else() {
    if unavailable().is_some() {
        return;
    }
    let host = Host::start();
    let quiet = Quiet::free();
    let port = host.port.to_string();
    let granted = format!("http://127.0.0.1:{port}/");
    let refused = format!("http://127.0.0.1:{}/", quiet.0);
    let had = host.taken();

    // A request of the web in absolute form: carried, with the host's answer.
    let ran = reaching(host.port, "gate-http", &[&granted]).output();
    let said = note(&ran, "gate-http");
    assert!(
        said.starts_with(&format!("{granted}: HTTP/1.0 200 OK")),
        "{said}"
    );
    assert!(said.ends_with("from the host"), "{said}");
    // The same, by the protocol named after socks.
    let ran = reaching(host.port, "gate-socks", &["127.0.0.1", &port, "hello"]).output();
    assert_eq!(note(&ran, "gate-socks"), format!("code=0 {}", answer()));
    // And by `CONNECT`.
    let ran = reaching(host.port, "gate-connect", &[&format!("127.0.0.1:{port}")]).output();
    let said = note(&ran, "gate-connect");
    assert!(
        said.starts_with("status=HTTP/1.1 200 Connection established; then="),
        "{said}"
    );
    assert!(said.ends_with("from the host"), "{said}");
    assert_eq!(host.taken() - had, 3);

    // And nothing else: from the cell the host's server is not there at all.
    // The gate is the one way to it.
    let had = host.taken();
    let ran = reaching(host.port, "net", &[&port]).output();
    let said = note(&ran, "net");
    assert!(
        said.starts_with(&format!("no connection to 127.0.0.1:{port}")),
        "{said}"
    );
    assert_eq!(host.taken() - had, 0);

    // A port no rule names: refused, as each protocol takes it, and nothing
    // was reached for it.
    let had = host.taken();
    let ran = reaching(host.port, "gate-http", &[&refused]).output();
    let said = note(&ran, "gate-http");
    assert!(
        said.contains("HTTP/1.1 403 Forbidden") && said.contains("no rule of the gate names"),
        "{said}"
    );
    let ran = reaching(
        host.port,
        "gate-socks",
        &["127.0.0.1", &quiet.0.to_string()],
    )
    .output();
    assert_eq!(note(&ran, "gate-socks"), "code=2");
    let ran = reaching(
        host.port,
        "gate-connect",
        &[&format!("127.0.0.1:{}", quiet.0)],
    )
    .output();
    assert!(
        note(&ran, "gate-connect").starts_with("status=HTTP/1.1 403 Forbidden"),
        "{}",
        ran.describe()
    );
    // A name no rule names: refused before anything is asked of a resolver.
    let ran = reaching(host.port, "gate-http", &["http://localhost/"]).output();
    assert!(
        note(&ran, "gate-http").contains("no rule of the gate names localhost:80"),
        "{}",
        ran.describe()
    );
    assert_eq!(
        host.taken(),
        had,
        "something was reached that no rule names"
    );

    // What is no request: said so, in the only form a program of the web reads.
    let not_a_request = "68656c6c6f2074686572650a";
    let ran = reaching(host.port, "gate-raw", &[not_a_request]).output();
    let said = note(&ran, "gate-raw");
    assert!(said.contains("HTTP/1.1 400 Bad Request"), "{said}");
    // The third command of that protocol, an association for datagrams, is
    // answered in its own words: no such command is served (7), and nothing
    // is at the other side. Then the end.
    let datagrams = "05010005030001000000000000";
    let ran = reaching(host.port, "gate-raw", &[datagrams]).output();
    assert_eq!(
        note(&ran, "gate-raw"),
        "13 bytes; back: hex: 05 00 05 07 00 01 00 00 00 00 00 00",
        "{}",
        ran.describe()
    );

    // The host's loopback itself cannot be reached: the cell has a network
    // of its own, and the gate is the one way out.
    let ran = reaching(host.port, "net", &[&port]).output();
    assert!(
        note(&ran, "net").starts_with(&format!("no connection to 127.0.0.1:{port}")),
        "{}",
        ran.describe()
    );
    assert_eq!(host.taken(), had);
}

#[test]
fn the_gate_is_named_in_the_environment_of_a_cell_that_reaches_through_one() {
    if unavailable().is_some() {
        return;
    }
    // Without a gate, nothing names a proxy: a cell with no network has none.
    let ran = cell(&[], "gate-where", &[]);
    assert_eq!(
        note(&ran, "gate-where"),
        "HTTP_PROXY=- http_proxy=- HTTPS_PROXY=- https_proxy=- ALL_PROXY=- all_proxy=- \
         NO_PROXY=- no_proxy=-"
    );
    let where_ =
        |rule: &str| note(&cell(&["--reach", rule], "gate-where", &[]), "gate-where").to_string();
    let at = |said: &str| said.split(' ').next().unwrap_or("").to_string();
    // Every variable names the gate, as a proxy of the web; and the cell's
    // own loopback is left alone where no rule grants the host's.
    let said = where_("8.8.8.8:443");
    assert!(
        at(&said).starts_with("HTTP_PROXY=http://127.0.0.1:"),
        "{said}"
    );
    for name in [
        "http_proxy",
        "HTTPS_PROXY",
        "https_proxy",
        "ALL_PROXY",
        "all_proxy",
    ] {
        let proxy = format!("{name}={}", at(&said).trim_start_matches("HTTP_PROXY="));
        assert!(said.contains(&proxy), "{said} has no {proxy}");
    }
    assert!(
        said.contains("NO_PROXY=localhost,127.0.0.1,::1 no_proxy=localhost,127.0.0.1,::1"),
        "{said}"
    );
    // Where a rule grants the host's loopback, the loopback a program of the
    // cell is told of is the host's: nothing is left alone.
    let said = where_("127.0.0.1:8080");
    assert!(said.contains("NO_PROXY=- no_proxy=-"), "{said}");
    let said = where_("127.0.0.0/8");
    assert!(said.contains("NO_PROXY=-"), "{said}");
    // A name for the loopback is no grant of it: what it resolves to is
    // looked at when it is resolved.
    assert!(where_("localhost").contains("NO_PROXY=localhost,127.0.0.1,::1"));
}

#[test]
fn a_name_is_looked_up_only_where_a_rule_names_it_and_reached_only_where_granted() {
    if unavailable().is_some() {
        return;
    }
    let host = Host::start();
    let port = host.port.to_string();
    let had = host.taken();
    // `localhost` is a name like any other: resolved by the system's own
    // resolver, in a program of the launcher's. It resolves to the loopback,
    // which is not on the public internet: the name alone reaches nothing.
    let ran = checking(
        &["--reach", &format!("localhost:{port}")],
        "gate-socks",
        &["localhost", &port],
    )
    .output();
    assert_eq!(note(&ran, "gate-socks"), "code=2");
    // With its range granted, it is reached.
    let ran = checking(
        &[
            "--reach",
            &format!("localhost:{port}"),
            "--reach",
            &format!("127.0.0.0/8:{port}"),
        ],
        "gate-socks",
        &["localhost", &port],
    )
    .output();
    assert_eq!(note(&ran, "gate-socks"), format!("code=0 {}", answer()));
    // The rule of a name holds its port.
    let ran = checking(
        &[
            "--reach",
            &format!("localhost:{port}"),
            "--reach",
            "127.0.0.0/8",
        ],
        "gate-socks",
        &["localhost", &port],
    )
    .output();
    assert_eq!(note(&ran, "gate-socks"), "code=2");
    // A name that merely ends with the letters of one that is granted is
    // not under it: refused before anything is asked of a resolver.
    let ran = checking(
        &[
            "--reach",
            &format!("localhost:{port}"),
            "--reach",
            "127.0.0.0/8",
        ],
        "gate-socks",
        &["notlocalhost", &port],
    )
    .output();
    assert_eq!(note(&ran, "gate-socks"), "code=2");
    assert_eq!(host.taken() - had, 1);
}

#[test]
fn a_grant_of_every_address_of_the_sixth_version_does_not_reach_the_fourth_in_disguise() {
    if unavailable().is_some() {
        return;
    }
    let host = Host::start();
    let port = host.port.to_string();
    let had = host.taken();
    // Every address of the sixth version, on the host's port. A socket made
    // to `::ffff:127.0.0.1` is made to 127.0.0.1, so a rule judged by how
    // the address is written would reach the host's loopback through it.
    for disguised in ["::ffff:127.0.0.1", "::ffff:7f00:1"] {
        let ran = checking(
            &["--reach", &format!("[::/0]:{port}")],
            "gate-connect",
            &[&format!("[{disguised}]:{port}")],
        )
        .output();
        let said = note(&ran, "gate-connect");
        assert!(
            said.starts_with("status=HTTP/1.1 403 Forbidden"),
            "{disguised}: {said}"
        );
    }
    // Nor the metadata of a cloud, on the web's ports: refused before any
    // connection is tried.
    let ran = checking(
        &["--reach", "[::/0]"],
        "gate-connect",
        &["[::ffff:169.254.169.254]:80"],
    )
    .output();
    let said = note(&ran, "gate-connect");
    assert!(said.starts_with("status=HTTP/1.1 403 Forbidden"), "{said}");
    assert_eq!(host.taken(), had, "the loopback was reached in disguise");
    // Granted as the address of the fourth version it is, it is reached in
    // either form; and so where a rule is written for the mapped space.
    for rule in [
        format!("127.0.0.1:{port}"),
        format!("[::ffff:127.0.0.0/104]:{port}"),
    ] {
        let ran = checking(
            &["--reach", &rule],
            "gate-connect",
            &[&format!("[::ffff:127.0.0.1]:{port}")],
        )
        .output();
        let said = note(&ran, "gate-connect");
        assert!(
            said.starts_with("status=HTTP/1.1 200 Connection established"),
            "{rule}: {said}"
        );
        assert!(said.ends_with("from the host"), "{rule}: {said}");
    }
    assert_eq!(host.taken() - had, 2);
}

#[test]
fn a_line_is_kept_for_each_connection_and_the_chain_is_whole() {
    if unavailable().is_some() {
        return;
    }
    let host = Host::start();
    let quiet = Quiet::free();
    let dir = scratch("record");
    let key = at(&dir.join("key"));
    let record = at(&dir.join("record"));
    let (port, other) = (host.port.to_string(), quiet.0.to_string());
    let ran = run(&chain(&[
        system(),
        list(&[
            "--reach",
            &format!("127.0.0.1:{port}"),
            "--record",
            &record,
            "--record-key",
            &key,
            "--result",
            "2",
        ]),
        list(&["--", BIN, "__check", "gate-many"]),
        list(&[&port, &other]),
    ]))
    .output();
    assert_eq!(ran.code(), 0, "{}", ran.describe());
    let gate_port = note(&ran, "gate-many")
        .split("gate=http://127.0.0.1:")
        .nth(1)
        .expect("the check says where the gate is")
        .to_string();
    assert_eq!(
        ran.err.matches("rsandbox: the gate refused").count(),
        2,
        "{}",
        ran.err
    );

    let lines: Vec<serde_json::Value> = text(Path::new(&record))
        .lines()
        .map(|line| serde_json::from_str(line).expect("a line of the record"))
        .collect();
    assert_eq!(lines.len(), 5, "{lines:?}");
    let entry = lines.last().unwrap();
    assert_eq!(entry["schema"], 3);
    assert_eq!(
        entry["gate"]["port"],
        gate_port.parse::<u16>().unwrap(),
        "{entry}"
    );
    assert_eq!(
        entry["gate"]["rules"],
        serde_json::json!([format!("127.0.0.1:{port}")])
    );
    assert_eq!(entry["gate"]["connections"], 4);
    assert_eq!(entry["gate"]["refused"], 2);
    assert_eq!(entry["gate"]["failed"], 0);
    // What the check asked that went to the other side: its requests.
    let web = format!("GET / HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n").len() as u64;
    assert_eq!(entry["gate"]["sent"], web + 6);
    assert_eq!(entry["gate"]["received"], 2 * FROM_THE_HOST.len() as u64);

    let mut saw = std::collections::BTreeMap::new();
    for line in &lines[..4] {
        assert_eq!(line["schema"], 3, "{line}");
        assert_eq!(line["kind"], "connection", "{line}");
        assert_eq!(line["cell"], entry["cell"], "{line}");
        assert!(line["at"]["unix_ns"].as_u64().is_some());
        saw.insert(
            (
                line["via"].as_str().unwrap(),
                line["port"].as_u64().unwrap(),
            ),
            line.clone(),
        );
    }
    let reached = format!("127.0.0.1:{port}");
    for (via, sent) in [("http", web), ("connect", 6)] {
        let line = &saw[&(via, host.port as u64)];
        assert_eq!(line["name"], serde_json::Value::Null, "{line}");
        assert_eq!(line["address"], reached, "{line}");
        assert_eq!(line["ended"], "closed", "{line}");
        assert_eq!(line["why"], serde_json::Value::Null, "{line}");
        assert_eq!(line["sent"], sent, "{line}");
        assert_eq!(line["received"], FROM_THE_HOST.len(), "{line}");
    }
    for via in ["http", "socks"] {
        let line = &saw[&(via, quiet.0 as u64)];
        assert_eq!(line["address"], serde_json::Value::Null, "{line}");
        assert_eq!(line["ended"], "refused", "{line}");
        assert_eq!(
            line["why"],
            format!("no rule of the gate names 127.0.0.1:{}", quiet.0)
        );
        assert_eq!(
            (line["sent"].as_u64(), line["received"].as_u64()),
            (Some(0), Some(0))
        );
    }

    // The chain holds the lines of the connections and the line of the cell.
    let verified = plain(&["verify", &record]);
    assert_eq!(verified.code(), 0, "{}", verified.describe());
    assert!(
        verified.out.starts_with("whole: 5 lines"),
        "{}",
        verified.out
    );
    // The line about the cell says the same.
    let line = ran
        .err
        .lines()
        .find(|line| line.starts_with('{'))
        .expect("the line about the cell");
    let told: serde_json::Value = serde_json::from_str(line).expect("the line is JSON");
    assert_eq!(told["gate"], entry["gate"]);
    // What a witness keeps: the digest of the cell's own line in the record.
    let last = text(Path::new(&record))
        .lines()
        .last()
        .expect("the line about the cell")
        .to_string();
    assert_eq!(told["record"], sha256(last.as_bytes()));
}

/// The SHA-256 of `bytes`, in hexadecimal: of this suite's own.
fn sha256(bytes: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    Sha256::digest(bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

#[test]
fn the_lines_of_connections_go_to_journald_as_well() {
    if unavailable().is_some() {
        return;
    }
    if !Path::new("/run/systemd/journal/socket").exists() {
        eprintln!("skipped: this host has no journald to send a line to");
        return;
    }
    let host = Host::start();
    let quiet = Quiet::free();
    let dir = scratch("journal");
    let record = at(&dir.join("record"));
    let (port, other) = (host.port.to_string(), quiet.0.to_string());
    let ran = run(&chain(&[
        system(),
        list(&[
            "--reach",
            &format!("127.0.0.1:{port}"),
            "--record",
            &record,
            "--record-key",
            &at(&dir.join("key")),
            "--send-journal",
        ]),
        list(&["--", BIN, "__check", "gate-many"]),
        list(&[&port, &other]),
    ]))
    .output();
    assert_eq!(ran.code(), 0, "{}", ran.describe());
    // The lines as the record holds them, letter for letter: four of
    // connections, and the last about the cell.
    let lines: Vec<String> = text(Path::new(&record))
        .lines()
        .map(str::to_string)
        .collect();
    assert_eq!(lines.len(), 5, "{lines:?}");
    let last: serde_json::Value = serde_json::from_str(&lines[4]).expect("a line of the record");
    let cell = last["cell"].as_str().unwrap().to_string();
    // It has the sender's number from the kernel, however busy it is.
    let sender = format!("_PID={}", last["launcher"]["pid"]);
    assert!(
        wait_until(10, || {
            let read = Command::new("journalctl")
                .args(["-o", "cat", "--no-pager", "-q", &sender])
                .output()
                .expect("journalctl runs");
            let shown = String::from_utf8_lossy(&read.stdout);
            (0..5).all(|at| shown.contains(&lines[at]))
        }),
        "journald does not hold the five lines of the cell {cell}"
    );
}

#[test]
fn the_cell_sees_none_of_the_host_s_sockets() {
    if unavailable().is_some() {
        return;
    }
    let host = Host::start();
    let port = host.port.to_string();
    // A connection is made and held: the cell's own table of sockets is read
    // while it is open.
    let mut child = checking(
        &["--reach", &format!("127.0.0.1:{port}")],
        "gate-hold",
        &[&format!("http://127.0.0.1:{port}/hold")],
    )
    .piped();
    let mut said = BufReader::new(child.stdout.take().expect("the launcher's stdout"));
    let mut line = String::new();
    said.read_line(&mut line)
        .expect("the cell says its table of sockets");
    let _ = child.kill();
    let _ = child.wait();
    assert!(!line.is_empty(), "the check said nothing");
    let host_port = format!(":{:04X}", host.port);
    let (mut rows, mut listens, mut gate_port) = (0, 0, String::new());
    for row in line.trim_end().split(" | ") {
        rows += 1;
        // The table, the addresses and the state, as `/proc` spells them.
        let words: Vec<&str> = row.split(' ').collect();
        assert_eq!(words.len(), 4, "{row}");
        assert!(
            matches!(words[0], "/proc/net/tcp:" | "/proc/net/tcp6:"),
            "{row}"
        );
        let (local, remote, state) = (words[1], words[2], words[3]);
        if state == "0A" {
            // A listener there is the gate's, and no other.
            listens += 1;
            gate_port = local.rsplit(':').next().unwrap_or_default().to_string();
        }
        for address in [local, remote] {
            let (address, _) = address.split_once(':').expect("an address of `/proc`");
            // Every address is the cell's own loopback, of either version
            // (0100007F, and ::1 as `/proc` writes it, in four words
            // backwards), or no address: what a listener has as the other
            // side.
            assert!(
                address == "0100007F"
                    || address.starts_with("00000000000000000000000001000000")
                    || address.chars().all(|digit| digit == '0'),
                "an address that is not the cell's own loopback: {address}"
            );
        }
        // Nothing of the cell is connected to the host's port. The gate's
        // port is the one other side there is, and is not the host's.
        assert!(
            !remote.ends_with(&host_port) || remote.ends_with(&format!(":{gate_port}")),
            "the host's socket is in the cell's table: {row}"
        );
    }
    assert!(
        rows >= 3,
        "the cell's table is too small to say anything: {line}"
    );
    // The gate listens there, on both of its addresses.
    assert!(
        listens >= 2,
        "the gate's listeners are not both in the cell's table: {line}"
    );
    let held = needle(&[
        "__check",
        "gate-hold",
        &format!("http://127.0.0.1:{port}/hold"),
    ]);
    assert!(wait_until(10, || hosts_running(&held).is_empty()));
}

#[test]
fn a_line_that_cannot_be_kept_ends_the_cell() {
    if unavailable().is_some() {
        return;
    }
    let host = Host::start();
    let dir = scratch("unkept");
    let record = dir.join("record");
    let port = host.port.to_string();
    // The record is there when the cell starts, as it must be. It is taken
    // from under the first connection, three seconds in.
    let mut child = run(&chain(&[
        system(),
        list(&[
            "--reach",
            &format!("127.0.0.1:{port}"),
            "--record",
            &at(&record),
            "--record-key",
            &at(&dir.join("key")),
            "--time",
            "30",
        ]),
        list(&[
            "--",
            BIN,
            "__check",
            "gate-http",
            "3",
            &format!("http://127.0.0.1:{port}/"),
        ]),
    ]))
    .piped();
    let asks = needle(&[&format!("http://127.0.0.1:{port}/")]);
    let mut err = child.stderr.take().expect("the launcher's stderr");
    assert!(cell_up(child.id()), "the cell did not come up");
    assert_eq!(hosts_running(&asks).len(), 1, "the command is not found");
    std::fs::remove_file(&record).expect("the record was made");
    std::fs::create_dir(&record).expect("a directory in its place");
    let mut said = String::new();
    err.read_to_string(&mut said)
        .expect("the launcher's stderr is read");
    let status = child.wait().expect("the launcher ended");
    let ran = Ran {
        status,
        out: String::new(),
        err: said,
    };
    assert_eq!(ran.code(), 125, "{}", ran.describe());
    assert!(
        ran.err
            .contains("the gate closed: cannot keep the line of a connection the cell made"),
        "{}",
        ran.describe()
    );
    assert!(
        ran.err
            .contains("the gate of the cell closed itself, and the cell was ended"),
        "{}",
        ran.describe()
    );
    assert!(
        wait_until(5, || hosts_running(&asks).is_empty()),
        "the cell outlived its gate"
    );
    std::fs::remove_dir(&record).expect("the place of the record is free again");
}

/// The line of a connection waits for its turn where many cells keep one
/// record. A signal that comes meanwhile, as the end of the cell is one, does
/// not lose it.
#[test]
fn the_line_of_a_connection_waits_for_its_turn_through_a_signal() {
    if unavailable().is_some() {
        return;
    }
    let host = Host::start();
    let dir = scratch("turn");
    let record = dir.join("record");
    let port = host.port.to_string();
    let held = std::fs::File::create(&record).unwrap();
    rsandbox_sys::linux::lock_alone(&held).unwrap();
    let had = host.ended();
    let mut child = run(&chain(&[
        system(),
        list(&[
            "--reach",
            &format!("127.0.0.1:{port}"),
            "--record",
            &at(&record),
            "--record-key",
            &at(&dir.join("key")),
        ]),
        list(&[
            "--",
            BIN,
            "__check",
            "gate-http",
            &format!("http://127.0.0.1:{port}/"),
        ]),
    ]))
    .piped();
    let launcher = child.id().to_string();
    let waits = || {
        text(Path::new("/proc/locks")).lines().any(|line| {
            let fields: Vec<&str> = line.split_whitespace().collect();
            fields.get(1) == Some(&"->") && fields.get(5) == Some(&launcher.as_str())
        })
    };
    assert!(wait_until(30, || host.ended() > had), "no connection");
    // The program may end as its connection does, and the launcher is told so
    // by a signal of the kernel's: from then on it asks again and again, and
    // is not seen to wait. Either way it is there for as long as this takes.
    wait_until(2, waits);
    assert!(
        child.try_wait().unwrap().is_none(),
        "the launcher does not wait for the record"
    );
    let sent = Command::new("kill")
        .args(["-s", "CHLD", &launcher])
        .status()
        .unwrap();
    assert!(sent.success());
    std::thread::sleep(Duration::from_millis(100));
    rsandbox_sys::linux::unlock(&held).unwrap();
    let output = child.wait_with_output().unwrap();
    let said = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(0), "{said}");
    let lines = text(&record);
    let lines: Vec<&str> = lines.lines().collect();
    assert_eq!(lines.len(), 2, "{lines:?}");
    assert!(lines[0].contains(r#""kind":"connection""#), "{lines:?}");
}

#[test]
fn the_cell_ending_cuts_what_is_open_through_the_gate() {
    if unavailable().is_some() {
        return;
    }
    let host = Host::start();
    let dir = scratch("cut");
    let record = dir.join("record");
    let port = host.port.to_string();
    let had = host.ended();
    // A connection is made and held, and the time limit ends the cell.
    let ran = run(&chain(&[
        system(),
        list(&[
            "--reach",
            &format!("127.0.0.1:{port}"),
            "--record",
            &at(&record),
            "--record-key",
            &at(&dir.join("key")),
            "--time",
            "3",
        ]),
        list(&[
            "--",
            BIN,
            "__check",
            "gate-hold",
            &format!("http://127.0.0.1:{port}/hold"),
        ]),
    ]))
    .output();
    assert_eq!(ran.code(), 124, "{}", ran.describe());
    // The other side was let go.
    assert!(
        wait_until(5, || host.ended() > had),
        "the connection outlived the cell"
    );
    let lines: Vec<serde_json::Value> = text(&record)
        .lines()
        .map(|line| serde_json::from_str(line).expect("a line of the record"))
        .collect();
    assert_eq!(lines.len(), 2, "{lines:?}");
    let line = &lines[0];
    assert_eq!(line["kind"], "connection", "{line}");
    assert_eq!(line["ended"], "cut", "{line}");
    assert_eq!(line["why"], serde_json::Value::Null, "{line}");
    assert_eq!(line["address"], format!("127.0.0.1:{port}"), "{line}");
    assert_eq!(line["received"], FROM_THE_HOST.len(), "{line}");
    assert_eq!(lines[1]["gate"]["connections"], 1, "{}", lines[1]);
    assert_eq!(lines[1]["ended"], "time-limit", "{}", lines[1]);
}

#[test]
fn killing_the_launcher_ends_the_connections_of_the_gate_and_leaves_nothing() {
    if unavailable().is_some() {
        return;
    }
    let host = Host::start();
    let port = host.port.to_string();
    let (taken, ended) = (host.taken(), host.ended());
    let mut child = reaching(
        host.port,
        "gate-hold",
        &[&format!("http://127.0.0.1:{port}/hold")],
    )
    .piped();
    // What the cell says is drained: it says its table of sockets and sits.
    let mut out = child.stdout.take().expect("the launcher's stdout");
    let mut err = child.stderr.take().expect("the launcher's stderr");
    std::thread::spawn(move || {
        let _ = out.read_to_end(&mut Vec::new());
    });
    std::thread::spawn(move || {
        let _ = err.read_to_end(&mut Vec::new());
    });
    assert!(
        wait_until(10, || host.taken() > taken),
        "the connection through the gate was never made"
    );
    child.kill().expect("the launcher is killed");
    child.wait().expect("the launcher is gone");
    // The other end of every connection of the gate goes with it.
    assert!(
        wait_until(5, || host.ended() > ended),
        "the other side was held after the launcher was killed"
    );
    assert!(
        wait_until(5, || hosts_running(&needle(&[
            "__check",
            "gate-hold",
            &format!("http://127.0.0.1:{port}/hold")
        ]))
        .is_empty()),
        "the cell outlived its launcher"
    );
    assert!(
        resolvers_left_alone().is_empty(),
        "a program that resolves a name outlived the launcher"
    );
}

#[test]
fn reach_cannot_go_with_what_it_cannot_go_with() {
    let cases: Vec<&[&str]> = vec![
        &["--reach", "example.com", "--net", "--", "/bin/true"],
        &["--reach", "example.com", "--net", "443", "--", "/bin/true"],
        &[
            "--reach",
            "example.com",
            "--listen",
            "8080",
            "--",
            "/bin/true",
        ],
        &["--reach", "example.com", "--udp", "--", "/bin/true"],
        &["--net", "--reach", "example.com", "--", "/bin/true"],
        &[
            "--reach",
            "example.com",
            "-e",
            "HTTP_PROXY=http://nowhere",
            "--",
            "/bin/true",
        ],
        &[
            "--reach",
            "example.com",
            "--env",
            "http_proxy=http://nowhere",
            "--",
            "/bin/true",
        ],
        &[
            "--reach",
            "example.com",
            "--env",
            "HTTPS_PROXY=x",
            "--",
            "/bin/true",
        ],
        &[
            "--reach",
            "example.com",
            "--env",
            "ALL_PROXY=x",
            "--",
            "/bin/true",
        ],
        &[
            "--reach",
            "example.com",
            "--env",
            "no_proxy=",
            "--",
            "/bin/true",
        ],
        &["--reach", "", "--", "/bin/true"],
        &["--reach", "--", "/bin/true"],
        &["--reach", "a:b:c", "--", "/bin/true"],
        &["--reach", "example.com:", "--", "/bin/true"],
        &["--reach", "example.com:0", "--", "/bin/true"],
        &["--reach", "example.com:65536", "--", "/bin/true"],
        &["--reach", "example.com/8", "--", "/bin/true"],
        &["--reach", "*.example.com", "--", "/bin/true"],
        &["--reach", "user@example.com", "--", "/bin/true"],
        &["--reach", "10.0.0.0/33", "--", "/bin/true"],
        &["--reach", "2001:db8::/32", "--", "/bin/true"],
        &["--reach", "[2001:db8::]/32", "--", "/bin/true"],
        &["--reach", "[2001:db8::/129]", "--", "/bin/true"],
    ];
    for args in cases {
        let ran = run(&list(args)).output();
        assert_eq!(ran.code(), 2, "{args:?}: {}", ran.describe());
        assert!(ran.err.contains("USAGE"), "{args:?}: {}", ran.describe());
    }
    // Each says why.
    let said = |args: &[&str]| {
        let ran = run(&list(args)).output();
        assert_eq!(ran.code(), 2, "{}", ran.describe());
        ran.err
    };
    assert!(
        said(&["--reach", "example.com", "--net", "--", "/bin/true"])
            .contains("--reach cannot be given with --net, --listen or --udp")
    );
    let err = said(&[
        "--reach",
        "example.com",
        "-e",
        "http_proxy=x",
        "--",
        "/bin/true",
    ]);
    assert!(
        err.contains("--env http_proxy: with --reach the gate is the cell's proxy"),
        "{err}"
    );
    assert!(
        said(&["--reach", "a:b:c", "--", "/bin/true"])
            .contains("--reach takes a destination, not 'a:b:c'")
    );
    // The same wherever grants are read.
    for args in [
        vec!["plan", "--reach", "example.com", "--net"],
        vec!["mcp", "--reach", "example.com", "--udp"],
        vec![
            "hook",
            "claude-code",
            "--reach",
            "example.com",
            "--env",
            "HTTP_PROXY=x",
        ],
        vec!["hook", "codex", "--reach", "a:b:c"],
    ] {
        let ran = plain(&args);
        assert_eq!(ran.code(), 2, "{args:?}: {}", ran.describe());
    }
}

#[test]
fn the_gate_is_not_opened_without_the_locks_that_hold_the_network() {
    if unavailable().is_some() {
        return;
    }
    if !cfg!(debug_assertions) {
        eprintln!("skipped: only a build with debug assertions can take a lock off");
        return;
    }
    let reaching = || {
        run(&chain(&[
            system(),
            list(&["--reach", "127.0.0.1:9"]),
            list(&["--", BIN, "__check", "exit", "0"]),
        ]))
    };
    for lock in ["Landlock", "Seccomp"] {
        let ran = reaching().unlocking(&lock.to_lowercase()).output();
        assert_eq!(ran.code(), 125, "{lock}: {}", ran.describe());
        assert!(
            ran.err.contains(&format!(
                "the gate is not opened without {lock}, the lock that closes"
            )),
            "{lock}: {}",
            ran.describe()
        );
        assert!(!ran.out.starts_with("ok"), "{lock}: the command ran");
    }
    // The mounts are not what holds the network: with them off the gate is
    // opened, as a shared network would be, and the command runs.
    let ran = reaching().unlocking("mounts").output();
    assert_eq!(ran.code(), 0, "{}", ran.describe());
    assert!(
        ran.out.is_empty() && ran.err.is_empty(),
        "{}",
        ran.describe()
    );
}

#[test]
fn a_plan_names_the_gate() {
    let home = scratch("home");
    let said = |args: &[&str]| {
        let mut command = launcher();
        command.arg("plan").args(args).env("HOME", &home);
        let ran = from_command(command).output();
        assert_eq!(ran.code(), 0, "{}", ran.describe());
        serde_json::from_str::<serde_json::Value>(ran.out.trim())
            .unwrap_or_else(|error| panic!("not JSON ({error}): {}", ran.out))
    };
    let strings = |value: &serde_json::Value| -> Vec<String> {
        value
            .as_array()
            .unwrap_or_else(|| panic!("not an array: {value}"))
            .iter()
            .map(|item| item.as_str().unwrap_or_default().to_string())
            .collect()
    };
    let with = said(&["--ro", "/usr", "--reach", "example.com:443"]);
    assert!(
        strings(&with["residue"]).contains(&"network".to_string()),
        "{with}"
    );
    let without = said(&["--ro", "/usr"]);
    assert!(
        !strings(&without["residue"]).contains(&"network".to_string()),
        "{without}"
    );
}

/// A launcher with more of its environment, as a test sets.
impl Launch {
    fn with_env(mut self, name: &str, value: &str) -> Self {
        self.0.env(name, value);
        self
    }
}

/// Whether this host has `curl` where systems keep their programs: a failure
/// where the tools were required, and a sentence where they were not.
fn curl() -> bool {
    let places = [
        "/usr/bin",
        "/usr/local/bin",
        "/bin",
        "/usr/sbin",
        "/usr/local/sbin",
        "/sbin",
    ];
    let found = places
        .iter()
        .any(|place| Path::new(place).join("curl").is_file());
    if !found {
        if std::env::var_os("RSANDBOX_REQUIRE_TOOLS").is_some() {
            panic!("the tools were required, but this host has no curl");
        }
        eprintln!("skipped: this host has no curl");
    }
    found
}

#[test]
fn a_program_that_takes_the_gate_from_its_environment_reaches_through_it() {
    if unavailable().is_some() || !curl() {
        return;
    }
    let host = Host::start();
    let quiet = Quiet::free();
    let dir = scratch("curl");
    let (port, other) = (host.port.to_string(), quiet.0.to_string());
    let had = host.taken();
    // A client that knows nothing of rSandBox: it is told of a proxy, as any
    // program of the cell is, and asks for what it wants.
    let fetch = |rules: &[&str], url: &str, name: &str| {
        let mut grants = vec!["--env".to_string(), "PATH=/usr/bin:/bin".to_string()];
        for rule in rules {
            grants.extend(["--reach".to_string(), rule.to_string()]);
        }
        grants.extend([
            "--record".to_string(),
            at(&dir.join(name)),
            "--record-key".to_string(),
            at(&dir.join("key")),
            "--time".to_string(),
            "20".to_string(),
        ]);
        run(&chain(&[
            system(),
            grants,
            list(&[
                "--",
                "curl",
                "-q",
                "--silent",
                "--show-error",
                "--fail",
                "--connect-timeout",
                "5",
                "--max-time",
                "10",
                "--output",
                "-",
                "--write-out",
                "%{http_code}",
                url,
            ]),
        ]))
        .output()
    };
    let kept = |name: &str| -> Vec<serde_json::Value> {
        text(&dir.join(name))
            .lines()
            .map(|line| serde_json::from_str(line).expect("a line of the record"))
            .collect()
    };

    // By address, where a rule names it.
    let ran = fetch(
        &[&format!("127.0.0.1:{port}")],
        &format!("http://127.0.0.1:{port}/"),
        "by-address",
    );
    assert_eq!(ran.code(), 0, "{}", ran.describe());
    assert_eq!(ran.out, "from the host\n200", "{}", ran.describe());
    assert_eq!(host.taken() - had, 1);
    let lines = kept("by-address");
    assert_eq!(lines.len(), 2, "{lines:?}");
    assert_eq!(lines[0]["ended"], "closed", "{}", lines[0]);
    assert_eq!(lines[0]["via"], "http", "{}", lines[0]);
    assert_eq!(lines[0]["port"], host.port, "{}", lines[0]);

    // The client has its answer, closes the connection and is gone, and the
    // cell with it, before the server has closed its side. Nothing was cut.
    let ran = fetch(
        &[&format!("127.0.0.1:{port}")],
        &format!("http://127.0.0.1:{port}/far"),
        "far",
    );
    assert_eq!(ran.code(), 0, "{}", ran.describe());
    assert_eq!(ran.out, "from the host\n200", "{}", ran.describe());
    let lines = kept("far");
    assert_eq!(lines.len(), 2, "{lines:?}");
    assert_eq!(lines[0]["ended"], "closed", "{}", lines[0]);
    let had = had + 1;

    // A port no rule names: refused, and the client sees what any proxy says.
    let ran = fetch(
        &[&format!("127.0.0.1:{port}")],
        &format!("http://127.0.0.1:{other}/"),
        "not-granted",
    );
    assert_eq!(ran.code(), 22, "{}", ran.describe());
    // With `--fail` the body of the refusal is not written; the status is.
    assert_eq!(ran.out, "403", "{}", ran.describe());
    assert!(
        ran.err.contains("The requested URL returned error: 403"),
        "{}",
        ran.describe()
    );
    assert_eq!(host.taken() - had, 1);
    let lines = kept("not-granted");
    assert_eq!(lines.len(), 2, "{lines:?}");
    assert_eq!(lines[0]["ended"], "refused", "{}", lines[0]);
    assert_eq!(lines[0]["port"], quiet.0, "{}", lines[0]);
    assert!(
        lines[0]["why"]
            .as_str()
            .is_some_and(|why| why.contains("no rule of the gate names")),
        "{}",
        lines[0]
    );

    // By name: the gate has it resolved, and reaches what it comes to where
    // that is granted too.
    let ran = fetch(
        &[&format!("localhost:{port}"), &format!("127.0.0.0/8:{port}")],
        &format!("http://localhost:{port}/"),
        "by-name",
    );
    assert_eq!(ran.code(), 0, "{}", ran.describe());
    assert_eq!(ran.out, "from the host\n200", "{}", ran.describe());
    assert_eq!(host.taken() - had, 2);
    let lines = kept("by-name");
    assert_eq!(lines.len(), 2, "{lines:?}");
    assert_eq!(lines[0]["name"], "localhost", "{}", lines[0]);
    assert_eq!(lines[0]["ended"], "closed", "{}", lines[0]);
    assert_eq!(
        lines[0]["address"],
        format!("127.0.0.1:{port}"),
        "{}",
        lines[0]
    );
}

#[test]
fn every_step_of_a_cell_with_a_gate_can_be_broken_and_nothing_stays() {
    if unavailable().is_some() {
        return;
    }
    if !cfg!(debug_assertions) {
        eprintln!("skipped: only a build with debug assertions can break a cell at a step");
        return;
    }
    let listed = plain(&["__points"]);
    assert_eq!(listed.code(), 0, "{}", listed.describe());
    let points: Vec<String> = listed
        .out
        .lines()
        .filter_map(|line| line.split_once(' ').map(|(name, _)| name.to_string()))
        .collect();
    assert!(points.iter().any(|point| point == "gate"), "{points:?}");
    assert!(points.len() >= 26, "{points:?}");
    for point in &points {
        let ran = run(&chain(&[
            system(),
            list(&["--reach", "127.0.0.1:9"]),
            list(&["--", BIN, "__check", "exit", "7", &mark()]),
        ]))
        .with_env("RSANDBOX_TEST_FAIL", point)
        .output();
        assert_eq!(ran.code(), 125, "{point}: {}", ran.describe());
        assert!(
            ran.err
                .contains(&format!("stopped on purpose at '{point}'")),
            "{point}: {}",
            ran.describe()
        );
        assert!(
            wait_until(5, || hosts_running(&needle(&[
                "__check",
                "exit",
                "7",
                &mark()
            ]))
            .is_empty()),
            "{point}: a process of the cell stayed"
        );
    }
}

#[test]
fn a_connection_the_program_keeps_carries_each_request_judged_with_its_address_taken_out() {
    if unavailable().is_some() {
        return;
    }
    let first = Kept::start();
    let second = Kept::start();
    // A place that listens and that no rule names: nothing may come to it.
    let nowhere = Host::start();
    let dir = scratch("kept");
    let key = at(&dir.join("key"));
    let record = at(&dir.join("record"));
    let (a, b, c) = (
        first.port.to_string(),
        second.port.to_string(),
        nowhere.port.to_string(),
    );
    let ran = run(&chain(&[
        system(),
        list(&[
            "--reach",
            &format!("127.0.0.1:{a}"),
            "--reach",
            &format!("127.0.0.1:{b}"),
            "--record",
            &record,
            "--record-key",
            &key,
        ]),
        list(&["--", BIN, "__check", "gate-kept"]),
        list(&[&a, &b, &a, &c]),
    ]))
    .output();
    assert_eq!(ran.code(), 0, "{}", ran.describe());
    // Three requests carried, to two places on one connection, and the
    // fourth refused, by rule.
    assert_eq!(note(&ran, "gate-kept"), "status=200,200,200,403");
    wait_until(5, || first.asked().len() == 2 && second.asked().len() == 1);
    // Each reached the other side in the form a server takes from one of
    // its own, and not in the form a proxy is asked in.
    assert_eq!(
        first.asked(),
        ["GET /asked-0 HTTP/1.1", "GET /asked-2 HTTP/1.1"]
    );
    assert_eq!(second.asked(), ["GET /asked-1 HTTP/1.1"]);
    assert_eq!(nowhere.taken(), 0);
    assert_eq!(
        ran.err
            .matches(&format!("refused '127.0.0.1:{c}' over http"))
            .count(),
        1,
        "{}",
        ran.err
    );

    // The record: a line for each place the connection went to, and one for
    // the request refused.
    let lines: Vec<serde_json::Value> = text(Path::new(&record))
        .lines()
        .map(|line| serde_json::from_str(line).expect("a line of the record"))
        .collect();
    assert_eq!(lines.len(), 5, "{lines:?}");
    let entry = lines.last().unwrap();
    assert_eq!(entry["gate"]["connections"], 4, "{entry}");
    assert_eq!(entry["gate"]["refused"], 1, "{entry}");
    let told: Vec<serde_json::Value> = lines[..4]
        .iter()
        .map(|line| serde_json::json!([line["asked"], line["ended"], line["requests"]]))
        .collect();
    assert_eq!(
        told,
        [
            serde_json::json!([format!("127.0.0.1:{a}"), "moved", 1]),
            serde_json::json!([format!("127.0.0.1:{b}"), "moved", 1]),
            serde_json::json!([format!("127.0.0.1:{a}"), "moved", 1]),
            serde_json::json!([format!("127.0.0.1:{c}"), "refused", 0]),
        ]
    );
    for line in &lines[..3] {
        assert_eq!(line["received"], FROM_THE_HOST.len(), "{line}");
        assert_eq!(line["why"], serde_json::Value::Null, "{line}");
    }
    assert_eq!(
        lines[3]["why"],
        format!("no rule of the gate names 127.0.0.1:{c}")
    );
    assert_eq!(
        (lines[3]["sent"].as_u64(), lines[3]["received"].as_u64()),
        (Some(0), Some(0))
    );
    // The chain holds the lines of the connections and the line of the cell.
    let verified = plain(&["verify", &record]);
    assert_eq!(verified.code(), 0, "{}", verified.describe());
    assert!(
        verified.out.starts_with("whole: 5 lines"),
        "{}",
        verified.out
    );
}

#[test]
fn a_tunnel_to_a_name_speaks_tls_only_to_the_server_it_was_opened_to() {
    if unavailable().is_some() {
        return;
    }
    let host = Host::start();
    let port = host.port.to_string();
    let dir = scratch("tls");
    let key = at(&dir.join("key"));
    let record = at(&dir.join("record"));
    let reach = [
        "--reach",
        &format!("localhost:{port}"),
        "--reach",
        &format!("127.0.0.0/8:{port}"),
        "--record",
        &record,
        "--record-key",
        &key,
    ];
    // A hello that names the server the tunnel was opened to goes through,
    // and the other side answers.
    let ran = checking(&reach, "gate-tls", &["localhost", &port, "localhost"]).output();
    assert_eq!(note(&ran, "gate-tls"), format!("code=0 {}", answer()));
    // One that names another server on the same address reaches nothing:
    // the tunnel was made, and is closed before a byte of it went on.
    let ran = checking(&reach, "gate-tls", &["localhost", &port, "other.example"]).output();
    assert_eq!(note(&ran, "gate-tls"), "code=0");
    assert!(
        ran.err.contains(
            "the TLS hello names other.example, not localhost, the name the tunnel was opened to"
        ),
        "{}",
        ran.err
    );
    let lines: Vec<serde_json::Value> = text(Path::new(&record))
        .lines()
        .map(|line| serde_json::from_str(line).expect("a line of the record"))
        .filter(|line: &serde_json::Value| line["kind"] == "connection")
        .collect();
    assert_eq!(lines.len(), 2, "{lines:?}");
    assert_eq!(lines[0]["tls"], "localhost", "{}", lines[0]);
    assert_eq!(lines[0]["ended"], "closed", "{}", lines[0]);
    assert_eq!(lines[1]["tls"], "other.example", "{}", lines[1]);
    assert_eq!(lines[1]["ended"], "refused", "{}", lines[1]);
    assert_eq!(lines[1]["sent"], 0, "{}", lines[1]);
    let verified = plain(&["verify", &record]);
    assert_eq!(verified.code(), 0, "{}", verified.describe());
}

/// Whether memory and processor limits can be kept here, as a profile that
/// sets them needs. Fails where they must be.
fn limits_here() -> bool {
    let out = launcher().args(["doctor", "--json"]).output().unwrap();
    let report: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    let probe = report["probes"]
        .as_array()
        .unwrap()
        .iter()
        .find(|probe| probe["name"] == "cell limits (--memory, --cpus)")
        .expect("doctor reports the limits")
        .clone();
    if probe["status"] == "ok" {
        return true;
    }
    assert!(
        std::env::var_os("RSANDBOX_REQUIRE_LIMITS").is_none(),
        "limits are required here, and doctor says: {}",
        probe["detail"]
    );
    eprintln!("skipped: no limits on this machine: {}", probe["detail"]);
    false
}

#[test]
fn the_package_profile_reaches_the_registries_alone_and_keeps_every_refusal() {
    if unavailable().is_some() || !limits_here() {
        return;
    }
    let dir = scratch("package");
    let key = at(&dir.join("key"));
    let record = at(&dir.join("record"));
    // What a package's script asks for beyond the registries is refused,
    // before any resolver hears of it, and kept.
    let ran = run(&chain(&[
        list(&[
            "--ro",
            &format!("{EXE}={BIN}"),
            "--profile",
            "package",
            "--record",
            &record,
            "--record-key",
            &key,
        ]),
        list(&["--", BIN, "__check", "gate-socks", "collect.example", "443"]),
    ]))
    .output();
    assert_eq!(note(&ran, "gate-socks"), "code=2");
    let lines: Vec<serde_json::Value> = text(Path::new(&record))
        .lines()
        .map(|line| serde_json::from_str(line).expect("a line of the record"))
        .collect();
    assert_eq!(lines.len(), 2, "{lines:?}");
    let (refused, entry) = (&lines[0], &lines[1]);
    assert_eq!(refused["kind"], "connection", "{refused}");
    assert_eq!(refused["name"], "collect.example", "{refused}");
    assert_eq!(refused["ended"], "refused", "{refused}");
    assert_eq!(refused["sent"], 0, "{refused}");
    assert_eq!(entry["profile"], "package", "{entry}");
    assert_eq!(entry["memory_limit"], 4u64 << 30, "{entry}");
    assert_eq!(entry["tmpfs_size"], 2u64 << 30, "{entry}");
    let rules: Vec<&str> = entry["gate"]["rules"]
        .as_array()
        .unwrap()
        .iter()
        .map(|rule| rule.as_str().unwrap())
        .collect();
    assert!(rules.contains(&"pypi.org:443"), "{entry}");
    assert!(rules.contains(&"registry.npmjs.org:443"), "{entry}");
    // A registry's name on another port is not a registry.
    let ran = run(&chain(&[
        list(&["--ro", &format!("{EXE}={BIN}"), "--profile", "package"]),
        list(&["--", BIN, "__check", "gate-socks", "pypi.org", "80"]),
    ]))
    .output();
    assert_eq!(note(&ran, "gate-socks"), "code=2");
}
