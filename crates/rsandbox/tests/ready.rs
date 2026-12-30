// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The rSandBox Project and contributors

//! Cells that the server of `rsandbox mcp` builds before they are called for,
//! tested from the outside: each call gets the cell it would have got, built
//! of what is on the host when it is called, judged by the rules as they are
//! then, and shares it with no other call.
//!
//! Where a host cannot provide cells, the tests say so and return. Set
//! `RSANDBOX_REQUIRE_CELLS=1` to make that a failure, as continuous
//! integration does.
// A test that cannot start the server has nothing left to test: it may panic
// there and say why.
#![allow(clippy::unwrap_used, clippy::expect_used)]

mod client;

use client::{Client, EXE, alive, call_of, children_of, descendants_of, unavailable, wait_until};
use serde_json::{Value, json};
use std::io::{Read, Write};
use std::net::TcpListener;
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// Where the tests put the program inside a cell.
const BIN: &str = "/rsandbox/rsandbox";

// ---- the helpers ----------------------------------------------------------------------------

/// A directory of this test's own, removed when it is dropped.
struct Scratch(PathBuf);

impl Scratch {
    fn new() -> Scratch {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let n = NEXT.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!("rsandbox-ready-{}-{n}", std::process::id()));
        drop(std::fs::remove_dir_all(&path));
        std::fs::create_dir_all(&path).unwrap();
        Scratch(std::fs::canonicalize(&path).unwrap())
    }

    fn path(&self, under: &str) -> String {
        self.0.join(under).display().to_string()
    }

    fn dir(&self, under: &str) -> String {
        std::fs::create_dir_all(self.0.join(under)).unwrap();
        self.path(under)
    }

    fn file(&self, under: &str, holds: &str) -> String {
        std::fs::write(self.0.join(under), holds).unwrap();
        self.path(under)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        drop(std::fs::remove_dir_all(&self.0));
    }
}

/// The server's arguments for a cell with a shell and `more`.
fn with(more: &[&str]) -> Vec<String> {
    let mut args: Vec<String> = [
        "--ro",
        "/usr",
        "--ro",
        "/etc",
        "--env",
        "PATH=/usr/bin:/bin",
        "--ro",
    ]
    .iter()
    .map(ToString::to_string)
    .collect();
    args.push(format!("{EXE}={BIN}"));
    args.extend(more.iter().map(ToString::to_string));
    args
}

/// Start the server with a shell and `more` for its cells.
fn serving(more: &[&str]) -> Client {
    started(&[], more)
}

/// As [`serving`], with options of the server's own first.
fn started(options: &[&str], more: &[&str]) -> Client {
    let mut command = Command::new(EXE);
    command
        .arg("mcp")
        .env("XDG_STATE_HOME", env!("CARGO_TARGET_TMPDIR"))
        .args(options)
        .args(with(more))
        .env_remove("SSH_AUTH_SOCK")
        .env_remove("XDG_RUNTIME_DIR");
    Client::from(command)
}

/// Whether the locks are on `process`: the last of them is the call filter,
/// and a cell that has it is built.
fn locked(process: u32) -> bool {
    std::fs::read_to_string(format!("/proc/{process}/status"))
        .is_ok_and(|status| status.lines().any(|line| line == "Seccomp:\t2"))
}

/// The cells that are built and wait, each as its launcher, its stage and its
/// first process.
fn waiting(server: u32) -> Vec<[u32; 3]> {
    children_of(server)
        .into_iter()
        .filter_map(|launcher| {
            let [stage] = children_of(launcher)[..] else {
                return None;
            };
            let [init] = children_of(stage)[..] else {
                return None;
            };
            (locked(init) && children_of(init).is_empty()).then_some([launcher, stage, init])
        })
        .collect()
}

/// Wait until `count` cells are built and wait, and give the first.
fn one_waits(client: &Client, count: usize) -> [u32; 3] {
    let server = client.child.id();
    assert!(
        wait_until(20, || waiting(server).len() == count),
        "{count} cells never waited: {:?}",
        waiting(server)
    );
    waiting(server)[0]
}

/// Run a shell's `script` once a cell waits, and say whether that cell served.
fn call(client: &mut Client, script: &str) -> (bool, Value) {
    one_waits(client, 1);
    called(client, script)
}

/// Run a shell's `script` now, and say whether a cell that waited served.
fn called(client: &mut Client, script: &str) -> (bool, Value) {
    let (_, line) = client.run("1", &["sh", "-c", script]);
    (line["ready"] == true, line)
}

/// End the server, which must have nothing to complain of, and leave nothing.
fn over(client: Client) {
    let all = descendants_of(client.child.id());
    let (status, took, err, _) = client.end();
    assert!(status.success(), "{status}: {err}");
    assert!(err.is_empty(), "{err}");
    assert!(took < Duration::from_secs(5), "{took:?}");
    assert!(
        all.iter().all(|process| !alive(*process)),
        "a process outlived the server: {all:?}"
    );
}

/// A server on the loopback that answers every connection with a line.
fn a_host() -> u16 {
    let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { break };
            std::thread::spawn(move || {
                let _ = stream.set_read_timeout(Some(Duration::from_millis(500)));
                let _ = stream.read(&mut [0u8; 256]);
                let _ = stream.write_all(b"from the host\n");
            });
        }
    });
    port
}

/// The second `at` as an engagement spells it.
fn spelled(at: u64) -> String {
    let out = Command::new("date")
        .args(["-u", "-d", &format!("@{at}"), "+%Y-%m-%dT%H:%M:%SZ"])
        .output()
        .expect("date");
    String::from_utf8(out.stdout).unwrap().trim().to_string()
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

// ---- one call, one cell -------------------------------------------------------------------------

#[test]
fn a_cell_that_waited_serves_one_call_and_no_other() {
    if unavailable().is_some() {
        return;
    }
    let mut client = serving(&["--tmpfs", "/tmp"]);
    let mut seen = Vec::new();
    for _ in 0..4 {
        let [launcher, stage, init] = one_waits(&client, 1);
        // What a call leaves in the cell would be there for the next, were it
        // the same cell: a file, a process, and the name of the cell.
        let (ready, line) = called(
            &mut client,
            "ls /tmp; echo x > /tmp/left; sleep 60 & ls /proc | grep -c '^[0-9]'; hostname",
        );
        assert!(ready, "{line}");
        let cell = line["cell"].as_str().unwrap().to_string();
        // Its first process, the shell, the sleep, `ls` and `grep`; `ls` may
        // have looked before `grep` was there.
        let said = line["stdout"].as_str().unwrap();
        let mut said = said.lines();
        let count: u32 = said.next().unwrap().parse().unwrap();
        assert!((4..=5).contains(&count), "{line}");
        assert_eq!(said.next(), Some(cell.as_str()), "{line}");
        // The cell that waited is the one that ran it, and is gone with it.
        for process in [launcher, stage, init] {
            assert!(!alive(process), "{process} is still there");
            assert!(!seen.contains(&process.to_string()), "{seen:?}");
            seen.push(process.to_string());
        }
        assert!(!seen.contains(&cell), "{seen:?}");
        seen.push(cell);
    }
    over(client);
}

#[test]
fn as_many_wait_as_were_asked_for() {
    if unavailable().is_some() {
        return;
    }
    // None: each call has its cell built, and nothing is there in between.
    let mut client = started(&["--ready", "0"], &[]);
    let (ready, line) = called(&mut client, "echo here");
    assert_eq!((ready, &line["stdout"]), (false, &json!("here\n")));
    assert!(line.get("ready").is_none(), "{line}");
    std::thread::sleep(Duration::from_millis(200));
    assert_eq!(children_of(client.child.id()), Vec::<u32>::new());
    over(client);
    // Three, and three calls at once find each its own.
    let mut client = started(&["--ready", "3"], &[]);
    one_waits(&client, 3);
    for id in ["1", "2", "3"] {
        let command = ["sh", "-c", "hostname; sleep 0.3"];
        client.tell(&call_of(id, "run", json!({ "command": command })));
    }
    let mut cells = Vec::new();
    for _ in 0..3 {
        let answer = client.read();
        let line: Value =
            serde_json::from_str(answer["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
        assert_eq!(line["ready"], true, "{line}");
        assert_eq!(
            line["stdout"],
            format!("{}\n", line["cell"].as_str().unwrap())
        );
        cells.push(line["cell"].to_string());
    }
    cells.sort();
    cells.dedup();
    assert_eq!(cells.len(), 3, "{cells:?}");
    one_waits(&client, 3);
    over(client);
}

#[test]
fn a_cell_that_waited_holds_nothing_of_the_launcher_or_the_server() {
    if unavailable().is_some() {
        return;
    }
    let mut client = serving(&[]);
    let (ready, line) = call(
        &mut client,
        "for fd in /proc/self/fd/*; do echo ${fd##*/}; done; \
         grep -E '^(NoNewPrivs|Seccomp|CapEff|SigBlk|SigIgn|SigCgt):' /proc/self/status",
    );
    assert!(ready, "{line}");
    let waited = line["stdout"].clone();
    let mut other = started(&["--ready", "0"], &[]);
    let (ready, line) = called(
        &mut other,
        "for fd in /proc/self/fd/*; do echo ${fd##*/}; done; \
         grep -E '^(NoNewPrivs|Seccomp|CapEff|SigBlk|SigIgn|SigCgt):' /proc/self/status",
    );
    assert!(!ready, "{line}");
    assert_eq!(waited, line["stdout"]);
    // The streams, and what the shell opened to list them.
    assert!(
        waited.as_str().unwrap().starts_with("0\n1\n2\n")
            && waited.as_str().unwrap().contains("Seccomp:\t2"),
        "{waited}"
    );
    over(client);
    over(other);
}

// ---- the options of the call --------------------------------------------------------------------

#[test]
fn the_call_says_where_and_how_long_and_not_the_building() {
    if unavailable().is_some() {
        return;
    }
    let scratch = Scratch::new();
    let work = scratch.dir("work/deep");
    let mut client = serving(&["--ro", &work, "--time", "2"]);
    // The time counts from the call, however long the cell waited.
    one_waits(&client, 1);
    std::thread::sleep(Duration::from_millis(2300));
    let (ready, line) = called(&mut client, "sleep 0.2; echo in time");
    assert!(ready, "{line}");
    assert_eq!(line["stdout"], "in time\n", "{line}");
    assert!(line["total_ms"].as_u64().unwrap() < 2300, "{line}");
    // And it does run out.
    let (ready, line) = call(&mut client, "sleep 20");
    assert!(ready, "{line}");
    assert_eq!(line["ended"], "time-limit", "{line}");
    over(client);
    // Where it starts is said by the call.
    let mut client = serving(&["--ro", &work]);
    one_waits(&client, 1);
    let (_, line) = client.run_in("1", Some(&work), &["pwd"]);
    assert_eq!(line["ready"], true, "{line}");
    assert_eq!(line["stdout"], format!("{work}\n"), "{line}");
    // Where that is no directory, nothing runs, and the line says so.
    one_waits(&client, 1);
    let (_, line) = client.run_in("1", Some("/no/such/dir"), &["echo", "ran"]);
    assert_eq!(line["ready"], true, "{line}");
    assert_eq!(line["ended"], "failed", "{line}");
    assert_eq!(line["stdout"], "", "{line}");
    assert!(line["error"].as_str().unwrap().contains("/no/such/dir"));
    // And a program that is not there.
    one_waits(&client, 1);
    let (_, line) = client.run("1", &["no-such-program"]);
    assert_eq!(line["ended"], "failed", "{line}");
    over(client);
}

#[test]
fn a_command_of_any_length_comes_whole() {
    if unavailable().is_some() {
        return;
    }
    let mut client = serving(&[]);
    // One that the waiting cell is told at once, and one that is more than
    // can be told it without waiting: the cell is built for that one.
    for (words, length) in [(1usize, 100_000usize), (6, 120_000)] {
        one_waits(&client, 1);
        let long = "x".repeat(length);
        let mut command = vec!["sh", "-c", "for a; do echo ${#a}; done; echo $#", "sh"];
        command.extend(std::iter::repeat_n(long.as_str(), words));
        let (_, line) = client.run("1", &command);
        let expected = format!("{}{words}\n", format!("{length}\n").repeat(words));
        assert_eq!(line["stdout"], expected, "{line}");
        assert_eq!(line["code"], 0, "{line}");
        assert_eq!(line["ready"] == true, words == 1, "{line}");
    }
    over(client);
}

// ---- what is there now, and not what was --------------------------------------------------------

#[test]
fn what_takes_the_place_of_a_grant_is_what_the_cell_gets() {
    if unavailable().is_some() {
        return;
    }
    let scratch = Scratch::new();
    let work = scratch.dir("work");
    let file = scratch.file("file", "first\n");
    scratch.file("work/note", "first\n");
    let mut client = serving(&["--rw", &work, "--ro", &file]);
    let script = format!("cat {work}/note {file}; echo cell > {work}/written");
    let written = scratch.path("work/written");
    let check = |client: &mut Client, ready: bool, note: &str, holds: &str, what: &str| {
        let _ = std::fs::remove_file(&written);
        let (served, line) = called(client, &script);
        assert_eq!(
            line["stdout"],
            format!("{note}\n{holds}\n"),
            "{what}: {line}"
        );
        assert_eq!(served, ready, "{what}: {line}");
        // What it writes is in the directory that is there now.
        assert_eq!(
            std::fs::read_to_string(&written).unwrap(),
            "cell\n",
            "{what}"
        );
    };
    one_waits(&client, 1);
    check(&mut client, true, "first", "first", "nothing changed");
    // What is in a directory, or in a file, is seen as it is.
    one_waits(&client, 1);
    scratch.file("work/note", "second\n");
    scratch.file("file", "second\n");
    check(
        &mut client,
        true,
        "second",
        "second",
        "what they hold changed",
    );
    // Another directory in its place.
    one_waits(&client, 1);
    std::fs::rename(&work, scratch.path("old")).unwrap();
    std::fs::remove_file(scratch.path("old/written")).unwrap();
    scratch.dir("work");
    scratch.file("work/note", "third\n");
    check(&mut client, false, "third", "second", "a directory renamed");
    assert!(!Path::new(&scratch.path("old/written")).exists());
    // Removed, and made again under the same name.
    one_waits(&client, 1);
    std::fs::remove_dir_all(&work).unwrap();
    scratch.dir("work");
    scratch.file("work/note", "fourth\n");
    check(
        &mut client,
        false,
        "fourth",
        "second",
        "a directory made again",
    );
    // A file replaced, as editors and package managers do it.
    one_waits(&client, 1);
    scratch.file("new", "third\n");
    std::fs::rename(scratch.path("new"), &file).unwrap();
    check(&mut client, false, "fourth", "third", "a file replaced");
    // The next cell that waits is of what is there now, and serves.
    one_waits(&client, 1);
    check(
        &mut client,
        true,
        "fourth",
        "third",
        "nothing changed again",
    );
    // A link in its place leads where it leads now.
    one_waits(&client, 1);
    std::fs::rename(&work, scratch.path("moved")).unwrap();
    scratch.file("moved/note", "by a link\n");
    std::os::unix::fs::symlink(scratch.path("moved"), &work).unwrap();
    let (served, line) = called(&mut client, "ls /tmp 2>&1; true");
    assert!(!served, "{line}");
    // Gone: the call says so, and nothing runs.
    std::fs::remove_file(&work).unwrap();
    std::fs::rename(scratch.path("moved"), &work).unwrap();
    std::thread::sleep(Duration::from_millis(100));
    let (_, line) = client.run("1", &["true"]);
    assert_eq!(line["ended"], "exit", "{line}");
    one_waits(&client, 1);
    std::fs::remove_file(&file).unwrap();
    let (_, line) = client.run("1", &["true"]);
    assert_eq!(line["ended"], "failed", "{line}");
    assert!(line["error"].as_str().unwrap().contains(&file), "{line}");
    over(client);
}

#[test]
fn a_mount_made_in_a_grant_is_in_the_next_cell_and_one_elsewhere_changes_nothing() {
    if unavailable().is_some() {
        return;
    }
    // The server in a user and a mount namespace of its own, where this user
    // may mount.
    let itself = |args: &[&str]| {
        let mut command = Command::new("unshare");
        command.args(["--user", "--map-root-user", "--mount"]);
        command.args(args);
        command
    };
    if !itself(&[EXE, "run", "--ro", "/usr", "--", "/usr/bin/true"])
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|status| status.success())
    {
        eprintln!("skipped: no cell in a namespace of this user's here");
        return;
    }
    let scratch = Scratch::new();
    let work = scratch.dir("work");
    scratch.dir("work/sub");
    let other = scratch.dir("other");
    let args = with(&["--ro", &work]);
    let mut all = vec![EXE, "mcp"];
    all.extend(args.iter().map(String::as_str));
    let mut client = Client::from(itself(&all));
    let server = client.child.id().to_string();
    let within = |command: &[&str]| {
        let status = Command::new("nsenter")
            .args([
                "--target",
                &server,
                "--user",
                "--mount",
                "--preserve-credentials",
            ])
            .args(command)
            .status()
            .expect("nsenter");
        assert!(status.success(), "{command:?}: {status}");
    };
    let script = format!("ls {work}/sub");
    let (ready, line) = call(&mut client, &script);
    assert_eq!((ready, &line["stdout"]), (true, &json!("")), "{line}");
    // Not in a grant: the cell that waits is the one.
    one_waits(&client, 1);
    within(&["mount", "-t", "tmpfs", "none", &other]);
    let (ready, line) = called(&mut client, &script);
    assert_eq!((ready, &line["stdout"]), (true, &json!("")), "{line}");
    // In a grant: the next cell has it.
    one_waits(&client, 1);
    let sub = format!("{work}/sub");
    within(&["mount", "-t", "tmpfs", "none", &sub]);
    within(&["touch", &format!("{sub}/mounted")]);
    let (ready, line) = called(&mut client, &script);
    assert_eq!(line["stdout"], "mounted\n", "{line}");
    assert!(!ready, "{line}");
    // And once it is gone, the next has it no more.
    one_waits(&client, 1);
    within(&["umount", &sub]);
    let (ready, line) = called(&mut client, &script);
    assert_eq!((ready, &line["stdout"]), (false, &json!("")), "{line}");
    over(client);
}

#[test]
fn a_socket_that_appears_is_closed_in_the_cell_that_is_called() {
    if unavailable().is_some() {
        return;
    }
    let scratch = Scratch::new();
    let run = scratch.dir("run");
    let mut client = serving(&["--ro", &run]);
    let socket = format!("{run}/docker.sock");
    let script = format!("test -S {socket} && echo open; test -e {socket} && echo there; true");
    let (ready, line) = call(&mut client, &script);
    assert_eq!((ready, &line["stdout"]), (true, &json!("")), "{line}");
    one_waits(&client, 1);
    let _listener = UnixListener::bind(&socket).unwrap();
    let (ready, line) = called(&mut client, &script);
    assert_eq!(
        (ready, &line["stdout"]),
        (false, &json!("there\n")),
        "{line}"
    );
    // The next cell that waits was built with it closed.
    let (ready, line) = call(&mut client, &script);
    assert_eq!(
        (ready, &line["stdout"]),
        (true, &json!("there\n")),
        "{line}"
    );
    over(client);
}

// ---- the rules as they are at the call ----------------------------------------------------------

#[test]
fn a_secret_that_appears_with_a_way_out_is_refused_at_the_call() {
    if unavailable().is_some() {
        return;
    }
    let scratch = Scratch::new();
    let work = scratch.dir("work");
    let mut client = serving(&["--ro", &work, "--reach", "127.0.0.1:9"]);
    let (ready, line) = call(&mut client, "echo ran");
    assert_eq!((ready, &line["stdout"]), (true, &json!("ran\n")), "{line}");
    assert_eq!(line["exposed"], false, "{line}");
    let [launcher, stage, init] = one_waits(&client, 1);
    scratch.file("work/.env", "TOKEN=1\n");
    let (_, line) = called(&mut client, "echo ran");
    assert_eq!(line["ended"], "failed", "{line}");
    assert_eq!(line["stdout"], "", "{line}");
    assert_eq!(line["exposed"], true, "{line}");
    assert!(
        line["error"].as_str().unwrap().starts_with("refused"),
        "{line}"
    );
    assert!(line.get("ready").is_none(), "{line}");
    // The cell that waited is gone, and ran nothing.
    assert!(
        wait_until(5, || ![launcher, stage, init].iter().any(|it| alive(*it))),
        "the cell that waited is still there"
    );
    // Taken away, it runs again.
    std::fs::remove_file(scratch.path("work/.env")).unwrap();
    let (_, line) = call(&mut client, "echo ran");
    assert_eq!(line["stdout"], "ran\n", "{line}");
    over(client);
}

#[test]
fn the_profile_is_the_one_there_at_the_call() {
    if unavailable().is_some() {
        return;
    }
    let scratch = Scratch::new();
    let work = scratch.dir("work");
    let profile = scratch.path("profile.json");
    let write = |rw: bool, effect: &str| {
        let mut said = json!({
            "description": "A test",
            "rules": [{ "effect": effect, "reason": "The test says so." }],
        });
        said[if rw { "rw" } else { "ro" }] = json!([work]);
        std::fs::write(&profile, said.to_string()).unwrap();
    };
    write(true, "allow");
    let probe = Command::new(EXE)
        .args(["plan", "--profile", &profile])
        .output()
        .unwrap();
    assert!(
        probe.status.success(),
        "the profile of this test is not one: {}",
        String::from_utf8_lossy(&probe.stderr)
    );
    let mut client = serving(&["--profile", &profile]);
    let script = format!("echo x > {work}/written && echo wrote");
    let (ready, line) = call(&mut client, &script);
    assert_eq!(
        (ready, &line["stdout"]),
        (true, &json!("wrote\n")),
        "{line}"
    );
    // What it granted for writing it grants for reading now.
    one_waits(&client, 1);
    write(false, "allow");
    let (ready, line) = called(&mut client, &script);
    assert_eq!((ready, &line["stdout"]), (false, &json!("")), "{line}");
    // What it allowed it refuses now.
    write(true, "allow");
    let (_, line) = called(&mut client, "true");
    assert_eq!(line["ended"], "exit", "{line}");
    one_waits(&client, 1);
    write(true, "deny");
    let (_, line) = called(&mut client, "echo ran");
    assert_eq!(line["stdout"], "", "{line}");
    assert!(
        line["error"].as_str().unwrap().starts_with("refused"),
        "{line}"
    );
    over(client);
}

#[test]
fn the_options_of_the_cell_are_those_of_the_call() {
    if unavailable().is_some() {
        return;
    }
    let scratch = Scratch::new();
    let profile = scratch.path("profile.json");
    let write = |more: &Value| {
        let mut said = json!({ "description": "A test", "rules": [{ "effect": "allow" }] });
        for (name, value) in more.as_object().unwrap() {
            said[name] = value.clone();
        }
        std::fs::write(&profile, said.to_string()).unwrap();
    };
    let script = "echo ${SAID:-nothing}; test -d /room && echo room; \
                  test -e /dev/null && echo devices; true";
    write(&json!({}));
    let mut client = serving(&["--profile", &profile]);
    let plain = json!("nothing\ndevices\n");
    // Each is another cell than the one that waits, by one option alone.
    for (more, expected) in [
        (json!({ "env": { "SAID": "one" } }), "one\ndevices\n"),
        (json!({ "tmpfs": ["/room"] }), "nothing\nroom\ndevices\n"),
        (json!({ "pids": 64 }), "nothing\ndevices\n"),
        (json!({ "reach": ["127.0.0.1:9"] }), "nothing\ndevices\n"),
        (json!({ "nodev": true }), "nothing\n"),
    ] {
        let (ready, line) = call(&mut client, script);
        assert_eq!((ready, &line["stdout"]), (true, &plain), "{line}");
        one_waits(&client, 1);
        write(&more);
        let (ready, line) = called(&mut client, script);
        assert_eq!(line["stdout"], expected, "{more}: {line}");
        assert!(!ready, "{more}: {line}");
        // Back to the plain one, which is another cell again.
        one_waits(&client, 1);
        write(&json!({}));
        let (ready, line) = called(&mut client, script);
        assert_eq!((ready, &line["stdout"]), (false, &plain), "{more}: {line}");
    }
    over(client);
}

#[test]
fn the_gate_of_a_cell_that_waited_holds_to_the_rules_of_the_call() {
    if unavailable().is_some() {
        return;
    }
    let scratch = Scratch::new();
    let hosts = [a_host(), a_host()];
    let profile = scratch.path("profile.json");
    let write = |port: u16| {
        let said = json!({
            "description": "A test", "rules": [{ "effect": "allow" }],
            "reach": [format!("127.0.0.1:{port}")],
        });
        std::fs::write(&profile, said.to_string()).unwrap();
    };
    write(hosts[0]);
    let mut client = serving(&["--profile", &profile]);
    // The cell is the same whatever its gate lets through: it is the one that
    // waited, each time, and what it reaches is what the profile says now.
    for (granted, asked) in [(0, 0), (1, 0), (1, 1), (0, 1), (0, 0)] {
        one_waits(&client, 1);
        write(hosts[granted]);
        let to = format!("127.0.0.1:{}", hosts[asked]);
        let (_, line) = client.run("1", &[BIN, "__check", "gate-connect", &to]);
        let reached = line["stdout"].as_str().unwrap().contains("from the host");
        assert_eq!(reached, granted == asked, "{granted} {asked}: {line}");
        assert_eq!(line["ready"], true, "{line}");
        assert_eq!(
            line["gate"]["rules"],
            json!([format!("127.0.0.1:{}", hosts[granted])]),
            "{line}"
        );
    }
    over(client);
}

#[test]
fn an_engagement_is_asked_at_the_call_and_holds_the_gate_of_a_cell_that_waited() {
    if unavailable().is_some() {
        return;
    }
    let scratch = Scratch::new();
    let (inside, outside) = (a_host(), a_host());
    let file = scratch.path("engagement.json");
    let write = |within: &[String], not_after: &str| {
        let engagement = json!({
            "engagement": "A test",
            "authorized_by": "A. Person, Example Ltd",
            "not_after": not_after,
            "in_scope": within,
        });
        std::fs::write(&file, engagement.to_string()).unwrap();
    };
    let all = format!("127.0.0.1:{inside}");
    let years = "2999-01-01T00:00:00Z";
    write(std::slice::from_ref(&all), years);
    let mut client = serving(&["--reach", &all, "--engagement", &file]);
    let asks = |client: &mut Client, port: u16| {
        let to = format!("127.0.0.1:{port}");
        let (_, line) = client.run("1", &[BIN, "__check", "gate-connect", &to]);
        let said = line["stdout"].as_str().unwrap();
        (said.contains("from the host"), line)
    };
    one_waits(&client, 1);
    let (reached, line) = asks(&mut client, inside);
    assert!(reached, "{line}");
    assert_eq!(line["ready"], true, "{line}");
    assert_eq!(line["gate"]["connections"], 1, "{line}");
    let first = line["engagement"]["digest"].clone();
    one_waits(&client, 1);
    let (reached, line) = asks(&mut client, outside);
    assert!(!reached, "{line}");
    assert_eq!(line["ready"], true, "{line}");
    assert_eq!(line["gate"]["refused"], 1, "{line}");
    // Another scope, which does not hold what the cell is to reach.
    one_waits(&client, 1);
    write(&[format!("127.0.0.1:{outside}")], years);
    let (_, line) = asks(&mut client, inside);
    assert!(
        line["error"].as_str().unwrap().starts_with("refused"),
        "{line}"
    );
    // What the cell is to reach is in scope, and part of it is taken out: the
    // cell that waited is the one, and its gate holds to the scope of now.
    write(std::slice::from_ref(&all), years);
    let (reached, line) = asks(&mut client, inside);
    assert!(reached, "{line}");
    let rules = [inside, outside].map(|port| format!("127.0.0.0/8:{port}"));
    write(&["127.0.0.0/8:1-65535".to_string()], years);
    let mut narrower = serving(&[
        "--reach",
        &rules[0],
        "--reach",
        &rules[1],
        "--engagement",
        &file,
    ]);
    let (reached, line) = asks(&mut narrower, inside);
    assert!(reached, "{line}");
    one_waits(&narrower, 1);
    let mut said: Value = serde_json::from_str(&std::fs::read_to_string(&file).unwrap()).unwrap();
    said["out_of_scope"] = json!([all]);
    std::fs::write(&file, said.to_string()).unwrap();
    let (reached, line) = asks(&mut narrower, inside);
    assert!(!reached, "{line}");
    assert_eq!(line["ready"], true, "{line}");
    one_waits(&narrower, 1);
    let (reached, line) = asks(&mut narrower, outside);
    assert!(reached, "{line}");
    over(narrower);
    // One that holds it, and ends soon: the cell that waited is told of it as
    // it is now, and ends with it.
    let mut ends = 0;
    let told = [5, 20, 80].into_iter().any(|seconds| {
        ends = now() + seconds;
        write(&[all.clone(), "192.0.2.0/24".to_string()], &spelled(ends));
        one_waits(&client, 1);
        let (reached, line) = asks(&mut client, inside);
        // A machine that waits for its disk may be later than that.
        if !reached && now() >= ends {
            return false;
        }
        assert!(reached, "{line}");
        assert_ne!(line["engagement"]["digest"], first, "{line}");
        assert!(line["time_limit"].as_u64().unwrap() <= seconds, "{line}");
        true
    });
    assert!(told, "a minute was not enough to make a call in");
    // Over while the cell waited: refused at the call.
    one_waits(&client, 1);
    assert!(wait_until(90, || now() > ends));
    let (_, line) = asks(&mut client, inside);
    assert_eq!(line["stdout"], "", "{line}");
    assert!(
        line["error"].as_str().unwrap().contains("ended at"),
        "{line}"
    );
    over(client);
}

#[test]
fn the_record_of_cells_that_waited_is_whole_and_says_so() {
    if unavailable().is_some() {
        return;
    }
    let scratch = Scratch::new();
    let record = scratch.path("record");
    let mut client = serving(&["--record", &record]);
    let mut cells = Vec::new();
    for script in ["true", "exit 3", "true"] {
        let (ready, line) = call(&mut client, script);
        assert!(ready, "{line}");
        cells.push(line["cell"].clone());
    }
    // The cell that waits now has run nothing, and is in no record.
    one_waits(&client, 1);
    over(client);
    let kept: Vec<Value> = std::fs::read_to_string(&record)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    let of = |field: &str| {
        kept.iter()
            .map(|line| line[field].clone())
            .collect::<Vec<_>>()
    };
    assert_eq!(of("cell"), cells);
    assert_eq!(of("ready"), [true, true, true]);
    assert_eq!(of("code"), [0, 3, 0]);
    let verified = Command::new(EXE)
        .args(["verify", &record])
        .output()
        .unwrap();
    assert!(
        verified.status.success(),
        "{}",
        String::from_utf8_lossy(&verified.stderr)
    );
}

// ---- when something ends early ------------------------------------------------------------------

#[test]
fn whatever_of_a_waiting_cell_is_killed_the_next_call_is_served() {
    if unavailable().is_some() {
        return;
    }
    let mut client = serving(&[]);
    let server = client.child.id();
    for (which, signal) in [
        (0, "KILL"),
        (0, "TERM"),
        (1, "KILL"),
        (1, "TERM"),
        (2, "KILL"),
    ] {
        let cell = one_waits(&client, 1);
        let status = Command::new("kill")
            .args([format!("-{signal}"), cell[which].to_string()])
            .status()
            .unwrap();
        assert!(status.success());
        // The cell goes with any of its processes; its launcher may stay.
        assert!(
            wait_until(10, || !alive(cell[2])),
            "{signal} to {which}: the cell is still there"
        );
        let (_, line) = called(&mut client, "echo served");
        assert_eq!(line["stdout"], "served\n", "{signal} to {which}: {line}");
        assert_eq!(line["stderr"], "", "{signal} to {which}: {line}");
        assert_eq!(line["ended"], "exit", "{signal} to {which}: {line}");
    }
    one_waits(&client, 1);
    // Nothing was left behind by those either.
    assert_eq!(descendants_of(server).len(), 3);
    over(client);
}

/// Send `signal` to `process`.
fn send(signal: &str, process: u32) {
    let status = Command::new("kill")
        .args([format!("-{signal}"), process.to_string()])
        .status()
        .unwrap();
    assert!(status.success(), "{signal} to {process}");
}

/// Whether `process` is stopped, as a `STOP` leaves it.
fn is_stopped(process: u32) -> bool {
    std::fs::read_to_string(format!("/proc/{process}/status"))
        .is_ok_and(|status| status.contains("State:\tT"))
}

#[test]
fn a_call_that_comes_as_its_launcher_ends_is_another_s_and_runs_once() {
    if unavailable().is_some() {
        return;
    }
    let scratch = Scratch::new();
    let dir = scratch.dir("out");
    let ran = |name: &str| {
        std::fs::read_to_string(Path::new(&dir).join(name))
            .unwrap_or_default()
            .lines()
            .count()
    };
    let mut client = serving(&["--rw", &dir]);
    let asks =
        |id: &str, script: &str| call_of(id, "run", json!({ "command": ["sh", "-c", script] }));
    let line_of = |answer: &Value| -> Value {
        serde_json::from_str(answer["result"]["content"][0]["text"].as_str().unwrap()).unwrap()
    };
    // The launcher is held still, so that the call is given to it for certain,
    // and is asked to stop, or killed, before it could hear of it.
    for signal in ["TERM", "KILL"] {
        let [launcher, ..] = one_waits(&client, 1);
        send("STOP", launcher);
        assert!(wait_until(10, || is_stopped(launcher)));
        client.tell(&asks(
            "9",
            &format!("echo ran >> {dir}/{signal}; echo served"),
        ));
        // Another is made ready as soon as this one was given the call.
        assert!(wait_until(20, || waiting(client.child.id()).len() == 2));
        assert_eq!(ran(signal), 0);
        send(signal, launcher);
        if signal == "TERM" {
            send("CONT", launcher);
        }
        let line = line_of(&client.read());
        assert_eq!(line["stdout"], "served\n", "{signal}: {line}");
        assert_eq!(line["code"], 0, "{signal}: {line}");
        assert_eq!(ran(signal), 1, "{signal}");
    }
    // Asked to stop by the client meanwhile, it is nobody's.
    let [launcher, ..] = one_waits(&client, 1);
    send("STOP", launcher);
    assert!(wait_until(10, || is_stopped(launcher)));
    client.tell(&asks("8", &format!("echo ran >> {dir}/cancelled")));
    assert!(wait_until(20, || waiting(client.child.id()).len() == 2));
    client.tell(&json!({
        "jsonrpc": "2.0",
        "method": "notifications/cancelled",
        "params": { "requestId": "8" },
    }));
    // It is asked to stop before it goes on.
    let asked = || {
        std::fs::read_to_string(format!("/proc/{launcher}/status")).is_ok_and(|status| {
            status
                .lines()
                .filter_map(|line| line.strip_prefix("ShdPnd:\t"))
                .any(|pending| u64::from_str_radix(pending, 16).unwrap() & (1 << 14) != 0)
        })
    };
    assert!(wait_until(10, asked));
    send("CONT", launcher);
    assert!(wait_until(10, || !alive(launcher)));
    // Killed once the command runs, the call has failed, and is no other's.
    client.tell(&asks("7", &format!("echo ran >> {dir}/killed; sleep 30")));
    assert!(wait_until(20, || ran("killed") == 1));
    let busy = children_of(client.child.id())
        .into_iter()
        .find(|launcher| client::running(*launcher, "sleep") == 1)
        .unwrap();
    send("KILL", busy);
    let line = line_of(&client.read());
    assert_eq!(line["ended"], "failed", "{line}");
    let said = line["error"].as_str().unwrap();
    assert!(said.contains("no line about the cell"), "{line}");
    // One more call, so that whatever would have run has.
    let (_, line) = called(&mut client, "echo served");
    assert_eq!(line["stdout"], "served\n", "{line}");
    assert_eq!((ran("killed"), ran("cancelled")), (1, 0));
    over(client);
}

#[test]
fn a_request_to_stop_that_comes_with_the_call_is_not_forgotten() {
    if unavailable().is_some() {
        return;
    }
    // From before the launcher can have heard the call until its command has
    // run a while. The request ends the launcher that waits, and another gets
    // the call; or it ends the command. A cell that waited and whose command
    // ran to its end was asked to stop and did not.
    let mut client = serving(&[]);
    let mut ended = Vec::new();
    for after in (0..4_000).step_by(100) {
        let [launcher, ..] = one_waits(&client, 1);
        client.tell(&call_of("5", "run", json!({ "command": ["sleep", "1.5"] })));
        std::thread::sleep(Duration::from_micros(after));
        rsandbox_sys::linux::signal::send_to(
            i32::try_from(launcher).unwrap(),
            rsandbox_sys::linux::SIGTERM,
        )
        .unwrap();
        let answer = client.read();
        let line: Value =
            serde_json::from_str(answer["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
        let stopped = line["ended"] == "stopped" && line["signal"] == 15;
        let another_s = line["ended"] == "exit" && line["code"] == 0 && line["ready"] != true;
        assert!(stopped || another_s, "{after} microseconds after: {line}");
        ended.push((after, stopped));
    }
    // Both came about, or the moments were all on one side of the handover.
    assert!(ended.iter().any(|(_, stopped)| *stopped), "{ended:?}");
    // Nothing of it is left for the next call, which is not asked to stop.
    let (_, line) = call(&mut client, "echo served");
    assert_eq!(line["stdout"], "served\n", "{line}");
    over(client);
}

#[test]
fn a_waiting_cell_goes_with_a_server_that_is_killed() {
    if unavailable().is_some() {
        return;
    }
    let mut client = started(&["--ready", "2"], &["--reach", "127.0.0.1:9"]);
    one_waits(&client, 2);
    let all = descendants_of(client.child.id());
    assert_eq!(all.len(), 6, "{all:?}");
    client.child.kill().unwrap();
    client.child.wait().unwrap();
    assert!(
        wait_until(5, || all.iter().all(|process| !alive(*process))),
        "a waiting cell outlived the server: {all:?}"
    );
}

#[test]
fn a_waiting_cell_is_locked_and_shows_nothing_it_was_given() {
    if unavailable().is_some() {
        return;
    }
    let client = serving(&["--env", "SECRET=nobody-may-read-this"]);
    let cell = one_waits(&client, 1);
    for process in cell.into_iter().chain([client.child.id()]) {
        let shown = std::fs::read(format!("/proc/{process}/cmdline")).unwrap();
        let shown = String::from_utf8_lossy(&shown).into_owned();
        assert!(
            !shown.contains("nobody-may-read-this"),
            "{process}: {shown}"
        );
        assert!(!shown.contains("/usr"), "{process}: {shown}");
    }
    // Its first process waits with its locks closed: the filter is on it, and it
    // gains nothing by an exec.
    let status = std::fs::read_to_string(format!("/proc/{}/status", cell[2])).unwrap();
    let says = |field: &str| {
        status
            .lines()
            .find_map(|line| line.strip_prefix(field)?.strip_prefix(":\t"))
            .unwrap_or_else(|| panic!("no {field}: {status}"))
    };
    assert_eq!((says("Seccomp"), says("NoNewPrivs")), ("2", "1"));
    over(client);
}

// ---- limits, once for the server ----------------------------------------------------------------

/// Whether limits can be kept here. Says why not, and fails where they must.
fn limits_here() -> bool {
    let out = Command::new(EXE)
        .args([
            "run",
            "--ro",
            "/usr",
            "--memory",
            "64M",
            "--",
            "/usr/bin/true",
        ])
        .output()
        .unwrap();
    if out.status.success() {
        return true;
    }
    let why = String::from_utf8_lossy(&out.stderr);
    assert!(
        std::env::var_os("RSANDBOX_REQUIRE_LIMITS").is_none(),
        "limits are required here: {why}"
    );
    eprintln!("skipped: no limits on this machine: {why}");
    false
}

/// The cgroup of a process, as a directory of the host.
fn cgroup_of(process: u32) -> PathBuf {
    let text = std::fs::read_to_string(format!("/proc/{process}/cgroup")).unwrap();
    let path = text
        .lines()
        .find_map(|line| line.strip_prefix("0::/"))
        .unwrap();
    Path::new("/sys/fs/cgroup").join(path)
}

/// The cgroups of cells in `home`.
fn cells_in(home: &Path) -> usize {
    std::fs::read_dir(home)
        .unwrap()
        .flatten()
        .filter(|entry| entry.file_name().to_string_lossy().starts_with("cell-"))
        .count()
}

#[test]
fn the_cells_of_a_server_have_their_limits_beside_each_other() {
    if unavailable().is_some() || !limits_here() {
        return;
    }
    let mut client = serving(&["--memory", "64M", "--cpus", "0.5"]);
    let server = client.child.id();
    let [launcher, _, init] = one_waits(&client, 1);
    // One cgroup for the server and its launchers, and each cell beside it.
    let own = cgroup_of(server);
    assert_eq!(cgroup_of(launcher), own);
    let home = own.parent().unwrap().to_path_buf();
    let cell = cgroup_of(init);
    assert_eq!(cell.parent(), Some(home.as_path()));
    assert_eq!(
        std::fs::read_to_string(cell.join("memory.max")).unwrap(),
        format!("{}\n", 64 << 20)
    );
    assert_eq!(
        std::fs::read_to_string(cell.join("cpu.max")).unwrap(),
        "50000 100000\n"
    );
    assert_eq!(cells_in(&home), 1);
    // The limits hold: in a cell that waited, and in one built for the call.
    let too_much = "dd if=/dev/zero of=/dev/null bs=256M count=1";
    let (ready, line) = called(&mut client, too_much);
    assert!(ready, "{line}");
    assert_eq!(line["ended"], "memory-limit", "{line}");
    let (_, line) = called(&mut client, too_much);
    assert_eq!(line["ended"], "memory-limit", "{line}");
    let (ready, line) = call(&mut client, "cat /proc/self/cgroup");
    assert!(ready, "{line}");
    assert_eq!(line["stdout"], "0::/\n", "{line}");
    assert!(line["cpu_time_us"].as_u64().is_some(), "{line}");
    // Each of those cells took its cgroup with it.
    one_waits(&client, 1);
    assert_eq!(cells_in(&home), 1);
    // A launcher that is killed cannot: the server does, while a call runs
    // and while a cell waits.
    client.tell(&call_of("9", "run", json!({ "command": ["sleep", "30"] })));
    assert!(wait_until(10, || client::running(server, "sleep") == 1));
    let busy = children_of(server)
        .into_iter()
        .find(|launcher| {
            descendants_of(*launcher).iter().any(|process| {
                std::fs::read_to_string(format!("/proc/{process}/comm"))
                    .is_ok_and(|name| name.trim_end() == "sleep")
            })
        })
        .unwrap();
    let kill = |process: u32| {
        assert!(
            Command::new("kill")
                .args(["-KILL", &process.to_string()])
                .status()
                .unwrap()
                .success()
        );
    };
    kill(busy);
    let (text, went_wrong) = {
        let answer = client.read();
        (
            answer["result"]["content"][0]["text"].to_string(),
            answer["result"]["isError"].clone(),
        )
    };
    assert!(text.contains("no line about the cell"), "{text}");
    assert_eq!(went_wrong, true);
    let [launcher, ..] = one_waits(&client, 1);
    assert_eq!(cells_in(&home), 1);
    kill(launcher);
    assert!(wait_until(5, || waiting(server).is_empty()));
    let (_, line) = called(&mut client, "echo served");
    assert_eq!(line["stdout"], "served\n", "{line}");
    one_waits(&client, 1);
    assert_eq!(cells_in(&home), 1);
    over(client);
    // Other limits are another cell.
    let scratch = Scratch::new();
    let profile = scratch.path("profile.json");
    let write = |memory: &str| {
        let said = json!({
            "description": "A test", "memory": memory, "rules": [{ "effect": "allow" }],
        });
        std::fs::write(&profile, said.to_string()).unwrap();
    };
    write("64M");
    let mut limited = serving(&["--profile", &profile]);
    let (ready, line) = call(&mut limited, "true");
    assert_eq!((ready, &line["memory_limit"]), (true, &json!(64 << 20)));
    one_waits(&limited, 1);
    write("1G");
    let (ready, line) = called(&mut limited, too_much);
    assert_eq!((ready, &line["ended"]), (false, &json!("exit")), "{line}");
    over(limited);
    // With the server gone nothing is left of it all.
    assert!(
        wait_until(10, || !home.exists() || cells_in(&home) == 0),
        "{} still holds cells",
        home.display()
    );
}

// ---- that it is worth it ------------------------------------------------------------------------

#[test]
fn a_call_that_finds_a_cell_waiting_does_not_wait_for_one() {
    if unavailable().is_some() {
        return;
    }
    let mut waiting = serving(&[]);
    let mut without = started(&["--ready", "0"], &[]);
    // From the call to the command, in milliseconds: the least of either. How
    // long that is, the machine and what else it does decide, so one is held
    // against the other, call by call, and a machine that is busy with other
    // things gets more calls to show it in.
    let (mut found, mut built) = (u64::MAX, u64::MAX);
    for turn in 0.. {
        let began = Instant::now();
        let (ready, line) = call(&mut waiting, "true");
        assert!(ready, "{line}");
        found = found.min(line["build_ms"].as_u64().unwrap());
        let (ready, line) = called(&mut without, "true");
        assert!(!ready, "{line}");
        built = built.min(line["build_ms"].as_u64().unwrap());
        assert!(began.elapsed() < Duration::from_secs(40));
        if turn >= 9 && found < built {
            break;
        }
        assert!(
            turn < 60,
            "{found} ms with a cell waiting, {built} ms without"
        );
    }
    over(waiting);
    over(without);
}
