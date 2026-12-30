// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The rSandBox Project and contributors

//! Rules of engagement, tested from the outside.
//!
//! A cell outside its engagement is refused before it runs, whoever approves;
//! one inside it reaches what is in scope and nothing else, by address and by
//! name, and ends with it. The tests of names need addresses of the public
//! internet, and none of anyone's: they run a second time inside a network
//! namespace of their own, where two such addresses are on the loopback, one
//! of the target and one of a stranger, and `/etc/hosts` says which name is
//! which. Nothing leaves the machine.
//!
//! Where a host cannot provide cells, the tests say so and return. Set
//! `RSANDBOX_REQUIRE_CELLS=1` to make that a failure, as continuous
//! integration does.
// A test that cannot prepare a file of its own, or start the launcher, has
// nothing left to test: it may panic there and say why.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::os::unix::net::UnixListener;
use std::os::unix::process::ExitStatusExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const EXE: &str = env!("CARGO_BIN_EXE_rsandbox");
/// Where the tests put the program inside a cell.
const BIN: &str = "/rsandbox/rsandbox";
/// Set in the second run of a test, inside a network of its own: the file
/// that is `/etc/hosts` there.
const INSIDE: &str = "RSANDBOX_TEST_INSIDE";
/// Two addresses of the public internet, each on the loopback of that
/// network and nowhere else.
const TARGET: &str = "93.184.216.34";
const STRANGER: &str = "93.184.216.35";

// ---- the helpers ----------------------------------------------------------------------------

struct Ran {
    code: i32,
    out: String,
    err: String,
}

impl Ran {
    fn describe(&self) -> String {
        format!(
            "exit {}\nstdout: {}\nstderr: {}",
            self.code, self.out, self.err
        )
    }

    /// Refused, by a sentence that holds `said`, with nothing run.
    fn refused(&self, said: &str) {
        assert_eq!(self.code, 3, "{}", self.describe());
        assert!(
            self.err.starts_with("rsandbox: refused: nothing ran. "),
            "{}",
            self.describe()
        );
        assert!(self.err.contains(said), "{said}: {}", self.describe());
    }
}

/// The program, which keeps its keys where the build keeps what is the tests'
/// own, and leaves this user's as they are.
fn launcher() -> Command {
    let mut command = Command::new(EXE);
    command.env("XDG_STATE_HOME", env!("CARGO_TARGET_TMPDIR"));
    command
}

/// The program with these arguments, run to its end.
fn program(args: &[&str]) -> Ran {
    let out = launcher()
        .args(args)
        .env_remove("RSANDBOX_TEST_UNLOCK")
        .env_remove("SSH_AUTH_SOCK")
        .env_remove("XDG_RUNTIME_DIR")
        .stdin(Stdio::null())
        .output()
        .expect("the program starts");
    Ran {
        code: out
            .status
            .code()
            .unwrap_or_else(|| 128 + out.status.signal().unwrap_or(0)),
        out: String::from_utf8_lossy(&out.stdout).into_owned(),
        err: String::from_utf8_lossy(&out.stderr).into_owned(),
    }
}

/// What a cell needs to run a shell and this program.
fn system() -> Vec<String> {
    let mut grants = vec!["--ro".to_string(), format!("{EXE}={BIN}")];
    for dir in ["/usr", "/lib", "/lib64", "/lib32", "/bin", "/sbin"] {
        if std::fs::symlink_metadata(dir).is_ok_and(|info| info.is_dir()) {
            grants.extend(["--ro".to_string(), dir.to_string()]);
        }
    }
    grants.extend(["--env".to_string(), "PATH=/usr/bin:/bin".to_string()]);
    grants
}

/// The arguments of `rsandbox run` for a cell with the system and `extra`,
/// and the command.
fn arguments<'a>(system: &'a [String], extra: &[&'a str], command: &[&'a str]) -> Vec<&'a str> {
    let mut args = vec!["run"];
    args.extend(system.iter().map(String::as_str));
    args.extend(extra);
    args.push("--");
    args.extend(command);
    args
}

/// A cell with the system and `extra`, run to its end.
fn cell(extra: &[&str], command: &[&str]) -> Ran {
    program(&arguments(&system(), extra, command))
}

/// A directory of this test's own, removed when it is dropped.
struct Scratch(PathBuf);

impl Scratch {
    fn new() -> Scratch {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let n = NEXT.fetch_add(1, Ordering::Relaxed);
        let path =
            std::env::temp_dir().join(format!("rsandbox-engagement-{}-{n}", std::process::id()));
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

    /// Write `engagement` to a file here, and give its path.
    fn write(&self, name: &str, engagement: &Value) -> String {
        let path = self.path(name);
        std::fs::write(&path, engagement.to_string()).unwrap();
        path
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        drop(std::fs::remove_dir_all(&self.0));
    }
}

/// An engagement open for years, with these targets.
fn of(within: &[&str], without: &[&str]) -> Value {
    json!({
        "engagement": "A test",
        "authorized_by": "A. Person, Example Ltd",
        "reference": "SOW-1",
        "not_after": "2999-01-01T00:00:00Z",
        "in_scope": within,
        "out_of_scope": without,
    })
}

fn now() -> Duration {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap()
}

/// The second `at` as an engagement spells it: by the system's own `date`,
/// and not by a second reading of the calendar of this project's.
fn spelled(at: u64) -> String {
    let out = Command::new("date")
        .args(["-u", "-d", &format!("@{at}"), "+%Y-%m-%dT%H:%M:%SZ"])
        .output()
        .expect("date");
    String::from_utf8(out.stdout).unwrap().trim().to_string()
}

fn wait_until(seconds: u64, mut condition: impl FnMut() -> bool) -> bool {
    let deadline = Instant::now() + Duration::from_secs(seconds);
    while !condition() {
        if Instant::now() > deadline {
            return false;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    true
}

/// The lines of a record, or of any file of lines of JSON.
fn lines(path: &str) -> Vec<Value> {
    std::fs::read_to_string(path)
        .unwrap_or_default()
        .lines()
        .map(|line| serde_json::from_str(line).expect("a line of JSON"))
        .collect()
}

/// Why this host cannot run cells, if it cannot.
fn unavailable() -> bool {
    static VERDICT: OnceLock<Option<String>> = OnceLock::new();
    let verdict = VERDICT.get_or_init(|| {
        let ran = cell(&[], &["true"]);
        match ran.code {
            0 => None,
            125 => Some(ran.err),
            _ => panic!("a cell with no more than the system: {}", ran.describe()),
        }
    });
    let Some(why) = verdict else {
        return false;
    };
    if std::env::var_os("RSANDBOX_REQUIRE_CELLS").is_some() {
        panic!("cells were required, but: {why}");
    }
    eprintln!("skipped: {why}");
    true
}

/// A server that answers every connection with a line and closes it. It
/// keeps when it took each.
struct Host {
    port: u16,
    taken: Arc<Mutex<Vec<Duration>>>,
}

impl Host {
    fn on(address: &str, port: u16) -> Self {
        let listener = TcpListener::bind((address, port)).expect("a port of this host");
        let port = listener.local_addr().unwrap().port();
        let taken = Arc::new(Mutex::new(Vec::new()));
        let kept = Arc::clone(&taken);
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else { break };
                kept.lock().unwrap().push(now());
                std::thread::spawn(move || {
                    let _ = stream.set_read_timeout(Some(Duration::from_millis(500)));
                    let _ = stream.read(&mut [0u8; 256]);
                    let _ = stream.write_all(b"from the host\n");
                });
            }
        });
        Self { port, taken }
    }

    fn taken(&self) -> usize {
        self.taken.lock().unwrap().len()
    }
}

/// Ask the gate of a cell with `extra` for a tunnel to `to`, and say whether
/// the other side answered.
fn asks(extra: &[&str], to: &str) -> (bool, Ran) {
    let ran = cell(extra, &[BIN, "__check", "gate-connect", to]);
    let reached = ran.code == 0
        && ran.out.contains("status=HTTP/1.1 200 ")
        && ran.out.contains("from the host");
    (reached, ran)
}

// ---- before anything runs ---------------------------------------------------------------------

#[test]
fn a_cell_outside_its_engagement_is_refused_before_it_runs() {
    if unavailable() {
        return;
    }
    let scratch = Scratch::new();
    let work = scratch.dir("work");
    let ran = scratch.path("work/ran");
    let record = scratch.path("record");
    let key = scratch.path("key");
    let good = of(&["127.0.0.1:1-9999", "example.com"], &["127.0.0.1:25"]);
    let with = |field: &str, value: Value| {
        let mut changed = good.clone();
        changed[field] = value;
        changed
    };
    let seconds = now().as_secs();
    let cases: &[(Value, &[&str], &str)] = &[
        (
            with("not_after", json!(spelled(seconds - 1))),
            &[],
            "The engagement 'A test' ended at ",
        ),
        (
            with("not_before", json!(spelled(seconds + 3600))),
            &[],
            "The engagement 'A test' begins at ",
        ),
        (good.clone(), &["--net"], "--net, --listen and --udp grant"),
        (good.clone(), &["--net", "443"], "--net, --listen and --udp"),
        (
            good.clone(),
            &["--listen", "8080"],
            "--net, --listen and --udp",
        ),
        (good.clone(), &["--udp"], "--net, --listen and --udp"),
        (
            good.clone(),
            &["--reach", "127.0.0.2:80"],
            "nothing in scope holds all",
        ),
        (
            good.clone(),
            &["--reach", "127.0.0.0/8:80"],
            "nothing in scope holds all",
        ),
        (
            good.clone(),
            &["--reach", "127.0.0.1:10000"],
            "nothing in scope holds all",
        ),
        (good.clone(), &["--reach", "127.0.0.1:25"], "out of scope"),
        (
            good.clone(),
            &["--reach", "[::ffff:127.0.0.1]:25"],
            "out of scope",
        ),
        // One rule inside does not bring another in.
        (
            good.clone(),
            &["--reach", "127.0.0.1:80", "--reach", "example.org"],
            "nothing in scope holds all",
        ),
        (
            with("in_scope", json!(["example.com"])),
            &["--reach", "example.com"],
            "it knows no address of example.com",
        ),
    ];
    let command = ["touch", ran.as_str()];
    for (at, (engagement, extra, said)) in cases.iter().enumerate() {
        let file = scratch.write("e.json", engagement);
        let mut all = vec![
            "--rw",
            &work,
            "--engagement",
            &file,
            "--record",
            &record,
            "--record-key",
            &key,
        ];
        all.extend(*extra);
        cell(&all, &command).refused(said);
        // Nobody can approve it.
        all.push("--approve");
        cell(&all, &command).refused(said);
        assert!(!Path::new(&ran).exists(), "{extra:?}: the command ran");
        // Both are in the record, under the engagement that refused them.
        let kept = lines(&record);
        assert_eq!(kept.len(), 2 * (at + 1));
        for line in &kept[2 * at..] {
            assert_eq!(line["ended"], "failed", "{line}");
            assert!(line["error"].as_str().unwrap().contains(said), "{line}");
            assert_eq!(line["engagement"]["name"], "A test", "{line}");
        }
        // The plan says the same, with the same exit.
        let mut plan = vec!["plan"];
        plan.extend(&all);
        let planned = program(&plan);
        assert_eq!(planned.code, 3, "{}", planned.describe());
        let answer: Value = serde_json::from_str(&planned.out).unwrap();
        assert_eq!(answer["verdict"], "outside-its-engagement", "{answer}");
        assert!(
            answer["reason"].as_str().unwrap().contains(said),
            "{answer}"
        );
    }

    // The same cell inside it runs, and its line holds the digest of the
    // file, taken here by itself.
    let file = scratch.write("e.json", &good);
    let inside = [
        "--rw",
        &work,
        "--engagement",
        &file,
        "--record",
        &record,
        "--record-key",
        &key,
    ];
    let done = cell(&inside, &command);
    assert_eq!(done.code, 0, "{}", done.describe());
    assert!(Path::new(&ran).exists());
    let kept = lines(&record);
    let line = kept.last().unwrap();
    let digest = Sha256::digest(std::fs::read(&file).unwrap())
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>();
    assert_eq!(
        line["engagement"],
        json!({
            "name": "A test",
            "authorized_by": "A. Person, Example Ltd",
            "reference": "SOW-1",
            "not_after": "2999-01-01T00:00:00Z",
            "digest": digest,
            "signed_by": null,
        })
    );
    assert_eq!(program(&["verify", &record]).code, 0);
}

#[test]
fn a_cell_that_could_change_its_engagement_is_refused() {
    if unavailable() {
        return;
    }
    let scratch = Scratch::new();
    let work = scratch.dir("work");
    let good = of(&["127.0.0.1"], &[]);
    let inside = scratch.write("work/e.json", &good);
    let outside = scratch.write("e.json", &good);
    // A link in the place the cell may change, to a file that it may not:
    // the cell could have it lead elsewhere.
    let link = scratch.path("work/link.json");
    std::os::unix::fs::symlink(&outside, &link).unwrap();
    // A link outside, to a directory the cell may change.
    let by = scratch.path("by");
    std::os::unix::fs::symlink(&work, &by).unwrap();
    let through = scratch.path("by/e.json");
    for (file, granted) in [
        (&inside, &work),
        (&inside, &inside),
        (&link, &work),
        (&through, &work),
        (&outside, &scratch.0.display().to_string()),
    ] {
        let extra = ["--rw", granted, "--engagement", file, "--approve"];
        cell(&extra, &["true"]).refused("could change the file that says it");
        // For reading, it is no matter.
        let extra = ["--ro", granted, "--engagement", file];
        let ran = cell(&extra, &["true"]);
        assert_eq!(ran.code, 0, "{file} {granted}: {}", ran.describe());
    }
    let extra = ["--rw", &work, "--engagement", &outside];
    let ran = cell(&extra, &["true"]);
    assert_eq!(ran.code, 0, "{}", ran.describe());
}

#[test]
fn a_socket_or_a_device_beside_an_engagement_needs_a_person() {
    if unavailable() {
        return;
    }
    let scratch = Scratch::new();
    let file = scratch.write("e.json", &of(&["127.0.0.1"], &[]));
    let socket = scratch.path("socket");
    let _listener = UnixListener::bind(&socket).unwrap();
    let work = scratch.dir("work");
    let _inside = UnixListener::bind(scratch.path("work/socket")).unwrap();
    for grant in [&socket, &work] {
        let ran = cell(&["--rw", grant, "--engagement", &file], &["true"]);
        ran.refused("may lead further than the engagement names");
        assert!(ran.err.contains("--approve"), "{}", ran.describe());
        // A person decides, and without an engagement nobody is asked.
        for extra in [
            &["--rw", grant, "--engagement", &file, "--approve"][..],
            &["--rw", grant],
        ] {
            let ran = cell(extra, &["true"]);
            assert_eq!(ran.code, 0, "{extra:?}: {}", ran.describe());
        }
    }
    let plan = program(&["plan", "--rw", "/dev/null=/a-device", "--engagement", &file]);
    assert_eq!(plan.code, 3, "{}", plan.describe());
    assert!(
        plan.out.contains("\"needs-a-person\""),
        "{}",
        plan.describe()
    );
}

#[test]
fn a_file_that_is_no_engagement_starts_nothing() {
    let scratch = Scratch::new();
    let mut misspelt = of(&["127.0.0.1"], &[]);
    misspelt["out_of_scop"] = json!(["10.0.0.0/8"]);
    let misspelt = scratch.write("misspelt.json", &misspelt);
    let good = scratch.write("good.json", &of(&["127.0.0.1"], &[]));
    let none = scratch.path("none.json");
    for (args, said) in [
        (
            vec!["--engagement", &misspelt],
            "unknown field `out_of_scop`",
        ),
        (vec!["--engagement", &none], "cannot be read"),
        (
            vec!["--engagement", &good, "--engagement", &good],
            "given twice",
        ),
    ] {
        let mut all = vec!["run"];
        all.extend(&args);
        all.extend(["--", "true"]);
        let ran = program(&all);
        assert_eq!(ran.code, 2, "{}", ran.describe());
        assert!(ran.err.contains(said), "{}", ran.describe());
    }
}

// ---- at each connection -----------------------------------------------------------------------

#[test]
fn what_is_out_of_scope_inside_a_wider_reach_is_refused_at_the_gate() {
    if unavailable() {
        return;
    }
    let scratch = Scratch::new();
    let record = scratch.path("record");
    let key = scratch.path("key");
    let within = Host::on("127.0.0.1", 0);
    let without = Host::on("127.0.0.2", within.port);
    let port = within.port;
    let reach = format!("127.0.0.0/8:{port}");
    let file = scratch.write("e.json", &of(&["127.0.0.0/8"], &["127.0.0.2"]));
    let held = [
        "--reach",
        &reach,
        "--engagement",
        &file,
        "--record",
        &record,
        "--record-key",
        &key,
    ];
    assert!(asks(&held, &format!("127.0.0.1:{port}")).0);
    assert_eq!((within.taken(), without.taken()), (1, 0));
    for to in ["127.0.0.2", "[::ffff:127.0.0.2]"] {
        let (reached, ran) = asks(&held, &format!("{to}:{port}"));
        assert!(!reached, "{to}: {}", ran.describe());
        assert!(
            ran.err.contains("the engagement puts it out of scope"),
            "{to}: {}",
            ran.describe()
        );
    }
    assert_eq!(without.taken(), 0);
    let refused: Vec<Value> = lines(&record)
        .into_iter()
        .filter(|line| line["connection"]["ended"] == "refused" || line["ended"] == "refused")
        .collect();
    assert_eq!(refused.len(), 2, "{refused:?}");
    // It is the engagement that refuses it: without one, it is reached.
    assert!(asks(&["--reach", &reach], &format!("127.0.0.2:{port}")).0);
    assert_eq!(without.taken(), 1);
}

/// Run this test a second time inside a network of its own, and say whether
/// this is that second time. The first ends with what the second said.
fn inside(test: &str) -> bool {
    if std::env::var_os(INSIDE).is_some() {
        return true;
    }
    if unavailable() {
        return false;
    }
    // Where the system lets only programs with a profile have capabilities in
    // a user namespace, `unshare` has none, and there is no such network.
    let restricted = "/proc/sys/kernel/apparmor_restrict_unprivileged_userns";
    if std::fs::read_to_string(restricted).is_ok_and(|text| text.trim() == "1") {
        eprintln!("skipped: this system lets `unshare` make no network of its own");
        return false;
    }
    let scratch = Scratch::new();
    let hosts = scratch.path("hosts");
    std::fs::write(&hosts, "127.0.0.1 localhost\n").unwrap();
    let setup = format!(
        "mount --bind \"${INSIDE}\" /etc/hosts && ip link set lo up \
         && ip addr add {TARGET}/32 dev lo && ip addr add {STRANGER}/32 dev lo \
         || exit 77; exec \"$@\""
    );
    let out = Command::new("unshare")
        .args(["-Urnm", "--", "sh", "-c", &setup, "sh"])
        .arg(std::env::current_exe().unwrap())
        .args(["--exact", test, "--nocapture", "--test-threads=1"])
        .env(INSIDE, &hosts)
        .stdin(Stdio::null())
        .output()
        .expect("unshare, of util-linux");
    let said = format!(
        "{}\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    if out.status.code() == Some(77) && std::env::var_os("RSANDBOX_REQUIRE_CELLS").is_none() {
        eprintln!("skipped: no network of the test's own here: {said}");
        return false;
    }
    assert!(out.status.success(), "inside its own network: {said}");
    assert!(said.contains("1 passed"), "the test did not run: {said}");
    false
}

/// Say what each name resolves to, in the network of the test's own.
fn names(names: &[(&str, &[&str])]) {
    let mut text = String::from("127.0.0.1 localhost\n");
    for (name, addresses) in names {
        for address in *addresses {
            text.push_str(&format!("{address} {name}\n"));
        }
    }
    // Written in place: the file is a mount, and stays the same file.
    std::fs::write(std::env::var_os(INSIDE).unwrap(), text).unwrap();
}

#[test]
fn a_name_reaches_only_the_addresses_the_engagement_knows() {
    if !inside("a_name_reaches_only_the_addresses_the_engagement_knows") {
        return;
    }
    let scratch = Scratch::new();
    let target = Host::on(TARGET, 0);
    let stranger = Host::on(STRANGER, target.port);
    let port = target.port;
    names(&[
        ("target.example", &[TARGET]),
        ("www.target.example", &[TARGET]),
        ("moved.target.example", &[STRANGER]),
        ("billing.target.example", &[TARGET]),
        ("both.target.example", &[STRANGER, TARGET]),
    ]);
    let mut engagement = of(&["target.example"], &["billing.target.example"]);
    engagement["pins"] = json!([{"name": "target.example", "addresses": [TARGET]}]);
    let file = scratch.write("e.json", &engagement);
    let reach = format!("target.example:{port}");
    let open = ["--reach", reach.as_str()];
    let held = ["--reach", &reach, "--engagement", &file];
    let ask = |extra: &[&str], name: &str| asks(extra, &format!("{name}:{port}"));

    // Each name is reached without the engagement, wherever it leads.
    for name in [
        "target.example",
        "moved.target.example",
        "billing.target.example",
    ] {
        let (reached, ran) = ask(&open, name);
        assert!(reached, "{name}: {}", ran.describe());
    }
    assert_eq!((target.taken(), stranger.taken()), (2, 1));

    // With it, the pinned name and one beside it on the same machine are.
    for name in ["target.example", "www.target.example", "TARGET.example"] {
        let (reached, ran) = ask(&held, name);
        assert!(reached, "{name}: {}", ran.describe());
    }
    // Of two addresses, the one it knows is taken, whichever comes first.
    let (reached, ran) = ask(&held, "both.target.example");
    assert!(reached, "{}", ran.describe());
    assert_eq!((target.taken(), stranger.taken()), (6, 1));

    // A name in scope that leads to a stranger is not, nor one out of scope.
    let (reached, ran) = ask(&held, "moved.target.example");
    assert!(!reached, "{}", ran.describe());
    assert!(
        ran.err
            .contains("does not know what the name resolves to now"),
        "{}",
        ran.describe()
    );
    let (reached, ran) = ask(&held, "billing.target.example");
    assert!(!reached, "{}", ran.describe());
    assert!(
        ran.err.contains("puts it out of scope"),
        "{}",
        ran.describe()
    );

    // The pinned name moves to the stranger, as its owner may have it: the
    // same cell with the same file reaches it no more.
    names(&[("target.example", &[STRANGER])]);
    let (reached, ran) = ask(&held, "target.example");
    assert!(!reached, "{}", ran.describe());
    assert_eq!(
        (target.taken(), stranger.taken()),
        (6, 1),
        "a stranger was reached"
    );
    assert!(ask(&open, "target.example").0);
    assert_eq!(stranger.taken(), 2);

    // A name is no substitute for its address.
    let by_address = format!("{TARGET}:{port}");
    cell(&["--reach", &by_address, "--engagement", &file], &["true"])
        .refused("nothing in scope holds all");
}

#[test]
fn a_pinned_file_is_the_same_engagement_with_the_addresses_of_now() {
    if !inside("a_pinned_file_is_the_same_engagement_with_the_addresses_of_now") {
        return;
    }
    let scratch = Scratch::new();
    let target = Host::on(TARGET, 0);
    let port = target.port;
    let reach = format!("target.example:{port}");
    names(&[
        ("target.example", &[TARGET, STRANGER]),
        ("www.target.example", &[TARGET]),
    ]);
    let bare = of(&["target.example", "none.example", "10.0.0.0/8:1"], &[]);
    let file = scratch.write("bare.json", &bare);
    cell(&["--reach", &reach, "--engagement", &file], &["true"]).refused("knows no address");
    let checked = program(&["engagement", "check", &file]);
    assert_eq!(checked.code, 0, "{}", checked.describe());
    let answer: Value = serde_json::from_str(&checked.out).unwrap();
    assert_eq!(answer["state"], "open");
    assert_eq!(
        answer["unpinned"],
        json!(["target.example", "none.example"])
    );

    // Pinned: what resolves is in it, and what does not is said.
    let pinned = program(&["engagement", "pin", &file, "www.target.example"]);
    assert_eq!(pinned.code, 0, "{}", pinned.describe());
    assert!(
        pinned.err.contains("'none.example' does not resolve"),
        "{}",
        pinned.err
    );
    let mut answer: Value = serde_json::from_str(&pinned.out).unwrap();
    assert_eq!(
        answer["pins"],
        json!([
            {"name": "target.example", "addresses": [TARGET, STRANGER]},
            {"name": "www.target.example", "addresses": [TARGET]},
        ])
    );
    let file = scratch.path("pinned.json");
    std::fs::write(&file, &pinned.out).unwrap();
    let (reached, ran) = asks(
        &["--reach", &reach, "--engagement", &file],
        &format!("target.example:{port}"),
    );
    assert!(reached, "{}", ran.describe());
    // Nothing else in it changed.
    answer.as_object_mut().unwrap().remove("pins");
    let mut bare = bare;
    bare.as_object_mut().unwrap().remove("out_of_scope");
    assert_eq!(answer, bare);

    // A pin whose name resolves no more is kept as it is, and said.
    names(&[("target.example", &[TARGET])]);
    let again = program(&["engagement", "pin", &file]);
    assert_eq!(again.code, 0, "{}", again.describe());
    let answer: Value = serde_json::from_str(&again.out).unwrap();
    assert_eq!(
        answer["pins"],
        json!([
            {"name": "target.example", "addresses": [TARGET]},
            {"name": "www.target.example", "addresses": [TARGET]},
        ])
    );
    assert!(
        again.err.contains("'www.target.example' does not resolve"),
        "{}",
        again.err
    );

    // What was asked for by name and cannot be pinned prints no file.
    for (name, said) in [
        ("other.example", "under no name in scope"),
        ("gone.target.example", "does not resolve"),
    ] {
        let ran = program(&["engagement", "pin", &file, name]);
        assert_eq!((ran.code, ran.out.as_str()), (1, ""), "{}", ran.describe());
        assert!(ran.err.contains(said), "{}", ran.describe());
    }
}

// ---- its end ----------------------------------------------------------------------------------

/// `attempt` something that has to begin before an engagement ends, with an
/// end so many seconds from now. `None` from it says that it began too late, as
/// it may on a machine that waits for its disk: it is given longer then.
fn before_it_ends(attempt: impl FnMut(u64) -> Option<()>) {
    assert!(
        [4, 15, 60].into_iter().find_map(attempt).is_some(),
        "a minute was not enough to begin in"
    );
}

#[test]
fn a_cell_ends_with_its_engagement() {
    if unavailable() {
        return;
    }
    before_it_ends(|seconds| {
        let scratch = Scratch::new();
        let record = scratch.path("record");
        let key = scratch.path("key");
        let mut engagement = of(&["127.0.0.1"], &[]);
        let ends = now().as_secs() + seconds;
        engagement["not_after"] = json!(spelled(ends));
        let file = scratch.write("e.json", &engagement);
        let ran = cell(
            &[
                "--engagement",
                &file,
                "--record",
                &record,
                "--record-key",
                &key,
            ],
            &["sleep", "60"],
        );
        if ran.code == 3 && ran.err.contains("ended at") {
            return None;
        }
        assert!(now().as_secs_f64() < ends as f64 + 1.0, "it outlived it");
        assert_eq!(ran.code, 124, "{}", ran.describe());
        let line = lines(&record).pop().unwrap();
        assert_eq!(line["ended"], "time-limit", "{line}");
        assert!(line["time_limit"].as_u64().unwrap() <= seconds, "{line}");
        // From then on there is none.
        assert!(wait_until(5, || now().as_secs() >= ends));
        cell(&["--engagement", &file], &["true"]).refused("ended at");
        let checked = program(&["engagement", "check", &file]);
        assert_eq!(checked.code, 3, "{}", checked.describe());
        assert!(checked.out.contains("\"over\""), "{}", checked.describe());
        Some(())
    });
}

#[test]
fn a_command_that_will_not_stop_reaches_nothing_after_the_end() {
    if unavailable() {
        return;
    }
    before_it_ends(|seconds| {
        let scratch = Scratch::new();
        let record = scratch.path("record");
        let key = scratch.path("key");
        let host = Host::on("127.0.0.1", 0);
        let to = format!("127.0.0.1:{}", host.port);
        let mut engagement = of(&["127.0.0.1"], &[]);
        let ends = now().as_secs() + seconds;
        engagement["not_after"] = json!(spelled(ends));
        let file = scratch.write("e.json", &engagement);
        // It lets the request to stop go by, and goes on asking for the time it
        // is given to stop in, which ends after the engagement does.
        let system = system();
        let args = arguments(
            &system,
            &[
                "--reach",
                &to,
                "--engagement",
                &file,
                "--record",
                &record,
                "--record-key",
                &key,
            ],
            &[
                "sh",
                "-c",
                "trap '' TERM; while :; do \"$0\" __check gate-connect \"$1\"; sleep 0.1; done",
                BIN,
                &to,
            ],
        );
        let mut launcher = launcher()
            .args(&args)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let after_the_end = || {
            lines(&record)
                .iter()
                .filter(|line| line.to_string().contains("the engagement ended at"))
                .count()
        };
        // Watched for long enough past the end that a connection let through then
        // is told from one that was made just before it.
        let refused = wait_until(seconds + 11, || {
            (after_the_end() >= 3 && now().as_secs_f64() > ends as f64 + 2.0)
                || launcher.try_wait().unwrap().is_some()
        });
        // A second request to stop is the last.
        let _ = program(&["__signal", &launcher.id().to_string(), "TERM"]);
        let status = launcher.wait().unwrap();
        let taken = host.taken.lock().unwrap().clone();
        if taken.is_empty() {
            return None;
        }
        assert!(
            refused,
            "nothing was refused after the end: {:?}",
            lines(&record)
        );
        assert_eq!(status.code(), Some(124));
        // The other side takes a connection a moment after it is made.
        let last = taken.last().unwrap().as_secs_f64();
        assert!(
            last < ends as f64 + 0.5,
            "reached {last}, after the end, {ends}"
        );
        assert_eq!(program(&["verify", &record]).code, 0);
        Some(())
    });
}

#[test]
fn a_tunnel_still_open_at_the_end_is_closed_then() {
    if unavailable() {
        return;
    }
    before_it_ends(|seconds| {
        let scratch = Scratch::new();
        let record = scratch.path("record");
        let key = scratch.path("key");
        // The other side goes on talking for as long as it is let, and says when
        // that ended.
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let to = format!("127.0.0.1:{}", listener.local_addr().unwrap().port());
        let talks = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let _ = stream.set_read_timeout(Some(Duration::from_millis(50)));
            loop {
                match stream.read(&mut [0u8; 256]) {
                    Ok(0) => return now(),
                    Err(error) if error.kind() != std::io::ErrorKind::WouldBlock => return now(),
                    _ => {}
                }
                if stream.write_all(b".").is_err() {
                    return now();
                }
            }
        });
        let mut engagement = of(&["127.0.0.1"], &[]);
        let ends = now().as_secs() + seconds;
        engagement["not_after"] = json!(spelled(ends));
        let file = scratch.write("e.json", &engagement);
        // The request to stop, a moment before the end, goes unheard: what closes
        // the tunnel is the end itself, and not the ten seconds a cell is given
        // to stop in.
        let ran = cell(
            &[
                "--reach",
                &to,
                "--engagement",
                &file,
                "--record",
                &record,
                "--record-key",
                &key,
            ],
            &[
                "sh",
                "-c",
                "trap '' TERM; exec \"$0\" __check gate-connect \"$1\"",
                BIN,
                &to,
            ],
        );
        let lines = lines(&record);
        let line = &lines[0];
        if line["received"].as_u64().unwrap_or(0) == 0 {
            // Nobody came to the other side in time, and it waits for somebody.
            drop(TcpStream::connect(&to));
            talks.join().unwrap();
            return None;
        }
        let closed = talks.join().unwrap().as_secs_f64();
        let end = ends as f64;
        assert!(
            closed >= end && closed < end + 2.0,
            "closed at {closed}, and the end was {end}: {}",
            ran.describe()
        );
        assert_eq!(line["kind"], "connection", "{line}");
        assert_eq!(line["ended"], "refused", "{line}");
        assert_eq!(
            line["why"],
            format!("the engagement ended at {}", spelled(ends)),
            "{line}"
        );
        assert_eq!(program(&["verify", &record]).code, 0);
        Some(())
    });
}

// ---- the server and the hook ------------------------------------------------------------------

#[test]
fn a_server_and_a_hook_hold_their_cells_to_the_engagement() {
    if unavailable() {
        return;
    }
    let scratch = Scratch::new();
    let file = scratch.path("e.json");
    let mut engagement = of(&["127.0.0.1"], &[]);
    engagement["not_after"] = json!("2020-01-01T00:00:00Z");
    std::fs::write(&file, engagement.to_string()).unwrap();
    let grants = [
        "--ro",
        "/usr",
        "--env",
        "PATH=/usr/bin:/bin",
        "--engagement",
        &file,
    ];

    // One that is over serves nothing and wraps nothing.
    let mut served = vec!["mcp"];
    served.extend(grants);
    let mut hooked = vec!["hook", "claude-code"];
    hooked.extend(grants);
    for args in [&served, &hooked] {
        let ran = program(args);
        assert_eq!(ran.code, 2, "{}", ran.describe());
        assert!(
            ran.err.contains("ended at 2020-01-01T00:00:00Z"),
            "{}",
            ran.describe()
        );
        assert_eq!(ran.out, "");
    }

    // One that ends while a server runs is over for the next call: each cell
    // reads the file for itself.
    let ends = now().as_secs() + 3;
    engagement["not_after"] = json!(spelled(ends));
    std::fs::write(&file, engagement.to_string()).unwrap();
    let mut server = launcher()
        .args(&served)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let mut to = server.stdin.take().unwrap();
    let mut from = std::io::BufReader::new(server.stdout.take().unwrap());
    let mut ask = |message: Value| -> Value {
        use std::io::BufRead;
        writeln!(to, "{message}").unwrap();
        let mut line = String::new();
        from.read_line(&mut line).unwrap();
        serde_json::from_str(&line).unwrap()
    };
    let hello = ask(
        json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {
        "protocolVersion": "2025-06-18", "capabilities": {},
        "clientInfo": {"name": "a test", "version": "0"}}}),
    );
    let told = hello["result"]["instructions"].as_str().unwrap();
    assert!(told.contains("held to the engagement 'A test'"), "{told}");
    let run = json!({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {
        "name": "run", "arguments": {"command": ["true"]}}});
    let answer = ask(run.clone());
    assert_eq!(answer["result"]["isError"], json!(false), "{answer}");
    assert!(wait_until(6, || now().as_secs() >= ends));
    let answer = ask(run);
    assert_eq!(answer["result"]["isError"], json!(true), "{answer}");
    assert!(
        answer
            .to_string()
            .contains("nothing ran. The engagement 'A test' ended"),
        "{answer}"
    );
    drop(to);
    let _ = server.wait();
}
