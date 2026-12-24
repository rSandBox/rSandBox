// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The rSandBox Project and contributors

//! Memory and processor limits, tested from the outside: a cell over its
//! memory is ended, all of it, and says so; a cell under it runs; processor
//! time is held to what was granted; the cell sees its own cgroup as the
//! root of the tree; and its cgroup is gone when it has ended.
//!
//! The limits need a cgroup this user may divide, which `rsandbox doctor`
//! says is there or not. Where it is not, these tests say so and pass,
//! unless `RSANDBOX_REQUIRE_LIMITS` is set, as it is in continuous
//! integration: there a machine without them fails.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::os::unix::process::ExitStatusExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicUsize, Ordering};

const EXE: &str = env!("CARGO_BIN_EXE_rsandbox");
const PROBE: &str = "cell limits (--memory, --cpus)";

/// Whether limits can be kept here. Says why not, and fails where they must.
fn available() -> bool {
    let out = Command::new(EXE)
        .args(["doctor", "--json"])
        .output()
        .unwrap();
    let report: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    let probe = report["probes"]
        .as_array()
        .unwrap()
        .iter()
        .find(|probe| probe["name"] == PROBE)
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

/// A file of this test's own for the line, removed when dropped.
struct Scratch(PathBuf);

impl Scratch {
    fn new(name: &str) -> Scratch {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let n = NEXT.fetch_add(1, Ordering::Relaxed);
        let path =
            std::env::temp_dir().join(format!("rsandbox-limits-{name}-{}-{n}", std::process::id()));
        drop(std::fs::remove_dir_all(&path));
        std::fs::create_dir_all(&path).unwrap();
        Scratch(path)
    }

    fn path(&self, under: &str) -> PathBuf {
        self.0.join(under)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        drop(std::fs::remove_dir_all(&self.0));
    }
}

/// Run `command` in a cell with `/usr` and `limits`, and give what it did
/// with the line about it.
fn run(limits: &[&str], command: &str) -> (Output, serde_json::Value) {
    let scratch = Scratch::new("run");
    let result = scratch.path("line.json");
    let mut args = vec!["run", "--ro", "/usr", "--result"];
    let result_text = result.display().to_string();
    args.push(&result_text);
    args.extend_from_slice(limits);
    args.extend_from_slice(&["--", "/bin/sh", "-c", command]);
    let out = Command::new(EXE).args(&args).output().unwrap();
    let text = std::fs::read_to_string(&result)
        .unwrap_or_else(|why| panic!("no line ({why}): {}", String::from_utf8_lossy(&out.stderr)));
    let line = serde_json::from_str(text.trim()).unwrap();
    (out, line)
}

#[test]
fn a_cell_over_its_memory_is_ended_and_says_so() {
    if !available() {
        return;
    }
    // dd fills a buffer of its block's size: 256M, four times the limit.
    let (out, line) = run(
        &["--memory", "64M"],
        "dd if=/dev/zero of=/dev/null bs=256M count=1",
    );
    assert_eq!(line["ended"], "memory-limit", "{line}");
    assert_eq!(line["memory_limit"], 64 << 20);
    assert!(
        out.status.signal() == Some(9) || out.status.code() == Some(137),
        "{:?}",
        out.status
    );
}

#[test]
fn a_cell_under_its_memory_runs_and_its_peak_is_counted() {
    if !available() {
        return;
    }
    let (out, line) = run(
        &["--memory", "256M"],
        "dd if=/dev/zero of=/dev/null bs=16M count=4",
    );
    assert_eq!(
        out.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(line["ended"], "exit", "{line}");
    if let Some(peak) = line["memory_peak"].as_u64() {
        assert!(peak > 16 << 20 && peak <= 256 << 20, "{line}");
    }
    assert!(line["cpu_time_us"].as_u64().is_some(), "{line}");
}

#[test]
fn processor_time_is_held_to_what_was_granted() {
    if !available() {
        return;
    }
    // Two seconds of a loop that never waits, at a fifth of a processor:
    // about 0.4 seconds of processor time, never the 2 it would take alone.
    let (_out, line) = run(&["--cpus", "0.2", "--time", "2"], "while :; do :; done");
    assert_eq!(line["ended"], "time-limit", "{line}");
    assert_eq!(line["cpu_limit"], 200);
    let used = line["cpu_time_us"].as_u64().unwrap();
    assert!(used > 50_000 && used < 900_000, "{line}");
}

#[test]
fn the_cell_sees_its_own_cgroup_as_the_root() {
    if !available() {
        return;
    }
    let (out, line) = run(&["--memory", "128M"], "cat /proc/self/cgroup");
    assert_eq!(line["ended"], "exit", "{line}");
    assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), "0::/");
}

#[test]
fn the_cells_cgroup_is_gone_when_it_has_ended() {
    if !available() {
        return;
    }
    let (_out, line) = run(&["--memory", "128M"], "true");
    let cell = line["cell"].as_str().unwrap();
    let name = format!("cell-{}", &cell[..16]);
    let mut left = Vec::new();
    find(Path::new("/sys/fs/cgroup"), &name, 0, &mut left);
    assert!(left.is_empty(), "{left:?}");
}

/// What `sh` runs in a scope of its own for the test below: `$1` is the
/// launcher, `$2` a path for a FIFO. It divides the scope, puts a launcher
/// alone in one half, and gives the cell's cgroup a process that stays a
/// second longer than the cell, whose command ends when the FIFO is closed.
const A_PROCESS_THAT_STAYS: &str = r#"
set -eu
here=/sys/fs/cgroup$(cut -d: -f3- /proc/self/cgroup)
mkdir "$here/us" "$here/them"
echo $$ > "$here/us/cgroup.procs"
echo +memory > "$here/cgroup.subtree_control"
mkfifo "$2"
sh -c 'echo $$ > "$0/cgroup.procs"; exec "$@"' "$here/them" \
    "$1" run --ro /usr --memory 64M -- /bin/cat < "$2" &
launcher=$!
exec 9> "$2"
cell=
tries=0
while [ -z "$cell" ] && [ $tries -lt 1000 ]; do
    for found in "$here"/them/cell-*; do [ -d "$found" ] && cell=$found; done
    tries=$((tries + 1))
    sleep 0.01
done
[ -n "$cell" ] || { echo "no cell"; exit 1; }
sleep 1 9>&- &
echo $! > "$cell/cgroup.procs"
exec 9>&-
wait $launcher
[ -d "$cell" ] && echo left || echo gone
"#;

#[test]
fn the_cells_cgroup_goes_where_its_last_process_takes_its_time() {
    if !available() {
        return;
    }
    if !Path::new("/usr/bin/systemd-run").exists() {
        eprintln!("skipped: no systemd-run here, to have a cgroup that outlives a launcher");
        return;
    }
    // The kernel removes no cgroup with a process in it. One that it ended,
    // for memory say, is in it until it has given back what it held.
    let scratch = Scratch::new("stays");
    // In a file: systemd-run would read a `$$` among its arguments as a `$`.
    std::fs::write(scratch.path("script"), A_PROCESS_THAT_STAYS).unwrap();
    let out = Command::new("/usr/bin/systemd-run")
        .args(["--user", "--scope", "--quiet", "-p", "Delegate=yes", "--"])
        .arg("/bin/sh")
        .args([&scratch.path("script"), &PathBuf::from(EXE)])
        .arg(scratch.path("fifo"))
        .output()
        .unwrap();
    assert_eq!(
        String::from_utf8_lossy(&out.stdout),
        "gone\n",
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
}

/// Every directory called `name` under `dir`, a few levels down.
fn find(dir: &Path, name: &str, depth: usize, found: &mut Vec<PathBuf>) {
    if depth > 8 {
        return;
    }
    for entry in std::fs::read_dir(dir).into_iter().flatten().flatten() {
        if entry.file_type().is_ok_and(|kind| kind.is_dir()) {
            if entry.file_name() == name {
                found.push(entry.path());
            }
            find(&entry.path(), name, depth + 1, found);
        }
    }
}

#[test]
fn plan_says_the_limits_and_needs_no_cgroup() {
    let out = Command::new(EXE)
        .args(["plan", "--ro", "/usr", "--memory", "1G", "--cpus", "1.5"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));
    let json: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(json["limits"]["memory"], 1u64 << 30);
    assert_eq!(json["limits"]["cpu"], 1500);
}

#[test]
fn a_limit_that_cannot_be_kept_is_refused_before_anything_runs() {
    for (args, said) in [
        (vec!["--memory", "3M"], "at least 4M"),
        (vec!["--memory", "lots"], "takes an amount of memory"),
        (vec!["--cpus", "0"], "no less than 0.01"),
        (vec!["--cpus", "1.2345"], "three places"),
    ] {
        let mut all = vec!["run", "--ro", "/usr"];
        all.extend_from_slice(&args);
        all.extend_from_slice(&["--", "/bin/true"]);
        let out = Command::new(EXE).args(&all).output().unwrap();
        let err = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(2), "{args:?}: {err}");
        assert!(err.contains(said), "{args:?}: {err}");
    }
}
