// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The rSandBox Project and contributors

//! The host's tools in cells: each recipe of docs/tools.md, run as it is
//! written there, and checked for what it says came of it.
//!
//! A recipe names a tool of the host. Where the host has the tool, the
//! recipe runs in a cell and the test looks at what came of it; where the
//! host has it not, the test says so and returns. Set
//! `RSANDBOX_REQUIRE_TOOLS=1` to make a missing tool a failure, on a machine
//! that is known to have them. Where a host cannot provide cells at all, the
//! tests say so and return, as the cell tests do (`RSANDBOX_REQUIRE_CELLS=1`
//! makes that a failure).
//!
//! Nothing here reaches beyond the host's loopback: each recipe is run in
//! the form that needs no network, so that the suite says the same on a host
//! that has none; and what the gate carries goes to a registry of the
//! suite's own.
// A test that cannot prepare a file of its own, or start the launcher, has
// nothing left to test: it may panic there and say why.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::HashMap;
use std::net::{TcpListener, TcpStream};
use std::os::unix::fs::FileTypeExt;
use std::os::unix::process::ExitStatusExt;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus, Stdio};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

/// The launcher, as it is on this host.
const EXE: &str = env!("CARGO_BIN_EXE_rsandbox");
/// Where a system keeps the programs a recipe names. The cell has each of
/// them at the same path, for `/usr` and its like are granted as they stand.
const PLACES: [&str; 6] = [
    "/usr/bin",
    "/usr/local/bin",
    "/bin",
    "/usr/sbin",
    "/usr/local/sbin",
    "/sbin",
];
const BROWSERS: [&str; 4] = [
    "chromium",
    "google-chrome",
    "google-chrome-stable",
    "chromium-browser",
];
/// What every cell has in its `/dev`, made by the launcher whatever the host
/// has there.
const OF_EVERY_CELL: [&str; 12] = [
    "fd", "full", "null", "ptmx", "pts", "random", "shm", "stderr", "stdin", "stdout", "urandom",
    "zero",
];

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

    /// The launcher ended with `code`, or the test says what it printed.
    fn ended(self, code: i32, what: &str) -> Self {
        assert_eq!(self.code(), code, "{what}: {}", self.describe());
        self
    }
}

/// A command run to its end, as the launcher is.
fn output(command: &mut Command) -> Ran {
    command.env_remove("RSANDBOX_TEST_UNLOCK");
    command.stdin(Stdio::null());
    let output = command.output().expect("the program starts");
    Ran {
        status: output.status,
        out: String::from_utf8_lossy(&output.stdout).into_owned(),
        err: String::from_utf8_lossy(&output.stderr).into_owned(),
    }
}

/// `rsandbox` with these arguments, run to the end.
fn plain(args: &[&str]) -> Ran {
    let mut command = Command::new(EXE);
    command.args(args);
    output(&mut command)
}

/// A cell about to be started: its grants, as text.
#[derive(Clone)]
struct Cell(Vec<String>);

impl Cell {
    /// A cell that starts from a profile and has `dir` as its `/work`.
    fn profile(name: &str, dir: &Path) -> Self {
        let work = format!("{}=/work", dir.display());
        Self(
            ["--profile", name, "--rw", &work, "--cwd", "/work"]
                .iter()
                .map(|part| (*part).to_string())
                .collect(),
        )
    }

    /// The same cell, starting in `dir` of the cell instead.
    fn within(mut self, dir: &str) -> Self {
        *self.0.last_mut().expect("the directory is said last") = dir.to_string();
        self
    }

    /// A cell from its options, as text.
    fn given(parts: &[&str]) -> Self {
        Self(parts.iter().map(|part| (*part).to_string()).collect())
    }

    /// The same cell, with more grants.
    fn and(mut self, parts: &[&str]) -> Self {
        self.0.extend(parts.iter().map(|part| (*part).to_string()));
        self
    }

    /// Start the command in the cell, and wait for the end.
    fn run<S: AsRef<std::ffi::OsStr>>(self, command: &[S]) -> Ran {
        let mut command_line = Command::new(EXE);
        command_line
            .arg("run")
            .args(&self.0)
            .arg("--")
            .args(command);
        output(&mut command_line)
    }
}

/// A fresh directory of this user on the host, to be the `/work` of a cell.
fn scratch(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("rsandbox-tools-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("a directory of this user");
    dir
}

/// A file of the cell's `/work`, written on the host.
fn put(dir: &Path, name: &str, text: &str) {
    let path = dir.join(name);
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).expect("a directory of this user");
    }
    std::fs::write(&path, text).expect("a file of this user");
}

/// The size a PNG says it is, read from its first bytes; `None` where the
/// file is not there or is no PNG.
fn png_size(path: &Path) -> Option<(u32, u32)> {
    let bytes = std::fs::read(path).ok()?;
    if bytes.len() < 24 || bytes[..8] != *b"\x89PNG\r\n\x1a\n" || bytes[12..16] != *b"IHDR" {
        return None;
    }
    let side = |from: usize| {
        u32::from_be_bytes([
            bytes[from],
            bytes[from + 1],
            bytes[from + 2],
            bytes[from + 3],
        ])
    };
    Some((side(16), side(20)))
}

/// That a tool is missing: a failure where the tools were required, and a
/// sentence where they were not.
fn missing(said: String) {
    if std::env::var_os("RSANDBOX_REQUIRE_TOOLS").is_some() {
        panic!("the tools were required, but {said}");
    }
    eprintln!("skipped: {said}");
}

/// Why this host cannot run cells, if it cannot.
fn unavailable() -> bool {
    static VERDICT: OnceLock<Option<String>> = OnceLock::new();
    let verdict = VERDICT.get_or_init(|| {
        let ran = plain(&[
            "run",
            "--ro",
            "/usr",
            "--env",
            "PATH=/usr/bin:/bin",
            "--",
            "true",
        ]);
        (ran.code() != 0)
            .then(|| format!("a cell cannot be built on this host: {}", ran.describe()))
    });
    match verdict {
        None => false,
        Some(reason) => {
            if std::env::var_os("RSANDBOX_REQUIRE_CELLS").is_some() {
                panic!("cells were required, but {reason}");
            }
            eprintln!("skipped: {reason}");
            true
        }
    }
}

/// Whether this host has `name` where systems keep their programs.
fn has(name: &str) -> bool {
    PLACES
        .iter()
        .any(|place| Path::new(place).join(name).is_file())
}

/// The first of `names` that this host has, by the name it has it under.
/// `what` names it in the sentence of a skip.
fn tool(what: &str, names: &[&'static str]) -> Option<&'static str> {
    let found = names.iter().find(|name| has(name));
    if found.is_none() {
        missing(format!(
            "this host has no {what} among {}",
            names.join(", ")
        ));
    }
    found.copied()
}

/// Where the Rust compiler this suite was built with keeps its standard
/// library: under `/usr` where it is the system's own, and in a directory of
/// the user's own where rustup installed it.
fn sysroot() -> Option<PathBuf> {
    let beside = Path::new(env!("CARGO"))
        .parent()
        .map(|dir| dir.join("rustc"))
        .filter(|rustc| rustc.is_file());
    let rustc = beside.unwrap_or_else(|| PathBuf::from("rustc"));
    let said = output(Command::new(rustc).args(["--print", "sysroot"]));
    if said.code() != 0 {
        missing(format!(
            "no Rust compiler to name its sysroot (exit {}): {}",
            said.code(),
            said.err.trim()
        ));
        return None;
    }
    let root = PathBuf::from(said.out.lines().next().unwrap_or_default().trim());
    if !root.is_dir() {
        missing(format!(
            "the compiler names a sysroot that is not there: {}",
            root.display()
        ));
        return None;
    }
    Some(root)
}

/// A page with a script in it, that says what it computed and what became of
/// a request to the network.
const PAGE: &str = r#"<!doctype html><html><body><div id="out">before</div>
<script>
document.getElementById('out').textContent = 'after ' + (2 + 3);
fetch('https://example.com/').then(() => { document.getElementById('out').textContent += ' | fetched'; })
    .catch((why) => { document.getElementById('out').textContent += ' | refused: ' + why.message; });
</script></body></html>
"#;

/// The browser of this host, started in a cell as the recipe says — with
/// none of its own sandbox, for the cell is the sandbox — and then `more`:
/// its page, last.
fn started<'a>(browser: &'a str, more: &'a [&'a str]) -> Vec<&'a str> {
    [
        browser,
        "--headless=new",
        "--no-sandbox",
        "--disable-gpu",
        "--disable-dev-shm-usage",
        "--user-data-dir=/tmp/profile",
        "--virtual-time-budget=3000",
    ]
    .into_iter()
    .chain(more.iter().copied())
    .collect()
}

/// A command for `sh` that takes a screenshot of the display `:99` into
/// `file`, from the tools this host has.
fn screenshot(file: &str) -> Option<String> {
    for (needed, command) in [
        (&["import"][..], format!("import -window root {file}")),
        (
            &["ffmpeg"][..],
            format!(
                "ffmpeg -loglevel error -f x11grab -video_size 1024x768 -i :99 -frames:v 1 -y {file}"
            ),
        ),
        (
            &["xwd", "convert"][..],
            format!("xwd -root -silent | convert xwd:- {file}"),
        ),
    ] {
        if needed.iter().all(|name| has(name)) {
            return Some(command);
        }
    }
    missing(
        "this host has no way to take a screenshot among import, ffmpeg, and xwd with convert"
            .to_string(),
    );
    None
}

/// A device this host has that this user can open for reading and writing,
/// among the kinds a recipe is written for: the nodes of a GPU, a camera,
/// and `/dev/kvm`, which a machine with virtualisation has.
fn device() -> Option<&'static str> {
    const CANDIDATES: [&str; 6] = [
        "/dev/dri/renderD128",
        "/dev/dri/card0",
        "/dev/video0",
        "/dev/kvm",
        "/dev/dxg",
        "/dev/nvidiactl",
    ];
    let found = CANDIDATES.iter().find(|path| {
        std::fs::metadata(path).is_ok_and(|kind| kind.file_type().is_char_device())
            && std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open(path)
                .is_ok()
    });
    if found.is_none() {
        missing(format!(
            "no device among {} that this user can open, so the recipe of a device was not run",
            CANDIDATES.join(", ")
        ));
    }
    found.copied()
}

/// The PATH the build profile gives a cell.
const SYSTEM_PATH: &str = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";

/// The npm of this host, and what a cell needs to run it. It is the system's
/// own by name where the system's places keep it; otherwise node is run on
/// the npm-cli.js of a tree that is not the system's own — one on the PATH
/// of this shell, as nvm's is, or the one corepack fetched into this user's
/// cache. For the launcher of such a tree, `bin/npm`, is written for the
/// Node.js installer: it finds npm beside node and nowhere else.
#[derive(Clone)]
struct Npm {
    /// What is npm in the cell: its name, or node on a tree's npm-cli.js.
    run: Vec<String>,
    /// The grants it needs, as text: its tree read-only, and the directory
    /// of node where that is not the system's own either.
    grants: Vec<String>,
    /// The PATH of the cell.
    path: String,
}

impl Npm {
    /// A cell that starts from the build profile, runs npm, and has `more`
    /// grants.
    fn cell(self, more: &[&str]) -> Cell {
        let mut parts = vec!["--profile".to_string(), "build".to_string()];
        parts.extend(self.grants);
        parts.push("--env".to_string());
        parts.push(format!("PATH={}", self.path));
        parts.extend(more.iter().map(|part| (*part).to_string()));
        Cell(parts)
    }

    /// npm in a cell, with these arguments.
    fn command<S: AsRef<str>>(self, more: &[S]) -> Vec<String> {
        let mut command = self.run;
        command.extend(more.iter().map(|part| part.as_ref().to_string()));
        command
    }
}

/// The tree of the npm a directory of the PATH has: the directory that holds
/// `bin/npm-cli.js`, whether `npm` there is a link into such a tree, as an
/// npm installed by npm is, or the launcher of the Node.js installer in one.
fn tree_of(dir: &Path) -> Option<PathBuf> {
    let mut at = std::fs::canonicalize(dir.join("npm")).ok()?;
    while let Some(dir) = at.parent() {
        if dir.join("bin/npm-cli.js").is_file() {
            return Some(dir.to_path_buf());
        }
        at = dir.to_path_buf();
    }
    None
}

/// The npm corepack fetched into this user's cache, the newest it keeps.
fn corepack_tree() -> Option<PathBuf> {
    let cache = PathBuf::from(std::env::var_os("HOME")?).join(".cache/node/corepack/npm");
    let mut trees: Vec<(Vec<u64>, PathBuf)> = std::fs::read_dir(cache)
        .ok()?
        .filter_map(|entry| entry.ok())
        .map(|entry| entry.path())
        .filter(|path| path.join("bin/npm-cli.js").is_file())
        .filter_map(|path| {
            let version = path
                .file_name()?
                .to_str()?
                .split('.')
                .filter_map(|part| part.parse().ok())
                .collect();
            Some((version, path))
        })
        .collect();
    trees.sort();
    trees.pop().map(|(_, path)| path)
}

fn npm() -> Option<Npm> {
    if has("npm") {
        if !has("node") {
            missing("this host has npm in the system's places, and no node there".to_string());
            return None;
        }
        return Some(Npm {
            run: vec!["npm".to_string()],
            grants: Vec::new(),
            path: SYSTEM_PATH.to_string(),
        });
    }
    let on_path: Vec<PathBuf> = std::env::var_os("PATH")
        .map(|value| std::env::split_paths(&value).collect())
        .unwrap_or_default();
    let tree = on_path
        .iter()
        .find_map(|dir| tree_of(dir))
        .or_else(corepack_tree)
        .and_then(|tree| std::fs::canonicalize(tree).ok());
    let Some(tree) = tree else {
        missing(
            "this host has no npm: none in the system's places, none on the PATH, \
             and none in the cache of corepack"
                .to_string(),
        );
        return None;
    };
    // Node runs it: the system's own, or the first on the PATH of this
    // shell, with its directory granted.
    let mut grants = vec!["--ro".to_string(), tree.display().to_string()];
    let path = if has("node") {
        SYSTEM_PATH.to_string()
    } else {
        let Some(node) = on_path.iter().find(|dir| dir.join("node").is_file()) else {
            missing("this host has an npm and no node to run it".to_string());
            return None;
        };
        grants.extend(["--ro".to_string(), node.display().to_string()]);
        format!("{}:{SYSTEM_PATH}", node.display())
    };
    Some(Npm {
        run: vec![
            "node".to_string(),
            tree.join("bin/npm-cli.js").display().to_string(),
        ],
        grants,
        path,
    })
}

// ---- the recipes -----------------------------------------------------------------------------

#[test]
fn a_shell_and_the_coreutils_run_in_the_profile_shell() {
    if unavailable() || tool("shell", &["bash"]).is_none() {
        return;
    }
    let dir = scratch("shell");
    put(&dir, "notes.txt", "pear\napple\npear\n");
    let ran = Cell::profile("shell", &dir)
        .run(&[
            "bash",
            "-c",
            "sort -u notes.txt | sed 's/apple/APPLE/' | tr 'a-z' 'A-Z'; \
             awk '{ print $1 \"!\" }' notes.txt | sort -u | wc -l; \
             grep -c . /etc/os-release >/dev/null && echo \"the system's /etc is here\"",
        ])
        .ended(0, "a shell in the cell");
    assert_eq!(
        ran.out,
        "APPLE\nPEAR\n2\nthe system's /etc is here\n",
        "{}",
        ran.describe()
    );
}

#[test]
fn gcc_builds_in_the_profile_build() {
    if unavailable() || tool("C compiler", &["gcc", "cc"]).is_none() {
        return;
    }
    let dir = scratch("gcc");
    put(
        &dir,
        "hello.c",
        "#include <stdio.h>\nint main(void) { puts(\"built in a cell\"); return 0; }\n",
    );
    let ran = Cell::profile("build", &dir)
        .run(&[
            "sh",
            "-c",
            "gcc -Wall -o hello hello.c && ./hello && rm hello",
        ])
        .ended(0, "a build in the cell");
    assert_eq!(ran.out, "built in a cell\n", "{}", ran.describe());
    // What the build read is the host's, and what it made is in the
    // workspace, which ends with the command: nothing else was written to.
    assert!(dir.join("hello.c").is_file());
    assert!(!dir.join("hello").exists());
}

/// What the group `debug` is for, by the tools themselves: strace and gdb on
/// a program of the cell, and the leak check of a program built with
/// AddressSanitizer, which traces the program as it ends. The profile `build`
/// opens the group; in a cell without it each of them says that it may not.
#[test]
fn a_program_is_traced_and_checked_for_leaks_where_the_calls_were_given() {
    if unavailable() {
        return;
    }
    let closed = |command: &[&str]| {
        let dir = scratch("untraced");
        Cell::profile("workspace", &dir).run(command)
    };
    if tool("tracer", &["strace"]).is_some() {
        let command = [
            "strace",
            "-f",
            "-e",
            "trace=execve",
            "sh",
            "-c",
            "exec true",
        ];
        let dir = scratch("strace");
        let ran = Cell::profile("workspace", &dir)
            .and(&["--calls", "debug"])
            .run(&command)
            .ended(0, "strace in the cell");
        assert!(ran.err.contains("execve("), "{}", ran.describe());
        let ran = closed(&command);
        assert_ne!(ran.code(), 0, "{}", ran.describe());
        assert!(
            ran.err.contains("Operation not permitted"),
            "{}",
            ran.describe()
        );
        // The page of the calls says how to find one a program lacks: strace
        // shows the calls that failed, by name.
        let dir = scratch("strace-failed");
        let ran = Cell::profile("workspace", &dir)
            .and(&["--calls", "debug"])
            .run(&["strace", "-f", "-Z", "unshare", "-U", "true"]);
        assert!(
            ran.err.contains("unshare(CLONE_NEWUSER") && ran.err.contains("EPERM"),
            "{}",
            ran.describe()
        );
    }
    if tool("C compiler", &["gcc", "cc"]).is_none() {
        return;
    }
    let dir = scratch("leak");
    put(
        &dir,
        "leak.c",
        "#include <stdlib.h>\n\
         int main(int argc, char **argv) {\n\
         \x20   char *lost = argc > 1 ? malloc(12345) : 0;\n\
         \x20   if (lost) lost[0] = 1;\n\
         \x20   lost = 0;\n\
         \x20   return argc > 9 ? (int)(long)lost : 0;\n\
         }\n",
    );
    // Not optimized: the block must be made and lost as written.
    let built = Cell::profile("build", &dir).run(&[
        "gcc",
        "-g",
        "-O0",
        "-fsanitize=address",
        "-o",
        "leak",
        "leak.c",
    ]);
    if built.code() != 0 {
        missing(format!(
            "this host builds nothing with AddressSanitizer: {}",
            built.describe()
        ));
    } else {
        let ran = Cell::profile("build", &dir).run(&["./leak", "lose"]);
        assert_ne!(ran.code(), 0, "{}", ran.describe());
        assert!(
            ran.err.contains("detected memory leaks") && ran.err.contains("12345 byte"),
            "{}",
            ran.describe()
        );
        Cell::profile("build", &dir)
            .run(&["./leak"])
            .ended(0, "a program that loses nothing");
        // Without the calls the check says that it cannot be made, and does
        // not pass for one that found nothing.
        let ran = Cell::profile("workspace", &dir).run(&["./leak", "lose"]);
        assert_ne!(ran.code(), 0, "{}", ran.describe());
        assert!(
            !ran.err.contains("detected memory leaks"),
            "{}",
            ran.describe()
        );
    }
    if tool("debugger", &["gdb"]).is_some() {
        let script = "gcc -g -O0 -o plain leak.c && gdb -nx -batch -ex 'break main' -ex run \
                      -ex 'print argc' -ex kill ./plain";
        let ran = Cell::profile("build", &dir).run(&["sh", "-c", script]);
        assert!(ran.out.contains("$1 = 1"), "{}", ran.describe());
        let ran = Cell::profile("workspace", &dir).run(&["sh", "-c", script]);
        assert!(!ran.out.contains("$1 = 1"), "{}", ran.describe());
    }
}

#[test]
fn cargo_builds_offline_with_the_registry_of_the_host_read_only() {
    if unavailable() {
        return;
    }
    let Some(sysroot) = sysroot() else {
        return;
    };
    let cargo_home = std::env::var_os("CARGO_HOME")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|home| PathBuf::from(home).join(".cargo")));
    let Some(cargo_home) = cargo_home.filter(|home| home.join("registry").is_dir()) else {
        missing("this host has no cargo registry to grant read-only".to_string());
        return;
    };
    let dir = scratch("cargo");
    put(
        &dir,
        "hello/Cargo.toml",
        "[package]\nname = \"hello\"\nversion = \"0.1.0\"\nedition = \"2024\"\n\n\
         [dependencies]\nlibc = \"0.2\"\n",
    );
    // The program uses what it depends on: cargo warns of a dependency that
    // is not used, and nothing but the program's own line may be printed.
    put(
        &dir,
        "hello/src/main.rs",
        "fn main() {\n    \
          println!(\"built with cargo in a cell, on a {} machine\", std::env::consts::ARCH);\n    \
          std::process::exit(libc::EXIT_SUCCESS);\n}\n",
    );

    // The toolchain is the system's own where its sysroot is under /usr, and
    // its directory otherwise, granted as it stands. The registry is the
    // host's, read-only, under a CARGO_HOME of the cell's own, where cargo
    // writes its lock and nothing else.
    let from_usr = sysroot.starts_with("/usr");
    let registry = cargo_home.join("registry");
    let before = std::fs::metadata(&registry)
        .and_then(|meta| meta.modified())
        .ok();
    let granted = format!("{}=/tmp/cargo-home/registry", registry.display());
    let mut cell = Cell::profile("build", &dir)
        .within("/work/hello")
        .and(&["--tmpfs", "/tmp/cargo-home", "--ro", &granted])
        .and(&["--env", "CARGO_HOME=/tmp/cargo-home"]);
    let cargo = if from_usr {
        "cargo".to_string()
    } else {
        cell = cell.and(&["--ro", &sysroot.display().to_string()]).and(&[
            "--env",
            &format!("PATH={}/bin:/usr/bin:/bin", sysroot.display()),
        ]);
        format!("{}/bin/cargo", sysroot.display())
    };
    let built = cell
        .clone()
        .run(&[cargo.as_str(), "build", "--offline", "--release", "--quiet"])
        .ended(0, "a cargo build in the cell");
    assert!(
        built.out.is_empty() && built.err.is_empty(),
        "{}",
        built.describe()
    );

    // Into a prefix of the cell's own, which ends with the cell.
    cell.run(&[
        cargo.as_str(),
        "install",
        "--offline",
        "--root",
        "/tmp/prefix",
        "--path",
        ".",
        "--quiet",
    ])
    .ended(0, "an install into a prefix of the cell's own");

    // What was built runs, in a cell of its own, and the prefix went with
    // its cell.
    let ran = Cell::profile("build", &dir)
        .run(&[
            "sh",
            "-c",
            "test ! -e /tmp/prefix && ./hello/target/release/hello",
        ])
        .ended(0, "what cargo built");
    assert_eq!(
        ran.out,
        format!(
            "built with cargo in a cell, on a {} machine\n",
            std::env::consts::ARCH
        ),
        "{}",
        ran.describe()
    );
    // And the registry of the host was not written to.
    let after = std::fs::metadata(&registry)
        .and_then(|meta| meta.modified())
        .ok();
    assert_eq!(before, after, "the registry of the host was written to");
}

/// A package of the workspace, as pip builds one: pure Python, and nothing
/// beside setuptools to build it with.
const SETUP: &str =
    "from setuptools import setup\nsetup(name='thing', version='1.0', packages=['thing'])\n";

#[test]
fn pip_installs_into_the_workspace_without_the_network() {
    if unavailable() {
        return;
    }
    let Some(python) = tool("Python", &["python3"]) else {
        return;
    };
    // pip, and what it builds with: in the system's Python, for the cell
    // has nothing of any user's.
    let probes = output(Command::new(python).args(["-I", "-c", "import pip, setuptools"]));
    if probes.code() != 0 {
        missing(format!(
            "the system's Python has no pip and setuptools to install with: {}",
            probes.err.trim()
        ));
        return;
    }
    let dir = scratch("pip");
    put(&dir, "thing/setup.py", SETUP);
    put(&dir, "thing/thing/__init__.py", "VALUE = 41 + 1\n");

    // From its source, into the workspace: no index, no cache.
    let from_source = Cell::profile("build", &dir)
        .within("/work/thing")
        .run(&[
            "python3",
            "-m",
            "pip",
            "install",
            "--quiet",
            "--no-index",
            "--no-cache-dir",
            "--no-build-isolation",
            "--target",
            "/work/vendor",
            ".",
        ])
        .ended(0, "pip in the cell");
    assert!(from_source.out.is_empty(), "{}", from_source.describe());
    assert!(dir.join("vendor/thing/__init__.py").is_file());

    // A wheel built in the cell, into a directory beside the workspace, and
    // installed from with that directory read-only: the cache pip is given
    // is a directory of wheels, and nothing of the host's.
    let (house, into) = (scratch("pip-house"), scratch("pip-vendor"));
    let (built, store, target) = (
        format!("{}=/work/thing", dir.join("thing").display()),
        format!("{}=/work/house", house.display()),
        format!("{}=/work/vendor", into.display()),
    );
    Cell::given(&[
        "--profile",
        "build",
        "--rw",
        &built,
        "--rw",
        &store,
        "--cwd",
        "/work/thing",
    ])
    .run(&[
        "python3",
        "-m",
        "pip",
        "wheel",
        "--quiet",
        "--no-deps",
        "--no-index",
        "--no-cache-dir",
        "--no-build-isolation",
        "-w",
        "/work/house",
        ".",
    ])
    .ended(0, "a wheel built in the cell");
    assert!(house.join("thing-1.0-py3-none-any.whl").is_file());
    let from_house = Cell::given(&["--profile", "build", "--rw", &target, "--ro", &store]);
    from_house
        .clone()
        .run(&[
            "python3",
            "-m",
            "pip",
            "install",
            "--quiet",
            "--no-index",
            "--no-cache-dir",
            "--no-build-isolation",
            "--find-links",
            "/work/house",
            "--target",
            "/work/vendor",
            "thing",
        ])
        .ended(0, "pip installing from wheels it may only read");
    assert!(into.join("thing/__init__.py").is_file());
    let refused = from_house.run(&["sh", "-c", "echo x > /work/house/x"]);
    assert_eq!(refused.code(), 2, "{}", refused.describe());
    assert!(
        refused.err.contains("Read-only file system"),
        "{}",
        refused.describe()
    );
    assert!(!house.join("x").exists());

    // What was installed is in the workspace, for the host, and it imports.
    let ran = Cell::profile("build", &dir)
        .run(&[
            "python3",
            "-I",
            "-c",
            "import sys; sys.path.insert(0, '/work/vendor'); import thing; \
             print('the package says', thing.VALUE)",
        ])
        .ended(0, "the package in the cell");
    assert_eq!(ran.out, "the package says 42\n", "{}", ran.describe());
}

#[test]
fn npm_packs_and_installs_in_the_workspace_and_shares_no_cache() {
    if unavailable() {
        return;
    }
    let Some(npm) = npm() else {
        return;
    };
    let (dir, project, house) = (scratch("npm"), scratch("npm-project"), scratch("npm-house"));
    put(
        &dir,
        "thing/package.json",
        "{ \"name\": \"local-thing\", \"version\": \"1.0.0\", \"main\": \"index.js\" }\n",
    );
    put(&dir, "thing/index.js", "module.exports = 41 + 1\n");
    put(
        &project,
        "package.json",
        "{ \"name\": \"proj\", \"version\": \"1.0.0\" }\n",
    );
    let (thing, proj, store) = (
        format!("{}=/work/thing", dir.join("thing").display()),
        format!("{}=/work/proj", project.display()),
        format!("{}=/work/house", house.display()),
    );
    const BALL: &str = "/work/house/local-thing-1.0.0.tgz";
    let install = |more: &[&str]| -> Vec<String> {
        let mut all = [
            "install",
            "--offline",
            "--ignore-scripts",
            "--no-audit",
            "--no-fund",
        ]
        .map(String::from)
        .to_vec();
        all.extend(more.iter().map(|part| (*part).to_string()));
        all
    };

    // A tarball packed in the cell, into a directory beside the workspace…
    npm.clone()
        .cell(&["--rw", &thing, "--rw", &store, "--cwd", "/work/thing"])
        .run(&npm.clone().command(&[
            "pack",
            "--ignore-scripts",
            "--pack-destination",
            "/work/house",
        ]))
        .ended(0, "npm pack in the cell");
    assert!(house.join("local-thing-1.0.0.tgz").is_file());

    // …and installed from with that directory read-only. No cache of the
    // host is granted: npm reads its cache only by writing to it, so one
    // granted read-only is none.
    let from_house = npm
        .clone()
        .cell(&["--rw", &proj, "--ro", &store, "--cwd", "/work/proj"]);
    let installed = from_house
        .clone()
        .run(&npm.clone().command(&install(&[BALL])))
        .ended(0, "npm install in the cell");
    assert!(
        installed.out.contains("added 1 package"),
        "{}",
        installed.describe()
    );
    assert!(project.join("node_modules/local-thing/index.js").is_file());
    let refused = from_house.run(&["sh", "-c", "echo x > /work/house/x"]);
    assert_eq!(refused.code(), 2, "{}", refused.describe());
    assert!(
        refused.err.contains("Read-only file system"),
        "{}",
        refused.describe()
    );
    assert!(!house.join("x").exists());

    // Into a prefix of the cell's own, which ends with the cell; and what
    // was installed into the workspace runs, in a cell of its own.
    npm.clone()
        .cell(&["--rw", &proj, "--ro", &store, "--cwd", "/work/proj"])
        .run(
            &npm.clone()
                .command(&install(&["-g", "--prefix", "/tmp/prefix", BALL])),
        )
        .ended(0, "an install into a prefix of the cell's own");
    let later = npm.cell(&["--rw", &proj, "--cwd", "/work/proj"]);
    let ran = later
        .clone()
        .run(&[
            "sh",
            "-c",
            "test ! -e /tmp/prefix && echo 'the prefix went with its cell'",
        ])
        .ended(0, "a cell after the one with the prefix");
    assert_eq!(
        ran.out,
        "the prefix went with its cell\n",
        "{}",
        ran.describe()
    );
    let ran = later
        .run(&[
            "node",
            "-e",
            "console.log('the package says', require('local-thing'))",
        ])
        .ended(0, "the package in the cell");
    assert_eq!(ran.out, "the package says 42\n", "{}", ran.describe());
}

#[test]
fn a_browser_runs_headless_in_a_cell_and_reaches_no_network() {
    if unavailable() {
        return;
    }
    let Some(browser) = tool("browser", &BROWSERS) else {
        return;
    };
    let dir = scratch("browser");
    put(&dir, "page.html", PAGE);
    let cell = Cell::profile("browser", &dir);

    // The page's script ran, and its request to the network was refused:
    // the cell has none.
    let ran = cell
        .clone()
        .run(&started(browser, &["--dump-dom", "file:///work/page.html"]))
        .ended(0, "the browser in the cell");
    assert!(
        ran.out
            .contains("<div id=\"out\">after 5 | refused: Failed to fetch</div>"),
        "{}",
        ran.describe()
    );

    // A screenshot, of the size asked for.
    cell.clone()
        .run(&started(
            browser,
            &[
                "--screenshot=/work/shot.png",
                "--window-size=800,600",
                "file:///work/page.html",
            ],
        ))
        .ended(0, "a screenshot in the cell");
    assert_eq!(png_size(&dir.join("shot.png")), Some((800, 600)));

    // Without --no-sandbox the browser will not start: its own sandbox is a
    // namespace, which the cell refuses it, or a helper made setuid root,
    // which the cell gives no privileges to. That is why the recipe has it.
    let own = [
        browser,
        "--headless=new",
        "--disable-gpu",
        "--disable-dev-shm-usage",
        "--user-data-dir=/tmp/profile",
        "--dump-dom",
        "file:///work/page.html",
    ];
    let ran = cell.run(&own);
    assert_ne!(
        ran.code(),
        0,
        "the browser ran on its own sandbox: {}",
        ran.describe()
    );
    assert!(!ran.out.contains("after 5"), "{}", ran.describe());

    // The cache of the system's fonts is in the cell where the host has
    // one. Without it the browser reads every font of the system again at
    // each start, which took longer here than all the rest of its start.
    if Path::new("/var/cache/fontconfig").is_dir() {
        let ran = Cell::given(&["--profile", "browser"])
            .run(&["ls", "/var/cache/fontconfig"])
            .ended(0, "the cache of the system's fonts in the cell");
        assert!(!ran.out.trim().is_empty(), "{}", ran.describe());
    }
}

#[test]
fn a_browser_with_the_network_runs_once_listen_is_granted() {
    if unavailable() {
        return;
    }
    let Some(browser) = tool("browser", &BROWSERS) else {
        return;
    };
    // The network as a grant, and nothing to reach with it: a port that no
    // server answers on, and no way to resolve a name. Nothing is sent.
    let dir = scratch("browser-net");
    let cell = Cell::profile("browser", &dir).and(&["--net", "1", "--approve"]);

    // At its start the browser binds a socket in its profile directory and
    // listens on it, so that a second one with the same profile hands its
    // pages to the first. A cell that has the network refuses listen()
    // unless --listen names a port, and the browser of this host, refused
    // so, dies at once without a word (it ends 133, a trap).
    let refused = cell
        .clone()
        .run(&started(browser, &["--dump-dom", "about:blank"]));
    if refused.code() == 0 {
        eprintln!(
            "this browser starts with the network and no --listen; the recipe grants it all the same"
        );
    }

    // With --listen it runs. Any port serves, for the browser binds a TCP
    // port of its own not; one above those a system keeps for itself
    // (net.ipv4.ip_unprivileged_port_start), which a cell may not be granted.
    let ran = cell
        .and(&["--listen", "49151"])
        .run(&started(browser, &["--dump-dom", "about:blank"]))
        .ended(0, "the browser with the network and --listen");
    assert_eq!(
        ran.out,
        "<html><head></head><body></body></html>\n",
        "{}",
        ran.describe()
    );
}

#[test]
fn firefox_takes_a_screenshot_in_a_cell_as_it_comes() {
    if unavailable() {
        return;
    }
    let Some(firefox) = tool("Firefox", &["firefox", "firefox-esr"]) else {
        return;
    };
    let dir = scratch("firefox");
    put(&dir, "page.html", PAGE);
    // Nothing is turned off: Firefox starts headless in a cell with its own
    // settings. What its content processes keep of their sandboxes there is
    // not looked at here.
    let taken = format!(
        "mkdir -p /tmp/firefox && {firefox} --headless --no-remote --profile /tmp/firefox \
         --window-size=800,600 --screenshot /work/shot.png file:///work/page.html"
    );
    let ran = Cell::profile("browser", &dir)
        .run(&["sh", "-c", &taken])
        .ended(0, "Firefox in the cell");
    assert_eq!(
        png_size(&dir.join("shot.png")),
        Some((800, 600)),
        "{}",
        ran.describe()
    );
}

#[test]
fn a_desktop_of_the_cell_s_own_is_a_screen_and_nothing_of_the_hosts() {
    if unavailable() {
        return;
    }
    let (Some(_), Some(_), Some(client), Some(shoot)) = (
        tool("X server", &["Xvfb"]),
        tool("X tools", &["xwininfo"]),
        tool("X client", &["xmessage", "xclock", "xeyes", "xterm"]),
        screenshot("/work/screen.png"),
    ) else {
        return;
    };
    let dir = scratch("desktop");
    // The display of the host, where it has one: its socket must not be in
    // the cell.
    let hosts = std::env::var("DISPLAY")
        .ok()
        .and_then(|display| {
            display
                .rsplit(':')
                .next()
                .and_then(|number| number.split('.').next())
                .and_then(|number| number.parse::<u32>().ok())
                .map(|number| format!("/tmp/.X11-unix/X{number}"))
        })
        .unwrap_or_else(|| "/tmp/.X11-unix/X-of-a-host-without-one".to_string());
    // What shows a window: xmessage wants a message to show, and the others
    // want only where to put it.
    let shown = if client == "xmessage" {
        format!("{client} -geometry +80+80 'a window of the cell' &")
    } else {
        format!("{client} -geometry +80+80 &")
    };
    let script = format!(
        "Xvfb $DISPLAY -screen 0 1024x768x24 -ac -nolisten tcp 2>/dev/null & \
         for i in $(seq 1 50); do [ -S /tmp/.X11-unix/X99 ] && break; sleep 0.1; done; \
         {shown} for i in $(seq 1 100); do xwininfo -root -tree | grep -q '\"{client}\"' && break; sleep 0.1; done; \
         xwininfo -root -tree | grep -c '\"{client}\"'; \
         echo \"DISPLAY is $DISPLAY, and /tmp/.X11-unix holds $(ls /tmp/.X11-unix)\"; \
         test ! -e '{hosts}' && echo 'the display of the host is not here'; \
         {shoot}"
    );
    let ran = Cell::profile("desktop", &dir)
        .run(&["sh", "-c", &script])
        .ended(0, "a desktop in the cell");
    assert_eq!(
        png_size(&dir.join("screen.png")),
        Some((1024, 768)),
        "{}",
        ran.describe()
    );
    assert_eq!(
        ran.out,
        "1\nDISPLAY is :99, and /tmp/.X11-unix holds X99\nthe display of the host is not here\n",
        "{}",
        ran.describe()
    );
}

#[test]
fn a_device_granted_by_name_works_as_granted_and_no_other_does() {
    if unavailable() {
        return;
    }
    let Some(device) = device() else {
        return;
    };
    let dir = scratch("device");

    // Not granted, it is not there.
    let ran = Cell::profile("device", &dir).run(&["ls", device]);
    assert_eq!(ran.code(), 2, "{}", ran.describe());
    assert!(
        ran.err.contains("No such file or directory"),
        "{}",
        ran.describe()
    );

    // Granted for writing, it opens for reading and writing.
    let opened = format!("exec 3<>{device} && echo 'opened for reading and writing'");
    let ran = Cell::profile("device", &dir)
        .and(&["--rw", device, "--approve"])
        .run(&["sh", "-c", &opened])
        .ended(0, "the device granted for writing");
    assert_eq!(
        ran.out,
        "opened for reading and writing\n",
        "{}",
        ran.describe()
    );

    // Granted for reading only, it opens for reading and not for writing.
    let writing = format!("exec 3<>{device}");
    let ran = Cell::profile("device", &dir)
        .and(&["--ro", device, "--approve"])
        .run(&["sh", "-c", &writing]);
    assert_ne!(
        ran.code(),
        0,
        "a device granted for reading was opened for writing"
    );
    let reading = format!("exec 3<{device} && echo 'opened for reading'");
    let ran = Cell::profile("device", &dir)
        .and(&["--ro", device, "--approve"])
        .run(&["sh", "-c", &reading])
        .ended(0, "the device granted for reading");
    assert_eq!(ran.out, "opened for reading\n", "{}", ran.describe());

    // Nothing else of /dev is in the cell: what the launcher gives every
    // cell, and the one granted, where it is on the host.
    let granted = Cell::profile("device", &dir).and(&["--rw", device, "--approve"]);
    let ran = granted
        .clone()
        .run(&["ls", "/dev"])
        .ended(0, "the /dev of the cell");
    let under = device.trim_start_matches("/dev/");
    let (top, file) = under.rsplit_once('/').unwrap_or((under, ""));
    let mut held: Vec<&str> = ran.out.split_whitespace().collect();
    let mut wanted: Vec<&str> = OF_EVERY_CELL.to_vec();
    wanted.push(top);
    held.sort_unstable();
    wanted.sort_unstable();
    assert_eq!(held, wanted, "{}", ran.describe());
    if !file.is_empty() {
        let ran = granted
            .run(&["ls", &format!("/dev/{top}")])
            .ended(0, "the directory the device is under");
        assert_eq!(ran.out.trim(), file, "{}", ran.describe());
    }

    // What a device does leaves residue, and the profile asks a person for
    // it: without a person's word nothing runs.
    let plan = plain(&["plan", "--profile", "device", "--rw", device]);
    let plan: serde_json::Value = serde_json::from_str(&plan.out).expect("the plan as JSON");
    assert_eq!(plan["posture"], "has-residue", "{plan}");
    assert_eq!(plan["verdict"], "needs-a-person", "{plan}");
    assert_eq!(plan["residue"], serde_json::json!(["device"]), "{plan}");
    Cell::profile("device", &dir)
        .and(&["--rw", device])
        .run(&["true"])
        .ended(3, "a device with no person's word");
}

// ---- packages through the gate ----------------------------------------------------------------

/// A registry of the suite's own, on the host's loopback: each path serves
/// what it maps to, on connections the other end keeps, and the first line
/// of every request it took is kept. What is not there is not found.
struct Registry {
    port: u16,
    taken: Arc<Mutex<Vec<String>>>,
}

impl Registry {
    /// A registry with the files `with` maps, told the port it listens on.
    fn start(with: impl FnOnce(u16) -> HashMap<String, (String, Vec<u8>)>) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("a port on the loopback");
        let port = listener.local_addr().unwrap().port();
        let files = Arc::new(with(port));
        let taken = Arc::new(Mutex::new(Vec::new()));
        let kept = Arc::clone(&taken);
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else {
                    break;
                };
                let (kept, files) = (Arc::clone(&kept), Arc::clone(&files));
                std::thread::spawn(move || serve(&mut stream, &files, &kept));
            }
        });
        Self { port, taken }
    }

    /// The first line of each request it took, in the order it took them.
    fn taken(&self) -> Vec<String> {
        self.taken.lock().unwrap().clone()
    }
}

/// Answer each request on a connection with the file it asks for, for as
/// long as the other end keeps the connection.
fn serve(
    stream: &mut TcpStream,
    files: &HashMap<String, (String, Vec<u8>)>,
    taken: &Mutex<Vec<String>>,
) {
    use std::io::{Read, Write};
    let _ = stream.set_nodelay(true);
    let _ = stream.set_read_timeout(Some(Duration::from_secs(60)));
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
        // A body, of the length the head gives: it is not waited for after.
        let length = text
            .lines()
            .find_map(|line| line.strip_prefix("Content-Length: "))
            .and_then(|length| length.trim().parse::<usize>().ok())
            .unwrap_or(0);
        if stream.read_exact(&mut vec![0u8; length]).is_err() {
            return;
        }
        taken.lock().unwrap().push(first.clone());
        let path = first
            .split(' ')
            .nth(1)
            .unwrap_or_default()
            .split('#')
            .next()
            .unwrap_or_default();
        let mut answer = match files.get(path) {
            Some((kind, body)) => format!(
                "HTTP/1.1 200 OK\r\nContent-Type: {kind}\r\nContent-Length: {}\r\n\r\n",
                body.len()
            )
            .into_bytes(),
            None => b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n".to_vec(),
        };
        if let Some((_, body)) = files.get(path) {
            answer.extend_from_slice(body);
        }
        if stream.write_all(&answer).is_err() {
            return;
        }
    }
}

/// `bytes` in the base64 of RFC 4648: how npm names the integrity of what it
/// installs.
fn base64(bytes: &[u8]) -> String {
    const LETTERS: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut said = String::new();
    for three in bytes.chunks(3) {
        let byte = |at: usize| three.get(at).copied().unwrap_or(0) as u32;
        let all = (byte(0) << 16) | (byte(1) << 8) | byte(2);
        for at in 0..4 {
            said.push(LETTERS[((all >> (18 - 6 * at)) & 63) as usize] as char);
        }
        for _ in three.len()..3 {
            said.pop();
        }
        said.extend(std::iter::repeat_n('=', 3 - three.len()));
    }
    said
}

#[test]
fn pip_and_npm_install_through_the_gate_from_a_registry() {
    if unavailable() {
        return;
    }
    let Some(python) = tool("Python", &["python3"]) else {
        return;
    };
    // pip, and what it builds with: in the system's Python, for the cell
    // has nothing of any user's.
    let probes = output(Command::new(python).args(["-I", "-c", "import pip, setuptools"]));
    if probes.code() != 0 {
        missing(format!(
            "the system's Python has no pip and setuptools to install with: {}",
            probes.err.trim()
        ));
        return;
    }
    let Some(npm) = npm() else {
        return;
    };

    // A wheel and a tarball of the same little package, built in cells as
    // the tests of each build them.
    let (dir, house) = (scratch("registry"), scratch("registry-house"));
    put(&dir, "thing/setup.py", SETUP);
    put(&dir, "thing/thing/__init__.py", "VALUE = 41 + 1\n");
    let (built, store) = (
        format!("{}=/work/thing", dir.join("thing").display()),
        format!("{}=/work/house", house.display()),
    );
    Cell::given(&[
        "--profile",
        "build",
        "--rw",
        &built,
        "--rw",
        &store,
        "--cwd",
        "/work/thing",
    ])
    .run(&[
        "python3",
        "-m",
        "pip",
        "wheel",
        "--quiet",
        "--no-deps",
        "--no-index",
        "--no-cache-dir",
        "--no-build-isolation",
        "-w",
        "/work/house",
        ".",
    ])
    .ended(0, "a wheel built in the cell");
    let wheel = std::fs::read(house.join("thing-1.0-py3-none-any.whl")).expect("the wheel");
    put(
        &dir,
        "module/package.json",
        "{ \"name\": \"local-thing\", \"version\": \"1.0.0\", \"main\": \"index.js\" }\n",
    );
    put(&dir, "module/index.js", "module.exports = 41 + 1\n");
    let (module, packed) = (
        format!("{}=/work/module", dir.join("module").display()),
        format!("{}=/work/house", house.display()),
    );
    npm.clone()
        .cell(&["--rw", &module, "--rw", &packed, "--cwd", "/work/module"])
        .run(&npm.clone().command(&[
            "pack",
            "--ignore-scripts",
            "--loglevel=error",
            "--pack-destination",
            "/work/house",
        ]))
        .ended(0, "a tarball packed in the cell");
    let tarball = std::fs::read(house.join("local-thing-1.0.0.tgz")).expect("the tarball");

    // The registry: a page, a simple index with the wheel for pip, and a
    // packument with the tarball for npm.
    use sha2::{Digest, Sha256, Sha512};
    let index = format!(
        "<!DOCTYPE html><html><body><a href=\"../../pkg/thing-1.0-py3-none-any.whl#sha256={}\">\
         thing-1.0-py3-none-any.whl</a></body></html>\n",
        Sha256::digest(&wheel)
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>()
    );
    let registry = Registry::start(|port| {
        let tarball_at = format!("http://127.0.0.1:{port}/pkg/local-thing-1.0.0.tgz");
        let packument = format!(
            "{{\"_id\":\"local-thing\",\"name\":\"local-thing\",\"dist-tags\":{{\"latest\":\"1.0.0\"}},\
             \"versions\":{{\"1.0.0\":{{\"_id\":\"local-thing@1.0.0\",\"name\":\"local-thing\",\
             \"version\":\"1.0.0\",\"dist\":{{\"tarball\":\"{tarball_at}\",\
             \"integrity\":\"sha512-{}\"}}}}}}}}",
            base64(&Sha512::digest(&tarball))
        );
        HashMap::from([
            (
                "/hello.txt".to_string(),
                (
                    "text/plain".to_string(),
                    b"hello from the registry\n".to_vec(),
                ),
            ),
            (
                "/simple/thing/".to_string(),
                ("text/html; charset=utf-8".to_string(), index.into_bytes()),
            ),
            (
                "/pkg/thing-1.0-py3-none-any.whl".to_string(),
                ("application/octet-stream".to_string(), wheel.clone()),
            ),
            (
                "/local-thing".to_string(),
                ("application/json".to_string(), packument.into_bytes()),
            ),
            (
                "/pkg/local-thing-1.0.0.tgz".to_string(),
                ("application/octet-stream".to_string(), tarball.clone()),
            ),
        ])
    });
    let reach = format!("127.0.0.1:{}", registry.port);
    let where_to = format!("http://127.0.0.1:{}", registry.port);
    // The profile asks that a person approve a cell with the network.
    let gate = ["--approve", "--reach", &reach];

    // Python's own client, told of the gate as any program is.
    let fetched = Cell::profile("build", &dir)
        .and(&gate)
        .run(&[
            "python3",
            "-I",
            "-c",
            &format!(
                "import urllib.request; print(urllib.request.urlopen('{where_to}/hello.txt')\
             .read().decode().strip())"
            ),
        ])
        .ended(0, "Python's urllib through the gate");
    assert_eq!(fetched.out, "hello from the registry\n");

    // pip, from the simple index.
    Cell::profile("build", &dir)
        .and(&gate)
        .run(&[
            "python3",
            "-m",
            "pip",
            "install",
            "--quiet",
            "--no-cache-dir",
            "--disable-pip-version-check",
            "--index-url",
            &format!("{where_to}/simple/"),
            "--target",
            "/work/vendor",
            "thing",
        ])
        .ended(0, "pip installing through the gate");
    assert!(dir.join("vendor/thing/__init__.py").is_file());

    // npm, from the registry, with a cache of the cell's own.
    put(
        &dir,
        "package.json",
        "{ \"name\": \"work\", \"version\": \"1.0.0\", \"private\": true }\n",
    );
    let work = format!("{}=/work", dir.display());
    npm.clone()
        .cell(&["--rw", &work, "--cwd", "/work"])
        .and(&gate)
        .run(&npm.clone().command(&[
            "install",
            "--registry",
            &where_to,
            "--cache",
            "/tmp/npm-cache",
            "--ignore-scripts",
            "--no-audit",
            "--no-fund",
            "--loglevel=error",
            "local-thing",
        ]))
        .ended(0, "npm installing through the gate");
    assert!(dir.join("node_modules/local-thing/index.js").is_file());
    let used = npm
        .cell(&["--rw", &work, "--cwd", "/work"])
        .run(&[
            "node",
            "-e",
            "console.log('the package says', require('local-thing'))",
        ])
        .ended(0, "the package in the cell");
    assert_eq!(used.out, "the package says 42\n", "{}", used.describe());

    // Each reached the registry, in the form a server takes from one of its
    // own: the gate took the address out of every request, on the
    // connections each of them kept.
    let taken = registry.taken();
    for begin in [
        "GET /hello.txt ",
        "GET /simple/thing/ ",
        "GET /pkg/thing-1.0-py3-none-any.whl ",
        "GET /local-thing ",
        "GET /pkg/local-thing-1.0.0.tgz ",
    ] {
        assert!(
            taken.iter().any(|line| line.starts_with(begin)),
            "{begin:?} was not asked as it is: {taken:?}"
        );
    }
    assert!(
        taken
            .iter()
            .all(|line| line.starts_with("GET /") && !line.contains("://")),
        "{taken:?}"
    );
}
