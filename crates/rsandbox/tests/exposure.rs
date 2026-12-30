// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The rSandBox Project and contributors

//! The exposure guard, tested from the outside: a cell that could read
//! confidential data and also reach out of the machine is refused unless a
//! person approves it, or its profile decides otherwise.
//!
//! Most tests ask `rsandbox plan`, which builds nothing and so needs no
//! kernel feature. The one test that starts `rsandbox run` holds a socket as
//! its way out, so that it does not depend on Landlock's network rules.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicUsize, Ordering};

const EXE: &str = env!("CARGO_BIN_EXE_rsandbox");

/// A directory of this test's own, removed when it is dropped.
struct Scratch(PathBuf);

impl Scratch {
    fn new(name: &str) -> Scratch {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let n = NEXT.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "rsandbox-exposure-{name}-{}-{n}",
            std::process::id()
        ));
        drop(std::fs::remove_dir_all(&path));
        std::fs::create_dir_all(&path).unwrap();
        Scratch(std::fs::canonicalize(&path).unwrap())
    }

    /// A directory under this one, made with its parents.
    fn dir(&self, under: &str) -> String {
        let path = self.0.join(under);
        std::fs::create_dir_all(&path).unwrap();
        path.display().to_string()
    }

    fn path(&self, under: &str) -> String {
        self.0.join(under).display().to_string()
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        drop(std::fs::remove_dir_all(&self.0));
    }
}

/// Start the launcher with `args`, with `HOME` in `home` and none of the
/// caller's sockets named in the environment.
fn launch(home: &Path, args: &[&str]) -> Output {
    launch_with(home, &[], args)
}

/// As [`launch`], with more of the environment set.
fn launch_with(home: &Path, env: &[(&str, &str)], args: &[&str]) -> Output {
    let mut command = Command::new(EXE);
    command
        .args(args)
        .env("HOME", home)
        .env_remove("SSH_AUTH_SOCK")
        .env_remove("XDG_STATE_HOME")
        .env_remove("XDG_RUNTIME_DIR");
    for (name, value) in env {
        command.env(name, value);
    }
    command.output().unwrap()
}

/// `rsandbox plan ARGS`: its exit code and its JSON.
fn plan(home: &Path, args: &[&str]) -> (i32, serde_json::Value) {
    let mut all = vec!["plan"];
    all.extend_from_slice(args);
    let out = launch(home, &all);
    let text = String::from_utf8_lossy(&out.stdout);
    let json = serde_json::from_str(text.trim()).unwrap_or_else(|error| {
        panic!(
            "not JSON ({error}): {text}\n{}",
            String::from_utf8_lossy(&out.stderr)
        )
    });
    (out.status.code().unwrap(), json)
}

fn strings(value: &serde_json::Value) -> Vec<String> {
    value
        .as_array()
        .unwrap()
        .iter()
        .map(|item| item.as_str().unwrap().to_string())
        .collect()
}

#[test]
fn confidential_data_with_the_network_needs_a_person() {
    let scratch = Scratch::new("network");
    let home = scratch.dir("home");
    let data = scratch.dir("data");
    let secret = scratch.dir("data/secret");
    let (code, json) = plan(
        Path::new(&home),
        &["--ro", &data, "--confidential", &secret, "--net", "443"],
    );
    assert_eq!(code, 3, "{json}");
    assert_eq!(json["verdict"], "needs-a-person");
    assert_eq!(json["exposure"]["exposed"], true);
    assert_eq!(
        strings(&json["exposure"]["confidential"]),
        vec![secret.clone()]
    );
    assert_eq!(strings(&json["exposure"]["ways_out"]), vec!["network"]);
    let reason = json["reason"].as_str().unwrap();
    assert!(reason.contains(&secret), "{reason}");
    assert!(reason.contains("injected prompt"), "{reason}");

    // A person approved it: it runs.
    let (code, json) = plan(
        Path::new(&home),
        &[
            "--ro",
            &data,
            "--confidential",
            &secret,
            "--net",
            "443",
            "--approve",
        ],
    );
    assert_eq!(code, 0, "{json}");
    assert_eq!(json["verdict"], "allow");
    assert_eq!(json["exposure"]["exposed"], true);
}

#[test]
fn confidential_data_without_a_way_out_runs() {
    let scratch = Scratch::new("no-way-out");
    let home = scratch.dir("home");
    let data = scratch.dir("data");
    let secret = scratch.dir("data/secret");
    let (code, json) = plan(
        Path::new(&home),
        &["--ro", &data, "--confidential", &secret],
    );
    assert_eq!(code, 0, "{json}");
    assert_eq!(json["exposure"]["exposed"], false);
    assert_eq!(strings(&json["exposure"]["confidential"]), vec![secret]);
    assert!(json["exposure"]["ways_out"].as_array().unwrap().is_empty());
}

#[test]
fn a_way_out_without_confidential_data_runs() {
    let scratch = Scratch::new("nothing-secret");
    let home = scratch.dir("home");
    let data = scratch.dir("data");
    let (code, json) = plan(Path::new(&home), &["--ro", &data, "--net", "443"]);
    assert_eq!(code, 0, "{json}");
    assert_eq!(json["exposure"]["exposed"], false);
    assert_eq!(strings(&json["exposure"]["ways_out"]), vec!["network"]);
}

#[test]
fn a_tmpfs_over_the_confidential_place_hides_it() {
    let scratch = Scratch::new("tmpfs");
    let home = scratch.dir("home");
    let data = scratch.dir("data");
    let secret = scratch.dir("data/secret");
    let granted = format!("{data}=/data");
    let (code, json) = plan(
        Path::new(&home),
        &[
            "--ro",
            &granted,
            "--tmpfs",
            "/data/secret",
            "--confidential",
            &secret,
            "--net",
            "443",
        ],
    );
    assert_eq!(code, 0, "{json}");
    assert_eq!(json["exposure"]["exposed"], false);
    assert!(
        json["exposure"]["confidential"]
            .as_array()
            .unwrap()
            .is_empty()
    );
}

#[test]
fn a_grant_inside_a_confidential_tree_is_confidential() {
    let scratch = Scratch::new("inside");
    let home = scratch.dir("home");
    let data = scratch.dir("data");
    let inner = scratch.dir("data/customers/eu");
    let (code, json) = plan(
        Path::new(&home),
        &["--ro", &inner, "--confidential", &data, "--net", "443"],
    );
    assert_eq!(code, 3, "{json}");
    assert_eq!(strings(&json["exposure"]["confidential"]), vec![inner]);
}

#[test]
fn a_neighbour_of_a_confidential_place_is_not_it() {
    // `/data/secret` is confidential; `/data/secretary` is another place.
    let scratch = Scratch::new("neighbour");
    let home = scratch.dir("home");
    let secret = scratch.dir("data/secret");
    let other = scratch.dir("data/secretary");
    let (code, json) = plan(
        Path::new(&home),
        &["--ro", &other, "--confidential", &secret, "--net", "443"],
    );
    assert_eq!(code, 0, "{json}");
    assert_eq!(json["exposure"]["exposed"], false);
}

#[test]
fn a_store_of_credentials_counts_without_a_mark() {
    let scratch = Scratch::new("credentials");
    let home = scratch.dir("home");
    let aws = scratch.dir("home/.aws");
    let (code, json) = plan(Path::new(&home), &["--ro", &home, "--net", "443"]);
    assert_eq!(code, 3, "{json}");
    assert_eq!(json["exposure"]["exposed"], true);
    assert!(
        strings(&json["exposure"]["confidential"]).contains(&aws),
        "{json}"
    );
}

/// What `rsandbox plan` says of a cell with the network and these grants: the
/// places it counts as confidential. The exit goes with the answer.
fn exposed_by(home: &Path, grants: &[&str]) -> Vec<String> {
    let mut args = vec!["--net", "443"];
    args.extend_from_slice(grants);
    let (code, json) = plan(home, &args);
    let found = strings(&json["exposure"]["confidential"]);
    assert_eq!(code, if found.is_empty() { 0 } else { 3 }, "{json}");
    assert_eq!(json["exposure"]["exposed"], !found.is_empty(), "{json}");
    found
}

/// Up to 0.2.1 the store was looked for at the path the link gives it and the
/// grant at the path it leads to, and the two never met.
#[test]
fn a_home_that_is_a_link_is_the_home_it_leads_to() {
    let scratch = Scratch::new("linked-home");
    let real = scratch.dir("disk/people/ann");
    let ssh = scratch.dir("disk/people/ann/.ssh");
    let home = scratch.path("home");
    std::os::unix::fs::symlink(&real, &home).unwrap();
    let seen_as = format!("{home}/.ssh");
    for grant in [&home, &real, &ssh, &seen_as, &scratch.path("disk")] {
        assert_eq!(
            exposed_by(Path::new(&home), &["--ro", grant]),
            [seen_as.as_str()],
            "{grant}"
        );
    }
    // The cell itself is refused, and nothing runs.
    let out = launch(
        Path::new(&home),
        &["run", "--net", "443", "--ro", &home, "--", "/bin/true"],
    );
    let err = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(3), "{err}");
    // A store that is a link out of the home is not in the home, and is where
    // it leads.
    let kept = scratch.dir("elsewhere/aws");
    std::os::unix::fs::symlink(&kept, format!("{real}/.aws")).unwrap();
    std::fs::remove_dir(&ssh).unwrap();
    assert!(exposed_by(Path::new(&home), &["--ro", &home]).is_empty());
    assert_eq!(
        exposed_by(Path::new(&home), &["--ro", &kept]),
        [format!("{home}/.aws")]
    );
}

/// The same place, mounted a second time: granted whole, by a directory the
/// mount is in, and by a part of the store that is mounted elsewhere.
#[test]
fn a_store_is_found_through_every_mount_it_is_seen_by() {
    // With this restriction on, only a program with an AppArmor profile makes
    // a namespace to mount in: rSandBox has one there, `unshare` has not.
    let restricted = "/proc/sys/kernel/apparmor_restrict_unprivileged_userns";
    if std::fs::read_to_string(restricted).is_ok_and(|on| on.trim() == "1") {
        eprintln!("skipped: AppArmor lets `unshare` make no namespace here");
        return;
    }
    let scratch = Scratch::new("mounts");
    let home = scratch.dir("home");
    let keys = scratch.dir("home/.ssh/keys");
    let second = scratch.dir("views/second");
    let part = scratch.dir("part");
    let marked = scratch.dir("home/marked");
    let setup =
        format!("mount --bind {home} {second} && mount --bind {keys} {part} && exec \"$@\"");
    let ask = |grant: &str, extra: &[&str]| -> Option<(i32, serde_json::Value)> {
        let out = Command::new("unshare")
            .args(["-Urm", "--", "sh", "-c", &setup, "sh", EXE, "plan"])
            .args(["--net", "443", "--ro", grant])
            .args(extra)
            .env("HOME", &home)
            .env_remove("SSH_AUTH_SOCK")
            .env_remove("XDG_STATE_HOME")
            .env_remove("XDG_RUNTIME_DIR")
            .output()
            .unwrap();
        match serde_json::from_slice(&out.stdout) {
            Ok(json) => Some((out.status.code().unwrap(), json)),
            Err(_) => {
                let err = String::from_utf8_lossy(&out.stderr);
                // No namespace to mount in: this machine cannot show it.
                assert!(
                    err.contains("unshare") && std::env::var_os("RSANDBOX_REQUIRE_CELLS").is_none(),
                    "{err}"
                );
                None
            }
        }
    };
    let store = format!("{home}/.ssh");
    for grant in [
        &home,
        &second,
        &format!("{second}/.ssh"),
        &scratch.path("views"),
        &part,
    ] {
        let Some((code, json)) = ask(grant, &[]) else {
            return;
        };
        assert_eq!(code, 3, "{grant}: {json}");
        let found = strings(&json["exposure"]["confidential"]);
        assert!(
            found == [store.as_str()] || (*grant == part && found == [part.as_str()]),
            "{grant}: {json}"
        );
    }
    // A place marked confidential is held to the same.
    let (code, json) = ask(&format!("{second}/marked"), &["--confidential", &marked]).unwrap();
    assert_eq!(code, 3, "{json}");
    assert_eq!(strings(&json["exposure"]["confidential"]), [marked]);
    // What is beside the store is not it, through any mount.
    let beside = scratch.dir("home/work");
    for grant in [&beside, &format!("{second}/work")] {
        let (code, json) = ask(grant, &[]).unwrap();
        assert_eq!(code, 0, "{grant}: {json}");
    }
}

/// One key is as good as the whole store: a grant of a part of a store is a
/// grant of what is secret in it, but for the parts that hold no secret.
#[test]
fn a_part_of_a_store_of_credentials_counts_too() {
    let scratch = Scratch::new("part-of-a-store");
    let home = scratch.dir("home");
    scratch.dir("home/.ssh/config.d");
    scratch.dir("home/.config/gh");
    let file = |under: &str| {
        let path = scratch.path(under);
        std::fs::write(&path, "x").unwrap();
        path
    };
    for secret in [
        file("home/.ssh/id_ed25519"),
        file("home/.ssh/known_hosts2"),
        file("home/.config/gh/hosts.yml"),
        file("home/.config/gh/config"),
        scratch.path("home/.ssh/config.d"),
    ] {
        assert_eq!(
            exposed_by(Path::new(&home), &["--ro", &secret]),
            [secret.as_str()]
        );
    }
    for open in [
        file("home/.ssh/id_ed25519.pub"),
        file("home/.ssh/known_hosts"),
        file("home/.ssh/config"),
    ] {
        assert!(
            exposed_by(Path::new(&home), &["--ro", &open]).is_empty(),
            "{open}"
        );
    }
}

#[test]
fn a_tmpfs_over_a_store_of_credentials_hides_it() {
    let scratch = Scratch::new("hidden-store");
    let home = scratch.dir("home");
    let ssh = scratch.dir("home/.ssh");
    let aws = scratch.dir("home/.aws");
    let grants = ["--ro", &home, "--tmpfs", &ssh];
    assert_eq!(exposed_by(Path::new(&home), &grants), [aws.as_str()]);
    assert!(
        exposed_by(
            Path::new(&home),
            &["--ro", &home, "--tmpfs", &ssh, "--tmpfs", &aws]
        )
        .is_empty()
    );
    // Below the store it hides a part, and the store is still seen.
    let inside = scratch.dir("home/.aws/sso");
    let grants = ["--ro", &home, "--tmpfs", &ssh, "--tmpfs", &inside];
    assert_eq!(exposed_by(Path::new(&home), &grants), [aws.as_str()]);
}

/// The keys of the record are credentials too: they sign in this user's name.
#[test]
fn the_keys_of_the_record_are_a_store_of_credentials() {
    let scratch = Scratch::new("own-keys");
    let home = scratch.dir("home");
    let keys = scratch.dir("home/.local/state/rsandbox");
    assert_eq!(
        exposed_by(Path::new(&home), &["--ro", &home]),
        [keys.as_str()]
    );
}

#[test]
fn a_socket_in_a_place_granted_for_writing_is_a_way_out() {
    let scratch = Scratch::new("socket-inside");
    let home = scratch.dir("home");
    let secret = scratch.dir("secret");
    let work = scratch.dir("work");
    scratch.dir("work/run");
    let _listener = UnixListener::bind(scratch.path("work/run/agent.sock")).unwrap();
    let (code, json) = plan(
        Path::new(&home),
        &["--ro", &secret, "--rw", &work, "--confidential", &secret],
    );
    assert_eq!(code, 3, "{json}");
    assert_eq!(json["exposure"]["exposed"], true);
    assert_eq!(strings(&json["exposure"]["ways_out"]), vec!["socket"]);

    // The same place granted with nothing confidential: it runs.
    let (code, json) = plan(Path::new(&home), &["--rw", &work]);
    assert_eq!(code, 0, "{json}");
    assert_eq!(json["exposure"]["exposed"], false);
}

#[test]
fn a_socket_that_acts_for_the_user_is_refused_with_no_profile_and_no_mark() {
    // A session bus starts programs for its user: what reaches it reaches
    // everything the user can, the network included. Nothing is marked and
    // no profile is named, so this is the floor alone.
    let scratch = Scratch::new("bus");
    let home = scratch.dir("home");
    let runtime = scratch.dir("runtime");
    let bus = scratch.path("runtime/bus");
    let _listener = UnixListener::bind(&bus).unwrap();
    let marker = scratch.path("runtime/ran");
    let command = format!("echo ran > {marker}");
    let env = [("XDG_RUNTIME_DIR", runtime.as_str())];

    let out = launch_with(Path::new(&home), &env, &["plan", "--rw", &runtime]);
    let json: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stdout).trim()).unwrap();
    assert_eq!(out.status.code(), Some(3), "{json}");
    assert_eq!(json["exposure"]["exposed"], true);
    assert_eq!(
        strings(&json["exposure"]["confidential"]),
        vec![bus.clone()]
    );
    assert_eq!(strings(&json["exposure"]["ways_out"]), vec!["socket"]);

    let out = launch_with(
        Path::new(&home),
        &env,
        &[
            "run", "--ro", "/usr", "--rw", &runtime, "--", "/bin/sh", "-c", &command,
        ],
    );
    let err = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(3), "{err}");
    assert!(err.contains(&bus), "{err}");
    assert!(!Path::new(&marker).exists(), "the command ran");
}

#[test]
fn a_profile_that_names_exposure_decides_it() {
    let scratch = Scratch::new("profile");
    let home = scratch.dir("home");
    let data = scratch.dir("data");
    let secret = scratch.dir("data/secret");
    let write = |name: &str, rule: &str| {
        let path = scratch.path(name);
        std::fs::write(
            &path,
            format!(
                r#"{{"description": "a test", "confidential": ["{secret}"], "rules": [{rule}]}}"#
            ),
        )
        .unwrap();
        path
    };

    // A rule that allows exposure takes the floor away.
    let allows = write("allows.json", r#"{"effect": "allow", "exposure": true}"#);
    let (code, json) = plan(
        Path::new(&home),
        &["--profile", &allows, "--ro", &data, "--net", "443"],
    );
    assert_eq!(code, 0, "{json}");
    assert_eq!(json["exposure"]["exposed"], true);
    assert_eq!(json["verdict"], "allow");

    // A rule that denies it is not lifted by a person.
    let denies = write(
        "denies.json",
        r#"{"effect": "deny", "exposure": true, "reason": "Never both here."}"#,
    );
    let (code, json) = plan(
        Path::new(&home),
        &[
            "--profile",
            &denies,
            "--ro",
            &data,
            "--net",
            "443",
            "--approve",
        ],
    );
    assert_eq!(code, 3, "{json}");
    assert_eq!(json["verdict"], "deny");
    assert_eq!(json["reason"], "Never both here.");

    // The profile's mark is a mark like any other: without a way out, it runs.
    let (code, json) = plan(Path::new(&home), &["--profile", &denies, "--ro", &data]);
    assert_eq!(code, 0, "{json}");
    assert_eq!(
        strings(&json["exposure"]["confidential"]),
        vec![secret.clone()]
    );
}

#[test]
fn every_built_in_profile_asks_a_person_before_exposure() {
    let scratch = Scratch::new("built-in");
    let home = scratch.dir("home");
    let data = scratch.dir("data");
    let secret = scratch.dir("data/secret");
    for profile in [
        "shell",
        "build",
        "workspace",
        "browser",
        "desktop",
        "device",
    ] {
        let (code, json) = plan(
            Path::new(&home),
            &[
                "--profile",
                profile,
                "--ro",
                &data,
                "--confidential",
                &secret,
                "--net",
                "443",
            ],
        );
        assert_eq!(code, 3, "{profile}: {json}");
        assert_eq!(json["verdict"], "needs-a-person", "{profile}");
        let reason = json["reason"].as_str().unwrap();
        assert!(reason.contains("leaks secrets"), "{profile}: {reason}");
    }
}

#[test]
fn a_mark_must_be_absolute_and_on_the_host() {
    let scratch = Scratch::new("mistakes");
    let home = scratch.dir("home");
    let data = scratch.dir("data");
    let out = launch(
        Path::new(&home),
        &["plan", "--ro", &data, "--confidential", "relative/path"],
    );
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stderr).contains("absolute"));

    let missing = scratch.path("data/not-here");
    let (code, json) = plan(
        Path::new(&home),
        &["--ro", &data, "--confidential", &missing],
    );
    assert_eq!(code, 1, "{json}");
    assert!(
        json["error"].as_str().unwrap().contains("--confidential"),
        "{json}"
    );
}

#[test]
fn run_refuses_an_exposed_cell_before_anything_runs() {
    let scratch = Scratch::new("run");
    let home = scratch.dir("home");
    let data = scratch.dir("data");
    let secret = scratch.dir("data/secret");
    let socket = scratch.path("way-out.sock");
    let _listener = UnixListener::bind(&socket).unwrap();
    let marker = scratch.path("data/ran");
    let command = format!("echo ran > {marker}");
    let out = launch(
        Path::new(&home),
        &[
            "run",
            "--ro",
            "/usr",
            "--rw",
            &data,
            "--rw",
            &socket,
            "--confidential",
            &secret,
            "--",
            "/bin/sh",
            "-c",
            &command,
        ],
    );
    let err = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(3), "{err}");
    assert!(err.contains("injected prompt"), "{err}");
    assert!(err.contains("socket"), "{err}");
    assert!(!Path::new(&marker).exists(), "the command ran");
}

#[test]
fn run_looks_for_files_of_secrets_only_when_the_cell_holds_a_way_out() {
    // A file of secrets in a place granted for writing, and no way out: the
    // cell cannot leak it, so it runs. Given a socket as well, the same cell
    // is refused, and the file is what it names.
    let scratch = Scratch::new("env-file");
    let home = scratch.dir("home");
    let work = scratch.dir("work");
    let env_file = scratch.path("work/.env");
    std::fs::write(&env_file, "TOKEN=not-a-real-one\n").unwrap();
    let socket = scratch.path("way-out.sock");
    let _listener = UnixListener::bind(&socket).unwrap();
    let marker = scratch.path("work/ran");
    let command = format!("echo ran > {marker}");

    let quiet = [
        "run", "--ro", "/usr", "--rw", &work, "--", "/bin/sh", "-c", &command,
    ];
    let out = launch(Path::new(&home), &quiet);
    let err = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(0), "{err}");
    assert!(Path::new(&marker).exists(), "the command did not run");
    std::fs::remove_file(&marker).unwrap();

    let reaching = [
        "run", "--ro", "/usr", "--rw", &work, "--rw", &socket, "--", "/bin/sh", "-c", &command,
    ];
    let out = launch(Path::new(&home), &reaching);
    let err = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(3), "{err}");
    assert!(err.contains(&env_file), "{err}");
    assert!(!Path::new(&marker).exists(), "the command ran");
}

#[test]
fn the_research_profiles_refuse_exposure_outright() {
    let scratch = Scratch::new("research");
    let home = scratch.dir("home");
    let data = scratch.dir("data");
    let secret = scratch.dir("data/secret");
    // A proof of concept with the network; a package, whose gate is a way
    // out of its own.
    for args in [
        vec!["--profile", "poc", "--net", "443"],
        vec!["--profile", "package"],
    ] {
        let mut all = args.clone();
        all.extend(["--ro", &data, "--confidential", &secret]);
        let (code, json) = plan(Path::new(&home), &all);
        assert_eq!(code, 3, "{args:?}: {json}");
        assert_eq!(json["verdict"], "deny", "{args:?}: {json}");
        let reason = json["reason"].as_str().unwrap();
        assert!(reason.contains("leak"), "{args:?}: {reason}");
        // A person cannot approve it either.
        all.push("--approve");
        let (code, json) = plan(Path::new(&home), &all);
        assert_eq!(code, 3, "{args:?}: {json}");
        assert_eq!(json["verdict"], "deny", "{args:?}");
    }
    // Without confidential data, a package runs, and a proof of concept that
    // reaches out needs a person to say its target may be tested.
    let (code, json) = plan(Path::new(&home), &["--profile", "package", "--ro", &data]);
    assert_eq!(
        (code, &json["verdict"]),
        (0, &serde_json::json!("allow")),
        "{json}"
    );
    let (code, json) = plan(
        Path::new(&home),
        &["--profile", "poc", "--ro", &data, "--net", "443"],
    );
    assert_eq!(code, 3, "{json}");
    assert_eq!(json["verdict"], "needs-a-person", "{json}");
    assert!(
        json["reason"].as_str().unwrap().contains("may test"),
        "{json}"
    );
}
