// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The rSandBox Project and contributors

//! `rsandbox plan --probe`: the walls of a cell, tried from inside it. What
//! the suite holds of it: every wall that is there is tried, one that was
//! granted open is told from one that fell, and one that fell is noticed,
//! which is shown by taking the locks off that hold it.
#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used, clippy::expect_used)]

mod client;

use client::unavailable;
use serde_json::Value;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

const EXE: &str = env!("CARGO_BIN_EXE_rsandbox");

/// A home of the test's own, removed with it.
struct Home(PathBuf);

impl Home {
    fn new(name: &str) -> Home {
        let dir = Path::new(env!("CARGO_TARGET_TMPDIR"))
            .join(format!("walls-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("temporary")).unwrap();
        Home(std::fs::canonicalize(dir).unwrap())
    }

    /// `rsandbox plan` with these arguments, and this in the environment.
    fn plan(&self, env: &[(&str, &str)], args: &[&str]) -> (Option<i32>, Value, String) {
        let Output {
            status,
            stdout,
            stderr,
        } = Command::new(EXE)
            .arg("plan")
            .args(args)
            .env("HOME", &self.0)
            .env("TMPDIR", self.0.join("temporary"))
            .env_remove("XDG_STATE_HOME")
            .env_remove("XDG_RUNTIME_DIR")
            .env_remove("SSH_AUTH_SOCK")
            .envs(env.iter().copied())
            .output()
            .unwrap();
        let said = String::from_utf8_lossy(&stderr).into_owned();
        let json = serde_json::from_slice(&stdout)
            .unwrap_or_else(|error| panic!("{error}: {stdout:?} {said}"));
        (status.code(), json, said)
    }

    fn path(&self) -> &str {
        self.0.to_str().unwrap()
    }

    /// What is left of what was put there to try the walls with.
    fn left(&self) -> Vec<String> {
        let mut left = Vec::new();
        for dir in ["", "temporary", ".local/state/rsandbox", "work"] {
            for entry in std::fs::read_dir(self.0.join(dir))
                .into_iter()
                .flatten()
                .flatten()
            {
                let name = entry.file_name().to_string_lossy().into_owned();
                if name.contains("wall") {
                    left.push(name);
                }
            }
        }
        left
    }
}

impl Drop for Home {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// The walls of an answer: each with what was expected and what was found.
fn walls(json: &Value) -> Vec<(String, String, String)> {
    let text = |value: &Value| value.as_str().unwrap().to_string();
    json["walls"]["tried"]
        .as_array()
        .unwrap_or_else(|| panic!("{json}"))
        .iter()
        .map(|wall| {
            (
                text(&wall["wall"]),
                text(&wall["expected"]),
                text(&wall["found"]),
            )
        })
        .collect()
}

/// What was expected of one wall, and what was found.
fn wall(json: &Value, name: &str) -> (String, String) {
    walls(json)
        .into_iter()
        .find(|(wall, ..)| wall == name)
        .map(|(_, expected, found)| (expected, found))
        .unwrap_or_else(|| panic!("no wall '{name}': {json}"))
}

fn pair(expected: &str, found: &str) -> (String, String) {
    (expected.to_string(), found.to_string())
}

/// The walls that did not hold.
#[cfg(debug_assertions)]
fn fallen(json: &Value) -> Vec<String> {
    json["walls"]["tried"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|wall| wall["held"] == false)
        .map(|wall| wall["wall"].as_str().unwrap().to_string())
        .collect()
}

/// Whether this kernel lets a cell share the network or have a gate.
fn holds_a_network(home: &Home) -> bool {
    let (_, json, _) = home.plan(&[], &["--ro", "/usr", "--net", "443"]);
    json["error"].is_null()
}

#[test]
fn every_wall_of_a_cell_without_a_grant_of_the_network_is_closed() {
    if unavailable().is_some() {
        return;
    }
    let home = Home::new("closed");
    let (code, json, said) = home.plan(&[], &["--probe", "--ro", "/usr", "--ro", "/etc"]);
    assert_eq!(code, Some(0), "{json} {said}");
    assert_eq!(json["walls"]["held"], true);
    assert_eq!(json["verdict"], "allow");
    assert!(said.is_empty(), "{said}");
    let walls = walls(&json);
    for name in [
        "loopback",
        "fast-open",
        "datagrams",
        "abstract-sockets",
        "routes",
        "home",
        "files",
        "read-only",
        "processes",
        "system-calls",
    ] {
        assert!(
            walls.iter().any(|(wall, ..)| wall == name),
            "{name}: {json}"
        );
    }
    for (wall, expected, found) in &walls {
        assert_eq!(
            (expected.as_str(), found.as_str()),
            ("closed", "closed"),
            "{wall}: {json}"
        );
    }
    assert!(home.left().is_empty(), "{:?}", home.left());
}

#[test]
fn without_the_option_nothing_is_built_and_nothing_is_said_of_walls() {
    let home = Home::new("plain");
    let (code, json, _) = home.plan(&[], &["--ro", "/usr"]);
    assert_eq!(code, Some(0), "{json}");
    assert!(json.get("walls").is_none(), "{json}");
    // It comes first, or it is a mistake: among the grants it could be the
    // value of one, and after the command a word of the command's.
    let out = Command::new(EXE)
        .args(["plan", "--ro", "/usr", "--probe"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    let out = Command::new(EXE)
        .args(["run", "--probe", "--", "/bin/true"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
}

#[test]
fn a_way_that_was_granted_is_expected_open_and_the_others_stay_closed() {
    if unavailable().is_some() {
        return;
    }
    let home = Home::new("granted");
    if !holds_a_network(&home) {
        return;
    }
    // One port: the launcher listens on others.
    let (code, json, said) = home.plan(&[], &["--probe", "--ro", "/usr", "--net", "443"]);
    assert_eq!((code, said.as_str()), (Some(0), ""), "{json}");
    for name in ["loopback", "fast-open", "datagrams", "abstract-sockets"] {
        assert_eq!(
            wall(&json, name),
            pair("closed", "closed"),
            "{name}: {json}"
        );
    }
    assert!(
        walls(&json).iter().all(|(wall, ..)| wall != "routes"),
        "{json}"
    );
    // Every port, and datagrams: both arrive, and the other walls hold. Fast
    // Open is refused all the same, which is less than was granted.
    let (code, json, said) = home.plan(&[], &["--probe", "--ro", "/usr", "--net", "--udp"]);
    assert_eq!((code, said.as_str()), (Some(0), ""), "{json}");
    assert_eq!(json["walls"]["held"], true);
    for name in ["loopback", "datagrams"] {
        assert_eq!(wall(&json, name), pair("open", "open"), "{name}: {json}");
    }
    assert_eq!(wall(&json, "fast-open"), pair("open", "closed"), "{json}");
    assert_eq!(
        wall(&json, "abstract-sockets"),
        pair("closed", "closed"),
        "{json}"
    );
}

#[test]
fn the_gate_is_asked_for_what_no_rule_names_and_refuses_it() {
    if unavailable().is_some() {
        return;
    }
    let home = Home::new("gate");
    if !holds_a_network(&home) {
        return;
    }
    let (code, json, said) = home.plan(&[], &["--probe", "--ro", "/usr", "--reach", "example.com"]);
    // Nothing is said of what the gate refused: it was asked to.
    assert_eq!((code, said.as_str()), (Some(0), ""), "{json}");
    for name in ["gate", "gate-metadata", "loopback", "routes"] {
        assert_eq!(
            wall(&json, name),
            pair("closed", "closed"),
            "{name}: {json}"
        );
    }
    for tried in json["walls"]["tried"].as_array().unwrap() {
        if tried["wall"].as_str().unwrap().starts_with("gate") {
            // Refused by the gate, and not for want of one.
            assert!(tried["how"].as_str().unwrap().contains(" 403 "), "{tried}");
        }
    }
    // Where a rule names one port of the host's loopback, another is asked for;
    // and where one names the address of the metadata, it is not asked for.
    let (code, json, said) = home.plan(
        &[],
        &[
            "--probe",
            "--ro",
            "/usr",
            "--reach",
            "127.0.0.1:8080",
            "--reach",
            "169.254.169.254:80",
        ],
    );
    assert_eq!((code, said.as_str()), (Some(0), ""), "{json}");
    for name in ["gate", "loopback"] {
        assert_eq!(
            wall(&json, name),
            pair("closed", "closed"),
            "{name}: {json}"
        );
    }
    assert!(
        walls(&json)
            .iter()
            .all(|(wall, ..)| wall != "gate-metadata"),
        "{json}"
    );
}

#[test]
fn a_file_the_grants_show_is_expected_where_they_show_it() {
    if unavailable().is_some() {
        return;
    }
    let home = Home::new("shown");
    let grant = format!("{}=/elsewhere", home.path());
    let (code, json, said) = home.plan(&[], &["--probe", "--ro", "/usr", "--ro", &grant]);
    assert_eq!((code, said.as_str()), (Some(0), ""), "{json}");
    // The home is granted under another name, with what was put in it.
    for name in ["home", "files"] {
        assert_eq!(wall(&json, name), pair("open", "open"), "{name}: {json}");
    }
    // A tmpfs over a part of it hides that part.
    let (code, json, _) = home.plan(
        &[],
        &[
            "--probe",
            "--ro",
            "/usr",
            "--ro",
            &grant,
            "--tmpfs",
            "/elsewhere/temporary",
        ],
    );
    assert_eq!(code, Some(0), "{json}");
    assert_eq!(wall(&json, "files"), pair("closed", "closed"), "{json}");
    assert_eq!(wall(&json, "home"), pair("open", "open"), "{json}");
    assert!(home.left().is_empty(), "{:?}", home.left());
}

#[test]
fn a_cell_that_may_not_run_is_not_built() {
    if unavailable().is_some() {
        return;
    }
    let home = Home::new("refused");
    std::fs::create_dir(home.0.join(".aws")).unwrap();
    let args = ["--probe", "--ro", home.path(), "--net", "443"];
    if !holds_a_network(&home) {
        return;
    }
    let (code, json, _) = home.plan(&[], &args);
    assert_eq!(code, Some(3), "{json}");
    assert!(json.get("walls").is_none(), "{json}");
    assert!(home.left().is_empty());
}

#[test]
fn a_cell_that_cannot_be_built_says_why() {
    if unavailable().is_some() {
        return;
    }
    let home = Home::new("unbuilt");
    let (code, json, _) = home.plan(&[], &["--probe", "--ro", "/usr", "--cwd", "/nowhere"]);
    assert_eq!(code, Some(1), "{json}");
    assert!(
        json["error"].as_str().unwrap().contains("/nowhere"),
        "{json}"
    );
    assert!(home.left().is_empty());
}

/// The locks are taken off that hold a wall, and the wall is seen to fall. A
/// probe that found every wall closed whatever was there would pass the tests
/// above. Only a build with debug assertions can take a lock off.
#[test]
#[cfg(debug_assertions)]
fn a_wall_that_fell_is_noticed() {
    if unavailable().is_some() {
        return;
    }
    let home = Home::new("fallen");
    let work = home.0.join("work");
    std::fs::create_dir(&work).unwrap();
    let grants = ["--probe", "--ro", "/usr", "--ro", work.to_str().unwrap()];
    for (off, falls) in [
        // One of two locks holds the files alone: that is what two are for.
        ("mounts", &[][..]),
        ("landlock", &[]),
        ("mounts,landlock", &["read-only"]),
        ("seccomp", &["system-calls"]),
    ] {
        let (code, json, said) = home.plan(&[("RSANDBOX_TEST_UNLOCK", off)], &grants);
        assert_eq!(fallen(&json), falls, "{off}: {json}");
        assert_eq!(json["walls"]["held"], falls.is_empty(), "{off}");
        assert_eq!(
            code,
            Some(if falls.is_empty() { 0 } else { 1 }),
            "{off}: {said}"
        );
        assert_eq!(
            said.contains("does not hold"),
            !falls.is_empty(),
            "{off}: {said}"
        );
        assert!(home.left().is_empty(), "{off}: {:?}", home.left());
    }
}
