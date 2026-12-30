// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The rSandBox Project and contributors

//! The program's own readers of what a caller gives, built a second time so
//! that they can be fuzzed. The program has one target, its command, and no
//! library for other programs to call: a cell is built between `fork` and
//! `exec`, which is sound only in a process with one thread.
//!
//! Every module is the program's own file, by path: nothing is copied, and
//! nothing can drift. Only `main.rs`, the command-line front-end, is left
//! out. A new module of the program is added here in the same commit, and a
//! test below says so when one is not.
#![deny(unsafe_code)]

#[path = "../../crates/rsandbox/src/ahead.rs"]
pub mod ahead;
#[path = "../../crates/rsandbox/src/apparmor.rs"]
pub mod apparmor;
#[path = "../../crates/rsandbox/src/bus.rs"]
pub mod bus;
#[path = "../../crates/rsandbox/src/capacity.rs"]
pub mod capacity;
#[path = "../../crates/rsandbox/src/cell.rs"]
pub mod cell;
#[path = "../../crates/rsandbox/src/check.rs"]
pub mod check;
#[path = "../../crates/rsandbox/src/doctor.rs"]
pub mod doctor;
#[path = "../../crates/rsandbox/src/engagement.rs"]
pub mod engagement;
#[path = "../../crates/rsandbox/src/gate.rs"]
pub mod gate;
#[path = "../../crates/rsandbox/src/hook.rs"]
pub mod hook;
#[path = "../../crates/rsandbox/src/limits.rs"]
pub mod limits;
#[path = "../../crates/rsandbox/src/mcp.rs"]
pub mod mcp;
#[path = "../../crates/rsandbox/src/notice.rs"]
pub mod notice;
#[path = "../../crates/rsandbox/src/platform/mod.rs"]
pub mod platform;
#[path = "../../crates/rsandbox/src/posture.rs"]
pub mod posture;
#[path = "../../crates/rsandbox/src/probe.rs"]
pub mod probe;
#[path = "../../crates/rsandbox/src/profiles.rs"]
pub mod profiles;
#[path = "../../crates/rsandbox/src/record.rs"]
pub mod record;
#[path = "../../crates/rsandbox/src/report.rs"]
pub mod report;
#[path = "../../crates/rsandbox/src/sign.rs"]
pub mod sign;
#[path = "../../crates/rsandbox/src/tls.rs"]
pub mod tls;
#[path = "../../crates/rsandbox/src/usage.rs"]
pub mod usage;
#[path = "../../crates/rsandbox/src/verify.rs"]
pub mod verify;
#[path = "../../crates/rsandbox/src/walls.rs"]
pub mod walls;

#[cfg(test)]
mod declared {
    /// Every module of the program but `main.rs` is built here too: a file
    /// and a directory alike, as each is one module.
    #[test]
    fn every_module_of_the_program_is_here() {
        let mut modules: Vec<String> = std::fs::read_dir(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../crates/rsandbox/src"
        ))
        .expect("the sources of the program")
        .flatten()
        .map(|entry| {
            let name = entry.file_name().to_string_lossy().to_string();
            name.strip_suffix(".rs").unwrap_or(&name).to_string()
        })
        .collect();
        modules.sort();
        assert_eq!(
            modules,
            [
                "ahead",
                "apparmor",
                "bus",
                "capacity",
                "cell",
                "check",
                "doctor",
                "engagement",
                "gate",
                "hook",
                "limits",
                "main",
                "mcp",
                "notice",
                "platform",
                "posture",
                "probe",
                "profiles",
                "record",
                "report",
                "sign",
                "tls",
                "usage",
                "verify",
                "walls",
            ],
            "a module of the program is not built by the fuzz crate: add it to fuzz/src/lib.rs"
        );
    }

    /// Each built-in profile is a seed of the `profile` target, as its file
    /// holds it: a profile the program ships is where every run starts.
    #[test]
    fn every_built_in_profile_is_a_seed() {
        for (name, text) in super::profiles::built_in() {
            let seed = std::fs::read(format!(
                "{}/corpus/profile/{name}",
                env!("CARGO_MANIFEST_DIR")
            ))
            .unwrap_or_else(|why| {
                panic!("the built-in profile {name} is not a seed of the `profile` target: {why}")
            });
            assert_eq!(
                String::from_utf8_lossy(&seed),
                *text,
                "the seed of the built-in profile {name} is not its file"
            );
        }
    }

    /// Each seed of the `engagement` target is an engagement that is open:
    /// one that is over would have the fuzzer see every answer refused.
    #[test]
    fn every_seed_of_an_engagement_is_one_that_is_open() {
        let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/corpus/engagement");
        let mut seeds = 0;
        for entry in std::fs::read_dir(dir)
            .expect("the seeds of engagements")
            .flatten()
        {
            let read =
                super::engagement::load(&entry.path(), None).unwrap_or_else(|why| panic!("{why}"));
            assert_eq!(read.over(), None, "{}", entry.path().display());
            seeds += 1;
        }
        assert!(seeds >= 3);
    }

    /// Each seed of the `bus` target is a message as systemd sends one, and
    /// reads as such: the fuzzer starts from what is real.
    #[test]
    fn every_seed_of_the_bus_is_a_message() {
        let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/corpus/bus");
        let mut seeds = 0;
        for entry in std::fs::read_dir(dir)
            .expect("the seeds of the bus")
            .flatten()
        {
            let bytes = std::fs::read(entry.path()).expect("a seed");
            let read = super::bus::parse(&bytes)
                .unwrap_or_else(|why| panic!("{}: {why}", entry.path().display()));
            assert!(read.reply_serial.is_some(), "{}", entry.path().display());
            seeds += 1;
        }
        assert!(seeds >= 3);
    }

    /// Each seed of the `tls` target is a hello as a client writes one, and
    /// reads as such: whole, cut into records, naming a server or not.
    #[test]
    fn every_seed_of_tls_is_a_hello() {
        let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/corpus/tls");
        let mut seeds = 0;
        for entry in std::fs::read_dir(dir).expect("the seeds of tls").flatten() {
            let bytes = std::fs::read(entry.path()).expect("a seed");
            let shown = super::tls::hello(&bytes);
            assert!(
                matches!(
                    shown,
                    super::tls::Hello::Named(_) | super::tls::Hello::Unnamed
                ),
                "{}: {shown:?}",
                entry.path().display()
            );
            seeds += 1;
        }
        assert!(seeds >= 4);
        // The seeds are what the writer of the tests writes.
        let named = std::fs::read(format!("{dir}/named")).expect("the seed named");
        assert_eq!(
            named,
            super::tls::written(Some("example.com"), &[], 1 << 14)
        );
    }
}
