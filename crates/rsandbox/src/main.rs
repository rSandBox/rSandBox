// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The rSandBox Project and contributors

//! `rsandbox`: the command-line front-end of rSandBox.
//!
//! rSandBox is for Linux. A cell is built from what the Linux kernel
//! provides, and there is no code for any other system.
#![forbid(unsafe_code)]

// Said once, here and in the crate of raw calls, instead of building a
// program that cannot work.
#[cfg(not(target_os = "linux"))]
compile_error!("rSandBox is for Linux, and has no code for any other system");

mod ahead;
mod apparmor;
mod bus;
mod capacity;
mod cell;
mod check;
mod doctor;
mod engagement;
mod gate;
mod hook;
mod limits;
mod mcp;
mod notice;
mod platform;
mod posture;
mod probe;
mod profiles;
mod record;
mod report;
mod sign;
mod tls;
mod usage;
mod verify;
mod walls;

use rsandbox_sys::linux as sys;
use std::ffi::OsString;
use std::io::BufRead;
use std::path::PathBuf;
use std::process::ExitCode;
use usage::USAGE;

fn main() -> ExitCode {
    // As every program of the shell: a reader that went away ends the
    // writing, and this one, without a word. Rust starts programs otherwise,
    // and a write to a closed pipe would end in a panic, as `doctor | head`
    // once showed.
    let _ = sys::signal::set_default(sys::SIGPIPE);
    let args: Vec<OsString> = std::env::args_os().skip(1).collect();
    let text = |index: usize| args.get(index).and_then(|arg| arg.to_str());
    match text(0) {
        None | Some("-h") | Some("--help") | Some("help") => {
            println!("{USAGE}");
            ExitCode::SUCCESS
        }
        Some("-V") | Some("--version") => {
            println!("rsandbox {}", env!("CARGO_PKG_VERSION"));
            ExitCode::SUCCESS
        }
        Some("doctor") => doctor::run(text(1)),
        Some("apparmor") => apparmor::run(&args[1..]),
        // Internal: a probe that must run in a fresh process re-executes itself.
        Some("__probe") => probe::child(text(1), text(2)),
        // Internal: checks the test-suite runs inside a cell.
        Some("__check") => check::run(&args[1..]),
        // Internal: the program the launcher starts to have one name resolved
        // for a cell's gate.
        Some("__resolve") => gate::resolve(),
        // Internal: the steps a test can break a cell at, one name per line.
        Some("__points") => {
            for point in cell::Point::ALL {
                println!("{} {}", point.name(), point.can_hold());
            }
            ExitCode::SUCCESS
        }
        // Internal: the test-suite stops a launcher by signal.
        Some("__signal") => signal(text(1), text(2)),
        // Internal: the test-suite starts a launcher the way an unlucky
        // caller does.
        Some("__inherited") => inherited(&args[1..]),
        // Internal: a launcher of the server's, which is told its command
        // after it was started, and builds its cell before that or then.
        Some(name @ ("__ready" | "__called")) => {
            match ahead::called_for(&args[1..], name == "__ready") {
                Ok(Some((args, ready))) => run(&args, Some(ready)),
                Ok(None) => ExitCode::SUCCESS,
                Err(error) => {
                    eprintln!("rsandbox {name}: cannot wait for a call: {error}");
                    ExitCode::from(125)
                }
            }
        }
        Some("run") => run(&args[1..], None),
        Some("plan") => posture::show(&args[1..]),
        Some("engagement") => engagement::show(&args[1..]),
        Some("verify") => verify::show(&args[1..]),
        Some("attest") => sign::show_attestations(&args[1..]),
        Some("public-key") => sign::show_public(&args[1..]),
        Some("digest") => digest(&args[1..]),
        Some("mcp") => mcp::run(&args[1..]),
        Some("hook") => match text(1) {
            Some(harness @ ("claude-code" | "codex")) => hook::run(harness, &args[2..]),
            Some(other) => {
                eprintln!(
                    "rsandbox hook: '{other}' is no harness: claude-code or codex\n\n{USAGE}"
                );
                ExitCode::from(2)
            }
            None => {
                eprintln!("rsandbox hook: name the harness: claude-code or codex\n\n{USAGE}");
                ExitCode::from(2)
            }
        },
        Some(other) => {
            eprintln!("rsandbox: unknown command '{other}'\n\n{USAGE}");
            ExitCode::from(2)
        }
    }
}

/// Hand the launcher what an unlucky caller would, then become the launcher:
/// the signals it relies on held back, as a caller does that starts
/// processes from a thread with signals blocked, and the mark of a process
/// that may not dump core, as every process of some login sessions is.
/// Internal.
fn inherited(args: &[OsString]) -> ExitCode {
    use rsandbox_sys::linux as sys;
    use std::os::unix::process::CommandExt;
    let Some((program, rest)) = args.split_first() else {
        eprintln!("rsandbox __inherited: no command given");
        return ExitCode::from(2);
    };
    if let Err(error) = sys::signal::block(&sys::SUPERVISOR_SIGNALS) {
        eprintln!("rsandbox __inherited: cannot hold back signals: {error}");
        return ExitCode::from(1);
    }
    if let Err(error) = sys::set_undumpable() {
        eprintln!("rsandbox __inherited: cannot hide this process: {error}");
        return ExitCode::from(1);
    }
    // On success this process is gone; on failure the error says why.
    let error = std::process::Command::new(program).args(rest).exec();
    eprintln!(
        "rsandbox __inherited: cannot run '{}': {error}",
        program.to_string_lossy()
    );
    ExitCode::from(127)
}

/// Send a signal to a process, with the rights of whoever calls: what `kill`
/// does, for a test-suite that may not write `unsafe` to do the same.
fn signal(process: Option<&str>, name: Option<&str>) -> ExitCode {
    match cell::stop(process, name) {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            eprintln!("rsandbox __signal: {message}");
            ExitCode::from(1)
        }
    }
}

fn run(args: &[OsString], ready: Option<ahead::Ready>) -> ExitCode {
    let (spec, command) = match cell::parse(args) {
        Ok(parsed) => parsed,
        Err(message) => {
            eprintln!("rsandbox run: {message}\n\n{USAGE}");
            return ExitCode::from(2);
        }
    };
    match cell::run(spec, &command, ready) {
        Ok(end) => cell::exit(end),
        Err(error) => {
            let said = error.to_string();
            if said
                .strip_prefix(cell::REFUSED)
                .is_some_and(|rest| rest.starts_with(": nothing ran."))
            {
                // Nothing ran, and a person may change that: not a failure
                // of the cell, so not 125.
                eprintln!("rsandbox: {said}");
                ExitCode::from(3)
            } else if said.starts_with(gate::CLOSED_ITSELF) {
                // The cell was built, and was ended: its connections could
                // not be kept, and it was not left reaching for nothing.
                eprintln!("rsandbox: {said}");
                ExitCode::from(125)
            } else if said.starts_with("cannot write the line about the cell")
                || said.starts_with("cannot write the record of the cell")
            {
                // The cell is not to blame: the lines about it are.
                eprintln!("rsandbox: {said}");
                ExitCode::from(125)
            } else {
                eprintln!("rsandbox: cannot build the cell: {said}");
                ExitCode::from(125)
            }
        }
    }
}

/// `rsandbox digest`: the keyed digests of values that are known, so that a
/// record can be looked through for them without the record holding them.
fn digest(args: &[OsString]) -> ExitCode {
    let mut key_file: Option<PathBuf> = None;
    let mut values: Vec<OsString> = Vec::new();
    let mut index = 0;
    while let Some(arg) = args.get(index) {
        index += 1;
        let text = arg.to_string_lossy();
        match text.strip_prefix("--key=") {
            Some(file) => key_file = Some(PathBuf::from(file)),
            None if text == "--key" => {
                let Some(file) = args.get(index) else {
                    eprintln!("rsandbox digest: --key needs a file\n\n{USAGE}");
                    return ExitCode::from(2);
                };
                key_file = Some(PathBuf::from(file));
                index += 1;
            }
            None if text.starts_with('-') && !text.is_empty() => {
                eprintln!("rsandbox digest: unknown option '{text}'\n\n{USAGE}");
                return ExitCode::from(2);
            }
            None => values.push(arg.clone()),
        }
    }
    let key = match record::Key::load(key_file.as_deref()) {
        Ok(key) => key,
        Err(error) => {
            eprintln!("rsandbox digest: {error}");
            return ExitCode::from(1);
        }
    };
    // The values may be what a record was kept from holding.
    let _ = cell::hide_command_line(b"rsandbox digest");
    let give = |value: &OsString| {
        let value = value.as_encoded_bytes();
        println!("{}\targument", key.digest(record::ARGUMENT, value));
        println!("{}\tenvironment", key.digest(record::ENVIRONMENT, value));
    };
    if values.is_empty() {
        let stdin = std::io::stdin();
        for line in stdin.lock().lines() {
            match line {
                Ok(line) if !line.is_empty() => give(&OsString::from(line)),
                Ok(_) => {}
                Err(error) => {
                    eprintln!("rsandbox digest: cannot read the standard input: {error}");
                    return ExitCode::from(1);
                }
            }
        }
    } else {
        for value in &values {
            give(value);
        }
    }
    ExitCode::SUCCESS
}
