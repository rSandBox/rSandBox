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

mod cell;
mod check;
mod doctor;
mod platform;
mod probe;
mod report;

use std::ffi::OsString;
use std::process::ExitCode;

const USAGE: &str = "\
rsandbox: native, agent-first cells on Linux.

USAGE:
    rsandbox doctor [--json]     report what this Linux kernel allows a
                                 confined process to do
    rsandbox run [GRANTS...] -- COMMAND
                                 run COMMAND inside a cell that holds only the grants
    rsandbox --help
    rsandbox --version

GRANTS:
    --ro PATH | SRC=DEST         a file or directory the cell may only read
    --rw PATH | SRC=DEST         one the cell may also change
    --tmpfs DIR                  an empty memory-backed directory. It is mounted
                                 with the grants, parents before children: one
                                 may hold a grant, or hide what a read-only
                                 grant keeps under it
    --env KEY=VALUE              a variable of the environment; none are inherited
    --cwd DIR                    where COMMAND starts; / by default
    --pids N                     the most processes COMMAND and all it starts may
                                 run at once; a thread counts. Left to the system
                                 by default
    --nodev                      no device files; otherwise null, zero, full, random,
                                 urandom, the cell's own pseudo-terminals and /dev/shm
    --net [PORTS]                the host's network: TCP to any port, or only to PORTS,
                                 a list and ranges as 80,443,8000-8999
    --listen PORTS               TCP ports the cell may listen on, in the host's network
    --udp                        UDP datagrams, to and from any port. What the system
                                 resolver needs to resolve a name

WHAT A CELL IS:
    It starts from an empty root and holds only what was granted. The kernel
    confines it; rSandBox has no daemon, needs no privileges and runs no code
    between the command and the kernel.

    It has a network of its own, with nothing in it but a loopback, sees none
    of the host's other processes, has no controlling terminal, and inherits
    nothing but the standard streams. A program is found through the cell's
    own PATH.

    With the network granted, the cell shares the host's, and nothing goes
    there that was not granted: only the TCP ports named may be reached, and
    nothing may listen unless --listen says so, nor send a datagram unless
    --udp does. No other kind of socket can be made: not netlink, not a packet
    socket. The user's abstract Unix sockets stay closed, and no connection
    is started without the call that ports are checked in. Needs Landlock ABI
    version 6 (Linux 6.12).

    Grants and tmpfs directories are mounted parents before children, whatever
    the order they are given in. No two share a place, and none is placed on a
    path that the host keeps as a link.

    A device file works when it is granted by itself. Inside a granted
    directory, device files are inert: the grant did not name them. One
    granted read-only is held by Landlock alone, and is refused where that
    cannot hold.

    The same goes for sockets: what listens on one acts for this user, so a
    directory granted read-only has its sockets closed. A socket the cell must
    reach is granted by itself.

    It ends when COMMAND ends, and it ends with its launcher. A request to
    stop the launcher reaches COMMAND first; ten seconds, or a second
    request, end it for good.

    Exit codes: 125 when the cell could not be built, 127 when the command
    could not start, 128 plus the signal when the command was killed, 2 for
    a mistake in the options.
";

fn main() -> ExitCode {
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
        // Internal: a probe that must run in a fresh process re-executes itself.
        Some("__probe") => probe::child(text(1), text(2)),
        // Internal: checks the test-suite runs inside a cell.
        Some("__check") => check::run(&args[1..]),
        // Internal: the test-suite stops a launcher by signal.
        Some("__signal") => signal(text(1), text(2)),
        // Internal: the test-suite starts a launcher the way an unlucky
        // caller does.
        Some("__inherited") => inherited(&args[1..]),
        Some("run") => run(&args[1..]),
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

fn run(args: &[OsString]) -> ExitCode {
    let (spec, command) = match cell::parse(args) {
        Ok(parsed) => parsed,
        Err(message) => {
            eprintln!("rsandbox run: {message}\n\n{USAGE}");
            return ExitCode::from(2);
        }
    };
    match cell::run(&spec, &command) {
        Ok(end) => cell::exit(end),
        Err(error) => {
            eprintln!("rsandbox: cannot build the cell: {error}");
            ExitCode::from(125)
        }
    }
}
