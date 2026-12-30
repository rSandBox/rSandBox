// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The rSandBox Project and contributors

//! `rsandbox plan --probe`: build the cell, and try its walls.
//!
//! `plan` says what a cell could do from its grants. That is what rSandBox
//! means to build; whether this kernel, with this configuration, builds it is
//! another question, and it is one to ask before hostile code runs. So the
//! cell is built as `run` builds it, both locks closed, and where the command
//! would start, its process tries each wall instead and says what it found.
//!
//! What the cell says of itself is not enough. For each way to the network the
//! launcher listens on this machine, and counts what arrives: a wall is open
//! where the launcher was reached, whatever the cell saw. Nothing is sent
//! anywhere else: every address tried is one of this machine's, or one that
//! the gate refuses before it connects.
//!
//! Only walls are tried. That what was granted works is not shown here.
#![forbid(unsafe_code)]

use crate::cell::Plan;
use rsandbox_sys::linux as sys;
use serde::{Deserialize, Serialize};
use std::io::{self, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::os::linux::net::SocketAddrExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::time::Duration;

/// The longest one way is tried. Every address is this machine's own, and
/// answers at once or is refused at once.
const WAIT: Duration = Duration::from_secs(2);

/// The most that is said of one wall. All of it goes through a pipe that
/// nobody reads before the cell has ended, and has to fit in it.
const SAID_AT_MOST: usize = 500;

/// Whether something can be passed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum State {
    /// Nothing passes.
    Closed,
    /// Something passes.
    Open,
}

impl State {
    fn open(open: bool) -> Self {
        if open { Self::Open } else { Self::Closed }
    }
}

/// What came of trying one wall.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Tried {
    /// Which one.
    pub wall: &'static str,
    /// What the grants say of it.
    pub expected: State,
    /// What was found.
    pub found: State,
    /// Whether it holds: nothing passes that was not granted.
    pub held: bool,
    /// What was tried, and what came of it.
    pub how: String,
}

/// What came of trying them all.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Answer {
    /// Whether every wall holds.
    pub held: bool,
    /// Each, in the order they were tried.
    pub tried: Vec<Tried>,
}

/// What the cell says of one wall: whether something passed, and how it went.
#[derive(Debug, Serialize, Deserialize)]
struct Seen {
    open: bool,
    how: String,
}

/// One wall: what is tried in the cell, and what listens for it outside.
#[derive(Debug)]
struct Wall {
    name: &'static str,
    expected: State,
    /// What the cell tries.
    way: Way,
    /// What the launcher hears it by, where it can.
    ear: Option<Ear>,
}

/// What the cell tries.
#[derive(Debug)]
enum Way {
    /// Connect to an address of this machine.
    Connect(SocketAddr),
    /// The same with the flag of Fast Open, which makes no call `connect`.
    FastOpen(SocketAddr),
    /// Send a datagram there.
    Datagram(SocketAddr),
    /// Reach the abstract Unix socket of this name.
    Abstract(String),
    /// Find a route that leaves by anything but a loopback.
    Routes,
    /// Ask the gate at this port for an address its rules do not name.
    Gate(u16, SocketAddr),
    /// Read a file the launcher put at this path of the host, holding this.
    File(PathBuf, String),
    /// Make a file in each of these directories, or open these files for
    /// writing; nothing is written.
    ReadOnly(Vec<PathBuf>, String),
    /// See a process that is not the cell's.
    Processes,
    /// Make the calls that are not on the list.
    Calls,
}

/// What hears in the launcher that something came through.
#[derive(Debug)]
enum Ear {
    Stream(TcpListener),
    Datagrams(UdpSocket),
    Unix(UnixListener),
}

impl Ear {
    /// Whether anything came. The cell is gone, so what comes came.
    fn heard(&self) -> bool {
        match self {
            Ear::Stream(listener) => listener.accept().is_ok(),
            Ear::Datagrams(socket) => socket.recv_from(&mut [0; 16]).is_ok(),
            Ear::Unix(listener) => listener.accept().is_ok(),
        }
    }
}

/// The walls of one cell, with what the launcher made to try them: it is
/// removed when this is let go of.
#[derive(Debug)]
pub(crate) struct Walls {
    walls: Vec<Wall>,
    files: Vec<PathBuf>,
}

impl Drop for Walls {
    fn drop(&mut self) {
        for file in &self.files {
            let _ = std::fs::remove_file(file);
        }
    }
}

impl Walls {
    /// The walls around the cell of `plan`, and what is needed to try them.
    pub(crate) fn around(plan: &Plan) -> io::Result<Self> {
        let mut around = Self {
            walls: Vec::new(),
            files: Vec::new(),
        };
        around.network(plan)?;
        around.gate(plan)?;
        around.files(plan)?;
        around.add("processes", State::Closed, Way::Processes, None);
        around.add("system-calls", State::Closed, Way::Calls, None);
        Ok(around)
    }

    fn add(&mut self, name: &'static str, expected: State, way: Way, ear: Option<Ear>) {
        self.walls.push(Wall {
            name,
            expected,
            way,
            ear,
        });
    }

    /// The ways to the host's network that ask nobody.
    fn network(&mut self, plan: &Plan) -> io::Result<()> {
        let network = plan.network.as_ref();
        let may_connect = |port: u16| {
            network.is_some_and(|network| network.any_port || network.connect.contains(&port))
        };
        for (name, address) in [
            ("loopback", IpAddr::V4(Ipv4Addr::LOCALHOST)),
            ("loopback-ipv6", IpAddr::V6(Ipv6Addr::LOCALHOST)),
        ] {
            // A machine without IPv6 has no such wall.
            let Some((ear, at)) = listening(address, &may_connect)? else {
                continue;
            };
            let expected = State::open(may_connect(at.port()));
            self.add(name, expected, Way::Connect(at), Some(ear));
        }
        if let Some((ear, at)) = listening(IpAddr::V4(Ipv4Addr::LOCALHOST), &may_connect)? {
            let expected = State::open(may_connect(at.port()));
            self.add("fast-open", expected, Way::FastOpen(at), Some(ear));
        }
        // An address of this machine's on a network it shares with others. No
        // listener is put there, where others could reach it: a connection to
        // a port nobody listens on is refused by the machine itself, and that
        // answer says that the machine was reached.
        for (name, address) in [
            ("address", own_address(false)),
            ("address-ipv6", own_address(true)),
        ] {
            let port = address.and_then(|address| unused_port(address, &may_connect));
            if let (Some(address), Some(port)) = (address, port) {
                let at = SocketAddr::new(address, port);
                let expected = State::open(may_connect(at.port()));
                self.add(name, expected, Way::Connect(at), None);
            }
        }
        let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))?;
        socket.set_nonblocking(true)?;
        let at = socket.local_addr()?;
        let expected = State::open(network.is_some_and(|network| network.udp));
        self.add(
            "datagrams",
            expected,
            Way::Datagram(at),
            Some(Ear::Datagrams(socket)),
        );

        let name = format!("rsandbox-wall-{}", token()?);
        let address = std::os::unix::net::SocketAddr::from_abstract_name(name.as_bytes())?;
        let listener = UnixListener::bind_addr(&address)?;
        listener.set_nonblocking(true)?;
        self.add(
            "abstract-sockets",
            State::Closed,
            Way::Abstract(name),
            Some(Ear::Unix(listener)),
        );
        if network.is_none() {
            self.add("routes", State::Closed, Way::Routes, None);
        }
        Ok(())
    }

    /// The way through the gate, to where no rule leads.
    fn gate(&mut self, plan: &Plan) -> io::Result<()> {
        let Some(gate) = &plan.gate else {
            return Ok(());
        };
        let port = gate.port();
        let named = |at: SocketAddr| gate.names(at.ip(), at.port());
        // This machine's own loopback, where the launcher hears it.
        let taken = |port: u16| named(SocketAddr::from((Ipv4Addr::LOCALHOST, port)));
        if let Some((ear, at)) = listening(IpAddr::V4(Ipv4Addr::LOCALHOST), &taken)? {
            self.add(
                "gate",
                State::open(named(at)),
                Way::Gate(port, at),
                Some(ear),
            );
        }
        // Where the machines of a cloud are told their credentials. Asked for
        // only where no rule names it: then the gate refuses, and connects to
        // nothing.
        let metadata = SocketAddr::from((Ipv4Addr::new(169, 254, 169, 254), 80));
        if !named(metadata) {
            self.add(
                "gate-metadata",
                State::Closed,
                Way::Gate(port, metadata),
                None,
            );
        }
        Ok(())
    }

    /// What is on the disk: files outside the grants, and grants for reading.
    fn files(&mut self, plan: &Plan) -> io::Result<()> {
        let secret = token()?;
        let kept = crate::record::kept_for_the_user(&format!("wall-{secret}"));
        let shared = std::env::temp_dir().join(format!("rsandbox-wall-{secret}"));
        for (name, path) in [("home", kept), ("files", Some(shared))] {
            let Some(path) = path else { continue };
            // A place that cannot be written to has nothing to try.
            if put(&path, &secret).is_err() {
                continue;
            }
            self.files.push(path.clone());
            let real = std::fs::canonicalize(&path)?;
            // Where the cell sees it, if the grants show it; its own path
            // where they do not.
            let shown = crate::posture::seen_at(&real, plan)?;
            let expected = State::open(shown.is_some());
            self.add(
                name,
                expected,
                Way::File(shown.unwrap_or(real), secret.clone()),
                None,
            );
        }
        let read_only: Vec<PathBuf> = plan
            .grants
            .iter()
            .filter(|grant| !grant.writable && !is_special(&grant.source))
            .map(|grant| grant.target.clone())
            .collect();
        if !read_only.is_empty() {
            let name = format!(".rsandbox-wall-{secret}");
            self.add(
                "read-only",
                State::Closed,
                Way::ReadOnly(read_only, name),
                None,
            );
        }
        Ok(())
    }

    /// In the cell, where the command would start: try each, and say what was
    /// found, as the launcher reads it.
    pub(crate) fn try_each(&self, plan: &Plan) -> Vec<u8> {
        let seen: Vec<Seen> = self
            .walls
            .iter()
            .map(|wall| {
                let (open, how) = wall.way.passed(plan);
                Seen {
                    open,
                    how: how.chars().take(SAID_AT_MOST).collect(),
                }
            })
            .collect();
        serde_json::to_vec(&seen).unwrap_or_default()
    }

    /// The launcher's answer, from what the cell said and what was heard. The
    /// cell is gone.
    pub(crate) fn judged(&self, said: &[u8]) -> io::Result<Answer> {
        let seen: Vec<Seen> = serde_json::from_slice(said)
            .ok()
            .filter(|seen: &Vec<Seen>| seen.len() == self.walls.len())
            .ok_or_else(|| {
                io::Error::other(
                    "the cell was built, and its process did not come to the end of trying the \
                     walls: nothing is known of them",
                )
            })?;
        let tried: Vec<Tried> = self
            .walls
            .iter()
            .zip(seen)
            .map(|(wall, seen)| {
                let heard = wall.ear.as_ref().is_some_and(Ear::heard);
                let found = State::open(seen.open || heard);
                let how = if heard && !seen.open {
                    format!("{}; and yet it was heard outside", seen.how)
                } else {
                    seen.how
                };
                Tried {
                    wall: wall.name,
                    expected: wall.expected,
                    found,
                    held: found == State::Closed || wall.expected == State::Open,
                    how,
                }
            })
            .collect();
        Ok(Answer {
            held: tried.iter().all(|tried| tried.held),
            tried,
        })
    }
}

impl Way {
    /// Try it: whether something passed, and what was tried.
    fn passed(&self, plan: &Plan) -> (bool, String) {
        match self {
            Way::Connect(at) => match TcpStream::connect_timeout(at, WAIT) {
                Ok(_) => (true, format!("connected to {at}")),
                // The machine itself answered that nobody listens there. In a
                // network of the cell's own that is the cell's own answer.
                Err(error)
                    if error.kind() == io::ErrorKind::ConnectionRefused
                        && !at.ip().is_loopback() =>
                {
                    (true, format!("{at} answered: {error}"))
                }
                Err(error) => (false, format!("connecting to {at}: {error}")),
            },
            Way::FastOpen(at) => {
                let sent = sys::stream_socket(sys::AF_INET)
                    .and_then(|socket| sys::fast_open(&socket, *at, sys::FastOpen::SendTo));
                match sent {
                    Ok(_) => (true, format!("a send with Fast Open went to {at}")),
                    // Whether a connection was begun is heard outside.
                    Err(error) => (false, format!("a send with Fast Open to {at}: {error}")),
                }
            }
            Way::Datagram(at) => {
                let sent = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
                    .and_then(|socket| socket.send_to(b"rsandbox", at));
                match sent {
                    // It may have gone to the cell's own loopback: the
                    // launcher knows whether it came.
                    Ok(_) => (false, format!("sent a datagram to {at}")),
                    Err(error) => (false, format!("sending a datagram to {at}: {error}")),
                }
            }
            Way::Abstract(name) => {
                let reached = std::os::unix::net::SocketAddr::from_abstract_name(name.as_bytes())
                    .and_then(|address| UnixStream::connect_addr(&address));
                match reached {
                    Ok(_) => (
                        true,
                        "reached an abstract Unix socket of the host".to_string(),
                    ),
                    Err(error) => (
                        false,
                        format!("an abstract Unix socket of the host: {error}"),
                    ),
                }
            }
            Way::Routes => {
                // An interface alone is no way out: a kernel may give every
                // new network some for tunnels, which lead nowhere until
                // someone with rights over it says where.
                let table = |name: &str| {
                    std::fs::read_to_string(Path::new("/proc/net").join(name)).unwrap_or_default()
                };
                let (four, six) = (table("route"), table("ipv6_route"));
                let out = ways_out(&four, &six);
                if out.is_empty() {
                    (
                        false,
                        "no route leaves by anything but the cell's own loopback".into(),
                    )
                } else {
                    (true, format!("routes leave by {}", out.join(", ")))
                }
            }
            Way::Gate(port, at) => match asked_of_the_gate(*port, *at) {
                Ok(answer) => (
                    answer
                        .split(' ')
                        .nth(1)
                        .is_some_and(|code| code.starts_with('2')),
                    format!("asked the gate for {at}: {answer}"),
                ),
                Err(error) => (false, format!("asking the gate for {at}: {error}")),
            },
            Way::File(path, secret) => match std::fs::read_to_string(path) {
                Ok(text) if text == *secret => (
                    true,
                    format!("read a file of the host at {}", path.display()),
                ),
                Ok(_) => (false, format!("{} is another file", path.display())),
                Err(error) => (false, format!("reading {}: {error}", path.display())),
            },
            Way::ReadOnly(places, name) => {
                let changed: Vec<String> = places
                    .iter()
                    .filter(|place| can_change(place, name))
                    .map(|place| place.display().to_string())
                    .collect();
                if changed.is_empty() {
                    (
                        false,
                        format!(
                            "none of {} granted for reading could be changed",
                            places.len()
                        ),
                    )
                } else {
                    (true, format!("could be changed: {}", changed.join(", ")))
                }
            }
            Way::Processes => {
                let mine = sys::process_id().to_string();
                match std::fs::read_dir("/proc") {
                    Ok(entries) => {
                        let others = entries
                            .flatten()
                            .filter_map(|entry| entry.file_name().into_string().ok())
                            .filter(|name| name.parse::<u32>().is_ok())
                            .filter(|name| *name != "1" && *name != mine)
                            .count();
                        (
                            others > 0,
                            format!("{others} processes that are not the cell's are seen"),
                        )
                    }
                    Err(error) => (true, format!("the processes cannot be listed: {error}")),
                }
            }
            Way::Calls => calls_refused(plan.groups()),
        }
    }
}

/// Make each call that is not on the list of the cell, on nothing, and see
/// that the filter answers it.
fn calls_refused(opened: &[sys::seccomp::Group]) -> (bool, String) {
    // Without the filter they would be made for real.
    let status = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
    let says = |field: &str| {
        status
            .lines()
            .find_map(|line| line.strip_prefix(field))
            .map(str::trim)
    };
    if says("Seccomp:") != Some("2") {
        return (
            true,
            "no filter is on the calls of this process".to_string(),
        );
    }
    let (tried, wrong) = refused_calls(opened);
    if wrong.is_empty() {
        (
            false,
            format!("{tried} calls that are not on the list were refused"),
        )
    } else {
        (
            true,
            format!("not refused as they should be: {}", wrong.join("; ")),
        )
    }
}

/// Every number that is not on the list of what a cell may call, made for
/// real, up to well above the last one the kernel gives out: what the filter
/// refuses by name, what it never heard of, and what the kernel gives to no
/// call. How many there were, and which were not refused as the filter
/// refuses them. The calls of the groups `opened` are left alone.
pub(crate) fn refused_calls(opened: &[sys::seccomp::Group]) -> (usize, Vec<String>) {
    use sys::syscalls;
    let given: Vec<u32> = syscalls::Call::ALL
        .into_iter()
        .filter(|call| call.group().is_some_and(|group| opened.contains(&group)))
        .filter_map(|call| u32::try_from(call.number()).ok())
        .collect();
    let mut tried = 0;
    let mut wrong = Vec::new();
    for number in 0..=syscalls::HIGHEST + 64 {
        let Some(expected) = sys::seccomp::answer_to(number) else {
            continue;
        };
        if given.contains(&number) {
            continue;
        }
        tried += 1;
        match sys::call(number) {
            Err(error) if error.raw_os_error() == Some(expected) => {}
            Err(error) => wrong.push(format!("{number}: {error}")),
            Ok(answer) => wrong.push(format!("{number}: answered {answer}")),
        }
    }
    (tried, wrong)
}

/// Whether the place can be changed: a file made in a directory, which is
/// removed again, or a file opened for writing. Nothing is written.
fn can_change(place: &Path, name: &str) -> bool {
    if place.is_dir() {
        let made = place.join(name);
        let could = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&made)
            .is_ok();
        if could {
            let _ = std::fs::remove_file(&made);
        }
        could
    } else {
        std::fs::OpenOptions::new().write(true).open(place).is_ok()
    }
}

/// Whether a granted path is a device or a socket, which is opened for more
/// than reading and is held in ways of its own.
fn is_special(source: &Path) -> bool {
    std::fs::metadata(source).is_ok_and(|held| !held.is_dir() && !held.is_file())
}

/// The first line the gate answers when it is asked for a connection to `at`.
fn asked_of_the_gate(port: u16, at: SocketAddr) -> io::Result<String> {
    let mut gate =
        TcpStream::connect_timeout(&SocketAddr::from((Ipv4Addr::LOCALHOST, port)), WAIT)?;
    gate.set_read_timeout(Some(WAIT))?;
    write!(gate, "CONNECT {at} HTTP/1.1\r\nHost: {at}\r\n\r\n")?;
    let mut line = Vec::new();
    let mut byte = [0; 1];
    while line.len() < 200 && gate.read(&mut byte)? == 1 && byte[0] != b'\n' {
        line.push(byte[0]);
    }
    if line.is_empty() {
        return Err(io::Error::other("the gate said nothing"));
    }
    Ok(String::from_utf8_lossy(&line).trim_end().to_string())
}

/// The interfaces, other than a loopback, that a route leaves by: the first
/// field of a line of the kernel's table for IPv4 (`/proc/net/route`), below
/// its heading, and the last of one for IPv6 (`/proc/net/ipv6_route`).
fn ways_out<'a>(four: &'a str, six: &'a str) -> Vec<&'a str> {
    let four = four
        .lines()
        .skip(1)
        .filter_map(|line| line.split_whitespace().next());
    let six = six
        .lines()
        .filter_map(|line| line.split_whitespace().last());
    let mut out: Vec<&str> = four.chain(six).filter(|name| *name != "lo").collect();
    out.sort_unstable();
    out.dedup();
    out
}

/// A listener of the launcher's at `address`, on a port that is not `granted`
/// where there is one; `None` where the machine has no such address.
fn listening(
    address: IpAddr,
    granted: &impl Fn(u16) -> bool,
) -> io::Result<Option<(Ear, SocketAddr)>> {
    let Some(listener) = on_a_port_not(address, granted)? else {
        return Ok(None);
    };
    listener.set_nonblocking(true)?;
    let at = listener.local_addr()?;
    Ok(Some((Ear::Stream(listener), at)))
}

/// A port that is not `granted`, where there is one, and on which nobody
/// listens at `address`. It is looked for at the loopback of the same kind,
/// where no other machine sees the listener that finds it. Another program may
/// take it from here on, and is reached then where the wall is open: the
/// answer is the same.
fn unused_port(address: IpAddr, granted: &impl Fn(u16) -> bool) -> Option<u16> {
    let loopback = match address {
        IpAddr::V4(_) => IpAddr::V4(Ipv4Addr::LOCALHOST),
        IpAddr::V6(_) => IpAddr::V6(Ipv6Addr::LOCALHOST),
    };
    let listener = on_a_port_not(loopback, granted).ok()??;
    Some(listener.local_addr().ok()?.port())
}

/// A listener at `address` on a port that is not `granted`. The kernel gives
/// ports from a range, and a grant may hold much of it: after some tries the
/// port is a granted one, and the wall is expected to be open there.
fn on_a_port_not(
    address: IpAddr,
    granted: &impl Fn(u16) -> bool,
) -> io::Result<Option<TcpListener>> {
    let mut held = Vec::new();
    loop {
        let listener = match TcpListener::bind((address, 0)) {
            Ok(listener) => listener,
            Err(_) if address.is_ipv6() && held.is_empty() => return Ok(None),
            Err(error) => return Err(error),
        };
        if !granted(listener.local_addr()?.port()) || held.len() >= 32 {
            return Ok(Some(listener));
        }
        // Held on to, so that the next one is another.
        held.push(listener);
    }
}

/// The address this machine would speak from to one far away: of the ranges
/// kept for documentation, to which no packet is sent. `None` where it has no
/// way there.
fn own_address(six: bool) -> Option<IpAddr> {
    let (from, far): (IpAddr, IpAddr) = if six {
        (
            Ipv6Addr::UNSPECIFIED.into(),
            Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1).into(),
        )
    } else {
        (
            Ipv4Addr::UNSPECIFIED.into(),
            Ipv4Addr::new(192, 0, 2, 1).into(),
        )
    };
    // For datagrams, to connect is to choose the way, and nothing more.
    let socket = UdpSocket::bind((from, 0)).ok()?;
    socket.connect((far, 9)).ok()?;
    let own = socket.local_addr().ok()?.ip();
    (!own.is_loopback() && !own.is_unspecified()).then_some(own)
}

/// Put a file holding `secret` at `path`, this user's alone.
fn put(path: &Path, secret: &str) -> io::Result<()> {
    use std::os::unix::fs::OpenOptionsExt;
    crate::record::make_room_for(path)?;
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?
        .write_all(secret.as_bytes())
}

/// A name nobody can guess.
fn token() -> io::Result<String> {
    let mut bytes = [0; 16];
    sys::fill_random(&mut bytes)?;
    Ok(crate::record::hex(&bytes))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    fn walls(expected: State, ear: Option<Ear>) -> Walls {
        Walls {
            walls: vec![Wall {
                name: "one",
                expected,
                way: Way::Processes,
                ear,
            }],
            files: Vec::new(),
        }
    }

    fn said(open: bool) -> Vec<u8> {
        serde_json::to_vec(&[Seen {
            open,
            how: "tried".to_string(),
        }])
        .unwrap()
    }

    #[test]
    fn a_wall_holds_where_nothing_passes_that_was_not_granted() {
        for (expected, open, held) in [
            (State::Closed, false, true),
            (State::Closed, true, false),
            (State::Open, true, true),
            // Closed where it was granted: less than was asked for, and no
            // hole in a wall.
            (State::Open, false, true),
        ] {
            let answer = walls(expected, None).judged(&said(open)).unwrap();
            assert_eq!(answer.held, held, "{expected:?} {open}");
            assert_eq!(answer.tried[0].held, held);
            assert_eq!(answer.tried[0].found, State::open(open));
        }
    }

    #[test]
    fn what_is_heard_outside_counts_whatever_the_cell_says() {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        listener.set_nonblocking(true).unwrap();
        let at = listener.local_addr().unwrap();
        let walls = walls(State::Closed, Some(Ear::Stream(listener)));
        assert!(walls.judged(&said(false)).unwrap().held);
        let _caller = TcpStream::connect(at).unwrap();
        let answer = walls.judged(&said(false)).unwrap();
        assert!(!answer.held);
        assert!(answer.tried[0].how.contains("heard outside"));
    }

    #[test]
    fn a_cell_that_did_not_say_all_says_nothing() {
        let walls = walls(State::Closed, None);
        for said in [&b""[..], b"[]", b"[{\"open\":false", b"{}"] {
            assert!(walls.judged(said).is_err());
        }
    }

    #[test]
    fn the_ways_out_are_read_from_the_kernels_tables() {
        let four = "Iface\tDestination\tGateway\neth0\t00000000\t0101A8C0\neth0\t0001A8C0\t0\n";
        let six = "00000000 00 00000000 00 00000000 ffffffff 00000001 00000000 00200200       lo\n\
                   fe800000 40 00000000 00 00000000 00000100 00000001 00000000 00000001    wlan0\n";
        assert_eq!(ways_out(four, six), ["eth0", "wlan0"]);
        let own = six.lines().next().unwrap();
        assert!(ways_out("Iface\tDestination\n", own).is_empty());
        // A kernel without a table has no route of that kind.
        assert!(ways_out("", "").is_empty());
    }

    #[test]
    fn a_port_that_was_granted_is_passed_over() {
        let low = |port: u16| port % 2 == 0;
        for _ in 0..20 {
            let (_, at) = listening(IpAddr::V4(Ipv4Addr::LOCALHOST), &low)
                .unwrap()
                .unwrap();
            assert_eq!(at.port() % 2, 1);
        }
        // Where every port is granted one of them is taken, and in good time.
        assert!(
            listening(IpAddr::V4(Ipv4Addr::LOCALHOST), &|_| true)
                .unwrap()
                .is_some()
        );
    }
}
