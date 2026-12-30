// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The rSandBox Project and contributors

//! Just enough of D-Bus to ask this user's systemd for one thing: a scope of
//! its own for the launcher, with its cgroup delegated, so that the launcher
//! may divide that cgroup among its cells and limit each one (`limits.rs`).
//!
//! Nothing that comes back is trusted for what it says. Where systemd put
//! the launcher is read afterwards from the kernel, in `/proc/self/cgroup`,
//! and the cgroup found there is the one the kernel enforces. A bus that
//! lies, or is not systemd's, makes the launcher wait for a move that does
//! not come, and then refuse the cell.
//!
//! What is written is a method call in the little-endian form; what is read
//! is any message of either form, of at most [`MESSAGE_AT_MOST`] bytes, every
//! length and offset checked before it is used. [`parse`] reads one whole
//! message, and is fuzzed (`fuzz/fuzz_targets/bus.rs`).
#![forbid(unsafe_code)]

use rsandbox_sys::linux as sys;
use std::io::{self, Read, Write};
use std::os::unix::fs::FileTypeExt;
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::time::Duration;

/// The most a message from the other end may hold, header and body. What
/// systemd answers to the calls made here is a few hundred bytes.
pub const MESSAGE_AT_MOST: usize = 1 << 20;
/// How deep containers may be nested in what is read: the specification's
/// own bound, for arrays and structures together.
const DEPTH_AT_MOST: usize = 64;
/// The longest a reply is waited for, and a write may block, where a cell
/// depends on it: as long as D-Bus's own libraries wait. A busy machine's
/// systemd takes seconds.
#[cfg(not(test))]
const WAIT: Duration = Duration::from_secs(25);
#[cfg(test)]
const WAIT: Duration = Duration::from_millis(300);
/// The same where it is only looked whether somebody answers.
const LOOK: Duration = Duration::from_secs(5);
/// The most messages read while waiting for one reply: signals and the
/// replies to other calls are passed over, but not for ever.
const MESSAGES_PASSED_OVER: usize = 64;

/// The kinds of message.
pub const METHOD_CALL: u8 = 1;
pub const METHOD_RETURN: u8 = 2;
pub const ERROR: u8 = 3;

/// The codes of the header's fields.
const PATH: u8 = 1;
const INTERFACE: u8 = 2;
const MEMBER: u8 = 3;
const ERROR_NAME: u8 = 4;
const REPLY_SERIAL: u8 = 5;
const DESTINATION: u8 = 6;
const SIGNATURE: u8 = 8;

/// One message, as far as a caller here needs it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Message {
    /// [`METHOD_CALL`], [`METHOD_RETURN`], [`ERROR`], or another kind.
    pub kind: u8,
    /// Its own serial.
    pub serial: u32,
    /// The serial of the call it answers, when it answers one.
    pub reply_serial: Option<u32>,
    /// The name of the error, when it is one.
    pub error: Option<String>,
    /// The signature of its body; empty for none.
    pub signature: String,
    /// Its body, in the byte order of the message.
    pub body: Vec<u8>,
    /// Whether it is in the big-endian form.
    pub big_endian: bool,
}

impl Message {
    /// The first string of the body, where the body starts with one: what an
    /// error says, in words.
    pub fn first_string(&self) -> Option<String> {
        if !self.signature.starts_with('s') {
            return None;
        }
        Reader::new(&self.body, self.big_endian).string().ok()
    }
}

/// A method call to send.
#[derive(Debug, Clone)]
pub struct Call<'a> {
    /// The name it is sent to; `None` on a connection to a peer, where there
    /// is no bus to route it.
    pub destination: Option<&'a str>,
    pub path: &'a str,
    pub interface: &'a str,
    pub member: &'a str,
    /// The signature of the body; empty for none.
    pub signature: &'a str,
    /// The body, written by a [`Writer`] that started at its first byte.
    pub body: Vec<u8>,
}

/// What is written: values, each aligned to its size from the first byte.
/// A body is written by a writer of its own, which is sound because the body
/// of a message starts on a boundary of eight.
#[derive(Debug, Default)]
pub struct Writer(pub Vec<u8>);

impl Writer {
    fn pad(&mut self, to: usize) {
        while self.0.len() % to != 0 {
            self.0.push(0);
        }
    }

    pub fn byte(&mut self, value: u8) {
        self.0.push(value);
    }

    pub fn u32(&mut self, value: u32) {
        self.pad(4);
        self.0.extend_from_slice(&value.to_le_bytes());
    }

    pub fn boolean(&mut self, value: bool) {
        self.u32(u32::from(value));
    }

    /// A string or an object path.
    pub fn string(&mut self, value: &str) {
        self.u32(u32::try_from(value.len()).unwrap_or(u32::MAX));
        self.0.extend_from_slice(value.as_bytes());
        self.0.push(0);
    }

    pub fn signature(&mut self, value: &str) {
        self.byte(u8::try_from(value.len()).unwrap_or(u8::MAX));
        self.0.extend_from_slice(value.as_bytes());
        self.0.push(0);
    }

    /// The start of a structure, or of a dictionary's entry.
    pub fn structure(&mut self) {
        self.pad(8);
    }

    /// An array whose elements are aligned to `alignment`, written by
    /// `elements`. Its length counts the elements, and not the padding
    /// between the length and the first of them.
    pub fn array(&mut self, alignment: usize, elements: impl FnOnce(&mut Writer)) {
        self.pad(4);
        let at = self.0.len();
        self.0.extend_from_slice(&[0; 4]);
        self.pad(alignment);
        let start = self.0.len();
        elements(self);
        let length = u32::try_from(self.0.len() - start).unwrap_or(u32::MAX);
        self.0[at..at + 4].copy_from_slice(&length.to_le_bytes());
    }
}

/// The whole message of `call`, with `serial`.
pub fn message(call: &Call<'_>, serial: u32) -> Vec<u8> {
    let field = |head: &mut Writer, code: u8, kind: &str, value: &str| {
        head.structure();
        head.byte(code);
        head.signature(kind);
        if kind == "g" {
            head.signature(value);
        } else {
            head.string(value);
        }
    };
    let mut head = Writer::default();
    head.byte(b'l');
    head.byte(METHOD_CALL);
    head.byte(0);
    head.byte(1);
    head.u32(u32::try_from(call.body.len()).unwrap_or(u32::MAX));
    head.u32(serial);
    head.array(8, |head| {
        field(head, PATH, "o", call.path);
        if let Some(destination) = call.destination {
            field(head, DESTINATION, "s", destination);
        }
        field(head, INTERFACE, "s", call.interface);
        field(head, MEMBER, "s", call.member);
        if !call.signature.is_empty() {
            field(head, SIGNATURE, "g", call.signature);
        }
    });
    head.pad(8);
    head.0.extend_from_slice(&call.body);
    head.0
}

/// How many bytes the message whose first sixteen are `head` has in all.
pub fn length(head: &[u8; 16]) -> Result<usize, &'static str> {
    let big_endian = match head[0] {
        b'l' => false,
        b'B' => true,
        _ => return Err("it is not a message of D-Bus"),
    };
    if head[3] != 1 {
        return Err("it is of a version of D-Bus other than 1");
    }
    let number = |at: usize| {
        let bytes = [head[at], head[at + 1], head[at + 2], head[at + 3]];
        let value = if big_endian {
            u32::from_be_bytes(bytes)
        } else {
            u32::from_le_bytes(bytes)
        };
        usize::try_from(value).unwrap_or(usize::MAX)
    };
    let header = 16usize
        .checked_add(number(12))
        .and_then(|header| header.checked_next_multiple_of(8))
        .ok_or("its header is too long")?;
    let total = header
        .checked_add(number(4))
        .ok_or("its body is too long")?;
    if total > MESSAGE_AT_MOST {
        return Err("it is longer than anything systemd answers here");
    }
    Ok(total)
}

/// Read one whole message.
pub fn parse(bytes: &[u8]) -> Result<Message, &'static str> {
    let head: &[u8; 16] = bytes
        .get(..16)
        .and_then(|head| head.try_into().ok())
        .ok_or("it is shorter than the fixed part of a header")?;
    if length(head)? != bytes.len() {
        return Err("its length is not what its header says");
    }
    let big_endian = head[0] == b'B';
    let mut reader = Reader::new(bytes, big_endian);
    reader.at = 4;
    let body_length = reader.u32()?;
    let serial = reader.u32()?;
    if serial == 0 {
        return Err("its serial is zero");
    }
    let fields = usize::try_from(reader.u32()?).map_err(|_| "its header is too long")?;
    let end = 16 + fields;
    let mut message = Message {
        kind: head[1],
        serial,
        reply_serial: None,
        error: None,
        signature: String::new(),
        body: Vec::new(),
        big_endian,
    };
    while reader.at < end {
        reader.align(8)?;
        let code = reader.byte()?;
        let kind = reader.signature()?;
        match (code, kind.as_str()) {
            (REPLY_SERIAL, "u") => message.reply_serial = Some(reader.u32()?),
            (ERROR_NAME, "s") => message.error = Some(reader.string()?),
            (SIGNATURE, "g") => message.signature = reader.signature()?,
            _ => {
                let rest = reader.skip(kind.as_bytes(), 0)?;
                if !rest.is_empty() {
                    return Err("a field of its header holds more than one value");
                }
            }
        }
        if reader.at > end {
            return Err("a field of its header runs past the header");
        }
    }
    let body_start = end.next_multiple_of(8);
    let body = bytes.get(body_start..).ok_or("its body is missing")?;
    if u32::try_from(body.len()).ok() != Some(body_length) {
        return Err("its body is not as long as its header says");
    }
    message.body = body.to_vec();
    Ok(message)
}

/// What is read: values at their alignment from the first byte, each length
/// checked against what is there before it is used.
struct Reader<'a> {
    bytes: &'a [u8],
    at: usize,
    big_endian: bool,
}

impl<'a> Reader<'a> {
    fn new(bytes: &'a [u8], big_endian: bool) -> Self {
        Reader {
            bytes,
            at: 0,
            big_endian,
        }
    }

    fn take(&mut self, count: usize) -> Result<&'a [u8], &'static str> {
        let end = self
            .at
            .checked_add(count)
            .ok_or("a value runs past the message")?;
        let taken = self
            .bytes
            .get(self.at..end)
            .ok_or("a value runs past the message")?;
        self.at = end;
        Ok(taken)
    }

    fn align(&mut self, to: usize) -> Result<(), &'static str> {
        let next = self
            .at
            .checked_next_multiple_of(to)
            .ok_or("a value runs past the message")?;
        self.take(next - self.at).map(|_| ())
    }

    fn byte(&mut self) -> Result<u8, &'static str> {
        Ok(self.take(1)?[0])
    }

    fn u32(&mut self) -> Result<u32, &'static str> {
        self.align(4)?;
        let bytes: [u8; 4] = self
            .take(4)?
            .try_into()
            .map_err(|_| "a value runs past the message")?;
        Ok(if self.big_endian {
            u32::from_be_bytes(bytes)
        } else {
            u32::from_le_bytes(bytes)
        })
    }

    fn string(&mut self) -> Result<String, &'static str> {
        let count = usize::try_from(self.u32()?).map_err(|_| "a string is too long")?;
        let text = self.take(count)?;
        if self.byte()? != 0 {
            return Err("a string does not end with a zero");
        }
        String::from_utf8(text.to_vec()).map_err(|_| "a string is not UTF-8")
    }

    fn signature(&mut self) -> Result<String, &'static str> {
        let count = usize::from(self.byte()?);
        let text = self.take(count)?;
        if self.byte()? != 0 {
            return Err("a signature does not end with a zero");
        }
        String::from_utf8(text.to_vec()).map_err(|_| "a signature is not ASCII")
    }

    /// Pass over one value of the first complete type of `signature`, and
    /// give the rest of the signature.
    fn skip<'s>(&mut self, signature: &'s [u8], depth: usize) -> Result<&'s [u8], &'static str> {
        if depth > DEPTH_AT_MOST {
            return Err("its values are nested too deep");
        }
        let (&first, rest) = signature
            .split_first()
            .ok_or("a signature ends where a type should be")?;
        match first {
            b'y' => self.take(1).map(|_| rest),
            b'n' | b'q' => self.align(2).and_then(|()| self.take(2)).map(|_| rest),
            b'b' | b'i' | b'u' | b'h' => self.align(4).and_then(|()| self.take(4)).map(|_| rest),
            b'x' | b't' | b'd' => self.align(8).and_then(|()| self.take(8)).map(|_| rest),
            b's' | b'o' => self.string().map(|_| rest),
            b'g' => self.signature().map(|_| rest),
            b'v' => {
                let inner = self.signature()?;
                if !self.skip(inner.as_bytes(), depth + 1)?.is_empty() {
                    return Err("a variant holds more than one value");
                }
                Ok(rest)
            }
            b'a' => {
                let length = usize::try_from(self.u32()?).map_err(|_| "an array is too long")?;
                let element = complete_type(rest, depth + 1)?;
                self.align(alignment(rest[0]))?;
                // What an array holds is of no use here: it is passed over
                // whole, its length checked against what is there.
                self.take(length)?;
                Ok(&rest[element..])
            }
            b'(' | b'{' => {
                let close = if first == b'(' { b')' } else { b'}' };
                self.align(8)?;
                let mut inner = rest;
                if inner.first() == Some(&close) {
                    return Err("a structure holds nothing");
                }
                while inner.first() != Some(&close) {
                    inner = self.skip(inner, depth + 1)?;
                }
                Ok(&inner[1..])
            }
            _ => Err("a signature names a type D-Bus does not have"),
        }
    }
}

/// How many bytes of `signature` its first complete type takes.
fn complete_type(signature: &[u8], depth: usize) -> Result<usize, &'static str> {
    if depth > DEPTH_AT_MOST {
        return Err("its types are nested too deep");
    }
    match signature.first() {
        None => Err("a signature ends where a type should be"),
        Some(b'a') => Ok(1 + complete_type(&signature[1..], depth + 1)?),
        Some(open @ (b'(' | b'{')) => {
            let close = if *open == b'(' { b')' } else { b'}' };
            let mut at = 1;
            while signature.get(at) != Some(&close) {
                if at >= signature.len() {
                    return Err("a structure in a signature is not closed");
                }
                at += complete_type(&signature[at..], depth + 1)?;
            }
            if at == 1 {
                return Err("a structure holds nothing");
            }
            Ok(at + 1)
        }
        Some(
            b'y' | b'b' | b'n' | b'q' | b'i' | b'u' | b'x' | b't' | b'd' | b'h' | b's' | b'o'
            | b'g' | b'v',
        ) => Ok(1),
        Some(_) => Err("a signature names a type D-Bus does not have"),
    }
}

/// The alignment of a value whose type starts with `code`.
fn alignment(code: u8) -> usize {
    match code {
        b'n' | b'q' => 2,
        b'b' | b'i' | b'u' | b'h' | b's' | b'o' | b'a' => 4,
        b'x' | b't' | b'd' | b'(' | b'{' => 8,
        _ => 1,
    }
}

/// Where a bus or this user's systemd listens, and whether it is a bus (a
/// name must be had from it first) or systemd itself, as a peer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Address {
    pub path: PathBuf,
    pub peer: bool,
}

/// The Unix sockets named by a list of D-Bus addresses, as
/// `DBUS_SESSION_BUS_ADDRESS` holds one: `unix:path=/run/user/1000/bus`, with
/// more after semicolons. Abstract sockets and other transports are passed
/// over: the places this user's systemd listens are tried after them.
pub fn addresses(list: &str) -> Vec<PathBuf> {
    list.split(';')
        .filter_map(|address| address.strip_prefix("unix:"))
        .filter_map(|keys| {
            keys.split(',')
                .find_map(|pair| pair.strip_prefix("path="))
                .and_then(unescaped)
        })
        .map(PathBuf::from)
        .collect()
}

/// A value of an address with its `%XX` escapes undone.
fn unescaped(value: &str) -> Option<String> {
    let mut bytes = Vec::with_capacity(value.len());
    let mut rest = value.as_bytes();
    while let Some((&first, after)) = rest.split_first() {
        if first == b'%' {
            let hex = std::str::from_utf8(after.get(..2)?).ok()?;
            bytes.push(u8::from_str_radix(hex, 16).ok()?);
            rest = &after[2..];
        } else {
            bytes.push(first);
            rest = after;
        }
    }
    String::from_utf8(bytes)
        .ok()
        .filter(|path| path.starts_with('/'))
}

/// Where this user's systemd may be reached, in the order they are tried:
/// the session bus as the environment names it, the bus in the runtime
/// directory, and systemd's own socket there, which needs no bus. Only those
/// that are sockets are given.
pub fn user_manager() -> Vec<Address> {
    let uid = sys::real_uid();
    let runtime: Vec<PathBuf> = std::env::var_os("XDG_RUNTIME_DIR")
        .map(PathBuf::from)
        .filter(|dir| dir.is_absolute())
        .into_iter()
        .chain([PathBuf::from(format!("/run/user/{uid}"))])
        .collect();
    let mut found: Vec<Address> = Vec::new();
    let buses = std::env::var("DBUS_SESSION_BUS_ADDRESS")
        .map(|list| addresses(&list))
        .unwrap_or_default()
        .into_iter()
        .chain(runtime.iter().map(|dir| dir.join("bus")));
    let peers = runtime.iter().map(|dir| dir.join("systemd/private"));
    for (path, peer) in buses
        .map(|path| (path, false))
        .chain(peers.map(|path| (path, true)))
    {
        let socket = std::fs::metadata(&path).is_ok_and(|held| held.file_type().is_socket());
        if socket && !found.iter().any(|known| known.path == path) {
            found.push(Address { path, peer });
        }
    }
    found
}

/// A connection, authenticated as this user.
pub struct Connection {
    stream: UnixStream,
    serial: u32,
    peer: bool,
}

impl Connection {
    /// Connect to `address` and say who this is. The other end learns it
    /// from the kernel, by the socket's credentials; what is said is only
    /// the claim the kernel then confirms.
    /// Each answer is waited for no longer than `wait`.
    pub fn open(address: &Address, wait: Duration) -> io::Result<Connection> {
        let stream = UnixStream::connect(&address.path)?;
        stream.set_read_timeout(Some(wait))?;
        stream.set_write_timeout(Some(wait))?;
        let mut connection = Connection {
            stream,
            serial: 0,
            peer: address.peer,
        };
        let uid: String = sys::real_uid()
            .to_string()
            .bytes()
            .map(|digit| format!("{digit:02x}"))
            .collect();
        connection
            .stream
            .write_all(format!("\0AUTH EXTERNAL {uid}\r\n").as_bytes())?;
        let answer = connection.line()?;
        if !answer.starts_with("OK ") {
            return Err(io::Error::other(format!(
                "it would not take this user's credentials: {answer}"
            )));
        }
        connection.stream.write_all(b"BEGIN\r\n")?;
        if !connection.peer {
            // On a bus, a connection has a name before it may call anything.
            connection.call(&Call {
                destination: Some("org.freedesktop.DBus"),
                path: "/org/freedesktop/DBus",
                interface: "org.freedesktop.DBus",
                member: "Hello",
                signature: "",
                body: Vec::new(),
            })?;
        }
        Ok(connection)
    }

    /// One line of the exchange before the messages: at most 512 bytes, up
    /// to its CR LF.
    fn line(&mut self) -> io::Result<String> {
        let mut line = Vec::new();
        let mut byte = [0u8; 1];
        while !line.ends_with(b"\r\n") {
            if line.len() >= 512 {
                return Err(io::Error::other("it answered with a line too long"));
            }
            self.stream.read_exact(&mut byte)?;
            line.push(byte[0]);
        }
        line.truncate(line.len() - 2);
        Ok(String::from_utf8_lossy(&line).into_owned())
    }

    /// Send `call` and wait for its answer: what it returned, or the error it
    /// raised, in a sentence.
    pub fn call(&mut self, call: &Call<'_>) -> io::Result<Message> {
        self.serial += 1;
        let serial = self.serial;
        let mut call = call.clone();
        if self.peer {
            call.destination = None;
        }
        self.stream.write_all(&message(&call, serial))?;
        for _ in 0..MESSAGES_PASSED_OVER {
            let reply = self.receive()?;
            if reply.reply_serial != Some(serial) {
                continue;
            }
            return match reply.kind {
                METHOD_RETURN => Ok(reply),
                ERROR => Err(io::Error::other(format!(
                    "{}{}",
                    reply.error.as_deref().unwrap_or("an error with no name"),
                    reply
                        .first_string()
                        .map(|said| format!(": {said}"))
                        .unwrap_or_default()
                ))),
                _ => Err(io::Error::other("it answered with something not an answer")),
            };
        }
        Err(io::Error::other(
            "it sent many messages, and none answered the call",
        ))
    }

    fn receive(&mut self) -> io::Result<Message> {
        let mut head = [0u8; 16];
        self.stream.read_exact(&mut head)?;
        let total = length(&head).map_err(io::Error::other)?;
        let mut whole = head.to_vec();
        whole.resize(total, 0);
        self.stream.read_exact(&mut whole[16..])?;
        parse(&whole).map_err(io::Error::other)
    }
}

/// The call that asks systemd for a scope `name` holding the process `pid`,
/// with its cgroup delegated: the process may then make cgroups below it,
/// enable controllers there and move itself among them.
pub fn start_scope_call(name: &str, pid: u32) -> Call<'_> {
    let mut body = Writer::default();
    body.string(name);
    // The unit is refused rather than queued behind another of its name.
    body.string("fail");
    body.array(8, |properties| {
        let property = |properties: &mut Writer, key: &str, kind: &str| {
            properties.structure();
            properties.string(key);
            properties.signature(kind);
        };
        property(properties, "Description", "s");
        properties.string("rSandBox: the cells of one launcher");
        property(properties, "PIDs", "au");
        properties.array(4, |pids| pids.u32(pid));
        property(properties, "Delegate", "b");
        properties.boolean(true);
        // A scope that failed is not kept by systemd for someone to look at.
        property(properties, "CollectMode", "s");
        properties.string("inactive-or-failed");
    });
    body.array(8, |_| {});
    Call {
        destination: Some("org.freedesktop.systemd1"),
        path: "/org/freedesktop/systemd1",
        interface: "org.freedesktop.systemd1.Manager",
        member: "StartTransientUnit",
        signature: "ssa(sv)a(sa(sv))",
        body: body.0,
    }
}

/// Ask this user's systemd for the scope `name` holding the process `pid`,
/// at each place it may listen in turn. Whether the process was moved is
/// for the caller to read from the kernel.
pub fn start_scope(name: &str, pid: u32) -> io::Result<()> {
    start_scope_at(&user_manager(), name, pid)
}

/// Why it was not done, where a place did not do it.
fn said(error: &io::Error, wait: Duration) -> String {
    match error.kind() {
        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut => {
            format!("it did not answer in {wait:?}")
        }
        _ => error.to_string(),
    }
}

fn start_scope_at(places: &[Address], name: &str, pid: u32) -> io::Result<()> {
    if places.is_empty() {
        return Err(io::Error::other(
            "this user's systemd cannot be reached: no session bus is named, and the \
             runtime directory holds neither a bus nor systemd's own socket",
        ));
    }
    let mut refused = Vec::new();
    for address in places {
        let asked = Connection::open(address, WAIT)
            .and_then(|mut connection| connection.call(&start_scope_call(name, pid)));
        match asked {
            Ok(_) => return Ok(()),
            Err(error) => refused.push(format!(
                "{}: {}",
                address.path.display(),
                said(&error, WAIT)
            )),
        }
    }
    Err(io::Error::other(format!(
        "this user's systemd would not make a scope: {}",
        refused.join("; ")
    )))
}

/// Whether this user's systemd answers at one of its places, without asking
/// it for anything: what `rsandbox doctor` says.
pub fn reachable() -> Result<PathBuf, String> {
    let places = user_manager();
    let mut refused = Vec::new();
    for address in &places {
        match Connection::open(address, LOOK) {
            Ok(_) => return Ok(address.path.clone()),
            Err(error) => refused.push(format!(
                "{}: {}",
                address.path.display(),
                said(&error, LOOK)
            )),
        }
    }
    Err(if refused.is_empty() {
        "no session bus is named, and the runtime directory holds neither a bus nor \
         systemd's own socket"
            .to_string()
    } else {
        refused.join("; ")
    })
}

/// Whether `path` is where this user's systemd listens as a peer.
#[cfg(test)]
fn is_peer(path: &std::path::Path) -> bool {
    path.ends_with("systemd/private")
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    /// A reply as systemd would send it, in either byte order.
    fn reply(kind: u8, reply_serial: u32, error: Option<&str>, said: Option<&str>) -> Vec<u8> {
        let mut body = Writer::default();
        if let Some(said) = said {
            body.string(said);
        }
        let mut head = Writer::default();
        head.byte(b'l');
        head.byte(kind);
        head.byte(0);
        head.byte(1);
        head.u32(u32::try_from(body.0.len()).unwrap());
        head.u32(7);
        head.array(8, |head| {
            head.structure();
            head.byte(REPLY_SERIAL);
            head.signature("u");
            head.u32(reply_serial);
            if let Some(error) = error {
                head.structure();
                head.byte(ERROR_NAME);
                head.signature("s");
                head.string(error);
            }
            if said.is_some() {
                head.structure();
                head.byte(SIGNATURE);
                head.signature("g");
                head.signature("s");
            }
            // A field of a code this reader does not know, of a type it must
            // pass over: an array of structures.
            head.structure();
            head.byte(42);
            head.signature("a(sv)");
            head.array(8, |entries| {
                entries.structure();
                entries.string("key");
                entries.signature("u");
                entries.u32(1);
            });
        });
        head.pad(8);
        head.0.extend_from_slice(&body.0);
        head.0
    }

    #[test]
    fn an_answer_and_an_error_are_read() {
        let answer = parse(&reply(METHOD_RETURN, 3, None, None)).unwrap();
        assert_eq!(answer.kind, METHOD_RETURN);
        assert_eq!(answer.reply_serial, Some(3));
        assert_eq!(answer.error, None);

        let error = parse(&reply(
            ERROR,
            4,
            Some("org.freedesktop.systemd1.UnitExists"),
            Some("Unit rsandbox-1.scope already exists."),
        ))
        .unwrap();
        assert_eq!(error.kind, ERROR);
        assert_eq!(error.reply_serial, Some(4));
        assert_eq!(
            error.error.as_deref(),
            Some("org.freedesktop.systemd1.UnitExists")
        );
        assert_eq!(
            error.first_string().as_deref(),
            Some("Unit rsandbox-1.scope already exists.")
        );
    }

    #[test]
    fn a_call_reads_back_as_written() {
        let call = start_scope_call("rsandbox-12-ab.scope", 4321);
        let bytes = message(&call, 9);
        assert_eq!(bytes.len() % 8, call.body.len() % 8);
        let head: [u8; 16] = bytes[..16].try_into().unwrap();
        assert_eq!(length(&head).unwrap(), bytes.len());
        let read = parse(&bytes).unwrap();
        assert_eq!(read.kind, METHOD_CALL);
        assert_eq!(read.serial, 9);
        assert_eq!(read.signature, "ssa(sv)a(sa(sv))");
        assert_eq!(read.body, call.body);
        // The body itself reads as its signature says, to its last byte.
        let mut body = Reader::new(&read.body, false);
        assert_eq!(body.string().unwrap(), "rsandbox-12-ab.scope");
        assert_eq!(body.string().unwrap(), "fail");
        let rest = body.skip(b"a(sv)a(sa(sv))", 0).unwrap();
        let rest = body.skip(rest, 0).unwrap();
        assert!(rest.is_empty());
        assert_eq!(body.at, read.body.len());
    }

    #[test]
    fn the_pids_property_holds_the_process() {
        let call = start_scope_call("x.scope", 0x0102_0304);
        let mut body = Reader::new(&call.body, false);
        body.string().unwrap();
        body.string().unwrap();
        let length = body.u32().unwrap();
        body.align(8).unwrap();
        let end = body.at + usize::try_from(length).unwrap();
        let mut seen = Vec::new();
        while body.at < end {
            body.align(8).unwrap();
            let key = body.string().unwrap();
            let kind = body.signature().unwrap();
            if key == "PIDs" {
                assert_eq!(kind, "au");
                assert_eq!(body.u32().unwrap(), 4);
                assert_eq!(body.u32().unwrap(), 0x0102_0304);
            } else {
                body.skip(kind.as_bytes(), 0).unwrap();
            }
            seen.push(key);
        }
        assert_eq!(seen, ["Description", "PIDs", "Delegate", "CollectMode"]);
    }

    #[test]
    fn a_big_endian_message_is_read() {
        let mut bytes = reply(METHOD_RETURN, 5, None, None);
        // The same message in the other order: its numbers turned around.
        bytes[0] = b'B';
        for at in [4, 8, 12] {
            bytes[at..at + 4].reverse();
        }
        // The serial it answers is at the start of the first field's value.
        bytes[20..24].reverse();
        // The array of the unknown field: its length, and the number in it.
        let read = parse(&bytes);
        // Only the numbers turned are right in the other order; the rest of
        // the unknown field was written little-endian, so either it is read
        // as some other array or refused: never a panic, never the serial.
        if let Ok(read) = read {
            assert_eq!(read.reply_serial, Some(5));
            assert!(read.big_endian);
        }
    }

    #[test]
    fn what_is_not_a_message_is_refused() {
        let good = reply(METHOD_RETURN, 1, None, None);
        for (bytes, said) in [
            (Vec::new(), "it is shorter than the fixed part of a header"),
            (
                b"Xl\x02\x01\0\0\0\0\x01\0\0\0\0\0\0\0".to_vec(),
                "it is not a message of D-Bus",
            ),
            (
                b"l\x02\0\x02\0\0\0\0\x01\0\0\0\0\0\0\0".to_vec(),
                "it is of a version of D-Bus other than 1",
            ),
            (
                b"l\x02\0\x01\0\0\0\0\0\0\0\0\0\0\0\0".to_vec(),
                "its serial is zero",
            ),
            (
                good[..good.len() - 1].to_vec(),
                "its length is not what its header says",
            ),
        ] {
            assert_eq!(parse(&bytes), Err(said));
        }
        // Lengths beyond what is allowed are refused before anything is read.
        let mut huge = good.clone();
        huge[4..8].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(parse(&huge).is_err());
        let mut fields = good;
        fields[12..16].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(parse(&fields).is_err());
    }

    #[test]
    fn nesting_is_bounded() {
        let deep = "a".repeat(200) + "u";
        assert!(complete_type(deep.as_bytes(), 0).is_err());
        let open = "(".repeat(200) + "u" + &")".repeat(200);
        assert!(complete_type(open.as_bytes(), 0).is_err());
        assert_eq!(complete_type(b"a{sv}u", 0), Ok(5));
        assert_eq!(complete_type(b"(sa(sv))", 0), Ok(8));
        assert!(complete_type(b"()", 0).is_err());
        assert!(complete_type(b"(s", 0).is_err());
        assert!(complete_type(b"z", 0).is_err());
    }

    #[test]
    fn addresses_are_read_from_the_environment_form() {
        assert_eq!(
            addresses("unix:path=/run/user/1000/bus"),
            [PathBuf::from("/run/user/1000/bus")]
        );
        assert_eq!(
            addresses("unix:abstract=/tmp/dbus-x,guid=1;unix:guid=2,path=/run/a%2db"),
            [PathBuf::from("/run/a-b")]
        );
        assert!(addresses("tcp:host=localhost,port=1").is_empty());
        assert!(addresses("unix:path=relative").is_empty());
        assert!(addresses("unix:path=/bad%zz").is_empty());
        assert!(addresses("").is_empty());
    }

    #[test]
    fn a_manager_that_does_not_answer_is_said_not_to() {
        let path = std::env::temp_dir().join(format!("rsandbox-silent-{}", std::process::id()));
        let _ = std::fs::remove_file(&path);
        // It takes a connection, as the kernel does for it, and no more.
        let _silent = std::os::unix::net::UnixListener::bind(&path).unwrap();
        let place = Address {
            path: path.clone(),
            peer: true,
        };
        let why = start_scope_at(&[place], "x.scope", 1).unwrap_err();
        std::fs::remove_file(&path).unwrap();
        assert_eq!(
            why.to_string(),
            format!(
                "this user's systemd would not make a scope: {}: it did not answer in 300ms",
                path.display()
            )
        );
    }

    #[test]
    fn systemds_own_socket_is_a_peer() {
        assert!(is_peer(std::path::Path::new(
            "/run/user/1000/systemd/private"
        )));
        assert!(!is_peer(std::path::Path::new("/run/user/1000/bus")));
    }
}
