// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The rSandBox Project and contributors

//! The record of a cell: one line of JSON per cell, in a file of the
//! launcher's, each line chained to the one before it by its digest.
//!
//! `rsandbox run --record FILE` asks for one. The launcher writes it when
//! the cell ends, from outside the cell: a cell cannot reach what it was
//! not granted. The file is held by one launcher at a time for as long as
//! one line takes, so that cells started at once get lines one after
//! another, each carrying the SHA-256 of the line before it.
//!
//! What a line never holds is content: not the command's output, not the
//! text of its arguments, not the value of an environment variable. For
//! each there is a digest under a key of this user's, so that a value
//! already known can be looked for later without the record holding it.
//! The grants are named as they were enforced: they are the policy, and
//! without them the record says nothing.
//!
//! The chain shows that a line was changed, moved or cut out from inside.
//! It cannot show that the newest lines are missing: for that the digest
//! of the last line has to be kept somewhere else, and `rsandbox verify
//! --expect-last` says whether the record still ends there.
//!
//! `--send-journal` sends the line to journald as one datagram, which is a
//! copy with the sender's credentials attached by journald itself, and not a
//! store: its storage may be volatile, it keeps no datagram longer than
//! [`JOURNAL_LINE_MAX`] (so a longer line is [`shortened`] there), and it
//! drops what passes its rate limit, without a word to the sender. Journald
//! notes the sender's command line too; by then the launcher's says nothing
//! of the command, which [`sys::hide_command_line`] saw to.
//!
//! Each line is signed by a key of this user's ([`sign`](crate::sign)), so
//! that a reader who has the public half can tell a line the launcher wrote
//! from one that somebody else put in its place and chained anew. The chain
//! is over the lines as they stand, their signatures with them.
//!
//! Where a cell reaches through a gate, each connection its program makes is
//! a line of its own, kept as the connection ends: [`Connection`]. The lines
//! of the connections come before the line about the cell, in the same chain.

use crate::notice::Line;
use crate::sign::Signer;
use rsandbox_sys::linux as sys;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::ffi::OsString;
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

/// The shape of a line, so that a reader knows what it holds. A reader
/// refuses a line of a later shape, rather than saying whole of a record
/// whose lines it does not know. Shape 1 is the line about a cell of 0.1.
/// Shape 2, of 0.2, is both kinds of line: the line about a cell, which
/// says how strongly the cell was held (`isolation`, `host`) and what it
/// was exposed to, and the line about a connection through its gate. Shape
/// 3, of 0.3, is both with a signature as the last member, unless none was
/// wanted, and with the engagement the cell was held to.
pub const SCHEMA: u32 = 3;

/// The shape of the line about a cell.
pub const CELL: u32 = SCHEMA;

/// Where journald takes what programs send it.
const JOURNAL: &str = "/run/systemd/journal/socket";

/// The length of a digest in hexadecimal.
const HEX_OF_DIGEST: usize = 64;

/// The cell's id: 256 bits of the kernel's randomness, in hexadecimal. It
/// is the cell's hostname and `RSANDBOX_CELL` in the cell, so that what a
/// program says of itself can be joined to its record without the record
/// holding what the program said.
pub fn new_id() -> io::Result<String> {
    let mut bytes = [0u8; 32];
    sys::fill_random(&mut bytes)?;
    Ok(hex(&bytes))
}

/// Bytes in lowercase hexadecimal.
pub fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut said = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        let _ = write!(said, "{byte:02x}");
    }
    said
}

/// The SHA-256 of `bytes`, in hexadecimal (FIPS 180-4).
pub fn digest(bytes: &[u8]) -> String {
    hex(&Sha256::digest(bytes))
}

/// Whether `text` spells a digest: 64 digits of lowercase hexadecimal.
pub fn is_digest(text: &str) -> bool {
    text.len() == HEX_OF_DIGEST
        && text
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

/// The key under which arguments and values are digested. Made of the
/// kernel's randomness the first time a record is asked for, and kept in a
/// file of this user's alone. Without it a digest gives nothing back; with
/// it, a value can be looked for.
#[derive(Debug)]
pub struct Key([u8; 32]);

impl Key {
    /// The key in the file named, or this user's own: `rsandbox/key` under
    /// the directory the system keeps for state (`$XDG_STATE_HOME`), and
    /// under `~/.local/state` where there is none.
    pub fn load(named: Option<&Path>) -> io::Result<Self> {
        match named {
            Some(path) => Self::at(path),
            None => Self::at(&Self::of_the_user()?),
        }
    }

    fn of_the_user() -> io::Result<PathBuf> {
        kept_for_the_user("key").ok_or_else(|| {
            io::Error::other(
                "no key was named with --record-key, and neither XDG_STATE_HOME nor HOME says \
                 where to keep the key that digests the record",
            )
        })
    }

    /// The key in the file: read, or made and written the first time. The
    /// file is this user's alone, and so is the directory it is in.
    pub fn at(path: &Path) -> io::Result<Self> {
        use std::os::unix::fs::OpenOptionsExt;
        let said = |error: io::Error| io::Error::other(format!("'{}': {error}", path.display()));
        match std::fs::read(path) {
            Ok(held) => return Self::from_bytes(&held).map_err(said),
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(said(error)),
        }
        make_room_for(path).map_err(said)?;
        let mut key = [0u8; 32];
        sys::fill_random(&mut key).map_err(said)?;
        match std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)
        {
            // Written once and closed: another launcher that finds it from
            // now on reads the same bytes.
            Ok(mut file) => {
                file.write_all(&key).map_err(said)?;
                return Ok(Self(key));
            }
            // Made by another launcher a moment ago: read that one.
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
            Err(error) => return Err(said(error)),
        }
        // That launcher may still be writing it: wait for the bytes to be
        // all there, for a second at the most.
        let made = Self::wait_for(path).map_err(said)?;
        Self::from_bytes(&made).map_err(said)
    }

    /// The file once it holds a whole key: another launcher may be between
    /// making it and writing it.
    fn wait_for(path: &Path) -> io::Result<Vec<u8>> {
        for _ in 0..200 {
            let held = std::fs::read(path)?;
            if held.len() >= 32 {
                return Ok(held);
            }
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        Err(io::Error::other(
            "another process has been making the key for a second, and has not finished",
        ))
    }

    /// A key as the file holds it: 32 bytes, or the 64 digits they spell.
    fn from_bytes(held: &[u8]) -> io::Result<Self> {
        let digits = if held.len() == 64 {
            let text = std::str::from_utf8(held).map_err(|_| {
                io::Error::other("the key is neither 32 bytes nor 64 hexadecimal digits")
            })?;
            if !is_digest(text) {
                return Err(io::Error::other(
                    "the key is neither 32 bytes nor 64 hexadecimal digits",
                ));
            }
            let mut bytes = [0u8; 32];
            for (slot, pair) in bytes.iter_mut().zip(text.as_bytes().chunks_exact(2)) {
                let pair =
                    std::str::from_utf8(pair).map_err(|_| io::Error::other("not a digit"))?;
                *slot =
                    u8::from_str_radix(pair, 16).map_err(|_| io::Error::other("not a digit"))?;
            }
            bytes
        } else if held.len() == 32 {
            let mut bytes = [0u8; 32];
            bytes.copy_from_slice(held);
            bytes
        } else {
            return Err(io::Error::other(
                "the key is neither 32 bytes nor 64 hexadecimal digits",
            ));
        };
        // All zeros is what a file of nulls would give: nobody's key.
        if digits.iter().all(|byte| *byte == 0) {
            return Err(io::Error::other("the key is all zeros, so it is no key"));
        }
        Ok(Self(digits))
    }

    /// A keyed digest of a value of one `kind` (an argument, the value of
    /// one variable): the same value under the same key always gives the
    /// same digest, a value of another kind never does, and the digest
    /// gives nothing back without the key.
    pub fn digest(&self, kind: &str, value: &[u8]) -> String {
        format!(
            "hmac-sha256:{}",
            hex(&hmac(&self.0, &[kind.as_bytes(), b"\0", value]))
        )
    }

    /// How the record names the key: the first sixteen digits of the key's
    /// own digest, which says which key to look under and nothing else.
    pub fn name(&self) -> String {
        digest(&self.0)[..16].to_string()
    }
}

/// Where rSandBox keeps `file` of this user's: under the directory the system
/// keeps for state (`$XDG_STATE_HOME`), or `~/.local/state` where none is
/// said. `None` where neither that nor a home is.
pub(crate) fn kept_for_the_user(file: &str) -> Option<PathBuf> {
    let absolute = |name: &str| {
        std::env::var_os(name)
            .map(PathBuf::from)
            .filter(|path| path.is_absolute())
    };
    absolute("XDG_STATE_HOME")
        .or_else(|| absolute("HOME").map(|home| home.join(".local/state")))
        .map(|state| state.join("rsandbox").join(file))
}

/// Make the directory a key is kept in, where there is none. Only that one
/// is made this user's alone; those above it are the system's.
pub(crate) fn make_room_for(path: &Path) -> io::Result<()> {
    use std::os::unix::fs::DirBuilderExt;
    let Some(dir) = path.parent().filter(|dir| !dir.as_os_str().is_empty()) else {
        return Ok(());
    };
    if dir.is_dir() {
        return Ok(());
    }
    if let Some(above) = dir.parent().filter(|above| !above.as_os_str().is_empty()) {
        std::fs::create_dir_all(above)?;
    }
    match std::fs::DirBuilder::new().mode(0o700).create(dir) {
        Ok(()) => Ok(()),
        // Made by another launcher a moment ago.
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => Ok(()),
        Err(error) => Err(error),
    }
}

/// HMAC, FIPS 198-1, over SHA-256: what a keyed digest is.
fn hmac(key: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    const BLOCK: usize = 64;
    // A key longer than the block is a digest of itself first.
    let hashed = Sha256::digest(key);
    let key = if key.len() > BLOCK {
        hashed.as_slice()
    } else {
        key
    };
    let mut inner_pad = [0x36u8; BLOCK];
    let mut outer_pad = [0x5cu8; BLOCK];
    for (slot, byte) in inner_pad.iter_mut().zip(key) {
        *slot ^= *byte;
    }
    for (slot, byte) in outer_pad.iter_mut().zip(key) {
        *slot ^= *byte;
    }
    let mut inner = Sha256::new();
    inner.update(inner_pad);
    for part in parts {
        inner.update(part);
    }
    let mut outer = Sha256::new();
    outer.update(outer_pad);
    outer.update(inner.finalize());
    outer.finalize().into()
}

/// A moment in time, on both the kernel's clocks: the real one, which says
/// when, and the monotonic one, which says how long.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub struct Moment {
    /// Nanoseconds since the epoch, on the kernel's real clock.
    pub unix_ns: u64,
    /// Nanoseconds on the kernel's monotonic clock.
    pub monotonic_ns: u64,
}

/// Now.
pub fn now() -> io::Result<Moment> {
    Ok(Moment {
        unix_ns: sys::realtime_ns()?,
        monotonic_ns: sys::monotonic_ns()?,
    })
}

/// The process that started the cell.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Launcher {
    /// The user it ran as.
    pub uid: u32,
    /// Its process.
    pub pid: i32,
}

impl Launcher {
    /// This process.
    pub fn mine() -> Self {
        Self {
            uid: sys::real_uid(),
            pid: sys::process_id(),
        }
    }
}

/// One line of the record: the line about the cell
/// ([notice](crate::notice)), and what the record adds.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Entry {
    /// The shape of the line.
    pub schema: u32,
    /// The process that started the cell.
    pub launcher: Launcher,
    /// The program that ran, as it was named.
    pub program: String,
    /// Its arguments, each a keyed digest.
    pub arguments: Vec<String>,
    /// The variables of the cell's environment, each value a keyed digest.
    pub environment: BTreeMap<String, String>,
    /// The key they were digested under, by name.
    pub key: String,
    /// The SHA-256 of the line before this one; `None` for the first line
    /// of a file.
    pub prev: Option<String>,
    /// When the launcher started.
    pub started: Moment,
    /// When the cell ended.
    pub ended_at: Moment,
    /// How the cell ended and what it was granted.
    #[serde(flatten)]
    pub about: Line,
}

impl Entry {
    /// The entry of a cell that just ended. `command` is the command as it
    /// was given, `env` the environment of the cell; their values are
    /// digested, never held. `between` is when the launcher started and
    /// when the cell ended.
    pub fn new(
        key: &Key,
        launcher: Launcher,
        command: &[OsString],
        env: &[(String, String)],
        between: (Moment, Moment),
        prev: Option<String>,
        about: Line,
    ) -> Self {
        let (started, ended_at) = between;
        Self {
            schema: CELL,
            launcher,
            program: command
                .first()
                .map_or_else(String::new, |word| word.to_string_lossy().into_owned()),
            arguments: command[1..]
                .iter()
                .map(|word| key.digest(ARGUMENT, word.as_bytes()))
                .collect(),
            environment: env
                .iter()
                .map(|(name, value)| {
                    (
                        name.clone(),
                        key.digest(ENVIRONMENT, format!("{name}={value}").as_bytes()),
                    )
                })
                .collect(),
            key: key.name(),
            prev,
            started,
            ended_at,
            about,
        }
    }

    /// The line as it is written, before it is signed.
    pub fn line(&self) -> io::Result<String> {
        as_line(self)
    }
}

/// One line of the record about one connection a program of a cell made
/// through its gate: what was asked for, what was reached, how much went
/// across, and how it ended. As everywhere in the record, never what went
/// across. The name asked for is kept as it was spelled: the rules of the
/// gate name it too, and a line that digested it would say nothing of where
/// the cell reached.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Connection {
    /// The shape of the line: [`SCHEMA`].
    pub schema: u32,
    /// `connection`: what tells the line from the one about a cell.
    pub kind: String,
    /// The cell whose program made the connection.
    pub cell: String,
    /// The SHA-256 of the line before this one; `None` for the first line
    /// of a file.
    pub prev: Option<String>,
    /// When the connection ended.
    pub at: Moment,
    /// How the program asked: `socks`, `connect` or `http`.
    pub via: String,
    /// What was asked for, as it was asked: `HOST:PORT`, a name or an
    /// address, whatever came of it.
    pub asked: Option<String>,
    /// The name asked for, when it asked by name.
    pub name: Option<String>,
    /// The port asked for, when one was.
    pub port: Option<u16>,
    /// The address that was reached, when one was.
    pub address: Option<String>,
    /// `closed`, `refused`, `failed`, `cut` (the cell ended with it open),
    /// or `moved`: the program asked for another place on the same
    /// connection, and the gate let go of this one for that request.
    pub ended: String,
    /// Why it was refused, or why it failed.
    pub why: Option<String>,
    /// How long it was open.
    pub ms: u64,
    /// What went from the cell to the other side.
    pub sent: u64,
    /// What came the other way.
    pub received: u64,
    /// How many requests of the web the gate read on it: `0` on a tunnel.
    pub requests: u64,
    /// The server a tunnel's TLS hello named, where it spoke TLS: the name
    /// the tunnel was opened to, or, where the tunnel was refused for it,
    /// the one it named instead.
    #[serde(default)]
    pub tls: Option<String>,
}

impl Connection {
    /// The line about a connection that ended, kept for the cell `kept` is
    /// for, following the line whose digest is `prev`.
    pub fn new(
        kept: &Connections,
        ended: &crate::gate::Ended,
        prev: Option<String>,
    ) -> io::Result<Self> {
        Ok(Self {
            schema: SCHEMA,
            kind: String::from("connection"),
            cell: kept.cell.clone(),
            prev,
            at: now()?,
            via: ended.via.said().to_string(),
            asked: ended.asked.clone(),
            name: ended.name.clone(),
            port: ended.port,
            address: ended.reached.map(|reached| reached.to_string()),
            ended: ended.ended.to_string(),
            why: ended.why.clone(),
            ms: ended.ms,
            sent: ended.sent,
            received: ended.received,
            requests: ended.requests,
            tls: ended.tls.clone(),
        })
    }

    /// The line as it is written, before it is signed.
    pub fn line(&self) -> io::Result<String> {
        as_line(self)
    }
}

/// The record of one cell's connections: where the line about each is kept,
/// who signs it, and whether it goes to journald as well.
#[derive(Debug, Clone)]
pub struct Connections {
    path: PathBuf,
    signer: Option<Signer>,
    cell: String,
    journal: bool,
}

impl Connections {
    /// The connections of the cell `cell`, kept in the record at `path` with
    /// the signature of `signer`, and in journald as well where `journal`
    /// says so.
    pub fn of(path: &Path, signer: Option<&Signer>, cell: &str, journal: bool) -> Self {
        Self {
            path: path.to_path_buf(),
            signer: signer.cloned(),
            cell: cell.to_string(),
            journal,
        }
    }

    /// Keep the line about one connection: in the record, in one write, and
    /// in journald where that was asked. The record is held for as long as
    /// the one line takes.
    pub fn keep(&self, ended: &crate::gate::Ended) -> io::Result<Appended> {
        let appended = Record::open(&self.path, self.signer.as_ref())?
            .append_following(|prev| Connection::new(self, ended, prev)?.line())?;
        if self.journal {
            send_to_journal_while_alive(&appended.text)?;
        }
        Ok(appended)
    }
}

/// A line of the record as it is written: one object of JSON, on one line.
fn as_line<T: Serialize>(line: &T) -> io::Result<String> {
    let text = serde_json::to_string(line)
        .map_err(|error| io::Error::other(format!("cannot put the record in JSON: {error}")))?;
    debug_assert!(!text.contains('\n'));
    Ok(text)
}

/// The kind of digest an argument is given, for `rsandbox digest`, so that
/// a value can be looked for.
pub const ARGUMENT: &str = "rsandbox 1 argument";
/// The kind of digest the value of an environment variable is given.
pub const ENVIRONMENT: &str = "rsandbox 1 environment";

/// Say before anything runs whether a line can be written to the record at
/// `path`: the file is made where there is none, and where there is one its
/// last line must be a line of rSandBox's. A file that holds anything else is
/// no record, and nothing is added to it.
pub fn can_be_written(path: &Path) -> io::Result<()> {
    let mut file = std::fs::OpenOptions::new()
        .append(true)
        .read(true)
        .create(true)
        .open(path)
        .map_err(|error| said(path, error))?;
    let last = last_line(&mut file).map_err(|error| said(path, error))?;
    if let Some(last) = last {
        crate::verify::read(&last).map_err(|why| {
            io::Error::other(format!(
                "the record '{}': its last line is not a line of rSandBox's ({why}), so it is no \
                 record to add to: a launcher may have been ended as it wrote it. `rsandbox \
                 verify` names the line; move it away by hand, or name a file of rSandBox's own",
                path.display()
            ))
        })?;
    }
    Ok(())
}

/// Say before anything runs whether journald is there to take a line.
pub fn journal_is_there() -> bool {
    Path::new(JOURNAL).exists()
}

fn said(path: &Path, error: io::Error) -> io::Error {
    io::Error::other(format!("the record '{}': {error}", path.display()))
}

/// The record, open for appending and held by this process alone.
#[derive(Debug)]
pub struct Record {
    file: std::fs::File,
    path: PathBuf,
    signer: Option<Signer>,
}

/// A line in the record: as it stands there, and by its digest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Appended {
    /// The line, without its end.
    pub text: String,
    /// Its SHA-256: what the next line follows, and a witness keeps.
    pub digest: String,
}

/// How long a launcher that a signal came to waits for another to let go of
/// the record.
const HELD_AT_MOST: std::time::Duration = std::time::Duration::from_secs(10);

/// Hold the record's file alone, once whoever holds it has written its line.
///
/// A signal may come meanwhile: the cell has ended, its time is up, somebody
/// asks it to stop. The line is not given up for that. But a record that
/// somebody never lets go of does not keep a launcher for good that was asked
/// to stop.
fn hold(file: &std::fs::File) -> io::Result<()> {
    match sys::lock_alone(file) {
        Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
        other => return other,
    }
    let until = std::time::Instant::now() + HELD_AT_MOST;
    while !sys::lock_alone_now(file)? {
        if std::time::Instant::now() > until {
            return Err(io::Error::other(format!(
                "another process holds it, and did not let go of it in {HELD_AT_MOST:?}"
            )));
        }
        std::thread::sleep(std::time::Duration::from_millis(2));
    }
    Ok(())
}

impl Record {
    /// Open the record and hold it: the caller writes one line and lets go.
    /// `signer` signs the line, where there is one.
    pub fn open(path: &Path, signer: Option<&Signer>) -> io::Result<Self> {
        let file = std::fs::OpenOptions::new()
            .append(true)
            .read(true)
            .create(true)
            .open(path)
            .map_err(|error| said(path, error))?;
        hold(&file).map_err(|error| said(path, error))?;
        Ok(Self {
            file,
            path: path.to_path_buf(),
            signer: signer.cloned(),
        })
    }

    /// The digest of the last line of the record, which the next line
    /// follows. `None` where the record holds no line yet.
    pub fn last(&mut self) -> io::Result<Option<String>> {
        last_line(&mut self.file)
            .map(|line| line.map(|line| digest(line.as_bytes())))
            .map_err(|error| said(&self.path, error))
    }

    /// Append the entry and let go of the record.
    pub fn append(self, entry: &Entry) -> io::Result<Appended> {
        let text = entry.line()?;
        self.write(&text)
    }

    /// Append a line that follows the last one, and let go of the record.
    /// `make` is given the digest of the last line, `None` where the record
    /// holds none yet, and gives the line.
    pub fn append_following(
        mut self,
        make: impl FnOnce(Option<String>) -> io::Result<String>,
    ) -> io::Result<Appended> {
        let prev = self.last()?;
        let text = make(prev)?;
        self.write(&text)
    }

    fn write(mut self, text: &str) -> io::Result<Appended> {
        debug_assert!(!text.contains('\n'));
        let signed = match &self.signer {
            Some(signer) => signer.line(text).map_err(|error| said(&self.path, error))?,
            None => text.to_string(),
        };
        let text = signed.as_str();
        // In one write, with its end: a line is in the record whole, or not
        // at all, whatever ends the launcher.
        let mut line = text.as_bytes().to_vec();
        line.push(b'\n');
        self.file
            .write_all(&line)
            .map_err(|error| said(&self.path, error))?;
        let digest = digest(text.as_bytes());
        Ok(Appended {
            text: text.to_string(),
            digest,
        })
    }
}

/// The last line of the file, without its end: read from the end, so that
/// a long record is not read for the sake of one line.
fn last_line(file: &mut std::fs::File) -> io::Result<Option<String>> {
    const CHUNK: u64 = 4096;
    const LONGEST: u64 = 1 << 20;
    let size = file.seek(SeekFrom::End(0))?;
    if size == 0 {
        return Ok(None);
    }
    let text = |bytes: &[u8], which: &str| -> io::Result<String> {
        if bytes.is_empty() {
            return Err(io::Error::other(format!(
                "{which} line is empty, so the record was not left by rSandBox"
            )));
        }
        String::from_utf8(bytes.to_vec()).map_err(|_| {
            io::Error::other(format!(
                "{which} line is not text, so it is not a line of rSandBox"
            ))
        })
    };
    let mut tail: Vec<u8> = Vec::new();
    let mut at = size;
    loop {
        let from = at.saturating_sub(CHUNK);
        file.seek(SeekFrom::Start(from))?;
        let mut chunk = vec![0u8; (at - from) as usize];
        file.read_exact(&mut chunk)?;
        tail.splice(0..0, chunk);
        // Without the end of the last line, if the file ends with one.
        let body = tail.strip_suffix(b"\n").unwrap_or(&tail);
        // The last line starts after the end of the one before it.
        if let Some(end_of_the_one_before) = body.iter().rposition(|byte| *byte == b'\n') {
            return text(&body[end_of_the_one_before + 1..], "the last").map(Some);
        }
        if from == 0 {
            return text(body, "the only").map(Some);
        }
        if size - from > LONGEST {
            return Err(io::Error::other(
                "the last line is longer than any line of rSandBox",
            ));
        }
        at = from;
    }
}

/// The longest line journald takes. It ignores a longer datagram, and tells
/// the sender nothing: measured on systemd 260, which kept one of 4,094 bytes
/// and dropped one of 4,101. A line is sent whole when it is no longer than
/// this, and [`shortened`] otherwise.
pub const JOURNAL_LINE_MAX: usize = 4096 - "MESSAGE=".len() - 1;

/// The line journald gets when the whole one is too long for it: what names
/// the cell in the record, and the digest of the whole line. What made the
/// line long, the grants and the digests of the arguments, is not in it.
pub fn shortened(entry: &Entry, digest: &str) -> String {
    // A path can be as long as a line of this would be without the cut.
    let cut = |text: &str, most: usize| {
        let mut kept: String = text.chars().take(most).collect();
        if kept.len() < text.len() {
            kept.push('…');
        }
        kept
    };
    serde_json::json!({
        "schema": entry.schema,
        "cell": entry.about.cell,
        "prev": entry.prev,
        "record": digest,
        "program": cut(&entry.program, 256),
        "ended": entry.about.ended,
        "code": entry.about.code,
        "signal": entry.about.signal,
        "error": entry.about.error.as_deref().map(|error| cut(error, 512)),
        "started": entry.started,
        "ended_at": entry.ended_at,
        "key": entry.key,
        "journal": "shortened",
    })
    .to_string()
}

/// How long the sender stays after handing a line to journald. Journald
/// notes who sent a line from `/proc` when it gets round to the datagram,
/// not when it arrives: a sender that has ended by then is noted by its id
/// and its name alone, without its program or its command line. Measured on
/// systemd 260: of twelve senders that ended at once, four were noted in
/// full; of twelve that stayed a millisecond, all were.
const STAY_FOR_JOURNAL: std::time::Duration = std::time::Duration::from_millis(5);

/// Send the line to journald as one datagram, in the format it takes from
/// programs, and stay a moment, so that journald finds the sender. It notes
/// who sent it from the datagram's own credentials, and the sender's command
/// line, which nothing here can forge.
///
/// Journald says nothing back, and it keeps no line longer than
/// [`JOURNAL_LINE_MAX`], nor any beyond its rate limit: this says that the
/// datagram was handed over, and no more.
pub fn send_to_journal(line: &str) -> io::Result<()> {
    give_to_journal(line)?;
    std::thread::sleep(STAY_FOR_JOURNAL);
    Ok(())
}

/// The same, without the stay: for a line sent while its sender goes on
/// living, as each connection's is. Journald finds the sender when it gets
/// round to the datagram, and the sender is there to be found.
pub fn send_to_journal_while_alive(line: &str) -> io::Result<()> {
    give_to_journal(line)
}

/// Hand the line to journald as one datagram, in the format it takes from
/// programs.
fn give_to_journal(line: &str) -> io::Result<()> {
    let said =
        |error: io::Error| io::Error::other(format!("cannot send the line to journald: {error}"));
    if line.len() > JOURNAL_LINE_MAX {
        return Err(said(io::Error::other(
            "it is longer than the line journald takes",
        )));
    }
    if line.contains('\n') {
        return Err(said(io::Error::other(
            "it holds an end of line, which would end the message",
        )));
    }
    let mut datagram = String::with_capacity(line.len() + 9);
    datagram.push_str("MESSAGE=");
    datagram.push_str(line);
    datagram.push('\n');
    let socket = std::os::unix::net::UnixDatagram::unbound().map_err(said)?;
    socket.connect(JOURNAL).map_err(said)?;
    // A signal while journald's queue is full loses no line either.
    loop {
        match socket.send(datagram.as_bytes()) {
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            sent => return sent.map(|_| ()).map_err(said),
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    fn from_hex(text: &str) -> Vec<u8> {
        text.as_bytes()
            .chunks_exact(2)
            .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
            .collect()
    }

    #[test]
    fn the_keyed_digest_is_the_standard_one() {
        // RFC 4231, cases 2 and 6: a short key, and one longer than the block.
        let key = b"Jefe";
        assert_eq!(
            hex(&hmac(key, &[b"what do ya want for nothing?"])),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
        let long: Vec<u8> = (0xaa..=0xaa).cycle().take(131).collect();
        assert_eq!(
            hex(&hmac(
                &long,
                &[b"Test Using Larger Than Block-Size Key - Hash Key First"]
            )),
            "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54"
        );
    }

    #[test]
    fn a_digest_gives_the_same_for_the_same_and_nothing_else() {
        let key = Key(
            from_hex("0000000000000000000000000000000000000000000000000000000000000001")
                .try_into()
                .unwrap(),
        );
        let one = key.digest(ARGUMENT, b"rm -rf /");
        assert_eq!(one, key.digest(ARGUMENT, b"rm -rf /"));
        assert_ne!(one, key.digest(ARGUMENT, b"rm -rf /work"));
        assert_ne!(one, key.digest(ENVIRONMENT, b"rm -rf /"));
        let other = Key(from_hex(
            "0000000000000000000000000000000000000000000000000000000000000002",
        )
        .try_into()
        .unwrap());
        assert_ne!(one, other.digest(ARGUMENT, b"rm -rf /"));
        assert!(one.starts_with("hmac-sha256:") && is_digest(&one[12..]));
        assert_eq!(key.name().len(), 16);
    }

    #[test]
    fn a_digest_is_the_sha_256_of_the_line() {
        // FIPS 180-4: the digest of "abc".
        assert_eq!(
            digest(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert!(is_digest(&digest(b"abc")));
        assert!(!is_digest("abc"));
    }

    #[test]
    fn the_last_line_is_read_from_the_end() {
        let path = std::env::temp_dir().join(format!("rsandbox-last-{}", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let key = Key([7; 32]);
        let mut written = Vec::new();
        for _ in 0..3 {
            let mut record = Record::open(&path, None).unwrap();
            // What was written last time is what the record ends with.
            let prev = record.last().unwrap();
            assert_eq!(prev.as_deref(), written.last().map(String::as_str));
            let appended = record.append(&entry(&key, prev)).unwrap();
            written.push(appended.digest);
        }
        let text = std::fs::read_to_string(&path).unwrap();
        assert_eq!(text.lines().count(), 3);
        assert!(text.ends_with("}\n"));
        // Each line, as it stands there, digests to what the next one followed.
        let mut record = Record::open(&path, None).unwrap();
        let last = text.lines().next_back().unwrap();
        assert_eq!(
            record.last().unwrap().as_deref(),
            Some(digest(last.as_bytes()).as_str())
        );
        std::fs::remove_file(&path).unwrap();
    }

    #[test]
    fn a_file_that_is_no_record_is_left_alone() {
        let path =
            std::env::temp_dir().join(format!("rsandbox-not-a-record-{}", std::process::id()));
        let _ = std::fs::remove_file(&path);
        // No file: one is made, empty.
        can_be_written(&path).unwrap();
        assert_eq!(std::fs::metadata(&path).unwrap().len(), 0);
        // A line of rSandBox's: a record.
        let record = Record::open(&path, None).unwrap();
        record.append(&entry(&Key([3; 32]), None)).unwrap();
        can_be_written(&path).unwrap();
        // Anything else is no record, and nothing is added to it.
        std::fs::write(&path, "root:x:0:0:root:/root:/bin/bash\n").unwrap();
        let refused = can_be_written(&path).unwrap_err().to_string();
        assert!(refused.contains("it is no record"), "{refused}");
        assert_eq!(
            std::fs::read_to_string(&path).unwrap(),
            "root:x:0:0:root:/root:/bin/bash\n"
        );
        std::fs::remove_file(&path).unwrap();
    }

    #[test]
    fn what_journald_gets_is_no_longer_than_it_takes() {
        let key = Key([9; 32]);
        // A line made long by what the record keeps as digests: many values.
        let env: Vec<(String, String)> = (0..60)
            .map(|n| (format!("V{n:02}"), "v".repeat(20)))
            .collect();
        let held = Entry::new(
            &key,
            Launcher { uid: 1000, pid: 1 },
            &["/bin/sh".into(), "-c".into(), "x".repeat(2_000).into()],
            &env,
            (
                Moment {
                    unix_ns: 1,
                    monotonic_ns: 1,
                },
                Moment {
                    unix_ns: 2,
                    monotonic_ns: 2,
                },
            ),
            None,
            Line::asked("0".repeat(64), None, Vec::new(), 0, true, None, None),
        );
        let whole = held.line().unwrap();
        let digest = digest(whole.as_bytes());
        assert!(whole.len() > JOURNAL_LINE_MAX);
        let refused = send_to_journal(&whole).unwrap_err();
        assert!(
            refused
                .to_string()
                .contains("longer than the line journald takes")
        );
        // The short line fits, names the cell and the whole line's digest,
        // and holds neither a digest of an argument nor one of a value: what
        // made the line long is in the record, and named there by the digest.
        let short = shortened(&held, &digest);
        assert!(short.len() <= JOURNAL_LINE_MAX, "{}", short.len());
        let read: serde_json::Value = serde_json::from_str(&short).unwrap();
        assert_eq!(read["cell"], "0".repeat(64));
        assert_eq!(read["record"], digest);
        assert_eq!(read["program"], "/bin/sh");
        assert_eq!(read["journal"], "shortened");
        for digest in held.arguments.iter().chain(held.environment.values()) {
            assert!(!short.contains(digest));
        }
        // A whole line that fits is taken as it is.
        let fits = entry(&Key([9; 32]), None).line().unwrap();
        assert!(fits.len() <= JOURNAL_LINE_MAX);
        assert_eq!(
            send_to_journal(&fits).is_err(),
            !Path::new(JOURNAL).exists()
        );
    }

    #[test]
    fn a_key_is_made_once_and_kept() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("rsandbox-key-{}/deeper", std::process::id()));
        let _ = std::fs::remove_dir_all(dir.parent().unwrap());
        let path = dir.join("key");
        let made = Key::at(&path).unwrap();
        let again = Key::at(&path).unwrap();
        assert_eq!(made.name(), again.name());
        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(
            std::fs::metadata(&dir).unwrap().permissions().mode() & 0o777,
            0o700
        );
        // Spelled in digits, it is the same key.
        std::fs::write(&path, hex(&made.0)).unwrap();
        assert_eq!(Key::at(&path).unwrap().name(), made.name());
        std::fs::write(&path, b"neither").unwrap();
        assert!(Key::at(&path).is_err());
        std::fs::remove_dir_all(dir.parent().unwrap()).unwrap();
    }

    fn entry(key: &Key, prev: Option<String>) -> Entry {
        Entry::new(
            key,
            Launcher { uid: 1000, pid: 1 },
            &["sh".into(), "-c".into(), "echo a secret".into()],
            &[("TOKEN".to_string(), "hunter2".to_string())],
            (
                Moment {
                    unix_ns: 1,
                    monotonic_ns: 1,
                },
                Moment {
                    unix_ns: 2,
                    monotonic_ns: 2,
                },
            ),
            prev,
            Line::asked("0".repeat(64), None, Vec::new(), 0, true, None, None),
        )
    }

    #[test]
    fn the_record_holds_no_content() {
        let key = Key([9; 32]);
        let line = entry(&key, None).line().unwrap();
        for secret in ["hunter2", "echo a secret", "TOKEN"] {
            // The name of a variable is kept; what it holds is not.
            if secret != "TOKEN" {
                assert!(
                    !line.contains(secret),
                    "the record holds '{secret}': {line}"
                );
            }
        }
        assert!(line.contains("\"TOKEN\":\"hmac-sha256:"));
        assert!(line.contains("\"program\":\"sh\""));
        assert!(line.contains("\"prev\":null"));
        let read: Entry = serde_json::from_str(&line).unwrap();
        assert_eq!(read.line().unwrap(), line);
        assert_eq!(read.arguments.len(), 2);
    }
}
