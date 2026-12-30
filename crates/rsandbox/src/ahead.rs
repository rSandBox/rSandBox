// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The rSandBox Project and contributors

//! Cells that are built before they are called for.
//!
//! Most of the time a small command spends in a cell goes into building the
//! cell. The server of `rsandbox mcp` knows its grants before any call comes,
//! so it keeps launchers that have built theirs already: `rsandbox __ready`,
//! with the grants on its command line, builds a cell up to the moment the
//! command would start, and waits. The call then brings the rest of the
//! options and the command, and the command starts.
//!
//! **What a call is given does not change.** The launcher does on the call
//! all that `rsandbox run` does: it reads the options, the profile and the
//! engagement again, resolves the grants again, and asks the rules, the guard
//! against exposure and the engagement again, of what is there now. Only then
//! it looks whether the cell that waits is the one it would build. It is,
//! where everything it was built from is what it was ([`Look`]): each grant
//! the same file or directory and not another one in its place, the same
//! mounts on the host, the same sockets to close, the same options. Where
//! anything differs, or cannot be told, the cell that waits is ended with
//! nothing run in it, and one is built as ever. So a cell that was ready is
//! only ever sooner, and never another.
//!
//! **A cell runs one command.** One that was ready is no exception: its
//! launcher ends with it, and the next call gets another.
#![forbid(unsafe_code)]

use crate::cell::{self, Plan, Started};
use crate::limits::Limits;
use crate::record;
use rsandbox_sys::linux as sys;
use std::ffi::{OsStr, OsString};
use std::fs::File;
use std::io::{self, Read, Write};
use std::os::fd::{AsFd, IntoRawFd, OwnedFd};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime};

/// The descriptor a launcher that waits is called on, and answers on: first
/// the id of its cell, then the line about it.
pub const CALLED_ON: i32 = 3;
/// What a launcher answers as soon as it has heard the whole of an order, and
/// before it does anything about it. Where this never came, nothing ran, and
/// another launcher may be given the same order.
pub const TAKEN: &str = "taken";
/// The longest order that is read: more than the longest message the server
/// takes, with every option beside it.
const LONGEST_ORDER: usize = 4 << 20;
/// How long a cell that is let go of is given to end by itself.
const ENDS_WITHIN: Duration = Duration::from_millis(500);

// ---- an order --------------------------------------------------------------------------------

/// An order as it is sent: its length, then each word with a null byte after
/// it, which no word can hold. What is cut short is no order, for its length
/// says so, and nothing is run by it.
pub fn order<'a>(words: impl IntoIterator<Item = &'a OsStr>) -> io::Result<Vec<u8>> {
    let mut said = vec![0; 4];
    for word in words {
        if word.as_bytes().contains(&0) {
            return Err(io::Error::other("a word of the order holds a null byte"));
        }
        said.extend_from_slice(word.as_bytes());
        said.push(0);
    }
    let length = said.len() - 4;
    if length > LONGEST_ORDER {
        return Err(io::Error::other(format!(
            "the order is longer than {LONGEST_ORDER} bytes"
        )));
    }
    said[..4].copy_from_slice(&(length as u32).to_le_bytes());
    Ok(said)
}

/// The words of an order in what has come of it so far: `None` while more is
/// to come.
pub fn words(come: &[u8]) -> io::Result<Option<Vec<OsString>>> {
    let Some((length, words)) = come.split_first_chunk::<4>() else {
        return Ok(None);
    };
    let length = u32::from_le_bytes(*length) as usize;
    if length > LONGEST_ORDER {
        return Err(io::Error::other(format!(
            "an order says it is {length} bytes long, and {LONGEST_ORDER} is the most"
        )));
    }
    if words.len() < length {
        return Ok(None);
    }
    let Some((0, words)) = words[..length]
        .split_last()
        .map(|(last, rest)| (*last, rest))
    else {
        return if length == 0 {
            Ok(Some(Vec::new()))
        } else {
            Err(io::Error::other("an order does not end with its last word"))
        };
    };
    Ok(Some(
        words
            .split(|byte| *byte == 0)
            .map(|word| OsString::from_vec(word.to_vec()))
            .collect(),
    ))
}

/// Give an order to whoever holds the other end of `channel`, waiting until
/// all of it is taken. An error where nobody holds it: what came of the order
/// is then not whole, and is not run.
pub fn give(channel: &impl AsFd, order: &[u8]) -> io::Result<()> {
    let mut left = order;
    while !left.is_empty() {
        match sys::gate::say(channel, left, true) {
            Ok(said) => left = &left[said..],
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) => return Err(error),
        }
    }
    Ok(())
}

/// What a cell that waits is told: the directory to start in and the command.
#[derive(Debug)]
pub(crate) struct Told {
    pub(crate) cwd: PathBuf,
    pub(crate) command: Vec<OsString>,
}

/// Wait, in the cell's `init`, for what it is to run; `None` where the
/// launcher let go of the cell. A cell that is asked to stop while it waits
/// ends, and an error says so: the request was not made of the next command
/// that comes. One that is made while the command is coming is made of that
/// command, and is kept for the wait that follows, which passes it on.
pub(crate) fn hear(from: OwnedFd) -> io::Result<Option<Told>> {
    let mut from = File::from(from);
    let mut come = Vec::new();
    let mut buffer = [0u8; 4096];
    let mut signaled = false;
    loop {
        let ready = {
            let mut waits = [sys::gate::Wait::new(
                from.as_fd(),
                sys::gate::Wanted::ToRead,
            )];
            signaled |= sys::signal::wait_with(&mut waits, -1)?;
            waits[0].readable()
        };
        if !ready {
            if come.is_empty() && asked_to_stop() {
                return Err(io::Error::other(
                    "it was asked to stop before it was called for",
                ));
            }
            continue;
        }
        match from.read(&mut buffer) {
            Ok(0) => return Ok(None),
            Ok(read) => come.extend_from_slice(&buffer[..read]),
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error),
        }
        if let Some(mut words) = words(&come)? {
            if words.len() < 2 {
                return Err(io::Error::other("the cell was told of no command"));
            }
            if signaled {
                // Its mark is kept, and what wakes the next wait is not.
                sys::signal::renew()?;
            }
            let command = words.split_off(1);
            let cwd = PathBuf::from(words.swap_remove(0));
            return Ok(Some(Told { cwd, command }));
        }
    }
}

/// Whether a request to stop came in; forgets every signal that did.
fn asked_to_stop() -> bool {
    let received = sys::signal::take_all();
    sys::STOP_SIGNALS
        .iter()
        .any(|signal| received & sys::signal::bit(*signal) != 0)
}

// ---- what a cell was built from ----------------------------------------------------------------

/// One file of the host, as far as one can be told from another in the same
/// place: where it is kept, what it is and when it was made. A number of a
/// file that is gone may be given to the next; the moment it was made is not.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Kept {
    device: u64,
    number: u64,
    kind: u32,
    /// Which device it is, where it is one.
    stands_for: u64,
    made: Option<SystemTime>,
}

impl Kept {
    /// What is at `path`, a link not followed.
    fn at(path: &Path) -> io::Result<Self> {
        let held = std::fs::symlink_metadata(path)?;
        Ok(Self {
            device: held.dev(),
            number: held.ino(),
            // The type of the file; its mode is asked of the kernel each time.
            kind: held.mode() & 0o170_000,
            stands_for: held.rdev(),
            made: held.created().ok(),
        })
    }
}

/// Everything a cell is built from that its options do not say, or that they
/// say in another way than before: held against a second look, it says
/// whether a cell built at the first would be built the same at the second.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Look {
    /// Each grant: what is there, where it goes, and for what.
    grants: Vec<(PathBuf, Kept, PathBuf, bool)>,
    /// The sockets that are closed in the directories granted for reading.
    sockets: Vec<(PathBuf, Kept)>,
    /// The device files, where the cell has them: a host may lack one.
    devices: Vec<Option<Kept>>,
    /// The host's mounts that a grant is in, or that are in a grant: what is
    /// mounted under one goes into the cell with it, and how.
    mounts: Vec<Vec<u8>>,
    /// What the options come to besides.
    rest: cell::Rest,
}

impl Look {
    /// What the cell of `plan` would be built from now.
    fn at(plan: &Plan) -> io::Result<Self> {
        let grants = plan
            .grants
            .iter()
            .map(|grant| {
                Ok((
                    grant.source.clone(),
                    Kept::at(&grant.source)?,
                    grant.target.clone(),
                    grant.writable,
                ))
            })
            .collect::<io::Result<Vec<_>>>()?;
        let sockets = plan
            .sockets_on_the_host()
            .into_iter()
            .filter(|path| {
                std::fs::symlink_metadata(path).is_ok_and(|held| held.file_type().is_socket())
            })
            .map(|path| {
                let kept = Kept::at(&path)?;
                Ok((path, kept))
            })
            .collect::<io::Result<Vec<_>>>()?;
        let devices_at = plan.devices_on_the_host();
        let places: Vec<&Path> = plan
            .grants
            .iter()
            .map(|grant| grant.source.as_path())
            .chain(devices_at.iter().map(PathBuf::as_path))
            .collect();
        let devices = devices_at
            .iter()
            .map(|path| {
                std::fs::canonicalize(path)
                    .and_then(|path| Kept::at(&path))
                    .ok()
            })
            .collect();
        Ok(Self {
            grants,
            sockets,
            devices,
            mounts: mounts_about(&std::fs::read("/proc/self/mountinfo")?, &places),
            rest: plan.rest(),
        })
    }
}

/// The lines of the kernel's `table` of mounts about a mount that one of
/// `places` is in, or that is in one of them. A line that cannot be told is
/// kept: it can only have a cell built that would not have to be.
fn mounts_about(table: &[u8], places: &[&Path]) -> Vec<Vec<u8>> {
    table
        .split(|byte| *byte == b'\n')
        .filter(|line| !line.is_empty())
        .filter(|line| {
            let Some(at) = line.split(|byte| *byte == b' ').nth(4) else {
                return true;
            };
            // A space or another odd byte of the path, written as a number.
            if at.contains(&b'\\') {
                return true;
            }
            let at = Path::new(OsStr::from_bytes(at));
            if !at.is_absolute() {
                return true;
            }
            places
                .iter()
                .any(|place| place.starts_with(at) || at.starts_with(place))
        })
        .map(<[u8]>::to_vec)
        .collect()
}

// ---- a cell that waits -------------------------------------------------------------------------

/// A cell that is built, or being built, and has run nothing.
#[derive(Debug)]
pub(crate) struct Ahead {
    plan: Plan,
    limits: Limits,
    look: Look,
    /// Its processes, until they are handed on or gone.
    started: Option<Started>,
}

impl Ahead {
    /// Build the cell `id` of `grants`, for a command that is not known yet.
    /// `None` where it cannot be: the call builds one then, and says why it
    /// cannot. Whether the cell may run is not asked here. The call asks.
    fn of(grants: &[OsString], id: &str) -> Option<Self> {
        let mut spec = cell::grants(grants).ok()?;
        spec.id = id.to_string();
        let plan = Plan::resolve(&spec).ok()?;
        // Before the building: what is put in the place of a grant from here
        // on is not what was seen.
        let look = Look::at(&plan).ok()?;
        let mut ahead = Self {
            plan,
            limits: spec.limits,
            look,
            started: None,
        };
        ahead.started = Some(cell::begin(&mut ahead.plan, spec.limits, cell::Order::Later).ok()?);
        Some(ahead)
    }

    /// Give the cell its command, where it is the cell that `plan` would be
    /// built into now; what it holds outside itself is the plan's from then
    /// on. `None` where it is not, or cannot be told: it is ended then, and
    /// nothing ran in it.
    pub(crate) fn serve(
        mut self,
        plan: &mut Plan,
        limits: Limits,
        command: &[OsString],
    ) -> Option<Started> {
        let stage = self.started.as_ref()?.stage;
        match sys::ended(stage) {
            Ok(None) => {}
            // It could not be built, or something ended it. It is no more to
            // be waited for, and its number may be another's by now.
            _ => {
                self.let_go(false);
                return None;
            }
        }
        if limits != self.limits || Look::at(plan).ok()? != self.look {
            return None;
        }
        let order = order(
            std::iter::once(plan.cwd().as_os_str()).chain(command.iter().map(OsString::as_os_str)),
        )
        .ok()?;
        // All of it at once, or not at all: a launcher that waited here would
        // hear no request to stop. An order that does not fit finds a cell
        // built for it.
        let tells = self.started.as_ref()?.tells.as_ref()?;
        if sys::gate::say(tells, &order, false).ok()? != order.len() {
            return None;
        }
        plan.take_the_place_of(&mut self.plan);
        self.started.take()
    }

    /// Let go of the cell: its processes are ended, where they are still
    /// `there`, and what it had outside itself is removed.
    fn let_go(&mut self, there: bool) {
        let Some(mut started) = self.started.take() else {
            return;
        };
        if there {
            // Nobody will tell it a command: its first process ends, and the
            // stage once that has. A cell that does not end so is made to,
            // and may then be a moment longer in ending than this process.
            started.tells = None;
            let began = Instant::now();
            let mut asked = false;
            // Slept, and not waited for by the signals: a request to stop
            // that comes now is for the wait of the cell built next.
            while matches!(sys::ended(started.stage), Ok(None)) {
                if !asked && began.elapsed() > ENDS_WITHIN {
                    asked = true;
                    let _ = sys::signal::send_to(started.stage, sys::SIGKILL);
                }
                std::thread::sleep(Duration::from_micros(100));
            }
        }
        self.plan.clear_up();
        started.forget();
    }
}

impl Drop for Ahead {
    fn drop(&mut self) {
        self.let_go(true);
    }
}

/// What a launcher that waited brings to the call.
#[derive(Debug)]
pub struct Ready {
    /// The id of its cell, whichever cell that comes to be.
    pub(crate) id: String,
    pub(crate) ahead: Option<Ahead>,
}

/// `rsandbox __ready GRANTS...`: build a cell of these grants, wait to be
/// called on [`CALLED_ON`], and give back the arguments of the call, as
/// `rsandbox run` takes them, with the cell. `None` where no call comes: the
/// server went, or let go of this launcher, or it was asked to stop.
///
/// `rsandbox __called GRANTS...` is not `early`: the call is on its way, and
/// the cell is built for it, as `rsandbox run` builds one.
pub fn called_for(grants: &[OsString], early: bool) -> io::Result<Option<(Vec<OsString>, Ready)>> {
    // As the launcher does first of all, and here before a long wait.
    let _ = sys::hide_command_line(b"rsandbox run");
    let mut channel = File::from(sys::own_descriptor(CALLED_ON)?);
    let id = record::new_id()?;
    // So that the server knows whose the cell was, should this process be
    // killed and leave no line.
    channel.write_all(format!("{id}\n").as_bytes())?;
    // From here to the end of the cell a request to stop is heard and not
    // died of: what the cell has outside itself is removed first.
    let caught = sys::signal::catch(&sys::SUPERVISOR_SIGNALS)?;
    sys::signal::unblock(&sys::SUPERVISOR_SIGNALS)?;
    let ahead = if early { Ahead::of(grants, &id) } else { None };
    let order = wait_for_order(&mut channel);
    // Where a cell waits, the signals stay caught for it.
    let ahead = match ahead {
        Some(mut ahead) => {
            if let Some(started) = &mut ahead.started {
                started.restores(caught);
            }
            Some(ahead)
        }
        None => {
            sys::signal::restore(&caught);
            None
        }
    };
    let Some(order) = order? else {
        return Ok(None);
    };
    // From here on the call is this launcher's, and no other gets it. If the
    // server cannot be told that, it is gone, and nothing is to be run.
    give(&channel, format!("{TAKEN}\n").as_bytes())?;
    // The line about the cell is written to it by its number.
    let _ = channel.into_raw_fd();
    let mut args = grants.to_vec();
    args.extend(order);
    Ok(Some((args, Ready { id, ahead })))
}

/// Wait for an order, or for a request to stop.
fn wait_for_order(channel: &mut File) -> io::Result<Option<Vec<OsString>>> {
    let mut come = Vec::new();
    let mut buffer = [0u8; 4096];
    if asked_to_stop() {
        return Ok(None);
    }
    loop {
        let (signaled, ready) = {
            let mut waits = [sys::gate::Wait::new(
                channel.as_fd(),
                sys::gate::Wanted::ToRead,
            )];
            let signaled = sys::signal::wait_with(&mut waits, -1)?;
            (signaled, waits[0].readable())
        };
        // The end of a cell that waits is seen when it is called for.
        if signaled && asked_to_stop() {
            return Ok(None);
        }
        if !ready {
            continue;
        }
        match channel.read(&mut buffer) {
            Ok(0) => return Ok(None),
            Ok(read) => come.extend_from_slice(&buffer[..read]),
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            // The server went without a word.
            Err(error) if error.kind() == io::ErrorKind::ConnectionReset => return Ok(None),
            Err(error) => return Err(error),
        }
        if let Some(words) = words(&come)? {
            return Ok(Some(words));
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn of(words: &[&str]) -> Vec<u8> {
        order(words.iter().map(|word| OsStr::new(*word))).unwrap()
    }

    #[test]
    fn an_order_comes_as_it_was_given_and_only_whole() {
        for given in [
            &["/work", "sh", "-c", "echo 'a b'\n"][..],
            &["one"],
            &["", "an empty word, before and after", ""],
            &[""],
            &[],
        ] {
            let said = of(given);
            let come = words(&said).unwrap().unwrap();
            assert_eq!(come, given, "{given:?}");
            for cut in 0..said.len() {
                assert!(words(&said[..cut]).unwrap().is_none(), "{given:?}, {cut}");
            }
        }
        // Not UTF-8, as a path of the host may be.
        let odd = OsStr::from_bytes(b"/tmp/\xff\xfe");
        let said = order([odd]).unwrap();
        assert_eq!(words(&said).unwrap().unwrap(), [odd]);
    }

    #[test]
    fn what_is_no_order_is_refused() {
        assert!(order([OsStr::from_bytes(b"a\0b")]).is_err());
        let long = "x".repeat(LONGEST_ORDER);
        assert!(order([OsStr::new(&long)]).is_err());
        assert!(words(&u32::MAX.to_le_bytes()).is_err());
        assert!(words(&[2, 0, 0, 0, b'a', b'b']).is_err());
    }

    #[test]
    fn a_cell_hears_its_command_or_that_there_is_none() {
        // As the cell's first process does before it waits.
        sys::signal::renew().unwrap();
        let (tells, hears) = sys::gate::pair().unwrap();
        give(&tells, &of(&["/work", "true", "x"])).unwrap();
        let told = hear(hears).unwrap().unwrap();
        assert_eq!(told.cwd, Path::new("/work"));
        assert_eq!(told.command, ["true", "x"]);
        // Let go of, before a word and within one.
        for said in [&[][..], &of(&["/work", "true"])[..7]] {
            let (tells, hears) = sys::gate::pair().unwrap();
            give(&tells, said).unwrap();
            drop(tells);
            assert!(hear(hears).unwrap().is_none());
        }
        let (tells, hears) = sys::gate::pair().unwrap();
        give(&tells, &of(&["/work"])).unwrap();
        assert!(hear(hears).is_err());
    }

    #[test]
    fn nobody_at_the_other_end_is_an_error_and_not_the_end_of_this_process() {
        let (tells, hears) = sys::gate::pair().unwrap();
        drop(hears);
        // The program lets a write to nobody end it. This one does not.
        let error = give(&tells, &of(&["true"])).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::BrokenPipe);
    }

    #[test]
    fn only_the_mounts_about_a_grant_are_looked_at() {
        let table = b"82 67 8:48 / / rw - ext4 /dev/sdd rw\n\
            90 82 0:40 / /home rw - ext4 /dev/sde rw\n\
            91 90 0:41 / /home/a/work/sub rw - tmpfs none rw\n\
            92 82 0:42 / /homework rw - tmpfs none rw\n\
            93 82 0:43 / /mnt/a\\040b rw - tmpfs none rw\n\
            94 82 0:44 / /var/lib/docker/overlay2/x/merged rw - overlay none rw\n\
            what the kernel does not write\n";
        let kept = |places: &[&str]| -> Vec<String> {
            let places: Vec<&Path> = places.iter().map(Path::new).collect();
            mounts_about(table, &places)
                .iter()
                .map(|line| {
                    String::from_utf8_lossy(line)
                        .split(' ')
                        .next()
                        .unwrap()
                        .into()
                })
                .collect()
        };
        // The mounts it is in, the one in it, and those that cannot be told.
        assert_eq!(kept(&["/home/a/work"]), ["82", "90", "91", "93", "what"]);
        assert_eq!(kept(&["/usr"]), ["82", "93", "what"]);
        assert_eq!(kept(&["/usr", "/var"]), ["82", "93", "94", "what"]);
        assert_eq!(kept(&["/"]).len(), 7);
    }

    #[test]
    fn another_file_in_the_same_place_is_another() {
        let dir = std::env::temp_dir().join(format!("rsandbox-ahead-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("work")).unwrap();
        let work = dir.join("work");
        let first = Kept::at(&work).unwrap();
        // What is in a directory changes, and it is the same one.
        std::fs::write(work.join("file"), "x").unwrap();
        assert_eq!(Kept::at(&work).unwrap(), first);
        std::fs::rename(&work, dir.join("old")).unwrap();
        std::fs::create_dir(&work).unwrap();
        assert_ne!(Kept::at(&work).unwrap(), first);
        // A link in its place is not followed to where it was.
        std::fs::remove_dir(&work).unwrap();
        std::os::unix::fs::symlink(dir.join("old"), &work).unwrap();
        assert_ne!(Kept::at(&work).unwrap(), first);
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
