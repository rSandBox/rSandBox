// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The rSandBox Project and contributors

//! Rules of engagement: a file that states what a person authorized, and
//! that every cell of the work is held to.
//!
//! `rsandbox run --engagement FILE` reads who authorized the work, from when
//! and until when, which targets are in scope and which are not. An
//! engagement grants nothing: what a cell may reach is still what `--reach`
//! gives it, and the engagement takes away from that. It is held in two
//! places:
//!
//! * **Before anything runs** the cell is read against it. One started
//!   outside its time, one that reaches the network by any way but the gate,
//!   one with a `--reach` that the scope does not hold whole, and one that
//!   could change the file itself are refused: nothing runs, and `--approve`
//!   does not change that.
//! * **At each connection** the gate asks it again: what is out of scope
//!   inside a wider `--reach`, and the address a name resolved to.
//!
//! **A name is held to addresses.** Whoever holds a domain can point it at
//! anyone's machine, on purpose or because they moved, and an authorization
//! to test the one is none to test the other. So a name in scope reaches only
//! an address that the engagement knows: one pinned in the file for a name
//! that the same target covers, or one in a range that is in scope. The name
//! is still looked up each time, and only an address that is both pinned and
//! current is connected to: an address the name has left may be a stranger's
//! by now.
//!
//! **What it is not.** The file says that someone authorized the work; that
//! they did is for whoever starts the cell to know. The record holds the
//! file's SHA-256, so that which file a cell was held to can be shown after.

use crate::cell::{Plan, Spec};
use crate::gate::{self, Name, Place, Rule};
use crate::sign;
use rsandbox_sys::linux as sys;
use serde::{Deserialize, Serialize};
use std::ffi::OsString;
use std::io::{self, Read};
use std::net::IpAddr;
use std::path::{Component, Path, PathBuf};
use std::process::ExitCode;

/// The longest file that is read as an engagement.
const LONGEST: u64 = 1 << 20;

/// The longest a line of text in it may be, in characters: it is shown to
/// people, and kept in every line of the record.
const LONGEST_TEXT: usize = 200;

/// An engagement as its file holds it. A field that is not named here makes
/// the file no engagement: `out_of_scop` would otherwise exclude nothing,
/// quietly.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct File {
    /// What the work is called.
    pub engagement: String,
    /// Who authorized it: a person, and for whom they speak.
    pub authorized_by: String,
    /// The document that says so, as a contract or a ticket names itself.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reference: Option<String>,
    /// When it begins, as `2026-12-20T08:00:00Z`; at once where left out.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub not_before: Option<String>,
    /// When it ends. There is no engagement without an end.
    pub not_after: String,
    /// What may be reached: a domain, with everything under it; an address;
    /// or a range; each with `:PORTS` after it, or every port.
    pub in_scope: Vec<String>,
    /// What may not be, inside what may.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub out_of_scope: Vec<String>,
    /// The addresses of the names in scope.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub pins: Vec<Pin>,
}

/// One name, and the addresses it had when the engagement was agreed. A list
/// of these rather than a map: a map of JSON may name a key twice, and which
/// of the two counts depends on who reads it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Pin {
    pub name: String,
    pub addresses: Vec<String>,
}

/// Where a target is.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Where {
    /// A domain, with everything under it.
    Name(Name),
    /// A range of addresses. One of the sixth version that carries the fourth
    /// is kept as the range of the fourth it carries.
    Net(IpAddr, u8),
}

/// One target, in scope or out of it.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Target {
    place: Where,
    /// The ports, from the first to the last of each range; every port where
    /// there are none.
    ports: Vec<(u16, u16)>,
}

impl Target {
    /// Read a target. A target without a port is one on every port, and not
    /// on the two of the web as with `--reach`: `billing.example.com` out of
    /// scope is out of it on 8443 too.
    fn parse(text: &str) -> Result<Self, String> {
        let refused = |why: &str| Err(format!("'{text}' is no target: {why}"));
        if text.contains("://") {
            return refused("name the host alone, without what is before :// and without a path");
        }
        if text.starts_with("*.") {
            return refused("a domain is itself and everything under it, so leave out *.");
        }
        let (place, ports) = split_ports(text)?;
        let ports = match ports {
            None => Vec::new(),
            Some(list) => crate::cell::port_ranges(list, &format!("'{text}'"))?,
        };
        // Read by the reader of `--reach`, so that a place is spelled the
        // same way in both and means the same.
        let rule = Rule::parse(place).map_err(|why| {
            let why = why.split_once("': ").map_or(why.as_str(), |(_, why)| why);
            format!("'{text}' is no target: {why}")
        })?;
        let place = match rule {
            Rule::Name { name, .. } => Where::Name(name),
            Rule::Net {
                address, prefix, ..
            } => {
                // Wider than the space that carries it, the range would be one
                // of the sixth version, and would not hold the address it is
                // written with: out of scope, it would keep nobody out of it.
                if let Some(four) = gate::carried(address).filter(|_| prefix < 96) {
                    return refused(&format!(
                        "it is written with {four}, an address of the fourth version, and the \
                         range is wider than all of them: name the range by the address of the \
                         fourth version alone, as 10.0.0.0/8, or give a prefix of 96 or more"
                    ));
                }
                let (net, prefix) = undisguised(address, prefix);
                Where::Net(net, prefix)
            }
        };
        Ok(Self { place, ports })
    }

    fn holds_port(&self, port: u16) -> bool {
        self.ports.is_empty()
            || self
                .ports
                .iter()
                .any(|(first, last)| (*first..=*last).contains(&port))
    }

    /// Whether the target is `name`, or a domain it is under.
    fn covers(&self, name: &Name) -> bool {
        matches!(&self.place, Where::Name(of) if of.covers(name))
    }

    /// Whether the target's range names `address`, in whatever form it is
    /// written.
    fn names(&self, address: IpAddr) -> bool {
        matches!(&self.place, Where::Net(net, prefix) if gate::range_names(*net, *prefix, address))
    }

    /// Whether the target holds all of what a rule of `--reach` names.
    fn holds(&self, rule: &Rule) -> bool {
        match (&self.place, rule) {
            (Where::Name(of), Rule::Name { name, .. }) => of.covers(name),
            (
                Where::Net(net, prefix),
                Rule::Net {
                    address,
                    prefix: inner,
                    ..
                },
            ) => {
                let (address, inner) = undisguised(*address, *inner);
                *prefix <= inner && gate::in_range(*net, *prefix, address)
            }
            _ => false,
        }
    }
}

/// The place of a target and the list of ports after it, where it has one.
/// An address of the sixth version has colons of its own, and takes ports
/// only in brackets.
fn split_ports(text: &str) -> Result<(&str, Option<&str>), String> {
    if text.starts_with('[') {
        let Some(end) = text.find(']') else {
            return Err(format!(
                "'{text}' is no target: an address in brackets ends with ]"
            ));
        };
        let (place, after) = text.split_at(end + 1);
        return match after.strip_prefix(':') {
            Some(ports) => Ok((place, Some(ports))),
            None if after.is_empty() => Ok((place, None)),
            None => Err(format!(
                "'{text}' is no target: after ] come ports after a colon, as \
                 [2001:db8::/32]:443; a prefix goes inside the brackets"
            )),
        };
    }
    match text.split_once(':') {
        Some((place, ports)) if !ports.contains(':') => Ok((place, Some(ports))),
        _ => Ok((text, None)),
    }
}

/// A range of the sixth version written inside the space that carries the
/// fourth, mapped or under the prefix of NAT64, as the range of the fourth it
/// carries; any other as it is. Both spaces begin after 96 bits.
fn undisguised(net: IpAddr, prefix: u8) -> (IpAddr, u8) {
    match gate::carried(net) {
        Some(four) if prefix >= 96 => (four, prefix - 96),
        _ => (net, prefix),
    }
}

/// An engagement, read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Engagement {
    /// Where it was read from.
    path: PathBuf,
    /// The SHA-256 of the file, as `sha256sum` says it.
    digest: String,
    /// The key it is signed with, where one was asked for.
    signed_by: Option<String>,
    /// The file as it was written.
    file: File,
    /// The first second of it, and the first second after it.
    begins: u64,
    ends: u64,
    within: Vec<Target>,
    without: Vec<Target>,
    pins: Vec<(Name, Vec<IpAddr>)>,
}

/// An engagement as `rsandbox plan` and the line about a cell name it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Stated {
    /// What the work is called.
    pub name: String,
    /// Who authorized it, as the file says.
    pub authorized_by: String,
    /// The document that says so.
    pub reference: Option<String>,
    /// When it ends.
    pub not_after: String,
    /// The SHA-256 of the file.
    pub digest: String,
    /// The key whose signature the file was checked to have, by its name.
    /// `None` where no key was asked for: nothing is said of a signature that
    /// was not checked.
    pub signed_by: Option<String>,
}

/// The bytes of the file at `path`, up to one more than `longest`.
fn bytes_of(path: &Path, longest: u64) -> Result<Vec<u8>, String> {
    let mut bytes = Vec::new();
    std::fs::File::open(path)
        .and_then(|file| file.take(longest + 1).read_to_end(&mut bytes))
        .map_err(|error| format!("cannot be read: {error}"))?;
    Ok(bytes)
}

/// Read the engagement in the file at `path`. With `key`, a file with a
/// public key, it has to be signed with that key, by a signature beside it.
pub fn load(path: &Path, key: Option<&Path>) -> Result<Engagement, String> {
    let said = |why: String| format!("the engagement '{}': {why}", path.display());
    let bytes = bytes_of(path, LONGEST).map_err(said)?;
    let mut engagement = read(&bytes, path).map_err(said)?;
    if let Some(key) = key {
        let key = sign::Public::read(key)?;
        // What was read is what the signature is held against.
        signed(&bytes, path, &key).map_err(said)?;
        engagement.signed_by = Some(key.id().to_string());
    }
    Ok(engagement)
}

/// Whether the engagement with these `bytes`, read from `path`, has a
/// signature by `key` in the file beside it.
fn signed(bytes: &[u8], path: &Path, key: &sign::Public) -> Result<(), String> {
    let mut beside = path.as_os_str().to_os_string();
    beside.push(".sig");
    let beside = PathBuf::from(beside);
    let said = |why: String| format!("its signature '{}': {why}", beside.display());
    // The file is in it once more, a third longer.
    let longest = LONGEST * 2;
    let envelope = bytes_of(&beside, longest).map_err(said)?;
    if envelope.len() as u64 > longest {
        return Err(said("it is longer than one can be".to_string()));
    }
    let envelope =
        std::str::from_utf8(&envelope).map_err(|_| said("it is not text".to_string()))?;
    sign::holds(envelope, key, sign::ENGAGEMENT, bytes).map_err(said)
}

/// The engagement in the `bytes` of a file. What is digested is what is read:
/// the file is not opened a second time.
pub fn read(bytes: &[u8], path: &Path) -> Result<Engagement, String> {
    if bytes.len() as u64 > LONGEST {
        return Err("it is longer than a megabyte".to_string());
    }
    let file: File = serde_json::from_slice(bytes)
        .map_err(|error| format!("it is not one rSandBox can read: {error}"))?;
    for (field, text) in [
        ("engagement", Some(&file.engagement)),
        ("authorized_by", Some(&file.authorized_by)),
        ("reference", file.reference.as_ref()),
    ] {
        if let Some(text) = text {
            shown(text).map_err(|why| format!("in '{field}': {why}"))?;
        }
    }
    let begins = match &file.not_before {
        None => 0,
        Some(text) => moment(text).map_err(|why| format!("in 'not_before': {why}"))?,
    };
    let ends = moment(&file.not_after).map_err(|why| format!("in 'not_after': {why}"))?;
    if ends <= begins {
        return Err("it ends before it begins".to_string());
    }
    let targets = |field: &str, items: &[String]| {
        items
            .iter()
            .map(|item| Target::parse(item).map_err(|why| format!("in '{field}': {why}")))
            .collect::<Result<Vec<_>, _>>()
    };
    let within = targets("in_scope", &file.in_scope)?;
    let without = targets("out_of_scope", &file.out_of_scope)?;
    let mut pins: Vec<(Name, Vec<IpAddr>)> = Vec::with_capacity(file.pins.len());
    let mut seen = std::collections::HashSet::new();
    for pin in &file.pins {
        let said = |why: String| format!("in 'pins': {why}");
        let name = Name::parse(&pin.name).map_err(said)?;
        if !seen.insert(name.clone()) {
            return Err(said(format!("'{name}' is pinned twice")));
        }
        if !within.iter().any(|target| target.covers(&name)) {
            return Err(said(format!(
                "'{name}' is under no name in scope, so nothing may be reached by it"
            )));
        }
        if pin.addresses.is_empty() {
            return Err(said(format!("'{name}' is pinned to no address")));
        }
        let addresses = pin
            .addresses
            .iter()
            .map(|text| {
                text.parse::<IpAddr>().map_err(|_| {
                    said(format!(
                        "'{text}', of '{name}', is not one address; a range goes in 'in_scope'"
                    ))
                })
            })
            .collect::<Result<Vec<_>, _>>()?;
        pins.push((name, addresses));
    }
    Ok(Engagement {
        path: path.to_path_buf(),
        digest: crate::record::digest(bytes),
        signed_by: None,
        file,
        begins,
        ends,
        within,
        without,
        pins,
    })
}

/// Whether `text` is fit to be shown to the person who has to decide on it:
/// there is some, on one line, and it reads as it is written.
fn shown(text: &str) -> Result<(), String> {
    if text.trim().is_empty() {
        return Err("it says nothing".to_string());
    }
    if text.chars().count() > LONGEST_TEXT {
        return Err(format!("it is longer than {LONGEST_TEXT} characters"));
    }
    // A control character can rewrite the line it is printed on, and a mark
    // of direction can have it read from the other end.
    let hidden = |c: char| {
        c.is_control()
            || matches!(c, '\u{200e}' | '\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
    };
    if text.chars().any(hidden) {
        return Err(
            "it holds a character that is not shown: a control character, or a mark of \
             direction"
                .to_string(),
        );
    }
    Ok(())
}

/// A moment as `2027-01-15T18:00:00Z`, in seconds since 1970. One spelling,
/// and in UTC: two people in two places read the same end in it.
fn moment(text: &str) -> Result<u64, String> {
    let refused = || {
        format!("a moment is written as 2027-01-15T18:00:00Z, in UTC, from 1970 on, not '{text}'")
    };
    let bytes = text.as_bytes();
    let shape = b"0000-00-00T00:00:00Z";
    let spelled = bytes.len() == shape.len()
        && bytes.iter().zip(shape).all(|(byte, wanted)| {
            if *wanted == b'0' {
                byte.is_ascii_digit()
            } else {
                byte == wanted
            }
        });
    if !spelled {
        return Err(refused());
    }
    let number = |from: usize, to: usize| {
        bytes[from..to]
            .iter()
            .fold(0u64, |number, digit| number * 10 + u64::from(digit - b'0'))
    };
    let (year, month, day) = (number(0, 4), number(5, 7), number(8, 10));
    let (hour, minute, second) = (number(11, 13), number(14, 16), number(17, 19));
    let leap = |year: u64| year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    let days_of = |month: u64| match month {
        2 => 28 + u64::from(leap(year)),
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    };
    if year < 1970
        || !(1..=12).contains(&month)
        || !(1..=days_of(month)).contains(&day)
        || hour > 23
        || minute > 59
        || second > 59
    {
        return Err(refused());
    }
    let days = (1970..year)
        .map(|year| 365 + u64::from(leap(year)))
        .sum::<u64>()
        + (1..month).map(days_of).sum::<u64>()
        + day
        - 1;
    Ok(((days * 24 + hour) * 60 + minute) * 60 + second)
}

/// The wall clock, in nanoseconds since 1970. It cannot fail to be read on
/// Linux; if it did, every engagement would be over.
fn wall() -> u64 {
    sys::realtime_ns().unwrap_or(u64::MAX)
}

impl Engagement {
    /// How the engagement is named in a plan, in a record and to a client.
    pub fn stated(&self) -> Stated {
        Stated {
            name: self.file.engagement.clone(),
            authorized_by: self.file.authorized_by.clone(),
            reference: self.file.reference.clone(),
            not_after: self.file.not_after.clone(),
            digest: self.digest.clone(),
            signed_by: self.signed_by.clone(),
        }
    }

    /// Why nothing is done under it at `now`, in nanoseconds since 1970:
    /// it has not begun, or it is over.
    fn closed_at(&self, now: u64) -> Option<String> {
        let seconds = now / 1_000_000_000;
        if seconds < self.begins {
            let begins = self.file.not_before.as_deref().unwrap_or_default();
            return Some(format!("begins at {begins}, and it is not that time yet"));
        }
        (seconds >= self.ends).then(|| format!("ended at {}", self.file.not_after))
    }

    /// Why the gate carries nothing more, once it is over.
    pub fn over(&self) -> Option<String> {
        self.closed_at(wall())
            .map(|why| format!("the engagement {why}"))
    }

    /// The longest a cell started now may live, in seconds: until the end of
    /// the engagement, or until the limit it was given where that is sooner.
    /// Counted from the next whole second, so that the cell is asked to stop
    /// before the end and not after it.
    /// One that is not open leaves the limit as it was: nothing runs under it.
    pub fn time_limit(&self, asked: Option<u32>) -> Option<u32> {
        let now = wall();
        if self.closed_at(now).is_some() {
            return asked;
        }
        let left = self.ends.saturating_sub(now / 1_000_000_000 + 1);
        let left = u32::try_from(left).unwrap_or(u32::MAX).max(1);
        Some(asked.map_or(left, |asked| asked.min(left)))
    }

    /// Why a cell is not built under this engagement, as a sentence that
    /// goes on from "nothing ran."; `None` where it is inside.
    pub(crate) fn refuses(&self, spec: &Spec, plan: &Plan) -> Option<String> {
        if let Some(why) = self.closed_at(wall()) {
            return Some(format!("The engagement '{}' {why}", self.file.engagement));
        }
        self.outside(spec, plan).map(|why| {
            format!(
                "The cell is outside the engagement '{}': {why}",
                self.file.engagement
            )
        })
    }

    fn outside(&self, spec: &Spec, plan: &Plan) -> Option<String> {
        if spec.network.is_some() {
            return Some(
                "--net, --listen and --udp grant a port at every address, and an engagement \
                 names the addresses. Name the targets to --reach"
                    .to_string(),
            );
        }
        if let Some(rules) = &spec.reach {
            if let Some(why) = rules.each().find_map(|rule| self.holds_not(rule)) {
                return Some(why);
            }
        }
        let writable = plan
            .grants
            .iter()
            .filter(|grant| grant.writable)
            .map(|grant| grant.source.as_path());
        self.changed_through(writable)
    }

    /// Why a rule of `--reach` is not held whole by the scope; `None` where
    /// it is. What is out of scope inside it is left to the gate, connection
    /// by connection.
    pub fn holds_not(&self, rule: &Rule) -> Option<String> {
        for port in rule.ports() {
            let of_it = |targets: &[Target]| {
                targets
                    .iter()
                    .any(|target| target.holds_port(*port) && target.holds(rule))
            };
            let place = rule.place();
            if of_it(&self.without) {
                return Some(format!("it puts {place} on port {port} out of scope"));
            }
            if !of_it(&self.within) {
                return Some(format!(
                    "--reach {} needs {place} on port {port}, and nothing in scope holds all \
                     of that",
                    rule.said()
                ));
            }
            if let Rule::Name { name, .. } = rule {
                let a_range = self.within.iter().any(|target| {
                    matches!(target.place, Where::Net(..)) && target.holds_port(*port)
                });
                if !a_range && self.pinned_for(name, *port).next().is_none() {
                    return Some(format!(
                        "it knows no address of {place}, so none could be reached by that name. \
                         Pin what it resolves to: rsandbox engagement pin FILE"
                    ));
                }
            }
        }
        None
    }

    /// The addresses pinned for a name that is asked for on `port`: those of
    /// every name under a target in scope that covers this one on that port.
    /// A name found under one in scope reaches the machines known for it.
    fn pinned_for<'a>(&'a self, name: &'a Name, port: u16) -> impl Iterator<Item = IpAddr> + 'a {
        self.within
            .iter()
            .filter(move |target| target.holds_port(port) && target.covers(name))
            .flat_map(|target| {
                self.pins
                    .iter()
                    .filter(|(pinned, _)| target.covers(pinned))
                    .flat_map(|(_, addresses)| addresses.iter().copied())
            })
    }

    /// Why the cell could change what it is held to: the file, or a name on
    /// the way to it, lies in a place granted for writing. The next cell
    /// would read what this one wrote.
    fn changed_through<'a>(&self, writable: impl Iterator<Item = &'a Path>) -> Option<String> {
        let mut writable = writable.peekable();
        writable.peek()?;
        let names = match names_on_the_way(&self.path) {
            Ok(names) => names,
            Err(error) => {
                return Some(format!(
                    "whether the cell could change '{}' cannot be told: {error}",
                    self.path.display()
                ));
            }
        };
        writable
            .find(|granted| names.iter().any(|name| name.starts_with(granted)))
            .map(|granted| {
                format!(
                    "the cell could change the file that says it ('{}') through '{}', which is \
                     granted for writing. Keep the file out of there",
                    self.path.display(),
                    granted.display()
                )
            })
    }

    /// Whether the gate may go on with what a cell asked for: `Err` says why
    /// not. A name is asked about before it is looked up, and
    /// [`Engagement::takes`] is asked about what it resolved to.
    pub fn allows(&self, place: &Place, port: u16) -> Result<(), String> {
        if let Some(why) = self.over() {
            return Err(why);
        }
        let of_it = |targets: &[Target]| {
            targets.iter().any(|target| {
                target.holds_port(port)
                    && match place {
                        Place::Name(name) => target.covers(name),
                        Place::Address(address) => target.names(*address),
                    }
            })
        };
        if of_it(&self.without) {
            Err("the engagement puts it out of scope".to_string())
        } else if of_it(&self.within) {
            Ok(())
        } else {
            Err("it is not in the scope of the engagement".to_string())
        }
    }

    /// Whether `address`, which `name` in scope resolved to, may be connected
    /// to on `port`: it is pinned for the name or its range is in scope, and
    /// it is not out of scope.
    pub fn takes(&self, name: &Name, address: IpAddr, port: u16) -> bool {
        let names = |targets: &[Target]| {
            targets
                .iter()
                .any(|target| target.holds_port(port) && target.names(address))
        };
        !names(&self.without)
            && (names(&self.within)
                || self
                    .pinned_for(name, port)
                    .any(|pinned| the_same(pinned, address)))
    }

    /// The names in scope that no address is pinned under.
    fn unpinned(&self) -> Vec<&Name> {
        self.within
            .iter()
            .filter_map(|target| match &target.place {
                Where::Name(name) if !self.pins.iter().any(|(pinned, _)| name.covers(pinned)) => {
                    Some(name)
                }
                _ => None,
            })
            .collect()
    }
}

/// Whether two addresses are of one machine: the same, or one of them in the
/// form that carries the other.
fn the_same(one: IpAddr, other: IpAddr) -> bool {
    let bare = |address| gate::carried(address).unwrap_or(address);
    bare(one) == bare(other)
}

/// Every name that is looked up on the way to `path`, each in the directory
/// it is really in: the name of each link too, and those on the way to where
/// it leads. Whoever can change one of them decides what is found at `path`.
fn names_on_the_way(path: &Path) -> io::Result<Vec<PathBuf>> {
    fn put(path: &Path, ahead: &mut Vec<OsString>) {
        ahead.extend(
            path.components()
                .rev()
                .filter(|part| matches!(part, Component::Normal(_) | Component::ParentDir))
                .map(|part| part.as_os_str().to_os_string()),
        );
    }
    let mut ahead = Vec::new();
    put(&std::path::absolute(path)?, &mut ahead);
    let mut at = PathBuf::from("/");
    let mut names = Vec::new();
    let mut links = 0;
    while let Some(name) = ahead.pop() {
        if name == ".." {
            at.pop();
            continue;
        }
        let here = at.join(&name);
        names.push(here.clone());
        if !std::fs::symlink_metadata(&here)?.file_type().is_symlink() {
            at = here;
            continue;
        }
        // As many as the kernel follows before it gives up.
        links += 1;
        if links > 40 {
            return Err(io::Error::other("too many links on the way to it"));
        }
        let leads = std::fs::read_link(&here)?;
        if leads.is_absolute() {
            at = PathBuf::from("/");
        }
        put(&leads, &mut ahead);
    }
    Ok(names)
}

/// What `rsandbox engagement check` answers.
#[derive(Debug, Serialize)]
struct Checked<'a> {
    /// `open`, `not-yet` or `over`.
    state: &'static str,
    digest: &'a str,
    signed_by: Option<&'a str>,
    #[serde(flatten)]
    file: &'a File,
    /// The names in scope that no address is known for: without a range that
    /// holds what they resolve to, nothing is reached by them.
    unpinned: Vec<String>,
}

/// `rsandbox engagement check FILE [--engagement-key FILE]`, `rsandbox
/// engagement pin FILE [NAME...]` and `rsandbox engagement sign FILE
/// [--sign-key FILE]`.
pub fn show(args: &[OsString]) -> ExitCode {
    let usage = |message: &str| {
        eprintln!("rsandbox engagement: {message}\n\n{}", crate::usage::USAGE);
        ExitCode::from(2)
    };
    let (Some(verb), Some(path)) = (args.first().and_then(|verb| verb.to_str()), args.get(1))
    else {
        return usage(
            "say what to do and with which file: check FILE, pin FILE [NAME...], or sign FILE",
        );
    };
    let option = match verb {
        "check" => "--engagement-key",
        "sign" => "--sign-key",
        "pin" => "",
        _ => return usage(&format!("'{verb}' is neither check, pin nor sign")),
    };
    let key = match &args[2..] {
        _ if verb == "pin" => None,
        [] => None,
        [given, key] if given == option && !key.is_empty() => Some(Path::new(key)),
        _ => return usage(&format!("{verb} takes one file, and {option} with a key")),
    };
    if verb == "sign" {
        return put_a_name_to(Path::new(path), key);
    }
    let engagement = match load(Path::new(path), key) {
        Ok(engagement) => engagement,
        Err(why) => {
            eprintln!("rsandbox engagement: {why}");
            return ExitCode::from(1);
        }
    };
    if verb == "check" {
        engagement.check()
    } else {
        engagement.pin(&args[2..])
    }
}

/// Print `value` as JSON over several lines, for a person and a program.
fn print(value: &impl Serialize) -> Result<(), ExitCode> {
    match serde_json::to_string_pretty(value) {
        Ok(text) => {
            println!("{text}");
            Ok(())
        }
        Err(error) => {
            eprintln!("rsandbox engagement: cannot put the answer in JSON: {error}");
            Err(ExitCode::from(1))
        }
    }
}

impl Engagement {
    /// Say what the file states and whether it holds now. Exit 3 where it
    /// does not: no cell runs under it.
    fn check(&self) -> ExitCode {
        let now = wall();
        let state = match self.closed_at(now) {
            None => "open",
            Some(_) if now / 1_000_000_000 < self.begins => "not-yet",
            Some(_) => "over",
        };
        let checked = Checked {
            state,
            digest: &self.digest,
            signed_by: self.signed_by.as_deref(),
            file: &self.file,
            unpinned: self
                .unpinned()
                .iter()
                .map(|name| name.to_string())
                .collect(),
        };
        match print(&checked) {
            Err(exit) => exit,
            Ok(()) if state == "open" => ExitCode::SUCCESS,
            Ok(()) => ExitCode::from(3),
        }
    }

    /// Print the file again with every name in scope pinned to what it
    /// resolves to now, and with it the names already pinned and the ones
    /// given. A name that does not resolve is said on the error stream, and
    /// keeps the pin it had. Exit 1, and nothing printed, where one that was
    /// given is not in scope or does not resolve, or where nothing is pinned.
    fn pin(&self, given: &[OsString]) -> ExitCode {
        let said = |why: String| {
            eprintln!("rsandbox engagement: {why}");
        };
        let mut asked = Vec::new();
        for name in given {
            let name = match Name::parse(&name.to_string_lossy()) {
                Ok(name) => name,
                Err(why) => {
                    said(why);
                    return ExitCode::from(2);
                }
            };
            if !self.within.iter().any(|target| target.covers(&name)) {
                said(format!("'{name}' is under no name in scope"));
                return ExitCode::from(1);
            }
            asked.push(name);
        }
        let mut names: Vec<Name> = self.pins.iter().map(|(name, _)| name.clone()).collect();
        let in_scope = self.within.iter().filter_map(|target| match &target.place {
            Where::Name(name) => Some(name),
            Where::Net(..) => None,
        });
        for name in in_scope.chain(&asked) {
            if !names.contains(name) {
                names.push(name.clone());
            }
        }
        let mut pins = Vec::new();
        for name in &names {
            match gate::addresses_of(name) {
                Ok(addresses) => pins.push(Pin {
                    name: name.to_string(),
                    addresses: addresses.iter().map(ToString::to_string).collect(),
                }),
                Err(why) => {
                    said(format!("'{name}' does not resolve: {why}"));
                    if asked.contains(name) {
                        return ExitCode::from(1);
                    }
                    pins.extend(self.pins.iter().filter(|(pinned, _)| pinned == name).map(
                        |(name, addresses)| Pin {
                            name: name.to_string(),
                            addresses: addresses.iter().map(ToString::to_string).collect(),
                        },
                    ));
                }
            }
        }
        if pins.is_empty() {
            said("no name in scope resolves, so there is nothing to pin".to_string());
            return ExitCode::from(1);
        }
        let pinned = File {
            pins,
            ..self.file.clone()
        };
        print(&pinned).err().unwrap_or(ExitCode::SUCCESS)
    }
}

/// Print the signature of the engagement at `path`, by the key in the file
/// `key` or by this user's own. What is no engagement is not signed.
fn put_a_name_to(path: &Path, key: Option<&Path>) -> ExitCode {
    let signed = bytes_of(path, LONGEST)
        .and_then(|bytes| read(&bytes, path).map(|_| bytes))
        .map_err(|why| format!("the engagement '{}': {why}", path.display()))
        .and_then(|bytes| sign::engagement(&bytes, key).map_err(|error| error.to_string()));
    match signed {
        Ok(envelope) => {
            println!("{envelope}");
            ExitCode::SUCCESS
        }
        Err(why) => {
            eprintln!("rsandbox engagement: {why}");
            ExitCode::from(1)
        }
    }
}

/// An engagement of the tests with these targets in scope, which ends with
/// the second `ends`.
#[cfg(test)]
#[allow(clippy::unwrap_used)]
pub(crate) fn of_a_test(within: &[&str], ends: u64) -> Engagement {
    let text = serde_json::json!({
        "engagement": "A test",
        "authorized_by": "A. Person",
        "not_after": "2999-01-01T00:00:00Z",
        "in_scope": within,
    })
    .to_string();
    Engagement {
        ends,
        ..read(text.as_bytes(), Path::new("/none")).unwrap()
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    /// An engagement with these targets and pins, open until the year 2999.
    fn of(within: &[&str], without: &[&str], pins: &[(&str, &[&str])]) -> Engagement {
        let text = serde_json::json!({
            "engagement": "A test",
            "authorized_by": "A. Person",
            "not_after": "2999-01-01T00:00:00Z",
            "in_scope": within,
            "out_of_scope": without,
            "pins": pins
                .iter()
                .map(|(name, addresses)| serde_json::json!({"name": name, "addresses": addresses}))
                .collect::<Vec<_>>(),
        })
        .to_string();
        read(text.as_bytes(), Path::new("/none")).unwrap()
    }

    fn why_not(text: &str) -> String {
        read(text.as_bytes(), Path::new("/none")).unwrap_err()
    }

    fn name(text: &str) -> Place {
        Place::Name(Name::parse(text).unwrap())
    }

    fn address(text: &str) -> Place {
        Place::Address(text.parse().unwrap())
    }

    fn rule(text: &str) -> Rule {
        Rule::parse(text).unwrap()
    }

    #[test]
    fn a_moment_is_read_to_the_second_and_in_one_spelling() {
        for (text, seconds) in [
            ("1970-01-01T00:00:00Z", 0),
            ("1999-12-31T23:59:59Z", 946_684_799),
            ("2000-02-29T00:00:00Z", 951_782_400),
            ("2024-03-01T00:00:00Z", 1_709_251_200),
            ("2027-01-15T18:00:00Z", 1_800_036_000),
            ("2100-03-01T00:00:00Z", 4_107_542_400),
        ] {
            assert_eq!(moment(text), Ok(seconds), "{text}");
        }
        for text in [
            "",
            "2027-01-15",
            "2027-01-15T18:00:00",
            "2027-01-15T18:00:00z",
            "2027-01-15 18:00:00Z",
            "2027-01-15T18:00:00+05:30",
            "2027-01-15T18:00:00.5Z",
            "2027-1-15T18:00:00Z",
            "+027-01-15T18:00:00Z",
            "2027-02-29T00:00:00Z",
            "2100-02-29T00:00:00Z",
            "2027-04-31T00:00:00Z",
            "2027-00-15T18:00:00Z",
            "2027-13-15T18:00:00Z",
            "2027-01-00T18:00:00Z",
            "2027-01-15T24:00:00Z",
            "2027-01-15T18:60:00Z",
            "2027-01-15T18:00:60Z",
            "1969-12-31T23:59:59Z",
            "２０２７-01-15T18:00:00Z",
        ] {
            let why = moment(text).unwrap_err();
            assert!(why.contains("in UTC"), "{text}: {why}");
        }
    }

    #[test]
    fn a_file_that_says_less_than_it_should_or_more_is_no_engagement() {
        let whole = r#"{"engagement": "x", "authorized_by": "y",
            "not_after": "2999-01-01T00:00:00Z", "in_scope": ["example.com"]}"#;
        assert!(read(whole.as_bytes(), Path::new("/none")).is_ok());
        for (from, to, said) in [
            ("\"in_scope\"", "\"in_scop\"", "unknown field"),
            (
                ", \"in_scope\": [\"example.com\"]",
                "",
                "missing field `in_scope`",
            ),
            (
                "\"authorized_by\": \"y\",",
                "",
                "missing field `authorized_by`",
            ),
            ("\"x\"", "\" \"", "in 'engagement': it says nothing"),
            (
                "\"y\"",
                "\"y\\u001b[2K\"",
                "in 'authorized_by': it holds a character",
            ),
            (
                "\"y\"",
                "\"y\\u202e\"",
                "in 'authorized_by': it holds a character",
            ),
            ("2999-", "1970-", "it ends before it begins"),
            (
                "example.com",
                "https://example.com/a",
                "name the host alone",
            ),
            ("example.com", "*.example.com", "leave out *."),
            ("example.com", "example.com:0", "ports from 1 to 65535"),
            ("example.com", "example.com:90-80", "the wrong way round"),
            (
                "example.com",
                "example.com/24",
                "a prefix is for an address",
            ),
            ("example.com", "10.0.0.0/33", "the prefix is longer"),
            ("example.com", "[::1", "ends with ]"),
            ("example.com", "[::1]443", "after ] come ports"),
            ("example.com", "", "it is empty"),
        ] {
            assert!(whole.contains(from), "{from}");
            let why = why_not(&whole.replacen(from, to, 1));
            assert!(why.contains(said), "{to}: {why}");
        }
        // A key that is there twice is refused, and not read as one of them.
        let twice = whole.replacen("\"in_scope\"", "\"in_scope\": [], \"in_scope\"", 1);
        assert!(why_not(&twice).contains("duplicate field"));
        let longer = vec![b' '; LONGEST as usize + 1];
        assert!(
            read(&longer, Path::new("/none"))
                .unwrap_err()
                .contains("megabyte")
        );
        let long = whole.replacen("\"x\"", &format!("\"{}\"", "é".repeat(201)), 1);
        assert!(why_not(&long).contains("longer than 200"));
        let long = whole.replacen("\"x\"", &format!("\"{}\"", "é".repeat(200)), 1);
        assert!(read(long.as_bytes(), Path::new("/none")).is_ok());
    }

    #[test]
    fn a_pin_is_an_address_of_a_name_in_scope_and_given_once() {
        let with = |pins: &str| {
            read(
                format!(
                    r#"{{"engagement": "x", "authorized_by": "y",
                        "not_after": "2999-01-01T00:00:00Z", "in_scope": ["example.com"],
                        "pins": [{pins}]}}"#
                )
                .as_bytes(),
                Path::new("/none"),
            )
            .map(|_| ())
        };
        assert_eq!(
            with(r#"{"name": "www.example.com", "addresses": ["192.0.2.1", "2001:db8::1"]}"#),
            Ok(())
        );
        for (pins, said) in [
            (
                r#"{"name": "example.org", "addresses": ["192.0.2.1"]}"#,
                "under no name in scope",
            ),
            (
                r#"{"name": "notexample.com", "addresses": ["192.0.2.1"]}"#,
                "under no name in scope",
            ),
            (
                r#"{"name": "example.com", "addresses": []}"#,
                "to no address",
            ),
            (
                r#"{"name": "example.com", "addresses": ["192.0.2.0/24"]}"#,
                "is not one address",
            ),
            (
                r#"{"name": "example.com", "addresses": ["192.0.2.1"]},
                   {"name": "EXAMPLE.com.", "addresses": ["192.0.2.2"]}"#,
                "pinned twice",
            ),
        ] {
            let why = with(pins).unwrap_err();
            assert!(why.contains(said), "{pins}: {why}");
        }
    }

    #[test]
    fn a_target_without_a_port_is_one_on_every_port() {
        let some = of(&["example.com"], &["billing.example.com"], &[]);
        for port in [1, 80, 443, 8443, 65535] {
            assert_eq!(some.allows(&name("example.com"), port), Ok(()));
            assert!(some.allows(&name("billing.example.com"), port).is_err());
            assert!(some.allows(&name("eu.billing.example.com"), port).is_err());
        }
        // One with ports is one on those, and out of scope on those alone.
        let some = of(&["example.com:80,8000-8002"], &["example.com:8001"], &[]);
        for (port, held) in [
            (79, false),
            (80, true),
            (81, false),
            (7999, false),
            (8000, true),
            (8001, false),
            (8002, true),
            (8003, false),
        ] {
            assert_eq!(
                some.allows(&name("example.com"), port).is_ok(),
                held,
                "{port}"
            );
        }
    }

    /// Found by the fuzzer: such a range did not hold the address it is
    /// written with, and what it was to keep out of scope was in it.
    #[test]
    fn a_range_that_would_not_hold_its_own_address_is_no_target() {
        for text in [
            "[::ffff:10.0.0.0/56]",
            "[::ffff:10.0.0.0/95]",
            "[::ffff:0.0.0.0/0]",
            "[64:ff9b::/32]",
            "[64:ff9b::10.0.0.0/95]:443",
        ] {
            let why = Target::parse(text).unwrap_err();
            assert!(why.contains("is no target"), "{why}");
            assert!(why.contains("fourth version alone"), "{why}");
        }
        let address = |text: &str| Place::Address(text.parse().unwrap());
        for (text, held) in [
            ("[::ffff:0.0.0.0/96]", true),
            ("[::ffff:10.0.0.0/104]", true),
            ("[64:ff9b::/96]", true),
            ("[64:ff9b::10.0.0.0/104]", true),
            // One of the sixth version alone says nothing of the fourth.
            ("[::/0]", false),
        ] {
            let some = of(&["0.0.0.0/0", "[2001:db8::/32]"], &[text], &[]);
            for form in ["10.0.0.1", "::ffff:10.0.0.1", "64:ff9b::10.0.0.1"] {
                assert_eq!(
                    some.allows(&address(form), 80).is_err(),
                    held,
                    "{text}: {form}"
                );
            }
        }
    }

    #[test]
    fn an_address_out_of_scope_is_out_of_it_however_it_is_written() {
        let some = of(&["10.0.0.0/8", "[2001:db8::/32]"], &["10.1.0.0/16"], &[]);
        for (text, held) in [
            ("10.0.0.1", true),
            ("::ffff:10.0.0.1", true),
            ("64:ff9b::10.0.0.1", true),
            ("10.1.2.3", false),
            ("::ffff:10.1.2.3", false),
            ("64:ff9b::10.1.2.3", false),
            ("11.0.0.1", false),
            ("2001:db8::1", true),
            ("2001:db9::1", false),
        ] {
            assert_eq!(some.allows(&address(text), 443).is_ok(), held, "{text}");
        }
        // The same where the file writes the range in disguise.
        let some = of(&["10.0.0.0/8"], &["[::ffff:10.1.0.0/112]"], &[]);
        assert!(some.allows(&address("10.1.2.3"), 443).is_err());
        assert!(some.allows(&address("64:ff9b::10.1.2.3"), 443).is_err());
        assert!(some.allows(&address("10.2.2.3"), 443).is_ok());
        // Every address of the sixth version holds none of the fourth.
        let some = of(&["[::/0]"], &[], &[]);
        assert!(some.allows(&address("2001:db8::1"), 443).is_ok());
        assert!(some.allows(&address("::ffff:169.254.169.254"), 80).is_err());
        // A name in scope is no address in scope, pinned or not.
        let some = of(&["example.com"], &[], &[("example.com", &["192.0.2.1"])]);
        assert!(some.allows(&address("192.0.2.1"), 443).is_err());
    }

    #[test]
    fn what_a_name_resolves_to_is_taken_only_where_the_engagement_knows_it() {
        let takes = |some: &Engagement, asked: &str, address: &str, port: u16| {
            some.takes(&Name::parse(asked).unwrap(), address.parse().unwrap(), port)
        };
        let some = of(
            &["example.com:443", "dev.example.org:8443", "10.0.0.0/8:443"],
            &["192.0.2.9", "10.1.0.0/16"],
            &[
                ("example.com", &["192.0.2.1", "192.0.2.9"]),
                ("www.example.com", &["192.0.2.2"]),
                ("dev.example.org", &["192.0.2.3"]),
            ],
        );
        for (asked, address, port, taken) in [
            ("example.com", "192.0.2.1", 443, true),
            // In the form a resolver gives it on a network with a translator.
            ("example.com", "64:ff9b::192.0.2.1", 443, true),
            ("example.com", "::ffff:192.0.2.1", 443, true),
            // Another port than the target's.
            ("example.com", "192.0.2.1", 80, false),
            // Names under one target know each other's addresses.
            ("example.com", "192.0.2.2", 443, true),
            ("found.example.com", "192.0.2.1", 443, true),
            // Those of another target they do not know.
            ("example.com", "192.0.2.3", 443, false),
            ("dev.example.org", "192.0.2.3", 8443, true),
            ("dev.example.org", "192.0.2.1", 8443, false),
            // Pinned, and out of scope all the same.
            ("example.com", "192.0.2.9", 443, false),
            ("example.com", "::ffff:192.0.2.9", 443, false),
            // A range in scope is known without a pin.
            ("example.com", "10.2.0.1", 443, true),
            ("example.com", "10.1.0.1", 443, false),
            ("example.com", "198.51.100.1", 443, false),
        ] {
            assert_eq!(
                takes(&some, asked, address, port),
                taken,
                "{asked} {address} {port}"
            );
        }
    }

    #[test]
    fn a_reach_is_inside_only_where_the_scope_holds_all_of_it() {
        let some = of(
            &[
                "example.com",
                "www.example.org:443",
                "10.0.0.0/8:22,443",
                "[2001:db8::/32]",
            ],
            &["billing.example.com", "10.1.0.0/16", "example.com:25"],
            &[("example.com", &["192.0.2.1"])],
        );
        for (reach, said) in [
            ("example.com", None),
            ("www.example.com:8443", None),
            // What is out of scope inside it is the gate's to refuse.
            ("example.com:443", None),
            ("10.0.0.0/8:443", None),
            ("10.2.3.4:22", None),
            ("[::ffff:10.2.3.4]:22", None),
            ("[2001:db8:1::/48]", None),
            (
                "billing.example.com:443",
                Some("puts billing.example.com on port 443 out"),
            ),
            ("eu.billing.example.com", Some("out of scope")),
            ("example.com:25", Some("out of scope")),
            ("10.1.2.0/24:443", Some("out of scope")),
            ("[::ffff:10.1.2.3]:443", Some("out of scope")),
            // Wider than the scope, or beside it.
            ("example.org:443", Some("nothing in scope holds all")),
            ("com:443", Some("nothing in scope holds all")),
            ("notexample.com:443", Some("nothing in scope holds all")),
            ("www.example.org", Some("on port 80")),
            ("0.0.0.0/0:443", Some("nothing in scope holds all")),
            ("10.0.0.0/7:443", Some("nothing in scope holds all")),
            ("10.2.3.4", Some("on port 80")),
            ("[::/0]", Some("nothing in scope holds all")),
            ("192.0.2.1:443", Some("nothing in scope holds all")),
            ("[2001:db8::/31]", Some("nothing in scope holds all")),
        ] {
            let why = some.holds_not(&rule(reach));
            match said {
                None => assert_eq!(why, None, "{reach}"),
                Some(said) => {
                    let why = why.unwrap_or_default();
                    assert!(why.contains(said), "{reach}: {why}");
                }
            }
        }
        // A name that no address is known for reaches none: said before
        // anything runs, and not at every connection.
        let some = of(
            &["example.com", "example.org"],
            &[],
            &[("example.org", &["192.0.2.1"])],
        );
        let why = some.holds_not(&rule("example.com")).unwrap();
        assert!(why.contains("knows no address of example.com"), "{why}");
        assert_eq!(some.holds_not(&rule("example.org")), None);
        assert_eq!(some.unpinned(), [&Name::parse("example.com").unwrap()]);
        // With a range in scope it may resolve into that.
        let some = of(&["example.com", "10.0.0.0/8"], &[], &[]);
        assert_eq!(some.holds_not(&rule("example.com")), None);
    }

    #[test]
    fn an_engagement_is_open_from_its_first_second_to_its_last() {
        let text = r#"{"engagement": "x", "authorized_by": "y",
            "not_before": "2026-01-01T00:00:00Z", "not_after": "2026-01-02T00:00:00Z",
            "in_scope": ["example.com"]}"#;
        let some = read(text.as_bytes(), Path::new("/none")).unwrap();
        let at = |text: &str, more: u64| moment(text).unwrap() * 1_000_000_000 + more;
        for (now, closed) in [
            (0, Some("begins at 2026-01-01T00:00:00Z")),
            (at("2025-12-31T23:59:59Z", 999_999_999), Some("begins at")),
            (at("2026-01-01T00:00:00Z", 0), None),
            (at("2026-01-01T23:59:59Z", 999_999_999), None),
            (
                at("2026-01-02T00:00:00Z", 0),
                Some("ended at 2026-01-02T00:00:00Z"),
            ),
            (u64::MAX, Some("ended at")),
        ] {
            let why = some.closed_at(now);
            assert_eq!(why.is_some(), closed.is_some(), "{now}: {why:?}");
            assert!(why.unwrap_or_default().contains(closed.unwrap_or_default()));
        }
        // It is over now, and everything under it is refused.
        assert!(some.over().unwrap().contains("the engagement ended"));
        assert!(
            some.allows(&name("example.com"), 443)
                .unwrap_err()
                .contains("ended")
        );
        // A limit is not made out of an end that has passed.
        assert_eq!(some.time_limit(None), None);
        assert_eq!(some.time_limit(Some(9)), Some(9));
    }

    #[test]
    fn a_cell_lives_no_longer_than_its_engagement() {
        let mut some = of(&["example.com"], &[], &[]);
        // Nearly a thousand years, which a limit in seconds does not hold.
        assert_eq!(some.time_limit(None), Some(u32::MAX));
        assert_eq!(some.time_limit(Some(5)), Some(5));
        some.ends = wall() / 1_000_000_000 + 100;
        let left = some.time_limit(None).unwrap();
        assert!((97..=99).contains(&left), "{left}");
        assert!(some.time_limit(Some(1000)).unwrap() <= 99);
        assert_eq!(some.time_limit(Some(5)), Some(5));
    }

    #[test]
    fn every_name_on_the_way_to_the_file_is_found_through_its_links() {
        use std::os::unix::fs::symlink;
        let dir = std::env::temp_dir().join(format!("rsandbox-on-the-way-{}", std::process::id()));
        drop(std::fs::remove_dir_all(&dir));
        std::fs::create_dir_all(dir.join("safe/deep")).unwrap();
        std::fs::create_dir_all(dir.join("open")).unwrap();
        let dir = std::fs::canonicalize(&dir).unwrap();
        std::fs::write(dir.join("safe/deep/e.json"), "{}").unwrap();
        symlink(dir.join("safe"), dir.join("open/by")).unwrap();
        symlink("../open/by/deep", dir.join("safe/again")).unwrap();
        symlink("round", dir.join("open/round")).unwrap();
        let through = |path: &str, granted: &str| {
            let some = Engagement {
                path: dir.join(path),
                ..of(&["example.com"], &[], &[])
            };
            some.changed_through([dir.join(granted).as_path()].into_iter())
        };
        // Directly, and as the file itself.
        assert!(through("safe/deep/e.json", "safe").is_some());
        assert!(through("safe/deep/e.json", "safe/deep/e.json").is_some());
        assert_eq!(through("safe/deep/e.json", "open"), None);
        // Through a link in the middle, and through one that leads to it.
        assert!(through("open/by/deep/e.json", "open").is_some());
        assert!(through("open/by/deep/e.json", "safe").is_some());
        assert!(through("safe/again/e.json", "open").is_some());
        // `..` is taken from where a link leads, as the kernel takes it.
        assert!(through("open/by/../open/by/deep/e.json", "open").is_some());
        // What cannot be told is refused; so is a link that leads to itself.
        assert!(
            through("safe/none.json", "open")
                .unwrap()
                .contains("cannot be told")
        );
        assert!(
            through("open/round", "safe")
                .unwrap()
                .contains("too many links")
        );
        // With nothing granted for writing there is nothing to look at.
        let some = of(&["example.com"], &[], &[]);
        assert_eq!(some.changed_through(std::iter::empty()), None);
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
