// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The rSandBox Project and contributors

//! `rsandbox plan`: what a cell could change and what it could reach, read
//! from its grants before anything runs.
//!
//! The cell is confinement; the posture is what is left to decide. A cell
//! with read-only grants changes nothing outside itself. One with a grant
//! for writing changes exactly that tree, and a copy taken before puts it
//! back. One that reaches a socket, a device or the network does what those
//! do, and no copy puts that back. It is read from the grants, and each of
//! those is enforced, so it is as exact as the cell.
//!
//! A profile's rules read the posture ([profiles](crate::profiles)). A rule
//! may ask that a person approve a cell of some posture. An agent-first tool
//! has no dialog to show, so the launcher refuses instead, in one sentence,
//! and exits 3. `--approve` says that a person did.

use crate::cell::{Plan, Spec};
use rsandbox_sys::linux as sys;
use serde::{Deserialize, Serialize};
use std::ffi::OsString;
use std::io;
use std::os::unix::fs::FileTypeExt;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

/// What a cell could have changed, from the least to the most.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Posture {
    /// Nothing outside the cell: read-only grants and directories of its own.
    NothingToUndo,
    /// Exactly the places granted for writing, and nothing else.
    FileReversible,
    /// What a socket, a device or the network did, which no copy puts back.
    HasResidue,
}

impl Posture {
    /// The name `rsandbox plan` says it by.
    pub fn name(self) -> &'static str {
        match self {
            Posture::NothingToUndo => "nothing-to-undo",
            Posture::FileReversible => "file-reversible",
            Posture::HasResidue => "has-residue",
        }
    }

    /// What a cell of this posture could do, in words.
    fn could(self) -> &'static str {
        match self {
            Posture::NothingToUndo => "change nothing outside itself",
            Posture::FileReversible => "change the places granted to it for writing",
            Posture::HasResidue => "reach a socket, a device or the network",
        }
    }
}

/// What a rule does to a cell it is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Effect {
    /// The cell runs.
    Allow,
    /// A person must approve the cell: the launcher refuses until `--approve`
    /// says one has.
    RequireApproval,
    /// The cell never runs, whatever anyone says.
    Deny,
}

/// One rule of a profile.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Rule {
    /// What the rule does.
    pub effect: Effect,
    /// The postures it is for; every one when there are none.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub posture: Vec<Posture>,
    /// The kinds of residue it is for, among `socket`, `device` and `network`;
    /// every one when there are none.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub residue: Vec<String>,
    /// Whether it is for a cell that is exposed (`true`: one that could read
    /// confidential data and also reach out) or one that is not (`false`);
    /// either when left out. A profile with any rule that names exposure
    /// decides it alone: the floor of [`judge`] is then not added.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exposure: Option<bool>,
    /// Why, said to whoever is asked to approve, and kept in the record.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

impl Rule {
    /// Whether the rule is one a profile may hold.
    pub fn checked(&self) -> Result<(), String> {
        for kind in &self.residue {
            if !RESIDUE.contains(&kind.as_str()) {
                return Err(format!(
                    "a rule names the residue '{kind}', which is no kind: {}",
                    RESIDUE.join(", ")
                ));
            }
        }
        if self.effect != Effect::Allow && self.reason.as_deref().is_none_or(str::is_empty) {
            return Err(format!(
                "a rule with the effect {} says why, in 'reason': whoever is asked to \
                 approve a cell, or told that it was denied, is owed that",
                said(self.effect)
            ));
        }
        Ok(())
    }

    /// Whether the rule is for a cell read as `reading`: its posture is one
    /// the rule names, or the rule names none, and so for the residue.
    pub fn is_for(&self, reading: &Reading) -> bool {
        let posture = self.posture.is_empty() || self.posture.contains(&reading.posture);
        let residue = self.residue.is_empty()
            || self
                .residue
                .iter()
                .any(|kind| reading.residue.contains(&kind.as_str()));
        let exposure = self
            .exposure
            .is_none_or(|exposed| exposed == reading.exposure.exposed);
        posture && residue && exposure
    }
}

/// Whether a cell could read confidential data and also reach out of the
/// machine. An agent reads untrusted text all the time, so those two legs are
/// what an injected prompt needs to leak a secret: a cell that holds both is
/// exposed. It is read from the grants, which the kernel enforces, before
/// the cell is built. A socket that appears later, or lies deeper in a place
/// granted for writing than the reading looks (see `looked_everywhere`), is
/// not in it.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct Exposure {
    /// What the cell could reach that is confidential: the places marked so
    /// that a grant reaches, and the stores of credentials it reaches,
    /// sockets that act for this user included.
    pub confidential: Vec<String>,
    /// Its ways out: `network` (granted ports or the gate) and `socket` (any
    /// socket it could reach, through which another process could carry data
    /// further).
    pub ways_out: Vec<&'static str>,
    /// Both at once.
    pub exposed: bool,
}

impl Exposure {
    /// Why an exposed cell is stopped, as the reason of a refusal.
    fn said(&self) -> String {
        let shown: Vec<&str> = self
            .confidential
            .iter()
            .take(3)
            .map(String::as_str)
            .collect();
        let more = match self.confidential.len().saturating_sub(shown.len()) {
            0 => String::new(),
            n => format!(", and {n} more"),
        };
        format!(
            "It could also reach what is confidential ({}{more}) while it holds a way out \
             ({}). A cell that holds secrets and a way out is how an injected prompt leaks \
             them: give the reading and the reaching out to two cells",
            shown.join(", "),
            self.ways_out.join(", ")
        )
    }
}

/// The kinds of residue, by name.
const RESIDUE: [&str; 3] = ["socket", "device", "network"];

fn said(effect: Effect) -> &'static str {
    match effect {
        Effect::Allow => "allow",
        Effect::RequireApproval => "require_approval",
        Effect::Deny => "deny",
    }
}

/// A place the cell could change.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub struct Change {
    /// The path on the host.
    pub path: String,
    /// Where it is in the cell, when that is not the same name.
    pub at: Option<String>,
}

/// A place that holds what acts for this user, or lets this user in somewhere,
/// that the cell can reach.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub struct Credential {
    /// The path on the host.
    pub path: String,
    /// What it holds.
    pub what: String,
}

impl Credential {
    /// Whether it is a socket: what listens on it acts for this user.
    fn is_socket(&self) -> bool {
        std::fs::symlink_metadata(&self.path).is_ok_and(|held| held.file_type().is_socket())
    }
}

/// What the grants say the cell could do.
#[derive(Debug, Serialize)]
pub struct Reading {
    /// The most the cell could have changed.
    pub posture: Posture,
    /// The places the cell could change, each as granted.
    pub changes: Vec<Change>,
    /// What it could reach that no copy puts back, by kind.
    pub residue: Vec<&'static str>,
    /// The sockets it could talk to: those granted by themselves, and those
    /// in the places it may change.
    pub sockets: Vec<String>,
    /// The places holding what acts for this user that the cell can reach.
    pub credentials: Vec<Credential>,
    /// Whether the places that may be changed were looked through for
    /// sockets to the end: they are not beyond the bounds of [`SOCKETS_UNDER`].
    pub looked_everywhere: bool,
    /// Whether it could read confidential data and also reach out.
    pub exposure: Exposure,
}

impl Reading {
    /// The cell as a rule names it, and the reason of the rule as a sentence
    /// goes on.
    fn said_of(&self, reason: Option<&str>) -> (String, String) {
        let could = format!(
            "a cell that could {} ({})",
            self.posture.could(),
            self.posture.name()
        );
        let because = match reason {
            None => String::new(),
            // A reason that ends a sentence is left as it ends; one that does
            // not is ended here, so that the sentence never ends twice. It is
            // said as the profile gives it.
            Some(reason) => {
                let ended = reason.trim_end().ends_with(['.', '!', '?']);
                format!(": {reason}{}", if ended { "" } else { "." })
            }
        };
        (could, because)
    }

    /// Why the cell did not run, when its profile saw to that: one sentence,
    /// as it is said to whoever started it. `None` when nothing refuses it.
    pub fn refusal(&self, verdict: Verdict, reason: Option<&str>) -> Option<String> {
        let (could, because) = self.said_of(reason);
        match verdict {
            Verdict::Allow => None,
            Verdict::OutsideItsEngagement => {
                Some(format!("nothing ran. {}", reason.unwrap_or_default()))
            }
            Verdict::Deny => Some(format!("nothing ran. Its profile denies {could}{because}")),
            Verdict::NeedsAPerson if reason.is_some() => Some(format!(
                "nothing ran. A person must approve {could}{because} Start it again with \
                 --approve once one has"
            )),
            Verdict::NeedsAPerson => Some(format!(
                "nothing ran. A person must approve {could}. Start it again with --approve \
                 once one has"
            )),
        }
    }

    /// Why a person is asked to approve the cell, in the words of a harness
    /// that asks them: what would run, and what the rule says of it.
    pub fn asking(&self, reason: Option<&str>) -> String {
        let (could, because) = self.said_of(reason);
        format!("The command would run in {could}{because}")
    }
}

/// What `rsandbox plan` answers.
#[derive(Debug, Serialize)]
pub struct Answer {
    /// The posture of the cell.
    pub posture: Posture,
    /// The places the cell could change.
    pub changes: Vec<Change>,
    /// What it could reach that no copy puts back, by kind.
    pub residue: Vec<&'static str>,
    /// The sockets it could talk to.
    pub sockets: Vec<String>,
    /// The places holding what acts for this user that the cell can reach.
    pub credentials: Vec<Credential>,
    /// Whether the places that may be changed were looked through for
    /// sockets to the end.
    pub looked_everywhere: bool,
    /// Whether it could read confidential data and also reach out.
    pub exposure: Exposure,
    /// The groups of system calls it may make beside those every cell may.
    pub calls: Vec<String>,
    /// How much memory and processor time it may use, where limited.
    pub limits: crate::limits::Limits,
    /// The profile the grants came from, when one did.
    pub profile: Option<crate::profiles::Named>,
    /// The engagement the cell is held to, when there is one.
    pub engagement: Option<crate::engagement::Stated>,
    /// What the engagement and the profile's rules say.
    pub verdict: Verdict,
    /// Why, as the rule says it.
    pub reason: Option<String>,
    /// What came of trying the walls of the cell, where that was asked for
    /// and the cell may run.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub walls: Option<crate::walls::Answer>,
}

/// What a profile's rules say of a cell.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Verdict {
    /// It runs.
    Allow,
    /// A person must approve it: `--approve` says one has.
    NeedsAPerson,
    /// It never runs.
    Deny,
    /// It is outside the engagement it is held to, or that is over: it does
    /// not run, whoever approves.
    OutsideItsEngagement,
}

/// What the rules say of a cell read as `reading`. A rule that denies is
/// found first, whatever its place; then one that needs a person, unless a
/// person approved.
///
/// Under every set of rules lies one floor: a cell that is exposed (it could
/// read confidential data and also reach out) needs a person, unless a rule
/// of the profile names exposure and so decides it. No profile at all is no
/// exception: an agent on its own never runs such a cell.
pub fn judge(reading: &Reading, rules: &[Rule], approved: bool) -> (Verdict, Option<String>) {
    let for_it = || rules.iter().filter(|rule| rule.is_for(reading));
    if let Some(rule) = for_it().find(|rule| rule.effect == Effect::Deny) {
        return (Verdict::Deny, rule.reason.clone());
    }
    if approved {
        return (Verdict::Allow, None);
    }
    if reading.exposure.exposed && !rules.iter().any(|rule| rule.exposure.is_some()) {
        return (Verdict::NeedsAPerson, Some(reading.exposure.said()));
    }
    match for_it().find(|rule| rule.effect == Effect::RequireApproval) {
        Some(rule) => (Verdict::NeedsAPerson, rule.reason.clone()),
        None => (Verdict::Allow, None),
    }
}

/// What is decided of a cell that is inside its engagement, or has none: what
/// the rules say, and under an engagement one floor more. What listens on a
/// socket, or is behind a device, may reach further than any engagement
/// names, and neither the kernel nor the gate can say where: a person decides.
pub(crate) fn decide(spec: &Spec, reading: &Reading) -> (Verdict, Option<String>) {
    let (verdict, reason) = judge(reading, &spec.rules, spec.approve);
    let past_the_gate =
        reading.exposure.ways_out.contains(&"socket") || reading.residue.contains(&"device");
    if verdict == Verdict::Allow && spec.engagement.is_some() && past_the_gate && !spec.approve {
        return (
            Verdict::NeedsAPerson,
            Some(
                "It is held to an engagement, and could also reach a socket or a device, which \
                 may lead further than the engagement names"
                    .to_string(),
            ),
        );
    }
    (verdict, reason)
}

/// Whether a cell holds a way out, from what is cheap to know: the network
/// or the gate, a socket granted by itself, a socket in a place granted for
/// writing, or a socket that acts for this user that a grant reaches. These
/// are the ways out [`exposure_of`] counts, found the same way. A cell that
/// holds none is not exposed, whatever it could read, and its grants need no
/// closer reading when no rule asks for one: the look for files of secrets
/// through every granted directory, which costs a cell about a millisecond
/// and a half, is then not made.
///
/// Each place marked confidential is looked at on the host here too, so that
/// a mark that names nothing is refused whether or not the cell reaches out.
pub(crate) fn holds_a_way_out(marked: &[PathBuf], plan: &Plan) -> io::Result<bool> {
    for mark in marked {
        on_the_host(mark)?;
    }
    if plan.network.is_some() || plan.gate.is_some() {
        return Ok(true);
    }
    for grant in &plan.grants {
        // What cannot be looked at is left to the reading, which says why.
        let Ok(held) = std::fs::symlink_metadata(&grant.source) else {
            return Ok(true);
        };
        if held.file_type().is_socket()
            || (grant.writable && held.is_dir() && !sockets_under(&grant.source).0.is_empty())
        {
            return Ok(true);
        }
    }
    Ok(places_reached(plan)?.iter().any(Credential::is_socket))
}

/// A place marked confidential, as the host resolves it.
fn on_the_host(mark: &Path) -> io::Result<PathBuf> {
    std::fs::canonicalize(mark).map_err(|error| {
        io::Error::other(format!(
            "--confidential '{}' cannot be looked at on the host: {error}",
            mark.display()
        ))
    })
}

/// Read what the cell could do from what its spec resolved to, with the
/// places marked confidential.
pub(crate) fn read(plan: &Plan, marked: &[PathBuf]) -> io::Result<Reading> {
    let mut reading = Reading {
        posture: Posture::NothingToUndo,
        changes: Vec::new(),
        residue: Vec::new(),
        sockets: Vec::new(),
        credentials: Vec::new(),
        looked_everywhere: true,
        exposure: Exposure::default(),
    };
    for grant in &plan.grants {
        let held = std::fs::symlink_metadata(&grant.source).map_err(|error| {
            io::Error::other(format!(
                "cannot look at '{}': {error}",
                grant.source.display()
            ))
        })?;
        let kind = held.file_type();
        if kind.is_socket() {
            reading.residue.push("socket");
            reading.sockets.push(grant.source.display().to_string());
        } else if kind.is_char_device() || kind.is_block_device() {
            reading.residue.push("device");
        } else if grant.writable {
            reading.changes.push(Change {
                path: grant.source.display().to_string(),
                at: (grant.target != grant.source).then(|| grant.target.display().to_string()),
            });
            // A place the cell may change is one it may talk through: what
            // is closed in a grant for reading is open in one for writing.
            if kind.is_dir() {
                let (found, everywhere) = sockets_under(&grant.source);
                reading.looked_everywhere &= everywhere;
                reading.sockets.extend(found);
            }
        }
    }
    if plan.network.is_some() || plan.gate.is_some() {
        reading.residue.push("network");
    }
    reading.residue.sort_unstable();
    reading.residue.dedup();
    reading.sockets.sort();
    reading.sockets.dedup();
    let places = places_reached(plan)?;
    let acts_for_the_user = places.iter().any(Credential::is_socket);
    reading.credentials = places;
    reading.credentials.extend(files_of_secrets(plan));
    reading.credentials.sort();
    reading.credentials.dedup();
    reading.posture = if reading.residue.is_empty() {
        if reading.changes.is_empty() {
            Posture::NothingToUndo
        } else {
            Posture::FileReversible
        }
    } else {
        Posture::HasResidue
    };
    reading.exposure = exposure_of(plan, marked, &reading, acts_for_the_user)?;
    Ok(reading)
}

/// What the cell could reach that is confidential, and the ways out it holds.
///
/// A place marked confidential counts where a grant reaches it: the place
/// lies under a grant and no deeper mount of the cell (a tmpfs, another
/// grant) covers it there, or a grant lies inside the place. Every store of
/// credentials the reading found counts too.
///
/// A way out is the network (granted ports or the gate), or a socket the
/// cell could reach: one granted by itself, one found in a place granted for
/// writing, or one that acts for this user (a session bus, a container
/// daemon, an agent of keys; `acts_for_the_user`). Such a socket is both: it
/// is a credential, and what listens on it can carry data further than the
/// cell. [`holds_a_way_out`] finds the same ways out, and must go on doing so.
fn exposure_of(
    plan: &Plan,
    marked: &[PathBuf],
    reading: &Reading,
    acts_for_the_user: bool,
) -> io::Result<Exposure> {
    let mut confidential = Vec::new();
    if !marked.is_empty() {
        let mounts = Mounts::read()?;
        for mark in marked {
            let mark = on_the_host(mark)?;
            for (grant, seen) in reached(&mark, plan, &mounts) {
                let place = match seen {
                    Seen::At(_) => mark.as_path(),
                    Seen::Within => grant.source.as_path(),
                };
                confidential.push(place.display().to_string());
            }
        }
    }
    let socket_reached = !reading.sockets.is_empty() || acts_for_the_user;
    confidential.extend(reading.credentials.iter().map(|found| found.path.clone()));
    confidential.sort();
    confidential.dedup();
    let mut ways_out = Vec::new();
    if reading.residue.contains(&"network") {
        ways_out.push("network");
    }
    if socket_reached {
        ways_out.push("socket");
    }
    let exposed = !confidential.is_empty() && !ways_out.is_empty();
    Ok(Exposure {
        confidential,
        ways_out,
        exposed,
    })
}

/// Whether the place `at` of the cell, seen through the grant mounted at
/// `grant`, is covered by a deeper mount: a tmpfs or another grant mounted
/// below `grant` and over `at`. What another grant shows there is read on
/// its own account.
fn covered(at: &Path, grant: &Path, plan: &Plan) -> bool {
    let deeper = |mount: &Path| mount != grant && mount.starts_with(grant) && at.starts_with(mount);
    plan.tmpfs.iter().any(|dir| deeper(dir))
        || plan.grants.iter().any(|other| deeper(&other.target))
}

/// The mounts of the host, as its kernel lists them. One place is seen at
/// more than one path where its file system is mounted twice, or a part of it
/// is mounted elsewhere, as `mount --bind` does; a home is often a part of a
/// larger disk that is mounted too. A grant names a path, and what counts is
/// the place.
struct Mounts(Vec<Mount>);

/// One mount: `root`, a directory or a file of the file system on `device`,
/// is seen at `at`.
struct Mount {
    device: Vec<u8>,
    root: PathBuf,
    at: PathBuf,
}

impl Mounts {
    fn read() -> io::Result<Self> {
        let table = std::fs::read("/proc/self/mountinfo").map_err(|error| {
            io::Error::other(format!(
                "cannot read the kernel's list of mounts, which says where else the places a \
                 cell is not to see are found: {error}"
            ))
        })?;
        Ok(Self::of(&table))
    }

    /// The mounts in the `table`, a line for each: its id, its parent's, the
    /// device, the root, where it is seen, and more.
    fn of(table: &[u8]) -> Self {
        let mounts = table.split(|byte| *byte == b'\n').filter_map(|line| {
            let mut fields = line.split(|byte| *byte == b' ').skip(2);
            Some(Mount {
                device: fields.next()?.to_vec(),
                root: unspelled(fields.next()?),
                at: unspelled(fields.next()?),
            })
        });
        Self(mounts.collect())
    }

    /// Every path at which `path`, which is resolved, is seen, itself first,
    /// and every path at which a part of it is.
    fn views(&self, path: &Path) -> Vec<PathBuf> {
        let mut views = vec![path.to_path_buf()];
        // The mount the path is in: the one deepest, and of two at one place
        // the later, which lies on top.
        let own = self
            .0
            .iter()
            .filter(|mount| path.starts_with(&mount.at))
            .max_by_key(|mount| mount.at.components().count());
        let Some((own, rest)) = own.and_then(|own| Some((own, path.strip_prefix(&own.at).ok()?)))
        else {
            return views;
        };
        let place = joined(&own.root, rest);
        for mount in self.0.iter().filter(|mount| mount.device == own.device) {
            let view = if let Ok(rest) = place.strip_prefix(&mount.root) {
                joined(&mount.at, rest)
            } else if mount.root.starts_with(&place) {
                mount.at.clone()
            } else {
                continue;
            };
            if !views.contains(&view) {
                views.push(view);
            }
        }
        views
    }
}

/// `rest` under `path`; joining nothing would put a slash after it.
fn joined(path: &Path, rest: &Path) -> PathBuf {
    if rest.as_os_str().is_empty() {
        path.to_path_buf()
    } else {
        path.join(rest)
    }
}

/// A path as the kernel's list of mounts spells it: a space, a tab, a line's
/// end and a backslash are written as a backslash and three octal digits.
fn unspelled(field: &[u8]) -> PathBuf {
    use std::os::unix::ffi::OsStringExt;
    let mut bytes = Vec::with_capacity(field.len());
    let mut rest = field;
    while let Some((&first, after)) = rest.split_first() {
        let number = after
            .get(..3)
            .filter(|_| first == b'\\')
            .and_then(|digits| std::str::from_utf8(digits).ok())
            .and_then(|digits| u8::from_str_radix(digits, 8).ok());
        match number {
            Some(byte) => {
                bytes.push(byte);
                rest = &after[3..];
            }
            None => {
                bytes.push(first);
                rest = after;
            }
        }
    }
    PathBuf::from(OsString::from_vec(bytes))
}

/// How a grant shows a place of the host.
#[derive(Debug, PartialEq, Eq)]
enum Seen {
    /// The place lies in the grant, at this path from the grant's root.
    At(PathBuf),
    /// The grant lies in the place, and shows a part of it.
    Within,
}

/// The grants through which the cell sees `place`, or a part of it: a place
/// of the host that is resolved, at whichever path the grant names it. One
/// that a deeper mount of the cell covers is not seen.
fn reached<'a>(
    place: &Path,
    plan: &'a Plan,
    mounts: &Mounts,
) -> Vec<(&'a crate::cell::Resolved, Seen)> {
    let views = mounts.views(place);
    plan.grants
        .iter()
        .filter_map(|grant| {
            let seen = views.iter().find_map(|view| {
                if let Ok(rest) = view.strip_prefix(&grant.source) {
                    let at = joined(&grant.target, rest);
                    (!covered(&at, &grant.target, plan)).then(|| Seen::At(rest.to_path_buf()))
                } else {
                    grant.source.starts_with(view).then_some(Seen::Within)
                }
            })?;
            Some((grant, seen))
        })
        .collect()
}

/// The source of the grant through which the cell sees `path`, a place of the
/// host that is resolved; `None` where it does not.
pub(crate) fn shown_by<'a>(path: &Path, plan: &'a Plan) -> io::Result<Option<&'a Path>> {
    Ok(reached(path, plan, &Mounts::read()?)
        .first()
        .map(|(grant, _)| grant.source.as_path()))
}

/// Where the cell sees the file at `path`, a place of the host that is
/// resolved; `None` where it does not.
pub(crate) fn seen_at(path: &Path, plan: &Plan) -> io::Result<Option<PathBuf>> {
    Ok(reached(path, plan, &Mounts::read()?)
        .into_iter()
        .find_map(|(grant, seen)| match seen {
            Seen::At(rest) => Some(joined(&grant.target, &rest)),
            Seen::Within => None,
        }))
}

/// How far a place granted for writing is looked through for sockets: the
/// levels below its root, and the entries in all. A socket further in is one
/// the reading does not name, and then it says so.
const SOCKETS_UNDER: (usize, usize) = (3, 1_000);

/// The sockets under a place, looking no deeper and no further than
/// [`SOCKETS_UNDER`], and whether the place was looked through to the end.
/// A link is not followed: in a cell it leads only where the grants do.
fn sockets_under(root: &Path) -> (Vec<String>, bool) {
    let (deep, most) = SOCKETS_UNDER;
    let mut found = Vec::new();
    let mut seen = 0;
    let mut level = vec![root.to_path_buf()];
    for _ in 0..deep {
        let mut below = Vec::new();
        for dir in level {
            // What this user cannot read, the cell cannot either: it runs
            // as this user.
            let Ok(entries) = std::fs::read_dir(&dir) else {
                continue;
            };
            for entry in entries.flatten() {
                seen += 1;
                if seen > most {
                    return (found, false);
                }
                match entry.file_type() {
                    Ok(kind) if kind.is_socket() => found.push(entry.path().display().to_string()),
                    Ok(kind) if kind.is_dir() => below.push(entry.path()),
                    _ => {}
                }
            }
        }
        if below.is_empty() {
            break;
        }
        level = below;
    }
    (found, true)
}

/// What a home directory keeps that acts for its user, by the path under it.
const IN_A_HOME: [(&str, &str); 18] = [
    (".ssh", "the keys that open other machines"),
    (".gnupg", "the keys that sign and decrypt"),
    (".aws", "the keys of Amazon Web Services"),
    (".azure", "the keys of Microsoft Azure"),
    (".config/gcloud", "the keys of Google Cloud"),
    (
        ".kube",
        "the settings of Kubernetes clusters, their tokens included",
    ),
    (".docker/config.json", "the logins of container registries"),
    (
        ".config/containers/auth.json",
        "the logins of container registries",
    ),
    (
        ".cargo/credentials.toml",
        "the token that publishes to crates.io",
    ),
    (".netrc", "the logins for machines"),
    (".npmrc", "the token of the npm registry, where one is kept"),
    (".pypirc", "the token of the Python package index"),
    (".git-credentials", "the logins that git keeps"),
    (".config/gh", "the token of GitHub"),
    (
        ".claude",
        "what the Claude Code harness keeps, its login included",
    ),
    (
        ".claude.json",
        "the account details of the Claude Code harness, and the servers it is told of",
    ),
    (".codex", "what the Codex harness keeps, its login included"),
    (
        ".gemini",
        "what the Gemini harness keeps, its login included",
    ),
];

/// Where the look for files named like a store of environment secrets ends:
/// this many entries of a granted directory's top, and this many directories
/// below one the cell may change.
const TOP_ENTRIES: usize = 4_000;
const DIRECTORIES_BELOW: usize = 40;
/// The directories the Filesystem Hierarchy Standard keeps for programs and
/// libraries, which hold neither, and are not looked through for files of
/// secrets when granted read-only. They are the largest a cell is usually
/// given, `/usr/bin` with thousands of entries: listing them would cost
/// every cell that holds a way out a millisecond, to look for what is not
/// kept there. `/etc`, `/opt`, `/srv` and every other place still are.
const PROGRAMS_AND_LIBRARIES: [&str; 12] = [
    "/bin",
    "/sbin",
    "/lib",
    "/lib32",
    "/lib64",
    "/usr/bin",
    "/usr/sbin",
    "/usr/lib",
    "/usr/lib32",
    "/usr/lib64",
    "/usr/libexec",
    "/usr/include",
];
/// What such a file is called, and what is called like one and holds an
/// example instead.
const NAME_OF_SECRETS: &str = ".env";
const EXAMPLES_OF_SECRETS: [&str; 5] = [
    ".env.example",
    ".env.sample",
    ".env.template",
    ".env.dist",
    ".env.defaults",
];

/// The places holding what acts for this user that the cell can reach, each
/// looked for where it is kept and named when a grant covers it: a few dozen
/// looks at the host, and no listing. What a place is called is all that is
/// read here; nothing in one is. The files of secrets in granted directories
/// are [`files_of_secrets`].
fn places_reached(plan: &Plan) -> io::Result<Vec<Credential>> {
    let uid = sys::real_uid();
    let session_bus = "the session bus: what listens on it starts programs for this user";
    let users_daemon = "the container daemon of this user";
    let roots_daemon = "the container daemon, which is root on this machine";
    let mut places: Vec<(PathBuf, &str)> = vec![
        (PathBuf::from(format!("/run/user/{uid}/bus")), session_bus),
        (
            PathBuf::from(format!("/run/user/{uid}/docker.sock")),
            users_daemon,
        ),
        (PathBuf::from("/run/docker.sock"), roots_daemon),
        (PathBuf::from("/run/podman/podman.sock"), roots_daemon),
        (
            PathBuf::from("/run/libvirt/libvirt-sock"),
            "the daemon of virtual machines, which is root on this machine",
        ),
        (
            PathBuf::from("/run/dbus/system_bus_socket"),
            "the bus of the system: what listens on it acts for the system",
        ),
    ];
    let place = |name: &str| {
        std::env::var_os(name)
            .map(PathBuf::from)
            .filter(|path| path.is_absolute())
    };
    if let Some(agent) = place("SSH_AUTH_SOCK") {
        places.push((agent, "the agent that holds the keys to other machines"));
    }
    if let Some(dir) = place("XDG_RUNTIME_DIR") {
        places.push((dir.join("bus"), session_bus));
        places.push((dir.join("docker.sock"), users_daemon));
    }
    if let Some(home) = place("HOME") {
        places.extend(
            IN_A_HOME
                .iter()
                .map(|(under, what)| (home.join(under), *what)),
        );
    }
    if let Some(dir) = crate::record::kept_for_the_user("key")
        .as_deref()
        .and_then(Path::parent)
    {
        places.push((
            dir.to_path_buf(),
            "the keys of rSandBox, which sign and digest this user's records",
        ));
    }
    // From the ninth version of Landlock on, the kernel closes every socket
    // in a directory granted read-only. Before it, the cell builder closes
    // the names it knows, each at its path from the grant's root.
    let sockets_closed_everywhere = sys::landlock::abi().is_some_and(|abi| abi >= 9);
    let mounts = Mounts::read()?;
    let mut found = Vec::new();
    for (path, what) in places {
        // A grant's source is resolved, and so is the place it is held
        // against: the home of a user may be a link to where it is kept. Not
        // there, or not to be seen: nothing to reach.
        let Ok((real, held)) = found_at(&path) else {
            continue;
        };
        let socket = held.file_type().is_socket();
        let mut seen = reached(&real, plan, &mounts);
        seen.retain(|(grant, seen)| {
            let closed = match seen {
                Seen::At(rest) => sockets_closed_everywhere || closed_by_name(rest),
                Seen::Within => false,
            };
            !(socket && !grant.writable && closed)
        });
        // A part of the place, granted by itself, is named by the grant.
        for (grant, seen) in &seen {
            if *seen == Seen::Within && !holds_no_secret(&grant.source) {
                found.push(Credential {
                    path: grant.source.display().to_string(),
                    what: what.to_string(),
                });
            }
        }
        if !seen.iter().any(|(_, seen)| matches!(seen, Seen::At(_))) {
            continue;
        }
        let what = if held.is_dir() {
            let entries = std::fs::read_dir(&path)
                .map(|entries| entries.flatten().count())
                .unwrap_or(0);
            format!("{what} ({entries} entries)")
        } else {
            what.to_string()
        };
        found.push(Credential {
            path: path.display().to_string(),
            what,
        });
    }
    Ok(found)
}

/// Where `path` leads, with no link left in it, and what is there.
///
/// The path is walked once. A link may lead out of a home to a file system
/// where each step of a walk is dear, as over a network: asking for every part
/// of the path by itself, and then for what is there, took each cell some
/// milliseconds on one of those.
fn found_at(path: &Path) -> io::Result<(PathBuf, std::fs::Metadata)> {
    use std::os::fd::AsRawFd;
    use std::os::unix::ffi::OsStrExt;
    let named = std::ffi::CString::new(path.as_os_str().as_bytes())?;
    let opened = match sys::open_place(&named) {
        Ok(opened) => std::fs::File::from(opened),
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Err(error),
        // Whatever else came in the way must not hide a place that is there.
        Err(_) => return found_step_by_step(path),
    };
    let real = std::fs::read_link(format!("/proc/self/fd/{}", opened.as_raw_fd()));
    match (real, opened.metadata()) {
        // The kernel says a place that was removed, or that no path leads to
        // from here, in words of its own around the path.
        (Ok(real), Ok(held))
            if real.is_absolute() && !real.as_os_str().as_bytes().ends_with(b" (deleted)") =>
        {
            Ok((real, held))
        }
        _ => found_step_by_step(path),
    }
}

/// The same with a question for each part of the path.
fn found_step_by_step(path: &Path) -> io::Result<(PathBuf, std::fs::Metadata)> {
    let real = std::fs::canonicalize(path)?;
    let held = std::fs::symlink_metadata(&real)?;
    Ok((real, held))
}

/// The files named like a store of environment secrets: at the top of every
/// granted directory, from the one listing of it, and in the directories
/// below one the cell may change, where such a file is usually put. The
/// directories of programs and libraries granted read-only are left out
/// ([`PROGRAMS_AND_LIBRARIES`]). It is a
/// look, not a search: this many entries of the top, and this many
/// directories below it. What kind an entry is comes with the listing;
/// nothing is asked of each entry apart.
fn files_of_secrets(plan: &Plan) -> Vec<Credential> {
    let mut found = Vec::new();
    let mut note = |entry: &std::fs::DirEntry| {
        if let Some(name) = entry.file_name().to_str() {
            if named_like_secrets(name) {
                found.push(Credential {
                    path: entry.path().display().to_string(),
                    what: "a file named like a store of environment secrets".to_string(),
                });
            }
        }
    };
    for grant in &plan.grants {
        if !grant.writable
            && PROGRAMS_AND_LIBRARIES
                .iter()
                .any(|dir| grant.source == Path::new(dir))
        {
            continue;
        }
        let Ok(entries) = std::fs::read_dir(&grant.source) else {
            continue;
        };
        let mut below = Vec::new();
        for (seen, entry) in entries.flatten().enumerate() {
            if seen >= TOP_ENTRIES {
                break;
            }
            // A link is not followed: in a cell it leads only where the
            // grants do.
            match entry.file_type() {
                Ok(kind) if kind.is_dir() => {
                    if grant.writable && below.len() < DIRECTORIES_BELOW {
                        below.push(entry.path());
                    }
                }
                _ => note(&entry),
            }
        }
        for dir in below {
            for entry in std::fs::read_dir(&dir).into_iter().flatten().flatten() {
                note(&entry);
            }
        }
    }
    found
}

/// Whether a file is named like a store of environment secrets, and not like
/// an example of one.
fn named_like_secrets(name: &str) -> bool {
    name.strip_prefix(NAME_OF_SECRETS)
        .is_some_and(|rest| rest.is_empty() || rest.starts_with('.'))
        && !EXAMPLES_OF_SECRETS.contains(&name)
        && !name.ends_with(".example")
        && !name.ends_with(".sample")
}

/// Whether `part`, a part of a store of credentials that is granted by itself,
/// is one of those that hold no secret and that a cell is often given: the
/// machines `ssh` knows, its settings, and the public half of a key.
fn holds_no_secret(part: &Path) -> bool {
    part.is_file()
        && part.parent().and_then(Path::file_name) == Some(std::ffi::OsStr::new(".ssh"))
        && part
            .file_name()
            .and_then(|name| name.to_str())
            .is_some_and(|name| {
                matches!(name, "known_hosts" | "known_hosts.old" | "config")
                    || name.ends_with(".pub")
            })
}

/// Whether the cell builder closes the socket at `path`, from the root of a
/// directory granted read-only: it is one it knows.
fn closed_by_name(path: &Path) -> bool {
    crate::cell::SOCKETS
        .iter()
        .any(|known| Path::new(known) == path)
}

/// What the grants say of the cell, and what its profile's rules say of that.
pub(crate) fn judged(spec: &Spec, plan: &Plan) -> io::Result<(Reading, Verdict, Option<String>)> {
    let reading = read(plan, &spec.confidential)?;
    if let Some(why) = spec
        .engagement
        .as_ref()
        .and_then(|engagement| engagement.refuses(spec, plan))
    {
        return Ok((reading, Verdict::OutsideItsEngagement, Some(why)));
    }
    let (verdict, reason) = decide(spec, &reading);
    Ok((reading, verdict, reason))
}

/// What `rsandbox plan` answers about the cell a spec would build.
pub(crate) fn answer(spec: &Spec, plan: &Plan) -> io::Result<Answer> {
    let (reading, verdict, reason) = judged(spec, plan)?;
    Ok(from_reading(spec, reading, verdict, reason))
}

/// The answer, from what the grants said and what the rules said of it.
pub(crate) fn from_reading(
    spec: &Spec,
    reading: Reading,
    verdict: Verdict,
    reason: Option<String>,
) -> Answer {
    Answer {
        posture: reading.posture,
        changes: reading.changes,
        residue: reading.residue,
        sockets: reading.sockets,
        credentials: reading.credentials,
        looked_everywhere: reading.looked_everywhere,
        exposure: reading.exposure,
        calls: spec.calls_said(),
        limits: spec.limits,
        profile: spec.profile.clone(),
        engagement: spec
            .engagement
            .as_ref()
            .map(crate::engagement::Engagement::stated),
        verdict,
        reason,
        walls: None,
    }
}

/// The longest a cell lives whose walls are tried, in seconds.
const TRIED_WITHIN: u32 = 30;

/// `rsandbox plan`: say what the cell could do, and whether its profile
/// lets it. The cell is not built, unless its walls are to be tried
/// (`--probe`), and then no command runs in it.
pub fn show(args: &[OsString]) -> ExitCode {
    let (probe, args) = match args.split_first() {
        Some((first, rest)) if first == "--probe" => (true, rest),
        _ => (false, args),
    };
    // The command is not needed to read the grants, and may be left out.
    let mut all = args.to_vec();
    if !args.iter().any(|arg| arg == "--") {
        all.extend([OsString::from("--"), OsString::from("true")]);
    }
    let (mut spec, _command) = match crate::cell::parse(&all) {
        Ok(parsed) => parsed,
        Err(message) => {
            eprintln!("rsandbox plan: {message}\n\n{}", crate::usage::USAGE);
            return ExitCode::from(2);
        }
    };
    let _ = crate::cell::hide_command_line(b"rsandbox plan");
    let said = (|| {
        if probe {
            spec.id = crate::record::new_id()?;
            let most = spec.time_limit.unwrap_or(TRIED_WITHIN);
            spec.time_limit = Some(most.min(TRIED_WITHIN));
        }
        let mut plan = Plan::resolve(&spec)?;
        let mut answer = answer(&spec, &plan)?;
        // What may not run is not built.
        if probe && answer.verdict == Verdict::Allow {
            answer.walls = Some(crate::cell::probe(&spec, &mut plan)?);
        }
        Ok::<_, io::Error>(answer)
    })();
    match said {
        Err(error) => {
            println!("{}", serde_json::json!({ "error": error.to_string() }));
            ExitCode::from(1)
        }
        Ok(answer) => {
            let refused = answer.verdict != Verdict::Allow;
            match serde_json::to_string_pretty(&answer) {
                Ok(text) => println!("{text}"),
                Err(error) => {
                    eprintln!("rsandbox plan: cannot put the answer in JSON: {error}");
                    return ExitCode::from(1);
                }
            }
            if refused {
                ExitCode::from(3)
            } else if answer.walls.is_some_and(|walls| !walls.held) {
                eprintln!(
                    "rsandbox plan: a wall of the cell does not hold on this machine. Run nothing \
                     in it that you do not trust, and report it (SECURITY.md)"
                );
                ExitCode::from(1)
            } else {
                ExitCode::SUCCESS
            }
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    /// The one walk finds what the longer way finds, for every kind of place
    /// and of link.
    #[test]
    fn a_place_is_found_where_its_links_lead() {
        use std::os::unix::fs::symlink;
        let dir = std::env::temp_dir().join(format!("rsandbox-found-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("far/away")).unwrap();
        std::fs::write(dir.join("far/file"), "").unwrap();
        let _socket = std::os::unix::net::UnixListener::bind(dir.join("far/socket")).unwrap();
        // A place may be called as the kernel calls one that is gone.
        std::fs::create_dir(dir.join("gone (deleted)")).unwrap();
        for (name, to) in [
            ("dir", "far/away"),
            ("file", "far/file"),
            ("socket", "far/socket"),
            ("twice", "dir"),
            ("deleted", "gone (deleted)"),
            ("nowhere", "far/none"),
            ("round", "round"),
            ("through-a-file", "far/file/under"),
        ] {
            symlink(to, dir.join(name)).unwrap();
        }
        for name in [
            "far",
            "dir",
            "file",
            "socket",
            "twice",
            "deleted",
            "nowhere",
            "round",
            "through-a-file",
            "none",
        ] {
            let path = dir.join(name);
            for found in [found_at(&path).ok(), found_step_by_step(&path).ok()] {
                assert_eq!(
                    found.as_ref().map(|(real, _)| real.clone()),
                    std::fs::canonicalize(&path).ok(),
                    "{name}"
                );
                assert_eq!(
                    found.map(|(_, held)| held.file_type()),
                    std::fs::metadata(&path).ok().map(|held| held.file_type()),
                    "{name}"
                );
            }
        }
        // One that is gone, and that a descriptor still leads to, is nowhere:
        // the kernel's words for it are no path.
        std::fs::create_dir(dir.join("removed")).unwrap();
        let held = std::fs::File::open(dir.join("removed")).unwrap();
        std::fs::remove_dir(dir.join("removed")).unwrap();
        let leads = format!("/proc/self/fd/{}", std::os::fd::AsRawFd::as_raw_fd(&held));
        assert!(std::fs::metadata(&leads).is_ok());
        assert!(found_at(Path::new(&leads)).is_err());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_place_is_found_wherever_it_is_mounted() {
        // A disk with a home on it, mounted whole a second time under a name
        // with a space; a part of the home, elsewhere; another disk over a
        // place of the first; and the same place mounted twice.
        let mounts = Mounts::of(
            b"21 1 8:1 / / rw - ext4 /dev/sda1 rw\n\
              22 21 8:2 /people /home rw - ext4 /dev/sda2 rw\n\
              23 21 8:2 / /mnt/the\\040disk rw - ext4 /dev/sda2 rw\n\
              24 21 8:2 /people/ann/.ssh/keys /keys rw - ext4 /dev/sda2 rw\n\
              25 21 0:40 / /tmp rw - tmpfs none rw\n\
              26 25 8:3 / /tmp/over rw - ext4 /dev/sdb1 rw\n\
              27 25 0:41 / /tmp/over rw - tmpfs none rw\n\
              a line that says nothing\n",
        );
        let views = |path: &str| -> Vec<String> {
            mounts
                .views(Path::new(path))
                .iter()
                .map(|view| view.display().to_string())
                .collect()
        };
        assert_eq!(
            views("/home/ann/.ssh"),
            ["/home/ann/.ssh", "/mnt/the disk/people/ann/.ssh", "/keys"]
        );
        assert_eq!(
            views("/keys/one"),
            [
                "/keys/one",
                "/home/ann/.ssh/keys/one",
                "/mnt/the disk/people/ann/.ssh/keys/one"
            ]
        );
        // A name that only begins alike is another place.
        assert_eq!(
            views("/home/anna"),
            ["/home/anna", "/mnt/the disk/people/anna"]
        );
        assert_eq!(views("/etc/passwd"), ["/etc/passwd"]);
        // What lies on top is what is seen there.
        assert_eq!(views("/tmp/over/x"), ["/tmp/over/x"]);
        assert_eq!(Mounts::of(b"").views(Path::new("/a")), [Path::new("/a")]);
        // As the kernel spells it, and what is not spelled at all.
        assert_eq!(unspelled(b"/a\\134b\\011c"), Path::new("/a\\b\tc"));
        assert_eq!(unspelled(b"/a\\9\\04"), Path::new("/a\\9\\04"));
    }

    #[test]
    fn a_refusal_ends_its_sentence_once() {
        let reading = Reading {
            posture: Posture::HasResidue,
            changes: Vec::new(),
            residue: vec!["network"],
            sockets: Vec::new(),
            credentials: Vec::new(),
            looked_everywhere: true,
            exposure: Exposure::default(),
        };
        let asking = |reason: &str| Rule {
            effect: Effect::RequireApproval,
            posture: vec![Posture::HasResidue],
            residue: Vec::new(),
            exposure: None,
            reason: Some(reason.to_string()),
        };
        let said = |rule: &Rule| {
            reading
                .refusal(Verdict::NeedsAPerson, rule.reason.as_deref())
                .unwrap()
        };
        // A reason that ends a sentence is left as it ends.
        assert_eq!(
            said(&asking("It leaves this machine.")),
            "nothing ran. A person must approve a cell that could reach a socket, a device or \
             the network (has-residue): It leaves this machine. Start it again with --approve \
             once one has"
        );
        // One that does not is ended here, so that two never come together.
        assert!(said(&asking("It leaves")).contains("has-residue): It leaves. Start"));
        assert!(said(&asking("It leaves!")).contains("has-residue): It leaves! Start"));
        assert!(said(&asking("Does it?")).contains("has-residue): Does it? Start"));
        // A rule that says no more than its effect closes on the posture.
        let bare = Rule {
            reason: None,
            ..asking("")
        };
        assert!(said(&bare).contains("(has-residue). Start it again"));
        assert!(
            reading
                .refusal(Verdict::Deny, Some("It leaves this machine."))
                .unwrap()
                .ends_with("has-residue): It leaves this machine.")
        );
        // A profile's reason is said as the profile gives it, without the
        // whitespace at its ends, and exactly once.
        let profile = crate::profiles::read(
            r#"{"description": "x", "rules": [{"effect": "require_approval",
                "posture": ["has-residue"], "reason": "  It leaves this machine.  "}]}"#,
            "a test",
        )
        .unwrap();
        let rule = &profile.rules[0];
        assert_eq!(rule.reason.as_deref(), Some("It leaves this machine."));
        assert_eq!(said(rule), said(&asking("It leaves this machine.")));
    }

    #[test]
    fn a_file_named_like_secrets_is_told_from_an_example_of_one() {
        for name in [".env", ".env.local", ".env.production", ".env.test.local"] {
            assert!(named_like_secrets(name), "{name}");
        }
        for name in [
            ".envrc",
            ".environment",
            "env",
            ".env.example",
            ".env.sample",
            ".env.template",
            ".env.dist",
            ".env.defaults",
            ".env.local.example",
            ".env.prod.sample",
            "a.env",
        ] {
            assert!(!named_like_secrets(name), "{name}");
        }
    }

    #[test]
    fn the_directories_of_programs_are_absolute_and_kept_by_the_standard() {
        for dir in PROGRAMS_AND_LIBRARIES {
            assert!(Path::new(dir).is_absolute(), "{dir}");
            assert!(!dir.ends_with('/'), "{dir}");
        }
        for kept in ["/etc", "/opt", "/srv", "/usr", "/usr/share", "/usr/local"] {
            assert!(!PROGRAMS_AND_LIBRARIES.contains(&kept), "{kept}");
        }
    }
}
