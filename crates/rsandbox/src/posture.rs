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
        posture && residue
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
    /// The profile the grants came from, when one did.
    pub profile: Option<crate::profiles::Named>,
    /// What its rules say.
    pub verdict: Verdict,
    /// Why, as the rule says it.
    pub reason: Option<String>,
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
}

/// What the rules say of a cell read as `reading`. A rule that denies is
/// found first, whatever its place; then one that needs a person, unless a
/// person approved.
pub fn judge(reading: &Reading, rules: &[Rule], approved: bool) -> (Verdict, Option<String>) {
    let for_it = || rules.iter().filter(|rule| rule.is_for(reading));
    if let Some(rule) = for_it().find(|rule| rule.effect == Effect::Deny) {
        return (Verdict::Deny, rule.reason.clone());
    }
    if approved {
        return (Verdict::Allow, None);
    }
    match for_it().find(|rule| rule.effect == Effect::RequireApproval) {
        Some(rule) => (Verdict::NeedsAPerson, rule.reason.clone()),
        None => (Verdict::Allow, None),
    }
}

/// Read what the cell could do from what its spec resolved to.
pub(crate) fn read(plan: &Plan) -> io::Result<Reading> {
    let mut reading = Reading {
        posture: Posture::NothingToUndo,
        changes: Vec::new(),
        residue: Vec::new(),
        sockets: Vec::new(),
        credentials: Vec::new(),
        looked_everywhere: true,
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
    reading.credentials = credentials_reached(plan);
    reading.posture = if reading.residue.is_empty() {
        if reading.changes.is_empty() {
            Posture::NothingToUndo
        } else {
            Posture::FileReversible
        }
    } else {
        Posture::HasResidue
    };
    Ok(reading)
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

/// The places holding what acts for this user that the cell can reach. Each
/// is looked for where it is kept, and named when a grant covers it. What a
/// place is called is all that is read here; nothing in one is.
fn credentials_reached(plan: &Plan) -> Vec<Credential> {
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
    // From the ninth version of Landlock on, the kernel closes every socket
    // in a directory granted read-only. Before it, the cell builder closes
    // the names it knows, each at its path from the grant's root.
    let sockets_closed_everywhere = sys::landlock::abi().is_some_and(|abi| abi >= 9);
    let mut found = Vec::new();
    for (path, what) in places {
        // Not there, or not to be seen: nothing to reach.
        let Ok(held) = std::fs::symlink_metadata(&path) else {
            continue;
        };
        let Some(grant) = plan.grants.iter().find(|grant| under(&path, &grant.source)) else {
            continue;
        };
        let socket = held.file_type().is_socket();
        if socket
            && !grant.writable
            && (sockets_closed_everywhere || closed_by_name(&path, &grant.source))
        {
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
    found.extend(files_of_secrets(plan));
    found.sort();
    found.dedup();
    found
}

/// The files named like a store of environment secrets: at the top of every
/// granted directory, from the one listing of it, and in the directories
/// below one the cell may change, where such a file is usually put. It is a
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
    (name == NAME_OF_SECRETS || name.starts_with(&format!("{NAME_OF_SECRETS}.")))
        && !EXAMPLES_OF_SECRETS.contains(&name)
        && !name.ends_with(".example")
        && !name.ends_with(".sample")
}

/// Whether `path` is `root` itself or lies under it.
fn under(path: &Path, root: &Path) -> bool {
    path.strip_prefix(root).is_ok()
}

/// Whether the cell builder closes the socket at `path` in a directory
/// granted read-only: its path from the grant's root is one it knows.
fn closed_by_name(path: &Path, root: &Path) -> bool {
    let Ok(relative) = path.strip_prefix(root) else {
        return false;
    };
    crate::cell::SOCKETS
        .iter()
        .any(|known| Path::new(known) == relative)
}

/// What the grants say of the cell, and what its profile's rules say of that.
pub(crate) fn judged(spec: &Spec, plan: &Plan) -> io::Result<(Reading, Verdict, Option<String>)> {
    let reading = read(plan)?;
    let (verdict, reason) = judge(&reading, &spec.rules, spec.approve);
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
        profile: spec.profile.clone(),
        verdict,
        reason,
    }
}

/// `rsandbox plan`: say what the cell could do, and whether its profile
/// lets it. The cell is not built.
pub fn show(args: &[OsString]) -> ExitCode {
    // The command is not needed to read the grants, and may be left out.
    let mut all = args.to_vec();
    if !args.iter().any(|arg| arg == "--") {
        all.extend([OsString::from("--"), OsString::from("true")]);
    }
    let (spec, _command) = match crate::cell::parse(&all) {
        Ok(parsed) => parsed,
        Err(message) => {
            eprintln!("rsandbox plan: {message}\n\n{}", crate::usage::USAGE);
            return ExitCode::from(2);
        }
    };
    let _ = crate::cell::hide_command_line(b"rsandbox plan");
    let said = Plan::resolve(&spec).and_then(|plan| answer(&spec, &plan));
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

    #[test]
    fn a_refusal_ends_its_sentence_once() {
        let reading = Reading {
            posture: Posture::HasResidue,
            changes: Vec::new(),
            residue: vec!["network"],
            sockets: Vec::new(),
            credentials: Vec::new(),
            looked_everywhere: true,
        };
        let asking = |reason: &str| Rule {
            effect: Effect::RequireApproval,
            posture: vec![Posture::HasResidue],
            residue: Vec::new(),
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
}
