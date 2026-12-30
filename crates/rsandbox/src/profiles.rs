// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The rSandBox Project and contributors

//! Profiles: a named set of grants, and what it asks of a cell's posture.
//!
//! `rsandbox run --profile build --rw "$PWD" -- make` starts from the
//! profile's grants and adds what the command line names. A profile is JSON,
//! so no parser was written for it: the built-in ones are files beside the
//! source ([`built_in`]), and any file of the same shape is one too
//! (`--profile /path/to/it.json`).
//!
//! What no built-in profile grants: the home directory of any user, a socket
//! of the host, the network, a device. A caller that needs one names it
//! itself, and the profile's rules then ask for a person, for a cell that
//! reaches a socket, a device or the network leaves residue.
//!
//! The profiles of the host's tools (`browser`, `desktop`, `device`) carry
//! what the recipes in [tools.md](../../docs/tools.md) were found to need,
//! and no more. Each recipe is a test of the suite, run where the host has
//! the tool; what was not run is said there.
//!
//! A path in a profile is absolute, as on the command line, and nothing in
//! one is expanded: no `~`, no variable.

use crate::cell::{self, Spec};
use crate::posture::Rule;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::ffi::OsString;
use std::path::Path;

/// The built-in profiles, by name and as they are written: three for work,
/// and three for the host's tools.
pub fn built_in() -> &'static [(&'static str, &'static str)] {
    &[
        ("shell", include_str!("../profiles/shell.json")),
        ("build", include_str!("../profiles/build.json")),
        ("workspace", include_str!("../profiles/workspace.json")),
        ("browser", include_str!("../profiles/browser.json")),
        ("desktop", include_str!("../profiles/desktop.json")),
        ("device", include_str!("../profiles/device.json")),
        ("poc", include_str!("../profiles/poc.json")),
        ("package", include_str!("../profiles/package.json")),
    ]
}

/// A profile, as its file holds it. A field that is not named here makes the
/// file no profile: a name misspelt would otherwise grant nothing, quietly.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Profile {
    /// What it is for, in a sentence.
    pub description: String,
    /// Paths the cell may read.
    #[serde(default)]
    pub ro: Vec<String>,
    /// Paths the cell may read where the system keeps them as directories,
    /// and that are passed over where the system has them not, or keeps them
    /// as links into `/usr`. The loader of one architecture lives where
    /// another has nothing; a merged system has `/bin` inside `/usr`; and the
    /// cache of the system's fonts, which a program that draws text reads on
    /// every start, is under `/var/cache` where the system has one. A cell
    /// that has `/usr` has such a link by the cell builder.
    #[serde(default)]
    pub ro_if_there: Vec<String>,
    /// Paths the cell may change.
    #[serde(default)]
    pub rw: Vec<String>,
    /// Empty directories of the cell's own.
    #[serde(default)]
    pub tmpfs: Vec<String>,
    /// The most each of them may hold, as `--tmpfs-size` takes it, where the
    /// command line names none.
    #[serde(default)]
    pub tmpfs_size: Option<String>,
    /// Variables of the cell's environment.
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    /// Places the cell may reach through its gate, as `--reach` takes them;
    /// added to the ones the command line names.
    #[serde(default)]
    pub reach: Vec<String>,
    /// The most processes the cell may run at once, where the command line
    /// names none.
    #[serde(default)]
    pub pids: Option<u64>,
    /// Whether the cell has no device files.
    #[serde(default)]
    pub nodev: bool,
    /// Groups of system calls the cell may make beside those every cell may,
    /// as `--calls` takes them; added to the ones the command line names.
    #[serde(default)]
    pub calls: Vec<String>,
    /// The longest the cell may live, in seconds, where the command line
    /// names none.
    #[serde(default)]
    pub time: Option<u32>,
    /// The most memory the cell may hold, as `--memory` takes it, where the
    /// command line names none.
    #[serde(default)]
    pub memory: Option<String>,
    /// The processor time the cell may use, as `--cpus` takes it, where the
    /// command line names none.
    #[serde(default)]
    pub cpus: Option<String>,
    /// What the profile asks of a cell's posture.
    #[serde(default)]
    pub rules: Vec<Rule>,
    /// Host paths that hold confidential data, as `--confidential` marks
    /// them: they grant nothing.
    #[serde(default)]
    pub confidential: Vec<String>,
}

/// The profile that goes by `named`: one of the built-in ones, or a file.
pub fn load(named: &str) -> Result<Profile, String> {
    let from_file;
    let text = match built_in().iter().find(|(name, _)| *name == named) {
        Some((_, text)) => *text,
        None => match std::fs::read_to_string(Path::new(named)) {
            Ok(read) => {
                from_file = read;
                from_file.as_str()
            }
            // A relative name was tried as a file where this stands.
            Err(error) => {
                return Err(format!(
                    "'{named}' is neither a built-in profile ({}) nor a file rSandBox can \
                     read: {error}",
                    names().join(", ")
                ));
            }
        },
    };
    read(text, named)
}

/// The profile in the `text` of a file: every rule one a profile may hold.
pub fn read(text: &str, named: &str) -> Result<Profile, String> {
    let mut profile: Profile = serde_json::from_str(text)
        .map_err(|error| format!("the profile '{named}' is not one rSandBox can read: {error}"))?;
    for rule in &mut profile.rules {
        // A reason is said in the refusal as the rule holds it, and kept in
        // the record: the whitespace at its ends is not part of it.
        rule.reason = rule
            .reason
            .take()
            .map(|reason| reason.trim().to_string())
            .filter(|reason| !reason.is_empty());
        rule.checked()
            .map_err(|error| format!("the profile '{named}', in one of its rules: {error}"))?;
    }
    for (field, limit) in [
        ("pids", profile.pids),
        ("time", profile.time.map(u64::from)),
    ] {
        if limit == Some(0) {
            return Err(format!(
                "the profile '{named}', in '{field}': it is a limit, and a limit is 1 \
                 or more; leave it out to leave the matter to the system"
            ));
        }
    }
    if let Some(memory) = &profile.memory {
        crate::limits::memory("memory", memory)
            .map_err(|error| format!("the profile '{named}', in 'memory': {error}"))?;
    }
    if let Some(size) = &profile.tmpfs_size {
        crate::limits::tmpfs_size("tmpfs_size", size)
            .map_err(|error| format!("the profile '{named}', in 'tmpfs_size': {error}"))?;
    }
    if let Some(cpus) = &profile.cpus {
        crate::limits::cpus("cpus", cpus)
            .map_err(|error| format!("the profile '{named}', in 'cpus': {error}"))?;
    }
    for rule in &profile.reach {
        crate::gate::Rule::parse(rule)
            .map_err(|error| format!("the profile '{named}', in 'reach': {error}"))?;
    }
    for group in &profile.calls {
        cell::calls("calls", group)
            .map_err(|error| format!("the profile '{named}', in 'calls': {error}"))?;
    }
    Ok(profile)
}

fn names() -> Vec<&'static str> {
    built_in().iter().map(|(name, _)| *name).collect()
}

/// Whether a directory of `ro_if_there` is one a cell that has `/usr` has
/// already: the system has it not, or keeps it as a link into `/usr`. A link
/// anywhere else is a directory of its own, and is granted.
fn kept_by_usr(path: &str) -> bool {
    match std::fs::symlink_metadata(path) {
        Err(_) => true,
        Ok(held) => {
            held.file_type().is_symlink()
                && std::fs::canonicalize(path).is_ok_and(|target| target.starts_with("/usr"))
        }
    }
}

impl Profile {
    /// Add the profile's grants to `spec` as its options would, and its
    /// rules to the spec. What the command line said before is kept: a
    /// limit named there is not replaced by the profile's.
    pub fn apply(self, named: &str, spec: &mut Spec) -> Result<(), String> {
        let Profile {
            description,
            ro,
            ro_if_there,
            rw,
            tmpfs,
            tmpfs_size,
            env,
            reach,
            pids,
            nodev,
            calls,
            time,
            memory,
            cpus,
            rules,
            confidential,
        } = self;
        let said =
            |field: &str, error: String| format!("the profile '{named}', in '{field}': {error}");
        let mut grant = |field: &str, option: &str, paths: Vec<String>, if_there: bool| {
            for path in paths {
                if if_there && kept_by_usr(&path) {
                    continue;
                }
                cell::grant(spec, std::ffi::OsStr::new(option), &OsString::from(path))
                    .map_err(|error| said(field, error))?;
            }
            Ok::<(), String>(())
        };
        grant("ro", "--ro", ro, false)?;
        grant("ro_if_there", "--ro", ro_if_there, true)?;
        grant("rw", "--rw", rw, false)?;
        for dir in tmpfs {
            let dir = cell::absolute(&OsString::from(dir), "tmpfs")
                .map_err(|error| said("tmpfs", error))?;
            spec.tmpfs.push(dir);
        }
        for (key, value) in env {
            let pair = cell::variable("env", &format!("{key}={value}"))
                .map_err(|error| said("env", error))?;
            spec.env.push(pair);
        }
        if let Some(pids) = pids {
            if spec.max_processes == 0 {
                spec.max_processes = pids;
            }
        }
        if let Some(time) = time {
            if spec.time_limit.is_none() {
                spec.time_limit = Some(time);
            }
        }
        for rule in reach {
            let rule = crate::gate::Rule::parse(&rule).map_err(|error| said("reach", error))?;
            spec.reach
                .get_or_insert_with(crate::gate::Rules::default)
                .take(rule);
        }
        if let (Some(size), None) = (tmpfs_size, spec.tmpfs_size) {
            spec.tmpfs_size = Some(
                crate::limits::tmpfs_size("tmpfs_size", &size)
                    .map_err(|e| said("tmpfs_size", e))?,
            );
        }
        if let (Some(memory), None) = (memory, spec.limits.memory) {
            spec.limits.memory =
                Some(crate::limits::memory("memory", &memory).map_err(|e| said("memory", e))?);
        }
        if let (Some(cpus), None) = (cpus, spec.limits.cpu) {
            spec.limits.cpu =
                Some(crate::limits::cpus("cpus", &cpus).map_err(|e| said("cpus", e))?);
        }
        if nodev {
            spec.dev = false;
        }
        for group in calls {
            let group = cell::calls("calls", &group).map_err(|error| said("calls", error))?;
            spec.open(group);
        }
        for path in confidential {
            let path = cell::absolute(&OsString::from(path), "confidential")
                .map_err(|error| said("confidential", error))?;
            spec.confidential.push(path);
        }
        spec.rules = rules;
        spec.profile = Some(Named {
            name: named.to_string(),
            description,
        });
        Ok(())
    }
}

/// A profile as a spec names it: by name, and what it is for.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Named {
    /// Its name on the command line.
    pub name: String,
    /// What it is for, in the sentence its file holds.
    pub description: String,
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use crate::posture::{Effect, Posture, Reading};
    use rsandbox_sys::linux::seccomp::Group;
    use std::path::{Path, PathBuf};

    fn empty() -> Spec {
        Spec {
            grants: Vec::new(),
            tmpfs: Vec::new(),
            tmpfs_size: None,
            env: Vec::new(),
            cwd: PathBuf::from("/"),
            dev: true,
            calls: Vec::new(),
            max_processes: 0,
            limits: crate::limits::Limits::default(),
            network: None,
            time_limit: None,
            reach: None,
            engagement: None,
            notice: None,
            record: None,
            record_key: None,
            sign_key: None,
            unsigned: false,
            send_journal: false,
            profile: None,
            rules: Vec::new(),
            approve: false,
            confidential: Vec::new(),
            id: String::new(),
        }
    }

    fn reading(posture: Posture) -> Reading {
        Reading {
            posture,
            changes: Vec::new(),
            residue: if posture == Posture::HasResidue {
                vec!["network"]
            } else {
                Vec::new()
            },
            sockets: Vec::new(),
            credentials: Vec::new(),
            looked_everywhere: true,
            exposure: Default::default(),
        }
    }

    #[test]
    fn every_built_in_profile_reads_and_grants_no_more_than_it_says() {
        for (name, text) in built_in() {
            let profile = load(name).unwrap();
            assert!(!profile.description.is_empty(), "{name}");
            assert!(profile.rw.is_empty(), "{name} changes nothing by itself");
            let description = profile.description.clone();
            let mut spec = empty();
            profile.apply(name, &mut spec).unwrap();
            assert_eq!(
                spec.profile.as_ref().map(|profile| profile.name.as_str()),
                Some(*name)
            );
            assert!(spec.network.is_none());
            assert!(spec.max_processes > 0, "{name} bounds the processes");
            // Every path is a system directory, granted for reading: no
            // home of any user, no socket, nothing to change. The one that
            // is not under /usr or /etc is the cache of the system's fonts.
            for grant in &spec.grants {
                let source = grant.source.display().to_string();
                assert!(!grant.writable, "{name}: {source}");
                assert!(
                    [
                        "/usr",
                        "/etc",
                        "/bin",
                        "/sbin",
                        "/lib",
                        "/lib64",
                        "/var/cache/fontconfig"
                    ]
                    .iter()
                    .any(|root| Path::new(&source).starts_with(root)),
                    "{name} grants {source}"
                );
            }
            // The research profiles decide for themselves (the test after this).
            if !RESEARCH.contains(name) {
                // A person is asked before residue, and for nothing else.
                let asking = spec
                    .rules
                    .iter()
                    .find(|rule| rule.effect == Effect::RequireApproval && rule.exposure.is_none())
                    .unwrap();
                assert!(asking.is_for(&reading(Posture::HasResidue)));
                assert!(!asking.is_for(&reading(Posture::FileReversible)));
                assert!(!asking.is_for(&reading(Posture::NothingToUndo)));
                // And before a cell that is exposed, whatever its posture, with a
                // reason that says why; never before one that is not.
                let exposure = spec
                    .rules
                    .iter()
                    .find(|rule| rule.exposure == Some(true))
                    .unwrap();
                assert_eq!(exposure.effect, Effect::RequireApproval, "{name}");
                assert!(
                    exposure
                        .reason
                        .as_deref()
                        .is_some_and(|why| why.contains("leaks"))
                );
                let mut exposed = reading(Posture::HasResidue);
                exposed.exposure.exposed = true;
                assert!(exposure.is_for(&exposed));
                assert!(!exposure.is_for(&reading(Posture::HasResidue)));
            }
            // The same text, read as a file, is the same profile.
            let path = std::env::temp_dir().join(format!(
                "rsandbox-profile-{name}-{}.json",
                std::process::id()
            ));
            std::fs::write(&path, text).unwrap();
            let read: Profile = serde_json::from_str(text).unwrap();
            assert_eq!(read.description, description);
            std::fs::remove_file(&path).unwrap();
        }
    }

    /// The profiles for security research: code to distrust.
    const RESEARCH: [&str; 2] = ["poc", "package"];

    #[test]
    fn the_research_profiles_refuse_exposure_and_bound_everything() {
        for name in RESEARCH {
            let mut spec = empty();
            load(name).unwrap().apply(name, &mut spec).unwrap();
            // Exposure is refused, not put to a person.
            let exposure = spec
                .rules
                .iter()
                .find(|rule| rule.exposure == Some(true))
                .unwrap();
            assert_eq!(exposure.effect, Effect::Deny, "{name}");
            assert!(
                exposure
                    .reason
                    .as_deref()
                    .is_some_and(|why| why.contains("leak"))
            );
            // Every limit is set.
            assert!(spec.time_limit.is_some(), "{name}");
            assert!(spec.max_processes > 0, "{name}");
            assert!(spec.limits.memory.is_some(), "{name}");
            assert!(spec.limits.cpu.is_some(), "{name}");
            assert!(spec.tmpfs_size.is_some(), "{name}");
            // Residue of a socket or a device is put to a person.
            let mut socket = reading(Posture::HasResidue);
            socket.residue = vec!["socket"];
            let (verdict, _) = crate::posture::judge(&socket, &spec.rules, false);
            assert_eq!(verdict, crate::posture::Verdict::NeedsAPerson, "{name}");
        }
        // A proof of concept reaches nothing unless the command line says so.
        let mut poc = empty();
        load("poc").unwrap().apply("poc", &mut poc).unwrap();
        assert!(poc.reach.is_none() && poc.network.is_none());
        // A package reaches the registries alone, by name, on 443.
        let mut package = empty();
        load("package")
            .unwrap()
            .apply("package", &mut package)
            .unwrap();
        let rules = package.reach.as_ref().unwrap().said();
        assert_eq!(
            rules,
            [
                "registry.npmjs.org:443",
                "pypi.org:443",
                "files.pythonhosted.org:443",
                "crates.io:443",
                "proxy.golang.org:443",
                "sum.golang.org:443",
                "rubygems.org:443",
            ]
        );
        // Its network, which is its purpose, is not put to a person.
        let mut network = reading(Posture::HasResidue);
        network.residue = vec!["network"];
        let (verdict, _) = crate::posture::judge(&network, &package.rules, false);
        assert_eq!(verdict, crate::posture::Verdict::Allow);
    }

    #[test]
    fn a_rule_of_reach_in_a_profile_must_be_one() {
        let refused = read(
            r#"{"description": "x", "reach": ["example.com:99999"]}"#,
            "x",
        )
        .unwrap_err();
        assert!(refused.contains("in 'reach'"), "{refused}");
    }

    #[test]
    fn what_is_not_a_profile_says_so() {
        assert!(load("no-such-profile").unwrap_err().contains(
            "is neither a built-in profile (shell, build, workspace, browser, desktop, device, poc, package)"
        ));
        let path = std::env::temp_dir().join(format!(
            "rsandbox-profile-mistake-{}.json",
            std::process::id()
        ));
        let refused = |text: &str, said: &str| {
            std::fs::write(&path, text).unwrap();
            let error = load(path.to_str().unwrap()).unwrap_err();
            assert!(error.contains(said), "{text}: {error}");
        };
        // A field misspelt is refused, not ignored.
        refused(
            r#"{"description": "x", "efect": "allow"}"#,
            "is not one rSandBox can read",
        );
        // A rule that needs a person, or denies, says why.
        refused(
            r#"{"description": "x", "rules": [{"effect": "deny"}]}"#,
            "says why",
        );
        // A limit of nothing is no limit.
        refused(r#"{"description": "x", "pids": 0}"#, "a limit is 1 or more");
        // A residue that is no kind.
        refused(
            r#"{"description": "x", "rules": [{"effect": "deny", "reason": "r", "residue": ["magic"]}]}"#,
            "which is no kind",
        );
        // What a field asks for is looked at when the profile is read, and not
        // only when a cell is made with it.
        for (field, value) in [
            ("calls", r#"["debug", "all"]"#),
            ("reach", r#"["lab.example:none"]"#),
            ("memory", r#""much""#),
            ("cpus", r#""none""#),
            ("tmpfs_size", r#""much""#),
        ] {
            refused(
                &format!(r#"{{"description": "x", "{field}": {value}}}"#),
                &format!("in '{field}': "),
            );
        }
        std::fs::remove_file(&path).unwrap();
        // A path that is not absolute, and a variable that is the cell's own.
        let mut spec = empty();
        let refused = Profile {
            description: "x".to_string(),
            ro: Vec::new(),
            ro_if_there: Vec::new(),
            rw: Vec::new(),
            tmpfs: vec!["rel".to_string()],
            tmpfs_size: None,
            env: BTreeMap::new(),
            reach: Vec::new(),
            pids: None,
            nodev: false,
            calls: Vec::new(),
            time: None,
            memory: None,
            cpus: None,
            rules: Vec::new(),
            confidential: Vec::new(),
        }
        .apply("x", &mut spec)
        .unwrap_err();
        assert!(
            refused.contains("in 'tmpfs'") && refused.contains("absolute"),
            "{refused}"
        );
        let mut env = BTreeMap::new();
        env.insert("RSANDBOX_CELL".to_string(), "1".repeat(64));
        let refused = Profile {
            description: "x".to_string(),
            ro: Vec::new(),
            ro_if_there: Vec::new(),
            rw: Vec::new(),
            tmpfs: Vec::new(),
            tmpfs_size: None,
            env,
            reach: Vec::new(),
            pids: None,
            nodev: false,
            calls: Vec::new(),
            time: None,
            memory: None,
            cpus: None,
            rules: Vec::new(),
            confidential: Vec::new(),
        }
        .apply("x", &mut spec)
        .unwrap_err();
        assert!(
            refused.contains("RSANDBOX_CELL is the cell's own"),
            "{refused}"
        );
        // What the command line said first is kept.
        let mut spec = empty();
        spec.max_processes = 7;
        spec.open(Group::Numa);
        spec.time_limit = Some(3);
        Profile {
            description: "x".to_string(),
            ro: vec!["/etc".to_string()],
            ro_if_there: vec!["/no/such/dir/anywhere/at/all".to_string()],
            rw: Vec::new(),
            tmpfs: Vec::new(),
            tmpfs_size: None,
            env: BTreeMap::new(),
            reach: Vec::new(),
            pids: Some(500),
            nodev: true,
            calls: vec!["debug".to_string()],
            time: Some(600),
            memory: Some("1G".to_string()),
            cpus: Some("2".to_string()),
            rules: Vec::new(),
            confidential: Vec::new(),
        }
        .apply("x", &mut spec)
        .unwrap();
        assert_eq!((spec.max_processes, spec.time_limit), (7, Some(3)));
        assert_eq!(spec.limits.memory, Some(1 << 30));
        assert_eq!(spec.limits.cpu, Some(2000));
        assert!(!spec.dev);
        // What it opens is opened beside what the command line did.
        assert_eq!(spec.calls, [Group::Debug, Group::Numa]);
        assert_eq!(spec.grants.len(), 1);
    }
}
