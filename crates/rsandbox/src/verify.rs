// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The rSandBox Project and contributors

//! `rsandbox verify`: read a record and say whether it is whole.
//!
//! A record is whole when every line is a line of rSandBox's and carries the
//! digest of the line before it. That shows a line was changed, moved or cut
//! out from inside. It cannot show that the newest lines are gone: nothing
//! follows them. For that, whoever keeps the record keeps the digest of its
//! last line somewhere else, and `--expect-last` says whether the record
//! still ends there; `--expect-line`, whether it still holds that line, and
//! so all that came before it, when the record has grown since.
//!
//! The chain is no proof of who wrote the lines: whoever can write the file
//! can write another whole record. The signatures are, to a reader who has
//! the public key from somewhere else: with `--public-key`, every line has to
//! be signed with it. Without it, the lines that say they are signed with
//! this user's own key are held to that, and of the others it is said that
//! nobody checked them.

use crate::record::{self, is_digest};
use crate::sign::{self, Public, Signer};
use serde::Serialize;
use std::ffi::OsString;
use std::process::ExitCode;

/// What a record holds, once read.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct Found {
    /// How many lines it holds.
    pub lines: usize,
    /// The id of the first cell in it.
    pub first_cell: Option<String>,
    /// The id of the last cell in it.
    pub last_cell: Option<String>,
    /// The digest of the last line: what a witness keeps. `None` in a record
    /// that holds no line.
    pub last: Option<String>,
    /// How many of the lines say that they are signed.
    pub signed: usize,
    /// How many of them are signed with a key that was there to check them
    /// with.
    pub proven: usize,
    /// The names of the keys the lines say they are signed with, in the order
    /// they come in.
    pub keys: Vec<String>,
    /// The digest of each line.
    #[serde(skip)]
    digests: Vec<String>,
}

/// What is wrong with a record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Fault {
    /// The file cannot be read as a record.
    Unreadable {
        /// Why, in a sentence.
        why: String,
    },
    /// A line that is not one of rSandBox's.
    NotALine {
        /// Which line, counting from one.
        at: usize,
        /// What is the matter with it.
        why: String,
    },
    /// A line that does not follow the one before it: something in the
    /// record was changed, moved or cut out from inside.
    Broken {
        /// Which line, counting from one.
        at: usize,
    },
    /// A line without a signature, where every line has to have one.
    Unsigned {
        /// Which line, counting from one.
        at: usize,
    },
    /// A line signed with another key than those it has to be signed with.
    OtherKey {
        /// Which line, counting from one.
        at: usize,
        /// The name of the key it says it is signed with.
        key: String,
    },
    /// A signature that does not fit its line and its key.
    Forged {
        /// Which line, counting from one.
        at: usize,
        /// The name of the key it says it is signed with.
        key: String,
    },
    /// The record holds no line with the digest a witness kept.
    NoSuchLine {
        /// The digest.
        expected: String,
    },
    /// The record does not end where the witness says it did: the newest
    /// lines are missing.
    NotWhereExpected {
        /// Where the record ends.
        last: Option<String>,
        /// Where it should.
        expected: String,
    },
}

impl Fault {
    /// The fault in a sentence.
    pub fn said(&self) -> String {
        match self {
            Fault::Unreadable { why } => why.clone(),
            Fault::NotALine { at, why } => {
                format!("line {at} of the record is not a line of rSandBox: {why}")
            }
            Fault::Broken { at } => format!(
                "line {at} of the record does not follow the line before it: \
                 something in the record was changed, moved or cut out from inside"
            ),
            Fault::Unsigned { at } => {
                format!("line {at} of the record is not signed: nothing says who wrote it")
            }
            Fault::OtherKey { at, key } => format!(
                "line {at} of the record is signed with another key than the one given: {key}"
            ),
            Fault::Forged { at, key } => format!(
                "the signature of line {at} does not hold: the line was changed after it was \
                 signed, or was never signed with the key it names, {key}"
            ),
            Fault::NoSuchLine { expected } => format!(
                "the record holds no line with the digest kept as its witness, {expected}: what \
                 the witness saw was changed or is missing"
            ),
            Fault::NotWhereExpected { last, expected } => format!(
                "the record ends at {}, not at the digest kept as its witness, {expected}: \
                 the newest lines are missing",
                last.as_deref().unwrap_or("nothing")
            ),
        }
    }

    /// The fault by name, for a program that reads the answer.
    fn named(&self) -> &'static str {
        match self {
            Fault::Unreadable { .. } => "unreadable",
            Fault::NotALine { .. } => "not-a-line",
            Fault::Broken { .. } => "broken",
            Fault::Unsigned { .. } => "unsigned",
            Fault::OtherKey { .. } => "other-key",
            Fault::Forged { .. } => "forged",
            Fault::NoSuchLine { .. } => "no-such-line",
            Fault::NotWhereExpected { .. } => "truncated",
        }
    }

    /// The line the fault was found at, when it is one line's.
    fn at(&self) -> Option<usize> {
        match self {
            Fault::NotALine { at, .. }
            | Fault::Broken { at }
            | Fault::Unsigned { at }
            | Fault::OtherKey { at, .. }
            | Fault::Forged { at, .. } => Some(*at),
            Fault::Unreadable { .. }
            | Fault::NoSuchLine { .. }
            | Fault::NotWhereExpected { .. } => None,
        }
    }
}

/// One line of a record, as rSandBox wrote it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Read {
    /// The cell the line is about.
    pub cell: String,
    /// The digest of the line before this one; `None` for the first line of
    /// a record.
    pub prev: Option<String>,
}

/// Read one line as a line of a record. Says what is the matter with it
/// otherwise.
pub fn read(line: &str) -> Result<Read, &'static str> {
    let object = serde_json::from_str::<serde_json::Value>(line)
        .ok()
        .filter(serde_json::Value::is_object)
        .ok_or("it is not one object of JSON on one line")?;
    let shape = object.get("schema").and_then(serde_json::Value::as_u64);
    if !shape.is_some_and(|shape| shape <= u64::from(record::SCHEMA)) {
        return Err("it is not the line of a record, or it was written by a later rSandBox");
    }
    let cell = object
        .get("cell")
        .and_then(serde_json::Value::as_str)
        .filter(|cell| is_digest(cell))
        .ok_or("it names no cell")?
        .to_string();
    // A signature is the last of a line and has one spelling. What only
    // looks like one is not passed over as a line without.
    if object.get("signature").is_some() && sign::split(line).is_none() {
        return Err("its signature is not as rSandBox writes one");
    }
    let prev = match object.get("prev") {
        None | Some(serde_json::Value::Null) => None,
        Some(serde_json::Value::String(prev)) if is_digest(prev) => Some(prev.clone()),
        Some(_) => {
            return Err("it does not say, in a digest, which line it follows");
        }
    };
    Ok(Read { cell, prev })
}

/// Read a record and say what it holds, or what is wrong with it. A line that
/// says it is signed with one of `keys` has to be. With `every`, every line
/// has to be signed with one of them.
pub fn check(text: &str, keys: &[Public], every: bool) -> Result<Found, Fault> {
    let mut found = Found {
        lines: 0,
        first_cell: None,
        last_cell: None,
        last: None,
        signed: 0,
        proven: 0,
        keys: Vec::new(),
        digests: Vec::new(),
    };
    // The digest of the line before the one being read.
    let mut before = None;
    for (index, line) in lines(text).enumerate() {
        let at = index + 1;
        let read = read(line).map_err(|why| Fault::NotALine {
            at,
            why: why.to_string(),
        })?;
        if read.prev != before {
            return Err(Fault::Broken { at });
        }
        match sign::split(line) {
            None if every => return Err(Fault::Unsigned { at }),
            None => {}
            Some((unsigned, signed)) => {
                match keys.iter().find(|key| key.id() == signed.id) {
                    Some(key) if signed.is_by(key, &unsigned) => found.proven += 1,
                    Some(_) => return Err(Fault::Forged { at, key: signed.id }),
                    None if every => return Err(Fault::OtherKey { at, key: signed.id }),
                    None => {}
                }
                found.signed += 1;
                if !found.keys.contains(&signed.id) {
                    found.keys.push(signed.id);
                }
            }
        }
        let own = record::digest(line.as_bytes());
        found.digests.push(own.clone());
        before = Some(own);
        found.first_cell.get_or_insert_with(|| read.cell.clone());
        found.last_cell = Some(read.cell);
        found.lines = at;
    }
    found.last = before;
    Ok(found)
}

/// Whether the record ends where its witness says.
pub fn expect(found: &Found, expected: &str) -> Result<(), Fault> {
    if found.last.as_deref() == Some(expected) {
        Ok(())
    } else {
        Err(Fault::NotWhereExpected {
            last: found.last.clone(),
            expected: expected.to_string(),
        })
    }
}

/// Whether the record holds the line a witness kept the digest of, and which
/// one it is, counting from one.
pub fn holds(found: &Found, expected: &str) -> Result<usize, Fault> {
    found
        .digests
        .iter()
        .position(|own| own == expected)
        .map(|index| index + 1)
        .ok_or_else(|| Fault::NoSuchLine {
            expected: expected.to_string(),
        })
}

/// The lines of a record: what lies between the newlines, with nothing
/// after the last one. An empty line among them is a line, and is found
/// wrong; a record with nothing in it has none.
fn lines(text: &str) -> impl Iterator<Item = &str> {
    let end = text.len().saturating_sub(usize::from(text.ends_with('\n')));
    let body = &text[..end];
    let nothing = body.is_empty();
    body.split('\n').filter(move |_| !nothing)
}

/// `rsandbox verify`: say whether the record is whole, whether it is signed
/// with the keys given and, when a witness says what it should hold or where
/// it should end, whether it does. The exit is 0 when it is, 1 when it is
/// not, 2 for a mistake in the options.
pub fn show(args: &[OsString]) -> ExitCode {
    let mut file: Option<OsString> = None;
    let mut expected: Option<String> = None;
    let mut held: Option<String> = None;
    let mut keys: Vec<OsString> = Vec::new();
    let mut json = false;
    let mut index = 0;
    let usage = |message: String| -> ExitCode {
        eprintln!("rsandbox verify: {message}\n\n{}", crate::usage::USAGE);
        ExitCode::from(2)
    };
    while let Some(arg) = args.get(index) {
        index += 1;
        if !arg.as_encoded_bytes().starts_with(b"--") {
            if file.replace(arg.clone()).is_some() {
                return usage("one record is read at a time".to_string());
            }
            continue;
        }
        // `--option value` and `--option=value` are the same.
        let (option, given) = crate::cell::split_at_first_equals(arg);
        let option = option.to_string_lossy().into_owned();
        let whole = given.is_empty() && !arg.as_encoded_bytes().ends_with(b"=");
        if option == "--json" && whole {
            json = true;
            continue;
        }
        let needs = match option.as_str() {
            "--expect-last" | "--expect-line" => "the digest of a line",
            "--public-key" => "the file of a public key",
            _ => return usage(format!("unknown option '{}'", arg.to_string_lossy())),
        };
        let given = if whole {
            index += 1;
            args.get(index - 1).cloned()
        } else {
            Some(given)
        };
        let Some(given) = given.filter(|given| !given.is_empty()) else {
            return usage(format!("{option} needs {needs}"));
        };
        if option == "--public-key" {
            keys.push(given);
            continue;
        }
        let given = given.to_string_lossy().into_owned();
        if !is_digest(&given) {
            return usage(format!(
                "{option} takes the digest of a line, 64 digits of hexadecimal, not '{given}'"
            ));
        }
        *(if option == "--expect-last" {
            &mut expected
        } else {
            &mut held
        }) = Some(given);
    }
    let Some(file) = file else {
        return usage("the record to read is needed, as rsandbox verify FILE".to_string());
    };
    let every = !keys.is_empty();
    let mut public = Vec::new();
    for key in &keys {
        match Public::read(std::path::Path::new(key)) {
            Ok(key) => public.push(key),
            // Not the record's fault: there is nothing to hold it to.
            Err(why) => return usage(why),
        }
    }
    if !every {
        public.extend(Signer::own());
    }
    let file = std::path::PathBuf::from(file);
    let read = std::fs::read_to_string(&file).map_err(|error| Fault::Unreadable {
        why: format!("cannot read the record '{}': {error}", file.display()),
    });
    let found = read.and_then(|text| check(&text, &public, every));
    let last = found.as_ref().ok().and_then(|found| found.last.clone());
    let outcome = found.and_then(|found| {
        let at = match held.as_deref() {
            None => None,
            Some(held) => Some(holds(&found, held)?),
        };
        if let Some(expected) = expected.as_deref() {
            expect(&found, expected)?;
        }
        Ok((found, at))
    });
    let file = file.display().to_string();
    match outcome {
        Ok((found, at)) => {
            if json {
                let said = serde_json::json!({
                    "file": file,
                    "whole": true,
                    "lines": found.lines,
                    "first_cell": found.first_cell,
                    "last_cell": found.last_cell,
                    "last": found.last,
                    "expected": expected,
                    "expected_line": held,
                    "expected_line_at": at,
                    "signed": found.signed,
                    "proven": found.proven,
                    "keys": found.keys,
                });
                println!("{said}");
            } else {
                println!(
                    "whole: {} {}, {} {}",
                    found.lines,
                    line_word(found.lines),
                    if expected.is_some() {
                        "and it ends where its witness says, at"
                    } else {
                        "the last ending at"
                    },
                    found.last.as_deref().unwrap_or("nothing")
                );
                if let Some(at) = at {
                    println!("line {at} is the one its witness saw: all up to it is as it was");
                }
                if found.lines > 0 {
                    println!("{}", signatures(&found, every));
                }
            }
            ExitCode::SUCCESS
        }
        Err(fault) => {
            if json {
                let said = serde_json::json!({
                    "file": file,
                    "whole": false,
                    "fault": fault.named(),
                    "at": fault.at(),
                    "last": last,
                    "expected": expected,
                    "said": fault.said(),
                });
                println!("{said}");
            } else {
                eprintln!("rsandbox verify: {}", fault.said());
            }
            ExitCode::from(1)
        }
    }
}

/// What the signatures of a whole record say, and what they do not.
fn signatures(found: &Found, every: bool) -> String {
    let unsigned = found.lines - found.signed;
    let unchecked = found.signed - found.proven;
    let mut said = if every {
        format!(
            "signed: every line, with the key given ({})",
            found.keys.join(", ")
        )
    } else if found.proven == found.lines {
        "signed: every line, with this user's own key".to_string()
    } else if found.proven > 0 {
        format!("signed: {} with this user's own key", found.proven)
    } else if found.signed == 0 {
        "signed: none".to_string()
    } else {
        "signed: none with a key that is here".to_string()
    };
    if unchecked > 0 {
        said.push_str(&format!(
            "; {unchecked} with a key that is not here, which nobody checked: give the key with \
             --public-key"
        ));
    }
    if unsigned > 0 && found.signed > 0 {
        said.push_str(&format!("; {unsigned} not signed"));
    }
    said
}

fn line_word(lines: usize) -> &'static str {
    if lines == 1 { "line" } else { "lines" }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    fn line(cell: char, prev: Option<&str>) -> String {
        let prev = match prev {
            Some(prev) => format!("\"{prev}\""),
            None => "null".to_string(),
        };
        format!(
            "{{\"schema\":1,\"cell\":\"{}\",\"prev\":{prev},\"ended\":\"exit\"}}",
            cell.to_string().repeat(64)
        )
    }

    fn record(count: usize) -> Vec<String> {
        let mut lines = Vec::new();
        let mut before = None;
        for cell in 'a'.. {
            if lines.len() == count {
                break;
            }
            lines.push(line(cell, before.as_deref()));
            before = Some(record::digest(lines.last().unwrap().as_bytes()));
        }
        lines
    }

    #[test]
    fn a_record_as_written_is_whole() {
        let lines = record(4);
        let found = check(&lines.join("\n"), &[], false).unwrap();
        assert_eq!(found.lines, 4);
        assert_eq!(found.first_cell.as_deref(), Some("a".repeat(64).as_str()));
        assert_eq!(found.last_cell.as_deref(), Some("d".repeat(64).as_str()));
        assert_eq!(
            found.last.as_deref(),
            Some(record::digest(lines[3].as_bytes()).as_str())
        );
        // With its final newline, and with nothing at all.
        assert_eq!(
            check(&format!("{}\n", lines.join("\n")), &[], false).unwrap(),
            found
        );
        assert_eq!(
            check("", &[], false).unwrap(),
            Found {
                lines: 0,
                first_cell: None,
                last_cell: None,
                last: None,
                signed: 0,
                proven: 0,
                keys: Vec::new(),
                digests: Vec::new(),
            }
        );
        assert_eq!(expect(&found, &record::digest(lines[3].as_bytes())), Ok(()));
    }

    #[test]
    fn every_change_is_found_and_named() {
        let lines = record(4);
        let whole = lines.join("\n");
        // An edit.
        let mut edited = lines.clone();
        edited[1] = edited[1].replace("\"exit\"", "\"time-limit\"");
        assert_eq!(
            check(&edited.join("\n"), &[], false),
            Err(Fault::Broken { at: 3 })
        );
        // A reorder.
        let mut moved = lines.clone();
        moved.swap(0, 1);
        // The line that came second now comes first, and says it follows one.
        assert_eq!(
            check(&moved.join("\n"), &[], false),
            Err(Fault::Broken { at: 1 })
        );
        // An interior deletion.
        let mut cut = lines.clone();
        cut.remove(1);
        assert_eq!(
            check(&cut.join("\n"), &[], false),
            Err(Fault::Broken { at: 2 })
        );
        // The newest lines cut off: nothing follows them, so only a witness knows.
        let truncated = lines[..2].join("\n");
        let found = check(&truncated, &[], false).unwrap();
        assert_eq!(found.lines, 2);
        let witness = record::digest(lines[3].as_bytes());
        assert!(matches!(
            expect(&found, &witness),
            Err(Fault::NotWhereExpected { .. })
        ));
        assert!(expect(&found, &record::digest(lines[1].as_bytes())).is_ok());
        assert_eq!(check(&whole, &[], false).unwrap().lines, 4);
    }

    #[test]
    fn what_is_not_a_line_says_what_is_the_matter() {
        let lines = record(2);
        for (text, at) in [
            (format!("{}\nnot json\n", lines[0]), 2),
            (format!("{}\n{{\"schema\":2}}\n", lines[0]), 2),
            (format!("{}\n{{\"schema\":1}}\n", lines[0]), 2),
            // An empty line where a line should be.
            (format!("{}\n\n", lines[0]), 2),
            (format!("\n{}\n", lines[0]), 1),
            ("just words".to_string(), 1),
        ] {
            match check(&text, &[], false) {
                Err(Fault::NotALine { at: found, .. }) => assert_eq!(found, at, "{text}"),
                other => panic!("{text}: {other:?}"),
            }
        }
        let fault = check("garbage", &[], false).unwrap_err();
        assert!(
            fault
                .said()
                .starts_with("line 1 of the record is not a line of rSandBox")
        );
    }
}
