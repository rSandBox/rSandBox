// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The rSandBox Project and contributors

//! `rsandbox verify`: read a record and say whether it is whole.
//!
//! A record is whole when every line is a line of rSandBox's and carries the
//! digest of the line before it. That shows a line was changed, moved or cut
//! out from inside. It cannot show that the newest lines are gone: nothing
//! follows them. For that, whoever keeps the record keeps the digest of its
//! last line somewhere else, and `--expect-last` says whether the record
//! still ends there.

use crate::record::{self, is_digest};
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
            Fault::NotWhereExpected { .. } => "truncated",
        }
    }

    /// The line the fault was found at, when it is one line's.
    fn at(&self) -> Option<usize> {
        match self {
            Fault::NotALine { at, .. } | Fault::Broken { at } => Some(*at),
            _ => None,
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
    let prev = match object.get("prev") {
        None | Some(serde_json::Value::Null) => None,
        Some(serde_json::Value::String(prev)) if is_digest(prev) => Some(prev.clone()),
        Some(_) => {
            return Err("it does not say, in a digest, which line it follows");
        }
    };
    Ok(Read { cell, prev })
}

/// Read a record and say what it holds, or what is wrong with it.
pub fn check(text: &str) -> Result<Found, Fault> {
    let mut found = Found {
        lines: 0,
        first_cell: None,
        last_cell: None,
        last: None,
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
        before = Some(record::digest(line.as_bytes()));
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

/// The lines of a record: what lies between the newlines, with nothing
/// after the last one. An empty line among them is a line, and is found
/// wrong; a record with nothing in it has none.
fn lines(text: &str) -> impl Iterator<Item = &str> {
    let end = text.len().saturating_sub(usize::from(text.ends_with('\n')));
    let body = &text[..end];
    let nothing = body.is_empty();
    body.split('\n').filter(move |_| !nothing)
}

/// `rsandbox verify`: say whether the record is whole and, when a witness
/// says where it should end, whether it ends there. The exit is 0 when it
/// is, 1 when it is not, 2 for a mistake in the options.
pub fn show(args: &[OsString]) -> ExitCode {
    let mut file: Option<String> = None;
    let mut expected: Option<String> = None;
    let mut json = false;
    let mut index = 0;
    let usage = |message: String| -> ExitCode {
        eprintln!("rsandbox verify: {message}\n\n{}", crate::usage::USAGE);
        ExitCode::from(2)
    };
    while let Some(arg) = args.get(index) {
        index += 1;
        let arg = arg.to_string_lossy().into_owned();
        match arg.as_str() {
            "--json" => json = true,
            "--expect-last" => {
                let Some(found) = args.get(index) else {
                    return usage("--expect-last needs the digest of a line".to_string());
                };
                expected = Some(found.to_string_lossy().into_owned());
                index += 1;
            }
            other if other.starts_with("--expect-last=") => {
                expected = Some(other["--expect-last=".len()..].to_string());
            }
            other if other.starts_with("--") => {
                return usage(format!("unknown option '{other}'"));
            }
            other => {
                if file.is_some() {
                    return usage("one record is read at a time".to_string());
                }
                file = Some(other.to_string());
            }
        }
    }
    let Some(file) = file else {
        return usage("the record to read is needed, as rsandbox verify FILE".to_string());
    };
    if let Some(expected) = &expected {
        if !is_digest(expected) {
            return usage(format!(
                "--expect-last takes the digest of a line, 64 digits of hexadecimal, not \
                 '{expected}'"
            ));
        }
    }
    let read = std::fs::read_to_string(&file).map_err(|error| Fault::Unreadable {
        why: format!("cannot read the record '{file}': {error}"),
    });
    let found = read.and_then(|text| check(&text));
    let last = found.as_ref().ok().and_then(|found| found.last.clone());
    let outcome = found.and_then(|found| match expected.as_deref() {
        None => Ok(found),
        Some(expected) => expect(&found, expected).map(|()| found),
    });
    match outcome {
        Ok(found) => {
            if json {
                let said = serde_json::json!({
                    "file": file,
                    "whole": true,
                    "lines": found.lines,
                    "first_cell": found.first_cell,
                    "last_cell": found.last_cell,
                    "last": found.last,
                    "expected": expected,
                });
                println!("{said}");
            } else if expected.is_some() {
                println!(
                    "whole: {} {}, and it ends where its witness says, at {}",
                    found.lines,
                    line_word(found.lines),
                    found.last.as_deref().unwrap_or("nothing")
                );
            } else {
                println!(
                    "whole: {} {}, the last ending at {}",
                    found.lines,
                    line_word(found.lines),
                    found.last.as_deref().unwrap_or("nothing")
                );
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
        let found = check(&lines.join("\n")).unwrap();
        assert_eq!(found.lines, 4);
        assert_eq!(found.first_cell.as_deref(), Some("a".repeat(64).as_str()));
        assert_eq!(found.last_cell.as_deref(), Some("d".repeat(64).as_str()));
        assert_eq!(
            found.last.as_deref(),
            Some(record::digest(lines[3].as_bytes()).as_str())
        );
        // With its final newline, and with nothing at all.
        assert_eq!(check(&format!("{}\n", lines.join("\n"))).unwrap(), found);
        assert_eq!(
            check("").unwrap(),
            Found {
                lines: 0,
                first_cell: None,
                last_cell: None,
                last: None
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
        assert_eq!(check(&edited.join("\n")), Err(Fault::Broken { at: 3 }));
        // A reorder.
        let mut moved = lines.clone();
        moved.swap(0, 1);
        // The line that came second now comes first, and says it follows one.
        assert_eq!(check(&moved.join("\n")), Err(Fault::Broken { at: 1 }));
        // An interior deletion.
        let mut cut = lines.clone();
        cut.remove(1);
        assert_eq!(check(&cut.join("\n")), Err(Fault::Broken { at: 2 }));
        // The newest lines cut off: nothing follows them, so only a witness knows.
        let truncated = lines[..2].join("\n");
        let found = check(&truncated).unwrap();
        assert_eq!(found.lines, 2);
        let witness = record::digest(lines[3].as_bytes());
        assert!(matches!(
            expect(&found, &witness),
            Err(Fault::NotWhereExpected { .. })
        ));
        assert!(expect(&found, &record::digest(lines[1].as_bytes())).is_ok());
        assert_eq!(check(&whole).unwrap().lines, 4);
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
            match check(&text) {
                Err(Fault::NotALine { at: found, .. }) => assert_eq!(found, at, "{text}"),
                other => panic!("{text}: {other:?}"),
            }
        }
        let fault = check("garbage").unwrap_err();
        assert!(
            fault
                .said()
                .starts_with("line 1 of the record is not a line of rSandBox")
        );
    }
}
