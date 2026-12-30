// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The rSandBox Project and contributors

//! `rsandbox verify` over any bytes: a record is whatever a file holds.
//!
//! Whatever the bytes, reading them must end, and say one thing: whole, not
//! whole, or not where the witness says. What is found whole must be lines
//! that each name a cell and each follow the one before, and must end where
//! its own last digest, kept as a witness, says.

#![no_main]

use libfuzzer_sys::fuzz_target;
use rsandbox_fuzz::record::digest;
use rsandbox_fuzz::verify::{Fault, check, expect, holds};

fuzz_target!(|data: &[u8]| {
    let text = String::from_utf8_lossy(data);
    // Not whole: one of the faults, each in a sentence.
    let Ok(found) = check(&text, &[], false) else {
        return;
    };
    // As many lines as the text holds, each naming a cell.
    let end = text.len().saturating_sub(usize::from(text.ends_with('\n')));
    let body = &text[..end];
    assert_eq!(
        found.lines,
        body.split('\n').count() - usize::from(body.is_empty())
    );
    assert_eq!(found.first_cell.is_some(), found.lines > 0, "{found:?}");
    assert_eq!(found.last_cell.is_some(), found.lines > 0, "{found:?}");
    // Signatures are counted, and none is taken for proven: no key was given.
    // Where every line has to be signed by one, only an empty record passes.
    assert!(
        found.signed <= found.lines && found.proven == 0,
        "{found:?}"
    );
    assert_eq!(found.keys.is_empty(), found.signed == 0, "{found:?}");
    assert_eq!(check(&text, &[], true).is_ok(), found.lines == 0);
    if let Some(last) = found.last.as_deref() {
        // The digest of the last line as it stands there is what it says, and
        // kept as a witness, it is where the record ends.
        let raw = body.rsplit('\n').next().unwrap_or_default();
        assert_eq!(digest(raw.as_bytes()), last);
        assert_eq!(expect(&found, last), Ok(()));
        assert_eq!(holds(&found, last), Ok(found.lines));
        // A digest that is no line's is never where a whole record is said
        // to end.
        let other = if last.starts_with('0') { "f" } else { "0" }.repeat(64);
        assert_eq!(
            expect(&found, &other),
            Err(Fault::NotWhereExpected {
                last: Some(last.to_string()),
                expected: other,
            })
        );
    }
});
