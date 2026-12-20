// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The rSandBox Project and contributors

//! The reader of what a program says first in a tunnel, over any bytes. It
//! must end in an answer, never a panic or an endless loop; a name it reads
//! is a domain name, held as the gate holds one; and an answer it gave
//! stays the same whatever comes after: what the gate decided on the bytes
//! it had, more bytes cannot change.

#![no_main]

use libfuzzer_sys::fuzz_target;
use rsandbox_fuzz::{gate, tls};

fuzz_target!(|data: &[u8]| {
    let shown = tls::hello(data);
    match &shown {
        tls::Hello::Named(name) => {
            let parsed = gate::Name::parse(name).expect("a name the hello gives is a domain name");
            assert_eq!(parsed.text(), name);
        }
        tls::Hello::More => return,
        tls::Hello::NotTls | tls::Hello::Unnamed | tls::Hello::Broken(_) => {}
    }
    // Decided on these bytes: the same with more after them.
    let mut more = data.to_vec();
    more.extend_from_slice(&[0x16, 0x03, 0x01, 0x00, 0x05, 0x01, 0x00, 0x00, 0x01, 0x00]);
    assert_eq!(tls::hello(&more), shown);
});
