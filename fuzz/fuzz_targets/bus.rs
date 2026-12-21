// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The rSandBox Project and contributors

//! The reader of what this user's systemd sends back, over any bytes. It
//! must end in an answer or a sentence, never a panic, an endless loop or
//! an allocation beyond the bound of a message; what it reads must be as
//! long as its header says. And a call the launcher writes, from any name
//! and process, must read back with the same serial, signature and body.

#![no_main]

use libfuzzer_sys::fuzz_target;
use rsandbox_fuzz::bus;

fuzz_target!(|data: &[u8]| {
    if let Some(head) = data
        .get(..16)
        .and_then(|head| <&[u8; 16]>::try_from(head).ok())
    {
        if let Ok(total) = bus::length(head) {
            assert!(total <= bus::MESSAGE_AT_MOST);
        }
    }
    if let Ok(message) = bus::parse(data) {
        assert!(message.body.len() <= data.len());
        assert_ne!(message.serial, 0);
        let _ = message.first_string();
    }

    // The launcher's own call, from a name and a process taken from the
    // input: it reads back as written.
    let (pid, name) = match data.split_first_chunk::<4>() {
        Some((pid, rest)) => (u32::from_le_bytes(*pid), String::from_utf8_lossy(rest)),
        None => return,
    };
    let call = bus::start_scope_call(&name, pid);
    let serial = pid | 1;
    let bytes = bus::message(&call, serial);
    if name.len() < 4096 {
        let read = bus::parse(&bytes).expect("the launcher's own call reads back");
        assert_eq!(read.kind, bus::METHOD_CALL);
        assert_eq!(read.serial, serial);
        assert_eq!(read.signature, call.signature);
        assert_eq!(read.body, call.body);
    }
});
