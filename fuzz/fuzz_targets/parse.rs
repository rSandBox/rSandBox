// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The rSandBox Project and contributors

//! The reader of `rsandbox run`'s options. The bytes are the arguments, with
//! a NUL between them, as `/proc` shows a command line.
//!
//! Nothing a caller writes may panic the launcher, and whatever is read must
//! be a cell that makes sense: a command, the paths that have to be absolute,
//! a limit of at least a second, and port lists in order and without a double.
//! The grants are not looked at here: whether a path is on the host is asked
//! of the host, when the cell is built.

#![no_main]

use libfuzzer_sys::fuzz_target;
use std::ffi::OsString;
use std::os::unix::ffi::OsStringExt;

fn in_order(ports: &[u16]) -> bool {
    ports.windows(2).all(|pair| pair[0] < pair[1])
}

fuzz_target!(|data: &[u8]| {
    let args: Vec<OsString> = data
        .split(|byte| *byte == 0)
        .map(|arg| OsString::from_vec(arg.to_vec()))
        .collect();
    let (spec, command) = match rsandbox_fuzz::cell::parse(&args) {
        Ok(read) => read,
        Err(said) => {
            assert!(!said.is_empty(), "a refusal that says nothing");
            return;
        }
    };
    assert!(!command.is_empty(), "a cell with no command: {spec:?}");
    assert!(
        !command[0].is_empty(),
        "a command that is no name: {command:?}"
    );
    for dir in &spec.tmpfs {
        assert!(dir.is_absolute(), "a tmpfs that is not absolute: {dir:?}");
    }
    assert!(
        spec.cwd.is_absolute(),
        "a working directory that is not absolute"
    );
    assert!(
        spec.time_limit.is_none_or(|seconds| seconds >= 1),
        "a time limit under a second: {:?}",
        spec.time_limit
    );
    match spec.notice {
        None => {}
        Some(rsandbox_fuzz::notice::Notice::Descriptor(number)) => {
            assert!(
                number >= rsandbox_fuzz::notice::FIRST_DESCRIPTOR,
                "a result on the command's own streams: {number}"
            );
        }
        Some(rsandbox_fuzz::notice::Notice::File(file)) => {
            assert!(!file.as_os_str().is_empty(), "a result file with no name");
        }
    }
    // A record and its key are files of the host, named as the caller wrote
    // them: absolute or from where the launcher stands, but never nothing.
    for file in spec.record.iter().chain(spec.record_key.iter()) {
        assert!(
            !file.as_os_str().is_empty(),
            "a record with no name: {file:?}"
        );
    }
    if let Some(network) = &spec.network {
        assert!(
            in_order(&network.connect),
            "ports to connect to not in order or twice: {:?}",
            network.connect
        );
        assert!(
            in_order(&network.listen),
            "ports to listen on not in order or twice: {:?}",
            network.listen
        );
        assert!(
            network.any_port
                || network.udp
                || !network.connect.is_empty()
                || !network.listen.is_empty(),
            "the network granted with nothing in it: {network:?}"
        );
    }
});
