// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The rSandBox Project and contributors

//! One message of an MCP client over any bytes. Whatever comes, the server
//! must end in one message that is one line: an error by its code, or a
//! result in the shape of the protocol the message was in. A `run` call that
//! is left for a cell names a command, and no more than the server allows;
//! and the launcher hears of it what the client said, whole or not at all.

#![no_main]

use libfuzzer_sys::fuzz_target;
use rsandbox_fuzz::ahead;
use rsandbox_fuzz::cell;
use rsandbox_fuzz::mcp::{Era, Job, Next, Server, called, interpret};
use std::ffi::OsString;
use std::sync::OnceLock;

const CODES: [i64; 5] = [-32700, -32600, -32601, -32602, -32022];
const VERSION: &str = "io.modelcontextprotocol/protocolVersion";
const CLIENT_CAPABILITIES: &str = "io.modelcontextprotocol/clientCapabilities";
const SERVER_INFO: &str = "io.modelcontextprotocol/serverInfo";

fuzz_target!(|data: &[u8]| {
    static SERVER: OnceLock<Server> = OnceLock::new();
    let server = SERVER.get_or_init(|| {
        let args: Vec<OsString> = [
            "--time",
            "60",
            "--tmpfs",
            "/tmp",
            "--env",
            "PATH=/usr/bin:/bin",
        ]
        .iter()
        .map(OsString::from)
        .collect();
        let spec = cell::grants(&args).unwrap();
        Server::assembled(spec, Vec::new(), 4, std::path::PathBuf::new()).unwrap()
    });
    // The revision the message is in, read from the message itself: the
    // newest where `_meta` says so, and never `initialize`.
    let modern = serde_json::from_slice::<serde_json::Value>(data)
        .ok()
        .is_some_and(|message| {
            message["method"] != "initialize"
                && message["params"]["_meta"][VERSION] == "2026-07-28"
                && message["params"]["_meta"][CLIENT_CAPABILITIES].is_object()
        });
    match interpret(server, data) {
        Next::Now(message) => {
            // One message, on one line: nothing in it ends one.
            let text = message.to_string();
            assert!(!text.contains('\n'), "{text}");
            assert_eq!(message["jsonrpc"], "2.0");
            match message.get("error") {
                Some(error) => {
                    let code = error["code"].as_i64().unwrap();
                    assert!(CODES.contains(&code), "{message}");
                    // A version not spoken says which are, and which was asked for.
                    if code == -32022 {
                        assert!(error["data"]["supported"].is_array());
                        assert!(error["data"]["requested"].is_string());
                    }
                    assert!(message.get("result").is_none(), "{message}");
                }
                None => {
                    let result = &message["result"];
                    // A result in the shape of its own revision, and of no
                    // other: what the newest adds is there for a message in
                    // it, and for no other.
                    if modern {
                        assert_eq!(result["resultType"], "complete", "{message}");
                        assert!(result["_meta"][SERVER_INFO].is_object(), "{message}");
                    } else {
                        for added in ["resultType", "ttlMs", "cacheScope", "_meta"] {
                            assert!(result.get(added).is_none(), "{message} has {added}");
                        }
                    }
                }
            }
        }
        Next::Job(job) => {
            // A job is answered in the protocol its request was in.
            assert_eq!(
                job.era() == Era::Modern,
                modern,
                "{}",
                String::from_utf8_lossy(data)
            );
            // What is sent to a launcher is the call and nothing more: the
            // options come before `--`, and the client's words after it.
            let Job::Cell(run) = &job else { return };
            let Ok(order) = called(run) else { return };
            let heard = ahead::words(&order).unwrap().expect("a whole order");
            let asked: serde_json::Value = serde_json::from_slice(data).unwrap();
            let asked = &asked["params"]["arguments"];
            let end = heard.iter().position(|word| word == "--").unwrap();
            let said = |words: &[OsString]| {
                serde_json::json!(
                    words
                        .iter()
                        .map(|word| word.to_str().unwrap())
                        .collect::<Vec<_>>()
                )
            };
            if asked["cwd"] != "--" {
                assert_eq!(said(&heard[end + 1..]), asked["command"]);
            }
            let most = order.len() - 1;
            for cut in [0, 3, 4, most / 2, most] {
                if cut < order.len() {
                    assert!(
                        ahead::words(&order[..cut]).unwrap().is_none(),
                        "cut at {cut}"
                    );
                }
            }
        }
        Next::Stop(_) | Next::Nothing => {}
    }
});
