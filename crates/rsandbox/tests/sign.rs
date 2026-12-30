// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The rSandBox Project and contributors

//! Signatures, tested from the outside: a record that a stranger checks with
//! a public key alone, an engagement that has to be signed, and what happens
//! to each when somebody changes it.
//!
//! What this program says of a signature is held against OpenSSL, which
//! shares no code with it.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use serde_json::{Value, json};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::process::ExitStatusExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::OnceLock;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

const EXE: &str = env!("CARGO_BIN_EXE_rsandbox");
/// Set in the second run of the test that reads the memory of others.
const INSIDE: &str = "RSANDBOX_SIGN_INSIDE";

/// A program that ran to its end.
struct Ran {
    code: i32,
    out: String,
    err: String,
}

impl Ran {
    fn of(command: &mut Command) -> Ran {
        let out = command.stdin(Stdio::null()).output().expect("it starts");
        Ran {
            code: out
                .status
                .code()
                .unwrap_or_else(|| 128 + out.status.signal().unwrap_or(0)),
            out: String::from_utf8_lossy(&out.stdout).into_owned(),
            err: String::from_utf8_lossy(&out.stderr).into_owned(),
        }
    }

    fn describe(&self) -> String {
        format!("exit {}\n{}\n{}", self.code, self.out, self.err)
    }

    fn json(&self) -> Value {
        serde_json::from_str(self.out.trim())
            .unwrap_or_else(|why| panic!("not JSON ({why}): {}", self.describe()))
    }

    /// Done, with the exit 0.
    fn done(self) -> Ran {
        assert_eq!(self.code, 0, "{}", self.describe());
        self
    }

    /// Not done, with this exit and a sentence that holds `said`.
    fn failed(self, code: i32, said: &str) {
        assert_eq!(self.code, code, "{}", self.describe());
        assert!(self.err.contains(said), "{said}: {}", self.describe());
    }
}

/// Somebody with a directory of their own: their state, their home and their
/// files. Removed when it is dropped.
struct Somebody(PathBuf);

impl Somebody {
    fn new(name: &str) -> Somebody {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let n = NEXT.fetch_add(1, Ordering::Relaxed);
        let path =
            std::env::temp_dir().join(format!("rsandbox-sign-{name}-{}-{n}", std::process::id()));
        drop(std::fs::remove_dir_all(&path));
        std::fs::create_dir_all(path.join("home")).unwrap();
        Somebody(std::fs::canonicalize(&path).unwrap())
    }

    fn path(&self, under: &str) -> String {
        self.0.join(under).display().to_string()
    }

    fn write(&self, under: &str, text: &str) -> String {
        std::fs::write(self.0.join(under), text).unwrap();
        self.path(under)
    }

    fn read(&self, under: &str) -> String {
        std::fs::read_to_string(self.0.join(under)).unwrap()
    }

    /// `program` as this person starts it, standing in their directory.
    fn start(&self, program: &str) -> Command {
        let mut command = Command::new(program);
        command
            .current_dir(&self.0)
            .env("HOME", self.0.join("home"))
            .env("XDG_STATE_HOME", self.0.join("state"))
            .env_remove("RSANDBOX_TEST_UNLOCK")
            .env_remove("SSH_AUTH_SOCK")
            .env_remove("XDG_RUNTIME_DIR");
        command
    }

    fn rsandbox(&self, args: &[&str]) -> Ran {
        Ran::of(self.start(EXE).args(args))
    }

    /// A cell with the system and `extra`, run to its end.
    fn cell(&self, extra: &[&str], command: &[&str]) -> Ran {
        Ran::of(self.start(EXE).args(cell_with(extra, command)))
    }

    /// The public half of their key, in a file.
    fn public_key(&self) -> String {
        let text = self.rsandbox(&["public-key"]).done().out;
        self.write("public.pem", &text)
    }
}

impl Drop for Somebody {
    fn drop(&mut self) {
        drop(std::fs::remove_dir_all(&self.0));
    }
}

/// The arguments of `rsandbox run` for a cell with the system and `extra`.
fn cell_with(extra: &[&str], command: &[&str]) -> Vec<String> {
    let mut args = vec!["run".to_string()];
    for dir in ["/usr", "/lib", "/lib64", "/bin"] {
        if std::fs::symlink_metadata(dir).is_ok_and(|info| info.is_dir()) {
            args.extend(["--ro".to_string(), dir.to_string()]);
        }
    }
    args.extend(["--env".to_string(), "PATH=/usr/bin:/bin".to_string()]);
    args.extend(extra.iter().map(ToString::to_string));
    args.push("--".to_string());
    args.extend(command.iter().map(ToString::to_string));
    args
}

/// Whether this host cannot run cells. Where it must, that is a failure.
fn unavailable() -> bool {
    static WHY: OnceLock<Option<String>> = OnceLock::new();
    let why = WHY.get_or_init(|| {
        let ran = Somebody::new("probe").cell(&[], &["true"]);
        match ran.code {
            0 => None,
            125 => Some(ran.err),
            _ => panic!("a cell with no more than the system: {}", ran.describe()),
        }
    });
    let Some(why) = why else { return false };
    assert!(
        std::env::var_os("RSANDBOX_REQUIRE_CELLS").is_none(),
        "cells were required, but: {why}"
    );
    eprintln!("skipped: {why}");
    true
}

/// OpenSSL, where it is here and can check a signature of this kind. Where
/// everything has to be tested, it has to be.
fn openssl() -> bool {
    static THERE: OnceLock<bool> = OnceLock::new();
    let there = *THERE.get_or_init(|| {
        Command::new("openssl")
            .arg("version")
            .output()
            .is_ok_and(|out| !String::from_utf8_lossy(&out.stdout).starts_with("OpenSSL 1."))
    });
    assert!(
        there || std::env::var_os("RSANDBOX_REQUIRE_CELLS").is_none(),
        "OpenSSL 3 or later is needed to check what is signed"
    );
    there
}

/// The SHA-256 of `bytes`, by this suite.
fn sha256(bytes: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    Sha256::digest(bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

/// Bytes from base64, by this suite: the other way round than the program,
/// digit by digit through all the bits.
fn from_base64(text: &str) -> Vec<u8> {
    let digits = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let bits: Vec<u8> = text
        .trim_end_matches('=')
        .chars()
        .map(|digit| digits.find(digit).expect("a digit of base64"))
        .flat_map(|value| (0..6).rev().map(move |bit| (value >> bit & 1) as u8))
        .collect();
    bits.chunks_exact(8)
        .map(|byte| byte.iter().fold(0, |held, bit| held << 1 | bit))
        .collect()
}

/// What stands between the lines of a file of PEM.
fn body_of(pem: &str) -> Vec<u8> {
    from_base64(
        &pem.lines()
            .filter(|line| !line.starts_with("-----"))
            .collect::<String>(),
    )
}

/// A line without its signature, as this suite takes it off.
fn unsigned(line: &str) -> String {
    let at = line.rfind(",\"signature\":").expect("a signed line");
    format!("{}}}", &line[..at])
}

/// Lines chained anew, each with whatever signature `sign` gives it: what
/// somebody does who can write the file and has read how it is made.
fn chained_anew(lines: &[String], sign: impl Fn(&str) -> String) -> String {
    let mut before: Option<String> = None;
    let mut text = String::new();
    for line in lines {
        let read: Value = serde_json::from_str(line).unwrap();
        let prev = match &read["prev"] {
            Value::String(prev) => format!("\"prev\":\"{prev}\""),
            _ => "\"prev\":null".to_string(),
        };
        let now = match &before {
            Some(before) => format!("\"prev\":\"{before}\""),
            None => "\"prev\":null".to_string(),
        };
        assert_eq!(line.matches(&prev).count(), 1);
        let line = sign(&line.replace(&prev, &now));
        before = Some(sha256(line.as_bytes()));
        text.push_str(&line);
        text.push('\n');
    }
    text
}

/// The roadmap's own measure: whoever has the record and the public key, and
/// nothing else of the machine it was made on, can check it, offline.
#[test]
fn a_record_is_checked_with_a_public_key_alone() {
    if unavailable() {
        return;
    }
    let owner = Somebody::new("owner");
    for code in ["0", "7", "0"] {
        let ran = owner.cell(
            &["--record", "r.jsonl"],
            &["sh", "-c", &format!("exit {code}")],
        );
        assert_eq!(ran.code.to_string(), code, "{}", ran.describe());
    }
    let key = owner.public_key();
    let own = owner.rsandbox(&["verify", "r.jsonl"]).done();
    assert!(
        own.out
            .contains("signed: every line, with this user's own key"),
        "{}",
        own.out
    );

    // A stranger: another home, with no key in it and none made by looking.
    let stranger = Somebody::new("stranger");
    let record = stranger.write("copy.jsonl", &owner.read("r.jsonl"));
    let pem = stranger.write("key.pem", &std::fs::read_to_string(key).unwrap());
    let ran = stranger
        .rsandbox(&["verify", &record, "--public-key", &pem])
        .done();
    assert!(ran.out.contains("signed: every line, with the key given"));
    let said = stranger
        .rsandbox(&["verify", &record, "--json", &format!("--public-key={pem}")])
        .done()
        .json();
    let name = sha256(&body_of(&owner.read("public.pem")));
    assert_eq!(said["lines"], 3);
    assert_eq!(said["signed"], 3);
    assert_eq!(said["proven"], 3);
    assert_eq!(said["keys"], json!([name]));
    // Without the key it is said that nobody checked the signatures.
    let ran = stranger.rsandbox(&["verify", &record]).done();
    assert!(
        ran.out
            .contains("3 with a key that is not here, which nobody checked"),
        "{}",
        ran.out
    );
    let said = stranger
        .rsandbox(&["verify", &record, "--json"])
        .done()
        .json();
    assert_eq!((&said["signed"], &said["proven"]), (&json!(3), &json!(0)));
    assert!(!stranger.0.join("state").exists(), "looking made a key");
    // The key's name is on every line, and on what public-key says.
    for line in stranger.read("copy.jsonl").lines() {
        let line: Value = serde_json::from_str(line).unwrap();
        assert_eq!(line["signature"]["keyid"], name, "{line}");
        assert_eq!(line["schema"], 3);
    }
    let said = owner.rsandbox(&["public-key"]).done();
    assert_eq!(said.err.trim(), name);
}

/// Everything somebody can do who can write the file, up to writing it anew
/// with a key of their own.
#[test]
fn a_record_written_by_somebody_else_does_not_pass_for_the_owner_s() {
    if unavailable() {
        return;
    }
    let owner = Somebody::new("forged");
    for _ in 0..3 {
        owner.cell(&["--record", "r.jsonl"], &["true"]).done();
    }
    let key = owner.public_key();
    let held = owner.read("r.jsonl");
    let lines: Vec<String> = held.lines().map(str::to_string).collect();
    let plain: Vec<String> = lines.iter().map(|line| unsigned(line)).collect();
    let other = Somebody::new("forger");
    let other_key = {
        let text = other.rsandbox(&["public-key"]).done().out;
        owner.write("other.pem", &text)
    };
    let judge = |text: &str, strict: bool| -> (i32, Value) {
        owner.write("forged.jsonl", text);
        let mut args = vec!["verify", "forged.jsonl", "--json"];
        if strict {
            args.extend(["--public-key", &key]);
        }
        let ran = owner.rsandbox(&args);
        (ran.code, ran.json())
    };
    let refused = |text: &str, strict: bool, fault: &str, at: usize| {
        let (code, said) = judge(text, strict);
        assert_eq!(code, 1, "{said}");
        assert_eq!(said["fault"], fault, "{said}");
        assert_eq!(said["at"], at, "{said}");
    };
    assert_eq!(judge(&held, true).0, 0);

    // One line changed: found at that line, by whoever has the key.
    let mut edited = lines.clone();
    edited[1] = edited[1].replace("\"code\":0", "\"code\":1");
    assert_ne!(edited[1], lines[1]);
    refused(&(edited.join("\n") + "\n"), true, "forged", 2);
    refused(&(edited.join("\n") + "\n"), false, "forged", 2);
    // Changed, and all chained anew with the old signatures on.
    let changed: Vec<String> = plain
        .iter()
        .map(|line| line.replace("\"code\":0", "\"code\":1"))
        .collect();
    let signatures: Vec<String> = lines
        .iter()
        .map(|line| line[line.rfind(",\"signature\":").unwrap()..].to_string())
        .collect();
    let with_the_old = |which: usize| {
        chained_anew(&changed, |line| {
            format!("{}{}", line.strip_suffix('}').unwrap(), signatures[which])
        })
    };
    refused(&with_the_old(0), true, "forged", 1);
    refused(&with_the_old(2), false, "forged", 1);
    // Chained anew without signatures: a whole record, and unsigned. The
    // chain alone cannot tell; the key can.
    let bare = chained_anew(&changed, str::to_string);
    let (code, said) = judge(&bare, false);
    assert_eq!((code, &said["signed"]), (0, &json!(0)), "{said}");
    refused(&bare, true, "unsigned", 1);
    // The last line cut off its signature.
    let mut cut = lines.clone();
    cut[2] = plain[2].clone();
    refused(&(cut.join("\n") + "\n"), true, "unsigned", 3);

    // Signed by a key of the forger's own, in a record of their own making.
    std::fs::write(other.0.join("r.jsonl"), "").unwrap();
    for _ in 0..2 {
        other.cell(&["--record", "r.jsonl"], &["true"]).done();
    }
    let theirs = other.read("r.jsonl");
    refused(&theirs, true, "other-key", 1);
    let (code, said) = judge(&theirs, false);
    assert_eq!((code, &said["proven"]), (0, &json!(0)), "{said}");
    // The same, with the owner's name for the key put in.
    let name = |file: &str| sha256(&body_of(&owner.read(file)));
    let renamed = theirs.replace(&name("other.pem"), &name("public.pem"));
    assert_ne!(renamed, theirs);
    refused(&renamed, true, "forged", 1);
    refused(&renamed, false, "forged", 1);
    // Both keys given: each line has to be of one of them.
    owner.write("forged.jsonl", &theirs);
    owner
        .rsandbox(&[
            "verify",
            "forged.jsonl",
            "--public-key",
            &key,
            "--public-key",
            &other_key,
        ])
        .done();

    // What only looks like a signature is not passed over.
    for (from, to) in [
        ("\"signature\":{\"keyid\"", "\"signature\": {\"keyid\""),
        ("\"sig\":\"", "\"sig\":\"\",\"was\":\""),
        ("==\"}}", "==\"},\"after\":1}"),
    ] {
        let mut odd = lines.clone();
        odd[2] = odd[2].replace(from, to);
        assert_ne!(odd[2], lines[2], "{from}");
        refused(&(odd.join("\n") + "\n"), false, "not-a-line", 3);
    }
    // And no record is added to where the last line is like that.
    let mut odd = lines.clone();
    odd[2] = odd[2].replace("\"sig\":\"", "\"sig\": \"");
    owner.write("odd.jsonl", &(odd.join("\n") + "\n"));
    owner
        .cell(&["--record", "odd.jsonl"], &["true"])
        .failed(125, "its signature is not as rSandBox writes one");
}

/// The signature is checked by OpenSSL, from the attestation that a reader of
/// in-toto gets, over the bytes that DSSE says are signed.
#[test]
fn what_is_signed_is_what_other_tools_check() {
    if unavailable() || !openssl() {
        return;
    }
    let owner = Somebody::new("openssl");
    owner.cell(&["--record", "r.jsonl"], &["true"]).done();
    owner
        .cell(&["--record", "r.jsonl"], &["sh", "-c", "exit 4"])
        .failed(4, "");
    owner.public_key();
    let made = owner.rsandbox(&["attest", "r.jsonl"]).done().out;
    let held = owner.read("r.jsonl");
    assert_eq!(made.lines().count(), 2);
    let check = |bytes: &[u8], signature: &[u8]| -> i32 {
        std::fs::write(owner.0.join("signed"), bytes).unwrap();
        std::fs::write(owner.0.join("sig"), signature).unwrap();
        Ran::of(owner.start("openssl").args([
            "pkeyutl",
            "-verify",
            "-pubin",
            "-inkey",
            "public.pem",
            "-rawin",
            "-in",
            "signed",
            "-sigfile",
            "sig",
        ]))
        .code
    };
    for (envelope, line) in made.lines().zip(held.lines()) {
        let envelope: Value = serde_json::from_str(envelope).unwrap();
        assert_eq!(envelope["payloadType"], "application/vnd.in-toto+json");
        let payload = from_base64(envelope["payload"].as_str().unwrap());
        let statement: Value = serde_json::from_slice(&payload).unwrap();
        assert_eq!(statement["_type"], "https://in-toto.io/Statement/v1");
        assert_eq!(
            statement["predicateType"],
            "https://rsandbox.github.io/record/v1"
        );
        // It is about the line, by its digest, and says what the line says.
        let bare = unsigned(line);
        assert_eq!(
            statement["subject"][0]["digest"]["sha256"],
            sha256(bare.as_bytes())
        );
        assert_eq!(
            statement["predicate"],
            serde_json::from_str::<Value>(&bare).unwrap()
        );
        // DSSE: the type and the payload, each after its length.
        let mut signed =
            format!("DSSEv1 28 application/vnd.in-toto+json {} ", payload.len()).into_bytes();
        signed.extend(&payload);
        let signature = from_base64(envelope["signatures"][0]["sig"].as_str().unwrap());
        assert_eq!(check(&signed, &signature), 0);
        // OpenSSL says no where one byte is another: it does check.
        *signed.last_mut().unwrap() ^= 1;
        assert_ne!(check(&signed, &signature), 0);
    }
    // One cell's, one line's, and none.
    let first: Value = serde_json::from_str(held.lines().next().unwrap()).unwrap();
    let cell = first["cell"].as_str().unwrap();
    let one = owner
        .rsandbox(&["attest", "r.jsonl", "--cell", cell])
        .done()
        .out;
    assert_eq!(one, format!("{}\n", made.lines().next().unwrap()));
    let two = owner
        .rsandbox(&["attest", "r.jsonl", "--line", "2"])
        .done()
        .out;
    assert_eq!(two, format!("{}\n", made.lines().nth(1).unwrap()));
    owner
        .rsandbox(&["attest", "r.jsonl", "--line", "3"])
        .failed(1, "no such line");
    // What is not signed, or not whole, is not attested.
    owner
        .cell(&["--record", "bare.jsonl", "--unsigned"], &["true"])
        .done();
    owner
        .rsandbox(&["attest", "bare.jsonl"])
        .failed(1, "line 1 of the record is not signed");
    owner.write("cut.jsonl", &format!("{}\n", held.lines().nth(1).unwrap()));
    owner
        .rsandbox(&["attest", "cut.jsonl"])
        .failed(1, "does not follow the line before it");
}

/// A key made by OpenSSL signs, and one made here is read by OpenSSL.
#[test]
fn keys_are_shared_with_other_tools() {
    if unavailable() || !openssl() {
        return;
    }
    let owner = Somebody::new("keys");
    let ssl = |args: &[&str]| Ran::of(owner.start("openssl").args(args)).done().out;
    ssl(&["genpkey", "-algorithm", "ed25519", "-out", "theirs.pem"]);
    std::fs::set_permissions(
        owner.0.join("theirs.pem"),
        std::fs::Permissions::from_mode(0o600),
    )
    .unwrap();
    let public = ssl(&["pkey", "-in", "theirs.pem", "-pubout"]);
    assert_eq!(
        owner.rsandbox(&["public-key", "theirs.pem"]).done().out,
        public
    );
    owner.write("theirs.pub", &public);
    owner
        .cell(
            &["--record", "r.jsonl", "--sign-key", "theirs.pem"],
            &["true"],
        )
        .done();
    owner
        .rsandbox(&["verify", "r.jsonl", "--public-key", "theirs.pub"])
        .done();
    // Named, it is the one that signs: none was made for the user.
    assert!(!owner.0.join("state/rsandbox/signing-key.pem").exists());
    // One made here.
    let mine = owner
        .rsandbox(&["public-key", "--new", "mine.pem"])
        .done()
        .out;
    assert_eq!(ssl(&["pkey", "-in", "mine.pem", "-pubout"]), mine);
    owner
        .rsandbox(&["public-key", "--new", "mine.pem"])
        .failed(1, "is there already");
    assert_eq!(ssl(&["pkey", "-in", "mine.pem", "-pubout"]), mine);
    // Keys of other kinds, one that others may read, and none.
    ssl(&["genpkey", "-algorithm", "x25519", "-out", "x.pem"]);
    ssl(&[
        "ecparam",
        "-name",
        "prime256v1",
        "-genkey",
        "-noout",
        "-out",
        "ec.pem",
    ]);
    ssl(&["pkey", "-in", "ec.pem", "-pubout", "-out", "ec.pub"]);
    for key in ["x.pem", "ec.pem"] {
        std::fs::set_permissions(owner.0.join(key), std::fs::Permissions::from_mode(0o600))
            .unwrap();
        owner
            .cell(
                &["--record", "n.jsonl", "--sign-key", key],
                &["touch", "ran"],
            )
            .failed(125, &format!("the signing key '{key}'"));
    }
    std::fs::set_permissions(
        owner.0.join("theirs.pem"),
        std::fs::Permissions::from_mode(0o644),
    )
    .unwrap();
    owner
        .cell(
            &["--record", "n.jsonl", "--sign-key", "theirs.pem"],
            &["true"],
        )
        .failed(125, "chmod 600");
    owner
        .cell(
            &["--record", "n.jsonl", "--sign-key", "none.pem"],
            &["true"],
        )
        .failed(125, "the signing key 'none.pem'");
    assert!(!owner.0.join("n.jsonl").exists(), "a record was begun");
    for (key, said) in [
        ("ec.pub", "not one of Ed25519"),
        ("theirs.pem", "not a public key"),
        ("none.pub", "No such file"),
    ] {
        owner
            .rsandbox(&["verify", "r.jsonl", "--public-key", key])
            .failed(2, said);
    }
}

/// A cell that could read the key could sign what it likes. It is refused by
/// every way there is to the key, and only then.
#[test]
fn a_cell_that_could_reach_the_key_is_refused() {
    if unavailable() {
        return;
    }
    let owner = Somebody::new("reach");
    owner.public_key();
    let state = owner.path("state");
    let keys = owner.path("state/rsandbox");
    let key = owner.path("state/rsandbox/signing-key.pem");
    let all = owner.path("");
    let all = all.trim_end_matches('/');
    let work = owner.path("work");
    std::fs::create_dir_all(&work).unwrap();
    std::os::unix::fs::symlink(&key, owner.0.join("work/link.pem")).unwrap();
    let elsewhere = format!("{keys}=/elsewhere");
    let said = "the cell could reach the key that signs it";
    for grant in [
        ["--ro", all],
        ["--ro", &state],
        ["--rw", &keys],
        ["--ro", &key],
        ["--ro", &elsewhere],
    ] {
        owner
            .cell(
                &["--record", "r.jsonl", grant[0], grant[1]],
                &["touch", &work],
            )
            .failed(125, said);
    }
    // The line says so, and is signed all the same.
    let ran = owner.rsandbox(&["verify", "r.jsonl", "--public-key", "public.pem", "--json"]);
    assert_eq!(ran.done().json()["lines"], 5);
    for line in owner.read("r.jsonl").lines() {
        let line: Value = serde_json::from_str(line).unwrap();
        assert_eq!(line["ended"], "failed", "{line}");
        assert!(line["error"].as_str().unwrap().contains(said), "{line}");
    }
    // Where the name of the key can be changed, another key can be put there.
    owner
        .cell(
            &[
                "--record",
                "l.jsonl",
                "--sign-key",
                "work/link.pem",
                "--rw",
                &work,
            ],
            &["true"],
        )
        .failed(125, said);
    // Nothing of it in reach: beside it, behind an empty directory, or with
    // no signatures to lose.
    for extra in [
        vec!["--rw", work.as_str()],
        vec!["--ro", all, "--tmpfs", &keys],
        vec!["--ro", all, "--unsigned"],
    ] {
        let mut args = vec!["--record", "w.jsonl"];
        args.extend(&extra);
        owner.cell(&args, &["true"]).done();
    }
}

/// Lines of before there were signatures, and lines kept without: the record
/// goes on, and it is said which are which.
#[test]
fn a_record_that_was_begun_without_signatures_goes_on() {
    if unavailable() {
        return;
    }
    let owner = Somebody::new("older");
    owner
        .cell(&["--record", "r.jsonl", "--unsigned"], &["true"])
        .done();
    // As 0.2 wrote it: the same line, by an older name.
    let older = owner
        .read("r.jsonl")
        .replace("\"schema\":3", "\"schema\":2");
    assert!(older.contains("\"schema\":2") && !older.contains("signature"));
    owner.write("r.jsonl", &older);
    let bare = owner.rsandbox(&["verify", "r.jsonl"]).done();
    assert!(bare.out.contains("signed: none"), "{}", bare.out);
    owner.cell(&["--record", "r.jsonl"], &["true"]).done();
    let mixed = owner.rsandbox(&["verify", "r.jsonl"]).done();
    assert!(
        mixed
            .out
            .contains("signed: 1 with this user's own key; 1 not signed"),
        "{}",
        mixed.out
    );
    let key = owner.public_key();
    owner
        .rsandbox(&["verify", "r.jsonl", "--public-key", &key])
        .failed(1, "line 1 of the record is not signed");
    // Options that say how a record is kept, with none to keep, or both.
    for (extra, said) in [
        (vec!["--unsigned"], "no --record was given"),
        (vec!["--sign-key", "k.pem"], "no --record was given"),
        (
            vec!["--record", "r.jsonl", "--unsigned", "--sign-key", "k.pem"],
            "cannot be given together",
        ),
    ] {
        owner.cell(&extra, &["true"]).failed(2, said);
    }
}

/// The first cells of a user, all at once: one key is made, and every line is
/// signed with it.
#[test]
fn many_first_cells_at_once_make_one_key() {
    if unavailable() {
        return;
    }
    let owner = Somebody::new("first");
    std::thread::scope(|scope| {
        for _ in 0..12 {
            scope.spawn(|| owner.cell(&["--record", "r.jsonl"], &["true"]).done());
        }
    });
    let key = owner.public_key();
    let said = owner
        .rsandbox(&["verify", "r.jsonl", "--public-key", &key, "--json"])
        .done()
        .json();
    assert_eq!((&said["lines"], &said["proven"]), (&json!(12), &json!(12)));
    let mut kept: Vec<String> = std::fs::read_dir(owner.0.join("state/rsandbox"))
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    kept.sort();
    assert_eq!(kept, ["key", "signing-key.pem"]);
}

/// The key is exchanged while the cell runs: the line is not signed with the
/// other, and the caller is told.
#[test]
fn a_key_exchanged_while_the_cell_runs_signs_nothing() {
    if unavailable() {
        return;
    }
    let owner = Somebody::new("exchange");
    for key in ["one.pem", "two.pem"] {
        owner.rsandbox(&["public-key", "--new", key]).done();
    }
    std::fs::create_dir_all(owner.0.join("work")).unwrap();
    let work = owner.path("work");
    let mut running = owner
        .start(EXE)
        .args(cell_with(
            &[
                "--record",
                "r.jsonl",
                "--sign-key",
                "one.pem",
                "--rw",
                &work,
            ],
            &[
                "sh",
                "-c",
                &format!("touch {work}/up; while [ ! -e {work}/go ]; do sleep 0.02; done"),
            ],
        ))
        .stdin(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let until = Instant::now() + Duration::from_secs(30);
    while !owner.0.join("work/up").exists() {
        assert!(Instant::now() < until, "the cell does not start");
        std::thread::sleep(Duration::from_millis(5));
    }
    std::fs::rename(owner.0.join("two.pem"), owner.0.join("one.pem")).unwrap();
    std::fs::write(owner.0.join("work/go"), "").unwrap();
    let status = running.wait().unwrap();
    let mut err = String::new();
    std::io::Read::read_to_string(&mut running.stderr.take().unwrap(), &mut err).unwrap();
    assert_eq!(status.code(), Some(125), "{err}");
    assert!(err.contains("another key than the one it was"), "{err}");
    assert_eq!(owner.read("r.jsonl"), "", "a line was kept");
}

/// A witness of long ago, and a time from an authority: the digest that
/// `verify` gives is what RFC 3161 takes, and the record may grow after.
#[test]
fn the_end_of_a_record_is_stamped_and_found_again_when_it_has_grown() {
    if unavailable() || !openssl() {
        return;
    }
    let owner = Somebody::new("stamp");
    for _ in 0..2 {
        owner.cell(&["--record", "r.jsonl"], &["true"]).done();
    }
    let last = owner
        .rsandbox(&["verify", "r.jsonl", "--json"])
        .done()
        .json()["last"]
        .as_str()
        .unwrap()
        .to_string();
    // An authority of this test's own.
    owner.write(
        "tsa.cnf",
        "[t]\nserial = serial\nsigner_digest = sha256\ndefault_policy = 1.2.3.4.1\n\
         digests = sha256\ness_cert_id_alg = sha256\n",
    );
    owner.write("serial", "01\n");
    let ssl = |args: &[&str]| Ran::of(owner.start("openssl").args(args));
    ssl(&[
        "req",
        "-x509",
        "-newkey",
        "rsa:2048",
        "-nodes",
        "-keyout",
        "tsa.key",
        "-out",
        "tsa.crt",
        "-subj",
        "/CN=A test",
        "-days",
        "2",
        "-addext",
        "extendedKeyUsage=critical,timeStamping",
    ])
    .done();
    ssl(&[
        "ts", "-query", "-digest", &last, "-sha256", "-cert", "-out", "q.tsq",
    ])
    .done();
    ssl(&[
        "ts",
        "-reply",
        "-queryfile",
        "q.tsq",
        "-signer",
        "tsa.crt",
        "-inkey",
        "tsa.key",
        "-config",
        "tsa.cnf",
        "-section",
        "t",
        "-out",
        "r.tsr",
    ])
    .done();
    let stamped = |digest: &str| {
        ssl(&[
            "ts", "-verify", "-digest", digest, "-in", "r.tsr", "-CAfile", "tsa.crt",
        ])
        .code
            == 0
    };
    assert!(stamped(&last));
    assert!(!stamped(&"0".repeat(64)));

    // The record grows; what was stamped is still in it.
    owner.cell(&["--record", "r.jsonl"], &["true"]).done();
    owner
        .rsandbox(&["verify", "r.jsonl", "--expect-last", &last])
        .failed(1, "the newest lines are missing");
    let ran = owner
        .rsandbox(&["verify", "r.jsonl", "--expect-line", &last])
        .done();
    assert!(
        ran.out.contains("line 2 is the one its witness saw"),
        "{}",
        ran.out
    );
    let said = owner
        .rsandbox(&["verify", "r.jsonl", "--json", "--expect-line", &last])
        .done()
        .json();
    assert_eq!(said["expected_line_at"], 2);
    // Written anew from the first line on, by the owner of the key, it is not.
    let held = owner.read("r.jsonl");
    owner.write("cut.jsonl", &format!("{}\n", held.lines().next().unwrap()));
    for _ in 0..2 {
        owner.cell(&["--record", "cut.jsonl"], &["true"]).done();
    }
    owner.rsandbox(&["verify", "cut.jsonl"]).done();
    let ran = owner.rsandbox(&["verify", "cut.jsonl", "--json", "--expect-line", &last]);
    assert_eq!(
        (ran.code, &ran.json()["fault"]),
        (1, &json!("no-such-line"))
    );
    owner
        .rsandbox(&["verify", "r.jsonl", "--expect-line", "12"])
        .failed(2, "64 digits");
}

/// An engagement is signed by whoever authorized the work, and the cell is
/// refused where the file is not the one they signed.
#[test]
fn an_engagement_is_held_to_the_one_who_signed_it() {
    if unavailable() {
        return;
    }
    let client = Somebody::new("client");
    let text = json!({
        "engagement": "A test", "authorized_by": "A. Person, Example Ltd",
        "not_after": "2999-01-01T00:00:00Z", "in_scope": ["example.com"],
    })
    .to_string();
    client.write("scope.json", &text);
    let signature = client
        .rsandbox(&["engagement", "sign", "scope.json"])
        .done()
        .out;
    let public = client.rsandbox(&["public-key"]).done();
    let name = public.err.trim().to_string();

    let tester = Somebody::new("tester");
    tester.write("scope.json", &text);
    tester.write("client.pem", &public.out);
    let held = [
        "--engagement",
        "scope.json",
        "--engagement-key",
        "client.pem",
    ];
    // No signature beside it.
    tester
        .cell(&held, &["true"])
        .failed(2, "its signature 'scope.json.sig'");
    tester.write("scope.json.sig", &signature);
    let mut kept = vec!["--record", "r.jsonl"];
    kept.extend(held);
    tester.cell(&kept, &["true"]).done();
    let line: Value = serde_json::from_str(&tester.read("r.jsonl")).unwrap();
    assert_eq!(line["engagement"]["signed_by"], name, "{line}");
    let mut plan = vec!["plan"];
    plan.extend(held);
    let planned = tester.rsandbox(&plan).done().json();
    assert_eq!(planned["engagement"]["signed_by"], name);
    let check = [
        "engagement",
        "check",
        "scope.json",
        "--engagement-key",
        "client.pem",
    ];
    assert_eq!(tester.rsandbox(&check).done().json()["signed_by"], name);
    // Where nobody asked for a key, nothing is said of the signature.
    let said = tester
        .rsandbox(&["engagement", "check", "scope.json"])
        .done()
        .json();
    assert_eq!(said["signed_by"], Value::Null);

    // One more target, or one more space: another file.
    for changed in [
        text.replace("\"example.com\"", "\"example.com\",\"example.org\""),
        format!("{text} "),
    ] {
        tester.write("scope.json", &changed);
        tester
            .cell(&held, &["true"])
            .failed(2, "changed after it was signed");
        assert_eq!(tester.rsandbox(&check).code, 1);
        assert_eq!(tester.rsandbox(&plan).code, 2);
        // Without the key it is an engagement like any other.
        tester.cell(&held[..2], &["true"]).done();
    }
    // Signed by the tester, who may not authorize the work.
    let own = tester
        .rsandbox(&["engagement", "sign", "scope.json"])
        .done()
        .out;
    tester.write("scope.json.sig", &own);
    tester
        .cell(&held, &["true"])
        .failed(2, "no signature by the key");
    // A line of a record is no engagement, whoever signed it.
    client.cell(&["--record", "r.jsonl"], &["true"]).done();
    let line = client.rsandbox(&["attest", "r.jsonl"]).done().out;
    tester.write("scope.json", &text);
    tester.write("scope.json.sig", &line);
    tester
        .cell(&held, &["true"])
        .failed(2, "it does not say that it is of a");
    // What is no engagement is not signed, and a key alone holds nothing.
    client.write("no.json", "{}");
    client
        .rsandbox(&["engagement", "sign", "no.json"])
        .failed(1, "it is not one rSandBox can read");
    tester
        .cell(&held[2..], &["true"])
        .failed(2, "no --engagement was given");
}

/// The processes that build the cell are copies of the launcher. None of them
/// holds the private key while the command runs, and nor does the launcher.
#[test]
fn the_private_key_is_in_no_memory_while_the_command_runs() {
    use sha2::{Digest, Sha512};
    if unavailable() {
        return;
    }
    // Memory of a process that may not be dumped is read with the rights of
    // root over a user namespace that it was started in.
    if std::env::var_os(INSIDE).is_none() {
        // With this restriction on, only a program with an AppArmor profile
        // makes one: rSandBox has one there, `unshare` has not.
        let restricted = "/proc/sys/kernel/apparmor_restrict_unprivileged_userns";
        if std::fs::read_to_string(restricted).is_ok_and(|on| on.trim() == "1") {
            eprintln!("skipped: AppArmor lets `unshare` make no namespace here");
            return;
        }
        let ran = Ran::of(
            Command::new("unshare")
                .args(["-Ur", "--"])
                .arg(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "the_private_key_is_in_no_memory_while_the_command_runs",
                    "--nocapture",
                    "--test-threads=1",
                ])
                .env(INSIDE, "1"),
        );
        assert!(ran.done().out.contains("1 passed"));
        return;
    }
    let owner = Somebody::new("memory");
    let public = body_of(&owner.rsandbox(&["public-key"]).done().out);
    let private = body_of(&owner.read("state/rsandbox/signing-key.pem"));
    let (public, private) = (&public[public.len() - 32..], &private[private.len() - 32..]);
    let text = owner.read("state/rsandbox/signing-key.pem");
    let text = text.lines().nth(1).unwrap().as_bytes();
    // What a signature is made with is worked out of the key first, and is as
    // good as the key (RFC 8032, 5.1.6).
    let worked_out = Sha512::digest(private);
    let work = owner.path("work");
    std::fs::create_dir_all(&work).unwrap();
    // Ended whatever becomes of the test: the cell waits for good, and whoever
    // reads what this process says would wait with it.
    struct Ended(std::process::Child);
    impl Drop for Ended {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
    let launcher = owner
        .start(EXE)
        .args(cell_with(
            &["--record", "r.jsonl", "--rw", &work],
            // Once it is up it starts no other process: one that ended while
            // it was looked at would have no memory to read.
            &[
                "sh",
                "-c",
                &format!("mkfifo {work}/hold; : > {work}/up; read held < {work}/hold"),
            ],
        ))
        .stdin(Stdio::null())
        .spawn()
        .map(Ended)
        .unwrap();
    let until = Instant::now() + Duration::from_secs(30);
    while !owner.0.join("work/up").exists() {
        assert!(Instant::now() < until, "the cell does not start");
        std::thread::sleep(Duration::from_millis(5));
    }
    let all = with_all_below(launcher.0.id());
    // The launcher, the stage, the init and the command.
    assert!(all.len() >= 4, "{all:?}");
    let mut knows_the_public_half = 0;
    let mut read = Vec::new();
    for process in &all {
        let memory = memory_of(*process);
        read.push(memory.iter().map(Vec::len).sum::<usize>());
        let holds = |what: &[u8]| {
            memory
                .iter()
                .any(|part| part.windows(what.len()).any(|held| held == what))
        };
        assert!(
            !holds(private),
            "process {process} of {all:?} holds the key"
        );
        assert!(!holds(text), "process {process} of {all:?} holds its file");
        for half in worked_out.chunks(32) {
            assert!(
                !holds(half),
                "process {process} of {all:?} holds what the key is worked out to"
            );
        }
        knows_the_public_half += usize::from(holds(public));
    }
    drop(launcher);
    // The look does find what is there: the public half is in the launcher.
    assert!(knows_the_public_half >= 1, "{all:?}: {read:?} bytes read");
}

/// A process and every one that it started, and they.
fn with_all_below(first: u32) -> Vec<u32> {
    let parents: Vec<(u32, u32)> = std::fs::read_dir("/proc")
        .unwrap()
        .flatten()
        .filter_map(|entry| entry.file_name().to_str()?.parse::<u32>().ok())
        .filter_map(|process| {
            let stat = std::fs::read_to_string(format!("/proc/{process}/stat")).ok()?;
            let parent = stat.rsplit(") ").next()?.split(' ').nth(1)?.parse().ok()?;
            Some((process, parent))
        })
        .collect();
    let mut all = vec![first];
    let mut at = 0;
    while at < all.len() {
        let one = all[at];
        all.extend(
            parents
                .iter()
                .filter(|(_, parent)| *parent == one)
                .map(|(process, _)| *process),
        );
        at += 1;
    }
    all
}

/// What a process has in memory that it can write: its data, its heap and its
/// stacks.
fn memory_of(process: u32) -> Vec<Vec<u8>> {
    use std::os::unix::fs::FileExt;
    let maps = std::fs::read_to_string(Path::new("/proc").join(process.to_string()).join("maps"))
        .unwrap_or_else(|why| panic!("the memory of {process} is not to be read: {why}"));
    let memory = std::fs::File::open(format!("/proc/{process}/mem"))
        .unwrap_or_else(|why| panic!("the memory of {process} is not to be read: {why}"));
    maps.lines()
        .filter_map(|line| {
            let mut fields = line.split_whitespace();
            let (from, to) = fields.next()?.split_once('-')?;
            if !fields.next()?.starts_with("rw") {
                return None;
            }
            let from = u64::from_str_radix(from, 16).ok()?;
            let to = u64::from_str_radix(to, 16).ok()?;
            let mut held = vec![0; usize::try_from(to - from).ok()?];
            let mut filled = 0;
            while filled < held.len() {
                match memory.read_at(&mut held[filled..], from + filled as u64) {
                    Ok(0) | Err(_) => break,
                    Ok(read) => filled += read,
                }
            }
            held.truncate(filled);
            Some(held)
        })
        .collect()
}
