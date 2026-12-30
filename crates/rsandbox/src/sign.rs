// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The rSandBox Project and contributors

//! Signatures: who kept a record and who authorized an engagement, shown to
//! a reader who was not there and holds a public key alone.
//!
//! **What is signed is an attestation, and what is kept is the line.** A line
//! of a record stays one object of JSON that any tool reads; its last member
//! is the signature. The signature is not over the bytes of the line. It is
//! over a statement in the form of in-toto, made from the line and from
//! nothing else, in the envelope of DSSE. So whoever has the record can make
//! the attestations out of it (`rsandbox attest`), with no private key, and
//! hand them to a verifier that has never heard of rSandBox.
//!
//! **The private key is in no memory but for the moment it signs.** The
//! processes that build a cell are copies of the launcher, with all that is
//! in its memory. So the launcher looks at the key before the cell, and lets
//! go of it; it reads it again for each line, which is after the cell, or
//! from outside it, and wipes it once the line is signed: what held it, and
//! the stack it was worked with on ([`leaving_nothing`]). A cell that could
//! read the file is refused (`cell::run`).
//!
//! The signature is Ed25519 (RFC 8032), by `ed25519-dalek`, checked in the
//! strict way: a key or a signature that more than one message could be made
//! to fit is no key and no signature.
#![forbid(unsafe_code)]

use crate::record::{self, digest, is_digest};
use crate::verify;
use ed25519_dalek::{Signature, Signer as _, SigningKey, VerifyingKey};
use rsandbox_sys::linux as sys;
use std::ffi::OsString;
use std::io::{self, Read, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use zeroize::{Zeroize, Zeroizing};

/// What a line of a record is, as a statement says it.
pub const LINE: &str = "https://rsandbox.github.io/record/v1";
/// What the bytes of an engagement are, as an envelope says it.
pub const ENGAGEMENT: &str = "application/vnd.rsandbox.engagement+json";
/// The form of a statement, and what an envelope calls it.
const STATEMENT: &str = "https://in-toto.io/Statement/v1";
const IN_TOTO: &str = "application/vnd.in-toto+json";
/// The name of the one thing a statement about a line is about: the line.
const SUBJECT: &str = "rsandbox-record-line";

/// What stands before the 32 bytes of a key of Ed25519 in the forms every
/// tool reads (RFC 8410): a private key, and a public one.
const PRIVATE: [u8; 16] = [
    0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20,
];
const PUBLIC: [u8; 12] = [
    0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
];
/// The longest file that is read as a key.
const LONGEST_KEY: usize = 4096;
/// How much of the stack is written over after work with a private key: more
/// than that work uses, in a build with debug assertions too.
const WORKED_ON: usize = 128 * 1024;

/// Do `work`, which holds a private key, and leave nothing of the key on the
/// stack. What it gives back must not hold the key.
///
/// Wiping a key where it is dropped is not enough. To move a value is to copy
/// it, and nobody wipes the place it was moved from; what a library works out
/// of a key on the way lies there as well. A process that builds a cell would
/// get all of it with its copy of the launcher's memory.
fn leaving_nothing<T>(work: impl FnOnce() -> T) -> T {
    // Neither is made a part of this function, so both use the stack from the
    // same place on, and the second writes over all that the first did.
    #[inline(never)]
    fn apart<T>(work: impl FnOnce() -> T) -> T {
        work()
    }
    #[inline(never)]
    fn write_over() {
        let mut worked_on = [0xffu8; WORKED_ON];
        worked_on.zeroize();
        std::hint::black_box(&worked_on);
    }
    let done = apart(work);
    write_over();
    done
}

/// How the signature stands at the end of a line. Every part of it has one
/// length and one spelling, so a line has one form with it and one without.
const OPEN: &str = ",\"signature\":{\"keyid\":\"";
const MIDDLE: &str = "\",\"sig\":\"";
const CLOSE: &str = "\"}}";
const ID_LENGTH: usize = 64;
const SIGNATURE_LENGTH: usize = 88;
const LENGTH: usize = OPEN.len() + ID_LENGTH + MIDDLE.len() + SIGNATURE_LENGTH + CLOSE.len();

// ---- keys --------------------------------------------------------------------------------------

/// The public half of a key: what a reader checks with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Public {
    key: VerifyingKey,
    id: String,
}

impl Public {
    fn of(key: VerifyingKey) -> Self {
        Self {
            id: digest(&[&PUBLIC[..], key.as_bytes()].concat()),
            key,
        }
    }

    /// The public key in `text`, as `openssl` and `rsandbox public-key`
    /// write one.
    pub fn from_pem(text: &str) -> Result<Self, String> {
        let der = from_pem(text, "PUBLIC KEY").ok_or("it is not a public key in PEM")?;
        let key: &[u8; 32] = der
            .strip_prefix(&PUBLIC)
            .and_then(|key| key.try_into().ok())
            .ok_or("it is a public key, and not one of Ed25519")?;
        let key = VerifyingKey::from_bytes(key)
            .map_err(|_| "it has the form of a key of Ed25519, and is none")?;
        // A key of so few multiples that a signature by it says nothing.
        if key.is_weak() {
            return Err("it is a weak key: a signature by it could be anybody's".to_string());
        }
        Ok(Self::of(key))
    }

    /// The public key in the file at `path`.
    pub fn read(path: &Path) -> Result<Self, String> {
        read_key(path)
            .map_err(|error| error.to_string())
            .and_then(|(held, _)| match std::str::from_utf8(&held) {
                Ok(text) => Self::from_pem(text),
                Err(_) => Err("it is not text".to_string()),
            })
            .map_err(|why| format!("the public key '{}': {why}", path.display()))
    }

    /// The key as other tools read it.
    pub fn pem(&self) -> String {
        to_pem(&[&PUBLIC[..], self.key.as_bytes()].concat(), "PUBLIC KEY").to_string()
    }

    /// What names the key: the SHA-256 of its public half in DER, so that
    /// anyone can say it from the key alone.
    pub fn id(&self) -> &str {
        &self.id
    }

    /// Whether the key made `signature` over `payload`, as one of `kind`.
    pub fn made(&self, signature: &[u8; 64], kind: &str, payload: &[u8]) -> bool {
        self.key
            .verify_strict(
                &as_it_is_signed(kind, payload),
                &Signature::from_bytes(signature),
            )
            .is_ok()
    }
}

/// Whoever signs: where the private key is kept, and its public half. The
/// private one is not held here.
#[derive(Debug, Clone)]
pub struct Signer {
    path: PathBuf,
    public: Public,
}

impl Signer {
    /// The signer with the key in the file named, which must be there; or
    /// with this user's own, which is made the first time.
    pub fn load(named: Option<&Path>) -> io::Result<Self> {
        let path = match named {
            Some(path) => path.to_path_buf(),
            None => {
                let path = Self::of_the_user()?;
                if matches!(path.symlink_metadata(), Err(error) if error.kind() == io::ErrorKind::NotFound)
                {
                    Self::make(&path)?;
                }
                path
            }
        };
        let public = Public::of(leaving_nothing(|| {
            private(&path).map(|key| key.verifying_key())
        })?);
        Ok(Self { path, public })
    }

    /// Where this user's own key is.
    fn of_the_user() -> io::Result<PathBuf> {
        record::kept_for_the_user("signing-key.pem").ok_or_else(|| {
            io::Error::other(
                "no key was named with --sign-key, and neither XDG_STATE_HOME nor HOME says \
                 where to keep the key that signs the record; --unsigned keeps one without",
            )
        })
    }

    /// The public half of this user's own key, where there is one already.
    pub fn own() -> Option<Public> {
        let path = Self::of_the_user().ok()?;
        leaving_nothing(|| private(&path).map(|key| key.verifying_key()))
            .ok()
            .map(Public::of)
    }

    /// Make a key at `path`, this user's alone. A key that is there already,
    /// or that another process makes in this moment, stays as it is.
    fn make(path: &Path) -> io::Result<()> {
        leaving_nothing(|| Self::write(path))
    }

    /// Write a new key to a file, and give it the name `path`.
    fn write(path: &Path) -> io::Result<()> {
        let said = |error: io::Error| key_said(path, &error);
        record::make_room_for(path).map_err(said)?;
        let mut seed = Zeroizing::new([0u8; 32]);
        sys::fill_random(&mut seed[..]).map_err(said)?;
        let mut der = Zeroizing::new([0u8; PRIVATE.len() + 32]);
        der[..PRIVATE.len()].copy_from_slice(&PRIVATE);
        der[PRIVATE.len()..].copy_from_slice(&seed[..]);
        let text = to_pem(&der[..], "PRIVATE KEY");
        // Written whole beside it, and only then given its name: whoever
        // finds a key at `path` finds all of it.
        let mut beside = path.as_os_str().to_os_string();
        beside.push(format!(".{}", record::new_id()?));
        let beside = PathBuf::from(beside);
        let made = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&beside)
            .and_then(|mut file| {
                file.write_all(text.as_bytes())?;
                file.sync_all()
            })
            .and_then(|()| match std::fs::hard_link(&beside, path) {
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => Ok(()),
                other => other,
            });
        let _ = std::fs::remove_file(&beside);
        made.map_err(said)
    }

    /// Where the private key is kept.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Sign `payload`, as one of `kind`. The private key is read for it, and
    /// must be the one it was.
    fn sign(&self, kind: &str, payload: &[u8]) -> io::Result<[u8; 64]> {
        let signed = as_it_is_signed(kind, payload);
        leaving_nothing(|| {
            let key = private(&self.path)?;
            if key.verifying_key() != self.public.key {
                return Err(key_said(
                    &self.path,
                    &io::Error::other(
                        "it is another key than the one it was when the cell started",
                    ),
                ));
            }
            Ok(key.sign(&signed).to_bytes())
        })
    }

    /// The line `unsigned` with its signature.
    pub fn line(&self, unsigned: &str) -> io::Result<String> {
        let Some(open) = unsigned.strip_suffix('}') else {
            return Err(io::Error::other("what is to be signed is no line"));
        };
        let signature = self.sign(IN_TOTO, statement(unsigned).as_bytes())?;
        let line = format!(
            "{open}{OPEN}{}{MIDDLE}{}{CLOSE}",
            self.public.id,
            base64(&signature)
        );
        debug_assert!(split(&line).is_some_and(|(found, _)| found == unsigned));
        Ok(line)
    }

    /// The envelope with `payload` in it, signed as one of `kind`.
    fn envelope(&self, kind: &str, payload: &[u8]) -> io::Result<serde_json::Value> {
        let signature = self.sign(kind, payload)?;
        Ok(envelope(kind, payload, &self.public.id, &signature))
    }
}

/// How a file that is to be a key says what is the matter with it.
fn key_said(path: &Path, error: &io::Error) -> io::Error {
    io::Error::other(format!("the signing key '{}': {error}", path.display()))
}

/// Read a file that is to be a key, into memory that is wiped.
fn read_key(path: &Path) -> io::Result<(Zeroizing<Vec<u8>>, std::fs::Metadata)> {
    let mut file = std::fs::File::open(path)?;
    let about = file.metadata()?;
    if !about.is_file() {
        return Err(io::Error::other("it is not a file"));
    }
    // One buffer that never grows: growing would leave a copy behind.
    let mut held = Zeroizing::new(vec![0u8; LONGEST_KEY + 1]);
    let mut length = 0;
    loop {
        match file.read(&mut held[length..]) {
            Ok(0) => break,
            Ok(read) => length += read,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) => return Err(error),
        }
        if length > LONGEST_KEY {
            return Err(io::Error::other("it is longer than a key"));
        }
    }
    held.truncate(length);
    Ok((held, about))
}

/// The private key in the file at `path`. It is wiped when it is dropped.
fn private(path: &Path) -> io::Result<SigningKey> {
    let said = |why: &str| key_said(path, &io::Error::other(why.to_string()));
    let (held, about) = read_key(path).map_err(|error| key_said(path, &error))?;
    if about.mode() & 0o077 != 0 {
        return Err(said(&format!(
            "other users may use it (its mode is {:o}), and could sign in its name: make it this \
             user's alone, as chmod 600 does",
            about.mode() & 0o777
        )));
    }
    let der = std::str::from_utf8(&held)
        .ok()
        .and_then(|text| from_pem(text, "PRIVATE KEY"))
        .ok_or_else(|| said("it is not a private key in PEM, without a password"))?;
    let seed: &[u8; 32] = der
        .strip_prefix(&PRIVATE)
        .and_then(|seed| seed.try_into().ok())
        .ok_or_else(|| said("it is a private key, and not one of Ed25519"))?;
    Ok(SigningKey::from_bytes(seed))
}

// ---- what is signed ------------------------------------------------------------------------------

/// What the signature is over: the kind and the payload, each with its length
/// before it, so that no two of them come to the same bytes (DSSE v1).
fn as_it_is_signed(kind: &str, payload: &[u8]) -> Vec<u8> {
    let mut said = format!("DSSEv1 {} {kind} {} ", kind.len(), payload.len()).into_bytes();
    said.extend_from_slice(payload);
    said
}

/// The statement about a line: the line is the one thing it is about, by its
/// digest, and is what is said about it.
fn statement(unsigned: &str) -> String {
    format!(
        "{{\"_type\":\"{STATEMENT}\",\"subject\":[{{\"name\":\"{SUBJECT}\",\"digest\":\
         {{\"sha256\":\"{}\"}}}}],\"predicateType\":\"{LINE}\",\"predicate\":{unsigned}}}",
        digest(unsigned.as_bytes())
    )
}

/// The envelope of DSSE.
fn envelope(kind: &str, payload: &[u8], id: &str, signature: &[u8; 64]) -> serde_json::Value {
    serde_json::json!({
        "payloadType": kind,
        "payload": base64(payload),
        "signatures": [{ "keyid": id, "sig": base64(signature) }],
    })
}

/// The signature at the end of a line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Signed {
    /// The key it says it was made with.
    pub id: String,
    signature: [u8; 64],
}

impl Signed {
    /// Whether `key` made this signature over the line `unsigned`.
    pub fn is_by(&self, key: &Public, unsigned: &str) -> bool {
        key.id == self.id && key.made(&self.signature, IN_TOTO, statement(unsigned).as_bytes())
    }
}

/// A line taken apart: as it was before it was signed, and its signature.
/// `None` where it does not end in one, to the letter.
pub fn split(line: &str) -> Option<(String, Signed)> {
    let (before, end) = line.split_at_checked(line.len().checked_sub(LENGTH)?)?;
    let (id, end) = end.strip_prefix(OPEN)?.split_at_checked(ID_LENGTH)?;
    let (signature, end) = end
        .strip_prefix(MIDDLE)?
        .split_at_checked(SIGNATURE_LENGTH)?;
    if end != CLOSE || !is_digest(id) {
        return None;
    }
    let signature = from_base64(signature)?.as_slice().try_into().ok()?;
    Some((
        format!("{before}}}"),
        Signed {
            id: id.to_string(),
            signature,
        },
    ))
}

/// Whether `envelope`, as it was read from a file, holds `payload` as one of
/// `kind` with a signature by `key`.
pub fn holds(envelope: &str, key: &Public, kind: &str, payload: &[u8]) -> Result<(), String> {
    let read: serde_json::Value = serde_json::from_str(envelope)
        .map_err(|error| format!("it is not the envelope of a signature: {error}"))?;
    if read["payloadType"] != kind {
        return Err(format!("it does not say that it is of a {kind}"));
    }
    let same = read["payload"]
        .as_str()
        .and_then(from_base64)
        .is_some_and(|held| held.as_slice() == payload);
    if !same {
        return Err("it is of something else: the file was changed after it was signed".into());
    }
    let signatures = read["signatures"].as_array().map_or(&[][..], Vec::as_slice);
    let good = signatures.iter().any(|one| {
        one["sig"]
            .as_str()
            .and_then(from_base64)
            .and_then(|signature| signature.as_slice().try_into().ok())
            .is_some_and(|signature: [u8; 64]| key.made(&signature, kind, payload))
    });
    if good {
        Ok(())
    } else {
        Err(format!("it holds no signature by the key {}", key.id))
    }
}

// ---- how bytes are written ------------------------------------------------------------------------

const DIGITS: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// Bytes in base64 (RFC 4648, section 4).
fn base64(bytes: &[u8]) -> String {
    spelled(bytes).to_string()
}

/// The same, in memory that is wiped: a private key is written with it.
fn spelled(bytes: &[u8]) -> Zeroizing<String> {
    let mut said = Zeroizing::new(String::with_capacity(bytes.len().div_ceil(3) * 4));
    for three in bytes.chunks(3) {
        let held = three
            .iter()
            .fold(0u32, |held, byte| (held << 8) | u32::from(*byte))
            << (8 * (3 - three.len()));
        for place in 0..4 {
            if place <= three.len() {
                said.push(DIGITS[((held >> (18 - 6 * place)) & 63) as usize] as char);
            } else {
                said.push('=');
            }
        }
    }
    said
}

/// The bytes that `text` spells in base64: in the one way they are spelled,
/// or not at all.
fn from_base64(text: &str) -> Option<Zeroizing<Vec<u8>>> {
    let text = text.as_bytes();
    if text.len() % 4 != 0 {
        return None;
    }
    let mut bytes = Zeroizing::new(Vec::with_capacity(text.len() / 4 * 3));
    let last = (text.len() / 4).saturating_sub(1);
    for (index, four) in text.chunks_exact(4).enumerate() {
        let filled = four
            .iter()
            .rev()
            .take_while(|digit| **digit == b'=')
            .count();
        if filled > 2 || (filled > 0 && index != last) {
            return None;
        }
        let mut held = 0u32;
        for digit in &four[..4 - filled] {
            let value = DIGITS.iter().position(|known| known == digit)?;
            held = (held << 6) | value as u32;
        }
        held <<= 6 * filled;
        // What the last digit holds beyond the last byte is nothing, or the
        // same bytes would have another spelling.
        if held & ((1 << (8 * filled)) - 1) != 0 {
            return None;
        }
        bytes.extend_from_slice(&held.to_be_bytes()[1..4 - filled]);
    }
    Some(bytes)
}

/// Bytes as a file of PEM (RFC 7468).
fn to_pem(der: &[u8], what: &str) -> Zeroizing<String> {
    let body = spelled(der);
    let mut said = Zeroizing::new(String::with_capacity(body.len() + 2 * what.len() + 64));
    said.push_str("-----BEGIN ");
    said.push_str(what);
    said.push_str("-----\n");
    let mut rest = body.as_str();
    while !rest.is_empty() {
        let (line, after) = rest.split_at(rest.len().min(64));
        said.push_str(line);
        said.push('\n');
        rest = after;
    }
    said.push_str("-----END ");
    said.push_str(what);
    said.push_str("-----\n");
    said
}

/// The bytes in a file of PEM that holds one thing, a `what`.
fn from_pem(text: &str, what: &str) -> Option<Zeroizing<Vec<u8>>> {
    let body = text
        .trim()
        .strip_prefix("-----BEGIN ")?
        .strip_prefix(what)?
        .strip_prefix("-----")?
        .strip_suffix("-----")?
        .strip_suffix(what)?
        .strip_suffix("-----END ")?;
    let mut digits = Zeroizing::new(String::with_capacity(body.len()));
    for line in body.lines() {
        digits.push_str(line);
    }
    from_base64(&digits)
}

// ---- the commands ----------------------------------------------------------------------------------

/// `rsandbox public-key [FILE]`: print the public half of the key that signs
/// this user's records, or of the one in the file. `--new FILE` makes one
/// there first.
pub fn show_public(args: &[OsString]) -> ExitCode {
    let usage = |message: &str| {
        eprintln!("rsandbox public-key: {message}\n\n{}", crate::usage::USAGE);
        ExitCode::from(2)
    };
    let (new, file) = match args {
        [] => (false, None),
        [option] if option == "--new" => return usage("--new needs the file to make"),
        [option, file] if option == "--new" => (true, Some(Path::new(file))),
        [file] if !file.as_encoded_bytes().starts_with(b"-") => (false, Some(Path::new(file))),
        _ => return usage("it takes one file, or --new and the file to make"),
    };
    let signer = match file {
        Some(file) if new => {
            if file.symlink_metadata().is_ok() {
                eprintln!(
                    "rsandbox public-key: '{}' is there already, and is left as it is",
                    file.display()
                );
                return ExitCode::from(1);
            }
            Signer::make(file).and_then(|()| Signer::load(Some(file)))
        }
        file => Signer::load(file),
    };
    match signer {
        Ok(signer) => {
            print!("{}", signer.public.pem());
            eprintln!("{}", signer.public.id);
            ExitCode::SUCCESS
        }
        Err(error) => {
            eprintln!("rsandbox public-key: {error}");
            ExitCode::from(1)
        }
    }
}

/// `rsandbox attest FILE [--cell ID] [--line N]`: print the lines of a record
/// as attestations, one envelope on each line, for a verifier that reads
/// those. The record must be whole, and each line that is asked for signed.
pub fn show_attestations(args: &[OsString]) -> ExitCode {
    let usage = |message: &str| {
        eprintln!("rsandbox attest: {message}\n\n{}", crate::usage::USAGE);
        ExitCode::from(2)
    };
    let (mut file, mut cell, mut line) = (None, None, None);
    let mut args = args.iter();
    while let Some(arg) = args.next() {
        match arg.to_str() {
            Some("--cell") => match args.next().and_then(|id| id.to_str()) {
                Some(id) if is_digest(id) => cell = Some(id),
                _ => return usage("--cell takes the id of a cell, 64 digits of hexadecimal"),
            },
            Some("--line") => {
                match args
                    .next()
                    .and_then(|at| at.to_str()?.parse::<usize>().ok())
                {
                    Some(at) if at > 0 => line = Some(at),
                    _ => return usage("--line takes the number of a line, from 1 up"),
                }
            }
            Some(option) if option.starts_with("--") => {
                return usage(&format!("unknown option '{option}'"));
            }
            _ if file.is_some() => return usage("one record is read at a time"),
            _ => file = Some(PathBuf::from(arg)),
        }
    }
    let Some(file) = file else {
        return usage("the record to read is needed, as rsandbox attest FILE");
    };
    let made = std::fs::read_to_string(&file)
        .map_err(|error| format!("cannot read the record '{}': {error}", file.display()))
        .and_then(|text| attestations(&text, cell, line));
    match made {
        Ok(made) => {
            for one in made {
                println!("{one}");
            }
            ExitCode::SUCCESS
        }
        Err(why) => {
            eprintln!("rsandbox attest: {why}");
            ExitCode::from(1)
        }
    }
}

/// The attestations of the lines of the record `text` that are about `cell`,
/// and at `line`, where those are asked for.
fn attestations(
    text: &str,
    cell: Option<&str>,
    line: Option<usize>,
) -> Result<Vec<serde_json::Value>, String> {
    verify::check(text, &[], false).map_err(|fault| fault.said())?;
    let mut made = Vec::new();
    for (index, one) in text.lines().enumerate() {
        let at = index + 1;
        let about = verify::read(one)?;
        if line.is_some_and(|line| line != at) || cell.is_some_and(|cell| cell != about.cell) {
            continue;
        }
        let (unsigned, signed) =
            split(one).ok_or_else(|| format!("line {at} of the record is not signed"))?;
        made.push(envelope(
            IN_TOTO,
            statement(&unsigned).as_bytes(),
            &signed.id,
            &signed.signature,
        ));
    }
    if made.is_empty() {
        return Err("the record holds no such line".to_string());
    }
    Ok(made)
}

/// The envelope of an engagement that was read from a file as `bytes`, by the
/// key in the file named or by this user's own.
pub fn engagement(bytes: &[u8], key: Option<&Path>) -> io::Result<serde_json::Value> {
    Signer::load(key)?.envelope(ENGAGEMENT, bytes)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    /// How often `masked`, with its mask taken off, stands on this thread's
    /// stack. It is given masked so that the look does not find itself.
    fn on_the_stack(masked: &[u8]) -> usize {
        use std::os::unix::fs::FileExt;
        let here = 0u8;
        let here = std::ptr::from_ref(&here) as u64;
        let maps = std::fs::read_to_string("/proc/self/maps").unwrap();
        let (from, _) = maps
            .lines()
            .filter_map(|line| line.split(' ').next()?.split_once('-'))
            .map(|(from, to)| {
                let number = |text| u64::from_str_radix(text, 16).unwrap();
                (number(from), number(to))
            })
            .find(|(from, to)| (*from..*to).contains(&here))
            .unwrap();
        // What lies below this frame, and more than any work here takes. What
        // lies above may be another thread's by now.
        let from = from.max(here - 512 * 1024);
        let mut stack = vec![0; usize::try_from(here - from).unwrap()];
        std::fs::File::open("/proc/self/mem")
            .unwrap()
            .read_exact_at(&mut stack, from)
            .unwrap();
        stack
            .windows(masked.len())
            .filter(|held| {
                held.iter()
                    .zip(masked)
                    .all(|(held, masked)| held ^ 0xa5 == *masked)
            })
            .count()
    }

    /// What work with a key leaves on the stack is there to be found, and is
    /// not where the stack is written over.
    #[test]
    fn work_with_a_key_leaves_nothing_on_the_stack() {
        let mut masked = vec![0; 32];
        sys::fill_random(&mut masked).unwrap();
        // It lies well below this frame, where no call made later comes.
        let work = || {
            let mut room = [0u8; 48 * 1024];
            for (place, masked) in room[..32].iter_mut().zip(&masked) {
                *place = masked ^ 0xa5;
            }
            std::hint::black_box(&mut room);
        };
        leaving_nothing(work);
        assert_eq!(on_the_stack(&masked), 0);
        // The look finds what is left where nothing is written over.
        #[inline(never)]
        fn apart(work: impl FnOnce()) {
            work();
        }
        apart(work);
        assert!(on_the_stack(&masked) > 0);
        leaving_nothing(|| ());
        assert_eq!(on_the_stack(&masked), 0);
    }

    /// A directory of this test's own, with a key in it.
    fn a_signer(name: &str) -> (PathBuf, Signer) {
        let dir = std::env::temp_dir().join(format!("rsandbox-sign-{name}-{}", std::process::id()));
        drop(std::fs::remove_dir_all(&dir));
        let path = dir.join("state/key.pem");
        std::fs::create_dir_all(&dir).unwrap();
        Signer::make(&path).unwrap();
        (dir, Signer::load(Some(&path)).unwrap())
    }

    fn unhex(text: &str) -> Vec<u8> {
        text.as_bytes()
            .chunks_exact(2)
            .map(|two| u8::from_str_radix(std::str::from_utf8(two).unwrap(), 16).unwrap())
            .collect()
    }

    #[test]
    fn base64_is_as_the_standard_has_it_and_has_one_spelling() {
        // RFC 4648, section 10.
        for (bytes, text) in [
            ("", ""),
            ("f", "Zg=="),
            ("fo", "Zm8="),
            ("foo", "Zm9v"),
            ("foob", "Zm9vYg=="),
            ("fooba", "Zm9vYmE="),
            ("foobar", "Zm9vYmFy"),
        ] {
            assert_eq!(base64(bytes.as_bytes()), text);
            assert_eq!(from_base64(text).unwrap().as_slice(), bytes.as_bytes());
        }
        let every: Vec<u8> = (0..=255).collect();
        assert_eq!(from_base64(&base64(&every)).unwrap().as_slice(), every);
        for other in [
            "Zh==", "Zm9=", "Zg=", "Zg", "Z===", "====", "Zg==Zg==", "Zm9v\n", "Zm 9", "Zm9-",
            "=Zg=", "Z=g=",
        ] {
            assert!(from_base64(other).is_none(), "{other:?}");
        }
    }

    #[test]
    fn a_signature_is_the_one_of_the_standard() {
        // RFC 8032, section 7.1, the first three: a key, its public half, a
        // message, and the one signature by it.
        for (seed, public, message, signature) in [
            (
                "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
                "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
                "",
                "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bac\
                 c61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
            ),
            (
                "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
                "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
                "72",
                "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e\
                 458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00",
            ),
            (
                "c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7",
                "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025",
                "af82",
                "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac18ff9b538d16f290\
                 ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a",
            ),
        ] {
            let key = SigningKey::from_bytes(unhex(seed).as_slice().try_into().unwrap());
            assert_eq!(key.verifying_key().as_bytes().as_slice(), unhex(public));
            assert_eq!(
                key.sign(&unhex(message)).to_bytes().as_slice(),
                unhex(&signature.replace(char::is_whitespace, ""))
            );
        }
    }

    #[test]
    fn what_is_signed_is_as_the_envelope_s_specification_has_it() {
        // The example of the DSSE protocol.
        assert_eq!(
            as_it_is_signed("http://example.com/HelloWorld", b"hello world"),
            b"DSSEv1 29 http://example.com/HelloWorld 11 hello world"
        );
        // No two pairs come to the same bytes.
        assert_ne!(as_it_is_signed("a", b"b c"), as_it_is_signed("a b", b"c"));
    }

    #[test]
    fn a_line_is_signed_and_taken_apart_and_no_change_of_it_holds() {
        let (dir, signer) = a_signer("line");
        let unsigned = format!(
            "{{\"schema\":3,\"cell\":\"{}\",\"prev\":null,\"error\":\"é, \\\"signature\\\"\"}}",
            "a".repeat(64)
        );
        let line = signer.line(&unsigned).unwrap();
        // It is one object of JSON, with one more member.
        let read: serde_json::Value = serde_json::from_str(&line).unwrap();
        assert_eq!(read["signature"]["keyid"], signer.public.id);
        assert_eq!(read["schema"], 3);
        let (found, signed) = split(&line).unwrap();
        assert_eq!(found, unsigned);
        assert!(signed.is_by(&signer.public, &unsigned));
        // The same line signed again is the same line: nothing is drawn.
        assert_eq!(signer.line(&unsigned).unwrap(), line);
        // Another key did not make it.
        let (other_dir, other) = a_signer("other");
        assert!(!signed.is_by(&other.public, &unsigned));
        let renamed = Signed {
            id: other.public.id.clone(),
            ..signed.clone()
        };
        assert!(!renamed.is_by(&other.public, &unsigned));
        // Each byte of the line changed in turn: it is no signed line then,
        // or not one of this key.
        for at in 0..line.len() {
            let mut bytes = line.clone().into_bytes();
            bytes[at] ^= 1;
            let Ok(changed) = String::from_utf8(bytes) else {
                continue;
            };
            let holds = split(&changed)
                .is_some_and(|(unsigned, signed)| signed.is_by(&signer.public, &unsigned));
            assert!(!holds, "byte {at}: {changed}");
        }
        // Each part cut off, and a line that was never signed.
        for length in 0..line.len() {
            if line.is_char_boundary(length) {
                assert!(split(&line[..length]).is_none(), "{length}");
            }
        }
        assert!(split(&unsigned).is_none());
        for dir in [dir, other_dir] {
            std::fs::remove_dir_all(dir).unwrap();
        }
    }

    #[test]
    fn a_key_is_made_once_is_whole_and_is_this_user_s_alone() {
        let (dir, signer) = a_signer("made");
        let about = std::fs::metadata(signer.path()).unwrap();
        assert_eq!(about.mode() & 0o777, 0o600);
        let kept_in = signer.path().parent().unwrap();
        assert_eq!(std::fs::metadata(kept_in).unwrap().mode() & 0o777, 0o700);
        // Nothing beside it, and it is not made anew.
        assert_eq!(std::fs::read_dir(kept_in).unwrap().count(), 1);
        Signer::make(signer.path()).unwrap();
        assert_eq!(std::fs::read_dir(kept_in).unwrap().count(), 1);
        assert_eq!(
            Signer::load(Some(signer.path())).unwrap().public,
            signer.public
        );
        // Many at once come to one key.
        let place = dir.join("many/key.pem");
        let found: Vec<Public> = std::thread::scope(|scope| {
            let all: Vec<_> = (0..16)
                .map(|_| {
                    scope.spawn(|| {
                        Signer::make(&place).unwrap();
                        Signer::load(Some(&place)).unwrap().public
                    })
                })
                .collect();
            all.into_iter().map(|one| one.join().unwrap()).collect()
        });
        assert!(found.iter().all(|one| *one == found[0]));
        // The public half goes through its file, and is no private one.
        assert_eq!(
            Public::from_pem(&signer.public.pem()).unwrap(),
            signer.public
        );
        let text = std::fs::read_to_string(signer.path()).unwrap();
        assert!(Public::from_pem(&text).is_err());
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn what_is_no_key_of_this_kind_is_refused_and_said() {
        use std::os::unix::fs::PermissionsExt;
        let (dir, signer) = a_signer("refused");
        let good = std::fs::read_to_string(signer.path()).unwrap();
        let at = dir.join("one.pem");
        let write = |text: &str, mode: u32| {
            drop(std::fs::remove_file(&at));
            std::fs::write(&at, text).unwrap();
            std::fs::set_permissions(&at, std::fs::Permissions::from_mode(mode)).unwrap();
            Signer::load(Some(&at))
                .map(|_| ())
                .map_err(|error| error.to_string())
        };
        assert_eq!(write(&good, 0o600), Ok(()));
        assert_eq!(write(&good, 0o400), Ok(()));
        for mode in [0o640, 0o604, 0o620, 0o601] {
            let said = write(&good, mode).unwrap_err();
            assert!(said.contains("chmod 600"), "{mode:o}: {said}");
        }
        for (text, why) in [
            (String::new(), "not a private key in PEM"),
            (signer.public.pem(), "not a private key in PEM"),
            (
                good.replace("PRIVATE KEY", "ENCRYPTED PRIVATE KEY"),
                "not a private key in PEM",
            ),
            (good.repeat(2), "not a private key in PEM"),
            (
                to_pem(&[&PRIVATE[..], &[7; 31]].concat(), "PRIVATE KEY").to_string(),
                "not one of Ed25519",
            ),
            (
                to_pem(&[&PRIVATE[..], &[7; 33]].concat(), "PRIVATE KEY").to_string(),
                "not one of Ed25519",
            ),
            ("x".repeat(LONGEST_KEY + 1), "longer than a key"),
        ] {
            let said = write(&text, 0o600).unwrap_err();
            assert!(said.contains(why), "{said}");
        }
        let said = Signer::load(Some(&dir)).unwrap_err().to_string();
        assert!(said.contains("not a file"), "{said}");
        let said = Signer::load(Some(&dir.join("none")))
            .unwrap_err()
            .to_string();
        assert!(said.contains("No such file"), "{said}");
        // A public key by which anybody's signature could be made to hold:
        // the neutral point of the curve.
        let mut one = [0u8; 32];
        one[0] = 1;
        let weak = to_pem(&[&PUBLIC[..], &one].concat(), "PUBLIC KEY").to_string();
        assert!(Public::from_pem(&weak).unwrap_err().contains("weak"));
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_key_that_was_exchanged_does_not_sign() {
        let (dir, signer) = a_signer("exchanged");
        let (other_dir, other) = a_signer("exchanger");
        std::fs::copy(other.path(), signer.path()).unwrap();
        let said = signer.line("{\"a\":1}").unwrap_err().to_string();
        assert!(said.contains("another key"), "{said}");
        std::fs::remove_file(signer.path()).unwrap();
        assert!(signer.line("{\"a\":1}").is_err());
        for dir in [dir, other_dir] {
            std::fs::remove_dir_all(dir).unwrap();
        }
    }

    #[test]
    fn an_envelope_holds_what_was_signed_and_nothing_else() {
        let (dir, signer) = a_signer("envelope");
        let (other_dir, other) = a_signer("enveloper");
        let made = engagement(b"{ }\n", Some(signer.path()))
            .unwrap()
            .to_string();
        let ask = |text: &str, key: &Public, kind: &str, payload: &[u8]| {
            holds(text, key, kind, payload).map_err(|why| why.to_string())
        };
        assert_eq!(ask(&made, &signer.public, ENGAGEMENT, b"{ }\n"), Ok(()));
        for (text, key, kind, payload, why) in [
            (
                made.clone(),
                &other.public,
                ENGAGEMENT,
                &b"{ }\n"[..],
                "no signature by",
            ),
            (
                made.clone(),
                &signer.public,
                ENGAGEMENT,
                b"{  }\n",
                "was changed",
            ),
            (
                made.clone(),
                &signer.public,
                IN_TOTO,
                b"{ }\n",
                "does not say",
            ),
            (
                made.replace("\"sig\"", "\"gis\""),
                &signer.public,
                ENGAGEMENT,
                b"{ }\n",
                "no signature by",
            ),
            (
                "[]".to_string(),
                &signer.public,
                ENGAGEMENT,
                b"{ }\n",
                "does not say",
            ),
            (
                String::new(),
                &signer.public,
                ENGAGEMENT,
                b"{ }\n",
                "not the envelope",
            ),
        ] {
            let said = ask(&text, key, kind, payload).unwrap_err();
            assert!(said.contains(why), "{said}");
        }
        // The name of the key in it is only a name.
        let renamed = made.replace(signer.public.id(), &"0".repeat(64));
        assert_eq!(ask(&renamed, &signer.public, ENGAGEMENT, b"{ }\n"), Ok(()));
        for dir in [dir, other_dir] {
            std::fs::remove_dir_all(dir).unwrap();
        }
    }
}
