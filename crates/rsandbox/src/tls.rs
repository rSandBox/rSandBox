// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The rSandBox Project and contributors

//! The first message of TLS, as far as the gate reads it: whether a
//! connection starts with TLS, and which server it names.
//!
//! A tunnel to a granted name carries whatever the program says. Without a
//! look at its first message, a program given `example.com` could open the
//! tunnel there and then speak TLS to another service on the same address,
//! by naming it in its hello: the server's name (SNI, RFC 6066) is what a
//! shared address serves by. So the gate holds what a program says in a
//! tunnel to a name until it knows: not TLS, carried as it is; TLS that
//! names the server the tunnel was opened to, carried; anything else, the
//! tunnel is refused and nothing of it reaches the other side.
//!
//! What this cannot see: what is inside the encryption. A hello with
//! Encrypted Client Hello names the server that decrypts it, its outer
//! name, and that is the name checked. The `Host` of a request inside the
//! encryption may differ from the name of the hello (domain fronting), and
//! only a gate that ends the encryption could tell.
//!
//! The reader takes the records of the handshake as RFC 8446 writes them
//! (section 5.1), and the hello as section 4.1.2 does, which TLS 1.0 to 1.2
//! share. It reads only what it needs, holds nothing but the name, and is
//! fuzzed.

/// The most of a first message the gate holds while it waits for the name:
/// what one reading of the tunnel can hold. A hello is a few hundred bytes,
/// and a few kilobytes with the keys of post-quantum exchanges.
pub const HELLO_AT_MOST: usize = 64 * 1024;

/// The longest record the protocol allows (RFC 8446, section 5.1).
const RECORD_AT_MOST: usize = 1 << 14;

/// A record of the handshake.
const HANDSHAKE: u8 = 0x16;

/// The hello of the client, as the handshake names it.
const CLIENT_HELLO: u8 = 1;

/// The extension that names the server (RFC 6066, section 3).
const SERVER_NAME: u16 = 0;

/// The kind of name of that extension that is a host's name.
const HOST_NAME: u8 = 0;

/// What the first bytes of a tunnel show.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Hello {
    /// Not TLS: carried as it is.
    NotTls,
    /// TLS, and the hello is not whole yet.
    More,
    /// TLS whose hello names this server, written as a name is held: small
    /// letters, no full stop at the end.
    Named(String),
    /// TLS whose hello names no server.
    Unnamed,
    /// TLS that is not written as the protocol writes it, and why.
    Broken(&'static str),
}

/// Read what a program said first in a tunnel.
pub fn hello(held: &[u8]) -> Hello {
    // Every version of TLS starts a connection with a record of the
    // handshake whose version starts with 3; nothing else is taken for TLS.
    match held {
        [] | [HANDSHAKE] => return Hello::More,
        [first, ..] if *first != HANDSHAKE => return Hello::NotTls,
        [_, major, ..] if *major != 3 => return Hello::NotTls,
        _ => {}
    }
    // The hello may be cut over several records: they are put together.
    let mut message: Vec<u8> = Vec::new();
    let mut at = 0;
    loop {
        if let Some(whole) = whole_message(&message) {
            return match whole {
                Ok(body) => client_hello(body),
                Err(why) => Hello::Broken(why),
            };
        }
        let Some(head) = held.get(at..at + 5) else {
            return Hello::More;
        };
        if head[0] != HANDSHAKE {
            return Hello::Broken("a record of another kind came before the hello was whole");
        }
        if head[1] != 3 {
            return Hello::Broken("a record of the hello names no version of TLS");
        }
        let length = usize::from(u16::from_be_bytes([head[3], head[4]]));
        if length == 0 {
            return Hello::Broken("a record of the handshake is empty");
        }
        if length > RECORD_AT_MOST {
            return Hello::Broken("a record is longer than the protocol allows");
        }
        let Some(fragment) = held.get(at + 5..at + 5 + length) else {
            return Hello::More;
        };
        message.extend_from_slice(fragment);
        at += 5 + length;
    }
}

/// The body of the first message of the handshake, where it is whole; why
/// it cannot be read, where that is known already; `None` where more is
/// needed.
fn whole_message(message: &[u8]) -> Option<Result<&[u8], &'static str>> {
    let head = message.get(..4)?;
    if head[0] != CLIENT_HELLO {
        return Some(Err(
            "a connection of TLS does not start with the hello of the client",
        ));
    }
    let length = usize::from(head[1]) << 16 | usize::from(head[2]) << 8 | usize::from(head[3]);
    if length > HELLO_AT_MOST {
        return Some(Err("the hello is longer than the gate reads"));
    }
    message.get(4..4 + length).map(Ok)
}

/// Read the hello of a client, whole.
fn client_hello(body: &[u8]) -> Hello {
    match server_name_of(body) {
        Ok(Some(name)) => Hello::Named(name),
        Ok(None) => Hello::Unnamed,
        Err(why) => Hello::Broken(why),
    }
}

/// The name the hello gives its server, if any.
fn server_name_of(body: &[u8]) -> Result<Option<String>, &'static str> {
    const SHORT: &str = "the hello is shorter than what it says it holds";
    let mut read = Reader(body);
    // The version it was written in, and the client's random bytes.
    read.take(2 + 32).ok_or(SHORT)?;
    let session = read.byte().ok_or(SHORT)?;
    if session > 32 {
        return Err("the hello's session is longer than the protocol allows");
    }
    read.take(usize::from(session)).ok_or(SHORT)?;
    let suites = read.pair().ok_or(SHORT)?;
    if suites < 2 || suites % 2 != 0 {
        return Err("the hello offers its ciphers as no list of them");
    }
    read.take(usize::from(suites)).ok_or(SHORT)?;
    let methods = read.byte().ok_or(SHORT)?;
    if methods == 0 {
        return Err("the hello offers no way of compression, not even none");
    }
    read.take(usize::from(methods)).ok_or(SHORT)?;
    // A hello of before extensions names no server.
    if read.is_empty() {
        return Ok(None);
    }
    let length = read.pair().ok_or(SHORT)?;
    let mut extensions = Reader(read.take(usize::from(length)).ok_or(SHORT)?);
    if !read.is_empty() {
        return Err("something follows the extensions of the hello");
    }
    // An extension given twice is refused by the protocol (RFC 8446,
    // section 4.2): one bit for each kind of extension there can be.
    let mut seen = [0u64; 1024];
    let mut name = None;
    while !extensions.is_empty() {
        let kind = extensions.pair().ok_or(SHORT)?;
        let length = extensions.pair().ok_or(SHORT)?;
        let data = extensions.take(usize::from(length)).ok_or(SHORT)?;
        let (word, bit) = (usize::from(kind / 64), kind % 64);
        if seen[word] & (1 << bit) != 0 {
            return Err("the hello gives an extension twice");
        }
        seen[word] |= 1 << bit;
        if kind == SERVER_NAME {
            name = Some(host_name(data)?);
        }
    }
    Ok(name)
}

/// The host's name in the extension that names the server: one, and a
/// domain name (RFC 6066, section 3).
fn host_name(data: &[u8]) -> Result<String, &'static str> {
    const NOT_AS_WRITTEN: &str = "the hello does not name its server as the protocol writes it";
    let mut read = Reader(data);
    let length = read.pair().ok_or(NOT_AS_WRITTEN)?;
    let mut list = Reader(read.take(usize::from(length)).ok_or(NOT_AS_WRITTEN)?);
    if !read.is_empty() || list.is_empty() {
        return Err(NOT_AS_WRITTEN);
    }
    let mut found = None;
    while !list.is_empty() {
        let kind = list.byte().ok_or(NOT_AS_WRITTEN)?;
        let length = list.pair().ok_or(NOT_AS_WRITTEN)?;
        let name = list.take(usize::from(length)).ok_or(NOT_AS_WRITTEN)?;
        if kind != HOST_NAME {
            return Err("the hello names its server by something other than a host's name");
        }
        if found.is_some() {
            return Err("the hello names two servers");
        }
        let text = std::str::from_utf8(name)
            .map_err(|_| "the name the hello gives its server is not a domain name")?;
        let parsed = crate::gate::Name::parse(text)
            .map_err(|_| "the name the hello gives its server is not a domain name")?;
        found = Some(parsed.text().to_string());
    }
    found.ok_or(NOT_AS_WRITTEN)
}

/// Bytes read from the front.
struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, count: usize) -> Option<&'a [u8]> {
        if count > self.0.len() {
            return None;
        }
        let (taken, rest) = self.0.split_at(count);
        self.0 = rest;
        Some(taken)
    }

    fn byte(&mut self) -> Option<u8> {
        self.take(1).map(|bytes| bytes[0])
    }

    fn pair(&mut self) -> Option<u16> {
        self.take(2)
            .map(|bytes| u16::from_be_bytes([bytes[0], bytes[1]]))
    }

    fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

/// A hello as a client writes one, for the checks the test suite runs in
/// cells and for the tests here: naming `name` where it is given, with the
/// extensions `more` after it, cut into records of `record` bytes at the
/// most.
pub fn written(name: Option<&str>, more: &[(u16, Vec<u8>)], record: usize) -> Vec<u8> {
    let mut extensions = Vec::new();
    if let Some(name) = name {
        let mut entry = vec![HOST_NAME];
        entry.extend((name.len() as u16).to_be_bytes());
        entry.extend(name.as_bytes());
        let mut data = (entry.len() as u16).to_be_bytes().to_vec();
        data.extend(entry);
        extensions.extend(SERVER_NAME.to_be_bytes());
        extensions.extend((data.len() as u16).to_be_bytes());
        extensions.extend(data);
    }
    for (kind, data) in more {
        extensions.extend(kind.to_be_bytes());
        extensions.extend((data.len() as u16).to_be_bytes());
        extensions.extend(data);
    }
    let mut body = vec![3, 3];
    body.extend([7u8; 32]);
    body.push(32);
    body.extend([9u8; 32]);
    body.extend([0, 4, 0x13, 0x01, 0x13, 0x02]);
    body.extend([1, 0]);
    body.extend((extensions.len() as u16).to_be_bytes());
    body.extend(extensions);
    let mut message = vec![CLIENT_HELLO];
    message.extend(&(body.len() as u32).to_be_bytes()[1..]);
    message.extend(body);
    let mut out = Vec::new();
    for fragment in message.chunks(record.max(1)) {
        out.extend([HANDSHAKE, 3, 1]);
        out.extend((fragment.len() as u16).to_be_bytes());
        out.extend(fragment);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_hello_that_names_its_server_is_read_whole_or_waited_for() {
        let whole = written(Some("Example.COM"), &[(43, vec![2, 3, 4])], 1 << 14);
        assert_eq!(hello(&whole), Hello::Named("example.com".to_string()));
        // Every cut short of the end is waited for, never misread.
        for end in 0..whole.len() {
            assert_eq!(hello(&whole[..end]), Hello::More, "cut at {end}");
        }
        // What follows the hello is not its business.
        let mut more = whole.clone();
        more.extend(b"\x17\x03\x03\x00\x01x");
        assert_eq!(hello(&more), Hello::Named("example.com".to_string()));
    }

    #[test]
    fn a_hello_cut_into_records_is_put_together() {
        for record in [1, 2, 7, 100] {
            let whole = written(Some("api.example.org"), &[], record);
            assert_eq!(
                hello(&whole),
                Hello::Named("api.example.org".to_string()),
                "records of {record}"
            );
        }
    }

    #[test]
    fn a_hello_that_names_no_server_says_so() {
        assert_eq!(
            hello(&written(None, &[(10, vec![0, 2, 0, 29])], 1 << 14)),
            Hello::Unnamed
        );
    }

    #[test]
    fn what_does_not_start_as_tls_is_not_taken_for_it() {
        for first in [
            &b"GET / HTTP/1.1\r\n"[..],
            b"SSH-2.0-OpenSSH_9.9\r\n",
            b"\x16\x02\x00",
            b"\x00",
        ] {
            assert_eq!(hello(first), Hello::NotTls, "{first:?}");
        }
    }

    #[test]
    fn a_hello_not_written_as_the_protocol_writes_it_is_refused() {
        let named = written(Some("example.com"), &[], 1 << 14);
        // A record of another kind before the hello was whole.
        let mut cut = written(Some("example.com"), &[], 8);
        cut[13] = 0x17;
        // Another first message than the client's hello.
        let mut server = named.clone();
        server[5] = 2;
        // An empty record of the handshake.
        let empty = vec![HANDSHAKE, 3, 1, 0, 0, 1, 0];
        // An extension given twice.
        let twice = written(Some("example.com"), &[(0, vec![0, 0])], 1 << 14);
        // A name that is not a domain name.
        let bad = written(Some("exa mple.com"), &[], 1 << 14);
        for (what, bytes) in [
            ("server's hello", server),
            ("another record", cut),
            ("empty record", empty),
            ("twice", twice),
            ("not a name", bad),
        ] {
            assert!(
                matches!(hello(&bytes), Hello::Broken(_)),
                "{what}: {:?}",
                hello(&bytes)
            );
        }
        // A record longer than the protocol allows.
        let long = [HANDSHAKE, 3, 3, 0x40, 0x01];
        assert!(matches!(hello(&long), Hello::Broken(_)));
    }

    #[test]
    fn a_hello_longer_than_the_gate_reads_is_refused_at_its_head() {
        let message = [HANDSHAKE, 3, 1, 0, 4, CLIENT_HELLO, 0x01, 0x00, 0x01];
        assert!(matches!(hello(&message), Hello::Broken(_)));
    }
}
