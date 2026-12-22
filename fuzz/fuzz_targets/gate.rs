// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The rSandBox Project and contributors

//! What a cell says to the gate, and what a caller says with `--reach`, over
//! any bytes. The first byte of the input chooses the reader, and the rest
//! of the input is what it reads:
//!
//! | byte | reader | what the rest is |
//! |------|--------|------------------|
//! | 0    | `Rule::parse` | the rule, as text |
//! | 1    | `Name::parse` | the name, as text |
//! | 2    | `is_public` | an address: four bytes, then sixteen |
//! | 3    | `socks_greeting` | the greeting |
//! | 4    | `socks_request` | the request, after the greeting |
//! | 5    | `http_head`, then `chunk_size` | the head of a request |
//!
//! Whatever comes, nothing panics. A rule read whole is said in a form that
//! reads back as the same rule, and grants what it says and nothing else. An
//! address is on the public internet exactly where a table of its own, the
//! IANA registry's, says it is, whatever way it is written in. A reader
//! that says a request is whole says so of it and of whatever is added
//! after it, and waits for its beginnings: every one of a short head, and one
//! in sixty-five of a long one, with the last four.

#![no_main]

use libfuzzer_sys::fuzz_target;
use rsandbox_fuzz::gate::{
    Asked, Body, HEAD_AT_MOST, Http, Name, Place, Ports, Reading, Request, Rule, Rules, Via,
    chunk_size, http_head, is_public, socks_greeting, socks_request,
};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// The ranges of the fourth version that are not on the public internet, as
/// the IANA registry lists them: written here again and not shared with the
/// gate, so that one is checked against the other.
const OFF_V4: [(u32, u8); 14] = [
    (0x0000_0000, 8),
    (0x0a00_0000, 8),
    (0x6440_0000, 10),
    (0x7f00_0000, 8),
    (0xa9fe_0000, 16),
    (0xac10_0000, 12),
    (0xc000_0000, 24),
    (0xc000_0200, 24),
    (0xc058_6300, 24),
    (0xc0a8_0000, 16),
    (0xc612_0000, 15),
    (0xc633_6400, 24),
    (0xcb00_7100, 24),
    (0xe000_0000, 3),
];

/// The ranges of the sixth version that are not on the public internet,
/// the last of them multicast.
const OFF_V6: [(u128, u8); 14] = [
    (0x0, 96),
    (0xffff << 48, 96),
    (0x64_ff9b_0001 << 80, 48),
    (0x100 << 112, 64),
    (0x100_0000_0000_0001 << 64, 64),
    (0x2001 << 112, 23),
    (0x2001_0db8 << 96, 32),
    (0x2002 << 112, 16),
    (0x3fff << 112, 20),
    (0x5f00 << 112, 16),
    (0xfc00 << 112, 7),
    (0xfe80 << 112, 10),
    (0xfec0 << 112, 10),
    (0xff00 << 112, 8),
];

fn in_v4(net: u32, prefix: u8, address: u32) -> bool {
    let mask = u32::MAX.checked_shl(u32::from(32 - prefix)).unwrap_or(0);
    (net & mask) == (address & mask)
}

fn in_v6(net: u128, prefix: u8, address: u128) -> bool {
    let mask = u128::MAX.checked_shl(u32::from(128 - prefix)).unwrap_or(0);
    (net & mask) == (address & mask)
}

/// Whether `address` is on the public internet, by the tables above.
fn public(address: IpAddr) -> bool {
    match address {
        IpAddr::V4(four) => {
            let number = u32::from(four);
            !OFF_V4
                .iter()
                .any(|(net, prefix)| in_v4(*net, *prefix, number))
        }
        IpAddr::V6(six) => {
            let number = u128::from(six);
            let top = number >> 32;
            // Mapped, and carried to a translator: the one in the last four
            // bytes is the one reached in the end.
            if top == 0xffff || top == (0x64_ff9b << 64) {
                return public(IpAddr::V4(Ipv4Addr::from(number as u32)));
            }
            !OFF_V6
                .iter()
                .any(|(net, prefix)| in_v6(*net, *prefix, number))
        }
    }
}

/// Whether `port` is one of the two a rule without a port means.
fn web(port: u16) -> bool {
    port == 80 || port == 443
}

/// Whether a rule holds `port`.
fn holds(ports: &Ports, port: u16) -> bool {
    match ports {
        Ports::Web => web(port),
        Ports::One(one) => *one == port,
    }
}

/// The letters a method is made of, as HTTP defines a token (RFC 9110).
fn token(text: &str) -> bool {
    !text.is_empty()
        && text
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&byte))
}

fuzz_target!(|data: &[u8]| {
    let Some((&chosen, rest)) = data.split_first() else {
        return;
    };
    let ports = [1u16, 80, 443, 8080, 65535];
    match chosen % 6 {
        // ---- a rule, as --reach spells it ------------------------------------------------------
        0 => {
            let text = String::from_utf8_lossy(rest);
            let rule = match Rule::parse(&text) {
                Ok(rule) => rule,
                Err(said) => {
                    // It says what was refused, as it was given, and what is
                    // the matter with it.
                    assert!(
                        said.starts_with(&format!("--reach takes a destination, not '{text}': ")),
                        "{said}"
                    );
                    return;
                }
            };
            // Said as the line about the cell says it, it reads back as itself.
            let said = rule.said();
            assert_eq!(Rule::parse(&said).as_ref(), Ok(&rule), "{text} is {said}");
            let mut rules = Rules::default();
            rules.take(rule.clone());
            rules.take(rule.clone());
            assert_eq!(rules.said().len(), 1, "a rule taken twice is kept twice");
            match &rule {
                Rule::Name { name, ports: of } => {
                    // It grants the name and what is under it, on its ports: no
                    // address, and not the loopback of the host.
                    let under = Name::parse(&format!("x.{}", name.text()));
                    let mut beside = String::from("x");
                    beside.push_str(name.text());
                    for port in ports {
                        let holds = holds(of, port);
                        assert_eq!(rules.reaches_name(name, port), holds, "{said} on {port}");
                        if let Ok(under) = &under {
                            assert_eq!(rules.reaches_name(under, port), holds, "{said} on {port}");
                        }
                        if let Ok(beside) = Name::parse(&beside) {
                            assert!(!rules.reaches_name(&beside, port), "{said} covers {beside}");
                        }
                        assert!(
                            !rules.names_address(IpAddr::V4(Ipv4Addr::LOCALHOST), port),
                            "{said}"
                        );
                        assert!(
                            !rules.names_address(IpAddr::V6(Ipv6Addr::LOCALHOST), port),
                            "{said}"
                        );
                    }
                    assert!(!rules.reaches_loopback(), "{said}");
                }
                Rule::Net {
                    address,
                    prefix,
                    ports: of,
                } => {
                    // An address of the sixth version that carries one of the
                    // fourth, mapped or under the well-known prefix of NAT64, is
                    // named by a range of the sixth only where the range is
                    // written inside the space that carries it: a wider one
                    // grants the sixth version, and the fourth in its disguise
                    // is not in it.
                    let disguised =
                        |six: u128| six >> 32 == 0xffff || six >> 32 == 0x64_ff9b_u128 << 64;
                    let wider = matches!(address, IpAddr::V6(six)
                        if disguised(u128::from(*six)) && *prefix < 96);
                    for port in ports {
                        let holds = holds(of, port);
                        // Its own address is in its range, but where the range
                        // is wider than the space that carries it; no name is
                        // reached by it.
                        assert_eq!(
                            rules.names_address(*address, port),
                            holds && !wider,
                            "{said} on {port}"
                        );
                        assert!(
                            !rules.reaches_name(&Name::parse("example.com").unwrap(), port),
                            "{said}"
                        );
                    }
                    // A rule for one address names that one and no other.
                    let whole = if matches!(address, IpAddr::V4(_)) {
                        32
                    } else {
                        128
                    };
                    if *prefix == whole {
                        let other = match address {
                            IpAddr::V4(four) => IpAddr::V4(Ipv4Addr::from(u32::from(*four) ^ 1)),
                            IpAddr::V6(six) => IpAddr::V6(Ipv6Addr::from(u128::from(*six) ^ 1)),
                        };
                        assert!(!rules.names_address(other, 443), "{said} names {other}");
                    }
                    // The loopback of the host is granted where, and only where, the
                    // rule's range holds it.
                    // As itself, and as the address of the sixth version that
                    // carries the one of the fourth: mapped, and under the
                    // well-known prefix of NAT64.
                    // The two forms that carry it only where the range is
                    // written inside the space that carries them.
                    let loopback = u32::from(Ipv4Addr::LOCALHOST);
                    let granted = match address {
                        IpAddr::V4(net) => in_v4(u32::from(*net), *prefix, loopback),
                        IpAddr::V6(net) => {
                            let net = u128::from(*net);
                            in_v6(net, *prefix, u128::from(Ipv6Addr::LOCALHOST))
                                || (*prefix >= 96
                                    && (in_v6(
                                        net,
                                        *prefix,
                                        u128::from(loopback) | (0xffff_u128 << 32),
                                    ) || in_v6(
                                        net,
                                        *prefix,
                                        (0x64_ff9b_u128 << 96) | u128::from(loopback),
                                    )))
                        }
                    };
                    assert_eq!(rules.reaches_loopback(), granted, "{said}");
                    // What the gate was found to reach in 0.2.0: under a range
                    // of the sixth version wider than the spaces that carry
                    // the fourth, the metadata of a cloud in either form.
                    if matches!(address, IpAddr::V6(_)) && *prefix < 96 {
                        let metadata = u128::from(u32::from(Ipv4Addr::new(169, 254, 169, 254)));
                        for six in [
                            metadata | (0xffff_u128 << 32),
                            metadata | (0x64_ff9b_u128 << 96),
                        ] {
                            let six = IpAddr::V6(Ipv6Addr::from(six));
                            assert!(!rules.names_address(six, 80), "{said} names {six}");
                            assert!(!rules.takes_resolved(six, 80), "{said} takes {six}");
                        }
                    }
                    // An address of the sixth version that carries one of the fourth is
                    // named where the one it carries is.
                    if let IpAddr::V4(four) = address {
                        let number = u32::from(*four);
                        let mapped = u128::from(number) | (0xffff_u128 << 32);
                        assert_eq!(
                            rules.names_address(IpAddr::V6(Ipv6Addr::from(mapped)), 443),
                            rules.names_address(*address, 443),
                            "{said}, mapped"
                        );
                    }
                }
            }
        }
        // ---- a name ---------------------------------------------------------------------------
        1 => {
            let text = String::from_utf8_lossy(rest);
            let Ok(name) = Name::parse(&text) else {
                return;
            };
            let said = name.text();
            assert!(!said.is_empty() && said.len() <= 253, "{said}");
            assert!(!said.ends_with('.'), "{said}");
            assert_eq!(said, said.to_ascii_lowercase(), "{said}");
            assert_eq!(Name::parse(said).as_ref(), Ok(&name), "{said}");
            for label in said.split('.') {
                assert!(!label.is_empty() && label.len() <= 63, "{said}");
                assert!(
                    label
                        .bytes()
                        .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_'),
                    "{said}"
                );
                assert!(!label.starts_with('-') && !label.ends_with('-'), "{said}");
            }
        }
        // ---- an address -----------------------------------------------------------------------
        2 => {
            let Some(four) = rest.first_chunk::<4>() else {
                return;
            };
            let v4 = IpAddr::V4(Ipv4Addr::from(*four));
            assert_eq!(is_public(v4), public(v4), "{v4}");
            let number = u32::from(Ipv4Addr::from(*four));
            let mapped = IpAddr::V6(Ipv6Addr::from(u128::from(number) | (0xffff_u128 << 32)));
            let nat64 = IpAddr::V6(Ipv6Addr::from(u128::from(number) | (0x64_ff9b_u128 << 96)));
            assert_eq!(is_public(mapped), is_public(v4), "{mapped}");
            assert_eq!(is_public(nat64), is_public(v4), "{nat64}");
            let Some(six) = rest.first_chunk::<16>() else {
                return;
            };
            let v6 = IpAddr::V6(Ipv6Addr::from(*six));
            assert_eq!(is_public(v6), public(v6), "{v6}");
        }
        // ---- a greeting -----------------------------------------------------------------------
        3 => match socks_greeting(rest) {
            Reading::More => {}
            Reading::Not(why) => assert!(!why.is_empty()),
            Reading::Whole((), took) => {
                assert!((3..=257).contains(&took), "{took}");
                assert_eq!(&rest[..2], &[5, rest[1]], "a greeting that is not one");
                assert!(
                    rest[2..took].contains(&0),
                    "no way the gate speaks was offered"
                );
                // And so for whatever is added after it.
                let mut more = rest.to_vec();
                more.extend_from_slice(b"whatever");
                assert_eq!(socks_greeting(&more), Reading::Whole((), took));
            }
        },
        // ---- a request of that protocol -------------------------------------------------------
        4 => match socks_request(rest) {
            Reading::More => {}
            Reading::Not(why) => assert!(!why.is_empty()),
            Reading::Whole(asked, took) => {
                assert_asked(&asked, Via::Socks);
                assert!(took <= rest.len() && took >= 8, "{took}");
                assert_eq!(&rest[..3], &[5, 1, 0]);
                // And so for whatever is added after it.
                let mut more = rest.to_vec();
                more.extend_from_slice(b"whatever");
                assert_eq!(socks_request(&more), Reading::Whole(asked, took));
                // Every beginning of it is waited for: none is refused, none whole.
                for shorter in 0..took {
                    assert_eq!(
                        socks_request(&rest[..shorter]),
                        Reading::More,
                        "{shorter} of {rest:?}"
                    );
                }
            }
        },
        // ---- the head of a request of the web ------------------------------------------------
        _ => match http_head(rest) {
            Reading::More => {}
            Reading::Not(why) => assert!(!why.is_empty()),
            Reading::Whole(read, took) => {
                assert!(took <= rest.len(), "{took}");
                assert!(rest[..took].ends_with(b"\n"), "{:?}", &rest[..took]);
                // And so for whatever is added after it.
                let mut more = rest.to_vec();
                more.extend_from_slice(b"whatever");
                assert_eq!(http_head(&more), Reading::Whole(read.clone(), took));
                // The beginnings of it that the gate could hold are waited
                // for: none is refused, none whole. Every one of a head up
                // to 256 bytes; of a longer one, one in `took / 256`, made
                // odd that it never be zero, and the last four.
                if took <= HEAD_AT_MOST + 1 {
                    let stride = (took / 256) | 1;
                    for shorter in (0..took)
                        .step_by(stride)
                        .chain(took.saturating_sub(4)..took)
                    {
                        assert_eq!(
                            http_head(&rest[..shorter]),
                            Reading::More,
                            "{shorter} of {:?}",
                            &rest[..took.min(80)]
                        );
                    }
                }
                match read {
                    Http::Connect(asked) => assert_asked(&asked, Via::Connect),
                    Http::Forward(Request {
                        asked, head, body, ..
                    }) => {
                        assert_asked(&asked, Via::Http);
                        // The head goes on whole: its first line with the
                        // address taken out, and every line after the first
                        // as it came. Nothing of the body is the head's.
                        let first_end = rest
                            .iter()
                            .position(|byte| *byte == b'\n')
                            .map_or(rest.len(), |at| at + 1);
                        assert!(first_end <= took, "{first_end} {took}");
                        assert!(head.len() >= took - first_end);
                        assert_eq!(
                            &head[head.len() - (took - first_end)..],
                            &rest[first_end..took],
                            "{:?}",
                            &rest[..took.min(96)]
                        );
                        // It begins with a first line in the form a server takes
                        // from one of its own, with a method as a method is
                        // written, and with no address in it. The line is
                        // taken whole, as long as it is.
                        let end = head
                            .iter()
                            .position(|byte| *byte == b'\n')
                            .unwrap_or(head.len());
                        let first = String::from_utf8_lossy(&head[..end]).into_owned();
                        let said = || format!("{:?}", &first[..first.len().min(96)]);
                        let mut words = first.trim_end_matches('\r').split(' ');
                        let method = words.next().unwrap_or_default();
                        let target = words.next().unwrap_or_default();
                        let version = words.next().unwrap_or_default();
                        assert!(token(method), "{}", said());
                        assert!(target.starts_with(['/', '?']), "{}", said());
                        assert!(matches!(version, "HTTP/1.0" | "HTTP/1.1"), "{}", said());
                        assert!(words.next().is_none(), "{}", said());
                        // Of the address of the request nothing is left
                        // before the target, which is why the target begins
                        // as it does. What the target holds is the
                        // program's own: a query may carry the address of
                        // another place, and it goes on as it came.
                        // A body is read past one way: the head says which.
                        if body == Body::Chunked {
                            let said = String::from_utf8_lossy(&head).to_ascii_lowercase();
                            assert!(said.contains("transfer-encoding"), "{said:?}");
                        }
                        // How long a chunk is, of the same bytes: said only
                        // for a line that begins with the number it says.
                        if let Some(size) = chunk_size(rest) {
                            let line = String::from_utf8_lossy(rest);
                            let digits: String = line
                                .chars()
                                .take_while(|letter| letter.is_ascii_hexdigit())
                                .collect();
                            let said = u64::from_str_radix(&digits, 16);
                            assert_eq!(said, Ok(size), "{line:?}");
                        }
                    }
                }
            }
        },
    }
});

/// What holds of every request read whole.
fn assert_asked(asked: &Asked, via: Via) {
    assert_eq!(asked.via, via);
    assert!(asked.port > 0, "a request for port 0 was read whole");
    if let Place::Name(name) = &asked.place {
        assert_eq!(Name::parse(name.text()).as_ref(), Ok(name));
    }
    let said = asked.said();
    assert!(said.ends_with(&format!(":{}", asked.port)), "{said}");
}
