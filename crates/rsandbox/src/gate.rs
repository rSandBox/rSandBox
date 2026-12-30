// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The rSandBox Project and contributors

//! The gate: the one way a cell reaches the network by name.
//!
//! `--reach RULE` gives a cell a network namespace of its own, where there is
//! nothing to reach, and a gate in the launcher. The gate is a socket on the
//! cell's own loopback that speaks to programs as a proxy does, and makes
//! every connection for the cell. A program asks for a destination, by name
//! or by address; the gate looks at the rules, has a name resolved by the
//! system's own resolver, and connects, or refuses and says why. The cell
//! makes no connection itself, so it sees nothing of the host's network: no
//! table of its sockets, no interface, no route.
//!
//! What the gate holds to:
//!
//! * **A name is looked at before it is looked up.** A name no rule names is
//!   refused without a question to the resolver: a cell cannot make the host
//!   ask about a name of its choosing.
//! * **A name reaches only addresses on the public internet.** What a name
//!   resolves to is looked at before anything is connected. Loopback, the
//!   private ranges, link-local and the rest are refused unless their range
//!   is granted too, so a domain that answers with the host's own address,
//!   or with one on its network, reaches nothing. The gate connects to the
//!   address it looked at: nothing is resolved twice.
//! * **An address is reached only where its range is granted**, and a port
//!   only where the rule names it. A rule without a port is ports 80 and 443.
//! * **A tunnel to a name speaks TLS to that name or not at all.** What a
//!   program says first in a tunnel it opened by name is held until it is
//!   known whether it starts TLS: if it does, its hello must name the server
//!   the tunnel was opened to, or nothing of it reaches the other side
//!   ([`tls`](crate::tls)). A program cannot open a tunnel to a granted name
//!   and then ask the same address for another one.
//! * **Every connection is a line** where a record is kept: where, how much,
//!   how long, and why it was refused; never what went across.
//!
//! The gate runs in the launcher's own wait, beside the signals the launcher
//! looks after: no thread, and no daemon. A name is resolved by the system's
//! resolver in a program of the launcher's own that lives for the lookup
//! ([`resolve`](crate::gate::resolve)): the resolver blocks, and the
//! launcher has to stay free to pass a stop request on.

use crate::engagement::Engagement;
use rsandbox_sys::linux as sys;
use serde::Serialize;
use std::collections::{HashMap, VecDeque};
use std::io::{self, Read, Write};
use std::net::{
    IpAddr, Ipv4Addr, Ipv6Addr, Shutdown, SocketAddr, TcpListener, TcpStream, ToSocketAddrs,
};
use std::os::fd::{AsFd, OwnedFd};
use std::os::unix::net::UnixStream;
use std::process::{Child, Command, ExitCode, Stdio};

/// The connections a gate holds open at once. Each costs two descriptors of
/// the launcher, and a launcher of an ordinary system has about a thousand.
pub const AT_ONCE: usize = 256;
/// The names resolved at once. Each is a program of the launcher's own.
const RESOLVING_AT_ONCE: usize = 8;
/// The most of a request the gate reads before it decides what came. A first
/// line longer than it is refused; and it is the most that is read of a
/// request before it is whole, so a reader of it is given no more than one
/// byte over.
pub const HEAD_AT_MOST: usize = 16 * 1024;
/// The most the resolver may say.
const SAID_BY_THE_RESOLVER: usize = 4096;
/// What is carried from one side to the other at a time. It is a turn of
/// the gate's wait for each of it. Measured on 2026-12-19: 16 KiB carried
/// 64 MiB at a little over two fifths of the speed of a direct connection,
/// and 64 KiB at about half, so the copying costs more than the turns do.
const CHUNK: usize = 64 * 1024;
/// How long a cell has to say what it wants, a name to be resolved, or a
/// connection to be made; and how long a connection is kept for a program
/// that has all it is getting and will not close its side.
#[cfg(not(test))]
const LIMIT: u64 = 10_000_000_000;
/// The same in a test, where the limits are waited for.
#[cfg(test)]
const LIMIT: u64 = 1_000_000_000;
/// How long one address is given to answer where others follow it, so that
/// they get their turn; all of them together have [`LIMIT`].
const TRY: u64 = 2_000_000_000;
/// The addresses a name resolved to that are tried, at the most.
const ADDRESSES_AT_MOST: usize = 8;
/// How long an answer that refuses is given to be written.
const TO_SAY: u64 = 2_000_000_000;
/// How long a name that was resolved is not resolved again.
const REMEMBERED: u64 = 30_000_000_000;
/// How long a name that could not be resolved is not resolved again: less
/// than one that was, for the failure may have been a moment's.
const REMEMBERED_FAILURE: u64 = 2_000_000_000;
/// The names remembered at the most.
const NAMES_KEPT: usize = 256;
/// The refusals said on the launcher's error stream, at the most: a record
/// of the cell has them all.
const SAID_AT_MOST: usize = 64;

// ---- the rules --------------------------------------------------------------------------------

/// The ports a rule is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ports {
    /// Ports 80 and 443: what a rule without a port means.
    Web,
    /// One port.
    One(u16),
}

impl Ports {
    fn holds(self, port: u16) -> bool {
        match self {
            Ports::Web => port == 80 || port == 443,
            Ports::One(one) => port == one,
        }
    }

    /// Each of them.
    fn each(&self) -> &[u16] {
        match self {
            Ports::Web => &[80, 443],
            Ports::One(one) => std::slice::from_ref(one),
        }
    }

    fn said(self) -> String {
        match self {
            Ports::Web => String::new(),
            Ports::One(one) => format!(":{one}"),
        }
    }
}

/// A domain name as a rule or a request spells it: lowercase, with no full
/// stop at the end, each label made of letters, digits, a hyphen or an
/// underscore.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Name(String);

impl Name {
    /// Read a name. A full stop at the end is allowed and dropped, as a
    /// request that is sure of itself writes one.
    pub fn parse(text: &str) -> Result<Self, String> {
        let text = text.strip_suffix('.').unwrap_or(text);
        let refused = |what: &str| format!("'{text}' is not a domain name: {what}");
        if text.is_empty() {
            return Err(refused("it is empty"));
        }
        if text.len() > 253 {
            return Err(refused("it is longer than 253 letters"));
        }
        for label in text.split('.') {
            if label.is_empty() {
                return Err(refused("a label is empty"));
            }
            if label.len() > 63 {
                return Err(refused("a label is longer than 63 letters"));
            }
            if !label
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
            {
                return Err(refused(
                    "a label holds a letter that is not a letter, a digit, a hyphen or an \
                     underscore",
                ));
            }
            if label.starts_with('-') || label.ends_with('-') {
                return Err(refused("a label starts or ends with a hyphen"));
            }
        }
        Ok(Self(text.to_ascii_lowercase()))
    }

    /// The name as text.
    pub fn text(&self) -> &str {
        &self.0
    }

    /// Whether this rule's name is `asked`, or the end of it: `example.com`
    /// is `example.com` and everything under it, and never `notexample.com`.
    pub(crate) fn covers(&self, asked: &Name) -> bool {
        asked.0 == self.0 || asked.0.ends_with(&format!(".{}", self.0))
    }
}

impl std::fmt::Display for Name {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

/// One rule of the gate: where a cell may reach, and on which ports.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Rule {
    /// A domain, with everything under it.
    Name { name: Name, ports: Ports },
    /// A range of addresses, which is one address with a whole prefix.
    Net {
        address: IpAddr,
        prefix: u8,
        ports: Ports,
    },
}

impl Rule {
    /// Read a rule as `--reach` spells it: a domain; an address of the fourth
    /// version with an optional `/PREFIX`; an address of the sixth version in
    /// brackets, its optional prefix inside them, as `[2001:db8::/32]`; and a
    /// port after a colon, or none.
    pub fn parse(text: &str) -> Result<Self, String> {
        let refused = |what: &str| format!("--reach takes a destination, not '{text}': {what}");
        // In brackets, an address of the sixth version, and its prefix if it
        // has one; a port may follow.
        if let Some(rest) = text.strip_prefix('[') {
            let Some((address, after)) = rest.split_once(']') else {
                return Err(refused("an address in brackets ends with ]"));
            };
            let (address, prefix) = split_prefix(address, 128, &refused)?;
            let Ok(address) = address.parse::<Ipv6Addr>() else {
                return Err(refused("it is not an address of the sixth version"));
            };
            let ports = match after {
                "" => Ports::Web,
                after => {
                    let Some(port) = after.strip_prefix(':') else {
                        return Err(refused(
                            "after ] comes a port after a colon, as [2001:db8::/32]:443; a prefix \
                             goes inside the brackets",
                        ));
                    };
                    Ports::One(port_of(port, &refused)?)
                }
            };
            return Ok(Rule::Net {
                address: IpAddr::V6(address),
                prefix,
                ports,
            });
        }
        // An address of the sixth version has colons of its own, and takes
        // its port in brackets.
        if let Ok(address) = text.parse::<Ipv6Addr>() {
            return Ok(Rule::Net {
                address: IpAddr::V6(address),
                prefix: 128,
                ports: Ports::Web,
            });
        }
        let (host, port) = match text.rsplit_once(':') {
            Some((host, port)) if !host.contains(':') && !host.is_empty() => (host, Some(port)),
            _ => (text, None),
        };
        if host.contains(':') {
            return Err(refused(
                "an address of the sixth version goes in brackets, as [::1]:443",
            ));
        }
        let ports = match port {
            None => Ports::Web,
            Some(port) => Ports::One(port_of(port, &refused)?),
        };
        let (address, prefix) = split_prefix(host, 32, &refused)?;
        // A full stop at the end is allowed and dropped, as it is of a name:
        // an address written with one is that address, and is said without
        // it. Read as a name it was said as this address is, and read back
        // as another rule.
        let bare = address.strip_suffix('.').unwrap_or(address);
        if let Ok(four) = bare.parse::<Ipv4Addr>() {
            return Ok(Rule::Net {
                address: IpAddr::V4(four),
                prefix,
                ports,
            });
        }
        if prefix != 32 {
            return Err(refused("a prefix is for an address, not for a name"));
        }
        let name = Name::parse(address).map_err(|why| refused(&why))?;
        Ok(Rule::Name { name, ports })
    }

    /// The rule as text, for the line about the cell.
    pub fn said(&self) -> String {
        let ports = match self {
            Rule::Name { ports, .. } | Rule::Net { ports, .. } => ports.said(),
        };
        format!("{}{ports}", self.place())
    }

    /// The name or the range of the rule as text, without its port.
    pub(crate) fn place(&self) -> String {
        match self {
            Rule::Name { name, .. } => name.to_string(),
            Rule::Net {
                address, prefix, ..
            } => {
                let whole = if matches!(address, IpAddr::V4(_)) {
                    32
                } else {
                    128
                };
                let spelled = if *prefix == whole {
                    address.to_string()
                } else {
                    format!("{address}/{prefix}")
                };
                if matches!(address, IpAddr::V6(_)) {
                    format!("[{spelled}]")
                } else {
                    spelled
                }
            }
        }
    }

    /// Each port the rule is for.
    pub(crate) fn ports(&self) -> &[u16] {
        match self {
            Rule::Name { ports, .. } | Rule::Net { ports, .. } => ports.each(),
        }
    }
}

/// A port as a rule or a request gives it: from 1 to 65535.
fn port_of(text: &str, refused: &dyn Fn(&str) -> String) -> Result<u16, String> {
    text.parse()
        .ok()
        .filter(|port| *port > 0)
        .ok_or_else(|| refused("the port is not one from 1 to 65535"))
}

/// An address and the prefix that follows its `/`, or the whole of it.
fn split_prefix<'a>(
    text: &'a str,
    whole: u8,
    refused: &dyn Fn(&str) -> String,
) -> Result<(&'a str, u8), String> {
    match text.split_once('/') {
        None => Ok((text, whole)),
        Some((address, prefix)) => {
            let prefix = prefix
                .parse::<u8>()
                .ok()
                .filter(|prefix| *prefix <= whole)
                .ok_or_else(|| refused("the prefix is longer than the address allows"))?;
            Ok((address, prefix))
        }
    }
}

/// Every rule a gate holds a cell to.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Rules(Vec<Rule>);

impl Rules {
    /// The rules as text, for the line about the cell.
    pub fn said(&self) -> Vec<String> {
        self.0.iter().map(Rule::said).collect()
    }

    /// Each of the rules.
    pub(crate) fn each(&self) -> impl Iterator<Item = &Rule> {
        self.0.iter()
    }

    /// Take one more rule, once.
    pub fn take(&mut self, rule: Rule) {
        if !self.0.contains(&rule) {
            self.0.push(rule);
        }
    }

    /// Whether a rule grants an address of the loopback: the host's own,
    /// reached through the gate. Then a program of the cell that is told of
    /// the gate reaches the loopback through it, and is not told to leave it
    /// alone, as it is where the cell's own is.
    pub fn reaches_loopback(&self) -> bool {
        // However it is written: as itself, in either version, and as the
        // address of the sixth version that carries the one of the fourth,
        // mapped or under the well-known prefix of NAT64.
        let four = u32::from(Ipv4Addr::LOCALHOST);
        let local = [
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            IpAddr::V6(Ipv6Addr::LOCALHOST),
            IpAddr::V6(Ipv4Addr::LOCALHOST.to_ipv6_mapped()),
            IpAddr::V6(Ipv6Addr::from(u128::from(CARRIES_V4.0) | u128::from(four))),
        ];
        self.0.iter().any(|rule| match rule {
            Rule::Name { .. } => false,
            Rule::Net {
                address, prefix, ..
            } => local
                .iter()
                .any(|local| range_names(*address, *prefix, *local)),
        })
    }

    /// Whether a cell may reach `name` on `port`.
    pub fn reaches_name(&self, name: &Name, port: u16) -> bool {
        self.0.iter().any(|rule| {
            matches!(rule, Rule::Name { name: of, ports } if of.covers(name) && ports.holds(port))
        })
    }

    /// Whether a cell that asks for `address` by it may reach it on `port`:
    /// a rule names its range, and its port. A name is no substitute, or a
    /// cell that may reach a name would reach every address there is by
    /// asking for one of them.
    ///
    /// An address that carries one of the fourth version, mapped or under
    /// the well-known prefix of NAT64, is named by a rule for the one it
    /// carries: the connection goes to that address in the end. A rule of the
    /// sixth version names it only where the rule is written for the space
    /// that carries it, as `[::ffff:10.0.0.0/104]` or `[64:ff9b::/96]` is. A
    /// wider range, as `[::/0]`, grants addresses of the sixth version, and
    /// the fourth's in their disguise are not among them: else a rule for
    /// every address of the sixth would reach the host's loopback and the
    /// metadata of its cloud as `::ffff:127.0.0.1` and
    /// `::ffff:169.254.169.254`.
    pub fn names_address(&self, address: IpAddr, port: u16) -> bool {
        self.0.iter().any(|rule| {
            matches!(rule, Rule::Net { address: net, prefix, ports }
                if ports.holds(port) && range_names(*net, *prefix, address))
        })
    }

    /// Whether `address`, which a granted name resolved to, may be reached on
    /// `port`: it is on the public internet, or its range is granted too.
    pub fn takes_resolved(&self, address: IpAddr, port: u16) -> bool {
        is_public(address) || self.names_address(address, port)
    }
}

/// The address of the fourth version that `address` of the sixth carries,
/// where it carries one: mapped, as `::ffff:10.0.0.1` is, or under the
/// well-known prefix of NAT64. A socket takes the first as the second, and a
/// translator sends the second to it.
pub(crate) fn carried(address: IpAddr) -> Option<IpAddr> {
    let IpAddr::V6(six) = address else {
        return None;
    };
    if let Some(four) = six.to_ipv4_mapped() {
        return Some(IpAddr::V4(four));
    }
    in_range(IpAddr::V6(CARRIES_V4.0), CARRIES_V4.1, address).then(|| {
        let low = u128::from(six) & u128::from(u32::MAX);
        IpAddr::V4(Ipv4Addr::from(low as u32))
    })
}

/// An address of the sixth version that is one of the fourth in disguise, as
/// one, where a socket is made: a socket takes the first as the second. One
/// that a translator takes is left as it is: the socket goes to the
/// translator.
fn flattened(address: IpAddr) -> IpAddr {
    match address {
        IpAddr::V6(six) => six.to_ipv4_mapped().map_or(address, IpAddr::V4),
        four => four,
    }
}

/// Whether the range `net`/`prefix` of a rule names `address`, whatever the
/// port: as [`Rules::names_address`] says. An address that carries one of the
/// fourth version is named by a range of the fourth that holds the one it
/// carries, or by a range of the sixth written inside the space that
/// carries it, and by no wider range of the sixth.
pub(crate) fn range_names(net: IpAddr, prefix: u8, address: IpAddr) -> bool {
    let Some(four) = carried(address) else {
        return same_family(net, address) && in_range(net, prefix, address);
    };
    let carrier = if flattened(address) == four {
        MAPPED
    } else {
        CARRIES_V4
    };
    (same_family(net, four) && in_range(net, prefix, four))
        || (prefix >= carrier.1
            && in_range(IpAddr::V6(carrier.0), carrier.1, net)
            && in_range(net, prefix, address))
}

fn same_family(one: IpAddr, other: IpAddr) -> bool {
    matches!(
        (one, other),
        (IpAddr::V4(_), IpAddr::V4(_)) | (IpAddr::V6(_), IpAddr::V6(_))
    )
}

pub(crate) fn in_range(net: IpAddr, prefix: u8, address: IpAddr) -> bool {
    match (net, address) {
        (IpAddr::V4(net), IpAddr::V4(address)) => {
            let mask = u32::MAX.checked_shl(u32::from(32 - prefix)).unwrap_or(0);
            (u32::from(net) & mask) == (u32::from(address) & mask)
        }
        (IpAddr::V6(net), IpAddr::V6(address)) => {
            let mask = u128::MAX.checked_shl(u32::from(128 - prefix)).unwrap_or(0);
            (u128::from(net) & mask) == (u128::from(address) & mask)
        }
        _ => false,
    }
}

/// The ranges of the fourth version that the IANA registry of special
/// purposes says are not on the public internet: this network, the two
/// private ones, the one shared by carriers, loopback, link-local, what the
/// IETF keeps, the three for documentation, the one for benchmarks, the
/// deprecated one of 6to4 relays, and multicast. Reserved and broadcast are
/// 240.0.0.0/4, said apart.
const NOT_PUBLIC_V4: [(Ipv4Addr, u8); 13] = [
    (Ipv4Addr::new(0, 0, 0, 0), 8),
    (Ipv4Addr::new(10, 0, 0, 0), 8),
    (Ipv4Addr::new(100, 64, 0, 0), 10),
    (Ipv4Addr::new(127, 0, 0, 0), 8),
    (Ipv4Addr::new(169, 254, 0, 0), 16),
    (Ipv4Addr::new(172, 16, 0, 0), 12),
    (Ipv4Addr::new(192, 0, 0, 0), 24),
    (Ipv4Addr::new(192, 0, 2, 0), 24),
    (Ipv4Addr::new(192, 88, 99, 0), 24),
    (Ipv4Addr::new(192, 168, 0, 0), 16),
    (Ipv4Addr::new(198, 18, 0, 0), 15),
    (Ipv4Addr::new(198, 51, 100, 0), 24),
    (Ipv4Addr::new(203, 0, 113, 0), 24),
];

/// The ranges of the sixth version that are not on the public internet, as
/// the IANA registry of special purposes says of them: the unspecified
/// address with loopback and the compatible addresses of the fourth version;
/// the one a translator writes for it, which the registry does not list and
/// nothing routes; the local-use prefix of NAT64; discard-only;
/// the dummy prefix; what the IETF keeps, Teredo and benchmarking among it,
/// where nothing is reached by name; the two for documentation; 6to4; the
/// SIDs of segment routing; unique-local; site-local, deprecated; link-local;
/// and multicast.
///
/// Left out on purpose: the well-known prefix of NAT64, [`CARRIES_V4`]. It
/// is on the public internet, and is judged by what it carries.
const NOT_PUBLIC_V6: [(Ipv6Addr, u8); 14] = [
    (Ipv6Addr::UNSPECIFIED, 96),
    (Ipv6Addr::new(0, 0, 0, 0, 0xffff, 0, 0, 0), 96),
    (Ipv6Addr::new(0x64, 0xff9b, 1, 0, 0, 0, 0, 0), 48),
    (Ipv6Addr::new(0x100, 0, 0, 0, 0, 0, 0, 0), 64),
    (Ipv6Addr::new(0x100, 0, 0, 1, 0, 0, 0, 0), 64),
    (Ipv6Addr::new(0x2001, 0, 0, 0, 0, 0, 0, 0), 23),
    (Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0), 32),
    (Ipv6Addr::new(0x2002, 0, 0, 0, 0, 0, 0, 0), 16),
    (Ipv6Addr::new(0x3fff, 0, 0, 0, 0, 0, 0, 0), 20),
    (Ipv6Addr::new(0x5f00, 0, 0, 0, 0, 0, 0, 0), 16),
    (Ipv6Addr::new(0xfc00, 0, 0, 0, 0, 0, 0, 0), 7),
    (Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0), 10),
    (Ipv6Addr::new(0xfec0, 0, 0, 0, 0, 0, 0, 0), 10),
    (Ipv6Addr::new(0xff00, 0, 0, 0, 0, 0, 0, 0), 8),
];

/// The addresses of the sixth version mapped to those of the fourth,
/// ::ffff:0:0/96: a socket made to one is made to the one it carries.
const MAPPED: (Ipv6Addr, u8) = (Ipv6Addr::new(0, 0, 0, 0, 0, 0xffff, 0, 0), 96);

/// The well-known prefix of NAT64, 64:ff9b::/96: an address under it carries
/// an address of the fourth version in its last four bytes, and a translator
/// sends what goes there to that address.
const CARRIES_V4: (Ipv6Addr, u8) = (Ipv6Addr::new(0x64, 0xff9b, 0, 0, 0, 0, 0, 0), 96);

/// Whether `address` is on the public internet. What is not is refused where
/// a cell reaches by name, unless its range is granted too: a public name
/// has no business answering with an address of the host or of its network.
///
/// An address of the sixth version that carries one of the fourth, mapped or
/// carried to a translator, is judged as the one it carries: that is the
/// address the connection goes to in the end. Whatever way one is written
/// in, the loopback of the host is not on the public internet.
pub fn is_public(address: IpAddr) -> bool {
    let address = carried(address).unwrap_or(address);
    match address {
        IpAddr::V4(four) => {
            let reserved = four.octets()[0] & 0xf0 == 0xf0 || four.is_multicast();
            !reserved
                && !NOT_PUBLIC_V4
                    .iter()
                    .any(|(net, prefix)| in_range(IpAddr::V4(*net), *prefix, address))
        }
        IpAddr::V6(_) => !NOT_PUBLIC_V6
            .iter()
            .any(|(net, prefix)| in_range(IpAddr::V6(*net), *prefix, address)),
    }
}

// ---- what a cell asks --------------------------------------------------------------------------

/// How the cell asked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Via {
    /// The fifth version of the protocol named after socks, as `ALL_PROXY` names it.
    Socks,
    /// `CONNECT`, as a program does that is given `HTTPS_PROXY`.
    Connect,
    /// A request in absolute form, as a program does that is given `HTTP_PROXY`.
    Http,
}

impl Via {
    /// How the line about a connection names it.
    pub fn said(self) -> &'static str {
        match self {
            Via::Socks => "socks",
            Via::Connect => "connect",
            Via::Http => "http",
        }
    }
}

/// Where a cell asked to reach.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Place {
    /// By name: the gate has it resolved, and reaches it only where every
    /// address it has is public or granted.
    Name(Name),
    /// By address.
    Address(IpAddr),
}

impl Place {
    /// How it is named: the name as asked, or the address.
    pub fn said(&self) -> String {
        match self {
            Place::Name(name) => name.text().to_string(),
            Place::Address(IpAddr::V6(six)) => format!("[{six}]"),
            Place::Address(address) => address.to_string(),
        }
    }
}

/// What a cell asked for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Asked {
    /// How it asked.
    pub via: Via,
    /// Where it asked to reach.
    pub place: Place,
    /// The port.
    pub port: u16,
}

impl Asked {
    /// Where and on which port, as `host:port`.
    pub fn said(&self) -> String {
        format!("{}:{}", self.place.said(), self.port)
    }
}

/// What became of reading what a cell sent so far.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Reading<Whole> {
    /// Not whole yet.
    More,
    /// Whole, and this many bytes it took.
    Whole(Whole, usize),
    /// Not something the gate speaks to, and why.
    Not(&'static str),
}

/// Read the way a program says hello to a proxy of the fifth version of the
/// protocol named after socks (RFC 1928): the version, how many ways of
/// identifying itself it offers, and them. The gate asks for none.
pub fn socks_greeting(held: &[u8]) -> Reading<()> {
    let Some(&version) = held.first() else {
        return Reading::More;
    };
    if version != 5 {
        return Reading::Not("that protocol opens with 5");
    }
    let Some(&offered) = held.get(1) else {
        return Reading::More;
    };
    if offered == 0 {
        return Reading::Not("no way of identifying itself was offered");
    }
    let end = 2 + usize::from(offered);
    if held.len() < end {
        return Reading::More;
    }
    if !held[2..end].contains(&0) {
        return Reading::Not("no way of identifying itself was offered that the gate speaks");
    }
    Reading::Whole((), end)
}

/// Read what a program asks for over that protocol, after the greeting: a
/// `CONNECT` to an address or a name. The other two commands are not served.
pub fn socks_request(held: &[u8]) -> Reading<Asked> {
    let Some(&version) = held.first() else {
        return Reading::More;
    };
    if version != 5 {
        return Reading::Not("a request of that protocol opens with 5");
    }
    let Some(&command) = held.get(1) else {
        return Reading::More;
    };
    if command != 1 {
        return Reading::Not(NO_COMMAND_SAID);
    }
    let Some(&reserved) = held.get(2) else {
        return Reading::More;
    };
    if reserved != 0 {
        return Reading::Not("the third byte of a request is zero");
    }
    let Some(&kind) = held.get(3) else {
        return Reading::More;
    };
    let (at, length) = match kind {
        1 => (4, Some(4)),
        4 => (4, Some(16)),
        3 => match held.get(4) {
            Some(&length) => (5, Some(usize::from(length))),
            None => (0, None),
        },
        _ => return Reading::Not(NO_ADDRESS_KIND_SAID),
    };
    let Some(length) = length else {
        return Reading::More;
    };
    let Some(host) = held.get(at..at + length) else {
        return Reading::More;
    };
    let Some(port) = held.get(at + length..at + length + 2) else {
        return Reading::More;
    };
    let port = u16::from_be_bytes([port[0], port[1]]);
    let place = match kind {
        1 => Place::Address(IpAddr::V4(Ipv4Addr::new(
            host[0], host[1], host[2], host[3],
        ))),
        4 => {
            let Ok(bytes) = <[u8; 16]>::try_from(host) else {
                return Reading::More;
            };
            Place::Address(IpAddr::V6(Ipv6Addr::from(bytes)))
        }
        _ => {
            if host.is_empty() {
                return Reading::Not("the name is empty");
            }
            let Ok(text) = std::str::from_utf8(host) else {
                return Reading::Not("the name is not text");
            };
            match Name::parse(text) {
                Ok(name) => Place::Name(name),
                Err(_) => return Reading::Not("the name is not a domain name"),
            }
        }
    };
    if port == 0 {
        return Reading::Not("the port is zero");
    }
    Reading::Whole(
        Asked {
            via: Via::Socks,
            place,
            port,
        },
        at + length + 2,
    )
}

/// What is said of a command that protocol has and the gate does not serve.
const NO_COMMAND_SAID: &str = "only a connection is served over that protocol";
/// What is said of a kind of address that protocol has and the gate does not
/// speak.
const NO_ADDRESS_KIND_SAID: &str = "an address is given as IPv4, a name or IPv6";

/// What a proxy of that protocol answers with (RFC 1928): the version, how
/// it went, a zero, the kind of address, the address reached and the port;
/// or no address at all.
fn socks_answer(went: u8, reached: Option<SocketAddr>) -> Vec<u8> {
    let mut answer = vec![5, went, 0];
    match reached {
        Some(SocketAddr::V4(four)) => {
            answer.push(1);
            answer.extend(four.ip().octets());
        }
        Some(SocketAddr::V6(six)) => {
            answer.push(4);
            answer.extend(six.ip().octets());
        }
        None => {
            answer.push(1);
            answer.extend([0, 0, 0, 0]);
        }
    }
    let port = reached.map_or(0, |at| at.port());
    answer.extend(port.to_be_bytes());
    answer
}

/// Whether the first line of an answer says that the connection is switched
/// to another protocol (101, RFC 9110, section 15.2.2). Then, and only then,
/// what goes on after it is carried as it comes.
fn switched(line: &[u8]) -> bool {
    let Some(line) = line.strip_suffix(b"\r\n") else {
        return false;
    };
    [b"HTTP/1.0 101".as_slice(), b"HTTP/1.1 101".as_slice()]
        .iter()
        .any(|status| {
            let status = *status;
            line == status
                || (line.starts_with(status) && line[status.len()..].first() == Some(&b' '))
        })
}

/// How that protocol says that the connection was made.
const MADE: u8 = 0;
/// How that protocol says that what came was not something the gate serves:
/// a failure of the server (RFC 1928).
const NOT_SERVED: u8 = 1;
/// How it says that the rules did not allow it.
const NOT_ALLOWED: u8 = 2;
/// How it says that no network leads there.
const NETWORK_UNREACHABLE: u8 = 3;
/// How it says that no host answered there.
const HOST_UNREACHABLE: u8 = 4;
/// How it says that nothing answered where a connection was tried.
const NOT_REACHED: u8 = 5;
/// How it says that the time to reach it ran out.
const TTL_EXPIRED: u8 = 6;
/// How it says that it serves no such command.
const NO_COMMAND: u8 = 7;
/// How it says that it speaks no such kind of address.
const NO_ADDRESS_KIND: u8 = 8;

/// How long the body of a request is, as its head says (RFC 9112, section
/// 6.3). The gate reads past a body to the request after it, on a connection
/// the program keeps.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Body {
    /// So many bytes, by `Content-Length`: none, where the head says nothing
    /// of a body.
    Of(u64),
    /// Chunked, by `Transfer-Encoding`.
    Chunked,
}

/// A request to a proxy in absolute form, as the gate carries it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Request {
    /// What was asked for.
    pub asked: Asked,
    /// The head as it goes on to the other side: the first line with the
    /// address taken out of it, and every other line as it came.
    pub head: Vec<u8>,
    /// How long the body is.
    pub body: Body,
    /// Whether it asks to upgrade the connection (RFC 9110, section 7.8).
    pub upgrade: bool,
}

/// What the head of a request to a proxy says.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Http {
    /// `CONNECT host:port`: the whole head is consumed, and nothing of it
    /// reaches the other side.
    Connect(Asked),
    /// A request in absolute form.
    Forward(Request),
}

/// What the first line of a request says, once it is whole.
enum First {
    /// `CONNECT host:port`.
    Connect(Asked),
    /// A request in absolute form: where it goes, and the line as it goes
    /// on, with the address taken out.
    Forward { asked: Asked, line: Vec<u8> },
}

/// What the fields of a head say that the gate needs to carry a request as
/// it is.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Fields {
    /// How long the body is.
    body: Body,
    /// Whether the connection is asked to be upgraded.
    upgrade: bool,
    /// What `Host` says: the place and the port.
    host: Option<(Place, u16)>,
}

/// Read the head of a request to a proxy whole: its first line, its fields
/// and the empty line that ends it. The first line is judged as soon as it
/// is whole. The fields say how long the body is, which is read past on a
/// connection the program keeps, and whether the connection is asked to be
/// upgraded; and `Host` has to say where the address of the request says it
/// goes: a rule of the gate names that place, and no other.
pub fn http_head(held: &[u8]) -> Reading<Http> {
    let Some(end) = held.iter().position(|byte| *byte == b'\n') else {
        return if held.len() >= HEAD_AT_MOST {
            Reading::Not("the first line is longer than the gate reads")
        } else {
            Reading::More
        };
    };
    // The first line ends with a carriage return and a line feed, as the
    // protocol writes it, and has nothing else in it below a space but a tab.
    // It is refused as soon as it is whole and written any other way.
    let crlf = end > 0 && held[end - 1] == b'\r';
    if !crlf || !canonical(&held[..end - 1]) {
        return Reading::Not(HEAD_NOT_AS_WRITTEN);
    }
    let line = &held[..end - 1];
    let Ok(line) = std::str::from_utf8(line) else {
        return Reading::Not("the first line is not text");
    };
    let mut words = line.split(' ');
    let method = words.next().unwrap_or("");
    let target = words.next().unwrap_or("");
    let version = words.next().unwrap_or("");
    if words.next().is_some() || method.is_empty() || target.is_empty() {
        return Reading::Not("the first line is a method, a target and a version, one space apart");
    }
    // The method goes on to the other side as it came: it is a word, as a
    // method is written, and nothing else in it.
    if !is_token(method) {
        return Reading::Not("the method is not written as a method is");
    }
    if !matches!(version, "HTTP/1.0" | "HTTP/1.1") {
        return Reading::Not("the gate speaks HTTP/1.0 and HTTP/1.1, as a proxy does");
    }
    let first = if method.eq_ignore_ascii_case("CONNECT") {
        let (place, port) = match authority(target, 443) {
            Ok(found) => found,
            Err(why) => return Reading::Not(why),
        };
        First::Connect(Asked {
            via: Via::Connect,
            place,
            port,
        })
    } else {
        let Some((scheme, rest)) = target.split_once("://") else {
            return Reading::Not("a proxy is asked for the whole address of what is wanted");
        };
        if !scheme.eq_ignore_ascii_case("http") {
            return Reading::Not("only http is carried as it is");
        }
        let cut = rest.find(['/', '?']).unwrap_or(rest.len());
        let (host, path) = (&rest[..cut], &rest[cut..]);
        if host.contains('@') {
            return Reading::Not("a user and a password in the address are not carried");
        }
        let (place, port) = match authority(host, 80) {
            Ok(found) => found,
            Err(why) => return Reading::Not(why),
        };
        let mut line = format!(
            "{method} {} {version}",
            if path.is_empty() { "/" } else { path }
        );
        line.push_str("\r\n");
        First::Forward {
            asked: Asked {
                via: Via::Http,
                place,
                port,
            },
            line: line.into_bytes(),
        }
    };
    // The head ends with an empty line.
    let Some(end_of_head) = end_of_head(held) else {
        return if held.len() > HEAD_AT_MOST {
            Reading::Not("the head is longer than the gate reads")
        } else {
            Reading::More
        };
    };
    // Every line of it as the first one: the fields go on to the other side
    // as they came, and that side has to end them where the gate does.
    if !canonical(&held[..end_of_head]) {
        return Reading::Not(HEAD_NOT_AS_WRITTEN);
    }
    let read = match first {
        First::Connect(asked) => Http::Connect(asked),
        First::Forward { asked, mut line } => {
            let rest = &held[end + 1..end_of_head];
            let Fields {
                body,
                upgrade,
                host,
            } = match fields(rest) {
                Ok(found) => found,
                Err(why) => return Reading::Not(why),
            };
            match host {
                None if version == "HTTP/1.1" => {
                    return Reading::Not(
                        "a request of HTTP/1.1 says in Host where it goes, as well as in its address",
                    );
                }
                Some((place, port)) if place != asked.place || port != asked.port => {
                    return Reading::Not(
                        "the Host of the request is not the place its address asks for",
                    );
                }
                _ => {}
            }
            line.extend_from_slice(rest);
            Http::Forward(Request {
                asked,
                head: line,
                body,
                upgrade,
            })
        }
    };
    Reading::Whole(read, end_of_head)
}

/// Whether `text` is a token, as HTTP defines one (RFC 9110, section 5.6.2):
/// letters, digits, and these: `!#$%&'*+-.^_\`|~`. A method is one.
fn is_token(text: &str) -> bool {
    is_token_bytes(text.as_bytes())
}

/// The same, of bytes: the name of a field is one too.
fn is_token_bytes(bytes: &[u8]) -> bool {
    !bytes.is_empty()
        && bytes
            .iter()
            .all(|byte| byte.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(byte))
}

/// Whether `text` is written as the protocol writes it: every line ends with
/// a carriage return and a line feed, both together, and nothing else is in it
/// below a space but a tab. A line ended any other way is read one way here
/// and may be read another way by the other side, which would end the request
/// somewhere else than the gate does: nothing of it is read at all.
fn canonical(text: &[u8]) -> bool {
    let mut at = 0;
    while let Some(&byte) = text.get(at) {
        match byte {
            b'\r' if text.get(at + 1) == Some(&b'\n') => at += 2,
            b'\t' | 0x20..=0x7e | 0x80.. => at += 1,
            _ => return false,
        }
    }
    true
}

/// Where the head ends: past the first empty line. A line ends with a line
/// feed, with a carriage return before it as the protocol writes.
fn end_of_head(held: &[u8]) -> Option<usize> {
    let mut from = 0;
    while let Some(at) = held[from..].iter().position(|byte| *byte == b'\n') {
        let at = from + at;
        let line = &held[from..at];
        if line.is_empty() || line == b"\r" {
            return Some(at + 1);
        }
        from = at + 1;
    }
    None
}

/// A value as the protocol delimits it: without the spaces and the tabs at
/// either end of it.
fn trimmed(value: &[u8]) -> &[u8] {
    let optional = |byte: u8| matches!(byte, b' ' | b'\t');
    let begin = value
        .iter()
        .position(|byte| !optional(*byte))
        .unwrap_or(value.len());
    let end = value
        .iter()
        .rposition(|byte| !optional(*byte))
        .map_or(begin, |at| at + 1);
    &value[begin..end]
}

/// The one length a `Content-Length` says: a number, or the same number
/// more than once, as a message may carry it (RFC 9112, section 6.3).
fn length_of(value: &[u8]) -> Result<u64, &'static str> {
    let mut length: Option<u64> = None;
    for number in value.split(|byte| *byte == b',') {
        let number = trimmed(number);
        if number.is_empty() || !number.iter().all(|byte| byte.is_ascii_digit()) {
            return Err("the length the head gives the body is not a number");
        }
        let Ok(text) = std::str::from_utf8(number) else {
            return Err("the length the head gives the body is not a number");
        };
        let Ok(found) = text.parse() else {
            return Err("the length the head gives the body is more than the gate counts");
        };
        if length.is_some_and(|before| before != found) {
            return Err("the head says two lengths for the body");
        }
        length = Some(found);
    }
    Ok(length.unwrap_or(0))
}

/// What the fields of a head say: read as a server reads them, to know where
/// the body ends (RFC 9112, sections 5.1 and 6.3). What is not read one way,
/// as one number or as chunks, is not read at all: the gate has to end the
/// body where the other side does.
fn fields(held: &[u8]) -> Result<Fields, &'static str> {
    let mut length: Option<u64> = None;
    // Whether a transfer coding is named, and whether the last one named is
    // chunked.
    let mut coded = false;
    let mut chunked = false;
    let mut upgrade = false;
    let mut host = None;
    for line in held.split(|byte| *byte == b'\n') {
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        if line.is_empty() {
            continue;
        }
        if matches!(line.first(), Some(b' ' | b'\t')) {
            return Err("a field of the head is written over more than one line");
        }
        let Some(colon) = line.iter().position(|byte| *byte == b':') else {
            return Err("a field of the head is not a name, a colon and a value");
        };
        let (name, value) = (&line[..colon], trimmed(&line[colon + 1..]));
        if !is_token_bytes(name) {
            return Err("the name of a field of the head is not written as a name is");
        }
        if name.eq_ignore_ascii_case(b"content-length") {
            let found = length_of(value)?;
            if length.is_some_and(|before| before != found) {
                return Err("the head says two lengths for the body");
            }
            length = Some(found);
        } else if name.eq_ignore_ascii_case(b"transfer-encoding") {
            coded = true;
            chunked = value
                .rsplit(|byte| *byte == b',')
                .next()
                .is_some_and(|last| trimmed(last).eq_ignore_ascii_case(b"chunked"));
        } else if name.eq_ignore_ascii_case(b"connection") {
            upgrade |= value
                .split(|byte| *byte == b',')
                .any(|token| trimmed(token).eq_ignore_ascii_case(b"upgrade"));
        } else if name.eq_ignore_ascii_case(b"host") {
            if host.is_some() {
                return Err("the head says Host more than once");
            }
            let value = std::str::from_utf8(value).map_err(|_| "Host is not text")?;
            host = Some(
                authority(value, 80)
                    .map_err(|_| "Host is not a name or an address, with a port")?,
            );
        }
    }
    let body = match (coded, length) {
        (false, length) => Body::Of(length.unwrap_or(0)),
        // Said in both ways is how a request is smuggled past a gate that
        // reads one of them and the other side reads the other.
        (true, Some(_)) => return Err("the head says how long the body is in two ways"),
        (true, None) if chunked => Body::Chunked,
        (true, None) => return Err("the body is written in a way the gate does not read"),
    };
    Ok(Fields {
        body,
        upgrade,
        host,
    })
}

/// How long a chunk is, as the line before its data says (RFC 9112, section
/// 7.1): a number in hexadecimal. What follows a semicolon is not looked at.
pub fn chunk_size(line: &[u8]) -> Option<u64> {
    // The line ends with a carriage return and a line feed, as the protocol
    // writes it, and has nothing else in it below a space but a tab.
    let line = line.strip_suffix(b"\r\n")?;
    if !canonical(line) {
        return None;
    }
    let size = line.split(|byte| *byte == b';').next().unwrap_or_default();
    if size.is_empty() || !size.iter().all(|byte| byte.is_ascii_hexdigit()) {
        return None;
    }
    std::str::from_utf8(size)
        .ok()
        .and_then(|size| u64::from_str_radix(size, 16).ok())
}

/// The place and the port of the authority of a request to a proxy: a name
/// or an address of the fourth version, with an optional port; or an address
/// of the sixth version in brackets, with an optional port.
fn authority(target: &str, default_port: u16) -> Result<(Place, u16), &'static str> {
    if let Some(rest) = target.strip_prefix('[') {
        let Some((address, after)) = rest.split_once(']') else {
            return Err("an address in brackets ends with ]");
        };
        let Ok(address) = address.parse::<Ipv6Addr>() else {
            return Err("it is not an address of the sixth version");
        };
        let port = match after {
            "" => default_port,
            after => port_in(
                after
                    .strip_prefix(':')
                    .ok_or("a port follows ] after a colon")?,
            )?,
        };
        return Ok((Place::Address(IpAddr::V6(address)), port));
    }
    let (host, port) = match target.rsplit_once(':') {
        Some((host, port)) if !host.contains(':') && !host.is_empty() => (host, port_in(port)?),
        _ => (target, default_port),
    };
    if host.contains(':') {
        return Err("an address of the sixth version goes in brackets, as [::1]:443");
    }
    // As of a rule: an address with a full stop at the end is that address.
    let place = match host.strip_suffix('.').unwrap_or(host).parse::<Ipv4Addr>() {
        Ok(four) => Place::Address(IpAddr::V4(four)),
        Err(_) => Place::Name(
            Name::parse(host).map_err(|_| "it is neither a domain name nor an address")?,
        ),
    };
    Ok((place, port))
}

/// A port as a request gives it: from 1 to 65535.
fn port_in(text: &str) -> Result<u16, &'static str> {
    text.parse()
        .ok()
        .filter(|port| *port > 0)
        .ok_or("the port is not one from 1 to 65535")
}

/// The answer of a proxy to a request it does not carry: a status, and why.
fn http_answer(status: &str, why: &str) -> Vec<u8> {
    let body = format!("rsandbox: {why}\n");
    format!(
        "HTTP/1.1 {status}\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: \
         close\r\n\r\n{body}",
        body.len()
    )
    .into_bytes()
}

/// Why the gate did not carry a connection: what tells the answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Outcome {
    /// A rule of the gate did not allow it.
    ByRule,
    /// What came was not something the gate serves.
    NotServed,
    /// It was allowed, and did not come to anything: with how the protocol
    /// named after socks says what did (RFC 1928, its field REP).
    NotReached(u8),
    /// Of that protocol, a command the gate does not serve.
    NoCommand,
    /// Of that protocol, a kind of address the gate does not speak.
    NoAddressKind,
}

impl Outcome {
    /// The status a proxy of the web answers with.
    fn status(self) -> &'static str {
        match self {
            Outcome::ByRule => "403 Forbidden",
            Outcome::NotServed | Outcome::NoCommand | Outcome::NoAddressKind => "400 Bad Request",
            Outcome::NotReached(_) => "502 Bad Gateway",
        }
    }

    /// How the protocol named after socks answers (RFC 1928, its field REP).
    fn code(self) -> u8 {
        match self {
            Outcome::ByRule => NOT_ALLOWED,
            Outcome::NotServed => NOT_SERVED,
            Outcome::NotReached(code) => code,
            Outcome::NoCommand => NO_COMMAND,
            Outcome::NoAddressKind => NO_ADDRESS_KIND,
        }
    }
}

/// How the protocol named after socks says a connection that did not come to
/// anything ended, by what the kernel said of the last address tried.
fn code_of(error: &io::Error) -> u8 {
    match error.kind() {
        io::ErrorKind::NetworkUnreachable => NETWORK_UNREACHABLE,
        io::ErrorKind::HostUnreachable => HOST_UNREACHABLE,
        io::ErrorKind::ConnectionRefused => NOT_REACHED,
        io::ErrorKind::TimedOut => TTL_EXPIRED,
        _ => NOT_SERVED,
    }
}

/// What the gate answers where it does not carry a connection: the status
/// its protocol takes, and why.
fn answer(via: Via, outcome: Outcome, why: &str) -> Vec<u8> {
    match via {
        Via::Socks => socks_answer(outcome.code(), None),
        Via::Connect | Via::Http => http_answer(outcome.status(), why),
    }
}

// ---- the gate ----------------------------------------------------------------------------------

/// What a connection through the gate is doing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Step {
    /// The program has not said whole what it wants: a way of identifying
    /// itself, or the first line of a request.
    Reading,
    /// Greeted over the protocol named after socks; the request is coming.
    SocksAsk,
    /// A name is to be resolved, as soon as the gate has a program to spare.
    Waiting,
    /// A name is being resolved.
    Resolving,
    /// A connection is on its way.
    Connecting,
    /// Carrying bytes both ways.
    Relaying,
    /// Saying why it was refused, or why it failed, and closing.
    Leaving,
}

/// Where the gate is in what the program says on a connection of the web
/// that is carried as it is: each request on it is read in turn.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Leg {
    /// At the start of a request.
    Head,
    /// In a body whose length the head gave: how many bytes are left.
    Body(u64),
    /// The line that says how long a chunk is.
    Size,
    /// In the data of a chunk: how many bytes are left.
    Data(u64),
    /// After the data of a chunk: the end of its line, which is two bytes
    /// long. How many of them came.
    After(u8),
    /// The lines after the last chunk, until an empty one.
    Trailers,
    /// Nothing more is read: a tunnel, as after `CONNECT`.
    Tunnel,
    /// After a request that asked to upgrade the connection: the first line
    /// of the answer says whether it is a tunnel from there. Until it came,
    /// the program's side is not read.
    Answer,
}

/// What is said where the body of a request is not written as the protocol
/// writes it.
const BODY_NOT_AS_WRITTEN: &str = "the body of a request is not written as the protocol writes it";
/// What is said where the first line of an answer is longer than any the
/// protocol writes.
const ANSWER_NOT_AS_WRITTEN: &str =
    "the answer of the other side is not written as the protocol writes it";
/// What is said where more came of a request than the gate reads.
const TOO_LONG: &str = "the request is longer than the gate reads";
/// What is said where a line of a request does not end with a carriage return
/// and a line feed, both together, or has a carriage return in the middle of
/// it, or anything else below a space but a tab.
const HEAD_NOT_AS_WRITTEN: &str =
    "a line of the head of the request is not written as the protocol writes one";
/// What the line of a request says that came on a connection whose other
/// side had ended, after the program was told so.
const CAME_AFTER_THE_END: &str = "a request came on a connection the other side had ended";
/// The same, of one that waited for the connection to be moved to another
/// place when the other side ended.
const ENDED_BEFORE_THE_MOVE: &str =
    "the other side ended before the request for another place was made";

/// How a connection through the gate ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum End {
    /// Both sides said all they had, or one of them went.
    Done,
    /// A rule of the gate did not allow it, or what came was not something
    /// the gate serves.
    Refused(String),
    /// It was allowed, and did not come to anything.
    Failed(String),
    /// The cell was being ended, and the program's side let go of it: a
    /// stop was asked for, or the time ran out. Or the cell ended by itself
    /// with something of it still on its way.
    Cut,
    /// The program asked for another place on the connection, and the gate
    /// let go of this one for that request: to make a connection to that
    /// place, or to refuse it. What came of the request has a line of its
    /// own.
    Moved,
}

impl End {
    /// How the line about the connection says it.
    fn said(&self) -> &'static str {
        match self {
            End::Done => "closed",
            End::Refused(_) => "refused",
            End::Failed(_) => "failed",
            End::Cut => "cut",
            End::Moved => "moved",
        }
    }

    /// Why it was refused, or why it failed.
    fn why(&self) -> Option<String> {
        match self {
            End::Done | End::Cut | End::Moved => None,
            End::Refused(why) | End::Failed(why) => Some(why.clone()),
        }
    }
}

/// One connection of a program of the cell to the gate.
#[derive(Debug)]
struct Connection {
    /// What it is doing.
    step: Step,
    /// The program's side, in the cell's own network namespace.
    cell: TcpStream,
    /// How the program speaks to the gate, as its first byte said.
    via: Option<Via>,
    /// The socket of a connection on its way, until it is made.
    connecting: Option<OwnedFd>,
    /// The other side, once the connection is made.
    remote: Option<TcpStream>,
    /// When the program's side was taken: the line says how long it was open.
    since: u64,
    /// When what it is doing began.
    began: u64,
    /// When what it is doing has to be over.
    deadline: u64,
    /// When the first connection was started for it: the addresses tried
    /// after that share its time.
    first_try: u64,
    /// What was asked for, once it is whole.
    asked: Option<Asked>,
    /// The address reached, when one was.
    reached: Option<SocketAddr>,
    /// What came of the request so far, and what the resolver wrote.
    held: Vec<u8>,
    /// The program resolving a name, and what it writes.
    resolver: Option<(Child, std::fs::File)>,
    /// The addresses to try after the one on its way.
    rest: VecDeque<SocketAddr>,
    /// What waits for the other side.
    to_remote: VecDeque<u8>,
    /// What waits for the program: an answer, or what came from the other
    /// side.
    to_cell: VecDeque<u8>,
    /// Whether the program's side has said all it has, or is gone.
    cell_done: bool,
    /// Whether the other side has said all it has, or is gone.
    remote_done: bool,
    /// Whether the other side was told that nothing more comes.
    told_remote: bool,
    /// Whether the program was told that nothing more comes.
    told_cell: bool,
    /// What is to end it, once it is over.
    end: Option<End>,
    /// What went from the program to the other side.
    sent: u64,
    /// What came the other way.
    received: u64,
    /// Where the gate is in what the program says on a connection of the web
    /// that is carried as it is: `None` on every other connection.
    leg: Option<Leg>,
    /// What came of a head, of the line that says how long a chunk is, or
    /// of the lines after the last chunk, until it is whole.
    text: Vec<u8>,
    /// How many requests were carried to the place the connection goes to
    /// now: what the line about it says.
    requests: u64,
    /// Whether the request whose body is being carried asks to upgrade the
    /// connection: once its body went, the first line of the answer says
    /// whether nothing more is read.
    tunnel_after_body: bool,
    /// A request for another place, waiting for all that goes to the place
    /// the connection goes to now to be given to it, or for the place before
    /// to be made.
    moving: Option<Request>,
    /// What the program said after the head of a request that waits to move
    /// the connection elsewhere, or while the first line of an answer is
    /// waited for: carried on after. No more than what came in one reading,
    /// for the program is not read while any of it waits.
    after: Vec<u8>,
    /// The first line of the answer to a request that asked to upgrade the
    /// connection, until it came whole.
    answer: Vec<u8>,
    /// The name a tunnel was opened to, until what the program said first
    /// in it showed whether it speaks TLS, and to which server: nothing goes
    /// to the other side until then.
    hello: Option<Name>,
    /// The server the tunnel's TLS hello named.
    tls: Option<String>,
}

impl Connection {
    /// A connection the program of the cell has just made to the gate.
    fn new(cell: TcpStream, at: u64) -> Self {
        Self {
            step: Step::Reading,
            cell,
            via: None,
            connecting: None,
            remote: None,
            since: at,
            began: at,
            deadline: at + LIMIT,
            first_try: 0,
            asked: None,
            reached: None,
            held: Vec::new(),
            resolver: None,
            rest: VecDeque::new(),
            to_remote: VecDeque::new(),
            to_cell: VecDeque::new(),
            cell_done: false,
            remote_done: false,
            told_remote: false,
            told_cell: false,
            end: None,
            sent: 0,
            received: 0,
            leg: None,
            text: Vec::new(),
            requests: 0,
            tunnel_after_body: false,
            moving: None,
            after: Vec::new(),
            answer: Vec::new(),
            hello: None,
            tls: None,
        }
    }

    /// Whether a line is kept about it: the program asked for something, or
    /// the gate refused what it said.
    fn is_told(&self) -> bool {
        self.asked.is_some() || matches!(self.end, Some(End::Refused(_)))
    }

    /// Whether the program has left it, with all it said given to the other
    /// side: nothing is lost where the gate lets go of it too. The gate may
    /// not have come to read that the program's side ended, and looks here.
    fn is_left(&self) -> bool {
        let ended = self.cell_done
            || match self.cell.peek(&mut [0]) {
                Ok(waiting) => waiting == 0,
                Err(error) => !matches!(
                    error.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                ),
            };
        // What a tunnel holds until its hello is whole waits here as well.
        let all_given = self.to_remote.is_empty() && self.after.is_empty() && self.moving.is_none();
        ended && all_given && self.remote.is_some()
    }

    /// Whether it is over and nothing waits to be said.
    fn is_over(&self) -> bool {
        self.end.is_some() && self.to_cell.is_empty()
    }
}

/// End what the gate was doing for `connection` besides carrying: the
/// program resolving its name is killed, and the connection on its way is
/// let go of. The program is waited for without standing still for it.
fn stop_working(connection: &mut Connection, dying: &mut Vec<Child>) {
    if let Some((mut child, _)) = connection.resolver.take() {
        let _ = child.kill();
        dying.push(child);
    }
    connection.connecting = None;
}

/// Wait for the programs that are ended or killed, without standing still
/// for one that is not gone yet.
fn reap(dying: &mut Vec<Child>) {
    dying.retain_mut(|child| !matches!(child.try_wait(), Ok(Some(_))));
}

/// Something the gate waits for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Target {
    /// The stage's end of the pair: the listeners come over it.
    Channel,
    /// A listener: the cell is asking for a connection.
    Listener(usize),
    /// The program's side has something to say, or has gone.
    CellRead(usize),
    /// The program's side can take what waits for it.
    CellWrite(usize),
    /// The other side has something to say, or has gone.
    RemoteRead(usize),
    /// The other side can take what waits for it.
    RemoteWrite(usize),
    /// The resolver has said something.
    Answer(usize),
    /// A connection on its way is made, or failed.
    Connecting(usize),
}

/// What the gate adds up, for the line about the cell.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
pub struct Told {
    /// The connections a line is kept about.
    pub connections: u64,
    /// Those the gate refused.
    pub refused: u64,
    /// Those it allowed that did not come to anything.
    pub failed: u64,
    /// The bytes that went from the cell to the other side.
    pub sent: u64,
    /// The bytes that came the other way.
    pub received: u64,
}

/// How a connection through the gate ended: what the line about it says.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ended {
    /// How the program asked: `socks`, `connect` or `http`.
    pub via: Via,
    /// What was asked for, as it was asked: `HOST:PORT`, whatever came of it.
    pub asked: Option<String>,
    /// The name the program asked for, when it asked by name.
    pub name: Option<String>,
    /// The port asked for, when one was.
    pub port: Option<u16>,
    /// The address that was reached, when one was.
    pub reached: Option<SocketAddr>,
    /// `closed`, `refused`, `failed`, `cut`, or `moved`: the program asked
    /// for another place on the same connection.
    pub ended: &'static str,
    /// Why it was refused, or why it failed.
    pub why: Option<String>,
    /// How long it was open, from when the program's side was taken.
    pub ms: u64,
    /// What went from the program to the other side.
    pub sent: u64,
    /// What came the other way.
    pub received: u64,
    /// How many requests of the web the gate read on it: `0` on a tunnel,
    /// which it does not read.
    pub requests: u64,
    /// The server a tunnel's TLS hello named, where it spoke TLS.
    pub tls: Option<String>,
}

/// Where a line is written as each connection through the gate ends.
type Tell = Box<dyn FnMut(&Ended) -> io::Result<()>>;

/// The gate of one cell: what it may reach, the sockets it has, and what is
/// going through it.
pub struct Gate {
    /// What the cell may reach.
    rules: Rules,
    /// The rules of engagement the cell is held to besides, where it is.
    engagement: Option<Engagement>,
    /// The port of the gate on the cell's own loopback.
    port: u16,
    /// The launcher's end of the pair the listeners come over. It is read
    /// without waiting, so that the launcher's wait never stands still.
    channel: Option<UnixStream>,
    /// The other end of the pair, for the stage to hand the listeners over
    /// with: from the fork until it has.
    stage_end: Option<OwnedFd>,
    /// The listeners, in the cell's network namespace.
    listeners: Vec<TcpListener>,
    /// The connections open now.
    open: Vec<Connection>,
    /// The names resolved lately, what they resolved to, and when: a name
    /// that was not found is remembered as that, for as long.
    remembered: HashMap<String, (Result<Vec<IpAddr>, String>, u64)>,
    /// Whether the launcher ran out of descriptors in taking a connection:
    /// the listeners are left alone until a connection is gone.
    out_of_descriptors: bool,
    /// The programs that resolved a name and are ended or killed, waiting to
    /// be waited for.
    dying: Vec<Child>,
    /// What is ready, from the last wait.
    ready: Vec<Target>,
    /// One buffer, for all that is carried.
    scratch: Vec<u8>,
    /// The refusals said so far on the launcher's error stream, and whether
    /// the last of them was said.
    said: usize,
    no_more_said: bool,
    /// What the gate adds up.
    told: Told,
    /// Where a line is written for each connection, as it ends.
    tell: Tell,
    /// Why the gate closed itself: a line could not be written. A cell whose
    /// connections cannot be kept is ended, and reaches nothing more.
    pub broken: Option<String>,
    /// Whether the cell is being ended: a stop was asked for, or its time
    /// ran out. From here what the program's side lets go of was cut with
    /// the cell, and not closed by the program.
    ending: bool,
    /// Whether what the program said is being carried from the gate's one
    /// buffer: what is given to the other side from within is not carried
    /// again from without at the same time, or the order of it would not be
    /// kept.
    carrying: bool,
}

impl std::fmt::Debug for Gate {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Gate")
            .field("port", &self.port)
            .field("rules", &self.rules)
            .field("listeners", &self.listeners.len())
            .field("open", &self.open.len())
            .field("told", &self.told)
            .field("broken", &self.broken)
            .finish()
    }
}

impl Gate {
    /// A gate for a cell that may reach what `rules` says, listening on the
    /// cell's own loopback at `port`. The pair the listeners come over is
    /// made here, before the launcher forks the stage: it is the one thing
    /// that crosses from the cell's network namespace to the launcher.
    pub fn new(rules: Rules, port: u16) -> io::Result<Self> {
        let (mine, stage_end) = sys::gate::pair()?;
        let mine = UnixStream::from(mine);
        mine.set_nonblocking(true)?;
        Ok(Self {
            rules,
            engagement: None,
            port,
            channel: Some(mine),
            stage_end: Some(stage_end),
            listeners: Vec::new(),
            open: Vec::new(),
            remembered: HashMap::new(),
            out_of_descriptors: false,
            dying: Vec::new(),
            ready: Vec::new(),
            scratch: vec![0; CHUNK],
            said: 0,
            no_more_said: false,
            told: Told::default(),
            tell: Box::new(|_| Ok(())),
            broken: None,
            ending: false,
            carrying: false,
        })
    }

    /// Hold what goes through the gate to an engagement besides its rules.
    /// It allows nothing that the rules do not.
    pub fn hold_to(&mut self, engagement: Engagement) {
        self.engagement = Some(engagement);
    }

    /// Take over what the stage of a cell built ahead hands over, or has
    /// handed over, to `other`: the listeners of that cell are this gate's.
    /// The rules, the engagement and where lines are kept are this one's.
    pub fn take_the_place_of(&mut self, other: &mut Gate) {
        self.port = other.port;
        self.channel = other.channel.take();
        self.stage_end = None;
        self.listeners = std::mem::take(&mut other.listeners);
    }

    /// The port of the gate, as the cell is told of it.
    pub fn port(&self) -> u16 {
        self.port
    }

    /// The port a gate of the cell `id` listens on: drawn from the cell's
    /// own id, so that a program in the cell cannot know it before it reads
    /// what the cell was given, and never a port the system keeps for itself.
    pub fn port_for(id: &str) -> u16 {
        let drawn = id
            .get(..8)
            .and_then(|digits| u32::from_str_radix(digits, 16).ok())
            .unwrap_or(0);
        (1024 + drawn % (u32::from(u16::MAX) - 1024)) as u16
    }

    /// Say nothing on the launcher's error stream of what is refused.
    pub fn says_nothing(&mut self) {
        self.said = SAID_AT_MOST;
        self.no_more_said = true;
    }

    /// Whether a rule names this address and port.
    pub fn names(&self, address: IpAddr, port: u16) -> bool {
        self.rules.names_address(address, port)
    }

    /// Keep a line for each connection through `tell`. It is called from the
    /// gate's wait, as each connection ends; where it fails, the gate closes
    /// itself, and [`Gate::broken`] says why.
    pub fn tell_with(&mut self, tell: impl FnMut(&Ended) -> io::Result<()> + 'static) {
        self.tell = Box::new(tell);
    }

    /// What the gate adds up.
    pub fn told(&self) -> Told {
        self.told
    }

    /// The stage's part: listen on the cell's own loopback, and hand the
    /// listeners to the launcher over the pair. Called in the stage, where
    /// the cell's network namespace is this process's own.
    pub fn open_in_the_stage(&mut self) -> io::Result<()> {
        let Some(stage_end) = &self.stage_end else {
            return Err(io::Error::other("the gate has no way to the launcher"));
        };
        let four = TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], self.port)))?;
        four.set_nonblocking(true)?;
        self.listeners.push(four);
        // The sixth version where the kernel has it on the loopback. A host
        // without it has no listener for it, and a program that tries `::1`
        // first goes on to 127.0.0.1, as programs do.
        if let Ok(six) = TcpListener::bind(SocketAddr::from(([0, 0, 0, 0, 0, 0, 0, 1], self.port)))
        {
            six.set_nonblocking(true)?;
            self.listeners.push(six);
        }
        for listener in &self.listeners {
            sys::gate::hand_over(stage_end, listener)?;
        }
        Ok(())
    }

    /// The stage's part, once the listeners are handed over: let go of
    /// everything of the gate's, so that nothing the cell starts holds one.
    pub fn let_go_in_the_stage(&mut self) {
        self.stage_end = None;
        self.channel = None;
        self.listeners.clear();
    }

    /// The launcher's part, once the stage is forked: let go of the stage's
    /// end of the pair, so that the launcher learns when the stage has
    /// handed everything over, or has gone.
    pub fn the_stage_is_forked(&mut self) {
        self.stage_end = None;
    }

    /// The cell is being ended: a stop is asked for, or its time ran out.
    /// The launcher says so before it passes the stop on. A program that is
    /// killed lets go of its sockets as one that closes them does, and this
    /// is the only way the gate can tell the two apart: from here, what the
    /// program's side lets go of is cut with the cell, and its line says so.
    pub fn the_cell_is_ending(&mut self) {
        self.ending = true;
    }

    /// End the connection with the cell: the other side is let go of at once,
    /// nothing more is carried, and its line, where one is kept, says the
    /// cell ended with it open. Where the other side had ended it already and
    /// the program was given all of it, there was nothing left to cut: it is
    /// closed, whether or not the program was seen to close its side.
    fn cut(&mut self, at: usize) -> io::Result<()> {
        let connection = &mut self.open[at];
        stop_working(connection, &mut self.dying);
        let was_open = !(connection.told_cell && connection.moving.is_none());
        connection.remote = None;
        connection.to_remote.clear();
        connection.to_cell.clear();
        if connection.end.is_none() {
            connection.end = Some(if was_open && connection.is_told() {
                End::Cut
            } else {
                End::Done
            });
        }
        Ok(())
    }

    /// The cell ended. What is still open ends with it: their lines are told
    /// first, and every socket is closed.
    ///
    /// Where the cell ended by itself, its programs had left their connections
    /// by then, as `curl` does that has its answer and is done. The other side
    /// may be far away and take a while to end its own: such a connection is
    /// closed, and not cut, whichever the gate comes to see first.
    pub fn the_cell_ended(&mut self) {
        if !self.ending {
            for connection in &mut self.open {
                if connection.is_left() {
                    connection.end.get_or_insert(End::Done);
                }
            }
        }
        self.ending = true;
        for at in 0..self.open.len() {
            let _ = self.cut(at);
        }
        let open = std::mem::take(&mut self.open);
        for connection in open {
            let _ = self.tally(connection);
        }
        self.close();
    }

    /// Close the gate: nothing more is listened for, and nothing more goes
    /// through.
    fn close(&mut self) {
        let (open, dying) = (&mut self.open, &mut self.dying);
        for connection in open {
            stop_working(connection, dying);
        }
        self.open.clear();
        self.listeners.clear();
        self.channel = None;
    }
}

impl Drop for Gate {
    fn drop(&mut self) {
        self.close();
    }
}

impl Gate {
    /// The gate's wait: until a signal is caught, the cell asks for a
    /// connection, or something the gate waits for is ready. Everything ready
    /// is seen to, and so is what ran out of time. Says whether a signal was
    /// caught, for whoever looks after those.
    pub fn wait(&mut self) -> io::Result<bool> {
        let (mut waits, who) = self.wanted();
        let signaled = sys::signal::wait_with(&mut waits, self.until())?;
        let ready: Vec<Target> = waits
            .iter()
            .zip(who)
            .filter(|(wait, _)| wait.readable() || wait.writable())
            .map(|(_, who)| who)
            .collect();
        drop(waits);
        self.ready = ready;
        // What the gate cannot see to ends the gate, and never the launcher's
        // wait: a cell whose gate is closed is ended by the launcher.
        if let Err(error) = self.serve() {
            self.break_off(format!("cannot keep the gate: {error}"));
        }
        Ok(signaled)
    }

    /// What the gate waits for, and what each of it is for.
    fn wanted(&self) -> (Vec<sys::gate::Wait<'_>>, Vec<Target>) {
        use sys::gate::{Wait, Wanted};
        let mut waits: Vec<Wait<'_>> = Vec::new();
        let mut who = Vec::new();
        if let Some(channel) = &self.channel {
            waits.push(Wait::new(channel.as_fd(), Wanted::ToRead));
            who.push(Target::Channel);
        }
        // A listener is not waited for while every place is taken, or while
        // there is no descriptor to take a connection with: the wait would
        // come back at once, for good.
        if self.open.len() < AT_ONCE && !self.out_of_descriptors {
            for (at, listener) in self.listeners.iter().enumerate() {
                waits.push(Wait::new(listener.as_fd(), Wanted::ToRead));
                who.push(Target::Listener(at));
            }
        }
        for (at, connection) in self.open.iter().enumerate() {
            let reading = match connection.step {
                Step::Reading | Step::SocksAsk => true,
                // An answer is being said to the program, and it is over.
                Step::Leaving => false,
                // What the program says before the other side is there
                // waits here, up to what is carried at a time; the rest
                // waits in the program's own socket. A side that said all it
                // has is not waited for again: it would answer so at once,
                // for good.
                // Nor while a request waits to move the connection to
                // another place, or what the program said after its head
                // waits to be carried: the order of what it says is kept, and
                // no more of it is held than came in one reading.
                _ => {
                    !connection.cell_done
                        && connection.to_remote.len() < CHUNK
                        && connection.moving.is_none()
                        && connection.leg != Some(Leg::Answer)
                        && connection.after.is_empty()
                }
            };
            if reading {
                waits.push(Wait::new(connection.cell.as_fd(), Wanted::ToRead));
                who.push(Target::CellRead(at));
            }
            if !connection.to_cell.is_empty() {
                waits.push(Wait::new(connection.cell.as_fd(), Wanted::ToWrite));
                who.push(Target::CellWrite(at));
            }
            // The other side is read only while nothing waits for the
            // program: nothing is held for a program that does not read.
            if let Some(remote) = &connection.remote {
                if !connection.remote_done && connection.to_cell.is_empty() {
                    waits.push(Wait::new(remote.as_fd(), Wanted::ToRead));
                    who.push(Target::RemoteRead(at));
                }
                if !connection.to_remote.is_empty() {
                    waits.push(Wait::new(remote.as_fd(), Wanted::ToWrite));
                    who.push(Target::RemoteWrite(at));
                }
            }
            if let Some(socket) = &connection.connecting {
                waits.push(Wait::new(socket.as_fd(), Wanted::ToWrite));
                who.push(Target::Connecting(at));
            }
            if let Some((_, said)) = &connection.resolver {
                waits.push(Wait::new(said.as_fd(), Wanted::ToRead));
                who.push(Target::Answer(at));
            }
        }
        (waits, who)
    }

    /// How long the next wait may last, in milliseconds: until what has a
    /// limit runs out, or for good with `-1`.
    fn until(&self) -> i32 {
        let now = now();
        let Some(nearest) = self.open.iter().map(|connection| connection.deadline).min() else {
            return -1;
        };
        match nearest.checked_sub(now) {
            None | Some(0) => 0,
            Some(left) => i32::try_from((left - 1) / 1_000_000 + 1).unwrap_or(i32::MAX),
        }
    }

    /// See to what is ready, to what ran out of time, to the names that wait
    /// to be resolved, and to what is over.
    fn serve(&mut self) -> io::Result<()> {
        reap(&mut self.dying);
        self.end_with_the_engagement();
        for target in std::mem::take(&mut self.ready) {
            if self.broken.is_some() {
                break;
            }
            match target {
                Target::Channel => self.take_listeners()?,
                Target::Listener(at) => self.accept(at)?,
                Target::CellRead(at) => self.read_cell(at)?,
                Target::CellWrite(at) => self.write_cell(at)?,
                Target::RemoteRead(at) => self.read_remote(at)?,
                Target::RemoteWrite(at) => self.write_remote(at)?,
                Target::Answer(at) => self.resolved(at)?,
                Target::Connecting(at) => self.connected(at)?,
            }
        }
        let now = now();
        for at in 0..self.open.len() {
            if self.open[at].end.is_none() && self.open[at].deadline <= now {
                self.ran_out(at)?;
            }
        }
        if self.resolving() < RESOLVING_AT_ONCE {
            for at in 0..self.open.len() {
                if self.open[at].step == Step::Waiting && self.open[at].end.is_none() {
                    self.start_resolving(at)?;
                }
            }
        }
        self.sweep()
    }

    /// Where the engagement is over, end every connection to the other side
    /// that it was made under: what waits to be carried is not, and the line
    /// of each says why. The time limit of the cell ends it before that, and
    /// this is for what the limit does not see: the time a cell is given to
    /// stop in, and a machine that slept, whose limit slept with it.
    fn end_with_the_engagement(&mut self) {
        let Some(why) = self.engagement.as_ref().and_then(Engagement::over) else {
            return;
        };
        for connection in &mut self.open {
            let reaches = connection.remote.is_some() || connection.connecting.is_some();
            if !reaches || connection.end.is_some() {
                continue;
            }
            stop_working(connection, &mut self.dying);
            connection.remote = None;
            connection.to_remote.clear();
            connection.to_cell.clear();
            connection.end = Some(End::Refused(why.clone()));
        }
    }

    /// Close the gate on something the gate cannot see to. The launcher ends
    /// a cell whose gate is closed.
    fn break_off(&mut self, why: String) {
        if self.broken.is_none() {
            eprintln!(
                "rsandbox: the gate closed: {why}. The cell reaches nothing more, and is ended"
            );
            self.broken = Some(why);
        }
        self.close();
    }

    /// The names being resolved now.
    fn resolving(&self) -> usize {
        self.open
            .iter()
            .filter(|connection| connection.step == Step::Resolving)
            .count()
    }

    /// Take the listeners the stage hands over, until it closes its end.
    fn take_listeners(&mut self) -> io::Result<()> {
        let closed = {
            let Self {
                channel, listeners, ..
            } = self;
            let Some(channel) = channel else {
                return Ok(());
            };
            // Whether the stage closed its end.
            let mut closed = false;
            while !closed {
                match sys::gate::take_over(channel) {
                    Ok(Some(handed)) => {
                        if listeners.len() == 2 {
                            return Err(io::Error::other(
                                "more was handed over than the two the gate listens on",
                            ));
                        }
                        let listener = TcpListener::from(handed);
                        listener.set_nonblocking(true)?;
                        listeners.push(listener);
                    }
                    // The stage closed its end: nothing more is coming.
                    Ok(None) => closed = true,
                    // Half a message is not there yet: the next wait finds it.
                    Err(error) if error.kind() == io::ErrorKind::WouldBlock => break,
                    Err(error) => return Err(error),
                }
            }
            closed
        };
        if closed {
            self.channel = None;
        }
        Ok(())
    }

    /// Take the connections the cell makes to a listener, as many as there
    /// are places for.
    fn accept(&mut self, at: usize) -> io::Result<()> {
        while self.open.len() < AT_ONCE {
            let (cell, _) = match self.listeners[at].accept() {
                Ok(accepted) => accepted,
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => return Ok(()),
                // One that was gone before it was taken says nothing.
                Err(error) if error.kind() == io::ErrorKind::ConnectionAborted => continue,
                // The launcher has no descriptor to spare. What waits on the
                // listener waits there until a connection is gone.
                Err(error)
                    if matches!(error.raw_os_error(), Some(sys::EMFILE) | Some(sys::ENFILE)) =>
                {
                    self.out_of_descriptors = true;
                    return Ok(());
                }
                Err(error) => {
                    return Err(io::Error::other(format!(
                        "cannot take a connection the cell made to the gate: {error}"
                    )));
                }
            };
            cell.set_nonblocking(true)?;
            // Nothing small waits for an acknowledgment: a write held back
            // here would add a round trip to every request.
            let _ = cell.set_nodelay(true);
            self.open.push(Connection::new(cell, now()));
        }
        Ok(())
    }
}

/// What became of reading a side.
enum Came {
    /// It said all it has.
    Closed,
    /// It is gone for good, by a reset.
    Gone,
}

/// Read from `side` into `scratch`, at most `room` bytes: how many came,
/// `0` where none had yet, and [`Came`] where the side is over.
fn read_from(side: &mut TcpStream, room: usize, scratch: &mut [u8]) -> Result<usize, Came> {
    let room = room.min(scratch.len());
    if room == 0 {
        return Ok(0);
    }
    match side.read(&mut scratch[..room]) {
        Ok(0) => Err(Came::Closed),
        Ok(read) => Ok(read),
        // It has not said yet: the next wait says when.
        Err(error)
            if matches!(
                error.kind(),
                io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
            ) =>
        {
            Ok(0)
        }
        Err(_) => Err(Came::Gone),
    }
}

/// Write what waits in `waiting` to `side`, as much as it takes now.
/// `false` where the side is gone for good.
fn give(side: &mut TcpStream, waiting: &mut VecDeque<u8>) -> bool {
    while !waiting.is_empty() {
        let (first, _) = waiting.as_slices();
        match side.write(first) {
            Ok(0) => return false,
            Ok(written) => {
                waiting.drain(..written);
            }
            // It takes no more now: the next wait says when.
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => return true,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(_) => return false,
        }
    }
    true
}

/// The kernel's monotonic clock, in nanoseconds, as the line about a
/// connection counts by. It cannot fail to be read on Linux.
fn now() -> u64 {
    sys::monotonic_ns().unwrap_or(0)
}

impl Gate {
    /// Read what the program's side has to say.
    fn read_cell(&mut self, at: usize) -> io::Result<()> {
        let reading = matches!(self.open[at].step, Step::Reading | Step::SocksAsk);
        let read = {
            let connection = &mut self.open[at];
            // Of a request, one byte more than the most the gate reads, to
            // know that it is too long.
            let room = if reading {
                HEAD_AT_MOST + 1 - connection.held.len()
            } else {
                CHUNK - connection.to_remote.len()
            };
            match read_from(&mut connection.cell, room, &mut self.scratch) {
                Ok(0) => return Ok(()),
                Ok(read) => read,
                Err(Came::Closed) => return self.cell_closed(at),
                Err(Came::Gone) => return self.cell_gone(at),
            }
        };
        if !reading {
            // A connection of the web that is carried as it is is read
            // request by request.
            if self.open[at].leg.is_some() {
                return self.carry(at, read);
            }
            let connection = &mut self.open[at];
            connection.to_remote.extend(&self.scratch[..read]);
            // Before the other side is there, what the program says waits
            // here for it.
            if connection.step == Step::Relaying {
                return self.write_remote(at);
            }
            return Ok(());
        }
        {
            let connection = &mut self.open[at];
            connection.held.extend_from_slice(&self.scratch[..read]);
            if connection.via.is_none() {
                let first = connection.held[0];
                connection.via = Some(if first == 5 { Via::Socks } else { Via::Http });
                // A program that speaks TLS to the gate takes it for what it
                // cannot be: no line of what it says from there is a request.
                if first == 0x16 {
                    return self.not_served(at, "the gate is spoken to as it is, not over TLS");
                }
            }
        }
        if self.open[at].held.len() > HEAD_AT_MOST {
            return self.not_served(at, "the request is longer than the gate reads");
        }
        // Only a line that ended in what came makes more of a request whole,
        // or shows its first line for what it is.
        let line_ended = self.scratch[..read].contains(&b'\n');
        self.understand(at, line_ended)
    }

    /// The program's side said all it has. From its request on, that is no
    /// giving up: a program may say all it has and wait for the answer.
    /// What it said is carried, the other side is told when it was all
    /// carried, and what comes is still said to it. While the cell is being
    /// ended, none of that is waited for: the connection is cut with it.
    fn cell_closed(&mut self, at: usize) -> io::Result<()> {
        if self.ending {
            return self.cut(at);
        }
        let connection = &mut self.open[at];
        connection.cell_done = true;
        match connection.step {
            // What waited for its hello to be whole never will be: it is
            // decided now.
            Step::Relaying if connection.hello.is_some() => self.write_remote(at),
            Step::Relaying | Step::Waiting | Step::Resolving | Step::Connecting => self.over(at),
            // It is told why, and does not read it: it is over.
            Step::Leaving => {
                connection.to_cell.clear();
                Ok(())
            }
            // Before the other side answered, a program that says no more is
            // one that gave up: nothing more is done for it.
            _ => {
                stop_working(connection, &mut self.dying);
                connection.end.get_or_insert(End::Done);
                connection.to_cell.clear();
                Ok(())
            }
        }
    }

    /// The program's side is gone for good, by a reset: nothing more can be
    /// said to it, so nothing more is done.
    fn cell_gone(&mut self, at: usize) -> io::Result<()> {
        if self.ending {
            return self.cut(at);
        }
        let connection = &mut self.open[at];
        stop_working(connection, &mut self.dying);
        connection.remote = None;
        connection.to_remote.clear();
        connection.to_cell.clear();
        connection.end.get_or_insert(End::Done);
        Ok(())
    }

    /// Read what came of the request so far.
    fn understand(&mut self, at: usize, line_ended: bool) -> io::Result<()> {
        if self.open[at].step == Step::Reading {
            if self.open[at].held.first() == Some(&5) {
                return match socks_greeting(&self.open[at].held) {
                    Reading::More => Ok(()),
                    Reading::Not(why) => self.not_served(at, why),
                    Reading::Whole((), took) => {
                        let now = now();
                        let connection = &mut self.open[at];
                        connection.held.drain(..took);
                        connection.step = Step::SocksAsk;
                        connection.began = now;
                        connection.deadline = now + LIMIT;
                        // No way of identifying itself is asked for.
                        connection.to_cell.extend([5, 0]);
                        self.write_cell(at)?;
                        // Its request may have come with the greeting.
                        if self.open[at].end.is_some() || self.open[at].held.is_empty() {
                            return Ok(());
                        }
                        return self.sock_request(at);
                    }
                };
            }
            // A line that is empty before a request is passed over, as a
            // server passes over it (RFC 9112, section 2.2).
            while matches!(self.open[at].held.as_slice(), [b'\r', b'\n', ..]) {
                let empty = if self.open[at].held[0] == b'\r' { 2 } else { 1 };
                self.open[at].held.drain(..empty);
            }
            // A head is looked at again once a line of it ended: a first
            // line is judged as soon as it is whole, and nothing else of it
            // can be.
            if self.open[at].held.is_empty() || !line_ended {
                return Ok(());
            }
            let head = http_head(&self.open[at].held);
            return match head {
                Reading::More => Ok(()),
                Reading::Not(why) => self.not_served(at, why),
                Reading::Whole(http, took) => {
                    // What the program said after what was read of its
                    // request goes on before anything it says from now on.
                    let rest = self.open[at].held.split_off(took);
                    self.open[at].held.clear();
                    match http {
                        Http::Connect(asked) => self.asked(at, asked, rest),
                        Http::Forward(Request {
                            asked,
                            head,
                            body,
                            upgrade,
                        }) => {
                            self.open[at].tunnel_after_body = upgrade;
                            self.open[at].requests = 1;
                            self.open[at].leg = Some(match body {
                                Body::Of(0) => self.after_body(at),
                                Body::Of(length) => Leg::Body(length),
                                Body::Chunked => Leg::Size,
                            });
                            self.asked(at, asked, head)?;
                            if rest.is_empty() || self.open[at].end.is_some() {
                                return Ok(());
                            }
                            // What came after the head is a body, or the
                            // request after: it is read as that.
                            self.scratch[..rest.len()].copy_from_slice(&rest);
                            self.carry(at, rest.len())
                        }
                    }
                }
            };
        }
        self.sock_request(at)
    }

    /// Read the request over the protocol named after socks, once greeted.
    fn sock_request(&mut self, at: usize) -> io::Result<()> {
        match socks_request(&self.open[at].held) {
            Reading::More => Ok(()),
            Reading::Not(why) => self.not_served(at, why),
            Reading::Whole(asked, took) => {
                let rest = self.open[at].held.split_off(took);
                self.open[at].held.clear();
                self.asked(at, asked, rest)
            }
        }
    }

    /// What came is not something the gate serves. A program of the protocol
    /// named after socks is told nothing before it asked whole: it reads the
    /// end. A program of the web is told why, in the only form it reads.
    fn not_served(&mut self, at: usize, why: &'static str) -> io::Result<()> {
        // A command, or a kind of address, that the protocol has and the
        // gate does not speak is said so in its own words: the program then
        // knows that nothing is coming, and why.
        let outcome = match why {
            NO_COMMAND_SAID => Outcome::NoCommand,
            NO_ADDRESS_KIND_SAID => Outcome::NoAddressKind,
            _ => Outcome::NotServed,
        };
        self.say(at, End::Refused(why.to_string()), outcome)
    }

    /// A rule of the gate does not allow what was asked.
    fn refuse(&mut self, at: usize, why: String) -> io::Result<()> {
        self.say(at, End::Refused(why), Outcome::ByRule)
    }

    /// What was allowed did not come to anything.
    fn fail(&mut self, at: usize, why: String) -> io::Result<()> {
        self.fail_as(at, why, NOT_REACHED)
    }

    /// The same, with how the protocol named after socks says what did.
    fn fail_as(&mut self, at: usize, why: String, code: u8) -> io::Result<()> {
        self.say(at, End::Failed(why), Outcome::NotReached(code))
    }

    /// End a connection with `end`, answered as `outcome` says: the program
    /// is told why as its protocol takes it where it asked for something,
    /// and the launcher's caller is told on the error stream.
    fn say(&mut self, at: usize, end: End, outcome: Outcome) -> io::Result<()> {
        let (via, said, answered) = {
            let connection = &mut self.open[at];
            let now = now();
            connection.held.clear();
            connection.step = Step::Leaving;
            connection.began = now;
            connection.deadline = now + TO_SAY;
            // A connection on its way is let go of with the request: none is
            // made of a request that was refused.
            connection.connecting = None;
            // How it asked, where it asked; how it spoke, where it did not
            // get that far.
            let via = connection
                .asked
                .as_ref()
                .map(|asked| asked.via)
                .or(connection.via)
                .unwrap_or(Via::Http);
            let said = connection
                .asked
                .as_ref()
                .map_or_else(String::new, Asked::said);
            // Nothing of the protocol named after socks is said before the
            // program asked whole, but that a command or a kind of address is
            // not served, which needs no address; of the web, something
            // always is.
            let answered = match via {
                Via::Socks => {
                    connection.asked.is_some()
                        || matches!(outcome, Outcome::NoCommand | Outcome::NoAddressKind)
                }
                Via::Connect | Via::Http => true,
            };
            if answered {
                let why = end.why().unwrap_or_default();
                connection.to_cell.extend(answer(via, outcome, &why));
            }
            // A connection carried as it is is over where the gate refuses
            // on it: the other side is let go of, and nothing more goes to it.
            if connection.leg.is_some() {
                connection.remote = None;
                connection.to_remote.clear();
                connection.remote_done = true;
                connection.told_remote = true;
            }
            connection.end = Some(end.clone());
            (via, said, answered)
        };
        self.note(via, &said, &end);
        if answered {
            self.write_cell(at)?;
        }
        Ok(())
    }

    /// Say it on the launcher's error stream, at the most [`SAID_AT_MOST`]
    /// times: a cell cannot make the launcher say without end.
    fn note(&mut self, via: Via, said: &str, end: &End) {
        let what = match end {
            End::Refused(_) => "refused",
            End::Failed(_) => "could not reach",
            End::Done | End::Cut | End::Moved => return,
        };
        if self.said >= SAID_AT_MOST {
            if !self.no_more_said {
                self.no_more_said = true;
                eprintln!(
                    "rsandbox: the gate refused, or could not reach, more than {SAID_AT_MOST} \
                     times, and no more is said here. A record of the cell keeps every one \
                     (--record)"
                );
            }
            return;
        }
        self.said += 1;
        let why = end.why().unwrap_or_default();
        let line = if said.is_empty() {
            format!(
                "rsandbox: the gate {what} a request of the cell over {}: {why}",
                via.said()
            )
        } else {
            format!(
                "rsandbox: the gate {what} '{said}' over {}: {why}",
                via.said()
            )
        };
        eprintln!("{line}");
    }

    /// The program asked for `asked`. What it said after its request,
    /// `first`, goes to the other side before anything it says from now on.
    fn asked(&mut self, at: usize, asked: Asked, first: Vec<u8>) -> io::Result<()> {
        {
            let connection = &mut self.open[at];
            let now = now();
            connection.asked = Some(asked.clone());
            connection.to_remote.extend(first.iter().copied());
            connection.held.clear();
            connection.began = now;
            connection.deadline = now + LIMIT;
        }
        // An address asked for by itself needs a rule for its range: a name
        // is no substitute for it. A name is looked at before it is looked
        // up: the host's resolver is never asked about one that no rule names.
        if let Err(why) = self.allows(&asked) {
            return self.refuse(at, why);
        }
        match &asked.place {
            Place::Name(name) => match self.remembered(name.text()) {
                Some(found) => self.addresses_found(at, found),
                None => {
                    self.open[at].step = Step::Waiting;
                    Ok(())
                }
            },
            Place::Address(address) => {
                let address = flattened(*address);
                self.connect(at, VecDeque::from([SocketAddr::new(address, asked.port)]))
            }
        }
    }

    /// What `name` resolved to lately, where that is lately enough.
    fn remembered(&self, name: &str) -> Option<Result<Vec<IpAddr>, String>> {
        self.remembered.get(name).and_then(|(found, at)| {
            // A name that was resolved is not asked for again for longer than
            // one that was not: the failure may have been a moment's.
            let window = if found.is_ok() {
                REMEMBERED
            } else {
                REMEMBERED_FAILURE
            };
            (now().saturating_sub(*at) < window).then(|| found.clone())
        })
    }
}

/// What the resolver said: one address a line; or, where the name could not
/// be resolved, why, after a `!` on the first line.
fn resolution(said: &str) -> Result<Vec<IpAddr>, String> {
    let mut lines = said
        .lines()
        .map(str::trim_end)
        .filter(|line| !line.is_empty());
    let Some(first) = lines.next() else {
        return Err(String::from("the resolver said nothing"));
    };
    if let Some(why) = first.strip_prefix('!') {
        return Err(why.to_string());
    }
    // Nothing else is taken for an answer: a line that is not an address
    // makes the whole of it no answer.
    std::iter::once(first)
        .chain(lines)
        .map(|line| {
            line.parse::<IpAddr>()
                .map_err(|_| String::from("the resolver said something that is not an address"))
        })
        .collect()
}

impl Gate {
    /// Start the program that resolves the name a connection waits for.
    fn start_resolving(&mut self, at: usize) -> io::Result<()> {
        let name = match &self.open[at].asked {
            Some(Asked {
                place: Place::Name(name),
                ..
            }) => name.text().to_string(),
            _ => return Ok(()),
        };
        let program = std::env::current_exe().map_err(|error| {
            io::Error::other(format!(
                "cannot find the launcher's own program to resolve with: {error}"
            ))
        })?;
        let mut command = Command::new(program);
        command
            .arg(RESOLVE)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        sys::ends_with_this_thread(&mut command)?;
        let mut child = command.spawn().map_err(|error| {
            io::Error::other(format!("cannot start a program to resolve with: {error}"))
        })?;
        let mut stdin = child.stdin.take().ok_or_else(|| {
            io::Error::other("the program that resolves was started with nothing to read")
        })?;
        // The name is short, and the pipe takes it whole.
        stdin.write_all(name.as_bytes())?;
        stdin.write_all(b"\n")?;
        drop(stdin);
        // Read only where a wait says there is something: the launcher is
        // its only reader, and a pipe gives what it holds at once.
        let said: std::fs::File = OwnedFd::from(child.stdout.take().ok_or_else(|| {
            io::Error::other("the program that resolves was started with nothing to say")
        })?)
        .into();
        let now = now();
        let connection = &mut self.open[at];
        connection.resolver = Some((child, said));
        connection.step = Step::Resolving;
        connection.began = now;
        connection.deadline = now + LIMIT;
        Ok(())
    }

    /// The resolver wrote something. It is read until it ends.
    fn resolved(&mut self, at: usize) -> io::Result<()> {
        let (ended, too_much) = {
            let Connection { resolver, held, .. } = &mut self.open[at];
            let Some((_, said)) = resolver else {
                return Ok(());
            };
            let mut buffer = [0u8; 1024];
            let mut ended = false;
            let mut too_much = false;
            while !ended && !too_much {
                match said.read(&mut buffer) {
                    Ok(0) => ended = true,
                    Ok(read) => {
                        if held.len() + read > SAID_BY_THE_RESOLVER {
                            too_much = true;
                        } else {
                            held.extend_from_slice(&buffer[..read]);
                        }
                    }
                    // It has not said all yet: the next wait says when.
                    Err(error) if error.kind() == io::ErrorKind::WouldBlock => break,
                    Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                    Err(_) => ended = true,
                }
            }
            (ended, too_much)
        };
        let name = match &self.open[at].asked {
            Some(Asked {
                place: Place::Name(name),
                ..
            }) => name.text().to_string(),
            _ => String::new(),
        };
        if too_much {
            stop_working(&mut self.open[at], &mut self.dying);
            return self.fail(
                at,
                format!("what the resolver of '{name}' said is more than the gate reads"),
            );
        }
        if !ended {
            return Ok(());
        }
        // It ended: it is waited for without standing still for it.
        if let Some((child, _)) = self.open[at].resolver.take() {
            self.dying.push(child);
        }
        let said = std::mem::take(&mut self.open[at].held);
        let found = resolution(&String::from_utf8_lossy(&said));
        self.remember(name, found.clone());
        self.addresses_found(at, found)
    }

    /// Keep what a name resolved to, for as long as it is not resolved again.
    fn remember(&mut self, name: String, found: Result<Vec<IpAddr>, String>) {
        if self.remembered.len() >= NAMES_KEPT {
            self.remembered.clear();
        }
        self.remembered.insert(name, (found, now()));
    }

    /// The name a connection asked for resolved to `found`. What it resolved
    /// to is looked at before anything is connected: reached only where it is
    /// on the public internet, or its range is granted too.
    fn addresses_found(&mut self, at: usize, found: Result<Vec<IpAddr>, String>) -> io::Result<()> {
        let Some(asked) = self.open[at].asked.clone() else {
            return Ok(());
        };
        let found = match found {
            Ok(found) => found,
            Err(why) => return self.fail(at, format!("the name was not resolved: {why}")),
        };
        // The name took its time to be resolved: what it is held to is asked
        // again, for the engagement may have ended since.
        if let Err(why) = self.allows(&asked) {
            return self.refuse(at, why);
        }
        let mut rest = VecDeque::new();
        // Whether a rule took an address that the engagement did not.
        let mut unknown = false;
        for address in found {
            let to = SocketAddr::new(flattened(address), asked.port);
            if rest.len() == ADDRESSES_AT_MOST {
                break;
            }
            if !self.rules.takes_resolved(to.ip(), asked.port) || rest.contains(&to) {
                continue;
            }
            match (&self.engagement, &asked.place) {
                (Some(engagement), Place::Name(name))
                    if !engagement.takes(name, to.ip(), asked.port) =>
                {
                    unknown = true;
                }
                _ => rest.push_back(to),
            }
        }
        if rest.is_empty() && unknown {
            return self.refuse(
                at,
                String::from(
                    "the engagement does not know what the name resolves to now: the address is \
                     neither pinned for it nor in scope, or it is out of scope",
                ),
            );
        }
        if rest.is_empty() {
            return self.refuse(
                at,
                String::from(
                    "what the name resolves to is not on the public internet, and no rule of \
                     the gate grants its range",
                ),
            );
        }
        self.connect(at, rest)
    }

    /// Connect to the first of `addresses`, and go on to the next where that
    /// does not come to anything.
    fn connect(&mut self, at: usize, mut rest: VecDeque<SocketAddr>) -> io::Result<()> {
        let now = now();
        if self.open[at].first_try == 0 {
            self.open[at].first_try = now;
        }
        let mut last = None;
        while let Some(address) = rest.pop_front() {
            match sys::gate::start_connection(address) {
                Ok(socket) => {
                    // An address that is not the last gets a moment of the
                    // time there is, so that the ones after it get theirs;
                    // all of them together get the limit once.
                    let moment = if rest.is_empty() { LIMIT } else { TRY };
                    let connection = &mut self.open[at];
                    connection.connecting = Some(socket);
                    connection.rest = rest;
                    connection.step = Step::Connecting;
                    connection.began = now;
                    connection.reached = Some(address);
                    connection.deadline = (now + moment).min(connection.first_try + LIMIT);
                    return Ok(());
                }
                Err(error) => last = Some((address, error)),
            }
        }
        self.open[at].reached = None;
        let why = match last {
            Some((address, error)) => format!("cannot connect to {address}: {error}"),
            None => String::from("nothing is left to connect to"),
        };
        self.fail(at, why)
    }
}

impl Gate {
    /// The connection on its way can be written to: it is made, or it is
    /// known not to be.
    fn connected(&mut self, at: usize) -> io::Result<()> {
        let made = {
            let Some(socket) = &self.open[at].connecting else {
                return Ok(());
            };
            sys::gate::why_not_connected(socket)?
        };
        match made {
            Some(error) => self.not_made(at, &error),
            None => self.relay(at),
        }
    }

    /// The connection on its way was made: carry from now on.
    fn relay(&mut self, at: usize) -> io::Result<()> {
        let Some(socket) = self.open[at].connecting.take() else {
            return Ok(());
        };
        let remote = TcpStream::from(socket);
        remote.set_nonblocking(true)?;
        // The same on the other side.
        let _ = remote.set_nodelay(true);
        {
            let connection = &mut self.open[at];
            connection.remote = Some(remote);
            connection.step = Step::Relaying;
            connection.deadline = u64::MAX;
            // A tunnel to a name: what goes through it first is looked at.
            if connection.leg.is_none() {
                if let Some(Asked {
                    via: Via::Connect | Via::Socks,
                    place: Place::Name(name),
                    ..
                }) = &connection.asked
                {
                    connection.hello = Some(name.clone());
                }
            }
            // The answer, as the protocol takes it. A request of the web in
            // absolute form is answered by the other side: the gate says
            // nothing of its own there.
            if let Some(asked) = &connection.asked {
                match asked.via {
                    Via::Socks => {
                        connection
                            .to_cell
                            .extend(socks_answer(MADE, connection.reached));
                    }
                    Via::Connect => {
                        connection
                            .to_cell
                            .extend(b"HTTP/1.1 200 Connection established\r\n\r\n");
                    }
                    Via::Http => {}
                }
            }
        }
        self.write_cell(at)?;
        self.write_remote(at)?;
        self.rearm(at);
        Ok(())
    }

    /// The connection on its way was not made. The next address is tried
    /// where there is one, and time; where none is left, it is said as that
    /// protocol says what did.
    fn not_made(&mut self, at: usize, error: &io::Error) -> io::Result<()> {
        let tried = self.open[at].reached.take();
        self.open[at].connecting = None;
        let rest = std::mem::take(&mut self.open[at].rest);
        let Some(tried) = tried else {
            return self.fail_as(at, error.to_string(), code_of(error));
        };
        if rest.is_empty() || now() >= self.open[at].first_try + LIMIT {
            return self.fail_as(
                at,
                format!("{tried} did not answer: {error}"),
                code_of(error),
            );
        }
        self.connect(at, rest)
    }

    /// What the connection was doing ran out of time.
    fn ran_out(&mut self, at: usize) -> io::Result<()> {
        let seconds = LIMIT / 1_000_000_000;
        match self.open[at].step {
            // An answer that is not read is not waited for.
            Step::Leaving => {
                self.open[at].to_cell.clear();
                Ok(())
            }
            // A request waited for the connection to be moved to another
            // place, and the other side ended meanwhile: the time the program
            // was given to close its side ran out. The request is not made.
            Step::Relaying if self.open[at].moving.is_some() => {
                let Some(Request { asked, .. }) = self.open[at].moving.take() else {
                    return Ok(());
                };
                self.not_moved(at, asked, ENDED_BEFORE_THE_MOVE)
            }
            // A connection is open for as long as both sides keep it. This one
            // is over where the other side went and the program was told: it
            // does not close its side, and is not kept any longer.
            Step::Relaying if self.open[at].text.is_empty() => {
                self.open[at].end.get_or_insert(End::Done);
                Ok(())
            }
            // A request begun on a connection kept alive has the time a first
            // one has to be whole.
            Step::Relaying => self.say(
                at,
                End::Refused(format!(
                    "the request was not whole {seconds} seconds after the program \
                     started it"
                )),
                Outcome::NotServed,
            ),
            Step::Reading | Step::SocksAsk => {
                if self.open[at].held.is_empty() {
                    // It said nothing at all: there is nothing to keep.
                    self.open[at].end = Some(End::Done);
                    Ok(())
                } else {
                    self.say(
                        at,
                        End::Refused(format!(
                            "the request was not whole {seconds} seconds after the program \
                             started it"
                        )),
                        Outcome::NotServed,
                    )
                }
            }
            Step::Waiting => self.fail(
                at,
                format!(
                    "no program was to spare to resolve the name in {seconds} seconds: a cell \
                     may have {RESOLVING_AT_ONCE} names resolved at once"
                ),
            ),
            Step::Resolving => {
                stop_working(&mut self.open[at], &mut self.dying);
                self.fail(
                    at,
                    format!("the name was not resolved in {seconds} seconds"),
                )
            }
            Step::Connecting => self.not_made(
                at,
                &io::Error::new(io::ErrorKind::TimedOut, "the time to connect ran out"),
            ),
        }
    }
}

impl Gate {
    /// Write what waits for the program to its side.
    fn write_cell(&mut self, at: usize) -> io::Result<()> {
        let went = {
            let connection = &mut self.open[at];
            give(&mut connection.cell, &mut connection.to_cell)
        };
        if went {
            self.over(at)
        } else {
            self.cell_gone(at)
        }
    }

    /// Read what the other side has to say.
    fn read_remote(&mut self, at: usize) -> io::Result<()> {
        let came = {
            let connection = &mut self.open[at];
            let Some(remote) = &mut connection.remote else {
                return Ok(());
            };
            let room = CHUNK - connection.to_cell.len();
            read_from(remote, room, &mut self.scratch)
        };
        let read = match came {
            Ok(0) => return Ok(()),
            Ok(read) => read,
            Err(Came::Closed) => {
                self.open[at].remote_done = true;
                0
            }
            Err(Came::Gone) => return self.remote_gone(at),
        };
        {
            let connection = &mut self.open[at];
            connection.to_cell.extend(&self.scratch[..read]);
            connection.received += read as u64;
        }
        self.answered(at, read)?;
        self.write_cell(at)
    }

    /// Write what waits for the other side to it.
    fn write_remote(&mut self, at: usize) -> io::Result<()> {
        if self.open[at].hello.is_some() && !self.hello_shown(at)? {
            return Ok(());
        }
        let went = {
            let connection = &mut self.open[at];
            match &mut connection.remote {
                Some(remote) => {
                    let waiting = connection.to_remote.len();
                    let went = give(remote, &mut connection.to_remote);
                    // What is counted as sent is what the other side was given.
                    connection.sent += (waiting - connection.to_remote.len()) as u64;
                    went
                }
                // There is no other side any more: what the program says
                // from here is carried nowhere.
                None => {
                    connection.to_remote.clear();
                    true
                }
            }
        };
        if went {
            self.over(at)?;
        } else {
            self.remote_gone(at)?;
        }
        // A connection that goes to another place now can, once all was given.
        self.given(at)
    }

    /// Whether what the program said first in a tunnel to a name may go to
    /// the other side: it is not TLS, or its hello names the server the
    /// tunnel was opened to. `false` while the hello is not whole, and where
    /// the tunnel was refused for it.
    fn hello_shown(&mut self, at: usize) -> io::Result<bool> {
        let connection = &mut self.open[at];
        let Some(name) = connection.hello.clone() else {
            return Ok(true);
        };
        let shown = crate::tls::hello(connection.to_remote.make_contiguous());
        let full = connection.to_remote.len() >= crate::tls::HELLO_AT_MOST;
        let why = match shown {
            crate::tls::Hello::NotTls => None,
            crate::tls::Hello::Named(named) if named == name.text() => {
                connection.tls = Some(named);
                None
            }
            crate::tls::Hello::Named(named) => {
                connection.tls = Some(named.clone());
                Some(format!(
                    "the TLS hello names {named}, not {}, the name the tunnel was opened to",
                    name.text()
                ))
            }
            crate::tls::Hello::Unnamed => Some(format!(
                "the TLS hello names no server; a tunnel to {} must name it",
                name.text()
            )),
            crate::tls::Hello::Broken(why) => Some(why.to_string()),
            // A program that said nothing and is done spoke no TLS.
            crate::tls::Hello::More if connection.cell_done && connection.to_remote.is_empty() => {
                None
            }
            crate::tls::Hello::More if connection.cell_done => {
                Some("the program ended before its TLS hello was whole".to_string())
            }
            crate::tls::Hello::More if full => {
                Some("the TLS hello is longer than the gate reads".to_string())
            }
            crate::tls::Hello::More => return Ok(false),
        };
        connection.hello = None;
        match why {
            None => Ok(true),
            Some(why) => {
                self.refuse_in_tunnel(at, why);
                Ok(false)
            }
        }
    }

    /// Refuse a tunnel that was opened already, for what went into it.
    /// Nothing of it reached the other side, which is let go of; the
    /// program's protocol has no answer after a tunnel was made, so its side
    /// is closed, and the line says why.
    fn refuse_in_tunnel(&mut self, at: usize, why: String) {
        let end = End::Refused(why);
        let (via, said) = {
            let connection = &mut self.open[at];
            connection.remote = None;
            connection.to_remote.clear();
            connection.to_cell.clear();
            connection.remote_done = true;
            connection.told_remote = true;
            connection.cell_done = true;
            connection.told_cell = true;
            let _ = connection.cell.shutdown(Shutdown::Both);
            connection.step = Step::Leaving;
            connection.end = Some(end.clone());
            let via = connection
                .asked
                .as_ref()
                .map_or(Via::Connect, |asked| asked.via);
            let said = connection
                .asked
                .as_ref()
                .map_or_else(String::new, Asked::said);
            (via, said)
        };
        self.note(via, &said, &end);
    }

    /// The other side is gone for good, by a reset: what came from it is
    /// still said to the program, and nothing more goes to it.
    fn remote_gone(&mut self, at: usize) -> io::Result<()> {
        let connection = &mut self.open[at];
        connection.remote = None;
        connection.remote_done = true;
        connection.told_remote = true;
        connection.to_remote.clear();
        self.over(at)?;
        self.given(at)
    }

    /// All that waited for the other side was given to it: a connection that
    /// goes to another place now can, and what waited for that is carried on.
    fn given(&mut self, at: usize) -> io::Result<()> {
        if self.open[at].moving.is_some() && self.open[at].to_remote.is_empty() {
            return self.do_move(at);
        }
        self.carry_after(at)
    }

    /// Tell each side that nothing more comes where that is so, and end the
    /// connection where both were told.
    fn over(&mut self, at: usize) -> io::Result<()> {
        let ended = {
            let connection = &mut self.open[at];
            // Where there is no other side yet, it is told once there is one.
            if let Some(remote) = &mut connection.remote {
                if connection.cell_done
                    && connection.to_remote.is_empty()
                    && !connection.told_remote
                {
                    let _ = remote.shutdown(Shutdown::Write);
                    connection.told_remote = true;
                }
            }
            if connection.remote_done && connection.to_cell.is_empty() && !connection.told_cell {
                let _ = connection.cell.shutdown(Shutdown::Write);
                connection.told_cell = true;
                // The program has all it is getting. One that does not close
                // its side does not have the connection kept for good.
                connection.deadline = now() + LIMIT;
            }
            connection.told_remote && connection.told_cell
        };
        if ended {
            self.open[at].end.get_or_insert(End::Done);
        }
        Ok(())
    }

    /// Let go of what is over.
    fn sweep(&mut self) -> io::Result<()> {
        let mut at = 0;
        while at < self.open.len() {
            if self.open[at].is_over() {
                let connection = self.open.swap_remove(at);
                // A place is free, and a descriptor with it.
                self.out_of_descriptors = false;
                self.tally(connection)?;
            } else {
                at += 1;
            }
        }
        Ok(())
    }

    /// Whether a rule of the gate names what was asked for, the name or the
    /// range of the address, and the engagement holds it where there is one:
    /// `Err` says why not.
    fn allows(&self, asked: &Asked) -> Result<(), String> {
        let named = match &asked.place {
            Place::Name(name) => self.rules.reaches_name(name, asked.port),
            Place::Address(address) => self.rules.names_address(*address, asked.port),
        };
        if !named {
            return Err(format!("no rule of the gate names {}", asked.said()));
        }
        match &self.engagement {
            Some(engagement) => engagement.allows(&asked.place, asked.port),
            None => Ok(()),
        }
    }

    /// Where the gate is on a connection carried as it is once the body of
    /// the request on it went: waiting for the first line of the answer,
    /// where the request asked to upgrade the connection; at the start of the
    /// request after otherwise.
    fn after_body(&self, at: usize) -> Leg {
        if self.open[at].tunnel_after_body {
            Leg::Answer
        } else {
            Leg::Head
        }
    }

    /// What came from the other side begins the answer to a request that
    /// asked to upgrade the connection: its first line says whether the
    /// connection is a tunnel from here (101), or goes on being read request
    /// by request. What the program said meanwhile is carried on after.
    fn answered(&mut self, at: usize, read: usize) -> io::Result<()> {
        if self.open[at].leg != Some(Leg::Answer) {
            return Ok(());
        }
        let whole = {
            let connection = &mut self.open[at];
            if !connection.answer.contains(&b'\n') {
                let room = (HEAD_AT_MOST + 1).saturating_sub(connection.answer.len());
                connection.answer.extend(&self.scratch[..room.min(read)]);
            }
            if connection.answer.contains(&b'\n') {
                true
            } else if connection.answer.len() > HEAD_AT_MOST {
                false
            } else {
                return Ok(());
            }
        };
        let line = std::mem::take(&mut self.open[at].answer);
        if !whole {
            return self.say(
                at,
                End::Failed(String::from(ANSWER_NOT_AS_WRITTEN)),
                Outcome::NotReached(NOT_SERVED),
            );
        }
        self.open[at].leg = Some(if switched(&line) {
            Leg::Tunnel
        } else {
            Leg::Head
        });
        self.rearm(at);
        self.given(at)
    }

    /// Carry what the program said on a connection of the web that is
    /// carried as it is, request by request. A head is judged as the first
    /// was, and goes on with its address taken out. A body goes on as it
    /// came, for as long as its head said, and nothing in it is taken for a
    /// request. Where the body ends, the next request begins. The `read`
    /// bytes of the scratch buffer are what came.
    ///
    /// What is carried from within is not carried again from without while
    /// it is: the order of what the program said is kept.
    fn carry(&mut self, at: usize, read: usize) -> io::Result<()> {
        let was = std::mem::replace(&mut self.carrying, true);
        let came = self.carry_came(at, read);
        self.carrying = was;
        came?;
        if was {
            return Ok(());
        }
        self.carry_after(at)
    }

    /// Carry what came, until a request waits to move the connection to
    /// another place: the rest of what came waits with it, and nothing in it
    /// is read as a request.
    fn carry_came(&mut self, at: usize, read: usize) -> io::Result<()> {
        let mut from = 0;
        let came = loop {
            if self.open[at].moving.is_some() || self.open[at].leg == Some(Leg::Answer) {
                let mut rest = self.scratch[from..read].to_vec();
                // What came now goes before what waited already.
                rest.append(&mut self.open[at].after);
                self.open[at].after = rest;
                break Ok(());
            }
            let leg = self.open[at].leg;
            match leg {
                // A tunnel: as after `CONNECT`, or where the other side said
                // 101 to a request that asked for it. Nothing more is read.
                Some(Leg::Tunnel) | None => {
                    let connection = &mut self.open[at];
                    connection.to_remote.extend(&self.scratch[from..read]);
                    break Ok(());
                }
                // Waited for at the top of the loop: it does not come here.
                Some(Leg::Answer) => break Ok(()),
                // A body, or the data of a chunk: as long as was said, as it came.
                Some(Leg::Body(left)) | Some(Leg::Data(left)) => {
                    let taken = (read - from).min(usize::try_from(left).unwrap_or(usize::MAX));
                    let left = left - taken as u64;
                    let next = match (leg, left) {
                        (_, left) if left > 0 => Some(match leg {
                            Some(Leg::Body(_)) => Leg::Body(left),
                            _ => Leg::Data(left),
                        }),
                        (Some(Leg::Body(_)), _) => Some(self.after_body(at)),
                        _ => Some(Leg::After(0)),
                    };
                    let connection = &mut self.open[at];
                    connection
                        .to_remote
                        .extend(&self.scratch[from..from + taken]);
                    connection.leg = next;
                    from += taken;
                    if from == read {
                        break Ok(());
                    }
                }
                // The end of the line after the data of a chunk: a carriage
                // return, then a line feed.
                Some(Leg::After(seen)) => {
                    if from == read {
                        break Ok(());
                    }
                    let byte = self.scratch[from];
                    if byte != if seen == 0 { b'\r' } else { b'\n' } {
                        break Err(BODY_NOT_AS_WRITTEN);
                    }
                    let connection = &mut self.open[at];
                    connection.to_remote.push_back(byte);
                    connection.leg = Some(if seen == 0 { Leg::After(1) } else { Leg::Size });
                    from += 1;
                }
                // A head, the line that says how long a chunk is, or the
                // lines after the last chunk: read until whole.
                Some(leg @ (Leg::Head | Leg::Size | Leg::Trailers)) => {
                    if self.open[at].text.is_empty() && from < read {
                        // What the program says now began now: the time it has
                        // is counted from here, and not from its last byte.
                        self.open[at].began = now();
                    }
                    if !self.take_text(at, leg, read, &mut from) {
                        break if self.open[at].text.len() > HEAD_AT_MOST {
                            Err(TOO_LONG)
                        } else {
                            Ok(())
                        };
                    }
                    let text = std::mem::take(&mut self.open[at].text);
                    match leg {
                        Leg::Size => {
                            let Some(size) = chunk_size(&text) else {
                                break Err(BODY_NOT_AS_WRITTEN);
                            };
                            let connection = &mut self.open[at];
                            connection.to_remote.extend(text);
                            connection.leg = Some(if size == 0 {
                                Leg::Trailers
                            } else {
                                Leg::Data(size)
                            });
                        }
                        Leg::Trailers => {
                            // The lines after the last chunk go on as they
                            // came: the other side has to end them where the
                            // gate does.
                            if !canonical(&text) {
                                break Err(BODY_NOT_AS_WRITTEN);
                            }
                            let connection = &mut self.open[at];
                            connection.to_remote.extend(text);
                            connection.leg = Some(Leg::Head);
                        }
                        _ => {
                            self.head_came(at, &text)?;
                            if self.open[at].end.is_some() {
                                break Ok(());
                            }
                        }
                    }
                }
            }
        };
        if let Err(why) = came {
            return self.say(at, End::Refused(why.to_string()), Outcome::NotServed);
        }
        self.rearm(at);
        if self.open[at].step == Step::Relaying {
            return self.write_remote(at);
        }
        Ok(())
    }

    /// Carry what waited for the connection to be moved, once it was: as
    /// much as the other side has room for, and the rest as it takes some.
    /// From within a carrying it is left to that, which goes on with it.
    fn carry_after(&mut self, at: usize) -> io::Result<()> {
        if self.carrying {
            return Ok(());
        }
        while !self.open[at].after.is_empty()
            && self.open[at].moving.is_none()
            && self.open[at].leg != Some(Leg::Answer)
            && self.open[at].end.is_none()
        {
            let room = CHUNK.saturating_sub(self.open[at].to_remote.len());
            if room == 0 {
                // Carried on once the other side took some.
                return Ok(());
            }
            let take = room.min(self.open[at].after.len());
            let piece = self.open[at].after.drain(..take).collect::<Vec<u8>>();
            self.scratch[..take].copy_from_slice(&piece);
            self.carry(at, take)?;
        }
        Ok(())
    }

    /// Take what came of a head, of the line that says how long a chunk is,
    /// or of the lines after the last chunk, until it is whole. Says whether
    /// it is. A line that is empty before a request is passed over, as a
    /// server passes over it.
    fn take_text(&mut self, at: usize, leg: Leg, read: usize, from: &mut usize) -> bool {
        while *from < read {
            let byte = self.scratch[*from];
            *from += 1;
            let connection = &mut self.open[at];
            connection.text.push(byte);
            let text = connection.text.as_slice();
            if leg == Leg::Head && text == b"\r\n" {
                connection.text.clear();
                continue;
            }
            // A line that came to its end written any other way than the
            // protocol writes it is whole too: it is refused as that.
            let whole = byte == b'\n'
                && (leg == Leg::Size
                    || text.ends_with(b"\r\n\r\n")
                    || (leg == Leg::Trailers && text == b"\r\n")
                    || !canonical(text));
            if whole {
                return true;
            }
        }
        false
    }

    /// A request after the first on a connection carried as it is came
    /// whole. It is judged as the first was.
    fn head_came(&mut self, at: usize, text: &[u8]) -> io::Result<()> {
        match http_head(text) {
            Reading::Whole(Http::Forward(request), _) => self.request(at, request),
            // A tunnel is made on a connection of its own.
            Reading::Whole(Http::Connect(_), _) => {
                let why = String::from(
                    "CONNECT is asked on a connection of its own, and not on one that is \
                     carried as it is",
                );
                self.say(at, End::Refused(why), Outcome::NotServed)
            }
            Reading::Not(why) => self.say(at, End::Refused(why.to_string()), Outcome::NotServed),
            // It ended with an empty line: it has a first line, and it is not one.
            Reading::More => {
                let why = String::from("the first line of a request is not written as one is");
                self.say(at, End::Refused(why), Outcome::NotServed)
            }
        }
    }

    /// A request after the first on a connection carried as it is. One for
    /// the place the connection goes to goes on; one for another place that
    /// a rule names moves the connection there.
    fn request(&mut self, at: usize, request: Request) -> io::Result<()> {
        let Request {
            asked,
            head,
            body,
            upgrade,
        } = request;
        if self.open[at].told_cell {
            // The other side ended, and the program was told so: nothing more
            // is asked on this connection.
            return self.not_moved(at, asked, CAME_AFTER_THE_END);
        }
        if let Err(why) = self.allows(&asked) {
            // The line of the place the connection went to is kept, and the
            // request refused has its own, as that of a connection that was
            // never made.
            self.let_go(at, End::Moved);
            self.open[at].asked = Some(asked);
            return self.refuse(at, why);
        }
        self.open[at].tunnel_after_body = upgrade;
        let leg = match body {
            Body::Of(0) => self.after_body(at),
            Body::Of(length) => Leg::Body(length),
            Body::Chunked => Leg::Size,
        };
        let same = self.open[at]
            .asked
            .as_ref()
            .is_some_and(|now| now.place == asked.place && now.port == asked.port);
        let relaying = self.open[at].step == Step::Relaying;
        if same {
            let connection = &mut self.open[at];
            connection.to_remote.extend(head);
            connection.requests += 1;
            connection.leg = Some(leg);
            // It is given to the other side as everything before it was.
            return if relaying {
                self.write_remote(at)
            } else {
                Ok(())
            };
        }
        // All that goes to the place the connection goes to now is given to
        // it first: then the connection is made to the other place. What the
        // program said after the head waits with the request until then.
        self.open[at].moving = Some(Request {
            asked,
            head,
            body,
            upgrade,
        });
        if relaying {
            self.write_remote(at)
        } else {
            Ok(())
        }
    }

    /// The gate lets go of the place a connection carried as it is goes to:
    /// its line is kept, ended as `end` says, and what comes of the request
    /// for the other place has a line of its own. `moved` where the program
    /// asked for another place; closed where the other side ended.
    fn let_go(&mut self, at: usize, end: End) {
        let line = Self::line_of(&self.open[at], &end);
        let told = self.open[at].is_told();
        let since = now();
        let connection = &mut self.open[at];
        connection.remote = None;
        connection.remote_done = false;
        connection.told_remote = false;
        connection.answer.clear();
        connection.asked = None;
        connection.reached = None;
        connection.rest.clear();
        connection.first_try = 0;
        connection.sent = 0;
        connection.received = 0;
        connection.since = since;
        connection.requests = 0;
        if told {
            self.add_up(&line);
        }
    }

    /// The connection goes to the place the program asked for now: a
    /// connection is made as for a first request, and what the program said
    /// after the head of the request goes on to that place.
    fn do_move(&mut self, at: usize) -> io::Result<()> {
        if !self.open[at].to_remote.is_empty() {
            return Ok(());
        }
        let Some(request) = self.open[at].moving.take() else {
            return Ok(());
        };
        // The other side ended while the request waited, and the program was
        // told so: nothing more is asked on this connection.
        if self.open[at].told_cell {
            return self.not_moved(at, request.asked, ENDED_BEFORE_THE_MOVE);
        }
        let Request {
            asked,
            head,
            body,
            upgrade,
        } = request;
        self.let_go(at, End::Moved);
        self.open[at].tunnel_after_body = upgrade;
        self.open[at].requests = 1;
        self.open[at].leg = Some(match body {
            Body::Of(0) => self.after_body(at),
            Body::Of(length) => Leg::Body(length),
            Body::Chunked => Leg::Size,
        });
        self.asked(at, asked, head)?;
        self.carry_after(at)
    }

    /// A request for another place is not made, because the other side ended
    /// the connection: the place the connection went to keeps its line, ended
    /// as it was, and the request has a line of its own, refused, under its
    /// own address. What waited to go after it goes with it.
    fn not_moved(&mut self, at: usize, asked: Asked, why: &'static str) -> io::Result<()> {
        self.let_go(at, End::Done);
        let connection = &mut self.open[at];
        connection.moving = None;
        connection.after.clear();
        connection.asked = Some(asked);
        self.refuse(at, String::from(why))
    }

    /// A request the program began on a connection carried as it is has the
    /// time a first one has to be whole. The rest of the time nothing is
    /// waited for on it, but what [`Gate::over`] set.
    fn rearm(&mut self, at: usize) {
        if self.open[at].step != Step::Relaying {
            return;
        }
        let connection = &mut self.open[at];
        if !connection.text.is_empty() {
            connection.deadline = connection.began + LIMIT;
        } else if !(connection.remote_done && connection.to_cell.is_empty() && connection.told_cell)
        {
            connection.deadline = u64::MAX;
        }
    }

    /// The line about a connection that ended as `end` says.
    fn line_of(connection: &Connection, end: &End) -> Ended {
        let name = match &connection.asked {
            Some(Asked {
                place: Place::Name(name),
                ..
            }) => Some(name.text().to_string()),
            _ => None,
        };
        Ended {
            via: connection
                .asked
                .as_ref()
                .map(|asked| asked.via)
                .or(connection.via)
                .unwrap_or(Via::Http),
            asked: connection.asked.as_ref().map(|asked| asked.said()),
            name,
            port: connection.asked.as_ref().map(|asked| asked.port),
            reached: connection.reached,
            ended: end.said(),
            why: end.why(),
            ms: now().saturating_sub(connection.since) / 1_000_000,
            sent: connection.sent,
            received: connection.received,
            requests: connection.requests,
            tls: connection.tls.clone(),
        }
    }

    /// Add a line up for the line about the cell, and keep it.
    fn add_up(&mut self, line: &Ended) {
        self.told.connections += 1;
        match line.ended {
            "refused" => self.told.refused += 1,
            "failed" => self.told.failed += 1,
            _ => {}
        }
        self.told.sent += line.sent;
        self.told.received += line.received;
        if self.broken.is_none() {
            if let Err(error) = (self.tell)(line) {
                self.break_off(format!(
                    "cannot keep the line of a connection the cell made: {error}"
                ));
            }
        }
    }

    /// Count a connection that ended, and keep its line where one is kept:
    /// the program asked for something, or the gate refused what it said.
    fn count(&mut self, connection: &Connection, end: End) {
        if connection.is_told() {
            let line = Self::line_of(connection, &end);
            self.add_up(&line);
        }
    }

    /// Count a connection that is over.
    fn tally(&mut self, mut connection: Connection) -> io::Result<()> {
        let end = connection.end.clone().unwrap_or(End::Done);
        self.count(&connection, end);
        stop_working(&mut connection, &mut self.dying);
        Ok(())
    }
}

/// The name of the program of the launcher's own that resolves one name.
pub const RESOLVE: &str = "__resolve";

/// How the launcher's error begins where the gate closed itself and the
/// cell was ended with it: the front-end says that as it is, and not as a
/// cell that could not be built.
pub const CLOSED_ITSELF: &str = "the gate of the cell closed itself";

/// Internal: `rsandbox __resolve`, the program the launcher starts to have
/// one name resolved. It reads the name on its input, one line, and writes
/// what the name resolves to on its output, one address a line; where the
/// name cannot be resolved, the first line says why, after a `!`. The exit is
/// 0 where something was resolved, 1 where the name was not, and 2 where
/// nothing could be read.
///
/// It runs as the launcher's own program, outside any cell: the system's
/// resolver is asked there, and it blocks there, while the launcher stays
/// free to pass a stop request on.
pub fn resolve() -> ExitCode {
    use std::io::{BufRead, StdoutLock, Write};
    let mut line = String::new();
    if !matches!(io::stdin().lock().read_line(&mut line), Ok(read) if read > 0) {
        return ExitCode::from(2);
    }
    let mut out = io::stdout().lock();
    let not_resolved = |out: &mut StdoutLock<'_>, why: &str| -> ExitCode {
        let _ = writeln!(out, "!{why}");
        ExitCode::from(1)
    };
    let name = match Name::parse(line.trim_end_matches(['\r', '\n'])) {
        Ok(name) => name,
        Err(why) => return not_resolved(&mut out, &why),
    };
    match addresses_of(&name) {
        Ok(found) => {
            for address in found {
                let _ = writeln!(out, "{address}");
            }
            ExitCode::SUCCESS
        }
        Err(why) => not_resolved(&mut out, &why),
    }
}

/// What `name` resolves to now, each address once and in the order the
/// system's resolver gives them. It blocks for as long as that takes.
pub(crate) fn addresses_of(name: &Name) -> Result<Vec<IpAddr>, String> {
    // Only the addresses: no port is looked up, so nothing but the name is
    // asked of the system's resolver.
    let found = (name.text(), 0u16)
        .to_socket_addrs()
        .map_err(|error| error.to_string())?;
    let mut addresses = Vec::new();
    for address in found {
        if !addresses.contains(&address.ip()) {
            addresses.push(address.ip());
        }
    }
    if addresses.is_empty() {
        return Err("the name resolved to nothing".to_string());
    }
    Ok(addresses)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    fn rule(text: &str) -> Rule {
        Rule::parse(text).unwrap()
    }

    fn rules(items: &[&str]) -> Rules {
        let mut rules = Rules::default();
        for item in items {
            rules.take(rule(item));
        }
        rules
    }

    fn name(text: &str) -> Name {
        Name::parse(text).unwrap()
    }

    fn address(text: &str) -> IpAddr {
        text.parse().unwrap()
    }

    fn asked(via: Via, place: Place, port: u16) -> Asked {
        Asked { via, place, port }
    }

    fn socks(place: Place, port: u16) -> Asked {
        asked(Via::Socks, place, port)
    }

    #[test]
    fn a_rule_is_read_as_it_is_spelled() {
        assert_eq!(
            rule("example.com"),
            Rule::Name {
                name: name("example.com"),
                ports: Ports::Web
            }
        );
        assert_eq!(
            rule("Example.COM."),
            Rule::Name {
                name: name("example.com"),
                ports: Ports::Web
            }
        );
        assert_eq!(
            rule("example.com:8443"),
            Rule::Name {
                name: name("example.com"),
                ports: Ports::One(8443)
            }
        );
        assert_eq!(
            rule("10.0.0.0/8:5432"),
            Rule::Net {
                address: address("10.0.0.0"),
                prefix: 8,
                ports: Ports::One(5432)
            }
        );
        assert_eq!(
            rule("1.2.3.4"),
            Rule::Net {
                address: address("1.2.3.4"),
                prefix: 32,
                ports: Ports::Web
            }
        );
        assert_eq!(
            rule("1.2.3.4/32:22"),
            Rule::Net {
                address: address("1.2.3.4"),
                prefix: 32,
                ports: Ports::One(22)
            }
        );
        assert_eq!(
            rule("0.0.0.0/0:53"),
            Rule::Net {
                address: address("0.0.0.0"),
                prefix: 0,
                ports: Ports::One(53)
            }
        );
        assert_eq!(
            rule("[::1]:8080"),
            Rule::Net {
                address: address("::1"),
                prefix: 128,
                ports: Ports::One(8080)
            }
        );
        assert_eq!(
            rule("[2001:db8::/32]"),
            Rule::Net {
                address: address("2001:db8::"),
                prefix: 32,
                ports: Ports::Web
            }
        );
        assert_eq!(
            rule("[2001:DB8::/32]:443"),
            Rule::Net {
                address: address("2001:db8::"),
                prefix: 32,
                ports: Ports::One(443)
            }
        );
        assert_eq!(
            rule("::1"),
            Rule::Net {
                address: address("::1"),
                prefix: 128,
                ports: Ports::Web
            }
        );
    }

    #[test]
    fn what_is_no_rule_says_so() {
        let not = [
            "",
            ":443",
            "example.com:",
            "example.com:0",
            "example.com:65536",
            "example.com:abc",
            "a:b:c",
            "10.0.0.0/33",
            "10.0.0.0/8/1",
            "[::1",
            "[::1]x",
            "[2001:db8::]/32",
            "[2001:db8::/129]",
            "[2001:db8::/1]:0",
            "2001:db8::/32",
            "[not-an-address]",
            "example.com/8",
            "*.example.com",
            "exam ple.com",
            "-a.com",
            "a-.com",
            ".example.com",
            "example..com",
            "user@example.com",
        ];
        for text in not {
            assert!(Rule::parse(text).is_err(), "'{text}' was read as a rule");
        }
    }

    #[test]
    fn a_rule_is_said_as_it_was_spelled() {
        let said = |text: &str| rule(text).said();
        assert_eq!(said("example.com"), "example.com");
        assert_eq!(said("Example.COM."), "example.com");
        assert_eq!(said("example.com:8443"), "example.com:8443");
        assert_eq!(said("10.0.0.0/8:5432"), "10.0.0.0/8:5432");
        assert_eq!(said("1.2.3.4"), "1.2.3.4");
        assert_eq!(said("1.2.3.4/32"), "1.2.3.4");
        assert_eq!(said("[::1]:8080"), "[::1]:8080");
        assert_eq!(said("[2001:db8::/32]"), "[2001:db8::/32]");
        assert_eq!(said("[2001:db8::/32]:443"), "[2001:db8::/32]:443");
        assert_eq!(said("[::1]:80"), "[::1]:80");
        assert_eq!(said("::1"), "[::1]");
        // An address with a full stop at the end is said without it.
        assert_eq!(said("127.0.0.0."), "127.0.0.0");
    }

    #[test]
    fn an_address_with_a_full_stop_at_its_end_is_that_address_wherever_it_is_read() {
        // Read as a name, such a rule was said as the address is, and read
        // back as another rule: the fuzzer found it.
        for text in ["127.0.0.0.", "10.0.0.0./8", "1.2.3.4.:443"] {
            let read = rule(text);
            assert!(matches!(read, Rule::Net { .. }), "{text} is {read:?}");
            assert_eq!(Rule::parse(&read.said()), Ok(read.clone()), "{text}");
        }
        assert_eq!(rule("127.0.0.0."), rule("127.0.0.0"));
        assert!(rules(&["127.0.0.1.:8000"]).reaches_loopback());
        assert_eq!(
            authority("127.0.0.1.:8080", 80),
            Ok((Place::Address(address("127.0.0.1")), 8080))
        );
        // A name with one is still that name.
        assert_eq!(rule("example.com."), rule("example.com"));
    }

    #[test]
    fn a_domain_covers_what_is_under_it_and_nothing_else() {
        let of = name("example.com");
        for under in ["example.com", "STATIC.Example.Com.", "a.b.example.com"] {
            assert!(of.covers(&name(under)), "{under}");
        }
        for beside in ["notexample.com", "example.company", "example.com.evil.net"] {
            assert!(!of.covers(&name(beside)), "{beside}");
        }
        let web = rules(&["example.com"]);
        assert!(web.reaches_name(&name("example.com"), 80));
        assert!(web.reaches_name(&name("example.com"), 443));
        assert!(!web.reaches_name(&name("example.com"), 8080));
        assert!(!web.reaches_name(&name("example.com"), 22));
        let one = rules(&["example.com:8443"]);
        assert!(one.reaches_name(&name("example.com"), 8443));
        assert!(!one.reaches_name(&name("example.com"), 443));
        assert!(!Rules::default().reaches_name(&of, 443));
    }

    #[test]
    fn a_rule_given_twice_is_kept_once() {
        assert_eq!(
            rules(&["example.com", "EXAMPLE.com.", "example.com:8443"]).said(),
            ["example.com", "example.com:8443"]
        );
    }

    #[test]
    fn an_address_asked_for_by_itself_needs_a_rule() {
        assert!(!Rules::default().names_address(address("8.8.8.8"), 443));
        assert!(!Rules::default().names_address(address("127.0.0.1"), 80));
        let some = rules(&["10.0.0.0/8:5432", "[::1]:8080", "1.2.3.4"]);
        assert!(some.names_address(address("10.1.2.3"), 5432));
        assert!(!some.names_address(address("10.1.2.3"), 80));
        assert!(!some.names_address(address("11.0.0.1"), 5432));
        assert!(some.names_address(address("::1"), 8080));
        assert!(!some.names_address(address("::1"), 80));
        assert!(some.names_address(address("1.2.3.4"), 80));
        assert!(some.names_address(address("1.2.3.4"), 443));
        assert!(!some.names_address(address("1.2.3.4"), 8080));
        assert!(!some.names_address(address("1.2.3.5"), 80));
        // The fourth version in the disguise of the sixth is the fourth.
        assert!(some.names_address(address("::ffff:10.1.2.3"), 5432));
        assert!(!some.names_address(address("::ffff:10.1.2.3"), 80));
        // A name is no substitute for an address.
        assert!(!rules(&["example.com"]).names_address(address("93.184.216.34"), 443));
        // Every port of a range with a prefix that is nothing.
        assert!(rules(&["0.0.0.0/0:53"]).names_address(address("8.8.8.8"), 53));
        assert!(!rules(&["0.0.0.0/0:53"]).names_address(address("8.8.8.8"), 54));
    }

    #[test]
    fn a_grant_of_the_sixth_version_holds_none_of_the_fourth_in_its_disguise() {
        // Every address of the sixth version, on the web's ports: those of
        // the sixth, the loopback among them, as asked.
        let six = rules(&["[::/0]"]);
        assert!(six.names_address(address("2606:4700:4700::1111"), 443));
        assert!(six.names_address(address("::1"), 80));
        // And not the fourth, however it is put in the sixth: the host's
        // loopback, its network and the metadata of its cloud are each
        // reached by a socket made to one of these. A rule of the fourth
        // version names them, or one written for the space that carries them.
        for disguised in [
            "::ffff:127.0.0.1",
            "::ffff:10.0.0.1",
            "::ffff:169.254.169.254",
            "64:ff9b::7f00:1",
            "64:ff9b::a9fe:a9fe",
        ] {
            assert!(!six.names_address(address(disguised), 80), "{disguised}");
            assert!(!six.takes_resolved(address(disguised), 80), "{disguised}");
        }
        // A public one is not named either; a name may still resolve to it.
        assert!(!six.names_address(address("::ffff:8.8.8.8"), 80));
        assert!(six.takes_resolved(address("::ffff:8.8.8.8"), 80));
        assert!(!rules(&["[::/1]:80"]).names_address(address("::ffff:127.0.0.1"), 80));
        assert!(!rules(&["[::/64]:80"]).names_address(address("::ffff:127.0.0.1"), 80));
        assert!(!rules(&["[64:ff9b::/32]"]).names_address(address("64:ff9b::a9fe:a9fe"), 80));
        // Written for the space that carries them, a rule names them there.
        let mapped = rules(&["[::ffff:10.0.0.0/104]:5432"]);
        assert!(mapped.names_address(address("::ffff:10.1.2.3"), 5432));
        assert!(!mapped.names_address(address("::ffff:11.1.2.3"), 5432));
        assert!(!mapped.names_address(address("64:ff9b::a01:203"), 5432));
        let translated = rules(&["[64:ff9b::/96]"]);
        assert!(translated.names_address(address("64:ff9b::808:808"), 443));
        assert!(!translated.names_address(address("::ffff:8.8.8.8"), 443));
        // And a rule of the fourth names each that carries an address of its own.
        let four = rules(&["127.0.0.1:8080"]);
        assert_eq!(address("::ffff:0:0"), IpAddr::V6(MAPPED.0));
        assert!(four.names_address(address("::ffff:127.0.0.1"), 8080));
        assert!(four.names_address(address("64:ff9b::7f00:1"), 8080));
        assert!(!four.names_address(address("::ffff:127.0.0.2"), 8080));
    }

    #[test]
    fn what_a_granted_name_resolves_to_is_taken_only_where_public_or_granted() {
        let none = Rules::default();
        assert!(none.takes_resolved(address("8.8.8.8"), 443));
        assert!(none.takes_resolved(address("2606:4700:4700::1111"), 443));
        for not in [
            "127.0.0.1",
            "10.0.0.1",
            "169.254.169.254",
            "::1",
            "fe80::1",
            "::ffff:127.0.0.1",
            "::ffff:10.0.0.1",
        ] {
            assert!(!none.takes_resolved(address(not), 443), "{not}");
        }
        let some = rules(&["127.0.0.0/8:8080"]);
        assert!(some.takes_resolved(address("127.0.0.1"), 8080));
        assert!(!some.takes_resolved(address("127.0.0.1"), 80));
        assert!(!some.takes_resolved(address("127.0.0.1"), 443));
    }

    #[test]
    fn what_is_not_on_the_public_internet_is_said_apart() {
        let public = [
            "8.8.8.8",
            "1.1.1.1",
            "9.9.9.9",
            "100.128.0.1",
            "172.15.255.255",
            "172.32.0.1",
            "192.169.0.1",
            "198.20.0.1",
            "203.0.114.1",
            "23.0.0.1",
            "2606:4700:4700::1111",
            "2001:4860:4860::8888",
            "2001:200::1",
            "fbff::1",
            "64:ff9b:2::1",
            "2620:4f:8000::1",
            // What carries an address of the fourth version is that address.
            "::ffff:8.8.8.8",
            "64:ff9b::808:808",
        ];
        for text in public {
            assert!(
                is_public(address(text)),
                "{text} was said to be off the public internet"
            );
        }
        let not = [
            "0.0.0.0",
            "0.1.2.3",
            "10.0.0.1",
            "10.255.255.255",
            "100.64.0.1",
            "100.127.255.255",
            "127.0.0.1",
            "127.255.255.254",
            "169.254.169.254",
            "172.16.0.1",
            "172.31.255.255",
            "192.0.0.1",
            "192.0.2.1",
            "192.168.1.1",
            "198.18.0.1",
            "198.51.100.1",
            "203.0.113.1",
            "192.88.99.1",
            "224.0.0.1",
            "239.255.255.255",
            "240.0.0.1",
            "255.255.255.255",
            "::",
            "::1",
            "::1.2.3.4",
            "::ffff:0:1.2.3.4",
            // Mapped, or carried to a translator: what is not public of the
            // fourth version is not public written this way either.
            "::ffff:127.0.0.1",
            "::ffff:10.0.0.1",
            "::ffff:169.254.169.254",
            "::ffff:224.0.0.1",
            "64:ff9b::127.0.0.1",
            "64:ff9b::10.0.0.1",
            "64:ff9b::100.64.0.1",
            "64:ff9b::192.168.1.1",
            "64:ff9b:1::1",
            "100::1",
            "100:0:0:1::1",
            // What the IETF keeps: Teredo, the anycast addresses, benchmarking, AMT, ORCHID.
            "2001::1",
            "2001:1::1",
            "2001:2::1",
            "2001:3::1",
            "2001:4:112::1",
            "2001:10::1",
            "2001:20::1",
            "2001:30::1",
            "2001:db8::1",
            "2002::1",
            "3fff::1",
            "5f00::1",
            "fc00::1",
            "fdff::1",
            "fe80::1",
            "febf::1",
            "fec0::1",
            "ff02::1",
        ];
        for text in not {
            assert!(
                !is_public(address(text)),
                "{text} was said to be on the public internet"
            );
        }
    }

    #[test]
    fn what_a_granted_name_resolves_to_is_judged_by_the_address_reached_in_the_end() {
        // Mapped, or carried to a translator: a rule for a range of the
        // fourth version holds what is written that way too, on its port.
        let mut rules = Rules::default();
        rules.take(Rule::parse("10.0.0.0/8:443").unwrap());
        for written in ["::ffff:10.1.2.3", "64:ff9b::a01:203"] {
            let written = address(written);
            assert!(!is_public(written), "{written}");
            assert!(rules.names_address(written, 443), "{written}");
            assert!(!rules.names_address(written, 80), "{written}");
            assert!(rules.takes_resolved(written, 443), "{written}");
            assert!(!rules.takes_resolved(written, 80), "{written}");
        }
        // With no rule, nothing of it is reached, and a public address
        // written any of these ways is.
        let none = Rules::default();
        assert!(!none.takes_resolved(address("::ffff:10.1.2.3"), 443));
        assert!(!none.takes_resolved(address("64:ff9b::a01:203"), 443));
        assert!(none.takes_resolved(address("::ffff:8.8.8.8"), 443));
        assert!(none.takes_resolved(address("64:ff9b::808:808"), 443));
        // A rule for the prefix that carries addresses grants what it
        // carries: it was granted as it is.
        let mut carried = Rules::default();
        carried.take(Rule::parse("[64:ff9b::/96]:443").unwrap());
        assert!(carried.takes_resolved(address("64:ff9b::a01:203"), 443));
        assert!(!carried.takes_resolved(address("64:ff9b::a01:203"), 80));
        assert!(!carried.takes_resolved(address("::ffff:10.1.2.3"), 443));
    }

    #[test]
    fn a_method_goes_on_only_as_a_method_is_written() {
        for method in ["GET", "get", "POST", "PROPFIND", "X-Custom.1", "M-SEARCH"] {
            let ask = format!("{method} http://example.com/ HTTP/1.1\r\nHost: example.com\r\n\r\n");
            let read = http_head(ask.as_bytes());
            assert!(
                matches!(read, Reading::Whole(Http::Forward { .. }, _)),
                "{method}: {read:?}"
            );
        }
        // Anything else in it is refused: a control character most of all,
        // for that would end the line the other side reads.
        for method in [
            "GET\r",
            "\tGET",
            "GE T",
            "GET/",
            "GET\"",
            "GET\x01",
            "GET\u{e9}",
        ] {
            let ask = format!("{method} http://example.com/ HTTP/1.1\r\n");
            let read = http_head(ask.as_bytes());
            assert!(matches!(read, Reading::Not(_)), "{method:?}: {read:?}");
        }
    }

    #[test]
    fn a_greeting_of_that_protocol_is_read_whole_or_waited_for() {
        assert_eq!(socks_greeting(&[]), Reading::More);
        assert_eq!(socks_greeting(&[5]), Reading::More);
        assert_eq!(socks_greeting(&[5, 2, 0]), Reading::More);
        assert_eq!(
            socks_greeting(&[4, 1, 0]),
            Reading::Not("that protocol opens with 5")
        );
        assert_eq!(
            socks_greeting(&[5, 0]),
            Reading::Not("no way of identifying itself was offered")
        );
        assert_eq!(
            socks_greeting(&[5, 2, 1, 2]),
            Reading::Not("no way of identifying itself was offered that the gate speaks")
        );
        assert_eq!(socks_greeting(&[5, 1, 0]), Reading::Whole((), 3));
        assert_eq!(socks_greeting(&[5, 2, 1, 0]), Reading::Whole((), 4));
        assert_eq!(
            socks_greeting(&[5, 3, 2, 2, 0, 5, 1, 0]),
            Reading::Whole((), 5)
        );
    }

    #[test]
    fn a_request_of_that_protocol_is_read_whole_or_waited_for() {
        let mut by_name = vec![5, 1, 0, 3, 11];
        by_name.extend(b"Example.COM");
        by_name.extend(443u16.to_be_bytes());
        for cut in 0..by_name.len() {
            assert_eq!(socks_request(&by_name[..cut]), Reading::More, "{cut} bytes");
        }
        assert_eq!(
            socks_request(&by_name),
            Reading::Whole(socks(Place::Name(name("example.com")), 443), by_name.len())
        );
        let by_four = [5, 1, 0, 1, 127, 0, 0, 1, 0x1f, 0x90];
        for cut in 0..by_four.len() {
            assert_eq!(socks_request(&by_four[..cut]), Reading::More, "{cut} bytes");
        }
        assert_eq!(
            socks_request(&by_four),
            Reading::Whole(socks(Place::Address(address("127.0.0.1")), 8080), 10)
        );
        let mut by_six = vec![5, 1, 0, 4];
        by_six.extend(Ipv6Addr::LOCALHOST.octets());
        by_six.extend(8443u16.to_be_bytes());
        for cut in 0..by_six.len() {
            assert_eq!(socks_request(&by_six[..cut]), Reading::More, "{cut} bytes");
        }
        assert_eq!(
            socks_request(&by_six),
            Reading::Whole(socks(Place::Address(address("::1")), 8443), by_six.len())
        );
        let not: [(&[u8], &str); 8] = [
            (
                &[4, 1, 0, 1, 0, 0, 0, 0, 0, 80],
                "a request of that protocol opens with 5",
            ),
            (
                &[5, 2, 0, 1, 0, 0, 0, 0, 0, 80],
                "only a connection is served over that protocol",
            ),
            (
                &[5, 1, 3, 1, 0, 0, 0, 0, 0, 80],
                "the third byte of a request is zero",
            ),
            (
                &[5, 1, 0, 2, 0, 0, 0, 0, 0, 80],
                "an address is given as IPv4, a name or IPv6",
            ),
            (&[5, 1, 0, 1, 127, 0, 0, 1, 0, 0], "the port is zero"),
            (&[5, 1, 0, 3, 0, 0, 80], "the name is empty"),
            (
                &[5, 1, 0, 3, 3, b'a', b' ', b'b', 0, 80],
                "the name is not a domain name",
            ),
            (&[5, 1, 0, 3, 2, 0xff, 0xfe, 0, 80], "the name is not text"),
        ];
        for (held, why) in not {
            assert_eq!(socks_request(held), Reading::Not(why));
        }
    }

    #[test]
    fn the_head_of_a_request_to_a_proxy_is_read_whole_or_waited_for() {
        let connect = b"CONNECT Example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n";
        for cut in 0..connect.len() {
            assert_eq!(http_head(&connect[..cut]), Reading::More, "{cut} bytes");
        }
        assert_eq!(
            http_head(connect),
            Reading::Whole(
                Http::Connect(asked(Via::Connect, Place::Name(name("example.com")), 443)),
                connect.len()
            )
        );
        let least = b"connect 127.0.0.1 HTTP/1.0\r\n\r\n";
        assert_eq!(
            http_head(least),
            Reading::Whole(
                Http::Connect(asked(
                    Via::Connect,
                    Place::Address(address("127.0.0.1")),
                    443
                )),
                least.len()
            )
        );
        let six = b"CONNECT [::1]:8443 HTTP/1.1\r\nProxy-Connection: keep-alive\r\n\r\n";
        assert_eq!(
            http_head(six),
            Reading::Whole(
                Http::Connect(asked(Via::Connect, Place::Address(address("::1")), 8443)),
                six.len()
            )
        );

        // A request in absolute form is read whole: its fields say how long
        // its body is, which is read past on a connection the program keeps.
        let get = b"GET http://example.com/a/b?c=d HTTP/1.1\r\nHost: example.com\r\n\r\n";
        for cut in 0..get.len() {
            assert_eq!(http_head(&get[..cut]), Reading::More, "{cut} bytes");
        }
        assert_eq!(
            http_head(get),
            Reading::Whole(
                Http::Forward(Request {
                    asked: asked(Via::Http, Place::Name(name("example.com")), 80),
                    head: b"GET /a/b?c=d HTTP/1.1\r\nHost: example.com\r\n\r\n".to_vec(),
                    body: Body::Of(0),
                    upgrade: false,
                }),
                get.len()
            )
        );
        // A line feed alone does not end a line, a carriage return in the
        // middle of one is not passed on, and nothing else below a space is
        // in it but a tab: the other side may end the request somewhere else
        // than the gate does.
        for not_as_written in [
            &b"GET http://example.com HTTP/1.1\nHost: example.com\r\n\r\n"[..],
            &b"GET http://example.com HTTP/1.1\r\nHost: example.com\n\r\n"[..],
            &b"GET http://example.com HTTP/1.1\r\nHost: example.com\r\n\n"[..],
            &b"GET http://example.com HTTP/1.1\r\nHost: example.com\rY: 1\r\n\r\n"[..],
            &b"GET http://example.com/ HTTP/1.1\r\nHost: example.com\x00\r\n\r\n"[..],
            &b"GET http://example.com/\x7f HTTP/1.1\r\nHost: example.com\r\n\r\n"[..],
        ] {
            assert_eq!(
                http_head(not_as_written),
                Reading::Not(HEAD_NOT_AS_WRITTEN),
                "{not_as_written:?}"
            );
        }
        // A byte above 0x7f is in a field as it came (RFC 9110, its
        // obs-text), and a tab with it.
        let seen: &[u8] =
            b"GET http://example.com/ HTTP/1.1\r\nHost: example.com\r\nX: caf\xe9\t1\r\n\r\n";
        assert_eq!(
            http_head(seen),
            Reading::Whole(
                Http::Forward(Request {
                    asked: asked(Via::Http, Place::Name(name("example.com")), 80),
                    head: b"GET / HTTP/1.1\r\nHost: example.com\r\nX: caf\xe9\t1\r\n\r\n".to_vec(),
                    body: Body::Of(0),
                    upgrade: false,
                }),
                seen.len()
            )
        );
        // What comes after the head is the body: it is not the head's.
        let port = b"POST HTTP://10.1.2.3:8080/x?q HTTP/1.1\r\nHost: 10.1.2.3:8080\r\nContent-Length: 2\r\n\r\n{}";
        let head =
            "POST HTTP://10.1.2.3:8080/x?q HTTP/1.1\r\nHost: 10.1.2.3:8080\r\nContent-Length: 2\r\n\r\n"
                .len();
        assert_eq!(
            http_head(port),
            Reading::Whole(
                Http::Forward(Request {
                    asked: asked(Via::Http, Place::Address(address("10.1.2.3")), 8080),
                    head: b"POST /x?q HTTP/1.1\r\nHost: 10.1.2.3:8080\r\nContent-Length: 2\r\n\r\n"
                        .to_vec(),
                    body: Body::Of(2),
                    upgrade: false,
                }),
                head
            )
        );

        let not = [
            (
                &b"GET /path HTTP/1.1\r\n"[..],
                "a proxy is asked for the whole address of what is wanted",
            ),
            (
                &b"GET https://example.com/ HTTP/1.1\r\n"[..],
                "only http is carried as it is",
            ),
            (
                &b"GET http://user:pw@example.com/ HTTP/1.1\r\n"[..],
                "a user and a password in the address are not carried",
            ),
            (
                &b"GET http://example.com/ HTTP/2\r\n"[..],
                "the gate speaks HTTP/1.0 and HTTP/1.1, as a proxy does",
            ),
            (
                &b"GET http://example.com/ HTTP/1.1 extra\r\n"[..],
                "the first line is a method, a target and a version, one space apart",
            ),
            (
                &b"GET  http://example.com/ HTTP/1.1\r\n"[..],
                "the first line is a method, a target and a version, one space apart",
            ),
            (
                &b"GET http://[::1/x HTTP/1.1\r\n"[..],
                "an address in brackets ends with ]",
            ),
            (
                &b"GET http://[not-one]/x HTTP/1.1\r\n"[..],
                "it is not an address of the sixth version",
            ),
            (
                &b"CONNECT example.com:0 HTTP/1.1\r\n\r\n"[..],
                "the port is not one from 1 to 65535",
            ),
            (
                &b"CONNECT example.com:abc HTTP/1.1\r\n\r\n"[..],
                "the port is not one from 1 to 65535",
            ),
            (
                &b"CONNECT a:b:c HTTP/1.1\r\n\r\n"[..],
                "an address of the sixth version goes in brackets, as [::1]:443",
            ),
            (
                &b"CONNECT [::1]8080 HTTP/1.1\r\n\r\n"[..],
                "a port follows ] after a colon",
            ),
            (
                &b"CONNECT exa!mple.com HTTP/1.1\r\n\r\n"[..],
                "it is neither a domain name nor an address",
            ),
        ];
        for (held, why) in not {
            assert_eq!(http_head(held), Reading::Not(why));
        }
        // The head of a CONNECT that never ends, and a first line that never
        // ends: the gate stops reading at HEAD_AT_MOST.
        let mut long = b"CONNECT example.com:443 HTTP/1.1\r\n".to_vec();
        long.extend(std::iter::repeat_n(b'x', HEAD_AT_MOST));
        assert_eq!(
            http_head(&long),
            Reading::Not("the head is longer than the gate reads")
        );
        let mut line = b"GET ".to_vec();
        line.extend(std::iter::repeat_n(b'x', HEAD_AT_MOST));
        assert_eq!(
            http_head(&line),
            Reading::Not("the first line is longer than the gate reads")
        );
    }

    #[test]
    fn what_the_fields_of_a_head_say_is_read_as_a_server_reads_them() {
        let head = |fields: &str| format!("GET http://example.com/ HTTP/1.1\r\n{fields}\r\n");
        let read = |fields: &str| match http_head(head(fields).as_bytes()) {
            Reading::Whole(Http::Forward(Request { body, upgrade, .. }), _) => Ok((body, upgrade)),
            Reading::Not(why) => Err(why.to_string()),
            other => Err(format!("read other than whole: {other:?}")),
        };
        // What a head says of its body, with the Host a request of HTTP/1.1
        // has to have.
        let body = |fields: &str| read(&format!("Host: example.com\r\n{fields}"));
        assert_eq!(body(""), Ok((Body::Of(0), false)));
        assert_eq!(body("Content-Length: 5\r\n"), Ok((Body::Of(5), false)));
        assert_eq!(body("content-length: 5, 5\r\n"), Ok((Body::Of(5), false)));
        assert_eq!(
            body("Content-Length: 5\r\nContent-Length: 5\r\n"),
            Ok((Body::Of(5), false))
        );
        assert_eq!(
            body("Transfer-Encoding: chunked\r\n"),
            Ok((Body::Chunked, false))
        );
        assert_eq!(
            body("Transfer-Encoding: gzip, chunked\r\n"),
            Ok((Body::Chunked, false))
        );
        assert_eq!(
            body("Connection: keep-alive, Upgrade\r\nUpgrade: websocket\r\n"),
            Ok((Body::Of(0), true))
        );
        assert_eq!(body("Connection: close\r\n"), Ok((Body::Of(0), false)));
        // Host says where the address of the request says it goes, in any of
        // the ways it is written.
        assert_eq!(read("Host: example.com\r\n"), Ok((Body::Of(0), false)));
        assert_eq!(read("Host: Example.COM\r\n"), Ok((Body::Of(0), false)));
        assert_eq!(read("host: example.com:80\r\n"), Ok((Body::Of(0), false)));
        assert_eq!(read("Host: example.com.\r\n"), Ok((Body::Of(0), false)));
        // Not read one way is not read at all: the gate has to end a body
        // where the other side does, and to carry a request to one place.
        let not = [
            (
                "Host: other.example\r\n",
                "the Host of the request is not the place its address asks for",
            ),
            (
                "Host: example.com:8080\r\n",
                "the Host of the request is not the place its address asks for",
            ),
            (
                "Host: 10.1.2.3\r\n",
                "the Host of the request is not the place its address asks for",
            ),
            (
                "Host: \r\n",
                "Host is not a name or an address, with a port",
            ),
            (
                "Host: example.com\r\nHost: example.com\r\n",
                "the head says Host more than once",
            ),
            (
                "Content-Length: 5\r\nContent-Length: 6\r\n",
                "the head says two lengths for the body",
            ),
            (
                "Content-Length: 5, 6\r\n",
                "the head says two lengths for the body",
            ),
            (
                "Content-Length: \r\n",
                "the length the head gives the body is not a number",
            ),
            (
                "Content-Length: +5\r\n",
                "the length the head gives the body is not a number",
            ),
            (
                "Content-Length: 5 5\r\n",
                "the length the head gives the body is not a number",
            ),
            (
                "Content-Length: 18446744073709551616\r\n",
                "the length the head gives the body is more than the gate counts",
            ),
            (
                "Transfer-Encoding: chunked\r\nContent-Length: 5\r\n",
                "the head says how long the body is in two ways",
            ),
            (
                "Transfer-Encoding: gzip\r\n",
                "the body is written in a way the gate does not read",
            ),
            (
                "Transfer-Encoding: chunked, gzip\r\n",
                "the body is written in a way the gate does not read",
            ),
            (
                "X-Folded: one\r\n two\r\n",
                "a field of the head is written over more than one line",
            ),
            (
                "X-None\r\n",
                "a field of the head is not a name, a colon and a value",
            ),
            (
                "Host : example.com\r\n",
                "the name of a field of the head is not written as a name is",
            ),
            // Nothing below a space is in a line but a tab: the line is
            // refused before its name is looked at.
            ("Host\x00: example.com\r\n", HEAD_NOT_AS_WRITTEN),
        ];
        for (fields, why) in not {
            assert_eq!(read(fields), Err(String::from(why)), "{fields:?}");
        }
        // Of HTTP/1.0 a request may say no Host.
        let old = b"GET http://example.com/ HTTP/1.0\r\n\r\n";
        assert!(matches!(
            http_head(old),
            Reading::Whole(
                Http::Forward(Request {
                    body: Body::Of(0),
                    ..
                }),
                _
            )
        ));
        assert_eq!(
            http_head(b"GET http://example.com/ HTTP/1.1\r\n\r\n"),
            Reading::Not(
                "a request of HTTP/1.1 says in Host where it goes, as well as in its address"
            )
        );
        // A `CONNECT` is not looked at for that: where it says it goes is
        // the whole of where it goes.
        let connect = b"CONNECT example.com:443 HTTP/1.1\r\nHost: other.example\r\n\r\n";
        assert_eq!(
            http_head(connect),
            Reading::Whole(
                Http::Connect(asked(Via::Connect, Place::Name(name("example.com")), 443)),
                connect.len()
            )
        );
        // How long a chunk is, as the line before its data says.
        assert_eq!(chunk_size(b"5\r\n"), Some(5));
        assert_eq!(chunk_size(b"1a;ext=yes\r\n"), Some(26));
        assert_eq!(chunk_size(b"0\r\n"), Some(0));
        assert_eq!(chunk_size(b"FF\n"), None, "a line feed alone ends no line");
        for line in [
            "\r\n",
            "x\r\n",
            "5 \r\n",
            "-1\r\n",
            "+1\r\n",
            "0x5\r\n",
            "fffffffffffffffff\r\n",
        ] {
            assert_eq!(chunk_size(line.as_bytes()), None, "{line:?}");
        }
    }

    #[test]
    fn answers_are_shaped_as_each_protocol_takes_them() {
        assert_eq!(
            socks_answer(NOT_ALLOWED, None),
            [5, 2, 0, 1, 0, 0, 0, 0, 0, 0]
        );
        assert_eq!(
            socks_answer(0, Some(SocketAddr::from(([127, 0, 0, 1], 443)))),
            [5, 0, 0, 1, 127, 0, 0, 1, 0x01, 0xbb]
        );
        let mut six = vec![5, 0, 0, 4];
        six.extend(Ipv6Addr::LOCALHOST.octets());
        six.extend(8443u16.to_be_bytes());
        assert_eq!(
            socks_answer(0, Some(SocketAddr::from(([0, 0, 0, 0, 0, 0, 0, 1], 8443)))),
            six
        );
        let refused = http_answer("403 Forbidden", "no rule of the gate names example.com:443");
        let refused = String::from_utf8(refused).unwrap();
        assert!(refused.starts_with("HTTP/1.1 403 Forbidden\r\n"));
        assert!(refused.ends_with("\r\n\r\nrsandbox: no rule of the gate names example.com:443\n"));
        let body = "rsandbox: no rule of the gate names example.com:443\n";
        assert!(refused.contains(&format!("Content-Length: {}\r\n", body.len())));
        assert!(refused.contains("Connection: close\r\n"));
        assert_eq!(
            answer(Via::Socks, Outcome::ByRule, "why"),
            [5, NOT_ALLOWED, 0, 1, 0, 0, 0, 0, 0, 0]
        );
        assert_eq!(
            answer(Via::Socks, Outcome::NotServed, "why"),
            [5, NOT_SERVED, 0, 1, 0, 0, 0, 0, 0, 0]
        );
        assert_eq!(
            answer(Via::Socks, Outcome::NotReached(NOT_REACHED), "why"),
            [5, NOT_REACHED, 0, 1, 0, 0, 0, 0, 0, 0]
        );
        // A command and a kind of address the gate does not serve: said so,
        // as the protocol numbers them, with nothing as the other side.
        assert_eq!(
            answer(Via::Socks, Outcome::NoCommand, "why"),
            [5, NO_COMMAND, 0, 1, 0, 0, 0, 0, 0, 0]
        );
        assert_eq!(
            answer(Via::Socks, Outcome::NoAddressKind, "why"),
            [5, NO_ADDRESS_KIND, 0, 1, 0, 0, 0, 0, 0, 0]
        );
        let status = |via, outcome: Outcome| {
            let said = answer(via, outcome, "why");
            String::from_utf8(said).unwrap()[..12].to_string()
        };
        assert_eq!(status(Via::Connect, Outcome::ByRule), "HTTP/1.1 403");
        assert_eq!(status(Via::Http, Outcome::NotServed), "HTTP/1.1 400");
        assert_eq!(status(Via::Http, Outcome::NoCommand), "HTTP/1.1 400");
        assert_eq!(status(Via::Http, Outcome::NoAddressKind), "HTTP/1.1 400");
        assert_eq!(
            status(Via::Connect, Outcome::NotReached(NOT_REACHED)),
            "HTTP/1.1 502"
        );
        // What the kernel said of the last address tried is what the protocol
        // says, by its own numbers.
        for (kind, code) in [
            (io::ErrorKind::NetworkUnreachable, NETWORK_UNREACHABLE),
            (io::ErrorKind::HostUnreachable, HOST_UNREACHABLE),
            (io::ErrorKind::ConnectionRefused, NOT_REACHED),
            (io::ErrorKind::TimedOut, TTL_EXPIRED),
            (io::ErrorKind::PermissionDenied, NOT_SERVED),
        ] {
            assert_eq!(code_of(&io::Error::from(kind)), code, "{kind:?}");
        }
        assert_eq!(code_of(&io::Error::other("something else")), NOT_SERVED);
    }

    #[test]
    fn a_place_is_named_as_asked() {
        assert_eq!(Place::Name(name("example.com")).said(), "example.com");
        assert_eq!(Place::Address(address("10.1.2.3")).said(), "10.1.2.3");
        assert_eq!(Place::Address(address("::1")).said(), "[::1]");
        assert_eq!(
            asked(Via::Connect, Place::Address(address("::1")), 8443).said(),
            "[::1]:8443"
        );
    }
}

/// The gate in one process: the stage's listeners handed over the pair and
/// taken as the launcher takes them, a server on the loopback for the other
/// side, and a thread for a program of the cell. What is tried here is the
/// carrying itself, which no cell shows from inside: half-closes, data sent
/// early, the limits, and what ends a connection.
#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod scenes {
    use super::*;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::mpsc;
    use std::sync::{Arc, Mutex};
    use std::thread;
    use std::time::{Duration, Instant};

    /// The launcher catches signals before it waits, and the gate's wait
    /// needs that done once in a process.
    fn caught() {
        static CAUGHT: std::sync::OnceLock<sys::signal::Saved> = std::sync::OnceLock::new();
        CAUGHT.get_or_init(|| sys::signal::catch(&[sys::SIGALRM]).unwrap());
    }

    /// A server on the loopback: it takes one connection and hands it to
    /// `with`. Its port is what a rule grants.
    fn served(with: impl FnOnce(&mut TcpStream) + Send + 'static) -> (u16, thread::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let thread = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            stream.set_nodelay(true).unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(30)))
                .unwrap();
            with(&mut stream);
        });
        (port, thread)
    }

    /// The same, and the server is told the port it listens on, to say
    /// what it takes there.
    fn served_at(
        with: impl FnOnce(&mut TcpStream, u16) + Send + 'static,
    ) -> (u16, thread::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let thread = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            stream.set_nodelay(true).unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(30)))
                .unwrap();
            with(&mut stream, port);
        });
        (port, thread)
    }

    /// A program of the cell: it talks to the gate as `with` says.
    fn program(
        port: u16,
        with: impl FnOnce(&mut TcpStream) + Send + 'static,
    ) -> thread::JoinHandle<()> {
        thread::spawn(move || {
            let mut stream = TcpStream::connect(("127.0.0.1", port)).unwrap();
            stream.set_nodelay(true).unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(30)))
                .unwrap();
            with(&mut stream);
        })
    }

    /// All a stream says until it is gone.
    fn all(stream: &mut TcpStream) -> Vec<u8> {
        let mut held = Vec::new();
        stream.read_to_end(&mut held).unwrap();
        held
    }

    /// Exactly this much of what a stream says.
    fn take(stream: &mut TcpStream, count: usize) -> Vec<u8> {
        let mut held = vec![0u8; count];
        stream.read_exact(&mut held).unwrap();
        held
    }

    /// What comes until the end of a request's head.
    fn head(stream: &mut TcpStream) -> Vec<u8> {
        let mut held = Vec::new();
        let mut byte = [0u8; 1];
        while !held.ends_with(b"\r\n\r\n") {
            stream.read_exact(&mut byte).unwrap();
            held.push(byte[0]);
        }
        held
    }

    /// The ways of asking of the protocol named after socks, to an address.
    fn socks(address: [u8; 4], port: u16) -> Vec<u8> {
        let mut asked = vec![5, 1, 0, 5, 1, 0, 1];
        asked.extend(address);
        asked.extend(port.to_be_bytes());
        asked
    }

    /// The answer of that protocol to a connection that was made.
    fn made(address: [u8; 4], port: u16) -> Vec<u8> {
        let mut answer = vec![5, 0, 0, 1];
        answer.extend(address);
        answer.extend(port.to_be_bytes());
        answer
    }

    const REFUSED: [u8; 10] = [5, 2, 0, 1, 0, 0, 0, 0, 0, 0];

    /// A gate as the launcher has it, and what it told: a line for each
    /// connection. `unkept` makes every line fail to be kept.
    struct Opened {
        gate: Gate,
        port: u16,
        lines: Arc<Mutex<Vec<Ended>>>,
    }

    fn opened(rules: &[&str], unkept: bool) -> Opened {
        caught();
        let port = TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let mut gate = Gate::new(the_rules(rules), port).unwrap();
        let lines = Arc::new(Mutex::new(Vec::new()));
        let kept = Arc::clone(&lines);
        gate.tell_with(move |ended| {
            kept.lock().unwrap().push(ended.clone());
            if unkept {
                Err(io::Error::other("the record is gone"))
            } else {
                Ok(())
            }
        });
        gate.open_in_the_stage().unwrap();
        // As after the fork: the stage has let go of the listeners it made
        // and of its end of the pair, and the launcher of the stage's end;
        // the listeners are then taken until the stage's end.
        gate.stage_end = None;
        gate.listeners.clear();
        drive(&mut gate, |gate| gate.channel.is_none(), "the listeners");
        Opened { gate, port, lines }
    }

    /// See to the gate until `there` says it is there.
    fn drive(gate: &mut Gate, there: impl Fn(&Gate) -> bool, what: &str) {
        let until = Instant::now() + Duration::from_secs(30);
        while !there(gate) {
            assert!(Instant::now() < until, "the gate did not get there: {what}");
            gate.wait().unwrap();
        }
    }

    fn the_rules(items: &[&str]) -> Rules {
        let mut rules = Rules::default();
        for item in items {
            rules.take(Rule::parse(item).unwrap());
        }
        rules
    }

    fn line(opened: &Opened, at: usize) -> Ended {
        opened.lines.lock().unwrap()[at].clone()
    }

    /// A request as a program sends it to a proxy: in absolute form, with
    /// the `Host` of the place it asks for and whatever other fields.
    fn asking(method: &str, port: u16, path: &str, fields: &str) -> Vec<u8> {
        format!("{method} http://127.0.0.1:{port}{path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n{fields}\r\n").into_bytes()
    }

    /// The same request as the other side takes it: the address taken out.
    fn carried(method: &str, port: u16, path: &str, fields: &str) -> Vec<u8> {
        format!("{method} {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n{fields}\r\n").into_bytes()
    }

    /// A request as the other side reads it: its head, and a body of the
    /// length the head gives.
    fn request_on(stream: &mut TcpStream) -> Vec<u8> {
        let mut held = head(stream);
        let text = String::from_utf8_lossy(&held);
        let length = text
            .lines()
            .find_map(|line| line.strip_prefix("Content-Length: "))
            .and_then(|length| length.parse::<usize>().ok())
            .unwrap_or(0);
        held.extend(take(stream, length));
        held
    }

    /// What a server that keeps the connection answers.
    fn answered(what: &str) -> Vec<u8> {
        format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{what}",
            what.len()
        )
        .into_bytes()
    }

    #[test]
    fn a_request_of_the_web_in_absolute_form_is_carried_with_its_address_taken_out() {
        let (port, server) = served(|stream| {
            let request = head(stream);
            assert!(
                request.starts_with(b"POST / HTTP/1.1\r\n"),
                "{}",
                String::from_utf8_lossy(&request)
            );
            // The body of the request, as it came. The gate reads past it
            // to know where the request after it begins.
            assert_eq!(take(stream, 5), b"early");
            stream.write_all(b"OK").unwrap();
        });
        let mut opened = opened(&[&format!("127.0.0.1:{port}")], false);
        let ask = format!(
            "POST http://127.0.0.1:{port}/ HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\
             Content-Length: 5\r\n\r\nearly"
        );
        let sent = ask.len() as u64 - format!("http://127.0.0.1:{port}").len() as u64;
        let program = program(opened.port, move |stream| {
            stream.write_all(ask.as_bytes()).unwrap();
            assert_eq!(all(stream), b"OK");
        });
        drive(
            &mut opened.gate,
            |gate| gate.told().connections == 1,
            "one connection",
        );
        server.join().unwrap();
        program.join().unwrap();
        let line = line(&opened, 0);
        assert_eq!(line.via, Via::Http);
        assert_eq!(line.name, None);
        assert_eq!(line.port, Some(port));
        assert_eq!(
            line.reached,
            Some(format!("127.0.0.1:{port}").parse().unwrap())
        );
        assert_eq!(line.ended, "closed");
        assert_eq!(line.why, None);
        assert_eq!(line.sent, sent);
        assert_eq!(line.requests, 1);
        assert_eq!(line.received, 2);
    }

    #[test]
    fn what_a_program_says_before_the_other_side_is_there_goes_on_first() {
        let (port, server) = served(|stream| {
            assert_eq!(take(stream, 5), b"hello");
            stream.write_all(b"hi").unwrap();
        });
        let mut opened = opened(&[&format!("127.0.0.1:{port}")], false);
        // The greeting, the request and what goes on, in one write.
        let mut one_write = socks([127, 0, 0, 1], port);
        one_write.extend(b"hello");
        let program = program(opened.port, move |stream| {
            stream.write_all(&one_write).unwrap();
            let mut wanted = vec![5, 0];
            wanted.extend(made([127, 0, 0, 1], port));
            wanted.extend(b"hi");
            assert_eq!(all(stream), wanted);
        });
        drive(
            &mut opened.gate,
            |gate| gate.told().connections == 1,
            "one connection",
        );
        server.join().unwrap();
        program.join().unwrap();
        let line = line(&opened, 0);
        assert_eq!(line.via, Via::Socks);
        assert_eq!(line.ended, "closed");
        assert_eq!(line.sent, 5);
        assert_eq!(line.received, 2);
    }

    #[test]
    fn a_connection_made_with_connect_carries_a_megabyte_each_way() {
        const SIZE: usize = 1 << 20;
        let (port, server) = served(|stream| {
            let held = take(stream, SIZE);
            assert!(held.iter().all(|byte| *byte == 0x5a));
            stream.write_all(&vec![0xa5; SIZE]).unwrap();
            // It said all it has.
            stream.shutdown(Shutdown::Write).unwrap();
            assert!(all(stream).is_empty());
        });
        let mut opened = opened(&[&format!("127.0.0.1:{port}")], false);
        let ask = format!("CONNECT 127.0.0.1:{port} HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n");
        let program = program(opened.port, move |stream| {
            stream.write_all(ask.as_bytes()).unwrap();
            assert!(head(stream).starts_with(b"HTTP/1.1 200 Connection established\r\n"));
            stream.write_all(&vec![0x5a; SIZE]).unwrap();
            stream.shutdown(Shutdown::Write).unwrap();
            assert_eq!(take(stream, SIZE), vec![0xa5; SIZE]);
            assert_eq!(all(stream), Vec::<u8>::new());
        });
        drive(
            &mut opened.gate,
            |gate| gate.told().connections == 1,
            "one connection",
        );
        server.join().unwrap();
        program.join().unwrap();
        let line = line(&opened, 0);
        assert_eq!(line.via, Via::Connect);
        assert_eq!(line.ended, "closed");
        assert_eq!(line.sent, SIZE as u64);
        assert_eq!(line.received, SIZE as u64);
    }

    #[test]
    fn a_tunnel_open_when_the_engagement_ends_carries_nothing_more() {
        let (port, server) = served(|stream| {
            assert_eq!(take(stream, 5), b"hello");
            stream.write_all(b"hi").unwrap();
            // The tunnel is closed at the end, and what the program said
            // after it never comes.
            let mut late = Vec::new();
            let _ = stream.read_to_end(&mut late);
            assert_eq!(late, b"");
        });
        let wall = || {
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
        };
        let place = format!("127.0.0.1:{port}");
        let ends = wall().as_secs() + 2;
        let mut opened = opened(&[&place], false);
        opened
            .gate
            .hold_to(crate::engagement::of_a_test(&[&place], ends));
        let program = program(opened.port, move |stream| {
            stream.write_all(&socks([127, 0, 0, 1], port)).unwrap();
            assert_eq!(take(stream, 2), [5, 0]);
            assert_eq!(take(stream, 10), made([127, 0, 0, 1], port));
            stream.write_all(b"hello").unwrap();
            assert_eq!(take(stream, 2), b"hi");
            // As on a machine that slept past the end: no limit of the cell
            // rang, and the next thing said is what the gate wakes for.
            std::thread::sleep(Duration::from_secs(ends + 1).saturating_sub(wall()));
            stream.write_all(b"late").unwrap();
            let mut more = Vec::new();
            let _ = stream.read_to_end(&mut more);
            assert_eq!(more, b"");
        });
        drive(
            &mut opened.gate,
            |gate| gate.told().connections == 1,
            "one connection",
        );
        server.join().unwrap();
        program.join().unwrap();
        let line = line(&opened, 0);
        assert_eq!(line.ended, "refused");
        assert_eq!(
            line.why.as_deref(),
            Some("the engagement ended at 2999-01-01T00:00:00Z")
        );
        assert_eq!((line.sent, line.received), (5, 2));
        assert!(opened.gate.broken.is_none());
    }

    #[test]
    fn a_program_that_says_all_it_has_still_gets_what_comes() {
        let (port, server) = served(|stream| {
            let request = all(stream);
            assert!(request.ends_with(b"\r\n\r\nearly"));
            stream.write_all(b"bye").unwrap();
        });
        let mut opened = opened(&[&format!("127.0.0.1:{port}")], false);
        let ask = format!(
            "POST http://127.0.0.1:{port}/ HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\
             Content-Length: 5\r\n\r\nearly"
        );
        let program = program(opened.port, move |stream| {
            stream.write_all(ask.as_bytes()).unwrap();
            stream.shutdown(Shutdown::Write).unwrap();
            assert_eq!(all(stream), b"bye");
        });
        drive(
            &mut opened.gate,
            |gate| gate.told().connections == 1,
            "one connection",
        );
        server.join().unwrap();
        program.join().unwrap();
        assert_eq!(line(&opened, 0).ended, "closed");
    }

    #[test]
    fn a_connection_is_not_kept_for_a_program_that_was_told_the_end_and_will_not_close() {
        let (port, server) = served(|stream| {
            let _request = head(stream);
            stream.write_all(b"early").unwrap();
        });
        let mut opened = opened(&[&format!("127.0.0.1:{port}")], false);
        let ask =
            format!("GET http://127.0.0.1:{port}/ HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n");
        // It reads what comes and then sits on its side, open.
        let program = program(opened.port, move |stream| {
            stream.write_all(ask.as_bytes()).unwrap();
            assert_eq!(all(stream), b"early");
            std::thread::sleep(Duration::from_secs(5));
        });
        let began = Instant::now();
        drive(
            &mut opened.gate,
            |gate| gate.told().connections == 1,
            "one connection",
        );
        let took = began.elapsed();
        assert!(took >= Duration::from_millis(900), "{took:?}");
        assert!(took < Duration::from_millis(4000), "{took:?}");
        assert_eq!(line(&opened, 0).ended, "closed");
        assert!(opened.gate.open.is_empty());
        server.join().unwrap();
        program.join().unwrap();
    }

    /// The ways of asking of the protocol named after socks, to a name.
    fn by_name(name: &[u8], port: u16) -> Vec<u8> {
        let mut asked = vec![5, 1, 0, 5, 1, 0, 3, name.len() as u8];
        asked.extend(name);
        asked.extend(port.to_be_bytes());
        asked
    }

    /// What `name` resolved to, as the resolver would have said it.
    fn remembered(opened: &mut Opened, name: &str, found: Result<Vec<IpAddr>, String>) {
        opened
            .gate
            .remembered
            .insert(name.to_string(), (found, now()));
    }

    #[test]
    fn what_no_rule_names_is_refused_as_each_protocol_takes_it() {
        let mut opened = opened(&["127.0.0.1:9"], false);
        let web = program(opened.port, |stream| {
            stream
                .write_all(b"GET http://127.0.0.1:10/ HTTP/1.1\r\nHost: 127.0.0.1:10\r\n\r\n")
                .unwrap();
            let said = String::from_utf8(all(stream)).unwrap();
            assert!(said.starts_with("HTTP/1.1 403 Forbidden\r\n"), "{said}");
            assert!(
                said.contains("\r\n\r\nrsandbox: no rule of the gate names 127.0.0.1:10\n"),
                "{said}"
            );
        });
        let by_socks = program(opened.port, |stream| {
            stream.write_all(&socks([127, 0, 0, 1], 10)).unwrap();
            assert_eq!(take(stream, 2), [5, 0]);
            assert_eq!(take(stream, 10), REFUSED);
            assert!(all(stream).is_empty());
        });
        let tunneled = program(opened.port, |stream| {
            stream
                .write_all(b"CONNECT 127.0.0.1:10 HTTP/1.1\r\nHost: 127.0.0.1:10\r\n\r\n")
                .unwrap();
            let said = String::from_utf8(all(stream)).unwrap();
            assert!(said.starts_with("HTTP/1.1 403 Forbidden\r\n"), "{said}");
        });
        drive(
            &mut opened.gate,
            |gate| gate.told().connections == 3,
            "three refusals",
        );
        for asked in [web, by_socks, tunneled] {
            asked.join().unwrap();
        }
        for at in 0..3 {
            let line = line(&opened, at);
            assert_eq!(line.ended, "refused", "{line:?}");
            assert_eq!(line.port, Some(10));
            assert_eq!(line.reached, None);
            assert_eq!(
                line.why.as_deref(),
                Some("no rule of the gate names 127.0.0.1:10")
            );
            assert_eq!((line.sent, line.received), (0, 0));
        }
        let vias: Vec<Via> = (0..3).map(|at| line(&opened, at).via).collect();
        for via in [Via::Http, Via::Socks, Via::Connect] {
            assert!(vias.contains(&via), "{vias:?}");
        }
        assert_eq!(opened.gate.told().refused, 3);
    }

    #[test]
    fn what_is_not_served_is_refused_and_a_line_is_kept() {
        let mut opened = opened(&["127.0.0.1:9"], false);
        // The third command of that protocol: an association for datagrams.
        let datagrams = program(opened.port, |stream| {
            stream
                .write_all(&[5, 1, 0, 5, 3, 0, 1, 0, 0, 0, 0, 0, 0])
                .unwrap();
            assert_eq!(take(stream, 2), [5, 0]);
            // It is answered in its own words: the command is not served, and
            // nothing is at the other side. Then the end.
            assert_eq!(take(stream, 10), [5, NO_COMMAND, 0, 1, 0, 0, 0, 0, 0, 0]);
            assert!(all(stream).is_empty());
        });
        // The handshake of TLS, to the gate.
        let tls = program(opened.port, |stream| {
            stream
                .write_all(&[0x16, 0x03, 0x01, 0x00, 0x05, 1, 2, 3, 4, 5])
                .unwrap();
            let said = String::from_utf8(all(stream)).unwrap();
            assert!(said.starts_with("HTTP/1.1 400 Bad Request\r\n"), "{said}");
            assert!(said.contains("not over TLS"), "{said}");
        });
        // Not a request of any kind.
        let nothing = program(opened.port, |stream| {
            stream.write_all(b"hello there\n").unwrap();
            let said = String::from_utf8(all(stream)).unwrap();
            assert!(said.starts_with("HTTP/1.1 400 Bad Request\r\n"), "{said}");
        });
        drive(
            &mut opened.gate,
            |gate| gate.told().connections == 3,
            "three refusals",
        );
        for asked in [datagrams, tls, nothing] {
            asked.join().unwrap();
        }
        let lines: Vec<Ended> = opened.lines.lock().unwrap().clone();
        for line in &lines {
            assert_eq!(line.ended, "refused", "{line:?}");
            assert_eq!(line.port, None);
            assert_eq!(line.reached, None);
        }
        let by_socks = lines.iter().find(|line| line.via == Via::Socks).unwrap();
        assert_eq!(
            by_socks.why.as_deref(),
            Some("only a connection is served over that protocol")
        );
        assert_eq!(opened.gate.told().refused, 3);
    }

    #[test]
    fn a_program_that_says_nothing_leaves_no_line_and_loses_its_side_in_time() {
        let mut opened = opened(&["127.0.0.1:9"], false);
        let silent = program(opened.port, |stream| {
            assert!(all(stream).is_empty());
        });
        drive(
            &mut opened.gate,
            |gate| !gate.open.is_empty(),
            "the connection taken",
        );
        let began = Instant::now();
        drive(
            &mut opened.gate,
            |gate| gate.open.is_empty(),
            "the connection gone",
        );
        silent.join().unwrap();
        assert_eq!(opened.gate.told(), Told::default());
        assert!(opened.lines.lock().unwrap().is_empty());
        assert!(began.elapsed() >= Duration::from_millis(900));
    }

    #[test]
    fn half_a_request_is_refused_when_the_time_runs_out() {
        let mut opened = opened(&["127.0.0.1:9"], false);
        let half = program(opened.port, |stream| {
            stream.write_all(&[5, 1]).unwrap();
            assert!(all(stream).is_empty());
        });
        drive(
            &mut opened.gate,
            |gate| gate.told().connections == 1,
            "one refusal",
        );
        half.join().unwrap();
        let line = line(&opened, 0);
        assert_eq!(line.via, Via::Socks);
        assert_eq!(line.ended, "refused");
        assert_eq!(
            line.why.as_deref(),
            Some("the request was not whole 1 seconds after the program started it")
        );
    }

    #[test]
    fn when_the_other_side_goes_first_the_program_gets_all_of_it() {
        let (port, server) = served(|stream| {
            let _request = head(stream);
            stream.write_all(b"early").unwrap();
        });
        let mut opened = opened(&[&format!("127.0.0.1:{port}")], false);
        let ask =
            format!("GET http://127.0.0.1:{port}/ HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n");
        let began = Instant::now();
        let program = program(opened.port, move |stream| {
            stream.write_all(ask.as_bytes()).unwrap();
            assert_eq!(all(stream), b"early");
            // It saw the end, and its side goes with it.
        });
        drive(
            &mut opened.gate,
            |gate| gate.told().connections == 1,
            "one connection",
        );
        // The limit of a connection that is not closed was not waited for.
        assert!(
            began.elapsed() < Duration::from_millis(900),
            "{:?}",
            began.elapsed()
        );
        server.join().unwrap();
        program.join().unwrap();
        let line = line(&opened, 0);
        assert_eq!(line.ended, "closed");
        assert_eq!(line.received, 5);
    }

    #[test]
    fn the_cell_ending_ends_what_is_open_and_keeps_its_line() {
        let (port, server) = served(|stream| {
            // Gone from the other side when the gate lets go.
            assert!(all(stream).is_empty());
        });
        let mut opened = opened(&[&format!("127.0.0.1:{port}")], false);
        let ask = format!("CONNECT 127.0.0.1:{port} HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n");
        let program = program(opened.port, move |stream| {
            stream.write_all(ask.as_bytes()).unwrap();
            assert!(head(stream).starts_with(b"HTTP/1.1 200 Connection established\r\n"));
            assert!(all(stream).is_empty());
        });
        drive(
            &mut opened.gate,
            |gate| {
                gate.open.iter().any(|connection| {
                    connection.step == Step::Relaying && connection.remote.is_some()
                })
            },
            "the connection made",
        );
        opened.gate.the_cell_ended();
        assert!(opened.gate.open.is_empty());
        assert!(opened.gate.listeners.is_empty());
        program.join().unwrap();
        server.join().unwrap();
        let line = line(&opened, 0);
        assert_eq!(line.ended, "cut");
        assert_eq!(line.why, None);
        assert_eq!(
            line.reached,
            Some(format!("127.0.0.1:{port}").parse().unwrap())
        );
        assert_eq!(opened.gate.told().connections, 1);
        // What is ended stays ended: nothing more is taken.
        assert!(TcpStream::connect(("127.0.0.1", opened.port)).is_err());
    }

    #[test]
    fn the_cell_ending_cuts_nothing_that_the_other_side_had_ended() {
        let (port, server) = served(|stream| {
            let _request = head(stream);
            stream.write_all(b"all of it").unwrap();
        });
        let mut opened = opened(&[&format!("127.0.0.1:{port}")], false);
        let ask =
            format!("GET http://127.0.0.1:{port}/ HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n");
        // It keeps its side open until the line is there, as a program does
        // whose close the launcher has not come to see when the cell ends.
        let (written, wait) = std::sync::mpsc::channel::<()>();
        let program = program(opened.port, move |stream| {
            stream.write_all(ask.as_bytes()).unwrap();
            assert_eq!(all(stream), b"all of it");
            wait.recv().unwrap();
        });
        drive(
            &mut opened.gate,
            |gate| gate.open.iter().any(|connection| connection.told_cell),
            "the program told that nothing more comes",
        );
        opened.gate.the_cell_ended();
        let line = line(&opened, 0);
        written.send(()).unwrap();
        program.join().unwrap();
        server.join().unwrap();
        assert_eq!(line.ended, "closed");
        assert_eq!(line.received, 9);
    }

    /// A connection whose program was answered, said `last` and closed its
    /// side, and that the gate has not come to look at since: what its line
    /// says when the cell ends then, by itself. The other side stays.
    fn left_by_the_program(last: &'static [u8]) -> &'static str {
        let (done, wait) = std::sync::mpsc::channel::<()>();
        let (port, server) = served(move |stream| {
            let _request = head(stream);
            stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                .unwrap();
            wait.recv().unwrap();
        });
        let mut opened = opened(&[&format!("127.0.0.1:{port}")], false);
        let ask =
            format!("GET http://127.0.0.1:{port}/ HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n");
        let (answered, leave) = std::sync::mpsc::channel::<()>();
        let program = program(opened.port, move |stream| {
            stream.write_all(ask.as_bytes()).unwrap();
            assert!(head(stream).starts_with(b"HTTP/1.1 200 OK\r\n"));
            assert_eq!(take(stream, 2), b"ok");
            leave.recv().unwrap();
            stream.write_all(last).unwrap();
        });
        drive(
            &mut opened.gate,
            |gate| {
                gate.open
                    .iter()
                    .any(|connection| connection.received == 40 && connection.to_cell.is_empty())
            },
            "the program answered",
        );
        answered.send(()).unwrap();
        program.join().unwrap();
        opened.gate.the_cell_ended();
        done.send(()).unwrap();
        server.join().unwrap();
        assert_eq!(opened.gate.told().connections, 1);
        line(&opened, 0).ended
    }

    #[test]
    fn a_connection_the_program_had_closed_is_closed_when_the_cell_ends() {
        // As `curl` does: it has its answer, closes, and is gone before the
        // server, which is far away, has closed its own side.
        assert_eq!(left_by_the_program(b""), "closed");
        // What it said last never went on: that is cut.
        assert_eq!(
            left_by_the_program(b"GET / HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n"),
            "cut"
        );
    }

    #[test]
    fn a_tunnel_the_program_left_without_a_word_is_closed_when_the_cell_ends() {
        let (done, wait) = mpsc::channel::<()>();
        let (port, server) = served(move |_| wait.recv().unwrap());
        let mut opened = opened(
            &[&format!("tls.test:{port}"), &format!("127.0.0.0/8:{port}")],
            false,
        );
        remembered(
            &mut opened,
            "tls.test",
            Ok(vec![IpAddr::V4(Ipv4Addr::LOCALHOST)]),
        );
        let (told, leave) = mpsc::channel::<()>();
        let asking = program(opened.port, move |stream| {
            stream.write_all(&by_name(b"tls.test", port)).unwrap();
            assert_eq!(take(stream, 2), [5, 0]);
            assert_eq!(take(stream, 10), made([127, 0, 0, 1], port));
            leave.recv().unwrap();
        });
        drive(
            &mut opened.gate,
            |gate| {
                gate.open.iter().any(|connection| {
                    connection.step == Step::Relaying && connection.to_cell.is_empty()
                })
            },
            "the tunnel made",
        );
        // Its hello is still waited for, and none will come.
        assert!(opened.gate.open[0].hello.is_some());
        told.send(()).unwrap();
        asking.join().unwrap();
        opened.gate.the_cell_ended();
        done.send(()).unwrap();
        server.join().unwrap();
        assert_eq!(line(&opened, 0).ended, "closed");
    }

    #[test]
    fn a_stop_cuts_what_the_program_lets_go_of_as_the_cell_is_ended() {
        // The other side goes as soon as the gate lets go of its side, as a
        // server does that has said all it has. Ended like that, a connection
        // is one the program closed. This one was not.
        let (port, server) = served(|stream| {
            assert!(all(stream).is_empty());
        });
        let mut opened = opened(&[&format!("127.0.0.1:{port}")], false);
        let ask = format!("CONNECT 127.0.0.1:{port} HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n");
        let one = program(opened.port, move |stream| {
            stream.write_all(ask.as_bytes()).unwrap();
            assert!(head(stream).starts_with(b"HTTP/1.1 200 Connection established\r\n"));
            // It goes as a process does that is ended: its side is let go
            // of, and it reads nothing of what it is told.
        });
        drive(
            &mut opened.gate,
            |gate| {
                gate.open.iter().any(|connection| {
                    connection.step == Step::Relaying && connection.remote.is_some()
                })
            },
            "the connection made",
        );
        // The launcher passes a stop on from here: the gate is told first.
        opened.gate.the_cell_is_ending();
        one.join().unwrap();
        drive(
            &mut opened.gate,
            |gate| gate.open.is_empty(),
            "the connection cut",
        );
        server.join().unwrap();
        let first = line(&opened, 0);
        assert_eq!(first.ended, "cut");
        assert_eq!(first.why, None);
        assert_eq!(opened.gate.told().connections, 1);
        // The gate itself is not closed by it: the cell may take a while to
        // end, and what it asks for until then is answered as before.
        assert!(opened.gate.broken.is_none());
        let (other, server) = served(|stream| {
            assert!(all(stream).is_empty());
        });
        let mut rules = the_rules(&[&format!("127.0.0.1:{port}")]);
        rules.take(Rule::parse(&format!("127.0.0.1:{other}")).unwrap());
        opened.gate.rules = rules;
        let ask = format!("CONNECT 127.0.0.1:{other} HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n");
        let two = program(opened.port, move |stream| {
            stream.write_all(ask.as_bytes()).unwrap();
            assert!(head(stream).starts_with(b"HTTP/1.1 200 Connection established\r\n"));
        });
        // The gate is seen to until the program is answered, lets go of its
        // side as it ends, and the line says so.
        drive(
            &mut opened.gate,
            |gate| gate.told().connections == 2,
            "the second connection cut",
        );
        two.join().unwrap();
        assert!(opened.gate.open.is_empty());
        server.join().unwrap();
        assert_eq!(line(&opened, 1).ended, "cut");
    }

    #[test]
    fn a_line_that_cannot_be_kept_closes_the_gate() {
        let mut opened = opened(&["127.0.0.1:9"], true);
        let refused = program(opened.port, |stream| {
            stream.write_all(&socks([127, 0, 0, 1], 9)).unwrap();
            assert_eq!(take(stream, 2), [5, 0]);
            let _ = all(stream);
        });
        drive(
            &mut opened.gate,
            |gate| gate.broken.is_some(),
            "the gate broken",
        );
        let why = opened.gate.broken.clone().unwrap();
        assert!(
            why.ends_with("cannot keep the line of a connection the cell made: the record is gone"),
            "{why}"
        );
        assert!(opened.gate.open.is_empty());
        assert!(opened.gate.listeners.is_empty());
        refused.join().unwrap();
        // Nothing listens for the cell any more.
        let refused = TcpStream::connect(("127.0.0.1", opened.port)).unwrap_err();
        assert_eq!(refused.kind(), io::ErrorKind::ConnectionRefused);
        // It was counted, though it could not be kept.
        assert_eq!(opened.gate.told().failed, 1);
    }

    #[test]
    fn a_name_reaches_only_what_is_on_the_public_internet_unless_its_range_is_granted() {
        let mut opened = opened(&["private.test:9", "local.test:9"], false);
        let local = IpAddr::V4(Ipv4Addr::LOCALHOST);
        let private = IpAddr::V4(Ipv4Addr::new(10, 1, 2, 3));
        remembered(&mut opened, "private.test", Ok(vec![private]));
        remembered(&mut opened, "local.test", Ok(vec![local]));
        remembered(
            &mut opened,
            "gone.test",
            Err(String::from("Name or service not known")),
        );
        // One after another, so that the lines are kept in this order: three
        // programs started together are not taken in the order they started.
        let not_public = program(opened.port, |stream| {
            stream.write_all(&by_name(b"private.test", 9)).unwrap();
            assert_eq!(take(stream, 2), [5, 0]);
            assert_eq!(take(stream, 10), REFUSED);
            assert!(all(stream).is_empty());
        });
        drive(
            &mut opened.gate,
            |gate| gate.told().connections == 1,
            "the first refusal",
        );
        not_public.join().unwrap();
        // The loopback is not public either: the name alone does not reach it.
        let loopback_by_name = program(opened.port, |stream| {
            stream.write_all(&by_name(b"local.test", 9)).unwrap();
            assert_eq!(take(stream, 2), [5, 0]);
            assert_eq!(take(stream, 10), REFUSED);
        });
        drive(
            &mut opened.gate,
            |gate| gate.told().connections == 2,
            "the second refusal",
        );
        loopback_by_name.join().unwrap();
        // A name no rule names is refused before anything is asked of it.
        let not_named = program(opened.port, |stream| {
            stream.write_all(&by_name(b"gone.test", 9)).unwrap();
            assert_eq!(take(stream, 2), [5, 0]);
            assert_eq!(take(stream, 10), REFUSED);
        });
        drive(
            &mut opened.gate,
            |gate| gate.told().connections == 3,
            "the third refusal",
        );
        not_named.join().unwrap();
        for at in 0..2 {
            let line = line(&opened, at);
            assert_eq!(line.ended, "refused", "{line:?}");
            assert_eq!(line.reached, None);
            assert_eq!(
                line.why.as_deref(),
                Some(
                    "what the name resolves to is not on the public internet, and no rule of \
                     the gate grants its range"
                )
            );
        }
        assert_eq!(opened.gate.told().refused, 3);
    }

    #[test]
    fn what_a_granted_name_resolves_to_is_reached_where_granted_and_left_where_not() {
        let (port, server) = served(|stream| {
            stream.write_all(b"yes").unwrap();
        });
        let mut opened = opened(
            &[
                &format!("mixed.test:{port}"),
                &format!("gone.test:{port}"),
                &format!("127.0.0.0/8:{port}"),
            ],
            false,
        );
        let local = IpAddr::V4(Ipv4Addr::LOCALHOST);
        let private = IpAddr::V4(Ipv4Addr::new(10, 1, 2, 3));
        remembered(&mut opened, "mixed.test", Ok(vec![private, local]));
        remembered(
            &mut opened,
            "gone.test",
            Err(String::from("Name or service not known")),
        );
        // Of what it resolved to, what is granted is reached; the rest is left.
        let some = program(opened.port, move |stream| {
            stream.write_all(&by_name(b"mixed.test", port)).unwrap();
            assert_eq!(take(stream, 2), [5, 0]);
            assert_eq!(take(stream, 10), made([127, 0, 0, 1], port));
            assert_eq!(all(stream), b"yes");
        });
        let not_found = program(opened.port, move |stream| {
            stream.write_all(&by_name(b"gone.test", port)).unwrap();
            assert_eq!(take(stream, 2), [5, 0]);
            assert_eq!(take(stream, 10)[1], NOT_REACHED);
        });
        drive(
            &mut opened.gate,
            |gate| gate.told().connections == 2,
            "two connections",
        );
        for asked in [some, not_found] {
            asked.join().unwrap();
        }
        server.join().unwrap();
        let lines: Vec<Ended> = opened.lines.lock().unwrap().clone();
        let mixed = lines
            .iter()
            .find(|line| line.name.as_deref() == Some("mixed.test"))
            .unwrap();
        assert_eq!(mixed.ended, "closed");
        assert_eq!(mixed.port, Some(port));
        assert_eq!(
            mixed.reached,
            Some(format!("127.0.0.1:{port}").parse().unwrap())
        );
        assert_eq!(mixed.received, 3);
        let gone = lines
            .iter()
            .find(|line| line.name.as_deref() == Some("gone.test"))
            .unwrap();
        assert_eq!(gone.ended, "failed");
        assert_eq!(
            gone.why.as_deref(),
            Some("the name was not resolved: Name or service not known")
        );
        assert_eq!(
            (opened.gate.told().refused, opened.gate.told().failed),
            (0, 1)
        );
    }

    /// More programs than there are places for connect to a gate, and every one
    /// says half of a greeting. Then each place runs out of time in its turn.
    /// The most that were held at once, and what the gate told at the end.
    ///
    /// `None` where the machine stood still for as long as a connection has: one
    /// that was only just taken runs out of time then before it is read. It said
    /// nothing, so it has no line, and the lines do not count the programs.
    fn all_places_taken(asked: usize) -> Option<(usize, Told)> {
        let mut opened = opened(&["127.0.0.1:9"], false);
        let port = opened.port;
        let connected = Arc::new(AtomicBool::new(false));
        let said = Arc::clone(&connected);
        let programs = thread::spawn(move || {
            let mut sides = Vec::new();
            for _ in 0..asked {
                sides.push(TcpStream::connect(("127.0.0.1", port)).unwrap());
            }
            said.store(true, Ordering::SeqCst);
            for side in &mut sides {
                side.write_all(&[5, 1]).unwrap();
            }
            for side in &mut sides {
                assert!(all(side).is_empty());
            }
        });
        let mut most = 0;
        let mut stood_still = false;
        // One turn of the gate. No place runs out of time by itself: how fast
        // the machine is does not say how many places there are.
        // Waiting for the programs to come is no standing still, and is done
        // before the turn is timed: what is there then is there in the turn.
        let mut turn = |gate: &mut Gate| {
            let until = gate.until();
            sys::signal::wait_with(&mut gate.wanted().0, until).unwrap();
            let began = Instant::now();
            gate.wait().unwrap();
            for connection in &mut gate.open {
                connection.deadline = u64::MAX;
            }
            most = most.max(gate.open.len());
            stood_still |= began.elapsed() >= Duration::from_nanos(LIMIT);
            stood_still
        };
        let began = Instant::now();
        let full = |gate: &Gate| connected.load(Ordering::SeqCst) && gate.open.len() >= AT_ONCE;
        while !full(&opened.gate) {
            assert!(
                began.elapsed() < Duration::from_secs(60),
                "{} of {asked} taken",
                opened.gate.open.len()
            );
            if turn(&mut opened.gate) {
                // Its programs see their other side go, each in its own way.
                drop(opened);
                let _ = programs.join();
                return None;
            }
        }
        // Nothing ended while the places were taken, and nothing is taken
        // from the listener until one is free.
        assert_eq!(opened.gate.told().connections, 0);
        // Each place runs out of time in its turn, as one does whose limit
        // is up: the program next in line on the listener is taken to it.
        // Only one whose greeting was read is made to: one that said nothing
        // has no line, and is not what is counted here.
        while opened.gate.told().connections < asked as u64 {
            assert!(
                began.elapsed() < Duration::from_secs(60),
                "{:?}",
                opened.gate.told()
            );
            if let Some(at) = opened
                .gate
                .open
                .iter()
                .position(|connection| !connection.held.is_empty())
            {
                opened.gate.open[at].deadline = 0;
            }
            if opened.gate.open.is_empty() {
                // One that found the listener full is a second or more in
                // coming. The gate waits for it; this one only wakes the gate.
                thread::sleep(Duration::from_millis(20));
                drop(TcpStream::connect(("127.0.0.1", port)));
            }
            if turn(&mut opened.gate) {
                drop(opened);
                let _ = programs.join();
                return None;
            }
        }
        programs.join().unwrap();
        Some((most, opened.gate.told()))
    }

    #[test]
    fn the_gate_holds_so_many_connections_at_once_and_no_more() {
        let asked = AT_ONCE + 40;
        let (most, told) = (0..20)
            .find_map(|_| all_places_taken(asked))
            .expect("the machine stood still for a second in each of twenty tries");
        assert_eq!(most, AT_ONCE);
        assert_eq!(told.connections, asked as u64);
        assert_eq!(told.refused, asked as u64);
    }

    #[test]
    fn the_port_of_a_gate_is_drawn_from_the_id() {
        assert_eq!(Gate::port_for(&"0".repeat(64)), 1024);
        assert_eq!(Gate::port_for(""), 1024);
        assert_eq!(Gate::port_for("not hexa"), 1024);
        for id in ["ffffffff", "00000001", "deadbeef", "0000ffff"] {
            let port = Gate::port_for(id);
            assert!((1024..u16::MAX).contains(&port), "{id}: {port}");
        }
        assert_ne!(Gate::port_for("00000001"), Gate::port_for("00000002"));
    }

    #[test]
    fn what_the_resolver_said_is_read() {
        let local = || {
            vec![
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                IpAddr::V6(Ipv6Addr::LOCALHOST),
            ]
        };
        assert_eq!(resolution("127.0.0.1\n::1\n"), Ok(local()));
        assert_eq!(resolution("127.0.0.1\r\n::1"), Ok(local()));
        assert_eq!(
            resolution("!Name or service not known\n"),
            Err(String::from("Name or service not known"))
        );
        assert_eq!(
            resolution(""),
            Err(String::from("the resolver said nothing"))
        );
        assert_eq!(
            resolution("\n \n"),
            Err(String::from("the resolver said nothing"))
        );
        let not_an_address = || {
            Err(String::from(
                "the resolver said something that is not an address",
            ))
        };
        assert_eq!(resolution("127.0.0.1\n!why\n"), not_an_address());
        assert_eq!(resolution("127.0.0.1\nlocalhost\n"), not_an_address());
        assert_eq!(resolution("!\n"), Err(String::new()));
    }

    #[test]
    fn a_rule_that_grants_the_loopback_says_so() {
        let rules = |items: &[&str]| {
            items.iter().fold(Rules::default(), |mut rules, item| {
                rules.take(Rule::parse(item).unwrap());
                rules
            })
        };
        assert!(!rules(&[]).reaches_loopback());
        assert!(!rules(&["example.com"]).reaches_loopback());
        assert!(!rules(&["8.8.8.8", "10.0.0.0/8", "localhost"]).reaches_loopback());
        assert!(rules(&["127.0.0.1:8080"]).reaches_loopback());
        assert!(rules(&["8.8.8.8", "127.0.0.0/8"]).reaches_loopback());
        assert!(rules(&["[::1]:443"]).reaches_loopback());
        assert!(rules(&["0.0.0.0/0:53"]).reaches_loopback());
        assert!(rules(&["localhost", "::1"]).reaches_loopback());
        // The loopback as the address of the sixth version that carries it.
        assert!(rules(&["[::ffff:127.0.0.1]:8080"]).reaches_loopback());
        assert!(rules(&["[64:ff9b::7f00:1]"]).reaches_loopback());
        assert!(!rules(&["[::ffff:127.0.0.2]"]).reaches_loopback());
        // A range of the sixth version wider than the space that carries the
        // fourth reaches the loopback of the fourth in neither form: it is as
        // the gate judges it.
        assert!(!rules(&["[::ffff:0:0/95]"]).reaches_loopback());
        assert!(!rules(&["[64:ff9b::/95]"]).reaches_loopback());
        assert!(rules(&["[::ffff:0:0/96]"]).reaches_loopback());
        assert!(rules(&["[64:ff9b::/96]"]).reaches_loopback());
        assert!(rules(&["[::/0]"]).reaches_loopback());
    }

    #[test]
    fn each_request_on_a_connection_the_program_keeps_is_carried_with_its_address_taken_out() {
        // A server that keeps the connection, as Python's own does: it does
        // not take a request in the form a proxy is asked in.
        let (port, server) = served_at(|stream, port| {
            for path in ["/one", "/two", "/three"] {
                assert_eq!(request_on(stream), carried("GET", port, path, ""));
                stream.write_all(&answered(path)).unwrap();
            }
            // It was not told to close: the program closes.
            assert!(all(stream).is_empty());
        });
        let mut opened = opened(&[&format!("127.0.0.1:{port}")], false);
        let mut said: Vec<u8> = Vec::new();
        // A line that is empty before a request is passed over, as a server
        // passes over it.
        said.extend(b"\r\n");
        for path in ["/one", "/two", "/three"] {
            said.extend(asking("GET", port, path, ""));
        }
        let sent = said.len() as u64 - 2 - 3 * format!("http://127.0.0.1:{port}").len() as u64;
        let received: usize = ["/one", "/two", "/three"]
            .iter()
            .map(|what| answered(what).len())
            .sum();
        // All in one write, as a program that does not wait for an answer
        // sends them.
        let program = program(opened.port, move |stream| {
            stream.write_all(&said).unwrap();
            for what in ["/one", "/two", "/three"] {
                assert_eq!(take(stream, answered(what).len()), answered(what));
            }
            stream.shutdown(Shutdown::Write).unwrap();
            assert!(all(stream).is_empty());
        });
        drive(
            &mut opened.gate,
            |gate| gate.told().connections == 1,
            "one connection",
        );
        server.join().unwrap();
        program.join().unwrap();
        let line = line(&opened, 0);
        assert_eq!(line.ended, "closed");
        assert_eq!(line.requests, 3);
        assert_eq!(line.sent, sent);
        assert_eq!(line.received, received as u64);
    }

    #[test]
    fn what_is_in_a_body_goes_on_as_it_came_and_is_taken_for_no_request() {
        let (port, server) = served_at(|stream, port| {
            let inside = asking("GET", port, "/inside", "");
            let mut wanted = carried(
                "POST",
                port,
                "/upload",
                &format!("Content-Length: {}\r\n", inside.len()),
            );
            // A body that is a request in the form a proxy is asked in: a
            // program that means to get past the gate sends that.
            wanted.extend(&inside);
            assert_eq!(request_on(stream), wanted);
            // The request after the body is carried as the first was.
            assert_eq!(request_on(stream), carried("GET", port, "/after", ""));
            stream.write_all(&answered("one")).unwrap();
            stream.write_all(&answered("two")).unwrap();
            assert!(all(stream).is_empty());
        });
        let mut opened = opened(&[&format!("127.0.0.1:{port}")], false);
        let inside = asking("GET", port, "/inside", "");
        let mut said = asking(
            "POST",
            port,
            "/upload",
            &format!("Content-Length: {}\r\n", inside.len()),
        );
        said.extend(&inside);
        said.extend(asking("GET", port, "/after", ""));
        let sent = said.len() as u64 - 2 * format!("http://127.0.0.1:{port}").len() as u64;
        let program = program(opened.port, move |stream| {
            stream.write_all(&said).unwrap();
            assert_eq!(take(stream, answered("one").len()), answered("one"));
            assert_eq!(take(stream, answered("two").len()), answered("two"));
            stream.shutdown(Shutdown::Write).unwrap();
            assert!(all(stream).is_empty());
        });
        drive(
            &mut opened.gate,
            |gate| gate.told().connections == 1,
            "one connection",
        );
        server.join().unwrap();
        program.join().unwrap();
        let line = line(&opened, 0);
        assert_eq!(line.ended, "closed");
        assert_eq!(line.requests, 2);
        assert_eq!(line.sent, sent);
        assert_eq!(
            line.received,
            (answered("one").len() + answered("two").len()) as u64
        );
    }

    #[test]
    fn a_chunked_body_is_read_past_to_the_request_after_it() {
        const CHUNKS: &[u8] = b"5\r\nhello\r\n6\r\n world\r\n0\r\nX-End: yes\r\n\r\n";
        let (port, server) = served_at(|stream, port| {
            // All the program says, as the other side takes it: the chunks
            // and the lines after the last one as they came.
            let came = all(stream);
            let mut wanted = carried("POST", port, "/chunked", "Transfer-Encoding: chunked\r\n");
            wanted.extend(CHUNKS);
            wanted.extend(carried("GET", port, "/after", ""));
            assert_eq!(came, wanted);
            stream.write_all(&answered("one")).unwrap();
            stream.write_all(&answered("two")).unwrap();
        });
        let mut opened = opened(&[&format!("127.0.0.1:{port}")], false);
        let mut said = asking("POST", port, "/chunked", "Transfer-Encoding: chunked\r\n");
        said.extend(CHUNKS);
        said.extend(asking("GET", port, "/after", ""));
        let sent = said.len() as u64 - 2 * format!("http://127.0.0.1:{port}").len() as u64;
        let program = program(opened.port, move |stream| {
            stream.write_all(&said).unwrap();
            stream.shutdown(Shutdown::Write).unwrap();
            assert_eq!(take(stream, answered("one").len()), answered("one"));
            assert_eq!(take(stream, answered("two").len()), answered("two"));
            assert!(all(stream).is_empty());
        });
        drive(
            &mut opened.gate,
            |gate| gate.told().connections == 1,
            "one connection",
        );
        server.join().unwrap();
        program.join().unwrap();
        let line = line(&opened, 0);
        assert_eq!(line.ended, "closed");
        assert_eq!(line.requests, 2);
        assert_eq!(line.sent, sent);
    }

    #[test]
    fn a_request_for_another_place_on_the_same_connection_moves_it_and_keeps_a_line_for_each() {
        let (first, first_server) = served_at(|stream, first| {
            assert_eq!(request_on(stream), carried("GET", first, "/here", ""));
            stream.write_all(&answered("first")).unwrap();
            // The gate let go of it, for the other place.
            assert!(all(stream).is_empty());
        });
        let (second, second_server) = served_at(|stream, second| {
            assert_eq!(request_on(stream), carried("GET", second, "/there", ""));
            stream.write_all(&answered("second")).unwrap();
            assert!(all(stream).is_empty());
        });
        let mut opened = opened(
            &[
                &format!("127.0.0.1:{first}"),
                &format!("127.0.0.1:{second}"),
            ],
            false,
        );
        // One that waits for an answer before it asks again, as programs do.
        let program = program(opened.port, move |stream| {
            stream
                .write_all(&asking("GET", first, "/here", ""))
                .unwrap();
            assert_eq!(take(stream, answered("first").len()), answered("first"));
            stream
                .write_all(&asking("GET", second, "/there", ""))
                .unwrap();
            assert_eq!(take(stream, answered("second").len()), answered("second"));
            stream.shutdown(Shutdown::Write).unwrap();
            assert!(all(stream).is_empty());
        });
        drive(
            &mut opened.gate,
            |gate| gate.told().connections == 2,
            "two lines",
        );
        first_server.join().unwrap();
        second_server.join().unwrap();
        program.join().unwrap();
        let lines = opened.lines.lock().unwrap();
        assert_eq!(lines.len(), 2, "{lines:?}");
        assert_eq!(
            lines[0].asked.as_deref(),
            Some(format!("127.0.0.1:{first}").as_str())
        );
        assert_eq!(lines[0].ended, "moved");
        assert_eq!(lines[0].why, None);
        assert_eq!(lines[0].requests, 1);
        assert_eq!(
            lines[0].sent,
            (asking("GET", first, "/here", "").len() - format!("http://127.0.0.1:{first}").len())
                as u64
        );
        assert_eq!(lines[0].received, answered("first").len() as u64);
        assert_eq!(
            lines[1].asked.as_deref(),
            Some(format!("127.0.0.1:{second}").as_str())
        );
        assert_eq!(lines[1].ended, "closed");
        assert_eq!(lines[1].requests, 1);
        assert_eq!(lines[1].received, answered("second").len() as u64);
        assert_eq!(opened.gate.told().connections, 2);
        assert_eq!(opened.gate.told().refused, 0);
        assert_eq!(opened.gate.told().sent, lines[0].sent + lines[1].sent);
        assert_eq!(
            opened.gate.told().received,
            lines[0].received + lines[1].received
        );
    }

    #[test]
    fn a_request_for_a_place_no_rule_names_on_a_kept_connection_is_refused_and_ends_it() {
        let (port, server) = served_at(|stream, port| {
            assert_eq!(request_on(stream), carried("GET", port, "/one", ""));
            stream.write_all(&answered("one")).unwrap();
            // Nothing of what was refused reaches this side.
            assert!(all(stream).is_empty());
        });
        // A place that listens and that no rule names: nothing may come to it.
        let nowhere = TcpListener::bind("127.0.0.1:0").unwrap();
        nowhere.set_nonblocking(true).unwrap();
        let other = nowhere.local_addr().unwrap().port();
        let mut opened = opened(&[&format!("127.0.0.1:{port}")], false);
        let program = program(opened.port, move |stream| {
            stream.write_all(&asking("GET", port, "/one", "")).unwrap();
            assert_eq!(take(stream, answered("one").len()), answered("one"));
            stream
                .write_all(&asking("GET", other, "/nowhere", ""))
                .unwrap();
            let said = all(stream);
            assert!(
                said.starts_with(b"HTTP/1.1 403 Forbidden\r\n"),
                "{}",
                String::from_utf8_lossy(&said)
            );
            assert!(
                said.ends_with(
                    format!("rsandbox: no rule of the gate names 127.0.0.1:{other}\n").as_bytes()
                ),
                "{}",
                String::from_utf8_lossy(&said)
            );
        });
        drive(
            &mut opened.gate,
            |gate| gate.told().connections == 2,
            "two lines",
        );
        assert!(matches!(
            nowhere.accept(),
            Err(ref error) if error.kind() == io::ErrorKind::WouldBlock
        ));
        server.join().unwrap();
        program.join().unwrap();
        // The place the connection went to has its line, and the request
        // refused has its own.
        let lines = opened.lines.lock().unwrap();
        assert_eq!(lines.len(), 2, "{lines:?}");
        assert_eq!(
            lines[0].asked.as_deref(),
            Some(format!("127.0.0.1:{port}").as_str())
        );
        assert_eq!(lines[0].ended, "moved");
        assert_eq!(lines[0].requests, 1);
        assert_eq!(lines[0].received, answered("one").len() as u64);
        assert_eq!(
            lines[1].asked.as_deref(),
            Some(format!("127.0.0.1:{other}").as_str())
        );
        assert_eq!(lines[1].ended, "refused");
        assert_eq!(
            lines[1].why.as_deref(),
            Some(format!("no rule of the gate names 127.0.0.1:{other}").as_str())
        );
        assert_eq!(
            (lines[1].requests, lines[1].sent, lines[1].received),
            (0, 0, 0)
        );
        assert_eq!(opened.gate.told().refused, 1);
    }

    #[test]
    fn a_request_whose_host_is_not_the_place_it_asks_for_is_refused() {
        let (port, server) = served_at(|stream, port| {
            assert_eq!(request_on(stream), carried("GET", port, "/one", ""));
            stream.write_all(&answered("one")).unwrap();
            // An address a rule grants is not asked for a name it serves.
            assert!(all(stream).is_empty());
        });
        let mut opened = opened(&[&format!("127.0.0.1:{port}")], false);
        let program = program(opened.port, move |stream| {
            stream.write_all(&asking("GET", port, "/one", "")).unwrap();
            assert_eq!(take(stream, answered("one").len()), answered("one"));
            stream
                .write_all(
                    format!(
                        "GET http://127.0.0.1:{port}/under-another-name HTTP/1.1\r\n\
                         Host: other.example\r\n\r\n"
                    )
                    .as_bytes(),
                )
                .unwrap();
            let said = all(stream);
            assert!(
                said.starts_with(b"HTTP/1.1 400 Bad Request\r\n"),
                "{}",
                String::from_utf8_lossy(&said)
            );
            assert!(
                said.ends_with(
                    b"rsandbox: the Host of the request is not the place its address asks for\n"
                ),
                "{}",
                String::from_utf8_lossy(&said)
            );
        });
        drive(
            &mut opened.gate,
            |gate| gate.told().connections == 1,
            "one line",
        );
        server.join().unwrap();
        program.join().unwrap();
        let line = line(&opened, 0);
        assert_eq!(line.ended, "refused");
        assert_eq!(
            line.why.as_deref(),
            Some("the Host of the request is not the place its address asks for")
        );
    }

    #[test]
    fn a_request_that_asks_to_upgrade_the_connection_turns_it_into_a_tunnel() {
        let (port, server) = served_at(|stream, port| {
            let request = request_on(stream);
            assert!(
                request.starts_with(b"GET /socket HTTP/1.1\r\n"),
                "{}",
                String::from_utf8_lossy(&request)
            );
            assert!(request.ends_with(b"Connection: Upgrade\r\nUpgrade: websocket\r\n\r\n"));
            stream
                .write_all(
                    b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n\
                     Connection: Upgrade\r\n\r\n",
                )
                .unwrap();
            // From there nothing is read: what looks like a request goes on
            // as it came, as on a tunnel made with `CONNECT`.
            let not_read = asking("GET", port, "/not-read", "");
            assert_eq!(take(stream, not_read.len()), not_read);
            stream.write_all(b"frames back").unwrap();
        });
        let mut opened = opened(&[&format!("127.0.0.1:{port}")], false);
        let program = program(opened.port, move |stream| {
            stream
                .write_all(&asking(
                    "GET",
                    port,
                    "/socket",
                    "Connection: Upgrade\r\nUpgrade: websocket\r\n",
                ))
                .unwrap();
            assert!(head(stream).starts_with(b"HTTP/1.1 101 Switching Protocols\r\n"));
            stream
                .write_all(&asking("GET", port, "/not-read", ""))
                .unwrap();
            stream.shutdown(Shutdown::Write).unwrap();
            assert_eq!(all(stream), b"frames back");
        });
        drive(
            &mut opened.gate,
            |gate| gate.told().connections == 1,
            "one connection",
        );
        server.join().unwrap();
        program.join().unwrap();
        let line = line(&opened, 0);
        assert_eq!(line.ended, "closed");
        assert_eq!(line.requests, 1);
    }

    #[test]
    fn connect_is_refused_on_a_connection_that_is_carried_as_it_is() {
        let (port, server) = served_at(|stream, port| {
            assert_eq!(request_on(stream), carried("GET", port, "/one", ""));
            stream.write_all(&answered("one")).unwrap();
            assert!(all(stream).is_empty());
        });
        let mut opened = opened(&[&format!("127.0.0.1:{port}")], false);
        let program = program(opened.port, move |stream| {
            stream.write_all(&asking("GET", port, "/one", "")).unwrap();
            assert_eq!(take(stream, answered("one").len()), answered("one"));
            stream
                .write_all(
                    format!("CONNECT 127.0.0.1:{port} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n")
                        .as_bytes(),
                )
                .unwrap();
            let said = all(stream);
            assert!(
                said.ends_with(
                    b"rsandbox: CONNECT is asked on a connection of its own, and not on one that is carried as it is\n"
                ),
                "{}",
                String::from_utf8_lossy(&said)
            );
        });
        drive(
            &mut opened.gate,
            |gate| gate.told().connections == 1,
            "one line",
        );
        server.join().unwrap();
        program.join().unwrap();
        assert_eq!(line(&opened, 0).ended, "refused");
    }

    #[test]
    fn a_body_not_written_as_the_protocol_writes_it_ends_the_connection() {
        let (port, server) = served_at(|stream, port| {
            assert_eq!(request_on(stream), carried("GET", port, "/one", ""));
            stream.write_all(&answered("one")).unwrap();
            // The head, where the gate had given it, and then nothing: the
            // line that is not a chunk's size reached no one.
            let came = all(stream);
            assert!(
                came.is_empty()
                    || came == carried("POST", port, "/chunked", "Transfer-Encoding: chunked\r\n"),
                "{}",
                String::from_utf8_lossy(&came)
            );
        });
        let mut opened = opened(&[&format!("127.0.0.1:{port}")], false);
        let program = program(opened.port, move |stream| {
            stream.write_all(&asking("GET", port, "/one", "")).unwrap();
            assert_eq!(take(stream, answered("one").len()), answered("one"));
            stream
                .write_all(&asking(
                    "POST",
                    port,
                    "/chunked",
                    "Transfer-Encoding: chunked\r\n",
                ))
                .unwrap();
            stream.write_all(b"five\r\n").unwrap();
            let said = all(stream);
            assert!(
                said.ends_with(
                    b"rsandbox: the body of a request is not written as the protocol writes it\n"
                ),
                "{}",
                String::from_utf8_lossy(&said)
            );
        });
        drive(
            &mut opened.gate,
            |gate| gate.told().connections == 1,
            "one line",
        );
        server.join().unwrap();
        program.join().unwrap();
        assert_eq!(line(&opened, 0).ended, "refused");
    }

    #[test]
    fn a_request_on_a_kept_connection_that_is_not_whole_in_time_is_refused() {
        let (port, server) = served_at(|stream, port| {
            assert_eq!(request_on(stream), carried("GET", port, "/one", ""));
            stream.write_all(&answered("one")).unwrap();
            // Half a request reaches no one.
            assert!(all(stream).is_empty());
        });
        let mut opened = opened(&[&format!("127.0.0.1:{port}")], false);
        let program = program(opened.port, move |stream| {
            stream.write_all(&asking("GET", port, "/one", "")).unwrap();
            assert_eq!(take(stream, answered("one").len()), answered("one"));
            stream
                .write_all(format!("GET http://127.0.0.1:{port}/half HTTP/1.1\r\nHo").as_bytes())
                .unwrap();
            // It sits on its side, open.
            let said = all(stream);
            assert!(
                said.ends_with(
                    b"rsandbox: the request was not whole 1 seconds after the program started it\n"
                ),
                "{}",
                String::from_utf8_lossy(&said)
            );
        });
        let began = Instant::now();
        drive(
            &mut opened.gate,
            |gate| gate.told().connections == 1,
            "one line",
        );
        // The limit was waited for.
        assert!(began.elapsed() >= Duration::from_millis(900));
        server.join().unwrap();
        program.join().unwrap();
        let line = line(&opened, 0);
        assert_eq!(line.ended, "refused");
        assert_eq!(
            line.why.as_deref(),
            Some("the request was not whole 1 seconds after the program started it")
        );
    }

    /// A request as the gate reads one, from what a program sends to a proxy.
    fn read_request(bytes: &[u8]) -> Request {
        match http_head(bytes) {
            Reading::Whole(Http::Forward(request), _) => request,
            _ => unreachable!("not a request of the web in absolute form"),
        }
    }

    #[test]
    fn a_request_pipelined_after_one_for_another_place_waits_for_the_move_with_its_body() {
        let (first, first_server) = served_at(|stream, first| {
            assert_eq!(request_on(stream), carried("GET", first, "/here", ""));
            // The gate let go of it for the other place: no answer of its own
            // is waited for.
            assert!(all(stream).is_empty());
        });
        let (second, second_server) = served_at(|stream, second| {
            // The request, with its body whole. The body is a request in the
            // form a proxy is asked in: it is not taken for one.
            let inside = asking("GET", second, "/inside", "");
            let mut wanted = carried(
                "POST",
                second,
                "/there",
                &format!("Content-Length: {}\r\n", inside.len()),
            );
            wanted.extend(&inside);
            assert_eq!(request_on(stream), wanted);
            stream.write_all(&answered("second")).unwrap();
            assert!(all(stream).is_empty());
        });
        let mut opened = opened(
            &[
                &format!("127.0.0.1:{first}"),
                &format!("127.0.0.1:{second}"),
            ],
            false,
        );
        let program = program(opened.port, move |stream| {
            // Both in one write, before the first place was reached: the
            // second waits for the connection to be moved, and its body
            // with it.
            let inside = asking("GET", second, "/inside", "");
            let mut said = asking("GET", first, "/here", "");
            said.extend(asking(
                "POST",
                second,
                "/there",
                &format!("Content-Length: {}\r\n", inside.len()),
            ));
            said.extend(&inside);
            stream.write_all(&said).unwrap();
            assert_eq!(take(stream, answered("second").len()), answered("second"));
            stream.shutdown(Shutdown::Write).unwrap();
            assert!(all(stream).is_empty());
        });
        let waited = AtomicBool::new(false);
        drive(
            &mut opened.gate,
            |gate| {
                if gate
                    .open
                    .iter()
                    .any(|connection| connection.moving.is_some())
                {
                    waited.store(true, Ordering::SeqCst);
                }
                gate.told().connections == 2
            },
            "two lines",
        );
        assert!(waited.load(Ordering::SeqCst), "the move did not wait");
        first_server.join().unwrap();
        second_server.join().unwrap();
        program.join().unwrap();
        let lines = opened.lines.lock().unwrap();
        assert_eq!(lines.len(), 2, "{lines:?}");
        assert_eq!(lines[0].ended, "moved");
        assert_eq!(lines[0].requests, 1);
        assert_eq!(
            lines[0].sent,
            carried("GET", first, "/here", "").len() as u64
        );
        assert_eq!(lines[1].ended, "closed");
        assert_eq!(lines[1].requests, 1);
        let body = asking("GET", second, "/inside", "");
        let mut sent = carried(
            "POST",
            second,
            "/there",
            &format!("Content-Length: {}\r\n", body.len()),
        );
        sent.extend(&body);
        assert_eq!(lines[1].sent, sent.len() as u64);
        assert_eq!(lines[1].received, answered("second").len() as u64);
        assert_eq!(opened.gate.told().refused, 0);
    }

    #[test]
    fn while_a_move_waits_nothing_more_is_read_of_the_program_and_what_it_says_then_goes_after() {
        const HALF: usize = 4096;
        let (first, first_server) = served_at(|stream, first| {
            assert_eq!(request_on(stream), carried("GET", first, "/here", ""));
            assert!(all(stream).is_empty());
        });
        let (second, second_server) = served_at(|stream, second| {
            assert_eq!(
                head(stream),
                carried(
                    "POST",
                    second,
                    "/there",
                    &format!("Content-Length: {}\r\n", 2 * HALF),
                )
            );
            // The body as the program said it, in two writes: in order.
            let mut wanted = vec![b'a'; HALF];
            wanted.extend(vec![b'b'; HALF]);
            assert_eq!(take(stream, 2 * HALF), wanted);
            stream.write_all(&answered("second")).unwrap();
            assert!(all(stream).is_empty());
        });
        let mut opened = opened(
            &[
                &format!("127.0.0.1:{first}"),
                &format!("127.0.0.1:{second}"),
            ],
            false,
        );
        let (seen_to, until_seen_to) = mpsc::channel::<()>();
        let (said_the_rest, wait_for_that) = mpsc::channel::<()>();
        let program = program(opened.port, move |stream| {
            let mut said = asking("GET", first, "/here", "");
            said.extend(asking(
                "POST",
                second,
                "/there",
                &format!("Content-Length: {}\r\n", 2 * HALF),
            ));
            said.extend(vec![b'a'; HALF]);
            stream.write_all(&said).unwrap();
            // The gate is seen to with this much first.
            until_seen_to.recv().unwrap();
            stream.write_all(&vec![b'b'; HALF]).unwrap();
            said_the_rest.send(()).unwrap();
            assert_eq!(take(stream, answered("second").len()), answered("second"));
            stream.shutdown(Shutdown::Write).unwrap();
            assert!(all(stream).is_empty());
        });
        // The second request was read, and waits: the first place is not
        // reached yet.
        drive(
            &mut opened.gate,
            |gate| {
                gate.open
                    .iter()
                    .any(|connection| connection.moving.is_some())
            },
            "the move waiting",
        );
        assert_eq!(opened.gate.open.len(), 1);
        assert_eq!(opened.gate.open[0].step, Step::Connecting);
        // While it waits, the program's side is not waited for, and nothing
        // is moved.
        let (_, who) = opened.gate.wanted();
        assert!(
            !who.iter()
                .any(|target| matches!(target, Target::CellRead(_))),
            "{who:?}"
        );
        opened.gate.given(0).unwrap();
        assert!(
            opened.gate.open[0].moving.is_some(),
            "moved before all was given to the place before"
        );
        // The program says the rest of its body meanwhile.
        seen_to.send(()).unwrap();
        wait_for_that.recv().unwrap();
        let (_, who) = opened.gate.wanted();
        assert!(
            !who.iter()
                .any(|target| matches!(target, Target::CellRead(_))),
            "{who:?}"
        );
        drive(
            &mut opened.gate,
            |gate| gate.told().connections == 2,
            "two lines",
        );
        first_server.join().unwrap();
        second_server.join().unwrap();
        program.join().unwrap();
        let lines = opened.lines.lock().unwrap();
        assert_eq!(lines.len(), 2, "{lines:?}");
        assert_eq!(lines[0].ended, "moved");
        assert_eq!(lines[1].ended, "closed");
        assert_eq!(lines[1].requests, 1);
        assert_eq!(
            lines[1].sent,
            (carried(
                "POST",
                second,
                "/there",
                &format!("Content-Length: {}\r\n", 2 * HALF),
            )
            .len()
                + 2 * HALF) as u64
        );
        assert_eq!(lines[1].received, answered("second").len() as u64);
        assert_eq!(opened.gate.told().refused, 0);
    }

    #[test]
    fn a_request_on_a_connection_whose_other_side_ended_is_refused_and_each_has_its_line() {
        let (first, first_server) = served_at(|stream, first| {
            assert_eq!(request_on(stream), carried("GET", first, "/here", ""));
            stream.write_all(&answered("first")).unwrap();
            // It said all it has, as a server does that keeps a connection
            // no longer.
        });
        // A place that listens and that a rule names: nothing may come to
        // it all the same.
        let other = TcpListener::bind("127.0.0.1:0").unwrap();
        other.set_nonblocking(true).unwrap();
        let other_port = other.local_addr().unwrap().port();
        let mut opened = opened(
            &[
                &format!("127.0.0.1:{first}"),
                &format!("127.0.0.1:{other_port}"),
            ],
            false,
        );
        let program = program(opened.port, move |stream| {
            stream
                .write_all(&asking("GET", first, "/here", ""))
                .unwrap();
            assert_eq!(take(stream, answered("first").len()), answered("first"));
            // The other side said all it has: the program is told that
            // nothing more comes.
            assert_eq!(stream.read(&mut [0u8; 1]).unwrap(), 0);
            // It asks again all the same.
            stream
                .write_all(&asking("GET", other_port, "/later", ""))
                .unwrap();
            let mut rest = Vec::new();
            let _ = stream.read_to_end(&mut rest);
        });
        drive(
            &mut opened.gate,
            |gate| gate.told().connections == 2,
            "two lines",
        );
        assert!(opened.gate.open.is_empty());
        assert!(
            matches!(
                other.accept(),
                Err(ref error) if error.kind() == io::ErrorKind::WouldBlock
            ),
            "the other place was asked"
        );
        first_server.join().unwrap();
        program.join().unwrap();
        // The place the connection went to has its line, as one that
        // ended; the request has its own, refused, under its own address.
        let lines = opened.lines.lock().unwrap();
        assert_eq!(lines.len(), 2, "{lines:?}");
        assert_eq!(lines[0].ended, "closed");
        assert_eq!(lines[0].requests, 1);
        assert_eq!(lines[0].received, answered("first").len() as u64);
        assert_eq!(
            lines[1].asked.as_deref(),
            Some(format!("127.0.0.1:{other_port}").as_str())
        );
        assert_eq!(lines[1].ended, "refused");
        assert_eq!(
            lines[1].why.as_deref(),
            Some("a request came on a connection the other side had ended")
        );
        assert_eq!(
            (lines[1].requests, lines[1].sent, lines[1].received),
            (0, 0, 0)
        );
        assert_eq!(opened.gate.told().refused, 1);
    }

    /// A socket whose other end takes nothing: what it holds is all that it
    /// gives to, and nothing is read of it.
    fn a_socket_nothing_is_taken_from() -> (TcpStream, TcpStream) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let mut full = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (end, _) = listener.accept().unwrap();
        full.set_nonblocking(true).unwrap();
        let said = [0u8; 16 * 1024];
        while !matches!(
            full.write(&said),
            Err(error) if error.kind() == io::ErrorKind::WouldBlock
        ) {}
        (full, end)
    }

    #[test]
    fn a_request_that_waited_for_a_move_is_not_made_once_the_other_side_ended() {
        // Both ways it comes to be seen to: when all was given to the place
        // before, and when that place took nothing more and the time ran
        // out.
        for by_time in [false, true] {
            let (first, first_server) = served_at(|stream, first| {
                assert_eq!(request_on(stream), carried("GET", first, "/here", ""));
                stream.write_all(&answered("first")).unwrap();
                // It said all it has.
            });
            // A place that listens and that a rule names: nothing may be
            // asked of it all the same.
            let other = TcpListener::bind("127.0.0.1:0").unwrap();
            other.set_nonblocking(true).unwrap();
            let other_port = other.local_addr().unwrap().port();
            let mut opened = opened(
                &[
                    &format!("127.0.0.1:{first}"),
                    &format!("127.0.0.1:{other_port}"),
                ],
                false,
            );
            let (release, until_released) = mpsc::channel::<()>();
            let program = program(opened.port, move |stream| {
                stream
                    .write_all(&asking("GET", first, "/here", ""))
                    .unwrap();
                assert_eq!(take(stream, answered("first").len()), answered("first"));
                // It is told that nothing more comes, and holds its side.
                assert_eq!(stream.read(&mut [0u8; 1]).unwrap(), 0);
                until_released.recv().unwrap();
            });
            drive(
                &mut opened.gate,
                |gate| gate.open.iter().any(|connection| connection.told_cell),
                "the program told",
            );
            assert_eq!(opened.gate.open.len(), 1, "the connection is gone");
            // A request for the other place that waits, as one does that was
            // read before all was given to the place before.
            let nothing = by_time.then(a_socket_nothing_is_taken_from);
            let request = read_request(&asking(
                "POST",
                other_port,
                "/there",
                "Content-Length: 4\r\n\r\n",
            ));
            {
                let connection = &mut opened.gate.open[0];
                connection.moving = Some(request);
                connection.after = b"body".to_vec();
                connection.leg = Some(Leg::Body(4));
                if let Some((full, _)) = &nothing {
                    // The place before takes nothing more, and the time ran
                    // out.
                    connection.remote = Some(full.try_clone().unwrap());
                    connection.to_remote.extend(b"not taken");
                    connection.deadline = 0;
                }
            }
            if by_time {
                opened.gate.wait().unwrap();
            } else {
                // All was given to the place before.
                opened.gate.given(0).unwrap();
                opened.gate.sweep().unwrap();
            }
            drop(nothing);
            assert!(opened.gate.open.is_empty());
            assert!(
                matches!(
                    other.accept(),
                    Err(ref error) if error.kind() == io::ErrorKind::WouldBlock
                ),
                "the other place was asked"
            );
            release.send(()).unwrap();
            program.join().unwrap();
            first_server.join().unwrap();
            let lines = opened.lines.lock().unwrap();
            assert_eq!(lines.len(), 2, "{lines:?}");
            assert_eq!(lines[0].ended, "closed");
            assert_eq!(lines[0].requests, 1);
            assert_eq!(lines[0].received, answered("first").len() as u64);
            assert_eq!(
                lines[1].asked.as_deref(),
                Some(format!("127.0.0.1:{other_port}").as_str())
            );
            assert_eq!(lines[1].ended, "refused");
            assert_eq!(
                lines[1].why.as_deref(),
                Some("the other side ended before the request for another place was made")
            );
            assert_eq!(
                (lines[1].requests, lines[1].sent, lines[1].received),
                (0, 0, 0)
            );
            assert_eq!(opened.gate.told().refused, 1);
        }
    }

    #[test]
    fn the_time_a_request_on_a_kept_connection_has_is_counted_from_its_first_byte() {
        let (port, server) = served_at(|stream, port| {
            assert_eq!(request_on(stream), carried("GET", port, "/one", ""));
            stream.write_all(&answered("one")).unwrap();
            // The gate refused on the connection: it let go of this side.
            assert!(all(stream).is_empty());
        });
        let mut opened = opened(&[&format!("127.0.0.1:{port}")], false);
        // A request whose head never ends: half of it, then the rest of
        // what there is of it.
        let mut later = format!("GET http://127.0.0.1:{port}/later HTTP/1.1\r\n");
        later.push_str(&format!("Host: 127.0.0.1:{port}\r\n"));
        let (first, second) = later.as_bytes().split_at(later.len() / 2);
        let (first, second) = (first.to_vec(), second.to_vec());
        let (seen_to, until_seen_to) = mpsc::channel::<()>();
        let (said_the_rest, until_that_is_read) = mpsc::channel::<()>();
        let half = first.len();
        let whole = half + second.len();
        let program = program(opened.port, move |stream| {
            stream.write_all(&asking("GET", port, "/one", "")).unwrap();
            assert_eq!(take(stream, answered("one").len()), answered("one"));
            // Half of a request, then the other half: never a whole one.
            stream.write_all(&first).unwrap();
            until_seen_to.recv().unwrap();
            stream.write_all(&second).unwrap();
            said_the_rest.send(()).unwrap();
            let said = all(stream);
            assert!(
                said.starts_with(b"HTTP/1.1 400 Bad Request\r\n"),
                "{}",
                String::from_utf8_lossy(&said)
            );
        });
        drive(
            &mut opened.gate,
            |gate| {
                gate.open
                    .first()
                    .is_some_and(|connection| connection.text.len() == half)
            },
            "the first half read",
        );
        let began = opened.gate.open[0].began;
        assert_eq!(opened.gate.open[0].deadline, began + LIMIT);
        // The clock is held while the halves change hands: what is seen to
        // is what the gate keeps, and not how fast the machine is.
        opened.gate.open[0].deadline = u64::MAX;
        seen_to.send(()).unwrap();
        until_that_is_read.recv().unwrap();
        drive(
            &mut opened.gate,
            |gate| {
                gate.open
                    .first()
                    .is_some_and(|connection| connection.text.len() == whole)
            },
            "the second half read",
        );
        // The time it has was not begun again with the second half.
        assert_eq!(opened.gate.open[0].began, began);
        assert_eq!(opened.gate.open[0].deadline, began + LIMIT);
        drive(
            &mut opened.gate,
            |gate| gate.told().connections == 1,
            "one line",
        );
        server.join().unwrap();
        program.join().unwrap();
        let line = line(&opened, 0);
        assert_eq!(line.ended, "refused");
        assert_eq!(
            line.why.as_deref(),
            Some("the request was not whole 1 seconds after the program started it")
        );
        assert_eq!(line.requests, 1);
    }

    #[test]
    fn the_first_line_of_an_answer_is_read_as_the_protocol_writes_it() {
        for switched_to_another_protocol in
            ["HTTP/1.1 101 Switching Protocols\r\n", "HTTP/1.0 101\r\n"]
        {
            assert!(switched(switched_to_another_protocol.as_bytes()));
        }
        for not in [
            "HTTP/1.1 200 OK\r\n",
            "HTTP/1.1 1010\r\n",
            "HTTP/1.1 1101 \r\n",
            "HTTP/1.1 101x\r\n",
            "HTTP/2 101\r\n",
            "HTTP/1.1 101\n",
            "\r\n",
            "",
        ] {
            assert!(!switched(not.as_bytes()), "{not:?}");
        }
    }

    #[test]
    fn a_line_that_does_not_end_as_the_protocol_writes_it_ends_the_connection() {
        let (port, server) = served_at(|stream, port| {
            assert_eq!(request_on(stream), carried("GET", port, "/one", ""));
            stream.write_all(&answered("one")).unwrap();
            // Nothing of what came after reaches this side.
            assert!(all(stream).is_empty());
        });
        let mut opened = opened(&[&format!("127.0.0.1:{port}")], false);
        let program = program(opened.port, move |stream| {
            stream.write_all(&asking("GET", port, "/one", "")).unwrap();
            assert_eq!(take(stream, answered("one").len()), answered("one"));
            // A line feed alone ends its lines: another server may read that
            // another way than the gate does, and the gate reads none of it.
            stream
                .write_all(
                    format!("GET http://127.0.0.1:{port}/two HTTP/1.1\nHost: 127.0.0.1:{port}\n\n")
                        .as_bytes(),
                )
                .unwrap();
            let said = all(stream);
            assert!(
                said.starts_with(b"HTTP/1.1 400 Bad Request\r\n"),
                "{}",
                String::from_utf8_lossy(&said)
            );
            assert!(
                said.ends_with(format!("rsandbox: {HEAD_NOT_AS_WRITTEN}\n").as_bytes()),
                "{}",
                String::from_utf8_lossy(&said)
            );
        });
        drive(
            &mut opened.gate,
            |gate| gate.told().connections == 1,
            "one line",
        );
        server.join().unwrap();
        program.join().unwrap();
        let line = line(&opened, 0);
        assert_eq!(line.ended, "refused");
        assert_eq!(line.why.as_deref(), Some(HEAD_NOT_AS_WRITTEN));
        assert_eq!(line.requests, 1);
    }

    #[test]
    fn a_chunk_line_that_does_not_end_as_the_protocol_writes_it_ends_the_connection() {
        let (port, server) = served_at(|stream, port| {
            let _ = port;
            // Nothing at all: what came after the head was not written as the
            // protocol writes it, and the request is refused before anything
            // of it is given to this side.
            assert!(all(stream).is_empty());
        });
        let mut opened = opened(&[&format!("127.0.0.1:{port}")], false);
        let program = program(opened.port, move |stream| {
            let mut said = asking("POST", port, "/chunked", "Transfer-Encoding: chunked\r\n");
            said.extend(b"5\nhello\n0\n\n");
            stream.write_all(&said).unwrap();
            let said = all(stream);
            assert!(
                said.starts_with(b"HTTP/1.1 400 Bad Request\r\n"),
                "{}",
                String::from_utf8_lossy(&said)
            );
            assert!(
                said.ends_with(
                    b"rsandbox: the body of a request is not written as the protocol writes it\n"
                ),
                "{}",
                String::from_utf8_lossy(&said)
            );
        });
        drive(
            &mut opened.gate,
            |gate| gate.told().connections == 1,
            "one line",
        );
        server.join().unwrap();
        program.join().unwrap();
        let line = line(&opened, 0);
        assert_eq!(line.ended, "refused");
        assert_eq!(line.why.as_deref(), Some(BODY_NOT_AS_WRITTEN));
    }

    #[test]
    fn a_request_that_asks_to_upgrade_the_connection_is_no_tunnel_where_the_other_side_does_not_switch()
     {
        let (port, server) = served_at(|stream, port| {
            let first = request_on(stream);
            assert!(
                first.ends_with(b"Connection: upgrade\r\nUpgrade: websocket\r\n\r\n"),
                "{}",
                String::from_utf8_lossy(&first)
            );
            // It does not switch: an ordinary answer, and the connection
            // goes on being read as it was.
            stream.write_all(&answered("no switch")).unwrap();
            // What the program said before that answer came is carried after
            // it, judged as any request.
            assert_eq!(request_on(stream), carried("GET", port, "/after", ""));
            stream.write_all(&answered("second")).unwrap();
            // Nothing of the request whose Host lies comes here.
            assert!(all(stream).is_empty());
        });
        let mut opened = opened(&[&format!("127.0.0.1:{port}")], false);
        let program = program(opened.port, move |stream| {
            // Both in one write: the second waits for the first line of the
            // answer to the first.
            let mut said = asking(
                "GET",
                port,
                "/socket",
                "Connection: upgrade\r\nUpgrade: websocket\r\n",
            );
            said.extend(asking("GET", port, "/after", ""));
            stream.write_all(&said).unwrap();
            assert_eq!(
                take(stream, answered("no switch").len()),
                answered("no switch")
            );
            assert_eq!(take(stream, answered("second").len()), answered("second"));
            // The gate still reads: a request whose Host is not the place it
            // asks for is refused.
            stream
                .write_all(
                    format!(
                        "GET http://127.0.0.1:{port}/under-another-name HTTP/1.1\r\n\
                         Host: other.example\r\n\r\n"
                    )
                    .as_bytes(),
                )
                .unwrap();
            let said = all(stream);
            assert!(
                said.starts_with(b"HTTP/1.1 400 Bad Request\r\n"),
                "{}",
                String::from_utf8_lossy(&said)
            );
            assert!(
                said.ends_with(
                    b"rsandbox: the Host of the request is not the place its address asks for\n"
                ),
                "{}",
                String::from_utf8_lossy(&said)
            );
        });
        drive(
            &mut opened.gate,
            |gate| gate.told().connections == 1,
            "one line",
        );
        server.join().unwrap();
        program.join().unwrap();
        let line = line(&opened, 0);
        assert_eq!(line.ended, "refused");
        assert_eq!(
            line.why.as_deref(),
            Some("the Host of the request is not the place its address asks for")
        );
        assert_eq!(line.requests, 2);
    }

    #[test]
    fn what_the_program_says_before_the_other_side_switches_goes_on_as_it_came_after_it() {
        let (port, server) = served_at(|stream, port| {
            let asked = request_on(stream);
            assert!(
                asked.ends_with(b"Connection: upgrade\r\nUpgrade: websocket\r\n\r\n"),
                "{}",
                String::from_utf8_lossy(&asked)
            );
            let _ = port;
            stream
                .write_all(
                    b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n\
                     Connection: Upgrade\r\n\r\n",
                )
                .unwrap();
            // Said before the switch was known to the gate: it goes on after
            // it, as it came.
            assert_eq!(take(stream, 5), b"early");
            stream.write_all(b"frames back").unwrap();
        });
        let mut opened = opened(&[&format!("127.0.0.1:{port}")], false);
        let program = program(opened.port, move |stream| {
            let mut said = asking(
                "GET",
                port,
                "/socket",
                "Connection: upgrade\r\nUpgrade: websocket\r\n",
            );
            said.extend(b"early");
            stream.write_all(&said).unwrap();
            assert!(head(stream).starts_with(b"HTTP/1.1 101 Switching Protocols\r\n"));
            assert_eq!(all(stream), b"frames back");
        });
        drive(
            &mut opened.gate,
            |gate| gate.told().connections == 1,
            "one connection",
        );
        server.join().unwrap();
        program.join().unwrap();
        let line = line(&opened, 0);
        assert_eq!(line.ended, "closed");
        assert_eq!(line.requests, 1);
    }

    /// What a server took on a tunnel, until the other side closed it: what
    /// came, or nothing where the connection was reset.
    fn taken_until_closed(stream: &mut TcpStream) -> Vec<u8> {
        let mut held = Vec::new();
        let _ = stream.read_to_end(&mut held);
        held
    }

    #[test]
    fn a_tunnel_to_a_name_carries_tls_only_to_the_server_it_names() {
        let hello = crate::tls::written(Some("tls.test"), &[], 1 << 14);
        let other = crate::tls::written(Some("other.test"), &[], 1 << 14);
        let unnamed = crate::tls::written(None, &[], 1 << 14);
        let plain = b"SSH-2.0-OpenSSH_9.9\r\n".to_vec();
        // One server for each tunnel, each saying what it took.
        let mut servers = Vec::new();
        let mut ports = Vec::new();
        for _ in 0..5 {
            let (sender, taken) = mpsc::channel();
            let (port, server) = served(move |stream| {
                sender.send(taken_until_closed(stream)).unwrap();
            });
            servers.push((server, taken));
            ports.push(port);
        }
        let rules: Vec<String> = ports
            .iter()
            .flat_map(|port| [format!("tls.test:{port}"), format!("127.0.0.0/8:{port}")])
            .collect();
        let rules: Vec<&str> = rules.iter().map(String::as_str).collect();
        let mut opened = opened(&rules, false);
        remembered(
            &mut opened,
            "tls.test",
            Ok(vec![IpAddr::V4(Ipv4Addr::LOCALHOST)]),
        );
        // Each tunnel in turn: what the program says, whether it is carried,
        // and how it says it (by socks, or by CONNECT), in pieces or whole.
        let cases: [(&str, Vec<u8>, bool, bool, bool); 5] = [
            ("named", hello.clone(), true, false, false),
            ("named, in pieces", hello.clone(), true, false, true),
            ("another server", other.clone(), false, true, false),
            ("no server", unnamed.clone(), false, false, false),
            ("not TLS", plain.clone(), true, false, false),
        ];
        for (at, (what, says, carried, by_connect, in_pieces)) in cases.iter().enumerate() {
            let port = ports[at];
            let sent = says.clone();
            let (by_connect, in_pieces) = (*by_connect, *in_pieces);
            let asking = program(opened.port, move |stream| {
                if by_connect {
                    let asked = format!(
                        "CONNECT tls.test:{port} HTTP/1.1\r\nHost: tls.test:{port}\r\n\r\n"
                    );
                    stream.write_all(asked.as_bytes()).unwrap();
                    assert!(head(stream).starts_with(b"HTTP/1.1 200 "));
                } else {
                    stream.write_all(&by_name(b"tls.test", port)).unwrap();
                    assert_eq!(take(stream, 2), [5, 0]);
                    assert_eq!(take(stream, 10), made([127, 0, 0, 1], port));
                }
                if in_pieces {
                    for piece in sent.chunks(7) {
                        stream.write_all(piece).unwrap();
                        thread::sleep(Duration::from_millis(5));
                    }
                } else {
                    stream.write_all(&sent).unwrap();
                }
                stream.shutdown(Shutdown::Write).unwrap();
                // A refused tunnel is closed: nothing comes back.
                assert!(taken_until_closed(stream).is_empty());
            });
            drive(
                &mut opened.gate,
                |gate| gate.told().connections == at as u64 + 1,
                what,
            );
            asking.join().unwrap();
            let taken = servers[at].1.recv().unwrap();
            let line = line(&opened, at);
            if *carried {
                assert_eq!(taken, *says, "{what}");
                assert_eq!(line.ended, "closed", "{what}: {line:?}");
                assert_eq!(line.sent, says.len() as u64, "{what}");
            } else {
                assert!(taken.is_empty(), "{what}: the other side took {taken:?}");
                assert_eq!(line.ended, "refused", "{what}: {line:?}");
                assert_eq!(line.sent, 0, "{what}");
            }
        }
        let tls: Vec<Option<String>> = (0..5).map(|at| line(&opened, at).tls).collect();
        assert_eq!(
            tls,
            [
                Some("tls.test".to_string()),
                Some("tls.test".to_string()),
                Some("other.test".to_string()),
                None,
                None
            ]
        );
        assert_eq!(
            line(&opened, 2).why.as_deref(),
            Some("the TLS hello names other.test, not tls.test, the name the tunnel was opened to")
        );
        assert_eq!(
            line(&opened, 3).why.as_deref(),
            Some("the TLS hello names no server; a tunnel to tls.test must name it")
        );
        assert_eq!(opened.gate.told().refused, 2);
        for (server, _) in servers {
            server.join().unwrap();
        }
    }

    #[test]
    fn a_tunnel_whose_hello_never_ends_is_refused_when_the_program_ends() {
        let (sender, taken) = mpsc::channel();
        let (port, server) = served(move |stream| {
            sender.send(taken_until_closed(stream)).unwrap();
        });
        let mut opened = opened(
            &[&format!("tls.test:{port}"), &format!("127.0.0.0/8:{port}")],
            false,
        );
        remembered(
            &mut opened,
            "tls.test",
            Ok(vec![IpAddr::V4(Ipv4Addr::LOCALHOST)]),
        );
        let hello = crate::tls::written(Some("tls.test"), &[], 1 << 14);
        let asking = program(opened.port, move |stream| {
            stream.write_all(&by_name(b"tls.test", port)).unwrap();
            assert_eq!(take(stream, 2), [5, 0]);
            assert_eq!(take(stream, 10), made([127, 0, 0, 1], port));
            stream.write_all(&hello[..hello.len() - 1]).unwrap();
            stream.shutdown(Shutdown::Write).unwrap();
            assert!(taken_until_closed(stream).is_empty());
        });
        drive(
            &mut opened.gate,
            |gate| gate.told().connections == 1,
            "the refusal",
        );
        asking.join().unwrap();
        assert!(taken.recv().unwrap().is_empty());
        let line = line(&opened, 0);
        assert_eq!(line.ended, "refused");
        assert_eq!(
            line.why.as_deref(),
            Some("the program ended before its TLS hello was whole")
        );
        server.join().unwrap();
    }

    #[test]
    fn a_tunnel_the_program_says_nothing_in_is_no_tls_and_is_carried() {
        let (port, server) = served(|stream| {
            stream.write_all(b"first").unwrap();
        });
        let mut opened = opened(
            &[&format!("tls.test:{port}"), &format!("127.0.0.0/8:{port}")],
            false,
        );
        remembered(
            &mut opened,
            "tls.test",
            Ok(vec![IpAddr::V4(Ipv4Addr::LOCALHOST)]),
        );
        let asking = program(opened.port, move |stream| {
            stream.write_all(&by_name(b"tls.test", port)).unwrap();
            assert_eq!(take(stream, 2), [5, 0]);
            assert_eq!(take(stream, 10), made([127, 0, 0, 1], port));
            // The other side speaks first, and the program says nothing.
            assert_eq!(all(stream), b"first");
        });
        drive(
            &mut opened.gate,
            |gate| gate.told().connections == 1,
            "the tunnel",
        );
        asking.join().unwrap();
        server.join().unwrap();
        let line = line(&opened, 0);
        assert_eq!(line.ended, "closed", "{line:?}");
        assert_eq!((line.sent, line.received), (0, 5));
        assert_eq!(line.tls, None);
    }
}
