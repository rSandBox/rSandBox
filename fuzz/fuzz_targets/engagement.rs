// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The rSandBox Project and contributors

//! The file of an engagement over any bytes. Whatever is read as one, what it
//! puts out of scope is refused in every form an address or a name is asked
//! for; an address is judged the same in each of its forms; a `--reach` that
//! it holds whole is allowed at the gate; and one that is not open allows
//! nothing at all.

#![no_main]

use libfuzzer_sys::fuzz_target;
use rsandbox_fuzz::engagement::{File, read};
use rsandbox_fuzz::gate::{Name, Place, Ports, Rule};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::Path;

/// Ports at the ends of what there is, and those of the web.
const PORTS: [u16; 6] = [1, 22, 80, 443, 8080, 65535];

/// An address in each form it can be asked for.
fn forms(address: IpAddr) -> Vec<IpAddr> {
    let mut forms = vec![address];
    if let IpAddr::V4(four) = address {
        let translated = 0x0064_ff9b_u128 << 96 | u128::from(u32::from(four));
        forms.push(IpAddr::V6(four.to_ipv6_mapped()));
        forms.push(IpAddr::V6(Ipv6Addr::from(translated)));
    }
    forms
}

/// A target as `--reach` reads it, and the ports it is for. One with a list
/// of ports is no rule, and is left to the unit tests.
fn as_a_rule(item: &str) -> Option<(Rule, Vec<u16>)> {
    let rule = Rule::parse(item).ok()?;
    let ports = match &rule {
        Rule::Name { ports, .. } | Rule::Net { ports, .. } => match ports {
            // Without a port: every one.
            Ports::Web => PORTS.to_vec(),
            Ports::One(port) => vec![*port],
        },
    };
    Some((rule, ports))
}

fuzz_target!(|data: &[u8]| {
    let Ok(engagement) = read(data, Path::new("/none")) else {
        return;
    };
    // What is read as an engagement is written again as the same one.
    let file: File = serde_json::from_slice(data).expect("what was read is its file");
    let again = serde_json::to_vec(&file).expect("a file is written");
    assert!(read(&again, Path::new("/none")).is_ok());
    let stated = engagement.stated();
    assert!(rsandbox_fuzz::record::is_digest(&stated.digest));
    let open = engagement.over().is_none();
    assert_eq!(engagement.time_limit(None).is_some(), open);
    assert!(engagement.time_limit(Some(7)).is_some_and(|left| left <= 7));

    let www = |name: &Name| Name::parse(&format!("www.{name}"));
    for item in file.out_of_scope.iter().take(16) {
        let Some((rule, ports)) = as_a_rule(item) else {
            continue;
        };
        for port in ports {
            match &rule {
                Rule::Name { name, .. } => {
                    assert!(engagement.allows(&Place::Name(name.clone()), port).is_err());
                    if let Ok(under) = www(name) {
                        assert!(engagement.allows(&Place::Name(under), port).is_err());
                    }
                }
                Rule::Net { address, .. } => {
                    for form in forms(*address) {
                        assert!(engagement.allows(&Place::Address(form), port).is_err());
                        // Nor is it reached by a name that resolves to it.
                        for pin in file.pins.iter().take(8) {
                            let name = Name::parse(&pin.name).expect("a pin is of a name");
                            assert!(!engagement.takes(&name, form, port));
                        }
                    }
                }
            }
        }
    }
    for item in file.in_scope.iter().take(16) {
        let Ok(rule) = Rule::parse(item) else {
            continue;
        };
        let Rule::Name { name, ports } = &rule else {
            continue;
        };
        if engagement.holds_not(&rule).is_none() {
            for port in PORTS.iter().filter(|port| match ports {
                Ports::Web => matches!(port, 80 | 443),
                Ports::One(one) => one == *port,
            }) {
                let asked = Place::Name(name.clone());
                assert_eq!(engagement.allows(&asked, *port).is_ok(), open);
            }
        }
    }
    // An address is one machine, however it is written.
    let some = [
        Ipv4Addr::LOCALHOST,
        Ipv4Addr::new(10, 1, 2, 3),
        Ipv4Addr::new(169, 254, 169, 254),
        Ipv4Addr::new(93, 184, 216, 34),
    ];
    for address in some {
        for port in PORTS {
            let judged: Vec<bool> = forms(IpAddr::V4(address))
                .into_iter()
                .map(|form| engagement.allows(&Place::Address(form), port).is_ok())
                .collect();
            assert!(
                judged.iter().all(|one| *one == judged[0]),
                "{address}: {judged:?}"
            );
            assert!(open || !judged[0]);
        }
    }
});
