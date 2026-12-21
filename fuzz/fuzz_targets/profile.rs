// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The rSandBox Project and contributors

//! The file of a profile over any bytes. Whatever is read as a profile, its
//! rules must be ones a profile may hold; and judged, they must decide the
//! same way every time: a person's approval never leaves a cell waiting for
//! one, a rule that denies is never overruled, an exposed cell needs a person
//! unless a rule of the profile names exposure, and with none of these the
//! cell is allowed.

#![no_main]

use libfuzzer_sys::fuzz_target;
use rsandbox_fuzz::posture::{Effect, Exposure, Posture, Reading, Verdict, judge};

fuzz_target!(|data: &[u8]| {
    let text = String::from_utf8_lossy(data);
    let Ok(profile) = rsandbox_fuzz::profiles::read(&text, "fuzz") else {
        return;
    };
    let names_exposure = profile.rules.iter().any(|rule| rule.exposure.is_some());
    for posture in [
        Posture::NothingToUndo,
        Posture::FileReversible,
        Posture::HasResidue,
    ] {
        for residue in [vec![], vec!["socket"], vec!["device"], vec!["network"]] {
            for exposed in [false, true] {
                let exposure = if exposed {
                    Exposure {
                        confidential: vec!["/srv/data".to_string()],
                        ways_out: vec!["network"],
                        exposed,
                    }
                } else {
                    Exposure::default()
                };
                let reading = Reading {
                    posture,
                    changes: Vec::new(),
                    residue: residue.clone(),
                    sockets: Vec::new(),
                    credentials: Vec::new(),
                    looked_everywhere: true,
                    exposure,
                };
                let for_it = |effect| {
                    profile
                        .rules
                        .iter()
                        .filter(|rule| rule.is_for(&reading) && rule.effect == effect)
                        .count()
                };
                for approved in [false, true] {
                    let expected = if for_it(Effect::Deny) > 0 {
                        Verdict::Deny
                    } else if approved {
                        // A person's approval is all the rest needed.
                        Verdict::Allow
                    } else if (exposed && !names_exposure) || for_it(Effect::RequireApproval) > 0 {
                        Verdict::NeedsAPerson
                    } else {
                        Verdict::Allow
                    };
                    let (verdict, reason) = judge(&reading, &profile.rules, approved);
                    assert_eq!(verdict, expected, "{verdict:?}");
                    assert_eq!(reason.is_some(), verdict != Verdict::Allow);
                    // A refused cell is told why in a sentence that names
                    // what it could have done.
                    let refused = reading.refusal(verdict, reason.as_deref());
                    assert_eq!(refused.is_some(), verdict != Verdict::Allow);
                    if let Some(refused) = refused {
                        assert!(refused.starts_with("nothing ran."), "{refused}");
                        assert!(refused.contains(posture.name()), "{refused}");
                        if let Some(reason) = reason {
                            assert!(refused.contains(&reason), "{refused}");
                        }
                    }
                }
            }
        }
    }
});
