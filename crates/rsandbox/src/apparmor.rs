// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The rSandBox Project and contributors

//! `rsandbox apparmor`: the AppArmor profile that lets this program build
//! cells where the system lets only programs with a profile create user
//! namespaces, as Ubuntu does by default since 24.04
//! (`kernel.apparmor_restrict_unprivileged_userns`).
//!
//! The profile is of the form Ubuntu ships for the programs it lets make
//! namespaces: it gives the program a name, allows it `userns`, and confines
//! nothing else (`flags=(unconfined)`). It attaches to the program by its
//! path, so it is printed for the path of this program as the kernel knows
//! it, every link followed, or for the paths given.
//!
//! What the system gives up by it: the restriction keeps a program without
//! privileges from the capabilities a user namespace holds, which reach
//! code of the kernel that programs without privileges otherwise never
//! reach. With the profile, this program has them while it builds a cell;
//! the command it runs has none of them, its filter refuses every call that
//! would make another namespace, and `no_new_privs` holds over it. A build
//! with debug assertions can take those locks off for its tests, so no
//! profile is printed for one.

use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

/// Print the profile, for the paths given or for this program.
pub fn run(args: &[OsString]) -> ExitCode {
    if args.iter().any(|arg| arg == "-h" || arg == "--help") {
        println!("{}", crate::usage::USAGE);
        return ExitCode::SUCCESS;
    }
    match profile_for(args) {
        Ok(profile) => {
            print!("{profile}");
            ExitCode::SUCCESS
        }
        Err(error) => {
            eprintln!("rsandbox apparmor: {error}");
            ExitCode::from(2)
        }
    }
}

fn profile_for(args: &[OsString]) -> Result<String, String> {
    if cfg!(debug_assertions) {
        return Err(
            "this is a build with debug assertions, which can take a cell's \
                    locks off for its tests; a profile would let it do that where the \
                    system forbids namespaces. Build with --release"
                .to_string(),
        );
    }
    let paths: Vec<PathBuf> = if args.is_empty() {
        let own = std::env::current_exe()
            .and_then(std::fs::canonicalize)
            .map_err(|error| format!("cannot find this program's own path: {error}"))?;
        vec![own]
    } else {
        args.iter().map(PathBuf::from).collect()
    };
    let paths: Vec<String> = paths
        .iter()
        .map(|path| attachable(path))
        .collect::<Result<_, _>>()?;
    Ok(profile(&paths))
}

/// A path as a profile can attach to it: absolute, and with no character
/// that AppArmor would read as a pattern, a quote, a variable or the end of
/// a rule. Such a path is refused, not escaped: a profile that attached to
/// more than the path asked for would be worse than none.
fn attachable(path: &Path) -> Result<String, String> {
    let text = path
        .to_str()
        .ok_or_else(|| format!("'{}' is not UTF-8", path.display()))?;
    if !text.starts_with('/') {
        return Err(format!("'{text}' is not an absolute path"));
    }
    if let Some(odd) = text.chars().find(|c| {
        c.is_whitespace()
            || c.is_control()
            || matches!(
                c,
                '*' | '?' | '[' | ']' | '{' | '}' | '^' | '"' | '\\' | '@' | '#' | ',' | '=' | '$'
            )
    }) {
        return Err(format!(
            "'{text}' holds '{odd}', which AppArmor reads as more than a letter of a path; \
             install the program where its path is plain"
        ));
    }
    Ok(text.to_string())
}

/// The profile, attached to every one of `paths`.
fn profile(paths: &[String]) -> String {
    let attached = match paths {
        [one] => one.clone(),
        many => format!("{{{}}}", many.join(",")),
    };
    format!(
        "# The AppArmor profile of rSandBox, printed by `rsandbox apparmor` {version}.\n\
         #\n\
         # It lets this program create the user namespaces a cell is made of, where\n\
         # kernel.apparmor_restrict_unprivileged_userns is 1, and confines nothing\n\
         # else. The command a cell runs gets none of the namespace's capabilities.\n\
         #\n\
         #   rsandbox apparmor | sudo tee /etc/apparmor.d/rsandbox\n\
         #   sudo apparmor_parser -r /etc/apparmor.d/rsandbox\n\
         \n\
         abi <abi/4.0>,\n\
         include <tunables/global>\n\
         \n\
         profile rsandbox {attached} flags=(unconfined) {{\n\
         \x20 userns,\n\
         \n\
         \x20 # Site-specific additions and overrides. See local/README for details.\n\
         \x20 include if exists <local/rsandbox>\n\
         }}\n",
        version = env!("CARGO_PKG_VERSION"),
    )
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn the_profile_attaches_to_the_paths_and_allows_namespaces_alone() {
        let one = profile(&["/usr/bin/rsandbox".to_string()]);
        assert!(
            one.contains("profile rsandbox /usr/bin/rsandbox flags=(unconfined) {\n  userns,\n"),
            "{one}"
        );
        assert!(
            one.starts_with("# The AppArmor profile of rSandBox"),
            "{one}"
        );
        assert!(
            one.contains("abi <abi/4.0>,\ninclude <tunables/global>\n"),
            "{one}"
        );
        assert!(
            one.ends_with("  include if exists <local/rsandbox>\n}\n"),
            "{one}"
        );
        // Every line that is not a comment is one of these, and nothing more.
        let rules: Vec<&str> = one
            .lines()
            .map(str::trim)
            .filter(|line| !line.is_empty() && !line.starts_with('#'))
            .collect();
        assert_eq!(
            rules,
            [
                "abi <abi/4.0>,",
                "include <tunables/global>",
                "profile rsandbox /usr/bin/rsandbox flags=(unconfined) {",
                "userns,",
                "include if exists <local/rsandbox>",
                "}",
            ]
        );
        let two = profile(&["/a/rsandbox".to_string(), "/b/rsandbox".to_string()]);
        assert!(
            two.contains("profile rsandbox {/a/rsandbox,/b/rsandbox} flags="),
            "{two}"
        );
    }

    #[test]
    fn a_path_that_would_attach_to_more_is_refused() {
        assert_eq!(
            attachable(Path::new("/usr/local/bin/rsandbox")).unwrap(),
            "/usr/local/bin/rsandbox"
        );
        for path in [
            "rsandbox",
            "/opt/*/rsandbox",
            "/opt/a b/rsandbox",
            "/opt/{a,b}/rsandbox",
            "/opt/@{HOME}/rsandbox",
            "/opt/a\"b/rsandbox",
            "/opt/a,b/rsandbox",
            "/opt/a\nb/rsandbox",
        ] {
            assert!(attachable(Path::new(path)).is_err(), "{path:?}");
        }
    }

    #[test]
    fn a_build_with_debug_assertions_prints_none() {
        let printed = profile_for(&[OsString::from("/usr/bin/rsandbox")]);
        if cfg!(debug_assertions) {
            assert!(printed.unwrap_err().contains("--release"));
        } else {
            assert!(printed.unwrap().contains("/usr/bin/rsandbox"));
        }
    }
}
