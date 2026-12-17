#!/usr/bin/env python3
"""Write the licence notices that go beside a binary of rSandBox.

A binary carries code from four places besides rSandBox itself, and section 2
of NOTICE promises their licence texts with it. Nothing is typed by hand
here: whole texts are read from where their authors keep them.

* The crates the binary is built from: every file named LICENSE, LICENCE or
  COPYING that the crate ships, read where cargo unpacked its sources.
* The standard library of Rust: COPYRIGHT-library.html, which the toolchain
  that compiled the binary keeps under its sysroot. It is copied as it is.
* The unwind library and the built-in routines of that toolchain, which are
  LLVM's: the two texts the toolchain keeps beside that file.
* The C library of musl, for a musl target: its COPYRIGHT file, kept
  unmodified in tools/notices/musl-COPYRIGHT.

    python3 -I tools/licences.py --target x86_64-unknown-linux-musl --out DIST

writes DIST/THIRD-PARTY-NOTICES.txt and DIST/RUST-STANDARD-LIBRARY-NOTICES.html.
Build the target first, so that the sources of the crates are unpacked. A
crate that ships no licence file, or a text the toolchain does not have,
stops the release: a dependency is listed with its licence or not at all.
"""
import argparse
import json
import pathlib
import shutil
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
# What crates name the files their licence is in.
PREFIXES = ("LICENSE", "LICENCE", "COPYING")
# Under `share/doc/rust` of a toolchain: the notice of its standard library,
# and the two texts that cover its unwind library and built-in routines.
LIBRARY_NOTICE = "COPYRIGHT-library.html"
LLVM_TEXTS = ("Apache-2.0.txt", "LLVM-exception.txt")
MUSL = ROOT / "tools" / "notices" / "musl-COPYRIGHT"
MUSL_SOURCE = "https://git.musl-libc.org/cgit/musl/plain/COPYRIGHT"


def run(*command):
    """Run a command in the workspace and return what it printed, or end."""
    done = subprocess.run(command, cwd=ROOT, capture_output=True, text=True, check=False)
    if done.returncode != 0:
        sys.exit(f"{' '.join(command)} failed:\n{done.stderr.strip()}")
    return done.stdout


def text_of(path):
    """A whole file as text, without the new lines at its end."""
    try:
        return path.read_text(encoding="utf-8").rstrip("\n")
    except (OSError, UnicodeDecodeError) as problem:
        sys.exit(f"{path}: it cannot be read ({problem})")


def whole(name, text):
    """A text under its name, with a line after it saying where it ends."""
    return f"\n{name}\n{'-' * len(name)}\n{text}\n(end of {name})\n"


def part(out, title, *lines):
    """Start a part of the file in `out`: its title between two rules, then what it says."""
    rule = "-" * 72
    out += [rule, title, rule, "", *lines, ""]


def crates(target, metadata):
    """The crates outside the workspace that the binary for a target is built from, each with its licence files."""
    members = set(metadata["workspace_members"])
    known = {
        (package["name"], package["version"]): package
        for package in metadata["packages"]
        if package["id"] not in members
    }
    tree = run("cargo", "tree", "--locked", "--target", target, "--edges", "normal", "--prefix", "none", "--format", "{p}")
    found = []
    for line in tree.splitlines():
        words = line.split()
        if not words:
            continue
        package = known.get((words[0], words[1].removeprefix("v")))
        if package and package not in found:
            found.append(package)
    return sorted(((package, licence_files(package)) for package in found), key=lambda item: item[0]["name"])


def licence_files(package):
    """The files a crate ships its licence in: those named for it, and the one its manifest names."""
    crate = f"{package['name']} {package['version']}"
    directory = pathlib.Path(package["manifest_path"]).parent
    try:
        shipped = sorted(path for path in directory.iterdir() if path.is_file() and path.name.upper().startswith(PREFIXES))
    except OSError as problem:
        sys.exit(f"{crate}: its sources are not unpacked ({problem}); build the target first")
    if package["license_file"]:
        named = directory / package["license_file"]
        if named not in shipped:
            shipped.insert(0, named)
    if not shipped:
        sys.exit(f"{crate}: it declares {package['license']} and ships no file of it in {directory}")
    return shipped


def notices(target, version, metadata, documents):
    """The text of THIRD-PARTY-NOTICES.txt."""
    found = crates(target, metadata)
    count = sum(len(files) for _, files in found)
    musl = target.endswith("-musl")
    first = f"1. The Rust crates of the binary ({len(found)} crates, {count} files)"
    second = "2. The toolchain: its unwind library and its built-in routines"
    third = "3. musl, the C library of the target"

    out = [
        f"rSandBox {version}: notices of third-party code",
        "=" * 48,
        "",
        f"A binary of rSandBox built for {target} carries code that the rSandBox",
        "Project does not own. The licence of each is below, in the words its",
        "authors publish. tools/licences.py wrote this file from the sources",
        "the binary was built from and from the toolchain that built it.",
        "",
        "rSandBox itself is under the GNU Affero General Public License,",
        "version 3 or later: see LICENSE and NOTICE beside this file.",
        "",
        first,
        second,
    ]
    if musl:
        out.append(third)
    out += [
        "",
        "The standard library of Rust has notices of its own, as the toolchain",
        "keeps them: RUST-STANDARD-LIBRARY-NOTICES.html beside this file.",
        "",
    ]

    part(out, first,
         "Each crate keeps its own licence. Under its name, version, licence (as",
         "the crate declares it) and repository, every file it ships its licence",
         "in is reproduced whole.")
    for package, files in found:
        out += [
            f"{package['name']} {package['version']}",
            f"  licence: {package['license'] or 'not declared'}",
            f"  repository: {package['repository'] or 'not given'}",
            "",
        ]
        for path in files:
            out.append(whole(path.name, text_of(path)))

    part(out, second,
         "The toolchain that compiled the binary links two pieces of its own into",
         "every binary for this target: its built-in routines (the crate",
         "compiler_builtins) and its unwind library (libunwind.a). Both are",
         "distributed under the Apache License, version 2.0, with LLVM's",
         "exceptions; the built-in routines under the MIT licence as well, which",
         "part 1 reproduces. The toolchain publishes the first two texts beside",
         "its own notices; they are here as the toolchain of this build has",
         "them.")
    for name in LLVM_TEXTS:
        out.append(whole(name, text_of(documents / "licenses" / name)))

    if musl:
        part(out, third,
             "A binary for a musl target carries the C library of musl in it,",
             "linked statically. musl is under the MIT licence. This is its",
             f"COPYRIGHT file, as published at {MUSL_SOURCE}, unmodified.")
        out.append(whole("COPYRIGHT", text_of(MUSL)))

    return "\n".join(out).rstrip("\n") + "\n"


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--target", required=True, help="the target the binary was built for")
    parser.add_argument("--out", required=True, type=pathlib.Path, help="the directory to write the two files to; made if there is none")
    args = parser.parse_args()

    metadata = json.loads(run("cargo", "metadata", "--locked", "--format-version", "1"))
    version = next(package["version"] for package in metadata["packages"] if package["name"] == "rsandbox")
    documents = pathlib.Path(run("rustc", "--print", "sysroot").strip()) / "share" / "doc" / "rust"

    args.out.mkdir(parents=True, exist_ok=True)
    (args.out / "THIRD-PARTY-NOTICES.txt").write_text(notices(args.target, version, metadata, documents), encoding="utf-8", newline="\n")
    try:
        shutil.copyfile(documents / LIBRARY_NOTICE, args.out / "RUST-STANDARD-LIBRARY-NOTICES.html")
    except OSError as problem:
        sys.exit(f"{documents / LIBRARY_NOTICE}: the toolchain keeps no such file ({problem})")
    print(f"notices written to {args.out}")


if __name__ == "__main__":
    main()
