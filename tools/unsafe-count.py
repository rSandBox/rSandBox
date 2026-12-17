#!/usr/bin/env python3
"""Count the `unsafe` blocks of the crate of raw calls, and hold the count.

`rsandbox-sys` is the only crate of rSandBox where `unsafe` can be written,
and docs/rust.md says how many blocks it has. This tool counts them again
from the sources, file by file, and stops when the two disagree:

* more blocks than the document says: a raw call was added. That is a
  decision about where the security boundary is, and it is made in the same
  commit as the number in docs/rust.md and the reason for the call.
* fewer: the document says more than is true, and is corrected.

Every block has to carry its justification, a `// SAFETY:` comment above it.
`clippy::undocumented_unsafe_blocks` refuses a block without one in continuous
integration; this tool points at such a block as a note, for whoever adds one.

Comments and string literals are left out of the count, so that a document
comment may say `unsafe` without being a block. Two blocks on one line count
as two.

    python3 -I tools/unsafe-count.py            count, compare; exit 1 on a difference
    python3 -I tools/unsafe-count.py --list     also print every block by place

The exit code is 0 when the count and the document agree.
"""
import argparse
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
SOURCES = ROOT / "crates" / "rsandbox-sys" / "src"
DOCUMENT = ROOT / "docs" / "rust.md"
BLOCK = re.compile(r"\bunsafe\s*(?:\{|fn\b|trait\b|impl\b)")
SAID = re.compile(r"^\|\s*`rsandbox-sys`\s*\|.*?\|\s*(\d+)\s+blocks?\b", re.MULTILINE)


def without_comments(text):
    """The source with every comment and string literal left empty.

    Line breaks stay, so that what is found is reported on its own line.
    """
    out = []
    index = 0
    line = 1
    size = len(text)
    while index < size:
        pair = text[index : index + 2]
        if pair == "//":
            end = text.find("\n", index)
            end = size if end < 0 else end
            index = end
        elif pair == "/*":
            depth = 1
            index += 2
            while index < size and depth:
                if text[index : index + 2] == "/*":
                    depth += 1
                    index += 2
                elif text[index : index + 2] == "*/":
                    depth -= 1
                    index += 2
                else:
                    line += text[index] == "\n"
                    index += 1
            out.append(" ")
        elif text[index] == '"':
            end = index + 1
            while end < size and text[end] != '"':
                end += 2 if text[end] == "\\" else 1
            out.append('""')
            index = end + 1
        else:
            char = text[index]
            out.append(char)
            line += char == "\n"
            index += 1
    return "".join(out)


def blocks_in(path):
    """Where the `unsafe` blocks of one file are, by line number."""
    text = path.read_text(encoding="utf-8")
    found = []
    for number, source in enumerate(without_comments(text).splitlines(), start=1):
        for _ in BLOCK.finditer(source):
            found.append(number)
    return text.splitlines(), found


def unjustified(lines, number):
    """Whether no `// SAFETY:` stands in the comment right above the block.

    `clippy::undocumented_unsafe_blocks` is what refuses a block without a
    justification; this only points at one, for whoever adds a block.
    """
    above = number - 1
    while above > 0 and lines[above - 1].lstrip().startswith("//"):
        if "SAFETY:" in lines[above - 1]:
            return False
        above -= 1
    return "SAFETY:" not in lines[number - 1]


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument(
        "--list", action="store_true", help="print every block by file and line"
    )
    args = parser.parse_args()

    total = 0
    bare = []
    by_file = {}
    for path in sorted(SOURCES.rglob("*.rs")):
        lines, found = blocks_in(path)
        total += len(found)
        if found:
            by_file[path.relative_to(ROOT).as_posix()] = len(found)
        for number in found:
            if unjustified(lines, number):
                bare.append(f"{path.relative_to(ROOT)}:{number}")
            if args.list:
                print(f"{path.relative_to(ROOT)}:{number}: {lines[number - 1].strip()}")

    document = DOCUMENT.read_text(encoding="utf-8")
    said = SAID.search(document)
    if not said:
        print(f"{DOCUMENT.relative_to(ROOT)} does not say how many blocks `rsandbox-sys` has")
        return 1
    said = int(said.group(1))

    print(f"`rsandbox-sys` has {total} `unsafe` blocks: " + ", ".join(
        f"{count} in {name}" for name, count in by_file.items()
    ))
    for place in bare:
        print(f"note: no `// SAFETY:` right above the block at {place}; clippy decides on that")
    if total != said:
        more = "more" if total > said else "fewer"
        print(
            f"{DOCUMENT.relative_to(ROOT)} says {said}, and the sources have {total}: "
            f"{more} than the document. Update the number in the same commit "
            f"as the block, and say there why the call is made"
        )
        return 1
    print(f"{DOCUMENT.relative_to(ROOT)} says the same")
    return 0


if __name__ == "__main__":
    sys.exit(main())
