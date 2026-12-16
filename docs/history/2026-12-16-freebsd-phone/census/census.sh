#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 The rBSD Project and contributors
#
# census.sh <src-root> <out-root> [tree ...]
# Read-only line count of C / header / assembly sources in BSD trees.
# Trees are treated as untrusted data: nothing in them is executed.
set -u
SRC="${1:?src root}"
OUT="${2:?out root}"
shift 2
NAMES="${*:-freebsd openbsd netbsd dragonfly}"
mkdir -p "$OUT"
cd / || exit 1

for name in $NAMES; do
  tree="$SRC/$name"
  # a checkout only exists once sys/ has content (a clone in progress has an empty work tree)
  if [ ! -d "$tree/sys" ] || [ -z "$(ls -A "$tree/sys" 2>/dev/null | head -1)" ]; then
    echo "## $name: NOT READY"
    continue
  fi
  lines="$OUT/$name.lines"
  ( cd "$tree" && find . -path ./.git -prune -o -type f \( -name '*.c' -o -name '*.h' -o -name '*.S' \) -print0 \
      | wc -l --files0-from=- ) > "$lines" 2>/dev/null
  # drop the summary line wc prints at the end ("<N> total")
  grep -v ' total$' "$lines" > "$lines.tmp" && mv "$lines.tmp" "$lines"

  echo "## $name"
  awk '{n++; s+=$1} END{printf "TOTAL       %9d lines %7d files\n", s, n}' "$lines"

  echo "# top-level directories (lines files dir)"
  awk '{split($2,a,"/"); d=(a[2]==""?"(root)":a[2]); L[d]+=$1; N[d]++}
       END{for(d in L) printf "DIR   %9d %7d %s\n", L[d], N[d], d}' "$lines" | sort -k2,2nr

  echo "# sys/ subdirectories (lines files dir)"
  awk '$2 ~ /^\.\/sys\// {split($2,a,"/"); d=(a[3]==""?"(top-level)":a[3]); L[d]+=$1; N[d]++}
       END{for(d in L) printf "SYS   %9d %7d %s\n", L[d], N[d], d}' "$lines" | sort -k2,2nr

  echo "# sys/dev subdirectories (lines files dir) - shows how much is vendor GPU code"
  awk '$2 ~ /^\.\/sys\/dev\// {split($2,a,"/"); d=(a[4]==""?"(top-level)":a[4]); L[d]+=$1; N[d]++}
       END{for(d in L) printf "DEV   %9d %7d %s\n", L[d], N[d], d}' "$lines" | sort -k2,2nr | head -12

  if [ -d "$tree/sys/arch" ]; then
    echo "# sys/arch/* (lines files arch)"
    awk '$2 ~ /^\.\/sys\/arch\// {split($2,a,"/"); L[a[4]]+=$1; N[a[4]]++}
         END{for(d in L) printf "ARCH  %9d %7d %s\n", L[d], N[d], d}' "$lines" | sort -k2,2nr
  fi
  echo
done
