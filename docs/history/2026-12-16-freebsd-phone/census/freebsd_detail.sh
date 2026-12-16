#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 The rBSD Project and contributors
#
# freebsd_detail.sh <freebsd.lines>
# Per-directory line totals from the per-file list written by census.sh
# ("lines<TAB>path" for every *.c *.h *.S file). Read-only.
set -u
L="${1:?lines file}"

# tbl <depth> <path-prefix>: line and file totals for directories <depth> levels deep under prefix
tbl() {
  awk -v d="$1" -v p="$2" '{ sub(/^\.\//, "", $2) } index($2, p) == 1 {
         n = split($2, a, "/"); k = ""
         for (i = 1; i <= d && i < n; i++) k = (i == 1 ? a[i] : k "/" a[i])
         if (k == "") k = "(top-level)"
         S[k] += $1; N[k]++ }
       END { for (k in S) printf "%9d %6d %s\n", S[k], N[k], k }' "$L" | sort -k2,2nr
}
sec() { echo; echo "# $1"; }

sec "sys/ second-level directories (all)"
tbl 2 sys/
sec "sys/dev/*"
tbl 3 sys/dev/
sec "sys/fs/*"
tbl 3 sys/fs/
sec "sys/security/*"
tbl 3 sys/security/
sec "sys/cddl/*"
tbl 4 sys/cddl/
sec "cddl/* (userland)"
tbl 3 cddl/
sec "crypto/*"
tbl 3 crypto/
sec "contrib/* (top 30)"
tbl 2 contrib/ | head -30
sec "gnu/*"
tbl 3 gnu/
sec "stand/*"
tbl 3 stand/
sec "bin/*"
tbl 2 bin/
sec "sbin/*"
tbl 2 sbin/
sec "lib/*"
tbl 2 lib/
sec "libexec/*"
tbl 2 libexec/
sec "usr.bin/* (top 60 of all)"
tbl 2 usr.bin/ | head -60
sec "usr.sbin/* (top 60 of all)"
tbl 2 usr.sbin/ | head -60
sec "tests, tools, etc."
tbl 1 tests/ | head -3
tbl 1 tools/ | head -3
tbl 1 etc/ | head -3
tbl 1 share/ | head -3
sec "rescue/ and secure/"
tbl 2 rescue/ | head -3
tbl 2 secure/ | head -5
echo
