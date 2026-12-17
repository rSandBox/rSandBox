#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 The rSandBox Project and contributors

# Make what a release of rSandBox is: one static binary, the papers that go
# with it, and their checksum. The release workflow runs this, and it can be
# run by hand to see what a release would hold. It publishes nothing.
#
#     bash tools/release.sh x86_64-unknown-linux-musl DIST
#
# DIST is made if there is none, and holds rsandbox-VERSION-TARGET.tar.gz and
# SHA256SUMS. Cargo strips the binary before anything else, so that the file
# the whole suite is run on is the file that is packed. After packing, a cell
# is run from the copy that comes out of the tarball. Needs GNU tar.
set -euo pipefail

target=${1:?the target, as x86_64-unknown-linux-musl}
dist=$(realpath -m "${2:?the directory to write to}")
cd "$(dirname "$0")/.."

export CARGO_PROFILE_RELEASE_STRIP=symbols
# A machine that cannot run cells cannot make a release.
export RSANDBOX_REQUIRE_CELLS=1

cargo build --locked --release --target "$target"
cargo test --locked --release --target "$target"

line=$(cargo metadata --locked --format-version 1 --no-deps | python3 -c '
import json, sys
metadata = json.load(sys.stdin)
package = next(p for p in metadata["packages"] if p["name"] == "rsandbox")
print(package["version"], metadata["target_directory"])
')
read -r version target_directory <<<"$line"
binary=$target_directory/$target/release/rsandbox
test "$("$binary" --version)" = "rsandbox $version"

name=rsandbox-$version-$target
binary_directory=$target_directory/release
papers=$binary_directory/$name
rm -rf "$papers"
mkdir -p "$papers" "$dist"

# Modes are set, not inherited from the checkout: a tarball is the same
# whichever machine made it.
install -m 755 "$binary" "$papers/rsandbox"
for paper in README.md LICENSE NOTICE; do
    cp "$paper" "$papers/"
    chmod 644 "$papers/$paper"
done
python3 -I tools/licences.py --target "$target" --out "$papers"

# No time, owner or order from the build machine goes into the tarball: the
# time is the commit's, the owner is root, and the names are sorted.
epoch=${SOURCE_DATE_EPOCH:-$(git log -1 --format=%ct)}
: "${epoch:?no time of a commit to stamp the tarball with; set SOURCE_DATE_EPOCH}"
tar --create --sort=name --mtime="@$epoch" --owner=0 --group=0 --numeric-owner \
    --directory="$binary_directory" "$name" | gzip -9n > "$dist/$name.tar.gz"
(cd "$dist" && sha256sum "$name.tar.gz" > SHA256SUMS)

unpacked=$(mktemp -d)
trap 'rm -rf "$unpacked"' EXIT
(cd "$unpacked" && tar -xzf "$dist/$name.tar.gz")
test "$("$unpacked/$name/rsandbox" --version)" = "rsandbox $version"
"$unpacked/$name/rsandbox" doctor
"$unpacked/$name/rsandbox" run --ro /usr --ro /etc --ro /bin --tmpfs /tmp \
    --env PATH=/usr/bin:/bin -- /bin/echo "a cell, from the binary in $name.tar.gz"

echo "$dist:"
ls -l "$dist" | tail -n +2
cat "$dist/SHA256SUMS"
