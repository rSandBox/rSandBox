# Census scripts

One-off research instruments, kept so the numbers in
[freebsd-research.md](../freebsd-research.md) can be reproduced. They are not
part of rBSD and never ship in an image. They count physical lines in `*.c`,
`*.h` and `*.S` files; nothing else is counted.

## Reproduce

```sh
# 1. Fetch the official FreeBSD 15.2 source set and check it against MANIFEST
curl -O https://download.freebsd.org/ftp/releases/amd64/amd64/15.2-RELEASE/src.txz
#    MANIFEST lists SHA-256 721bdb69c0a33db4269120b7870b30a229bbc7d2831faf7fc222eca60984ad1d

# 2. Extract into an empty directory (the archive unpacks under usr/src)
mkdir src && tar -xJf src.txz -C src

# 3. Count: writes <out>/src.lines, one "lines<TAB>path" row per file
sh census.sh "$PWD/src" "$PWD/out" src

# 4. Summarise
sh freebsd_detail.sh out/src.lines   # per-directory breakdown
sh freebsd_scope.sh out/src.lines    # keep-list and drop-list totals (x86-64 variant)
sh freebsd_arch.sh  out/src.lines    # architecture layers: x86-64, arm64, riscv
sh freebsd_mobile.sh out/src.lines   # what a phone adds
```

`treesize.py` sizes a GitHub tree through the git/trees API without
downloading content. It needs the `gh` CLI and was used to validate the
method against a full clone.

| Script | Lines of code |
|---|---|
| `census.sh` | sh, awk |
| `freebsd_detail.sh` | sh, awk |
| `freebsd_scope.sh` | sh, awk |
| `freebsd_arch.sh` | sh, awk |
| `freebsd_mobile.sh` | sh, awk |
| `treesize.py` | Python 3 |

The per-directory sums in `freebsd_mobile.sh` were grouped by hand into the
table in research.md section 3C: the USB subset for a phone is an estimate of
about 52,000 lines, not a printed total.
