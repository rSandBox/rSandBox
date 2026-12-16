#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 The rBSD Project and contributors
#
# freebsd_arch.sh <freebsd.lines>
# Sizes the architecture-specific layers of FreeBSD 15.2: x86-64, arm64, riscv.
# Read-only over the per-file line list written by census.sh.
set -u
L="${1:?lines file}"
T="$(mktemp)"; trap 'rm -f "$T"' EXIT
sed 's#^[[:space:]]*##; s#[[:space:]]\{1,\}\./#\t#' "$L" > "$T"

total() {  # total <label> <ERE over path>
  awk -v re="^($2)" -v lbl="$1" '$2 ~ re { S += $1; N++ }
       END { printf "%-58s %8d lines %5d files%s\n", lbl, S, N, (N == 0 ? "  (NO MATCH)" : "") }' "$T"
}

ARM_SHARED='sys/arm/arm/(generic_timer|gic|gic_acpi|gic_fdt|pmu|pmu_acpi|pmu_fdt)\.c$'
CRYPTO_GENERIC='sys/crypto/[^/]+$|sys/crypto/sha2/|sys/crypto/blake2/|sys/crypto/siphash/|sys/crypto/rijndael/|sys/crypto/openssl/'
ACPICA='sys/contrib/dev/acpica/'

echo "== architecture layers =="
total "x86-64 (sys/amd64 + sys/x86)" 'sys/amd64/|sys/x86/'
total "arm64 (sys/arm64 minus linux-compat and 32-bit SoCs)" 'sys/arm64/(arm64|include|iommu|acpica|coresight)/'
total "arm64: shared files from sys/arm/arm (timer, GIC, PMU)" "$ARM_SHARED"
total "riscv (sys/riscv/riscv + include)" 'sys/riscv/riscv/|sys/riscv/include/'
total "  optional: bhyve on arm64 / riscv" 'sys/arm64/vmm/|sys/riscv/vmm/'

echo
echo "== architecture-specific crypto =="
total "x86-64 crypto (amd64 + aesni + via)" 'sys/crypto/(amd64|aesni|via)/'
total "arm64 crypto (aarch64 + armv8)" 'sys/crypto/(aarch64|armv8)/'
total "generic crypto (hashes, rijndael, core, glue)" "$CRYPTO_GENERIC"
total "  (dropped: i386, aarch64-32, arm32, powerpc, ccp, skein...)" 'sys/crypto/(i386|powerpc|powerpc64|powerpc64le|arm|ccp|skein|des|camellia)/'

echo
echo "== machine-independent kernel core (no arch, no crypto) =="
total "MI core = previous KERNEL CORE minus arch and crypto" \
 'sys/kern/|sys/vm/|sys/sys/|sys/libkern/|sys/ddb/|sys/gdb/|sys/bsm/|sys/modules/|sys/[^/]+$|sys/net/|sys/netinet/|sys/netinet6/|sys/netlink/|sys/netpfil/pf/|sys/opencrypto/|sys/security/|sys/cam/|sys/ufs/|sys/fs/devfs/|sys/fs/tmpfs/|sys/fs/nullfs/|sys/fs/pseudofs/|sys/fs/procfs/|sys/fs/fdescfs/|sys/fs/fifofs/|sys/fs/deadfs/|sys/fs/mntfs/|sys/geom/[^/]+$|sys/geom/part/|sys/geom/eli/|sys/geom/label/|sys/dev/[^/]+$|sys/dev/virtio/|sys/dev/nvme/|sys/dev/ahci/|sys/dev/pci/|sys/dev/acpica/|sys/dev/uart/|sys/dev/random/|sys/dev/efidev/|sys/dev/tpm/|sys/dev/filemon/|sys/dev/wg/|sys/contrib/edk2/|sys/contrib/libnv/|sys/contrib/libb2/|sys/contrib/pcg-c/|sys/contrib/zlib/|sys/contrib/dev/acpica/'
total "  of which ACPICA (ACPI implementation, vendored)" "$ACPICA"

echo
echo "== boot: UEFI-only =="
total "UEFI loader core (efi + common + libsa, no Forth)" 'stand/efi/|stand/common/|stand/libsa/'
total "  arch bits inside stand/efi (all archs; one arch is kept)" 'stand/efi/(loader|libefi|boot1|include)/'
echo "  per-arch loader dirs:"; awk '$2 ~ /^stand\/efi\/loader\/arch\// { split($2, a, "/"); S[a[5]] += $1 } END { for (k in S) printf "    %8d %s\n", S[k], k }' "$T" | sort -rn
echo "  dropped: BIOS/i386 boot path (stand/i386), U-Boot, PowerPC:" | cat
total "    stand/i386 + stand/uboot + stand/powerpc" 'stand/i386/|stand/uboot/|stand/powerpc/|stand/userboot/|stand/kboot/|stand/kshim/'
