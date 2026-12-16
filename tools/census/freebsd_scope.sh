#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 The rBSD Project and contributors
#
# freebsd_scope.sh <freebsd.lines>
# Sums per-file line counts ("lines<TAB>./path" from census.sh) into rBSD's
# "required only" scope: x86_64, headless, jails/Capsicum/rctl/pf/audit/MAC,
# no ZFS/DTrace, no other CPU architectures, no GUI stack. Read-only.
set -u
L="${1:?lines file}"
T="$(mktemp)"; trap 'rm -f "$T"' EXIT
# "  134 ./lib/x.c" -> "134<TAB>lib/x.c"
sed 's#^[[:space:]]*##; s#[[:space:]]\{1,\}\./#\t#' "$L" > "$T"

join() { local IFS='|'; printf '%s' "$*"; }

# total <label> <ERE over path>  (anchored at start by the caller)
total() {
  awk -v re="^($2)" -v lbl="$1" '$2 ~ re { S += $1; N++ }
       END { printf "%-44s %9d lines %6d files%s\n", lbl, S, N, (N == 0 ? "   (NO MATCH)" : "") }' "$T"
}
# totalnot <label> <include ERE> <exclude ERE>
totalnot() {
  awk -v inc="^($2)" -v exc="^($3)" -v lbl="$1" '$2 ~ inc && $2 !~ exc { S += $1; N++ }
       END { printf "%-44s %9d lines %6d files\n", lbl, S, N }' "$T"
}

K_CORE=(
  'sys/kern/' 'sys/vm/' 'sys/sys/' 'sys/libkern/' 'sys/ddb/' 'sys/gdb/' 'sys/bsm/' 'sys/modules/'
  'sys/[^/]+$'
  'sys/net/' 'sys/netinet/' 'sys/netinet6/' 'sys/netlink/' 'sys/netpfil/pf/' 'sys/opencrypto/'
  'sys/security/' 'sys/cam/' 'sys/x86/' 'sys/amd64/' 'sys/ufs/'
  'sys/fs/devfs/' 'sys/fs/tmpfs/' 'sys/fs/nullfs/' 'sys/fs/pseudofs/' 'sys/fs/procfs/'
  'sys/fs/fdescfs/' 'sys/fs/fifofs/' 'sys/fs/deadfs/' 'sys/fs/mntfs/'
  'sys/geom/[^/]+$' 'sys/geom/part/' 'sys/geom/eli/' 'sys/geom/label/'
  'sys/crypto/[^/]+$' 'sys/crypto/amd64/' 'sys/crypto/aesni/' 'sys/crypto/sha2/'
  'sys/crypto/blake2/' 'sys/crypto/siphash/' 'sys/crypto/rijndael/' 'sys/crypto/openssl/'
  'sys/dev/[^/]+$' 'sys/dev/virtio/' 'sys/dev/nvme/' 'sys/dev/ahci/' 'sys/dev/pci/'
  'sys/dev/acpica/' 'sys/dev/uart/' 'sys/dev/random/' 'sys/dev/efidev/' 'sys/dev/tpm/'
  'sys/dev/filemon/' 'sys/dev/wg/'
  'sys/contrib/edk2/' 'sys/contrib/libnv/' 'sys/contrib/libb2/' 'sys/contrib/pcg-c/'
  'sys/contrib/zlib/' 'sys/contrib/dev/acpica/'
)
K_OPT=(
  'sys/dev/e1000/' 'sys/dev/hyperv/' 'sys/dev/vmware/' 'sys/dev/vmx/' 'sys/dev/ena/'
  'sys/dev/gve/' 'sys/dev/mana/' 'sys/dev/vnic/' 'sys/dev/ice/' 'sys/dev/ixl/' 'sys/dev/iavf/'
  'sys/dev/usb/' 'sys/dev/sdhci/' 'sys/dev/mmc/' 'sys/dev/hid/' 'sys/dev/evdev/'
  'sys/dev/vt/' 'sys/dev/syscons/' 'sys/dev/fb/' 'sys/dev/atkbdc/' 'sys/dev/kbd/'
  'sys/dev/nvmf/' 'sys/dev/iscsi/'
  'sys/netipsec/' 'sys/net80211/'
  'sys/fs/cd9660/' 'sys/fs/msdosfs/' 'sys/fs/ext2fs/' 'sys/fs/p9fs/' 'sys/fs/autofs/'
  'sys/fs/unionfs/' 'sys/fs/fuse/' 'sys/fs/tarfs/'
  'sys/geom/mirror/' 'sys/geom/raid3/' 'sys/geom/stripe/' 'sys/geom/journal/'
  'sys/geom/virstor/' 'sys/geom/concat/' 'sys/geom/cache/' 'sys/geom/multipath/'
  'sys/contrib/ena-com/'
)
SBIN_X=(ipf/ hastd/ routed/ natd/ setkey/ pfilctl/ pflowctl/ ipfw/ umbctl/ comcontrol/ nos-tun/
  fsck_msdos/ newfs_msdos/ mount_msdos/ mount_udf/ mount_cd9660/ mount_nfs/ nfsiod/
  mount_fusefs/ mount_unionfs/ ggate/ hastctl/ adjkerntz/)
USRSBIN_X=(ppp/ bluetooth/ lpr/ bsnmpd/ virtual_oss/ cxgbetool/ makefs/ moused/ ypldap/ ypserv/
  rpc.lockd/ rpc.statd/ rpc.ypupdated/ rpc.yppasswdd/ rpc.tlsservd/ bhyve/ bhyvectl/ bhyveload/
  nscd/ pmc/ pmcstat/ mfiutil/ mptutil/ mpsutil/ mlxcontrol/ sesutil/ apmd/ vidcontrol/
  usbconfig/ fwcontrol/ kbdcontrol/ wlanstat/ iovctl/ btxld/ ofwdump/ autofs/ inetd/ iscsid/
  rpcbind/ ypbind/ bsdinstall/ fifolog/ dumpcis/ sa/ crunch/)
USRBIN_X=(mail/ tip/ systat/ calendar/ talk/ finger/ locate/ at/ pr/ fortune/ vgrind/ indent/
  gprof/ lex/ rpcgen/ ctags/ bluetooth/ mkuzip/ mkimg/ localedef/ top/ vi/ sdiotool/ iscsictl/
  tftp/ sdiff/ etdump/ primes/ bsdiff/ bspatch/)
LIB_X=(virtual_oss/ libsdp/ libbluetooth/ lib80211/ libradius/ libtacplus/ nss_tacplus/
  libypclnt/ librpcsvc/ libpmc/ libpmcstat/ libnetgraph/ libnetmap/ libnvmf/ libiscsiutil/
  libgssapi/ librpcsec_gss/ libunbound/ libbsnmp/ libdpv/ libvgl/ libkiconv/ libusb/ libusbhid/
  libmixer/ libomp/ clang/ liblua/ liby/)
LIBEXEC_X=(bootpd/ tftpd/ rbootd/ ypxfr/ talkd/ mknetid/ revnetgroup/ rpc.rusersd/ atrun/
  fingerd/ rpc.rstatd/ rpc.sprayd/ rpc.rwalld/ comsat/ rpc.rquotad/ pppoed/ ulog-helper/ flua/)

echo "== KERNEL (sys/) =="
total "sys/ total" 'sys/'
total "  core: kern vm sys headers libkern ddb gdb" "$(join 'sys/kern/' 'sys/vm/' 'sys/sys/' 'sys/libkern/' 'sys/ddb/' 'sys/gdb/' 'sys/bsm/' 'sys/modules/' 'sys/[^/]+$')"
total "  core: network stack (net, netinet, netinet6, netlink)" 'sys/net/|sys/netinet/|sys/netinet6/|sys/netlink/'
total "  core: pf firewall" 'sys/netpfil/pf/'
total "  core: security (jail capsicum rctl mac audit veriexec)" 'sys/security/|sys/opencrypto/'
total "  core: storage (ufs cam geom core+part+eli+label)" 'sys/ufs/|sys/cam/|sys/geom/[^/]+$|sys/geom/part/|sys/geom/eli/|sys/geom/label/'
total "  core: pseudo filesystems" "$(join 'sys/fs/devfs/' 'sys/fs/tmpfs/' 'sys/fs/nullfs/' 'sys/fs/pseudofs/' 'sys/fs/procfs/' 'sys/fs/fdescfs/' 'sys/fs/fifofs/' 'sys/fs/deadfs/' 'sys/fs/mntfs/')"
total "  core: crypto (amd64 + generic hashes + aes)" "$(join 'sys/crypto/[^/]+$' 'sys/crypto/amd64/' 'sys/crypto/aesni/' 'sys/crypto/sha2/' 'sys/crypto/blake2/' 'sys/crypto/siphash/' 'sys/crypto/rijndael/' 'sys/crypto/openssl/')"
total "  core: devices (pseudo + virtio nvme ahci pci acpi uart rnd tpm wg filemon)" "$(join 'sys/dev/[^/]+$' 'sys/dev/virtio/' 'sys/dev/nvme/' 'sys/dev/ahci/' 'sys/dev/pci/' 'sys/dev/acpica/' 'sys/dev/uart/' 'sys/dev/random/' 'sys/dev/efidev/' 'sys/dev/tpm/' 'sys/dev/filemon/' 'sys/dev/wg/')"
total "  core: arch x86_64 (amd64 + x86 shared)" 'sys/amd64/|sys/x86/'
total "  core: vendored support (acpica edk2 zlib libnv libb2 pcg)" 'sys/contrib/edk2/|sys/contrib/libnv/|sys/contrib/libb2/|sys/contrib/pcg-c/|sys/contrib/zlib/|sys/contrib/dev/acpica/'
total "KERNEL CORE TOTAL" "$(join "${K_CORE[@]}")"
total "kernel optional (other NICs/cloud, usb, ipsec, extra fs/geom)" "$(join "${K_OPT[@]}")"
total "  dropped: ZFS (openzfs + cddl + zstd + ck)" 'sys/contrib/openzfs/|sys/cddl/|sys/contrib/zstd/|sys/contrib/ck/'
total "  dropped: other CPU architectures" 'sys/arm/|sys/arm64/|sys/powerpc/|sys/riscv/|sys/i386/'
total "  dropped: Wi-Fi + other vendor drivers + device-tree" 'sys/net80211/|sys/contrib/dev/|sys/contrib/device-tree/|sys/contrib/ncsw/|sys/contrib/alpine-hal/'
total "  dropped: RDMA, Linux compat, Xen, netgraph, NFS/RPC" 'sys/ofed/|sys/compat/|sys/xen/|sys/gnu/|sys/netgraph/|sys/rpc/|sys/xdr/|sys/nlm/|sys/nfs|sys/netsmb/|sys/kgssapi/'

echo
echo "== USERLAND (first-party) =="
total "bin + sbin + usr.bin + usr.sbin + lib + libexec + include" 'bin/|sbin/|usr.bin/|usr.sbin/|lib/|libexec/|include/'
total "  dropped sbin tools" "$(join "${SBIN_X[@]/#/sbin/}")"
total "  dropped usr.sbin tools" "$(join "${USRSBIN_X[@]/#/usr.sbin/}")"
total "  dropped usr.bin tools" "$(join "${USRBIN_X[@]/#/usr.bin/}")"
total "  dropped libraries" "$(join "${LIB_X[@]/#/lib/}")"
total "  dropped libexec daemons" "$(join "${LIBEXEC_X[@]/#/libexec/}")"
totalnot "USERLAND REQUIRED (upper bound)" 'bin/|sbin/|usr.bin/|usr.sbin/|lib/|libexec/|include/' \
  "$(join "${SBIN_X[@]/#/sbin/}" "${USRSBIN_X[@]/#/usr.sbin/}" "${USRBIN_X[@]/#/usr.bin/}" "${LIB_X[@]/#/lib/}" "${LIBEXEC_X[@]/#/libexec/}")"
total "  of which libc + msun math" 'lib/libc/|lib/msun/'

echo
echo "== BOOT =="
total "UEFI boot path (stand/efi + common + libsa + ficl)" 'stand/efi/|stand/common/|stand/libsa/|stand/ficl/'
total "  of which ficl Forth interpreter (drop with a Rust loader)" 'stand/ficl/'

echo
echo "== THIRD-PARTY carried temporarily (replaced by Rust crates) =="
total "openssl (libcrypto+libssl, without tests/apps/demos/fuzz/doc)" 'crypto/openssl/crypto/|crypto/openssl/include/|crypto/openssl/providers/|crypto/openssl/ssl/|crypto/openssl/engines/'
totalnot "openssh (without regress)" 'crypto/openssh/' 'crypto/openssh/regress/'
total "  openssh regress tests" 'crypto/openssh/regress/'
total "libarchive (pkg, tar)" 'contrib/libarchive/'
total "jemalloc (libc allocator)" 'contrib/jemalloc/'
total "mandoc (man pages)" 'contrib/mandoc/'
total "libfido2 + libcbor (hardware tokens)" 'contrib/libfido2/|contrib/libcbor/'
total "openpam + openbsm (PAM, audit)" 'contrib/openpam/|contrib/openbsm/'
total "libevent + ncurses (tmux)" 'contrib/libevent/|contrib/ncurses/'
total "zone info (tzcode/zdump?) " 'contrib/tzcode/'
total "sqlite3 (pkg database)" 'contrib/sqlite3/'
total "libucl (pkg config)" 'contrib/libucl/'
total "less (pager)" 'contrib/less/'
total "libexpat" 'contrib/expat/'

echo
echo "== NOT IN THE IMAGE =="
total "clang/LLVM (build host only)" 'contrib/llvm-project/'
total "kerberos + heimdal (not needed)" 'crypto/krb5/|crypto/heimdal/|kerberos5/|krb5/'
total "wpa + ntp + ofed + sendmail + tcpdump + unbound ..." 'contrib/wpa/|contrib/ntp/|contrib/ofed/|contrib/sendmail/|contrib/tcpdump/|contrib/libpcap/|contrib/unbound/|contrib/byacc/|contrib/elftoolchain/'
total "build tools (tools/, makefs, lex, m4, rpcgen...)" 'tools/|usr.sbin/makefs/|usr.bin/lex/|usr.bin/m4/|usr.bin/rpcgen/|usr.bin/mkimg/|usr.bin/mkuzip/|usr.bin/localedef/|usr.bin/ar/|lib/liby/|lib/clang/'
total "  of which NanoBSD build scripts" 'tools/tools/nanobsd/'
total "test suites (tests/ + netbsd-tests)" 'tests/|contrib/netbsd-tests/'

echo
echo "== contrib top-level (by lines, top 60) =="
awk '$2 ~ /^contrib\// { split($2, a, "/"); S[a[2]] += $1 } END { for (k in S) printf "%9d %s\n", S[k], k }' "$T" | sort -rn | head -60
