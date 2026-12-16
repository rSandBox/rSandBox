# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 The rBSD Project and contributors
#
# freebsd_mobile.sh <freebsd.lines>
# Sizes the kernel subsystems a phone OS needs on top of the core: console,
# touch input, SoC device frameworks, audio, wireless, Bluetooth and USB.
# Read-only over the per-file line list written by census.sh.
set -u
L="${1:?lines file}"
T="$(mktemp)"; trap 'rm -f "$T"' EXIT
sed 's#^[[:space:]]*##; s#[[:space:]]\{1,\}\./#\t#' "$L" > "$T"

total() {  # total <label> <ERE over path>
  awk -v re="^($2)" -v lbl="$1" '$2 ~ re { S += $1; N++ }
       END { printf "%-66s %8d lines %5d files%s\n", lbl, S, N, (N == 0 ? "  (NOT IN TREE)" : "") }' "$T"
}
under() {  # under <path-prefix> : line totals of its immediate subdirectories
  awk -v p="$1" 'index($2, p) == 1 {
         rest = substr($2, length(p) + 1)
         if (index(rest, "/") > 0) { split(rest, a, "/"); k = a[1] } else k = "(files)"
         S[k] += $1 }
       END { for (k in S) printf "      %8d %s\n", S[k], k }' "$T" | sort -rn
}

echo "== console =="
total "vt(4) kernel console + fb + videomode" 'sys/dev/vt/|sys/dev/fb/|sys/dev/videomode/'
total "GPU drivers in base (sys/dev/drm, drm2)" 'sys/dev/drm/|sys/dev/drm2/'
total "Linux compatibility glue (C; cannot be ported)" 'sys/compat/linux'

echo
echo "== touch input and SoC device frameworks =="
total "input: hid, evdev, i2c-hid" 'sys/dev/hid/|sys/dev/evdev/|sys/dev/ichiic/|sys/dev/iicbus/[a-z0-9]*hid'
total "buses: iicbus, spibus, smbus" 'sys/dev/iicbus/|sys/dev/spibus/|sys/dev/smbus/'
total "gpio, pwm, led, hwreset, syscon, nvmem, mailbox" 'sys/dev/(gpio|pwm|led|hwreset|syscon|nvmem|mailbox)/'
total "clocks, regulators, phy, extres" 'sys/dev/(clk|regulator|phy|extres)/'
total "storage controllers: mmc, sdhci, dwmmc, dwc" 'sys/dev/(mmc|sdhci|dwmmc|dwc)/'
total "device tree: fdt + ofw + libfdt" 'sys/dev/fdt/|sys/dev/ofw/|sys/contrib/libfdt/'
total "firmware loader, cpufreq, thermal" 'sys/dev/firmware/|sys/dev/cpufreq/|sys/dev/thermal/'
total "flash-storage controllers (UFS)" 'sys/dev/ufs/'

echo
echo "== audio =="
total "sound(4): pcm framework + drivers" 'sys/dev/sound/'
under sys/dev/sound/

echo
echo "== wireless =="
total "802.11 layer (net80211)" 'sys/net80211/'
total "native BSD Wi-Fi driver family: rtwn (Realtek USB/SDIO)" 'sys/dev/rtwn/'
total "Linux Wi-Fi drivers under sys/contrib/dev (C, on the Linux glue)" 'sys/contrib/dev/(iwlwifi|mvm|ath10k|ath11k|ath12k|rtw88|rtw89|mt76|brcmfmac|mwlwifi)/'
total "Bluetooth kernel: netbt + netgraph bluetooth" 'sys/netbt/|sys/netgraph/bluetooth/'
total "userland Bluetooth" 'usr.sbin/bluetooth/|lib/libsdp/|lib/libbluetooth/'

echo
echo "== USB =="
total "USB TOTAL" 'sys/dev/usb/'
under sys/dev/usb/
