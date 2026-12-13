#!/bin/bash
# Sony FX2 (firmware 1.01): Erlla Method 13 popup suppression (hs10bit_fx2_v1 HS37 + ntscpal_fx2_v1 SP37).
# OFFLINE-EMULATED ONLY — not yet tested on physical hardware.
# 100% volatile RAM-only appFw.so patches (zero flash, NAND, Backup.bin, or sdboot-loader writes).
# hs10bit takes effect immediately in RAM; ntsc-pal applies to warm standby/resume cycles only (not cold boot).
VERSION="1.1"
printf '\033]0;%s\007' "FX2 Suppress Popups Apply - kit $VERSION"
echo "==== FX2 Suppress Popups Apply (hs10bit_fx2_v1 + ntscpal_fx2_v1), kit $VERSION ===="
echo "OFFLINE-EMULATED ONLY — not yet tested on physical hardware."
echo "hs10bit takes effect immediately in RAM; ntsc-pal applies to warm standby/resume cycles only (not cold boot)."
cd "$(dirname "$0")" || exit 1
exec "$PWD/run.sh" apply --suppress-popups-only "$@"
