#!/bin/bash
# FX2 (firmware 1.01): OFFLINE-EMULATED ONLY — not yet tested on physical hardware.
# Standalone 16-byte volatile Movie-only HsTypeToIndex .text patch (VH41, zero BKID 0x00030072 NVRAM write).
cd "$(dirname "$0")" || exit 1
VERSION="1.1"
printf '\033]0;%s\007' "FX2 volatile HsTypeToIndex apply - kit $VERSION"
echo "==== FX2 volatile HsTypeToIndex apply (vol-hstype), kit $VERSION (OFFLINE-EMULATED ONLY — not yet tested on physical hardware) ===="
exec "$PWD/run.sh" apply vol-hstype "$@"
