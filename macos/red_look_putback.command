#!/bin/bash
# FX2 (firmware 1.01): put back RED Log3G10 + RWG (RW17 + LG17)
# STATUS: OFFLINE-EMULATED ONLY — not yet tested on physical hardware.
# WRITES into the camera's memory (not firmware, not settings). Set Picture Profile Gamma = S-Log3 and Color Mode = S-Gamut3.Cine.
# Table A lives in coprocessor backup block 0x02a4000d (RAM 0x163fbcc): run putback to restore S-Gamut3.Cine before power-off if backup RAM is flushed.
cd "$(dirname "$0")" || exit 1
VERSION="1.1"
printf '\033]0;%s\007' "FX2 red_look_putback - kit $VERSION"
echo "==== FX2 red_look_putback, kit $VERSION (OFFLINE-EMULATED ONLY — not yet tested on physical hardware) ===="
exec "$PWD/run.sh" apply red-look-putback "$@"
