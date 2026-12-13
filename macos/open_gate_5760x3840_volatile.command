#!/bin/bash
# FX2 (firmware 1.01): OFFLINE-EMULATED ONLY — not yet tested on physical hardware.
# 5.7K (5760x3840) using KV43 (og57cp_volatile_fx2_v1): Movie-only HsTypeToIndex .text patch with ZERO BKID 0x00030072 NVRAM writes.
# WRITES into the camera's memory (not firmware, not settings). A cold boot (battery out for 10 seconds) returns it to stock.
cd "$(dirname "$0")" || exit 1
VERSION="1.1"
printf '\033]0;%s\007' "FX2 open gate 5.7K volatile (og57-vol) - kit $VERSION"
echo "==== FX2 open gate 5.7K volatile (og57-vol), kit $VERSION (OFFLINE-EMULATED ONLY — not yet tested on physical hardware) ===="
exec "$PWD/run.sh" apply og57-vol "$@"
