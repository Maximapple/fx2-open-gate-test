#!/bin/bash
# FX2 (firmware 1.01): Put back Erlla Method 05 lens AF bypass (LA17). OFFLINE-EMULATED ONLY — not yet tested on physical hardware.
cd "$(dirname "$0")" || exit 1
VERSION="1.1"
printf '\033]0;%s\007' "FX2 Put back lens AF bypass - kit $VERSION"
echo "==== FX2 Put back lens AF bypass (OFFLINE-EMULATED ONLY — not yet tested on physical hardware) ===="
exec "$PWD/run.sh" apply lens-af-putback "$@"
