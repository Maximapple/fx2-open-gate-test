#!/bin/bash
# FX2 (firmware 1.01): Erlla Method 05 lens AF bypass (lens_af_bypass_fx2_v1, LA16). OFFLINE-EMULATED ONLY — not yet tested on physical hardware.
cd "$(dirname "$0")" || exit 1
VERSION="1.1"
printf '\033]0;%s\007' "FX2 Lens AF bypass (Method 05) - kit $VERSION"
echo "==== FX2 Lens AF bypass (Method 05) (OFFLINE-EMULATED ONLY — not yet tested on physical hardware) ===="
exec "$PWD/run.sh" apply lens-af "$@"
