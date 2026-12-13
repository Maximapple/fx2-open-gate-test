#!/bin/bash
# FX2 (firmware 1.01): Read-only check of nrmenu_fx2_v1 (NR36). Nothing is written. OFFLINE-EMULATED ONLY — not yet tested on physical hardware.
cd "$(dirname "$0")" || exit 1
VERSION="1.1"
printf '\033]0;%s\007' "FX2 Check Video NR menu (read-only) - kit $VERSION"
echo "==== FX2 Check Video NR menu (read-only) (OFFLINE-EMULATED ONLY — not yet tested on physical hardware) ===="
exec "$PWD/run.sh" apply nrmenu-check "$@"
