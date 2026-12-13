#!/bin/bash
# FX2 (firmware 1.01): Video NR native menu + Custom Key + 2560p playback classifier (nrmenu_fx2_v1 v2 async, NR36/NR37). OFFLINE-EMULATED ONLY — not yet tested on physical hardware.
cd "$(dirname "$0")" || exit 1
VERSION="1.1"
printf '\033]0;%s\007' "FX2 Video NR menu + 2560p playback - kit $VERSION"
echo "==== FX2 Video NR menu + 2560p playback (OFFLINE-EMULATED ONLY — not yet tested on physical hardware) ===="
exec "$PWD/run.sh" apply nrmenu "$@"
