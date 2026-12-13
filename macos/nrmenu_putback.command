#!/bin/bash
# FX2 (firmware 1.01): Put back Video NR native menu + Custom Key + 2560p playback classifier (NR38). OFFLINE-EMULATED ONLY — not yet tested on physical hardware.
cd "$(dirname "$0")" || exit 1
VERSION="1.1"
printf '\033]0;%s\007' "FX2 Put back Video NR menu - kit $VERSION"
echo "==== FX2 Put back Video NR menu (OFFLINE-EMULATED ONLY — not yet tested on physical hardware) ===="
exec "$PWD/run.sh" apply nrmenu-putback "$@"
