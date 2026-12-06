#!/bin/bash
# FX2 (firmware 1.01): read-only check of card-speed bypass cardspeed_off_fx2_v1 (F18).
# OFFLINE-EMULATED ONLY — not yet tested on physical ILME-FX2 (1.01), volatile RAM only.
cd "$(dirname "$0")" || exit 1
VERSION="1.1"
printf '\033]0;%s\007' "FX2 cardspeed check - kit $VERSION"
echo "==== FX2 cardspeed check, kit $VERSION ===="
exec "$PWD/run.sh" apply cardspeed-check "$@"
