#!/bin/bash
# FX2 (firmware 1.01): put back clean 3:2 HDMI hdmi32_fx2_v1 (HM45).
# OFFLINE-EMULATED ONLY — not yet tested on physical ILME-FX2 (1.01), volatile RAM only.
cd "$(dirname "$0")" || exit 1
VERSION="1.1"
printf '\033]0;%s\007' "FX2 hdmi32 putback - kit $VERSION"
echo "==== FX2 hdmi32 putback, kit $VERSION ===="
exec "$PWD/run.sh" apply hdmi32-putback "$@"
