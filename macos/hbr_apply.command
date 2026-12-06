#!/bin/bash
# FX2 (firmware 1.01): apply higher bitrates 200/300 Mbps for 40 4K Long-GOP profiles (E19, hbr_fx2_v1).
# OFFLINE-EMULATED ONLY — not yet tested on physical ILME-FX2 (1.01), volatile RAM only.
cd "$(dirname "$0")" || exit 1
VERSION="1.1"
printf '\033]0;%s\007' "FX2 hbr apply - kit $VERSION"
echo "==== FX2 hbr apply, kit $VERSION ===="
exec "$PWD/run.sh" apply hbr "$@"
