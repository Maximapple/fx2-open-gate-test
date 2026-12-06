#!/bin/bash
# FX2 (firmware 1.01): put back higher bitrates (E20, hbr_fx2_v1) to stock.
# OFFLINE-EMULATED ONLY — not yet tested on physical ILME-FX2 (1.01), volatile RAM only.
cd "$(dirname "$0")" || exit 1
VERSION="1.1"
printf '\033]0;%s\007' "FX2 hbr putback - kit $VERSION"
echo "==== FX2 hbr putback, kit $VERSION ===="
exec "$PWD/run.sh" apply putback-hbr "$@"
