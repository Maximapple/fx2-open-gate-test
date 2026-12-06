#!/bin/bash
# FX2 (firmware 1.01): disable movie card-speed check in libmpr.so (F18 + F19, cardspeed_off_fx2_v1).
# OFFLINE-EMULATED ONLY — not yet tested on physical ILME-FX2 (1.01), volatile RAM only.
cd "$(dirname "$0")" || exit 1
VERSION="1.1"
printf '\033]0;%s\007' "FX2 cardspeed apply - kit $VERSION"
echo "==== FX2 cardspeed apply, kit $VERSION ===="
exec "$PWD/run.sh" apply cardspeed "$@"
