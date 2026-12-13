#!/bin/bash
# OFFLINE-EMULATED ONLY — not yet tested on physical hardware. WRITES TEMPORARY bytes into RAM.
cd "$(dirname "$0")" || exit 1
VERSION="1.1"
printf '\033]0;%s\007' "Put back FX2 PAL 1080p 100p HQ - kit $VERSION"
echo "==== Put back FX2 PAL 1080p 100p HQ, kit $VERSION ===="
exec "$PWD/run.sh" apply putback-hq100p "$@"
