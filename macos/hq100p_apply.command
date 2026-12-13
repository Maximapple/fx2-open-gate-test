#!/bin/bash
# OFFLINE-EMULATED ONLY — not yet tested on physical hardware. WRITES TEMPORARY bytes into RAM.
cd "$(dirname "$0")" || exit 1
VERSION="1.1"
printf '\033]0;%s\007' "FX2 PAL 1080p 100p HQ (12-bit + 4:2:2 10-bit) - kit $VERSION"
echo "==== FX2 PAL 1080p 100p HQ (12-bit + 4:2:2 10-bit), kit $VERSION ===="
exec "$PWD/run.sh" apply hq100p "$@"
