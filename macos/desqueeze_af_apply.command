#!/bin/bash
# FX2 (firmware 1.01): apply de-squeeze AF/Remote/Tracking box fix desqueeze_af_fx2_v1 (DA43 + DA44).
# OFFLINE-EMULATED ONLY — not yet tested on physical ILME-FX2 (1.01), volatile RAM only.
cd "$(dirname "$0")" || exit 1
VERSION="1.1"
printf '\033]0;%s\007' "FX2 desqueeze AF apply - kit $VERSION"
echo "==== FX2 desqueeze AF apply, kit $VERSION ===="
exec "$PWD/run.sh" apply desqueeze-af "$@"
