#!/bin/bash
# FX2 (firmware 1.01): put back the standalone volatile HsTypeToIndex .text patch (VH42).
cd "$(dirname "$0")" || exit 1
VERSION="1.1"
printf '\033]0;%s\007' "FX2 volatile HsTypeToIndex put back - kit $VERSION"
echo "==== FX2 volatile HsTypeToIndex put back (vol-hstype-putback), kit $VERSION ===="
exec "$PWD/run.sh" apply vol-hstype-putback "$@"
