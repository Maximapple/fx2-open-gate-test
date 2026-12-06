#!/bin/bash
# FX2 (firmware 1.01): read-only check of card-speed bypass cardspeed_off_fx2_v1 (F18).
# OFFLINE-EMULATED ONLY — not yet tested on physical ILME-FX2 (1.01), volatile RAM only.
cd "$(dirname "$0")" || exit 1
VERSION="1.1"
printf '\033]0;%s\007' "FX2 cardspeed check - kit $VERSION"
echo "==== FX2 cardspeed check, kit $VERSION ===="
PY="$PWD/.venv/bin/python"
[ -x "$PY" ] || PY=python3
exec "$PY" -I -B "$PWD/../windows/tools/camera_tests/CT6_memory_read_check/fx2_apply.py" cardspeed-check "$@"
