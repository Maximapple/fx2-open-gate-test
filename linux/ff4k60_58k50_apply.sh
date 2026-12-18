#!/bin/bash
# Sony ILME-FX2 (firmware 1.01): Uncropped FF 4K 60p/50p, 3.5K OG/HD & 5.8K PAL 50p (4 atomic RAM-only steps).
# OFFLINE-EMULATED ONLY — not yet tested on physical hardware.
VERSION="1.1"
printf '\033]0;%s\007' "FX2 FF 4K 60p/50p & 5.8K 50p - kit $VERSION"
cd "$(dirname "$0")" || exit 1
if [ -x "$PWD/run.sh" ]; then
  exec "$PWD/run.sh" apply ff4k60-58k50 "$@"
fi
PY="$PWD/.venv/bin/python"
[ -x "$PY" ] || PY=python3
exec "$PY" -I -B "$PWD/../windows/tools/camera_tests/CT6_memory_read_check/fx2_apply.py" ff4k60-58k50 "$@"
