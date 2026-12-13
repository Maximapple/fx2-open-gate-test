#!/bin/bash
# OFFLINE-EMULATED ONLY — not yet tested on physical hardware. WRITES TEMPORARY bytes into RAM.
cd "$(dirname "$0")" || exit 1
VERSION="1.1"
printf '\033]0;%s\007' "Put back FX2 NTSC 29.97p open gate (5376x3520) - kit $VERSION"
echo "==== Put back FX2 NTSC 29.97p open gate (5376x3520), kit $VERSION ===="
if [ -x "$PWD/run.sh" ]; then
  exec "$PWD/run.sh" apply putback-30p5376 "$@"
fi
PY="$PWD/.venv/bin/python"
[ -x "$PY" ] || PY=python3
exec "$PY" -I -B "$PWD/../windows/tools/camera_tests/CT6_memory_read_check/fx2_apply.py" putback-30p5376 "$@"
