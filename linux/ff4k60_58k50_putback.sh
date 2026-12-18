#!/bin/bash
# Sony ILME-FX2 (firmware 1.01): Put back FF 4K 60p/50p, 3.5K OG/HD & 5.8K PAL 50p (reverse order, 4 RAM steps).
VERSION="1.1"
printf '\033]0;%s\007' "Put back FX2 FF 4K 60p/50p & 5.8K 50p - kit $VERSION"
cd "$(dirname "$0")" || exit 1
if [ -x "$PWD/run.sh" ]; then
  exec "$PWD/run.sh" apply putback-ff4k60-58k50 "$@"
fi
PY="$PWD/.venv/bin/python"
[ -x "$PY" ] || PY=python3
exec "$PY" -I -B "$PWD/../windows/tools/camera_tests/CT6_memory_read_check/fx2_apply.py" putback-ff4k60-58k50 "$@"
