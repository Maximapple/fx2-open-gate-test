#!/bin/bash
# FX2 (firmware 1.01): put back de-squeeze AF/Remote/Tracking box fix desqueeze_af_fx2_v1 (DA45).
# OFFLINE-EMULATED ONLY — not yet tested on physical ILME-FX2 (1.01), volatile RAM only.
cd "$(dirname "$0")" || exit 1
VERSION="1.1"
printf '\033]0;%s\007' "FX2 desqueeze AF putback - kit $VERSION"
echo "==== FX2 desqueeze AF putback, kit $VERSION ===="
PY="$PWD/.venv/bin/python"
[ -x "$PY" ] || PY=python3
exec "$PY" -I -B "$PWD/../windows/tools/camera_tests/CT6_memory_read_check/fx2_apply.py" desqueeze-af-putback "$@"
