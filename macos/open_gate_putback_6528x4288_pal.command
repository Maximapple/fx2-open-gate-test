#!/bin/bash
# FX2 (firmware 1.01): put back open_gate_6528x4288_pal without a cold boot: screen, encoder side, output size, sensor step, raw write buffer (PAL).
# WRITES into the camera's memory (not firmware, not settings). A cold boot (battery out for 10 seconds) returns it to stock. The power switch alone does NOT on the FX2: it keeps the encoder step (a mixed state not to record in).
cd "$(dirname "$0")" || exit 1
VERSION="1.1"
printf '\033]0;%s\007' "FX2 open gate open_gate_putback_6528x4288_pal - kit $VERSION"
echo "==== FX2 open gate open_gate_putback_6528x4288_pal, kit $VERSION: fx2_apply.py 9cfa09aa7c93, De-Squeeze menu (--dsq-menu) dsqmenu_fx2_v1 e8737c57dc2a ===="
exec "$PWD/run.sh" apply putback-6528x4288 "$@"
