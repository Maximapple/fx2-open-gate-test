#!/bin/bash
# FX2 (firmware 1.01): THE 6.9K STATE FOR A PAL-SET FX2: as open_gate_6912x2880 with the PAL sensor step CP5 (mode 0x880). XAVC S 4K, 25p. NOT YET RUN ON AN FX2. Start from a cold boot on STILL.
# WRITES into the camera's memory (not firmware, not settings). A cold boot (battery out for 10 seconds) returns it to stock. The power switch alone does NOT on the FX2: it keeps the encoder step (a mixed state not to record in).
cd "$(dirname "$0")" || exit 1
VERSION="1.1"
printf '\033]0;%s\007' "FX2 open gate open_gate_6912x2880_pal - kit $VERSION"
echo "==== FX2 open gate open_gate_6912x2880_pal, kit $VERSION: fx2_apply.py f801052f3642, De-Squeeze menu (--dsq-menu) dsqmenu_fx2_v1 e8737c57dc2a ===="
exec "$PWD/run.sh" apply og69 --pal "$@"
