#!/bin/bash
# FX2 (firmware 1.01): THE 5760x3840 (5.7K) STATE WITH HEVC AT 25p FOR A PAL-SET FX2 (a contributor's pull request 19, plan og57hevc; ran on a PAL FX2, 2026-11-28, ~301 Mb/s HEVC): open_gate_5760x3840_pal plus the two code words that make XAVC S 4K 25p 4:2:2 10-bit record HEVC. A V90 SD card or CFexpress Type A. PAL only.
# WRITES into the camera's memory (not firmware, not settings). A cold boot (battery out for 10 seconds) returns it to stock. The power switch alone does NOT on the FX2: it keeps the encoder step (a mixed state not to record in).
cd "$(dirname "$0")" || exit 1
VERSION="1.1"
printf '\033]0;%s\007' "FX2 open gate open_gate_5760x3840_hevc_pal - kit $VERSION"
echo "==== FX2 open gate open_gate_5760x3840_hevc_pal, kit $VERSION: fx2_apply.py 9cfa09aa7c93, De-Squeeze menu (--dsq-menu) dsqmenu_fx2_v1 e8737c57dc2a ===="
exec "$PWD/run.sh" apply og57 --pal --hevc25 "$@"
