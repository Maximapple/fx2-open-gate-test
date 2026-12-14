#!/bin/bash
# FX2 (firmware 1.01): THE 5760x3840 STATE WITH XAVC S-I 4K RECORDED AS HEVC (I pictures only, all-intra H.265): open_gate_5760x3840_si_test with the encoder step R19 in place of G19. Sony's 300 Mbps figure, a V90 card. NOT YET RUN ON AN FX2 (the A7 IV's 5.7K one ran, F1017). Start from a cold boot on STILL.
# WRITES into the camera's memory (not firmware, not settings). A cold boot (battery out for 10 seconds) returns it to stock. The power switch alone does NOT on the FX2: it keeps the encoder step (a mixed state not to record in).
cd "$(dirname "$0")" || exit 1
VERSION="1.1"
printf '\033]0;%s\007' "FX2 open gate open_gate_5760x3840_si_hevc_test - kit $VERSION"
echo "==== FX2 open gate open_gate_5760x3840_si_hevc_test, kit $VERSION: fx2_apply.py f801052f3642, De-Squeeze menu (--dsq-menu) dsqmenu_fx2_v1 e8737c57dc2a ===="
exec "$PWD/run.sh" apply og57si --si-hevc "$@"
