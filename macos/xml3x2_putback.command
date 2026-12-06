#!/bin/bash
# FX2 (firmware 1.01): Put back xml3x2_fx2_v1 (x20: hook restored first, then AVC level and cave).
# OFFLINE-EMULATED ONLY — NOT YET RUN ON PHYSICAL HARDWARE.
cd "$(dirname "$0")" || exit 1
exec "$PWD/run.sh" apply xml3x2-putback "$@"
