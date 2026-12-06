#!/bin/bash
# FX2 (firmware 1.01): Open-gate dead/hot-pixel 0x8000 BASE lookup (ddxbase_fx2_v1: d16 cave + e16 commit).
# OFFLINE-EMULATED ONLY — NOT YET RUN ON PHYSICAL HARDWARE.
cd "$(dirname "$0")" || exit 1
exec "$PWD/run.sh" apply ddxbase "$@"
