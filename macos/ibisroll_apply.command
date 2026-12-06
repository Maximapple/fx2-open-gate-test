#!/bin/bash
# FX2 (firmware 1.01): 4-Axis Anamorphic IBIS Roll Lock (ibisroll_fx2_v1: i16).
# OFFLINE-EMULATED ONLY — NOT YET RUN ON PHYSICAL HARDWARE.
cd "$(dirname "$0")" || exit 1
exec "$PWD/run.sh" apply ibisroll "$@"
