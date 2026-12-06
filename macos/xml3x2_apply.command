#!/bin/bash
# FX2 (firmware 1.01): Scoped 3:2 NRT XML sidecar + Long-GOP AVC level fix (xml3x2_fx2_v1: x19).
# OFFLINE-EMULATED ONLY — NOT YET RUN ON PHYSICAL HARDWARE.
cd "$(dirname "$0")" || exit 1
exec "$PWD/run.sh" apply xml3x2 "$@"
