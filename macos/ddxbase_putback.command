#!/bin/bash
# FX2 (firmware 1.01): Put back ddxbase_fx2_v1 (e17 commit first, d17 cave second).
# OFFLINE-EMULATED ONLY — NOT YET RUN ON PHYSICAL HARDWARE.
cd "$(dirname "$0")" || exit 1
exec "$PWD/run.sh" apply ddxbase-putback "$@"
