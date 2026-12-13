@echo off
set "VERSION=1.1"
title FX2 open gate open_gate_hevc25_pal - kit %VERSION%
rem FX2 (firmware 1.01): HEVC AT 25p FOR A PAL-SET FX2 (a contributor's pull request 19; ran on a PAL FX2, 2026-11-28): two instructions of the camera application's code change so that XAVC S 4K 25p 4:2:2 10-bit (140M) records HEVC (H.265) instead of AVC, on the camera's stock 3840x2160 picture. No open gate: it is the codec step alone. Do not use XAVC S 4K 24p at 200M or 280M while it is applied. PAL only.
rem WRITES into the camera's memory (not firmware, not settings). A cold boot (battery out for 10 seconds) returns it to stock. The power switch alone does NOT: it keeps the encoder step (a mixed state not to record in).
rem Extra options are passed on, e.g.  --ntsc  --pal  --dsq-menu  --movie-check  --replug  --dry-run  --selftest
cd /d "%~dp0"
echo ==== FX2 open gate open_gate_hevc25_pal, kit %VERSION%: fx2_apply.py 9cfa09aa7c93, De-Squeeze menu (--dsq-menu) dsqmenu_fx2_v1 e8737c57dc2a ====
if not exist ".venv\Scripts\python.exe" (
  echo Python environment missing: run setup.cmd first.
  pause
  exit /b 1
)
".venv\Scripts\python.exe" -I -B "tools\camera_tests\CT6_memory_read_check\fx2_apply.py" hevc25 %*
echo.
echo (FX2 open gate open_gate_hevc25_pal, kit %VERSION%, finished)
pause
