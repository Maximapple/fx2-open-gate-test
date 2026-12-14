@echo off
set "VERSION=1.1"
title FX2 open gate open_gate_6912x2880 - kit %VERSION%
rem FX2 (firmware 1.01): THE 6.9K STATE (6912x2880, 2.4:1; the A7 IV's anamorphic-native state, F908): the whole 3:2 sensor area squeezed vertically (rows reduced 1.6 times, every column), for 1.6x anamorphic lenses: square pixels, no de-squeeze in post. Raw write buffer, sensor step C5, output size C16, encoder C19 (300 Mbps on the 100M+ settings, headers 6912x2880), rear screen. XAVC HS 4K or XAVC S 4K, 23.98p. A V90 SD card or CFexpress Type A. NOT YET RUN ON AN FX2. Start from a cold boot on STILL.
rem WRITES into the camera's memory (not firmware, not settings). A cold boot (battery out for 10 seconds) returns it to stock. The power switch alone does NOT: it keeps the encoder step (a mixed state not to record in).
rem Extra options are passed on, e.g.  --ntsc  --pal  --dsq-menu  --movie-check  --replug  --dry-run  --selftest
cd /d "%~dp0"
echo ==== FX2 open gate open_gate_6912x2880, kit %VERSION%: fx2_apply.py f801052f3642, De-Squeeze menu (--dsq-menu) dsqmenu_fx2_v1 e8737c57dc2a ====
if not exist ".venv\Scripts\python.exe" (
  echo Python environment missing: run setup.cmd first.
  pause
  exit /b 1
)
".venv\Scripts\python.exe" -I -B "tools\camera_tests\CT6_memory_read_check\fx2_apply.py" og69 %*
echo.
echo (FX2 open gate open_gate_6912x2880, kit %VERSION%, finished)
pause
