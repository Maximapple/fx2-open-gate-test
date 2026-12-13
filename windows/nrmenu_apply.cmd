@echo off
set "VERSION=1.1"
title FX2 Video NR menu + 2560p playback - kit %VERSION%
rem FX2 (firmware 1.01): Video NR native menu + Custom Key + 2560p playback classifier (nrmenu_fx2_v1 v2 async, NR36/NR37). OFFLINE-EMULATED ONLY — not yet tested on physical hardware.
cd /d "%~dp0"
echo ==== FX2 Video NR menu + 2560p playback (OFFLINE-EMULATED ONLY - not yet tested on physical hardware) ====
if not exist ".venv\Scripts\python.exe" (
  echo Python environment missing: run setup.cmd first.
  pause
  exit /b 1
)
".venv\Scripts\python.exe" -I -B "tools\camera_tests\CT6_memory_read_check\fx2_apply.py" nrmenu %*
echo.
echo (FX2 Video NR menu + 2560p playback, kit %VERSION%, finished)
pause
