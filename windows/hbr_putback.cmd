@echo off
set "VERSION=1.1"
title FX2 putback-hbr - kit %VERSION%
rem FX2 (firmware 1.01): put back higher bitrates (E20, hbr_fx2_v1) to stock.
rem OFFLINE-EMULATED ONLY - not yet tested on physical ILME-FX2 (1.01), volatile RAM only.
cd /d "%~dp0"
echo ==== FX2 putback-hbr, kit %VERSION% ====
if not exist ".venv\Scripts\python.exe" (
  echo Python environment missing: run setup.cmd first.
  pause
  exit /b 1
)
".venv\Scripts\python.exe" -I -B "tools\camera_tests\CT6_memory_read_check\fx2_apply.py" putback-hbr %*
echo.
echo (FX2 putback-hbr, kit %VERSION%, finished)
pause
