@echo off
set "VERSION=1.1"
title Put back FX2 PAL 1080p 100p HQ - kit %VERSION%
rem OFFLINE-EMULATED ONLY - not yet tested on physical hardware. WRITES TEMPORARY bytes into RAM.
cd /d "%~dp0"
echo ==== Put back FX2 PAL 1080p 100p HQ, kit %VERSION% ====
if not exist ".venv\Scripts\python.exe" (
  echo Python environment missing: run setup.cmd first.
  pause
  exit /b 1
)
".venv\Scripts\python.exe" -I -B "tools\camera_tests\CT6_memory_read_check\fx2_apply.py" putback-hq100p %*
echo.
echo (Put back FX2 PAL 1080p 100p HQ, kit %VERSION%, finished)
pause
