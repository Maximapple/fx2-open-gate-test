@echo off
set "VERSION=1.1"
title FX2 FF 4K 60p/50p and 5.8K 50p - kit %VERSION%
rem OFFLINE-EMULATED ONLY - not yet tested on physical hardware.
cd /d "%~dp0"
if not exist ".venv\Scripts\python.exe" (
  echo Python environment missing: run setup.cmd first.
  pause
  exit /b 1
)
".venv\Scripts\python.exe" -I -B "tools\camera_tests\CT6_memory_read_check\fx2_apply.py" ff4k60-58k50 %*
echo.
pause
