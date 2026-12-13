@echo off
set "VERSION=1.1"
title FX2 open gate 5.7K volatile (og57-vol) - kit %VERSION%
rem FX2 (firmware 1.01): OFFLINE-EMULATED ONLY — not yet tested on physical hardware. 5.7K (5760x3840) using KV43 (zero BKID 0x00030072 NVRAM write).
cd /d "%~dp0"
if not exist ".venv\Scripts\python.exe" (
  echo Python environment missing: run setup.cmd first.
  pause
  exit /b 1
)
".venv\Scripts\python.exe" -I -B "tools\camera_tests\CT6_memory_read_check\fx2_apply.py" og57-vol %*
echo.
echo (FX2 open gate 5.7K volatile (og57-vol), kit %VERSION%, finished)
pause
