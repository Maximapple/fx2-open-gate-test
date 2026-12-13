@echo off
set "VERSION=1.1"
title Put back FX2 NTSC 29.97p open gate (3840x2560) - kit %VERSION%
rem OFFLINE-EMULATED ONLY - not yet tested on physical hardware. WRITES TEMPORARY bytes into RAM.
cd /d "%~dp0"
echo ==== Put back FX2 NTSC 29.97p open gate (3840x2560), kit %VERSION% ====
if not exist ".venv\Scripts\python.exe" (
  echo Python environment missing: run setup.cmd first.
  pause
  exit /b 1
)
".venv\Scripts\python.exe" -I -B "tools\camera_tests\CT6_memory_read_check\fx2_apply.py" putback-30p2560 %*
echo.
echo (Put back FX2 NTSC 29.97p open gate (3840x2560), kit %VERSION%, finished)
pause
