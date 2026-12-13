@echo off
set "VERSION=1.1"
title FX2 volatile HsTypeToIndex apply - kit %VERSION%
rem FX2 (firmware 1.01): OFFLINE-EMULATED ONLY — not yet tested on physical hardware. Standalone 16-byte Movie-only HsTypeToIndex .text patch (VH41).
cd /d "%~dp0"
if not exist ".venv\Scripts\python.exe" (
  echo Python environment missing: run setup.cmd first.
  pause
  exit /b 1
)
".venv\Scripts\python.exe" -I -B "tools\camera_tests\CT6_memory_read_check\fx2_apply.py" vol-hstype %*
echo.
echo (FX2 volatile HsTypeToIndex apply, kit %VERSION%, finished)
pause
