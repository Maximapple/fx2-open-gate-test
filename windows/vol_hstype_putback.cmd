@echo off
set "VERSION=1.1"
title FX2 volatile HsTypeToIndex put back - kit %VERSION%
rem FX2 (firmware 1.01): Put back the standalone volatile HsTypeToIndex .text patch (VH42).
cd /d "%~dp0"
if not exist ".venv\Scripts\python.exe" (
  echo Python environment missing: run setup.cmd first.
  pause
  exit /b 1
)
".venv\Scripts\python.exe" -I -B "tools\camera_tests\CT6_memory_read_check\fx2_apply.py" vol-hstype-putback %*
echo.
echo (FX2 volatile HsTypeToIndex put back, kit %VERSION%, finished)
pause
