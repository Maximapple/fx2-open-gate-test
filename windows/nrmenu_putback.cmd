@echo off
set "VERSION=1.1"
title FX2 Put back Video NR menu - kit %VERSION%
rem FX2 (firmware 1.01): Put back Video NR native menu + Custom Key + 2560p playback classifier (NR38). OFFLINE-EMULATED ONLY — not yet tested on physical hardware.
cd /d "%~dp0"
echo ==== FX2 Put back Video NR menu (OFFLINE-EMULATED ONLY - not yet tested on physical hardware) ====
if not exist ".venv\Scripts\python.exe" (
  echo Python environment missing: run setup.cmd first.
  pause
  exit /b 1
)
".venv\Scripts\python.exe" -I -B "tools\camera_tests\CT6_memory_read_check\fx2_apply.py" nrmenu-putback %*
echo.
echo (FX2 Put back Video NR menu, kit %VERSION%, finished)
pause
