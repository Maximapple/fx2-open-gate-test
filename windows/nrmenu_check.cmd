@echo off
set "VERSION=1.1"
title FX2 Check Video NR menu (read-only) - kit %VERSION%
rem FX2 (firmware 1.01): Read-only check of nrmenu_fx2_v1 (NR36). Nothing is written. OFFLINE-EMULATED ONLY — not yet tested on physical hardware.
cd /d "%~dp0"
echo ==== FX2 Check Video NR menu (read-only) (OFFLINE-EMULATED ONLY - not yet tested on physical hardware) ====
if not exist ".venv\Scripts\python.exe" (
  echo Python environment missing: run setup.cmd first.
  pause
  exit /b 1
)
".venv\Scripts\python.exe" -I -B "tools\camera_tests\CT6_memory_read_check\fx2_apply.py" nrmenu-check %*
echo.
echo (FX2 Check Video NR menu (read-only), kit %VERSION%, finished)
pause
