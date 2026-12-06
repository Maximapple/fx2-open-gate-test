@echo off
set "VERSION=1.1"
title FX2 desqueeze AF putback - kit %VERSION%
rem FX2 (firmware 1.01): put back de-squeeze AF/Remote/Tracking box fix desqueeze_af_fx2_v1 (DA45).
rem OFFLINE-EMULATED ONLY - not yet tested on physical ILME-FX2 (1.01), volatile RAM only.
cd /d "%~dp0"
echo ==== FX2 desqueeze AF putback, kit %VERSION% ====
if not exist ".venv\Scripts\python.exe" (
  echo Python environment missing: run setup.cmd first.
  pause
  exit /b 1
)
".venv\Scripts\python.exe" -I -B "tools\camera_tests\CT6_memory_read_check\fx2_apply.py" desqueeze-af-putback %*
echo.
echo (FX2 desqueeze AF putback, kit %VERSION%, finished)
pause
