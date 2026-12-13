@echo off
set "VERSION=1.1"
title FX2 Lens AF bypass (Method 05) - kit %VERSION%
rem FX2 (firmware 1.01): Erlla Method 05 lens AF bypass (lens_af_bypass_fx2_v1, LA16). OFFLINE-EMULATED ONLY — not yet tested on physical hardware.
cd /d "%~dp0"
echo ==== FX2 Lens AF bypass (Method 05) (OFFLINE-EMULATED ONLY - not yet tested on physical hardware) ====
if not exist ".venv\Scripts\python.exe" (
  echo Python environment missing: run setup.cmd first.
  pause
  exit /b 1
)
".venv\Scripts\python.exe" -I -B "tools\camera_tests\CT6_memory_read_check\fx2_apply.py" lens-af %*
echo.
echo (FX2 Lens AF bypass (Method 05), kit %VERSION%, finished)
pause
