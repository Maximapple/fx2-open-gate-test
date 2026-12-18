@echo off
set "VERSION=1.1"
title FX2 arri_look_putback - kit %VERSION%
rem FX2 (firmware 1.01): put back ARRI LogC4 + AWG4 (AW17 + LC17)
rem STATUS: OFFLINE-EMULATED ONLY - not yet tested on physical hardware.
rem WRITES into the camera's memory (not firmware, not settings). Set Picture Profile Gamma = S-Log3 and Color Mode = S-Gamut3.Cine.
rem Table A lives in coprocessor backup block 0x02a4000d (RAM 0x163fbcc): run putback to restore S-Gamut3.Cine before power-off if backup RAM is flushed.
cd /d "%~dp0"
echo ==== FX2 arri_look_putback, kit %VERSION% (OFFLINE-EMULATED ONLY - not yet tested on physical hardware) ====
if not exist ".venv\Scripts\python.exe" (
  echo Python environment missing: run setup.cmd first.
  pause
  exit /b 1
)
".venv\Scripts\python.exe" -I -B "tools\camera_tests\CT6_memory_read_check\fx2_apply.py" arri-look-putback %*
echo.
echo (FX2 arri_look_putback, kit %VERSION%, finished)
pause
