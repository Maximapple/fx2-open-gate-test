@echo off
set "VERSION=1.1"
title FX2 hdmi32 pro apply - kit %VERSION%
rem FX2 (firmware 1.01): apply HDMI Cinema OSD & chunk 0x17 3:2 preservation hdmi32_pro_fx2_v1 (HM46 + HM47).
rem OFFLINE-EMULATED ONLY - not yet tested on physical ILME-FX2 (1.01), volatile RAM only.
cd /d "%~dp0"
echo ==== FX2 hdmi32 pro apply, kit %VERSION% ====
if not exist ".venv\Scripts\python.exe" (
  echo Python environment missing: run setup.cmd first.
  pause
  exit /b 1
)
".venv\Scripts\python.exe" -I -B "tools\camera_tests\CT6_memory_read_check\fx2_apply.py" hdmi32-pro %*
echo.
echo (FX2 hdmi32 pro apply, kit %VERSION%, finished)
pause
