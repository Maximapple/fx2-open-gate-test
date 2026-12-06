@echo off
rem FX2 (firmware 1.01): Put back xml3x2_fx2_v1 (x20: hook restored first, then AVC level and cave).
rem OFFLINE-EMULATED ONLY — NOT YET RUN ON PHYSICAL HARDWARE.
cd /d "%~dp0"
if not exist ".venv\Scripts\python.exe" (
  echo Python environment missing: run setup.cmd first.
  pause
  exit /b 1
)
".venv\Scripts\python.exe" -I -B "tools\camera_tests\CT6_memory_read_check\fx2_apply.py" xml3x2-putback %*
echo.
pause
