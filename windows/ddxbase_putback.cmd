@echo off
rem FX2 (firmware 1.01): Put back ddxbase_fx2_v1 (e17 commit first, d17 cave second).
rem OFFLINE-EMULATED ONLY — NOT YET RUN ON PHYSICAL HARDWARE.
cd /d "%~dp0"
if not exist ".venv\Scripts\python.exe" (
  echo Python environment missing: run setup.cmd first.
  pause
  exit /b 1
)
".venv\Scripts\python.exe" -I -B "tools\camera_tests\CT6_memory_read_check\fx2_apply.py" ddxbase-putback %*
echo.
pause
