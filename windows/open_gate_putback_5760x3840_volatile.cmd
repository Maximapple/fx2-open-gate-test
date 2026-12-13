@echo off
set "VERSION=1.1"
title FX2 open gate put back 5.7K volatile - kit %VERSION%
rem FX2 (firmware 1.01): Put back the volatile 5.7K state (og57-vol) without a cold boot (KV44).
cd /d "%~dp0"
if not exist ".venv\Scripts\python.exe" (
  echo Python environment missing: run setup.cmd first.
  pause
  exit /b 1
)
".venv\Scripts\python.exe" -I -B "tools\camera_tests\CT6_memory_read_check\fx2_apply.py" putback-57-vol %*
echo.
echo (FX2 open gate put back 5.7K volatile, kit %VERSION%, finished)
pause
