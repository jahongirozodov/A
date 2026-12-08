@echo off
setlocal
set PYTHONUTF8=1
cd /d "%~dp0"
if exist "runtime\python.exe" (
  "runtime\python.exe" -X utf8 "run_arkon.py" --browser %*
) else if exist ".venv\Scripts\python.exe" (
  ".venv\Scripts\python.exe" -X utf8 "run_arkon.py" --browser %*
) else (
  echo ARKON runtime topilmadi. INSTALL_WINDOWS.cmd ni ishga tushiring.
  pause
  exit /b 1
)
if errorlevel 1 pause
