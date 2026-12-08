@echo off
setlocal
if not "%~2"=="" (
  echo Ishlatish: INSTALL_WINDOWS.cmd ["wheelhouse katalogi"]
  pause
  exit /b 1
)
"%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -ExecutionPolicy RemoteSigned -File "%~dp0scripts\install_windows.ps1" -Wheelhouse "%~1"
set "ARKON_INSTALL_RESULT=%ERRORLEVEL%"
pause
exit /b %ARKON_INSTALL_RESULT%
