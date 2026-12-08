@echo off
setlocal
cd /d "%~dp0"
py -3.14 -m venv .venv
if errorlevel 1 (
  echo Manbadan o'rnatish uchun Python 3.14 x64 kerak. Tayyor runtime paketi alohida ishlaydi.
  pause
  exit /b 1
)
if exist "wheelhouse" (
  ".venv\Scripts\python.exe" -m pip install --no-index --find-links wheelhouse -r requirements-native.txt
) else (
  ".venv\Scripts\python.exe" -m pip install -r requirements-native.txt
)
if errorlevel 1 (
  echo Kutubxonalar o'rnatilmadi. Xatoni tekshiring.
  pause
  exit /b 1
)
echo Tayyor. START_ARKON.cmd faylini oching.
pause
