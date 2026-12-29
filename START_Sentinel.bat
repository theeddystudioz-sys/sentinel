@echo off
setlocal
cd /d "%~dp0"
where python >nul 2>nul
if errorlevel 1 (
  echo Python 3.10+ is required to run Sentinel.
  echo Install it from https://www.python.org/downloads/ and check "Add Python to PATH".
  pause
  exit /b 1
)
echo Starting Sentinel web console...
python run.py ui %*
if errorlevel 1 (
  echo.
  echo Sentinel exited with an error.
  pause
)
endlocal
