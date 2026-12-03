@echo off
setlocal
cd /d "%~dp0"
title NetWatch Sentinel - CLI

if not exist ".venv\Scripts\python.exe" (
    echo [ERROR] Environment not found. Run setup.bat first.
    pause
    exit /b 1
)

echo Available interfaces:
".venv\Scripts\python.exe" -m netwatch --list-interfaces
echo.
set /p NETWATCH_INTERFACE=Enter exact interface name: 
if "%NETWATCH_INTERFACE%"=="" (
    echo [ERROR] No interface selected.
    pause
    exit /b 1
)

".venv\Scripts\python.exe" -m netwatch --interface "%NETWATCH_INTERFACE%"
pause
