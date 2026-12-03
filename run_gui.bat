@echo off
setlocal
cd /d "%~dp0"
title NetWatch Sentinel - GUI

if not exist ".venv\Scripts\python.exe" (
    echo [ERROR] Environment not found. Run setup.bat first.
    pause
    exit /b 1
)

".venv\Scripts\python.exe" -m netwatch --gui
if errorlevel 1 (
    echo.
    echo [ERROR] GUI exited with an error.
    pause
)
