@echo off
setlocal
cd /d "%~dp0"
title NetWatch Sentinel - Setup

echo.
echo  ==========================================
echo       NETWATCH SENTINEL - WINDOWS SETUP
echo  ==========================================
echo.

where py >nul 2>nul
if errorlevel 1 (
    echo [ERROR] Python launcher was not found.
    echo Install Python 3.10 or newer from https://www.python.org/downloads/
    echo Enable "Add Python to PATH" during installation.
    pause
    exit /b 1
)

py -3.10 --version >nul 2>nul
if errorlevel 1 (
    py -3 --version
    echo.
    echo [INFO] Python 3.10+ is required. Confirm your installed version above.
)

if not exist ".venv\Scripts\python.exe" (
    echo [1/4] Creating virtual environment...
    py -3 -m venv .venv
    if errorlevel 1 goto :failed
) else (
    echo [1/4] Virtual environment already exists.
)

echo [2/4] Upgrading pip...
".venv\Scripts\python.exe" -m pip install --upgrade pip
if errorlevel 1 goto :failed

echo [3/4] Installing project dependencies...
".venv\Scripts\python.exe" -m pip install -r requirements.txt
if errorlevel 1 goto :failed

echo [4/4] Checking Python imports...
".venv\Scripts\python.exe" -c "import scapy, PyQt6, matplotlib; print('Dependencies OK')"
if errorlevel 1 goto :failed

echo.
echo [SUCCESS] Setup completed.
echo.
echo IMPORTANT: Install Npcap separately for Windows packet capture.
echo Download: https://npcap.com/
echo Capture permissions may require an elevated terminal.
echo.
pause
exit /b 0

:failed
echo.
echo [ERROR] Setup failed. Review the error messages above.
pause
exit /b 1
