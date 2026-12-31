@echo off
title Secure Login System - Local Server
cd /d "%~dp0"

if not exist ".venv\Scripts\python.exe" (
    echo [1/3] Creating virtual environment...
    python -m venv .venv
    if errorlevel 1 (
        echo Could not find Python. Make sure Python 3.10+ is installed.
        pause
        exit /b 1
    )
)

echo [2/3] Checking dependencies...
".venv\Scripts\python.exe" -c "import flask, bcrypt, pyotp, qrcode" 2>nul
if errorlevel 1 (
    ".venv\Scripts\pip.exe" install -r requirements.txt
)

echo [3/3] Starting Secure Login System at http://127.0.0.1:5000
start "" http://127.0.0.1:5000
".venv\Scripts\python.exe" app.py
pause
