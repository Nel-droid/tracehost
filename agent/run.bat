@echo off
REM ============================================================
REM  LabMonitor agent - one-click launcher
REM  Authorized monitoring use only
REM ============================================================
setlocal EnableDelayedExpansion
cd /d "%~dp0"

echo.
echo === LabMonitor agent bootstrap ===
echo.

REM ---- 1. Pick a Python interpreter ---------------------------
set "PY="
where py >nul 2>&1 && set "PY=py -3"
if "%PY%"=="" where python >nul 2>&1 && set "PY=python"

if "%PY%"=="" (
    echo [!] Python not found. Trying winget install...
    where winget >nul 2>&1
    if errorlevel 1 (
        echo.
        echo winget is not available on this machine.
        echo Please install Python 3.11+ from https://www.python.org/downloads/
        echo making sure to tick "Add python.exe to PATH" during setup,
        echo then run this script again.
        echo.
        pause
        exit /b 1
    )
    winget install -e --id Python.Python.3.12 --accept-source-agreements --accept-package-agreements
    REM Re-probe after install
    where py >nul 2>&1 && set "PY=py -3"
    if "!PY!"=="" where python >nul 2>&1 && set "PY=python"
    if "!PY!"=="" (
        echo [!] Python install did not expose python on PATH. Open a NEW terminal and re-run.
        pause
        exit /b 1
    )
)

echo [+] Using Python: %PY%
%PY% --version

REM ---- 2. Install dependencies (quiet, only if missing) -------
echo.
echo [+] Checking dependencies...
%PY% -m pip install --quiet --disable-pip-version-check --upgrade pip >nul 2>&1
%PY% -m pip install --quiet --disable-pip-version-check -r requirements.txt
if errorlevel 1 (
    echo [!] Dependency install failed. Retrying with user flag...
    %PY% -m pip install --user --quiet --disable-pip-version-check -r requirements.txt
    if errorlevel 1 (
        echo [!] Could not install pynput/psutil/requests. See errors above.
        pause
        exit /b 1
    )
)

REM ---- 3. Server URL -----------------------------------------
REM Default baked in; override with:    run.bat http://10.0.0.5:8000
set "SERVER=%~1"
if "%SERVER%"=="" set "SERVER=http://127.0.0.1:8000"

echo.
echo [+] Reporting to: %SERVER%
echo [+] Starting agent (Ctrl+C to stop)
echo.

%PY% agent.py --server "%SERVER%"

endlocal
