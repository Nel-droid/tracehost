@echo off
REM ============================================================
REM  tracehost agent - one-click launcher
REM  Authorized monitoring use only.
REM
REM  Reads agent.conf (next to this file) for SERVER / TOKEN / NAME.
REM  Override from command line:   run.bat http://10.0.0.5:8000
REM ============================================================
setlocal EnableDelayedExpansion
cd /d "%~dp0"

echo.
echo === tracehost agent ===
echo.

REM ---- 1. Find a *working* Python interpreter ---------------------
REM `where py` can lie: the launcher may exist with no Python installed.
REM So we actually run `--version` and check the exit code.
set "PY="
py -3 --version >nul 2>&1 && set "PY=py -3"
if "%PY%"=="" python --version >nul 2>&1 && set "PY=python"

if "%PY%"=="" (
    echo [!] Python not installed. Trying winget...
    where winget >nul 2>&1
    if errorlevel 1 (
        echo.
        echo winget is unavailable on this machine.
        echo Install Python 3.12 from https://www.python.org/downloads/
        echo IMPORTANT: tick "Add python.exe to PATH" during setup.
        echo Then re-run this script.
        echo.
        pause
        exit /b 1
    )
    winget install -e --id Python.Python.3.12 --accept-source-agreements --accept-package-agreements
    REM Freshly-installed Python may not be on this shell's PATH yet
    set "PATH=%LOCALAPPDATA%\Programs\Python\Python312;%LOCALAPPDATA%\Programs\Python\Python312\Scripts;%PATH%"
    py -3 --version >nul 2>&1 && set "PY=py -3"
    if "!PY!"=="" python --version >nul 2>&1 && set "PY=python"
    if "!PY!"=="" (
        echo [!] Python installed, but not on PATH.
        echo     Open a NEW Command Prompt (or sign out and back in) then re-run.
        pause
        exit /b 1
    )
)

echo [+] Using Python: %PY%
%PY% --version

REM ---- 2. Install dependencies -------------------------------
echo [+] Installing dependencies (quiet)...
%PY% -m pip install --quiet --disable-pip-version-check --upgrade pip >nul 2>&1
%PY% -m pip install --quiet --disable-pip-version-check -r requirements.txt
if errorlevel 1 (
    echo [!] First attempt failed. Retrying with --user...
    %PY% -m pip install --user --quiet --disable-pip-version-check -r requirements.txt
    if errorlevel 1 (
        echo [!] Could not install pynput/psutil/requests. See errors above.
        pause
        exit /b 1
    )
)

REM ---- 3. Pick up server override from CLI (optional) --------
set "EXTRA="
if not "%~1"=="" set "EXTRA=--server %~1"

echo.
echo [+] Starting agent (Ctrl+C to stop)
echo.

%PY% agent.py %EXTRA%

endlocal
