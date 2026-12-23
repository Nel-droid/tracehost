@echo off
REM ============================================================
REM  tracehost - self-install (current user, no admin needed)
REM  Installs the agent so it starts hidden at every logon of
REM  the user who runs this script.
REM
REM  Reads SERVER / NAME from agent.conf next to this file.
REM ============================================================
setlocal
cd /d "%~dp0"

echo.
echo === tracehost self-install (user: %USERNAME%) ===
echo.

REM 1. Make sure Python + deps are set up (same logic as run.bat)
call "%~dp0run.bat" --install-deps-only >nul 2>&1
REM If run.bat was invoked plain (no --install-deps-only recognised), we still want deps.
REM We just install deps inline here to avoid depending on that flag.

set "PY="
py -3 --version >nul 2>&1 && set "PY=py -3"
if "%PY%"=="" python --version >nul 2>&1 && set "PY=python"
if "%PY%"=="" (
    echo [!] Python not found. Run run.bat once first so it installs Python, then retry.
    pause
    exit /b 1
)

%PY% -m pip install --quiet --disable-pip-version-check -r requirements.txt >nul 2>&1

REM 2. Hand off to the PowerShell installer (registers HKCU Run + hidden VBS + starts now)
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0install_autostart.ps1"

endlocal
