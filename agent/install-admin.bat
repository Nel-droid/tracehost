@echo off
REM ============================================================
REM  tracehost - admin installer
REM  Run as Administrator. Installs the agent as an auto-start
REM  task for a NAMED user (useful on locked-down endpoints where
REM  the target user cannot open cmd/powershell themselves).
REM
REM  Edit USERNAME / SERVER / DEVICE_NAME below, then run.
REM  Or override on the command line:
REM      install-admin.bat Azim http://10.0.0.5:8000 "Lab PC 3"
REM ============================================================
setlocal EnableDelayedExpansion

REM ---- Config (edit here or override via args) ---------------
REM Usage:
REM   install-admin.bat <user> [server] [device-name] [token]
REM The token is the per-PC ingest token from the dashboard's "Add a PC" flow.
REM Leave it blank only for one-off testing — a shared default token is insecure
REM because revoking it would knock out every PC at once.
set "TARGET_USER=Azim"
set "SERVER=http://10.182.0.162:8000"
set "DEVICE_NAME="
set "TOKEN="

if not "%~1"=="" set "TARGET_USER=%~1"
if not "%~2"=="" set "SERVER=%~2"
if not "%~3"=="" set "DEVICE_NAME=%~3"
if not "%~4"=="" set "TOKEN=%~4"

echo.
echo === tracehost admin-installer ===
echo Target user:  %TARGET_USER%
echo Server:       %SERVER%
if not "%DEVICE_NAME%"=="" echo Device name:  %DEVICE_NAME%
if not "%TOKEN%"=="" (echo Token:        [set, %TOKEN:~0,8%...]) else (echo Token:        [NOT SET - will use shared default, insecure])
echo.

REM ---- Must be admin -----------------------------------------
net session >nul 2>&1
if errorlevel 1 (
    echo [!] This installer must be run from an Administrator Command Prompt.
    echo     Press Start, type cmd, right-click "Command Prompt" ^> Run as administrator.
    pause
    exit /b 1
)

REM ---- Check target user's profile exists --------------------
if not exist "C:\Users\%TARGET_USER%" (
    echo [!] No user profile found at C:\Users\%TARGET_USER%
    echo     The target user must have signed in at least once.
    pause
    exit /b 1
)

REM ---- Find pythonw.exe in the target user's profile ---------
set "PYW="
for %%P in (
    "C:\Users\%TARGET_USER%\AppData\Local\Programs\Python\Python313\pythonw.exe"
    "C:\Users\%TARGET_USER%\AppData\Local\Programs\Python\Python312\pythonw.exe"
    "C:\Users\%TARGET_USER%\AppData\Local\Programs\Python\Python311\pythonw.exe"
    "C:\Program Files\Python313\pythonw.exe"
    "C:\Program Files\Python312\pythonw.exe"
    "C:\Program Files\Python311\pythonw.exe"
) do (
    if exist %%P set "PYW=%%~P"
)

if "%PYW%"=="" (
    echo [!] Python not found on this PC. Installing Python 3.12 system-wide...
    echo     This usually takes 1-3 minutes.
    echo.

    REM Try winget first (available on Windows 10 1909+ / Windows 11).
    winget --version >nul 2>&1
    if not errorlevel 1 (
        echo [+] Using winget...
        winget install --id Python.Python.3.12 --scope machine --silent --accept-package-agreements --accept-source-agreements --disable-interactivity
    ) else (
        REM Fallback: download the official installer and run it silently.
        echo [+] winget not available, downloading Python installer directly...
        set "PYINST=%TEMP%\python-3.12.8-amd64.exe"
        curl -L -o "!PYINST!" https://www.python.org/ftp/python/3.12.8/python-3.12.8-amd64.exe
        if not exist "!PYINST!" (
            echo [!] Could not download Python installer. Check internet access.
            pause
            exit /b 1
        )
        "!PYINST!" /quiet InstallAllUsers=1 PrependPath=1 Include_pip=1
        del "!PYINST!" >nul 2>&1
    )

    REM Re-scan for Python after install.
    for %%P in (
        "C:\Program Files\Python313\pythonw.exe"
        "C:\Program Files\Python312\pythonw.exe"
        "C:\Program Files\Python311\pythonw.exe"
        "C:\Users\%TARGET_USER%\AppData\Local\Programs\Python\Python313\pythonw.exe"
        "C:\Users\%TARGET_USER%\AppData\Local\Programs\Python\Python312\pythonw.exe"
        "C:\Users\%TARGET_USER%\AppData\Local\Programs\Python\Python311\pythonw.exe"
    ) do (
        if exist %%P set "PYW=%%~P"
    )

    if "!PYW!"=="" (
        echo [!] Python install seems to have failed. pythonw.exe still not found.
        echo     Install Python 3.12 manually from https://www.python.org/downloads/
        echo     with "Install for all users" checked, then re-run this script.
        pause
        exit /b 1
    )
)
echo [+] Found Python:  %PYW%

REM ---- Copy agent files + requirements to per-user LabMonitor dir
set "DEST=C:\Users\%TARGET_USER%\AppData\Local\LabMonitor"
mkdir "%DEST%" 2>nul
copy /Y "%~dp0agent.py"         "%DEST%\" >nul
copy /Y "%~dp0requirements.txt" "%DEST%\" >nul
echo [+] Installed to:  %DEST%

REM ---- Write agent.conf with SERVER / NAME / TOKEN -----------
REM If the server URL starts with https:// and the cert is self-signed, add
REM VERIFY=false so requests don't fail cert verification. Admin can edit later.
set "VERIFY_LINE="
echo %SERVER% | findstr /b /i "https://" >nul
if not errorlevel 1 (
    set "VERIFY_LINE=VERIFY=false"
    echo [+] HTTPS detected ^- writing VERIFY=false ^(self-signed cert assumed^).
    echo     If the server has a CA-signed cert, edit agent.conf and set VERIFY=true.
)
set "CONF=%DEST%\agent.conf"
(
echo # tracehost agent config - auto-generated by install-admin.bat
echo SERVER=%SERVER%
echo NAME=%DEVICE_NAME%
if not "%TOKEN%"=="" echo TOKEN=%TOKEN%
if not "%VERIFY_LINE%"=="" echo %VERIFY_LINE%
) > "%CONF%"
echo [+] Wrote config:  %CONF%

REM ---- Install deps as the target user's Python -------------
echo [+] Installing dependencies for %TARGET_USER%...
set "PYEXE=%PYW:pythonw.exe=python.exe%"
if exist "%PYEXE%" (
    "%PYEXE%" -m pip install --quiet --disable-pip-version-check -r "%DEST%\requirements.txt" >nul 2>&1
)

REM ---- Write hidden VBS launcher into user's Startup folder --
set "STARTUP=C:\Users\%TARGET_USER%\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup"
set "VBS=%STARTUP%\LabMonitor.vbs"
(
echo Set W = CreateObject^("WScript.Shell"^)
echo W.CurrentDirectory = "%DEST%"
echo W.Run """%PYW%"" ""%DEST%\agent.py""", 0, False
) > "%VBS%"
echo [+] Autostart:     %VBS%

REM ---- Start it now (as the target user via scheduled task trick is overkill;
REM      most admins just reboot). Try to launch it visibly via wscript now, best-effort.
echo.
echo DONE.
echo The agent will start hidden every time %TARGET_USER% signs in.
echo Sign %TARGET_USER% out and back in to verify, or reboot.
echo.
echo To uninstall later, run from Administrator cmd:
echo     uninstall.bat %TARGET_USER%
echo.
pause
endlocal
