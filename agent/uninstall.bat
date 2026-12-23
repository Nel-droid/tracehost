@echo off
REM ============================================================
REM  tracehost - clean uninstall
REM
REM  Without args: uninstalls for the current user.
REM  With a username: uninstalls for that user (needs admin).
REM      uninstall.bat Azim
REM ============================================================
setlocal

set "TARGET_USER=%USERNAME%"
if not "%~1"=="" set "TARGET_USER=%~1"

echo.
echo === tracehost uninstaller ===
echo Target user: %TARGET_USER%
echo.

REM Stop any running pythonw processes (best effort; narrow to likely matches)
taskkill /IM pythonw.exe /F >nul 2>&1

REM Remove autostart VBS (Startup folder)
set "VBS=C:\Users\%TARGET_USER%\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup\LabMonitor.vbs"
if exist "%VBS%" (
    del /F /Q "%VBS%"
    echo [+] Removed startup launcher: %VBS%
) else (
    echo [-] No startup launcher found.
)

REM Remove HKCU Run entry (self-install path)
if "%TARGET_USER%"=="%USERNAME%" (
    reg delete "HKCU\Software\Microsoft\Windows\CurrentVersion\Run" /v "LabMonitorAgent" /f >nul 2>&1
    if not errorlevel 1 echo [+] Removed HKCU Run entry
)

REM Remove install folder
set "DEST=C:\Users\%TARGET_USER%\AppData\Local\LabMonitor"
if exist "%DEST%" (
    rmdir /S /Q "%DEST%"
    echo [+] Removed install folder: %DEST%
) else (
    echo [-] No install folder found.
)

echo.
echo DONE. Captured logs under C:\ProgramData\LabMonitor\ are NOT touched;
echo delete them manually if you want them gone.
echo.
pause
endlocal
