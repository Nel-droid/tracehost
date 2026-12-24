@echo off
REM ============================================================
REM  Fix for Azim's LabMonitor folder after Telegram mangled
REM  the filenames during the manual copy. Deletes any mangled
REM  agent.py* / run-hidden* and re-copies clean files from
REM  C:\tracehost-agent\ (the extracted zip).
REM
REM  Run as Administrator.
REM ============================================================
setlocal

set DEST=C:\Users\Azim\AppData\Local\LabMonitor
set SRC=C:\tracehost-agent

echo.
echo === Fix tracehost agent files for Azim ===
echo.
echo Current contents of %DEST%:
dir "%DEST%"
echo.
echo Deleting any agent.py* and run-hidden* files...
del /f /q "%DEST%\agent.py*" 2>nul
del /f /q "%DEST%\run-hidden*" 2>nul
echo.
echo Copying fresh files from %SRC%...
copy /y "%SRC%\agent.py" "%DEST%\agent.py"
copy /y "%SRC%\run-hidden.vbs" "%DEST%\run-hidden.vbs"
echo.
echo New contents of %DEST%:
dir "%DEST%"
echo.
echo Done. Now have Azim log out and log back in.
echo Within ~30 seconds his PC should show green on the dashboard.
echo.
pause
endlocal
