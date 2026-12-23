@echo off
REM ============================================================
REM  tracehost agent - one-click start for an AUTHORIZED Test PC
REM  Monitors keystrokes/clipboard. Use only with informed consent.
REM  If the server address or token change, edit the two lines below.
REM ============================================================
cd /d "%~dp0"

set "SERVER=http://10.182.0.162:8000"
set "KL_TOKEN=lab-60cb20cf16130f47cb6b21dc7ff95804"

echo.
echo === tracehost agent ===
echo Reporting to: %SERVER%
echo This window must stay open. Press Ctrl+C to stop monitoring.
echo.

REM run.bat finds or installs Python, installs pynput/psutil/requests, then starts the agent.
call "%~dp0run.bat" %SERVER%

echo.
echo Agent stopped.
pause
