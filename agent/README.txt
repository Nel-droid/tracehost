LabMonitor agent — authorized lab use only
==========================================

TO RUN:
  Double-click  run.bat

That's it. The script will:
  1. Install Python 3.12 (via winget) if it's not already on the PC
  2. Install the three Python packages it needs (pynput, psutil, requests)
  3. Start the agent, reporting to the collection server

TO POINT AT A DIFFERENT SERVER:
  Open a terminal in this folder and run:
      run.bat http://<server-ip>:8000

TO STOP:
  Press Ctrl+C in the window, or close it.

Local capture log (in case the server is unreachable):
  C:\ProgramData\LabMonitor\capture.jsonl
