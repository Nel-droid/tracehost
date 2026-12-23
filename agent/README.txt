tracehost agent - Authorized endpoint monitoring
=================================================

Before anything else: copy agent.conf.example -> agent.conf and set SERVER
(the dashboard URL). Optionally set NAME to a friendly label for the device.


Three ways to run
-----------------

1) TEST IT (foreground, you can see what it does)
   --------------------------------------------------
   Double-click  run.bat
   A console window stays open; Ctrl+C to stop.
   First run also installs Python 3.12 (via winget) and the three
   Python packages it needs.


2) RUN IT ALWAYS, AS YOURSELF (hidden, survives reboot)
   --------------------------------------------------
   Double-click  install-user.bat
   Registers an HKCU Run entry + a hidden VBS launcher under
   %LOCALAPPDATA%\LabMonitor. Starts hidden on every logon of
   the user who ran it. No admin needed.


3) ADMIN INSTALL FOR ANOTHER USER (locked-down endpoints)
   --------------------------------------------------
   The target user can't open cmd/PowerShell? Install as Administrator
   on their behalf.

   Open an *Administrator* Command Prompt and run:
       install-admin.bat <username> [server] [device-name]
   e.g.
       install-admin.bat Azim http://10.0.0.5:8000 "Lab PC 3"

   Prerequisites: the target user must have signed in once (so their
   profile exists) and must have Python installed in their profile
   (easiest: have them double-click run.bat once first - that installs
   Python via winget). Then run install-admin.bat.

   Starts on the target user's next logon.


Uninstall
---------
   uninstall.bat                 (removes for the current user)
   uninstall.bat <username>      (removes for another user - admin only)


Renaming a device on the dashboard
----------------------------------
Each device card on the dashboard shows a small pencil icon next to the
device name. Click it to set a friendly display name. The raw hostname
is kept in the data; only the label changes.

You can also set the initial name at install time by setting NAME= in
agent.conf (or passing it to install-admin.bat). The server will apply
it automatically on this device's first upload - but will NEVER overwrite
a name you set later from the dashboard.


Files
-----
  agent.py                 the agent itself
  agent.conf.example       config template (copy to agent.conf, edit)
  requirements.txt         pip deps (pynput, psutil, requests)
  run.bat                  foreground launch
  install-user.bat         self-install (current user)
  install-admin.bat        admin install for a named user
  install_autostart.ps1    PowerShell installer (called by install-user.bat)
  uninstall.bat            clean removal


Logs
----
Local JSONL log (kept even if the server is unreachable):
    C:\ProgramData\LabMonitor\capture.jsonl

Upload offset (so we don't re-send what we've already uploaded):
    C:\ProgramData\LabMonitor\upload_state.json


Authorization note
------------------
This tool is for authorized monitoring only - supervised test labs,
assigned work devices with informed consent, consented security
research. It does not hide from Task Manager and writes an authorization
banner to its own log on startup. Don't deploy it on devices you don't
own or haven't been given explicit consent to monitor.
