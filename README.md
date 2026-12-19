# tracehost

Lightweight endpoint telemetry: a Python agent that captures **keystrokes**, **clipboard**, and **active-window / process** context on Windows, uploading records to a central Flask server with a dashboard for review.

> **Authorized monitoring only.** This is not stealthware. Deploy only on machines where every user has been informed and has consented in writing. See [Ethics & scope](#ethics--scope).

## Features

- **Agent** (`agent/agent.py`) — pure Python, pynput + psutil + requests. Writes JSONL locally first, uploads in the background, retries on failure.
- **Server** (`server/server.py`) — single-file Flask app + SQLite. Ingest endpoint, dashboard, alert engine (credential-sharing heuristics), executive summary, audit log.
- **Dashboard** (`server/templates/dashboard.html`) — per-device sidebar, alert grouping, bulk actions, keyboard shortcuts (`?` for cheat sheet), light + dark themes.
- **One-click bootstrap** (`agent/run.bat`) — auto-installs Python via winget if missing, pip-installs deps, starts the agent.
- **Hidden autostart** (`agent/install_autostart.ps1`) — per-user registry Run entry, launches the agent via `wscript` without a console window.

## Quick start

### Server (your collection host)

```powershell
cd server
pip install -r requirements.txt
python server.py
```

Dashboard: `http://localhost:8000`. Default login is `admin` / `change-me-now` — **change it immediately** via the `KL_LOCAL_USERS` environment variable.

### Agent (each monitored host)

```powershell
cd agent
run.bat http://<server-ip>:8000
```

Or manually:

```powershell
pip install -r requirements.txt
python agent.py --server http://<server-ip>:8000
```

To auto-start at every logon (per user, no admin required):

```powershell
powershell -ExecutionPolicy Bypass -File install_autostart.ps1 -Server http://<server-ip>:8000
```

## Configuration

All settings are environment variables (or CLI flags on the agent).

| Variable | Default | Purpose |
|---|---|---|
| `KL_SERVER_URL` | `http://127.0.0.1:8000` | Agent → server endpoint |
| `KL_TOKEN` | `change-me-shared-lab-token` | Shared ingest token |
| `KL_SECRET_KEY` | random | Flask session key |
| `KL_LOCAL_USERS` | admin/change-me-now | Dashboard login JSON |
| `KL_AUTH_MODE` | `local` | `local`, `ad`, or `none` |
| `KL_AD_SERVER` | `ldap.example.local` | LDAP host for AD auth |
| `KL_AD_DOMAIN` | `example.local` | AD domain |
| `KL_UPLOAD_INTERVAL` | `15` | Agent upload cadence (s) |
| `KL_CLIPBOARD_POLL` | `2.0` | Clipboard poll (s) |

## Data model

Each record is one JSON line: `ts`, `machine`, `user`, `window_title`, `process`, plus a payload — `typed_line`, `clipboard`, or `banner`. The server stores them in `capture.db` and exposes `/api/records` with filtering and pagination.

## Ethics & scope

This project captures keystrokes and clipboard data from a user's session. Running it on a machine whose user has not been informed and has not consented is:

- illegal in most jurisdictions (wiretap / computer-misuse statutes);
- a breach of nearly every corporate acceptable-use policy;
- a violation of GitHub's acceptable-use policy if used that way.

Appropriate uses: your own machines, sanctioned red-team / blue-team lab exercises with written authorization, consented UX research. Do not use for covert surveillance, domestic abuse, workplace spying without disclosure, or unauthorized penetration tests.

If you need deniable stealth, this is not that tool — it does not hide from Task Manager, does not evade AV, and writes a self-identifying banner to its own log on startup.

## Uninstall

```powershell
Remove-ItemProperty -Path 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run' -Name 'LabMonitorAgent'
Remove-Item -Recurse -Force "$env:LOCALAPPDATA\LabMonitor"
Stop-Process -Name pythonw -ErrorAction SilentlyContinue
```

## License

MIT — see `LICENSE`.
