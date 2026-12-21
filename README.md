# tracehost

> Lightweight, self-hosted endpoint telemetry for **authorized** monitoring —
> keystrokes, clipboard, active window/process — streamed from a lab or
> workshop fleet to a single Flask console you review from your browser.

<p align="center">
  <img src="docs/img/dashboard.jpg" alt="tracehost Sentinel dashboard — network topology, device cards, and credential-sharing alerts across 4 monitored endpoints" width="900"/>
</p>

<p align="center">
  <sub><em>Dashboard view — network topology, per-device status, live alert feed.</em></sub>
</p>

> ⚠️ **Authorized monitoring only.** Deploy only on machines where every user
> has been informed and has consented in writing. This project is built for
> sanctioned lab and workshop exercises, not for covert surveillance.
> See [Ethics & scope](#ethics--scope).

---

## What it does

Three parts, one LAN.

| Part | Role | File |
|---|---|---|
| **Agent** | Runs per-endpoint. Captures keystrokes, clipboard, active window/process. Writes JSONL locally, uploads in batches, retries on failure. | `agent/agent.py` |
| **Collection server (Sentinel)** | Single-file Flask + SQLite. Receives batches over HTTP, runs the alert engine, serves the dashboard. | `server/server.py` |
| **Review dashboard** | Jinja2 SPA with per-device sidebar, alert center, clipboard log, audit log, keyboard shortcuts (`?`). | `server/templates/dashboard.html` |

<p align="center">
  <img src="docs/img/architecture.svg" alt="Architecture: agents on endpoints POST to /ingest with an X-Token header, server stores to capture.db and runs the alert engine, operator reads via /api/* from the dashboard" width="900"/>
</p>

## Visual tour

<table>
<tr>
<td width="50%" align="center">
<img src="docs/img/alert-center.jpg" alt="Alert Center — credential-sharing heuristic firing on a Slack password paste" width="100%"/>
<br/><sub><strong>Alert Center</strong> — credential-sharing heuristic firing on a Slack password paste. Group-by-similar, acknowledge in bulk, add notes per finding.</sub>
</td>
<td width="50%" align="center">
<img src="docs/img/clipboard.jpg" alt="Clipboard view — sensitive-content tagging per device" width="100%"/>
<br/><sub><strong>Clipboard</strong> — per-device copy/paste feed with automatic <code>PASSWORD</code> / <code>ADMIN</code> content tagging and process attribution.</sub>
</td>
</tr>
</table>

## Why it exists

Workshop and lab environments need basic activity telemetry for sanctioned
exercises — who ran what, which machines were active, and whether credentials
got pasted into places they shouldn't be — without wiring up a full SIEM. Every
commercial option for this is either enterprise-priced or ships with features
(covert install, screen recording, webcam access) that make them wrong for
the "we told the participants, they signed, here's the console" case. tracehost
is the small thing that does only what the consent form promised, nothing more.

## Features

- **Per-device dashboard** — sidebar listing every monitored endpoint, with a
  distinct Alert Center and Clipboard pane per device.
- **Credential-sharing alert engine** — heuristics match password/API-key/token
  patterns, with an allowlist of approved contacts so internal admins don't
  produce noise.
- **Light + dark themes** — the UI is designed for a review workflow, including
  group-by-similar, bulk acknowledge, and keyboard shortcuts (`?` for cheat sheet).
- **Audit log** — every operator action (view, filter, export, acknowledge,
  purge) is recorded with user + timestamp.
- **Exports** — CSV, Excel, and PDF of any filtered view.
- **Self-contained** — one Python file for the agent, one for the server, one
  SQLite DB. No cloud, no third-party service, no telemetry phoning home.
- **One-click bootstrap** (`agent/run.bat`) — auto-installs Python via winget
  if missing, pip-installs deps, starts the agent.
- **Hidden autostart** (`agent/install_autostart.ps1`) — per-user registry Run
  entry, launches via `wscript` without a console window.

## Quick start

### Server (your collection host)

```powershell
cd server
pip install -r requirements.txt
python server.py
```

Dashboard: `http://localhost:8000`. Default login is `admin` / `change-me-now` —
**change it immediately** via the `KL_LOCAL_USERS` environment variable.

### Agent (each monitored endpoint)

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

## Changing the admin password

The default `admin` / `change-me-now` is a bootstrap value — change it **before**
the server reaches any network another person can touch.

The dashboard reads its user table from the `KL_LOCAL_USERS` environment
variable (JSON array). Set it in whichever shell you start the server in:

**PowerShell (per-session):**
```powershell
$env:KL_LOCAL_USERS = '[{"username":"admin","password":"YOUR-NEW-PASSWORD","role":"admin"}]'
python server.py
```

**PowerShell (persist for your user):**
```powershell
[Environment]::SetEnvironmentVariable(
  'KL_LOCAL_USERS',
  '[{"username":"admin","password":"YOUR-NEW-PASSWORD","role":"admin"}]',
  'User'
)
# open a new PowerShell window after setting — the running shell keeps the old value
```

**bash / zsh (per-session):**
```bash
export KL_LOCAL_USERS='[{"username":"admin","password":"YOUR-NEW-PASSWORD","role":"admin"}]'
python server.py
```

**Multiple users:** add more objects to the array. `role` is either `admin`
(full UI, can purge) or `viewer` (read-only).

```json
[
  {"username":"admin",   "password":"...", "role":"admin"},
  {"username":"analyst", "password":"...", "role":"viewer"}
]
```

> Do not commit real credentials to a fork of this repository. The default in
> `server/server.py` is a placeholder — the env var overrides it at startup.

For an existing AD / LDAP setup, skip `KL_LOCAL_USERS` and set
`KL_AUTH_MODE=ad` plus `KL_AD_SERVER` and `KL_AD_DOMAIN` (see table below).

## Configuration

All settings are environment variables (or CLI flags on the agent).

| Variable | Default | Purpose |
|---|---|---|
| `KL_SERVER_URL` | `http://127.0.0.1:8000` | Agent → server endpoint |
| `KL_TOKEN` | `change-me-shared-lab-token` | Shared ingest token (set the same value on agent + server) |
| `KL_SECRET_KEY` | random | Flask session key |
| `KL_LOCAL_USERS` | `admin/change-me-now` | Dashboard login JSON |
| `KL_AUTH_MODE` | `local` | `local`, `ad`, or `none` |
| `KL_AD_SERVER` | `ldap.example.local` | LDAP host for AD auth |
| `KL_AD_DOMAIN` | `example.local` | AD domain |
| `KL_UPLOAD_INTERVAL` | `15` | Agent upload cadence (seconds) |
| `KL_CLIPBOARD_POLL` | `2.0` | Clipboard poll (seconds) |

## Data model

Each record is one JSON line: `ts`, `machine`, `user`, `window_title`, `process`,
plus a payload — `typed_line`, `clipboard`, or `banner`. The server stores them
in `capture.db` and exposes `/api/records` with filtering and pagination.

```jsonc
{
  "type": "clipboard",
  "machine": "LAB-RED-02",
  "user": "nabijonov.e",
  "window_title": "exploit.py — Visual Studio Code",
  "process": "code.exe",
  "text": "requests.post(url, json={'username':'admin','password':'admin'})",
  "ts": "2026-12-20T03:35:12"
}
```

## Ethics & scope

This project captures keystrokes and clipboard data from a user's session.
Running it on a machine whose user has not been informed and has not consented is:

- illegal in most jurisdictions (wiretap / computer-misuse statutes);
- a breach of nearly every corporate acceptable-use policy;
- a violation of GitHub's acceptable-use policy if used that way.

**Appropriate uses:** your own machines, sanctioned red-team / blue-team lab
exercises with written authorization, consented UX research.

**Not appropriate:** covert surveillance, domestic abuse, workplace spying
without disclosure, unauthorized penetration tests.

If you need deniable stealth, this is not that tool — it does not hide from
Task Manager, does not evade AV, and writes a self-identifying banner to its
own log on startup.

## Uninstall

```powershell
Remove-ItemProperty -Path 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run' -Name 'LabMonitorAgent'
Remove-Item -Recurse -Force "$env:LOCALAPPDATA\LabMonitor"
Stop-Process -Name pythonw -ErrorAction SilentlyContinue
```

## Security

Found something? See [`SECURITY.md`](SECURITY.md) for reporting.

## License

MIT — see [`LICENSE`](LICENSE).

---

<sub>Built by <a href="https://nel-droid.github.io/Resume/">Eldor Nabijonov</a>. Dashboard screenshots above are from a local demo instance seeded with synthetic records — no real user data.</sub>
