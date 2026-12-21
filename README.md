# tracehost

> Self-hosted endpoint telemetry for **authorized** monitoring — keystrokes,
> clipboard, and active window/process, streamed from a lab or workshop fleet
> to a single multi-tenant Flask console you review from your browser.

<p align="center">
  <img src="docs/img/dashboard.jpg" alt="tracehost Sentinel dashboard — network topology, device cards, and credential-sharing alerts across monitored endpoints" width="900"/>
</p>

<p align="center">
  <sub><em>Dashboard — network topology, per-device status, live alert feed.</em></sub>
</p>

> ⚠️ **Authorized monitoring only.** Deploy only on machines where every user
> has been informed and has consented in writing. This project is built for
> sanctioned lab and workshop exercises, not for covert surveillance. It does
> not hide from Task Manager, evade AV, or capture screens. See
> [Ethics & scope](#ethics--scope).

---

## What it does

Three parts, one LAN.

| Part | Role | File |
|---|---|---|
| **Agent** | Runs per-endpoint. Captures keystrokes, clipboard, active window/process. Writes JSONL locally, uploads in batches, retries on failure. | `agent/agent.py` |
| **Collection server (Sentinel)** | Flask + SQLite. Receives batches over HTTP, runs the detection engine, enforces RBAC and tenant isolation, serves the dashboard and the SIEM API. | `server/server.py` |
| **Review dashboard** | Jinja2 single-page app: per-device panels, alert center, policy engine, user management, integrations, audit log, keyboard shortcuts (`?`). | `server/templates/dashboard.html` |

<p align="center">
  <img src="docs/img/architecture.svg" alt="Architecture: agents on endpoints POST to /ingest with a per-agent token, server stores to capture.db and runs the alert engine, operators read via /api/* from the dashboard and SIEMs pull via /api/siem/*" width="900"/>
</p>

## Features

**Monitoring & detection**
- **Per-device dashboard** — every monitored endpoint in a sidebar, each with its own activity, alert, and clipboard views.
- **DLP policy engine** — ships with eight default detections (credit cards, SSNs, AWS keys, private keys, bulk-data SQL, job-search sites, unauthorized cloud storage, remote-access tools). Add your own regex policies per match field (text / window title / process) and severity, all from the UI.
- **Credential-sharing heuristics** — flag passwords, API keys, and tokens pasted where they shouldn't be, with high-entropy detection and an approved-contact allowlist to cut noise.
- **Analytics** — per-app usage breakdowns, activity timelines, device risk ranking, and an executive summary view.

**Access control & multi-tenancy**
- **Role-based access control** — three roles: `admin` (full control), `analyst` (view + acknowledge alerts), `viewer` (read-only). Enforced server-side and reflected in the UI.
- **Multi-tenant isolation** — every record, alert, agent, policy, and user is scoped to an organization; one tenant can never read or modify another's data. New tenants are provisioned by a platform operator from the CLI, never over HTTP.

**Account security**
- **Two-factor authentication** — optional TOTP (RFC 6238), self-service enable/disable, compatible with Google Authenticator, Authy, and similar. Stdlib-only, no external dependency.
- **Password hashing** — scrypt with per-user salts.
- **Login rate limiting** — per-IP and per-username lockout after repeated failures.
- **Audit log** — every operator action (login, view, export, acknowledge, purge, settings change) recorded with user + timestamp.
- **Data retention** — optional automatic purge of records and alerts older than a configurable window, applied at startup and on demand.

**Integrations**
- **Webhooks** — push alerts to Slack, a SIEM, or an incident tool the moment they fire. JSON POST, optional HMAC-SHA256 signing, per-hook minimum-severity filter, delivered on background threads so ingest is never blocked.
- **SIEM pull API** — read-only, org-scoped API keys authenticate `GET /api/siem/alerts` and `GET /api/siem/events` with cursor pagination, for a SIEM to pull on a schedule.
- **Exports** — CSV, Excel, and PDF of any filtered view.

**Operations**
- **Production WSGI** — `serve.py` runs the app under [waitress](https://pypi.org/project/waitress/) (Windows + Linux).
- **Docker** — `Dockerfile` + `docker-compose.yml`, data on a named volume, health-checked.
- **Health probe** — unauthenticated `GET /healthz` for load balancers and uptime monitors.
- **Self-contained** — one Python file for the agent, one for the server, one SQLite DB (WAL-journaled). No cloud, no third-party service, no telemetry phoning home.
- **Tested** — 45 stdlib `unittest` cases covering RBAC, multi-tenant isolation (IDOR), auth/rate-limiting, 2FA, webhook delivery/signing, and SIEM export scoping.

## Visual tour

<table>
<tr>
<td width="50%" align="center">
<img src="docs/img/alert-center.jpg" alt="Alert Center — credential-sharing heuristic firing on a password paste" width="100%"/>
<br/><sub><strong>Alert Center</strong> — detection engine firing on a credential paste. Group-by-similar, bulk acknowledge, per-finding notes.</sub>
</td>
<td width="50%" align="center">
<img src="docs/img/clipboard.jpg" alt="Clipboard view — sensitive-content tagging per device" width="100%"/>
<br/><sub><strong>Clipboard</strong> — per-device copy/paste feed with automatic <code>PASSWORD</code> / <code>ADMIN</code> content tagging and process attribution.</sub>
</td>
</tr>
</table>

## Quick start

### Development

```powershell
cd server
pip install -r requirements.txt
python server.py
```

Dashboard: `http://localhost:8000`. Set the first admin via `KL_LOCAL_USERS`
(see [Accounts & authentication](#accounts--authentication)) before exposing
the server to any network another person can reach.

### Production (Docker)

```bash
cd server
cp .env.example .env          # then edit: set KL_SECRET_KEY and KL_LOCAL_USERS
docker compose up -d
```

The database and generated session secret persist on the `tracehost-data`
volume. The container is health-checked against `/healthz`.

### Production (bare metal / WSGI)

```bash
cd server
pip install -r requirements.txt
KL_SECRET_KEY=... KL_SECURE_COOKIES=1 python serve.py
```

### Agent (each monitored endpoint)

```powershell
cd agent
run.bat http://<server-ip>:8000
```

To auto-start at every logon (per user, no admin required):

```powershell
powershell -ExecutionPolicy Bypass -File install_autostart.ps1 -Server http://<server-ip>:8000
```

## Accounts & authentication

Local accounts live in the server's `users` table, seeded on first run from the
`KL_LOCAL_USERS` environment variable (a JSON array). **Set this before the
server reaches any shared network** — the built-in default is a placeholder and
must be overridden.

Generate a password hash, then seed the admin:

```bash
# hash a password
python -c "import server; print(server._hash_password('YOUR-STRONG-PASSWORD'))"

# seed it (PowerShell)
$env:KL_LOCAL_USERS = '[{"username":"admin","password":"scrypt:...:...","role":"admin"}]'
python server.py
```

Roles are `admin`, `analyst`, or `viewer`. After first run, manage additional
users from the dashboard (**System → Users**) rather than the env var.

For an existing directory, set `KL_AUTH_MODE=ad` with `KL_AD_SERVER` and
`KL_AD_DOMAIN` instead.

> Never commit real credentials to a fork. The env var overrides the placeholder
> default in `server/server.py` at startup.

## Multi-tenancy

Each organization is an isolated tenant. Provision new ones from the CLI (a
platform-operator action — there is deliberately no HTTP route for it):

```bash
python server.py create-org "Acme Corp" acme admin "AdminPassword123" "Admin Name"
#                            └ name      └ slug └ first admin user/password  └ display name (optional)
```

Every tenant gets its own default policy set, and its data is invisible to all
other tenants.

## Two-factor authentication

Any user can enable TOTP 2FA for their own account from the dashboard
(**Two-Factor** in the sidebar): scan or key in the secret, confirm one code,
and subsequent logins require the 6-digit code after the password. Disabling it
requires re-entering the account password.

## Integrations

### Webhooks

Add a webhook (admin, **Integrations** panel) to deliver alerts to an external
endpoint. Each delivery is a JSON POST; if a signing secret is set, it carries
an `X-Tracehost-Signature: sha256=<hmac>` header you can verify:

```json
{
  "source": "tracehost",
  "org_id": 1,
  "delivered_at": "2026-12-20T03:35:12Z",
  "alert_count": 1,
  "alerts": [{ "severity": "critical", "category": "dlp_ssn", "title": "SSN pattern detected", "machine": "LAB-RED-02", "user": "nabijonov.e" }]
}
```

### SIEM pull API

Create a read-only API key (admin, **Integrations** panel — shown once) and let
a SIEM pull on a schedule. Keys are org-scoped and cursor-paginated:

```bash
curl -H "Authorization: Bearer thk_..." \
  "https://host:8000/api/siem/alerts?after_id=0&limit=100"

curl -H "Authorization: Bearer thk_..." \
  "https://host:8000/api/siem/events?after_id=0&limit=100&type=keys"
```

Each response returns `next_after_id` to use as the cursor for the next poll.

## Configuration

All settings are environment variables (or CLI flags on the agent).

| Variable | Default | Purpose |
|---|---|---|
| `KL_HOST` | `0.0.0.0` | Server bind address |
| `KL_PORT` | `8000` | Server port |
| `KL_DB` | `capture.db` | SQLite database path |
| `KL_SECRET_KEY` | generated + persisted | Flask session key — **set explicitly in production** |
| `KL_SECURE_COOKIES` | `0` | Set `1` behind HTTPS to mark the session cookie `Secure` |
| `KL_THREADS` | `8` | waitress worker threads (`serve.py`) |
| `KL_AUTH_MODE` | `local` | `local`, `ad`, or `none` |
| `KL_LOCAL_USERS` | placeholder | First-run admin seed (JSON array) |
| `KL_AD_SERVER` / `KL_AD_DOMAIN` | example values | LDAP host / domain for AD auth |
| `KL_TOKEN` | `change-me-shared-lab-token` | Shared fallback ingest token (per-agent tokens are preferred) |
| `KL_SERVER_URL` | `http://127.0.0.1:8000` | Agent → server endpoint |
| `KL_UPLOAD_INTERVAL` | `15` | Agent upload cadence (seconds) |
| `KL_CLIPBOARD_POLL` | `2.0` | Agent clipboard poll (seconds) |

Agents authenticate with per-agent tokens issued from **System → Agents**; the
shared `KL_TOKEN` is a fallback for quick lab setups.

## Testing

```bash
cd server
python -m unittest discover -s tests -v
```

45 tests, stdlib `unittest` only (no pytest dependency), run against an isolated
temporary database.

## Data model

Each record is one JSON line: `ts`, `machine`, `user`, `window_title`,
`process`, plus a payload. The server stamps each with its tenant `org_id`,
stores them in `capture.db`, and exposes them via `/api/records` (filtered,
paginated) and the SIEM API.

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
Task Manager, does not evade AV, does not capture screens, and writes a
self-identifying banner to its own log on startup.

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

<sub>Built by <a href="https://nel-droid.github.io/Resume/">Eldor Nabijonov</a>. Dashboard screenshots are from a local demo instance seeded with synthetic records — no real user data.</sub>
