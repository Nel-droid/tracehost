#!/usr/bin/env python3
"""
Collection server + review dashboard  (AUTHORIZED MONITORING USE ONLY)
======================================================================

tracehost — central collection server and review dashboard for the tracehost
endpoint telemetry agents. Agents upload captured records here over HTTP;
operators open the dashboard in a browser to review what was typed, on which
machine, by which user, and in which application/site.

Intended for sanctioned, consented monitoring in test or lab environments.
Not for covert surveillance.

Endpoints:
  POST /ingest          agents upload records (requires X-Token header)
  GET  /               dashboard UI
  GET  /api/records    filtered/paginated data for the dashboard
  GET  /api/machines   list of machines/users seen (for filter dropdowns)
  GET  /api/stats      summary counts

Dependencies: flask  (see requirements.txt)
Run:  python server.py        (listens on 0.0.0.0:8000)
"""

import os
import socket
import sys
import csv
import json
import re
import sqlite3
import datetime
from datetime import timedelta
import io
import hashlib
import hmac
import base64
import secrets
import time
import threading
import urllib.request
import urllib.error
from collections import defaultdict
from functools import wraps
from flask import Flask, request, jsonify, render_template, Response, session, redirect, url_for, g, send_file, abort

# ---------------------------------------------------------------------------
# Rate limiter  (per-IP + per-username, in-memory)
# ---------------------------------------------------------------------------
_LOGIN_ATTEMPTS = defaultdict(list)   # key → [timestamp, ...]
RATE_LIMIT_WINDOW  = 300              # 5-minute window
RATE_LIMIT_MAX     = 5                # max attempts before lockout
RATE_LIMIT_LOCKOUT = 60               # 1-minute lockout after exceeding

def _rate_limit_key(ip, username=None):
    """Return rate-limit keys to check: always IP, optionally username."""
    keys = [f"ip:{ip}"]
    if username:
        keys.append(f"user:{username.lower()}")
    return keys

def _is_rate_limited(keys):
    """Check if any key is currently rate-limited. Returns (bool, seconds_remaining)."""
    now = time.time()
    for key in keys:
        attempts = _LOGIN_ATTEMPTS[key]
        # Prune old entries
        _LOGIN_ATTEMPTS[key] = [t for t in attempts if now - t < RATE_LIMIT_LOCKOUT]
        attempts = _LOGIN_ATTEMPTS[key]
        recent = [t for t in attempts if now - t < RATE_LIMIT_WINDOW]
        if len(recent) >= RATE_LIMIT_MAX:
            oldest_in_window = min(recent)
            remaining = int(RATE_LIMIT_LOCKOUT - (now - oldest_in_window))
            return True, max(remaining, 1)
    return False, 0

def _record_attempt(keys):
    """Record a failed login attempt against all keys."""
    now = time.time()
    for key in keys:
        _LOGIN_ATTEMPTS[key].append(now)

try:
    import openpyxl
    from openpyxl.styles import Font, PatternFill, Alignment, Border, Side
    HAS_OPENPYXL = True
except ImportError:
    HAS_OPENPYXL = False

try:
    import ldap3
    HAS_LDAP = True
except ImportError:
    HAS_LDAP = False

# ---------------------------------------------------------------------------
# CONFIG
# ---------------------------------------------------------------------------
INGEST_TOKEN = os.environ.get("KL_TOKEN", "change-me-shared-lab-token")
DB_PATH      = os.environ.get("KL_DB", os.path.join(os.path.dirname(__file__), "capture.db"))
SCREENSHOT_DIR = os.environ.get("KL_SCREENSHOT_DIR", os.path.join(os.path.dirname(__file__), "screenshots"))
HOST         = os.environ.get("KL_HOST", "0.0.0.0")
PORT         = int(os.environ.get("KL_PORT", "8000"))

# --- Authentication ---
# Mode: "ad" (Active Directory LDAP), "local" (username/password), "none" (no auth)
AUTH_MODE    = os.environ.get("KL_AUTH_MODE", "local")
# AD/LDAP settings
AD_SERVER    = os.environ.get("KL_AD_SERVER", "ldap.example.local")
AD_DOMAIN    = os.environ.get("KL_AD_DOMAIN", "example.local")
AD_BASE_DN   = os.environ.get("KL_AD_BASE_DN", "")  # auto-derived from domain if empty
# Local fallback credentials (used when AUTH_MODE=local or AD is unreachable).
# This is a PLACEHOLDER only — the hash below is for the throwaway password
# "change-me-now". Override it via KL_LOCAL_USERS (see README) before the server
# reaches any network another person can touch. Never commit a real password here.
LOCAL_USERS  = json.loads(os.environ.get("KL_LOCAL_USERS",
    '[{"username":"admin","password":"scrypt:c0588a33f5ff9fdec1bace53a7e19ef9:5d75c9948e058c5f6a9f34385e853cf13fa3edace63b244bd29a20d7d06e9c6a","role":"admin"}]'))

# --- Security Intelligence Engine ---
# Telegram handles authorized to share credentials
# NOTE: Only use unique identifiers, NOT short first names (they match your own name in the window title)
APPROVED_CONTACTS = [
    # Admins (Telegram usernames)
    "marvincybersec",
    "Benjamin_cybersec",
    "CyberSecurity_departmentt",
    "Eliot_cybersec",
    # Managers / Owners (Telegram usernames)
    "RonldTrump",
    "T_Wilson11",
    "stevehunterFL",
]

def _extract_telegram_contact(window_title):
    """Extract the contact name from a Telegram window title.
    Formats: 'Name @ Contact (ID)', 'Contact — Telegram', 'Contact', etc.
    Returns the contact portion only, stripping out the user's own name."""
    w = window_title or ""
    # Format: "YourName @ ContactName (12345)" — take part after @
    if " @ " in w:
        contact_part = w.split(" @ ", 1)[1]
        # Remove trailing (ID)
        contact_part = re.sub(r'\s*\(\d+\)\s*$', '', contact_part)
        return contact_part.strip()
    # Format: "ContactName — Telegram"
    if "—" in w:
        return w.split("—")[0].strip().replace("Telegram", "").strip()
    if "-" in w and "Telegram" in w:
        return w.split("-")[0].strip().replace("Telegram", "").strip()
    # Remove "Telegram" from title
    return w.replace("Telegram", "").strip()

_APPROVED_CACHE = {"ts": 0, "by_org": {}}


def _approved_for_org(org_id):
    """Return approved-contact strings for one org. Cached 30 seconds so we don't
    hit SQLite on every record ingest. Changes made via the API bust the cache."""
    import time as _t
    now = _t.time()
    if now - _APPROVED_CACHE["ts"] > 30:
        _APPROVED_CACHE["by_org"] = {}
        _APPROVED_CACHE["ts"] = now
    if org_id not in _APPROVED_CACHE["by_org"]:
        try:
            conn = get_db()
            rows = conn.execute("SELECT value FROM approved_contacts WHERE org_id=?", (org_id,)).fetchall()
            conn.close()
            _APPROVED_CACHE["by_org"][org_id] = [r["value"] for r in rows]
        except Exception:
            _APPROVED_CACHE["by_org"][org_id] = []
    # Also honour the legacy hardcoded list as a fallback (will migrate out).
    return _APPROVED_CACHE["by_org"][org_id] + APPROVED_CONTACTS


def _is_approved_contact(window_title, org_id=1):
    """Check if the Telegram chat is with an approved contact for this org."""
    contact = _extract_telegram_contact(window_title)
    if not contact:
        return False
    contact_lower = contact.lower()
    for approved in _approved_for_org(org_id):
        if approved and approved.lower() in contact_lower:
            return True
    return False


def _invalidate_approved_cache():
    _APPROVED_CACHE["ts"] = 0
    _APPROVED_CACHE["by_org"] = {}

# Patterns that look like credentials being shared
_CRED_SHARE_PATTERNS = [
    re.compile(r'\b(password|passwd|pwd|pass)\s*[:=]?\s*.{3,}', re.I),
    re.compile(r'\b(token|api[_-]?key|secret)\s*[:=]?\s*\S{6,}', re.I),
    re.compile(r'\b(login|cred|credential)\s*[:=]?\s*.{3,}', re.I),
    re.compile(r'[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z]{2,}\s*[:/ ]\s*\S{4,}', re.I),  # email:password on same line
    re.compile(r'\b\d{1,3}(\.\d{1,3}){3}\b'),  # IP addresses
    re.compile(r'\b(ssh|rdp|vnc|ftp)\b', re.I),
]

# High-entropy string detector — catches bare passwords like "n9&8G*GTj58ksksbwgL&1"
# Agent writes special keys as bracketed tokens — [BACKSPACE], [F2], [CTRL_L],
# [<100>] (VK code), etc. Those are high-entropy by accident, not passwords.
_BRACKET_KEY_RE = re.compile(r'\[[^\]]{1,20}\]')
# URLs (youtube links, pasted addresses, etc.) look high-entropy too but aren't creds.
_URL_RE = re.compile(r'https?://\S+', re.I)


def _looks_like_password(text):
    """Check if text contains a high-entropy string that looks like a password.
    Must be a single token (no spaces), 8+ chars, with mixed character classes
    AND not look like a normal English word, a URL, or bracketed special-key noise.
    """
    # Strip agent's bracket-encoded special keys and URLs before checking —
    # a sequence of [BACKSPACE][F2][<100>] etc. is not a credential, it's just
    # noise from the keystroke encoder.
    cleaned = _BRACKET_KEY_RE.sub(' ', text)
    cleaned = _URL_RE.sub(' ', cleaned)
    for word in re.split(r'\s+', cleaned):
        word = word.strip('.,;:!?()[]{}"\'-')
        if len(word) < 8:
            continue
        # Skip if mostly alphabetic — normal words like "everything", "password"
        alpha_ratio = sum(1 for c in word if c.isalpha()) / len(word)
        if alpha_ratio > 0.85:
            continue
        has_upper = bool(re.search(r'[A-Z]', word))
        has_lower = bool(re.search(r'[a-z]', word))
        has_digit = bool(re.search(r'[0-9]', word))
        has_special = bool(re.search(r'[^A-Za-z0-9]', word))
        complexity = sum([has_upper, has_lower, has_digit, has_special])
        digit_ratio = sum(1 for c in word if c.isdigit()) / len(word)
        # Need ALL 4 classes, OR 3 classes where digits are >15% of the string
        if complexity >= 4:
            return True
        if complexity >= 3 and has_digit and digit_ratio > 0.15:
            return True
    return False

# Email pattern — detects email addresses in text
_EMAIL_RE = re.compile(r'[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z]{2,}', re.I)

# Apps considered messaging / sharing platforms
_MSG_APPS = re.compile(r'telegram|whatsapp|signal|viber|messenger|discord|slack|teams', re.I)

def _extract_password(text):
    """Pull the first high-entropy single token out of text — the actual password
    characters, not a snippet. Returns the cleaned token, or '' if none found."""
    cleaned = _BRACKET_KEY_RE.sub(' ', text)
    cleaned = _URL_RE.sub(' ', cleaned)
    for word in re.split(r'\s+', cleaned):
        word = word.strip('.,;:!?()[]{}"\'-')
        if len(word) < 8:
            continue
        alpha_ratio = sum(1 for c in word if c.isalpha()) / len(word)
        if alpha_ratio > 0.85:
            continue
        has_upper = bool(re.search(r'[A-Z]', word))
        has_lower = bool(re.search(r'[a-z]', word))
        has_digit = bool(re.search(r'[0-9]', word))
        has_special = bool(re.search(r'[^A-Za-z0-9]', word))
        complexity = sum([has_upper, has_lower, has_digit, has_special])
        digit_ratio = sum(1 for c in word if c.isdigit()) / len(word)
        if complexity >= 4 or (complexity >= 3 and has_digit and digit_ratio > 0.15):
            return word
    return ''


def _extract_email(text):
    m = _EMAIL_RE.search(text)
    return m.group(0) if m else ''


def _recent_pair_partner(record, want_email, window_sec=300):
    """Look back through records for the same machine+window: did the OTHER half of a
    credential pair appear within the last `window_sec` seconds?
      * want_email=True  -> look for a recent record containing an email address
      * want_email=False -> look for a recent record containing a password-like token
    Returns the actual extracted value (email or password), or '' if nothing matched.
    Keeps correlation lightweight — no cross-session joins, just 'same window, recent'.
    """
    try:
        conn = get_db()
        machine = record.get("machine") or ""
        window = record.get("window_title") or ""
        since = (datetime.datetime.utcnow() - datetime.timedelta(seconds=window_sec)).isoformat(timespec="seconds")
        rows = conn.execute(
            "SELECT text FROM records WHERE machine=? AND window_title=? AND ts_end>=? "
            "ORDER BY ts_end DESC LIMIT 40",
            (machine, window, since),
        ).fetchall()
        for r in rows:
            t = (r["text"] or "").strip()
            if not t:
                continue
            if want_email:
                em = _extract_email(t)
                if em:
                    return em
            else:
                pw = _extract_password(t)
                if pw:
                    return pw
    except Exception:
        pass
    return ''


def _scan_record(record):
    """
    Scan a single record for policy violations.
    Returns list of alert dicts or empty list.
    """
    alerts = []
    text = (record.get("text") or "").strip()
    window = (record.get("window_title") or "").strip()
    process = (record.get("process") or "").strip()
    if not text:
        return alerts

    combined = f"{process} {window}".lower()
    is_telegram = "telegram" in combined
    is_messaging = bool(_MSG_APPS.search(combined))

    # --- Rule 1: Credential sharing via any messaging app ---
    # Emails and passwords almost always appear together when credentials are shared,
    # but often in SEPARATE messages (email first, password after, or vice versa).
    # So we always flag emails and passwords in messaging apps, and upgrade to a
    # credential-pair alert when both are seen in the same window within 5 minutes.
    if is_messaging:
        approved = _is_approved_contact(window) if is_telegram else False
        contact = _extract_telegram_contact(window) if is_telegram else window[:60]
        app_name = process.replace(".exe", "") or ("Telegram" if is_telegram else "chat")

        has_cred_label = any(p.search(text) for p in _CRED_SHARE_PATTERNS)
        has_email = bool(_EMAIL_RE.search(text))
        has_passlike = _looks_like_password(text)

        if not approved and (has_cred_label or has_email or has_passlike):
            # Extract the actual values from this record...
            email_here = _extract_email(text)
            pw_here = _extract_password(text)
            # ...and look back 5 min in the same window for whichever half is missing.
            email_val = email_here or (_recent_pair_partner(record, want_email=True) if has_passlike else '')
            pw_val = pw_here or (_recent_pair_partner(record, want_email=False) if has_email else '')

            if email_val and pw_val:
                # Full credential pair — show BOTH values side by side, no hunting.
                when = "same message" if (email_here and pw_here) else "within 5 min, same chat"
                alerts.append({
                    "severity": "critical",
                    "category": "credential_sharing",
                    "title": f"Credential pair shared in {app_name}",
                    "detail": (f"Chat with '{contact}' ({when}).\n"
                               f"Email:    {email_val}\n"
                               f"Password: {pw_val}"),
                })
            elif has_cred_label:
                alerts.append({
                    "severity": "critical",
                    "category": "credential_sharing",
                    "title": f"Credential labelled text shared in {app_name}",
                    "detail": f"Chat with '{contact}'. Text contains 'password:' or similar label.\nText: {text[:200]}",
                })
            elif email_val:
                alerts.append({
                    "severity": "medium",
                    "category": "email_in_chat",
                    "title": f"Email address shared in {app_name}",
                    "detail": (f"Chat with '{contact}'. Often the first half of a credential share.\n"
                               f"Email: {email_val}"),
                })
            elif pw_val:
                alerts.append({
                    "severity": "high",
                    "category": "credential_sharing",
                    "title": f"Possible password shared in {app_name}",
                    "detail": (f"Chat with '{contact}'. High-entropy string (likely password) sent.\n"
                               f"Password: {pw_val}"),
                })

    # --- Rule 3: Password typed in a login page (informational) ---
    if re.search(r'login|sign.?in|auth|portal', window, re.I):
        if re.search(r'\[TAB\].*\[ENTER\]', text, re.I):
            alerts.append({
                "severity": "medium",
                "category": "login_detected",
                "title": "Login attempt detected",
                "detail": f"User entered credentials on '{window[:80]}' via {process}",
            })

    # --- Rule 3b: Password detected in a browser or other non-messaging app ---
    # Chrome's password manager generates strong randoms like 'mQRZ9Y%32TGu3dY=!@#'
    # for signups; users also type passwords into signup forms directly. These never
    # hit Rule 1 because the window isn't a messaging app, but they ARE credentials
    # and deserve a real alert (not just the inline POSSIBLE PASSWORD badge).
    if not is_messaging:
        pw_val = _extract_password(text)
        if pw_val:
            email_val = _extract_email(text) or _recent_pair_partner(record, want_email=True)
            # Where was it? Browser tab (window_title), app name as fallback.
            where = window[:80] or process.replace(".exe", "") or "unknown"
            if email_val:
                alerts.append({
                    "severity": "critical",
                    "category": "credential_sharing",
                    "title": f"Credential pair captured in {process.replace('.exe','') or 'app'}",
                    "detail": (f"Captured in '{where}'.\n"
                               f"Email:    {email_val}\n"
                               f"Password: {pw_val}"),
                })
            else:
                alerts.append({
                    "severity": "high",
                    "category": "password_in_app",
                    "title": f"Password captured in {process.replace('.exe','') or 'app'}",
                    "detail": (f"High-entropy string (likely password) captured in '{where}'.\n"
                               f"Password: {pw_val}"),
                })

    # --- Rule 4: Admin / privileged commands ---
    if re.search(r'\b(net\s+user|runas|psexec|mimikatz|powershell\s+-exec|reg\s+add|wmic|certutil)\b', text, re.I):
        alerts.append({
            "severity": "high",
            "category": "privilege_escalation",
            "title": "Privileged command detected",
            "detail": f"Admin/security command in {process}: {text[:120]}",
        })

    # --- Rule 5: Sensitive file access ---
    if re.search(r'(\\\\[A-Za-z0-9._-]+\\|[A-Z]:\\).*(password|credential|secret|private|\.pem|\.key|\.pfx|salary|finance|confidential)', text, re.I):
        alerts.append({
            "severity": "high",
            "category": "sensitive_file",
            "title": "Sensitive file path detected",
            "detail": f"Access to sensitive file path: {text[:150]}",
        })

    return alerts


def _process_alerts(record, record_id, org_id, fire_webhooks=True):
    """Run detection engine on a record and store any alerts.

    fire_webhooks=False is used by the startup rescan so a restart doesn't
    re-deliver the entire alert history to configured endpoints.

    Returns (highest_severity_rank_fired, [alert_ids]) so /ingest can decide
    whether to ask the agent for a screenshot of the current screen state.
    """
    alerts = _scan_record(record)
    # Also evaluate custom policies from the DB
    try:
        policies = _load_policies(org_id)
        alerts.extend(_eval_policies(record, policies))
    except Exception:
        pass
    if not alerts:
        return 0, []
    conn = get_db()
    now = datetime.datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S")
    alert_ids = []
    top_rank = 0
    for a in alerts:
        cur = conn.execute(
            "INSERT INTO alerts (org_id,severity,category,title,detail,machine,user,record_id,created_at) VALUES (?,?,?,?,?,?,?,?,?)",
            (org_id, a["severity"], a["category"], a["title"], a["detail"],
             record.get("machine",""), record.get("user",""), record_id, now))
        alert_ids.append(cur.lastrowid)
        top_rank = max(top_rank, _SEVERITY_RANK.get(a.get("severity", "low"), 0))
    conn.commit()
    conn.close()
    if fire_webhooks:
        try:
            enriched = [dict(a, machine=record.get("machine", ""), user=record.get("user", ""))
                        for a in alerts]
            _fire_webhooks(org_id, enriched)
        except Exception:
            pass
        try:
            _send_telegram_alerts(org_id, alerts, record)
        except Exception:
            pass
    return top_rank, alert_ids


# ---------------------------------------------------------------------------
# Telegram alert bot — pings the admin on Telegram when a configured-or-above
# severity alert fires, so they don't have to watch the dashboard.
# ---------------------------------------------------------------------------
_SEVERITY_ORDER = {"medium": 1, "high": 2, "critical": 3}


def _send_telegram_message(token, chat_id, text):
    """POST a message to the Telegram Bot API. Returns (ok, error_message)."""
    if not token or not chat_id:
        return False, "token or chat_id not configured"
    url = f"https://api.telegram.org/bot{token}/sendMessage"
    payload = json.dumps({
        "chat_id": chat_id,
        "text": text,
        "parse_mode": "HTML",
        "disable_web_page_preview": True,
    }).encode("utf-8")
    req = urllib.request.Request(url, data=payload,
                                 headers={"Content-Type": "application/json"},
                                 method="POST")
    try:
        with urllib.request.urlopen(req, timeout=8) as resp:
            if resp.status >= 400:
                return False, f"HTTP {resp.status}"
            return True, ""
    except urllib.error.HTTPError as e:
        try:
            body = e.read().decode("utf-8", errors="ignore")
        except Exception:
            body = ""
        return False, f"HTTP {e.code}: {body[:200]}"
    except Exception as e:
        return False, f"{type(e).__name__}: {e}"


def _send_telegram_alerts(org_id, alerts, record):
    """Called after new alerts are stored. For each alert at or above the org's
    configured minimum severity, send one HTML-formatted message to the org's
    Telegram chat. Keeps text short — full detail is still on the dashboard."""
    conn = get_db()
    row = conn.execute(
        "SELECT tg_bot_token, tg_chat_id, tg_min_severity FROM orgs WHERE id=?",
        (org_id,)).fetchone()
    conn.close()
    if not row or not row["tg_bot_token"] or not row["tg_chat_id"]:
        return
    min_rank = _SEVERITY_ORDER.get(row["tg_min_severity"] or "critical", 3)
    device = record.get("machine") or "unknown"
    user = record.get("user") or ""
    for a in alerts:
        rank = _SEVERITY_ORDER.get(a.get("severity", ""), 0)
        if rank < min_rank:
            continue
        sev = (a.get("severity") or "").upper()
        emoji = {"CRITICAL": "🚨", "HIGH": "⚠️", "MEDIUM": "ℹ️"}.get(sev, "•")
        # Escape HTML special chars in user-supplied text so the bot API accepts it.
        def esc(s):
            return (s or "").replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
        text = (f"{emoji} <b>[{sev}] {esc(a.get('title',''))}</b>\n"
                f"<b>Device:</b> {esc(device)}  (<i>{esc(user)}</i>)\n\n"
                f"<pre>{esc(a.get('detail',''))[:1500]}</pre>")
        _send_telegram_message(row["tg_bot_token"], row["tg_chat_id"], text)


# (Telegram test endpoint is registered later, after `app` is defined.)


# ---------------------------------------------------------------------------
# Integrations: outbound webhook delivery
# ---------------------------------------------------------------------------
_SEVERITY_RANK = {"low": 0, "medium": 1, "high": 2, "critical": 3}


def _deliver_webhook(url, secret, payload_bytes, webhook_id):
    """POST a payload to one webhook URL and record the outcome. Runs in a thread."""
    headers = {
        "Content-Type": "application/json",
        "User-Agent": "tracehost-webhook/1.0",
    }
    if secret:
        sig = hmac.new(secret.encode(), payload_bytes, hashlib.sha256).hexdigest()
        headers["X-Tracehost-Signature"] = f"sha256={sig}"
    status = "error"
    try:
        req = urllib.request.Request(url, data=payload_bytes, headers=headers, method="POST")
        with urllib.request.urlopen(req, timeout=10) as resp:
            status = str(resp.status)
    except urllib.error.HTTPError as e:
        status = str(e.code)
    except Exception as e:
        status = f"error: {type(e).__name__}"
    try:
        conn = get_db()
        conn.execute(
            "UPDATE webhooks SET last_status=?, last_fired_at=? WHERE id=?",
            (status, datetime.datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S"), webhook_id))
        conn.commit()
        conn.close()
    except Exception:
        pass
    return status


def _fire_webhooks(org_id, alerts):
    """Deliver the given alerts to every enabled webhook for an org that meets
    its minimum-severity threshold. Delivery happens on background threads so
    the ingest request is never blocked by a slow or unreachable endpoint."""
    try:
        conn = get_db()
        hooks = conn.execute(
            "SELECT * FROM webhooks WHERE org_id=? AND enabled=1", (org_id,)).fetchall()
        conn.close()
    except Exception:
        return
    for h in hooks:
        min_rank = _SEVERITY_RANK.get(h["min_severity"], 0)
        matching = [a for a in alerts
                    if _SEVERITY_RANK.get(a.get("severity", "low"), 0) >= min_rank]
        if not matching:
            continue
        payload = json.dumps({
            "source": "tracehost",
            "org_id": org_id,
            "delivered_at": datetime.datetime.utcnow().isoformat() + "Z",
            "alert_count": len(matching),
            "alerts": matching,
        }).encode()
        threading.Thread(
            target=_deliver_webhook,
            args=(h["url"], h["secret"] or "", payload, h["id"]),
            daemon=True,
        ).start()


def _resolve_secret_key():
    """Return a stable session secret.

    Priority: KL_SECRET_KEY env var → a persisted .secret_key file next to the
    DB → a freshly generated one that is persisted. A stable key matters in
    production: a random key per process would invalidate every session on
    restart and would differ between worker threads/processes.
    """
    env = os.environ.get("KL_SECRET_KEY")
    if env:
        return env
    key_path = os.path.join(os.path.dirname(os.path.abspath(DB_PATH)), ".secret_key")
    try:
        if os.path.exists(key_path):
            existing = open(key_path, encoding="utf-8").read().strip()
            if existing:
                return existing
        generated = secrets.token_hex(32)
        with open(key_path, "w", encoding="utf-8") as fh:
            fh.write(generated)
        try:
            os.chmod(key_path, 0o600)
        except OSError:
            pass
        print(f"[config] No KL_SECRET_KEY set — generated and persisted one at {key_path}. "
              f"Set KL_SECRET_KEY explicitly in production.")
        return generated
    except OSError:
        # Last resort: ephemeral key (sessions won't survive restart)
        return secrets.token_hex(32)


app = Flask(__name__)
app.config["TEMPLATES_AUTO_RELOAD"] = True
app.secret_key = _resolve_secret_key()
app.permanent_session_lifetime = timedelta(hours=12)
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
app.config["SESSION_COOKIE_NAME"] = "sentinel_session"
# Set Secure flag when behind TLS (env var opt-in for lab setups)
if os.environ.get("KL_SECURE_COOKIES", "").lower() in ("1", "true", "yes"):
    app.config["SESSION_COOKIE_SECURE"] = True


# ---------------------------------------------------------------------------
# Database
# ---------------------------------------------------------------------------
def get_db():
    # timeout + busy_timeout let concurrent writers wait instead of failing
    # immediately under the WSGI server's thread pool. WAL journaling (set once
    # in init_db) lets readers run while a writer holds the lock.
    conn = sqlite3.connect(DB_PATH, timeout=30)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA busy_timeout=30000")
    return conn

def _add_column_if_missing(conn, table, column, coldef):
    """SQLite has no 'ADD COLUMN IF NOT EXISTS'; check pragma first."""
    cols = [r["name"] for r in conn.execute(f"PRAGMA table_info({table})").fetchall()]
    if column not in cols:
        conn.execute(f"ALTER TABLE {table} ADD COLUMN {column} {coldef}")


def init_db():
    conn = get_db()
    # Persistent WAL journaling: better read/write concurrency for the WSGI
    # server. It's a database-level setting, so setting it once here is enough.
    try:
        conn.execute("PRAGMA journal_mode=WAL")
    except sqlite3.OperationalError:
        pass
    # --- Organizations (tenants) ---
    conn.execute("""
        CREATE TABLE IF NOT EXISTS orgs (
            id             INTEGER PRIMARY KEY AUTOINCREMENT,
            name           TEXT NOT NULL,
            slug           TEXT NOT NULL UNIQUE,
            active         INTEGER DEFAULT 1,
            retention_days INTEGER DEFAULT 0,
            created_at     TEXT
        )
    """)
    _add_column_if_missing(conn, "orgs", "retention_days", "INTEGER DEFAULT 0")
    _add_column_if_missing(conn, "orgs", "tg_bot_token", "TEXT DEFAULT ''")
    _add_column_if_missing(conn, "orgs", "tg_chat_id", "TEXT DEFAULT ''")
    _add_column_if_missing(conn, "orgs", "tg_min_severity", "TEXT DEFAULT 'critical'")
    _add_column_if_missing(conn, "orgs", "weekly_report", "INTEGER DEFAULT 0")
    _add_column_if_missing(conn, "orgs", "weekly_report_last_sent", "TEXT DEFAULT ''")
    if conn.execute("SELECT COUNT(*) FROM orgs").fetchone()[0] == 0:
        conn.execute(
            "INSERT INTO orgs (id,name,slug,active,created_at) VALUES (1,'Default Org','default',1,?)",
            (datetime.datetime.utcnow().isoformat(timespec="seconds"),))
    conn.execute("""
        CREATE TABLE IF NOT EXISTS records (
            id           INTEGER PRIMARY KEY AUTOINCREMENT,
            org_id       INTEGER NOT NULL DEFAULT 1,
            type         TEXT,
            machine      TEXT,
            user         TEXT,
            window_title TEXT,
            process      TEXT,
            text         TEXT,
            ts_start     TEXT,
            ts_end       TEXT,
            flush_reason TEXT,
            received_at  TEXT
        )
    """)
    _add_column_if_missing(conn, "records", "org_id", "INTEGER NOT NULL DEFAULT 1")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_records_org ON records(org_id)")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_machine ON records(machine)")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_user ON records(user)")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_ts ON records(ts_end)")
    # --- Alerts table ---
    conn.execute("""
        CREATE TABLE IF NOT EXISTS alerts (
            id           INTEGER PRIMARY KEY AUTOINCREMENT,
            org_id       INTEGER NOT NULL DEFAULT 1,
            severity     TEXT,
            category     TEXT,
            title        TEXT,
            detail       TEXT,
            machine      TEXT,
            user         TEXT,
            record_id    INTEGER,
            acknowledged INTEGER DEFAULT 0,
            created_at   TEXT
        )
    """)
    _add_column_if_missing(conn, "alerts", "org_id", "INTEGER NOT NULL DEFAULT 1")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_alerts_org ON alerts(org_id)")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_alerts_ts ON alerts(created_at)")
    # --- Enrolled agents table ---
    conn.execute("""
        CREATE TABLE IF NOT EXISTS agents (
            id           INTEGER PRIMARY KEY AUTOINCREMENT,
            org_id       INTEGER NOT NULL DEFAULT 1,
            machine      TEXT NOT NULL,
            token        TEXT NOT NULL UNIQUE,
            label        TEXT DEFAULT '',
            enrolled_at  TEXT,
            last_seen    TEXT,
            active       INTEGER DEFAULT 1
        )
    """)
    _add_column_if_missing(conn, "agents", "org_id", "INTEGER NOT NULL DEFAULT 1")
    conn.execute("CREATE UNIQUE INDEX IF NOT EXISTS idx_agents_token ON agents(token)")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_agents_org ON agents(org_id)")
    # --- Policies table ---
    conn.execute("""
        CREATE TABLE IF NOT EXISTS policies (
            id           INTEGER PRIMARY KEY AUTOINCREMENT,
            org_id       INTEGER NOT NULL DEFAULT 1,
            name         TEXT NOT NULL,
            enabled      INTEGER DEFAULT 1,
            match_field  TEXT DEFAULT 'text',
            pattern      TEXT NOT NULL,
            severity     TEXT DEFAULT 'medium',
            category     TEXT DEFAULT 'custom_policy',
            title_tpl    TEXT DEFAULT '',
            description  TEXT DEFAULT '',
            created_at   TEXT,
            updated_at   TEXT
        )
    """)
    _add_column_if_missing(conn, "policies", "org_id", "INTEGER NOT NULL DEFAULT 1")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_policies_org ON policies(org_id)")
    # Seed default policies for org 1 if it has none yet
    if conn.execute("SELECT COUNT(*) FROM policies WHERE org_id=1").fetchone()[0] == 0:
        seed_default_policies(conn, 1)
    # --- Audit log table ---
    conn.execute("""
        CREATE TABLE IF NOT EXISTS audit_log (
            id        INTEGER PRIMARY KEY AUTOINCREMENT,
            org_id    INTEGER NOT NULL DEFAULT 1,
            action    TEXT,
            username  TEXT,
            detail    TEXT,
            ts        TEXT
        )
    """)
    _add_column_if_missing(conn, "audit_log", "org_id", "INTEGER NOT NULL DEFAULT 1")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_audit_org ON audit_log(org_id)")
    # --- Approved credential-sharing contacts ---
    # Credentials shared with these contacts (Telegram handle fragments or email
    # domains) don't raise a critical alert. Admin maintains this list in the
    # Settings UI. Replaces the old hardcoded APPROVED_CONTACTS Python list.
    conn.execute("""
        CREATE TABLE IF NOT EXISTS approved_contacts (
            id        INTEGER PRIMARY KEY AUTOINCREMENT,
            org_id    INTEGER NOT NULL DEFAULT 1,
            value     TEXT NOT NULL,
            note      TEXT DEFAULT '',
            added_by  TEXT DEFAULT '',
            added_at  TEXT
        )
    """)
    conn.execute("CREATE INDEX IF NOT EXISTS idx_approved_org ON approved_contacts(org_id)")
    # --- Screenshots ---
    # Agent uploads a JPEG when the server flagged the previous /ingest response
    # with capture_screenshot=True (a critical alert just fired). We keep the
    # file on disk under SCREENSHOT_DIR and only a reference in the DB so the
    # table stays small.
    conn.execute("""
        CREATE TABLE IF NOT EXISTS screenshots (
            id         INTEGER PRIMARY KEY AUTOINCREMENT,
            org_id     INTEGER NOT NULL DEFAULT 1,
            machine    TEXT NOT NULL DEFAULT '',
            user       TEXT NOT NULL DEFAULT '',
            taken_at   TEXT,
            filename   TEXT NOT NULL,
            size       INTEGER DEFAULT 0,
            alert_id   INTEGER
        )
    """)
    conn.execute("CREATE INDEX IF NOT EXISTS idx_screenshots_org_time ON screenshots(org_id, taken_at)")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_screenshots_alert ON screenshots(alert_id)")
    try:
        os.makedirs(SCREENSHOT_DIR, exist_ok=True)
    except Exception:
        pass
    # --- Users table (RBAC) ---
    conn.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id           INTEGER PRIMARY KEY AUTOINCREMENT,
            org_id       INTEGER NOT NULL DEFAULT 1,
            username     TEXT NOT NULL UNIQUE,
            password     TEXT NOT NULL,
            role         TEXT NOT NULL DEFAULT 'viewer',
            display_name TEXT DEFAULT '',
            active       INTEGER DEFAULT 1,
            created_at   TEXT,
            updated_at   TEXT
        )
    """)
    _add_column_if_missing(conn, "users", "org_id", "INTEGER NOT NULL DEFAULT 1")
    _add_column_if_missing(conn, "users", "totp_secret", "TEXT")
    _add_column_if_missing(conn, "users", "totp_enabled", "INTEGER NOT NULL DEFAULT 0")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_users_org ON users(org_id)")
    # Seed from KL_LOCAL_USERS on first run (migrates the env-var based accounts into the DB)
    if conn.execute("SELECT COUNT(*) FROM users").fetchone()[0] == 0:
        now = datetime.datetime.utcnow().isoformat(timespec="seconds")
        for u in LOCAL_USERS:
            conn.execute(
                "INSERT OR IGNORE INTO users (org_id,username,password,role,display_name,active,created_at,updated_at) VALUES (1,?,?,?,?,1,?,?)",
                (u["username"], u["password"], u.get("role", "admin"), u.get("display_name", ""), now, now))
    # --- Device aliases (friendly display names, independent of the real hostname) ---
    conn.execute("""
        CREATE TABLE IF NOT EXISTS device_aliases (
            id           INTEGER PRIMARY KEY AUTOINCREMENT,
            org_id       INTEGER NOT NULL DEFAULT 1,
            machine      TEXT NOT NULL,
            display_name TEXT NOT NULL,
            updated_at   TEXT
        )
    """)
    conn.execute("CREATE UNIQUE INDEX IF NOT EXISTS idx_device_alias_org_machine ON device_aliases(org_id, machine)")
    # Fleet tagging — simple free-text group label (e.g. "Finance", "Floor-1").
    _add_column_if_missing(conn, "device_aliases", "group_label", "TEXT DEFAULT ''")
    # --- Webhooks (outbound alert delivery to external systems) ---
    conn.execute("""
        CREATE TABLE IF NOT EXISTS webhooks (
            id            INTEGER PRIMARY KEY AUTOINCREMENT,
            org_id        INTEGER NOT NULL DEFAULT 1,
            url           TEXT NOT NULL,
            secret        TEXT DEFAULT '',
            enabled       INTEGER DEFAULT 1,
            min_severity  TEXT DEFAULT 'low',
            created_at    TEXT,
            last_status   TEXT DEFAULT '',
            last_fired_at TEXT
        )
    """)
    conn.execute("CREATE INDEX IF NOT EXISTS idx_webhooks_org ON webhooks(org_id)")
    # --- API keys (read-only SIEM pull access, scoped per org) ---
    conn.execute("""
        CREATE TABLE IF NOT EXISTS api_keys (
            id           INTEGER PRIMARY KEY AUTOINCREMENT,
            org_id       INTEGER NOT NULL DEFAULT 1,
            name         TEXT NOT NULL,
            key_hash     TEXT NOT NULL,
            prefix       TEXT NOT NULL,
            scope        TEXT DEFAULT 'read',
            enabled      INTEGER DEFAULT 1,
            created_at   TEXT,
            last_used_at TEXT
        )
    """)
    conn.execute("CREATE UNIQUE INDEX IF NOT EXISTS idx_api_keys_hash ON api_keys(key_hash)")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_api_keys_org ON api_keys(org_id)")
    conn.commit()
    conn.close()


DEFAULT_POLICIES = [
    ("Credit Card Numbers", "text",
     r"\b(?:4[0-9]{12}(?:[0-9]{3})?|5[1-5][0-9]{14}|3[47][0-9]{13}|6(?:011|5[0-9]{2})[0-9]{12})\b",
     "critical", "dlp_credit_card", "Credit card number detected",
     "Detects Visa, Mastercard, Amex, Discover card numbers in typed or pasted text"),
    ("Social Security Numbers", "text",
     r"\b\d{3}-\d{2}-\d{4}\b",
     "critical", "dlp_ssn", "SSN pattern detected",
     "Detects US Social Security Number patterns (XXX-XX-XXXX)"),
    ("AWS Access Keys", "text",
     r"\b(?:AKIA|ABIA|ACCA|ASIA)[0-9A-Z]{16}\b",
     "critical", "dlp_api_key", "AWS access key detected",
     "Detects AWS IAM access key IDs in typed or pasted content"),
    ("Private Key Files", "text",
     r"-----BEGIN\s(?:RSA\s)?PRIVATE\sKEY-----",
     "critical", "dlp_private_key", "Private key content detected",
     "Detects PEM-encoded private key content being typed or pasted"),
    ("Bulk Data Copy", "text",
     r"(?:SELECT\s.+FROM|INSERT\s+INTO|DELETE\s+FROM|DROP\s+TABLE)",
     "high", "data_exfil", "SQL query detected",
     "Detects SQL statements being typed, possibly indicating data extraction"),
    ("Resume / Job Sites", "window_title",
     r"(?i)\b(indeed|glassdoor|linkedin.*/jobs|monster\.com|resume|curriculum.vitae|job.application)\b",
     "medium", "policy_violation", "Job search activity detected",
     "Detects browsing of job search sites or resume editing"),
    ("Unauthorized Cloud Storage", "window_title",
     r"(?i)\b(wetransfer|mega\.nz|mediafire|zippyshare|gofile|anonfiles)\b",
     "high", "data_exfil", "Unauthorized file sharing site",
     "Detects use of unauthorized cloud storage or file sharing services"),
    ("After-Hours Remote Access", "process",
     r"(?i)\b(anydesk|teamviewer|rustdesk|parsec|vnc)\b",
     "medium", "remote_access", "Remote access tool detected",
     "Detects remote desktop applications running on the endpoint"),
]


def seed_default_policies(conn, org_id):
    """Insert the default DLP policy set for a given org."""
    now = datetime.datetime.utcnow().isoformat(timespec="seconds")
    for name, field, pattern, sev, cat, title, desc in DEFAULT_POLICIES:
        conn.execute(
            "INSERT INTO policies (org_id,name,enabled,match_field,pattern,severity,category,title_tpl,description,created_at,updated_at) VALUES (?,?,1,?,?,?,?,?,?,?,?)",
            (org_id, name, field, pattern, sev, cat, title, desc, now, now))


def create_org(name, slug):
    """Provision a new tenant: org row + default policy set. Platform-operator action only."""
    conn = get_db()
    now = datetime.datetime.utcnow().isoformat(timespec="seconds")
    cur = conn.execute("INSERT INTO orgs (name,slug,active,created_at) VALUES (?,?,1,?)", (name, slug, now))
    org_id = cur.lastrowid
    seed_default_policies(conn, org_id)
    conn.commit()
    conn.close()
    return org_id


def create_org_admin(org_id, username, password, display_name=""):
    """Create the first admin user for a newly provisioned org."""
    conn = get_db()
    now = datetime.datetime.utcnow().isoformat(timespec="seconds")
    existing = conn.execute("SELECT id FROM users WHERE username = ? COLLATE NOCASE", (username,)).fetchone()
    if existing:
        conn.close()
        raise ValueError(f"username '{username}' already exists")
    conn.execute(
        "INSERT INTO users (org_id,username,password,role,display_name,active,created_at,updated_at) VALUES (?,?,?,?,?,1,?,?)",
        (org_id, username, _hash_password(password), "admin", display_name, now, now))
    conn.commit()
    conn.close()


# ---------------------------------------------------------------------------
# Authentication system (AD/LDAP + local fallback)
# ---------------------------------------------------------------------------
def _derive_base_dn(domain):
    """Convert 'example.local' -> 'DC=example,DC=local'."""
    return ",".join(f"DC={p}" for p in domain.split("."))

def _auth_ad(username, password):
    """Authenticate against Active Directory via LDAP."""
    if not HAS_LDAP:
        return False, "ldap3 not installed"
    domain = AD_DOMAIN
    base_dn = AD_BASE_DN or _derive_base_dn(domain)
    # Try UPN format: user@domain
    upn = f"{username}@{domain}" if "@" not in username else username
    try:
        server = ldap3.Server(AD_SERVER, port=389, get_info=ldap3.ALL, connect_timeout=5)
        conn = ldap3.Connection(server, user=upn, password=password,
                                authentication=ldap3.SIMPLE, auto_bind=True)
        # Search for user details
        conn.search(base_dn, f"(sAMAccountName={ldap3.utils.conv.escape_filter_chars(username)})",
                    attributes=["displayName", "memberOf", "sAMAccountName"])
        display_name = username
        if conn.entries:
            display_name = str(conn.entries[0].displayName) if hasattr(conn.entries[0], 'displayName') else username
        conn.unbind()
        return True, display_name
    except ldap3.core.exceptions.LDAPBindError:
        return False, "Invalid credentials"
    except ldap3.core.exceptions.LDAPSocketOpenError:
        return False, "Cannot reach domain controller"
    except Exception as e:
        return False, str(e)

def _hash_password(password):
    """Hash a password with scrypt + random salt. Returns 'scrypt:salt:hash'."""
    salt = secrets.token_hex(16)
    dk = hashlib.scrypt(password.encode(), salt=salt.encode(), n=16384, r=8, p=1, dklen=32)
    return f"scrypt:{salt}:{dk.hex()}"

def _verify_password(stored, password):
    """Verify a password against a stored hash. Supports scrypt hashes and plaintext fallback."""
    if stored.startswith("scrypt:"):
        _, salt, expected = stored.split(":", 2)
        dk = hashlib.scrypt(password.encode(), salt=salt.encode(), n=16384, r=8, p=1, dklen=32)
        return secrets.compare_digest(dk.hex(), expected)
    # Plaintext fallback — log a warning on first use
    return secrets.compare_digest(stored, password)


# ---------------------------------------------------------------------------
# TOTP two-factor authentication (RFC 6238) — stdlib only, no external deps
# ---------------------------------------------------------------------------
def _totp_generate_secret():
    """A random base32 secret suitable for authenticator apps."""
    return base64.b32encode(secrets.token_bytes(20)).decode("ascii").rstrip("=")

def _totp_code(secret, for_time=None, step=30, digits=6):
    """Compute the TOTP code for a base32 secret at a given time (default: now)."""
    if for_time is None:
        for_time = time.time()
    key = base64.b32decode(secret.upper() + "=" * ((8 - len(secret) % 8) % 8))
    counter = int(for_time // step)
    msg = counter.to_bytes(8, "big")
    h = hmac.new(key, msg, hashlib.sha1).digest()
    offset = h[-1] & 0x0F
    code_int = (int.from_bytes(h[offset:offset + 4], "big") & 0x7FFFFFFF) % (10 ** digits)
    return str(code_int).zfill(digits)

def _totp_verify(secret, code, window=1, step=30):
    """Check a submitted code against the current time step, allowing +/- `window` steps of drift."""
    if not code or not re.fullmatch(r"\d{6}", code.strip()):
        return False
    code = code.strip()
    now = time.time()
    for offset in range(-window, window + 1):
        if secrets.compare_digest(_totp_code(secret, now + offset * step, step=step), code):
            return True
    return False

def _totp_uri(secret, username, issuer="Sentinel Console"):
    """otpauth:// provisioning URI for authenticator apps (Google Authenticator, Authy, etc.)."""
    label = f"{issuer}:{username}"
    return (f"otpauth://totp/{label}?secret={secret}&issuer={issuer}"
            f"&algorithm=SHA1&digits=6&period=30").replace(" ", "%20")

VALID_ROLES = ("admin", "analyst", "viewer")

def _auth_local(username, password):
    """Authenticate against the DB-backed users table. Returns (ok, role_or_error, org_id, totp_enabled)."""
    conn = get_db()
    row = conn.execute(
        "SELECT * FROM users WHERE username = ? COLLATE NOCASE", (username,)).fetchone()
    conn.close()
    if not row or not row["active"]:
        return False, "Invalid credentials", None, False
    if _verify_password(row["password"], password):
        return True, row["role"] or "viewer", row["org_id"] or 1, bool(row["totp_enabled"])
    return False, "Invalid credentials", None, False

def _check_auth():
    """Check if current request is authenticated."""
    if AUTH_MODE == "none":
        return True
    return session.get("authenticated", False)


def current_org_id():
    """The authenticated user's organization (tenant). Defaults to 1 for AUTH_MODE=none."""
    return session.get("org_id", 1)

def login_required(f):
    """Decorator for routes that need authentication."""
    @wraps(f)
    def decorated(*args, **kwargs):
        if AUTH_MODE == "none":
            return f(*args, **kwargs)
        if not session.get("authenticated"):
            if request.is_json or request.path.startswith("/api/"):
                return jsonify({"error": "unauthorized"}), 401
            return redirect(url_for("login_page"))
        return f(*args, **kwargs)
    return decorated


def require_role(*roles):
    """Decorator for routes that need authentication AND one of the given roles."""
    def decorator(f):
        @wraps(f)
        def decorated(*args, **kwargs):
            if AUTH_MODE == "none":
                return f(*args, **kwargs)
            if not session.get("authenticated"):
                if request.is_json or request.path.startswith("/api/"):
                    return jsonify({"error": "unauthorized"}), 401
                return redirect(url_for("login_page"))
            if session.get("role") not in roles:
                return jsonify({"error": "forbidden", "message": "Your role does not have access to this action."}), 403
            return f(*args, **kwargs)
        return decorated
    return decorator


def _login_html(error=None, ad_mode=False):
    """Return styled login page HTML."""
    err_html = f'<div class="err">{error}</div>' if error else ''
    mode_note = 'Sign in with your Active Directory account' if ad_mode else 'Sign in to access the monitoring console'
    html = '''<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Sentinel — Sign In</title>
<link href="https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700;800;900&family=Saira+Condensed:wght@600;700;800&display=swap" rel="stylesheet">
<style>
:root{--bg:#060b16;--panel:#0b1322;--ink:#e6ecf5;--mut:#8ea0bd;--faint:#5a6b8a;--ln:#1b2740;--surf:#0f1829;--ac:#2ee6a6;--ac2:#6ff2c6;--cy:#22d3ee;--risk:#fb7185;--disp:"Saira Condensed","Arial Narrow",sans-serif}
*{box-sizing:border-box;margin:0;padding:0}
body{min-height:100vh;display:flex;align-items:center;justify-content:center;background:var(--bg);color:var(--ink);font-family:"Inter",system-ui,sans-serif;padding:20px;-webkit-font-smoothing:antialiased}
.wrap{display:flex;max-width:980px;width:100%;border-radius:22px;overflow:hidden;box-shadow:0 30px 80px -20px rgba(0,0,0,.75);border:1px solid var(--ln)}
.left{flex:1;position:relative;background:var(--panel);padding:52px 46px;display:flex;flex-direction:column;justify-content:space-between;overflow:hidden;min-height:560px}
.left::before{content:"";position:absolute;inset:0;background:radial-gradient(130% 100% at 0% 100%,rgba(46,230,166,.16),transparent 55%),radial-gradient(90% 80% at 100% 0%,rgba(34,211,238,.10),transparent 60%)}
.left::after{content:"";position:absolute;inset:0;background-image:linear-gradient(var(--ln) 1px,transparent 1px),linear-gradient(90deg,var(--ln) 1px,transparent 1px);background-size:34px 34px;opacity:.22;-webkit-mask-image:radial-gradient(120% 90% at 20% 30%,#000,transparent 75%);mask-image:radial-gradient(120% 90% at 20% 30%,#000,transparent 75%)}
.left>*{position:relative}
.logo{display:flex;align-items:center;gap:12px}
.logo .ic{width:42px;height:42px;border-radius:12px;display:grid;place-items:center;background:linear-gradient(135deg,var(--ac),var(--cy));box-shadow:0 0 18px rgba(46,230,166,.45)}
.logo .ic svg{width:23px;height:23px;color:#05231a}
.logo .t{font-family:var(--disp);font-weight:800;font-size:22px;letter-spacing:.06em;text-transform:uppercase;color:#fff;line-height:1}
.logo .t span{display:block;font-family:"Inter";font-weight:600;font-size:10.5px;letter-spacing:.22em;color:var(--ac2);margin-top:3px}
.hero h2{font-family:var(--disp);font-weight:800;font-size:clamp(46px,6vw,66px);line-height:.92;letter-spacing:.005em;text-transform:uppercase;color:#fff}
.hero h2 em{font-style:normal;color:var(--ac)}
.hero p{margin-top:16px;max-width:34ch;color:var(--mut);font-size:13.5px;line-height:1.6}
.pulse{display:inline-flex;align-items:center;gap:8px;margin-bottom:20px;padding:5px 12px 5px 10px;border:1px solid var(--ln);border-radius:99px;font-size:11px;font-weight:600;letter-spacing:.04em;color:var(--ac2);background:rgba(46,230,166,.06)}
.pulse i{width:7px;height:7px;border-radius:50%;background:var(--ac);animation:pp 1.8s ease-out infinite}
@keyframes pp{0%{box-shadow:0 0 0 0 rgba(46,230,166,.55)}70%{box-shadow:0 0 0 7px rgba(46,230,166,0)}100%{box-shadow:0 0 0 0 rgba(46,230,166,0)}}
@media(prefers-reduced-motion:reduce){.pulse i{animation:none}}
.feat{display:flex;flex-direction:column;gap:11px}
.feat .f{display:flex;align-items:center;gap:11px;color:var(--mut);font-size:12.5px;font-weight:500}
.feat .f svg{width:17px;height:17px;color:var(--ac);flex-shrink:0}
.right{width:400px;background:var(--bg);padding:52px 40px;display:flex;flex-direction:column;justify-content:center}
.right h3{font-family:var(--disp);font-size:34px;font-weight:800;text-transform:uppercase;letter-spacing:.01em}
.right .sub{font-size:12.5px;color:var(--faint);margin:4px 0 26px}
.ff{margin-bottom:15px}
.ff label{display:block;font-size:10px;font-weight:700;color:var(--mut);text-transform:uppercase;letter-spacing:.1em;margin-bottom:7px}
.ff input{width:100%;padding:12px 14px;border:1px solid var(--ln);border-radius:11px;background:var(--surf);color:var(--ink);font-size:13.5px;font-family:inherit;transition:.15s}
.ff input::placeholder{color:var(--faint)}
.ff input:focus{outline:none;border-color:var(--ac);box-shadow:0 0 0 3px rgba(46,230,166,.14)}
.btn{width:100%;padding:13px;border:0;border-radius:11px;background:var(--ac);color:#04231a;font-size:14px;font-weight:800;cursor:pointer;transition:.15s;font-family:inherit;margin-top:8px;letter-spacing:.01em}
.btn:hover{background:var(--ac2)}.btn:active{transform:scale(.99)}
.err{background:rgba(251,113,133,.12);border:1px solid rgba(251,113,133,.3);border-radius:10px;padding:10px 14px;color:var(--risk);font-size:12px;font-weight:600;margin-bottom:16px}
.foot{margin-top:26px;text-align:center;font-size:9.5px;letter-spacing:.06em;color:var(--faint);text-transform:uppercase}
@media(max-width:760px){.wrap{flex-direction:column;max-width:420px}.left{min-height:0;padding:36px 30px;gap:26px}.right{width:100%;padding:36px 30px}}
</style></head><body>
<div class="wrap"><div class="left">
<div class="logo"><div class="ic"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2"><path d="M12 2l8 3v6c0 5-3.5 8.5-8 11-4.5-2.5-8-6-8-11V5l8-3z"/><path d="M9 12l2 2 4-4"/></svg></div><div class="t">Sentinel<span>Network Monitor</span></div></div>
<div class="hero"><div class="pulse"><i></i>LIVE · ON-PREMISES</div>
<h2>Every endpoint.<br><em>One console.</em></h2>
<p>Authorized endpoint monitoring for sanctioned, consented use in test and lab environments. All data stays on your own network.</p></div>
<div class="feat">
<div class="f"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="3" y="4" width="18" height="12" rx="2"/><path d="M8 20h8"/></svg>Real-time device activity tracking</div>
<div class="f"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M12 9v4M12 17h.01"/><path d="M10.3 3.9 1.8 18a2 2 0 0 0 1.7 3h17a2 2 0 0 0 1.7-3L13.7 3.9a2 2 0 0 0-3.4 0z"/></svg>Credential &amp; sensitive-data detection</div>
<div class="f"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M21 4H3l7 8v5l4 2v-7l7-8z"/></svg>All data retained on-premises</div>
</div></div>
<div class="right">
<h3>Sign in</h3><div class="sub">__MODE__</div>
__ERR__
<form method="POST" action="/login">
<div class="ff"><label>Username</label><input type="text" name="username" placeholder="Enter your username" autocomplete="username" autofocus required></div>
<div class="ff"><label>Password</label><div style="position:relative"><input type="password" name="password" id="pw" placeholder="Enter your password" autocomplete="current-password" required style="padding-right:40px"><button type="button" onclick="const p=document.getElementById('pw');const s=p.type==='password';p.type=s?'text':'password';this.innerHTML=s?'<svg viewBox=&quot;0 0 24 24&quot; fill=&quot;none&quot; stroke=&quot;currentColor&quot; stroke-width=&quot;2&quot; width=&quot;16&quot; height=&quot;16&quot;><path d=&quot;M17.94 17.94A10.07 10.07 0 0 1 12 20c-7 0-11-8-11-8a18.45 18.45 0 0 1 5.06-5.94M9.9 4.24A9.12 9.12 0 0 1 12 4c7 0 11 8 11 8a18.5 18.5 0 0 1-2.16 3.19M1 1l22 22&quot;/></svg>':'<svg viewBox=&quot;0 0 24 24&quot; fill=&quot;none&quot; stroke=&quot;currentColor&quot; stroke-width=&quot;2&quot; width=&quot;16&quot; height=&quot;16&quot;><path d=&quot;M1 12s4-8 11-8 11 8 11 8-4 8-11 8-11-8-11-8z&quot;/><circle cx=&quot;12&quot; cy=&quot;12&quot; r=&quot;3&quot;/></svg>'" style="position:absolute;right:8px;top:50%;transform:translateY(-50%);background:none;border:none;cursor:pointer;color:var(--faint);padding:4px;display:grid;place-items:center"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" width="16" height="16"><path d="M1 12s4-8 11-8 11 8 11 8-4 8-11 8-11-8-11-8z"/><circle cx="12" cy="12" r="3"/></svg></button></div></div>
<button type="submit" class="btn">Sign in</button>
</form>
<div class="foot">tracehost · Authorized Monitoring Use Only</div>
</div></div></body></html>'''
    return html.replace('__ERR__', err_html).replace('__MODE__', mode_note)


def _login_2fa_html(error=None):
    """Second-step login page: prompt for the 6-digit authenticator code."""
    err_html = f'<div class="err">{error}</div>' if error else ''
    html = '''<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Sentinel — Two-Factor</title>
<link href="https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700;800;900&family=Saira+Condensed:wght@600;700;800&display=swap" rel="stylesheet">
<style>
:root{--bg:#060b16;--surf:#0f1829;--ink:#e6ecf5;--mut:#8ea0bd;--faint:#5a6b8a;--ln:#1b2740;--ac:#2ee6a6;--ac2:#6ff2c6;--risk:#fb7185;--disp:"Saira Condensed","Arial Narrow",sans-serif}
*{box-sizing:border-box;margin:0;padding:0}
body{min-height:100vh;display:flex;align-items:center;justify-content:center;background:var(--bg);color:var(--ink);font-family:"Inter",system-ui,sans-serif;padding:20px;-webkit-font-smoothing:antialiased}
.card{width:392px;max-width:100%;background:#0b1322;border:1px solid var(--ln);border-radius:20px;padding:40px 34px;box-shadow:0 30px 80px -20px rgba(0,0,0,.75)}
.ic{width:52px;height:52px;border-radius:14px;display:grid;place-items:center;background:rgba(46,230,166,.12);border:1px solid rgba(46,230,166,.3);margin-bottom:20px}
.ic svg{width:26px;height:26px;color:var(--ac2)}
h3{font-family:var(--disp);font-size:30px;font-weight:800;text-transform:uppercase;letter-spacing:.01em;margin-bottom:6px}
.sub{font-size:12.5px;color:var(--faint);margin-bottom:24px;line-height:1.5}
label{display:block;font-size:10px;font-weight:700;color:var(--mut);text-transform:uppercase;letter-spacing:.1em;margin-bottom:7px}
input{width:100%;padding:14px;border:1px solid var(--ln);border-radius:11px;background:var(--surf);color:var(--ink);font-family:var(--disp);font-size:26px;font-weight:700;letter-spacing:.42em;text-align:center;transition:.15s}
input:focus{outline:none;border-color:var(--ac);box-shadow:0 0 0 3px rgba(46,230,166,.14)}
.btn{width:100%;padding:13px;border:0;border-radius:11px;background:var(--ac);color:#04231a;font-size:14px;font-weight:800;cursor:pointer;transition:.15s;font-family:inherit;margin-top:16px}
.btn:hover{background:var(--ac2)}.btn:active{transform:scale(.99)}
.err{background:rgba(251,113,133,.12);border:1px solid rgba(251,113,133,.3);border-radius:10px;padding:10px 14px;color:var(--risk);font-size:12px;font-weight:600;margin-bottom:16px}
.alt{margin-top:18px;text-align:center;font-size:11px}.alt a{color:var(--faint);text-decoration:none}.alt a:hover{color:var(--ac2)}
</style></head><body>
<div class="card">
<div class="ic"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="3" y="11" width="18" height="11" rx="2"/><path d="M7 11V7a5 5 0 0 1 10 0v4"/><circle cx="12" cy="16" r="1"/></svg></div>
<h3>Two-factor</h3>
<div class="sub">Enter the 6-digit code from your authenticator app to finish signing in.</div>
__ERR__
<form method="POST" action="/login/verify-2fa">
<label>Authentication Code</label>
<input type="text" name="code" inputmode="numeric" autocomplete="one-time-code" pattern="[0-9]*" maxlength="6" placeholder="000000" autofocus required>
<button type="submit" class="btn">Verify</button>
</form>
<div class="alt"><a href="/logout">Cancel and sign out</a></div>
</div></body></html>'''
    return html.replace('__ERR__', err_html)


# ---------------------------------------------------------------------------
# Ingest  (from agents)
# ---------------------------------------------------------------------------
@app.route("/api/agents/enroll", methods=["POST"])
@require_role("admin")
def enroll_agent():
    """Create a new per-agent ingest token. Requires dashboard auth."""
    data = request.get_json(silent=True) or {}
    machine = data.get("machine", "").strip()
    label = data.get("label", "").strip()
    if not machine:
        return jsonify({"error": "machine name required"}), 400
    token = f"agent-{secrets.token_hex(20)}"
    now = datetime.datetime.utcnow().isoformat(timespec="seconds")
    conn = get_db()
    conn.execute(
        "INSERT INTO agents (org_id, machine, token, label, enrolled_at, last_seen, active) VALUES (?,?,?,?,?,?,1)",
        (current_org_id(), machine, token, label, now, now))
    conn.commit()
    conn.close()
    _audit("agent_enroll", f"Enrolled agent '{label or machine}' for machine '{machine}'")
    return jsonify({"token": token, "machine": machine}), 201

@app.route("/api/agents/list")
@login_required
def list_agents():
    """List enrolled agents for the current org."""
    conn = get_db()
    rows = conn.execute(
        "SELECT id, machine, label, enrolled_at, last_seen, active FROM agents WHERE org_id=? ORDER BY enrolled_at DESC",
        (current_org_id(),)).fetchall()
    conn.close()
    return jsonify([dict(r) for r in rows])

@app.route("/api/agents/<int:agent_id>/revoke", methods=["POST"])
@require_role("admin")
def revoke_agent(agent_id):
    """Deactivate an agent token (scoped to the current org)."""
    conn = get_db()
    conn.execute("UPDATE agents SET active=0 WHERE id=? AND org_id=?", (agent_id, current_org_id()))
    conn.commit()
    conn.close()
    _audit("agent_revoke", f"Revoked agent #{agent_id}")
    return jsonify({"revoked": agent_id})


# ---------------------------------------------------------------------------
# Policy Engine  (CRUD + evaluation)
# ---------------------------------------------------------------------------
@app.route("/api/policies")
@login_required
def list_policies():
    conn = get_db()
    rows = conn.execute(
        "SELECT * FROM policies WHERE org_id=? ORDER BY severity DESC, name",
        (current_org_id(),)).fetchall()
    conn.close()
    return jsonify([dict(r) for r in rows])

@app.route("/api/policies", methods=["POST"])
@require_role("admin")
def create_policy():
    data = request.get_json(silent=True) or {}
    name = data.get("name", "").strip()
    pattern = data.get("pattern", "").strip()
    if not name or not pattern:
        return jsonify({"error": "name and pattern are required"}), 400
    try:
        re.compile(pattern)
    except re.error as e:
        return jsonify({"error": f"Invalid regex: {e}"}), 400
    now = datetime.datetime.utcnow().isoformat(timespec="seconds")
    conn = get_db()
    cur = conn.execute(
        "INSERT INTO policies (org_id,name,enabled,match_field,pattern,severity,category,title_tpl,description,created_at,updated_at) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
        (current_org_id(), name, 1 if data.get("enabled", True) else 0,
         data.get("match_field", "text"), pattern,
         data.get("severity", "medium"), data.get("category", "custom_policy"),
         data.get("title_tpl", name), data.get("description", ""), now, now))
    pid = cur.lastrowid
    conn.commit()
    conn.close()
    _audit("policy_create", f"Created policy '{name}' (#{pid})")
    return jsonify({"id": pid, "name": name}), 201

@app.route("/api/policies/<int:pid>", methods=["PUT"])
@require_role("admin")
def update_policy(pid):
    data = request.get_json(silent=True) or {}
    if "pattern" in data:
        try:
            re.compile(data["pattern"])
        except re.error as e:
            return jsonify({"error": f"Invalid regex: {e}"}), 400
    now = datetime.datetime.utcnow().isoformat(timespec="seconds")
    allowed = {"name", "enabled", "match_field", "pattern", "severity", "category", "title_tpl", "description"}
    sets, vals = [], []
    for k, v in data.items():
        if k in allowed:
            sets.append(f"{k}=?")
            vals.append(v)
    if not sets:
        return jsonify({"error": "nothing to update"}), 400
    sets.append("updated_at=?")
    vals.append(now)
    vals.append(pid)
    vals.append(current_org_id())
    conn = get_db()
    conn.execute(f"UPDATE policies SET {','.join(sets)} WHERE id=? AND org_id=?", vals)
    conn.commit()
    conn.close()
    _audit("policy_update", f"Updated policy #{pid}")
    return jsonify({"updated": pid})

@app.route("/api/policies/<int:pid>", methods=["DELETE"])
@require_role("admin")
def delete_policy(pid):
    conn = get_db()
    conn.execute("DELETE FROM policies WHERE id=? AND org_id=?", (pid, current_org_id()))
    conn.commit()
    conn.close()
    _audit("policy_delete", f"Deleted policy #{pid}")
    return jsonify({"deleted": pid})

@app.route("/api/policies/<int:pid>/toggle", methods=["POST"])
@require_role("admin")
def toggle_policy(pid):
    conn = get_db()
    row = conn.execute("SELECT enabled FROM policies WHERE id=? AND org_id=?", (pid, current_org_id())).fetchone()
    if not row:
        conn.close()
        return jsonify({"error": "not found"}), 404
    new_state = 0 if row["enabled"] else 1
    conn.execute("UPDATE policies SET enabled=?, updated_at=? WHERE id=? AND org_id=?",
                 (new_state, datetime.datetime.utcnow().isoformat(timespec="seconds"), pid, current_org_id()))
    conn.commit()
    conn.close()
    _audit("policy_toggle", f"Policy #{pid} {'enabled' if new_state else 'disabled'}")
    return jsonify({"id": pid, "enabled": new_state})


def _load_policies(org_id):
    """Load enabled policies for an org from DB, compile regexes. Returns list of dicts."""
    conn = get_db()
    rows = conn.execute("SELECT * FROM policies WHERE enabled=1 AND org_id=?", (org_id,)).fetchall()
    conn.close()
    policies = []
    for r in rows:
        try:
            compiled = re.compile(r["pattern"], re.I)
            policies.append({**dict(r), "_re": compiled})
        except re.error:
            pass
    return policies

def _eval_policies(record, policies):
    """Evaluate a record against loaded policies. Returns list of alert dicts."""
    alerts = []
    text = (record.get("text") or "").strip()
    window = (record.get("window_title") or "").strip()
    process = (record.get("process") or "").strip()
    fields = {"text": text, "window_title": window, "process": process}
    for p in policies:
        target = fields.get(p["match_field"], text)
        if not target:
            continue
        if p["_re"].search(target):
            alerts.append({
                "severity": p["severity"],
                "category": p["category"],
                "title": p["title_tpl"] or p["name"],
                "detail": f"Policy '{p['name']}' matched on {p['match_field']}: {target[:150]}",
            })
    return alerts


def _validate_ingest_token(token):
    """Check token: per-agent first, then shared fallback. Returns (machine, org_id) or (None, None)."""
    if not token:
        return None, None
    conn = get_db()
    row = conn.execute("SELECT machine, org_id FROM agents WHERE token=? AND active=1", (token,)).fetchone()
    if row:
        conn.execute("UPDATE agents SET last_seen=? WHERE token=?",
                     (datetime.datetime.utcnow().isoformat(timespec="seconds"), token))
        conn.commit()
        conn.close()
        return row["machine"], row["org_id"]
    conn.close()
    if token == INGEST_TOKEN:
        return "__shared__", 1
    return None, None


@app.route("/ingest", methods=["POST"])
def ingest():
    token = request.headers.get("X-Token", "")
    agent_machine, org_id = _validate_ingest_token(token)
    if not agent_machine:
        return jsonify({"error": "unauthorized"}), 401
    payload = request.get_json(silent=True) or {}
    records = payload.get("records", [])
    now = datetime.datetime.utcnow().isoformat(timespec="seconds")
    conn = get_db()
    # Preferred alias: if the agent sent one and this device has no alias yet, set it.
    preferred_alias = (payload.get("preferred_alias") or "").strip()[:100]
    alias_machine = (payload.get("machine") or (records[0].get("machine") if records else "") or "").strip()
    if preferred_alias and alias_machine:
        existing = conn.execute(
            "SELECT 1 FROM device_aliases WHERE org_id=? AND machine=?",
            (org_id, alias_machine)).fetchone()
        if not existing:
            conn.execute(
                "INSERT OR IGNORE INTO device_aliases (org_id, machine, display_name, updated_at) VALUES (?,?,?,?)",
                (org_id, alias_machine, preferred_alias, now))
    for r in records:
        conn.execute(
            """INSERT INTO records
               (org_id, type, machine, user, window_title, process, text,
                ts_start, ts_end, flush_reason, received_at)
               VALUES (?,?,?,?,?,?,?,?,?,?,?)""",
            (
                org_id, r.get("type"), r.get("machine"), r.get("user"),
                r.get("window_title"), r.get("process"), r.get("text") or r.get("message"),
                r.get("ts_start") or r.get("ts"), r.get("ts_end") or r.get("ts"),
                r.get("flush_reason"), now,
            ),
        )
    conn.commit()
    # Run detection engine on each ingested record
    # Get the last N inserted IDs
    last_id = conn.execute("SELECT MAX(id) FROM records").fetchone()[0] or 0
    conn.close()
    # Collect alert IDs so a follow-up screenshot can be linked to them.
    top_sev_rank = 0
    recent_alert_ids = []
    for i, r in enumerate(records):
        rid = last_id - len(records) + 1 + i
        try:
            rank, aids = _process_alerts(r, rid, org_id)
            if rank > top_sev_rank:
                top_sev_rank = rank
            recent_alert_ids.extend(aids)
        except Exception:
            pass  # detection must never break ingest
    # Ask the agent for a screenshot when a critical alert just fired (rank 3).
    # The agent sends it to /ingest-screenshot and we link it to recent_alert_ids.
    resp = {"stored": len(records)}
    if top_sev_rank >= _SEVERITY_RANK.get("critical", 3):
        resp["capture_screenshot"] = True
        resp["link_alert_ids"] = recent_alert_ids[-5:]
    return jsonify(resp), 200


# ---------------------------------------------------------------------------
# Screenshot ingest + serve
# ---------------------------------------------------------------------------
@app.route("/ingest-screenshot", methods=["POST"])
def ingest_screenshot():
    """Agent uploads a JPEG when /ingest previously signalled capture_screenshot.
    Query params: machine, user, ts, link_ids (comma-separated alert IDs)."""
    token = request.headers.get("X-Token", "")
    agent_machine, org_id = _validate_ingest_token(token)
    if not agent_machine:
        return jsonify({"error": "unauthorized"}), 401
    data = request.get_data()
    if not data or len(data) < 500:
        return jsonify({"error": "empty or too small"}), 400
    if len(data) > 4 * 1024 * 1024:
        return jsonify({"error": "max 4MB per screenshot"}), 413
    machine = request.args.get("machine", "")[:120]
    user = request.args.get("user", "")[:60]
    ts = request.args.get("ts", "") or datetime.datetime.utcnow().isoformat(timespec="seconds")
    link_ids = request.args.get("link_ids", "")
    try:
        os.makedirs(SCREENSHOT_DIR, exist_ok=True)
        fname = f"{org_id}_{secrets.token_urlsafe(10)}.jpg"
        path = os.path.join(SCREENSHOT_DIR, fname)
        with open(path, "wb") as fh:
            fh.write(data)
    except Exception as e:
        return jsonify({"error": f"write failed: {e}"}), 500
    conn = get_db()
    cur = conn.execute(
        "INSERT INTO screenshots (org_id, machine, user, taken_at, filename, size) VALUES (?,?,?,?,?,?)",
        (org_id, machine, user, ts, fname, len(data)))
    ssid = cur.lastrowid
    # Link to the alerts that triggered the capture.
    if link_ids:
        for aid in link_ids.split(",")[:5]:
            try:
                aid_int = int(aid.strip())
                conn.execute("UPDATE screenshots SET alert_id=? WHERE id=?", (aid_int, ssid))
                break  # one link is enough for the first screenshot
            except (ValueError, TypeError):
                continue
    conn.commit()
    conn.close()
    return jsonify({"stored": ssid, "bytes": len(data)}), 200


@app.route("/screenshots/<int:ssid>")
@login_required
def serve_screenshot(ssid):
    conn = get_db()
    row = conn.execute(
        "SELECT filename FROM screenshots WHERE id=? AND org_id=?",
        (ssid, current_org_id())).fetchone()
    conn.close()
    if not row:
        abort(404)
    path = os.path.join(SCREENSHOT_DIR, row["filename"])
    if not os.path.exists(path):
        abort(404)
    return send_file(path, mimetype="image/jpeg", max_age=3600)


# ---------------------------------------------------------------------------
# Dashboard
# ---------------------------------------------------------------------------
@app.after_request
def security_headers(resp):
    resp.headers["Cache-Control"] = "no-store, no-cache, must-revalidate, max-age=0"
    resp.headers["Pragma"] = "no-cache"
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    resp.headers["X-XSS-Protection"] = "1; mode=block"
    resp.headers["Content-Security-Policy"] = (
        "default-src 'self'; "
        "script-src 'self' 'unsafe-inline'; "
        "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; "
        "font-src 'self' https://fonts.gstatic.com; "
        "img-src 'self' data:; "
        "connect-src 'self'; "
        "frame-ancestors 'none'"
    )
    if request.is_secure:
        resp.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
    return resp


@app.route("/login", methods=["GET", "POST"])
def login_page():
    if AUTH_MODE == "none":
        return redirect("/")
    if session.get("authenticated"):
        return redirect("/")
    error = None
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        client_ip = request.remote_addr or "unknown"
        rl_keys = _rate_limit_key(client_ip, username if username else None)
        limited, wait_secs = _is_rate_limited(rl_keys)
        if limited:
            _audit("login_rate_limited", f"Rate-limited login from {client_ip} for '{username}' ({wait_secs}s)")
            error = f"Too many failed attempts. Try again in {wait_secs} seconds."
        elif not username or not password:
            error = "Please enter both username and password."
        else:
            authenticated = False
            display_name = username
            org_id = 1
            totp_enabled = False
            if AUTH_MODE == "ad" and HAS_LDAP:
                ok, msg = _auth_ad(username, password)
                if ok:
                    authenticated = True
                    display_name = msg
                else:
                    if "Cannot reach" in msg:
                        ok2, role, org_id2, totp_enabled2 = _auth_local(username, password)
                        if ok2:
                            authenticated = True
                            error = None
                            org_id = org_id2
                            totp_enabled = totp_enabled2
                        else:
                            error = f"AD unreachable, local auth failed."
                    else:
                        error = "Invalid username or password."
            else:
                ok, role, org_id2, totp_enabled2 = _auth_local(username, password)
                if ok:
                    authenticated = True
                    org_id = org_id2
                    totp_enabled = totp_enabled2
                else:
                    error = "Invalid username or password."
            if authenticated and totp_enabled:
                # Password verified, but TOTP code still required before the session is live.
                session["mfa_pending_user"] = username
                session["mfa_pending_display"] = display_name
                session["mfa_pending_role"] = role if AUTH_MODE == "local" else "admin"
                session["mfa_pending_org"] = org_id
                return Response(_login_2fa_html(), mimetype="text/html")
            elif authenticated:
                session["authenticated"] = True
                session["username"] = username
                session["display_name"] = display_name
                session["role"] = role if AUTH_MODE == "local" else "admin"
                session["org_id"] = org_id
                session.permanent = True
                _audit("login", f"User '{username}' signed in ({AUTH_MODE} auth)")
                return redirect("/")
            else:
                _record_attempt(rl_keys)
                _audit("login_failed", f"Failed login attempt for '{username}' from {client_ip}")
    # Render login page
    ad_mode = AUTH_MODE == "ad"
    return Response(_login_html(error, ad_mode), mimetype="text/html")


@app.route("/login/verify-2fa", methods=["POST"])
def login_verify_2fa():
    """Second step of login: verify the TOTP code for a password-verified user."""
    username = session.get("mfa_pending_user")
    if not username:
        return redirect(url_for("login_page"))
    client_ip = request.remote_addr or "unknown"
    rl_keys = _rate_limit_key(client_ip, f"2fa:{username}")
    limited, wait_secs = _is_rate_limited(rl_keys)
    if limited:
        return Response(_login_2fa_html(f"Too many attempts. Try again in {wait_secs} seconds."), mimetype="text/html")
    code = request.form.get("code", "").strip()
    conn = get_db()
    row = conn.execute("SELECT totp_secret FROM users WHERE username = ? COLLATE NOCASE", (username,)).fetchone()
    conn.close()
    if row and row["totp_secret"] and _totp_verify(row["totp_secret"], code):
        session["authenticated"] = True
        session["username"] = username
        session["display_name"] = session.pop("mfa_pending_display", username)
        session["role"] = session.pop("mfa_pending_role", "viewer")
        session["org_id"] = session.pop("mfa_pending_org", 1)
        session.pop("mfa_pending_user", None)
        session.permanent = True
        _audit("login", f"User '{username}' signed in (2FA verified)")
        return redirect("/")
    _record_attempt(rl_keys)
    _audit("login_2fa_failed", f"Failed 2FA code for '{username}' from {client_ip}")
    return Response(_login_2fa_html("Invalid or expired code. Try again."), mimetype="text/html")


@app.route("/logout")
def logout():
    user = session.get("username", "unknown")
    _audit("logout", f"User '{user}' signed out")
    session.clear()
    return redirect(url_for("login_page"))


@app.route("/api/change-password", methods=["POST"])
@login_required
def change_password():
    """Change the current user's password (local auth only)."""
    if AUTH_MODE != "local":
        return jsonify({"error": "Password change is only available for local accounts"}), 400
    data = request.get_json(silent=True) or {}
    current = data.get("current", "")
    new_pw = data.get("new", "")
    confirm = data.get("confirm", "")
    username = session.get("username", "")
    if not current or not new_pw or not confirm:
        return jsonify({"error": "All fields are required"}), 400
    if new_pw != confirm:
        return jsonify({"error": "New passwords do not match"}), 400
    if len(new_pw) < 8:
        return jsonify({"error": "Password must be at least 8 characters"}), 400
    # Verify current password
    conn = get_db()
    row = conn.execute("SELECT * FROM users WHERE username = ? COLLATE NOCASE AND org_id=?", (username, current_org_id())).fetchone()
    if not row:
        conn.close()
        return jsonify({"error": "User not found"}), 404
    if not _verify_password(row["password"], current):
        conn.close()
        return jsonify({"error": "Current password is incorrect"}), 403
    now = datetime.datetime.utcnow().isoformat(timespec="seconds")
    conn.execute("UPDATE users SET password = ?, updated_at = ? WHERE id = ?",
                 (_hash_password(new_pw), now, row["id"]))
    conn.commit()
    conn.close()
    _audit("password_change", f"User '{username}' changed their password")
    return jsonify({"ok": True, "message": "Password changed successfully"})


# ---------------------------------------------------------------------------
# Two-factor authentication (TOTP) — per-user self-service management
# ---------------------------------------------------------------------------
def _current_user_row():
    """Fetch the logged-in user's row, scoped to their org."""
    conn = get_db()
    row = conn.execute(
        "SELECT * FROM users WHERE username = ? COLLATE NOCASE AND org_id=?",
        (session.get("username", ""), current_org_id())).fetchone()
    conn.close()
    return row


@app.route("/api/2fa/status")
@login_required
def api_2fa_status():
    """Whether 2FA is available (local auth) and enabled for the current user."""
    if AUTH_MODE != "local":
        return jsonify({"available": False, "enabled": False})
    row = _current_user_row()
    return jsonify({"available": True, "enabled": bool(row and row["totp_enabled"])})


@app.route("/api/2fa/setup", methods=["POST"])
@login_required
def api_2fa_setup():
    """Generate a fresh TOTP secret for the current user. Not active until a
    code is confirmed via /api/2fa/enable, so an abandoned setup can't lock
    anyone out."""
    if AUTH_MODE != "local":
        return jsonify({"error": "2FA is only available for local accounts"}), 400
    username = session.get("username", "")
    secret = _totp_generate_secret()
    conn = get_db()
    conn.execute(
        "UPDATE users SET totp_secret=?, totp_enabled=0 WHERE username = ? COLLATE NOCASE AND org_id=?",
        (secret, username, current_org_id()))
    conn.commit()
    conn.close()
    return jsonify({"secret": secret, "uri": _totp_uri(secret, username)})


@app.route("/api/2fa/enable", methods=["POST"])
@login_required
def api_2fa_enable():
    """Confirm the authenticator is set up by verifying one code, then activate."""
    if AUTH_MODE != "local":
        return jsonify({"error": "2FA is only available for local accounts"}), 400
    data = request.get_json(silent=True) or {}
    code = (data.get("code") or "").strip()
    username = session.get("username", "")
    row = _current_user_row()
    if not row or not row["totp_secret"]:
        return jsonify({"error": "Start setup first"}), 400
    if not _totp_verify(row["totp_secret"], code):
        return jsonify({"error": "That code didn't match. Check your app and try again."}), 400
    conn = get_db()
    conn.execute("UPDATE users SET totp_enabled=1 WHERE id=?", (row["id"],))
    conn.commit()
    conn.close()
    _audit("2fa_enable", f"User '{username}' enabled two-factor authentication")
    return jsonify({"ok": True})


@app.route("/api/2fa/disable", methods=["POST"])
@login_required
def api_2fa_disable():
    """Turn off 2FA. Requires the account password to prevent a hijacked live
    session from silently removing the second factor."""
    if AUTH_MODE != "local":
        return jsonify({"error": "2FA is only available for local accounts"}), 400
    data = request.get_json(silent=True) or {}
    password = data.get("password", "")
    username = session.get("username", "")
    row = _current_user_row()
    if not row:
        return jsonify({"error": "User not found"}), 404
    if not _verify_password(row["password"], password):
        return jsonify({"error": "Password is incorrect"}), 403
    conn = get_db()
    conn.execute("UPDATE users SET totp_enabled=0, totp_secret=NULL WHERE id=?", (row["id"],))
    conn.commit()
    conn.close()
    _audit("2fa_disable", f"User '{username}' disabled two-factor authentication")
    return jsonify({"ok": True})


def _best_agent_url():
    """Pick the server URL a remote agent should use.
    Prefer KL_PUBLIC_URL if set, else the request's Host header when it isn't a
    loopback address, else the primary non-loopback IPv4 the server can detect."""
    public = os.environ.get("KL_PUBLIC_URL", "").strip().rstrip("/")
    if public:
        return public
    host = request.host or ""
    hostname = host.split(":")[0] if host else ""
    if hostname and hostname not in ("localhost", "127.0.0.1", "0.0.0.0", "::1"):
        return f"{request.scheme}://{host}"
    # Detect this server's LAN IP via UDP connect trick (no packet sent).
    ip = ""
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.settimeout(0.3)
        s.connect(("8.8.8.8", 53))
        ip = s.getsockname()[0]
        s.close()
    except Exception:
        try:
            ip = socket.gethostbyname(socket.gethostname())
        except Exception:
            ip = "localhost"
    port = host.split(":")[1] if ":" in host else str(PORT)
    return f"http://{ip}:{port}"


@app.route("/api/session")
def api_session():
    """Return current session info for the dashboard."""
    if not session.get("authenticated"):
        return jsonify({"authenticated": False})
    row = _current_user_row() if AUTH_MODE == "local" else None
    return jsonify({
        "authenticated": True,
        "username": session.get("username", ""),
        "display_name": session.get("display_name", ""),
        "role": session.get("role", "admin"),
        "org_id": current_org_id(),
        "totp_enabled": bool(row and row["totp_enabled"]),
        "agent_server_url": _best_agent_url(),
    })


@app.route("/api/users")
@require_role("admin")
def list_users():
    """List all local users in the current org (admin only)."""
    conn = get_db()
    rows = conn.execute(
        "SELECT id, username, role, display_name, active, created_at FROM users WHERE org_id=? ORDER BY created_at",
        (current_org_id(),)).fetchall()
    conn.close()
    return jsonify([dict(r) for r in rows])


@app.route("/api/users", methods=["POST"])
@require_role("admin")
def create_user():
    """Create a new local user in the current org (admin only)."""
    data = request.get_json(silent=True) or {}
    username = data.get("username", "").strip()
    password = data.get("password", "")
    role = data.get("role", "viewer")
    display_name = data.get("display_name", "").strip()
    if not username or not password:
        return jsonify({"error": "username and password are required"}), 400
    if len(password) < 8:
        return jsonify({"error": "password must be at least 8 characters"}), 400
    if role not in VALID_ROLES:
        return jsonify({"error": f"role must be one of {', '.join(VALID_ROLES)}"}), 400
    now = datetime.datetime.utcnow().isoformat(timespec="seconds")
    conn = get_db()
    existing = conn.execute("SELECT id FROM users WHERE username = ? COLLATE NOCASE", (username,)).fetchone()
    if existing:
        conn.close()
        return jsonify({"error": "a user with that username already exists"}), 409
    cur = conn.execute(
        "INSERT INTO users (org_id,username,password,role,display_name,active,created_at,updated_at) VALUES (?,?,?,?,?,1,?,?)",
        (current_org_id(), username, _hash_password(password), role, display_name, now, now))
    uid = cur.lastrowid
    conn.commit()
    conn.close()
    _audit("user_create", f"Created user '{username}' with role '{role}'")
    return jsonify({"id": uid, "username": username, "role": role}), 201


@app.route("/api/users/<int:uid>", methods=["PUT"])
@require_role("admin")
def update_user(uid):
    """Update a user's role, display name, or active status (admin only, same org)."""
    data = request.get_json(silent=True) or {}
    conn = get_db()
    row = conn.execute("SELECT * FROM users WHERE id = ? AND org_id=?", (uid, current_org_id())).fetchone()
    if not row:
        conn.close()
        return jsonify({"error": "user not found"}), 404
    sets, vals = [], []
    if "role" in data:
        if data["role"] not in VALID_ROLES:
            conn.close()
            return jsonify({"error": f"role must be one of {', '.join(VALID_ROLES)}"}), 400
        if row["role"] == "admin" and data["role"] != "admin":
            admin_count = conn.execute(
                "SELECT COUNT(*) c FROM users WHERE role='admin' AND active=1 AND org_id=?",
                (current_org_id(),)).fetchone()["c"]
            if admin_count <= 1:
                conn.close()
                return jsonify({"error": "cannot demote the last active admin"}), 400
        sets.append("role=?"); vals.append(data["role"])
    if "display_name" in data:
        sets.append("display_name=?"); vals.append(data["display_name"])
    if "active" in data:
        if row["role"] == "admin" and not data["active"]:
            admin_count = conn.execute(
                "SELECT COUNT(*) c FROM users WHERE role='admin' AND active=1 AND org_id=?",
                (current_org_id(),)).fetchone()["c"]
            if admin_count <= 1:
                conn.close()
                return jsonify({"error": "cannot deactivate the last active admin"}), 400
        sets.append("active=?"); vals.append(1 if data["active"] else 0)
    if not sets:
        conn.close()
        return jsonify({"error": "nothing to update"}), 400
    sets.append("updated_at=?"); vals.append(datetime.datetime.utcnow().isoformat(timespec="seconds"))
    vals.append(uid)
    vals.append(current_org_id())
    conn.execute(f"UPDATE users SET {','.join(sets)} WHERE id=? AND org_id=?", vals)
    conn.commit()
    conn.close()
    _audit("user_update", f"Updated user #{uid}: {list(data.keys())}")
    return jsonify({"updated": uid})


@app.route("/api/users/<int:uid>", methods=["DELETE"])
@require_role("admin")
def delete_user(uid):
    """Delete a local user (admin only, same org). Cannot delete yourself or the last admin."""
    conn = get_db()
    row = conn.execute("SELECT * FROM users WHERE id = ? AND org_id=?", (uid, current_org_id())).fetchone()
    if not row:
        conn.close()
        return jsonify({"error": "user not found"}), 404
    if row["username"].lower() == session.get("username", "").lower():
        conn.close()
        return jsonify({"error": "you cannot delete your own account"}), 400
    if row["role"] == "admin":
        admin_count = conn.execute(
            "SELECT COUNT(*) c FROM users WHERE role='admin' AND active=1 AND org_id=?",
            (current_org_id(),)).fetchone()["c"]
        if admin_count <= 1:
            conn.close()
            return jsonify({"error": "cannot delete the last admin"}), 400
    conn.execute("DELETE FROM users WHERE id=? AND org_id=?", (uid, current_org_id()))
    conn.commit()
    conn.close()
    _audit("user_delete", f"Deleted user '{row['username']}' (#{uid})")
    return jsonify({"deleted": uid})


# ---------------------------------------------------------------------------
# Org settings & data retention
# ---------------------------------------------------------------------------
@app.route("/api/org")
@login_required
def get_org_settings():
    """Return the current org's settings. Any authenticated role can view."""
    conn = get_db()
    row = conn.execute("SELECT * FROM orgs WHERE id=?", (current_org_id(),)).fetchone()
    conn.close()
    if not row:
        return jsonify({"error": "org not found"}), 404
    return jsonify(dict(row))


@app.route("/api/org", methods=["PUT"])
@require_role("admin")
def update_org_settings():
    """Update the current org's name or retention policy (admin only)."""
    data = request.get_json(silent=True) or {}
    sets, vals = [], []
    if "name" in data:
        name = data["name"].strip()
        if not name:
            return jsonify({"error": "name cannot be empty"}), 400
        sets.append("name=?"); vals.append(name)
    if "retention_days" in data:
        try:
            rd = int(data["retention_days"])
        except (TypeError, ValueError):
            return jsonify({"error": "retention_days must be a number"}), 400
        if rd < 0 or rd > 3650:
            return jsonify({"error": "retention_days must be between 0 (keep forever) and 3650"}), 400
        sets.append("retention_days=?"); vals.append(rd)
    # Telegram alert bot
    if "tg_bot_token" in data:
        tok = (data["tg_bot_token"] or "").strip()
        if tok and not re.match(r'^\d+:[A-Za-z0-9_-]{30,}$', tok):
            return jsonify({"error": "tg_bot_token should look like '1234:ABCdef…'"}), 400
        sets.append("tg_bot_token=?"); vals.append(tok)
    if "tg_chat_id" in data:
        sets.append("tg_chat_id=?"); vals.append((data["tg_chat_id"] or "").strip())
    if "tg_min_severity" in data:
        sev = (data["tg_min_severity"] or "critical").strip().lower()
        if sev not in ("critical", "high", "medium"):
            return jsonify({"error": "tg_min_severity must be critical / high / medium"}), 400
        sets.append("tg_min_severity=?"); vals.append(sev)
    if "weekly_report" in data:
        sets.append("weekly_report=?"); vals.append(1 if data["weekly_report"] else 0)
    if not sets:
        return jsonify({"error": "nothing to update"}), 400
    vals.append(current_org_id())
    conn = get_db()
    conn.execute(f"UPDATE orgs SET {','.join(sets)} WHERE id=?", vals)
    conn.commit()
    conn.close()
    _audit("org_settings_update", f"Updated org settings: {list(data.keys())}")
    return jsonify({"updated": True})


def _apply_retention(org_id, retention_days):
    """Delete records/alerts older than retention_days for one org. Returns counts deleted."""
    if not retention_days or retention_days <= 0:
        return {"records": 0, "alerts": 0}
    cutoff = (datetime.datetime.utcnow() - datetime.timedelta(days=retention_days)).isoformat(timespec="seconds")
    conn = get_db()
    rec_deleted = conn.execute(
        "DELETE FROM records WHERE org_id=? AND ts_end IS NOT NULL AND ts_end < ?",
        (org_id, cutoff)).rowcount
    alert_deleted = conn.execute(
        "DELETE FROM alerts WHERE org_id=? AND created_at < ?",
        (org_id, cutoff)).rowcount
    conn.commit()
    conn.close()
    return {"records": rec_deleted, "alerts": alert_deleted}


@app.route("/api/org/apply-retention", methods=["POST"])
@require_role("admin")
def apply_retention_now():
    """Manually trigger the org's retention purge immediately (admin only)."""
    conn = get_db()
    row = conn.execute("SELECT retention_days FROM orgs WHERE id=?", (current_org_id(),)).fetchone()
    conn.close()
    if not row or not row["retention_days"]:
        return jsonify({"error": "no retention policy is set for this org"}), 400
    result = _apply_retention(current_org_id(), row["retention_days"])
    _audit("retention_purge", f"Manually purged {result['records']} records, {result['alerts']} alerts (retention: {row['retention_days']}d)")
    return jsonify(result)


@app.route("/api/approved-contacts")
@login_required
def list_approved_contacts():
    conn = get_db()
    rows = conn.execute(
        "SELECT id, value, note, added_by, added_at FROM approved_contacts WHERE org_id=? ORDER BY id DESC",
        (current_org_id(),)).fetchall()
    conn.close()
    return jsonify([dict(r) for r in rows])


@app.route("/api/approved-contacts", methods=["POST"])
@require_role("admin")
def add_approved_contact():
    data = request.get_json(silent=True) or {}
    value = (data.get("value") or "").strip()
    note = (data.get("note") or "").strip()[:200]
    if not value or len(value) > 120:
        return jsonify({"error": "value must be 1-120 chars"}), 400
    conn = get_db()
    conn.execute(
        "INSERT INTO approved_contacts (org_id, value, note, added_by, added_at) VALUES (?,?,?,?,?)",
        (current_org_id(), value, note, session.get("user") or "", datetime.datetime.utcnow().isoformat(timespec="seconds")))
    conn.commit()
    conn.close()
    _invalidate_approved_cache()
    _audit("approved_contact_add", f"Added approved contact '{value}'")
    return jsonify({"ok": True})


@app.route("/api/approved-contacts/<int:cid>", methods=["DELETE"])
@require_role("admin")
def delete_approved_contact(cid):
    conn = get_db()
    row = conn.execute("SELECT value FROM approved_contacts WHERE id=? AND org_id=?",
                       (cid, current_org_id())).fetchone()
    if not row:
        conn.close()
        return jsonify({"error": "not found"}), 404
    conn.execute("DELETE FROM approved_contacts WHERE id=? AND org_id=?", (cid, current_org_id()))
    conn.commit()
    conn.close()
    _invalidate_approved_cache()
    _audit("approved_contact_delete", f"Removed approved contact '{row['value']}'")
    return jsonify({"ok": True})


# ---------------------------------------------------------------------------
# Weekly report — summarises the last 7 days and sends via the Telegram bot.
# Runs in a background thread; also exposed as /api/report/send-now for testing.
# ---------------------------------------------------------------------------
def _build_weekly_report(org_id):
    """Return a Telegram-HTML string summarising the last 7 days for an org."""
    conn = get_db()
    since = (datetime.datetime.utcnow() - datetime.timedelta(days=7)).strftime("%Y-%m-%dT%H:%M:%S")
    totals = conn.execute(
        "SELECT COUNT(*) c, SUM(CASE WHEN type='keys' THEN 1 ELSE 0 END) k, "
        "SUM(CASE WHEN type='clipboard' THEN 1 ELSE 0 END) cl "
        "FROM records WHERE org_id=? AND ts_end>=?",
        (org_id, since)).fetchone()
    devices = conn.execute(
        "SELECT machine, COUNT(*) n FROM records WHERE org_id=? AND ts_end>=? AND machine!='' "
        "GROUP BY machine ORDER BY n DESC LIMIT 5",
        (org_id, since)).fetchall()
    apps = conn.execute(
        "SELECT process, COUNT(*) n FROM records WHERE org_id=? AND ts_end>=? AND process!='' "
        "GROUP BY process ORDER BY n DESC LIMIT 5",
        (org_id, since)).fetchall()
    alerts = conn.execute(
        "SELECT severity, COUNT(*) n FROM alerts WHERE org_id=? AND created_at>=? "
        "GROUP BY severity",
        (org_id, since[:19].replace("T"," "))).fetchall()
    conn.close()

    def esc(s):
        return (s or "").replace("&","&amp;").replace("<","&lt;").replace(">","&gt;")
    sev_map = {r["severity"]: r["n"] for r in alerts}
    crit = sev_map.get("critical", 0)
    high = sev_map.get("high", 0)
    med = sev_map.get("medium", 0)
    week_end = datetime.date.today().isoformat()
    week_start = (datetime.date.today() - datetime.timedelta(days=7)).isoformat()

    lines = [
        f"📊 <b>Weekly tracehost report</b>",
        f"<i>{week_start} → {week_end}</i>",
        "",
        f"<b>Activity:</b> {(totals['c'] or 0):,} records "
        f"({(totals['k'] or 0):,} keys · {(totals['cl'] or 0):,} clipboard)",
        f"<b>Alerts:</b> {crit} critical · {high} high · {med} medium",
        "",
    ]
    if devices:
        lines.append("<b>Top devices by activity:</b>")
        for r in devices:
            lines.append(f"  • <code>{esc(r['machine'])}</code> — {r['n']:,}")
        lines.append("")
    if apps:
        lines.append("<b>Top applications:</b>")
        for r in apps:
            lines.append(f"  • <code>{esc(r['process'])}</code> — {r['n']:,}")
    return "\n".join(lines)


def _send_weekly_report(org_id):
    """Build + send one weekly report for an org. Marks last_sent so the
    scheduler doesn't double-send. Returns (ok, error)."""
    conn = get_db()
    row = conn.execute(
        "SELECT tg_bot_token, tg_chat_id FROM orgs WHERE id=?", (org_id,)).fetchone()
    conn.close()
    if not row or not row["tg_bot_token"] or not row["tg_chat_id"]:
        return False, "Telegram bot not configured"
    report = _build_weekly_report(org_id)
    ok, err = _send_telegram_message(row["tg_bot_token"], row["tg_chat_id"], report)
    if ok:
        conn = get_db()
        conn.execute("UPDATE orgs SET weekly_report_last_sent=? WHERE id=?",
                     (datetime.date.today().isoformat(), org_id))
        conn.commit()
        conn.close()
    return ok, err


def _weekly_report_loop():
    """Background thread: once an hour, check each org and send the weekly
    report if it's Monday UTC and we haven't already sent today."""
    import time as _t
    while True:
        try:
            now = datetime.datetime.utcnow()
            if now.weekday() == 0:  # Monday
                conn = get_db()
                rows = conn.execute(
                    "SELECT id, weekly_report_last_sent FROM orgs WHERE weekly_report=1"
                ).fetchall()
                conn.close()
                today = datetime.date.today().isoformat()
                for r in rows:
                    if r["weekly_report_last_sent"] == today:
                        continue
                    try:
                        _send_weekly_report(r["id"])
                    except Exception as e:
                        print(f"[WeeklyReport] org {r['id']} failed: {e}")
        except Exception as e:
            print(f"[WeeklyReport] loop error: {e}")
        _t.sleep(3600)  # one hour


@app.route("/api/report/send-now", methods=["POST"])
@require_role("admin")
def report_send_now():
    """Admin-triggered: build and send the weekly report immediately."""
    ok, err = _send_weekly_report(current_org_id())
    _audit("weekly_report_manual", "OK" if ok else f"FAIL: {err}")
    if ok:
        return jsonify({"ok": True})
    return jsonify({"ok": False, "error": err}), 502


@app.route("/api/telegram/test", methods=["POST"])
@require_role("admin")
def telegram_test():
    """Send a test message to verify the bot token + chat id work."""
    conn = get_db()
    row = conn.execute(
        "SELECT tg_bot_token, tg_chat_id FROM orgs WHERE id=?",
        (current_org_id(),)).fetchone()
    conn.close()
    if not row or not row["tg_bot_token"] or not row["tg_chat_id"]:
        return jsonify({"ok": False, "error": "Set bot token and chat id first."}), 400
    ok, err = _send_telegram_message(
        row["tg_bot_token"], row["tg_chat_id"],
        "\u2705 <b>tracehost test alert</b>\nIf you see this in your Telegram, the bot is wired up correctly.")
    _audit("telegram_test", "OK" if ok else f"FAIL: {err}")
    if ok:
        return jsonify({"ok": True})
    return jsonify({"ok": False, "error": err}), 502


def _apply_retention_all_orgs():
    """Run retention purge for every org that has a policy set. Called at startup."""
    conn = get_db()
    rows = conn.execute("SELECT id, retention_days FROM orgs WHERE retention_days > 0 AND active=1").fetchall()
    conn.close()
    for r in rows:
        try:
            result = _apply_retention(r["id"], r["retention_days"])
            if result["records"] or result["alerts"]:
                print(f"[Retention] Org #{r['id']}: purged {result['records']} records, {result['alerts']} alerts (retention: {r['retention_days']}d)")
        except Exception:
            pass


# ---------------------------------------------------------------------------
# Device aliases (friendly display names)
# ---------------------------------------------------------------------------
@app.route("/api/device-aliases")
@login_required
def list_device_aliases():
    """Return {machine: {display_name, group}} for every renamed/grouped device."""
    conn = get_db()
    rows = conn.execute(
        "SELECT machine, display_name, group_label FROM device_aliases WHERE org_id=?",
        (current_org_id(),)).fetchall()
    conn.close()
    # Compact shape for back-compat: still return a plain {machine: display_name} map,
    # but include the richer per-device data under a sibling key.
    aliases = {r["machine"]: r["display_name"] for r in rows}
    details = {r["machine"]: {"display_name": r["display_name"], "group": r["group_label"] or ""} for r in rows}
    resp = dict(aliases)
    resp["__details__"] = details
    return jsonify(resp)


@app.route("/api/device-aliases", methods=["PUT"])
@require_role("admin")
def set_device_alias():
    """Set or clear a device's display name and/or its fleet group."""
    data = request.get_json(silent=True) or {}
    machine = (data.get("machine") or "").strip()
    display_name = (data.get("display_name") or "").strip() if "display_name" in data else None
    group_label = (data.get("group") or "").strip() if "group" in data else None
    if not machine:
        return jsonify({"error": "machine is required"}), 400
    if display_name is not None and len(display_name) > 60:
        return jsonify({"error": "display name must be 60 characters or fewer"}), 400
    if group_label is not None and len(group_label) > 40:
        return jsonify({"error": "group label must be 40 characters or fewer"}), 400
    conn = get_db()
    now = datetime.datetime.utcnow().isoformat(timespec="seconds")
    row = conn.execute(
        "SELECT display_name, group_label FROM device_aliases WHERE org_id=? AND machine=?",
        (current_org_id(), machine)).fetchone()
    new_name = display_name if display_name is not None else (row["display_name"] if row else "")
    new_grp = group_label if group_label is not None else (row["group_label"] if row else "")
    # If both ended up empty, delete the row entirely (no state to persist).
    if not new_name and not new_grp:
        conn.execute("DELETE FROM device_aliases WHERE org_id=? AND machine=?", (current_org_id(), machine))
        conn.commit()
        conn.close()
        _audit("device_alias_clear", f"Cleared alias and group for device '{machine}'")
        return jsonify({"machine": machine, "display_name": None, "group": ""})
    conn.execute(
        "INSERT INTO device_aliases (org_id,machine,display_name,group_label,updated_at) VALUES (?,?,?,?,?) "
        "ON CONFLICT(org_id,machine) DO UPDATE SET display_name=excluded.display_name, group_label=excluded.group_label, updated_at=excluded.updated_at",
        (current_org_id(), machine, new_name, new_grp, now))
    conn.commit()
    conn.close()
    changes = []
    if display_name is not None:
        changes.append(f"name='{new_name}'")
    if group_label is not None:
        changes.append(f"group='{new_grp}'")
    _audit("device_alias_set", f"Updated device '{machine}' ({', '.join(changes)})")
    return jsonify({"machine": machine, "display_name": new_name, "group": new_grp})


# ---------------------------------------------------------------------------
# Health check (unauthenticated — for load balancers, Docker, uptime monitors)
# ---------------------------------------------------------------------------
@app.route("/healthz")
def healthz():
    """Liveness + DB connectivity probe. No auth, no sensitive data."""
    try:
        conn = get_db()
        conn.execute("SELECT 1").fetchone()
        conn.close()
        return jsonify({"status": "ok", "db": "ok"})
    except Exception:
        return jsonify({"status": "degraded", "db": "error"}), 503


# ---------------------------------------------------------------------------
# Webhooks  (admin-managed outbound alert delivery)
# ---------------------------------------------------------------------------
def _valid_webhook_url(url):
    return isinstance(url, str) and (url.startswith("http://") or url.startswith("https://")) and len(url) <= 2000


def _webhook_public(row):
    """Serialize a webhook for the dashboard, never exposing the signing secret."""
    d = dict(row)
    d["has_secret"] = bool(d.pop("secret", ""))
    return d


@app.route("/api/webhooks")
@require_role("admin")
def list_webhooks():
    conn = get_db()
    rows = conn.execute(
        "SELECT * FROM webhooks WHERE org_id=? ORDER BY id DESC", (current_org_id(),)).fetchall()
    conn.close()
    return jsonify([_webhook_public(r) for r in rows])


@app.route("/api/webhooks", methods=["POST"])
@require_role("admin")
def create_webhook():
    data = request.get_json(silent=True) or {}
    url = (data.get("url") or "").strip()
    secret = (data.get("secret") or "").strip()
    min_severity = (data.get("min_severity") or "low").strip().lower()
    if not _valid_webhook_url(url):
        return jsonify({"error": "a valid http(s) URL is required"}), 400
    if min_severity not in _SEVERITY_RANK:
        return jsonify({"error": "min_severity must be one of: low, medium, high, critical"}), 400
    now = datetime.datetime.utcnow().isoformat(timespec="seconds")
    conn = get_db()
    cur = conn.execute(
        "INSERT INTO webhooks (org_id,url,secret,enabled,min_severity,created_at) VALUES (?,?,?,1,?,?)",
        (current_org_id(), url, secret, min_severity, now))
    conn.commit()
    wh_id = cur.lastrowid
    conn.close()
    _audit("webhook_create", f"Added webhook to {url} (min severity: {min_severity})")
    return jsonify({"id": wh_id, "url": url, "min_severity": min_severity}), 201


@app.route("/api/webhooks/<int:wh_id>", methods=["PUT"])
@require_role("admin")
def update_webhook(wh_id):
    data = request.get_json(silent=True) or {}
    sets, vals = [], []
    if "url" in data:
        url = (data.get("url") or "").strip()
        if not _valid_webhook_url(url):
            return jsonify({"error": "a valid http(s) URL is required"}), 400
        sets.append("url=?"); vals.append(url)
    if "min_severity" in data:
        ms = (data.get("min_severity") or "").strip().lower()
        if ms not in _SEVERITY_RANK:
            return jsonify({"error": "invalid min_severity"}), 400
        sets.append("min_severity=?"); vals.append(ms)
    if "enabled" in data:
        sets.append("enabled=?"); vals.append(1 if data.get("enabled") else 0)
    if "secret" in data:
        sets.append("secret=?"); vals.append((data.get("secret") or "").strip())
    if not sets:
        return jsonify({"error": "nothing to update"}), 400
    vals.extend([wh_id, current_org_id()])
    conn = get_db()
    cur = conn.execute(f"UPDATE webhooks SET {','.join(sets)} WHERE id=? AND org_id=?", vals)
    conn.commit()
    changed = cur.rowcount
    conn.close()
    if not changed:
        return jsonify({"error": "webhook not found"}), 404
    _audit("webhook_update", f"Updated webhook #{wh_id}")
    return jsonify({"updated": True})


@app.route("/api/webhooks/<int:wh_id>", methods=["DELETE"])
@require_role("admin")
def delete_webhook(wh_id):
    conn = get_db()
    cur = conn.execute("DELETE FROM webhooks WHERE id=? AND org_id=?", (wh_id, current_org_id()))
    conn.commit()
    changed = cur.rowcount
    conn.close()
    if not changed:
        return jsonify({"error": "webhook not found"}), 404
    _audit("webhook_delete", f"Deleted webhook #{wh_id}")
    return jsonify({"deleted": True})


@app.route("/api/webhooks/<int:wh_id>/test", methods=["POST"])
@require_role("admin")
def test_webhook(wh_id):
    """Send a synthetic alert to one webhook so the operator can confirm it works."""
    conn = get_db()
    row = conn.execute(
        "SELECT * FROM webhooks WHERE id=? AND org_id=?", (wh_id, current_org_id())).fetchone()
    conn.close()
    if not row:
        return jsonify({"error": "webhook not found"}), 404
    payload = json.dumps({
        "source": "tracehost",
        "org_id": current_org_id(),
        "delivered_at": datetime.datetime.utcnow().isoformat() + "Z",
        "test": True,
        "alert_count": 1,
        "alerts": [{
            "severity": "low", "category": "test",
            "title": "Test alert from tracehost",
            "detail": "This is a test delivery triggered from the dashboard.",
            "machine": "console", "user": session.get("username", "admin"),
        }],
    }).encode()
    status = _deliver_webhook(row["url"], row["secret"] or "", payload, wh_id)
    _audit("webhook_test", f"Sent test delivery to webhook #{wh_id} (result: {status})")
    return jsonify({"delivered": True, "status": status})


# ---------------------------------------------------------------------------
# API keys  (admin-managed) + read-only SIEM pull endpoints
# ---------------------------------------------------------------------------
def _auth_api_key():
    """Resolve an API key from the request. Returns (org_id, row) or (None, None).
    Accepts 'Authorization: Bearer <key>' or 'X-Api-Key: <key>'."""
    auth = request.headers.get("Authorization", "")
    token = auth[7:].strip() if auth.startswith("Bearer ") else request.headers.get("X-Api-Key", "").strip()
    if not token:
        return None, None
    key_hash = hashlib.sha256(token.encode()).hexdigest()
    conn = get_db()
    row = conn.execute(
        "SELECT * FROM api_keys WHERE key_hash=? AND enabled=1", (key_hash,)).fetchone()
    if row:
        conn.execute("UPDATE api_keys SET last_used_at=? WHERE id=?",
                     (datetime.datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S"), row["id"]))
        conn.commit()
    conn.close()
    return (row["org_id"], row) if row else (None, None)


def require_api_key(f):
    """Decorator: authenticate a request by API key and scope it to that key's org."""
    @wraps(f)
    def decorated(*args, **kwargs):
        org_id, row = _auth_api_key()
        if org_id is None:
            return jsonify({"error": "invalid or missing API key"}), 401
        g.api_org_id = org_id
        g.api_key_row = row
        return f(*args, **kwargs)
    return decorated


@app.route("/api/api-keys")
@require_role("admin")
def list_api_keys():
    conn = get_db()
    rows = conn.execute(
        "SELECT id,org_id,name,prefix,scope,enabled,created_at,last_used_at "
        "FROM api_keys WHERE org_id=? ORDER BY id DESC", (current_org_id(),)).fetchall()
    conn.close()
    return jsonify([dict(r) for r in rows])


@app.route("/api/api-keys", methods=["POST"])
@require_role("admin")
def create_api_key():
    """Create an API key. The full secret is returned ONCE and never stored in clear."""
    data = request.get_json(silent=True) or {}
    name = (data.get("name") or "").strip()
    if not name:
        return jsonify({"error": "a name is required"}), 400
    if len(name) > 80:
        return jsonify({"error": "name must be 80 characters or fewer"}), 400
    full_key = f"thk_{secrets.token_hex(24)}"
    key_hash = hashlib.sha256(full_key.encode()).hexdigest()
    prefix = full_key[:12]
    now = datetime.datetime.utcnow().isoformat(timespec="seconds")
    conn = get_db()
    cur = conn.execute(
        "INSERT INTO api_keys (org_id,name,key_hash,prefix,scope,enabled,created_at) VALUES (?,?,?,?,'read',1,?)",
        (current_org_id(), name, key_hash, prefix, now))
    conn.commit()
    key_id = cur.lastrowid
    conn.close()
    _audit("api_key_create", f"Created API key '{name}' ({prefix}…)")
    # full_key is shown exactly once; after this only the prefix is retrievable
    return jsonify({"id": key_id, "name": name, "key": full_key, "prefix": prefix}), 201


@app.route("/api/api-keys/<int:key_id>/toggle", methods=["POST"])
@require_role("admin")
def toggle_api_key(key_id):
    conn = get_db()
    row = conn.execute(
        "SELECT enabled FROM api_keys WHERE id=? AND org_id=?", (key_id, current_org_id())).fetchone()
    if not row:
        conn.close()
        return jsonify({"error": "API key not found"}), 404
    new_val = 0 if row["enabled"] else 1
    conn.execute("UPDATE api_keys SET enabled=? WHERE id=? AND org_id=?",
                 (new_val, key_id, current_org_id()))
    conn.commit()
    conn.close()
    _audit("api_key_toggle", f"{'Enabled' if new_val else 'Disabled'} API key #{key_id}")
    return jsonify({"enabled": bool(new_val)})


@app.route("/api/api-keys/<int:key_id>", methods=["DELETE"])
@require_role("admin")
def delete_api_key(key_id):
    conn = get_db()
    cur = conn.execute("DELETE FROM api_keys WHERE id=? AND org_id=?", (key_id, current_org_id()))
    conn.commit()
    changed = cur.rowcount
    conn.close()
    if not changed:
        return jsonify({"error": "API key not found"}), 404
    _audit("api_key_delete", f"Revoked API key #{key_id}")
    return jsonify({"deleted": True})


def _siem_pagination():
    """Parse after_id + limit cursor params shared by the SIEM endpoints."""
    try:
        after_id = int(request.args.get("after_id", "0"))
    except (TypeError, ValueError):
        after_id = 0
    try:
        limit = int(request.args.get("limit", "100"))
    except (TypeError, ValueError):
        limit = 100
    return max(after_id, 0), max(1, min(limit, 1000))


@app.route("/api/siem/alerts")
@require_api_key
def siem_alerts():
    """Read-only alert feed for SIEM pull. Cursor via ?after_id, ?limit (max 1000)."""
    after_id, limit = _siem_pagination()
    min_sev = request.args.get("min_severity", "").strip().lower()
    where = ["org_id=?", "id>?"]
    params = [g.api_org_id, after_id]
    if min_sev in _SEVERITY_RANK:
        allowed = [s for s, r in _SEVERITY_RANK.items() if r >= _SEVERITY_RANK[min_sev]]
        where.append("severity IN (%s)" % ",".join("?" * len(allowed)))
        params.extend(allowed)
    conn = get_db()
    rows = conn.execute(
        f"SELECT * FROM alerts WHERE {' AND '.join(where)} ORDER BY id ASC LIMIT ?",
        params + [limit]).fetchall()
    conn.close()
    data = [dict(r) for r in rows]
    return jsonify({
        "count": len(data),
        "next_after_id": data[-1]["id"] if data else after_id,
        "alerts": data,
    })


@app.route("/api/siem/events")
@require_api_key
def siem_events():
    """Read-only event (record) feed for SIEM pull. Cursor via ?after_id, ?limit, ?type."""
    after_id, limit = _siem_pagination()
    rec_type = request.args.get("type", "").strip()
    where = ["org_id=?", "id>?"]
    params = [g.api_org_id, after_id]
    if rec_type:
        where.append("type=?"); params.append(rec_type)
    conn = get_db()
    rows = conn.execute(
        f"SELECT id,org_id,type,machine,user,window_title,process,text,ts_start,ts_end,received_at "
        f"FROM records WHERE {' AND '.join(where)} ORDER BY id ASC LIMIT ?",
        params + [limit]).fetchall()
    conn.close()
    data = [dict(r) for r in rows]
    return jsonify({
        "count": len(data),
        "next_after_id": data[-1]["id"] if data else after_id,
        "events": data,
    })


@app.route("/")
@login_required
def index():
    return render_template("dashboard.html")


@app.route("/api/machines")
@login_required
def api_machines():
    conn = get_db()
    rows = conn.execute(
        "SELECT DISTINCT machine, user FROM records WHERE org_id=? ORDER BY machine, user",
        (current_org_id(),)).fetchall()
    conn.close()
    return jsonify([{"machine": r["machine"], "user": r["user"]} for r in rows])


@app.route("/api/stats")
@login_required
def api_stats():
    conn = get_db()
    oid = current_org_id()
    total = conn.execute("SELECT COUNT(*) c FROM records WHERE type='keys' AND org_id=?", (oid,)).fetchone()["c"]
    clips = conn.execute("SELECT COUNT(*) c FROM records WHERE type='clipboard' AND org_id=?", (oid,)).fetchone()["c"]
    machines = conn.execute("SELECT COUNT(DISTINCT machine) c FROM records WHERE org_id=?", (oid,)).fetchone()["c"]
    last = conn.execute("SELECT MAX(ts_end) m FROM records WHERE (type='keys' OR type='clipboard') AND org_id=?", (oid,)).fetchone()["m"]
    conn.close()
    return jsonify({"entries": total, "clipboard": clips,
                    "machines": machines, "last_seen": last})


@app.route("/api/recent-events")
@login_required
def api_recent_events():
    """
    Latest activity across every machine for the live event feed. Returns the
    newest N records newer than `since` (default: last 10 minutes). Short
    payloads only — enough for a "who just did what" strip, not for review.
    """
    limit = min(int(request.args.get("limit", 15)), 100)
    minutes = min(int(request.args.get("minutes", 10)), 1440)
    cutoff = (datetime.datetime.utcnow() - datetime.timedelta(minutes=minutes)).isoformat(timespec="seconds")
    conn = get_db()
    rows = conn.execute(
        """SELECT id, type, machine, user, window_title, process, text, ts_end
           FROM records
           WHERE type IN ('keys','clipboard')
             AND ts_end >= ?
             AND text IS NOT NULL AND text != ''
             AND org_id = ?
           ORDER BY ts_end DESC, id DESC
           LIMIT ?""",
        (cutoff, current_org_id(), limit),
    ).fetchall()
    conn.close()
    events = []
    for r in rows:
        txt = (r["text"] or "").strip()
        if len(txt) > 120:
            txt = txt[:117] + "..."
        events.append({
            "id": r["id"],
            "type": r["type"],
            "machine": r["machine"],
            "user": r["user"],
            "process": r["process"],
            "window_title": r["window_title"],
            "preview": txt,
            "ts": r["ts_end"],
        })
    return jsonify({"events": events, "window_minutes": minutes})


def _build_filters(args, default_types="keys,clipboard"):
    """Shared WHERE-clause builder for records / analytics / export."""
    machine = args.get("machine", "")
    user    = args.get("user", "")
    process = args.get("process", "")
    search  = args.get("q", "")
    since   = args.get("since", "")
    until   = args.get("until", "")
    types   = args.get("types", default_types)
    type_list = [t.strip() for t in types.split(",") if t.strip()]
    where, params = ["org_id = ?"], [current_org_id()]
    if type_list:
        placeholders = ",".join("?" for _ in type_list)
        where.append(f"type IN ({placeholders})")
        params.extend(type_list)
    if machine:
        where.append("machine = ?"); params.append(machine)
    if user:
        where.append("user = ?"); params.append(user)
    if process:
        where.append("process LIKE ?"); params.append(f"%{process}%")
    if search:
        where.append("(text LIKE ? OR window_title LIKE ?)")
        params += [f"%{search}%", f"%{search}%"]
    if since:
        where.append("ts_end >= ?"); params.append(since)
    if until:
        where.append("ts_end <= ?"); params.append(until)
    clause = " AND ".join(where)
    return clause, params


@app.route("/api/analytics")
@login_required
def api_analytics():
    """
    Aggregated metrics for the dashboard charts. Honours the same filters as
    /api/records (machine, user, process, q, since, until, types), so the
    visualizations always reflect the current view.

    Returns:
      daily        [{date, keys, clips}]   last 14 calendar days (oldest->newest)
      hour_of_day  [24] total activity count per hour-of-day (0..23)
      dow          [7]  activity count per weekday (Mon..Sun)
      top_apps     [{app, count}]          busiest applications (max 8)
      machines     [{machine, count}]      volume per machine
      today        int   activity records dated today
      yesterday    int   activity records dated yesterday
      trend_pct    float today vs yesterday (null when yesterday is 0)
      avg_len      float mean characters per keystroke record
    """
    clause, params = _build_filters(request.args)
    conn = get_db()

    def q(sql, extra=()):
        return conn.execute(sql, params + list(extra)).fetchall()

    # last 14 days
    daily_rows = q(
        f"""SELECT substr(ts_end,1,10) AS d,
                   SUM(CASE WHEN type='keys' THEN 1 ELSE 0 END)      AS keys,
                   SUM(CASE WHEN type='clipboard' THEN 1 ELSE 0 END) AS clips
            FROM records WHERE {clause} AND ts_end IS NOT NULL AND ts_end != ''
            GROUP BY d ORDER BY d DESC LIMIT 14""")
    daily_map = {r["d"]: {"keys": r["keys"] or 0, "clips": r["clips"] or 0} for r in daily_rows}
    today = datetime.date.today()
    daily = []
    for i in range(13, -1, -1):
        d = (today - datetime.timedelta(days=i)).isoformat()
        cell = daily_map.get(d, {"keys": 0, "clips": 0})
        daily.append({"date": d, "keys": cell["keys"], "clips": cell["clips"]})

    # hour of day (24 buckets)
    hod = [0] * 24
    for r in q(f"SELECT substr(ts_end,12,2) AS hh, COUNT(*) c FROM records "
               f"WHERE {clause} GROUP BY hh"):
        try:
            hod[int(r["hh"])] = r["c"]
        except (TypeError, ValueError):
            pass

    # day of week (Mon=0 .. Sun=6)
    dow = [0] * 7
    for r in daily_rows:
        try:
            wd = datetime.date.fromisoformat(r["d"]).weekday()
            dow[wd] += (r["keys"] or 0) + (r["clips"] or 0)
        except (TypeError, ValueError):
            pass

    top_apps = [{"app": (r["process"] or "unknown"), "count": r["c"]}
                for r in q(f"SELECT process, COUNT(*) c FROM records WHERE {clause} "
                           f"GROUP BY process ORDER BY c DESC LIMIT 8")]

    machines = [{"machine": r["machine"], "count": r["c"]}
                for r in q(f"SELECT machine, COUNT(*) c FROM records WHERE {clause} "
                           f"AND machine IS NOT NULL AND machine != '' "
                           f"GROUP BY machine ORDER BY c DESC LIMIT 12")]

    t_str, y_str = today.isoformat(), (today - datetime.timedelta(days=1)).isoformat()
    today_n = daily_map.get(t_str, {})
    yday_n  = daily_map.get(y_str, {})
    today_c = (today_n.get("keys", 0) + today_n.get("clips", 0))
    yday_c  = (yday_n.get("keys", 0) + yday_n.get("clips", 0))
    trend = round((today_c - yday_c) / yday_c * 100, 1) if yday_c else None

    avg_row = q(f"SELECT AVG(LENGTH(text)) a FROM records WHERE {clause} AND type='keys'")
    avg_len = round(avg_row[0]["a"], 1) if avg_row and avg_row[0]["a"] else 0

    conn.close()
    return jsonify({
        "daily": daily, "hour_of_day": hod, "dow": dow,
        "top_apps": top_apps, "machines": machines,
        "today": today_c, "yesterday": yday_c, "trend_pct": trend,
        "avg_len": avg_len,
    })


@app.route("/api/timeline")
@login_required
def api_timeline():
    """Per-device activity timeline grouped by hour.
    Query params: machine (required), date (YYYY-MM-DD, default today).
    Returns hourly buckets with top apps and event counts."""
    machine = request.args.get("machine", "")
    date_str = request.args.get("date", datetime.date.today().isoformat())
    if not machine:
        return jsonify({"error": "machine parameter required"}), 400

    conn = get_db()
    rows = conn.execute(
        "SELECT substr(ts_end,12,2) AS hh, process, type, COUNT(*) AS c "
        "FROM records WHERE machine=? AND substr(ts_end,1,10)=? AND org_id=? "
        "GROUP BY hh, process, type ORDER BY hh, c DESC",
        (machine, date_str, current_org_id())).fetchall()
    conn.close()

    buckets = {}
    for r in rows:
        hh = r["hh"] or "00"
        if hh not in buckets:
            buckets[hh] = {"hour": int(hh), "total": 0, "keys": 0, "clips": 0, "apps": {}}
        b = buckets[hh]
        b["total"] += r["c"]
        if r["type"] == "keys":
            b["keys"] += r["c"]
        else:
            b["clips"] += r["c"]
        app = r["process"] or "unknown"
        b["apps"][app] = b["apps"].get(app, 0) + r["c"]

    timeline = []
    for h in range(24):
        hh = f"{h:02d}"
        if hh in buckets:
            b = buckets[hh]
            top = sorted(b["apps"].items(), key=lambda x: -x[1])[:5]
            timeline.append({
                "hour": h, "label": f"{h:02d}:00",
                "total": b["total"], "keys": b["keys"], "clips": b["clips"],
                "apps": [{"name": a, "count": c} for a, c in top]
            })
        else:
            timeline.append({"hour": h, "label": f"{h:02d}:00",
                             "total": 0, "keys": 0, "clips": 0, "apps": []})

    return jsonify({"machine": machine, "date": date_str, "timeline": timeline})


@app.route("/api/app-usage")
@login_required
def api_app_usage():
    """App usage breakdown: total time-span and event counts per application.
    Query params: machine, user, days (default 7)."""
    days = min(int(request.args.get("days", "7")), 90)
    since = (datetime.date.today() - datetime.timedelta(days=days)).isoformat()
    machine = request.args.get("machine", "")
    user = request.args.get("user", "")

    clauses = ["substr(ts_end,1,10) >= ?", "org_id = ?"]
    params = [since, current_org_id()]
    if machine:
        clauses.append("machine = ?")
        params.append(machine)
    if user:
        clauses.append("user = ?")
        params.append(user)
    where = " AND ".join(clauses)

    conn = get_db()
    rows = conn.execute(
        f"SELECT process, window_title, type, "
        f"  COUNT(*) AS events, "
        f"  MIN(ts_start) AS first_seen, MAX(ts_end) AS last_seen "
        f"FROM records WHERE {where} "
        f"GROUP BY process, type ORDER BY events DESC LIMIT 30",
        params).fetchall()

    daily = conn.execute(
        f"SELECT substr(ts_end,1,10) AS d, process, COUNT(*) AS c "
        f"FROM records WHERE {where} "
        f"GROUP BY d, process ORDER BY d, c DESC",
        params).fetchall()
    conn.close()

    apps = {}
    for r in rows:
        app = r["process"] or "unknown"
        if app not in apps:
            apps[app] = {"name": app, "keys": 0, "clips": 0,
                         "first_seen": r["first_seen"], "last_seen": r["last_seen"]}
        entry = apps[app]
        if r["type"] == "keys":
            entry["keys"] += r["events"]
        else:
            entry["clips"] += r["events"]
        if r["first_seen"] and (not entry["first_seen"] or r["first_seen"] < entry["first_seen"]):
            entry["first_seen"] = r["first_seen"]
        if r["last_seen"] and (not entry["last_seen"] or r["last_seen"] > entry["last_seen"]):
            entry["last_seen"] = r["last_seen"]

    daily_map = {}
    for r in daily:
        d = r["d"]
        if d not in daily_map:
            daily_map[d] = []
        daily_map[d].append({"app": r["process"] or "unknown", "count": r["c"]})

    result = sorted(apps.values(), key=lambda x: -(x["keys"] + x["clips"]))
    return jsonify({"days": days, "since": since,
                    "apps": result, "daily": daily_map})


# Status thresholds (seconds): online if seen within ONLINE, idle within IDLE,
# otherwise offline. Agents send a heartbeat ~every 30s, so 90s/600s is safe.
ONLINE_SECS = int(os.environ.get("KL_ONLINE_SECS", "90"))
IDLE_SECS   = int(os.environ.get("KL_IDLE_SECS", "600"))


def _parse_ts(s):
    """Best-effort parse of the agent's ISO timestamps."""
    if not s:
        return None
    s = s.replace(" ", "T")
    for cut in (s, s.split(".")[0]):
        try:
            return datetime.datetime.fromisoformat(cut)
        except Exception:
            continue
    return None


@app.route("/api/agents")
@login_required
def api_agents():
    """
    Per-machine connection status for the demo dashboard. Uses the most recent
    record of ANY type (including heartbeats) as 'last seen', so a machine with
    the agent running but no typing still shows as online.
    """
    conn = get_db()
    rows = conn.execute(
        """SELECT machine,
                  MAX(ts_end) AS last_seen,
                  MAX(CASE WHEN type IN ('keys','clipboard') THEN ts_end END) AS last_activity,
                  SUM(CASE WHEN type='keys' THEN 1 ELSE 0 END)      AS keys,
                  SUM(CASE WHEN type='clipboard' THEN 1 ELSE 0 END) AS clips
           FROM records
           WHERE machine IS NOT NULL AND machine != '' AND org_id = ?
           GROUP BY machine
           ORDER BY machine""",
        (current_org_id(),)
    ).fetchall()
    conn.close()

    now = datetime.datetime.utcnow()
    out = []
    counts = {"online": 0, "idle": 0, "offline": 0}
    for r in rows:
        ts = _parse_ts(r["last_seen"])
        age = (now - ts).total_seconds() if ts else None
        if age is None or age > IDLE_SECS:
            status = "offline"
        elif age <= ONLINE_SECS:
            status = "online"
        else:
            status = "idle"
        counts[status] += 1
        out.append({
            "machine": r["machine"],
            "status": status,
            "last_seen": r["last_seen"],
            "last_activity": r["last_activity"],
            "age_secs": int(age) if age is not None else None,
            "keys": r["keys"] or 0,
            "clips": r["clips"] or 0,
        })
    return jsonify({"agents": out, "counts": counts,
                    "online_secs": ONLINE_SECS, "idle_secs": IDLE_SECS})


@app.route("/api/records")
@login_required
def api_records():
    machine = request.args.get("machine", "")
    user    = request.args.get("user", "")
    process = request.args.get("process", "")
    search  = request.args.get("q", "")
    since   = request.args.get("since", "")
    until   = request.args.get("until", "")
    limit   = min(int(request.args.get("limit", "200")), 2000)
    offset  = int(request.args.get("offset", "0"))

    types = request.args.get("types", "keys,clipboard")
    type_list = [t.strip() for t in types.split(",") if t.strip()]
    placeholders = ",".join("?" for _ in type_list)
    where, params = [f"type IN ({placeholders})", "org_id = ?"], list(type_list) + [current_org_id()]
    if machine:
        where.append("machine = ?"); params.append(machine)
    if user:
        where.append("user = ?"); params.append(user)
    if process:
        where.append("process LIKE ?"); params.append(f"%{process}%")
    if search:
        where.append("(text LIKE ? OR window_title LIKE ?)")
        params += [f"%{search}%", f"%{search}%"]
    if since:
        where.append("ts_end >= ?"); params.append(since)
    if until:
        where.append("ts_end <= ?"); params.append(until)

    sql = ("SELECT id, type, machine, user, window_title, process, text, ts_start, ts_end "
           "FROM records WHERE " + " AND ".join(where) +
           " ORDER BY ts_end DESC LIMIT ? OFFSET ?")
    params += [limit, offset]

    conn = get_db()
    rows = conn.execute(sql, params).fetchall()
    conn.close()
    # Merge consecutive records from same machine+process+window within 30s
    merged = _merge_records([dict(r) for r in rows])
    return jsonify(merged)


def _merge_records(records, gap_secs=30):
    """Merge consecutive records from the same machine, process and window
    that are close together in time. This fixes the agent's buffer flushing
    splitting single typing sessions into many tiny records."""
    if not records:
        return records
    merged = []
    current = None
    for r in records:
        if current is None:
            current = dict(r)
            continue
        # Check if this record should merge with current
        same_ctx = (
            r.get("machine") == current.get("machine") and
            r.get("process") == current.get("process") and
            r.get("window_title") == current.get("window_title") and
            r.get("type") == current.get("type") and
            r.get("user") == current.get("user")
        )
        if same_ctx:
            # Check time gap (records come newest-first)
            t_cur = _parse_ts(current.get("ts_end"))
            t_rec = _parse_ts(r.get("ts_end"))
            if t_cur and t_rec:
                gap = abs((t_cur - t_rec).total_seconds())
                if gap <= gap_secs:
                    # Merge: older record's text goes first
                    old_text = r.get("text") or ""
                    cur_text = current.get("text") or ""
                    current["text"] = old_text + cur_text
                    # Keep the earliest ts_start and latest ts_end
                    current["ts_start"] = r.get("ts_start") or current.get("ts_start")
                    # ts_end stays as current (newest)
                    current["id"] = current.get("id")  # keep newest id
                    continue
        # Different context or too far apart — flush current, start new
        merged.append(current)
        current = dict(r)
    if current:
        merged.append(current)
    return merged


@app.route("/api/export")
@login_required
def export_csv():
    machine = request.args.get("machine", "")
    user = request.args.get("user", "")
    process = request.args.get("process", "")
    search = request.args.get("q", "")
    since = request.args.get("since", "")
    until = request.args.get("until", "")
    types = request.args.get("types", "keys,clipboard")

    type_list = [t.strip() for t in types.split(",") if t.strip()]
    where, params = ["org_id = ?"], [current_org_id()]
    if type_list:
        placeholders = ",".join("?" for _ in type_list)
        where.append(f"type IN ({placeholders})")
        params.extend(type_list)
    if machine:
        where.append("machine = ?"); params.append(machine)
    if user:
        where.append("user = ?"); params.append(user)
    if process:
        where.append("process LIKE ?"); params.append(f"%{process}%")
    if search:
        where.append("(text LIKE ? OR window_title LIKE ?)")
        params += [f"%{search}%", f"%{search}%"]
    if since:
        where.append("ts_end >= ?"); params.append(since)
    if until:
        where.append("ts_end <= ?"); params.append(until)

    clause = " AND ".join(where) if where else "1=1"
    sql = (f"SELECT type, machine, user, window_title, process, text, ts_start, ts_end "
           f"FROM records WHERE {clause} ORDER BY ts_end DESC LIMIT 10000")

    conn = get_db()
    rows = conn.execute(sql, params).fetchall()
    conn.close()

    clean_rows = _prepare_export(rows)

    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(["Time", "Device", "User", "Application", "Window", "Captured Text", "Sensitivity"])
    for r in clean_rows:
        app_name = (r["process"] or "").replace(".exe", "")
        cleaned = _clean_text(r["text"])
        sens = _sensitivity(r["text"], r["window_title"])
        writer.writerow([r["ts_end"], r["machine"], r["user"], app_name,
                         r["window_title"], cleaned, sens])

    _audit("export_csv", f"Exported {len(clean_rows)} records as CSV")
    resp = Response(buf.getvalue(), mimetype="text/csv")
    resp.headers["Content-Disposition"] = f"attachment; filename=Sentinel_Export_{datetime.datetime.utcnow().strftime('%Y%m%d_%H%M%S')}.csv"
    return resp


# ---------------------------------------------------------------------------
# Noise filter — matches the dashboard's client-side filter
# ---------------------------------------------------------------------------
_NOISE_RE = re.compile(
    r'^\s*(\[(ALT_L|ALT_R|CTRL_L|CTRL_R|SHIFT|SHIFT_L|SHIFT_R|WIN|WIN_L|WIN_R|'
    r'CAPS_LOCK|TAB|ESCAPE|F\d{1,2}|UP|DOWN|LEFT|RIGHT|HOME|END|PAGE_UP|PAGE_DOWN|'
    r'INSERT|DELETE|DEL|NUM_LOCK|SCROLL_LOCK|PRINT_SCREEN|PAUSE|MENU)\]\s*)+$',
    re.IGNORECASE
)

def _is_noise(row):
    """Return True if a record is noise (modifier-only, empty, banner, etc.)."""
    rtype = row["type"] or ""
    if rtype in ("banner", "heartbeat"):
        return True
    text = (row["text"] or "").strip()
    if not text:
        return True
    if _NOISE_RE.match(text):
        return True
    clean = text.strip()
    if clean in ("[ENTER]", "[BACKSPACE]", "[SPACE]", "\u21b5"):
        return True
    # After stripping all special key tokens, if nothing meaningful remains
    stripped2 = re.sub(r'\[[A-Z_]+\]', '', clean).replace('\u21b5', '').strip()
    if len(stripped2) < 2:
        return True  # single char or empty after cleaning
    # Final check: if _clean_text produces empty or very short output, it's noise
    cleaned = _clean_text(text)
    if len(cleaned) < 2:
        return True
    return False


def _clean_text(text):
    """Convert raw captured text with key tokens into clean, readable text.
    Handles: Shift (capitalize next letter), Backspace (delete prev char),
    Caps Lock (toggle), Tab (→ tab char), Enter (→ newline), and strips
    all modifier-only tokens (Alt, Ctrl, Win, etc.)."""
    if not text:
        return ""
    # Tokenize: split into key tokens and literal characters
    parts = re.split(r'(\[[A-Z_]+\]|\u21b5)', text)
    result = []
    shift_next = False
    caps_on = False
    for part in parts:
        if not part:
            continue
        # Newline tokens
        if part in ("[ENTER]", "\u21b5"):
            result.append("\n")
            shift_next = False
            continue
        # Backspace: remove last character
        if part in ("[BACKSPACE]", "[DEL]"):
            if result:
                result.pop()
            continue
        # Tab
        if part == "[TAB]":
            result.append("\t")
            shift_next = False
            continue
        # Space
        if part == "[SPACE]":
            result.append(" ")
            shift_next = False
            continue
        # Shift: capitalize the next typed character
        if part in ("[SHIFT]", "[SHIFT_L]", "[SHIFT_R]"):
            shift_next = True
            continue
        # Caps Lock: toggle
        if part == "[CAPS_LOCK]":
            caps_on = not caps_on
            continue
        # Strip modifier-only keys silently
        if re.match(r'^\[(ALT_L|ALT_R|CTRL_L|CTRL_R|WIN|WIN_L|WIN_R|NUM_LOCK|SCROLL_LOCK|PRINT_SCREEN|PAUSE|MENU|ESCAPE|INSERT|HOME|END|PAGE_UP|PAGE_DOWN|UP|DOWN|LEFT|RIGHT|F[0-9]{1,2})\]$', part):
            continue
        # Any other [KEY] token — strip it
        if re.match(r'^\[[A-Z_]+\]$', part):
            continue
        # Literal text
        for ch in part:
            if shift_next:
                result.append(ch.upper())
                shift_next = False
            elif caps_on and ch.isalpha():
                result.append(ch.upper())
            else:
                result.append(ch)
    # Join and clean up whitespace
    out = "".join(result)
    out = re.sub(r'[ \t]+', ' ', out).strip()
    # Collapse multiple blank lines
    out = re.sub(r'\n{3,}', '\n\n', out)
    return out


def _prepare_export(rows):
    """Filter noise, merge consecutive records, and return clean rows for export."""
    clean = [dict(r) for r in rows if not _is_noise(r)]
    return _merge_records(clean, gap_secs=30)


def _safe_str(text):
    """Remove illegal XML/Excel characters from a string."""
    if not text:
        return ""
    # Remove control characters except tab, newline, carriage return
    return re.sub(r'[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f]', '', str(text))


_CRED_RE = re.compile(
    r'(password|passwd|pwd|pass|token|bearer|jwt|api[_\-]?key|secret[_\-]?key|'
    r'access[_\-]?key|credential|cred|admin|root|sudo|ssh|private[_\-]?key)',
    re.IGNORECASE
)

def _sensitivity(text, window_title):
    """Detect sensitivity level: 'credential', 'url', 'email', or ''."""
    combined = (text or '') + ' ' + (window_title or '')
    if _CRED_RE.search(combined):
        return "⚠ CREDENTIAL"
    if re.search(r'https?://', combined, re.IGNORECASE):
        return "URL"
    if re.search(r'[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z]{2,}', combined, re.IGNORECASE):
        return "EMAIL"
    return ""


# ---------------------------------------------------------------------------
# Professional Excel export
# ---------------------------------------------------------------------------
@app.route("/api/export-xlsx")
@login_required
def export_xlsx():
    if not HAS_OPENPYXL:
        return jsonify({"error": "openpyxl not installed. Run: pip install openpyxl"}), 500

    clause, params = _build_filters(request.args)
    conn = get_db()
    rows = conn.execute(
        f"SELECT type, machine, user, window_title, process, text, ts_start, ts_end "
        f"FROM records WHERE {clause} ORDER BY ts_end DESC LIMIT 10000", params
    ).fetchall()
    conn.close()

    clean_rows = _prepare_export(rows)

    wb = openpyxl.Workbook()

    # --- SUMMARY sheet ---
    ws_sum = wb.active
    ws_sum.title = "Summary"
    ws_sum.sheet_properties.tabColor = "4F46E5"

    hdr_font = Font(name="Calibri", size=18, bold=True, color="1E293B")
    sub_font = Font(name="Calibri", size=11, color="64748B")
    label_font = Font(name="Calibri", size=11, bold=True, color="334155")
    val_font = Font(name="Calibri", size=11, color="0F172A")
    cred_fill = PatternFill(start_color="FDE8E8", end_color="FDE8E8", fill_type="solid")
    cred_font = Font(name="Calibri", size=11, bold=True, color="DC2626")

    ws_sum.column_dimensions['A'].width = 28
    ws_sum.column_dimensions['B'].width = 40
    ws_sum.merge_cells('A1:B1')
    ws_sum['A1'] = "Sentinel — Activity Report"
    ws_sum['A1'].font = hdr_font
    ws_sum['A3'] = "Generated"
    ws_sum['A3'].font = label_font
    ws_sum['B3'] = datetime.datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S")
    ws_sum['B3'].font = val_font
    ws_sum['A4'] = "Institution"
    ws_sum['A4'].font = label_font
    ws_sum['B4'] = "tracehost"
    ws_sum['B4'].font = val_font
    ws_sum['A5'] = "Classification"
    ws_sum['A5'].font = label_font
    ws_sum['B5'] = "Authorized Lab Monitoring"
    ws_sum['B5'].font = val_font

    machines = sorted(set(r["machine"] for r in clean_rows if r["machine"]))
    users = sorted(set(r["user"] for r in clean_rows if r["user"]))
    keys_count = sum(1 for r in clean_rows if r["type"] == "keys")
    clip_count = sum(1 for r in clean_rows if r["type"] == "clipboard")
    cred_count = sum(1 for r in clean_rows if _sensitivity(r["text"], r["window_title"]) == "⚠ CREDENTIAL")

    ws_sum['A7'] = "Total Records (cleaned)"
    ws_sum['A7'].font = label_font
    ws_sum['B7'] = len(clean_rows)
    ws_sum['B7'].font = val_font
    ws_sum['A8'] = "Keystrokes"
    ws_sum['A8'].font = label_font
    ws_sum['B8'] = keys_count
    ws_sum['B8'].font = val_font
    ws_sum['A9'] = "Clipboard Captures"
    ws_sum['A9'].font = label_font
    ws_sum['B9'] = clip_count
    ws_sum['B9'].font = val_font
    ws_sum['A10'] = "Credentials Detected"
    ws_sum['A10'].font = label_font
    ws_sum['B10'] = cred_count
    ws_sum['B10'].font = cred_font if cred_count else val_font
    if cred_count:
        ws_sum['B10'].fill = cred_fill
    ws_sum['A11'] = "Devices"
    ws_sum['A11'].font = label_font
    ws_sum['B11'] = ", ".join(machines) if machines else "None"
    ws_sum['B11'].font = val_font
    ws_sum['A12'] = "Users"
    ws_sum['A12'].font = label_font
    ws_sum['B12'] = ", ".join(users) if users else "None"
    ws_sum['B12'].font = val_font

    # --- ALL ACTIVITY sheet ---
    ws_all = wb.create_sheet("All Activity")
    ws_all.sheet_properties.tabColor = "6366F1"
    _write_data_sheet(ws_all, clean_rows)

    # --- CREDENTIALS sheet (only sensitive) ---
    cred_rows = [r for r in clean_rows if _sensitivity(r["text"], r["window_title"]) == "⚠ CREDENTIAL"]
    if cred_rows:
        ws_cred = wb.create_sheet("⚠ Credentials")
        ws_cred.sheet_properties.tabColor = "DC2626"
        _write_data_sheet(ws_cred, cred_rows, highlight=True)

    # --- CLIPBOARD sheet ---
    clip_rows = [r for r in clean_rows if r["type"] == "clipboard"]
    if clip_rows:
        ws_clip = wb.create_sheet("Clipboard")
        ws_clip.sheet_properties.tabColor = "D97706"
        _write_data_sheet(ws_clip, clip_rows)

    # --- Per-device sheets ---
    for machine in machines:
        dev_rows = [r for r in clean_rows if r["machine"] == machine]
        if dev_rows:
            safe_name = machine[:28]  # Excel sheet name limit
            ws_dev = wb.create_sheet(safe_name)
            ws_dev.sheet_properties.tabColor = "0D9488"
            _write_data_sheet(ws_dev, dev_rows)

    buf = io.BytesIO()
    wb.save(buf)
    buf.seek(0)
    _audit("export_xlsx", f"Exported {len(clean_rows)} records as Excel")
    resp = Response(buf.getvalue(), mimetype="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet")
    resp.headers["Content-Disposition"] = f"attachment; filename=Sentinel_Report_{datetime.datetime.utcnow().strftime('%Y%m%d_%H%M%S')}.xlsx"
    return resp


def _write_data_sheet(ws, rows, highlight=False):
    """Write formatted data rows to an Excel worksheet."""
    headers = ["Time", "Device", "User", "Application", "Window", "Captured Text", "Sensitivity"]
    hdr_fill = PatternFill(start_color="1E293B", end_color="1E293B", fill_type="solid")
    hdr_font = Font(name="Calibri", size=10, bold=True, color="FFFFFF")
    cell_font = Font(name="Calibri", size=10, color="1E293B")
    mono_font = Font(name="Consolas", size=10, color="1E293B")
    cred_fill = PatternFill(start_color="FDE8E8", end_color="FDE8E8", fill_type="solid")
    cred_font = Font(name="Consolas", size=10, bold=True, color="DC2626")
    clip_fill = PatternFill(start_color="FEF3D6", end_color="FEF3D6", fill_type="solid")
    thin_border = Border(
        bottom=Side(style='thin', color='E2E8F0')
    )
    wrap = Alignment(wrap_text=True, vertical='top')

    widths = [18, 14, 12, 16, 28, 60, 16]
    for i, w in enumerate(widths):
        ws.column_dimensions[chr(65 + i)].width = w

    for col, header in enumerate(headers, 1):
        c = ws.cell(row=1, column=col, value=header)
        c.font = hdr_font
        c.fill = hdr_fill
        c.alignment = Alignment(vertical='center')

    ws.freeze_panes = "A2"
    ws.auto_filter.ref = f"A1:G{max(len(rows) + 1, 2)}"

    for i, r in enumerate(rows, 2):
        sens = _sensitivity(r["text"], r["window_title"])
        cleaned = _safe_str(_clean_text(r["text"]))
        app_name = _safe_str((r["process"] or "").replace(".exe", ""))

        ws.cell(row=i, column=1, value=_safe_str(r["ts_end"] or "")).font = cell_font
        ws.cell(row=i, column=2, value=_safe_str(r["machine"] or "")).font = cell_font
        ws.cell(row=i, column=3, value=_safe_str(r["user"] or "")).font = cell_font
        ws.cell(row=i, column=4, value=app_name).font = cell_font
        ws.cell(row=i, column=5, value=_safe_str(r["window_title"] or "")).font = cell_font
        ws.cell(row=i, column=5).alignment = wrap

        text_cell = ws.cell(row=i, column=6, value=cleaned)
        text_cell.alignment = wrap

        sens_cell = ws.cell(row=i, column=7, value=sens)
        sens_cell.font = cell_font

        if sens == "⚠ CREDENTIAL":
            text_cell.font = cred_font
            text_cell.fill = cred_fill
            sens_cell.font = Font(name="Calibri", size=10, bold=True, color="DC2626")
            sens_cell.fill = cred_fill
        elif r["type"] == "clipboard":
            text_cell.font = mono_font
            text_cell.fill = clip_fill
        else:
            text_cell.font = mono_font

        for col in range(1, 8):
            ws.cell(row=i, column=col).border = thin_border


# ---------------------------------------------------------------------------
# PDF-ready HTML report
# ---------------------------------------------------------------------------
@app.route("/api/export-pdf")
@login_required
def export_pdf_html():
    """Generate a print-ready HTML report the browser can print to PDF."""
    clause, params = _build_filters(request.args)
    conn = get_db()
    rows = conn.execute(
        f"SELECT type, machine, user, window_title, process, text, ts_start, ts_end "
        f"FROM records WHERE {clause} ORDER BY ts_end DESC LIMIT 5000", params
    ).fetchall()
    conn.close()

    clean_rows = _prepare_export(rows)
    machines = sorted(set(r["machine"] for r in clean_rows if r["machine"]))
    keys_count = sum(1 for r in clean_rows if r["type"] == "keys")
    clip_count = sum(1 for r in clean_rows if r["type"] == "clipboard")
    cred_rows = [r for r in clean_rows if _sensitivity(r["text"], r["window_title"]) == "⚠ CREDENTIAL"]
    now = datetime.datetime.utcnow().strftime("%Y-%m-%d %H:%M")

    def esc_h(s):
        return (s or "").replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")

    # Build HTML report
    html = f"""<!DOCTYPE html>
<html><head><meta charset="utf-8"><title>Sentinel Report — {now}</title>
<style>
@page{{margin:1.5cm;size:A4}}
body{{font-family:Segoe UI,system-ui,sans-serif;font-size:11px;color:#1e293b;line-height:1.5;margin:0;padding:20px}}
h1{{font-size:22px;font-weight:800;color:#1e293b;margin:0 0 4px;letter-spacing:-.02em}}
.sub{{font-size:12px;color:#64748b;margin-bottom:16px}}
.meta-row{{display:flex;gap:24px;margin-bottom:16px;font-size:11px}}
.meta-row .m{{color:#64748b}}.meta-row b{{color:#1e293b}}
.stat-row{{display:flex;gap:12px;margin-bottom:20px}}
.stat{{background:#f8fafc;border:1px solid #e2e8f0;border-radius:8px;padding:10px 16px;text-align:center;flex:1}}
.stat .n{{font-size:22px;font-weight:800;color:#1e293b}}.stat .l{{font-size:9px;text-transform:uppercase;letter-spacing:.08em;color:#64748b;font-weight:700}}
.stat.cred{{background:#fef2f2;border-color:#fecaca}}.stat.cred .n{{color:#dc2626}}
h2{{font-size:14px;font-weight:700;color:#334155;margin:20px 0 8px;padding-bottom:4px;border-bottom:2px solid #e2e8f0}}
table{{width:100%;border-collapse:collapse;font-size:10px;margin-bottom:16px}}
th{{background:#1e293b;color:#fff;padding:7px 8px;text-align:left;font-weight:700;font-size:9px;text-transform:uppercase;letter-spacing:.06em}}
td{{padding:6px 8px;border-bottom:1px solid #e2e8f0;vertical-align:top}}
tr:nth-child(even){{background:#f8fafc}}
.cred-row td{{background:#fef2f2!important}}
.cred-row .captured{{color:#dc2626;font-weight:600}}
.captured{{font-family:Consolas,monospace;font-size:10px;word-break:break-word}}
.clip-row td{{background:#fffbeb!important}}
.badge{{display:inline-block;font-size:8px;font-weight:700;text-transform:uppercase;padding:1px 5px;border-radius:3px;margin-right:4px}}
.badge-cred{{background:#dc2626;color:#fff}}.badge-clip{{background:#d97706;color:#fff}}.badge-url{{background:#0d9488;color:#fff}}
.footer{{margin-top:20px;padding-top:10px;border-top:1px solid #e2e8f0;font-size:9px;color:#94a3b8;text-align:center}}
@media print{{body{{padding:0}}}}
</style></head><body>
<h1>Sentinel — Activity Report</h1>
<div class="sub">tracehost · Authorized Endpoint Monitoring</div>
<div class="meta-row">
  <span><span class="m">Generated:</span> <b>{now}</b></span>
  <span><span class="m">Devices:</span> <b>{', '.join(machines) if machines else 'None'}</b></span>
  <span><span class="m">Period:</span> <b>{clean_rows[-1]['ts_end'][:10] if clean_rows else '—'} to {clean_rows[0]['ts_end'][:10] if clean_rows else '—'}</b></span>
</div>
<div class="stat-row">
  <div class="stat"><div class="n">{len(clean_rows)}</div><div class="l">Total Records</div></div>
  <div class="stat"><div class="n">{keys_count}</div><div class="l">Keystrokes</div></div>
  <div class="stat"><div class="n">{clip_count}</div><div class="l">Clipboard</div></div>
  <div class="stat cred"><div class="n">{len(cred_rows)}</div><div class="l">Credentials</div></div>
</div>"""

    # Credentials section first (most important)
    if cred_rows:
        html += '<h2>⚠ Detected Credentials</h2><table><tr><th>Time</th><th>Device</th><th>User</th><th>App</th><th>Captured Text</th></tr>'
        for r in cred_rows[:100]:
            html += f'<tr class="cred-row"><td>{esc_h(r["ts_end"])}</td><td>{esc_h(r["machine"])}</td><td>{esc_h(r["user"])}</td><td>{esc_h((r["process"] or "").replace(".exe",""))}</td><td class="captured"><span class="badge badge-cred">CRED</span>{esc_h(_clean_text(r["text"]))}</td></tr>'
        html += '</table>'

    # Clipboard section
    clip_rows_data = [r for r in clean_rows if r["type"] == "clipboard"]
    if clip_rows_data:
        html += '<h2>Clipboard Captures</h2><table><tr><th>Time</th><th>Device</th><th>User</th><th>App</th><th>Copied Text</th></tr>'
        for r in clip_rows_data[:200]:
            html += f'<tr class="clip-row"><td>{esc_h(r["ts_end"])}</td><td>{esc_h(r["machine"])}</td><td>{esc_h(r["user"])}</td><td>{esc_h((r["process"] or "").replace(".exe",""))}</td><td class="captured"><span class="badge badge-clip">CLIP</span>{esc_h(_clean_text(r["text"]))}</td></tr>'
        html += '</table>'

    # Full activity log
    html += '<h2>Full Activity Log</h2><table><tr><th>Time</th><th>Device</th><th>User</th><th>App</th><th>Window</th><th>Captured</th><th>Flag</th></tr>'
    for r in clean_rows[:500]:
        sens = _sensitivity(r["text"], r["window_title"])
        cls = ' class="cred-row"' if sens == "⚠ CREDENTIAL" else (' class="clip-row"' if r["type"] == "clipboard" else '')
        badge = ''
        if sens == "⚠ CREDENTIAL":
            badge = '<span class="badge badge-cred">CRED</span>'
        elif r["type"] == "clipboard":
            badge = '<span class="badge badge-clip">CLIP</span>'
        elif "URL" in sens:
            badge = '<span class="badge badge-url">URL</span>'
        html += f'<tr{cls}><td>{esc_h(r["ts_end"])}</td><td>{esc_h(r["machine"])}</td><td>{esc_h(r["user"])}</td><td>{esc_h((r["process"] or "").replace(".exe",""))}</td><td>{esc_h(r["window_title"])}</td><td class="captured">{badge}{esc_h(_clean_text(r["text"]))}</td><td>{esc_h(sens)}</td></tr>'
    html += '</table>'

    html += f'<div class="footer">tracehost · Generated {now} · Authorized Monitoring Use Only</div></body></html>'

    _audit("export_pdf", f"Exported {len(clean_rows)} records as PDF report")
    return Response(html, mimetype="text/html")


@app.route("/api/records", methods=["DELETE"])
@require_role("admin")
def delete_records():
    machine = request.args.get("machine", "")
    conn = get_db()
    if machine:
        deleted = conn.execute("DELETE FROM records WHERE machine = ? AND org_id = ?", (machine, current_org_id())).rowcount
    else:
        deleted = conn.execute("DELETE FROM records WHERE org_id = ?", (current_org_id(),)).rowcount
    conn.commit()
    conn.close()
    target = machine or "all devices"
    _audit("purge", f"Purged {deleted} records from {target}")
    return jsonify({"deleted": deleted}), 200


@app.route("/api/devices", methods=["DELETE"])
@require_role("admin")
def remove_device():
    """Fully remove a device, not just its records.

    Deletes the device's records, alerts and saved display name, and also
    deletes its enrolled agent token(s) so the endpoint cannot ingest again and
    silently reappear. If the agent is still running on that PC with the shared
    ingest token, it must be stopped or uninstalled there as well, since a shared
    token is not tied to one machine and cannot be revoked per device.
    """
    machine = request.args.get("machine", "").strip()
    if not machine:
        return jsonify({"error": "machine name required"}), 400
    oid = current_org_id()
    conn = get_db()
    records = conn.execute("DELETE FROM records WHERE machine=? AND org_id=?", (machine, oid)).rowcount
    alerts = conn.execute("DELETE FROM alerts WHERE machine=? AND org_id=?", (machine, oid)).rowcount
    agents = conn.execute("DELETE FROM agents WHERE machine=? AND org_id=?", (machine, oid)).rowcount
    conn.execute("DELETE FROM device_aliases WHERE machine=? AND org_id=?", (machine, oid))
    conn.commit()
    conn.close()
    _audit("device_remove",
           f"Removed device '{machine}' ({records} records, {alerts} alerts, {agents} agent token(s))")
    return jsonify({"machine": machine, "records": records, "alerts": alerts, "agents": agents}), 200


# ---------------------------------------------------------------------------
# Alerts API
# ---------------------------------------------------------------------------
@app.route("/api/alerts")
@login_required
def api_alerts():
    """Return alerts, newest first."""
    conn = get_db()
    limit = int(request.args.get("limit", 50))
    ack = request.args.get("ack")  # "0" = unacknowledged only
    q = "SELECT * FROM alerts WHERE org_id=?"
    params = [current_org_id()]
    if ack == "0":
        q += " AND acknowledged=0"
    q += " ORDER BY id DESC LIMIT ?"
    params.append(limit)
    rows = conn.execute(q, params).fetchall()
    total_unack = conn.execute("SELECT COUNT(*) c FROM alerts WHERE acknowledged=0 AND org_id=?", (current_org_id(),)).fetchone()["c"]
    # Attach screenshot IDs to any alert that has one (so the UI can show a thumbnail).
    alert_ids = [r["id"] for r in rows]
    ss_map = {}
    if alert_ids:
        placeholders = ",".join("?" for _ in alert_ids)
        ss_rows = conn.execute(
            f"SELECT alert_id, id FROM screenshots WHERE org_id=? AND alert_id IN ({placeholders})",
            [current_org_id()] + alert_ids).fetchall()
        ss_map = {r["alert_id"]: r["id"] for r in ss_rows}
    conn.close()
    out = []
    for r in rows:
        d = dict(r)
        if r["id"] in ss_map:
            d["screenshot_id"] = ss_map[r["id"]]
        out.append(d)
    return jsonify({
        "alerts": out,
        "unacknowledged": total_unack,
    })


@app.route("/api/alerts/<int:alert_id>/ack", methods=["POST"])
@require_role("admin", "analyst")
def ack_alert(alert_id):
    """Acknowledge an alert (scoped to the current org)."""
    conn = get_db()
    conn.execute("UPDATE alerts SET acknowledged=1 WHERE id=? AND org_id=?", (alert_id, current_org_id()))
    conn.commit()
    conn.close()
    # Audit log
    _audit("alert_ack", f"Acknowledged alert #{alert_id}")
    return jsonify({"ok": True})


@app.route("/api/alerts/ack-all", methods=["POST"])
@require_role("admin", "analyst")
def ack_all_alerts():
    """Acknowledge all alerts in the current org."""
    conn = get_db()
    n = conn.execute("UPDATE alerts SET acknowledged=1 WHERE acknowledged=0 AND org_id=?", (current_org_id(),)).rowcount
    conn.commit()
    conn.close()
    _audit("alert_ack_all", f"Acknowledged {n} alerts")
    return jsonify({"acknowledged": n})


@app.route("/api/alerts/stats")
@login_required
def alert_stats():
    """Alert summary stats for the current org."""
    conn = get_db()
    oid = current_org_id()
    total = conn.execute("SELECT COUNT(*) c FROM alerts WHERE org_id=?", (oid,)).fetchone()["c"]
    unack = conn.execute("SELECT COUNT(*) c FROM alerts WHERE acknowledged=0 AND org_id=?", (oid,)).fetchone()["c"]
    crit = conn.execute("SELECT COUNT(*) c FROM alerts WHERE severity='critical' AND acknowledged=0 AND org_id=?", (oid,)).fetchone()["c"]
    high = conn.execute("SELECT COUNT(*) c FROM alerts WHERE severity='high' AND acknowledged=0 AND org_id=?", (oid,)).fetchone()["c"]
    med = conn.execute("SELECT COUNT(*) c FROM alerts WHERE severity='medium' AND acknowledged=0 AND org_id=?", (oid,)).fetchone()["c"]
    # Risk per device — alerts dominate, recent raw activity adds a floor so an
    # active device never shows RISK 0 while it's still generating telemetry.
    devices = {}
    rows = conn.execute(
        "SELECT machine, severity, COUNT(*) c FROM alerts WHERE acknowledged=0 AND org_id=? GROUP BY machine, severity",
        (oid,)).fetchall()
    for r in rows:
        m = r["machine"]
        if m not in devices:
            devices[m] = {"critical": 0, "high": 0, "medium": 0, "low": 0, "score": 0, "activity": 0}
        devices[m][r["severity"]] = r["c"]
    # Hour-window activity volume per machine, counted from all live devices
    cutoff = (datetime.datetime.utcnow() - datetime.timedelta(hours=1)).isoformat(timespec="seconds")
    act_rows = conn.execute(
        """SELECT machine,
                  SUM(CASE WHEN type='keys' THEN 1 ELSE 0 END) k,
                  SUM(CASE WHEN type='clipboard' THEN 1 ELSE 0 END) c
           FROM records
           WHERE machine IS NOT NULL AND machine != '' AND ts_end >= ? AND org_id = ?
           GROUP BY machine""",
        (cutoff, oid),
    ).fetchall()
    for r in act_rows:
        m = r["machine"]
        if m not in devices:
            devices[m] = {"critical": 0, "high": 0, "medium": 0, "low": 0, "score": 0, "activity": 0}
        # bounded contribution: keystrokes are coarse (~1 record per paused line),
        # clipboard is rarer — weight accordingly, cap at 20 pts so alerts dominate
        devices[m]["activity"] = min(20, (r["k"] or 0) // 5 + (r["c"] or 0) * 2)
    for m, d in devices.items():
        d["score"] = min(100, d["critical"] * 30 + d["high"] * 15 + d["medium"] * 5 + d.get("activity", 0))
    conn.close()
    return jsonify({
        "total": total, "unacknowledged": unack,
        "critical": crit, "high": high, "medium": med,
        "device_risk": devices,
    })


# ---------------------------------------------------------------------------
# Audit log
# ---------------------------------------------------------------------------
def _audit(action, detail=""):
    """Log an admin action."""
    try:
        conn = get_db()
        now = datetime.datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S")
        user = session.get("username", "system")
        org_id = session.get("org_id", 1)
        conn.execute("INSERT INTO audit_log (org_id,action,username,detail,ts) VALUES (?,?,?,?,?)",
                     (org_id, action, user, detail, now))
        conn.commit()
        conn.close()
    except Exception:
        pass


@app.route("/api/audit")
@login_required
def api_audit():
    """Return audit log entries for the current org."""
    conn = get_db()
    rows = conn.execute(
        "SELECT * FROM audit_log WHERE org_id=? ORDER BY id DESC LIMIT 100",
        (current_org_id(),)).fetchall()
    conn.close()
    return jsonify([dict(r) for r in rows])


# ---------------------------------------------------------------------------
# Scan existing records (run once at startup to catch up)
# ---------------------------------------------------------------------------
def _scan_existing():
    """Rescan all existing records for threats (clears old alerts first)."""
    conn = get_db()
    # Clear old alerts and rescan everything with current rules
    conn.execute("DELETE FROM alerts")
    conn.commit()
    rows = conn.execute("SELECT * FROM records ORDER BY id").fetchall()
    conn.close()
    scanned = 0
    for r in rows:
        try:
            _process_alerts(dict(r), r["id"], r["org_id"], fire_webhooks=False)
            scanned += 1
        except Exception:
            pass
    if scanned:
        print(f"[SentinelEngine] Scanned {scanned} existing records for threats")


def _cli_create_org(argv):
    """Platform-operator CLI: provision a new tenant with its first admin.
    Usage: python server.py create-org "Acme Corp" acme admin SomePassword123 ["Admin Name"]"""
    if len(argv) < 4:
        print("Usage: python server.py create-org <org-name> <slug> <admin-username> <admin-password> [display-name]")
        sys.exit(1)
    name, slug, username, password = argv[0], argv[1], argv[2], argv[3]
    display_name = argv[4] if len(argv) > 4 else ""
    if len(password) < 8:
        print("Error: admin password must be at least 8 characters")
        sys.exit(1)
    init_db()
    org_id = create_org(name, slug)
    create_org_admin(org_id, username, password, display_name)
    print(f"Created org '{name}' (id={org_id}, slug={slug}) with admin user '{username}'")


if __name__ == "__main__":
    if len(sys.argv) > 1 and sys.argv[1] == "create-org":
        _cli_create_org(sys.argv[2:])
        sys.exit(0)
    init_db()
    _apply_retention_all_orgs()
    _scan_existing()
    print(f"[LabMonitor] dashboard on http://{HOST}:{PORT}  (db: {DB_PATH})")
    print(f"[SentinelEngine] Detection engine active — monitoring for policy violations")
    print(f"[SentinelEngine] Approved Telegram contacts: {', '.join(c for c in APPROVED_CONTACTS if c.startswith('@'))}")
    app.run(host=HOST, port=PORT, threaded=True)
