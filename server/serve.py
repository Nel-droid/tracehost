#!/usr/bin/env python3
"""
Production WSGI entry point for tracehost.

Serves the Flask app through waitress (a pure-Python, production-grade WSGI
server that works on both Windows and Linux) instead of Flask's built-in
development server. Run initialization once, then hand the app to waitress.

Usage:
    pip install -r requirements.txt
    python serve.py

Configuration is via environment variables (see .env.example), notably:
    KL_HOST, KL_PORT, KL_THREADS, KL_SECRET_KEY, KL_DB, KL_AUTH_MODE
"""
import os

import threading as _threading

from server import app, init_db, _apply_retention_all_orgs, _scan_existing, _weekly_report_loop, HOST, PORT


def main():
    init_db()
    _apply_retention_all_orgs()
    _scan_existing()
    # Start the weekly-report scheduler in the background. It wakes once an
    # hour, so starting it as a plain daemon thread is enough (no cron needed).
    _threading.Thread(target=_weekly_report_loop, daemon=True, name="weekly-report").start()

    try:
        from waitress import serve
    except ImportError:
        raise SystemExit(
            "waitress is not installed. Install dependencies first:\n"
            "    pip install -r requirements.txt"
        )

    threads = int(os.environ.get("KL_THREADS", "8"))
    print(f"[tracehost] production server (waitress) on http://{HOST}:{PORT}  threads={threads}")
    serve(app, host=HOST, port=PORT, threads=threads)


if __name__ == "__main__":
    main()
