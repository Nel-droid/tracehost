#!/usr/bin/env python3
"""HTTPS entry point for tracehost.

waitress doesn't do TLS natively, so this entry point runs the Flask app via
Python's built-in ssl.SSLContext wrapping. It's fine for the LAN-scale fleets
this tool targets (5-20 PCs, one request per agent every ~15 seconds). For
anything bigger, put a real reverse proxy (Caddy, Nginx) in front of serve.py.

Prerequisite: run python gen-cert.py first to make cert.pem + key.pem.

Usage:
    pip install cryptography
    python gen-cert.py
    python serve_tls.py
"""
import os
import ssl
import threading as _threading

from server import app, init_db, _apply_retention_all_orgs, _scan_existing, _weekly_report_loop, HOST, PORT

HERE = os.path.dirname(os.path.abspath(__file__))
CERT_PATH = os.environ.get("KL_CERT", os.path.join(HERE, "cert.pem"))
KEY_PATH = os.environ.get("KL_KEY", os.path.join(HERE, "key.pem"))


def main():
    if not (os.path.exists(CERT_PATH) and os.path.exists(KEY_PATH)):
        raise SystemExit(
            f"Certificate not found at {CERT_PATH}\n"
            "Run:  python gen-cert.py\n"
            "to generate a self-signed cert for your LAN addresses."
        )
    init_db()
    _apply_retention_all_orgs()
    _scan_existing()
    _threading.Thread(target=_weekly_report_loop, daemon=True, name="weekly-report").start()

    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(CERT_PATH, KEY_PATH)
    # Optional but sensible: disable the oldest protocols.
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2

    print(f"[tracehost] TLS server on https://{HOST}:{PORT}")
    print(f"[tracehost] cert: {CERT_PATH}")
    print("[tracehost] NOTE: self-signed. Agents must set VERIFY=false in agent.conf,")
    print("            OR the cert must be imported to each PC's trusted roots.")
    app.run(host=HOST, port=PORT, ssl_context=ctx, threaded=True, debug=False)


if __name__ == "__main__":
    main()
