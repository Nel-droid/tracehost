#!/usr/bin/env python3
"""Generate a self-signed TLS certificate for the tracehost server.

Run once before serve_tls.py. Produces cert.pem + key.pem next to this
script. The cert is valid for 10 years and lists the server's LAN IPs and
'localhost' as subject-alternative names, so agents and browsers hitting
the server by either name can verify it.

Usage:
    python gen-cert.py                          # default: all local IPs + localhost
    python gen-cert.py 10.182.0.162             # add/override one IP
    python gen-cert.py tracehost.lab 10.0.0.5   # mix of names and IPs
"""
import datetime
import ipaddress
import os
import socket
import sys

try:
    from cryptography import x509
    from cryptography.x509.oid import NameOID
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
except ImportError:
    raise SystemExit("Missing dependency. Run:  pip install cryptography")

HERE = os.path.dirname(os.path.abspath(__file__))
CERT_PATH = os.path.join(HERE, "cert.pem")
KEY_PATH = os.path.join(HERE, "key.pem")


def local_ips():
    """Best-effort list of this machine's non-loopback IPv4 addresses."""
    out = set()
    try:
        host = socket.gethostname()
        for info in socket.getaddrinfo(host, None, socket.AF_INET):
            ip = info[4][0]
            if not ip.startswith("127."):
                out.add(ip)
    except Exception:
        pass
    return sorted(out)


def main():
    names = sys.argv[1:] or ["localhost"] + local_ips()
    print(f"[gen-cert] issuing for: {', '.join(names)}")

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = issuer = x509.Name([
        x509.NameAttribute(NameOID.COMMON_NAME, u"tracehost"),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, u"tracehost self-signed"),
    ])
    san_entries = []
    for n in names:
        try:
            san_entries.append(x509.IPAddress(ipaddress.ip_address(n)))
        except ValueError:
            san_entries.append(x509.DNSName(n))
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(datetime.datetime.utcnow())
        .not_valid_after(datetime.datetime.utcnow() + datetime.timedelta(days=3650))
        .add_extension(x509.SubjectAlternativeName(san_entries), critical=False)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .sign(key, hashes.SHA256())
    )

    with open(KEY_PATH, "wb") as f:
        f.write(key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.TraditionalOpenSSL,
            serialization.NoEncryption(),
        ))
    with open(CERT_PATH, "wb") as f:
        f.write(cert.public_bytes(serialization.Encoding.PEM))
    print(f"[gen-cert] wrote {CERT_PATH}")
    print(f"[gen-cert] wrote {KEY_PATH}")
    print("[gen-cert] next:  python serve_tls.py")


if __name__ == "__main__":
    main()
