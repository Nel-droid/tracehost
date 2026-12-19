# Security policy

Thanks for taking the time to report a vulnerability.

## Supported versions

Unless this repository is a time-stamped proof-of-concept for a specific CVE,
please only report issues against the **latest commit on `main`/`master`**.

## Reporting a vulnerability

Please report security issues **privately** — do not open a public issue.

- Email: **eldornabijonov.2005@gmail.com**  (subject prefix: `[security]`)
- PGP key available on request.

You can expect:

- An acknowledgement within **72 hours**.
- A triage update within **7 days** with a severity assessment, CVSS vector,
  and a tentative fix window.
- Credit in the advisory once a fix lands, if you'd like it.

## Scope

Reports on the following are always welcome: remote code execution,
authentication/authorisation bypass, injection, SSRF, privilege escalation,
secret exposure, broken crypto, logic bugs that lead to privilege.

Out of scope: theoretical issues without a working PoC, missing hardening
headers on static sites, dependency CVEs with no exploit path, automated
scanner noise.

## Coordinated disclosure

I follow coordinated disclosure through **VulnCheck** and **Turan Security**.
If this repo tracks an issue I reported to a third-party product, the
official CVE record on cve.org is always the source of truth.
