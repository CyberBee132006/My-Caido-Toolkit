# Security Misconfiguration

> **Summary:** The app/stack is insecure not because of a coding bug but because it's set up
> wrong — default creds, verbose errors, exposed admin/debug, missing headers, open cloud
> buckets. **OWASP:** A05 · **CWE-16 / CWE-2**.

## What it is
A broad class: anything that's insecure by configuration rather than by code. It's extremely
common because every layer (OS, web server, framework, cloud, container) has security-relevant
settings that are easy to get wrong or leave at insecure defaults.

## Common instances
- **Default/weak credentials** on admin panels, databases, dashboards (Tomcat, Jenkins, Grafana).
- **Verbose errors / debug mode** in production (stack traces, `DEBUG=True`, `/actuator/*`).
- **Exposed admin/management interfaces** (`/admin`, `/console`, `/actuator`, `/.git`, `/env`).
- **Missing security headers** (CSP, HSTS, X-Content-Type-Options, X-Frame-Options).
- **Directory listing** enabled; backup/source files reachable (`.git`, `.env`, `.bak`).
- **Unneeded features/ports/services** enabled; sample apps left installed.
- **Open cloud storage** (public S3 buckets), permissive CORS, TRACE enabled.

## How an attacker thinks
1. "What's the stack and version?" (banner headers → known CVEs.)
2. "What's exposed that shouldn't be?" (admin, debug, actuator, VCS, backups.)
3. "Any defaults left?" (creds, sample content, keys.)
4. "What do the errors leak?" (paths, versions, logic, secrets.)
5. "Is anything misconfigured into an exploit?" (open bucket, TRACE→XST, permissive CORS.)

## How to find & prove it (every variant)
- **Passive:** *Security Headers Audit*, *Technology Disclosure*, *Error Signature Detector*,
  *Sensitive File Exposure* workflows all surface misconfig automatically.
- **Discovery:** `payloads/fuzz-wordlists/sensitive-files.txt` + feroxbuster/ffuf; **nuclei** has
  thousands of misconfig templates — run it alongside Caido.
- **Prove each:** screenshot the exposed admin/debug page, the leaked `.git/config`, the default
  login working, or the verbose stack trace — with the request that reaches it.

## Impact & escalation
Ranges from information disclosure to full compromise: exposed `.git` → source → secrets; default
Jenkins/Tomcat creds → RCE; open actuator `heapdump` → tokens; public bucket → data breach.

## How to fix it (blue team)
1. **Harden by default**: remove defaults, sample apps, and unused features; change all default
   credentials.
2. **Disable debug/verbose errors** in production; return generic error pages; log details
   server-side.
3. **Lock down management endpoints** (auth + network restriction); keep `.git`/backups out of
   web root.
4. **Set security headers** (CSP, HSTS, nosniff, frame-ancestors, Referrer-Policy).
5. **Automate config checks** in CI (IaC scanning, `trivy`, cloud posture tools like Prowler),
   and keep everything patched.

## References
- OWASP A05: https://owasp.org/Top10/A05_2021-Security_Misconfiguration/
- OWASP Secure Headers Project: https://owasp.org/www-project-secure-headers/
