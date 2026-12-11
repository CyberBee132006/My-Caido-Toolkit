# How to think like an attacker (overview)

This is the mental model that ties all the explainers together. Pentesting isn't running a
scanner — it's reasoning about **trust**: what the app trusts, and how to violate that trust.

## The one question that finds most bugs
> *"Where does my input go, and what does the server trust about it?"*

Every input (URL param, body field, header, cookie, filename, uploaded file) flows to some
**sink**. The bug class is decided by the sink:

| If input reaches… | …the bug is | Explainer |
|---|---|---|
| HTML output | XSS | [xss](xss.md) |
| A SQL query | SQL injection | [sqli](sqli.md) |
| A NoSQL query | NoSQL injection | (payloads/nosqli) |
| A file path | Path traversal / LFI | [path-traversal](path-traversal.md) |
| A template | SSTI | [ssti](ssti.md) |
| An OS shell | Command injection | [command-injection](command-injection.md) |
| A URL the server fetches | SSRF | [ssrf](ssrf.md) |
| An XML parser | XXE | [xxe](xxe.md) |
| A redirect | Open redirect | [open-redirect](open-redirect.md) |
| Response headers | CRLF / header injection | (payloads/crlf) |
| An object identifier | IDOR / broken access control | [broken-access-control](broken-access-control.md) |
| An auth/role/price decision | Access control / logic flaw | [auth](authentication-failures.md) |

## OWASP Top 10 (2021) → this toolkit
- **A01 Broken Access Control** → [broken-access-control](broken-access-control.md), 403-bypass workflows
- **A02 Cryptographic Failures** → [cryptographic-failures](cryptographic-failures.md), Secrets workflow
- **A03 Injection** → [xss](xss.md), [sqli](sqli.md), [command-injection](command-injection.md), [ssti](ssti.md)
- **A04 Insecure Design** → logic testing in [METHODOLOGY](../METHODOLOGY.md)
- **A05 Security Misconfiguration** → [security-misconfiguration](security-misconfiguration.md), [xxe](xxe.md)
- **A06 Vulnerable Components** → version disclosure workflow + nuclei (see RESOURCES)
- **A07 Auth Failures** → [authentication-failures](authentication-failures.md)
- **A08 Integrity Failures** → JWT/deserialization (payloads/jwt)
- **A09 Logging/Monitoring Failures** → note missing lockout/alerting while testing
- **A10 SSRF** → [ssrf](ssrf.md)

## The loop (from METHODOLOGY.md)
1. **Map** the app through Caido. 2. **Triage** passive Findings. 3. **Prove** with active
workflows + payloads. 4. **Prove every variant** (coverage!). 5. **Chain** for impact. 6.
**Report** with a blue-team fix.

## Why "prove every variant" matters
A single blocked payload doesn't mean the app is safe — it means *that* payload is blocked.
Attackers try encodings, polyglots, and bypasses. So each explainer's "prove it" section lists
the variants, and the payload library gives you the ammunition. Coverage is the job.
