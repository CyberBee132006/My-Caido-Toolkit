# Code Review & Dangerous Sinks

> Finding vulnerabilities by reading the source: trace untrusted input (sources) to dangerous functions (sinks) with no sanitization in between.

## What it is
White-box review is the fastest way to confirm (or rule out) many bugs. The core technique is **source → sink** tracing: where does user input enter, and where does it reach something dangerous?

## How it works
- **Sources**: request params, headers, cookies, body, path, uploaded files, third-party data, DB values (second-order).
- **Sinks by class**:
  - RCE: `eval`, `exec`, `system`, `child_process`, `Runtime.exec`, `pickle.loads`, `unserialize`, template render.
  - SQLi: string-built queries / concatenation into `query()`.
  - XSS: `innerHTML`, `document.write`, `dangerouslySetInnerHTML`, unescaped template output.
  - Path/LFI: `fopen`, `readFile`, `include`, `require` with user input.
  - SSRF: `fetch`/`curl`/`requests` with user-controlled URL.
  - Deserialization, XXE (XML parser with DTD), SSTI (user input in template string).
- Follow the data: is there validation/encoding/parameterization between source and sink? If not → likely bug.

## How an attacker / reviewer thinks
"Grep for the sinks, then walk backwards to see if any reach user input unsanitized. Config matters too — framework autoescape on? XML entity processing on? Secrets in the repo?" Combine grep/semgrep with manual tracing of auth and object-ownership checks.

## How to do it
- Grep dangerous sinks per language; map each to its sources.
- Check auth/authZ on every sensitive route and object access.
- Review config: parsers, serializers, CORS, headers, secrets.
- Use SAST (semgrep/CodeQL) to scale, then verify by hand.

## Blue-team view
Secure defaults (parameterized queries, autoescaping, safe deserialization), mandatory review of security-sensitive diffs, SAST in CI, secret scanning.

## Test it in this toolkit
Companion to the dynamic workflows — confirm a Finding by locating the sink. Checklist: code-review area.

## References
- OWASP: [Secure Code Review](https://cheatsheetseries.owasp.org/cheatsheets/Secure_Code_Review_Cheat_Sheet.html) · [Injection Prevention](https://cheatsheetseries.owasp.org/cheatsheets/Injection_Prevention_Cheat_Sheet.html)
- AppSecExplained: [Code review — Getting started](https://appsecexplained.gitbook.io/appsecexplained/code-review/getting-started) · [Sinks](https://appsecexplained.gitbook.io/appsecexplained/code-review/sinks)
