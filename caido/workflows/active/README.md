# Active workflows

Each `.js` file is a complete Caido **Active** workflow Javascript-node `run()` function.
They are **manually triggered** — you right-click a request and run them to *prove* a bug with
many payload variants. Several send multiple requests and some carry delays (time-based tests).

## Wiring (same for all)
```
Active Start  ->  Javascript (paste the file)  ->  Active End
```
Then **Save + Enable**. To run: **HTTP History / Replay → right-click a request → Run workflow**.

| File | Proves | Technique |
|---|---|---|
| `xss-prober.js` | Reflected XSS | injects canaries, detects un-encoded reflection + context |
| `sqli-prober.js` | SQL injection | error + boolean + time-based |
| `command-injection-prober.js` | OS command injection | time-based (sleep/ping) with baseline |
| `path-traversal-prober.js` | Path traversal / LFI | reads /etc/passwd, win.ini, php filters |
| `ssti-prober.js` | Server-side template injection | math-eval canary ({{1733*1861}}) |
| `open-redirect-prober.js` | Open redirect | evil-host payloads, checks Location/meta |
| `cors-active-test.js` | CORS trust bugs | reflects attacker Origin + credentials |
| `auth-403-bypass.js` | Broken access control | header + path + method bypasses |
| `host-header-injection.js` | Host header injection | reflects poisoned host in body/Location |
| `ssrf-prober.js` | SSRF | metadata/internal URLs + OOB canary |

## Before you run
- **Set your Scope** and only test authorised targets.
- For **blind** bugs (SSRF, command injection), set the `OOB` constant in the script to your
  own [interactsh](https://github.com/projectdiscovery/interactsh) host and watch for callbacks.
- These probers test **query parameters** by default. For POST/JSON bodies, the same
  `sendWithParam` helper can be adapted to `spec.setBody(...)` — see comments in each file.
- A positive result is a **strong signal**, not a guarantee — always confirm manually and
  rule out caching/rate-limiting before reporting.
