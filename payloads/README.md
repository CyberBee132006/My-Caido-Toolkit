# Payload library

Hand-written payloads per vulnerability class, for quick proof while testing. For exhaustive
fuzzing, combine these with the big community collections listed in
[../RESOURCES.md](../RESOURCES.md) (SecLists, PayloadsAllTheThings, etc.).

## How to use
- **In Caido:** copy a payload into a parameter in **Replay**, or load a file as a payload set
  in **Automate** (Caido's Intruder-equivalent) to spray every line at one insertion point.
- **With the active workflows:** the workflows carry a focused subset built-in; these files are
  for when you want *more* variants or a specific bypass.
- **Prove every variant:** the goal is coverage. If one payload is filtered, try the encoded /
  polyglot / WAF-bypass variants before concluding the input is safe.

## Index
| Folder | Class | Files |
|---|---|---|
| `xss/` | Cross-Site Scripting | basic, polyglots, waf-bypass, dom-sinks |
| `sqli/` | SQL Injection | auth-bypass, error-based, union, blind |
| `nosqli/` | NoSQL Injection | operators, auth-bypass |
| `ssrf/` | Server-Side Request Forgery | targets, bypasses |
| `lfi-traversal/` | Path traversal / LFI | unix, windows, wrappers |
| `command-injection/` | OS command injection | separators, blind |
| `ssti/` | Template injection | detection, rce-by-engine |
| `open-redirect/` | Open redirect | bypasses |
| `xxe/` | XML External Entity | classic, oob, bypass |
| `crlf/` | CRLF / header injection | payloads |
| `auth-bypass/` | Auth / logic | default-creds, headers |
| `idor/` | Access control | methodology |
| `jwt/` | JWT attacks | techniques |
| `fuzz-wordlists/` | Discovery | params, files, api |

## Safety
Some payloads are destructive if misused (e.g. SQLi that could modify data, command injection).
Use read-only/time-based variants on live targets and only test with authorization.
