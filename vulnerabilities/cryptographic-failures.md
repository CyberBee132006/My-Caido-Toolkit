# Cryptographic Failures (Sensitive Data Exposure)

> **Summary:** Sensitive data isn't protected properly — sent/stored in the clear, weakly hashed,
> or leaked in responses/code. **OWASP:** A02 · **CWE-311 / CWE-327 / CWE-798**.

## What it is
Formerly "Sensitive Data Exposure." It covers everything about protecting data in transit and at
rest: missing TLS, weak/again-broken algorithms (MD5, SHA1, DES, ECB), hard-coded secrets, and
sensitive data simply exposed where it shouldn't be.

## Common instances
- **Secrets in client-delivered code** — API keys, tokens, credentials in JS bundles or HTML.
- **No/weak transport security** — HTTP, missing HSTS, mixed content, weak TLS/ciphers.
- **Weak password hashing** — plain, MD5/SHA1, or unsalted; should be bcrypt/scrypt/Argon2.
- **Sensitive data in URLs/logs/Referer** — tokens in query strings get logged and leak.
- **Predictable tokens / weak randomness** — guessable reset tokens, session IDs.
- **PII exposed** in API responses to users who shouldn't see it.

## How an attacker thinks
1. "What secrets are shipped to the browser?" (read every JS file.)
2. "Is anything sent over HTTP or without HSTS?"
3. "Are tokens in URLs?" (they end up in history, logs, Referer.)
4. "How are passwords/tokens generated and stored?" (reset flows, cookie entropy.)
5. "Can I crack or forge anything?" (weak JWT secret, MD5 hashes.)

## How to find & prove it (every variant)
- **Passive:** the *Secrets in Response* workflow flags AWS/Google/Slack keys, JWTs, private keys,
  and generic `api_key=` patterns in responses (including JS bundles).
- **HTTPQL:** the secret-hunting regex queries in `caido/httpql/queries.md`.
- **Prove it:** show the live secret in a response (redacted in the report), demonstrate it's
  valid if safe/authorized, or show the token travelling over HTTP / in a URL. For JWTs, see
  `payloads/jwt/techniques.md` (weak-secret cracking, `alg:none`).

## Impact & escalation
Credential/API-key theft → account/service takeover; session hijacking; mass PII exposure;
decryption of intercepted traffic; and pivoting using leaked cloud keys.

## How to fix it (blue team)
1. **TLS everywhere** + HSTS; disable weak protocols/ciphers; no mixed content.
2. **Never ship secrets to the client**; keep them server-side; rotate anything exposed.
3. **Hash passwords** with bcrypt/scrypt/Argon2 (salted, high cost); **encrypt** sensitive data at
   rest with vetted algorithms (AES-GCM) and managed keys (KMS/Vault).
4. **Keep tokens out of URLs**; use secure, HttpOnly, SameSite cookies.
5. Use **CSPRNGs** for tokens; sign/verify JWTs with strong keys and pinned algorithms.
6. **Secret scanning** in CI (gitleaks/trufflehog) to catch leaks before release.

## References
- OWASP A02: https://owasp.org/Top10/A02_2021-Cryptographic_Failures/
- OWASP Password Storage Cheat Sheet: https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html
