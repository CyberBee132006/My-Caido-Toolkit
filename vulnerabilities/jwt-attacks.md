# JWT (JSON Web Token) Attacks

> Forging or tampering with JSON Web Tokens when the server validates them weakly — the fast path to privilege escalation and account takeover.

## What it is
A JWT is `header.payload.signature`, base64url-encoded, carrying claims (user, role, exp). Security rests entirely on the signature check. Weak verification lets an attacker rewrite claims.

## How it works (common flaws)
- **`alg: none`** accepted → strip the signature, forge any claims.
- **Algorithm confusion** (RS256→HS256): sign with the public key as an HMAC secret.
- **Weak HMAC secret** → crack offline (hashcat), then mint tokens.
- **No signature verification** at all; **`kid` injection** (path traversal/SQLi via the key id); **`jku`/`x5u`** pointing at attacker keys; missing `exp`/replay; sensitive data readable in the payload.

## How an attacker thinks
"Is the signature actually checked? Try `alg:none` and a stripped sig. Is it RS256 — can I confuse it to HS256 with the public key? Is the secret weak enough to crack? Can I abuse `kid`/`jku`? What's in the payload I can tamper — `role`, `user_id`?" They decode the token first and read every claim.

## How to prove it (every variant)
- `alg:none` / signature-strip, re-send, check still-authenticated.
- RS256→HS256 confusion with the server's public key.
- Crack HS256 secret (jwt_tool / hashcat) on a captured token.
- `kid`/`jku`/`x5u` manipulation; expired-token replay.

## How to fix it (blue team)
Pin the expected algorithm server-side; reject `none`. Verify the signature with the correct key; never accept client-chosen keys (`jku`/`kid` must be allow-listed). Strong secrets (256-bit). Short `exp`, validate it, support revocation. Don't put secrets in the payload.

## Test it in this toolkit
Active: **JWT alg:none / Signature-Strip Prober** (`jwt-none-prober.js`). Passive: **JWT Exposure Detector**. Payloads: `payloads/jwt/`.

## References
- OWASP: [JSON Web Token](https://cheatsheetseries.owasp.org/cheatsheets/JSON_Web_Token_for_Java_Cheat_Sheet.html)
- PortSwigger: [JWT attacks](https://portswigger.net/web-security/jwt)
