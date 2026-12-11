# Rate Limiting & Anti-Automation

> The absence (or bypass) of controls that stop an attacker from repeating a request fast — enabling brute force, credential stuffing, OTP bombing, enumeration and resource abuse.

## What it is
Sensitive actions (login, OTP/2FA, password reset, coupon redemption, API calls, signup) must be throttled per-account and per-IP. When they aren't — or the limit is trivially bypassed — automation wins.

## How it works
No limit → unlimited password / OTP guesses. Weak limits are bypassed by rotating `X-Forwarded-For`, changing casing/padding, adding dummy params, using HTTP/2 multiplexing, or racing requests ([race conditions](race-conditions.md)). OTP/2FA endpoints without lockouts fall to brute force or "OTP bombing".

## How an attacker thinks
"Which endpoints gate something valuable? Is there a 429 or lockout? Can I bypass it with `X-Forwarded-For`/`X-Real-IP` spoofing, different hostnames, or by racing? Is the limit per-IP only (so I rotate IPs) or also per-account?" They always test login, OTP and reset first.

## How to prove it (every variant)
- Fire a burst (10–50) of identical requests; look for 429 / Retry-After / lockout.
- Bypass attempts: spoof `X-Forwarded-For`, rotate casing, add junk params, change method.
- OTP/2FA: how many codes before lockout? Does reset invalidate old codes?

## How to fix it (blue team)
Enforce per-account AND per-IP rate limits with lockouts/backoff on auth flows. CAPTCHA / proof-of-work on abuse-prone endpoints. Don't trust client-controlled IP headers. Monitor and alert on bursts.

## Test it in this toolkit
Active: **Rate-Limit Prober** (`rate-limit-prober.js`). Checklist: auth & API areas.

## References
- OWASP: [Credential Stuffing Prevention](https://cheatsheetseries.owasp.org/cheatsheets/Credential_Stuffing_Prevention_Cheat_Sheet.html) · [Bot Management / Anti-Automation](https://cheatsheetseries.owasp.org/cheatsheets/Bot_Management_and_Anti-Automation_Cheat_Sheet.html) · [Denial of Service](https://cheatsheetseries.owasp.org/cheatsheets/Denial_of_Service_Cheat_Sheet.html)
- AppSecExplained: [Rate limiting](https://appsecexplained.gitbook.io/appsecexplained/bypassing-controls/rate-limiting)
