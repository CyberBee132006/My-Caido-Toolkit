# Session Management Weaknesses

> Flaws in how session identifiers are generated, transmitted, stored and invalidated — enabling hijacking, fixation and persistence after logout.

## What it is
After login the server issues a session token (cookie or bearer). If that token is predictable, leaked, not rotated, or never expired, an attacker can ride the victim's session.

## How it works (common flaws)
- **Predictable / low-entropy** tokens → guess or brute force.
- **Session fixation**: the token doesn't change on login, so an attacker who planted a known token before login now shares the session.
- **No HttpOnly/Secure/SameSite** → theft via XSS or sniffing; token in URL → leaks via logs/Referer.
- **No idle/absolute timeout**; **no server-side invalidation on logout/password-change**; token reuse across privilege levels.

## How an attacker thinks
"Is the session id random and long? Does it change after I log in (fixation)? Can I steal it via XSS (no HttpOnly) or from the URL? Does logout actually kill it server-side? Does changing my password invalidate other sessions?" They sample multiple tokens for patterns.

## How to prove it (every variant)
- Sample several issued tokens → check length/entropy/structure; decode if base64/JWT.
- Fixation: set a known session cookie, log in, see if it's reused.
- Flags: inspect Set-Cookie for HttpOnly/Secure/SameSite/`__Host-`.
- Lifecycle: use a token after logout / after password change; test idle & absolute timeouts.

## How to fix it (blue team)
128+ bit CSPRNG opaque tokens. Regenerate the id on every privilege change (login, step-up). `__Host-`-prefixed, Secure, HttpOnly, SameSite=Lax/Strict cookies. Idle + absolute timeouts. Invalidate server-side on logout and on credential change; offer "log out everywhere".

## Test it in this toolkit
Active: **Session Token Analysis** (`session-token-analysis-prober.js`). Passive: **Cookie Security Flags**, **Cookie Prefix / SameSite Detector**.

## References
- OWASP: [Session Management](https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html) · [Cookie Theft Mitigation](https://cheatsheetseries.owasp.org/cheatsheets/Cookie_Theft_Mitigation_Cheat_Sheet.html)
- AppSecExplained: [Authentication](https://appsecexplained.gitbook.io/appsecexplained/common-vulns/authentication)
