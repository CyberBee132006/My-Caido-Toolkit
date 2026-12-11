# Identification & Authentication Failures

> **Summary:** Weaknesses in how the app verifies who you are and keeps you logged in — weak
> passwords, brute-forceable logins, flawed resets, poor session handling. **OWASP:** A07 ·
> **CWE-287 / CWE-384 / CWE-613**.

## What it is
If an attacker can become another user — by guessing/cracking credentials, bypassing MFA,
abusing a reset flow, or hijacking/forging a session — authentication has failed. This includes
the whole lifecycle: registration, login, MFA, session management, logout, and password reset.

## Common instances
- **Weak/again-usable credentials** — no password policy, common passwords allowed, default
  creds, credential stuffing with no protection.
- **No rate limiting / lockout** — unlimited login or OTP attempts → brute force.
- **Broken MFA** — skip the 2FA step, reuse the pre-2FA session, brute the OTP, `verified=true`
  tampering.
- **Flawed password reset** — host-header poisoning, predictable/reusable tokens, token not bound
  to the user (IDOR), token leaked in response/Referer.
- **Weak session management** — session fixation, no rotation after login, long-lived or
  predictable session IDs, missing cookie flags, no server-side invalidation on logout.
- **JWT flaws** — see `payloads/jwt/techniques.md`.

## How an attacker thinks
1. "Can I brute-force?" (no lockout/rate limit, username enumeration via error/timing diffs.)
2. "Can I bypass or reuse MFA?"
3. "Is the reset flow abusable?" (poison the link host, reuse/guess tokens, swap the user.)
4. "Can I hijack or forge a session/JWT?"
5. "Does logout really invalidate server-side?"

## How to find & prove it (every variant)
- **Passive:** the *Cookie Security Flags* workflow flags session cookies missing Secure/HttpOnly/
  SameSite; *Secrets in Response* catches leaked tokens.
- **Techniques:** `payloads/auth-bypass/techniques.md`, `payloads/jwt/techniques.md`.
- **Prove it:**
  - *Brute force:* use Caido **Automate** to spray a password/OTP list and show no lockout.
  - *Username enumeration:* show the different response/time for valid vs invalid users.
  - *Reset poisoning:* show the reset email link pointing to an attacker host (see
    `host-header-injection`).
  - *Session fixation:* set a session before login and show it's still valid after (no rotation).
  - *MFA bypass:* show the protected resource reached without completing 2FA.

## Impact & escalation
Account takeover (including admin), mass compromise via credential stuffing, and bypass of the
primary trust boundary of the whole application.

## How to fix it (blue team)
1. **Strong auth:** enforce a sane password policy, check against breached-password lists, and
   support MFA; verify MFA server-side at every step.
2. **Rate-limit and lock out** login, reset, and OTP endpoints; add CAPTCHA/backoff; avoid
   user-enumeration in responses and timing.
3. **Secure sessions:** rotate the session ID on login/privilege change, set Secure/HttpOnly/
   SameSite, use short lifetimes, and invalidate server-side on logout.
4. **Secure reset:** single-use, time-limited, user-bound, high-entropy tokens; build links from a
   server-configured domain (ignore the Host header).
5. **JWT:** pin algorithms, strong secrets/keys, enforce `exp`/`aud`/`iss`.

## References
- OWASP A07: https://owasp.org/Top10/A07_2021-Identification_and_Authentication_Failures/
- OWASP Authentication Cheat Sheet: https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html
- OWASP Session Management Cheat Sheet: https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html
