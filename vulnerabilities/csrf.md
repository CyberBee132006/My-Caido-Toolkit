# Cross-Site Request Forgery (CSRF)

> **Summary:** A malicious site makes the victim's browser send an authenticated state-changing
> request to the target, because the browser automatically attaches the victim's cookies.
> **CWE-352**.

## What it is
If a sensitive action (change email, transfer money, add admin) is authenticated **only by a
cookie** and has no unpredictable token, any other website can trigger it on the victim's behalf.
The attacker never sees the response — they just cause the action.

## How it works (the mechanics)
The victim is logged into `bank.com`. They visit `evil.com`, which auto-submits:
```html
<form action="https://bank.com/transfer" method="POST">
  <input name="to" value="attacker"><input name="amount" value="1000">
</form>
<script>document.forms[0].submit()</script>
```
The browser attaches the victim's `bank.com` cookies → the transfer executes.

## How an attacker thinks
1. "Which actions change state and are cookie-authenticated?"
2. "Is there an anti-CSRF token — and is it actually validated?" (Remove it; does the request
   still work? Reuse another user's token? Swap POST→GET?)
3. "Does SameSite protect it?" (Lax still allows top-level GET navigations.)
4. "Can I bypass token checks?" (empty token, token not tied to session, method override.)

## How to find & prove it (every variant)
- **Check the request:** does the state-changing request include an unpredictable token the server
  verifies? Replay it in Caido **without** the token / with a **different** user's token / as
  **GET** — if it still works, it's CSRF-able.
- **Content-Type trick:** if a JSON endpoint also accepts `application/x-www-form-urlencoded`, it
  may be CSRF-able from a form.
- **Prove it** with a minimal auto-submitting HTML PoC (as above) that performs the action while
  logged in as the victim.

## Impact & escalation
Unauthorized state changes as the victim: email/password change → account takeover, fund
transfers, privilege grants, data deletion. CSRF on an email/password-change endpoint is a common
full-takeover chain.

## How to fix it (blue team)
1. **Anti-CSRF tokens** — unpredictable, per-session (or per-request), validated server-side on
   every state-changing request (synchronizer token pattern).
2. **SameSite cookies** (`Lax` default, `Strict` for sensitive apps) as strong defence-in-depth.
3. **Re-authenticate** or require a token for critical actions (password/email change, transfers).
4. Don't rely on checking `Referer`/`Origin` alone, but do validate them as an extra layer.

## References
- OWASP CSRF: https://owasp.org/www-community/attacks/csrf
- PortSwigger CSRF labs: https://portswigger.net/web-security/csrf
- OWASP CSRF Prevention Cheat Sheet: https://cheatsheetseries.owasp.org/cheatsheets/Cross-Site_Request_Forgery_Prevention_Cheat_Sheet.html
