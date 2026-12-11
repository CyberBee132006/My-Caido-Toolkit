# Clickjacking (UI Redress)

> Framing a victim site invisibly over attacker content so the user's clicks land on the real app's sensitive buttons without their knowledge.

## What it is
The attacker loads your page in a transparent `<iframe>` on top of their own, lures the victim to click (a game, a "claim prize" button), and the click actually hits your "Delete account" / "Transfer" / "Authorize" control. Variants: likejacking, cursorjacking, and **drag-and-drop/`contenteditable`** data theft.

## How it works
If the target page sets neither `X-Frame-Options` nor a CSP `frame-ancestors` directive, any site can frame it. The attacker positions the iframe with opacity 0, aligns the sensitive button under a decoy, and harvests real clicks. State-changing GET/one-click actions are the worst hit.

## How an attacker thinks
"Which single-click actions change state and have no confirmation? Can I frame the page? Can I pre-fill fields via URL so one click completes a dangerous action?" They combine clickjacking with [CSRF](csrf.md) when tokens are auto-sent by the browser.

## How to prove it (every variant)
- Build a PoC: an HTML page that frames the target with `opacity:0.1` and a decoy button; confirm the click reaches the app.
- Test each sensitive action (settings change, purchase, OAuth consent, admin toggles).
- Try frame-buster bypasses (sandbox iframe, `allow-forms`, multiple nested frames).

## How to fix it (blue team)
Send `Content-Security-Policy: frame-ancestors 'self'` (or `'none'`) on every HTML response — it supersedes `X-Frame-Options: DENY/SAMEORIGIN`, which you can keep for old browsers. Add confirmation steps / SameSite cookies for truly destructive actions.

## Test it in this toolkit
Passive: **Clickjacking Detector** (`caido/workflows/passive/clickjacking-detector.js`), **Security Headers Audit**.

## References
- OWASP: [Clickjacking Defense](https://cheatsheetseries.owasp.org/cheatsheets/Clickjacking_Defense_Cheat_Sheet.html)
- AppSecExplained: [Clickjacking](https://appsecexplained.gitbook.io/appsecexplained/common-vulns/clickjacking)
