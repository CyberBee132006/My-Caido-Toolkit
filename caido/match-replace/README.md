# Match & Replace rules

Caido's **Match & Replace** (Tamper → Match & Replace) rewrites requests/responses on the fly.
Below are useful testing rules. Create each rule in Caido and copy the values. Keep most of
them **disabled** until you need them, so you don't accidentally tamper normal browsing.

Each rule has: a **Section** (Request Header / Request Body / Response Header / Response Body /
Request First Line), a **Match** (string or regex) and a **Replace**.

---

## 1. Tag all your test traffic (find your own requests fast)
Adds a marker header so you can filter your traffic in Search (`req.raw.cont:"X-Bug-Test"`).
- **Section:** Request Header
- **Match (regex):** `^(Host:.*)$`
- **Replace:** `$1\r\nX-Bug-Test: caido-toolkit`
- **Enabled:** when hunting.

## 2. Always-on 403 bypass header
Appends a spoofed client IP to every request (quick test for IP-trust access control).
- **Section:** Request Header
- **Match (regex):** `^(Host:.*)$`
- **Replace:** `$1\r\nX-Forwarded-For: 127.0.0.1`
- **Enabled:** only while probing a 403.

## 3. Strip caching to see fresh responses
- **Section:** Request Header
- **Match (regex):** `^If-None-Match:.*$`  →  **Replace:** `` (empty)  (add a second rule for `If-Modified-Since`)

## 4. Force CORS preflight disclosure
Adds an attacker Origin so you can watch Access-Control-* responses while browsing.
- **Section:** Request Header
- **Match (regex):** `^(Host:.*)$`
- **Replace:** `$1\r\nOrigin: https://evil-oob.example`
- **Enabled:** briefly, to surface CORS behaviour (the passive CORS workflow then flags it).

## 5. Reveal hidden/disabled form fields (client-side control testing)
Un-hides inputs and removes `disabled`/`maxlength` so you can edit values the UI blocks.
- **Section:** Response Body
- **Match (regex):** `type=["']hidden["']`  →  **Replace:** `type="text"`
- Add rules: `disabled` → `` , `maxlength="[0-9]+"` → `` .
- **Use:** test price/quantity/role fields the front-end tried to lock.

## 6. Break CSP locally to confirm XSS execution (your browser only)
Removes CSP from responses so a blocked-but-reflected payload actually fires — proving the
reflection is real before you craft a CSP bypass. **Only for your own testing session.**
- **Section:** Response Header
- **Match (regex):** `^Content-Security-Policy:.*$`  →  **Replace:** `` (empty)

> ⚠ Rule 6 changes security behaviour **in your browser only** to confirm a finding; the server
> is unchanged. Never present it as the vulnerability itself — report the reflection + missing
> encoding, and note CSP as defence-in-depth.

---

### machine-readable copy
`rules.json` holds the same rules as data you can adapt or re-import into your notes.
