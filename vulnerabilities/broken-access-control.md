# Broken Access Control (incl. IDOR)

> **Summary:** The app lets users do or see things they shouldn't — read other users' data,
> reach admin functions, or act beyond their role — because authorization isn't enforced
> server-side. **OWASP:** A01 (the #1 risk) · **CWE-284 / CWE-639 / CWE-285**.

## What it is
Access control is "who is allowed to do what." It breaks when the server trusts the client to
enforce it, or checks *authentication* ("are you logged in?") but not *authorization* ("is this
yours / are you allowed?"). The most common form is **IDOR** (Insecure Direct Object Reference):
change an ID, get someone else's object.

## How it works (the mechanics)
- **IDOR / BOLA:** `GET /api/orders/1024` returns your order. The server fetches order 1024 by
  ID without checking it belongs to you, so `1023` returns someone else's.
- **Missing function-level control:** `/admin/deleteUser` isn't linked in your UI, but it's not
  protected either — browse straight to it.
- **Client-side-only control:** the "Delete" button is hidden for non-admins, but the API
  accepts the request from anyone.
- **Privilege/parameter tampering:** `role=user` → `role=admin`, `is_admin=false` → `true`.
- **Metadata/verb bypass:** `X-Original-URL`, method changes, or path tricks slip past a proxy
  rule that only matched the original route.

## How an attacker thinks
1. "What identifies an object here — an ID, GUID, filename, account number?"
2. "If I change it to another user's, do I get their data? What about edit/delete?"
3. "Is this control enforced on the server, or just hidden in the UI?" (Replay the raw request.)
4. "Can I reach admin/internal functions directly?" (Forced browsing, `/api/admin/*`.)
5. "Can I escalate my role or skip a step in a flow?"

## How to find & prove it (every variant)
- **Two accounts** (A and B) are your best tool: do an action as B, capture the request, replay
  it with A's session and B's identifiers. If A gets B's data → IDOR.
- **Passive:** the *401/403 Bypass* workflow auto-tests access-controlled responses.
- **Active:** the *403 Bypass* workflow throws header/path/method tricks at a forbidden request.
- **Methodology:** `payloads/idor/methodology.md` (identifier manipulation, encoded IDs, verbs,
  nested objects) and `payloads/auth-bypass/techniques.md`.
- **Prove every verb and sub-resource:** read (GET), modify (PUT/PATCH), delete (DELETE), and
  nested objects (`/users/{id}/cards`). Try array/duplicate-param tricks (`id=A&id=B`).
- **Caido tip:** use **Match & Replace** to swap IDs while browsing; use **Automate** to iterate
  an ID range and diff responses; install **AuthMatrix** for grid-based multi-role testing.

## Impact & escalation
Mass data exposure (every user's records), account takeover, privilege escalation to admin,
unauthorized state changes (transfers, deletions), and full application compromise. Because it's
logic — not a signature — scanners miss most of it; this is where manual testing shines and where
the big bounties are.

## How to fix it (blue team)
1. **Enforce authorization server-side on every request**, for every object and action:
   `WHERE owner_id = :current_user` — deny by default.
2. **Never trust the client** for role, identity, price, or permission flags.
3. **Centralize access-control checks** (middleware/policies) instead of ad-hoc per-endpoint
   logic that's easy to forget.
4. **Use unguessable IDs** (random UUIDs) as *defence-in-depth*, never as the only control.
5. **Log access-control failures** and alert on anomalies (one user enumerating many IDs).
6. **Test it:** automated tests that assert user A cannot touch user B's objects.

## References
- OWASP A01 Broken Access Control: https://owasp.org/Top10/A01_2021-Broken_Access_Control/
- PortSwigger Access Control labs: https://portswigger.net/web-security/access-control
- OWASP IDOR / Authorization Cheat Sheet: https://cheatsheetseries.owasp.org/cheatsheets/Authorization_Cheat_Sheet.html
