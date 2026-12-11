# IDOR / Broken Object-Level Authorization (BOLA)

> **Summary:** The app uses an id from the request to fetch an object but never checks that *this* user may access *that* object — so changing the id reads or edits someone else's data. The single most common and impactful API bug. **OWASP API:** API1 · **CWE-639**.

## What it is
A special, dominant case of broken access control. The server authenticates you (knows *who* you are) but fails to authorize the specific object (doesn't check *what* you may touch).

## How it works (the mechanics)
`GET /api/orders/1001` returns order 1001 because the code does `db.orders.find(id)` with no `AND owner = currentUser`. Change `1001` → `1002` and you read someone else's order. Works on GET (read), and on PUT/PATCH/DELETE (edit/delete). UUIDs help only if they're never leaked.

## How an attacker thinks
"Every id in a URL, body, header, or cookie is a question: *can I change it to someone else's?* Sequential ints are easy; UUIDs I harvest from other endpoints, emails, or referers."

## How to find & prove it
- Methodology in [idor methodology](../payloads/idor/methodology.md). Create two accounts (A and B). As A, capture a request for A's object; replay it swapping in B's id (or A's token against B's object).
- Check every verb — read **and** write. Try nested ids, ids in JSON, `X-...-Id` headers, GraphQL `id` args.
- Prove it by returning B's private data while authenticated as A.

## Impact & escalation
Mass data exposure (enumerate all ids), account takeover (change another user's email/password), tampering, deletion.

## How to fix it (blue team)
- Enforce an **ownership check on every object access**, server-side, in a central authorization layer — never trust the id alone.
- Use unguessable ids *in addition to* (not instead of) authorization.
- Add automated tests: "user A must get 403 on user B's objects" for every endpoint.

## References
- OWASP API Security Top 10 (API1:2023 BOLA) · PortSwigger "Access control vulnerabilities" · see [broken-access-control](broken-access-control.md).
