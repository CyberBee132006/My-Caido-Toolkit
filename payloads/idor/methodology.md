# IDOR / Broken Object-Level Authorization — methodology

IDOR = you can access another user's object by changing an identifier, because the server
checks *authentication* ("are you logged in?") but not *authorization* ("is this YOUR object?").
This is consistently one of the highest-impact, most-reported bug classes — and there's no
single payload, it's a process.

## 1. Find object identifiers
Look in URLs, query params, JSON bodies, headers, cookies for:
```
/api/users/1024        ?id=1024        ?account=1024        ?order=ORD-1024
/invoice/1024.pdf      user_id=1024    uuid=... (GUIDs too)  filename=report-1024.csv
```

## 2. Manipulate them (with TWO accounts, A and B)
- **Increment/decrement:** `1024` → `1023`, `1025`. Sequential IDs are easy wins.
- **Swap IDs between accounts:** log in as A, replay B's request with A's session.
- **GUIDs:** not "safe" — they may leak elsewhere (emails, other responses, logs) or be
  predictable. Harvest them and reuse.
- **Encoded/hashed IDs:** base64/hex-decode (`MTAyNA==` = 1024), then tamper and re-encode.
- **Negative / zero / huge values:** `-1`, `0`, `99999999`.

## 3. Test every verb and sub-resource
```
GET    /api/users/1023            # read someone else's data
PUT    /api/users/1023            # edit it
DELETE /api/users/1023            # delete it
GET    /api/users/1023/cards      # nested objects
```
Also try wrapping arrays/duplicates: `id=1024&id=1023`, `id[]=1024&id[]=1023`, JSON
`{"id":[1024,1023]}`.

## 4. Confirm impact
You have IDOR when account A can read/modify account B's data. Capture a clean request showing
A's auth + B's object + B's data in the response.

## Automation in Caido
- Use **Match & Replace** to swap your ID while browsing.
- Use **Automate** to iterate an ID range and diff response lengths/codes.
- The **AuthMatrix** community plugin does grid-based multi-user/role authz testing — install it
  from the Caido community store for systematic IDOR/BOLA coverage.

**Fix:** enforce per-object ownership checks on every request (`WHERE owner = current_user`);
use unguessable IDs as defence-in-depth, never as the only control.
