# API testing methodology (REST / OWASP API Top 10)

APIs fail differently from web pages. Enumerate, then attack authorization object-by-object.

## Map it
- Find the spec: `/swagger.json`, `/openapi.json`, `/api-docs`, `/graphql`, `.well-known`.
- Note every object id, every role, every method (GET/POST/PUT/PATCH/DELETE).

## The money bugs
- **BOLA / IDOR (API1)** — change the object id (`/api/orders/1001` → `1002`). Also UUIDs leaked elsewhere. See [IDOR](../idor/methodology.md).
- **Broken auth (API2)** — weak JWT ([jwt](../jwt/techniques.md)), no expiry, token in URL, missing auth on some routes.
- **BOPLA / mass assignment (API3)** — send extra fields; get fields you shouldn't. See [mass-assignment](../mass-assignment/payloads.txt).
- **BFLA (API5)** — call admin methods as a normal user (method + endpoint); try `DELETE`/`PUT` where UI only does `GET`.
- **Unrestricted resource use (API4)** — no rate limit on login/OTP; batch/alias in GraphQL.
- **SSRF (API7)** — any URL/webhook/import field. See [ssrf](../ssrf/targets.txt).
- **Improper inventory (API9)** — old `/v1/` beside `/v2/`, `dev`/`staging` hosts, debug endpoints.

## Fast checks
- Remove the `Authorization` header → still works? (missing auth)
- Swap your token for another user's object.
- Change `Content-Type` (json↔form) to dodge validation.
- `X-HTTP-Method-Override: DELETE` when methods are filtered.
