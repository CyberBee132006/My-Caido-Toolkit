# Mass Assignment (Autobinding)

> Smuggling extra object properties into a request so the framework binds them to fields you were never meant to set — `role=admin`, `isVerified=true`, `balance=9999`.

## What it is
Frameworks that auto-bind request JSON/form data straight onto a model (Rails `update_attributes`, Spring data binding, Node ORMs, Django forms) will set *any* attribute present in the payload unless fields are allow-listed. Add the hidden ones and you escalate privilege or tamper with data.

## How it works
A profile-update endpoint expects `{"name","email"}`. You send `{"name","email","role":"admin","emailVerified":true,"accountId":1}`. If the server binds the whole object, those privileged fields are written. Closely tied to API [BOLA/BFLA](idor.md).

## How an attacker thinks
"What does the GET response or the schema reveal about this object? `id`, `role`, `isAdmin`, `verified`, `price`, `ownerId`? I'll echo those back on a PUT/POST and see which stick." They diff the object before/after and read JS/Swagger/GraphQL schemas for hidden fields.

## How to prove it (every variant)
- Add privileged keys seen in the GET response to the write request; re-read to confirm they persisted.
- Try nested objects and arrays (`{"user":{"role":"admin"}}`).
- Try snake_case/camelCase variants and JSON vs form encoding.
- On create endpoints, set server-assigned fields (`id`, `createdBy`, `price`, `status`).

## How to fix it (blue team)
Explicit allow-list of bindable fields (DTOs, `permit()`, `@JsonIgnore`, serializer `fields`). Never bind directly to persistence models. Enforce authorization on each sensitive field server-side.

## Test it in this toolkit
Active: **Parameter Pollution Prober** (related), manual with `payloads/mass-assignment/`. API checks in the checklist (API area).

## References
- OWASP: [Mass Assignment](https://cheatsheetseries.owasp.org/cheatsheets/Mass_Assignment_Cheat_Sheet.html) · [REST Security](https://cheatsheetseries.owasp.org/cheatsheets/REST_Security_Cheat_Sheet.html)
- API Top 10: API6 (Mass Assignment) / API3 (BOPLA)
