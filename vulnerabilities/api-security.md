# API Security (OWASP API Top 10)

> The vulnerability classes that dominate modern REST/GraphQL APIs — above all broken object- and function-level authorization.

## What it is
APIs expose object operations directly and are consumed by clients the attacker controls, so authorization bugs and over-exposure dominate. The OWASP API Security Top 10 is the map: BOLA, broken auth, BOPLA/mass-assignment, resource consumption, BFLA, sensitive business flows, SSRF, misconfig, inventory, unsafe consumption.

## How it works (key classes)
- **API1 BOLA / IDOR**: swap an object id → read/modify another tenant's data. ([IDOR](idor.md))
- **API2 Broken Auth**: weak JWT/session, no rate limit on login. ([JWT](jwt-attacks.md))
- **API3 BOPLA**: [mass assignment](mass-assignment.md) + excessive data exposure (API returns more fields than the UI shows).
- **API4 Resource consumption**: no rate/size limits → DoS, cost. ([rate limiting](rate-limiting-and-anti-automation.md))
- **API5 BFLA**: call an admin function as a normal user (method/role).
- **API7 SSRF**, **API8 misconfig**, **API9 inventory** (old/undocumented versions), **API10 unsafe consumption** of third-party data.

## How an attacker thinks
"The client is mine — I'll read the JS/Swagger/GraphQL schema for every endpoint, then test each for id-swaps (BOLA), hidden fields (mass assignment), admin methods as a low-priv user (BFLA), and over-returned data. Old `/v1/` versions often lack the new checks." 

## How to prove it (every variant)
- Enumerate endpoints (schema, JS, `/swagger`, `__schema`); test id-swaps, role/method swaps.
- Diff fields returned vs shown; add privileged fields on writes.
- Hit old versions; check rate limits and object/function authZ on every route.

## How to fix it (blue team)
Enforce object- and function-level authorization on every request server-side. Allow-list response fields and bindable fields. Rate-limit. Decommission old versions. Validate third-party data.

## Test it in this toolkit
Active: **IDOR Prober**, **HTTP Method Tamper**, **GraphQL Introspection Prober**, **Rate-Limit Prober**, **Parameter Pollution**. Payloads: `payloads/api/`, `payloads/idor/`, `payloads/mass-assignment/`, `payloads/graphql/`.

## References
- OWASP: [REST Security](https://cheatsheetseries.owasp.org/cheatsheets/REST_Security_Cheat_Sheet.html) · [GraphQL](graphql-vulnerabilities.md) · [API Security Top 10](https://owasp.org/API-Security/)
- AppSecExplained: [APIs](https://appsecexplained.gitbook.io/appsecexplained/common-vulns/apis)
