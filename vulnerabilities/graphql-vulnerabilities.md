# GraphQL Vulnerabilities

> **Summary:** GraphQL exposes a flexible query language; misconfigured servers leak their whole schema, skip authorization per-field, and allow batching/nesting abuse. Most bugs are classic (IDOR, injection) wearing a GraphQL costume. **OWASP API:** API1/API3/API4.

## What it is
A single `/graphql` endpoint where the client asks for exactly the fields it wants. The flexibility that makes it nice for developers also gives attackers a large, self-describing attack surface.

## How it works (the mechanics)
- **Introspection** (`__schema`) returns every type, field, and mutation — a free map of the API.
- Authorization is often enforced on *resolvers* inconsistently, so some fields/objects are reachable when they shouldn't be (**IDOR/BOLA**).
- **Batching & aliases** let one HTTP request run many operations — defeating rate limits (brute force) and enabling DoS.
- Arguments feed back-end queries, so **SQLi/NoSQLi/command injection** can live inside a GraphQL field.

## How an attacker thinks
"Is introspection on? If not, do field suggestions leak names? Which `id` arguments can I change to reach other objects? Can I batch logins to brute-force? How deep can I nest before it falls over?"

## How to find & prove it
- Run the queries in [graphql payloads](../payloads/graphql/payloads.txt): introspection, single-type introspection, alias batching, nested id IDOR, injection in arguments.
- Fingerprint the engine with `graphw00f`; rebuild a hidden schema with `clairvoyance`; explore with `InQL`/Altair.
- Prove IDOR by reading another user's object; prove rate-limit bypass with an aliased/batched brute force (small, controlled).

## Impact & escalation
Data exposure (other users' records), authentication brute force, injection → the underlying datastore, and denial of service via deep/aliased queries.

## How to fix it (blue team)
- **Disable introspection** and field suggestions in production.
- Enforce authorization in a central layer, per object and per field — never assume the schema hides data.
- Add **query depth/complexity limits**, cost analysis, and timeouts; rate-limit by operation, and cap batch size.
- Validate/parameterise every argument that reaches a datastore.

## References
- OWASP GraphQL Cheat Sheet · PortSwigger "GraphQL API vulnerabilities" · graphw00f / InQL docs.
