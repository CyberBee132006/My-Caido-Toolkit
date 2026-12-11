# Business Logic Vulnerabilities

> Abusing the intended functionality of an app in unintended ways — no "injection", just flawed assumptions about how users behave.

## What it is
The app works exactly as coded, but the design trusts the client or misses an edge case: negative quantities, skipped steps, repeated actions, race windows, price/parameter tampering, or workflow sequence abuse. Scanners miss these; they require understanding the domain.

## How it works
- Tamper client-trusted values: price, quantity (negative/decimal), discount, user id, state flags.
- Skip or reorder multi-step flows (checkout without payment, 2FA step bypass).
- Repeat single-use actions (coupon, referral, vote) — often a [race condition](race-conditions.md).
- Abuse limits: integer overflow, currency rounding, free-tier gating.

## How an attacker thinks
"What does the server assume I can't do? Change the price, go negative, skip the payment step, apply the coupon twice, promote myself in a hidden field? What's enforced only in the UI/JS?" They map the intended flow, then break each assumption.

## How to prove it (every variant)
- Intercept and tamper every client-supplied value (esp. money, quantity, identity, state).
- Replay and reorder steps; omit required ones.
- Race single-use actions; test negative/overflow/rounding.

## How to fix it (blue team)
Enforce all invariants server-side (price from catalogue, quantity bounds, state machine, ownership). Make single-use truly single-use (atomic, idempotency keys). Validate the full sequence, not just each step. Threat-model the flows.

## Test it in this toolkit
Manual, with Caido Replay + the checklist (web/api areas). Related: [race conditions](race-conditions.md), [mass assignment](mass-assignment.md), [IDOR](idor.md).

## References
- OWASP: [Business Logic Security](https://cheatsheetseries.owasp.org/cheatsheets/Business_Logic_Security_Cheat_Sheet.html) · [Abuse Case](https://cheatsheetseries.owasp.org/cheatsheets/Abuse_Case_Cheat_Sheet.html)
- PortSwigger: [Business logic vulnerabilities](https://portswigger.net/web-security/logic-flaws)
