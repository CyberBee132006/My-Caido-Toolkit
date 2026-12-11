# Web / API pentest methodology (with this toolkit)

A repeatable loop you can run on any web target in scope. Each step says *which part of this
repo* to use. The goal of pentesting is **coverage** — one proof of a bug is a start, not the
end; try every variant, because real attackers will.

---

## Phase 0 — Authorize & scope
- Confirm written authorization (bug-bounty scope or contract). Note what's **out** of scope.
- Set Caido **Scope** to the in-scope hosts. Everything below assumes scope is set.

## Phase 1 — Recon & mapping
- Browse the whole app through Caido like a normal user: log in, click everything, submit forms.
- Enumerate content: hidden paths, JS files (read them — they leak endpoints and secrets),
  API routes, parameters. Tools: `RESOURCES.md` → *Recon*.
- Build a target model: roles, auth flows, object identifiers (IDs, GUIDs), trust boundaries,
  where user input reaches (reflected in HTML? used in a query? a filename? a URL? a command?).

> As you browse, the **passive workflows** are already colouring/flagging suspicious responses
> and raising Findings in the background.

## Phase 2 — Triage passive findings
- Check **Findings**. The passive workflows flag: missing security headers, reflected input
  (possible XSS), SQL/stack-trace errors, secrets in responses, CORS issues, weak cookies,
  open-redirect params, tech disclosure, 401/403 bypasses.
- Use the **HTTPQL** queries (`caido/httpql/queries.md`) to sweep history for patterns.

## Phase 3 — Prove it (active testing, per bug class)
For each candidate, send the request to **Replay**, then run the matching **active workflow**
and/or hand-inject **payloads** from `payloads/`. Read the **explainer** in `vulnerabilities/`
for the attacker mindset and every proof variant.

Order that tends to pay off:

1. **Access control / IDOR** — swap IDs, drop auth, change roles, try 401/403 bypasses. The
   highest-impact, most-missed class. (`vulnerabilities/broken-access-control.md`)
2. **Injection** — XSS, SQLi, NoSQLi, command, SSTI, CRLF, XXE. Find every sink. (`injection` set)
3. **SSRF** — any server-side fetch (webhooks, URL params, importers, PDF/image generators).
4. **Authentication & session** — weak reset flows, token handling, cookie flags, JWT attacks.
5. **Open redirect / CORS / host-header** — often chainable into bigger bugs.
6. **Business logic** — race conditions, price/quantity tampering, workflow skips (manual).
7. **Misconfiguration & crypto** — methods, verbose errors, exposed admin, weak TLS/secrets.

## Phase 4 — Prove *all* variants
This is the heart of the toolkit. For a single bug (say XSS), prove it in **every** context:
- reflected, stored, DOM-based;
- HTML body, attribute, JS string, URL, event handler;
- with and without filters/WAF (use the polyglots + WAF-bypass payload sets).

The explainers list the variants and the payloads to prove each one. Partial proof = partial
report; attackers won't stop at the first blocked payload, so neither should you.

## Phase 5 — Impact & chaining
- Escalate: reflected XSS → account takeover; IDOR → full data exposure; SSRF → cloud metadata
  → credentials. Chain low-severity bugs into high-impact ones.
- Capture clean, minimal proof-of-concept requests from Replay.

## Phase 6 — Report (red + blue)
For each finding write:
- **What & where** — endpoint, parameter, request to reproduce.
- **Impact** — concrete, business-relevant.
- **Proof** — minimal reliable PoC + the variants you confirmed.
- **Remediation** — the blue-team fix from the explainer (so the team can actually close it).
- **References** — OWASP, CWE, the explainer page.

---

## Per-request quick checklist
For *every* parameter / input you find, ask:
- [ ] Is it **reflected**? → XSS, open redirect, CRLF.
- [ ] Does it hit a **database**? → SQLi / NoSQLi.
- [ ] Is it a **filename / path**? → traversal / LFI / RFI.
- [ ] Is it **rendered by a template**? → SSTI.
- [ ] Is it a **URL the server fetches**? → SSRF.
- [ ] Is it **run by a shell / parser**? → command injection / XXE.
- [ ] Is it an **object ID**? → IDOR / broken access control.
- [ ] Is it **trusted for auth / price / quantity**? → logic flaw.
- [ ] Are there **security headers / cookie flags** missing on the response?
