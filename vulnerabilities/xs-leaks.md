# XS-Leaks (Cross-Site Leaks)

> Side-channel attacks where a malicious site infers small bits of cross-origin information (is the user logged in? is a search result non-empty?) despite the Same-Origin Policy.

## What it is
SOP stops a site reading another origin's responses, but observable *side effects* — timing, frame counts, HTTP status, cache behaviour, error events — leak yes/no bits about the victim's state on another site. Chained, these bits deanonymize users or extract data.

## How it works
An attacker page triggers cross-origin requests and measures oracles: load timing, `onload`/`onerror` on `<img>`/`<script>`, number of frames (`window.length`), cache hits, `Content-Security-Policy` violation reports, status-code-dependent behaviour, or browser features like `performance` entries.

## How an attacker thinks
"Can I tell if the victim is logged in, is an admin, or whether their search for X returns results — just by embedding requests and watching side effects? Each request is one bit; many bits = data." They look for state-dependent response differences the browser exposes cross-origin.

## How to prove it (every variant)
- Build oracles: timing, frame count, event (`onload`/`onerror`), status via `fetch` mode no-cors + cache, COOP/COEP behaviour.
- Confirm a reliable yes/no for a known state (logged-in vs not).

## How to fix it (blue team)
Set `Cross-Origin-Opener-Policy: same-origin`, `Cross-Origin-Resource-Policy: same-origin`, `Cross-Origin-Embedder-Policy`. Use SameSite cookies, `Sec-Fetch-*` checks, and the `Cache-Control`/`Vary` discipline. Add unpredictable response sizes/timing where feasible; `X-Frame-Options`/`frame-ancestors`.

## Test it in this toolkit
Primarily a design/headers review — see **Security Headers Audit** and the checklist (web area). Confirm COOP/CORP/COEP and SameSite.

## References
- OWASP: [XS Leaks](https://cheatsheetseries.owasp.org/cheatsheets/XS_Leaks_Cheat_Sheet.html)
- [XS-Leaks Wiki](https://xsleaks.dev/)
