# HTTP Parameter Pollution (HPP)

> Supplying the same parameter more than once so that different components (WAF, proxy, app, back-end) disagree on which value wins — bypassing filters, auth and business logic.

## What it is
HTTP doesn't define what happens with `?id=1&id=2`. PHP takes the last, ASP concatenates (`1,2`), others take the first. When a security control and the app parse duplicates differently, you slip a payload past the control.

## How it works
A WAF inspects `id=benign` (first) while the app uses `id=<payload>` (last). Or a signature/HMAC is computed over one value and the action uses another. Also used to inject extra values into server-side requests and to confuse array parsing.

## How an attacker thinks
"If I duplicate this parameter, who sees what? Can I show the WAF a clean value and the app a malicious one? Can I override a server-set field (price, role) by appending a second copy?" They test param pollution alongside [mass assignment](mass-assignment.md) and WAF bypass.

## How to prove it (every variant)
- Duplicate a param with a different value; compare response to the single-value baseline.
- Place a payload in the second copy behind a WAF.
- Query vs body duplication; array syntax (`a[]=1&a[]=2`); mixed casing.

## How to fix it (blue team)
Canonicalize parameters before use; reject duplicates or define one authoritative value. Ensure WAF/proxy and app parse identically. Validate types and allow-list fields.

## Test it in this toolkit
Active: **Parameter Pollution Prober** (`parameter-pollution-prober.js`).

## References
- OWASP: [Input Validation](https://cheatsheetseries.owasp.org/cheatsheets/Input_Validation_Cheat_Sheet.html)
- AppSecExplained: [WAF Bypasses](https://appsecexplained.gitbook.io/appsecexplained/bypassing-controls/waf-bypasses)
