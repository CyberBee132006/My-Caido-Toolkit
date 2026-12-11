# WAF & Filter Bypass

> Getting a payload past a Web Application Firewall or input filter so the underlying vulnerability (XSS, SQLi, RCE…) still fires.

## What it is
A WAF is a signature/heuristic layer in front of the app. It reduces noise but is not a fix — almost every class has documented bypasses. Treating the WAF as the control (not the code) is the real vulnerability.

## How it works
Bypasses exploit the gap between what the WAF parses and what the app parses:
- **Encoding**: URL, double-URL, unicode, HTML entities, base64, mixed case.
- **Obfuscation**: comments (`/**/`), whitespace alternatives, string concatenation, backticks, alternate tags/events (XSS), alternate SQL syntax.
- **Protocol/parsing**: [parameter pollution](http-parameter-pollution.md), chunked/multipart tricks, [request smuggling](request-smuggling.md), JSON vs form, charset confusion.
- **Origin**: hit the origin IP directly, bypassing the cloud WAF.

## How an attacker thinks
"What does the WAF block, and where's the seam? If `<script>` is blocked, does `<svg onload>` pass? If `UNION SELECT` is blocked, does `UNION/**/SELECT` or case-mix? Can I reach the origin directly? Can I split the payload across polluted params?" They fingerprint the WAF, then iterate variants.

## How to prove it (every variant)
- Start with a plain payload (expect block), then apply each transform until one reflects/executes.
- Compare 403/406/429 vs a clean 200 to map the ruleset.
- Try origin-direct, HTTP/2, and parser-differential tricks.

## How to fix it (blue team)
Fix the underlying bug (encoding/parameterisation). Keep the WAF as defense-in-depth with tuned rules, but never rely on it. Restrict origin access to the WAF/CDN only.

## Test it in this toolkit
Active: **XSS WAF Bypass Prober**. Convert: **URL-Encode (full/double)**, **Base64**. Payloads: `payloads/xss/waf-bypass.txt`, `payloads/*/` bypass sets.

## References
- OWASP: [XSS Filter Evasion](https://cheatsheetseries.owasp.org/cheatsheets/XSS_Filter_Evasion_Cheat_Sheet.html)
- AppSecExplained: [WAF Bypasses](https://appsecexplained.gitbook.io/appsecexplained/bypassing-controls/waf-bypasses)
