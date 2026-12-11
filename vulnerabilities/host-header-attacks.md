# HTTP Host Header Attacks

> Abusing the `Host` (and `X-Forwarded-Host`) header, which apps often trust to build absolute URLs, to poison password-reset links, caches, routing and access controls.

## What it is
Frameworks read the `Host` header to build links, pick a virtual host, or route. If the app trusts it blindly, an attacker who changes it can redirect generated links to their own domain, reach internal vhosts, or bypass front-end access controls.

## How it works
- **Password-reset poisoning**: the reset email builds `https://HOST/reset?token=…` from your `Host` header → victim clicks → token sent to attacker.
- **Routing/SSRF & vhost**: `Host: internal-admin` reaches an internal app; `Host: localhost` may unlock debug.
- **Cache poisoning / auth bypass** via `X-Forwarded-Host` and absolute-URL request lines.

## How an attacker thinks
"Where does the app echo the Host — reset emails, redirects, `<link>`, OAuth redirect_uri? Does it trust `X-Forwarded-Host`? Can I supply `Host: evil.com` or a dual-Host, or an absolute path in the request line?" They test password reset first — highest impact.

## How to prove it (every variant)
- Change `Host:` to a canary; look for it in links/redirects/emails.
- Add `X-Forwarded-Host`, `X-Host`, `X-Forwarded-Server`; duplicate `Host`; use absolute request-URI.
- Try internal names (`localhost`, admin vhosts) and watch routing/debug.

## How to fix it (blue team)
Validate `Host` against an allow-list of expected domains; reject/normalize mismatches. Build URLs from a configured canonical hostname, never from the request. Don't trust `X-Forwarded-*` unless set by your own trusted proxy.

## Test it in this toolkit
Active: **Host Header Injection** (`host-header-injection.js`), **Web Cache Poisoning Prober**. Passive: **HTTP Methods / header detectors**.

## References
- OWASP: [HTTP Headers](https://cheatsheetseries.owasp.org/cheatsheets/HTTP_Headers_Cheat_Sheet.html)
- PortSwigger: [HTTP Host header attacks](https://portswigger.net/web-security/host-header)
