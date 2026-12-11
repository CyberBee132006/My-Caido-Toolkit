# CRLF Injection & HTTP Response Splitting

> Injecting carriage-return/line-feed (`\r\n`) into data that ends up in HTTP headers, so you can add your own headers or split the response.

## What it is
If user input is placed into a response header (a redirect `Location`, a `Set-Cookie`, a custom header) without stripping CR/LF, you can inject new header lines — or a blank line that ends the headers and lets you write a whole fake body (response splitting). Leads to cache poisoning, cookie injection, and header-based XSS.

## How it works
`Location: /redirect?url=INPUT` with `INPUT = %0d%0aSet-Cookie:%20sessionid=attacker` injects a cookie. A double CRLF (`%0d%0a%0d%0a`) terminates headers; everything after is interpreted as the body → reflected XSS that bypasses body encoders. Unicode/overlong CRLF (`%E5%98%8A%E5%98%8D`) bypasses naive filters.

## How an attacker thinks
"Which parameters land in a response header? Redirect targets, language cookies, tracking headers. Can I sneak a newline past the filter — raw, encoded, double-encoded, unicode? If I can split the response I get XSS even where the body is encoded." Also used to smuggle headers to back-ends.

## How to prove it (every variant)
- Inject `%0d%0aX-Injected: canary` into header-reflected params; check response headers for `X-Injected`.
- Set-Cookie injection, open-redirect + header injection combos.
- Full split: `%0d%0a%0d%0a<html>…` and look for your body.
- Bypasses: `%0a` only, unicode CRLF, double-encoding.

## How to fix it (blue team)
Strip/reject CR, LF (and their encodings) from any value used in a header. Use framework header APIs that reject control chars. Prefer allow-lists for redirect targets.

## Test it in this toolkit
Active: **CRLF Injection / Response Splitting Prober** (`crlf-injection-prober.js`). Payloads: `payloads/crlf/`, `payloads/headers/`.

## References
- OWASP: [HTTP Headers](https://cheatsheetseries.owasp.org/cheatsheets/HTTP_Headers_Cheat_Sheet.html) · [Unvalidated Redirects](open-redirect.md)
- PortSwigger: [HTTP request smuggling](request-smuggling.md) (related)
