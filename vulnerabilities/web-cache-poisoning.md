# Web Cache Poisoning & Deception

> Getting a shared cache (CDN, reverse proxy) to store a malicious or private response and serve it to other users.

## What it is
- **Cache poisoning**: you send an unkeyed input (a header the cache ignores when building its key) that changes the cached response — e.g. `X-Forwarded-Host` reflected into a `<script src>`. The cache stores your poisoned copy and serves it to every later visitor.
- **Cache deception**: you trick the cache into storing a *victim's private* page (append `/account/foo.css`); the cache keys on the extension, caches the authenticated HTML, and you fetch it.

## How it works
Caches key on method+host+path (and some headers). Any input that influences the response but is NOT in the key is "unkeyed" and poisonable: `X-Forwarded-Host/Scheme/For`, `X-Host`, cookies, `Accept`, weird params. Find a reflected unkeyed input, confirm the response is cacheable (`X-Cache: hit`, `Age`), then poison.

## How an attacker thinks
"What does the app reflect that the cache ignores? If I can reflect into a script/link/redirect and that response caches, I get stored XSS or open-redirect for everyone. For deception: does `/profile` also return cached if I add `.css`?" They watch `X-Cache`, `Age`, `CF-Cache-Status`.

## How to prove it (every variant)
- Add `X-Forwarded-Host: canary` → look for `canary` in body/headers; confirm `X-Cache: hit` on a clean follow-up.
- Unkeyed query params, `Accept-Language`, fat GET, cookie-based.
- Cache deception: request `/account.css`, `/account/x.js`, `;.css`, encoded `%2e` — see if private content is cached.

## How to fix it (blue team)
Don't reflect request headers into responses. Add every input that affects output to the cache key (`Vary` or CDN config). Cache only truly static, non-personalized content; mark private responses `Cache-Control: no-store`. Normalize paths at the edge.

## Test it in this toolkit
Active: **Web Cache Poisoning Prober** (`cache-poisoning-prober.js`). Passive: **Cacheable Sensitive Response Detector**. Payloads: `payloads/cache-poisoning/`.

## References
- OWASP: [Web Cache Security](https://cheatsheetseries.owasp.org/cheatsheets/Web_Cache_Security_Cheat_Sheet.html)
- PortSwigger: [Web cache poisoning](https://portswigger.net/web-security/web-cache-poisoning) · [Cache deception](https://portswigger.net/web-security/web-cache-deception)
