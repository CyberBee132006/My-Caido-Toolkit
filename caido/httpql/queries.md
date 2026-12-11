# HTTPQL hunting queries (Caido Search)

Paste these into the **Search** bar to triage traffic fast. Syntax verified against the
official HTTPQL reference.

**Format:** `namespace.field.operator:value` — e.g. `resp.code.eq:200`.
**Namespaces:** `req`, `resp`, `preset`, `row`, `source`.
**Operators:** `eq ne gt gte lt lte` (numbers/dates), `cont ncont` (contains, case-insensitive),
`like nlike` (SQLite `%`/`_`), `regex nregex` (Rust regex, **no look-ahead**).
Combine with `AND` / `OR` and parentheses. `regex` is case-sensitive unless you use `(?i)`.

---

## Finding your own test traffic
```
req.header.cont:"X-Bug-Test"              # the tag added by the Match & Replace rule
source:"replay" OR source:"automate"      # traffic you generated (Search only)
```

## Interesting responses
```
resp.code.gte:500                         # server errors — often where bugs live
resp.code.eq:401 OR resp.code.eq:403      # access-controlled endpoints (bypass targets)
resp.code.gte:300 AND resp.code.lt:400    # redirects (open-redirect hunting)
resp.roundtrip.gt:5000                    # slow responses (time-based inj / heavy endpoints)
```

## Reflection / XSS leads
```
resp.body.cont:"cxss"                     # find your XSS canary reflected
req.query.cont:"<" OR req.query.cont:"\""  # params carrying XSS metacharacters
```

## SQL / error disclosure
```
resp.body.regex:"SQL syntax|ORA-[0-9]{5}|PSQLException|SQLite|Unclosed quotation"
resp.body.regex:"(?i)(Traceback|Fatal error|Stack trace|Exception in thread)"
```

## Secrets & sensitive data
```
resp.body.regex:"AKIA[0-9A-Z]{16}"                 # AWS access key id
resp.body.regex:"eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\."   # JWTs
resp.body.regex:"-----BEGIN [A-Z ]*PRIVATE KEY-----"
resp.body.regex:"(?i)(api[_-]?key|secret|password|token)\"?\\s*[:=]"
```

## Auth / session
```
resp.header.cont:"Set-Cookie" AND resp.header.ncont:"HttpOnly"
resp.header.cont:"Set-Cookie" AND resp.header.ncont:"Secure"
req.header["Authorization"].cont:"Bearer"
```

## CORS
```
resp.header.cont:"Access-Control-Allow-Origin"
resp.header.cont:"Access-Control-Allow-Credentials"
```

## Juicy endpoints & parameters
```
req.path.regex:"(?i)(admin|internal|debug|actuator|swagger|graphql|api/|\\.git|\\.env)"
req.query.regex:"(?i)(url|redirect|next|return|dest|file|path|id|user|account)="
req.method.ne:GET                         # state-changing requests (CSRF / logic targets)
req.ext.eq:.js                            # JS files — read them for endpoints & secrets
```

## File types & surface mapping
```
req.ext.eq:.json OR req.ext.eq:.xml       # API responses
req.path.cont:"/api/"                      # API surface
req.host.cont:"target.com" AND resp.code.eq:200
```

## Narrowing by row / excluding noise
```
preset:"No Images"                         # if you created a no-images preset
req.path.nregex:"\\.(png|jpg|jpeg|gif|svg|woff2?|css|ico)$"   # hide static assets
```

---
### Tips
- A bare string like `"password"` expands to `(req.raw.cont:"password" OR resp.raw.cont:"password")`.
- `req.ext.eq` needs the leading dot: `req.ext.eq:.php`.
- Rust regex has no look-ahead/behind — rewrite those as plain alternations.
- Use `//` single-line or `/* */` multi-line comments to disable parts of a query while testing.
