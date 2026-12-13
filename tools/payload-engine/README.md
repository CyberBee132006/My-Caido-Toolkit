# Smart Payload Engine

Context-aware payloads with WAF-bypass encoder chains. Flat lists fail because a
payload that fires in an HTML body does nothing inside a `<script>` string or a
URL param — and most get caught by a WAF on the first try. This fixes both.

```bash
# Detect WHERE your canary reflects, then emit payloads that break out of it:
python3 tools/payload-engine/payloadgen.py xss --reflect-file resp.html --marker CANARY123

# Force a context + layer encoders (applied left→right = url(base64(payload))):
python3 tools/payload-engine/payloadgen.py sqli --context url --encode base64,url

# See every class, context and encoder:
python3 tools/payload-engine/payloadgen.py --list
```

**Classes:** xss, sqli, ssti, lfi, ssrf, redirect, cmdi — each split by injection
**context** (e.g. xss → html / attribute / js / url / waf).

**Encoders (chainable):** `url`, `urldouble`, `html`, `unicode`, `base64`, `mixcase`.

### How context detection works
Point `--reflect-file` at a saved response containing your canary token. The
engine inspects the characters around the token and classifies the reflection as
`js` (inside `<script>`), `attribute` (inside a quoted attribute), `url` (inside
`href`/`src`), or `html` (plain body) — then emits the break-out set for exactly
that context.

### Use with the rest of the toolkit
- Feed the recon pipeline's `gf/xss.txt` / `gf/sqli.txt` candidates in, generate
  tailored payloads, and spray with `qsreplace` through Caido's proxy.
- Pair with the **OOB helper** ([`../oob/`](../oob/)) for blind SSRF/XSS.
- Reflects the same classes as the in-app explainers in `vulnerabilities/`.

> ⚠️ Authorized testing only — your labs or in-scope targets.
