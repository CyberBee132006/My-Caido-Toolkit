# Passive workflows

Each `.js` file is a complete Caido **Passive** workflow Javascript-node `run()` function.
They observe proxied traffic and automatically raise **Findings** — no interaction needed.

## Wiring (same for all)
```
On Intercept Response  ->  In Scope  ->  Javascript (paste the file)  ->  Passive End
```
(For the one request-based check, use *On Intercept Request* instead.) Then **Save + Enable**.
See [../../../INSTALL.md](../../../INSTALL.md#passive-workflows) for the click-by-click guide.

| File | Detects | Sends extra traffic? |
|---|---|---|
| `security-headers-audit.js` | Missing CSP/HSTS/X-Frame-Options/etc on HTML pages | No |
| `reflected-input-detector.js` | Un-encoded reflection of params (possible XSS) | No |
| `error-signature-detector.js` | SQL errors & stack traces (possible SQLi / info leak) | No |
| `secrets-in-response.js` | Cloud keys, tokens, JWTs, private keys, PII | No |
| `cors-misconfig.js` | Dangerous Access-Control-Allow-* combinations | No |
| `cookie-security-flags.js` | Set-Cookie missing Secure/HttpOnly/SameSite | No |
| `open-redirect-sniffer.js` | Redirect params that influence the Location header | No |
| `tech-disclosure.js` | Server/version banners (CVE recon) | No |
| `sensitive-file-exposure.js` | .git/.env/backups/directory listings | No |
| `auth-403-bypass.js` | Auto-retries 401/403 with IP-spoof headers | **Yes** ⚠ |

> **Noise & duplicates:** passive checks fire on matching traffic and may create repeat
> Findings. The scripts guard with content-type/status checks to limit this. To harden
> dedup further, you can insert a **Check Finding** node before heavy checks. Keep
> `auth-403-bypass.js` disabled unless you specifically want active 403-bypass probing.
