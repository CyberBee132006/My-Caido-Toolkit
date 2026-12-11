# Recon & Content Discovery Methodology

> How to map an application's attack surface before you test it — the step that decides whether you find the good bugs.

## What it is
Reconnaissance builds the picture: domains, subdomains, hosts, technologies, endpoints, parameters, hidden files, and the app's roles and flows. More surface mapped = more places a bug can hide.

## How it works (the flow)
1. **Scope & orgs**: root domains, ASNs/IP ranges, acquisitions (in scope only).
2. **Subdomains**: passive (CT logs, `crt.sh`, subfinder/amass) + active (DNS brute, permutations) → resolve (dnsx) → probe (httpx) → screenshot.
3. **Content discovery**: directory/endpoint brute (ffuf/feroxbuster) with good wordlists; parse JS for routes/params/secrets (LinkFinder); `robots.txt`, sitemaps, Wayback/gau, `.git`/backup files.
4. **Tech & parameters**: fingerprint stack/versions; enumerate parameters (Arjun); map APIs (Swagger/GraphQL).
5. **App understanding**: roles, auth flows, state-changing actions, trust boundaries — feeds the vuln checklists.

## How an attacker thinks
"Every host, path and parameter is a door. The forgotten staging subdomain, the old `/v1/` API, the parameter only referenced in a JS bundle — that's where the unpatched bug lives." Recon is iterative: new findings feed new recon.

## How to prove / do it
- Keep output organized per target; re-run as scope grows.
- Diff over time (new subdomains/endpoints appear).
- Feed discovered params/endpoints into the active workflows here.

## Blue-team view
Inventory your own surface the same way; remove stale hosts/records (see [subdomain takeover](subdomain-takeover.md)); don't expose debug/staging; strip secrets from JS.

## Test it in this toolkit
Caido sitemap + scope + the passive detectors run automatically as you browse the mapped surface. Checklist: recon area. Tools in `RESOURCES.md`.

## References
- AppSecExplained: [Methodology](https://appsecexplained.gitbook.io/appsecexplained/discovery-recon/methodology) · [Content discovery / recon](https://appsecexplained.gitbook.io/appsecexplained/discovery-recon/content-discovery-recon)
- OWASP: [Attack Surface Analysis](https://cheatsheetseries.owasp.org/cheatsheets/Attack_Surface_Analysis_Cheat_Sheet.html)
