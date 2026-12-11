# Subdomain Takeover

> Claiming a cloud resource that a company's DNS still points to but no longer owns — letting you serve content on their trusted subdomain.

## What it is
A `CNAME` (or A/NS) record points `blog.example.com` at a third-party service (S3, GitHub Pages, Heroku, Azure, Fastly…). If that resource is deleted but the DNS record stays ("dangling"), anyone can register the resource name and now controls `blog.example.com`.

## How it works
The attacker finds the dangling record, re-registers the backing resource (bucket/app/page) and serves their own content on the victim's subdomain — enabling phishing, cookie theft (parent-domain cookies), OAuth `redirect_uri` abuse, and CSP/trust bypass.

## How an attacker thinks
"Which subdomains CNAME to a service that returns an unclaimed-resource error? `NoSuchBucket`, GitHub's 'There isn't a GitHub Pages site here', Heroku 'No such app' — those are claimable. Does the parent set cookies for `.example.com` I can now read?" They enumerate subdomains, resolve CNAMEs, and fingerprint responses.

## How to prove it (every variant)
- Enumerate subdomains, resolve CNAMEs, fetch each and match service "unclaimed" fingerprints.
- Confirm the backing resource is actually registrable (don't claim others' infra — document it).
- Assess impact: parent-domain cookies, SSO redirect allow-lists, CSP `*.example.com`.

## How to fix it (blue team)
Remove DNS records the moment a resource is decommissioned (deprovision DNS **before** the resource). Inventory and monitor CNAMEs continuously. Claim/park unused service names.

## Test it in this toolkit
Active: **Subdomain Takeover Fingerprint Prober** (`subdomain-takeover-prober.js`). Checklist: recon area.

## References
- OWASP: [Subdomain Takeover Prevention](https://cheatsheetseries.owasp.org/cheatsheets/Subdomain_Takeover_Prevention_Cheat_Sheet.html)
- Pair with recon tooling (subfinder/amass + dnsx) in `RESOURCES.md`.
