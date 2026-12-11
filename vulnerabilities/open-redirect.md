# Open Redirect

> **Summary:** The app redirects users to a URL taken from a parameter without validating it, so
> an attacker can send victims to a malicious site under the trust of the real domain.
> **CWE-601**. Low severity alone, but a powerful **chaining** primitive.

## What it is
A redirect parameter (`?next=`, `?returnUrl=`, `?redirect=`) is used to build a `Location` header
or client-side navigation without checking the destination. The attacker crafts a link on the
*legitimate* domain that bounces the victim to an attacker site.

## How it works (the mechanics)
`https://trusted.com/login?next=https://evil.com` → after login the server sends
`Location: https://evil.com`. The link looks trustworthy (trusted.com) but lands on evil.com.
Naive filters ("must start with `/`") are defeated by `//evil.com`, `/\evil.com`,
`https:/evil.com`, `trusted.com@evil.com`, and encoding tricks.

## How an attacker thinks
1. "Which params control a redirect?" (next, return, url, dest, continue, redirect_uri...)
2. "Does my host end up in the `Location` header or a client-side `location=`?"
3. "Bypass the filter" with slashes, `@`, encoded, or whitelist-suffix tricks.
4. "Chain it" — the real value is in combinations: OAuth `redirect_uri` token theft, phishing on
   a trusted domain, SSRF filter bypass, or sending a stolen XSS payload to a trusted-looking URL.

## How to find & prove it (every variant)
- **Passive:** the *Open Redirect Sniffer* flags redirect params that influence `Location`.
- **Active:** the *Open Redirect Prober* injects evil-host bypass payloads and checks the
  `Location`/meta-refresh.
- **Payloads:** `payloads/open-redirect/payloads.txt`.
- **Prove it:** show the response redirecting to a host you control. For OAuth, show a crafted
  `redirect_uri` that would deliver the `code`/token to the attacker (highest impact — report
  that chain explicitly).
- Try every bypass form; filters commonly block `https://evil.com` but allow `//evil.com`.

## Impact & escalation
Phishing with the trusted domain's credibility; **OAuth/SSO token or authorization-code theft**
(serious); bypassing SSRF/redirect allow-lists; and lending legitimacy to malware links.

## How to fix it (blue team)
1. **Don't use user-supplied URLs for redirects.** Map a short key to a server-side URL, or only
   allow **relative paths** (and reject anything with a scheme or `//`).
2. If external redirects are required, **allow-list** exact hosts and show an interstitial
   warning for off-site destinations.
3. For OAuth, **exact-match `redirect_uri`** against registered values (no wildcards/prefixes).

## References
- OWASP Unvalidated Redirects: https://cheatsheetseries.owasp.org/cheatsheets/Unvalidated_Redirects_and_Forwards_Cheat_Sheet.html
- PortSwigger (DOM-based) open redirect: https://portswigger.net/web-security/dom-based/open-redirection
