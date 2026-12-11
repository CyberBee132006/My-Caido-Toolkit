# OAuth 2.0 / SSO attacks

OAuth bugs are logic bugs. Map the flow first (authorization code vs implicit), then attack the trust between the parts.

## High-value tests
- **redirect_uri manipulation** — the #1 OAuth bug. Try:
  - `redirect_uri=https://evil.com`
  - `redirect_uri=https://TARGET.evil.com`
  - `redirect_uri=https://TARGET/callback/../../evil`
  - open-redirect on an allowed host to bounce the `code`/token to you
  - path/subdomain/parameter confusion (`redirect_uri=https://TARGET@evil.com`)
- **state parameter missing/not validated** → CSRF on the login (account takeover by forcing your code).
- **code reuse / no expiry** → replay an authorization `code`.
- **Leaking code/token via Referer** when the callback page loads third-party resources.
- **Implicit flow token in URL fragment** — steals via open redirect / XSS.
- **Pre-account takeover** — sign up with victim's email before they use SSO; provider links accounts.
- **scope escalation** — request more scopes than the client should get.
- **id_token / JWT validation** (OIDC) — alg:none, wrong `aud`/`iss`, unsigned. See [JWT](../jwt/techniques.md).

## PoC idea (redirect_uri takeover)
Send the victim an authorization URL with your `redirect_uri`; their `code` lands on your server; you exchange it for their token.

Tools: Burp, EsPReSSO extension, oauth flow in the browser devtools.
