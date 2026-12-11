# OAuth 2.0, OIDC & SAML (SSO) Attacks

> Flaws in delegated-auth and single-sign-on flows that let an attacker take over accounts or forge identity assertions.

## What it is
OAuth2/OIDC and SAML let a third party prove who you are. The flows have many moving parts (redirects, tokens, assertions, signatures) and are a rich source of account-takeover bugs when any step is validated loosely.

## How it works (common flaws)
- **OAuth/OIDC**: `redirect_uri` not strictly matched → steal `code`/token via open redirect or path tricks; missing/absent `state` → CSRF on the callback; `code` reuse/leak via Referer; implicit-flow token leakage; `response_type`/`response_mode` confusion; mixing accounts by email without verifying `email_verified`; PKCE missing on public clients.
- **SAML**: signature not verified or verified on the wrong element; **XML Signature Wrapping (XSW)**; comment-truncation (`admin@x.com<!---->.evil`); unsigned assertions accepted; audience/recipient not checked; replay.

## How an attacker thinks
"Can I bend `redirect_uri` to my host? Is `state` present and checked? Does the app trust email over the IdP subject? For SAML — is the signature actually verified, and over the whole assertion? Can I wrap or tamper the XML?" They aim for full account takeover.

## How to prove it (every variant)
- Tamper `redirect_uri` (subdomain, path, `@`, `//`, encoded) and watch for code leak.
- Drop/replay `state`; reuse an auth `code`; downgrade to implicit.
- SAML: strip the signature, swap assertion, XSW, comment-injection in NameID; replay an old assertion.

## How to fix it (blue team)
Exact-match `redirect_uri` (no wildcards); require and verify `state` and PKCE; one-time, short-lived codes; verify `email_verified` and bind to IdP subject. SAML: verify the signature over the correct, canonicalized element; check audience/recipient/NotOnOrAfter; reject unsigned/duplicated assertions.

## Test it in this toolkit
Payloads: `payloads/oauth/`. Related: [Open Redirect](open-redirect.md), [JWT attacks](jwt-attacks.md), [CSRF](csrf.md).

## References
- OWASP: [OAuth2](https://cheatsheetseries.owasp.org/cheatsheets/OAuth2_Cheat_Sheet.html) · [SAML Security](https://cheatsheetseries.owasp.org/cheatsheets/SAML_Security_Cheat_Sheet.html)
- PortSwigger: [OAuth](https://portswigger.net/web-security/oauth) · [SAML](https://portswigger.net/web-security/saml)
