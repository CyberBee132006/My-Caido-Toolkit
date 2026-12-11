# LDAP & XPath Injection

> Breaking out of an LDAP search filter or an XPath query by injecting their metacharacters — classic authentication bypass and data extraction against directory- and XML-backed apps.

## What it is
Apps that authenticate or search against an LDAP directory or an XML document build a filter/query string from user input. Unsanitised input lets you alter the logic — e.g. turn a login filter into "always true", or enumerate attributes/nodes.

## How it works
- **LDAP**: filter `(&(uid=INPUT)(password=INPUT))`. Inject `*` or `*)(uid=*))(|(uid=*` to match everything, or `admin)(|(password=*)` to bypass the password clause. Special chars: `* ( ) \ / NUL | &`.
- **XPath**: query `//user[name/text()='INPUT' and pass/text()='INPUT']`. Inject `' or '1'='1` to make it always true, or blind-extract the XML node-by-node with `substring()` and `count()`.

## How an attacker thinks
"This login talks to AD/LDAP or an XML user store. The same tautology tricks as SQLi apply, but with LDAP/XPath syntax. Wildcards return all records; boolean-true logs me in; blind boolean lets me dump the whole directory/document." Error messages (`javax.naming`, `XPathException`) confirm the backend.

## How to prove it (every variant)
- Auth bypass: `*`, `*)(uid=*`, `' or '1'='1`, `x' or name()='username' or 'x'='y`.
- Error-based: send a lone `'`, `)`, `(` and watch for LDAP/XPath exceptions.
- Blind extraction: XPath `substring(//user[1]/password,1,1)='a'` style; LDAP attribute wildcards.

## How to fix it (blue team)
Escape per context (LDAP: RFC 4515 escaping of filter chars; XPath: avoid string concatenation, use parameterised XPath / precompiled expressions with variables). Validate input against an allow-list. Prefer safe APIs/libraries. Enforce least privilege on the directory bind account.

## Test it in this toolkit
Active: **LDAP Injection Prober** and **XPath Injection Prober**. Payloads: `payloads/ldap-xpath/`.

## References
- OWASP: [LDAP Injection Prevention](https://cheatsheetseries.owasp.org/cheatsheets/LDAP_Injection_Prevention_Cheat_Sheet.html) · [XPath Injection](https://cheatsheetseries.owasp.org/cheatsheets/Injection_Prevention_Cheat_Sheet.html)
- PortSwigger: [LDAP injection](https://portswigger.net/web-security/sql-injection) (injection family)
