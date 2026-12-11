# XML External Entity (XXE) Injection

> **Summary:** An XML parser that processes external entities lets an attacker read local files,
> perform SSRF, and sometimes achieve RCE/DoS. **OWASP:** A05 (Security Misconfiguration) ·
> **CWE-611**.

## What it is
XML supports *entities*, including **external** ones that load content from a URI. If the server
parses attacker-supplied XML with external entities enabled (the old default in many parsers),
the attacker can define an entity that reads a file or hits a URL, and have its content returned
or exfiltrated.

## How it works (the mechanics)
```xml
<!DOCTYPE root [ <!ENTITY xxe SYSTEM "file:///etc/passwd"> ]>
<root>&xxe;</root>
```
The parser resolves `&xxe;` to the file's contents. Swap the URI for `http://169.254.169.254/...`
to turn XXE into SSRF. When output isn't reflected (**blind XXE**), use an external DTD on your
server to exfiltrate data over OOB channels.

Where XML hides: SOAP APIs, SAML (SSO), SVG/DOCX/XLSX uploads, RSS/Atom, sitemaps, and any
endpoint accepting `application/xml` — sometimes even JSON endpoints that also accept XML.

## How an attacker thinks
1. "Does anything accept XML?" (Content-Type, file uploads, SOAP, SAML.)
2. "Can I inject a DOCTYPE/entity and get it reflected?" → classic file read.
3. "If blind, can I exfiltrate OOB?" (external DTD + parameter entities.)
4. "SSRF via XXE?" Point an entity at internal/metadata URLs.
5. "DoS?" Billion laughs (only with authorization — it can take the service down).

## How to find & prove it (every variant)
- **Payloads:** `payloads/xxe/payloads.txt` (classic read, SSRF, PHP-wrapper base64, blind OOB,
  XInclude, SVG upload, billion laughs).
- **Prove it:**
  - *Classic:* file contents appear in the response (`root:x:0:0:`).
  - *Blind:* host the evil DTD; watch your OOB server receive the exfiltrated file.
  - *SSRF:* entity points at `169.254.169.254` and metadata comes back.
- Try **XInclude** when you can't inject a full DOCTYPE but can control an element, and **SVG/
  Office upload** XXE where file parsing happens server-side.

## Impact & escalation
Local file disclosure (source, secrets), SSRF → cloud credentials, internal network access,
denial of service, and in some parsers RCE (e.g. via `expect://`).

## How to fix it (blue team)
1. **Disable DTDs and external entities** in the XML parser — the definitive fix:
   - Java: `factory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true)`.
   - .NET: `XmlReaderSettings.DtdProcessing = Prohibit`.
   - libxml/PHP: `libxml_disable_entity_loader(true)` (older), don't enable `LIBXML_NOENT`.
2. Prefer **JSON** or less complex formats where possible.
3. Patch/upgrade parsers; validate uploads that are secretly XML (SVG/DOCX).

## References
- OWASP XXE: https://owasp.org/www-community/vulnerabilities/XML_External_Entity_(XXE)_Processing
- PortSwigger XXE labs: https://portswigger.net/web-security/xxe
- OWASP XXE Prevention Cheat Sheet: https://cheatsheetseries.owasp.org/cheatsheets/XML_External_Entity_Prevention_Cheat_Sheet.html
