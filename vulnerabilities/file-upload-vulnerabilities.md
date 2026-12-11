# File Upload Vulnerabilities

> **Summary:** The app lets users upload files but doesn't properly restrict type, content, or where they're stored/served — letting an attacker upload a web shell (RCE), stored XSS, or malicious documents. **OWASP:** A05/A03 · **CWE-434**.

## What it is
An upload feature that trusts the filename, the `Content-Type`, or the file contents the client claims. The danger is not the upload itself but whether the server will later **execute** or **serve** the file in a harmful context.

## How it works (the mechanics)
If `evil.php` lands in a web-served directory and the server maps `.php` to the PHP engine, requesting it runs the attacker's code. If an `.svg`/`.html` is served inline, its script runs in the site's origin (stored XSS). Filters fail through double extensions (`shell.php.jpg`), case (`.pHp`), null bytes, magic-byte spoofing (a GIF header in front of PHP), or a dropped `.htaccess` that re-maps types.

## How an attacker thinks
"What extensions does it block vs. allow? Does it check the real bytes or just the name/Content-Type? Where does the file end up, and what URL serves it? Can I control the filename (path traversal) to overwrite something?"

## How to find & prove it
- Walk the matrix in [file-upload payloads](../payloads/file-upload/payloads.txt): extensions, double extensions, `Content-Type` spoof, magic-byte polyglots, `.htaccess`, SVG XSS, traversal filenames.
- Upload a benign marker first (`<?php echo 'PWN'.(7*7); ?>`) and request it back — `PWN49` proves execution without harm.
- For stored XSS, upload an SVG with `onload=alert(document.domain)` and open its URL.

## Impact & escalation
Web shell → **RCE** and full compromise; stored XSS → account takeover; XXE via parsed office/SVG files; DoS via decompression bombs; overwrite of app files via traversal.

## How to fix it (blue team)
- **Allow-list** extensions AND validate real content (magic bytes), not the client `Content-Type`.
- Store uploads **outside the web root** or on a separate, no-execute domain; serve with `Content-Disposition: attachment` and a fixed `Content-Type`.
- Randomize stored filenames; never use the user's filename in the path (stops traversal/overwrite).
- Disable script execution in the upload directory; scan files; cap size/dimensions.

## References
- OWASP File Upload Cheat Sheet · PortSwigger "File upload vulnerabilities".
