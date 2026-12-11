# DOM Clobbering

> Injecting named HTML elements (no JavaScript needed) to overwrite JS variables/APIs the page relies on, turning limited HTML injection into XSS or logic bypass.

## What it is
Browsers expose elements with `id`/`name` as global properties and on `document`. If a page reads `window.config` or `document.getElementById('x')`-style globals that an attacker can "clobber" with injected markup, you can override those values — even where `<script>` is blocked (sanitized HTML, no-JS sinks).

## How it works
Inject `<a id="config" href="//attacker">` and `window.config` may now resolve to that anchor; `<form name="x"><input name="y">` builds `x.y`. Clobbering a sink like `window.someConfig.url` or a cached `document.cookie`-ish lookup can redirect script loads, bypass checks, or feed an existing XSS sink — classic in HTML-sanitizer-protected apps (DOMPurify allows names by default).

## How an attacker thinks
"HTML is allowed but scripts are stripped. What globals does the page read that I can clobber with `id`/`name`? Can I point a script/src/URL global at my host, or flip a boolean guard? Two-level clobbering (`<form name=a><input id=b>`) reaches `a.b`." They read the page JS for `window.X`/`document.X` reads.

## How to prove it (every variant)
- Grep the JS for globals read without declaration and for `document.<name>` access.
- Inject `<a id=NAME>`, `<img name=NAME>`, and two-level `<form name=A><input id=B>`.
- Confirm the clobbered value flows into a sink (redirect, script src, config).

## How to fix it (blue team)
Don't rely on DOM globals for security-relevant values; declare variables explicitly and read from trusted sources. Sanitizers: forbid `id`/`name` on untrusted HTML (DOMPurify `SANITIZE_DOM`/`FORBID_ATTR`). Use `Object.freeze` for config; namespace via modules.

## Test it in this toolkit
Active: **XSS DOM Sink Scanner** (flags the sinks/globals to review). Related: [XSS](xss.md).

## References
- OWASP: [DOM Clobbering Prevention](https://cheatsheetseries.owasp.org/cheatsheets/DOM_Clobbering_Prevention_Cheat_Sheet.html)
- PortSwigger: [DOM clobbering](https://portswigger.net/web-security/dom-based/dom-clobbering)
