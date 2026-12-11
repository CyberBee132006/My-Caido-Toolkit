# Security Audit — My-Caido-Toolkit

**Scope:** this application itself — the static website (`index.html`, `assets/app.js`,
`assets/style.css`), the Caido frontend plugin (`plugins/bughunter-toolkit/`), the 64
workflow scripts (`caido/workflows/`), and the repository as a whole (secrets, config).
**Method:** white-box code review (source → sink tracing), secrets sweep, and a review of
the deployment surface.
**Date:** 2026-12-11 · **Result:** No vulnerabilities found. Two defense-in-depth
hardenings applied.

> "Proper authentication" note: this is a **static site with no backend, no login, no
> server-side state, and no user-supplied input that is stored or reflected.** There is no
> authentication layer to test because there is nothing to authenticate against — every
> byte is public, read-only content served as files. That *absence* is itself the correct
> and safest design for a payload/reference site, and it's confirmed below.

---

## Summary

| Area | Finding | Severity |
|---|---|---|
| Secrets in repo | None committed (only payload/explainer *example* strings) | ✅ Clean |
| Website — stored/DOM XSS | Markdown renderer escapes first + scheme-checks links; all dynamic values escaped; no external input reflected; no `eval`/HTML-from-URL/HTML-from-localStorage | ✅ Safe |
| Caido plugin | Static data only — no `sdk.requests`/network/cookie access; its single `innerHTML` runs every line through `esc()` | ✅ Safe |
| Workflows | Run server-side in Caido's QuickJS; send probe traffic **by design**; no shell/`exec`, no secrets; authorized-use banners present | ✅ Safe (intended) |
| Deployment | GitHub Pages over HTTPS (github.io is HSTS-preloaded); no response-header control | ⚠ Mitigated via meta tags |

**Risk rating: LOW.** This is a reference/payload site, not an app that processes user
data. The realistic worst case was *stored XSS via a malicious Markdown/JSON file added to
the repo* — and the renderer already neutralizes that. Hardenings below reduce it further.

---

## What was checked, and why it's safe

### 1. The Markdown renderer (`assets/app.js` → `renderMarkdown` / `inline`)
This is the only place repo content becomes HTML. It is safe because:
- **It HTML-escapes the whole line first** (`escapeHtml` on `&<>"'`) *before* re-introducing
  a tiny fixed set of tags (`<code>`, `<strong>`, `<a>`, headings, tables, lists). An
  attacker-supplied `<script>` or `"` in content is already entity-encoded, so it cannot
  break out of text or an attribute.
- **Links are scheme-checked.** Only `^https?://` URLs become external `<a href>` (with
  `target="_blank" rel="noopener"`); `.md`/`.txt` become in-app links; `#...` become
  anchors; **anything else — including `javascript:` — is dropped to plain text.**
- The rendered content comes from the **repo's own files**, not from any request parameter,
  form field, URL fragment, or `localStorage` value — so there is no untrusted external
  input path into the DOM in the first place.

### 2. The render functions (lists, payloads, workflows, checklist, stats)
Every dynamic value written into the DOM — titles, summaries, paths, categories, checklist
text, tags, domain names — is passed through `escapeHtml()`. `localStorage` is used only to
store an array of checklist **ids**, which are compared (`Set.has`) and never injected as
HTML. No `eval`, no `new Function`, no `document.write`, no HTML built from `location.*`.

### 3. The Caido plugin (`plugins/bughunter-toolkit/script.js`)
- 100% self-contained: **no network, no `sdk.requests`/`sdk.findings`, no
  `document.cookie`, no proxy/request data** touches the UI.
- Its one `innerHTML` (the payload list) maps over the static `PAYLOADS` object and runs
  **every line through `esc()`**. All other text uses `.textContent`.
- The manifest declares a single `frontend` plugin with no elevated capabilities.

### 4. The workflows (`caido/workflows/`)
These intentionally send crafted probe requests (active) or inspect traffic (passive) —
that is the product. Reviewed for *unintended* danger: **no shell execution, no `exec`, no
`child_process`, no secrets, no exfiltration.** The `eval`/`innerHTML` strings that showed
up in a grep are **sink-name literals inside detector logic** (e.g. the DOM-XSS scanner
lists sink names to search for), not executed code. Active (traffic-sending) workflows are
clearly separated in the UI and carry **"authorised targets only"** banners.

### 5. Secrets & configuration
A sweep for AWS keys, GitHub tokens, Slack tokens, Google/OpenAI keys, private-key PEM
blocks, and hard-coded `password=`/`secret_key=` assignments found **nothing** outside the
intentional example payloads in `/payloads` and `/vulnerabilities`. `.gitignore` covers
`.env`. The git author email is used only for local commit identity.

---

## Hardenings applied in this audit

1. **Content-Security-Policy (meta tag in `index.html`).** `script-src 'self'` (no inline
   or remote scripts can execute), `object-src 'none'`, `base-uri 'none'`,
   `frame-ancestors 'none'` (anti-clickjacking), `form-action 'none'`, `img-src 'self'
   data:` (for the inline SVG favicon). This shrinks the blast radius of any *future*
   content bug to near zero even though none exists today.
2. **`Referrer-Policy: no-referrer` (meta tag).** The site never leaks the visited path to
   the external links it points at.

> Why meta tags and not headers: **GitHub Pages does not let you set response headers.** If
> you later move the site behind Cloudflare, Netlify, or a Caido-adjacent host, promote
> these to real headers and add `Strict-Transport-Security` and
> `X-Content-Type-Options: nosniff` (github.io already sends HSTS and is HSTS-preloaded).

---

## Recommendations (optional, not blocking)

- Keep the renderer's **escape-first** discipline if you add Markdown features later; never
  switch to an `innerHTML`-of-raw-content shortcut.
- If you ever accept **community PRs** that add `.md`/`.json` content, the CSP + escaping
  already contain stored-XSS, but a CI check that lints new files for raw `<script>`/`on*=`
  is cheap insurance.
- Keep active (traffic-sending) workflows behind their **"authorised targets only"** labels
  — that's a safety control, not just a note.

---
*This audit covers the toolkit's own code and deployment. It does not authorize testing of
any third-party system; the active workflows are for targets you own or are explicitly
permitted to test.*
