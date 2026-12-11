# BugHunter Toolkit — Caido plugin

Adds a **BugHunter** page to the Caido sidebar with three tabs:

- **Payloads** — curated, copy-ready probes grouped by vuln class (XSS, SQLi, command injection, SSRF, SSTI, XXE, traversal, open-redirect, NoSQLi, CRLF). "Copy all" copies only the payload lines, not the comments.
- **Methodology** — an OWASP-Top-10 testing checklist you tick off as you go.
- **HTTPQL** — a cheat-sheet of filters to paste into the HTTP History bar.

It is fully self-contained (no backend, no network), so it works offline. The exhaustive payload library lives in [`/payloads`](../../payloads) and the deep per-class write-ups in [`/vulnerabilities`](../../vulnerabilities).

## Install (no build needed)

This plugin is hand-written plain JS — no `pnpm build` required.

1. Zip the two files so `manifest.json` sits at the **root** of the zip:
   ```bash
   cd plugins/bughunter-toolkit
   zip bughunter-toolkit.zip manifest.json script.js
   ```
2. In Caido: **Settings → Plugins → Install Package**, pick `bughunter-toolkit.zip`.
3. Open **BugHunter** in the left sidebar.

## Install from source (dev)

In Caido: **Plugins → Install from dev** and point it at this folder (`plugins/bughunter-toolkit/`). Caido reads `manifest.json` and loads `script.js`.

## Editing

- Add a payload: drop a line into the right array in `PAYLOADS` in `script.js`. Lines starting with `# ` render as dim comments.
- Add a checklist step: edit `METHODOLOGY`.
- Add an HTTPQL filter: edit the `HTTPQL` array.
- Styles are injected by `injectStyles()` and use Caido's CSS variables so they follow your theme.

Then reinstall / reload the plugin.

> For **authorised testing only.**
