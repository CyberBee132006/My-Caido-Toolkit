# BugHunter Recon Companion (Chrome extension)

A passive recon sidekick that runs in your browser as you manually walk a target.
It reads **only the page your browser already loaded** — it sends no extra
requests — and surfaces, per origin:

- **Tech fingerprint** (React/Vue/Angular/Next/WordPress/jQuery, CSRF, GraphQL)
- **Likely secrets** (AWS/Google/Slack/Stripe/GitHub keys, JWTs, bearer tokens,
  `apikey=…` style assignments) found in the HTML and inline scripts
- **Endpoints/paths** referenced on the page and in inline JS
- **Interesting params** already present on links/forms (id, redirect, file, token…)

and gives you one-click **Copy origin for Caido scope** (emits `*.host` + `host`)
and **Copy endpoints**, so you can paste straight into Caido → Scope / a target list.

## Install (unpacked)
1. Chrome → `chrome://extensions` → toggle **Developer mode** (top right).
2. **Load unpacked** → select this `extension/` folder.
3. Browse your authorized target. Click the extension icon to see findings for
   the current origin. Reload a page if you opened the popup before it scanned.

## How it fits the toolkit
- It's the "walk the app and notice things" layer; `tools/recon/recon.sh` is the
  automated crawl. Copy the scope it gives you into Caido, then let the passive
  workflows and active probers do the deep work.
- Secrets/endpoints it finds are leads — verify before reporting.

## Notes & limits
- Only inline scripts are scanned; external `.js` files are fetched by the page
  itself, so what's parsed/visible is covered, but it doesn't re-download bundles.
  For deep JS secret mining use `jsluice` in the recon pipeline.
- No icons are bundled (keeps it dependency-free); Chrome shows a default puzzle
  icon. Drop PNGs in and reference them under `icons` in `manifest.json` if you want.
- **Authorized testing only.** This is a passive reader; keep it that way.
