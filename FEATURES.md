# Features & How-To

Everything in My-Caido, what it is for, and exactly how to use it. New to the
project? Read the [step-by-step guide](GUIDE.md) and [INSTALL.md](INSTALL.md)
first, then come back here for the full feature map.

> **Authorized testing only.** Use on your own systems, intentionally-vulnerable
> labs, or targets inside a written bug-bounty / pentest scope.

---

## 1. Scan workflows (Caido)

Importable Caido workflows live in `caido/workflows/`. They come in three kinds:

| Kind | Where | What it does | How you run it |
|------|-------|--------------|----------------|
| **Passive** | `caido/workflows/passive/` | Watch every in-scope response as you browse and raise a Finding automatically. No extra requests. | Build once: `On Intercept Response → In Scope → Javascript(this) → Passive End` |
| **Active** | `caido/workflows/active/` | You right-click a request → **Run workflow**. They send crafted probe requests to *prove* a bug across many variants. | `Active Start → Javascript(this) → Active End` |
| **Convert** | `caido/workflows/convert/` | Transform a value in-place (encode, decode, obfuscate) inside Match & Replace or a Convert node. | Drop into a Convert node |

**Read the code in the browser:** open the **Workflows** tab on the site and
click **`</>` View code** on any card (or click its file path) to read the exact
`.js`, line-numbered, with a **Copy** button — then paste `run()` into a Caido
Javascript node. (This is the viewer that replaced the old "path only" cards.)

### Detectors added in this release (regex-driven)

- **CSS Injection / Style-Context Reflection** (passive) + **CSS Injection
  Prober** (active) — finds input reflected into `<style>`, `style="…"` or
  `url()/@import`, then the active prober confirms break-out (selector/`@import`
  exfiltration, or `</style>`→XSS).
- **Source Map Exposure** (passive) — flags `//# sourceMappingURL=` footers,
  `SourceMap` headers, and publicly-served `.map` files that hand attackers your
  original source.
- **JSONP / Reflected Callback** (passive) — detects `callback=`-style endpoints
  whose value wraps the response as `name(...)`: cross-site data theft, plus
  reflected XSS when the callback name is not validated.
- **Serialized Object / Deserialization Surface** (passive) — recognises Java
  (`rO0AB`), .NET ViewState, PHP (`O:`/`a:`), Python pickle, Ruby Marshal and
  node-serialize blobs in cookies/params/body → insecure-deserialization leads.

These join 60+ existing detectors (CORS, CSP, clickjacking, HSTS, secrets,
open-redirect, SSRF/SQLi/SSTI/XXE probers, GraphQL, IDOR, and more). Re-run
`python3 web/build_index.py` after adding or editing any workflow so the site
picks it up.

---

## 2. Recon

Two complementary recon surfaces:

**a) The Chrome recon extension** — `extension/` (see below). Passive, in-browser
endpoint/secret/tech harvesting with one-click copy into Caido scope.

**b) The CLI recon tool** — `tools/recon/`. Scripted discovery (subdomains,
live hosts, endpoints, params) that feeds targets into Caido. See [TOOLS.md](TOOLS.md)
for the full CLI tool set: `recon`, `payload-engine`, `oob`, `authmatrix`,
`sequencer`, `triage`, `report`, `notify`, `intruder`, `exploit`, `mcp`, `session`.

**HTTPQL & Match-Replace** — ready-made Caido queries in `caido/httpql/queries.md`
and tamper rules in `caido/match-replace/rules.json`.

---

## 3. The BugHunter Recon Companion (Chrome extension)

Load unpacked from `extension/` (Chrome → Extensions → Developer mode → Load
unpacked). It runs **passively** on every page — it reads only what your browser
already downloaded and sends **no** requests.

What the popup shows for the current origin:

- **Count chips** — secrets / endpoints / params / third-party hosts / comments
  at a glance (the secrets chip turns red when any are found).
- **Tech** — framework/CDN/generator fingerprint (React, Vue, Angular, Svelte,
  Next, Nuxt, WordPress, Drupal, Django, Laravel, ASP.NET, Rails, Cloudflare,
  Firebase, GraphQL…).
- **Secrets** — high-signal regex matches (AWS, Google, Slack, Stripe, GitHub,
  Twilio, SendGrid, Mailgun, npm, JWT, private keys, basic-auth-in-URL…).
- **Interesting params** — `id`, `redirect`, `url`, `file`, `token`, `callback`,
  `admin`, `role`, and other high-value names found on links/forms.
- **Third-party hosts** — external script origins (supply-chain / SSO surface).
- **Risky comments** — `TODO`/`FIXME`/`password`/`secret` left in page source.
- **Endpoints** — every path/URL referenced, with a **live filter** box.

Buttons: **↻ Rescan** (re-harvests the page), **Copy scope** (host wildcard for
Caido), **Copy endpoints**, **Copy params**, **⬇ JSON** (download the full recon
record). See `extension/README.md` for details and tuning the regexes.

---

## 4. Payload library

Hand-curated payloads per attack class in `payloads/` (XSS, SQLi, NoSQLi,
command injection, SSRF, SSTI, XXE, LFI/traversal, open redirect, CRLF, JWT,
IDOR, GraphQL, request smuggling, prototype pollution, deserialization, CORS,
OAuth, cache poisoning, mass assignment, LLM, and fuzzing wordlists). Browse them
in the **Payloads** tab with a **Copy all** button, or read them straight from
the repo.

---

## 5. Vulnerability explainers

40+ OWASP-plus explainers in `vulnerabilities/` — each covers *what it is, how to
find it, how to prove every variant, and how to fix it*. Cross-linked and
readable in the **Vulnerabilities** tab.

---

## 6. Checklist, Labs & Dashboard

- **Checklist** — 300+ tickable checks across 12 areas, tagged OWASP/CWE/ATT&CK,
  progress saved in your browser.
- **Labs** — curated free practice labs per bug class.
- **Dashboard** — toolkit stats, checklist progress bars, and a private findings
  log (saved in your browser only).

---

## 7. Deployment

- **Source of truth:** the private repo `praneeth132006/My-Caido`.
- **Public site:** auto-published to `cyberbee132006.github.io/My-Caido-Toolkit/` by the
  GitHub Action in `.github/workflows/deploy-to-cyberbee132006.yml` — it builds the
  index and pushes **only the static site** (no git history) to the public
  account. See [DEPLOY.md](DEPLOY.md) for the one-time token setup.

---

## Quick start

1. Install Caido and load the workflows you want (Workflows tab → View code → paste).
2. Load the Chrome extension from `extension/` and browse your target.
3. Copy the host into Caido scope; passive detectors start raising Findings.
4. Right-click requests → Run workflow to prove bugs with the active probers.
5. Track progress in the Checklist and log confirmed bugs in the Dashboard.
