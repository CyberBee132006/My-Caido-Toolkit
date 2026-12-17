# My-Caido — Bug Bounty & Pentest Toolkit for Caido

A complete, **editable** security-testing toolkit built around [Caido](https://caido.io)
(a modern web/API interception proxy, like Burp Suite). It turns a fresh Caido install
into an opinionated bug-hunting workbench:

- **Passive workflows** that flag vulnerabilities automatically as you browse a target.
- **Active workflows** that actively prove a bug with many payload variants on demand.
- A **payload library** covering the OWASP Top 10 (custom-written) plus curated links
  to the best community payload repos.
- **Vulnerability explainers** — for every bug class: *what it is, how it works, how an
  attacker thinks, how to prove it (many payload types), and how to fix it (blue team)*.
- A **static website** (GitHub Pages) to browse everything from your browser.
- A buildable **Caido plugin** that puts the payload library and a methodology checklist
  *inside* Caido.
- A **companion guide** for the fields Caido doesn't natively cover (network, cloud, AI/LLM).

> **Live site:** https://cyberbee132006.github.io/My-Caido-Toolkit/ · **Full feature map & how-to:** [FEATURES.md](FEATURES.md)
> New: the **Workflows** tab now has a built-in **code viewer** (click *View code* on any card), plus regex detectors for **CSS injection** (passive + active), **source-map exposure**, **JSONP callbacks**, and **serialized-object / deserialization**.

### 🚀 Automation layer (`tools/` — see [TOOLS.md](TOOLS.md))
The toolkit also automates the parts Caido can't do alone — a *recon → proxy → prove →
report* pipeline:

- **Auto-recon pipeline** ([`tools/recon`](tools/recon)) — subfinder → httpx → katana →
  gf → nuclei, then hands the whole attack surface to Caido (scope file + proxied crawl).
- **Smart payload engine** ([`tools/payload-engine`](tools/payload-engine)) — context
  detection + chainable WAF-bypass encoders.
- **OOB helper** ([`tools/oob`](tools/oob)) — blind SSRF/XSS/SQLi/RCE/XXE via interactsh.
- **Offline triage** ([`tools/triage`](tools/triage)) — paste a response → likely vuln
  class + which tool to use (no API key).
- **Report generator** ([`tools/report`](tools/report)) — finding → CVSS-scored,
  HackerOne/Bugcrowd-ready markdown.
- **Custom nuclei templates** ([`templates`](templates)) + a Caido-proxy-aware runner.
- **Backend scanner plugin** ([`plugins/bughunter-scanner`](plugins/bughunter-scanner)) —
  replays a request with probes and raises **Findings**; the frontend plugin now has an
  in-app **Payload Engine** and **OOB** generator.
- The website gained **Tools**, **Labs** (hands-on practice per bug class) and a
  **Dashboard** (progress + a private findings log).

Every script and file is **heavily commented** so you can read, understand, and extend it.

---

## ⚖️ Legal & ethical use — read first

This toolkit is for **authorized** security testing only: your own systems, deliberately
vulnerable labs (PortSwigger Web Security Academy, OWASP Juice Shop, TryHackMe, HackTheBox,
VulnHub), and targets covered by a **written bug-bounty scope or pentest contract**.

Testing systems you don't own or have explicit permission to test is **illegal** in most
countries. The authors provide this for education and authorized work only and accept no
liability for misuse. When in doubt: get permission in writing, and stay in scope.

---

## What's inside

```
My-Caido/
├── caido/
│   ├── workflows/
│   │   ├── passive/      # auto-detect bugs on proxied traffic  (paste into a Passive workflow JS node)
│   │   ├── active/       # right-click a request to actively test (Active workflow JS node)
│   │   └── convert/      # encoders / payload transformers       (Convert workflow JS node)
│   ├── match-replace/    # Match & Replace rules (inject test headers, tag traffic)
│   └── httpql/           # HTTPQL hunting queries for the Search page
├── plugins/
│   └── bughunter-toolkit/  # a real Caido plugin (frontend UI) — build with pnpm
├── payloads/             # payload lists by vuln class (hybrid: custom + curated)
├── vulnerabilities/      # the explainers (what / how / think / prove / fix)
├── companion/            # network, cloud, AI/LLM testing guide (outside Caido's scope)
├── assets/               # website CSS/JS
├── web/data/             # generated site index
├── index.html            # the static site entry (GitHub Pages serves from repo root)
├── INSTALL.md            # how to install every piece
├── METHODOLOGY.md        # the end-to-end testing methodology / checklist
└── RESOURCES.md          # curated external tools, labs and payload repos
```

## Quick start

1. **Install Caido** — https://caido.io/download — and proxy your browser through it
   (Caido ships its own CA certificate; install it so HTTPS is intercepted).
2. **Load the passive workflows** so bugs surface automatically while you browse. See
   [INSTALL.md](INSTALL.md#passive-workflows).
3. **Keep the active workflows handy** to prove a finding (right-click → Run workflow).
4. **Browse the payloads & explainers** either on GitHub, or via the website:
   ```bash
   # from the repo root — any static server works
   python3 -m http.server 8000
   # then open http://localhost:8000
   ```
   Or enable **GitHub Pages** (Settings → Pages → Deploy from branch → `main` / root).

## Coverage (OWASP Top 10 and more)

| Area | Passive | Active | Payloads | Explainer |
|---|---|---|---|---|
| Cross-Site Scripting (XSS) | ✅ reflection detector | ✅ context-aware prober | ✅ | ✅ |
| SQL Injection | ✅ error/signature | ✅ error/boolean/time | ✅ | ✅ |
| SSRF | ✅ param sniffer | ✅ OOB prober | ✅ | ✅ |
| Path Traversal / LFI | — | ✅ prober | ✅ | ✅ |
| Command Injection | — | ✅ prober | ✅ | ✅ |
| Open Redirect | ✅ | ✅ | ✅ | ✅ |
| Broken Access Control / IDOR | ✅ 401/403 bypass | ✅ bypass + method | ✅ | ✅ |
| Authentication failures | ✅ cookie flags | — | ✅ | ✅ |
| Security Misconfiguration | ✅ headers/tech | ✅ methods/host | — | ✅ |
| Cryptographic failures | ✅ secrets in responses | — | — | ✅ |
| CORS misconfiguration | ✅ | ✅ | ✅ | ✅ |
| SSTI | — | ✅ | ✅ | ✅ |
| XXE | — | — | ✅ | ✅ |
| NoSQL Injection | — | — | ✅ | ✅ |
| CRLF / Header injection | — | ✅ | ✅ | ✅ |
| JWT attacks | — | ✅ (convert) | ✅ | ✅ |

See [RESOURCES.md](RESOURCES.md) for network / cloud / AI tooling and the companion guide.

## How the pieces fit together

A real test loop looks like this (full detail in [METHODOLOGY.md](METHODOLOGY.md)):

1. **Recon & map** the app through Caido (every request lands in HTTP History).
2. **Passive workflows** colour and flag suspicious responses automatically → Findings.
3. For anything interesting, send it to **Replay** and run an **active workflow** to prove it.
4. Pull **payloads** from `payloads/` (or the site) when you need more variants.
5. Read the matching **explainer** to understand the bug, prove every variant, and write the report.
6. Note the fix (blue-team section) so your report helps the team remediate.

## Contributing / extending

Everything is plain JS, JSON, Markdown, and static HTML — no framework lock-in. Add a new
passive check by dropping a `.js` file in `caido/workflows/passive/` and a payload set in
`payloads/`. Regenerate the website index with `python3 web/build_index.py`.

---
Built as a learning-first toolkit. Read the code, break it, improve it.
