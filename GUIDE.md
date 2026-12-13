# Step-by-step guide — install & use the toolkit

This is the hands-on manual: how to install Caido, load **everything in this repo**, and actually use the plugin, workflows, match & replace rules, HTTPQL queries, payloads and the checklist in a real engagement. Follow it top to bottom the first time.

> **Rule zero:** only test targets you own or are explicitly authorized to test (a signed pentest scope, a bug-bounty program's in-scope list, or a deliberately vulnerable lab). Everything below assumes that.

---

## 0. Get the repo

```bash
git clone https://github.com/praneeth132006/My-Caido-.git
cd My-Caido-
```

You now have `caido/` (workflows, match-replace, HTTPQL), `payloads/`, `vulnerabilities/`, `plugins/`, and this website.

---

## 1. Install Caido

1. Download Caido for your OS from **caido.io/download** and run it. Caido is a client + a local server; the desktop app bundles both.
2. Launch it, create/first-run a **Project** (top-left project picker). A project stores history, scope, findings and workflows — use one project per target.
3. Configure your browser to proxy through Caido:
   - Easiest: install the **Caido CA certificate** (Caido → *Settings → Certificate* → download, then trust it in your OS/browser) and point your browser at Caido's proxy (default `127.0.0.1:8080`), e.g. with the FoxyProxy extension.
   - Browse your target; requests should appear in **HTTP History**.

---

## 2. Set your scope first (do this every engagement)

1. Go to the **Scope** page → add your in-scope hosts (e.g. `*.target.com`). Add out-of-scope hosts too.
2. In **Settings → Passive workflows** you can restrict workflows to in-scope traffic so you don't scan third parties.
3. This keeps the passive workflows (next section) quiet and legal.

---

## 3. Load the scanning workflows

Workflows run server-side JavaScript. This repo ships the logic as ready-to-paste `run()` functions (guaranteed to work across Caido versions) rather than brittle exported graphs.

### 3a. Create a workflow
1. Open the **Workflows** page → **＋ New workflow**.
2. Pick the type:
   - **Passive** — runs automatically on every proxied request/response. Use for the files in [`caido/workflows/passive/`](caido/workflows/passive/README.md).
   - **Active** — runs when you right-click a request → *Run workflow*. Use for [`caido/workflows/active/`](caido/workflows/active/README.md).
   - **Convert** — transforms bytes (e.g. encode a payload). Use for [`caido/workflows/convert/`](caido/workflows/convert/README.md).

### 3b. Wire the nodes
A minimal passive/active workflow is three nodes:

```
On Intercept Request/Response  →  Javascript  →  (End)
```

1. Drag an **On Intercept Request** (and/or **Response**) start node onto the canvas.
2. Drag a **Javascript** node and connect the start node's output into it.
3. Open the Javascript node, delete the sample, and **paste the entire `run()` from the repo file** (e.g. `caido/workflows/passive/security-headers-audit.js`). Each file is heavily commented so you can tweak it.
4. Save. Name the workflow after the file.
5. Repeat for each workflow file you want. Start with these high-value ones:
   - Passive: `security-headers-audit`, `secrets-in-response`, `reflected-input-detector`, `cors-misconfig`.
   - Active: `xss-prober`, `sqli-prober`, `ssrf-prober`, `ssti-prober`.

### 3c. Use them
- **Passive**: just browse the target — Findings appear on the **Findings** page automatically.
- **Active**: right-click a request in History/Replay → **Run workflow** → pick the prober. It mutates a parameter, re-sends, and raises a Finding if the signal matches (a reflected marker, a DB error, a time delay).
- Tip: active probers are noisy by design (they send many variants). Run them on one request at a time while you watch.

---

## 4. Install the BugHunter plugin (in-app payloads + checklist)

The plugin adds a **BugHunter** page *inside* Caido with copy-ready payloads, a methodology checklist and an HTTPQL cheat-sheet — so you don't leave the tool.

### Option A — install the packaged zip (no build)
```bash
cd plugins/bughunter-toolkit
zip bughunter-toolkit.zip manifest.json script.js
```
Then in Caido: **Settings → Plugins → Install Package** → choose `bughunter-toolkit.zip`. Open **BugHunter** in the left sidebar.

### Option B — install from the dev folder
In Caido: **Plugins → Install from dev** and point it at `plugins/bughunter-toolkit/`. Caido reads `manifest.json` and loads `script.js`.

### Using it
- **Payloads tab** — pick a class, hit **Copy all**, paste into Replay/Intruder-style testing.
- **Methodology tab** — tick the OWASP pass as you go.
- **HTTPQL tab** — copy a filter into History (next section).

---

## 5. Load the match & replace rules

Match & replace rewrites requests/responses automatically — great for injecting test headers or neutralising client-side defenses.

1. Open **Match & Replace** → **＋ New rule**.
2. Recreate each rule from [`caido/match-replace/rules.json`](caido/match-replace/README.md): set the *section* (request header/body, response…), the *matcher* (string/regex) and the *replacement*.
3. Useful starters included: add a test `Origin`/`X-Forwarded-For`, strip `Content-Security-Policy` in responses (to debug XSS), force `X-Forwarded-Host`.
4. Toggle a rule on only while you need it.

---

## 6. Hunt with HTTPQL (filter the history fast)

HTTPQL is Caido's query language for History/Search. Paste these into the filter bar (full list in [`caido/httpql/queries.md`](caido/httpql/queries.md)):

```
resp.code.gte:500                         # server errors — bugs hide here
req.method.eq:"POST"                      # state-changing requests
req.ext.eq:".js"                          # JS files → endpoints & DOM sinks
resp.raw.cont:"SQL syntax"                # reflected SQL errors
resp.raw.regex:"AKIA[0-9A-Z]{16}"         # possible AWS keys
req.query.cont:"redirect"                 # open-redirect candidates
preset:"In Scope"                         # limit to your scope
```

Combine with `AND`/`OR`. Regex is Rust-flavoured (no look-ahead).

---

## 7. Use the payload library

- In this website, the **Payloads** tab lets you browse every set and **Copy all**.
- On disk they live in [`payloads/`](payloads/README.md), one folder per class.
- Workflow: find an injection point → copy the matching set (e.g. `payloads/ssti/payloads.txt`) → send each in **Replay** (duplicate the request, swap the parameter) → watch for the tell described in the matching [vulnerability explainer](vulnerabilities/00-overview.md).
- For broader fuzzing use the wordlists in `payloads/fuzz-wordlists/` with ffuf/Caido Automate, and the community collections linked in [RESOURCES.md](RESOURCES.md) (SecLists, PayloadsAllTheThings, nuclei).

---

## 8. Run an engagement with the checklist

The **Checklist** tab is 300+ checks across 12+ areas (web, API, mobile, cloud, network/AD, LLM, red team, CI/CD and more), harvested from a full pentest-tracker plus extra brainstormed checks.

1. Pick your area (e.g. **Web Application**) in the area filter.
2. Work **top to bottom by phase** — it's ordered as a methodology (recon → mapping → config → auth → session → authz → injection → client → logic → files → advanced → report).
3. Tick items as you clear them. **Progress is saved in your browser** (localStorage), so you can close the tab and come back.
4. Each check carries standard tags (OWASP/WSTG/CWE/ATT&CK) — use them to write up findings and to map coverage.
5. For *how* to actually test a class, jump to the matching **Vulnerabilities** explainer (what it is → how to prove every variant → how to fix).

### A typical web flow, end to end
1. **Scope** set in Caido (section 2).
2. Browse the whole app with passive workflows on → triage Findings.
3. Walk the **Checklist → Web** phase by phase.
4. For each candidate: open the **Vulnerability** explainer, copy the **Payloads**, test in **Replay**, confirm with an **Active workflow** or HTTPQL.
5. Raise a **Finding** in Caido, rate it (CVSS), capture request/response evidence.
6. Re-test after fixes.

---

## 9. Keep it yours

- Add a payload: drop a line into the right file in `payloads/…` (lines starting with `# ` are comments), then run `python3 web/build_index.py` so the website sees it.
- Add an explainer: add a `vulnerabilities/your-bug.md` in the same template, rebuild the index.
- Add checklist items: extend `web/data/checklist-extra.json`.
- Everything is plain text and commented — read it, break it, improve it.

---

*For authorized testing only. This toolkit teaches you to find bugs so they can be fixed.*

---

## 10. Automation tools (recon → prove → report)

The `tools/` directory automates everything around Caido. Full details in
[TOOLS.md](TOOLS.md); the fast path:

```bash
# one-time: install the recon toolchain (macOS/Linux, needs Go)
./tools/recon/install.sh

# 1) RECON straight into Caido (start Caido first; proxy on 127.0.0.1:8080)
./tools/recon/recon.sh example.com --caido --nuclei
#    → paste caido/scope-include.txt into Caido → Scope; the crawl populates HTTP history

# 2) PROVE: generate context-aware payloads for a reflection you spotted
python3 tools/payload-engine/payloadgen.py xss --reflect-file resp.html --marker CANARY

# 3) BLIND bugs: run an OOB listener, then generate payloads
./tools/oob/listen.sh                         # prints your c6xxxx.oast.fun domain
python3 tools/oob/oob.py --domain c6xxxx.oast.fun

# 4) TRIAGE a confusing response → which bug + which tool
curl -s "https://t.tld/x?id='" | python3 tools/triage/triage.py

# 5) REPORT it (CVSS + HackerOne/Bugcrowd format)
python3 tools/report/report.py -f tools/report/finding.example.json > report.md
```

In the website, the **Tools**, **Labs** and **Dashboard** tabs cover the same flow
interactively (the Dashboard keeps a private findings log in your browser), and the
**BugHunter** Caido plugin now has in-app **Payload Engine** and **OOB** tabs.

> ⚠️ Anything that sends traffic (recon, templates, probes) is for **authorized targets only**.
