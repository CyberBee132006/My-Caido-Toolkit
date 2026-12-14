# Tools — the automation layer

Beyond the Caido workflows and payloads, the toolkit ships a set of command-line
tools in [`tools/`](tools/) that automate the parts Caido can't do on its own.
They're small, dependency-light (Python stdlib / Go binaries), and each one
feeds the next — and ultimately feeds **Caido**.

> ⚠️ **Authorized testing only.** Anything that sends traffic (recon, templates,
> probes) must target assets you own or that are in a written scope.

## The flow

```
  recon ─▶ live hosts + URL surface ─▶ Caido (scope + proxied crawl)
             │                               │
             ├─ param triage (gf) ───────────┤
             │                               ▼
  payload-engine ─▶ context-aware payloads ─▶ active workflows
  oob           ─▶ blind-vuln callbacks    ─▶ Findings
  triage        ─▶ "which bug is this?"     ─▶ the right tool
  report        ─▶ submission-ready report  ─▶ HackerOne / Bugcrowd
```

## The tools

| Tool | Folder | What it does |
|------|--------|--------------|
| **Auto-recon pipeline** | [`tools/recon`](tools/recon) | subfinder → dnsx → httpx → naabu → katana → gau → gf → nuclei, then hands the attack surface to Caido (scope file + proxied crawl). One command. |
| **Smart payload engine** | [`tools/payload-engine`](tools/payload-engine) | Detects the reflection **context** and emits break-out payloads, with chainable WAF-bypass encoders (url, base64, unicode, mixcase…). |
| **OOB helper** | [`tools/oob`](tools/oob) | Generates **blind**-vuln payloads (SSRF/XSS/SQLi/RCE/XXE/Log4Shell) for a free interactsh listener — catches bugs the reflected probes miss. |
| **Report generator** | [`tools/report`](tools/report) | Turns a finding into a clean report with an accurate **CVSS 3.1** score and OWASP/CWE links. |
| **Offline triage** | [`tools/triage`](tools/triage) | Paste a response → ranked likely vuln classes + exactly which toolkit piece to use next. No API key. |
| **Nuclei templates** | [`templates`](templates) | 5 custom nuclei templates + a Caido-proxy-aware bulk runner. |
| **Intruder** | [`tools/intruder`](tools/intruder) | Burp-Intruder-style fuzzer — Sniper / Battering-ram / Pitchfork / Cluster-bomb, `§markers§`, payload encoders, grep-match/extract, routes through Caido. |
| **Sequencer** | [`tools/sequencer`](tools/sequencer) | Token randomness/entropy analysis — per-position Shannon entropy + verdict. Catches predictable session/reset tokens. |
| **Session macros** | [`tools/session`](tools/session) | Re-auth macro runner: login → extract token → inject. Keeps you authenticated while fuzzing (feed the token to Caido Match & Replace). |
| **Screenshots gallery** | [`tools/recon/gallery.py`](tools/recon) | Turns gowitness screenshots into a browsable offline HTML gallery **and** a manifest the BugHunter plugin's Screenshots tab loads. |
| **AI / LLM tester** | [`tools/llm`](tools/llm) | "Intruder for chatbots" — fires the OWASP-LLM-Top-10 attack corpus (prompt injection, jailbreaks, system-prompt leak, exfil, insecure output, excessive agency, DoS) at a captured chat request and scores replies (heuristic + optional LLM-judge). |

**These mirror the Burp features Caido lacks** — Intruder, Comparer, Sequencer,
CSRF/clickjacking PoC builders, Organizer and session macros — most of them also
built into the **BugHunter Caido plugin** so you get them inside Caido too. See
[COVERAGE.md](COVERAGE.md) for the full Burp-vs-toolkit map.

## Quick start

```bash
# 1. install the recon toolchain (macOS/Linux, needs Go)
./tools/recon/install.sh

# 2. recon a target straight into Caido (open Caido first, proxy on :8080)
./tools/recon/recon.sh example.com --caido --nuclei

# 3. generate context payloads for a reflection you found
python3 tools/payload-engine/payloadgen.py xss --reflect-file resp.html --marker CANARY

# 4. hunt blind bugs: run the listener, then generate OOB payloads
./tools/oob/listen.sh                       # prints your c6xxxx.oast.fun domain
python3 tools/oob/oob.py --domain c6xxxx.oast.fun

# 5. triage a confusing response
curl -s "https://t.tld/x?id='" | python3 tools/triage/triage.py

# 6. write the report
python3 tools/report/report.py -f tools/report/finding.example.json > report.md

# 7. Intruder-style fuzz (mark positions with §…§ in req.txt)
python3 tools/intruder/intruder.py -r req.txt -a clusterbomb -w users.txt -w pass.txt \
        --proxy 127.0.0.1:8080 --match "Welcome"

# 8. test token randomness (capture ~100 tokens first)
python3 tools/sequencer/sequencer.py tokens.txt

# 9. stay logged in while fuzzing
python3 tools/session/macro.py -c tools/session/session.json --test

# 10. browse recon screenshots (gallery is auto-built by recon.sh)
open recon-example.com-*/screenshots/screenshots-gallery.html

# 11. test a chatbot/LLM (capture the chat request, mark the message with §…§)
python3 tools/llm/llmtest.py -r chat.txt --proxy 127.0.0.1:8080 --report llm-report.md

# 12. access-control matrix — replay every request as admin/user/other/unauth (IDOR/BOLA/privesc)
python3 tools/authmatrix/authmatrix.py --requests ./reqs --roles tools/authmatrix/roles.json \
        --proxy 127.0.0.1:8080 --report authmatrix-report.md

# 13. rank requests by bug-likelihood (attack the top 5%, skip the noise)
python3 tools/triage/score_requests.py --requests ./reqs --top 40 --report triage.md

# 14. diff recon runs to find NEW attack surface (untested = where fresh bugs are)
python3 tools/recon/diff_watch.py --old recon-baselines/t --new recon-t-latest --report changes.md

# 15. merge confirmed findings into one living engagement report (dedup + severity rollup)
python3 tools/report/merge_findings.py findings/*.json --target acme.com --out report.md

# 16. turn a confirmed finding into a ready PoC (curl / python / HTML)
python3 tools/exploit/exploit_builder.py --request req.txt --class csrf --out poc.html

# 17. mutate one payload into dozens of WAF-evasion variants
python3 tools/payload-engine/mutate.py "<script>alert(1)</script>" | sort -u > variants.txt

# 18. ping Slack/Discord/Telegram when something fires (wire into scans/OOB)
echo "blind SSRF hit!" | python3 tools/notify/notify.py --webhook "$WEBHOOK" --title "OOB"
```

## Drive Caido conversationally (MCP)
Connect an AI assistant to your running Caido (read traffic/findings/scope, send
Replay, create findings) via the community caido-mcp-server:
```bash
./tools/mcp/setup-caido-mcp.sh      # build + print the client config
```
See `tools/mcp/README.md`. Authorized targets only; keep write tools on manual approval.

## Browse-time recon (Chrome extension)
`extension/` is an unpacked MV3 extension that passively flags tech, secrets,
endpoints and interesting params on pages you visit, and copies the origin into a
Caido scope. Load it via `chrome://extensions` → Load unpacked. See `extension/README.md`.

Each folder has its own README with full options.
