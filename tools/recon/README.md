# Auto-Recon Pipeline → Caido

> **The idea (the "best free web-hacking setup"):** *recon finds the weak spots,
> the proxy tests them.* This pipeline automates the **recon** half with free,
> open-source tools, then hands the entire attack surface to **Caido** so you do
> the **testing** half — passive + active workflows — in one place.

Inspired by the common "recon → Burp/Caido" workflow that creators like
**VXSec (@vaultxsec)** demo. We use the standard free stack (ProjectDiscovery +
tomnomnom) because it's what those setups are built on.

---

## Install (macOS / Linux)

```bash
chmod +x tools/recon/install.sh tools/recon/recon.sh
./tools/recon/install.sh           # installs the whole toolchain
./tools/recon/install.sh --check   # just report what's missing
```

Needs **Go** (the installer offers to `brew install go` on macOS). Add the Go
bin dir to your PATH if prompted (`export PATH="$PATH:$(go env GOPATH)/bin"`).

---

## Run

```bash
# passive-heavy recon, push the live crawl INTO Caido, add a nuclei sweep:
./tools/recon/recon.sh example.com --caido --nuclei

# also port-scan, custom Caido proxy port:
./tools/recon/recon.sh example.com --caido --ports --proxy 127.0.0.1:8081
```

> ⚠️ **Authorized targets only.** Phases 3–8 send traffic to the target. Use it
> on your own assets or inside a written bug-bounty / pentest scope.

---

## The 8 phases

| # | Phase | Tools | Output |
|---|-------|-------|--------|
| 1 | Subdomain enum (passive) | `subfinder`, `assetfinder` | `all.subs` |
| 2 | DNS resolve | `dnsx` | `resolved.subs` |
| 3 | Live web hosts | `httpx` (title/tech/status) | `live.txt`, `live.json` |
| 4 | Port scan *(opt)* | `naabu` | `ports.txt` |
| 5 | Crawl + archived URLs | `katana`, `gau`, `waybackurls` | `all.urls` |
| 6 | Parameter triage | `gf` patterns | `gf/xss.txt`, `gf/sqli.txt`, … |
| 7 | Vuln sweep *(opt)* | `nuclei` | `nuclei.txt` |
| 8 | **Caido handoff** | scope + proxied crawl | `caido/` |

Each phase feeds the next: subdomains → resolve → live → crawl → param-triage →
hand the prioritised URLs to Caido.

---

## Why each tool

- **subfinder / assetfinder** — passive subdomain discovery from dozens of
  sources (certificate logs, DNS aggregators). No packets to the target.
- **dnsx** — keeps only names that actually resolve, so you don't waste time on
  dead records.
- **httpx** — the workhorse: which hosts answer HTTP(S), their title, status,
  and detected tech (CMS, framework, server). This is your "what is this?" map.
- **naabu** — fast port scan to spot non-web services (SSH, DBs, admin panels).
- **katana** — a modern, JS-aware crawler. Crucially it can **proxy through
  Caido**, so everything it finds lands in Caido's history automatically.
- **gau / waybackurls** — pull **historical** URLs (old endpoints, params, and
  routes that are often still live but forgotten) from the Wayback Machine, OTX,
  and Common Crawl.
- **gf** — greps the URL list into **bug-class buckets** (xss, sqli, ssrf, lfi,
  redirect, ssti…) by their parameters — your prioritised test list.
- **nuclei** — template-based scanner for known CVEs and misconfigurations.
- **anew / qsreplace / unfurl** — plumbing: dedupe, swap query values, extract
  parts of URLs.
- **interactsh-client** — catches **blind** (out-of-band) bugs; see
  [`../oob/`](../oob/).

---

## How it feeds Caido (the handoff)

Phase 8 produces a `caido/` folder:

1. **`caido/scope-include.txt`** — regexes, one per in-scope host. In Caido:
   **Scope → Create scope → Include**, paste these. Now your passive workflows
   only fire on in-scope traffic and your active probers stay on-target.
2. **`caido/hosts.txt`** — plain host list.
3. **`caido/urls-seed.txt`** — every discovered URL, to replay/import.

With **`--caido`**, phases 5 and 7 are routed through Caido's proxy
(`http://127.0.0.1:8080` by default), so the live crawl **populates Caido's
HTTP history and sitemap in real time**. Then:

- Let the **passive workflows** (`caido/workflows/passive/`) flag issues as the
  crawl flows in.
- Take the **`gf/*.txt`** candidates, send them to Caido, and right-click →
  **run the active probers** (`caido/workflows/active/`) for XSS, SQLi, SSRF…
- Pipe interesting params through the **smart payload engine**
  ([`../payload-engine/`](../payload-engine/)) for context-aware payloads.

---

## Output layout

```
recon-example.com-YYYYMMDD/
├── all.subs          all discovered subdomains
├── resolved.subs     those that resolve
├── live.txt          live web hosts (URLs)
├── live.json         httpx details (title, tech, status)
├── ports.txt         open ports            (with --ports)
├── all.urls          crawled + archived URLs
├── gf/               parameter-triage buckets (xss, sqli, ssrf, lfi, …)
├── nuclei.txt        nuclei findings       (with --nuclei)
└── caido/            → scope-include.txt, hosts.txt, urls-seed.txt
```
