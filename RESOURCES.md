# Curated resources — the best of the community

## Primary methodology sources (this toolkit is built to cover these)

- **AppSecExplained** (Alex Olsen) — living web-app hacking handbook & checklists: <https://appsecexplained.gitbook.io/appsecexplained>
- **OWASP Cheat Sheet Series** — 144 authoritative cheat sheets: <https://cheatsheetseries.owasp.org/>
- **See [COVERAGE.md](COVERAGE.md)** — a matrix mapping *every* topic from both sources to the exact workflow / explainer / payload set / checklist area here, so nothing is left uncovered.
- OWASP WSTG: <https://owasp.org/www-project-web-security-testing-guide/> · OWASP API Top 10: <https://owasp.org/API-Security/> · PortSwigger Academy: <https://portswigger.net/web-security>

---

You asked for a payload list "as much as possible," and to **link the great existing ones**
rather than reinvent them. This repo ships solid custom payloads in `payloads/`, and below
are the industry-standard collections worth installing alongside them. Clone what you need.

> How to combine: use this repo's curated per-bug payloads for quick proof, and the big
> wordlists below when you need exhaustive fuzzing. Point your fuzzer (ffuf, Caido's
> Automate/Intruder-style replay) at these files.

---

## 🧨 Payload & wordlist collections (install these)
| Collection | What it is | Link |
|---|---|---|
| **SecLists** | The security tester's companion — the single most-used wordlist/payload repo | https://github.com/danielmiessler/SecLists |
| **PayloadsAllTheThings** | Payloads + bypasses + methodology per bug class | https://github.com/swisskyrepo/PayloadsAllTheThings |
| **PayloadBox** | Payload sets per vulnerability (xss, sqli, etc.) | https://github.com/payloadbox |
| **FuzzDB** | Attack patterns and predictable resource names | https://github.com/fuzzdb-project/fuzzdb |
| **Assetnote Wordlists** | Huge, regularly-refreshed content/dns wordlists | https://wordlists.assetnote.io |
| **IntruderPayloads** | Burp Intruder payload sets (work in Caido too) | https://github.com/1N3/IntruderPayloads |
| **Bug-Bounty XSS payloads (brutelogic)** | Deep XSS payload knowledge | https://brutelogic.com.br/blog |

## 🔎 Recon & content discovery
| Tool | Use | Link |
|---|---|---|
| **ffuf** | Fast content/parameter fuzzing | https://github.com/ffuf/ffuf |
| **feroxbuster** | Recursive content discovery | https://github.com/epi052/feroxbuster |
| **subfinder** | Passive subdomain enum | https://github.com/projectdiscovery/subfinder |
| **httpx** | Probe hosts, tech, status | https://github.com/projectdiscovery/httpx |
| **katana** | Crawler (feeds URLs into Caido) | https://github.com/projectdiscovery/katana |
| **gau / waybackurls** | Historical URLs from archives | https://github.com/lc/gau |
| **Amass** | Attack-surface mapping | https://github.com/owasp-amass/amass |
| **Arjun** | HTTP parameter discovery | https://github.com/s0md3v/Arjun |

## 🧪 Scanners that pair well with Caido
| Tool | Use | Link |
|---|---|---|
| **Nuclei** | Template-based vuln scanning (thousands of checks) | https://github.com/projectdiscovery/nuclei |
| **nuclei-templates** | The community template library | https://github.com/projectdiscovery/nuclei-templates |
| **sqlmap** | Automated SQL injection exploitation | https://github.com/sqlmapproject/sqlmap |
| **dalfox** | XSS scanner/automation | https://github.com/hahwul/dalfox |
| **tplmap** | SSTI detection/exploitation | https://github.com/epinna/tplmap |
| **Corsy** | CORS misconfiguration scanner | https://github.com/s0md3v/Corsy |
| **jwt_tool** | JWT testing (alg confusion, none, brute) | https://github.com/ticarpi/jwt_tool |

## 📡 Out-of-band (OOB) interaction servers (for blind SSRF/XXE/RCE)
| Tool | Use | Link |
|---|---|---|
| **interactsh** | Self-hostable OOB server (DNS/HTTP/SMTP) | https://github.com/projectdiscovery/interactsh |
| **Caido "Collaborator"-style** | Use interactsh + a passive workflow to catch callbacks | (see `companion/` notes) |

## 🎓 Learn & practise (legal labs)
| Lab | Focus | Link |
|---|---|---|
| **PortSwigger Web Security Academy** | Best free web-vuln labs + theory | https://portswigger.net/web-security |
| **OWASP Juice Shop** | Deliberately insecure modern app | https://owasp.org/www-project-juice-shop/ |
| **TryHackMe** | Guided rooms, beginner-friendly | https://tryhackme.com |
| **Hack The Box** | Machines + web challenges | https://www.hackthebox.com |
| **VulnHub** | Downloadable vulnerable VMs | https://www.vulnhub.com |
| **PentesterLab** | Hands-on exercises | https://pentesterlab.com |
| **OWASP Testing Guide (WSTG)** | The reference methodology | https://owasp.org/www-project-web-security-testing-guide/ |
| **HackTricks** | Huge offensive-security wiki | https://book.hacktricks.xyz |

## ☁️ Cloud security testing
| Tool | Use | Link |
|---|---|---|
| **ScoutSuite** | Multi-cloud config auditing | https://github.com/nccgroup/ScoutSuite |
| **Prowler** | AWS/Azure/GCP security checks | https://github.com/prowler-cloud/prowler |
| **Pacu** | AWS exploitation framework | https://github.com/RhinoSecurityLabs/pacu |
| **cloud_enum** | Public cloud asset enum | https://github.com/initstring/cloud_enum |
| **trivy** | Container/IaC/vuln scanning | https://github.com/aquasecurity/trivy |

## 🌐 Network testing
| Tool | Use | Link |
|---|---|---|
| **Nmap** | Port/service/version scanning + NSE | https://nmap.org |
| **masscan** | Internet-scale port scanning | https://github.com/robertdavidgraham/masscan |
| **Metasploit** | Exploitation framework | https://github.com/rapid7/metasploit-framework |
| **impacket** | Windows/AD protocol toolkit | https://github.com/fortra/impacket |
| **CrackMapExec / nxc** | AD/network swiss-army knife | https://github.com/Pennyw0rth/NetExec |

## 🤖 AI / LLM security testing
| Tool | Use | Link |
|---|---|---|
| **OWASP Top 10 for LLM Apps** | The reference risks (prompt injection, etc.) | https://genai.owasp.org |
| **garak** | LLM vulnerability scanner | https://github.com/NVIDIA/garak |
| **PyRIT** | AI red-teaming framework | https://github.com/Azure/PyRIT |
| **promptfoo** | LLM eval + red-team | https://github.com/promptfoo/promptfoo |

See [`companion/network-cloud-ai.md`](companion/network-cloud-ai.md) for how to use these for
the fields Caido doesn't natively cover.
