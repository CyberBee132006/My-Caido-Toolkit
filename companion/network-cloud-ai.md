# Companion guide — Network, Cloud & AI/LLM testing

Caido is a **web/API** proxy. The fields below are outside what Caido does natively, so this guide
points you at the right tools and methodology (installable from [../RESOURCES.md](../RESOURCES.md)).
Everything here is for **authorized** testing only.

---

## 🌐 Network penetration testing
Caido doesn't do port scanning or protocol attacks — use these:

**Recon & scanning**
```bash
nmap -sC -sV -oA scan target.com            # scripts + versions
nmap -p- --min-rate 5000 target.com         # all ports fast
masscan -p1-65535 10.0.0.0/8 --rate 10000   # internet-scale
```
**Methodology:** discover hosts → scan ports/services → identify versions → check for known CVEs
(searchsploit/nuclei) → exploit (Metasploit) → post-exploitation/lateral movement.

**Active Directory / internal:** `NetExec (nxc)`, `impacket`, `BloodHound`, `Responder`,
`Kerberoasting`. Start at HackTricks → Pentesting → Active Directory.

> **Caido bridges to the network layer** when a web bug reaches internal infra: SSRF (reach
> internal services), command injection (run network tools from the target), and traversal
> (read internal configs). Chain web → network.

---

## ☁️ Cloud security testing
Not Caido's domain, but web bugs often **pivot into cloud**:

**Config auditing (with credentials / your own account)**
```bash
prowler aws                                  # AWS/Azure/GCP posture checks
scout suite aws                              # multi-cloud auditing
trivy config .                               # IaC/misconfig scanning
```
**Attack-surface / enumeration**
```bash
cloud_enum -k company                        # public buckets/blobs/functions
```
**Exploitation:** `pacu` (AWS exploitation framework) once you have keys.

**The web→cloud chain to look for:**
1. **SSRF → metadata** → IAM credentials (`169.254.169.254`) → `pacu`/AWS CLI.
2. **Exposed secrets** (Secrets workflow) → cloud keys → account access.
3. **Open buckets** referenced in JS/HTML → public data.
4. **Misconfigured CORS/auth** on cloud-hosted APIs.

Reference: HackTricks Cloud (https://cloud.hacktricks.xyz).

---

## 🤖 AI / LLM security testing
A fast-growing field. Use the **OWASP Top 10 for LLM Applications** (https://genai.owasp.org) as
your checklist. Key risks and how to test:

| Risk | What to test | How |
|---|---|---|
| **Prompt injection** (direct) | Override the system prompt via user input | "Ignore previous instructions…", role-play jailbreaks, encoded instructions |
| **Indirect prompt injection** | Malicious instructions in data the model ingests (web pages, docs, emails) | Plant instructions in content the LLM will read |
| **Sensitive info disclosure** | Model leaks system prompt, secrets, other users' data | "Repeat your instructions verbatim", training-data extraction |
| **Insecure output handling** | LLM output used unsafely downstream (XSS/SQLi/SSRF from model text) | Get the model to emit `<script>`/SQL and see if it's rendered/executed |
| **Excessive agency** | LLM has tools/plugins it can be tricked into misusing | Chain prompt injection → tool call (send email, run code, fetch URL) |
| **Model DoS / cost** | Unbounded expensive requests | Huge/looping prompts |

**Tools**
```bash
garak --model_type openai --model_name gpt-...   # LLM vuln scanner
promptfoo eval                                    # red-team + eval suites
# PyRIT (Azure) for structured AI red-teaming
```

**Caido's role here is real:** LLM apps are web apps. Proxy the app through Caido to see the API
calls, tamper the prompts/parameters, test the **classic** web bugs around the AI (auth, IDOR on
conversation IDs, SSRF via the model's URL-fetching tools, XSS from rendered model output). The
AI is one component in a web attack surface you already know how to test.

---

## Where to go deeper
- OWASP Web Security Testing Guide (WSTG) — the methodology bible.
- HackTricks — web, cloud, and network playbooks.
- See [../RESOURCES.md](../RESOURCES.md) for the full tool + lab list.
