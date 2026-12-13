# Finding → Report Generator

Turn a confirmed bug into a **submission-ready** report (HackerOne / Bugcrowd
structure) with an accurate **CVSS 3.1** score and the right OWASP + CWE links
auto-filled from the vuln class.

```bash
# from a small JSON finding file:
python3 tools/report/report.py -f tools/report/finding.example.json > report.md

# or straight from flags:
python3 tools/report/report.py --title "IDOR in /api/orders/{id}" --class idor \
  --url "https://t.tld/api/orders/1024" \
  --cvss "AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N" \
  --steps "Log in as user A; request order 1024 (belongs to B); data returned" > report.md

python3 tools/report/report.py --list   # supported classes
```

- **CVSS**: pass a 3.1 vector and the script computes the base score + label
  (verified against the FIRST.org spec — e.g. reflected XSS `…/S:C/C:L/I:L/A:N`
  → **6.1 Medium**).
- **Classes**: xss, sqli, ssrf, idor, ssti, lfi, redirect, cmdi, cors, other —
  each auto-fills impact, remediation, OWASP cheat-sheet and CWE, mirroring the
  explainers in [`../../vulnerabilities/`](../../vulnerabilities/).
- **PoC**: pass `--request`/`--response` (or `request`/`response` in JSON) and
  they're formatted as fenced `http` blocks.

Copy `finding.example.json`, fill it in per bug, and pipe to a `.md` file you
paste into the program's submission form.
