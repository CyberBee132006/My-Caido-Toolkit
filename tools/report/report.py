#!/usr/bin/env python3
# =============================================================================
#  report.py — turn a confirmed finding into a submission-ready report
# -----------------------------------------------------------------------------
#  WHY
#    A good bug is worth nothing if the report is weak. This takes the facts of
#    a finding and produces a clean markdown report in the structure triagers
#    expect (HackerOne / Bugcrowd): title, severity + CVSS, summary, steps to
#    reproduce, PoC request/response, impact, and remediation — with the right
#    OWASP cheat-sheet and CWE links auto-filled from the vuln class.
#
#    It also computes the CVSS 3.1 base score from a vector string, so your
#    severity is defensible, not guessed.
#
#  STDLIB ONLY.  python3 -I report.py ...
#
#  USAGE
#    # from a small JSON finding file (see finding.example.json):
#    python3 report.py -f finding.json > report.md
#
#    # or straight from flags:
#    python3 report.py --title "Reflected XSS in search" --class xss \
#        --url "https://t.tld/search?q=" \
#        --cvss "AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N" \
#        --steps "Open URL; inject payload; alert fires" > report.md
#
#  --list shows the supported vuln classes.
# =============================================================================
import argparse, json, sys

# -----------------------------------------------------------------------------
#  Per-class knowledge: default impact wording, remediation, OWASP + CWE links.
#  Mirrors the explainers in ../../vulnerabilities/ so reports stay consistent.
# -----------------------------------------------------------------------------
CLASSES = {
    "xss": dict(name="Cross-Site Scripting (XSS)", cwe="CWE-79",
        owasp="https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html",
        impact="Executes attacker-controlled JavaScript in a victim's session: session/token theft, account takeover, UI redress, and actions performed as the victim.",
        fix="Context-aware output encoding, a strict Content-Security-Policy, HttpOnly cookies, and framework auto-escaping. Never build HTML from untrusted input."),
    "sqli": dict(name="SQL Injection", cwe="CWE-89",
        owasp="https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html",
        impact="Read or modify arbitrary database data, authentication bypass, and in many cases remote code execution on the database host.",
        fix="Parameterized queries / prepared statements everywhere, least-privilege DB accounts, and input allow-listing. Never concatenate input into SQL."),
    "ssrf": dict(name="Server-Side Request Forgery (SSRF)", cwe="CWE-918",
        owasp="https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html",
        impact="Force the server to make requests to internal services and cloud metadata endpoints — often leading to credential theft (e.g. IAM roles) and internal network access.",
        fix="Allow-list destinations, block link-local/private ranges and redirects, require IMDSv2, and isolate egress."),
    "idor": dict(name="IDOR / Broken Object-Level Authorization", cwe="CWE-639",
        owasp="https://cheatsheetseries.owasp.org/cheatsheets/Insecure_Direct_Object_Reference_Prevention_Cheat_Sheet.html",
        impact="Access or modify other users' objects by changing an identifier — data disclosure, data tampering, and privilege escalation.",
        fix="Enforce per-object authorization server-side on every request; never rely on unguessable IDs alone."),
    "ssti": dict(name="Server-Side Template Injection", cwe="CWE-1336",
        owasp="https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Template_Injection_Prevention_Cheat_Sheet.html",
        impact="Evaluate attacker expressions in the template engine, frequently escalating to remote code execution.",
        fix="Never pass user input as a template; use logic-less templates and sandboxed engines with input allow-listing."),
    "lfi": dict(name="Local File Inclusion / Path Traversal", cwe="CWE-22",
        owasp="https://cheatsheetseries.owasp.org/cheatsheets/File_Upload_Cheat_Sheet.html",
        impact="Read arbitrary files (configs, secrets, source) and, with wrappers/log poisoning, achieve code execution.",
        fix="Canonicalize and allow-list paths, reject traversal sequences, and serve files by ID from a fixed directory."),
    "redirect": dict(name="Open Redirect", cwe="CWE-601",
        owasp="https://cheatsheetseries.owasp.org/cheatsheets/Unvalidated_Redirects_and_Forwards_Cheat_Sheet.html",
        impact="Redirect victims to attacker sites for phishing and OAuth token theft while appearing to originate from the trusted domain.",
        fix="Allow-list redirect targets or use relative paths / indirection maps; never redirect to a raw user-supplied URL."),
    "cmdi": dict(name="OS Command Injection", cwe="CWE-78",
        owasp="https://cheatsheetseries.owasp.org/cheatsheets/OS_Command_Injection_Defense_Cheat_Sheet.html",
        impact="Execute arbitrary operating-system commands on the server — full host compromise.",
        fix="Avoid shelling out; use native APIs, pass arguments as arrays (no shell), and strictly allow-list input."),
    "cors": dict(name="CORS Misconfiguration", cwe="CWE-942",
        owasp="https://cheatsheetseries.owasp.org/cheatsheets/Cross_Origin_Resource_Sharing_Cheat_Sheet.html",
        impact="A malicious origin can read authenticated responses, exposing user data across sites.",
        fix="Reflect only allow-listed origins, never combine a wildcard/reflected origin with credentials."),
    "other": dict(name="Security Vulnerability", cwe="CWE-Other", owasp="https://cheatsheetseries.owasp.org/",
        impact="See description.", fix="Apply the relevant OWASP cheat-sheet guidance."),
}

# ---- CVSS 3.1 base-score calculator -----------------------------------------
# Implements the official metric weights so the score matches the FIRST.org spec.
CVSS_W = {
    "AV": {"N": .85, "A": .62, "L": .55, "P": .2},
    "AC": {"L": .77, "H": .44},
    "PR": {"N": .85, "L": .62, "H": .27},        # overridden when Scope changes
    "PR_C": {"N": .85, "L": .68, "H": .5},        # PR weights when Scope = Changed
    "UI": {"N": .85, "R": .62},
    "C": {"H": .56, "L": .22, "N": 0},
    "I": {"H": .56, "L": .22, "N": 0},
    "A": {"H": .56, "L": .22, "N": 0},
}
def cvss_base(vector: str):
    """Return (score, severity-label) for a CVSS 3.1 vector string."""
    try:
        m = dict(p.split(":") for p in vector.replace("CVSS:3.1/", "").split("/") if ":" in p)
        scope_changed = m.get("S", "U") == "C"
        pr = CVSS_W["PR_C"][m["PR"]] if scope_changed else CVSS_W["PR"][m["PR"]]
        iss = 1 - (1 - CVSS_W["C"][m["C"]]) * (1 - CVSS_W["I"][m["I"]]) * (1 - CVSS_W["A"][m["A"]])
        if scope_changed:
            impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15
        else:
            impact = 6.42 * iss
        expl = 8.22 * CVSS_W["AV"][m["AV"]] * CVSS_W["AC"][m["AC"]] * pr * CVSS_W["UI"][m["UI"]]
        if impact <= 0:
            score = 0.0
        elif scope_changed:
            score = min(1.08 * (impact + expl), 10)
        else:
            score = min(impact + expl, 10)
        import math
        score = math.ceil(score * 10) / 10          # round up to 1 decimal
        label = ("None" if score == 0 else "Low" if score < 4 else
                 "Medium" if score < 7 else "High" if score < 9 else "Critical")
        return score, label
    except Exception:
        return None, None

TEMPLATE = """# {title}

**Severity:** {sev_label}{cvss_part}
**Weakness:** {cname} ({cwe})
**Asset / URL:** {url}

## Summary
{summary}

## Steps to Reproduce
{steps}

## Proof of Concept
{poc}

## Impact
{impact}

## Remediation
{fix}

## References
- OWASP: {owasp}
- CWE: https://cwe.mitre.org/data/definitions/{cwe_num}.html
{extra_refs}
---
*Reported with the My-Caido toolkit. Authorized testing only.*
"""

def build(d: dict) -> str:
    cls = CLASSES.get(d.get("class", "other"), CLASSES["other"])
    steps = d.get("steps", "")
    if isinstance(steps, list):
        steps = "\n".join(f"{i+1}. {s}" for i, s in enumerate(steps))
    elif ";" in steps:
        steps = "\n".join(f"{i+1}. {s.strip()}" for i, s in enumerate(steps.split(";")) if s.strip())
    poc = d.get("poc", "")
    if d.get("request") or d.get("response"):
        poc = ""
        if d.get("request"):  poc += "**Request**\n```http\n" + d["request"].strip() + "\n```\n"
        if d.get("response"): poc += "\n**Response (excerpt)**\n```http\n" + d["response"].strip() + "\n```\n"
    cvss = d.get("cvss", "")
    score, label = cvss_base(cvss) if cvss else (None, None)
    sev_label = d.get("severity") or label or "Informational"
    cvss_part = f"  ·  **CVSS 3.1:** {score} ({label})  `{cvss}`" if score is not None else ""
    cwe_num = "".join(ch for ch in cls["cwe"] if ch.isdigit()) or "0"
    return TEMPLATE.format(
        title=d.get("title", "Untitled finding"),
        sev_label=sev_label, cvss_part=cvss_part,
        cname=cls["name"], cwe=cls["cwe"], cwe_num=cwe_num,
        url=d.get("url", "N/A"),
        summary=d.get("summary") or f"A {cls['name']} vulnerability was identified at the asset above.",
        steps=steps or "_Describe the steps._",
        poc=poc or "_Attach request/response or screenshots._",
        impact=d.get("impact") or cls["impact"],
        fix=d.get("fix") or cls["fix"],
        owasp=cls["owasp"],
        extra_refs="\n".join(f"- {r}" for r in d.get("references", [])),
    )

def main():
    ap = argparse.ArgumentParser(description="Generate a submission-ready vulnerability report.")
    ap.add_argument("-f", "--file", help="JSON finding file")
    ap.add_argument("--title"); ap.add_argument("--class", dest="vclass")
    ap.add_argument("--url"); ap.add_argument("--cvss"); ap.add_argument("--severity")
    ap.add_argument("--summary"); ap.add_argument("--steps"); ap.add_argument("--impact")
    ap.add_argument("--request"); ap.add_argument("--response")
    ap.add_argument("--list", action="store_true")
    args = ap.parse_args()

    if args.list:
        print("Supported classes:")
        for k, v in CLASSES.items():
            print(f"  {k:9s} {v['name']} ({v['cwe']})")
        return

    if args.file:
        d = json.load(open(args.file))
    else:
        d = {k: v for k, v in dict(
            title=args.title, **{"class": args.vclass}, url=args.url, cvss=args.cvss,
            severity=args.severity, summary=args.summary, steps=args.steps,
            impact=args.impact, request=args.request, response=args.response).items() if v}
        if not d.get("title"):
            sys.exit("need --title (or -f finding.json). Try --list.")
    sys.stdout.write(build(d))

if __name__ == "__main__":
    main()
