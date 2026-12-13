#!/usr/bin/env python3
# =============================================================================
#  triage.py — offline heuristic triage ("which bug is this likely to be?")
# -----------------------------------------------------------------------------
#  WHAT
#    Paste an HTTP response (and optionally the request). This classifies the
#    LIKELY vulnerability classes from signatures in the headers/body, ranks
#    them by confidence, and tells you exactly which part of this toolkit to
#    reach for next — the right payload-engine class, the right Caido workflow,
#    and the matching explainer page.
#
#    It is a transparent RULE ENGINE, not an LLM: every verdict lists the exact
#    signals that fired, so you can trust (and tune) it. 100% offline, no key,
#    no network, no cost.
#
#  STDLIB ONLY.  python3 -I triage.py [--file resp.txt] [--request req.txt]
#
#  USAGE
#    python3 triage.py --file resp.txt
#    curl -s https://t.tld/x | python3 triage.py          # pipe a response in
#    python3 triage.py --file resp.txt --request req.txt  # also check reflection
# =============================================================================
import argparse, re, sys

# -----------------------------------------------------------------------------
#  Signature rules. Each rule: (vuln class, weight, compiled regex, where,
#  human explanation). `where` = 'body' | 'header' | 'any'. Weights are summed
#  per class into a confidence score.
# -----------------------------------------------------------------------------
def R(cls, w, pat, where, why, flags=re.I):
    return (cls, w, re.compile(pat, flags), where, why)

RULES = [
    # --- SQL injection: database error disclosure ---
    R("sqli", 5, r"SQL syntax.*MySQL|MySQLSyntaxError|valid MySQL result", "body", "MySQL error string"),
    R("sqli", 5, r"PostgreSQL.*ERROR|pg_query\(\)|unterminated quoted string", "body", "PostgreSQL error"),
    R("sqli", 5, r"Unclosed quotation mark|Microsoft SQL (Native|Server)", "body", "MSSQL error"),
    R("sqli", 5, r"ORA-\d{5}|quoted string not properly terminated", "body", "Oracle error"),
    R("sqli", 2, r"SQLite3?::|sqlite_|SQLITE_ERROR", "body", "SQLite error"),
    # --- SSTI: evaluated expression or template error ---
    R("ssti", 5, r"\b49\b(?!\d)", "body", "possible 7*7 evaluation (confirm with a unique product)"),
    R("ssti", 4, r"TemplateSyntaxError|jinja2|freemarker|Twig_Error|Smarty", "body", "template-engine error"),
    # --- LFI / path traversal: file contents leaked ---
    R("lfi", 6, r"root:.*:0:0:|/bin/(ba)?sh\b", "body", "/etc/passwd contents"),
    R("lfi", 5, r"\[extensions\]|for 16-bit app support|\[fonts\]", "body", "windows win.ini contents"),
    R("lfi", 4, r"<\?php|define\('DB_|DB_PASSWORD", "body", "PHP source / config leaked"),
    # --- Command injection: command output ---
    R("cmdi", 5, r"uid=\d+\(.*\) gid=\d+\(", "body", "`id` command output"),
    R("cmdi", 4, r"Directory of C:\\|Volume Serial Number", "body", "Windows `dir` output"),
    # --- Open redirect: Location reflects an external host ---
    R("redirect", 4, r"^location:\s*(https?:)?//", "header", "Location points off-site"),
    # --- CORS: permissive ACAO ---
    R("cors", 3, r"access-control-allow-origin:\s*\*", "header", "wildcard ACAO"),
    R("cors", 5, r"access-control-allow-origin:\s*https?://(?!.*(localhost|same))", "header", "reflected/arbitrary ACAO"),
    R("cors", 2, r"access-control-allow-credentials:\s*true", "header", "credentials allowed"),
    # --- Info disclosure / debug ---
    R("debug", 4, r"Traceback \(most recent call last\)|Exception in thread|Warning: .* on line \d+", "body", "stack trace / verbose error"),
    R("debug", 3, r"X-Debug|Symfony.*Profiler|Whoops\\|DEBUG = True", "any", "debug mode enabled"),
    R("info", 2, r"^server:\s*(apache|nginx|microsoft-iis)/\d", "header", "server version disclosed"),
    R("info", 2, r"^x-powered-by:", "header", "X-Powered-By disclosed"),
    # --- GraphQL ---
    R("graphql", 4, r"\"__schema\"|\"queryType\"|\"types\":\[\{\"kind\"", "body", "GraphQL introspection enabled"),
    R("graphql", 2, r"\"errors\":\[\{\"message\":\"Cannot query field", "body", "GraphQL endpoint (field errors)"),
    # --- JWT exposure ---
    R("jwt", 3, r"eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]+", "any", "JWT present (check alg/none, weak secret)"),
    # --- Missing security headers (config weaknesses) ---
    R("config", 1, r"^set-cookie:(?!.*httponly).*$", "header", "cookie without HttpOnly"),
    R("config", 1, r"^set-cookie:(?!.*secure).*$", "header", "cookie without Secure"),
    # --- Secrets ---
    R("secrets", 5, r"AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z_-]{35}|ghp_[0-9A-Za-z]{36}|-----BEGIN (RSA|EC|OPENSSH|PRIVATE)", "any", "credential/API-key/private-key leaked"),
]

# class → what to do next, inside this toolkit
NEXT = {
    "sqli":   ("payloadgen.py sqli", "active/sqli-prober.js", "vulnerabilities (A03 Injection / SQLi)"),
    "ssti":   ("payloadgen.py ssti", "active/ssti-prober.js", "vulnerabilities (SSTI)"),
    "lfi":    ("payloadgen.py lfi",  "active/file-inclusion-prober.js", "vulnerabilities (File Inclusion)"),
    "cmdi":   ("payloadgen.py cmdi", "active/command-injection-prober.js", "vulnerabilities (Command Injection)"),
    "redirect":("payloadgen.py redirect", "active/open-redirect-prober.js", "vulnerabilities (Open Redirect)"),
    "cors":   ("templates/my-caido/cors-misconfig.yaml", "active/cors-prober.js", "vulnerabilities (CORS)"),
    "xss":    ("payloadgen.py xss",  "active/xss-* (6 variants)", "vulnerabilities (XSS)"),
    "graphql":("—", "active/graphql-introspection-prober.js", "vulnerabilities (GraphQL)"),
    "jwt":    ("—", "active/jwt-alg-none-prober.js", "vulnerabilities (JWT Attacks)"),
    "debug":  ("—", "passive/error-signature detector", "vulnerabilities (Security Misconfiguration)"),
    "info":   ("—", "passive/tech-disclosure detector", "vulnerabilities (Security Misconfiguration)"),
    "config": ("—", "passive/cookie-flags + security-headers", "vulnerabilities (Security Misconfiguration)"),
    "secrets":("oob.py (if blind) ", "passive/secrets detector", "vulnerabilities (Sensitive Data Exposure)"),
}
LABEL = {"sqli":"SQL Injection","ssti":"Template Injection","lfi":"File Inclusion/LFI",
         "cmdi":"Command Injection","redirect":"Open Redirect","cors":"CORS Misconfig",
         "xss":"Cross-Site Scripting","graphql":"GraphQL Exposure","jwt":"JWT Weakness",
         "debug":"Debug/Verbose Error","info":"Info Disclosure","config":"Misconfiguration",
         "secrets":"Secret Leak"}

def split_http(raw: str):
    """Split a raw HTTP message into (headers, body)."""
    parts = re.split(r"\r?\n\r?\n", raw, maxsplit=1)
    return (parts[0], parts[1]) if len(parts) == 2 else (raw, "")

def reflects(req: str, resp_body: str):
    """If request params are reflected UNENCODED in the body → XSS candidate."""
    hits = []
    for val in set(re.findall(r"[?&][\w\[\]]+=([^&\s\"']{3,40})", req or "")):
        if val and val in resp_body:
            hits.append(val)
    return hits

def main():
    ap = argparse.ArgumentParser(description="Offline heuristic vulnerability triage.")
    ap.add_argument("--file", help="saved HTTP response (headers+body). Default: stdin.")
    ap.add_argument("--request", help="optional saved request, to detect reflection (XSS).")
    args = ap.parse_args()

    raw = open(args.file, encoding="utf-8", errors="ignore").read() if args.file else sys.stdin.read()
    if not raw.strip():
        sys.exit("no input. Pass --file or pipe a response in.")
    headers, body = split_http(raw)
    req = open(args.request, encoding="utf-8", errors="ignore").read() if args.request else ""

    scores, evidence = {}, {}
    for cls, w, rx, where, why in RULES:
        hay = headers if where == "header" else body if where == "body" else raw
        for ln in (hay.splitlines() if where == "header" else [hay]):
            if rx.search(ln):
                scores[cls] = scores.get(cls, 0) + w
                evidence.setdefault(cls, []).append(why)
                break
    # reflection → XSS
    refl = reflects(req, body)
    if refl:
        scores["xss"] = scores.get("xss", 0) + 4
        evidence.setdefault("xss", []).append(f"unencoded reflection of {refl[:2]} in body")

    print("── Triage result ─────────────────────────────────────────────")
    if not scores:
        print("No strong signatures matched. Treat as low-signal; still worth manual")
        print("checks for IDOR/BOLA, auth logic, and business-logic flaws (no fingerprint).")
        return
    ranked = sorted(scores.items(), key=lambda kv: -kv[1])
    top = ranked[0][1]
    for cls, sc in ranked:
        conf = "HIGH" if sc >= 5 else "MEDIUM" if sc >= 3 else "LOW"
        pg, wf, ex = NEXT.get(cls, ("—", "—", "—"))
        print(f"\n▶ {LABEL.get(cls, cls)}   confidence: {conf}  (score {sc})")
        print("   why : " + "; ".join(dict.fromkeys(evidence[cls])))
        print(f"   try : payload-engine → {pg}")
        print(f"         Caido workflow → {wf}")
        print(f"         read → {ex}")
    print("\nStart with the top result above; the rest are secondary leads.")

if __name__ == "__main__":
    main()
