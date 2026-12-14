#!/usr/bin/env python3
"""
============================================================================
 authmatrix.py  --  Auth-state / access-control matrix tester  (Autorize-style)
============================================================================

WHAT IT FINDS
    Broken access control — the #1 OWASP web risk and the richest bug-bounty
    vein: IDOR / BOLA (horizontal: user A reads user B's data), privilege
    escalation (vertical: a normal user hits admin-only actions), and missing
    authentication (anonymous reaches protected resources).

HOW IT WORKS  (the enforcement-detector method, like Burp's Autorize)
    You capture a set of requests as a HIGH-privilege / owning role (the
    "baseline"), e.g. admin or user-A. For every request, the tool REPLAYS it
    as each OTHER role you configure — a lower-privilege user, a different user,
    and unauthenticated — by swapping only the identity (Cookie / Authorization /
    custom headers). It then compares each role's response to the baseline's:

        * baseline gets 200 with content X
        * role "unauth" ALSO gets 200 with ~the same content  -> BYPASSED
        * role "user" gets 401/403 / login-redirect / very different -> ENFORCED

    "Same response as the privileged user" from a role that should not see it is
    the signature of broken access control. The tool never decides a bug is real
    for you — it classifies each cell (ALLOW / DENY / ERROR), flags the ones that
    look like bypasses with the evidence (status, body similarity), and leaves
    confirmation to you.

INPUTS
    1. A requests corpus: a directory (or files) of raw HTTP requests — the same
       format tools/intruder/intruder.py uses. Export them from Caido
       (right-click -> Save to file) or paste them in.
    2. A roles config JSON (see roles.example.json): each role = a name + the
       headers that establish its identity (Cookie / Authorization / etc.), or
       strip_auth:true for the anonymous role. One role is the baseline.

USAGE
    python3 tools/authmatrix/authmatrix.py \\
        --requests ./reqs           # dir of *.txt raw requests (or repeat --requests file)
        --roles    roles.json \\
        --proxy    127.0.0.1:8080   # optional: route through Caido so it's all logged
        --report   authmatrix-report.md

OUTPUT
    A console matrix (request x role -> verdict), a list of POTENTIAL access-
    control findings with evidence, and an optional markdown report.

SAFETY
    This sends real traffic AS different identities. Only run it against targets
    you are authorised to test, with test accounts you own. TLS verification is
    relaxed on purpose (pentest targets often use self-signed certs); no secret
    of yours is protected by it.

EDIT ME
    The comparison thresholds and the "looks like a login page" / dynamic-token
    scrubbing live in clearly-named pure functions near the top so you can tune
    detection without touching the networking.
"""

import argparse
import difflib
import json
import os
import re
import ssl
import sys
import urllib.request

# ---------------------------------------------------------------------------
# Tunables — edit these to tune detection sensitivity.
# ---------------------------------------------------------------------------
SIMILARITY_SAME = 0.95      # >= this body similarity (0..1) == "same content"
SIMILARITY_DIFF = 0.60      # <= this == "clearly different content"
DENY_STATUSES = {401, 403}  # explicit access-denied codes
# Markers that strongly suggest an auth wall / login page in the body.
LOGIN_MARKERS = re.compile(
    r"(sign in|log ?in|username|password|unauthori[sz]ed|access denied|"
    r"forbidden|please authenticate|session expired|csrf)",
    re.I,
)
# Dynamic values scrubbed before comparing bodies, so CSRF tokens / timestamps /
# nonces don't make two otherwise-identical pages look "different".
SCRUB = [
    re.compile(r'(csrf[-_ ]?token"?\s*[:=]\s*")[^"]+', re.I),
    re.compile(r'(name="[^"]*token"[^>]*value=")[^"]+', re.I),
    re.compile(r'\b[0-9a-f]{32,}\b', re.I),            # long hex (nonces, hashes)
    re.compile(r'\b\d{10,13}\b'),                      # epoch timestamps
    re.compile(r'(_csrf|nonce|state|request_id)=[^&\s"]+', re.I),
]


# ---------------------------------------------------------------------------
# Pure helpers (unit-testable: no network, no I/O).
# ---------------------------------------------------------------------------
def scrub_body(body):
    """Remove volatile tokens so comparisons reflect real content, not nonces."""
    out = body or ""
    for rx in SCRUB:
        out = rx.sub(lambda m: (m.group(1) if m.groups() else ""), out)
    return out


def similarity(a, b):
    """Return a 0..1 similarity ratio between two bodies (after scrubbing)."""
    a, b = scrub_body(a), scrub_body(b)
    if not a and not b:
        return 1.0
    if not a or not b:
        return 0.0
    # difflib is O(n^2); cap the compared length so huge pages stay fast.
    cap = 20000
    return difflib.SequenceMatcher(None, a[:cap], b[:cap]).ratio()


def classify(role_status, role_body, base_status, base_body):
    """Classify one role's response against the baseline's.

    Returns (verdict, similarity) where verdict is:
        "ALLOW" - role sees ~the same successful content as the privileged baseline
        "DENY"  - role is blocked (401/403, login page, or clearly different)
        "DIFF"  - 2xx but different content (own data / role-specific view)
        "ERROR" - request failed
    Only ALLOW on a role that shouldn't have access is a suspected bypass.
    """
    if role_status is None:
        return ("ERROR", 0.0)
    sim = similarity(role_body, base_body)
    if role_status in DENY_STATUSES:
        return ("DENY", sim)
    # A 2xx that is really a login/redirect page is still a denial.
    if role_status in (301, 302, 303, 307, 308):
        return ("DENY", sim)
    if 200 <= role_status < 300:
        if LOGIN_MARKERS.search(role_body or "") and sim < SIMILARITY_SAME:
            return ("DENY", sim)
        if base_status and 200 <= base_status < 300 and sim >= SIMILARITY_SAME:
            return ("ALLOW", sim)         # same content as privileged user
        if sim <= SIMILARITY_DIFF:
            return ("DIFF", sim)          # own/role-specific content
        return ("ALLOW", sim)             # mostly-same -> lean suspicious
    return ("DENY", sim)


def is_suspected_bypass(role, verdict, baseline_name):
    """A finding candidate: a NON-baseline role that is ALLOWed through."""
    return role != baseline_name and verdict == "ALLOW"


def severity_for(role_name, role_cfg):
    """Rough severity hint for the report based on which role got through."""
    if role_cfg.get("strip_auth"):
        return "HIGH (unauthenticated access)"
    if role_cfg.get("lower_privilege"):
        return "HIGH (privilege escalation)"
    return "MEDIUM (cross-account / IDOR — confirm it's another user's data)"


# ---------------------------------------------------------------------------
# Request parsing + sending (I/O).
# ---------------------------------------------------------------------------
def parse_raw(raw):
    """Parse a raw HTTP request into (method, url, headers{}, body)."""
    raw = raw.replace("\r\n", "\n")
    head, _, body = raw.partition("\n\n")
    lines = head.split("\n")
    start = lines[0].split()
    method = start[0] if start else "GET"
    target = start[1] if len(start) > 1 else "/"
    headers = {}
    for ln in lines[1:]:
        if ":" in ln:
            k, _, v = ln.partition(":")
            headers[k.strip()] = v.strip()
    if re.match(r"^https?://", target, re.I):
        url = target
    else:
        host = headers.get("Host") or headers.get("host") or ""
        url = "https://" + host + target
    return method, url, headers, body


def apply_identity(headers, role):
    """Return a copy of headers with this role's identity applied.

    - strip_auth: remove Cookie / Authorization (anonymous).
    - headers: set/override these (e.g. a role's Cookie or Bearer token).
    """
    h = {k: v for k, v in headers.items()}
    if role.get("strip_auth"):
        for k in list(h):
            if k.lower() in ("cookie", "authorization"):
                del h[k]
    for k, v in (role.get("headers") or {}).items():
        # replace case-insensitively
        for existing in list(h):
            if existing.lower() == k.lower():
                del h[existing]
        h[k] = v
    return h


def send(method, url, headers, body, proxy, timeout=15):
    """Send one request; return (status, body_text). (None, err) on failure."""
    h = {k: v for k, v in headers.items() if k.lower() not in ("content-length", "host")}
    data = body.encode("utf-8", "ignore") if body else None
    req = urllib.request.Request(url, data=data, headers=h, method=method)
    # Relaxed TLS: pentest targets often use self-signed/broken certs. No secret
    # of ours is protected by this verification, so turning it off is safe here.
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    handlers = []
    if proxy:
        handlers.append(urllib.request.ProxyHandler({"http": proxy, "https": proxy}))
    handlers.append(urllib.request.HTTPSHandler(context=ctx))
    opener = urllib.request.build_opener(*handlers)
    try:
        with opener.open(req, timeout=timeout) as r:
            return r.getcode(), r.read().decode("utf-8", "ignore")
    except urllib.error.HTTPError as e:
        try:
            return e.code, e.read().decode("utf-8", "ignore")
        except Exception:
            return e.code, ""
    except Exception as e:
        return None, str(e)


def load_requests(paths):
    """Load raw requests from files/dirs. Returns [(label, raw), ...]."""
    out = []
    for p in paths:
        if os.path.isdir(p):
            for fn in sorted(os.listdir(p)):
                if fn.endswith((".txt", ".req", ".http")):
                    with open(os.path.join(p, fn), encoding="utf-8", errors="ignore") as f:
                        out.append((fn, f.read()))
        elif os.path.isfile(p):
            with open(p, encoding="utf-8", errors="ignore") as f:
                out.append((os.path.basename(p), f.read()))
    return out


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------
def main():
    ap = argparse.ArgumentParser(description="Auth-state / access-control matrix tester.")
    ap.add_argument("--requests", action="append", required=True,
                    help="File or directory of raw HTTP requests (repeatable).")
    ap.add_argument("--roles", required=True, help="Roles config JSON (see roles.example.json).")
    ap.add_argument("--proxy", help="host:port to route through (e.g. Caido 127.0.0.1:8080).")
    ap.add_argument("--report", help="Write a markdown report here.")
    ap.add_argument("--timeout", type=int, default=15)
    args = ap.parse_args()

    with open(args.roles, encoding="utf-8") as f:
        cfg = json.load(f)
    roles = cfg["roles"]
    role_names = [r["name"] for r in roles]
    baseline = cfg.get("baseline_role") or role_names[0]
    if baseline not in role_names:
        sys.exit(f"baseline_role '{baseline}' is not one of {role_names}")
    proxy = args.proxy or cfg.get("proxy")

    reqs = load_requests(args.requests)
    if not reqs:
        sys.exit("No requests found. Point --requests at a dir of .txt raw requests.")

    print(f"Testing {len(reqs)} request(s) x {len(roles)} role(s); baseline = {baseline}\n")

    results = []     # per request: {label, method, url, cells:{role:(verdict,sim,status)}}
    findings = []    # suspected bypasses

    for label, raw in reqs:
        method, url, headers, body = parse_raw(raw)
        # Baseline first so we have its response to compare the others against.
        base_role = next(r for r in roles if r["name"] == baseline)
        bs, bb = send(method, url, apply_identity(headers, base_role), body, proxy, args.timeout)
        cells = {}
        for role in roles:
            if role["name"] == baseline:
                cells[baseline] = ("BASE", 1.0, bs)
                continue
            rs, rb = send(method, url, apply_identity(headers, role), body, proxy, args.timeout)
            verdict, sim = classify(rs, rb, bs, bb)
            cells[role["name"]] = (verdict, sim, rs)
            if is_suspected_bypass(role["name"], verdict, baseline):
                findings.append({
                    "label": label, "method": method, "url": url,
                    "role": role["name"], "status": rs, "baseline_status": bs,
                    "similarity": round(sim, 3), "severity": severity_for(role["name"], role),
                })
        results.append({"label": label, "method": method, "url": url, "cells": cells})

    # ---- console matrix -----------------------------------------------------
    others = [n for n in role_names if n != baseline]
    print(f"{'REQUEST':<34}  {baseline+'(base)':<12}  " + "  ".join(f"{n:<16}" for n in others))
    print("-" * (48 + 18 * len(others)))
    for r in results:
        row = f"{r['label'][:32]:<34}  {str(r['cells'][baseline][2]):<12}  "
        for n in others:
            v, sim, st = r["cells"][n]
            mark = "⚑" if v == "ALLOW" else " "
            row += f"{mark}{v}/{st}({sim:.2f})".ljust(18)
        print(row)

    print(f"\n{'='*60}\nSUSPECTED ACCESS-CONTROL ISSUES: {len(findings)}\n{'='*60}")
    for f in findings:
        print(f"  ⚑ [{f['severity']}] {f['role']} got {f['status']} "
              f"(baseline {f['baseline_status']}, {int(f['similarity']*100)}% same) "
              f"-> {f['method']} {f['url']}")
    if not findings:
        print("  None — every non-baseline role was denied or served different content.")

    if args.report:
        write_report(args.report, baseline, role_names, results, findings)
        print(f"\nReport written: {args.report}")


def write_report(path, baseline, role_names, results, findings):
    """Write a markdown report: summary, suspected findings, full matrix."""
    others = [n for n in role_names if n != baseline]
    out = ["# Access-control (auth matrix) report\n",
           f"Baseline (authorised) role: **{baseline}**. Compared roles: "
           + ", ".join(f"`{n}`" for n in others) + ".\n",
           "A **suspected bypass** is a non-baseline role that received the same "
           "successful content as the privileged baseline — confirm manually that "
           "it is really another user's data or a privileged action.\n",
           f"## Suspected issues: {len(findings)}\n"]
    if findings:
        out.append("| Severity | Role | Status | Baseline | Similarity | Request |")
        out.append("|---|---|---|---|---|---|")
        for f in findings:
            out.append(f"| {f['severity']} | `{f['role']}` | {f['status']} | "
                       f"{f['baseline_status']} | {int(f['similarity']*100)}% | "
                       f"`{f['method']} {f['url']}` |")
    else:
        out.append("_None — access control looks enforced across the tested requests._")
    out.append("\n## Full matrix\n")
    out.append("| Request | " + f"{baseline} (base) | " + " | ".join(others) + " |")
    out.append("|" + "---|" * (len(others) + 2))
    for r in results:
        cells = " | ".join(
            f"{r['cells'][n][0]}/{r['cells'][n][2]} ({r['cells'][n][1]:.2f})"
            + (" ⚑" if r['cells'][n][0] == "ALLOW" else "")
            for n in others)
        out.append(f"| `{r['label']}` | {r['cells'][baseline][2]} | {cells} |")
    out.append("\n---\n_Authorized testing only. Verdicts are heuristic; confirm each finding._")
    with open(path, "w", encoding="utf-8") as fh:
        fh.write("\n".join(out) + "\n")


if __name__ == "__main__":
    main()
