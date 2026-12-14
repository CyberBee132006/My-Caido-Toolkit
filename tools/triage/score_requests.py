#!/usr/bin/env python3
"""
============================================================================
 score_requests.py  --  Rank requests by bug-likelihood so you attack the 5%
                        that matter instead of 10,000 that don't.
============================================================================

WHY
    After recon + crawling, Caido history has thousands of requests. Most are
    static assets and noise. This scores each request with cheap heuristics for
    "attack surface" and prints them highest-first, so your limited time goes to
    the state-changing, parameterised, auth-touching endpoints where bugs live.

INPUT
    A directory (or files) of raw HTTP requests — export from Caido
    (select rows -> right-click -> Save to file), same format as intruder.py /
    authmatrix.py.

USAGE
    python3 tools/triage/score_requests.py --requests ./reqs --top 40
    python3 tools/triage/score_requests.py --requests ./reqs --report triage.md

SCORING  (all additive; edit SIGNALS to retune)
    Each signal adds points and a reason. The total is the priority. Nothing is
    hidden — every point is explained in the reasons column so you can trust it.
"""
import argparse
import os
import re
from urllib.parse import urlsplit, parse_qs

# Each signal: (name, points, predicate(ctx)->bool). ctx has method, path,
# query(dict), headers(dict), body, ctype.
STATE_VERBS = {"POST", "PUT", "PATCH", "DELETE"}
ID_PARAM = re.compile(r"(^|_|\b)(id|uid|user|account|order|invoice|doc|file|"
                      r"num|key|ref|pid|gid|obj)s?(_?id)?$", re.I)
FILE_PARAM = re.compile(r"(file|path|dir|folder|template|include|page|load|"
                        r"download|upload|name|url|uri|dest|redirect|next|"
                        r"return|callback|img|image|doc)", re.I)
SSRF_PARAM = re.compile(r"(url|uri|link|src|dest|redirect|next|callback|"
                        r"webhook|proxy|fetch|host|domain|site|feed)", re.I)
INTERESTING_PATH = re.compile(r"(admin|api|graphql|internal|debug|actuator|"
                              r"upload|import|export|account|user|order|pay|"
                              r"invoice|token|reset|password|auth|login|oauth|"
                              r"config|setting|delete|remove|edit|update)", re.I)
AUTHY_HEADER = re.compile(r"(authorization|cookie|x-api-key|x-auth|token)", re.I)


def signals(ctx):
    """Return (points, [reasons]) for one request."""
    pts, why = 0, []

    def add(p, r):
        nonlocal pts
        pts += p
        why.append(f"+{p} {r}")

    if ctx["method"] in STATE_VERBS:
        add(3, f"state-changing {ctx['method']}")
    if ctx["query"]:
        add(1, f"{len(ctx['query'])} query param(s)")
    for k in ctx["query"]:
        if ID_PARAM.search(k):
            add(3, f"id-like param '{k}' (IDOR/BOLA)")
        if SSRF_PARAM.search(k):
            add(3, f"url-ish param '{k}' (SSRF/redirect)")
        elif FILE_PARAM.search(k):
            add(2, f"file/path param '{k}' (LFI/upload)")
    if INTERESTING_PATH.search(ctx["path"]):
        m = INTERESTING_PATH.search(ctx["path"]).group(0)
        add(2, f"sensitive path '/{m}'")
    if ctx["ctype"] and ("json" in ctx["ctype"] or "xml" in ctx["ctype"]):
        add(1, f"{ctx['ctype'].split(';')[0]} body (injection/XXE)")
    if "graphql" in ctx["path"].lower():
        add(2, "GraphQL endpoint")
    for h in ctx["headers"]:
        if AUTHY_HEADER.search(h):
            add(1, f"auth header '{h}'")
            break
    if ctx["body"] and len(ctx["body"]) > 1:
        add(1, "has request body")
    # De-prioritise obvious static assets.
    if re.search(r"\.(css|js|png|jpe?g|gif|svg|woff2?|ico|map)(\?|$)", ctx["path"], re.I):
        add(-5, "static asset")
    return pts, why


def parse_raw(raw):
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
    sp = urlsplit(target if re.match(r"^https?://", target, re.I)
                  else "http://" + headers.get("Host", "h") + target)
    return {
        "method": method, "path": sp.path or "/",
        "query": parse_qs(sp.query), "headers": headers, "body": body.strip(),
        "ctype": headers.get("Content-Type") or headers.get("content-type") or "",
        "line": (method + " " + target)[:90],
    }


def load(paths):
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


def main():
    ap = argparse.ArgumentParser(description="Rank requests by bug-likelihood.")
    ap.add_argument("--requests", action="append", required=True)
    ap.add_argument("--top", type=int, default=50)
    ap.add_argument("--report")
    args = ap.parse_args()

    scored = []
    for label, raw in load(args.requests):
        ctx = parse_raw(raw)
        pts, why = signals(ctx)
        scored.append((pts, label, ctx["line"], why))
    scored.sort(key=lambda x: x[0], reverse=True)

    print(f"{'SCORE':>5}  {'REQUEST':<60}  WHY")
    for pts, label, line, why in scored[:args.top]:
        print(f"{pts:>5}  {line:<60}  {', '.join(why)}")

    if args.report:
        out = ["# Request triage — attack-surface ranking\n",
               f"{len(scored)} requests scored; higher = more likely to hide bugs.\n",
               "| Score | Request | Signals |", "|--:|---|---|"]
        for pts, label, line, why in scored[:args.top]:
            out.append(f"| {pts} | `{line}` | {'; '.join(why)} |")
        with open(args.report, "w", encoding="utf-8") as f:
            f.write("\n".join(out) + "\n")
        print(f"\nReport: {args.report}")


if __name__ == "__main__":
    main()
