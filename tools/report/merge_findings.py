#!/usr/bin/env python3
"""
============================================================================
 merge_findings.py  --  Roll many findings into one living engagement report.
============================================================================

WHY
    You confirm findings one at a time (report.py makes each). This merges them
    all into a single, deduplicated engagement report with a severity roll-up and
    a retest checklist — the thing you actually hand over or track progress with.

INPUT
    One or more JSON files, each either a finding object or a list of them.
    Flexible schema — recognised keys (all optional except title):
        title, severity, cvss, url, method, description, impact, remediation,
        status (open/triaged/reported/fixed/accepted)
    This reads report.py output and Caido "Export findings" JSON alike; unknown
    keys are preserved verbatim.

USAGE
    python3 tools/report/merge_findings.py findings/*.json --target acme.com \\
        --out engagement-report.md

DEDUP
    Findings with the same (normalised title + url) collapse into one; the
    highest severity and most-complete fields win. Nothing is silently dropped —
    a "duplicates merged" note records it.
"""
import argparse
import json
import re
import sys

SEV_ORDER = {"critical": 5, "high": 4, "medium": 3, "low": 2, "info": 1, "": 0}
SEV_EMOJI = {"critical": "🔴", "high": "🟠", "medium": "🟡", "low": "🔵", "info": "⚪", "": "⚫"}


def sev_key(s):
    s = (s or "").strip().lower()
    # tolerate "HIGH (privilege escalation)" style strings
    for name in SEV_ORDER:
        if name and s.startswith(name):
            return name
    return s if s in SEV_ORDER else ""


def load_findings(paths):
    items = []
    for p in paths:
        try:
            with open(p, encoding="utf-8") as f:
                data = json.load(f)
        except Exception as e:
            print(f"skip {p}: {e}", file=sys.stderr)
            continue
        if isinstance(data, list):
            items += [d for d in data if isinstance(d, dict)]
        elif isinstance(data, dict):
            # Caido export may wrap findings under a key
            if "findings" in data and isinstance(data["findings"], list):
                items += [d for d in data["findings"] if isinstance(d, dict)]
            else:
                items.append(data)
    return items


def norm(s):
    return re.sub(r"\s+", " ", (s or "").strip().lower())


def merge(items):
    """Dedup by (title,url); keep highest severity + fill missing fields."""
    by_key = {}
    dups = 0
    for it in items:
        key = (norm(it.get("title")), norm(it.get("url")))
        if key not in by_key:
            by_key[key] = dict(it)
        else:
            dups += 1
            cur = by_key[key]
            # keep the higher severity
            if SEV_ORDER[sev_key(it.get("severity"))] > SEV_ORDER[sev_key(cur.get("severity"))]:
                cur["severity"] = it.get("severity")
            # fill any empty fields from the duplicate
            for k, v in it.items():
                if v and not cur.get(k):
                    cur[k] = v
    return list(by_key.values()), dups


def main():
    ap = argparse.ArgumentParser(description="Merge findings into one engagement report.")
    ap.add_argument("files", nargs="+", help="Finding JSON files (globs expand in the shell).")
    ap.add_argument("--target", default="the target")
    ap.add_argument("--out", help="Write markdown here (else stdout).")
    args = ap.parse_args()

    items = load_findings(args.files)
    if not items:
        sys.exit("No findings loaded.")
    findings, dups = merge(items)
    findings.sort(key=lambda d: SEV_ORDER[sev_key(d.get("severity"))], reverse=True)

    counts = {}
    for d in findings:
        counts[sev_key(d.get("severity"))] = counts.get(sev_key(d.get("severity")), 0) + 1

    out = [f"# Engagement report — {args.target}\n",
           f"**{len(findings)} finding(s)**"
           + (f" ({dups} duplicate(s) merged)" if dups else "") + ".\n",
           "## Severity summary\n",
           "| Severity | Count |", "|---|--:|"]
    for name in ["critical", "high", "medium", "low", "info"]:
        if counts.get(name):
            out.append(f"| {SEV_EMOJI[name]} {name.title()} | {counts[name]} |")
    out.append("\n## Retest checklist\n")
    for i, d in enumerate(findings, 1):
        out.append(f"- [ ] #{i} {d.get('title','(untitled)')} "
                   f"({d.get('status','open')})")
    out.append("\n---\n")

    for i, d in enumerate(findings, 1):
        sk = sev_key(d.get("severity"))
        out.append(f"## {i}. {SEV_EMOJI[sk]} {d.get('title','(untitled)')}\n")
        meta = []
        if d.get("severity"):
            meta.append(f"**Severity:** {d['severity']}")
        if d.get("cvss"):
            meta.append(f"**CVSS:** {d['cvss']}")
        if d.get("status"):
            meta.append(f"**Status:** {d['status']}")
        if meta:
            out.append(" · ".join(meta) + "\n")
        if d.get("method") or d.get("url"):
            out.append(f"`{d.get('method','')} {d.get('url','')}`".strip() + "\n")
        for label, key in [("Description", "description"), ("Impact", "impact"),
                           ("Remediation", "remediation")]:
            if d.get(key):
                out.append(f"**{label}:** {d[key]}\n")
        out.append("")

    out.append("---\n_Authorized engagement. Verify every finding before reporting._")
    text = "\n".join(out) + "\n"
    if args.out:
        with open(args.out, "w", encoding="utf-8") as f:
            f.write(text)
        print(f"Wrote {args.out} ({len(findings)} findings)")
    else:
        print(text)


if __name__ == "__main__":
    main()
