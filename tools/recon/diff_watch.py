#!/usr/bin/env python3
"""
============================================================================
 diff_watch.py  --  Attack-surface change detector across recon runs.
============================================================================

WHY
    New endpoints, params, subdomains and JS files are UNTESTED attack surface —
    and where fresh bugs (and fresh bounties) appear. Run your recon weekly,
    snapshot it, and this tells you exactly what changed since last time so you
    only re-test the new stuff.

HOW
    It compares two recon output folders line-by-line, per matching filename
    (subdomains.txt, live.txt, endpoints/urls, js.txt, gf/*.txt, etc.), and
    reports ADDED and REMOVED lines. Works on the output of tools/recon/recon.sh
    or any folder of text lists.

USAGE
    # First time: keep a baseline
    python3 tools/recon/diff_watch.py --snapshot recon-target-2026xxxx recon-baselines/target

    # Later: diff a new run against the baseline
    python3 tools/recon/diff_watch.py --old recon-baselines/target --new recon-target-2026yyyy \\
        --report changes.md

    # Then refresh the baseline to the new run
    python3 tools/recon/diff_watch.py --snapshot recon-target-2026yyyy recon-baselines/target
"""
import argparse
import os
import shutil

# Files worth diffing (substring match on filename); everything else ignored.
WATCH = ("subdomain", "live", "host", "url", "endpoint", "katana", "gau",
         "waymore", "js", "secret", "param", "nuclei", ".txt")


def list_text_files(root):
    """Map relative-path -> set(lines) for watched text files under root."""
    found = {}
    for dp, _, files in os.walk(root):
        for fn in files:
            low = fn.lower()
            if not any(w in low for w in WATCH):
                continue
            full = os.path.join(dp, fn)
            rel = os.path.relpath(full, root)
            try:
                with open(full, encoding="utf-8", errors="ignore") as f:
                    found[rel] = set(ln.strip() for ln in f if ln.strip())
            except Exception:
                pass
    return found


def diff(old_root, new_root):
    """Return {relpath: {'added':[...], 'removed':[...]}} for changed files."""
    old, new = list_text_files(old_root), list_text_files(new_root)
    out = {}
    for rel in sorted(set(old) | set(new)):
        o, n = old.get(rel, set()), new.get(rel, set())
        added, removed = sorted(n - o), sorted(o - n)
        if added or removed:
            out[rel] = {"added": added, "removed": removed}
    return out


def main():
    ap = argparse.ArgumentParser(description="Diff recon runs to find new attack surface.")
    ap.add_argument("--snapshot", nargs=2, metavar=("SRC", "DEST"),
                    help="Copy a recon run SRC to baseline DEST (overwrites).")
    ap.add_argument("--old", help="Baseline recon folder.")
    ap.add_argument("--new", help="New recon folder.")
    ap.add_argument("--report", help="Write a markdown change report here.")
    args = ap.parse_args()

    if args.snapshot:
        src, dest = args.snapshot
        if os.path.exists(dest):
            shutil.rmtree(dest)
        shutil.copytree(src, dest)
        print(f"Baseline saved: {dest}")
        return

    if not (args.old and args.new):
        ap.error("give --old and --new (or --snapshot SRC DEST).")

    changes = diff(args.old, args.new)
    total_new = sum(len(c["added"]) for c in changes.values())
    print(f"=== {total_new} new item(s) across {len(changes)} file(s) ===\n")
    for rel, c in changes.items():
        if c["added"]:
            print(f"## {rel}  (+{len(c['added'])} new)")
            for a in c["added"]:
                print(f"  + {a}")
            print()

    if args.report:
        out = [f"# Recon change report\n\n**{total_new} new item(s)** since baseline "
               f"(`{args.old}` → `{args.new}`). New = untested attack surface.\n"]
        for rel, c in changes.items():
            if c["added"]:
                out.append(f"## `{rel}` — {len(c['added'])} new\n")
                out += [f"- `{a}`" for a in c["added"]]
                out.append("")
            if c["removed"]:
                out.append(f"<details><summary>{len(c['removed'])} removed from `{rel}`</summary>\n")
                out += [f"- ~~`{r}`~~" for r in c["removed"]]
                out.append("\n</details>\n")
        with open(args.report, "w", encoding="utf-8") as f:
            f.write("\n".join(out) + "\n")
        print(f"Report: {args.report}")


if __name__ == "__main__":
    main()
