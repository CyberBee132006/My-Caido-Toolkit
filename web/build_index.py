#!/usr/bin/env python3
"""
Build web/data/site-index.json — the manifest the static site uses to list the
vulnerability explainers, payload files, and Caido workflows. HTTP has no way to
list a directory, so we generate this index from the repo contents.

Run from the repo root:  python3 web/build_index.py
Re-run whenever you add/remove payloads or explainers.
"""
import json, os, re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent   # repo root
OUT = ROOT / "web" / "data" / "site-index.json"


def first_heading(md_path: Path) -> str:
    """Return the first markdown H1 as a title, else the filename."""
    try:
        for line in md_path.read_text(encoding="utf-8", errors="ignore").splitlines():
            if line.startswith("# "):
                return line[2:].strip()
    except Exception:
        pass
    return md_path.stem


def summary_of(md_path: Path) -> str:
    """Grab the '> Summary:' blockquote or the first non-empty paragraph."""
    try:
        text = md_path.read_text(encoding="utf-8", errors="ignore")
    except Exception:
        return ""
    m = re.search(r"^>\s*\*\*Summary:\*\*\s*(.+)$", text, re.MULTILINE)
    if m:
        return re.sub(r"[*`]", "", m.group(1)).strip()
    for line in text.splitlines():
        if line.strip() and not line.startswith("#") and not line.startswith(">"):
            return line.strip()
    return ""


def first_comment(txt_path: Path) -> str:
    """Use the first '# ...' comment line of a payload file as its description."""
    try:
        for line in txt_path.read_text(encoding="utf-8", errors="ignore").splitlines():
            if line.startswith("#"):
                return line.lstrip("# ").strip()
            if line.strip():
                break
    except Exception:
        pass
    return ""


def rel(p: Path) -> str:
    return str(p.relative_to(ROOT)).replace(os.sep, "/")


index = {"vulnerabilities": [], "payloads": [], "workflows": []}

# --- Vulnerability explainers ---
vdir = ROOT / "vulnerabilities"
for md in sorted(vdir.glob("*.md")):
    index["vulnerabilities"].append({
        "title": first_heading(md),
        "path": rel(md),
        "summary": summary_of(md),
    })

# --- Payload files (txt + md) ---
pdir = ROOT / "payloads"
for f in sorted(pdir.rglob("*")):
    if f.suffix.lower() in (".txt", ".md") and f.name.lower() != "readme.md":
        cat = f.parent.name
        count = 0
        if f.suffix.lower() == ".txt":
            count = sum(
                1 for ln in f.read_text(encoding="utf-8", errors="ignore").splitlines()
                if ln.strip() and not ln.strip().startswith("#")
            )
        index["payloads"].append({
            "category": cat,
            "name": f.stem,
            "path": rel(f),
            "type": f.suffix.lstrip("."),
            "description": first_comment(f) if f.suffix == ".txt" else first_heading(f),
            "count": count,
        })

# --- Caido workflows ---
wroot = ROOT / "caido" / "workflows"
for kind in ("passive", "active", "convert"):
    for js in sorted((wroot / kind).glob("*.js")):
        # pull the title + one-line summary from the banner comment
        title = js.stem
        summary = ""
        grab_summary = False
        for ln in js.read_text(encoding="utf-8", errors="ignore").splitlines():
            s = ln.strip().lstrip("*").strip()
            if "WORKFLOW" in s and "—" in s:
                title = s.split("—", 1)[1].strip()
            elif s.startswith("WHAT IT DOES"):
                grab_summary = True          # the next real comment line is the summary
            elif grab_summary and s and not s.startswith("="):
                summary = s
                break
        # run-mode hint shown in the UI so you know passive vs active at a glance
        run_hint = {
            "passive": "Runs automatically while you browse",
            "active":  "Right-click a request → Run workflow",
            "convert": "Use in Match & Replace / a Convert node",
        }[kind]
        index["workflows"].append({
            "kind": kind, "name": js.stem, "title": title,
            "summary": summary[:200], "run": run_hint, "path": rel(js),
        })

OUT.parent.mkdir(parents=True, exist_ok=True)
OUT.write_text(json.dumps(index, indent=2), encoding="utf-8")
print(f"Wrote {rel(OUT)}:")
print(f"  {len(index['vulnerabilities'])} explainers, "
      f"{len(index['payloads'])} payload files, "
      f"{len(index['workflows'])} workflows")
