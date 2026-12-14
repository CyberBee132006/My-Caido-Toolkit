#!/usr/bin/env python3
"""
============================================================================
 build_caido_workflows.py  --  Turn repo workflow .js files into IMPORTABLE
                               Caido workflow files (edition 2 node graphs).
============================================================================

WHY THIS EXISTS
    Caido's "Workflows" screen has no bulk importer for raw .js snippets: each
    workflow is a node GRAPH (start node -> JavaScript node -> end node), and
    the UI only imports Caido's own .json export format. Pasting 65 workflows
    by hand is slow and error-prone.

    This script reads every workflow in  caido/workflows/{passive,active,convert}
    and wraps each one's code into the exact edition-2 JSON that Caido's
    "Import" button accepts. You then select the generated files in Caido
    (Workflows -> Import) and they appear ready to run.

WHAT IT PRODUCES
    caido/workflows/import/passive/<slug>.caido.json
    caido/workflows/import/active/<slug>.caido.json
    caido/workflows/import/convert/<slug>.caido.json

HOW THE GRAPHS MAP (learned from real Caido v0.60 exports)
    passive:  on-intercept-response -> in-scope -> if/else(true) -> JS(http-code-js) -> passive-end
    active:   active-start -> JS(http-code-js) -> active-end
    convert:  convert-start -> JS(code-js) -> convert-end

USAGE
    python3 tools/caido-import/build_caido_workflows.py
    # then in Caido:  Workflows -> Import -> select the generated .caido.json files

EDIT ME
    If a future Caido version changes the node definition_ids or input aliases,
    export one workflow of each kind from Caido, diff it against the templates
    below, and update the three *_graph() functions. Nothing else should need
    to change.
"""

import json
import os
import re
import uuid

# Repo root = two levels up from this file (tools/caido-import/..)
ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
SRC = os.path.join(ROOT, "caido", "workflows")
OUT = os.path.join(SRC, "import")


def slugify(name):
    """Filesystem-safe slug from a workflow name."""
    s = re.sub(r"[^a-zA-Z0-9]+", "-", name).strip("-").lower()
    return s or "workflow"


def extract_meta(code, filename):
    """Pull a human name + one-line description out of the file's header banner.

    Our headers look like:
        *  PASSIVE WORKFLOW — Security Headers Audit
        *  WHAT IT DOES
        *    <description...>
    Falls back to the filename if the banner isn't found.
    """
    # Name: text after the em-dash on the "<KIND> WORKFLOW — Name" line.
    name = None
    m = re.search(r"WORKFLOW\s*[—\-]\s*(.+)", code)
    if m:
        name = m.group(1).strip().rstrip("*").strip()
    if not name:
        name = os.path.splitext(os.path.basename(filename))[0].replace("-", " ").title()

    # Description: first non-empty line(s) under "WHAT IT DOES".
    desc = ""
    lines = code.splitlines()
    for i, ln in enumerate(lines):
        if "WHAT IT DOES" in ln:
            buf = []
            for ln2 in lines[i + 1:]:
                t = ln2.strip().lstrip("*").strip()
                if not t:
                    if buf:
                        break
                    continue
                if t.upper().startswith(("HOW TO", "NOISE", "@PARAM", "@RETURN", "===")):
                    break
                buf.append(t)
                if len(" ".join(buf)) > 240:
                    break
            desc = " ".join(buf).strip()
            break
    if not desc:
        desc = name
    # Keep descriptions reasonable for the Caido list column.
    if len(desc) > 300:
        desc = desc[:297].rstrip() + "..."
    return name, desc


def passive_graph(code):
    """Edition-2 graph for a PASSIVE workflow (auto-runs on in-scope responses)."""
    return {
        "edges": [
            {"source": {"exec_alias": "exec", "node_id": 5}, "target": {"exec_alias": "exec", "node_id": 2}},
            {"source": {"exec_alias": "true", "node_id": 2}, "target": {"exec_alias": "exec", "node_id": 4}},
            {"source": {"exec_alias": "true", "node_id": 4}, "target": {"exec_alias": "exec", "node_id": 3}},
            {"source": {"exec_alias": "exec", "node_id": 3}, "target": {"exec_alias": "exec", "node_id": 1}},
        ],
        "nodes": [
            {"alias": "passive_end", "definition_id": "caido/passive-end", "display": {"x": -50, "y": 240},
             "id": 1, "inputs": [], "name": "Passive End", "version": "0.1.0"},
            {"alias": "in_scope", "definition_id": "caido/in-scope", "display": {"x": -30, "y": -40}, "id": 2,
             "inputs": [{"alias": "request", "value": {"data": "$on_intercept_response.request", "kind": "ref"}}],
             "name": "In Scope", "version": "0.1.0"},
            {"alias": "javascript", "definition_id": "caido/http-code-js", "display": {"x": -50, "y": 140}, "id": 3,
             "inputs": [
                 {"alias": "request", "value": {"data": "$on_intercept_response.request", "kind": "ref"}},
                 {"alias": "response", "value": {"data": "$on_intercept_response.response", "kind": "ref"}},
                 {"alias": "code", "value": {"data": code, "kind": "string"}},
             ], "name": "Javascript", "version": "0.1.0"},
            {"alias": "if_else", "definition_id": "caido/if-else", "display": {"x": -40, "y": 40}, "id": 4,
             "inputs": [{"alias": "condition", "value": {"data": "$in_scope.result", "kind": "ref"}}],
             "name": "If/Else", "version": "0.1.0"},
            {"alias": "on_intercept_response", "definition_id": "caido/on-intercept-response",
             "display": {"x": -30, "y": -130}, "id": 5, "inputs": [], "name": "On Intercept Response",
             "version": "0.1.0"},
        ],
    }


def active_graph(code):
    """Edition-2 graph for an ACTIVE workflow (right-click a request to run)."""
    return {
        "edges": [
            {"source": {"exec_alias": "exec", "node_id": 0}, "target": {"exec_alias": "exec", "node_id": 2}},
            {"source": {"exec_alias": "exec", "node_id": 2}, "target": {"exec_alias": "exec", "node_id": 1}},
        ],
        "nodes": [
            {"alias": "active_start", "definition_id": "caido/active-start", "display": {"x": 80, "y": 40},
             "id": 0, "inputs": [], "name": "Active Start", "version": "0.1.0"},
            {"alias": "active_end", "definition_id": "caido/active-end", "display": {"x": 80, "y": 340},
             "id": 1, "inputs": [], "name": "Active End", "version": "0.1.0"},
            {"alias": "javascript", "definition_id": "caido/http-code-js", "display": {"x": 80, "y": 180}, "id": 2,
             "inputs": [
                 {"alias": "request", "value": {"data": "$active_start.request", "kind": "ref"}},
                 {"alias": "response", "value": {"data": "$active_start.response", "kind": "ref"}},
                 {"alias": "code", "value": {"data": code, "kind": "string"}},
             ], "name": "Javascript", "version": "0.1.0"},
        ],
    }


def convert_graph(code):
    """Edition-2 graph for a CONVERT workflow (transform selected text)."""
    return {
        "edges": [
            {"source": {"exec_alias": "exec", "node_id": 0}, "target": {"exec_alias": "exec", "node_id": 2}},
            {"source": {"exec_alias": "exec", "node_id": 2}, "target": {"exec_alias": "exec", "node_id": 1}},
        ],
        "nodes": [
            {"alias": "convert_start", "definition_id": "caido/convert-start", "display": {"x": 0, "y": -10},
             "id": 0, "inputs": [], "name": "Convert Start", "version": "0.1.0"},
            {"alias": "convert_end", "definition_id": "caido/convert-end", "display": {"x": 0, "y": 180}, "id": 1,
             "inputs": [{"alias": "data", "value": {"data": "$javascript.data", "kind": "ref"}}],
             "name": "Convert End", "version": "0.1.0"},
            {"alias": "javascript", "definition_id": "caido/code-js", "display": {"x": 0, "y": 90}, "id": 2,
             "inputs": [
                 {"alias": "data", "value": {"data": "$convert_start.data", "kind": "ref"}},
                 {"alias": "code", "value": {"data": code, "kind": "string"}},
             ], "name": "Javascript", "version": "0.1.0"},
        ],
    }


GRAPHS = {"passive": passive_graph, "active": active_graph, "convert": convert_graph}


def build():
    total = 0
    for kind in ("passive", "active", "convert"):
        src_dir = os.path.join(SRC, kind)
        out_dir = os.path.join(OUT, kind)
        if not os.path.isdir(src_dir):
            continue
        os.makedirs(out_dir, exist_ok=True)
        files = sorted(f for f in os.listdir(src_dir) if f.endswith(".js"))
        for fn in files:
            with open(os.path.join(src_dir, fn), "r", encoding="utf-8") as fh:
                code = fh.read()
            name, desc = extract_meta(code, fn)
            doc = {
                "description": desc,
                "edition": 2,
                "graph": GRAPHS[kind](code),
                # Deterministic id derived from kind+name (uuid5) so regenerating
                # only changes files whose content actually changed — no churn, and
                # re-importing is stable. uuid4() would re-roll every id every run.
                "id": str(uuid.uuid5(uuid.NAMESPACE_URL, "caido-wf/" + kind + "/" + name)),
                "kind": kind,
                "name": name,
            }
            out_path = os.path.join(out_dir, slugify(name) + ".caido.json")
            with open(out_path, "w", encoding="utf-8") as fh:
                json.dump(doc, fh, indent=2)
            total += 1
            print(f"  [{kind:7}] {name}")
    print(f"\nDone. Wrote {total} importable Caido workflow files under:\n  {OUT}")
    print("Import them in Caido:  Workflows -> Import -> select the .caido.json files.")


if __name__ == "__main__":
    build()
