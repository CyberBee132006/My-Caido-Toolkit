# Installation & setup

Everything here is designed to install with minimal friction. There are four pieces:
the **workflows**, the **Match & Replace rules**, the **plugin**, and the **website**.

---

## 0. Install Caido and intercept HTTPS

1. Download Caido: https://caido.io/download (desktop or CLI). Start it and create a project.
2. Point your browser at Caido's proxy (default `http://127.0.0.1:8080`). The easiest way is
   a browser extension like FoxyProxy, or Caido's bundled browser.
3. Install Caido's **CA certificate** so HTTPS traffic is decrypted:
   - In Caido, go to the proxy settings and download the CA.
   - Trust it in your OS/browser certificate store.
4. Browse your target — every request now appears in **HTTP History**.

> Scope tip: set your **Scope** (Settings → Scope) to the target host(s) *before* you start.
> The workflows below check scope so they don't fire on unrelated traffic.

---

## 1. Passive workflows  (auto-detect while you browse)

Passive workflows run server-side on every proxied request/response. We ship each one as a
self-contained JavaScript `run()` function (the exact shape Caido's JS node expects).

For each file in [`caido/workflows/passive/`](caido/workflows/passive):

1. In Caido, open **Workflows → + New Workflow → Passive**.
2. Name it after the file (e.g. *Security Headers Audit*).
3. Drag an **On Intercept Response** (or **On Intercept Request**) node onto the canvas.
   - Most of our passive checks read the **response**, so use *On Intercept Response*.
4. Add an **In Scope** node after it (so it only fires on your target) — optional but recommended.
5. Add a **Javascript** node and connect it after the trigger.
6. Open the Javascript node and **paste the entire contents** of the `.js` file, replacing the
   default `run` function.
7. Connect the Javascript node to a **Passive End** node.
8. **Save** and **enable** the workflow.

Findings created by these scripts appear under **Findings** in the sidebar.

> Why paste the JS instead of importing a `.json`? Exported workflow graphs are tied to
> internal node IDs/positions and can break across Caido versions. A pasted `run()` function
> is version-robust, 100% readable, and easy for you to edit — which is the whole point.

---

## 2. Active workflows  (prove a bug on demand)

Active workflows are triggered manually — perfect for *proving* a finding with many payloads.

For each file in [`caido/workflows/active/`](caido/workflows/active):

1. **Workflows → + New Workflow → Active**.
2. Drag an **Active Start** node.
3. Add a **Javascript** node, connect it after Active Start.
4. Paste the `.js` file contents into the Javascript node.
5. Connect it to an **Active End** node. Save and enable.

To run one: in **HTTP History** or **Replay**, right-click a request → **Run workflow** →
pick your active workflow. Results are printed to the workflow logs and/or raised as Findings.

> Many active scripts send multiple test requests. Only run them against targets you're
> authorized to test, and avoid destructive payloads on production.

---

## 3. Convert workflows  (encode / transform payloads)

Convert workflows transform selected bytes (e.g. build an XSS polyglot, forge a JWT with
`alg:none`). Create a **Convert** workflow, add **Convert Start → Javascript → Convert End**,
and paste a file from [`caido/workflows/convert/`](caido/workflows/convert). Use them from the
right-click **Convert** menu or inside Replay.

---

## 4. Match & Replace rules

[`caido/match-replace/`](caido/match-replace) contains rules (e.g. auto-add a scanner tag
header, or an `X-Forwarded-For` bypass header) with step-by-step setup. Caido's Match & Replace
lives under **Tamper → Match & Replace**; create a rule and copy the match/replace values from
the README there.

---

## 5. HTTPQL hunting queries

[`caido/httpql/queries.md`](caido/httpql/queries.md) is a cheat-sheet of queries for the
**Search** page (e.g. "find every response containing an AWS key"). Paste a query into the
Search bar to triage traffic fast.

---

## 6. The Caido plugin (in-app UI)

[`plugins/bughunter-toolkit/`](plugins/bughunter-toolkit) is a real Caido plugin that adds a
sidebar page: a searchable payload library + a methodology checklist, inside Caido.

```bash
cd plugins/bughunter-toolkit
pnpm install        # needs Node 18+/20+ and pnpm
pnpm build          # produces dist/plugin_package.zip
```

Then in Caido: **Plugins → + Install Package → From File** → select
`dist/plugin_package.zip`. (See the plugin's own README for development/hot-reload.)

---

## 7. The website (browse from your browser)

The site lives at the repo root and reads the raw payload/explainer files directly.

- **Locally:** from the repo root run `python3 -m http.server 8000` and open
  `http://localhost:8000`.
- **GitHub Pages:** repo **Settings → Pages → Build and deployment → Deploy from a branch →
  `main` / `/root`**. Your site appears at `https://praneeth132006.github.io/My-Caido-/`.

If you add new payloads/explainers, regenerate the file index the site uses:

```bash
python3 web/build_index.py
```
