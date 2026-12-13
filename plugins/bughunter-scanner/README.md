# BugHunter Scanner (backend plugin)

A **backend** Caido plugin — unlike the frontend BugHunter panel, a backend
plugin can **send HTTP requests** and **create Findings**. This makes the
toolkit *act*, not just inform:

- **`runScan(requestId)`** — replays a selected request with active probes
  (SQLi, SSTI, reflected XSS, LFI, open-redirect) and raises a **Finding** for
  every positive match.
- **Passive auto-tagging** — inspects in-scope responses as you browse and
  raises Findings for cheap high-signal cues (DB errors today; extend freely).

The probe logic mirrors the active workflows in
[`../../caido/workflows/active`](../../caido/workflows/active) and the explainers
in [`../../vulnerabilities`](../../vulnerabilities).

---

## This is source, not a bundle — build it

Needs the **Caido plugin devkit** (Node 18+ and `pnpm`). The quickest path is to
start from Caido's official plugin template and drop `backend/index.ts` in, or:

```bash
cd plugins/bughunter-scanner
pnpm init
pnpm add -D @caido/sdk-backend typescript
npx tsc backend/index.ts --outDir dist --module es2020 --target es2020
# then zip manifest.json + dist/  → install via Settings → Plugins → Install Package
```

> **SDK version note.** The Caido backend SDK evolves. The `sdk.*` calls in
> `backend/index.ts` mirror the Findings API the repo's workflows already use
> (`sdk.findings.create({title, description, reporter, request})`) plus the
> documented request/RPC helpers. **Verify each call against your installed
> `@caido/sdk-backend`** and adjust names if the API differs — the probe and
> matching logic is the valuable, SDK-agnostic part.

---

## Use it

1. Install the built package in Caido.
2. From the frontend (BugHunter panel or a command), call `runScan` with the id
   of the request you want to scan. Findings appear in Caido's **Findings** tab.
3. Let the passive hook tag responses as you browse in scope.

## Extend

Add a probe to the `PROBES` array in `backend/index.ts`: give it a `payload` and
a `match(body, status)` predicate. Add passive signals in `registerPassive`.
Keep matchers strict so Findings stay trustworthy.

> ⚠️ `runScan` sends crafted traffic. Authorized targets only.
