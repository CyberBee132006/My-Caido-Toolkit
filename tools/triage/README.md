# Offline AI Triage

Paste an HTTP response → get the **likely vulnerability classes**, ranked by
confidence, each routed to the exact toolkit piece to use next. It's a
transparent **rule engine** (every verdict lists the signals that fired), so
it's trustworthy and tunable — and fully **offline, no API key, no cost**.

```bash
python3 tools/triage/triage.py --file resp.txt
curl -s https://t.tld/x | python3 tools/triage/triage.py       # pipe a response
python3 tools/triage/triage.py --file resp.txt --request req.txt  # + reflection → XSS
```

### What it detects
DB error strings → **SQLi**, evaluated/engine errors → **SSTI**, `/etc/passwd`
or source leaks → **LFI**, `id`/`dir` output → **command injection**, off-site
`Location` → **open redirect**, permissive `ACAO` → **CORS**, stack traces /
`DEBUG=True` → **debug disclosure**, introspection → **GraphQL**, `eyJ…` →
**JWT**, cookies missing flags → **misconfig**, and AKIA/ghp_/private-key →
**secret leak**. With `--request`, unencoded reflection of your params → **XSS**.

### Output routing
Each result points at three things in this repo: the **payload-engine** class,
the matching **Caido workflow**, and the **explainer** to read. Start with the
top result; the rest are secondary leads.

> Heuristics are leads, not proof — always confirm the finding manually.
