# Sequencer — token randomness analysis (free Burp Sequencer)

Tests whether a token (session cookie, password-reset token, CSRF token, API
key) is actually random or **predictable**. Predictable tokens = account
takeover.

## Use

Capture a bunch of tokens (one per line) — e.g. hit the login / "forgot
password" endpoint many times and collect the token each time — then:

```bash
python3 sequencer.py tokens.txt
python3 sequencer.py tokens.txt --json      # machine-readable
cat tokens.txt | python3 sequencer.py -     # stdin
```

Example collector:

```bash
for i in $(seq 1 200); do
  curl -s -i https://target/login -d 'u=x&p=y' \
    | grep -i '^set-cookie: session=' | sed 's/.*session=\([^;]*\).*/\1/'
done > tokens.txt
```

## What it reports

- **per-position Shannon entropy** (bits) — a bar strip shows which character
  positions are fixed/low/high. Fixed columns = prefixes, counters, timestamps.
- **total entropy** vs the theoretical max for the alphabet & length.
- **duplicate tokens** (repeats are a red flag) and **fixed positions**.
- a **verdict**: `STRONG ≥128 bits · OK ≥64 · WEAK ≥32 · CRITICAL <32`.

Collect **100+ samples** for a meaningful read. Statistical entropy is an upper
bound — it catches obvious weakness but can't prove a token is a true CSPRNG.

> ⚠️ Authorized targets only when collecting tokens from a live app.
