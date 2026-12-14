# Session macros — stay logged in while you fuzz (free Burp session rules)

When a token expires mid-test your requests start 401-ing and your scan is
junk. Burp solves this with *session-handling rules + macros*. This is the free,
scriptable version: **login → extract a fresh token → inject it**.

## Setup

1. Copy the example config and fill in your **own test** credentials:
   ```bash
   cp session.example.json session.json      # session.json is gitignored
   ```
2. In `session.json`:
   - `login` — the request that authenticates (URL, method, headers, body).
   - `extract` — how to pull the token out of the login response:
     - `{"from":"json","path":"data.accessToken"}`
     - `{"from":"cookie","name":"session"}`
     - `{"from":"header","name":"Authorization"}`
     - `{"from":"regex","pattern":"token\":\"([^\"]+)"}`
   - `protected` *(optional)* — a guarded request, used by `--test` to confirm
     the session is live. `{{token}}` is substituted with the extracted token.

## Run

```bash
python3 macro.py -c session.json                  # login + print the token
python3 macro.py -c session.json --test           # also hit the protected URL
python3 macro.py -c session.json --proxy 127.0.0.1:8080   # through Caido
```

## Tie it into Caido

Take the printed token and drop it into a **Match & Replace** rule that rewrites
the stale `Authorization:` / `Cookie:` header. Now every request Caido sends
(including your Intruder runs) carries a valid session. Re-run the macro
whenever the token dies.

> ⚠️ Authorized targets only. `session.json` holds credentials — it's gitignored;
> keep it that way.
