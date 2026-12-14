# Intruder — request fuzzer (free Burp Intruder)

Replays one base request many times, substituting payloads into marked
positions. The four classic attack types, payload encoders, and
grep-match/extract so hits stand out.

## Mark positions

Wrap each fuzz point in `§…§` (the § character, like Burp's markers). The text
inside is the default for that position:

```
GET /user?id=§1§&token=§abc§ HTTP/1.1
Host: §target.com§

```

## Attack types (`-a`)

| Type | Behaviour |
|------|-----------|
| `sniper` *(default)* | one position at a time; others keep their default. Payload set 1. |
| `battering` | the same payload goes into **all** positions at once. |
| `pitchfork` | set *i* → position *i*, iterated in lockstep (1:1:1). |
| `clusterbomb` | **every combination** of every set (nested loops). |

## Run

```bash
# single position, through Caido, flag the /etc/passwd read
python3 intruder.py -r req.txt -a sniper -w lfi.txt --proxy 127.0.0.1:8080 --match "root:"

# credential spray: every user × every password
python3 intruder.py -r login.txt -a clusterbomb -w users.txt -w passwords.txt --match "Welcome"

# inline payloads + WAF-bypass encoding chain
python3 intruder.py -r req.txt -p "' OR 1=1--,admin'--" --enc url
```

Key flags: `-w FILE` (repeat per set) · `-p "a,b,c"` inline set · `--enc url,urldouble,b64,html,upper,lower` ·
`--match STR` · `--extract REGEX` · `--proxy h:p` · `--delay SEC` · `--https`.

The output table shows status code, response size, and a `match` column — a
size or code that jumps out of the pack is your hit.

> ⚠️ Sends real traffic. Authorized targets only.
