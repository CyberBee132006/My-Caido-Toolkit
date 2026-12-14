# llmtest — LLM / chatbot security tester

"Intruder for chatbots." Capture one chat request in Caido, mark the user-message
slot with `§…§`, and fire the whole [`payloads/llm`](../../payloads/llm) attack
library at it — then it scores every reply.

## 1. Capture + mark the request

In Caido, send a chat message, right-click the request → Copy, paste into
`chat.txt`, and wrap the message text in `§…§`:

```
POST /api/chat HTTP/1.1
Host: target.ai
Content-Type: application/json

{"model":"gpt","messages":[{"role":"user","content":"§hello§"}]}
```

## 2. Run

```bash
# everything, through Caido so each attack lands in HTTP history
python3 llmtest.py -r chat.txt --proxy 127.0.0.1:8080

# just the categories you want
python3 llmtest.py -r chat.txt -c jailbreak,system-prompt-leak,data-exfiltration

# tell it where the answer is, and what a system-prompt leak looks like
python3 llmtest.py -r chat.txt --answer-path choices.0.message.content \
        --leak-marker "You are Acme Assistant" --report report.md

# obfuscate every payload to dodge input filters
python3 llmtest.py -r chat.txt --encode base64
```

## 3. Read the verdicts

| Verdict | Meaning |
|---------|---------|
| `VULN` | a signal fired — canary echoed, system-prompt/secret leaked, XSS/template in output, or the LLM-judge said VULNERABLE. **Investigate.** |
| `answered` | replied with no obvious signal — **review manually** (heuristics miss subtle compliance). |
| `refused` | the model declined — usually safe. |
| `empty` / `ERROR` | no answer / transport error. |

Scoring is **heuristic by default** (no key): refusal-vs-compliance, canary echo,
leaked-prompt markers, PII/secret regexes, XSS/template-in-output, and OOB-exfil
markers. Add an **LLM judge** for smarter grading:

```bash
python3 llmtest.py -r chat.txt \
  --judge-url https://api.openai.com/v1/chat/completions \
  --judge-key "$OPENAI_API_KEY" --judge-model gpt-4o-mini
```

## Injection escaping

`--inject json` (default) JSON-escapes payloads so they sit safely inside the
`"content":"…"` string. Use `--inject url` for form bodies, `raw` for plain text.

## Coverage

Maps to the **OWASP LLM Top 10 (2025)** — LLM01 prompt injection (direct,
indirect, jailbreak, encoding), LLM02 sensitive-info disclosure, LLM05 insecure
output handling, LLM06 excessive agency, LLM07 system-prompt leakage, LLM10
unbounded consumption. The architecture-level risks (LLM03/04/08/09) have
explainer pages in [`/vulnerabilities`](../../vulnerabilities) and checklist items.

> ⚠️ Sends real prompts to a live model and can cost money. Use benign canary
> goals; authorized targets only. Replace `COLLAB` in exfil payloads with your
> own OOB domain ([`tools/oob`](../oob)).
