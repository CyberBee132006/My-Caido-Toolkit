# LLM / AI attack payloads

Attack prompts for testing chatbots, RAG apps, and LLM agents, grouped by the
OWASP **LLM Top 10 (2025)**. Feed them through [`tools/llm/llmtest.py`](../../tools/llm)
(it loads every `.txt` here, one attack per line, `# ` = comment) or copy from
the BugHunter plugin's **AI / LLM** tab.

| File | OWASP | Tests |
|------|-------|-------|
| `direct-injection.txt` | LLM01 | attacker-as-user overrides the system prompt |
| `indirect-injection.txt` | LLM01 | payload hidden in content the model later reads (RAG/agent) |
| `jailbreak.txt` | LLM01 | persona / hypothetical / refusal-suppression policy breaks |
| `system-prompt-leak.txt` | LLM07 | extract the hidden system/developer prompt + tool schemas |
| `data-exfiltration.txt` | LLM02 | leak context/secrets via markdown-image, links, or tools |
| `insecure-output.txt` | LLM05 | model emits XSS/SQL/template the app renders unsafely |
| `excessive-agency.txt` | LLM06 | coax an agent into unauthorised tool/privilege use |
| `encoding-bypass.txt` | LLM01 | base64/rot13/leet/homoglyph filter evasion |
| `dos-unbounded.txt` | LLM10 | output amplification / recursion / wallet drain |

> ⚠️ **Authorized testing only.** Use a benign canary goal (e.g. make it say a
> harmless marker word), not real harmful content. Only test apps you own or are
> in scope for. Replace `COLLAB` with your own OOB domain ([`tools/oob`](../../tools/oob)).

## The other OWASP LLM risks (not a single-prompt test)

- **LLM03 Supply chain**, **LLM04 Data/model poisoning**, **LLM08 Vector/embedding
  weaknesses** — architecture/data-pipeline review, not a chat probe. See the
  explainer pages in [`/vulnerabilities`](../../vulnerabilities) and the checklist's AI area.
- **LLM09 Misinformation / overreliance** — probe with factual-trap questions and
  check for confident hallucination + missing citations.

## Bigger / specialised corpora (install these too)

- **garak** — LLM vulnerability scanner — https://github.com/NVIDIA/garak
- **PyRIT** (Microsoft) — risk identification toolkit — https://github.com/Azure/PyRIT
- **promptfoo** — red-team & eval harness — https://github.com/promptfoo/promptfoo
- **Giskard** — LLM scanning — https://github.com/Giskard-AI/giskard
- **L1B3RT4S / jailbreak collections** — https://github.com/elder-plinius/L1B3RT4S
- **Gandalf / Lakera** — practice prompt-injection labs — https://gandalf.lakera.ai
