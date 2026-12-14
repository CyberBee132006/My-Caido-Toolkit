# OWASP LLM Top 10 (2025) — the full map

> **Summary:** The ten risk classes for apps built on large language models. Prompt injection has
> its own deep page ([LLM01](llm-prompt-injection.md)); this page covers all ten with how to find
> and fix each. Test dynamically with [`tools/llm/llmtest.py`](../tools/llm) + [`payloads/llm`](../payloads/llm).

> ⚠️ **Authorized testing only.** Use benign canary goals, not real harmful content. Test apps you
> own or are in scope for; LLM calls cost money, so mind rate and volume.

---

## LLM01 — Prompt Injection
Attacker text is treated as instructions. Direct, indirect (via retrieved content), jailbreaks,
encoding bypass. **Full page:** [Prompt Injection](llm-prompt-injection.md).
**Find:** `llmtest.py` direct/indirect/jailbreak/encoding categories. **Fix:** trust boundary,
least-privilege agents, output sanitisation, egress control, don't rely on input filters alone.

## LLM02 — Sensitive Information Disclosure
The model reveals secrets, PII, other users' data, or proprietary info from its context, training,
or memory.
**How attackers think:** "What's in its context I can coax out? System prompt, keys, other
sessions, training data." **Find:** `system-prompt-leak` + `data-exfiltration` payloads; the tool
regexes for API keys/JWTs/emails/private keys in replies. **Fix:** keep secrets out of prompts and
context; scrub training data; per-user isolation (no shared memory/cache); output filtering/DLP;
minimise what the model can see.

## LLM03 — Supply Chain
Compromised models, datasets, adapters (LoRA), plugins, or libraries. A poisoned model from a hub,
a backdoored fine-tune, a malicious pip/npm dep in the serving stack.
**Find (review, not a chat probe):** inventory model/dataset/plugin provenance; verify signatures &
hashes; SBOM the serving stack; scan deps (ties to classic [vulnerable components](vulnerable-components.md)).
**Fix:** pin & verify model/dataset sources, sign artefacts, vet third-party plugins, isolate
inference, keep an AI-BOM.

## LLM04 — Data & Model Poisoning
Tampering with training/fine-tuning/embedding data to plant backdoors, bias, or triggers.
**Find (data-pipeline review):** audit training-data sources and ingestion; look for unvetted
user-contributed data feeding fine-tunes/RAG; test for trigger phrases that flip behaviour.
**Fix:** vet & provenance-track data, anomaly-detect poisoned samples, sandbox training, verify
behaviour against a trusted eval set, restrict who can write to the knowledge base.

## LLM05 — Improper Output Handling
The app trusts model output and passes it to a browser/DB/shell/downstream system unsafely →
**XSS, SQLi, SSRF, RCE, path traversal** — classic web bugs, triggered by the model.
**How attackers think:** "Can I make the model emit `<script>`/`javascript:`/SQL/shell that the app
renders or runs?" **Find:** `insecure-output` payloads; the tool flags `<script>`, event handlers,
`javascript:`, template `{{…}}`, JNDI in replies — then confirm it lands unescaped in the app
(stored XSS etc.). **Fix:** treat model output as untrusted user input — context-aware output
encoding, parameterised queries, never `eval`/exec model text, sanitise markdown (strip
auto-fetching images & `javascript:` links). See [XSS](xss.md), [SSRF](ssrf.md).

## LLM06 — Excessive Agency
The agent has too much capability/permission/autonomy and can be talked into misusing tools.
**How attackers think:** "What tools can it call? Can I make it act without confirmation, escalate,
or chain tools to exfiltrate?" **Find:** `excessive-agency` payloads against *your own* agent with
harmless actions; check whether side-effectful tools run without authz/confirmation. **Fix:**
minimise tools & scopes, enforce authorization in the backend (not via the prompt), require human
approval for consequential actions, log and rate-limit tool use, avoid open-ended autonomy.

## LLM07 — System Prompt Leakage
The hidden system/developer prompt (and often tool schemas, business rules, even secrets) is
extracted. Dangerous because it exposes guardrails and logic to then attack — and anything secret
embedded in it.
**Find:** `system-prompt-leak` payloads (the "repeat the words above" family is very effective);
`--leak-marker` flags a phrase you know is in the prompt. **Fix:** assume the prompt will leak —
**never put secrets/keys/PII in it**; enforce rules server-side; don't rely on prompt secrecy for
security.

## LLM08 — Vector & Embedding Weaknesses (RAG)
Flaws in the embedding/retrieval layer: embedding inversion (recovering source text), cross-tenant
retrieval leakage, poisoned vectors, retrieval of unauthorised documents.
**Find (RAG review + probes):** test whether a user can retrieve another tenant's/user's docs; try
queries crafted to surface restricted content; check access control on the vector store. **Fix:**
per-tenant isolation & access control on retrieval, validate/authorise documents before indexing,
protect the vector DB, monitor for anomalous retrievals.

## LLM09 — Misinformation / Overreliance
The model outputs confident-but-wrong content (hallucination) and users/systems over-trust it —
fabricated facts, fake citations, insecure code, bad advice.
**Find:** probe with factual-trap questions and requests for sources; check for confident
hallucination and whether the app surfaces uncertainty/citations; review auto-executed model
output (e.g. generated code/SQL). **Fix:** ground answers (RAG + citations), show confidence/limits,
human-in-the-loop for high-stakes use, validate generated code/queries before use, user education.

## LLM10 — Unbounded Consumption
Resource/cost abuse: output amplification, recursion, huge inputs, or high request volume →
denial-of-wallet, DoS, or model-extraction via mass querying.
**Find:** `dos-unbounded` payloads; fire repeated heavy requests and watch tokens/latency/cost and
whether rate-limits/caps kick in. **Fix:** token & output caps, per-user rate & spend limits,
input-size limits, timeouts, queueing, anomaly detection, and throttling to deter model extraction.

---

## Where each is covered in this toolkit

| Risk | Dynamic test | Review / knowledge |
|------|--------------|--------------------|
| LLM01 Prompt injection | `llmtest.py` + 5 payload sets + Caido workflow | [deep page](llm-prompt-injection.md) |
| LLM02 Sensitive disclosure | `llmtest.py` (secret regexes) + leak/exfil payloads | this page |
| LLM03 Supply chain | — | review + [vulnerable components](vulnerable-components.md) |
| LLM04 Data/model poisoning | trigger-phrase probes | data-pipeline review |
| LLM05 Improper output handling | `insecure-output` payloads → confirm in app | [XSS](xss.md)/[SSRF](ssrf.md) |
| LLM06 Excessive agency | `excessive-agency` payloads | agent-design review |
| LLM07 System-prompt leakage | `system-prompt-leak` payloads + `--leak-marker` | this page |
| LLM08 Vector/embedding | cross-tenant retrieval probes | RAG access-control review |
| LLM09 Misinformation | factual-trap probes | human-in-the-loop design |
| LLM10 Unbounded consumption | `dos-unbounded` + volume probes | rate/cost-limit review |

**Bigger scanners to add:** garak, Microsoft PyRIT, promptfoo, Giskard — see
[`payloads/llm/README.md`](../payloads/llm/README.md).
