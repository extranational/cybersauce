# Content-Borne Attack Screening for AI/Agentic Systems

**Date:** 2026-07-13 (updated)  
**Scope:** Security tooling to screen incoming text and other content for prompt injection and related content-borne attacks against AI and agentic systems that auto-process untrusted content (e.g., inbox-reading agents, RAG pipelines, web-scraping agents).

**Threat model:** Indirect prompt injection is the primary vector — malicious instructions embedded in content the agent reads (email bodies, web pages, attachments, retrieved documents), not in the user's direct prompt. Per OWASP LLM01:2025, the user is trusted, but external content is not. Additional vectors include jailbreaks, encoding attacks (base64/ROT13/hex), tag smuggling, data exfiltration, and excessive agency (OWASP LLM06).

**Build approach:** Sequential — ingestion screening first, then output validation.

---

## Open Source (Self-Hosted)

| Tool | What it does | Key detail |
|------|--------------|------------|
| **LLM Guard** (Protect AI) | Modular input/output scanners: prompt injection, PII redaction, toxicity, regex blocking, secrets, ban topics/competitors, code detection, invisible text, gibberish, language, sentiment, token limit | MIT license, 2.5M+ PyPI downloads, Python. Most mature OSS option. `pip install llm-guard`. CPU-optimized inference (5x lower cost than GPU). |
| **NeMo Guardrails** (NVIDIA) | Programmable guardrails via Colang DSL — define policies, topic constraints, safety rails | Open source, LLM-agnostic, GPU-accelerated low-latency runtime. Heavier setup |
| **GuardrailsAI** | Composable validator framework — attach validators (injection, PII, topics, format) to LLM calls | Open source, Python. Most flexible but steep learning curve, 4-8h setup |
| **Rebuff** (Protect AI) | Multi-layer: heuristics + LLM-based detection + vector DB of known attacks | Apache-2.0. Research-stage, limited maintenance. Requires Pinecone + OpenAI for full mode |
| **Vigil** (deadbits) | Multi-scanner: YARA heuristics + transformer model + vector DB similarity + canary tokens + prompt-response similarity + sentiment. Python lib or REST API. | Apache-2.0, 483 stars. Alpha state. Best false-positive rate among OSS detectors (study: zero FPs with high recall). YARA signatures are extensible. Uses same DeBERTa model as LLM Guard for transformer scanner. |
| **PIGuard / InjecGuard** (ACL 2025) | Fine-tuned detection model, SOTA on NotInject benchmark | MIT, HuggingFace weights. Good for embedding as a classifier in your pipeline |
| **Open-Prompt-Injection** (Duke) | Benchmark toolkit — DataSentinel detector + PromptLocate for localizing injection in text | Academic, useful for testing your own defenses |
| **StackOne Defender** | Integration-layer monitoring for agentic pipelines — flags injection at the tool/MCP boundary | Apache-2.0, focuses on the integration/connector layer (relevant for agent architectures) |
| **Pipelock** | Open-source agent firewall for MCP security and agent egress | Rust-based, MCP-specific |

### Links

- LLM Guard: https://github.com/protectai/llm-guard
- NeMo Guardrails: https://github.com/NVIDIA/NeMo-Guardrails
- GuardrailsAI: https://github.com/guardrails-ai/guardrails
- Rebuff: https://github.com/protectai/rebuff
- Vigil: https://github.com/deadbits/vigil-llm
- PIGuard: https://github.com/leolee99/PIGuard (HuggingFace: https://huggingface.co/leolee99/PIGuard)
- Open-Prompt-Injection: https://github.com/liu00222/Open-Prompt-Injection
- StackOne Defender: https://github.com/stackone-ai/defender (Apache-2.0)
- Pipelock: https://github.com/luckyPipewrench/pipelock

---

## API / Hosted (Commercial)

| Tool | Model | Key detail |
|------|-------|------------|
| **Lakera Guard** | Hosted API, intercepts inputs/outputs | SOC2 Type II, enterprise SLAs. Most mature commercial offering. Sales-quoted pricing |
| **SafePrompt** | Hosted API, one HTTP POST → `safe` boolean + confidence + threats | Free tier 100K/mo, $29/mo for 500K. <100ms latency (pattern layer instant, AI semantic <100ms). Any LLM provider. SOC2 in progress. Python SDK: `pip install safeprompt`. Multi-turn session detection. Network intelligence (collective defense). Chrome extension available. |
| **Azure Prompt Shields** | Azure-native, built into Azure OpenAI | Direct + indirect injection detection. Locked to Azure ecosystem. Per-1K-records pricing |
| **AccuKnox Prompt Firewall** | Transparent proxy, 14 built-in policy types (injection, toxicity, secrets, PII, etc.) | Stateful multi-turn detection (96.2% multi-turn attack success against isolated per-prompt inspection). `pip install accuknox-llm-defense` |
| **Securiti LLM Firewalls** | Context-aware: prompt firewall + retrieval firewall (RAG poisoning) + response firewall | Enterprise, covers OWASP LLM Top 10. Not open source |
| **Prompt Guardrails** | Newer API entrant, model-agnostic | Limited track record, smaller community |

### Links

- Lakera Guard: https://lakera.ai/
- SafePrompt: https://safeprompt.dev/
- Azure Prompt Shields: https://learn.microsoft.com/en-us/azure/ai-services/content-safety/concepts/jailbreak-detection
- AccuKnox: https://accuknox.com/solutions/prompt-firewall
- Securiti: https://securiti.ai/gencore/llm-firewalls/

---

## Static Analysis (Pre-Deployment)

| Tool | What it does |
|------|--------------|
| **ZeroPath** | SAST for AI — traces untrusted input flow through your codebase to find structural injection vulnerabilities at the code level. Catches what runtime classifiers miss (e.g., unsanitized RAG content piped into system prompts). Commercial |

---

## Offensive / Testing Tools (Red Team Your Defenses)

| Tool | What it does |
|------|--------------|
| **garak** (NVIDIA) | 160+ probes, 35+ generator variants. The academic standard. Python. arXiv:2406.11036 |
| **Augustus** (Praetorian) | 210+ probes, Go binary, 28 providers. Newer, faster, production-oriented |
| **promptfoo** | Red-teaming + eval framework for LLM apps |

---

## Curated Defense Reference

- **tldrsec/prompt-injection-defenses**: https://github.com/tldrsec/prompt-injection-defenses — comprehensive catalog of every practical and proposed defense against prompt injection, categorized by approach (blast radius reduction, input pre-processing, guardrails/overseers, taint tracking, dual LLM, ensemble decisions, prompt engineering).

---

## Layered Defense Analysis: LLM Guard + SafePrompt

### The Question

Are LLM Guard (OSS, self-hosted) and SafePrompt (hosted API, free tier) duplicative or additive? Should both be used for defense in depth? Where does Vigil fit?

### What Each Detects

**SafePrompt** (API, hosted):
- **Layer 1 — Pattern Detection (instant):** 27+ attack patterns covering jailbreaks, role manipulation, system prompt extraction, code injection (XSS/SQLi/template/command), data exfiltration patterns
- **Layer 2 — External Reference Detection (instant):** Suspicious URLs, IPs, file paths, encoded variants
- **Layer 3 — AI Semantic Validation (<100ms):** LLM-based intent reading to catch reworded/obfuscated attacks
- **Layer 4 — Network Intelligence:** Collective defense — attacks blocked for one customer improve detection for all. IP reputation scoring.
- **Multi-turn detection:** Session-based tracking for gradual/escalating attacks
- **Scope:** Integration-boundary attacks only. Does NOT moderate harmful-topic knowledge questions. Does NOT do PII redaction, toxicity filtering, or secrets detection.

**LLM Guard** (OSS, self-hosted, Python):
- **Input scanners (15):** PromptInjection (DeBERTa-v3 classifier), Anonymize (PII redaction via NER + regex), Toxicity (RoBERTa), Secrets, BanCode, BanCompetitors, BanSubstrings, BanTopics, Code, Gibberish, InvisibleText, Language, Regex, Sentiment, TokenLimit
- **Output scanners (20+):** Deanonymize, Bias, Sensitive (PII leak detection), MaliciousURLs, URLReachability, Relevance, FactualConsistency, NoRefusal, JSON, LanguageSame, Toxicity, Gibberish, Regex, BanCode, BanTopics, BanSubstrings, BanCompetitors, Code, Sentiment, ReadingTime
- **Scope:** Full input + output pipeline. PII redaction is a major capability SafePrompt doesn't have. Output validation (bias, relevance, factual consistency, sensitive data leak) is entirely absent from SafePrompt.
- **Configurability:** Threshold tuning, match type (FULL vs SENTENCE), custom regex patterns, vault-based PII anonymization/deanonymization

**Vigil** (OSS, self-hosted, Python or REST API):
- **Scanners:** YARA heuristics (extensible regex signatures), Transformer (same DeBERTa model as LLM Guard), Vector DB similarity (ChromaDB, auto-updating), Canary Tokens, Prompt-Response similarity, Sentiment
- **Key differentiator:** YARA rule engine allows custom signature writing — you can add your own detection patterns without ML. Vector DB auto-updates with detected prompts (self-learning).
- **Study finding:** Vigil has the best false-positive rate among OSS detectors (zero FPs in academic testing, though lower recall than Rebuff). Best when "minimal false positive rate is required."
- **Limitation:** Alpha state, no output-side scanners comparable to LLM Guard. Canary token implementation found ineffective in academic testing (same as Rebuff). Requires YARA + ChromaDB setup.

### Verdict: Additive, Not Duplicative

| Capability | SafePrompt | LLM Guard | Vigil |
|---|---|---|---|
| Prompt injection (ML classifier) | ✅ (proprietary) | ✅ (DeBERTa-v3) | ✅ (same DeBERTa) |
| Pattern/regex matching | ✅ (27+ built-in) | ✅ (custom regex scanner) | ✅ (YARA rules, extensible) |
| AI semantic analysis | ✅ (proprietary LLM) | ❌ | ❌ |
| External reference/URL detection | ✅ | ✅ (MaliciousURLs output scanner) | ❌ |
| Multi-turn attack detection | ✅ (session-based) | ❌ | ❌ |
| Network intelligence / collective defense | ✅ | ❌ | ❌ (but auto-updating vector DB is similar concept) |
| PII redaction (input) | ❌ | ✅ (Anonymize scanner) | ❌ |
| PII leak detection (output) | ❌ | ✅ (Sensitive scanner) | ❌ |
| Secrets/credential detection | ❌ | ✅ (Secrets scanner) | ❌ |
| Toxicity filtering | ❌ | ✅ (Toxicity scanner) | ❌ |
| Output validation (bias, relevance, factual consistency) | ❌ | ✅ | ❌ |
| URL reachability (output) | ❌ | ✅ | ❌ |
| Canary tokens | ❌ | ❌ | ✅ (but found ineffective in testing) |
| Vector DB similarity (known attacks) | ❌ | ❌ | ✅ (ChromaDB, auto-updating) |
| Prompt-response similarity | ❌ | ❌ | ✅ |
| Invisible text detection | ❌ | ✅ (InvisibleText scanner) | ❌ |
| Code/gibberish/language detection | ❌ | ✅ | ❌ |
| Token limit enforcement | ❌ | ✅ | ❌ |
| Self-hosted / data stays in your infra | ❌ | ✅ | ✅ |
| Zero infra cost | ✅ (free tier) | ✅ (self-hosted) | ✅ (self-hosted) |

**Bottom line:**

1. **SafePrompt and LLM Guard are strongly additive.** SafePrompt covers the input-side injection detection gap (pattern matching, semantic AI analysis, multi-turn, network intelligence) that LLM Guard's PromptInjection scanner alone may miss. LLM Guard covers everything SafePrompt doesn't: PII redaction, secrets detection, toxicity, and critically the entire **output validation** pipeline (bias, relevance, factual consistency, sensitive data leaks, malicious URLs).

2. **The overlap is only in one scanner:** Both use a transformer-based prompt injection classifier. LLM Guard uses `ProtectAI/deberta-v3-base-prompt-injection-v2`; Vigil uses the same model. SafePrompt uses a proprietary model. Running two ML classifiers on the same input is the definition of defense in depth — if one misses an attack, the other might catch it. The cost is minimal (SafePrompt free tier + LLM Guard runs locally).

3. **Vigil is additive to both, but with diminishing returns.** Its YARA rule engine is genuinely unique (custom extensible signatures without ML) and its auto-updating vector DB is a self-learning feature neither other tool has. However: it's alpha-state, overlaps significantly with LLM Guard's transformer scanner (same model), and its canary token implementation was found ineffective in academic testing. **Recommendation: skip Vigil initially.** Add it later if you want custom YARA signatures or if LLM Guard + SafePrompt show gaps in detection. If you do add it, the YARA scanner and vector DB are the additive parts — the transformer scanner is redundant with LLM Guard.

4. **Practical layered configuration:**
   - **Ingestion (input screening):** SafePrompt API call first (fast, free, catches known patterns + semantic) → then LLM Guard input scanners (PII redaction, secrets, toxicity, invisible text, token limit). Run both; if either flags, block or sanitize.
   - **Output validation (Phase 2):** LLM Guard output scanners only (Sensitive, Bias, Relevance, FactualConsistency, MaliciousURLs, NoRefusal). SafePrompt has no output-side capability.
   - **Optional hardening (Phase 3):** Add Vigil's YARA scanner for custom signature detection if you identify specific attack patterns unique to your inbox content.

---

## Architecture Recommendations for Inbox-Reading Agents

### Build Sequence (Per User's Plan)

**Phase 1: Ingestion Screening**
1. Content segregation (architectural) — see `/research/reports/content-segregation-implementation-guide.md`
2. SafePrompt API screening (input) — fast first-pass detection
3. LLM Guard input scanners — PII redaction, secrets, toxicity, invisible text, token limit, prompt injection (ML classifier as second opinion)

**Phase 2: Output Validation**
4. LLM Guard output scanners — Sensitive (PII leak), Bias, Relevance, FactualConsistency, MaliciousURLs, NoRefusal
5. Canary token leak detection (if using canary tokens in system prompt)

**Phase 3: Hardening (Optional)**
6. Vigil YARA scanner for custom signatures
7. NeMo Guardrails for policy enforcement at the tool-call boundary
8. Periodic garak/Augustus scans to verify defenses

### Data Flow

```
Untrusted Content (email body, web page, attachment)
  │
  ▼
[Input Sanitization] — strip delimiters, escape HTML, regex flag injection patterns
  │
  ▼
[SafePrompt API] — pattern detection + AI semantic analysis + external refs
  │  ↳ If unsafe: BLOCK or FLAG
  ▼
[LLM Guard Input Scanners] — PromptInjection, Anonymize (PII), Secrets, Toxicity, InvisibleText, TokenLimit
  │  ↳ If flagged: BLOCK or SANITIZE
  ▼
[Content Segregation] — wrap sanitized content in randomized delimiters, build structured prompt
  │
  ▼
[LLM Call] — model processes the task with segregated untrusted content
  │
  ▼
[LLM Guard Output Scanners] — Sensitive (PII leak), Bias, Relevance, FactualConsistency, MaliciousURLs, NoRefusal
  │  ↳ If flagged: BLOCK or REDACT
  ▼
[Canary Token Check] — detect system prompt leakage
  │
  ▼
Safe Response → User / Downstream Tool
```

### Recommended Stack Summary

| Layer | Tool | Rationale |
|-------|------|-----------|
| Content segregation | Custom code (see implementation guide) | Architectural defense, no tool needed |
| Input screening (fast) | SafePrompt API (free tier) | Pattern + semantic + multi-turn + network intelligence |
| Input screening (deep) | LLM Guard (self-hosted) | PII redaction, secrets, toxicity, invisible text, ML injection classifier |
| Output validation | LLM Guard (self-hosted) | PII leak, bias, relevance, factual consistency, malicious URLs |
| Tool-call gatekeeping | NeMo Guardrails (Phase 3) | Policy enforcement at integration boundary |
| Red teaming | garak (periodic) | Verify defenses against novel attacks |
| Optional: custom signatures | Vigil YARA scanner (Phase 3) | Extensible regex signatures for domain-specific attacks |

---

## OWASP & MITRE References

- OWASP LLM01:2025 Prompt Injection: https://genai.owasp.org/llmrisk/llm01-prompt-injection/
- OWASP LLM06:2025 Excessive Agency: https://genai.owasp.org/llmrisk/llm062025-excessive-agency/
- OWASP Prompt Injection Prevention Cheat Sheet: https://cheatsheetseries.owasp.org/cheatsheets/LLM_Prompt_Injection_Prevention_Cheat_Sheet.html
- MITRE ATLAS AML.T0051.000 (Direct) / AML.T0051.001 (Indirect): https://atlas.mitre.org/

## Companion Documents

- `/research/reports/content-segregation-implementation-guide.md` — detailed implementation guide for content segregation patterns in Python, ready to pass to a coding agent.
