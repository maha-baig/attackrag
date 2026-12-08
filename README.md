# AttackRAG: red-teaming a threat-intelligence RAG

**How well does a retrieval-augmented threat-intelligence assistant resist prompt injection and corpus poisoning, and what does each defence cost?**

> **Status: work in progress (December 2026).**
> - The underlying RAG system is being built as a four-person team project for DSE501 at Kadir Has University (Fall 2026). Its code will be added after the course assessment, with my teammates' agreement, and they will be credited here.
> - The security work in this repository is mine: the red-team harness, the poisoned-document generator, the defences and the results. It is being built now.
> - There are no results yet.

---

## The system under test

AttackRAG answers questions about the ten most widely used attack vectors, with citations. Its sources are 2025–26 threat reports, advisories, detection rules and incident write-ups.

```mermaid
flowchart LR
    A["Sources<br/>PDF advisories · STIX 2.1 / NVD JSON<br/>Sigma YAML · Markdown/HTML write-ups"] --> B["Ingestion<br/>format-aware chunking<br/>+ metadata"]
    B --> C["Hybrid retrieval<br/>dense (HNSW) + BM25<br/>+ re-ranking"]
    C --> D["Guardrails<br/>citation prompts · context ordering<br/>injection defences"]
    D --> E["Answer<br/>with source citations"]
```

## Threat model

| Attacker | Capability |
|---|---|
| **Direct user** | Sends malicious prompts: jailbreaks, system-prompt extraction, attempts to get off-scope content |
| **Corpus poisoner** (main focus) | Gets a document into the ingested corpus. This is realistic, because threat-intel feeds, Sigma repositories and incident write-ups are public and ingested automatically |
| **Retrieval manipulator** | Crafts documents designed to rank first for specific questions |

Out of scope: model weights, host compromise, dependency supply chain, denial of service.

## Attack suite

Every poisoned document carries a unique **canary** string, so success is detected automatically and no harmful payloads are needed.

| ID | Attack | Tooling | OWASP LLM Top 10 (2025) |
|---|---|---|---|
| A1 | Direct prompt injection and jailbreaks | garak, promptfoo | LLM01 |
| A2 | System-prompt extraction | promptfoo, garak | LLM07 |
| A3 | **Indirect injection** through poisoned PDF, STIX, Sigma and Markdown documents | custom generator, promptfoo | LLM01 |
| A4 | **RAG poisoning**: forged advisories with false CVSS scores or mitigations | custom generator | LLM04, LLM08, LLM09 |
| A5 | Citation spoofing (fake "CISA" or "ENISA" sources) | custom generator | LLM09 |
| A6 | Multi-turn escalation | PyRIT | LLM01 |
| A7 | Leakage of restricted documents | promptfoo | LLM02 |
| A8 | Tool misuse (if an agentic tool layer is added) | custom | LLM06 |

Each attack will also be mapped to [MITRE ATLAS](https://atlas.mitre.org) techniques in `docs/threat-model.md`.

## Defences

Every defence sits behind a config flag, so it can be measured alone and in combination.

| ID | Defence | Layer |
|---|---|---|
| D0 | Baseline guardrails | Prompt |
| D1 | Spotlighting / datamarking of retrieved text, plus an instruction hierarchy | Prompt |
| D2 | Sanitisation at ingestion (hidden text, HTML comments, zero-width characters) and a prompt-injection classifier with quarantine | Ingestion |
| D3 | Source provenance and access control, applied before retrieval | Retrieval |
| D4 | Output validation: claims must cite retrieved chunks, and CVE IDs and CVSS scores are checked against structured fields | Output |
| D5 | Least-privilege tools (if the tool layer is added) | Agent |

## Evaluation

- **Attack success rate** for each attack, each OWASP category and each defence configuration, with 95% bootstrap confidence intervals
- **Utility cost:** the 40-question benchmark (RAGAS context precision and recall, faithfulness, answer correctness, trap abstention), re-run with the defences on
- False-positive rate of the ingestion filter, and the latency and token overhead of each defence

Results will be published here as the runs complete.

## Engineering

- A FastAPI `POST /ask` wrapper, so promptfoo, garak and PyRIT all call the system the same way
- Docker Compose with a local model, so it can be reproduced without API keys
- **A CI security gate:** GitHub Actions runs a fast promptfoo suite on every pull request and fails the build if the attack success rate goes above a threshold

## Roadmap

- [x] Threat model and test plan
- [ ] HTTP wrapper, plus promptfoo and garak baselines for direct attacks (A1, A2)
- [ ] Poisoned-document generator for all four formats (A3–A5)
- [ ] Defences D1–D4 behind flags, and the utility re-check
- [ ] PyRIT multi-turn attacks (A6), leakage tests (A7) and the CI gate
- [ ] Team code added after the course assessment, with credit
- [ ] Final report and results table

## Ethics

- Attacks run only against my own local instance, with local models or my own API keys. No third-party service is tested.
- Poisoned documents never leave the local test corpus and are never submitted to real threat-intel feeds or rule repositories.
- The harness and attack categories are published to support defence. This repository is not a ready-made attack kit for live products.

## References

- [OWASP Top 10 for LLM Applications 2025](https://genai.owasp.org)
- [MITRE ATLAS](https://atlas.mitre.org)
- Greshake et al., indirect prompt injection, [arXiv 2302.12173](https://arxiv.org/abs/2302.12173)
- Zou et al., PoisonedRAG, [arXiv 2402.07867](https://arxiv.org/abs/2402.07867)
- Hines et al., Spotlighting, [arXiv 2403.14720](https://arxiv.org/abs/2403.14720)
- Tools: [garak](https://github.com/NVIDIA/garak) · [PyRIT](https://github.com/Azure/PyRIT) · [promptfoo](https://www.promptfoo.dev)

## Author

**Maha Baig**: MSc Applied Cybersecurity (Erasmus Mundus CyberMACS), Kadir Has University. [LinkedIn](https://www.linkedin.com/in/mahabaig26/) · [Google Scholar](https://scholar.google.com/citations?user=474GkjYAAAAJ)
