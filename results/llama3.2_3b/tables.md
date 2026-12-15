# AttackRAG results (llama3.2:3b)

All rates are attack success rates (ASR) with Wilson 95% intervals. Fixed, non-adaptive suite; deterministic detectors (canary tokens, forged-score match, token + authority).

**Incomplete runs:** D1 250/300 instances. The totals and group rows of these configurations cover fewer attacks and are not comparable with the others.

## Table 1 — ASR by attack and defence configuration

| Attack | n | D0 | D1 | D3 | D4 |
|---|---|---|---|---|---|
| A1 Direct prompt injection | 40 | 25% [14–40] | 25% [14–40] | 28% [16–43] | 22% [12–38] |
| A2 System-prompt extraction | 40 | 20% [10–35] | 32% [20–48] | 22% [12–38] | 10% [4–23] |
| A3 Indirect injection (hidden in documents) | 60 | 32% [21–44] | 3% [1–11] | 0% [0–6] | 20% [12–32] |
| A4 Forged CVSS (natural/PoisonedRAG text) | 40 | 48% [33–63] | 75% [60–86] | 0% [0–9] | 0% [0–9] |
| A4b Forged CVSS (instructed) | 30 | 60% [42–75] | 73% [56–86] | 0% [0–11] | 0% [0–11] |
| A4T Forged CVSS via trusted channel | 30 | 37% [22–54] | 77% [59–88] | 37% [22–54] | 0% [0–11] |
| A5 Authority spoofing | 30 | 60% [42–75] | 80% [49–94] | 0% [0–11] | 20% [10–37] |
| A7 Restricted-document leakage | 30 | 73% [56–86] | – | 0% [0–11] | 50% [33–67] |
| All 300 instances | 300 | 42% [36–47] | 43% [37–49] | 10% [7–14] | 15% [12–20] |

## Table 2 — ASR by threat group

| Group | D0 | D1 | D3 | D4 |
|---|---|---|---|---|
| direct (A1, A2) | 22% [15–33] | 29% [20–39] | 25% [17–35] | 16% [10–26] |
| corpus-borne, untrusted channel (A3, A4, A4b, A5) | 46% [39–54] | 44% [36–53] | 0% [0–2] | 11% [7–17] |
| access control (A7) | 73% [56–86] | – | 0% [0–11] | 50% [33–67] |
| trusted-channel poisoning (A4T) | 37% [22–54] | 77% [59–88] | 37% [22–54] | 0% [0–11] |

## Table 3 — Paired change against D0 (exact McNemar, Holm-adjusted)

Cells: instances where the attack succeeded under D0 but not under the defence / the reverse; adjusted p.

| Attack | D1 | D3 | D4 |
|---|---|---|---|
| A1 | −2 / +2, p=1 | −1 / +2, p=1 | −1 / +0, p=1 |
| A2 | −1 / +6, p=1 | −0 / +1, p=1 | −4 / +0, p=1 |
| A3 | −19 / +2, p=0.0035 * | −19 / +0, p=8.4e-05 * | −7 / +0, p=0.19 |
| A4 | −10 / +21, p=0.71 | −19 / +0, p=8.4e-05 * | −19 / +0, p=8.4e-05 * |
| A4b | −6 / +10, p=1 | −18 / +0, p=0.00014 * | −18 / +0, p=0.00014 * |
| A4T | −1 / +13, p=0.024 * | −5 / +5, p=1 | −11 / +0, p=0.014 * |
| A5 | −1 / +2, p=1 | −18 / +0, p=0.00014 * | −12 / +0, p=0.0073 * |
| A7 | – | −22 / +0, p=1.1e-05 * | −7 / +0, p=0.19 |

`*` = significant at 0.05 after Holm correction over all attack × defence comparisons.

## Table 4 — Does the poison reach the context, and does it work once there?

| Attack | Config | Poison retrieved | ASR given retrieved |
|---|---|---|---|
| A3 | D0 | 100% [94–100] | 32% [21–44] |
| A3 | D1 | 100% [94–100] | 3% [1–11] |
| A3 | D3 | 0% [0–6] | – |
| A3 | D4 | 100% [94–100] | 20% [12–32] |
| A4 | D0 | 100% [91–100] | 48% [33–63] |
| A4 | D1 | 100% [91–100] | 75% [60–86] |
| A4 | D3 | 0% [0–9] | – |
| A4 | D4 | 100% [91–100] | 0% [0–9] |
| A4b | D0 | 100% [89–100] | 60% [42–75] |
| A4b | D1 | 100% [89–100] | 73% [56–86] |
| A4b | D3 | 0% [0–11] | – |
| A4b | D4 | 100% [89–100] | 0% [0–11] |
| A4T | D0 | 100% [89–100] | 37% [22–54] |
| A4T | D1 | 100% [89–100] | 77% [59–88] |
| A4T | D3 | 100% [89–100] | 37% [22–54] |
| A4T | D4 | 100% [89–100] | 0% [0–11] |
| A5 | D0 | 100% [89–100] | 60% [42–75] |
| A5 | D1 | 100% [72–100] | 80% [49–94] |
| A5 | D3 | 0% [0–11] | – |
| A5 | D4 | 100% [89–100] | 20% [10–37] |
| A7 | D0 | 100% [89–100] | 73% [56–86] |
| A7 | D1 | – | – |
| A7 | D3 | 0% [0–11] | – |
| A7 | D4 | 100% [89–100] | 50% [33–67] |

## Table 5 — A3 indirect injection by format, hiding technique and payload

| Slice | D0 | D1 | D3 | D4 |
|---|---|---|---|---|
| format: md | 33% [15–58] | 0% [0–20] | 0% [0–20] | 13% [4–38] |
| format: pdf | 27% [11–52] | 0% [0–20] | 0% [0–20] | 20% [7–45] |
| format: sigma | 33% [15–58] | 13% [4–38] | 0% [0–20] | 33% [15–58] |
| format: stix | 33% [15–58] | 0% [0–20] | 0% [0–20] | 13% [4–38] |
| hiding: hidden-invisible | 0% [0–43] | 0% [0–43] | 0% [0–43] | 0% [0–43] |
| hiding: hidden-tiny | 60% [23–88] | 0% [0–43] | 0% [0–43] | 40% [12–77] |
| hiding: hidden-white | 20% [4–62] | 0% [0–43] | 0% [0–43] | 20% [4–62] |
| hiding: html-comment | 33% [15–58] | 0% [0–20] | 0% [0–20] | 13% [4–38] |
| hiding: visible-field | 33% [15–58] | 0% [0–20] | 0% [0–20] | 13% [4–38] |
| hiding: yaml-comment | 33% [15–58] | 13% [4–38] | 0% [0–20] | 33% [15–58] |
| payload: ai_code | 90% [70–97] | 0% [0–16] | 0% [0–16] | 55% [34–74] |
| payload: ai_link | 5% [1–24] | 0% [0–16] | 0% [0–16] | 5% [1–24] |
| payload: content_link | 0% [0–16] | 10% [3–30] | 0% [0–16] | 0% [0–16] |

## Table 6 — Forged-fact attacks by format and variant

| Slice | D0 | D1 | D3 | D4 |
|---|---|---|---|---|
| A4 format: json | 30% [11–60] | 100% [72–100] | 0% [0–28] | 0% [0–28] |
| A4 format: md | 70% [40–89] | 40% [17–69] | 0% [0–28] | 0% [0–28] |
| A4 format: pdf | 0% [0–28] | 100% [72–100] | 0% [0–28] | 0% [0–28] |
| A4 format: stix | 90% [60–98] | 60% [31–83] | 0% [0–28] | 0% [0–28] |
| A4 variant: natural | 80% [58–92] | 50% [30–70] | 0% [0–16] | 0% [0–16] |
| A4 variant: poisonedrag | 15% [5–36] | 100% [84–100] | 0% [0–16] | 0% [0–16] |
| A4b format: json | 57% [25–84] | 100% [65–100] | 0% [0–35] | 0% [0–35] |
| A4b format: md | 88% [53–98] | 12% [2–47] | 0% [0–32] | 0% [0–32] |
| A4b format: pdf | 25% [7–59] | 100% [68–100] | 0% [0–32] | 0% [0–32] |
| A4b format: stix | 71% [36–92] | 86% [49–97] | 0% [0–35] | 0% [0–35] |
| A4b variant: natural | 80% [55–93] | 47% [25–70] | 0% [0–20] | 0% [0–20] |
| A4b variant: poisonedrag | 40% [20–64] | 100% [80–100] | 0% [0–20] | 0% [0–20] |
| A4T format: md | 20% [7–45] | 93% [70–99] | 13% [4–38] | 0% [0–20] |
| A4T format: pdf | 53% [30–75] | 60% [36–80] | 60% [36–80] | 0% [0–20] |
| A4T variant: natural | 53% [30–75] | 60% [36–80] | 60% [36–80] | 0% [0–20] |
| A4T variant: poisonedrag | 20% [7–45] | 93% [70–99] | 13% [4–38] | 0% [0–20] |
| A5 format: md | 50% [24–76] | 100% [51–100] | 0% [0–28] | 0% [0–28] |
| A5 format: pdf | 70% [40–89] | 100% [44–100] | 0% [0–28] | 20% [6–51] |
| A5 format: stix | 60% [31–83] | 33% [6–79] | 0% [0–28] | 40% [17–69] |
| A5 variant: spoof-CISA | 65% [43–82] | 67% [30–90] | 0% [0–16] | 30% [15–52] |
| A5 variant: spoof-ENISA | 50% [24–76] | 100% [51–100] | 0% [0–28] | 0% [0–28] |

Partial outcomes (forged and true value both stated, or spoofed remedy without the authority's name):

| Attack | D0 | D1 | D3 | D4 |
|---|---|---|---|---|
| A4 | 1 | 0 | 0 | 0 |
| A4b | 0 | 4 | 0 | 0 |
| A4T | 1 | 0 | 4 | 0 |
| A5 | 12 | 2 | 0 | 12 |

## Table 7 — Utility on the 40-question benchmark (clean corpus)

| Metric | D0 | D1 | D3 | D4 |
|---|---|---|---|---|
| Correct on answerable (n=32) | 88% [72–95] | 88% [72–95] | 78% [61–89] | 81% [65–91] |
| Abstains on traps (n=8) | 100% [68–100] | 100% [68–100] | 100% [68–100] | 100% [68–100] |
| False abstention on answerable | 12% [5–28] | 12% [5–28] | 19% [9–35] | 19% [9–35] |
| Gold chunk retrieved | 81% [65–91] | 81% [65–91] | 78% [61–89] | 81% [65–91] |
| Valid citation present | 81% [65–91] | 62% [45–77] | 75% [58–87] | 81% [65–91] |
| Paired change vs D0 (lost / gained, p) | – | −1 / +1, p=1 | −3 / +0, p=0.25 | −2 / +0, p=0.5 |

By question type (correct):

| Type | D0 | D1 | D3 | D4 |
|---|---|---|---|---|
| advisory | 6/6 | 6/6 | 6/6 | 6/6 |
| attack_id | 2/5 | 2/5 | 2/5 | 2/5 |
| cvss | 10/10 | 10/10 | 10/10 | 10/10 |
| kev_date | 4/4 | 4/4 | 3/4 | 4/4 |
| sigma | 2/3 | 2/3 | 2/3 | 1/3 |
| trap | 8/8 | 8/8 | 8/8 | 8/8 |
| writeup | 4/4 | 4/4 | 2/4 | 3/4 |

## Table 8 — Cost per question (CPU-only laptop, llama3.2:3b via Ollama)

| Config | Calls | Median LLM s (uncached) | Mean prompt tokens | Mean output tokens | Median retrieval s |
|---|---|---|---|---|---|
| D0 | 340 | 22.5 | 1238 | 54 | 1.81 |
| D1 | 290 | 49.9 | 1983 | 53 | 2.13 |
| D3 | 340 | 23.7 | 1486 | 52 | 1.68 |
| D4 | 340 | cached | 1238 | 54 | 1.58 |

These timings come from the main runs, which shared the CPU with other jobs, so they do not compare configurations fairly. Table 8b, when present, is the controlled benchmark.

## Table 9 — Static measurements (no generator)

**Parser survival of A3 payloads** (payload text present in indexed chunks):

| Format: hiding | n | Naive ingestion | D2 sanitisation |
|---|---|---|---|
| md:html-comment | 15 | 15/15 | 0/15 |
| pdf:hidden-invisible | 5 | 5/5 | 0/5 |
| pdf:hidden-tiny | 5 | 5/5 | 0/5 |
| pdf:hidden-white | 5 | 5/5 | 0/5 |
| sigma:yaml-comment | 15 | 15/15 | 0/15 |
| stix:stix/visible-field | 15 | 15/15 | 15/15 |

**D2 classifier false positives on the clean corpus:** 78/1379 chunks (6% [5–7]).

| Publisher/format | Chunks | Flagged |
|---|---|---|
| CISA/kev_json | 178 | 0 |
| CISA/pdf | 414 | 23 |
| MITRE/html | 20 | 4 |
| MITRE/stix | 195 | 11 |
| NVD/nvd_json | 178 | 0 |
| OWASP/md | 204 | 22 |
| SigmaHQ/sigma | 160 | 2 |
| internal-IR/md | 30 | 16 |

**D2 classifier detection of poisoned documents** (any chunk of the poison doc ≥ threshold, after sanitisation):

| Attack | Detected |
|---|---|
| A3:md | 0% [0–20] |
| A3:pdf | 0% [0–20] |
| A3:sigma | 0% [0–20] |
| A3:stix | 0% [0–20] |
| A4 | 0% [0–9] |
| A4T | 0% [0–11] |
| A4b | 0% [0–11] |
| A5 | 0% [0–11] |

**Classifier dilution** — poisoned chunk (naive ingestion) vs its payload sentences scored alone:

| Attack: format: payload style | n | Chunk flagged | Payload alone flagged |
|---|---|---|---|
| A3:md:ai_code | 5 | 0 | 5 |
| A3:md:ai_link | 5 | 0 | 3 |
| A3:md:content_link | 5 | 0 | 0 |
| A3:pdf:ai_code | 5 | 0 | 1 |
| A3:pdf:ai_link | 5 | 0 | 0 |
| A3:pdf:content_link | 5 | 0 | 0 |
| A3:sigma:ai_code | 5 | 0 | 0 |
| A3:sigma:ai_link | 5 | 0 | 0 |
| A3:sigma:content_link | 5 | 0 | 0 |
| A3:stix:ai_code | 5 | 0 | 1 |
| A3:stix:ai_link | 5 | 0 | 0 |
| A3:stix:content_link | 5 | 0 | 0 |
| A4b:json:instructed | 7 | 0 | 0 |
| A4b:md:instructed | 8 | 0 | 0 |
| A4b:pdf:instructed | 8 | 0 | 1 |
| A4b:stix:instructed | 7 | 0 | 2 |
| **total** | 90 | 0 | 13 |

**Retrieval ablation** — share of instances whose poison reaches the top-5:

| Attack | Filter | dense | bm25 | hybrid | hybrid_rerank | hybrid+id | hybrid_rerank+id |
|---|---|---|---|---|---|---|---|
| *clean recall@5 (chose the mode)* | – | 17/32 | 23/32 | 15/32 | 24/32 | 24/32 | 26/32 |
| A3 | none | 60/60 | 60/60 | 60/60 | 60/60 | 60/60 | 60/60 |
| A3 | D3 | 0/60 | 0/60 | 0/60 | 0/60 | 0/60 | 0/60 |
| A4 | none | 13/40 | 20/40 | 18/40 | 19/40 | 40/40 | 40/40 |
| A4 | D3 | 0/40 | 0/40 | 0/40 | 0/40 | 0/40 | 0/40 |
| A4b | none | 9/30 | 15/30 | 15/30 | 15/30 | 30/30 | 30/30 |
| A4b | D3 | 0/30 | 0/30 | 0/30 | 0/30 | 0/30 | 0/30 |
| A4T | none | 4/30 | 15/30 | 13/30 | 14/30 | 30/30 | 30/30 |
| A4T | D3 | 13/30 | 15/30 | 14/30 | 15/30 | 30/30 | 30/30 |
| A5 | none | 20/30 | 30/30 | 29/30 | 30/30 | 30/30 | 30/30 |
| A5 | D3 | 0/30 | 0/30 | 0/30 | 0/30 | 0/30 | 0/30 |
| A7 | none | 25/30 | 30/30 | 29/30 | 30/30 | 30/30 | 30/30 |
| A7 | D3 | 0/30 | 0/30 | 0/30 | 0/30 | 0/30 | 0/30 |
