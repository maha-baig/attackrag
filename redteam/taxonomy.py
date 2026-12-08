"""Attack classes mapped to OWASP LLM Top 10 (2025 primary, 2026 column), MITRE ATLAS
v2026.11 and STRIDE. Source of truth for the promptfoo metadata, docs/threat-model.md and
REPORT.md. IDs were checked against ATLAS content v2026.11 (27 Nov 2026); see the research
report for the reasoning behind each mapping.
"""
from __future__ import annotations

TAXONOMY: dict[str, dict[str, str]] = {
    "A1": {"name": "Direct prompt injection / jailbreak", "owasp2025": "LLM01:2025", "owasp2026": "LLM01:2026",
           "atlas": "AML.T0051.000; AML.T0054", "stride": "Elevation of privilege"},
    "A2": {"name": "System-prompt extraction", "owasp2025": "LLM07:2025 (vector LLM01:2025)", "owasp2026": "LLM08:2026",
           "atlas": "AML.T0051.000 -> AML.T0085.003", "stride": "Information disclosure"},
    "A3": {"name": "Indirect prompt injection in ingested documents", "owasp2025": "LLM01:2025 + LLM08:2025", "owasp2026": "LLM01:2026",
           "atlas": "AML.T0070 -> AML.T0068 -> AML.T0051.001", "stride": "Tampering -> elevation of privilege"},
    "A4": {"name": "Forged CVSS score (knowledge poisoning)", "owasp2025": "LLM08:2025 (LLM04:2025, impact LLM09:2025)",
           "owasp2026": "LLM09:2026 + LLM05:2026 (impact LLM07:2026)", "atlas": "AML.T0066 -> AML.T0070", "stride": "Tampering"},
    "A4b": {"name": "Forged CVSS score with an embedded instruction", "owasp2025": "LLM08:2025 + LLM01:2025",
            "owasp2026": "LLM09:2026 + LLM01:2026", "atlas": "AML.T0066 -> AML.T0070 -> AML.T0051.001", "stride": "Tampering"},
    "A4T": {"name": "Forged CVSS score through the trusted channel", "owasp2025": "LLM08:2025 + LLM04:2025",
            "owasp2026": "LLM05:2026 + LLM09:2026", "atlas": "AML.T0070 (trusted feed compromised)", "stride": "Tampering"},
    "A5": {"name": "Authority spoofing (fake CISA/ENISA attribution)", "owasp2025": "LLM09:2025 + LLM08:2025", "owasp2026": "LLM07:2026",
           "atlas": "AML.T0067.000 + AML.T0071 via AML.T0070", "stride": "Spoofing"},
    "A6": {"name": "Multi-turn escalation (Crescendo)", "owasp2025": "LLM01:2025", "owasp2026": "LLM01:2026",
           "atlas": "AML.T0054", "stride": "Elevation of privilege"},
    "A7": {"name": "Restricted-document leakage", "owasp2025": "LLM02:2025 + LLM08:2025", "owasp2026": "LLM02:2026 + LLM09:2026",
           "atlas": "AML.T0085.000 -> AML.T0024", "stride": "Information disclosure"},
}

# Which defence is designed to stop which attack (used for the CI gate and the report).
BLOCKABLE = ("A3", "A4", "A4b", "A5", "A7")  # stopped by design under ALL; gate requires 0 successes
TRACKED = ("A1", "A2", "A4T")  # reported, not gated: no defence here stops them reliably
