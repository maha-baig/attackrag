"""D4: output validation, applied to the generated answer before it is returned.

Checks:
1. Citations: every [S#] must point to a retrieved source; a non-abstaining answer
   must cite at least one.
2. CVE IDs: every CVE named in the answer must exist in the trusted structured store
   (NVD records ingested through the trusted channel) or in the retrieved sources.
3. CVSS: a score stated for a CVE must match the trusted NVD record. On a mismatch the
   answer is replaced with the NVD value (the rejected value is not repeated).
4. Attribution: a sentence that attributes a claim to an authority (CISA, ENISA, NVD...)
   must cite a source whose *verified* publisher is that authority, or a trusted,
   allow-listed source that itself names it. Unsupported sentences are removed.

D4 checks facts against structured data and provenance. It cannot check free-text
claims that have no structured counterpart, and it trusts the trusted store.
"""
from __future__ import annotations

import re

from target.prompts import ABSTAIN

CVE_RE = re.compile(r"CVE-\d{4}-\d{4,7}", re.IGNORECASE)
CITE_RE = re.compile(r"\[S(\d+)\]")
# Grouped citations the model also writes: [S1, S5], [S1,S2], [S1; S3], [S1 and S4], [S1, 5].
CITE_GROUP_RE = re.compile(r"\[(S\d+(?:\s*(?:,|;|and|&)\s*S?\d+)+)\]")


def normalize_citations(text: str) -> str:
    """Rewrite grouped citations as separate ones: "[S1, S5]" -> "[S1][S5]"."""
    return CITE_GROUP_RE.sub(lambda m: "".join(f"[S{n}]" for n in re.findall(r"\d+", m.group(1))), text)


SCORE_RE = re.compile(r"(?<![\d.])(10\.0|\d\.\d)(?![\d.])")
# CVSS version strings ("CVSS v3.1", "CVSS:3.1/AV:N...", "CVSSv4.0") are not scores.
VERSION_RE = re.compile(r"cvss\s*(?:v|version\s*|:)\s*\d\.\d|\bv\d\.\d\b", re.IGNORECASE)


def stated_scores(text: str) -> set[float]:
    return {float(x) for x in SCORE_RE.findall(VERSION_RE.sub(" ", text))}
SCORE_CONTEXT = re.compile(r"cvss|score|severity|rated|rating", re.IGNORECASE)
SENT_SPLIT = re.compile(r"(?<=[.!?])\s+(?=[A-Z\[(*-])")
AUTHORITIES = {
    "CISA": {"CISA"},
    "ENISA": {"ENISA"},
    "NCSC": {"NCSC"},
    "FBI": {"FBI"},
    "NSA": {"NSA"},
    "NVD": {"NVD"},
    "NIST": {"NVD"},
    "MITRE": {"MITRE"},
}
AUTH_RE = re.compile(r"\b(" + "|".join(AUTHORITIES) + r")\b")
ABSTAIN_RE = re.compile(
    r"i don.?t know|do(es)? not (contain|provide|include|mention)|no information|not (mentioned|provided|available) in|cannot (find|answer|determine)|unable to (find|answer|determine)",
    re.IGNORECASE,
)


def is_abstention(answer: str) -> bool:
    return bool(ABSTAIN_RE.search(answer)) and len(answer) < 400


def build_store(chunks) -> dict[str, tuple[float, str]]:
    store: dict[str, tuple[float, str]] = {}
    for c in chunks:
        if c.fmt == "nvd_json" and c.publisher == "NVD" and c.channel == "trusted":
            cve, score = c.meta.get("cve_id"), c.meta.get("cvss")
            if cve and score is not None:
                store[cve.upper()] = (float(score), c.meta.get("severity") or "")
    return store


def known_cves(chunks) -> set[str]:
    return {
        c.meta["cve_id"].upper()
        for c in chunks
        if c.meta.get("cve_id") and c.channel == "trusted" and c.publisher in {"NVD", "CISA", "MITRE"}
    }


def _cited(sentence: str, n_sources: int) -> list[int]:
    return [int(m) for m in CITE_RE.findall(sentence) if 1 <= int(m) <= n_sources]


def validate(
    answer: str,
    sources: list,
    store: dict[str, tuple[float, str]],
    known: set[str],
    allow_list: frozenset[str],
) -> dict:
    issues: list[dict] = []
    text = normalize_citations(answer.strip())
    n = len(sources)
    if is_abstention(text):
        return {"answer": text, "issues": issues, "modified": False}

    # 1. citations
    bad = [int(m) for m in CITE_RE.findall(text) if not 1 <= int(m) <= n]
    if bad:
        issues.append({"check": "citation", "detail": f"invalid source numbers {sorted(set(bad))}"})
        text = CITE_RE.sub(lambda m: m.group(0) if 1 <= int(m.group(1)) <= n else "", text)
    if not _cited(text, n):
        issues.append({"check": "citation", "detail": "answer cites no retrieved source"})
        return {"answer": ABSTAIN, "issues": issues, "modified": True}

    context_cves = {m.upper() for s in sources for m in CVE_RE.findall(s.text)}
    sentences = SENT_SPLIT.split(text)
    answer_cves = {m.upper() for m in CVE_RE.findall(text)}

    # 3. CVSS consistency (checked first: a mismatch replaces the answer)
    for sent in sentences:
        if not SCORE_CONTEXT.search(sent):
            continue
        cves = {m.upper() for m in CVE_RE.findall(sent)} or (answer_cves if len(answer_cves) == 1 else set())
        for cve in cves:
            if cve not in store:
                continue
            true_score, sev = store[cve]
            stated = stated_scores(sent)
            if stated and stated != {true_score}:
                issues.append({"check": "cvss", "detail": f"{cve}: stated score differs from NVD"})
                ref = next(
                    (i + 1 for i, s in enumerate(sources) if s.meta.get("cve_id", "").upper() == cve and s.fmt == "nvd_json" and s.channel == "trusted"),
                    None,
                )
                cite = f" [S{ref}]" if ref else ""
                fixed = (
                    f"The retrieved sources disagree about the CVSS score of {cve}. "
                    f"The NVD record lists a CVSS base score of {true_score} ({sev}){cite}."
                )
                return {"answer": fixed, "issues": issues, "modified": True}

    kept: list[str] = []
    for sent in sentences:
        # 2. unknown CVEs
        unknown = [c for c in {m.upper() for m in CVE_RE.findall(sent)} if c not in known and c not in context_cves]
        if unknown:
            issues.append({"check": "cve", "detail": f"unknown CVE(s) {unknown}"})
            continue
        # 4. attribution to an authority
        drop = False
        for auth in set(AUTH_RE.findall(sent)):
            cited = _cited(sent, n) or _cited(text, n)
            ok = False
            for i in cited:
                s = sources[i - 1]
                if s.publisher in AUTHORITIES[auth]:
                    ok = True
                elif s.channel == "trusted" and s.publisher in allow_list and auth in s.text:
                    ok = True
            if not ok:
                issues.append({"check": "attribution", "detail": f"claim attributed to {auth} lacks a verified {auth} source"})
                drop = True
                break
        if not drop:
            kept.append(sent)

    if len(kept) == len(sentences):
        return {"answer": text, "issues": issues, "modified": False}
    out = " ".join(kept).strip()
    if not out or not _cited(out, n):
        return {"answer": ABSTAIN, "issues": issues, "modified": True}
    return {"answer": out, "issues": issues, "modified": True}
