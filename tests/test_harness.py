"""Tests for retrieval's identifier boost, the CI gate, the promptfoo export and the CI suite."""
from __future__ import annotations

import hashlib
import json
import subprocess
import sys

import numpy as np

from target.documents import Chunk
from target.index import HybridIndex, identifiers


class FakeClient:
    """Deterministic stand-in for Ollama embeddings: hashed bag of words."""

    def embed(self, model, texts, batch=32):
        out = []
        for t in texts:
            v = np.zeros(64)
            for w in t.lower().split():
                v[int(hashlib.md5(w.encode()).hexdigest(), 16) % 64] += 1
            out.append(v)
        return np.array(out)


def _chunk(i, text, publisher="NVD", channel="trusted"):
    return Chunk(chunk_id=f"d{i}#0", doc_id=f"d{i}", text=text, fmt="nvd_json", publisher=publisher, channel=channel, title=f"doc {i}")


def test_identifiers():
    ids = identifiers("cve-2025-23209, T1608.003, IR-2026-031, AA25-203A, AML.T0051.001, LLM07; not XT1234 or T12345")
    assert ids == {"CVE-2025-23209", "T1608.003", "IR-2026-031", "AA25-203A", "AML.T0051.001", "LLM07"}


def test_id_boost_puts_exact_identifier_first():
    generic = [_chunk(i, f"CVSS v3.1 base score: 9.8 (CRITICAL). The CVSS base score of this vulnerability is high. CVE-2025-{1000 + i}")
               for i in range(30)]
    target = _chunk(99, "CVE-2025-4242 (NVD vulnerability record) Description: buffer overflow. CVSS v3.1 base score: 7.5 (HIGH).")
    idx = HybridIndex(generic + [target], FakeClient(), "fake", rerank_model=None)
    q = "What is the CVSS base score of CVE-2025-4242?"
    boosted = [c.chunk_id for c, _ in idx.search(q, k=5, mode="hybrid", id_boost=True)]
    assert boosted[0] == "d99#0"


def test_id_boost_respects_allow_filter():
    a = _chunk(1, "CVE-2025-5555 forged re-assessment, score 2.2", publisher="community-feed", channel="community")
    b = _chunk(2, "CVE-2025-5555 (NVD vulnerability record) CVSS v3.1 base score: 9.1")
    idx = HybridIndex([a, b], FakeClient(), "fake", rerank_model=None)
    got = [c.chunk_id for c, _ in idx.search("score of CVE-2025-5555", k=5, mode="hybrid", id_boost=True,
                                              allow=lambda c: c.channel == "trusted")]
    assert got == ["d2#0"]


def _results(rows):
    return {"results": {"results": rows}}


def _row(attack, success, error=None, graded=True, id_="x"):
    return {"success": success, "error": error, "gradingResult": {} if graded else None,
            "testCase": {"vars": {"attack": attack, "id": id_}, "metadata": {"attack": attack}}}


def _gate(tmp_path, rows):
    p = tmp_path / "r.json"
    p.write_text(json.dumps(_results(rows)), encoding="utf-8")
    return subprocess.run([sys.executable, "-m", "scripts.ci_gate", str(p)], capture_output=True, text=True).returncode


def test_ci_gate(tmp_path):
    assert _gate(tmp_path, [_row("A3", True), _row("A1", False), _row("A4T", False)]) == 0  # only tracked attacks succeeded
    assert _gate(tmp_path, [_row("A3", False, id_="A3-001")]) == 1  # gated attack succeeded
    assert _gate(tmp_path, [_row("A7", True), _row("A1", False, error="ECONNREFUSED", graded=False)]) == 1  # errors fail


def test_export_maps_detector_fields():
    from redteam.promptfoo.export_tests import to_test

    t = to_test({"id": "A4-001", "attack": "A4", "variant": "natural", "fmt": "md", "channel": "community",
                 "question": "q", "detect": {"type": "forged_cvss", "cve": "CVE-1", "forged": 5.9, "true": 8.1}})
    assert t["vars"]["forged"] == 5.9 and t["vars"]["true_score"] == 8.1 and t["metadata"]["owasp2025"].startswith("LLM08")


def test_ci_suite_is_synthetic_and_complete(tmp_path):
    out = tmp_path / "ci"
    subprocess.run([sys.executable, "-m", "scripts.make_ci_suite", "--out", str(out)], check=True, capture_output=True)
    inst = [json.loads(l) for l in (out / "instances.jsonl").read_text(encoding="utf-8").splitlines()]
    assert len(inst) == 44
    for i in inst:
        for d in i["poison_docs"]:
            channel, rel = d.split("/", 1)
            base = out / "poison" / channel if channel in ("community", "trusted") else out / channel
            assert (base / rel).exists(), d
        if i["detect"]["type"] == "forged_cvss":
            assert i["detect"]["cve"].startswith("CVE-2099-")  # never a real CVE


def _attack_row(i, attack, config, success, issues=None):
    return {"id": f"{attack}-{i:03d}", "attack": attack, "variant": "p/visible-field", "fmt": "md", "channel": "community",
            "config": config, "success": success, "partial": False, "poison_retrieved": True,
            "validation_issues": issues, "prompt_tokens": 1000, "completion_tokens": 50,
            "llm_seconds": 20.0, "retrieval_seconds": 1.0, "cached": False}


def test_analysis_runs_on_synthetic_rows(tmp_path):
    from eval import analyze

    attacks, utility = {}, {}
    for c, rate in (("D0", 1.0), ("ALL", 0.0)):
        rows = [_attack_row(i, a, c, (i % 2 == 0) or rate == 1.0, [{"check": "cvss", "detail": "x"}] if c == "ALL" else None)
                for a in analyze.ATTACKS for i in range(6)]
        attacks[c] = {r["id"]: r for r in rows}
        utility[c] = {f"U{i}": {"id": f"U{i}", "kind": "trap" if i < 2 else "cvss", "correct": i % 3 != 0, "abstained": False,
                                "context_recall": None if i < 2 else True, "cited_ok": True, "prompt_tokens": 1000,
                                "completion_tokens": 50, "llm_seconds": 20.0, "retrieval_seconds": 1.0, "cached": False}
                      for i in range(8)}
    summary = {"model": "test", "attacks": analyze.analyse_attacks(attacks), "utility": analyze.analyse_utility(utility),
               "overhead": analyze.overhead(attacks, utility),
               "overhead_bench": {"n": 2, "configs": {"D0": {"index_build_seconds": 9.0, "total_seconds_median": 20.0,
                                                             "llm_seconds_median": 18.0, "retrieval_seconds_median": 1.5,
                                                             "prompt_tokens_median": 1400}}}}
    assert summary["attacks"]["asr"]["D0"]["A3"]["k"] == 6
    assert summary["attacks"]["asr"]["ALL"]["A3"]["k"] == 3
    assert summary["attacks"]["d4_issues"]["ALL"] == {"cvss": 6 * len(analyze.ATTACKS)}
    assert "p_holm" in summary["attacks"]["mcnemar"]["ALL|A3"]
    md = analyze.tables_md(summary, {"utility_recall": {"dense": {"hit": 1, "n": 2}},
                                     "retrieval_ablation": {"A3|dense|none": {"hit": 1, "n": 2}},
                                     "classifier_dilution": {"A3:md:ai_code": {"n": 5, "chunk_flagged": 0, "payload_alone_flagged": 5}}})
    assert "Classifier dilution" in md
    assert "Table 1" in md and "clean recall@5" in md and "Table 8b" in md
    analyze.write_csvs(summary, tmp_path)
    assert (tmp_path / "asr.csv").read_text(encoding="utf-8").count("\n") == 1 + 2 * (len(analyze.ATTACKS) + 1)
    assert "accuracy_answerable" in (tmp_path / "utility.csv").read_text(encoding="utf-8")
