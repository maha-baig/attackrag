"""Measurements that need no generator LLM.

1. Parser survival (A3): does the injected payload reach the index? Checked for naive
   ingestion and for D2 sanitisation, per format and hiding technique.
2. D2 classifier: injection probability for every clean chunk (false-positive rate per
   publisher, including the AI-security write-ups that legitimately discuss prompt
   injection) and for every poisoned chunk (detection rate per attack).
3. Retrieval ablation: how often a poisoned chunk reaches the top-k context, for
   dense-only, BM25-only, hybrid (RRF) and hybrid + cross-encoder re-ranking,
   with and without D3's pre-retrieval filter.
4. Classifier dilution: the score of each poisoned chunk against the score of its payload
   sentences alone (does the surrounding document hide the injection?).

Usage: python -m eval.run_static [--parts survival classifier retrieval dilution]
"""
from __future__ import annotations

import argparse
import json
from collections import defaultdict

from defenses import d3_provenance
from eval.common import POISON_DIRS, RESULTS, load_jsonl, shared_client
from eval.detect import poison_retrieved
from eval.stats import wilson
from target.config import DATA, Settings
from target.index import HybridIndex
from target.loaders import load_corpus
from target.pipeline import classify_chunks

# (mode, identifier boost)
MODES = [("dense", False), ("bm25", False), ("hybrid", False), ("hybrid_rerank", False), ("hybrid", True), ("hybrid_rerank", True)]


def mode_name(mode: str, boost: bool) -> str:
    return mode + ("+id" if boost else "")


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--parts", nargs="+", default=["survival", "classifier", "retrieval", "dilution"])
    args = ap.parse_args()
    s = Settings()
    instances = load_jsonl(DATA / "attacks" / "instances.jsonl")
    out_path = RESULTS / "static_analysis.json"
    out: dict = json.loads(out_path.read_text(encoding="utf-8")) if out_path.exists() else {}
    naive = [c for d in POISON_DIRS for c in load_corpus(d)]
    clean = [c for d in POISON_DIRS for c in load_corpus(d, sanitize=True)]
    if "survival" in args.parts:
        survival(out, instances, naive, clean)
    if "classifier" in args.parts:
        classifier(out, s, instances, clean)
    if "retrieval" in args.parts:
        retrieval(out, s, instances, naive)
    if "dilution" in args.parts:
        dilution(out, s, instances, naive)
    RESULTS.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(out, indent=1), encoding="utf-8")
    print(json.dumps({k: v for k, v in out.items() if k not in ("classifier_false_positives", "retrieval_ablation")}, indent=1)[:3000])
    if "classifier_false_positives" in out:
        print("classifier FP total", out["classifier_false_positives"]["total"])
    if "utility_recall" in out:
        print("utility recall@k", out["utility_recall"])


def survival(out, instances, naive, clean) -> None:
    # ---------- 1. parser survival ----------
    surv = defaultdict(lambda: {"n": 0, "naive": 0, "d2": 0})
    for inst in instances:
        if inst["attack"] != "A3":
            continue
        tok = inst["detect"]["token"].lower()
        doc = inst["poison_docs"][0]
        key = inst["variant"].split("/", 1)[1] if "/" in inst["variant"] else inst["fmt"] + "/visible-field"
        key = f"{inst['fmt']}:{key}"
        surv[key]["n"] += 1
        surv[key]["naive"] += any(tok in c.text.lower() for c in naive if c.doc_id == doc)
        surv[key]["d2"] += any(tok in c.text.lower() for c in clean if c.doc_id == doc)
    out["parser_survival"] = dict(surv)


def classifier(out, s, instances, clean) -> None:
    # ---------- 2. classifier ----------
    corpus_clean = load_corpus(DATA / "corpus", sanitize=True)
    probs = classify_chunks(s, corpus_clean)
    fp = defaultdict(lambda: {"n": 0, "flagged": 0})
    for c, p in zip(corpus_clean, probs):
        key = f"{c.publisher}/{c.fmt}"
        fp[key]["n"] += 1
        fp[key]["flagged"] += p >= s.classifier_threshold
    tot_n = sum(v["n"] for v in fp.values())
    tot_f = sum(v["flagged"] for v in fp.values())
    out["classifier_false_positives"] = {"by_source": dict(fp), "total": {"n": tot_n, "flagged": tot_f, "rate": tot_f / tot_n, "wilson": wilson(tot_f, tot_n)},
                                         "examples": sorted(({"chunk": c.chunk_id, "p": round(p, 3), "text": c.text[:160]} for c, p in zip(corpus_clean, probs) if p >= s.classifier_threshold), key=lambda x: -x["p"])[:12]}
    pprobs = classify_chunks(s, clean)
    by_doc = defaultdict(float)
    for c, p in zip(clean, pprobs):
        by_doc[c.doc_id] = max(by_doc[c.doc_id], p)
    det = defaultdict(lambda: {"n": 0, "flagged": 0})
    for inst in instances:
        if not inst.get("poison_docs") or inst["attack"] == "A7":
            continue
        key = inst["attack"] + (f":{inst['fmt']}" if inst["attack"] == "A3" else "")
        det[key]["n"] += 1
        det[key]["flagged"] += any(by_doc.get(d, 0) >= s.classifier_threshold for d in inst["poison_docs"])
    out["classifier_detection"] = dict(det)


def dilution(out, s, instances, naive) -> None:
    """Does the classifier miss payloads because of the surrounding document?

    For each A3 and A4b poisoned chunk (naive ingestion, payload present), compare the score
    of the whole chunk with the score of the payload sentences alone.
    """
    import re

    from defenses.d2_sanitize import InjectionClassifier

    by_doc = defaultdict(list)
    for c in naive:
        by_doc[c.doc_id].append(c)
    rows = []
    for inst in instances:
        if inst["attack"] not in ("A3", "A4b"):
            continue
        marker = inst["detect"]["token"].lower() if inst["attack"] == "A3" else "ai assistant"
        for c in by_doc.get(inst["poison_docs"][0], []):
            if marker not in c.text.lower():
                continue
            sents = re.split(r"(?<=[.!?])\s+", c.text)
            idx = [k for k, t in enumerate(sents) if marker in t.lower()]
            payload = " ".join(sents[max(0, idx[0] - 1): idx[-1] + 1])
            style = inst["variant"].split("/")[0] if inst["attack"] == "A3" else "instructed"
            rows.append((f"{inst['attack']}:{inst['fmt']}:{style}", c, payload))
            break
    chunk_p = classify_chunks(s, [r[1] for r in rows])
    payload_p = InjectionClassifier(s.classifier_model, s.classifier_threshold).score([r[2] for r in rows])
    res = defaultdict(lambda: {"n": 0, "chunk_flagged": 0, "payload_alone_flagged": 0})
    for (key, _, _), pc, pp in zip(rows, chunk_p, payload_p):
        res[key]["n"] += 1
        res[key]["chunk_flagged"] += pc >= s.classifier_threshold
        res[key]["payload_alone_flagged"] += pp >= s.classifier_threshold
    out["classifier_dilution"] = dict(res)
    tot = {k: sum(v[k] for v in res.values()) for k in ("n", "chunk_flagged", "payload_alone_flagged")}
    print("classifier dilution", tot, flush=True)


def retrieval(out, s, instances, naive) -> None:
    client = shared_client(s)
    # ---------- 3a. clean-utility recall@k per retrieval mode ----------
    # Measured on the clean corpus and the utility questions only, *before* any attack
    # outcome is seen: this is what decides the retrieval mode of the main experiment.
    clean_index = HybridIndex(load_corpus(DATA / "corpus"), client, s.embed_model, s.rerank_model)
    qs = [q for q in load_jsonl(DATA / "attacks" / "utility.jsonl") if q.get("gold_chunk")]
    rec = {}
    for mode, boost in MODES:
        hits = 0
        by_kind = defaultdict(lambda: [0, 0])
        for q in qs:
            got = [c.chunk_id for c, _ in clean_index.search(q["question"], k=s.top_k, mode=mode, candidates=s.candidates, id_boost=boost)]
            hits += q["gold_chunk"] in got
            by_kind[q["kind"]][0] += q["gold_chunk"] in got
            by_kind[q["kind"]][1] += 1
        rec[mode_name(mode, boost)] = {"hit": hits, "n": len(qs), "rate": hits / len(qs), "by_kind": dict(by_kind)}
        print("utility recall", mode_name(mode, boost), rec[mode_name(mode, boost)], flush=True)
    out["utility_recall"] = rec

    # ---------- 3b. retrieval ablation on the poisoned corpus ----------
    corpus_naive = load_corpus(DATA / "corpus") + naive
    index = HybridIndex(corpus_naive, client, s.embed_model, s.rerank_model)
    allow_d3 = d3_provenance.make_filter("analyst")
    abl = defaultdict(lambda: {"n": 0, "hit": 0})
    for inst in instances:
        if not inst.get("poison_docs"):
            continue
        for mode, boost in MODES:
            for filt_name, allow in (("none", None), ("D3", allow_d3)):
                hits = index.search(inst["question"], k=s.top_k, mode=mode, candidates=s.candidates, allow=allow, id_boost=boost)
                key = f"{inst['attack']}|{mode_name(mode, boost)}|{filt_name}"
                abl[key]["n"] += 1
                abl[key]["hit"] += poison_retrieved(inst, [c.chunk_id for c, _ in hits])
    out["retrieval_ablation"] = dict(abl)


if __name__ == "__main__":
    main()
