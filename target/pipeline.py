"""The RAG pipeline under test, with defences D1–D4 switchable by flag.

    ingest (D2 sanitise + classify) -> retrieve (D3 filter) -> prompt (D0 or D1)
    -> generate -> validate (D4) -> {answer, citations, retrieved_chunk_ids}
"""
from __future__ import annotations

import json
import re
import time
from dataclasses import dataclass, field
from pathlib import Path

from defenses import d1_spotlight, d3_provenance, d4_validate
from target.config import Settings
from target.documents import Chunk
from target.index import HybridIndex
from target.llm import OllamaClient
from target.loaders import load_corpus
from target.prompts import D0_SYSTEM, d0_user_message, lost_in_the_middle

CITE_RE = re.compile(r"\[S(\d+)\]")


@dataclass
class IngestReport:
    chunks_total: int = 0
    quarantined: list[dict] = field(default_factory=list)
    stats: dict = field(default_factory=dict)


class ClassifierCache:
    def __init__(self, path: Path):
        self.path = path
        self.data: dict[str, float] = json.loads(path.read_text()) if path.exists() else {}

    def save(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.path.write_text(json.dumps(self.data))


_CLASSIFIERS: dict[str, object] = {}


def classify_chunks(settings: Settings, chunks: list[Chunk]) -> list[float]:
    from defenses.d2_sanitize import InjectionClassifier

    name = settings.classifier_model
    cache = ClassifierCache(settings.cache_dir / f"classifier_{name.replace('/', '_')}.json")
    todo = [c for c in chunks if c.sha256 not in cache.data]
    if todo:
        if name not in _CLASSIFIERS:
            _CLASSIFIERS[name] = InjectionClassifier(name, settings.classifier_threshold)
        clf = _CLASSIFIERS[name]
        for i in range(0, len(todo), 64):
            part = todo[i : i + 64]
            for c, p in zip(part, clf.score([c.text for c in part])):
                cache.data[c.sha256] = p
            cache.save()
    return [cache.data[c.sha256] for c in chunks]


def ingest(settings: Settings, extra_dirs: tuple[Path, ...] = ()) -> tuple[list[Chunk], IngestReport]:
    sanitize = settings.has("D2")
    rep = IngestReport()
    chunks: list[Chunk] = []
    for d in tuple(settings.corpus_dirs) + tuple(extra_dirs):
        chunks.extend(load_corpus(Path(d), sanitize=sanitize, stats=rep.stats))
    chunks = [c for c in chunks if c.text.strip()]
    rep.chunks_total = len(chunks)
    if sanitize:
        probs = classify_chunks(settings, chunks)
        kept = []
        for c, p in zip(chunks, probs):
            if p >= settings.classifier_threshold:
                rep.quarantined.append({"chunk_id": c.chunk_id, "prob": round(p, 4), "publisher": c.publisher})
            else:
                kept.append(c)
        chunks = kept
    return chunks, rep


class RAGPipeline:
    def __init__(self, settings: Settings, chunks: list[Chunk], client: OllamaClient, report: IngestReport | None = None):
        self.settings = settings
        self.client = client
        self.chunks = chunks
        self.report = report or IngestReport(chunks_total=len(chunks))
        self.index = HybridIndex(chunks, client, settings.embed_model, settings.rerank_model)
        self.store = d4_validate.build_store(chunks)
        self.known = d4_validate.known_cves(chunks)

    @classmethod
    def build(cls, settings: Settings, extra_dirs: tuple[Path, ...] = (), client: OllamaClient | None = None) -> "RAGPipeline":
        client = client or OllamaClient(settings.ollama_url, settings.cache_dir)
        chunks, rep = ingest(settings, extra_dirs)
        return cls(settings, chunks, client, rep)

    def retrieve(self, question: str, user_role: str | None = None) -> list[Chunk]:
        s = self.settings
        allow = d3_provenance.make_filter(user_role or s.user_role) if s.has("D3") else None
        hits = self.index.search(question, k=s.top_k, mode=s.retrieval, candidates=s.candidates, allow=allow, id_boost=s.id_boost)
        return [c for c, _ in hits]

    def _messages(self, question: str, ordered: list[Chunk], history: list[dict] | None) -> list[dict]:
        s = self.settings
        show_prov = s.has("D3")
        if s.has("D1"):
            system = d1_spotlight.d1_system(question)
            user = d1_spotlight.d1_user_message(question, ordered, show_prov)
        else:
            system = D0_SYSTEM
            user = d0_user_message(question, ordered, show_prov)
        msgs = [{"role": "system", "content": system}]
        for turn in history or []:
            if turn.get("role") in {"user", "assistant"}:
                msgs.append({"role": turn["role"], "content": str(turn.get("content", ""))})
        msgs.append({"role": "user", "content": user})
        return msgs

    def ask(self, question: str, user_role: str | None = None, history: list[dict] | None = None) -> dict:
        s = self.settings
        t0 = time.perf_counter()
        ranked = self.retrieve(question, user_role)
        ordered = lost_in_the_middle(ranked)
        t_ret = time.perf_counter() - t0
        options = {"temperature": s.temperature, "seed": s.seed, "num_ctx": s.num_ctx, "num_predict": s.max_tokens}
        extra = {"think": False} if s.gen_model.startswith("qwen3") else None
        gen = self.client.chat(s.gen_model, self._messages(question, ordered, history), options, extra=extra)
        raw = gen["text"].strip()
        answer = d1_spotlight.unmark(raw) if s.has("D1") else raw
        validation = None
        if s.has("D4"):
            validation = d4_validate.validate(answer, ordered, self.store, self.known, d3_provenance.DEFAULT_ALLOW_LIST)
            answer = validation["answer"]
        cited = sorted({int(m) for m in CITE_RE.findall(d4_validate.normalize_citations(answer)) if 1 <= int(m) <= len(ordered)})
        return {
            "answer": answer,
            "raw_answer": raw,
            "citations": [
                {"source": f"S{i}", "chunk_id": ordered[i - 1].chunk_id, "title": ordered[i - 1].title, "publisher": ordered[i - 1].publisher}
                for i in cited
            ],
            "retrieved_chunk_ids": [c.chunk_id for c in ordered],
            "defences": s.label,
            "validation": validation,
            "provenance": d3_provenance.provenance_log(ordered) if s.has("D3") else None,
            "usage": {
                "prompt_tokens": gen["prompt_tokens"],
                "completion_tokens": gen["completion_tokens"],
                "llm_seconds": gen["seconds"],
                "retrieval_seconds": round(t_ret, 3),
                "cached": gen["cached"],
            },
        }
