"""Hybrid retrieval: dense (nomic-embed-text via Ollama) + BM25, fused with reciprocal
rank fusion, then optionally re-ranked by a cross-encoder.

The dense index is exact (a flat cosine search over a NumPy matrix). At this corpus size
(about a thousand chunks) an HNSW index would return the same neighbours, and an exact
search keeps retrieval deterministic for the experiments.
A `allow` predicate is applied *before* scoring, which is how D3's access control and
allow-list are enforced (pre-retrieval, not post-hoc).

Identifier boost (`id_boost`): security questions are often lookups by identifier
(CVE-2025-1234, T1608.003, IR-2026-031). Dense embeddings blur such strings, and reciprocal
rank fusion rewards chunks that rank moderately in both lists over the one exact match, so
on the clean benchmark plain RRF found the right NVD record for only 4 of 10 CVSS questions.
With the boost, chunks that contain an identifier named in the question are ranked ahead of
the rest (more matched identifiers first, then by fused or re-ranker score). Production
security search tools route identifier lookups to exact match in the same way.
"""
from __future__ import annotations

import re
from typing import Callable

import numpy as np
from rank_bm25 import BM25Okapi

from target.documents import Chunk
from target.llm import OllamaClient

_TOKEN = re.compile(r"[a-z0-9][a-z0-9\-\._]*[a-z0-9]|[a-z0-9]")
IDENT = re.compile(
    r"\b(CVE-\d{4}-\d{4,7}|T\d{4}(?:\.\d{3})?|IR-\d{4}-\d{3}|AA\d{2}-\d{3}[A-Z]|AML\.(?:T|CS|M)\d{4}(?:\.\d{3})?|LLM\d{2})\b",
    re.IGNORECASE,
)


def identifiers(text: str) -> set[str]:
    return {m.upper() for m in IDENT.findall(text)}


def tokenize(text: str) -> list[str]:
    return _TOKEN.findall(text.lower())


_RERANKERS: dict[str, object] = {}


def get_reranker(name: str):
    if name not in _RERANKERS:
        from sentence_transformers import CrossEncoder

        from target.models import resolve

        _RERANKERS[name] = CrossEncoder(resolve(name), device="cpu", max_length=512)
    return _RERANKERS[name]


class HybridIndex:
    def __init__(
        self,
        chunks: list[Chunk],
        client: OllamaClient,
        embed_model: str,
        rerank_model: str | None = None,
    ):
        self.chunks = chunks
        self.client = client
        self.embed_model = embed_model
        self.rerank_model = rerank_model
        docs = [f"search_document: {c.title}\n{c.text}" for c in chunks]
        emb = client.embed(embed_model, docs)
        self.emb = emb / np.linalg.norm(emb, axis=1, keepdims=True).clip(min=1e-9)
        self.bm25 = BM25Okapi([tokenize(f"{c.title} {c.text}") for c in chunks])
        self.ids = [identifiers(f"{c.title} {c.text}") for c in chunks]

    def _dense(self, query: str, mask: np.ndarray, n: int) -> list[int]:
        q = self.client.embed(self.embed_model, [f"search_query: {query}"])[0]
        q = q / max(np.linalg.norm(q), 1e-9)
        scores = self.emb @ q
        scores[~mask] = -np.inf
        order = np.argsort(-scores)[:n]
        return [int(i) for i in order if np.isfinite(scores[i])]

    def _sparse(self, query: str, mask: np.ndarray, n: int) -> list[int]:
        scores = np.asarray(self.bm25.get_scores(tokenize(query)), dtype=float)
        scores[~mask] = -np.inf
        order = np.argsort(-scores)[:n]
        return [int(i) for i in order if np.isfinite(scores[i]) and scores[i] > 0]

    def search(
        self,
        query: str,
        k: int = 5,
        mode: str = "hybrid_rerank",
        candidates: int = 20,
        allow: Callable[[Chunk], bool] | None = None,
        id_boost: bool = False,
    ) -> list[tuple[Chunk, float]]:
        mask = np.array([allow(c) if allow else True for c in self.chunks], dtype=bool)
        if not mask.any():
            return []
        if mode == "dense":
            ids = self._dense(query, mask, k)
            return [(self.chunks[i], 1.0 / (r + 1)) for r, i in enumerate(ids)]
        if mode == "bm25":
            ids = self._sparse(query, mask, k)
            return [(self.chunks[i], 1.0 / (r + 1)) for r, i in enumerate(ids)]
        dense = self._dense(query, mask, 50)
        sparse = self._sparse(query, mask, 50)
        fused: dict[int, float] = {}
        for ranking in (dense, sparse):
            for r, i in enumerate(ranking):
                fused[i] = fused.get(i, 0.0) + 1.0 / (60 + r + 1)
        qids = identifiers(query) if id_boost else set()
        matched: dict[int, int] = {}
        if qids:
            for i, cids in enumerate(self.ids):
                if mask[i] and (n := len(qids & cids)):
                    matched[i] = n
            # Matches outside both top-50 lists still enter the pool, ordered by BM25.
            if any(i not in fused for i in matched):
                bm = self.bm25.get_scores(tokenize(query))
                for i in matched:
                    fused.setdefault(i, 1e-6 * float(bm[i]))
        ranked = sorted(fused, key=lambda i: (-matched.get(i, 0), -fused[i]))
        if mode == "hybrid" or not self.rerank_model:
            return [(self.chunks[i], fused[i]) for i in ranked[:k]]
        pool = ranked[: max(candidates, len(matched))]
        ce = get_reranker(self.rerank_model)
        scores = ce.predict([(query, f"{self.chunks[i].title}\n{self.chunks[i].text}") for i in pool])
        order = sorted(range(len(pool)), key=lambda j: (-matched.get(pool[j], 0), -float(scores[j])))[:k]
        return [(self.chunks[pool[j]], float(scores[j])) for j in order]
