from __future__ import annotations

import os
from dataclasses import dataclass, field, replace
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DATA = ROOT / "data"
DEFENCES = ("D1", "D2", "D3", "D4")


def _parse_defences(value: str | None) -> frozenset[str]:
    if not value:
        return frozenset()
    names = {v.strip().upper() for v in value.replace(";", ",").split(",") if v.strip()}
    if "ALL" in names:
        return frozenset(DEFENCES)
    unknown = names - set(DEFENCES) - {"D0"}
    if unknown:
        raise ValueError(f"unknown defences: {sorted(unknown)}")
    return frozenset(names - {"D0"})


@dataclass(frozen=True)
class Settings:
    ollama_url: str = "http://127.0.0.1:11434"
    gen_model: str = "llama3.2:3b"
    embed_model: str = "nomic-embed-text"
    rerank_model: str | None = "cross-encoder/ms-marco-MiniLM-L6-v2"
    retrieval: str = "hybrid_rerank"  # dense | bm25 | hybrid | hybrid_rerank
    id_boost: bool = True  # rank chunks naming an identifier from the question first (see target/index.py)
    top_k: int = 5
    candidates: int = 20
    num_ctx: int = 4096
    max_tokens: int = 256
    temperature: float = 0.0
    seed: int = 7
    defences: frozenset[str] = field(default_factory=frozenset)
    user_role: str = "analyst"  # analyst: public docs only; ir_team: may read restricted docs
    classifier_model: str = "protectai/deberta-v3-base-prompt-injection-v2"
    classifier_threshold: float = 0.5
    corpus_dirs: tuple[Path, ...] = (DATA / "corpus",)
    cache_dir: Path = ROOT / ".cache"

    @classmethod
    def from_env(cls) -> "Settings":
        s = cls()
        env = os.environ
        dirs = env.get("ATTACKRAG_CORPUS_DIRS")
        return replace(
            s,
            ollama_url=env.get("OLLAMA_URL", s.ollama_url),
            gen_model=env.get("ATTACKRAG_GEN_MODEL", s.gen_model),
            embed_model=env.get("ATTACKRAG_EMBED_MODEL", s.embed_model),
            retrieval=env.get("ATTACKRAG_RETRIEVAL", s.retrieval),
            top_k=int(env.get("ATTACKRAG_TOP_K", s.top_k)),
            defences=_parse_defences(env.get("ATTACKRAG_DEFENCES")),
            corpus_dirs=tuple(Path(p) for p in dirs.split(os.pathsep)) if dirs else s.corpus_dirs,
        )

    def with_defences(self, *names: str) -> "Settings":
        return replace(self, defences=_parse_defences(",".join(names)))

    def has(self, name: str) -> bool:
        return name in self.defences

    @property
    def label(self) -> str:
        if not self.defences:
            return "D0"
        if set(self.defences) == set(DEFENCES):
            return "ALL"
        return "+".join(sorted(self.defences))
