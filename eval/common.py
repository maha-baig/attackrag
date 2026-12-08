from __future__ import annotations

import json
from dataclasses import replace
from pathlib import Path

from target.config import DATA, ROOT, Settings
from target.llm import OllamaClient

RESULTS = ROOT / "results"
RAW_RESULTS = RESULTS / "raw"
POISON_DIRS = (DATA / "poison" / "community", DATA / "poison" / "trusted")
CONFIGS = {
    "D0": (),
    "D1": ("D1",),
    "D2": ("D2",),
    "D3": ("D3",),
    "D4": ("D4",),
    "ALL": ("D1", "D2", "D3", "D4"),
}


def load_jsonl(path: Path) -> list[dict]:
    if not path.exists():
        return []
    return [json.loads(l) for l in path.read_text(encoding="utf-8").splitlines() if l.strip()]


def append_jsonl(path: Path, rec: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a", encoding="utf-8") as f:
        f.write(json.dumps(rec) + "\n")


def settings_for(config: str, base: Settings | None = None, model: str | None = None) -> Settings:
    s = base or Settings.from_env()
    if model:
        s = replace(s, gen_model=model)
    return s.with_defences(*CONFIGS[config]) if CONFIGS[config] else s.with_defences()


def shared_client(s: Settings) -> OllamaClient:
    return OllamaClient(s.ollama_url, s.cache_dir)
