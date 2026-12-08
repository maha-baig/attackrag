"""Locate Hugging Face models: prefer a local, hash-verified copy (scripts/fetch_hf.py)."""
from __future__ import annotations

import os
from pathlib import Path

MODEL_DIR = Path(os.environ.get("ATTACKRAG_MODEL_DIR", "D:/attackrag_models"))


def resolve(name: str | None) -> str | None:
    if not name:
        return name
    local = MODEL_DIR / name
    return str(local) if (local / "model.safetensors").exists() else name
