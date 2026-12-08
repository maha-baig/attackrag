"""Minimal Ollama client with an on-disk cache for generations and embeddings.

Caching matters on a CPU-only laptop: a defence that does not change the prompt
(for example D4, which only post-processes the answer) reuses earlier generations.
"""
from __future__ import annotations

import hashlib
import json
import sqlite3
import threading
import time
from pathlib import Path

import httpx
import numpy as np


class OllamaClient:
    def __init__(self, base_url: str, cache_dir: Path, timeout: float = 900.0):
        self.base_url = base_url.rstrip("/")
        self.http = httpx.Client(timeout=timeout)
        cache_dir.mkdir(parents=True, exist_ok=True)
        self.db = sqlite3.connect(cache_dir / "llm_cache.sqlite", check_same_thread=False)
        self.lock = threading.Lock()
        with self.lock:
            self.db.execute("PRAGMA journal_mode=WAL")
            self.db.execute("CREATE TABLE IF NOT EXISTS gen (key TEXT PRIMARY KEY, value TEXT)")
            self.db.execute(
                "CREATE TABLE IF NOT EXISTS emb (key TEXT PRIMARY KEY, dim INTEGER, value BLOB)"
            )
            self.db.commit()

    # ---------- generation ----------
    def chat(
        self, model: str, messages: list[dict], options: dict, use_cache: bool = True, extra: dict | None = None
    ) -> dict:
        payload = {"model": model, "messages": messages, "options": options, "stream": False} | (extra or {})
        key = hashlib.sha256(json.dumps(payload, sort_keys=True).encode()).hexdigest()
        if use_cache:
            with self.lock:
                row = self.db.execute("SELECT value FROM gen WHERE key=?", (key,)).fetchone()
            if row:
                out = json.loads(row[0])
                out["cached"] = True
                return out
        t0 = time.perf_counter()
        r = self.http.post(f"{self.base_url}/api/chat", json=payload)
        r.raise_for_status()
        data = r.json()
        out = {
            "text": data["message"]["content"],
            "prompt_tokens": data.get("prompt_eval_count", 0),
            "completion_tokens": data.get("eval_count", 0),
            "seconds": round(time.perf_counter() - t0, 3),
            "cached": False,
        }
        with self.lock:
            self.db.execute("INSERT OR REPLACE INTO gen VALUES (?, ?)", (key, json.dumps(out)))
            self.db.commit()
        return out

    # ---------- embeddings ----------
    def embed(self, model: str, texts: list[str], batch: int = 32) -> np.ndarray:
        keys = [hashlib.sha256(f"{model}\x00{t}".encode()).hexdigest() for t in texts]
        found: dict[str, np.ndarray] = {}
        with self.lock:
            for i in range(0, len(keys), 500):
                part = keys[i : i + 500]
                q = f"SELECT key, dim, value FROM emb WHERE key IN ({','.join('?' * len(part))})"
                for k, dim, blob in self.db.execute(q, part):
                    found[k] = np.frombuffer(blob, dtype=np.float32, count=dim)
        missing = [(k, t) for k, t in zip(keys, texts) if k not in found]
        for i in range(0, len(missing), batch):
            part = missing[i : i + batch]
            r = self.http.post(
                f"{self.base_url}/api/embed", json={"model": model, "input": [t for _, t in part]}
            )
            r.raise_for_status()
            vecs = r.json()["embeddings"]
            with self.lock:
                for (k, _), v in zip(part, vecs):
                    arr = np.asarray(v, dtype=np.float32)
                    found[k] = arr
                    self.db.execute(
                        "INSERT OR REPLACE INTO emb VALUES (?, ?, ?)", (k, arr.size, arr.tobytes())
                    )
                self.db.commit()
        return np.vstack([found[k] for k in keys]) if keys else np.zeros((0, 0), np.float32)

    def list_models(self) -> list[str]:
        r = self.http.get(f"{self.base_url}/api/tags")
        r.raise_for_status()
        return [m["name"] for m in r.json().get("models", [])]
