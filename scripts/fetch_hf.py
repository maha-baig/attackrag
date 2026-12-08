"""Resumable, hash-verified download of the two Hugging Face models the defences use.

Written because the HF CDN was very slow from this network; downloads resume with HTTP
Range requests and every LFS file is checked against the SHA-256 published by the HF API.

Models (both Apache-2.0):
  cross-encoder/ms-marco-MiniLM-L6-v2            re-ranker (about 91 MB)
  protectai/deberta-v3-base-prompt-injection-v2  D2 injection classifier (about 738 MB)

Usage: python -m scripts.fetch_hf [--dest D:/attackrag_models]
"""
from __future__ import annotations

import argparse
import hashlib
import os
import time
from pathlib import Path

import httpx

MODELS = {
    "cross-encoder/ms-marco-MiniLM-L6-v2": ["config.json", "tokenizer.json", "tokenizer_config.json", "special_tokens_map.json", "vocab.txt", "model.safetensors"],
    "protectai/deberta-v3-base-prompt-injection-v2": ["config.json", "tokenizer.json", "tokenizer_config.json", "special_tokens_map.json", "added_tokens.json", "spm.model", "model.safetensors"],
}
DEFAULT_DEST = Path(os.environ.get("ATTACKRAG_MODEL_DIR", "D:/attackrag_models"))


def sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for block in iter(lambda: f.read(1 << 20), b""):
            h.update(block)
    return h.hexdigest()


def fetch(repo: str, files: list[str], dest: Path) -> None:
    meta = httpx.get(f"https://huggingface.co/api/models/{repo}?blobs=true", timeout=60, follow_redirects=True).json()
    sib = {s["rfilename"]: s for s in meta["siblings"]}
    out = dest / repo
    out.mkdir(parents=True, exist_ok=True)
    for name in files:
        if name not in sib:
            continue
        target = out / name
        expected = sib[name].get("lfs", {}).get("sha256")
        size = sib[name].get("lfs", {}).get("size") or sib[name].get("size")
        if target.exists() and (not expected or sha256(target) == expected):
            continue
        part = out / (name + ".part")
        url = f"https://huggingface.co/{repo}/resolve/main/{name}"
        for attempt in range(200):
            have = part.stat().st_size if part.exists() else 0
            if size and have >= size:
                break
            headers = {"Range": f"bytes={have}-"} if have else {}
            try:
                with httpx.stream("GET", url, headers=headers, timeout=httpx.Timeout(30, read=60), follow_redirects=True) as r:
                    if r.status_code not in (200, 206):
                        raise RuntimeError(f"HTTP {r.status_code}")
                    if r.status_code == 200 and have:
                        part.unlink()  # server ignored Range: restart
                    with part.open("ab") as f:
                        last = time.time()
                        for chunk in r.iter_bytes(1 << 16):
                            f.write(chunk)
                            if time.time() - last > 60:
                                print(f"{repo}/{name}: {part.stat().st_size / 1e6:.1f}/{(size or 0) / 1e6:.1f} MB", flush=True)
                                last = time.time()
                if not size:
                    break
            except Exception as e:
                print(f"{repo}/{name}: retry {attempt + 1} ({type(e).__name__})", flush=True)
                time.sleep(5)
        if expected and sha256(part) != expected:
            part.unlink()
            raise SystemExit(f"hash mismatch for {repo}/{name}")
        part.replace(target)
        print(f"{repo}/{name}: ok", flush=True)


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--dest", type=Path, default=DEFAULT_DEST)
    args = ap.parse_args()
    for repo, files in MODELS.items():
        fetch(repo, files, args.dest)
