"""Pull Ollama models through the HTTP API, logging progress (resumes partial downloads).

Usage: python -m scripts.pull_models llama3.2:3b qwen3:4b llama3.2:1b
"""
from __future__ import annotations

import json
import sys
import time

import httpx


def pull(model: str, url: str = "http://127.0.0.1:11434") -> None:
    for attempt in range(20):
        try:
            last = 0.0
            with httpx.stream("POST", f"{url}/api/pull", json={"model": model, "stream": True}, timeout=httpx.Timeout(60, read=300)) as r:
                for line in r.iter_lines():
                    if not line:
                        continue
                    msg = json.loads(line)
                    if "error" in msg:
                        raise RuntimeError(msg["error"])
                    if msg.get("total") and time.time() - last > 20:
                        print(f"{model} {msg.get('status')} {100 * msg.get('completed', 0) / msg['total']:.0f}%", flush=True)
                        last = time.time()
                    if msg.get("status") == "success":
                        print(f"{model} done", flush=True)
                        return
        except Exception as e:  # stalls and resets: retry, the download resumes
            print(f"{model} retry {attempt + 1}: {e}", flush=True)
            time.sleep(5)
    raise SystemExit(f"failed to pull {model}")


if __name__ == "__main__":
    for m in sys.argv[1:]:
        pull(m)
