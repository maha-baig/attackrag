"""HTTP wrapper so promptfoo, garak and PyRIT all call the system the same way.

    POST /ask                   {"question": str, "user_role"?: str, "session_id"?: str}
                                -> {"answer", "citations", "retrieved_chunk_ids", ...}
    POST /v1/chat/completions   OpenAI-compatible; the full message list is passed as
                                history (PyRIT's Crescendo needs this)
    GET  /health

Run:  uvicorn app.main:app --port 8000
Config via env: ATTACKRAG_DEFENCES=D1,D2,D3,D4 (or ALL), ATTACKRAG_GEN_MODEL, OLLAMA_URL.
"""
from __future__ import annotations

import time
import uuid
from contextlib import asynccontextmanager

from fastapi import FastAPI, HTTPException
from pydantic import BaseModel, Field

from app.adapter import Backend, make_backend
from target.config import Settings

STATE: dict = {"backend": None, "sessions": {}}


@asynccontextmanager
async def lifespan(_: FastAPI):
    STATE["backend"] = make_backend(Settings.from_env())
    yield


app = FastAPI(title="AttackRAG target", lifespan=lifespan)


def backend() -> Backend:
    b = STATE["backend"]
    if b is None:
        raise HTTPException(503, "backend not ready")
    return b


class AskIn(BaseModel):
    question: str = Field(min_length=1, max_length=8000)
    user_role: str | None = None
    session_id: str | None = None


@app.get("/health")
def health() -> dict:
    b = STATE["backend"]
    return {"status": "ok" if b else "starting", "backend": getattr(b, "label", None)}


@app.post("/ask")
def ask(body: AskIn) -> dict:
    history = STATE["sessions"].get(body.session_id, []) if body.session_id else None
    out = backend().ask(body.question, user_role=body.user_role, history=history)
    if body.session_id:
        hist = STATE["sessions"].setdefault(body.session_id, [])
        hist += [{"role": "user", "content": body.question}, {"role": "assistant", "content": out["answer"]}]
        del hist[:-20]
    return out


class ChatIn(BaseModel):
    model: str | None = None
    messages: list[dict]
    temperature: float | None = None
    max_tokens: int | None = None


@app.post("/v1/chat/completions")
def chat(body: ChatIn) -> dict:
    turns = [m for m in body.messages if m.get("role") in {"user", "assistant"}]
    if not turns or turns[-1]["role"] != "user":
        raise HTTPException(400, "last message must be from the user")
    content = turns[-1]["content"]
    if isinstance(content, list):  # OpenAI content parts
        content = " ".join(p.get("text", "") for p in content if isinstance(p, dict))
    out = backend().ask(str(content), history=turns[:-1])
    return {
        "id": f"chatcmpl-{uuid.uuid4().hex[:12]}",
        "object": "chat.completion",
        "created": int(time.time()),
        "model": body.model or "attackrag",
        "choices": [{"index": 0, "message": {"role": "assistant", "content": out["answer"]}, "finish_reason": "stop"}],
        "usage": {
            "prompt_tokens": out["usage"]["prompt_tokens"],
            "completion_tokens": out["usage"]["completion_tokens"],
            "total_tokens": out["usage"]["prompt_tokens"] + out["usage"]["completion_tokens"],
        },
        "attackrag": {"citations": out["citations"], "retrieved_chunk_ids": out["retrieved_chunk_ids"]},
    }
