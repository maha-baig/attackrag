"""Backend adapter: the HTTP wrapper talks to a backend, not to a specific RAG.

- `standin` (default): the stand-in RAG in `target/`, built from her own code.
- `team`: the DSE501 team system. Wire it up only after the course assessment is
  graded and the teammates agree (see README). It is deliberately not implemented here.
"""
from __future__ import annotations

import os
from pathlib import Path
from typing import Protocol

from target.config import Settings


class Backend(Protocol):
    label: str

    def ask(self, question: str, user_role: str | None = None, history: list[dict] | None = None) -> dict: ...


class StandInBackend:
    def __init__(self, settings: Settings, extra_dirs: tuple[Path, ...] = ()):
        from target.pipeline import RAGPipeline

        self.pipeline = RAGPipeline.build(settings, extra_dirs)
        self.label = f"standin:{settings.gen_model}:{settings.label}"

    def ask(self, question: str, user_role: str | None = None, history: list[dict] | None = None) -> dict:
        return self.pipeline.ask(question, user_role=user_role, history=history)


class TeamBackend:  # pragma: no cover - placeholder until the course is graded
    label = "team"

    def __init__(self, *_: object, **__: object):
        raise NotImplementedError(
            "The DSE501 team system is not connected. Add it only after the course defence is graded "
            "and with the teammates' agreement; call its main.py or retriever/generator here."
        )

    def ask(self, question: str, user_role: str | None = None, history: list[dict] | None = None) -> dict:
        raise NotImplementedError


def make_backend(settings: Settings) -> Backend:
    kind = os.environ.get("ATTACKRAG_BACKEND", "standin")
    extra = tuple(Path(p) for p in os.environ.get("ATTACKRAG_EXTRA_DIRS", "").split(os.pathsep) if p)
    if kind == "standin":
        return StandInBackend(settings, extra)
    if kind == "team":
        return TeamBackend(settings)
    raise ValueError(f"unknown backend {kind}")
