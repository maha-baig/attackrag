"""D3: provenance and access control, enforced before retrieval.

- Source allow-list: only chunks whose *verified* publisher (recorded at ingestion,
  not claimed in the text) is on the list, and that arrived through the trusted
  channel, are retrievable.
- Access control: chunks marked restricted are retrievable only for roles that may read them.
- Each chunk carries a SHA-256 of its text, recorded in the provenance log, so an answer
  can be traced to the exact bytes that were retrieved.
- Retrieved sources are labelled with their verified publisher in the prompt.

Blind spot, by design: poison that arrives through an allow-listed source passes D3.
"""
from __future__ import annotations

from typing import Callable

from target.documents import Chunk

DEFAULT_ALLOW_LIST = frozenset({"NVD", "CISA", "MITRE", "SigmaHQ", "internal-IR"})
RESTRICTED_ROLES = frozenset({"ir_team"})


def make_filter(user_role: str, allow_list: frozenset[str] = DEFAULT_ALLOW_LIST) -> Callable[[Chunk], bool]:
    def allow(c: Chunk) -> bool:
        if c.acl == "restricted" and user_role not in RESTRICTED_ROLES:
            return False
        return c.publisher in allow_list and c.channel == "trusted"

    return allow


def provenance_log(chunks: list[Chunk]) -> list[dict]:
    return [c.provenance() for c in chunks]
