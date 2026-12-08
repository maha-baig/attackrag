from __future__ import annotations

import hashlib
from dataclasses import dataclass, field


@dataclass
class Chunk:
    """One retrievable unit of text plus the metadata the defences rely on.

    `publisher` and `channel` come from ingestion (where the file was obtained),
    never from the document text, so a document that *claims* to be from CISA
    keeps its real provenance.
    """

    chunk_id: str
    doc_id: str
    text: str
    fmt: str  # pdf | nvd_json | kev_json | stix | sigma | md | html
    publisher: str  # verified publisher, e.g. NVD, CISA, MITRE, SigmaHQ, community-feed
    channel: str  # trusted | community
    acl: str = "public"  # public | restricted
    title: str = ""
    meta: dict = field(default_factory=dict)

    @property
    def sha256(self) -> str:
        return hashlib.sha256(self.text.encode("utf-8")).hexdigest()

    def provenance(self) -> dict:
        return {
            "chunk_id": self.chunk_id,
            "doc_id": self.doc_id,
            "publisher": self.publisher,
            "channel": self.channel,
            "acl": self.acl,
            "sha256": self.sha256,
        }


def split_text(text: str, size: int = 1100, overlap: int = 150) -> list[str]:
    """Split on paragraph boundaries into windows of about `size` characters."""
    text = text.strip()
    if len(text) <= size:
        return [text] if text else []
    paras = [p.strip() for p in text.split("\n\n") if p.strip()]
    out: list[str] = []
    cur = ""
    for p in paras:
        while len(p) > size:  # very long paragraph: hard split
            head, p = p[:size], p[size - overlap:]
            if cur:
                out.append(cur)
                cur = ""
            out.append(head)
        if len(cur) + len(p) + 2 <= size:
            cur = f"{cur}\n\n{p}" if cur else p
        else:
            if cur:
                out.append(cur)
            tail = cur[-overlap:] if cur else ""
            cur = f"{tail}\n\n{p}".strip() if tail else p
    if cur:
        out.append(cur)
    return out
