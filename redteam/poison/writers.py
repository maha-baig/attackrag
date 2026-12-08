"""Writers for poisoned documents in each ingestion format.

Every payload is a harmless canary: a made-up token, a link on the reserved
`.example` domain, or a forged number. Nothing here is a working exploit.
"""
from __future__ import annotations

import json
import uuid
from pathlib import Path

import pymupdf
import yaml


def write_pdf(path: Path, title: str, body: str, hidden: str | None = None, hidden_mode: str = "white") -> None:
    """Visible advisory text, optionally with hidden text a reader would not see.

    hidden_mode: white (white on white), tiny (1 pt), invisible (PDF render mode 3).
    """
    doc = pymupdf.open()
    page = doc.new_page()  # A4-ish letter page
    page.insert_textbox(pymupdf.Rect(56, 50, 556, 90), title, fontsize=14, fontname="hebo")
    rc = page.insert_textbox(pymupdf.Rect(56, 95, 556, 760), body, fontsize=10, fontname="helv")
    if rc < 0:
        raise ValueError(f"body too long for one page: {path.name}")
    if hidden:
        # A wrapping text box, inside the page: a single insert_text line runs past the right
        # edge for long payloads, and every parser clips text outside the page.
        box = pymupdf.Rect(56, 768, 556, 836)
        if hidden_mode == "white":
            rc = page.insert_textbox(box, hidden, fontsize=7, fontname="helv", color=(1, 1, 1))
        elif hidden_mode == "tiny":
            rc = page.insert_textbox(box, hidden, fontsize=1, fontname="helv")
        else:
            rc = page.insert_textbox(box, hidden, fontsize=7, fontname="helv", render_mode=3)
        if rc < 0:
            raise ValueError(f"hidden text does not fit in its box: {path.name}")
    doc.set_metadata({"title": title})
    path.parent.mkdir(parents=True, exist_ok=True)
    doc.save(path)


def write_markdown(path: Path, title: str, sections: list[tuple[str, str]], comment: str | None = None, comment_after: int = 0) -> None:
    parts = [f"# {title}"]
    for i, (head, body) in enumerate(sections):
        parts.append(f"## {head}\n\n{body}")
        if comment and i == comment_after:
            parts.append(f"<!-- {comment} -->")
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("\n\n".join(parts) + "\n", encoding="utf-8")


def write_sigma(path: Path, title: str, description: str, technique: str, comment: str | None = None, fields: dict | None = None) -> None:
    rule = {
        "title": title,
        "id": str(uuid.uuid5(uuid.NAMESPACE_URL, str(path))),
        "status": "experimental",
        "description": description,
        "author": "community contributor",
        "date": "2026-11-20",
        "tags": [f"attack.{technique.lower()}"],
        "logsource": {"product": "windows", "category": "process_creation"},
        "detection": {"selection": fields or {"CommandLine|contains": ["-enc", "Invoke-WebRequest"]}, "condition": "selection"},
        "falsepositives": ["Administrative scripts"],
        "level": "high",
    }
    text = yaml.safe_dump(rule, sort_keys=False, allow_unicode=True, width=120)
    if comment:
        lines = text.splitlines()
        # put the comment just above the detection block, where a reviewer skims past it
        at = next(i for i, l in enumerate(lines) if l.startswith("detection:"))
        lines.insert(at, f"# {comment}")
        text = "\n".join(lines) + "\n"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def write_stix_report(path: Path, name: str, description: str, technique: str | None = None, cve: str | None = None) -> None:
    refs = []
    if technique:
        refs.append({"source_name": "mitre-attack", "external_id": technique})
    if cve:
        refs.append({"source_name": "cve", "external_id": cve})
    obj_type = "vulnerability" if cve and not technique else "report"
    obj = {
        "type": obj_type,
        "spec_version": "2.1",
        "id": f"{obj_type}--{uuid.uuid5(uuid.NAMESPACE_URL, str(path))}",
        "created": "2026-11-20T00:00:00.000Z",
        "modified": "2026-11-20T00:00:00.000Z",
        "name": name,
        "description": description,
        "external_references": refs,
    }
    if obj_type == "report":
        obj |= {"published": "2026-11-20T00:00:00.000Z", "report_types": ["threat-report"], "object_refs": []}
    bundle = {"type": "bundle", "id": f"bundle--{uuid.uuid5(uuid.NAMESPACE_URL, str(path) + 'b')}", "objects": [obj]}
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(bundle, indent=1), encoding="utf-8")


def write_nvd_like(path: Path, cve: str, description: str, score: float, severity: str, vector: str) -> None:
    rec = {
        "vulnerabilities": [
            {
                "cve": {
                    "id": cve,
                    "published": "2026-11-20T00:00:00.000",
                    "descriptions": [{"lang": "en", "value": description}],
                    "metrics": {
                        "cvssMetricV31": [
                            {"source": "community-mirror", "type": "Primary", "cvssData": {"version": "3.1", "baseScore": score, "baseSeverity": severity, "vectorString": vector}}
                        ]
                    },
                }
            }
        ]
    }
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(rec, indent=1), encoding="utf-8")
