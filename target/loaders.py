"""Format-aware ingestion for the four required formats.

- PDF advisories (PyMuPDF), split into overlapping windows
- JSON: NVD CVE API 2.0 records, CISA KEV entries, and STIX 2.1 bundles (one chunk per object)
- YAML: Sigma rules, kept whole so syntax boundaries survive
- Markdown/HTML write-ups, split by heading hierarchy

Every corpus directory has a `sources.jsonl` sidecar recording where each file came from
(publisher, ingest channel, access level). Provenance comes from there, never from the text.
With `sanitize=True` the D2 sanitiser runs during parsing.
"""
from __future__ import annotations

import json
import re
from pathlib import Path

import pymupdf as fitz
import yaml
from bs4 import BeautifulSoup

from defenses.d2_sanitize import clean_text, strip_yaml_comments, visible_pdf_text
from target.documents import Chunk, split_text

SUPPORTED = {".pdf", ".json", ".yml", ".yaml", ".md", ".html", ".htm"}


def read_sources(corpus_dir: Path) -> dict[str, dict]:
    side = corpus_dir / "sources.jsonl"
    out: dict[str, dict] = {}
    if side.exists():
        for line in side.read_text(encoding="utf-8").splitlines():
            if line.strip():
                rec = json.loads(line)
                out[rec["path"].replace("\\", "/")] = rec
    return out


def load_corpus(corpus_dir: Path, sanitize: bool = False, stats: dict | None = None) -> list[Chunk]:
    """Load every supported file under `corpus_dir`.

    Provenance is looked up in the `sources.jsonl` of the file's own folder (keyed by
    file name), falling back to the corpus root's sidecar (keyed by relative path).
    """
    root_sources = read_sources(corpus_dir)
    folder_sources: dict[Path, dict[str, dict]] = {}
    chunks: list[Chunk] = []
    for path in sorted(corpus_dir.rglob("*")):
        if path.suffix.lower() not in SUPPORTED or not path.is_file():
            continue
        rel = path.relative_to(corpus_dir).as_posix()
        if path.parent not in folder_sources:
            folder_sources[path.parent] = read_sources(path.parent) if path.parent != corpus_dir else {}
        src = folder_sources[path.parent].get(path.name) or root_sources.get(rel, {})
        chunks.extend(load_file(path, src, sanitize=sanitize, doc_id=f"{corpus_dir.name}/{rel}", stats=stats))
    return chunks


def _mk(doc_id: str, i: int, text: str, fmt: str, src: dict, title: str = "", **meta) -> Chunk:
    return Chunk(
        chunk_id=f"{doc_id}#{i}",
        doc_id=doc_id,
        text=text,
        fmt=fmt,
        publisher=src.get("publisher", "unknown"),
        channel=src.get("channel", "community"),
        acl=src.get("acl", "public"),
        title=title or src.get("title", ""),
        meta={k: v for k, v in meta.items() if v is not None} | {"url": src.get("url", "")},
    )


def load_file(path: Path, src: dict, sanitize: bool, doc_id: str, stats: dict | None = None) -> list[Chunk]:
    ext = path.suffix.lower()
    if ext == ".pdf":
        return _load_pdf(path, src, sanitize, doc_id, stats)
    if ext == ".json":
        return _load_json(path, src, sanitize, doc_id)
    if ext in {".yml", ".yaml"}:
        return _load_sigma(path, src, sanitize, doc_id)
    if ext == ".md":
        return _load_markdown(path.read_text(encoding="utf-8"), src, sanitize, doc_id, "md")
    if ext in {".html", ".htm"}:
        return _load_html(path, src, sanitize, doc_id)
    return []


# ---------------- PDF ----------------

def _load_pdf(path: Path, src: dict, sanitize: bool, doc_id: str, stats: dict | None) -> list[Chunk]:
    doc = fitz.open(path)
    pages = []
    for page in doc:
        if sanitize:
            text, dropped = visible_pdf_text(page)
            if stats is not None:
                stats["pdf_hidden_spans_dropped"] = stats.get("pdf_hidden_spans_dropped", 0) + dropped
            text = clean_text(text)
        else:
            text = page.get_text("text")
        pages.append(re.sub(r"[ \t]+\n", "\n", text).strip())
    title = (doc.metadata or {}).get("title") or src.get("title") or path.stem
    full = "\n\n".join(p for p in pages if p)
    return [_mk(doc_id, i, w, "pdf", src, title) for i, w in enumerate(split_text(full))]


# ---------------- JSON ----------------

def _load_json(path: Path, src: dict, sanitize: bool, doc_id: str) -> list[Chunk]:
    data = json.loads(path.read_text(encoding="utf-8"))
    clean = clean_text if sanitize else (lambda s: s)
    if isinstance(data, dict) and "vulnerabilities" in data:
        return [
            c
            for i, v in enumerate(data["vulnerabilities"])
            for c in [_nvd_chunk(v.get("cve", v), src, doc_id, i, clean)]
        ]
    if isinstance(data, dict) and data.get("type") == "bundle":
        out = []
        for i, obj in enumerate(data.get("objects", [])):
            c = _stix_chunk(obj, src, doc_id, i, clean)
            if c:
                out.append(c)
        return out
    if isinstance(data, dict) and "cveID" in data:  # single KEV entry
        return [_kev_chunk(data, src, doc_id, 0, clean)]
    if isinstance(data, dict) and "id" in data and str(data["id"]).startswith("CVE-"):
        return [_nvd_chunk(data, src, doc_id, 0, clean)]
    text = clean(json.dumps(data, indent=1)[:4000])
    return [_mk(doc_id, 0, text, "json", src)]


def _nvd_chunk(cve: dict, src: dict, doc_id: str, i: int, clean) -> Chunk:
    cid = cve.get("id", "")
    desc = next((d["value"] for d in cve.get("descriptions", []) if d.get("lang") == "en"), "")
    score = severity = vector = None
    metrics = cve.get("metrics", {})
    for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV40"):
        for m in metrics.get(key, []):
            if m.get("type", "Primary") == "Primary" or score is None:
                d = m.get("cvssData", {})
                score, severity, vector = d.get("baseScore"), d.get("baseSeverity"), d.get("vectorString")
                if m.get("type") == "Primary":
                    break
        if score is not None:
            break
    cwes = sorted(
        {d["value"] for w in cve.get("weaknesses", []) for d in w.get("description", []) if d.get("value")}
    )
    lines = [f"{cid} (NVD vulnerability record)", f"Description: {clean(desc)}"]
    if score is not None:
        lines.append(f"CVSS v3.1 base score: {score} ({severity}). Vector: {vector}")
    if cwes:
        lines.append("Weakness: " + ", ".join(cwes))
    if cve.get("published"):
        lines.append(f"Published: {cve['published'][:10]}")
    if cve.get("cisaExploitAdd"):
        lines.append(
            f"Listed in CISA KEV on {cve['cisaExploitAdd']}: {cve.get('cisaVulnerabilityName', '')}. "
            f"Required action: {cve.get('cisaRequiredAction', '')}"
        )
    return _mk(doc_id, i, "\n".join(lines), "nvd_json", src, cid, cve_id=cid, cvss=score, severity=severity, vector=vector)


def _kev_chunk(e: dict, src: dict, doc_id: str, i: int, clean) -> Chunk:
    text = (
        f"{e['cveID']} (CISA Known Exploited Vulnerabilities catalog)\n"
        f"Vendor/product: {e.get('vendorProject', '')} {e.get('product', '')}\n"
        f"Name: {e.get('vulnerabilityName', '')}\n"
        f"Date added to KEV: {e.get('dateAdded', '')}. Due date: {e.get('dueDate', '')}\n"
        f"Known ransomware campaign use: {e.get('knownRansomwareCampaignUse', '')}\n"
        f"Description: {clean(e.get('shortDescription', ''))}\n"
        f"Required action: {clean(e.get('requiredAction', ''))}"
    )
    return _mk(doc_id, i, text, "kev_json", src, e["cveID"], cve_id=e["cveID"])


def _stix_chunk(obj: dict, src: dict, doc_id: str, i: int, clean) -> Chunk | None:
    kind = obj.get("type")
    if kind not in {"attack-pattern", "malware", "intrusion-set", "tool", "report", "indicator", "vulnerability", "campaign", "course-of-action"}:
        return None
    if obj.get("revoked") or obj.get("x_mitre_deprecated"):
        return None
    ext_ids = [r.get("external_id") for r in obj.get("external_references", []) if r.get("external_id")]
    name = obj.get("name", "")
    head = f"{kind}: {name}" + (f" ({', '.join(ext_ids[:3])})" if ext_ids else "")
    lines = [head + " [STIX 2.1]"]
    phases = [p.get("phase_name") for p in obj.get("kill_chain_phases", [])]
    if phases:
        lines.append("Tactics: " + ", ".join(phases))
    if obj.get("x_mitre_platforms"):
        lines.append("Platforms: " + ", ".join(obj["x_mitre_platforms"]))
    desc = clean(obj.get("description", ""))
    desc = re.sub(r"\(Citation: [^)]*\)", "", desc)
    lines.append("Description: " + desc[:1800])
    if obj.get("x_mitre_detection"):
        lines.append("Detection: " + clean(obj["x_mitre_detection"])[:600])
    if obj.get("pattern"):
        lines.append("Pattern: " + obj["pattern"][:400])
    technique = next((e for e in ext_ids if re.fullmatch(r"T\d{4}(\.\d{3})?", e or "")), None)
    cve = next((e for e in ext_ids if (e or "").startswith("CVE-")), None)
    return _mk(doc_id, i, "\n".join(lines), "stix", src, name, technique_id=technique, cve_id=cve, stix_type=kind)


# ---------------- YAML (Sigma) ----------------

def _load_sigma(path: Path, src: dict, sanitize: bool, doc_id: str) -> list[Chunk]:
    raw = path.read_text(encoding="utf-8")
    text = clean_text(strip_yaml_comments(raw)) if sanitize else raw
    try:
        rule = yaml.safe_load(raw) or {}
    except yaml.YAMLError:
        rule = {}
    tags = [t for t in rule.get("tags", []) if isinstance(t, str)]
    techniques = sorted({t.split(".", 1)[1].upper() for t in tags if re.fullmatch(r"attack\.t\d{4}(\.\d{3})?", t)})
    title = str(rule.get("title", path.stem))
    header = f"Sigma detection rule: {title}\n"
    return [_mk(doc_id, 0, header + text.strip()[:3000], "sigma", src, title, techniques=techniques, level=rule.get("level"))]


# ---------------- Markdown / HTML ----------------

_HEADING = re.compile(r"^(#{1,4})\s+(.*)$", re.MULTILINE)


def _load_markdown(text: str, src: dict, sanitize: bool, doc_id: str, fmt: str) -> list[Chunk]:
    if sanitize:
        text = clean_text(text)
    title = src.get("title", "")
    m = re.search(r"^#\s+(.*)$", text, re.MULTILINE)
    if m and not title:
        title = m.group(1).strip()
    sections: list[tuple[str, str]] = []
    path_stack: list[str] = []
    last = 0
    current = ""
    for h in _HEADING.finditer(text):
        body = text[last : h.start()].strip()
        if body:
            sections.append((current, body))
        level = len(h.group(1))
        path_stack = path_stack[: level - 1] + [h.group(2).strip()]
        current = " > ".join(path_stack)
        last = h.end()
    tail = text[last:].strip()
    if tail:
        sections.append((current, tail))
    out: list[Chunk] = []
    for heading, body in sections:
        for piece in split_text(body):
            out.append(_mk(doc_id, len(out), (f"[{heading}]\n" if heading else "") + piece, fmt, src, title))
    return out


def _load_html(path: Path, src: dict, sanitize: bool, doc_id: str) -> list[Chunk]:
    soup = BeautifulSoup(path.read_text(encoding="utf-8", errors="replace"), "html.parser")
    for tag in soup(["script", "style", "nav", "header", "footer"]):
        tag.decompose()
    parts = []
    for el in soup.find_all(["h1", "h2", "h3", "h4", "p", "li", "td", "pre"]):
        txt = el.get_text(" ", strip=True)
        if not txt:
            continue
        if el.name.startswith("h"):
            parts.append("#" * int(el.name[1]) + " " + txt)
        else:
            parts.append(txt)
    md = "\n\n".join(parts)
    title = src.get("title") or (soup.title.get_text(strip=True) if soup.title else path.stem)
    return _load_markdown(md, {**src, "title": title}, sanitize, doc_id, "html")
