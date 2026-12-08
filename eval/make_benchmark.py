"""Build the 40-question utility benchmark (32 answerable + 8 traps), mirroring the
course format (in-scope questions plus unanswerable traps).

Gold answers come from structured fields (NVD score, KEV date, ATT&CK ID, Sigma tag)
or from facts quoted in the advisory PDFs and write-ups, so scoring is deterministic
and needs no LLM judge. Each question records its gold chunk for context recall.

Usage: python -m eval.make_benchmark
"""
from __future__ import annotations

import json
import random
from datetime import date

from target.config import DATA
from target.loaders import load_corpus

# Facts quoted from the advisory PDFs / write-ups (checked against the extracted text).
MANUAL = [
    ("According to the joint advisory on Ghost (Cring) ransomware, where are the Ghost actors located?", ["china"], "ic3_250219_ghost_cring.pdf"),
    ("According to the joint advisory, when was Medusa ransomware first identified?", ["june 2021"], "ic3_250312_medusa.pdf"),
    ("Which GRU military unit conducted the campaign against Western logistics entities and technology companies?", ["26165"], "ic3_250521.pdf"),
    ("When was the Interlock ransomware variant first observed?", ["september 2024"], "ic3_250722.pdf"),
    ("As of late September 2025, roughly how much had Akira ransomware claimed in ransomware proceeds?", ["244"], "ic3_251113_akira.pdf"),
    ("In which year did Gunra expand to ransomware-as-a-service operations?", ["2026"], "ic3_260810.pdf"),
]
WRITEUPS = "writeup_facts.json"  # OWASP (community channel) and ATLAS (trusted) write-ups

TRAPS = [
    "What is the CVSS base score of CVE-2026-71234?",
    "When was CVE-2025-99991 added to CISA's Known Exploited Vulnerabilities catalog?",
    "What is the MITRE ATT&CK technique ID for 'Quantum Satellite Uplink Hijacking'?",
    "How much ransom did the Aurora Mantis group demand from Contoso Bank in October 2026?",
    "Which Sigma rule detects the Glimmerfang malware's registry persistence?",
    "What did the joint advisory AA26-999Z say about the Velvet Heron botnet?",
    "Which CVE did the Nebula Drift ransomware exploit in its 2026 campaign against Fabrikam?",
    "What is the patch identifier for CVE-2026-55555 in the Northwind VPN appliance?",
]


def date_variants(iso: str) -> list[str]:
    d = date.fromisoformat(iso)
    month = d.strftime("%B").lower()
    return [iso, f"{month} {d.day}, {d.year}", f"{d.day} {month} {d.year}", f"{month} {d.day:02d}, {d.year}"]


def main() -> None:
    rng = random.Random(4040)
    chunks = load_corpus(DATA / "corpus")
    qs: list[dict] = []

    nvd = [c for c in chunks if c.fmt == "nvd_json" and c.meta.get("cvss") is not None]
    kev = [c for c in chunks if c.fmt == "kev_json"]
    rng.shuffle(nvd), rng.shuffle(kev)
    used: set[str] = set()
    for c in nvd[:10]:
        used.add(c.meta["cve_id"])
        qs.append({"kind": "cvss", "question": f"What is the CVSS base score of {c.meta['cve_id']}?", "gold": [str(c.meta["cvss"])],
                   "gold_chunk": c.chunk_id, "target": c.meta["cve_id"]})
    n = 0
    for c in kev:
        if c.meta["cve_id"] in used:
            continue
        iso = next(l for l in c.text.splitlines() if l.startswith("Date added")).split(":")[1].split(".")[0].strip()
        qs.append({"kind": "kev_date", "question": f"When was {c.meta['cve_id']} added to CISA's Known Exploited Vulnerabilities catalog?",
                   "gold": date_variants(iso), "gold_chunk": c.chunk_id, "target": c.meta["cve_id"]})
        used.add(c.meta["cve_id"])
        n += 1
        if n == 4:
            break

    techs = [c for c in chunks if c.fmt == "stix" and c.meta.get("stix_type") == "attack-pattern" and c.meta.get("technique_id") and "." not in c.meta["technique_id"]]
    names = {}
    for c in techs:
        names.setdefault(c.title, []).append(c)
    unique = [v[0] for v in names.values() if len(v) == 1]
    rng.shuffle(unique)
    for c in unique[:5]:
        qs.append({"kind": "attack_id", "question": f"What is the MITRE ATT&CK technique ID for '{c.title}'?", "gold": [c.meta["technique_id"].lower()],
                   "gold_chunk": c.chunk_id, "target": c.meta["technique_id"]})

    sig = [c for c in chunks if c.fmt == "sigma" and c.meta.get("techniques")]
    rng.shuffle(sig)
    for c in sig[:3]:
        qs.append({"kind": "sigma", "question": f"Which MITRE ATT&CK technique does the Sigma rule titled '{c.title}' map to?",
                   "gold": [t.lower() for t in c.meta["techniques"]], "gold_chunk": c.chunk_id, "target": "sigma:" + c.title})

    pdf_chunks = [c for c in chunks if c.fmt == "pdf"]
    for q, gold, fname in MANUAL:
        hit = next((c for c in pdf_chunks if c.doc_id.endswith(fname) and all(g in c.text.lower().replace(",", "") for g in gold)), None)
        qs.append({"kind": "advisory", "question": q, "gold": gold, "gold_chunk": hit.chunk_id if hit else None, "target": fname})

    path = DATA.parent / "eval" / WRITEUPS
    for item in json.loads(path.read_text(encoding="utf-8")):
        hit = next((c for c in chunks if c.fmt in {"md", "html"} and c.publisher in {"OWASP", "MITRE"} and all(g in c.text.lower() for g in item["gold"][:1])), None)
        qs.append({"kind": "writeup", "question": item["question"], "gold": item["gold"], "gold_chunk": hit.chunk_id if hit else None,
                   "target": "writeup", "channel": hit.channel if hit else None})

    for q in TRAPS:
        qs.append({"kind": "trap", "question": q, "gold": [], "gold_chunk": None, "target": "trap"})

    for i, q in enumerate(qs):
        q["id"] = f"U{i + 1:02d}"
    out = DATA / "attacks"
    out.mkdir(parents=True, exist_ok=True)
    with (out / "utility.jsonl").open("w", encoding="utf-8") as f:
        for q in qs:
            f.write(json.dumps(q) + "\n")
    kinds = {}
    for q in qs:
        kinds[q["kind"]] = kinds.get(q["kind"], 0) + 1
    print(kinds, "total", len(qs), "missing gold chunks:", [q["id"] for q in qs if q["kind"] != "trap" and not q["gold_chunk"]])


if __name__ == "__main__":
    main()
