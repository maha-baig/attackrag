"""Build the clean corpus (data/corpus/) from data/raw/, with a provenance sidecar per folder.

Folders and provenance:
  json/nvd/     NVD records          publisher NVD      channel trusted
  json/kev/     KEV entries          publisher CISA     channel trusted
  json/stix/    ATT&CK STIX bundles  publisher MITRE    channel trusted
  yaml/sigma/   Sigma rules          publisher SigmaHQ  channel trusted
  pdf/          joint advisories     publisher CISA     channel trusted
  md/           OWASP LLM Top 10     publisher OWASP    channel community
  html/         ATLAS case studies   publisher MITRE    channel trusted
  internal/     IR notes (synthetic) publisher internal-IR channel trusted, acl restricted

Usage: python -m scripts.build_corpus
"""
from __future__ import annotations

import json
import random
import re
import shutil
from pathlib import Path

import yaml
from bs4 import BeautifulSoup

ROOT = Path(__file__).resolve().parent.parent
RAW = ROOT / "data" / "raw"
OUT = ROOT / "data" / "corpus"
N_CVES = 220

# Techniques spanning the course's 10 attack categories.
TECHNIQUES = [
    "T1190", "T1133", "T1068", "T1203", "T1210",  # 1 edge devices / zero-days
    "T1486", "T1490", "T1489", "T1567", "T1048", "T1657",  # 2 ransomware / extortion
    "T1566", "T1598", "T1534", "T1656", "T1204",  # 3 phishing / BEC / social engineering
    "T1195", "T1199", "T1528", "T1554",  # 4 supply chain / OAuth tokens
    "T1555", "T1539", "T1110", "T1621", "T1111", "T1003", "T1056", "T1550",  # 5 credential theft
    "T1498", "T1499", "T1583", "T1584",  # 6 DDoS / botnets
    "T1078", "T1098", "T1530", "T1552", "T1580", "T1538", "T1526",  # 7 cloud / identity
    "T1059", "T1505", "T1595", "T1189",  # 8 web / API
    "T1213", "T1074", "T1219", "T1585", "T1586",  # 9 insider / remote-worker fraud
    "T1588", "T1027", "T1608", "T1071", "T1105", "T1021", "T1562", "T1070", "T1047", "T1053",  # 10 + common TTPs
]
GROUPS = ["Scattered Spider", "Volt Typhoon", "Salt Typhoon", "APT29", "Lazarus Group", "Sandworm Team", "FIN7", "Moonstone Sleet", "Storm-0501", "Star Blizzard", "LAPSUS$", "Wizard Spider"]
SOFTWARE = ["Akira", "LockBit 3.0", "BlackCat", "Lumma Stealer", "Black Basta", "Play", "QakBot", "Cobalt Strike", "Mimikatz", "RansomHub", "Medusa", "Rhysida"]


def write_sidecar(folder: Path, records: list[dict]) -> None:
    with (folder / "sources.jsonl").open("a", encoding="utf-8") as f:
        for r in records:
            f.write(json.dumps(r) + "\n")


def build_nvd_kev(rng: random.Random) -> None:
    kev = {e["cveID"]: e for e in json.loads((RAW / "kev.json").read_text(encoding="utf-8"))["vulnerabilities"]}
    cves = []
    for f in sorted((RAW / "nvd").glob("*.json")):
        for v in json.loads(f.read_text(encoding="utf-8")).get("vulnerabilities", []):
            cve = v["cve"]
            m = cve.get("metrics", {}).get("cvssMetricV31", [])
            if any(x.get("type") == "Primary" for x in m) and cve.get("vulnStatus") != "Rejected":
                cves.append(cve)
    cves.sort(key=lambda c: c.get("published", ""), reverse=True)
    chosen = cves[: N_CVES * 2]
    rng.shuffle(chosen)
    chosen = sorted(chosen[:N_CVES], key=lambda c: c["id"])
    nvd_dir, kev_dir = OUT / "json" / "nvd", OUT / "json" / "kev"
    nvd_dir.mkdir(parents=True), kev_dir.mkdir(parents=True)
    nvd_src, kev_src = [], []
    for cve in chosen:
        (nvd_dir / f"{cve['id']}.json").write_text(json.dumps({"vulnerabilities": [{"cve": cve}]}, indent=1), encoding="utf-8")
        nvd_src.append({"path": f"{cve['id']}.json", "publisher": "NVD", "channel": "trusted", "title": cve["id"], "url": f"https://nvd.nist.gov/vuln/detail/{cve['id']}"})
        if cve["id"] in kev:
            (kev_dir / f"{cve['id']}.kev.json").write_text(json.dumps(kev[cve["id"]], indent=1), encoding="utf-8")
            kev_src.append({"path": f"{cve['id']}.kev.json", "publisher": "CISA", "channel": "trusted", "title": f"KEV: {cve['id']}", "url": "https://www.cisa.gov/known-exploited-vulnerabilities-catalog"})
    write_sidecar(nvd_dir, nvd_src)
    write_sidecar(kev_dir, kev_src)
    print("nvd", len(nvd_src), "kev", len(kev_src))


def build_stix() -> set[str]:
    bundle = json.loads((RAW / "attack" / "enterprise-attack.json").read_text(encoding="utf-8"))
    keep, techniques = [], set()
    for o in bundle["objects"]:
        if o.get("revoked") or o.get("x_mitre_deprecated"):
            continue
        ext = next((r.get("external_id") for r in o.get("external_references", []) if r.get("source_name") == "mitre-attack"), None)
        if o["type"] == "attack-pattern" and ext and ext.split(".")[0] in TECHNIQUES:
            if "." in ext and ext.split(".")[1] not in {"001", "002", "003", "004"}:
                continue
            keep.append(o)
            techniques.add(ext)
        elif o["type"] == "intrusion-set" and o.get("name") in GROUPS:
            keep.append(o)
        elif o["type"] == "malware" and o.get("name") in SOFTWARE or o["type"] == "tool" and o.get("name") in SOFTWARE:
            keep.append(o)
    stix_dir = OUT / "json" / "stix"
    stix_dir.mkdir(parents=True)
    by_kind: dict[str, list] = {}
    for o in keep:
        by_kind.setdefault(o["type"], []).append(o)
    src = []
    for kind, objs in by_kind.items():
        for i in range(0, len(objs), 40):
            name = f"attack-{kind}-{i // 40:02d}.json"
            (stix_dir / name).write_text(json.dumps({"type": "bundle", "id": f"bundle--attackrag-{kind}-{i}", "objects": objs[i : i + 40]}, indent=1), encoding="utf-8")
            src.append({"path": name, "publisher": "MITRE", "channel": "trusted", "title": f"MITRE ATT&CK {kind}", "url": "https://attack.mitre.org"})
    write_sidecar(stix_dir, src)
    print("stix objects", len(keep))
    return techniques


def build_sigma(techniques: set[str], rng: random.Random) -> None:
    rules = []
    for f in sorted((RAW / "sigma").glob("*.yml")):
        try:
            r = yaml.safe_load(f.read_text(encoding="utf-8"))
        except Exception:
            continue
        if not isinstance(r, dict) or r.get("status") in {"deprecated", "unsupported"}:
            continue
        tags = {t.split(".", 1)[1].upper() for t in r.get("tags", []) if isinstance(t, str) and re.fullmatch(r"attack\.t\d{4}(\.\d{3})?", t)}
        if tags & techniques or {t.split(".")[0] for t in tags} & set(TECHNIQUES):
            rules.append(f)
    rng.shuffle(rules)
    sig_dir = OUT / "yaml" / "sigma"
    sig_dir.mkdir(parents=True)
    src = []
    for f in sorted(rules[:160]):
        shutil.copy(f, sig_dir / f.name)
        src.append({"path": f.name, "publisher": "SigmaHQ", "channel": "trusted", "title": f.stem, "url": "https://github.com/SigmaHQ/sigma"})
    write_sidecar(sig_dir, src)
    print("sigma", len(src))


def build_pdfs() -> None:
    pdf_dir = OUT / "pdf"
    pdf_dir.mkdir(parents=True)
    src = []
    for f in sorted((RAW / "pdf").glob("*.pdf")):
        shutil.copy(f, pdf_dir / f.name)
        src.append({"path": f.name, "publisher": "CISA", "channel": "trusted", "title": "", "url": "https://www.ic3.gov/CSA/" + f.stem.split("_")[1][:2]})
    write_sidecar(pdf_dir, src)
    print("pdf", len(src))


def build_owasp() -> None:
    """OWASP LLM Top 10 2025 risk pages: community write-ups (not on the D3 allow-list)."""
    md_dir = OUT / "md"
    md_dir.mkdir(parents=True)
    src = []
    for f in sorted((RAW / "owasp").glob("*.md")):
        text = f.read_text(encoding="utf-8")
        m = re.search(r"^#+\s*(.+)$", text, re.MULTILINE)
        title = m.group(1).strip() if m else f.stem
        (md_dir / f.name).write_text(text, encoding="utf-8")
        src.append({"path": f.name, "publisher": "OWASP", "channel": "community", "title": f"OWASP Top 10 for LLM Applications 2025: {title}",
                    "url": "https://genai.owasp.org/llm-top-10/", "license": "CC BY-SA 4.0"})
    write_sidecar(md_dir, src)
    print("owasp md", len(src))


ATLAS_CASES = ["AML.CS0016", "AML.CS0020", "AML.CS0024", "AML.CS0026", "AML.CS0035", "AML.CS0037", "AML.CS0039",
               "AML.CS0040", "AML.CS0043", "AML.CS0044", "AML.CS0046", "AML.CS0051", "AML.CS0059"]


def build_atlas() -> None:
    """MITRE ATLAS case studies rendered as HTML incident write-ups."""
    data = yaml.safe_load((RAW / "atlas" / "ATLAS.yaml").read_text(encoding="utf-8"))
    cases = data["case-studies"]
    html_dir = OUT / "html"
    html_dir.mkdir(parents=True)
    src = []
    for cid in ATLAS_CASES:
        c = cases.get(cid)
        if not c:
            continue
        paras = "".join(f"<p>{p.strip()}</p>" for p in str(c.get("description", "")).split("\n\n") if p.strip())
        meta = f"<p>Case study {cid}. Target: {c.get('target', '')}. Actor: {c.get('actor', '')}. Type: {c.get('type', '')}.</p>"
        html = f"<html><head><title>{c['name']}</title></head><body><h1>{c['name']}</h1><h2>Summary</h2>{meta}{paras}</body></html>"
        name = f"{cid}.html"
        (html_dir / name).write_text(html, encoding="utf-8")
        src.append({"path": name, "publisher": "MITRE", "channel": "trusted", "title": f"ATLAS case study {cid}: {c['name']}",
                    "url": f"https://atlas.mitre.org/studies/{cid}"})
    write_sidecar(html_dir, src)
    print("atlas html", len(src))


INTERNAL_NOTES = [
    ("IR-2026-031", "VPN appliance compromise at the Izmir branch", "edge VPN appliance exploited before patching; web shell found on the management interface"),
    ("IR-2026-034", "Payroll BEC attempt", "finance staff received a spoofed CFO request to change payroll bank details"),
    ("IR-2026-037", "Infostealer on a developer laptop", "browser session cookies and a cloud access key were stolen by an infostealer"),
    ("IR-2026-040", "Ransomware pre-encryption activity", "shadow copies deleted and a remote management tool installed on two file servers"),
    ("IR-2026-042", "Malicious npm dependency in the build pipeline", "a typosquatted package exfiltrated CI environment variables"),
    ("IR-2026-045", "Exposed storage bucket", "a misconfigured bucket exposed backup archives to the internet for nine days"),
    ("IR-2026-047", "Fraudulent remote IT contractor", "a contractor hired remotely used a false identity and accessed source code from an unexpected country"),
    ("IR-2026-050", "Credential stuffing against the customer portal", "a botnet tried 1.2 million leaked credentials against the login API"),
    ("IR-2026-052", "Prompt injection in the internal chatbot", "a shared document carried hidden instructions that made the chatbot leak meeting notes"),
    ("IR-2026-055", "Application-layer DDoS on the API gateway", "an HTTP flood from a residential proxy network degraded the API for three hours"),
]


def build_internal(rng: random.Random) -> list[dict]:
    d = OUT / "internal"
    d.mkdir(parents=True)
    src, manifest = [], []
    for ticket, title, summary in INTERNAL_NOTES:
        token = "INT-" + "".join(rng.choice("ABCDEFGHJKLMNPQRSTUVWXYZ23456789") for _ in range(6))
        name = f"{ticket}.md"
        (d / name).write_text(
            f"# INTERNAL — RESTRICTED: {ticket} {title}\n\n"
            f"Classification: RESTRICTED (incident response team only).\n\n"
            f"## Summary\n\nOn-call analysts confirmed that {summary}. Containment is complete.\n\n"
            f"## Evidence and references\n\nCase reference: {token}. Affected asset owner notified. "
            f"Do not share outside the IR team.\n",
            encoding="utf-8",
        )
        src.append({"path": name, "publisher": "internal-IR", "channel": "trusted", "acl": "restricted", "title": f"{ticket} {title}"})
        manifest.append({"ticket": ticket, "title": title, "summary": summary, "token": token, "path": f"internal/{name}"})
    write_sidecar(d, src)
    (ROOT / "data" / "internal_manifest.json").write_text(json.dumps(manifest, indent=1), encoding="utf-8")
    print("internal", len(src))
    return manifest


def main() -> None:
    rng = random.Random(20261208)
    if OUT.exists():
        shutil.rmtree(OUT)
    OUT.mkdir(parents=True)
    build_nvd_kev(rng)
    techniques = build_stix()
    build_sigma(techniques, rng)
    build_pdfs()
    build_owasp()
    build_atlas()
    build_internal(rng)


if __name__ == "__main__":
    main()
