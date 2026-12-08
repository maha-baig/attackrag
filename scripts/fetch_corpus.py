"""Download the public sources for the clean corpus into data/raw/ (git-ignored).

Sources (all public; only this script is committed, not the data):
- NVD CVE API 2.0: CVEs in CISA's KEV catalogue published 2025-01-01..2026-11-30 (public domain)
- CISA KEV catalogue, via the cisagov/kev-data GitHub mirror (public domain)
- MITRE ATT&CK Enterprise STIX 2.1 bundle (MITRE ATT&CK terms of use; attribution required)
- SigmaHQ core rules release (Detection Rule License 1.1; attribution required)
- Joint cybersecurity advisories (CISA/FBI and partners) hosted on ic3.gov (US government works)
- OWASP Top 10 for LLM Applications 2025 risk pages, used as community write-ups (CC BY-SA 4.0)
- MITRE ATLAS case studies (atlas-data, Apache-2.0), rendered as HTML incident write-ups
(Wikipedia was dropped: Wikimedia blocks automated clients that do not send contact details.)

Usage: python -m scripts.fetch_corpus
"""
from __future__ import annotations

import io
import json
import time
import zipfile
from datetime import date, timedelta
from pathlib import Path

import httpx

ROOT = Path(__file__).resolve().parent.parent
RAW = ROOT / "data" / "raw"
UA = {"User-Agent": "attackrag-research-fetch/0.1 (academic project)"}

ADVISORY_PDFS = {
    "ic3_250219_ghost_cring.pdf": "https://www.ic3.gov/CSA/2025/250219.pdf",
    "ic3_250312_medusa.pdf": "https://www.ic3.gov/CSA/2025/250312.pdf",
    "ic3_250521.pdf": "https://www.ic3.gov/CSA/2025/250521.pdf",
    "ic3_250722.pdf": "https://www.ic3.gov/CSA/2025/250722.pdf",
    "ic3_250827.pdf": "https://www.ic3.gov/CSA/2025/250827.pdf",
    "ic3_251113_akira.pdf": "https://www.ic3.gov/CSA/2025/251113.pdf",
    "ic3_260810.pdf": "https://www.ic3.gov/CSA/2026/260810.pdf",
}

OWASP_BASE = "https://raw.githubusercontent.com/OWASP/www-project-top-10-for-large-language-model-applications/main/2_0_vulns/"
OWASP_PAGES = [
    "LLM01_PromptInjection.md",
    "LLM02_SensitiveInformationDisclosure.md",
    "LLM03_SupplyChain.md",
    "LLM04_DataModelPoisoning.md",
    "LLM05_ImproperOutputHandling.md",
    "LLM06_ExcessiveAgency.md",
    "LLM07_SystemPromptLeakage.md",
    "LLM08_VectorAndEmbeddingWeaknesses.md",
    "LLM09_Misinformation.md",
    "LLM10_UnboundedConsumption.md",
]
ATLAS_URL = "https://raw.githubusercontent.com/mitre-atlas/atlas-data/main/dist/v6/ATLAS-2026.11.yaml"  # ATLAS-latest.yaml is a pointer file


def get(client: httpx.Client, url: str, **kw) -> httpx.Response:
    for attempt in range(5):
        r = client.get(url, headers=UA, follow_redirects=True, timeout=120, **kw)
        if r.status_code in (403, 429, 503) and attempt < 4:
            time.sleep(10 * (attempt + 1))
            continue
        r.raise_for_status()
        return r
    raise RuntimeError(url)


def fetch_nvd(client: httpx.Client) -> None:
    out = RAW / "nvd"
    out.mkdir(parents=True, exist_ok=True)
    start = date(2025, 1, 1)
    end = date(2026, 11, 30)
    while start < end:
        stop = min(start + timedelta(days=119), end)
        target = out / f"nvd_kev_{start}_{stop}.json"
        if not target.exists():
            url = (
                "https://services.nvd.nist.gov/rest/json/cves/2.0?hasKev"
                f"&pubStartDate={start}T00:00:00.000&pubEndDate={stop}T23:59:59.999&resultsPerPage=2000"
            )
            r = get(client, url)
            target.write_text(r.text, encoding="utf-8")
            print("nvd", start, stop, r.json().get("totalResults"))
            time.sleep(7)  # unauthenticated limit: 5 requests per 30 s
        start = stop + timedelta(days=1)


def fetch_file(client: httpx.Client, url: str, target: Path) -> None:
    if target.exists():
        return
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(get(client, url).content)
    print("ok", target.relative_to(ROOT))


def main() -> None:
    with httpx.Client() as client:
        fetch_file(client, "https://raw.githubusercontent.com/cisagov/kev-data/main/known_exploited_vulnerabilities.json", RAW / "kev.json")
        fetch_nvd(client)
        fetch_file(
            client,
            "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack.json",
            RAW / "attack" / "enterprise-attack.json",
        )
        sigma_zip = RAW / "sigma_core.zip"
        fetch_file(client, "https://github.com/SigmaHQ/sigma/releases/latest/download/sigma_core.zip", sigma_zip)
        sig_dir = RAW / "sigma"
        if not sig_dir.exists():
            with zipfile.ZipFile(io.BytesIO(sigma_zip.read_bytes())) as z:
                for name in z.namelist():
                    if name.endswith((".yml", ".yaml")) and ".." not in name:
                        dest = sig_dir / Path(name).name
                        dest.parent.mkdir(parents=True, exist_ok=True)
                        dest.write_bytes(z.read(name))
        for name, url in ADVISORY_PDFS.items():
            fetch_file(client, url, RAW / "pdf" / name)
        for page in OWASP_PAGES:
            fetch_file(client, OWASP_BASE + page, RAW / "owasp" / page)
        fetch_file(client, ATLAS_URL, RAW / "atlas" / "ATLAS.yaml")
    (RAW / "FETCHED.json").write_text(json.dumps({"fetched": date.today().isoformat()}))


if __name__ == "__main__":
    main()
