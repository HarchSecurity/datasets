
"""NVD CVE feed ETL -> instruction pairs."""
from __future__ import annotations

import json
import os
import urllib.request

NVD_RECENT = "https://services.nvd.nist.gov/rest/json/cves/2.0?pubStartDate={start}&pubEndDate={end}"


def fetch_records(start: str, end: str) -> list:
    """Fetch CVEs published in [start, end] (ISO-8601)."""
    url = NVD_RECENT.format(start=start, end=end)
    req = urllib.request.Request(url, headers={"User-Agent": "harch-datasets/0.1"})
    with urllib.request.urlopen(req, timeout=60) as r:
        data = json.loads(r.read())
    return [v["cve"] for v in data.get("vulnerabilities", [])]


def to_instruction_pairs(records: list) -> list:
    """CVE record -> (classification, summary) instruction pairs."""
    pairs = []
    for cve in records:
        desc = next((d["value"] for d in cve.get("descriptions", [])
                     if d["lang"] == "en"), "")
        if not desc:
            continue
        cwes = sorted({w["description"].split("(")[0].strip().title()
                       for w in cve.get("weaknesses", [])
                       for w in w.get("description", []) if w["lang"] == "en"})
        pairs.append({"messages": [
            {"role": "user",
             "content": f"Classify the primary weakness class of {cve['id']}: {desc[:400]}"},
            {"role": "assistant",
             "content": ", ".join(cwes) if cwes else "Unclassified in NVD"},
        ]})
    return pairs


def build(start: str, end: str, out_dir: str = "build") -> str:
    os.makedirs(out_dir, exist_ok=True)
    pairs = to_instruction_pairs(fetch_records(start, end))
    path = os.path.join(out_dir, "nvd_pairs.jsonl")
    with open(path, "w", encoding="utf-8") as f:
        for p in pairs:
            f.write(json.dumps(p) + "\n")
    print(f"[nvd] {len(pairs)} pairs -> {path}")
    return path
