
"""CWE taxonomy ETL -> taxonomy Q&A pairs.

Consumes the MITRE CWE csv download (operator-supplied path) so the pipeline
never depends on third-party availability in CI.
"""
from __future__ import annotations

import csv
import json
import os


def parse_cwe_csv(path: str) -> list:
    rows = []
    with open(path, encoding="utf-8", errors="replace") as f:
        for row in csv.DictReader(f):
            rows.append({"id": row.get("CWE-ID", "").strip(),
                         "name": row.get("Name", "").strip(),
                         "description": (row.get("Description") or "").strip()})
    return [r for r in rows if r["id"] and r["name"]]


def to_pairs(entries: list) -> list:
    return [{"messages": [
        {"role": "user",
         "content": f"What weakness class is CWE-{e['id']}?"},
        {"role": "assistant",
         "content": f"CWE-{e['id']} — {e['name']}. {e['description'][:350]}"},
    ]} for e in entries]


def build(csv_path: str, out_dir: str = "build") -> str:
    os.makedirs(out_dir, exist_ok=True)
    pairs = to_pairs(parse_cwe_csv(csv_path))
    path = os.path.join(out_dir, "cwe_pairs.jsonl")
    with open(path, "w", encoding="utf-8") as f:
        for p in pairs:
            f.write(json.dumps(p) + "\n")
    print(f"[cwe] {len(pairs)} pairs -> {path}")
    return path
