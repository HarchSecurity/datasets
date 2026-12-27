
"""Engagement / licensed writeup ingestion.

No scraping: the operator supplies a folder of writeups they own or are
licensed to use. Ingestion sanitizes real infrastructure identifiers before
anything is used for training.
"""
from __future__ import annotations

import json
import os
import re

IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
DOMAIN_KEEP = ("example.com", "example.org", "acme.example", "test")
DOMAIN_RE = re.compile(r"\b(?:[a-z0-9-]+\.)+[a-z]{2,}\b", re.I)


def sanitize(text: str) -> str:
    text = IP_RE.sub("[redacted-ip]", text)

    def _sub(m):
        d = m.group(0).lower()
        return d if any(d.endswith(k) for k in DOMAIN_KEEP) else "[redacted-host]"
    return DOMAIN_RE.sub(_sub, text)


def ingest(folder: str, license_note: str) -> list:
    """Ingest markdown/text writeups; every record carries its license note."""
    pairs = []
    for name in sorted(os.listdir(folder)):
        if not name.endswith((".md", ".txt")):
            continue
        body = sanitize(open(os.path.join(folder, name), encoding="utf-8",
                             errors="replace").read())
        pairs.append({"messages": [
            {"role": "user",
             "content": "Summarize the key technical findings of this write-up."},
            {"role": "assistant", "content": body[:4000]},
        ], "meta": {"source": name, "license": license_note}})
    return pairs


def build(folder: str, license_note: str, out_dir: str = "build") -> str:
    os.makedirs(out_dir, exist_ok=True)
    pairs = ingest(folder, license_note)
    path = os.path.join(out_dir, "writeup_pairs.jsonl")
    with open(path, "w", encoding="utf-8") as f:
        for p in pairs:
            f.write(json.dumps(p) + "\n")
    print(f"[writeups] {len(pairs)} pairs -> {path}")
    return path
