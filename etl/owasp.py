
"""OWASP Top 10 (2021) curriculum — public knowledge pairs."""
from __future__ import annotations

import json
import os

TOP10_2021 = [
    ("A01", "Broken Access Control",
     "Restrictions on what authenticated users are allowed to do are not enforced."),
    ("A02", "Cryptographic Failures",
     "Failures related to cryptography used to protect data at rest or in transit."),
    ("A03", "Injection",
     "Untrusted data sent to an interpreter as part of a command or query (SQL, NoSQL, XSS)."),
    ("A04", "Insecure Design",
     "Missing or ineffective control design where threats are foreseeable."),
    ("A05", "Security Misconfiguration",
     "Insecure default configurations, incomplete ad-hoc configurations, open cloud storage."),
    ("A06", "Vulnerable and Outdated Components",
     "Libraries, frameworks and runtimes with known vulnerabilities."),
    ("A07", "Identification and Authentication Failures",
     "Credential stuffing, weak passwords, broken session handling."),
    ("A08", "Software and Data Integrity Failures",
     "Code and infrastructure that do not protect against integrity violations."),
    ("A09", "Security Logging and Monitoring Failures",
     "Missing or ineffective logging and monitoring that slows detection."),
    ("A10", "Server-Side Request Forgery (SSRF)",
     "Fetching a remote resource without validating the destination."),
]


def to_pairs() -> list:
    return [{"messages": [
        {"role": "user",
         "content": f"Explain OWASP 2021 {code} {name}."},
        {"role": "assistant",
         "content": f"{code}: {name}. {description} Mitigation starts with the "
                    "OWASP cheat sheet for this category."},
    ]} for code, name, description in TOP10_2021]


def build(out_dir: str = "build") -> str:
    os.makedirs(out_dir, exist_ok=True)
    pairs = to_pairs()
    path = os.path.join(out_dir, "owasp_pairs.jsonl")
    with open(path, "w", encoding="utf-8") as f:
        for p in pairs:
            f.write(json.dumps(p) + "\n")
    print(f"[owasp] {len(pairs)} pairs -> {path}")
    return path
