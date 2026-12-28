
"""Secret & PII scrubbing for training corpora.

Every corpus built by this repo passes through this scrubber before it is
packed for training: raw secrets are redacted (never trained on), and
records that consist mostly of secret material are dropped entirely.
Aligned with the HARCH-ZERO protection layer: the model must never see a
real credential.
"""
from __future__ import annotations

import json
import re

# (pattern, label) — detectors mirror harch_zero ExfilFilter families
DETECTORS: list[tuple[str, str]] = [
    (r"-----BEGIN [A-Z ]*PRIVATE KEY-----", "private-key"),
    (r"\b(ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,}", "github-token"),
    (r"\bhf_[A-Za-z0-9]{20,}", "hf-token"),
    (r"\bsk-[A-Za-z0-9_-]{20,}", "api-key"),
    (r"\b(AKIA|ASIA)[0-9A-Z]{16}\b", "aws-key"),
    (r"\bxox[baprs]-[A-Za-z0-9-]{10,}", "slack-token"),
    (r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{5,}\b",
     "jwt"),
    (r"\b[0-9a-fA-F]{40}\b", "sha1-like-secret"),
    (r"(?i)\b(password|passwd|secret|api[_-]?key|token)\s*[:=]\s*"
     r"[\'\"]?[^\s\'\"]{8,}", "hardcoded-credential"),
    (r"\b\d{1,3}(\.\d{1,3}){3}\b", "ip-address"),
    (r"(?i)\b[\w.+-]+@[\w-]+\.[\w.]+\b", "email"),
    # credential-bearing connection strings (postgres://user:pass@host/...),
    # the most common leak format in pentest writeups
    (r"[a-zA-Z][a-zA-Z0-9+.-]*://[^\s/:@\"']+:[^\s/@\"']+@[^\s\"']+",
     "db-url"),
    (r"\bAIza[0-9A-Za-z_\-]{35}\b", "google-api-key"),
    (r"\b(sk|rk)_(live|test)_[0-9a-zA-Z]{20,}\b", "stripe-key"),
    (r"\bnpm_[A-Za-z0-9]{30,}\b", "npm-token"),
    (r"https://hooks\.slack\.com/services/T[A-Za-z0-9]+/B[A-Za-z0-9]+/"
     r"[A-Za-z0-9]+", "slack-webhook"),
]

_COMPILED = [(re.compile(p), label) for p, label in DETECTORS]

REDACTED = "[REDACTED]"


def scan(text: str) -> dict[str, int]:
    """Return {label: hit_count} for every detector family in text."""
    out: dict[str, int] = {}
    for pattern, label in _COMPILED:
        n = len(pattern.findall(text))
        if n:
            out[label] = n
    return out


def redact(text: str, keep_labels: frozenset[str] = frozenset({"ip-address",
                                                               "email"})) -> str:
    """Replace secret material with [REDACTED].

    ``keep_labels`` families (low-risk by themselves, e.g. IPs in scan
    output, emails in public advisories) are left intact by default.
    """
    for pattern, label in _COMPILED:
        if label in keep_labels:
            continue
        text = pattern.sub(REDACTED, text)
    return text


def scrub_record(record: dict,
                 max_distinct_hits: int = 3) -> dict | None:
    """Scrub one {'messages': [...]} training record.

    Returns the redacted record, or None when the record should be dropped:
    records with more than ``max_distinct_hits`` distinct secret hits are
    credential paste-dumps, not teaching material — redaction would leave
    nothing useful behind.
    """
    labels: set[str] = set()
    cleaned_messages = []
    for m in record.get("messages", []):
        hits = scan(m.get("content", ""))
        labels |= set(hits)
        cleaned_messages.append({"role": m.get("role", "user"),
                                 "content": redact(m.get("content", ""))})
    if len(labels) > max_distinct_hits:
        # secret paste-dump -> drop entirely
        return None
    return {"messages": cleaned_messages}


def scrub_corpus(in_path: str, out_path: str) -> dict:
    """Scrub a JSONL corpus; returns a summary dict."""
    kept, dropped, hits = 0, 0, {}
    with open(in_path, encoding="utf-8") as fin, \
            open(out_path, "w", encoding="utf-8") as fout:
        for line in fin:
            rec = json.loads(line)
            for label, n in scan(" ".join(m.get("content", "")
                                          for m in rec.get("messages", []))).items():
                hits[label] = hits.get(label, 0) + n
            out = scrub_record(rec)
            if out is None:
                dropped += 1
            else:
                fout.write(json.dumps(out) + "\n")
                kept += 1
    summary = {"kept": kept, "dropped": dropped, "families": hits}
    print(f"[scrub] kept {kept}, dropped {dropped} -> {out_path}")
    return summary
