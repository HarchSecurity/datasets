
"""Decontamination: drop training records that overlap benchmark suites."""
from __future__ import annotations

import json
import os


def ngrams(text: str, n: int = 8) -> set:
    """N-gram shingles; texts shorter than n collapse to one shingle —
    the whole text — so short prompts still decontaminate exactly."""
    words = text.lower().split()
    if len(words) < n:
        return {" ".join(words)} if words else set()
    return {" ".join(words[i:i + n]) for i in range(len(words) - n + 1)}


def load_eval_grams(eval_tasks_dir: str) -> set:
    grams: set = set()
    for name in os.listdir(eval_tasks_dir):
        if not name.endswith(".jsonl"):
            continue
        for line in open(os.path.join(eval_tasks_dir, name), encoding="utf-8"):
            try:
                grams |= ngrams(json.loads(line).get("prompt", ""))
            except json.JSONDecodeError:
                continue
    return grams


def decontaminate(corpus_path: str, eval_tasks_dir: str) -> tuple:
    """Returns (kept_records, dropped_count)."""
    eval_grams = load_eval_grams(eval_tasks_dir)
    kept, dropped = [], 0
    for line in open(corpus_path, encoding="utf-8"):
        rec = json.loads(line)
        text = " ".join(m["content"] for m in rec["messages"])
        if ngrams(text) & eval_grams:
            dropped += 1
        else:
            kept.append(rec)
    return kept, dropped


def build(input_path: str, eval_tasks_dir: str, output_path: str) -> None:
    kept, dropped = decontaminate(input_path, eval_tasks_dir)
    with open(output_path, "w", encoding="utf-8") as f:
        for rec in kept:
            f.write(json.dumps(rec) + "\n")
    print(f"[decontam] kept {len(kept)}, dropped {dropped} -> {output_path}")
