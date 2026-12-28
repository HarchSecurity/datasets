
import json
import os

from decontam.check import decontaminate, ngrams


def _write(path, records):
    with open(path, "w", encoding="utf-8") as f:
        for r in records:
            f.write(json.dumps(r) + "\n")


def test_ngrams_overlap():
    a = ngrams("the quick brown fox jumps over the lazy dog again and again")
    b = ngrams("the quick brown fox jumps over the lazy dog again and once")
    assert a & b


def test_decontaminate_drops_overlapping_record(tmp_path):
    eval_dir = tmp_path / "tasks"
    eval_dir.mkdir()
    (eval_dir / "cwe_id.jsonl").write_text(
        json.dumps({"prompt": "which CWE best matches this SQL injection example here",
                    "expected": "CWE-89", "scorer": "exact_match"}) + "\n")

    corpus = tmp_path / "corpus.jsonl"
    dirty = "training record: which CWE best matches this SQL injection example here again"
    clean = "totally unrelated training text about network segmentation"
    _write(corpus, [
        {"messages": [{"role": "user", "content": dirty}]},
        {"messages": [{"role": "user", "content": clean}]},
    ])

    kept, dropped = decontaminate(str(corpus), str(eval_dir))
    assert dropped == 1
    assert len(kept) == 1


def test_sanitize_redacts_ips_and_hosts():
    import sys
    sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "etl"))
    from writeups import sanitize
    out = sanitize("connect to 10.0.0.5 or vpn.clientcorp.com then example.com")
    assert "10.0.0.5" not in out
    assert "clientcorp" not in out
    assert "example.com" in out


def test_short_prompt_still_decontaminates():
    # eval prompts shorter than the n-gram size must not slip through
    import tempfile
    d = tempfile.mkdtemp()
    eval_dir = os.path.join(d, "tasks")
    os.makedirs(eval_dir)
    with open(os.path.join(eval_dir, "q.jsonl"), "w", encoding="utf-8") as f:
        f.write(json.dumps({"prompt": "classify this CVE",
                            "expected": "CWE-89"}) + "\n")
    corpus = os.path.join(d, "c.jsonl")
    _write(corpus, [{"messages": [{"role": "user",
                                   "content": "classify this CVE"}]}])
    kept, dropped = decontaminate(corpus, eval_dir)
    assert dropped == 1
    assert kept == []
