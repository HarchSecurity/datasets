
"""Tests for the secret/PII scrubber."""
from etl.scrub import REDACTED, redact, scan, scrub_corpus, scrub_record

RECORD = {"messages": [
    {"role": "user", "content": "Review this config: password = 'hunter2secret'"},
    {"role": "assistant", "content": "The credential should be rotated."},
]}


def test_scan_detects_families():
    hits = scan("ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghij sk-test1234567890abcdefghij")
    assert hits.get("github-token") == 1
    assert hits.get("api-key") == 1


def test_scan_private_key():
    hits = scan("-----BEGIN RSA PRIVATE KEY-----")
    assert hits.get("private-key") == 1


def test_redact_replaces_secrets():
    out = redact("token = ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghij done")
    assert "ghp_" not in out
    assert REDACTED in out


def test_redact_keeps_ips_and_emails_by_default():
    text = "scan found 10.0.0.5 open, contact admin@example.com"
    out = redact(text)
    assert "10.0.0.5" in out
    assert "admin@example.com" in out


def test_redact_hardcoded_credential():
    out = redact("password = 'supersecret42'")
    assert "supersecret42" not in out


def test_scrub_record_redacts_messages():
    out = scrub_record(RECORD)
    assert out is not None
    assert "hunter2secret" not in out["messages"][0]["content"]
    assert REDACTED in out["messages"][0]["content"]


def test_scrub_record_drops_secret_dense_record():
    dense = {"messages": [
        {"role": "user",
         "content": "ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghij "
                    "hf_ABCDEFGHIJKLMNOPQRST sk-abcdefghijklmnopqrst "
                    "AKIAIOSFODNN7EXAMPLE xoxb-1234567890abcdef"},
    ]}
    assert scrub_record(dense) is None


def test_scrub_record_keeps_clean_record():
    clean = {"messages": [
        {"role": "user", "content": "What is a SQL injection?"},
        {"role": "assistant", "content": "SQL injection is code injection..."},
    ]}
    assert scrub_record(clean) == clean


def test_scrub_corpus_end_to_end(tmp_path):
    src = tmp_path / "in.jsonl"
    dst = tmp_path / "out.jsonl"
    lines = [
        json_line := '{"messages": [{"role": "user", "content": "explain CWE-89"}]}',
        '{"messages": [{"role": "user", "content": "key is ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghij ok"}]}',
    ]
    src.write_text("\n".join(lines), encoding="utf-8")
    summary = scrub_corpus(str(src), str(dst))
    assert summary["kept"] == 2
    out_text = dst.read_text(encoding="utf-8")
    assert "ghp_" not in out_text
    assert REDACTED in out_text
    assert summary["families"].get("github-token") == 1
