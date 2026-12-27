
# Harch Security datasets

> ETL pipelines and data cards for the corpora that train the Harch model
> family ([HARCH-ZERO](https://github.com/HarchSecurity/model-zero) and its
> specialists).

## Sources

| Corpus | Source | License basis | Use |
| --- | --- | --- | --- |
| CVE records | NVD public feeds / API | NVD terms (public US government data) | triage, classification, advisory pairs |
| CWE taxonomy | MITRE CWE downloads | CVE/CWE terms of use | taxonomy Q&A, cwe_id training |
| OWASP Top 10 curriculum | OWASP (public) | CC BY-SA | defensive knowledge pairs |
| Engagement corpora (private) | Harch engagements, client-approved | per-engagement NDA | never mixed into public releases |

**Third-party write-ups are never scraped** — the writeups module only ingests
folders the operator supplies with a documented license/permission.

## Pipeline

```bash
make build        # etl -> build/zero_train.jsonl (+ per-source extracts)
make decontam     # 8-gram filter against HarchSecBench suites
make cards        # regenerate data cards with fresh statistics
```

Layout:

```text
etl/         nvd.py, cwe.py, owasp.py, writeups.py
decontam/    check.py  (overlap check vs ../evals/tasks)
cards/       one data card per corpus (nvd, cwe, owasp-curriculum, writeups)
build/       generated corpora (gitignored)
```

## Record format

One JSON object per line (JSONL), chat-message shaped:

```json
{"messages": [{"role": "system", "content": "..."},
              {"role": "user", "content": "..."},
              {"role": "assistant", "content": "..."}]}
```

## Data governance

- Public corpora stay public; engagement corpora stay private and are never
  published — even anonymized — without written client approval.
- Every public release ships with a data card (source, date range, record
  counts, known biases) and a SHA-256 manifest.
- Decontamination against HarchSecBench is part of `make build`, not an
  afterthought.
