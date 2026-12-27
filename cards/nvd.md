
# Data card — NVD CVE corpus

- **Source:** NVD REST API 2.0 (public US Government data), fetched at build time.
- **Records:** CVE id, English description, CWE list, references.
- **Transformation:** classification and summary instruction pairs (see etl/nvd.py).
- **Known biases:** description quality varies by CNA; CWE assignments are
  often missing or generic.
- **Decontamination:** applied against HarchSecBench suites before training.
- **License note:** NVD data is provided by NIST for public use; attribution kept.
