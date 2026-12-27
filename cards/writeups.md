
# Data card — writeup corpus (private / per-engagement)

- **Source:** operator-supplied folder of writeups Harch owns or is licensed
  to use. **Nothing is scraped.**
- **Transformation:** sanitization of IPs and real hostnames before training
  (see etl/writeups.py); each record carries its license note.
- **Governance:** never published, even anonymized, without written client
  approval. Engagement corpora never mix into public releases.
