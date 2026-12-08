# Findings

**No findings have been produced yet.**

This document will contain only results derived from real, executed analyses, each with the
notebook or script that generated it, the data snapshot dates (NVD window, KEV retrieval date,
EPSS snapshot date) and applicable caveats.

## Environment note (Phase 1)
The development sandbox could not reach `services.nvd.nist.gov`, `www.cisa.gov` or
`epss.empiricalsecurity.com` (HTTP connection denied by network policy). Real data ingestion
must therefore be run in an environment with outbound access, or the raw files supplied manually
under `data/raw/`.

## Engineering observations from sample validation (NOT research findings)
These facts come from small, partial, independently drawn samples (150 NVD / 100 KEV of 1,811 / 150 EPSS records; zero CVEs shared across the three) and describe
why design decisions were taken. They must **not** be quoted as properties of the full sources.
- The real NVD export carries CNA `affected` data when CPE `configurations` is empty; the parser needed a fallback.
- Many CVEs have no NVD-analysed CVSS yet; most available v3.x scores in the sample are `Secondary`.
- Some CVEs carry only CVSS v4.0, which the v3.x-only policy leaves without a primary CVSS.
- The IBM statistics CSV contains irregular rows (including headline metrics), which a naive CSV read would drop.
- Independent samples cannot support KEV-vs-EPSS comparisons; this needs the complete datasets.

Verified analytical findings will be added here only from **full-mode** runs.
