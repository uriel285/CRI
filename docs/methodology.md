# Methodology

## 1. Research design
Exploratory, observational analysis of public vulnerability intelligence. No causal claims.

## 2. Data collection principles
- Only real, public, traceable sources. No synthetic records in research datasets.
- Every raw snapshot records a retrieval timestamp and source URL.
- Test fixtures are explicitly synthetic and live only under `tests/`.

## 3. Cyber Risk Score (CRS)
Components: CVSS (NVD), EPSS (FIRST), KEV (CISA).

Normalization: `CVSS_norm = CVSS*10`, `EPSS_norm = EPSS*100`, `KEV_norm = 100 if is_kev else 0`.
All normalized values must lie in [0, 100]; out-of-range inputs are rejected, not silently clipped.

Weights (initial, experimental): CVSS 0.30, EPSS 0.30, KEV 0.40 (sum must equal 1.0).

Missing data: absent components are excluded and weights renormalized:
`CRS = sum(w_i * x_i for available i) / sum(w_i for available i)`.
`data_completeness = available / 3`. Observations with zero components are `Unclassified`.
Missing KEV status (unknown) is **not** converted to False; nullable boolean is used.

CVSS version policy: prefer v3.1, fall back to v3.0 with the version recorded. v4.0 is preserved
as a separate field and never mixed into the same score.

Categories (experimental visualization bands, not remediation SLAs):
Critical >= 80, High >= 60, Medium >= 40, Low < 40.

## 4. Scenarios
A: CVSS only. B: CVSS 50% + EPSS 50%. C: full CRS (30/30/40). Compared via rank correlation
(Spearman, Kendall), category transitions, promotions/demotions and top-N overlap.

## 5. Caveats on overlapping signals
KEV and EPSS are related (EPSS may incorporate exploitation evidence). Weights are therefore not
independent evidence; they are policy assumptions, tested via sensitivity analysis rather than
declared optimal.

## 6. Business impact layer
Aggregate figures from Verizon DBIR and IBM Cost of a Data Breach, entered manually with source
page references. Units (incidents vs. breaches vs. victims), currencies and sampling methodologies
are never mixed. This layer is not joined to individual CVEs.

## 7. Decisions driven by real data (Phase 4)
- **Secondary CVSS.** In the real NVD export most CVSS v3.x entries are `Secondary` (CNA-supplied) because NVD analysis lags publication. They are used
  (Primary preferred when both exist) and the source type is recorded in `cvss_source_type` so analyses can be repeated on Primary-only subsets.
- **v4.0-only CVEs** keep `cvss = NaN` (no substitution); they are counted and reported in notebook 02.
- **Vendor/product** come from CPE configurations when present, otherwise from the CNA `affected` block (entries with `defaultStatus: unaffected` are excluded unless a listed version is `affected`).
- **Partial KEV.** If the KEV file declares `sample_metadata` (partial sample), CVEs not found in it are `is_kev = <NA>` (unknown), never `False`.
- **IBM CSV irregular rows.** Extra/missing *empty* optional fields appear between `geography` and `year`. Head (7) and tail (5) fields are anchored and validated;
  the 6 optional columns are re-aligned only if all valid alignments coincide, otherwise labels stay in `dimension_values_raw`. No value is ever moved to a guessed column.
- **Sample vs full data.** Notebooks read `config.yaml: notebooks.data_mode` (or env `CRI_DATA_MODE`). Samples-mode outputs go to `data/processed/_sample_validation/`
  (git-ignored). When independent samples share no CVEs, an explicit synthetic `CVE-2099-*` dataset exercises the cross-source code; every chart title, banner and printed
  observation is labelled, and this fallback is disabled in full mode.
- **Statistics.** Non-parametric tests, Cliff's delta, bootstrap CIs (seeded), Holm adjustment; tests run only when each group has `min_group_size` observations.

## 8. Known limitations
See README section 10 and docs/findings.md.
