# Data Dictionary

> Status: schema **confirmed against real sample exports** (Phase 4). Fields marked *(new)* were added because the real NVD schema differs from the documented assumptions.

## vulnerabilities.parquet (CVE-level)
| Field | Type | Source | Description |
|---|---|---|---|
| cve_id | string | NVD | Normalized upper-case CVE identifier |
| published | datetime (UTC) | NVD | Publication date |
| last_modified | datetime (UTC) | NVD | Last modification date |
| description | string | NVD | English description |
| cvss_v30_score / cvss_v31_score / cvss_v40_score | float | NVD | Base scores, kept per version |
| cvss_v30_source_type / cvss_v31_source_type / cvss_v40_source_type *(new)* | string | NVD | `Primary` (NVD analysis) or `Secondary` (CNA/other source) of the selected metric entry |
| cvss_source_type *(new)* | string | derived | Source type of the score used in `cvss` |
| vendor_product_source *(new)* | string | derived | `cpe` (NVD configurations) or `cna_affected` (CNA `affected` fallback) |
| vuln_status *(new use)* | string | NVD | e.g. Analyzed, Awaiting Analysis, Deferred: explains much of the missing CVSS |
| cvss | float | derived | Score used in CRS (v3.1 preferred, then v3.0) |
| cvss_version | string | derived | Version used for `cvss` |
| attack_vector, attack_complexity, privileges_required, user_interaction | string | NVD | CVSS base metrics |
| confidentiality_impact, integrity_impact, availability_impact | string | NVD | CVSS impact metrics |
| cwe | string | NVD | CWE identifiers |
| vendors, products | string | NVD (CPE) | Affected vendors/products |
| is_kev | boolean (nullable) | CISA | `True` = listed; `False` = not in a **complete** catalog (not 'not exploited'); `<NA>` = unknown (catalog missing or only a partial sample) |
| kev_date_added, kev_ransomware_use | date / string | CISA | KEV metadata |
| epss, epss_percentile | float | FIRST | Probability (0-1) and percentile |
| epss_snapshot_date | date | FIRST | Snapshot date |

## risk_scores.parquet
`cvss_norm`, `epss_norm`, `kev_norm` (0-100), `cyber_risk_score` (0-100), `data_completeness` (0-1),
`risk_level` (Critical/High/Medium/Low/Unclassified), plus per-scenario scores and ranks.

## business_impact.csv
`year, industry, metric, value, unit, source, source_reference, notes`
Aggregate statistics only. Currency/unit and methodology are recorded per row.

## ibm_statistics.parquet (aggregate; not joined to CVEs)
The 18 source columns (`metric_id, metric_name, category, value, unit, currency, geography, industry, organization_size, incident_type,
technology_context, comparison_group, comparison_value, year, report_name, page, source_type, methodology_notes`) plus:
| Field | Description |
|---|---|
| parse_status | `ok` / `repaired` (unique alignment of an irregular row) / `ambiguous_middle` (labels kept unassigned) |
| source_line, n_fields_raw | Line number and raw field count in the source CSV (traceability) |
| dimension_values_raw | All populated optional labels, in original order, whether or not they could be assigned to a column |
| validation_status, validation_notes | From the extraction-validation table; `not_validated` when the metric has no validation record |

## verizon_statistics.parquet (aggregate; not joined to CVEs)
Shared 27-column schema of the six thematic tables plus `dataset_name`, `pct_over_100` (flag for multi-response percentages; values are never altered),
`validation_status`, `validation_notes`. Units (`percent`, `count`, `days`, ...) are never aggregated together.

## ibm_quarantine.csv
Rows that failed structural anchor checks (`source_line, n_fields_raw, reason, raw`). Never silently dropped.
