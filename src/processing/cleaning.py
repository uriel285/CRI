"""Cleaning and normalization of each raw source (NVD, KEV, EPSS).

Policies (documented in docs/methodology.md):
- Invalid or out-of-range values become missing (NaN/NaT/NA), are counted and logged; they are never
  imputed, clipped or replaced by zero.
- Duplicates are resolved deterministically.
- CVSS versions are never mixed: v3.1 is preferred, v3.0 is the explicit fallback, v4.0 is not used
  for the primary score.
"""
from __future__ import annotations

import logging
from typing import Iterable, Sequence

import numpy as np
import pandas as pd

from src.common import ValidationError

logger = logging.getLogger(__name__)

CVE_PATTERN = r"CVE-\d{4}-\d{4,}"
CVSS_COLUMNS = {"3.1": "cvss_v31_score", "3.0": "cvss_v30_score"}
CVSS_SOURCE_TYPE_COLUMNS = {"3.1": "cvss_v31_source_type", "3.0": "cvss_v30_source_type"}
CVSS_ALL_SCORE_COLUMNS = ["cvss_v30_score", "cvss_v31_score", "cvss_v40_score"]


def require_columns(df: pd.DataFrame, columns: Iterable[str], name: str) -> None:
    """Raise ``ValidationError`` listing any missing columns."""
    missing = [c for c in columns if c not in df.columns]
    if missing:
        raise ValidationError(f"{name} is missing required columns: {missing}")


def normalize_cve_ids(series: pd.Series) -> pd.Series:
    """Strip/upper-case CVE identifiers; malformed identifiers become ``<NA>``."""
    out = series.astype("string").str.strip().str.upper()
    valid = out.str.fullmatch(CVE_PATTERN).fillna(False).astype(bool)
    return out.where(valid, pd.NA)


def parse_datetime_utc(series: pd.Series) -> pd.Series:
    """Parse ISO-8601 strings to timezone-aware UTC timestamps; failures become ``NaT``.

    NVD timestamps carry no offset and are documented as UTC, so naive values are read as UTC.
    """
    return pd.to_datetime(series, errors="coerce", utc=True, format="ISO8601")


def coerce_range(series: pd.Series, low: float, high: float, name: str) -> pd.Series:
    """Convert to float; non-numeric or outside [low, high] -> NaN (counted and logged)."""
    numeric = pd.to_numeric(series, errors="coerce").astype(float)
    non_numeric = int((series.notna() & numeric.isna()).sum())
    out_of_range = int((numeric.notna() & ~numeric.between(low, high)).sum())
    if non_numeric or out_of_range:
        logger.warning("%s: %d non-numeric and %d out-of-range [%s, %s] values set to missing",
                       name, non_numeric, out_of_range, low, high)
    return numeric.where(numeric.between(low, high))


def deduplicate(df: pd.DataFrame, key: str, order_by: str, name: str) -> tuple[pd.DataFrame, int]:
    """Keep the record with the latest ``order_by`` per ``key`` (ties: last row, stable sort)."""
    ordered = df.sort_values(order_by, kind="stable", na_position="first")
    out = ordered.drop_duplicates(subset=key, keep="last").sort_values(key, kind="stable")
    removed = len(df) - len(out)
    if removed:
        logger.warning("%s: removed %d duplicate %s rows", name, removed, key)
    return out.reset_index(drop=True), removed


def select_primary_cvss(df: pd.DataFrame, preference: Sequence[str] = ("3.1", "3.0")) -> pd.DataFrame:
    """Add ``cvss`` and ``cvss_version`` using the first available version in ``preference``.

    Versions are never blended and CVSS v4.0 is never substituted. Rows with no listed version get
    ``cvss = NaN`` and ``cvss_version = <NA>``. ``cvss_source_type`` records whether the chosen score
    is NVD 'Primary' or a CNA/other 'Secondary' score (when the source-type columns exist).
    """
    out = df.copy()
    out["cvss"] = np.nan
    out["cvss_version"] = pd.Series(pd.NA, index=out.index, dtype="string")
    out["cvss_source_type"] = pd.Series(pd.NA, index=out.index, dtype="string")
    for version in preference:
        if version not in CVSS_COLUMNS:
            raise ValueError(f"Unsupported CVSS version in preference: {version}")
        col = CVSS_COLUMNS[version]
        fill = out["cvss"].isna() & out[col].notna()
        out.loc[fill, "cvss"] = out.loc[fill, col]
        out.loc[fill, "cvss_version"] = version
        type_col = CVSS_SOURCE_TYPE_COLUMNS[version]
        if type_col in out.columns:
            out.loc[fill, "cvss_source_type"] = out.loc[fill, type_col].astype("string")
    return out


def clean_nvd(df: pd.DataFrame, cvss_preference: Sequence[str] = ("3.1", "3.0")) -> tuple[pd.DataFrame, dict]:
    """Clean parsed NVD records. Returns the cleaned frame and a quality report."""
    require_columns(df, ["cve_id", "published", "last_modified", *CVSS_ALL_SCORE_COLUMNS], "NVD data")
    out = df.copy()
    report = {"input_rows": len(out)}
    out["cve_id"] = normalize_cve_ids(out["cve_id"])
    report["invalid_cve_ids_dropped"] = int(out["cve_id"].isna().sum())
    out = out.dropna(subset=["cve_id"])
    for col in ("published", "last_modified"):
        out[col] = parse_datetime_utc(out[col])
        report[f"unparseable_{col}"] = int(out[col].isna().sum())
    for col in CVSS_ALL_SCORE_COLUMNS:
        out[col] = coerce_range(out[col], 0, 10, col)
    for col in ("description", "cwe", "vendors", "products"):
        if col in out:
            out[col] = out[col].astype("string").str.strip().replace("", pd.NA)
    out, report["duplicates_removed"] = deduplicate(out, "cve_id", "last_modified", "NVD")
    out = select_primary_cvss(out, cvss_preference)
    report["rows_without_primary_cvss"] = int(out["cvss"].isna().sum())
    report["output_rows"] = len(out)
    return out, report


def clean_kev(df: pd.DataFrame) -> tuple[pd.DataFrame, dict]:
    """Clean parsed KEV records."""
    require_columns(df, ["cve_id", "kev_date_added", "kev_due_date"], "KEV data")
    out = df.copy()
    report = {"input_rows": len(out)}
    out["cve_id"] = normalize_cve_ids(out["cve_id"])
    report["invalid_cve_ids_dropped"] = int(out["cve_id"].isna().sum())
    out = out.dropna(subset=["cve_id"])
    for col in ("kev_date_added", "kev_due_date"):
        out[col] = parse_datetime_utc(out[col])
    report["unparseable_date_added"] = int(out["kev_date_added"].isna().sum())
    out, report["duplicates_removed"] = deduplicate(out, "cve_id", "kev_date_added", "KEV")
    report["output_rows"] = len(out)
    return out, report


def clean_epss(df: pd.DataFrame) -> tuple[pd.DataFrame, dict]:
    """Clean parsed EPSS records (scores and percentiles must lie in [0, 1])."""
    require_columns(df, ["cve_id", "epss", "epss_percentile"], "EPSS data")
    out = df.copy()
    report = {"input_rows": len(out)}
    out["cve_id"] = normalize_cve_ids(out["cve_id"])
    report["invalid_cve_ids_dropped"] = int(out["cve_id"].isna().sum())
    out = out.dropna(subset=["cve_id"])
    out["epss"] = coerce_range(out["epss"], 0, 1, "epss")
    out["epss_percentile"] = coerce_range(out["epss_percentile"], 0, 1, "epss_percentile")
    out, report["duplicates_removed"] = deduplicate(out, "cve_id", "epss", "EPSS")
    report["output_rows"] = len(out)
    return out, report
