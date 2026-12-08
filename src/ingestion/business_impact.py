"""Business impact data layer (manually verified aggregate statistics).

Sources: Verizon DBIR and IBM Cost of a Data Breach. Rows must be entered by hand from the
official reports with a page/section reference. This module NEVER generates values and ships
only header-only templates. Aggregate statistics are never joined to individual CVEs.
"""
from __future__ import annotations

import logging
from pathlib import Path

import pandas as pd

from src.common import ValidationError, atomic_write_bytes

logger = logging.getLogger(__name__)

IMPACT_COLUMNS = ["year", "industry", "metric", "value", "unit", "currency", "source",
                  "source_url", "source_reference", "notes"]
REPORT_COLUMNS = ["source", "report_title", "edition_year", "publication_year", "publisher", "url",
                  "unit_of_analysis", "sampling_methodology", "currency_basis", "verified_on", "notes"]
ALLOWED_SOURCES = {"Verizon DBIR", "IBM Cost of a Data Breach"}
_REQUIRED_TEXT = ["industry", "metric", "unit", "source", "source_url", "source_reference"]


def ensure_templates(directory) -> list[Path]:
    """Create header-only CSV templates if absent (never overwrites verified data)."""
    created = []
    for name, cols in (("business_impact.csv", IMPACT_COLUMNS), ("report_metadata.csv", REPORT_COLUMNS)):
        path = Path(directory) / name
        if not path.exists():
            atomic_write_bytes(path, (",".join(cols) + "\n").encode("utf-8"))
            created.append(path)
    return created


def validate_business_impact(df: pd.DataFrame) -> pd.DataFrame:
    """Validate schema and basic integrity. Empty (template) data is allowed with a warning."""
    missing = [c for c in IMPACT_COLUMNS if c not in df.columns]
    if missing:
        raise ValidationError(f"business_impact data missing columns: {missing}")
    if df.empty:
        logger.warning("business_impact data is empty (template only): no business context available")
        return df
    out = df.copy()
    for col in _REQUIRED_TEXT:
        bad = out[col].isna() | (out[col].astype(str).str.strip() == "")
        if bad.any():
            raise ValidationError(f"Column '{col}' has blank values in rows {out.index[bad].tolist()}")
    out["year"] = pd.to_numeric(out["year"], errors="coerce")
    out["value"] = pd.to_numeric(out["value"], errors="coerce")
    for col in ("year", "value"):
        if out[col].isna().any():
            raise ValidationError(f"Column '{col}' contains non-numeric values")
    if not out["year"].between(2000, 2100).all():
        raise ValidationError("Column 'year' has implausible values")
    unknown = set(out["source"]) - ALLOWED_SOURCES
    if unknown:
        raise ValidationError(f"Unknown sources {sorted(unknown)}; expected {sorted(ALLOWED_SOURCES)}")
    cost_rows = out["metric"].str.contains("cost", case=False)
    if (cost_rows & out["currency"].isna()).any():
        raise ValidationError("Cost metrics must declare a currency")
    key = ["year", "industry", "metric", "source", "unit"]
    if out.duplicated(key).any():
        raise ValidationError("Duplicate (year, industry, metric, source, unit) rows found")
    out["year"] = out["year"].astype(int)
    return out


def load_business_impact(path) -> pd.DataFrame:
    """Read and validate ``business_impact.csv``."""
    p = Path(path)
    if not p.exists():
        raise FileNotFoundError(f"{p} not found; run ensure_templates() first")
    return validate_business_impact(pd.read_csv(p))
