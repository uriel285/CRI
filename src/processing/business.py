"""Loaders for the aggregate business-impact sources (IBM Cost of a Data Breach, Verizon DBIR).

These tables are aggregate report statistics. They stay analytically SEPARATE from CVE-level data:
they are never joined to individual vulnerabilities, and units (percent of organizations, counts,
USD, days ...) are never mixed implicitly.

IBM CSV repair policy (``read_ibm_statistics``)
-----------------------------------------------
Some rows of the source CSV have a different number of fields than the header (extra or missing
EMPTY optional fields between ``geography`` and ``year``). Positions are NOT guessed:
  * The first 7 fields (metric_id..geography) and last 5 (year..methodology_notes) are anchored and
    validated (metric id pattern, numeric value, 4-digit year, ...).
  * The 6 optional middle columns are re-aligned only if every valid way of removing/inserting
    empty fields gives the SAME result ("repaired"). Otherwise the populated labels are kept,
    unassigned, in ``dimension_values_raw`` and the middle columns are left missing
    ("ambiguous_middle"). Rows failing anchor checks go to a quarantine table, never silently dropped.
"""
from __future__ import annotations

import csv
import json
import logging
import re
from itertools import combinations, combinations_with_replacement
from pathlib import Path
from typing import Any, Optional

import numpy as np
import pandas as pd

from src.common import ValidationError

logger = logging.getLogger(__name__)

IBM_COLUMNS = ["metric_id", "metric_name", "category", "value", "unit", "currency", "geography",
               "industry", "organization_size", "incident_type", "technology_context",
               "comparison_group", "comparison_value", "year", "report_name", "page", "source_type",
               "methodology_notes"]
_HEAD, _TAIL = 7, 5
_MIDDLE_COLS = IBM_COLUMNS[_HEAD:-_TAIL]                      # 6 optional dimension columns
VERIZON_COLUMNS = ["record_id", "metric_name", "category", "subcategory", "value", "unit", "percentage",
                   "numerator", "denominator", "geography", "industry", "incident_type", "breach_status",
                   "threat_actor", "attack_vector", "motivation", "year", "report_name", "page",
                   "table_or_figure", "source_type", "methodology_notes", "value_qualifier", "value_low",
                   "value_high", "denominator_description", "year_basis"]
NOT_VALIDATED = "not_validated"


# ------------------------------------------------------------------ IBM
def _is_number(text: str) -> bool:
    try:
        float(text)
        return True
    except ValueError:
        return False


def _anchor_problem(fields: list[str]) -> Optional[str]:
    head, tail = fields[:_HEAD], fields[-_TAIL:]
    if not re.fullmatch(r"M\d{3,}", head[0].strip()):
        return f"metric_id {head[0]!r} does not match M###"
    if not _is_number(head[3].strip()):
        return f"value {head[3]!r} is not numeric"
    if not head[4].strip():
        return "unit is empty"
    if not re.fullmatch(r"\d{4}", tail[0].strip()):
        return f"year {tail[0]!r} is not a 4-digit year (tail misaligned)"
    if not tail[1].strip() or not tail[3].strip():
        return "report_name or source_type is empty"
    return None


def _middle_candidates(middle: list[str]) -> set[tuple[str, ...]]:
    """All distinct 6-slot alignments reachable by deleting/inserting EMPTY fields only."""
    n_slots, k = len(_MIDDLE_COLS), len(middle) - len(_MIDDLE_COLS)
    if k == 0:
        return {tuple(middle)}
    if k > 0:
        empties = [i for i, v in enumerate(middle) if not v.strip()]
        if len(empties) < k:
            return set()
        return {tuple(v for i, v in enumerate(middle) if i not in drop) for drop in combinations(empties, k)}
    out = set()
    for gaps in combinations_with_replacement(range(len(middle) + 1), -k):     # where to insert empties
        row: list[str] = []
        for i in range(len(middle) + 1):
            row.extend([""] * gaps.count(i))
            if i < len(middle):
                row.append(middle[i])
        out.add(tuple(row))
    return out


def realign_ibm_row(fields: list[str]) -> tuple[Optional[list[str]], str, str]:
    """Return ``(aligned_18_fields | None, status, detail)`` for one raw row.

    status: ``ok`` | ``repaired`` | ``ambiguous_middle`` | ``quarantined``. For ``ambiguous_middle``
    the six middle columns are returned blank and ``detail`` holds the populated labels in order.
    """
    n = len(fields)
    if n == len(IBM_COLUMNS):
        problem = _anchor_problem(fields)
        return (fields, "ok", "") if problem is None else (None, "quarantined", problem)
    if n < _HEAD + _TAIL:
        return None, "quarantined", f"only {n} fields"
    problem = _anchor_problem(fields)
    if problem:
        return None, "quarantined", problem
    head, tail, middle = fields[:_HEAD], fields[-_TAIL:], fields[_HEAD:-_TAIL]
    cands = _middle_candidates(middle)
    if not cands:
        return None, "quarantined", "not enough empty fields to remove for a valid alignment"
    if len(cands) == 1:
        return head + list(next(iter(cands))) + tail, "repaired", ""
    labels = ";".join(v.strip() for v in middle if v.strip())
    return head + [""] * len(_MIDDLE_COLS) + tail, "ambiguous_middle", labels


def read_ibm_statistics(path) -> tuple[pd.DataFrame, pd.DataFrame, dict[str, Any]]:
    """Read the IBM statistics CSV tolerating irregular rows.

    Returns ``(data, quarantine, report)``. ``data`` has the 18 source columns plus ``parse_status``,
    ``source_line``, ``n_fields_raw`` and ``dimension_values_raw`` (all populated middle labels, in
    original order, assigned or not).
    """
    p = Path(path)
    if not p.exists():
        raise FileNotFoundError(f"IBM statistics file not found: {p}")
    rows, quarantine = [], []
    with p.open("r", encoding="utf-8-sig", newline="") as fh:
        reader = csv.reader(fh)
        header = [h.strip() for h in next(reader, [])]
        if header != IBM_COLUMNS:
            raise ValidationError(f"IBM CSV header mismatch. Expected {IBM_COLUMNS}, got {header}")
        for fields in reader:
            if not any(f.strip() for f in fields):
                continue
            aligned, status, detail = realign_ibm_row(fields)
            if aligned is None:
                quarantine.append({"source_line": reader.line_num, "n_fields_raw": len(fields),
                                   "reason": detail, "raw": json.dumps(fields, ensure_ascii=False)})
                continue
            labels = detail if status == "ambiguous_middle" else ";".join(
                v.strip() for v in aligned[_HEAD:-_TAIL] if v.strip())
            rows.append([*[a.strip() for a in aligned], status, reader.line_num, len(fields), labels or None])
    df = pd.DataFrame(rows, columns=[*IBM_COLUMNS, "parse_status", "source_line", "n_fields_raw",
                                     "dimension_values_raw"])
    df = df.replace({"": np.nan})
    df["value"] = pd.to_numeric(df["value"], errors="coerce")
    df["comparison_value"] = pd.to_numeric(df["comparison_value"], errors="coerce")
    df["year"] = pd.to_numeric(df["year"], errors="coerce").astype("Int64")
    dups = int(df["metric_id"].duplicated().sum())
    if dups:
        logger.warning("IBM: %d duplicate metric_id rows removed (kept first)", dups)
        df = df.drop_duplicates("metric_id", keep="first")
    q = pd.DataFrame(quarantine, columns=["source_line", "n_fields_raw", "reason", "raw"])
    report = {"rows_read": len(df) + len(q) + dups, "rows_loaded": len(df),
              "by_status": df["parse_status"].value_counts().to_dict(), "quarantined": len(q),
              "duplicates_removed": dups}
    if len(q):
        logger.warning("IBM: %d row(s) quarantined (see returned quarantine table)", len(q))
    return df.reset_index(drop=True), q, report


# ------------------------------------------------------------------ Verizon
def read_verizon_tables(directory, pattern: str = "verizon_*.csv") -> tuple[pd.DataFrame, dict[str, Any]]:
    """Concatenate the thematic Verizon CSVs (shared 27-column schema) with a ``dataset_name`` column.

    Validation CSVs are excluded. Duplicate ``record_id`` within a dataset are dropped (counted).
    ``pct_over_100`` flags percentages above 100 (co-occurrence); values are never altered.
    """
    files = sorted(f for f in Path(directory).glob(pattern) if "validation" not in f.name)
    if not files:
        raise FileNotFoundError(f"No Verizon CSV files matching '{pattern}' in {directory}")
    frames, report = [], {"files": [], "duplicates_removed": 0}
    for f in files:
        d = pd.read_csv(f, encoding="utf-8")
        missing = [c for c in VERIZON_COLUMNS if c not in d.columns]
        if missing:
            raise ValidationError(f"{f.name} is missing Verizon columns: {missing}")
        d = d[VERIZON_COLUMNS].copy()
        d.insert(0, "dataset_name", re.sub(r"\.sample$", "", f.stem))
        dup = int(d["record_id"].duplicated().sum())
        report["duplicates_removed"] += dup
        frames.append(d.drop_duplicates("record_id"))
        report["files"].append({"file": f.name, "rows": len(d), "duplicates": dup})
    out = pd.concat(frames, ignore_index=True)
    for col in ("value", "percentage", "numerator", "denominator", "value_low", "value_high"):
        out[col] = pd.to_numeric(out[col], errors="coerce")
    out["year"] = pd.to_numeric(out["year"], errors="coerce").astype("Int64")
    out["pct_over_100"] = out["percentage"].gt(100).fillna(False)
    report["rows_loaded"] = len(out)
    return out, report


# ------------------------------------------------------------------ validation tables
def attach_validation(data: pd.DataFrame, validation: pd.DataFrame, keys: list[str],
                      keep: tuple[str, ...] = ("validation_status", "validation_notes")) -> pd.DataFrame:
    """Left-join a validation table; unmatched rows are marked ``not_validated`` (never 'verified')."""
    for k in keys:
        if k not in data.columns or k not in validation.columns:
            raise ValidationError(f"validation join key '{k}' missing from data or validation table")
    if "validation_status" not in validation.columns:
        raise ValidationError("validation table lacks 'validation_status'")
    cols = [*keys, *[c for c in keep if c in validation.columns]]
    val = validation[cols].drop_duplicates(keys)
    out = data.merge(val, on=keys, how="left")
    out["validation_status"] = out["validation_status"].fillna(NOT_VALIDATED)
    return out
